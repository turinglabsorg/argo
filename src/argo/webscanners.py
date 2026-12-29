"""Curated Nuclei and ZAP baseline scans that exit only through HTTPBroker.

The scanner runs in a container attached to an internal bridge network. Its
only route to the target is BrokerProxy, bound on the bridge gateway on a
Linux Docker engine or reached through a hardened relay container on Docker
Desktop, which forwards every request through HTTPBroker so scope, excluded
paths, methods, pinned addresses, rate limits and the aggregate budget apply
unchanged.
A missing scanner, a refused request, an exhausted budget or invalid output is
recorded as a coverage gap, never as clean coverage.
"""

import hashlib
import ipaddress
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from argo.evidence import redact
from argo.sandbox import AdapterTimeoutError, command
from argo.scope import ScopeError, check_authorization, check_path, origin
from argo.webagent import clean_url
from argo.webproxy import TRUSTSTORE_PASSWORD, BrokerProxy

DATA = Path(__file__).parent / "data"
LOCK = DATA / "scanners.lock.json"
TEMPLATES = DATA / "nuclei-templates"
TEMPLATE_MANIFEST = DATA / "nuclei-templates.lock.json"

TOOLS = ("nuclei", "zap")
SEVERITIES = {"info", "low", "medium", "high", "critical"}
ZAP_SEVERITIES = {"0": "info", "1": "low", "2": "medium", "3": "high"}
MAX_RECORDS = 200
REPORT_LIMIT = 8 * 1024 * 1024


def verify_templates(manifest_path=None, directory=None, subset=None):
    manifest_path = Path(manifest_path or TEMPLATE_MANIFEST)
    directory = Path(directory or TEMPLATES)
    manifest = json.loads(manifest_path.read_text())
    templates = manifest.get("templates") if isinstance(manifest, dict) else None
    if isinstance(templates, dict):
        entries = templates.get("files")
        expected_aggregate = templates.get("aggregate_sha256")
        source = templates.get("source") if isinstance(templates.get("source"), dict) else {}
        origin, revision = str(source.get("repo", "")), str(source.get("commit", ""))
    elif isinstance(manifest, dict):
        entries = manifest.get("files")
        expected_aggregate = manifest.get("aggregate_sha256")
        origin, revision = str(manifest.get("source", "")), str(manifest.get("revision", ""))
    else:
        entries, expected_aggregate, origin, revision = None, None, "", ""
    if not isinstance(entries, list) or not entries or not isinstance(expected_aggregate, str):
        raise ValueError("curated template manifest is empty")
    if subset is not None:
        parts = subset.strip("/").split("/") if isinstance(subset, str) else []
        if not parts or any(
            part in {"", ".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in parts
        ):
            raise ValueError("invalid curated template subset")
        subset = "/".join(parts)
        entries = [
            entry for entry in entries
            if isinstance(entry, dict) and str(entry.get("path", "")).startswith(subset + "/")
        ]
        if not entries:
            raise ValueError("curated template subset is empty")
    lines, expected = [], set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("invalid template entry in manifest")
        name, digest = entry.get("path"), entry.get("sha256")
        relative = Path(str(name))
        if (
            not isinstance(name, str)
            or relative.is_absolute()
            or ".." in relative.parts
            or not name.endswith((".yaml", ".yml"))
            or not isinstance(digest, str)
            or len(digest) != 64
        ):
            raise ValueError("invalid template entry in manifest")
        path = directory / relative
        if not path.is_file():
            raise ValueError("curated template missing: " + name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("curated template changed: " + name)
        expected.add(name)
        lines.append(f"{digest}  {name}\n")
    aggregate = hashlib.sha256("".join(lines).encode()).hexdigest()
    if subset is None:
        if aggregate != expected_aggregate:
            raise ValueError("curated template aggregate mismatch")
        present = {str(path.relative_to(directory)) for path in directory.rglob("*") if path.is_file()}
        if present != expected:
            raise ValueError("curated template directory does not match the manifest")
    else:
        base = directory / subset
        present = {str(path.relative_to(directory)) for path in base.rglob("*") if path.is_file()}
        if present != expected:
            raise ValueError("curated template directory does not match the manifest")
    verified = {
        "source": origin,
        "revision": revision,
        "aggregate_sha256": aggregate,
        "count": len(entries),
    }
    if subset is not None:
        verified["subset"] = subset
    return verified


def _runtime():
    lock = json.loads(LOCK.read_text())
    images = {}
    for tool in TOOLS:
        image = lock.get(tool, "")
        if "@sha256:" not in image:
            raise ValueError("Scanner image must be digest-pinned")
        images[tool] = image
    return images


def _exec(arguments, timeout):
    result = subprocess.run(arguments, capture_output=True, timeout=timeout)
    return result.returncode, result.stdout.decode(errors="replace"), result.stderr.decode(errors="replace")


RELAY_PORT = 18080

_RELAY_SCRIPT = """import socket, sys, threading

listen_port, upstream_port = int(sys.argv[1]), int(sys.argv[2])


def pipe(source, destination):
    try:
        while True:
            chunk = source.recv(65536)
            if not chunk:
                break
            destination.sendall(chunk)
    except OSError:
        pass
    try:
        destination.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def handle(client):
    try:
        upstream = socket.create_connection(("host.docker.internal", upstream_port), 10)
    except OSError:
        client.close()
        return
    thread = threading.Thread(target=pipe, args=(upstream, client), daemon=True)
    thread.start()
    pipe(client, upstream)
    client.close()
    upstream.close()


server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", listen_port))
server.listen(64)
while True:
    connection, _ = server.accept()
    threading.Thread(target=handle, args=(connection,), daemon=True).start()
"""


def _docker_desktop(docker):
    try:
        code, out, _ = _exec([docker, "info", "--format", "{{.OperatingSystem}}"], 30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return code == 0 and "docker desktop" in out.lower()


def _start_proxy(broker, gateway, docker="docker"):
    """Bind the scanner proxy where the scanner container can reach it.

    On a Linux Docker engine the bridge gateway address belongs to the host and
    is bindable. Docker Desktop (macOS and Windows) keeps the network inside
    its VM: the gateway is not a host address and a container on an internal
    network has no route to host.docker.internal either. In that case the proxy
    listens on loopback only and a relay container, attached to both the
    internal scanner network and the host-reachable bridge network, is the
    scanner's sole route to the proxy.
    """
    try:
        return BrokerProxy(broker, host=gateway, port=0).start(), False
    except OSError:
        host = "127.0.0.1" if _docker_desktop(docker) else "0.0.0.0"
        return BrokerProxy(broker, host=host, port=0).start(), True


def _reason(output):
    if isinstance(output, bytes):
        output = output.decode(errors="replace")
    line = next((line.strip() for line in str(output).splitlines() if line.strip()), "")
    return redact(line)[:200]


def _relay_arguments(docker_bin, tool, image, container, proxy_port):
    arguments = [
        docker_bin,
        "run",
        "-d",
        "--rm",
        "--pull",
        "never",
        "--name",
        container,
        "--network",
        "bridge",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "64",
        "--memory",
        "128m",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=16m",
        "--add-host",
        "host.docker.internal:host-gateway",
    ]
    if tool == "nuclei":
        arguments += [
            "--entrypoint",
            "sh",
            image,
            "-c",
            f"exec nc -lk -p {RELAY_PORT} -e nc host.docker.internal {proxy_port}",
        ]
    else:
        arguments += [
            "-e",
            "HOME=/tmp",
            "--entrypoint",
            "python3",
            image,
            "-c",
            _RELAY_SCRIPT,
            str(RELAY_PORT),
            str(proxy_port),
        ]
    return arguments


def _relay_probe(tool):
    if tool == "nuclei":
        return ["sh", "-c", f"nc -w 2 127.0.0.1 {RELAY_PORT} < /dev/null > /dev/null 2>&1"]
    return [
        "python3",
        "-c",
        f"import socket; socket.create_connection(('127.0.0.1', {RELAY_PORT}), 2).close()",
    ]


def _start_relay(docker, tool, image, container, network_name, proxy_port):
    try:
        code, out, err = _exec(_relay_arguments(docker, tool, image, container, proxy_port), 30)
        if code:
            return None, _reason(err or out)
        code, out, err = _exec([docker, "network", "connect", network_name, container], 30)
        if code:
            return None, _reason(err or out)
        code, out, err = _exec(
            [
                docker,
                "inspect",
                "--format",
                '{{(index .NetworkSettings.Networks "' + network_name + '").IPAddress}}',
                container,
            ],
            30,
        )
        address = out.strip()
        ipaddress.ip_address(address)
        for _ in range(15):
            code, _, _ = _exec([docker, "exec", container] + _relay_probe(tool), 10)
            if code == 0:
                return address, ""
            time.sleep(0.2)
        return None, "relay did not accept connections"
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return None, redact(str(exc))[:200]


def _docker_arguments(docker_bin, tool, image, container, network_name, timeout_seconds, target, proxy_host, proxy_port, templates, output_directory, zap_home, ca_directory=None, subset=None):
    arguments = [
        docker_bin,
        "run",
        "--rm",
        "--pull",
        "never",
        "--name",
        container,
        "--network",
        network_name,
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "256" if tool == "zap" else "64",
        "--memory",
        "3g" if tool == "zap" else "2g",
        "--cpus",
        "2",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=512m",
    ]
    if tool == "nuclei":
        arguments += [
            "--user",
            f"{os.getuid() or 65534}:{os.getgid() or 65534}",
            "-e",
            "HOME=/tmp",
            "-v",
            f"{templates}:/templates:ro",
            *(("-v", f"{ca_directory}:/ca:ro", "-e", "SSL_CERT_FILE=/ca/ca.pem") if ca_directory else ()),
            "--entrypoint",
            "timeout",
            image,
            str(timeout_seconds),
            "nuclei",
            "-u",
            target,
            "-t",
            f"/templates/{subset}" if subset is not None else "/templates",
            "-jsonl",
            "-silent",
            "-no-color",
            "-disable-update-check",
            "-no-interactsh",
            "-proxy",
            f"http://{proxy_host}:{proxy_port}",
            "-timeout",
            "10",
            "-retries",
            "0",
            "-rate-limit",
            "5",
            "-bulk-size",
            "1",
            "-concurrency",
            "1",
            "-stats=false",
        ]
    else:
        zap_options = (
            f"-config network.connection.httpProxy.enabled=true"
            f" -config network.connection.httpProxy.host={proxy_host}"
            f" -config network.connection.httpProxy.port={proxy_port}"
        )
        java_options = "-Xmx1024m"
        if ca_directory:
            java_options += (
                " -Djavax.net.ssl.trustStore=/tmp/argo-truststore.p12"
                " -Djavax.net.ssl.trustStoreType=PKCS12"
                " -Djavax.net.ssl.trustStorePassword=" + TRUSTSTORE_PASSWORD
            )
        zap_arguments = [
            "zap-baseline.py",
            "--autooff",
            "-t",
            target,
            "-J",
            "/zap/wrk/report.json",
            "-I",
            "-s",
            "-m",
            "1",
            "-T",
            str(max(1, min(2, math.ceil(timeout_seconds / 60)))),
            "-z",
            zap_options,
        ]
        arguments += [
            "-v",
            f"{zap_home}:/home/zap",
            *(("-v", f"{ca_directory}:/ca:ro") if ca_directory else ()),
            "-e",
            "HOME=/tmp",
            "-e",
            f"JAVA_TOOL_OPTIONS={java_options}",
            "--workdir",
            "/zap/wrk",
            "-v",
            f"{output_directory}:/zap/wrk",
        ]
        if ca_directory:
            script = (
                '"$JAVA_HOME/bin/keytool" -importcert -noprompt -alias argo-ca -file /ca/ca.pem '
                f"-keystore /tmp/argo-truststore.p12 -storetype PKCS12 -storepass {TRUSTSTORE_PASSWORD} && "
                f"exec timeout {int(timeout_seconds)} "
                + " ".join(shlex.quote(argument) for argument in zap_arguments)
            )
            arguments += ["--entrypoint", "sh", image, "-c", script]
        else:
            arguments += ["--entrypoint", "timeout", image, str(timeout_seconds), *zap_arguments]
    return arguments


def normalize_nuclei(records, target):
    findings = []
    for record in records:
        if not isinstance(record, dict):
            continue
        template = str(record.get("template-id") or "").strip()
        info = record.get("info") if isinstance(record.get("info"), dict) else {}
        matched = str(record.get("matched-at") or record.get("host") or "").strip()
        if not template or not matched.startswith(("http://", "https://")):
            continue
        severity = str(info.get("severity") or "info").lower()
        if severity not in SEVERITIES:
            severity = "info"
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        raw_cwe = classification.get("cwe-id")
        if isinstance(raw_cwe, list):
            raw_cwe = raw_cwe[0] if raw_cwe else None
        cwe = str(raw_cwe).upper() if raw_cwe and str(raw_cwe).upper().startswith("CWE-") else None
        title = str(info.get("name") or template)[:200]
        description = str(info.get("description") or title).strip()
        remediation = str(
            info.get("remediation")
            or "Review the matched template and fix the reported condition, then rerun the curated scan."
        ).strip()
        findings.append(
            {
                "title": title,
                "path": matched[:240],
                "severity": severity,
                "explanation": (
                    description
                    + f" Curated Nuclei template {template} matched {matched[:300]}."
                    + " Active scanner output; exploitability is unverified until independently reproduced."
                )[:3000],
                "remediation": remediation[:2000],
                "rule": "nuclei." + template[:120],
                "cwe": cwe,
            }
        )
    return findings


def normalize_zap(report):
    sites = report.get("site") if isinstance(report, dict) else None
    if not isinstance(sites, list):
        raise ValueError("ZAP report contains no site list")
    findings = []
    for site in sites:
        if not isinstance(site, dict) or not isinstance(site.get("alerts"), list):
            continue
        name = str(site.get("@name") or "")
        for alert in site["alerts"]:
            if not isinstance(alert, dict):
                continue
            plugin = str(alert.get("pluginid") or "").strip()
            title = str(alert.get("alert") or alert.get("name") or plugin).strip()
            if not plugin or not title:
                continue
            severity = ZAP_SEVERITIES.get(str(alert.get("riskcode", "0")), "info")
            raw_cwe = str(alert.get("cweid") or "")
            cwe = f"CWE-{int(raw_cwe)}" if raw_cwe.isdigit() and int(raw_cwe) > 0 else None
            description = str(alert.get("desc") or title).strip()
            solution = str(
                alert.get("solution")
                or "Review the ZAP alert guidance, fix the reported condition, and rerun the baseline scan."
            ).strip()
            instances = alert.get("instances") if isinstance(alert.get("instances"), list) else []
            uris = [
                str(item.get("uri"))
                for item in instances
                if isinstance(item, dict) and str(item.get("uri", "")).startswith(("http://", "https://"))
            ]
            if not uris and name.startswith(("http://", "https://")):
                uris = [name]
            for uri in uris[:20]:
                findings.append(
                    {
                        "title": title[:200],
                        "path": uri[:240],
                        "severity": severity,
                        "explanation": (
                            description
                            + f" ZAP baseline alert {plugin} on {uri[:300]}."
                            + " Passive scanner output; exploitability is unverified until independently reproduced."
                        )[:3000],
                        "remediation": solution[:2000],
                        "rule": "zap." + plugin[:120],
                        "cwe": cwe,
                    }
                )
    return findings


def deduplicate(findings):
    seen, unique = set(), []
    for item in findings:
        key = (item["rule"], item["path"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


NUCLEI_MIN_FAMILY_SECONDS = 15


def _template_families(manifest_path=None):
    """The curated template families a scan can run one at a time.

    The manifest path is untrusted input from the run configuration, so a layout that is not
    folded into two directory levels is not split: a single family covering the whole set is
    returned and the scan keeps the unsplit behaviour.
    """
    data = json.loads(Path(manifest_path or TEMPLATE_MANIFEST).read_text())
    templates = data.get("templates") if isinstance(data, dict) else None
    entries = templates.get("files") if isinstance(templates, dict) else None
    if not isinstance(entries, list):
        entries = data.get("files") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        return [{"subset": None, "templates": 0}]
    counts = {}
    for entry in entries:
        name = str(entry.get("path", "")) if isinstance(entry, dict) else ""
        parts = name.split("/")
        if len(parts) < 3:
            return [{"subset": None, "templates": len(entries)}]
        family = "/".join(parts[:2])
        counts[family] = counts.get(family, 0) + 1
    return [{"subset": name, "templates": counts[name]} for name in sorted(counts)]


def _nuclei_runs(families, deadline):
    """One template family per run, each with its share of what is left of the tool deadline.

    The share is weighted by the number of templates and recomputed before every run, so a
    family that finishes early hands its slack to the families after it instead of the whole
    set being killed by a single deadline.
    """
    pending = list(families)
    while pending:
        item = pending[0]
        remaining = deadline - time.monotonic()
        total = sum(family["templates"] for family in pending) or 0
        weight = item["templates"] or 0
        share = remaining if not total else remaining * weight / total
        seconds = int(share)
        if seconds < NUCLEI_MIN_FAMILY_SECONDS and len(pending) > 1:
            yield from ({**family, "timeout": None} for family in pending)
            return
        pending.pop(0)
        yield {**item, "timeout": seconds}


def _family_label(item):
    subset = item.get("subset")
    return f"the {subset} template family" if subset else "the curated template set"


def _run_nuclei_family(
    docker, image, network_name, target, proxy_host, proxy_port, templates, output_directory,
    ca_directory, subset, seconds, check,
):
    container = "argo-" + uuid.uuid4().hex
    arguments = _docker_arguments(
        docker, "nuclei", image, container, network_name, seconds, target,
        proxy_host, proxy_port, templates, output_directory, None, ca_directory, subset,
    )
    started = time.monotonic()
    records, parse_errors, error = [], 0, ""
    try:
        exit_code, stdout, stderr = command(arguments, seconds + 10, check)
    except AdapterTimeoutError:
        return {
            "container": container, "exit_code": None, "stdout": "", "stderr": "",
            "records": [], "parse_errors": 0, "error": "", "elapsed": time.monotonic() - started,
        }
    except (OSError, ValueError) as exc:
        return {
            "container": container, "exit_code": None, "stdout": "", "stderr": "",
            "records": [], "parse_errors": 0, "error": str(exc), "elapsed": time.monotonic() - started,
        }
    stdout = stdout.decode(errors="replace") if isinstance(stdout, bytes) else stdout
    stderr = stderr.decode(errors="replace") if isinstance(stderr, bytes) else stderr
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
            if isinstance(record, dict):
                record.pop("template-encoded", None)
            records.append(record)
        except ValueError:
            parse_errors += 1
    return {
        "container": container, "exit_code": exit_code, "stdout": stdout, "stderr": stderr,
        "records": records, "parse_errors": parse_errors, "error": error,
        "elapsed": time.monotonic() - started,
    }


def scan_web(tool, session, url, docker="docker", templates=None, template_manifest=None, subset=None):
    engagement = session.engagement
    broker = session.broker
    store = session.store
    check = session.check
    check_authorization(engagement)
    if tool not in TOOLS:
        raise ValueError("Unknown web scanner")
    if subset is not None and tool != "nuclei":
        raise ValueError("Only Nuclei scans accept a template subset")
    if not engagement.actions.web_validate:
        raise ScopeError("Active web validation is not enabled by the engagement")
    target = clean_url(url)
    parts = urlsplit(target)
    endpoint = origin(f"{parts.scheme}://{parts.netloc}")
    if endpoint not in engagement.scope.web_origins:
        raise ScopeError("HTTP origin is outside the authorized scope")
    check_path(parts.path or "/", engagement.scope.excluded_path_prefixes)
    broker.deadline = time.monotonic() + engagement.limits.max_tool_seconds

    gaps, findings, records, template_info = [], [], [], None
    status = "failed"
    denied, denials, proxy = 0, [], None
    before = broker.requests
    try:
        images = _runtime()
        image = images[tool]
        if tool == "nuclei":
            templates_dir = Path(templates or TEMPLATES)
            try:
                template_info = verify_templates(template_manifest, templates_dir, subset=subset)
            except (OSError, ValueError) as exc:
                gaps.append(f"nuclei: curated templates unavailable ({redact(str(exc))[:200]}); scan did not run")
                return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied, denials)
            if subset is not None:
                gaps.append(
                    f"nuclei: scan limited to curated templates under {subset};"
                    " templates outside this subset were not tested in this run"
                )
        else:
            templates_dir = None
        if shutil.which(docker) is None:
            gaps.append(f"{tool}: Docker is unavailable; scan did not run")
            return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied, denials)
        timeout_seconds = engagement.limits.max_tool_seconds
        remaining = broker.deadline - time.monotonic()
        if remaining <= 1:
            gaps.append(f"{tool}: broker deadline exhausted before scan; scan did not run")
            return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied, denials)
        timeout_seconds = max(1, min(timeout_seconds, int(remaining)))
        network_name = "argo-scan-" + uuid.uuid4().hex[:12]
        output_directory = tempfile.mkdtemp(prefix="argo-webscan-")
        zap_home = None
        if tool == "zap":
            os.chmod(output_directory, 0o777)
            zap_home = tempfile.mkdtemp(prefix="argo-zaphome-")
            os.chmod(zap_home, 0o777)
        container, containers = None, []
        relay_container = None
        network_created = False
        try:
            code, out, err = _exec([docker, "network", "create", "--internal", "--driver", "bridge", network_name], 30)
            network_created = code == 0
            if code:
                gaps.append(f"{tool}: scanner network unavailable ({_reason(err or out)}); scan did not run")
                return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied, denials)
            code, out, err = _exec(
                [docker, "network", "inspect", network_name, "--format", "{{(index .IPAM.Config 0).Gateway}}"], 30
            )
            gateway = out.strip()
            try:
                ipaddress.ip_address(gateway)
            except ValueError:
                gaps.append(f"{tool}: scanner gateway address unavailable; scan did not run")
                return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied, denials)
            proxy, relay_needed = _start_proxy(broker, gateway, docker)
            if relay_needed:
                relay_container = "argo-relay-" + uuid.uuid4().hex[:12]
                relay_address, failure = _start_relay(
                    docker, tool, image, relay_container, network_name, proxy.port
                )
                if relay_address is None:
                    gaps.append(f"{tool}: broker relay unavailable ({failure}); scan did not run")
                    return _finish(
                        store, tool, target, image, "unavailable", template_info, gaps, findings,
                        records, broker, before, denied, denials,
                    )
                proxy_host, proxy_port = relay_address, RELAY_PORT
            else:
                proxy_host, proxy_port = gateway, proxy.port
            ca_directory = None
            if target.startswith("https://"):
                try:
                    ca_directory = proxy.tls_material()["directory"]
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    gaps.append(
                        f"{tool}: HTTPS interception material unavailable ({redact(str(exc))[:200]}); scan did not run"
                    )
                    return _finish(
                        store, tool, target, image, "unavailable", template_info, gaps, findings,
                        records, broker, before, denied, denials,
                    )
            if tool == "nuclei":
                plan = (
                    _nuclei_runs(_template_families(template_manifest), broker.deadline)
                    if subset is None
                    else iter([{"subset": subset, "templates": None, "timeout": timeout_seconds}])
                )
                outcomes, parse_errors = [], 0
                for run in plan:
                    if run["timeout"] is None:
                        outcomes.append({**run, "outcome": "not run", "elapsed": 0})
                        continue
                    outcome = _run_nuclei_family(
                        docker, image, network_name, target, proxy_host, proxy_port, templates_dir,
                        output_directory, ca_directory, run["subset"], run["timeout"], check,
                    )
                    containers.append(outcome["container"])
                    parse_errors += outcome["parse_errors"]
                    records.extend(outcome["records"])
                    if outcome["error"]:
                        gaps.append(f"{tool}: {_family_label(run)} failed ({redact(outcome['error'])[:200]})")
                        outcomes.append({**run, "outcome": "failed", "elapsed": outcome["elapsed"]})
                    elif outcome["exit_code"] is None:
                        outcomes.append(
                            {**run, "outcome": "cut", "elapsed": outcome["elapsed"], "exit_code": None}
                        )
                    elif outcome["exit_code"] != 0 and outcome["elapsed"] >= run["timeout"] - 2:
                        outcomes.append(
                            {**run, "outcome": "cut", "elapsed": outcome["elapsed"],
                             "exit_code": outcome["exit_code"]}
                        )
                    elif outcome["exit_code"] != 0:
                        gaps.append(
                            f"{tool}: {_family_label(run)} failed"
                            f" (exit {outcome['exit_code']} {_reason(outcome['stderr'] or outcome['stdout'])})"
                        )
                        outcomes.append({**run, "outcome": "failed", "elapsed": outcome["elapsed"]})
                    else:
                        outcomes.append({**run, "outcome": "complete", "elapsed": outcome["elapsed"]})
                for item in outcomes:
                    if item["outcome"] == "cut":
                        stopped = f"stopped after {int(item['elapsed'])}s"
                        if item.get("exit_code") is not None:
                            stopped += f", exit {item['exit_code']}"
                        gaps.append(
                            f"nuclei: {_family_label(item)} exceeded its {item['timeout']}s slice of the"
                            f" {engagement.limits.max_tool_seconds}s tool deadline ({stopped});"
                            " that template family was not covered in this block"
                        )
                    elif item["outcome"] == "not run":
                        gaps.append(
                            f"nuclei: {_family_label(item)} was not run: the tool deadline was spent by the"
                            " families before it; run it in its own block"
                        )
                if len(outcomes) > 1:
                    completed = [item for item in outcomes if item["outcome"] == "complete"]
                    uncovered = [item for item in outcomes if item["outcome"] != "complete"]
                    summary = f"nuclei: {len(completed)} of {len(outcomes)} template families completed in this block"
                    if completed:
                        summary += " (" + ", ".join(
                            f"{_family_label(item)} in {int(item['elapsed'])}s" for item in completed
                        ) + ")"
                    if uncovered:
                        summary += "; not covered: " + ", ".join(
                            _family_label(item) + (f" ({item['templates']} templates)" if item["templates"] else "")
                            for item in uncovered
                        )
                    gaps.append(summary)
                if parse_errors:
                    gaps.append(f"{tool}: scanner emitted {parse_errors} unparsable output line(s)")
                findings = deduplicate(normalize_nuclei(records, target))
                status = "completed" if any(item["outcome"] == "complete" for item in outcomes) else "failed"
                if any(item["outcome"] == "failed" for item in outcomes) or (parse_errors and not records):
                    status = "failed"
                if isinstance(template_info, dict):
                    template_info = {
                        **template_info,
                        "families": [
                            {
                                key: item.get(key)
                                for key in ("subset", "templates", "timeout", "outcome", "elapsed")
                            }
                            for item in outcomes
                        ],
                    }
            else:
                container = "argo-" + uuid.uuid4().hex
                containers.append(container)
                arguments = _docker_arguments(
                    docker, tool, image, container, network_name, timeout_seconds, target,
                    proxy_host, proxy_port, templates_dir, output_directory, zap_home, ca_directory, subset,
                )
                try:
                    exit_code, stdout, stderr = command(arguments, timeout_seconds + 10, check)
                    stdout = stdout.decode(errors="replace") if isinstance(stdout, bytes) else stdout
                    stderr = stderr.decode(errors="replace") if isinstance(stderr, bytes) else stderr
                except AdapterTimeoutError:
                    detail = ""
                    try:
                        detail = _reason((Path(output_directory) / "zap.out").read_bytes()[-2000:])
                    except OSError:
                        detail = ""
                    gaps.append(
                        f"{tool}: scan exceeded the {timeout_seconds}s tool deadline" + (f" ({detail})" if detail else "")
                    )
                    exit_code, stdout, stderr = None, "", ""
                except (OSError, ValueError) as exc:
                    gaps.append(f"{tool}: scanner failed ({redact(str(exc))[:200]})")
                    exit_code, stdout, stderr = None, "", ""
                if exit_code is None:
                    status = "failed"
                elif exit_code not in (0, 1, 2):
                    detail = _reason(stderr or stdout)
                    try:
                        log_tail = _reason((Path(output_directory) / "zap.out").read_bytes()[-2000:])
                        if log_tail:
                            detail = (detail + " " + log_tail).strip()
                    except OSError:
                        pass
                    gaps.append(f"{tool}: isolated scanner failed (exit {exit_code} {detail})")
                    status = "failed"
                else:
                    report_path = Path(output_directory) / "report.json"
                    try:
                        descriptor = os.open(report_path, os.O_RDONLY | os.O_NOFOLLOW)
                        with os.fdopen(descriptor, "rb") as stream:
                            raw = stream.read(REPORT_LIMIT + 1)
                        if len(raw) > REPORT_LIMIT:
                            raise ValueError("oversized scanner report")
                        report = json.loads(raw)
                        records = [report] if isinstance(report, dict) else []
                        findings = deduplicate(normalize_zap(report))
                        status = "completed"
                    except (OSError, ValueError) as exc:
                        detail = (
                            f"exit {exit_code} stdout[{(stdout or '')[-350:]}] stderr[{(stderr or '')[-350:]}]"
                        )
                        detail = redact(detail)[:800]
                        try:
                            log_tail = _reason((Path(output_directory) / "zap.out").read_bytes()[-2000:])
                            if log_tail:
                                detail = (detail + " " + log_tail).strip()
                        except OSError:
                            pass
                        gaps.append(
                            f"{tool}: invalid scanner report ({redact(str(exc))[:200]})"
                            + (f"; {detail}" if detail else "")
                        )
                        status = "failed"
            denials, denied = proxy.denial_report()
            if denied:
                gaps.append(_denial_gap(tool, denied, denials))
            if status == "completed" and broker.requests == before:
                gaps.append(f"{tool}: scanner completed without any brokered request; output is not trusted")
                status = "failed"
            if broker.requests >= engagement.limits.max_total_target_requests:
                gaps.append(f"{tool}: aggregate target request budget reached; scan coverage is incomplete")
        finally:
            if proxy is not None:
                proxy.stop()
            for name in [*containers, container, relay_container]:
                if not name:
                    continue
                try:
                    subprocess.run([docker, "rm", "-f", name], capture_output=True, timeout=10)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            if network_created:
                for _ in range(2):
                    try:
                        code, _, _ = _exec([docker, "network", "rm", network_name], 30)
                    except (OSError, subprocess.TimeoutExpired):
                        break
                    if not code:
                        break
                    time.sleep(1)
            shutil.rmtree(output_directory, ignore_errors=True)
            if zap_home:
                shutil.rmtree(zap_home, ignore_errors=True)
    except subprocess.TimeoutExpired:
        gaps.append(f"{tool}: scanner cleanup exceeded its deadline")
        status = "failed"
    return _finish(
        store, tool, target, image, status, template_info, gaps, findings, records, broker, before, denied, denials
    )


DENIAL_REASONS_LISTED = 5


def _denial_gap(tool, denied, denials):
    grouped = {}
    for item in denials:
        grouped.setdefault(str(item.get("reason", "")), set()).add(str(item.get("target", "")))
    ordered = sorted(grouped.items(), key=lambda pair: (-len(pair[1]), pair[0]))
    listed = ordered[:DENIAL_REASONS_LISTED]
    detail = "; ".join(f'{len(targets)} target(s): "{reason}"' for reason, targets in listed)
    if len(ordered) > len(listed):
        hidden = sum(len(targets) for _, targets in ordered[len(listed):])
        detail += (
            f"; {len(ordered) - len(listed)} more reason(s) covering {hidden} target(s),"
            " see the refusal list in evidence"
        )
    gap = f"{tool}: {denied} scanner request(s) refused by the broker ({detail}); refused routes were not tested"
    if denied > len(denials):
        gap += (
            f"; the refusal list in evidence keeps the first {len(denials)} of {denied},"
            " so these target counts are lower bounds"
        )
    return gap


def _finish(
    store, tool, target, image, status, templates, gaps, findings, records, broker, before,
    denied, denials,
):
    stored_records = records[:MAX_RECORDS]
    evidence = store.add(
        "web_scan",
        {
            "tool": tool,
            "image": image,
            "url": target,
            "status": status,
            "templates": templates,
            "gaps": gaps,
            "requests_used": broker.requests,
            "scan_requests": broker.requests - before,
            "denied_requests": denied,
            "denials": list(denials),
            "truncated_denials": denied > len(denials),
            "truncated_records": len(records) > MAX_RECORDS,
            "records": stored_records,
        },
    )
    return {
        "tool": tool,
        "status": status,
        "image": image,
        "url": target,
        "templates": templates,
        "gaps": gaps,
        "requests_used": broker.requests,
        "scan_requests": broker.requests - before,
        "denied_requests": denied,
        "evidence_id": evidence,
        "findings": findings,
        "records": len(records),
    }
