"""Curated Nuclei and ZAP baseline scans that exit only through HTTPBroker.

The scanner runs in a container attached to an internal bridge network whose
gateway is a BrokerProxy. Its only route to the target is the proxy, which
forwards every request through HTTPBroker so scope, excluded paths, methods,
pinned addresses, rate limits and the aggregate budget apply unchanged.
A missing scanner, a refused request, an exhausted budget or invalid output is
recorded as a coverage gap, never as clean coverage.
"""

import hashlib
import ipaddress
import json
import math
import os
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
from argo.webproxy import BrokerProxy

DATA = Path(__file__).parent / "data"
LOCK = DATA / "scanners.lock.json"
TEMPLATES = DATA / "nuclei-templates"
TEMPLATE_MANIFEST = DATA / "nuclei-templates.lock.json"

TOOLS = ("nuclei", "zap")
SEVERITIES = {"info", "low", "medium", "high", "critical"}
ZAP_SEVERITIES = {"0": "info", "1": "low", "2": "medium", "3": "high"}
MAX_RECORDS = 200
REPORT_LIMIT = 8 * 1024 * 1024


def verify_templates(manifest_path=None, directory=None):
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
    if aggregate != expected_aggregate:
        raise ValueError("curated template aggregate mismatch")
    present = {str(path.relative_to(directory)) for path in directory.rglob("*") if path.is_file()}
    if present != expected:
        raise ValueError("curated template directory does not match the manifest")
    return {
        "source": origin,
        "revision": revision,
        "aggregate_sha256": aggregate,
        "count": len(entries),
    }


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


def _start_proxy(broker, gateway):
    """Bind the scanner proxy where the host can reach it.

    On a Linux Docker engine the bridge gateway address belongs to the host and
    is bindable. Docker Desktop (macOS and Windows) keeps the bridge inside its
    VM, so that address cannot be bound here; the proxy listens on all local
    interfaces and containers reach it through host.docker.internal instead.
    """
    try:
        return BrokerProxy(broker, host=gateway, port=0).start(), gateway, []
    except OSError:
        proxy = BrokerProxy(broker, host="0.0.0.0", port=0).start()
        return proxy, "host.docker.internal", ["--add-host", "host.docker.internal:host-gateway"]


def _reason(output):
    if isinstance(output, bytes):
        output = output.decode(errors="replace")
    line = next((line.strip() for line in str(output).splitlines() if line.strip()), "")
    return redact(line)[:200]


def _docker_arguments(docker_bin, tool, image, container, network_name, timeout_seconds, target, proxy, proxy_host, host_mapping, templates, output_directory, zap_home):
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
    arguments += host_mapping
    if tool == "nuclei":
        arguments += [
            "--user",
            f"{os.getuid() or 65534}:{os.getgid() or 65534}",
            "-e",
            "HOME=/tmp",
            "-v",
            f"{templates}:/templates:ro",
            "--entrypoint",
            "timeout",
            image,
            str(timeout_seconds),
            "nuclei",
            "-u",
            target,
            "-t",
            "/templates",
            "-jsonl",
            "-silent",
            "-no-color",
            "-disable-update-check",
            "-no-interactsh",
            "-proxy",
            f"http://{proxy_host}:{proxy.port}",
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
            f" -config network.connection.httpProxy.port={proxy.port}"
        )
        arguments += [
            "-v",
            f"{zap_home}:/home/zap",
            "-e",
            "HOME=/tmp",
            "-e",
            "JAVA_TOOL_OPTIONS=-Xmx1024m",
            "--workdir",
            "/zap/wrk",
            "-v",
            f"{output_directory}:/zap/wrk",
            "--entrypoint",
            "timeout",
            image,
            str(timeout_seconds),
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


def scan_web(tool, session, url, docker="docker", templates=None, template_manifest=None):
    engagement = session.engagement
    broker = session.broker
    store = session.store
    check = session.check
    check_authorization(engagement)
    if tool not in TOOLS:
        raise ValueError("Unknown web scanner")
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
    denied, proxy = 0, None
    before = broker.requests
    try:
        images = _runtime()
        image = images[tool]
        if tool == "nuclei":
            templates_dir = Path(templates or TEMPLATES)
            try:
                template_info = verify_templates(template_manifest, templates_dir)
            except (OSError, ValueError) as exc:
                gaps.append(f"nuclei: curated templates unavailable ({redact(str(exc))[:200]}); scan did not run")
                return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied)
        else:
            templates_dir = None
        if shutil.which(docker) is None:
            gaps.append(f"{tool}: Docker is unavailable; scan did not run")
            return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied)
        timeout_seconds = engagement.limits.max_tool_seconds
        remaining = broker.deadline - time.monotonic()
        if remaining <= 1:
            gaps.append(f"{tool}: broker deadline exhausted before scan; scan did not run")
            return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied)
        timeout_seconds = max(1, min(timeout_seconds, int(remaining)))
        network_name = "argo-scan-" + uuid.uuid4().hex[:12]
        output_directory = tempfile.mkdtemp(prefix="argo-webscan-")
        zap_home = None
        if tool == "zap":
            os.chmod(output_directory, 0o777)
            zap_home = tempfile.mkdtemp(prefix="argo-zaphome-")
            os.chmod(zap_home, 0o777)
        container = "argo-" + uuid.uuid4().hex
        network_created = False
        try:
            code, out, err = _exec([docker, "network", "create", "--internal", "--driver", "bridge", network_name], 30)
            network_created = code == 0
            if code:
                gaps.append(f"{tool}: scanner network unavailable ({_reason(err or out)}); scan did not run")
                return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied)
            code, out, err = _exec(
                [docker, "network", "inspect", network_name, "--format", "{{(index .IPAM.Config 0).Gateway}}"], 30
            )
            gateway = out.strip()
            try:
                ipaddress.ip_address(gateway)
            except ValueError:
                gaps.append(f"{tool}: scanner gateway address unavailable; scan did not run")
                return _finish(store, tool, target, image, "unavailable", template_info, gaps, findings, records, broker, before, denied)
            proxy, proxy_host, host_mapping = _start_proxy(broker, gateway)
            arguments = _docker_arguments(
                docker, tool, image, container, network_name, timeout_seconds, target, proxy, proxy_host,
                host_mapping, templates_dir, output_directory, zap_home,
            )
            try:
                exit_code, stdout, stderr = command(arguments, timeout_seconds + 10, check)
                stdout = stdout.decode(errors="replace") if isinstance(stdout, bytes) else stdout
                stderr = stderr.decode(errors="replace") if isinstance(stderr, bytes) else stderr
            except AdapterTimeoutError:
                detail = ""
                if tool == "zap":
                    try:
                        detail = _reason((Path(output_directory) / "zap.out").read_bytes()[-2000:])
                    except OSError:
                        detail = ""
                gaps.append(f"{tool}: scan exceeded the {timeout_seconds}s tool deadline" + (f" ({detail})" if detail else ""))
                exit_code, stdout, stderr = None, "", ""
            except (OSError, ValueError) as exc:
                gaps.append(f"{tool}: scanner failed ({redact(str(exc))[:200]})")
                exit_code, stdout, stderr = None, "", ""
            denied = proxy.denied_count
            if exit_code is None:
                status = "failed"
            elif tool == "nuclei":
                if exit_code != 0:
                    gaps.append(f"{tool}: isolated scanner failed (exit {exit_code} {_reason(stderr or stdout)})")
                    status = "failed"
                else:
                    parse_errors = 0
                    for line in stdout.splitlines():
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
                    if parse_errors:
                        gaps.append(f"{tool}: scanner emitted {parse_errors} unparsable output line(s)")
                    findings = deduplicate(normalize_nuclei(records, target))
                    status = "failed" if parse_errors and not records else "completed"
            else:
                if exit_code not in (0, 1, 2):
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
                        gaps.append(f"{tool}: invalid scanner report ({redact(str(exc))[:200]})")
                        status = "failed"
            if denied:
                first = proxy.denied[0]["reason"] if proxy.denied else ""
                gaps.append(
                    f"{tool}: {denied} scanner request(s) refused by the broker, first: {first};"
                    " refused routes were not tested"
                )
            if status == "completed" and broker.requests == before:
                gaps.append(f"{tool}: scanner completed without any brokered request; output is not trusted")
                status = "failed"
            if broker.requests >= engagement.limits.max_total_target_requests:
                gaps.append(f"{tool}: aggregate target request budget reached; scan coverage is incomplete")
        finally:
            if proxy is not None:
                proxy.stop()
            try:
                subprocess.run([docker, "rm", "-f", container], capture_output=True, timeout=10)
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
        store, tool, target, image, status, template_info, gaps, findings, records, broker, before, denied
    )


def _finish(store, tool, target, image, status, templates, gaps, findings, records, broker, before, denied):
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
