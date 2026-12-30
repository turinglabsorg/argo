import hashlib
import http.client
import json
import os
import shutil
import ssl
import stat
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from argo.agent import web_tool_schemas
from argo.agent_findings import tool_findings
from argo.contracts import Actions, Engagement, Limits, Scope
from argo.evidence import EvidenceStore, read_evidence
from argo.network import HTTPBroker
from argo.scope import ScopeError, authorize
from argo.webagent import WebSession
from argo.webproxy import BrokerProxy
from argo.webscanners import (
    TEMPLATE_MANIFEST,
    TEMPLATES,
    deduplicate,
    normalize_nuclei,
    normalize_zap,
    scan_web,
    verify_templates,
)


def _fixture_certificates(directory):
    ca_key = os.path.join(directory, "ca.key")
    ca = os.path.join(directory, "ca.pem")
    key = os.path.join(directory, "leaf.key")
    csr = os.path.join(directory, "leaf.csr")
    cert = os.path.join(directory, "leaf.pem")
    config = os.path.join(directory, "openssl.cnf")
    with open(config, "w", encoding="ascii") as handle:
        handle.write(
            "[req]\ndistinguished_name=dn\n[dn]\n[v3_ca]\n"
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
            "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
            "subjectAltName=IP:127.0.0.1\n"
        )
    commands = [
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", ca,
         "-days", "2", "-sha256", "-subj", "/CN=Fixture CA", "-config", config, "-extensions", "v3_ca"],
        ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr,
         "-subj", "/CN=127.0.0.1", "-config", config],
        ["openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
         "-out", cert, "-days", "2", "-sha256", "-extfile", config, "-extensions", "v3_leaf"],
    ]
    for command in commands:
        subprocess.run(command, check=True, capture_output=True, timeout=30)
    return ca, cert, key


@contextmanager
def target(tls=False):
    class Handler(BaseHTTPRequestHandler):
        def send(self, body, status=200, mime="text/plain", headers=None):
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(payload)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(payload)

        def route(self, send_body):
            path = urlsplit(self.path).path
            body, status, mime, headers = "missing", 404, "text/plain", None
            if path == "/":
                body, status, mime = "<html>home</html>", 200, "text/html"
            elif path == "/deep":
                body, status = "deep leaf", 200
            elif path == "/logout":
                body, status = "excluded route", 200
            elif path == "/redirect":
                body, status, headers = "", 302, {"Location": "/deep"}
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(payload)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if send_body:
                self.wfile.write(payload)

        def do_GET(self):
            self.route(True)

        def do_HEAD(self):
            self.route(False)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    directory = tempfile.mkdtemp(prefix="argo-fixture-tls-")
    previous = os.environ.get("SSL_CERT_FILE")
    try:
        if tls:
            if shutil.which("openssl") is None:
                pytest.skip("openssl is unavailable")
            ca, cert, key = _fixture_certificates(directory)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            os.environ["SSL_CERT_FILE"] = ca
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        scheme = "https" if tls else "http"
        try:
            yield f"{scheme}://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
    finally:
        if previous is None:
            os.environ.pop("SSL_CERT_FILE", None)
        else:
            os.environ["SSL_CERT_FILE"] = previous
        shutil.rmtree(directory, ignore_errors=True)


def engage(endpoint, validate=True, budget=50, seconds=60, excluded=("/logout", "/payments")):
    config = Engagement(
        id="web-scan",
        purpose="Owned local fixture",
        scope=Scope(
            web_origins=[endpoint],
            http_methods=["GET", "HEAD", "OPTIONS"],
            excluded_path_prefixes=list(excluded),
        ),
        actions=Actions(local_audit=False, web_observe=True, web_validate=validate),
        limits=Limits(
            max_requests_per_second_per_target=10,
            max_total_target_requests=budget,
            max_tool_seconds=seconds,
        ),
    )
    return authorize(config, "test", "fixture")


def make_session(tmp_path, endpoint, **options):
    store = EvidenceStore(tmp_path / "state", "web-scanners", "a" * 64, 60)
    return WebSession(engage(endpoint, **options), store, lambda: None)


def template_fixture(tmp_path, body=None):
    directory = tmp_path / "templates"
    directory.mkdir(exist_ok=True)
    body = body or (
        "id: argo-fixture-leaf\n"
        "info:\n"
        "  name: Fixture leaf marker\n"
        "  author: argo-fixture\n"
        "  severity: low\n"
        "  description: Fixture template for the Argo scan test.\n"
        "  remediation: Fixture remediation.\n"
        "  classification:\n"
        "    cwe-id: CWE-200\n"
        "http:\n"
        "  - method: GET\n"
        "    path:\n"
        "      - '{{BaseURL}}/deep'\n"
        "    matchers:\n"
        "      - type: word\n"
        "        words:\n"
        "          - 'deep leaf'\n"
    )
    name = "http/argo-fixture-leaf.yaml"
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    lines = f"{digest}  {name}\n"
    manifest = {
        "templates": {
            "source": {"repo": "https://example.invalid/templates", "commit": "0" * 40},
            "aggregate_sha256": hashlib.sha256(lines.encode()).hexdigest(),
            "files": [{"path": name, "sha256": digest, "size_bytes": path.stat().st_size}],
        }
    }
    manifest_path = tmp_path / "templates.lock.json"
    manifest_path.write_text(json.dumps(manifest))
    return directory, manifest_path


def test_proxy_allows_only_brokered_in_scope_requests(tmp_path):
    with target() as endpoint:
        session = make_session(tmp_path, endpoint)
        broker = HTTPBroker(session.engagement)
        proxy = BrokerProxy(broker).start()
        try:
            connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=10)
            connection.request("GET", endpoint + "/deep")
            response = connection.getresponse()
            assert response.status == 200 and response.read() == b"deep leaf"
            connection.close()
            for method, url, status in (
                ("GET", endpoint + "/logout", 403),
                ("GET", "http://127.0.0.1:9/x", 403),
                ("POST", endpoint + "/", 405),
                ("DELETE", endpoint + "/", 405),
                ("CONNECT", "example.com:443", 403),
                ("GET", "relative/path", 403),
            ):
                connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=10)
                connection.request(method, url)
                response = connection.getresponse()
                assert response.status == status, (method, url, response.status)
                response.read()
                connection.close()
            connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=10)
            connection.request("HEAD", endpoint + "/deep")
            response = connection.getresponse()
            assert response.status == 200 and response.read() == b""
            connection.close()
            assert broker.requests == 2
            assert proxy.denied_count == 6
            assert any("outside the authorized scope" in item["reason"] for item in proxy.denied)
            assert any("HTTPS origin is outside the authorized scope" in item["reason"] for item in proxy.denied)
        finally:
            proxy.stop()


def test_proxy_enforces_request_budget_and_counts(tmp_path):
    with target() as endpoint:
        session = make_session(tmp_path, endpoint, budget=1)
        broker = HTTPBroker(session.engagement)
        proxy = BrokerProxy(broker).start()
        try:
            connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=10)
            connection.request("GET", endpoint + "/deep")
            assert connection.getresponse().status == 200
            connection.close()
            connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=10)
            connection.request("GET", endpoint + "/deep")
            response = connection.getresponse()
            assert response.status == 429
            assert b"budget exhausted" in response.read()
            connection.close()
            assert broker.requests == 1 and proxy.denied_count == 1
        finally:
            proxy.stop()


def test_proxy_terminates_https_for_approved_origin(tmp_path):
    with target(tls=True) as endpoint:
        session = make_session(tmp_path, endpoint)
        broker = HTTPBroker(session.engagement)
        proxy = BrokerProxy(broker).start()
        try:
            material = proxy.tls_material()
            context = ssl.create_default_context(cafile=material["ca"])
            connection = http.client.HTTPSConnection(proxy.host, proxy.port, timeout=10, context=context)
            connection.set_tunnel("127.0.0.1", int(endpoint.rsplit(":", 1)[1]))
            connection.request("GET", "/deep")
            response = connection.getresponse()
            assert response.status == 200 and response.read() == b"deep leaf"
            connection.close()
            connection = http.client.HTTPSConnection(proxy.host, proxy.port, timeout=10, context=context)
            connection.set_tunnel("127.0.0.1", int(endpoint.rsplit(":", 1)[1]))
            connection.request("GET", "/logout")
            response = connection.getresponse()
            assert response.status == 403
            response.read()
            connection.close()
            connection = http.client.HTTPSConnection(proxy.host, proxy.port, timeout=10, context=context)
            connection.set_tunnel("127.0.0.1", int(endpoint.rsplit(":", 1)[1]))
            connection.request("POST", "/deep")
            response = connection.getresponse()
            assert response.status == 405
            response.read()
            connection.close()
            connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=10)
            connection.request("CONNECT", "127.0.0.1:9")
            response = connection.getresponse()
            assert response.status == 403
            response.read()
            connection.close()
            assert broker.requests == 1
            assert any("excluded" in item["reason"] for item in proxy.denied)
            assert any(item["method"] == "CONNECT" for item in proxy.denied)
        finally:
            proxy.stop()


def test_template_manifest_detects_change_and_extra_file(tmp_path):
    directory, manifest = template_fixture(tmp_path)
    verified = verify_templates(manifest, directory)
    assert verified["count"] == 1 and verified["revision"] == "0" * 40
    path = directory / "http/argo-fixture-leaf.yaml"
    original = path.read_text()
    path.write_text(original + "# tampered\n")
    with pytest.raises(ValueError, match="changed"):
        verify_templates(manifest, directory)
    path.write_text(original)
    extra = directory / "http/extra.yaml"
    extra.write_text("id: extra\n")
    with pytest.raises(ValueError, match="does not match"):
        verify_templates(manifest, directory)
    extra.unlink()
    data = json.loads(manifest.read_text())
    data["templates"]["files"][0]["sha256"] = "0" * 64
    manifest.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="changed"):
        verify_templates(manifest, directory)


def test_curated_template_subset_stays_within_engagement_budget():
    verified = verify_templates()
    assert 450 <= verified["count"] <= 550
    exposures = verify_templates(subset="http/exposures")
    misconfiguration = verify_templates(subset="http/misconfiguration")
    assert exposures["subset"] == "http/exposures" and 250 <= exposures["count"] <= 350
    assert misconfiguration["subset"] == "http/misconfiguration" and 150 <= misconfiguration["count"] <= 300
    assert exposures["aggregate_sha256"] != misconfiguration["aggregate_sha256"]
    assert exposures["count"] + misconfiguration["count"] < verified["count"]
    with pytest.raises(ValueError, match="subset is empty"):
        verify_templates(subset="http/technologies")
    with pytest.raises(ValueError, match="invalid curated template subset"):
        verify_templates(subset="../http")
    manifest = json.loads(TEMPLATE_MANIFEST.read_text())
    paths = [entry["path"] for entry in manifest["templates"]["files"]]
    assert len(paths) == verified["count"] == manifest["templates"]["count"]
    forbidden = ("http/technologies/", "http/misconfiguration/installer/", "http/exposures/tokens/")
    assert not any(path.startswith(forbidden) for path in paths)
    info = [
        path for path in paths
        if any(line.strip() == "severity: info" for line in (TEMPLATES / path).read_text().splitlines())
    ]
    allowed = (
        "http/exposures/configs/",
        "http/exposures/files/",
        "http/exposures/logs/",
        "http/exposures/apis/",
        "http/exposures/backups/",
    )
    assert info and all(path.startswith(allowed) for path in info)


def test_scanner_normalizes_outputs():
    nuclei = normalize_nuclei(
        [
            {
                "template-id": "exposed-env",
                "info": {
                    "name": "Exposed environment file",
                    "severity": "high",
                    "description": "A .env file is exposed.",
                    "remediation": "Remove the file from the web root.",
                    "classification": {"cwe-id": ["CWE-538"]},
                },
                "matched-at": "http://127.0.0.1:1/.env",
            },
            {"template-id": "bad", "info": {}, "matched-at": "not-a-url"},
        ],
        "http://127.0.0.1:1",
    )
    assert len(nuclei) == 1
    assert nuclei[0]["rule"] == "nuclei.exposed-env"
    assert nuclei[0]["severity"] == "high" and nuclei[0]["cwe"] == "CWE-538"
    assert nuclei[0]["path"] == "http://127.0.0.1:1/.env"
    zap = normalize_zap(
        {
            "site": [
                {
                    "@name": "http://127.0.0.1:1",
                    "alerts": [
                        {
                            "pluginid": "10020",
                            "alert": "Missing Anti-clickjacking Header",
                            "riskcode": "2",
                            "cweid": "1021",
                            "desc": "No X-Frame-Options header.",
                            "solution": "Set X-Frame-Options or CSP frame-ancestors.",
                            "instances": [
                                {"uri": "http://127.0.0.1:1/a"},
                                {"uri": "http://127.0.0.1:1/b"},
                            ],
                        }
                    ],
                }
            ]
        }
    )
    assert len(zap) == 2
    assert zap[0]["rule"] == "zap.10020" and zap[0]["severity"] == "medium"
    assert zap[0]["cwe"] == "CWE-1021" and zap[1]["path"].endswith("/b")
    assert len(deduplicate(zap + zap)) == 2
    with pytest.raises(ValueError, match="no site list"):
        normalize_zap({"alerts": []})


def test_scan_requires_validation_and_scope(tmp_path):
    with target() as endpoint:
        session = make_session(tmp_path, endpoint, validate=False)
        with pytest.raises(ScopeError, match="Active web validation is not enabled"):
            scan_web("nuclei", session, endpoint + "/deep")
        session = make_session(tmp_path, endpoint)
        with pytest.raises(ScopeError, match="outside the authorized scope"):
            scan_web("nuclei", session, "http://127.0.0.1:9/deep")
        with pytest.raises(ScopeError, match="excluded"):
            scan_web("nuclei", session, endpoint + "/logout")
        schemas = web_tool_schemas(session.engagement)
        assert {"web.request", "web.crawl", "web.nuclei", "web.zap"} <= schemas.keys()
        assert "web.nuclei" not in web_tool_schemas(engage(endpoint, validate=False))


def test_missing_templates_docker_or_gateway_is_a_gap_not_clean(tmp_path):
    with target() as endpoint:
        session = make_session(tmp_path, endpoint)
        result = scan_web(
            "nuclei", session, endpoint + "/deep", docker="missing-docker",
            template_manifest=tmp_path / "absent.json",
        )
        assert result["status"] == "unavailable" and result["findings"] == []
        assert any("curated templates unavailable" in gap for gap in result["gaps"])
        directory, manifest = template_fixture(tmp_path)
        result = scan_web(
            "nuclei", session, endpoint + "/deep", docker="missing-docker",
            templates=directory, template_manifest=manifest,
        )
        assert result["status"] == "unavailable" and result["scan_requests"] == 0
        assert any("Docker is unavailable" in gap for gap in result["gaps"])
        stored = read_evidence(session.store.path, result["evidence_id"])
        assert stored["kind"] == "web_scan" and stored["data"]["status"] == "unavailable"
        fake = tmp_path / "fake-docker"
        fake.write_text("#!/bin/sh\necho 'Cannot connect to the Docker daemon' >&2\nexit 1\n")
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        result = scan_web(
            "nuclei", session, endpoint + "/deep", docker=str(fake),
            templates=directory, template_manifest=manifest,
        )
        assert result["status"] == "unavailable" and result["findings"] == []
        assert any("scanner network unavailable" in gap for gap in result["gaps"])
        assert session.broker.requests == 0


def test_web_scanner_findings_become_suspected_with_tool_evidence():
    result = {
        "status": "completed",
        "findings": [
            {
                "title": "Missing header",
                "path": "http://127.0.0.1:1/x",
                "severity": "medium",
                "explanation": "Explanation.",
                "remediation": "Fix it.",
                "rule": "zap.10020",
                "cwe": "CWE-1021",
            }
        ],
    }
    evidence = "b" * 64
    findings = tool_findings({"action": {"tool": "web.zap"}, "result": result}, evidence)
    assert len(findings) == 1
    assert findings[0]["rule"] == "zap.10020" and findings[0]["status"] == "suspected"
    assert findings[0]["asset"] == "http://127.0.0.1:1/x" and findings[0]["evidence_ids"] == [evidence]
    failed = {**result, "status": "failed"}
    assert tool_findings({"action": {"tool": "web.zap"}, "result": failed}, evidence) == []


@pytest.mark.live
def test_live_nuclei_scan_exits_only_through_broker(tmp_path):
    with target() as endpoint:
        directory, manifest = template_fixture(
            tmp_path,
            (
                "id: argo-fixture-paths\n"
                "info:\n"
                "  name: Fixture deep marker\n"
                "  author: argo-fixture\n"
                "  severity: low\n"
                "  description: Fixture template checking an allowed and an excluded path.\n"
                "  remediation: Fixture remediation.\n"
                "  classification:\n"
                "    cwe-id: CWE-200\n"
                "http:\n"
                "  - method: GET\n"
                "    path:\n"
                "      - '{{BaseURL}}/deep'\n"
                "      - '{{BaseURL}}/logout'\n"
                "    matchers:\n"
                "      - type: word\n"
                "        words:\n"
                "          - 'deep leaf'\n"
            ),
        )
        session = make_session(tmp_path, endpoint, seconds=60)
        result = scan_web("nuclei", session, endpoint + "/", templates=directory, template_manifest=manifest)
        assert result["status"] == "completed", result["gaps"]
        assert result["scan_requests"] >= 1 and result["denied_requests"] >= 1
        assert any("refused by the broker" in gap for gap in result["gaps"])
        assert any(item["rule"] == "nuclei.argo-fixture-paths" and item["path"].endswith("/deep")
                   for item in result["findings"])
        assert not any(item["path"].endswith("/logout") for item in result["findings"])
        stored = read_evidence(session.store.path, result["evidence_id"])
        assert stored["data"]["image"].endswith("@sha256:d76713284ad05000fe3450beb63e3eb57f082d25756b6c9ca451e6d9bd7543fc")
        assert stored["data"]["denied_requests"] >= 1 and stored["data"]["truncated_denials"] is False
        assert any(item["target"].endswith("/logout") for item in stored["data"]["denials"]), stored["data"]["denials"]


@pytest.mark.live
def test_live_zap_baseline_exits_only_through_broker(tmp_path):
    with target() as endpoint:
        session = make_session(tmp_path, endpoint, seconds=300)
        result = scan_web("zap", session, endpoint + "/")
        assert result["status"] == "completed", result["gaps"]
        assert result["scan_requests"] >= 1 and result["records"] == 1
        assert result["image"].endswith("@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c")
        assert all(item["path"].startswith(endpoint) for item in result["findings"])
        stored = read_evidence(session.store.path, result["evidence_id"])
        assert stored["data"]["tool"] == "zap" and stored["data"]["status"] == "completed"


@pytest.mark.live
def test_live_nuclei_scan_reaches_https_target_through_broker(tmp_path):
    with target(tls=True) as endpoint:
        directory, manifest = template_fixture(tmp_path)
        session = make_session(tmp_path, endpoint, seconds=60)
        result = scan_web("nuclei", session, endpoint + "/", templates=directory, template_manifest=manifest)
        assert result["status"] == "completed", result["gaps"]
        assert result["scan_requests"] >= 1
        assert any(item["rule"] == "nuclei.argo-fixture-leaf" and item["path"].endswith("/deep")
                   for item in result["findings"])


@pytest.mark.live
def test_live_zap_baseline_reaches_https_target_through_broker(tmp_path):
    with target(tls=True) as endpoint:
        session = make_session(tmp_path, endpoint, seconds=300)
        result = scan_web("zap", session, endpoint + "/")
        if result["status"] != "completed":
            print("ZAP_HTTPS_GAPS " + " || ".join(result["gaps"]))
        assert result["status"] == "completed", result["gaps"]
        assert result["scan_requests"] >= 1
        assert all(item["path"].startswith(endpoint) for item in result["findings"])


def test_scanner_proxy_uses_relay_on_docker_desktop(monkeypatch):
    from argo import webscanners

    attempts = []

    class FakeProxy:
        def __init__(self, broker, host="127.0.0.1", port=0):
            attempts.append(host)
            if host == "192.0.2.10":
                raise OSError(49, "Can't assign requested address")
            self.host, self.port = host, 45678

        def start(self):
            return self

        @property
        def url(self):
            return f"http://{self.host}:{self.port}"

    monkeypatch.setattr(webscanners, "BrokerProxy", FakeProxy)
    monkeypatch.setattr(webscanners, "_docker_desktop", lambda docker: True)
    proxy, relay = webscanners._start_proxy(object(), "192.0.2.10", "docker")
    assert attempts == ["192.0.2.10", "127.0.0.1"]
    assert proxy.host == "127.0.0.1" and relay is True

    nuclei_relay = webscanners._relay_arguments("docker", "nuclei", "img", "relay", 45678)
    assert nuclei_relay[:2] == ["docker", "run"]
    assert nuclei_relay[nuclei_relay.index("--network") + 1] == "bridge"
    assert nuclei_relay[nuclei_relay.index("--cap-drop") + 1] == "ALL"
    assert nuclei_relay[-2] == "-c"
    assert "nc -lk -p 18080 -e nc host.docker.internal 45678" in nuclei_relay[-1]
    zap_relay = webscanners._relay_arguments("docker", "zap", "img", "relay", 45678)
    assert zap_relay[zap_relay.index("--entrypoint") + 1] == "python3"
    assert zap_relay[-2:] == ["18080", "45678"]

    nuclei = webscanners._docker_arguments(
        "docker", "nuclei", "img", "container", "net", 60, "http://127.0.0.1:1/",
        "172.18.0.5", 18080, "/templates", "/out", None,
    )
    assert "http://172.18.0.5:18080" in nuclei
    assert "host.docker.internal" not in nuclei
    zap = webscanners._docker_arguments(
        "docker", "zap", "img", "container", "net", 60, "http://127.0.0.1:1/",
        "172.18.0.5", 18080, None, "/out", "/zaphome",
    )
    assert any("httpProxy.host=172.18.0.5" in argument for argument in zap)
    assert any("httpProxy.port=18080" in argument for argument in zap)

    attempts.clear()
    proxy, relay = webscanners._start_proxy(object(), "172.18.0.1", "docker")
    assert proxy.host == "172.18.0.1" and relay is False

    attempts.clear()
    monkeypatch.setattr(webscanners, "_docker_desktop", lambda docker: False)
    proxy, relay = webscanners._start_proxy(object(), "192.0.2.10", "docker")
    assert proxy.host == "0.0.0.0" and relay is True


def test_start_relay_connects_network_and_waits_for_listener(monkeypatch):
    from argo import webscanners

    calls = []

    def fake_exec(arguments, timeout):
        calls.append(arguments)
        if arguments[1] == "run":
            return 0, "relayid\n", ""
        if arguments[1:3] == ["network", "connect"]:
            return 0, "", ""
        if arguments[1] == "inspect":
            return 0, "172.18.0.7\n", ""
        if arguments[1] == "exec":
            return 0, "", ""
        return 1, "", "unexpected"

    monkeypatch.setattr(webscanners, "_exec", fake_exec)
    address, failure = webscanners._start_relay("docker", "nuclei", "img", "relay", "argo-scan", 45678)
    assert address == "172.18.0.7" and failure == ""
    assert calls[1][:4] == ["docker", "network", "connect", "argo-scan"]

    def failing_exec(arguments, timeout):
        return 1, "", "docker: relay refused"

    monkeypatch.setattr(webscanners, "_exec", failing_exec)
    address, failure = webscanners._start_relay("docker", "nuclei", "img", "relay", "argo-scan", 45678)
    assert address is None and "relay refused" in failure


def test_missing_relay_is_a_gap_not_clean(tmp_path, monkeypatch):
    from argo import webscanners

    with target() as endpoint:
        session = make_session(tmp_path, endpoint)
        directory, manifest = template_fixture(tmp_path)
        fake = tmp_path / "fake-docker"
        fake.write_text(
            "#!/bin/sh\n"
            "case \"$1 $2\" in\n"
            "  'network create') exit 0;;\n"
            "  'network inspect') echo 192.0.2.10; exit 0;;\n"
            "  'network rm') exit 0;;\n"
            "esac\n"
            "echo 'relay mode unavailable' >&2\n"
            "exit 1\n"
        )
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setattr(webscanners, "_docker_desktop", lambda docker: True)
        result = scan_web(
            "nuclei", session, endpoint + "/deep", docker=str(fake),
            templates=directory, template_manifest=manifest,
        )
        assert result["status"] == "unavailable" and result["findings"] == []
        assert any("broker relay unavailable" in gap for gap in result["gaps"])
        assert session.broker.requests == 0


def test_scan_web_rejects_subset_for_zap_and_reports_timeout(tmp_path, monkeypatch):
    from argo import webscanners

    with target() as endpoint:
        session = make_session(tmp_path, endpoint)
        with pytest.raises(ValueError, match="Only Nuclei"):
            scan_web("zap", session, endpoint + "/deep", subset="http/exposures")
        session = make_session(tmp_path, endpoint, seconds=4)
        directory, manifest = template_fixture(tmp_path)
        fake = tmp_path / "fake-docker-timeout"
        fake.write_text(
            "#!/bin/sh\n"
            "case \"$1 $2\" in\n"
            "  'network create') exit 0;;\n"
            "  'network inspect') echo 127.0.0.1; exit 0;;\n"
            "  'network rm') exit 0;;\n"
            "esac\n"
            "case \"$1\" in\n"
            "  run) sleep 3; exit 2;;\n"
            "esac\n"
            "exit 0\n"
        )
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setattr(webscanners, "_docker_desktop", lambda docker: False)
        result = scan_web(
            "nuclei", session, endpoint + "/deep", docker=str(fake),
            templates=directory, template_manifest=manifest, subset="http",
        )
        assert result["status"] == "failed" and result["findings"] == []
        assert any("tool deadline" in gap and "exit 2" in gap for gap in result["gaps"])
        assert any("limited to curated templates under http" in gap for gap in result["gaps"])


def test_broker_denial_report_keeps_redacted_routes_with_their_reason():
    from argo import webscanners

    proxy = BrokerProxy(HTTPBroker(engage("http://127.0.0.1:1")))
    proxy.record_denial("GET", "http://127.0.0.1:1/a", "Noncanonical request path")
    proxy.record_denial("GET", "http://127.0.0.1:1/a", "Noncanonical request path")
    proxy.record_denial("POST", "http://127.0.0.1:1/b", "Noncanonical request path")
    proxy.record_denial("CONNECT", "example.com:443", "HTTPS origin is outside the authorized scope")
    proxy.record_denial("GET", "http://127.0.0.1:1/c?token=secret-value", "Request rejected")
    denials, denied = proxy.denial_report()
    assert denied == 5 and len(denials) == 5
    assert all(set(item) == {"method", "target", "reason"} for item in denials)
    assert not any("secret-value" in item["target"] for item in denials)
    gap = webscanners._denial_gap("nuclei", denied, denials)
    assert "5 scanner request(s) refused by the broker" in gap
    assert '2 target(s): "Noncanonical request path"' in gap
    assert '1 target(s): "HTTPS origin is outside the authorized scope"' in gap
    assert "refused routes were not tested" in gap
    assert "lower bounds" not in gap


def test_denial_gap_flags_a_truncated_refusal_list():
    from argo import webproxy, webscanners

    proxy = BrokerProxy(HTTPBroker(engage("http://127.0.0.1:1")))
    for index in range(60):
        proxy.record_denial("GET", f"http://127.0.0.1:1/p{index}", "Noncanonical request path")
    denials, denied = proxy.denial_report()
    assert denied == 60 and len(denials) == webproxy.MAX_DENIALS
    gap = webscanners._denial_gap("nuclei", denied, denials)
    assert "60 scanner request(s) refused by the broker" in gap
    assert f"keeps the first {webproxy.MAX_DENIALS} of 60" in gap
    assert "lower bounds" in gap


def test_denial_gap_bounds_the_listed_reasons():
    from argo import webscanners

    denials = [
        {"method": "GET", "target": f"/p{index}", "reason": f"reason {index}"} for index in range(9)
    ]
    gap = webscanners._denial_gap("zap", 12, denials)
    assert gap.count(': "reason ') == webscanners.DENIAL_REASONS_LISTED
    assert "4 more reason(s) covering 4 target(s)" in gap


def test_web_scan_evidence_carries_the_refused_routes(tmp_path):
    from argo import webscanners

    store = EvidenceStore(tmp_path / "state", "web-scanners", "a" * 64, 60)
    broker = HTTPBroker(engage("http://127.0.0.1:1"))
    denials = [
        {"method": "GET", "target": "http://127.0.0.1:1/logout", "reason": "Path is excluded by the engagement"},
        {"method": "POST", "target": "http://127.0.0.1:1/", "reason": "HTTP method is not permitted by the engagement"},
    ]
    result = webscanners._finish(
        store, "nuclei", "http://127.0.0.1:1", "scanner@sha256:" + "b" * 64, "completed", None, [],
        [], [], broker, 0, len(denials), denials,
    )
    stored = read_evidence(store.path, result["evidence_id"])["data"]
    assert stored["denied_requests"] == 2
    assert stored["denials"] == denials
    assert stored["truncated_denials"] is False
    truncated = webscanners._finish(
        store, "zap", "http://127.0.0.1:1", "scanner@sha256:" + "b" * 64, "failed", None, [],
        [], [], broker, 0, 60, denials,
    )
    stored = read_evidence(store.path, truncated["evidence_id"])["data"]
    assert stored["truncated_denials"] is True
    assert stored["denied_requests"] == 60 and len(stored["denials"]) == 2


def test_running_proxy_denials_reach_the_web_scan_evidence(tmp_path):
    from argo import webscanners

    with target() as endpoint:
        session = make_session(tmp_path, endpoint)
        broker = HTTPBroker(session.engagement)
        proxy = BrokerProxy(broker).start()
        try:
            for method, url in (
                ("GET", endpoint + "/deep"),
                ("GET", endpoint + "/logout"),
                ("POST", endpoint + "/"),
                ("CONNECT", "example.com:443"),
            ):
                connection = http.client.HTTPConnection(proxy.host, proxy.port, timeout=10)
                connection.request(method, url)
                connection.getresponse().read()
                connection.close()
            denials, denied = proxy.denial_report()
            assert denied == 3 and len(denials) == 3
            gaps = [webscanners._denial_gap("zap", denied, denials)]
            result = webscanners._finish(
                session.store, "zap", endpoint + "/", "scanner@sha256:" + "b" * 64, "completed", None,
                gaps, [], [], broker, 0, denied, denials,
            )
            stored = read_evidence(session.store.path, result["evidence_id"])["data"]
        finally:
            proxy.stop()
    assert stored["denied_requests"] == 3 and stored["truncated_denials"] is False
    refused_targets = {item["target"] for item in stored["denials"]}
    assert any(item.endswith("/logout") for item in refused_targets)
    assert "example.com:443" in refused_targets
    reasons = {item["reason"] for item in stored["denials"]}
    assert len(reasons) == 3
    assert "3 target(s):" not in gaps[0] and gaps[0].count('target(s): "') == 3


@pytest.mark.live
def test_live_nuclei_scan_completes_each_template_family(tmp_path):
    with target() as endpoint:
        session = make_session(tmp_path, endpoint, seconds=120, budget=400)
        directory, manifest = template_families_fixture(tmp_path)
        result = scan_web("nuclei", session, endpoint + "/", templates=directory, template_manifest=manifest)
        assert result["status"] == "completed", result["gaps"]
        assert any("2 of 2 template families completed in this block" in gap for gap in result["gaps"])
        assert {item["rule"] for item in result["findings"]} == {
            "nuclei.argo-fixture-exposure", "nuclei.argo-fixture-config",
        }
        stored = read_evidence(session.store.path, result["evidence_id"])["data"]
        families = stored["templates"]["families"]
        assert [item["subset"] for item in families] == ["http/exposures", "http/misconfiguration"]
        assert all(item["outcome"] == "complete" for item in families)


def template_families_fixture(tmp_path):
    directory = tmp_path / "templates"
    bodies = {
        "http/exposures/argo-fixture-exposure.yaml": "exposure",
        "http/misconfiguration/argo-fixture-config.yaml": "config",
    }
    entries, lines = [], ""
    for name, token in bodies.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f"id: argo-fixture-{token}\n"
            "info:\n"
            f"  name: Fixture {token} marker\n"
            "  author: argo-fixture\n"
            "  severity: low\n"
            "  description: Fixture template for the Argo family split test.\n"
            "  remediation: Fixture remediation.\n"
            "  classification:\n"
            "    cwe-id: CWE-200\n"
            "http:\n"
            "  - method: GET\n"
            "    path:\n"
            "      - '{{BaseURL}}/deep'\n"
            "    matchers:\n"
            "      - type: word\n"
            "        words:\n"
            "          - 'deep leaf'\n"
        )
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        entries.append({"path": name, "sha256": digest, "size_bytes": path.stat().st_size})
        lines += f"{digest}  {name}\n"
    manifest = {
        "templates": {
            "source": {"repo": "https://example.invalid/templates", "commit": "0" * 40},
            "aggregate_sha256": hashlib.sha256(lines.encode()).hexdigest(),
            "files": entries,
        }
    }
    manifest_path = tmp_path / "templates.lock.json"
    manifest_path.write_text(json.dumps(manifest))
    return directory, manifest_path


def family_docker(tmp_path, endpoint, exit_for_family=None):
    log = tmp_path / "docker.log"
    fake = tmp_path / "fake-docker-families"
    fail = (
        f'    if [ "$token" = "{exit_for_family}" ]; then exit 3; fi\n' if exit_for_family else ""
    )
    fake.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> {log}\n'
        'case "$1 $2" in\n'
        "  'network create') exit 0;;\n"
        "  'network inspect') echo 127.0.0.1; exit 0;;\n"
        "  'network rm') exit 0;;\n"
        "esac\n"
        'case "$1" in\n'
        "  run)\n"
        '    prev=""; family=""; proxyurl=""\n'
        '    for arg in "$@"; do\n'
        '      if [ "$prev" = "-t" ]; then family="$arg"; fi\n'
        '      if [ "$prev" = "-proxy" ]; then proxyurl="$arg"; fi\n'
        '      prev="$arg"\n'
        "    done\n"
        '    token=$(basename "$family")\n'
        + fail +
        '    curl -s -o /dev/null -x "$proxyurl" "' + endpoint + '/deep" || true\n'
        '    curl -s -o /dev/null -x "$proxyurl" "' + endpoint + '/logout" || true\n'
        "    printf '{\"template-id\":\"argo-fixture-%s\",\"info\":{\"name\":\"Fixture %s marker\","
        "\"severity\":\"low\"},\"matched-at\":\"" + endpoint + "/deep\"}\n' \"$token\" \"$token\"\n"
        "    ;;\n"
        "esac\n"
        "exit 0\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    return fake, log


def test_nuclei_scan_plans_one_template_family_per_run(tmp_path, monkeypatch):
    from argo import webscanners

    with target() as endpoint:
        session = make_session(tmp_path, endpoint, seconds=60, budget=200)
        directory, manifest = template_families_fixture(tmp_path)
        fake, log = family_docker(tmp_path, endpoint)
        monkeypatch.setattr(webscanners, "_docker_desktop", lambda docker: False)
        result = scan_web(
            "nuclei", session, endpoint + "/deep", docker=str(fake),
            templates=directory, template_manifest=manifest,
        )
        runs = [line for line in log.read_text().splitlines() if line.startswith("run ")]
        assert result["status"] == "completed", result["gaps"]
        assert len(runs) == 2, runs
        assert "-t /templates/http/exposures" in runs[0]
        assert "-t /templates/http/misconfiguration" in runs[1]
        assert sorted(item["rule"] for item in result["findings"]) == [
            "nuclei.argo-fixture-exposures", "nuclei.argo-fixture-misconfiguration",
        ]
        assert any("2 of 2 template families completed in this block" in gap for gap in result["gaps"])
        assert any("refused by the broker" in gap for gap in result["gaps"]), result["gaps"]
        stored = read_evidence(session.store.path, result["evidence_id"])["data"]
        families = stored["templates"]["families"]
        assert [item["subset"] for item in families] == ["http/exposures", "http/misconfiguration"]
        assert all(item["outcome"] == "complete" for item in families)
        assert all(item["timeout"] >= webscanners.NUCLEI_MIN_FAMILY_SECONDS for item in families)
        assert families[0]["timeout"] <= 60
        assert stored["denied_requests"] == 2, stored["denials"]
        assert all(item["target"].endswith("/logout") for item in stored["denials"])


def test_nuclei_scan_declares_a_family_it_could_not_reach(tmp_path, monkeypatch):
    from argo import webscanners

    with target() as endpoint:
        session = make_session(tmp_path, endpoint, seconds=20, budget=200)
        directory, manifest = template_families_fixture(tmp_path)
        fake, log = family_docker(tmp_path, endpoint)
        monkeypatch.setattr(webscanners, "_docker_desktop", lambda docker: False)
        result = scan_web(
            "nuclei", session, endpoint + "/deep", docker=str(fake),
            templates=directory, template_manifest=manifest,
        )
        assert not [line for line in log.read_text().splitlines() if line.startswith("run ")]
        assert result["status"] == "failed" and result["findings"] == []
        assert sum("was not run" in gap for gap in result["gaps"]) == 2
        assert any("0 of 2 template families completed" in gap for gap in result["gaps"])


def test_nuclei_family_failure_keeps_the_other_family_gap_separate(tmp_path, monkeypatch):
    from argo import webscanners

    with target() as endpoint:
        session = make_session(tmp_path, endpoint, seconds=60, budget=200)
        directory, manifest = template_families_fixture(tmp_path)
        fake, log = family_docker(tmp_path, endpoint, exit_for_family="exposures")
        monkeypatch.setattr(webscanners, "_docker_desktop", lambda docker: False)
        result = scan_web(
            "nuclei", session, endpoint + "/deep", docker=str(fake),
            templates=directory, template_manifest=manifest,
        )
        assert result["status"] == "failed"
        assert any("the http/exposures template family failed (exit 3" in gap for gap in result["gaps"])
        stored = read_evidence(session.store.path, result["evidence_id"])["data"]
        outcomes = {item["subset"]: item["outcome"] for item in stored["templates"]["families"]}
        assert outcomes == {"http/exposures": "failed", "http/misconfiguration": "complete"}


def test_template_families_refuses_to_split_an_unmapped_layout(tmp_path):
    from argo import webscanners

    directory, manifest = template_fixture(tmp_path)
    assert webscanners._template_families(manifest) == [{"subset": None, "templates": 1}]
    families = webscanners._template_families()
    assert [item["subset"] for item in families] == ["http/exposures", "http/miscellaneous", "http/misconfiguration"]
    assert sum(item["templates"] for item in families) == 517
