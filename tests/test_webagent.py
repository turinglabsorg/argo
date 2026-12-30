import ipaddress
import json
import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from argo.agent import TOOLS, run_agent, web_tool_schemas
from argo.contracts import Actions, Engagement, Limits, Scope
from argo.evidence import EvidenceStore, read_evidence
from argo.network import HTTPBroker, PinnedHTTP, carrier_grade_nat
from argo.providers import CodingProfile
from argo.scope import ScopeError, authorize
from argo.webagent import WebSession

PUBLIC = "93.184.216.34"
FIXTURE = CodingProfile(name="Fixture", protocol="openai", base_url="http://127.0.0.1:9/v1", model="fixture")


@contextmanager
def website():
    hits = {"flaky": 0}

    class Handler(BaseHTTPRequestHandler):
        def respond(self, body, status=200, mime="text/plain", headers=None, send_body=True):
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Api-Key", "synthetic-sensitive-header")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if send_body:
                self.wfile.write(body)

        def route(self, send_body):
            path = urlsplit(self.path).path
            if path == "/":
                body = (
                    b'<html><a href="/next">next</a><a href="/logout">out</a>'
                    b'<a href="/payments/1">pay</a><a href="https://elsewhere.example/x">ext</a>'
                    b'<a href="mailto:ops@example.invalid">mail</a><a href="/">home</a></html>'
                )
                self.respond(body, mime="text/html", send_body=send_body)
            elif path == "/next":
                self.respond(b'<html><a href="/deep">deep</a><a href="/">home</a></html>', mime="text/html", send_body=send_body)
            elif path == "/deep":
                self.respond(b"deep leaf", send_body=send_body)
            elif path in {"/logout", "/payments/1"}:
                self.respond(b"excluded route", send_body=send_body)
            elif path == "/redirect":
                self.respond(b"", 302, headers={"Location": "/next"}, send_body=send_body)
            elif path == "/redirect-away":
                self.respond(b"", 302, headers={"Location": "https://elsewhere.example/"}, send_body=send_body)
            elif path == "/loop":
                self.respond(b"", 302, headers={"Location": "/loop"}, send_body=send_body)
            elif path == "/flaky":
                hits["flaky"] += 1
                if hits["flaky"] == 1:
                    self.respond(b"unavailable", 503, send_body=send_body)
                else:
                    self.respond(b"recovered", send_body=send_body)
            elif path == "/big":
                self.respond(b"x" * 20000, send_body=send_body)
            else:
                self.respond(b"missing", 404, send_body=send_body)

        def do_GET(self):
            self.route(True)

        def do_HEAD(self):
            self.route(False)

        def do_OPTIONS(self):
            self.route(True)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", hits
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def engage(endpoint, methods=("GET", "HEAD", "OPTIONS"), budget=50, web=True, authorized=True):
    config = Engagement(
        id="web-agent",
        purpose="Owned local fixture",
        scope=Scope(web_origins=[endpoint], http_methods=list(methods)),
        actions=Actions(local_audit=False, web_observe=web),
        limits=Limits(max_requests_per_second_per_target=10, max_total_target_requests=budget),
    )
    return authorize(config, "test", "fixture") if authorized else config


def test_broker_denies_out_of_scope_excluded_and_unlisted_methods():
    with website() as (endpoint, _):
        broker = HTTPBroker(engage(endpoint))
        with pytest.raises(ScopeError, match="outside the authorized scope"):
            broker.request("http://127.0.0.1:9/")
        with pytest.raises(ScopeError, match="excluded"):
            broker.request(endpoint + "/logout")
        with pytest.raises(ScopeError, match="excluded"):
            broker.request(endpoint + "/payments/1")
        with pytest.raises(ScopeError, match="method is not permitted"):
            broker.request(endpoint + "/", method="POST")
        assert broker.requests == 0
        only_get = HTTPBroker(engage(endpoint, methods=("GET",)))
        with pytest.raises(ScopeError, match="method is not permitted"):
            only_get.request(endpoint + "/", method="HEAD")
        with pytest.raises(ScopeError, match="method is not permitted"):
            only_get.request(endpoint + "/", method="OPTIONS")
        blind = HTTPBroker(engage(endpoint, web=False))
        with pytest.raises(ScopeError, match="Web actions are not enabled"):
            blind.request(endpoint + "/")


def test_broker_allows_declared_read_only_methods():
    with website() as (endpoint, _):
        broker = HTTPBroker(engage(endpoint))
        head = broker.request(endpoint + "/", method="HEAD")
        assert head["method"] == "HEAD" and head["status"] == 200 and head["body"] == b""
        options = broker.request(endpoint + "/", method="OPTIONS")
        assert options["method"] == "OPTIONS" and options["status"] == 200
        assert broker.requests == 2


@pytest.mark.parametrize("port", [22, 2375, 2376, 11434])
def test_broker_never_reaches_host_management_ports(port):
    endpoint = f"http://127.0.0.1:{port}"
    broker = HTTPBroker(engage(endpoint))
    with pytest.raises(ScopeError, match="management service"):
        broker.request(endpoint + "/")
    assert broker.requests == 0


def test_broker_refuses_metadata_and_unscoped_private_targets(monkeypatch):
    metadata = HTTPBroker(engage("http://169.254.169.254"))
    with pytest.raises(ScopeError, match="Forbidden network address"):
        metadata.request("http://169.254.169.254/latest/meta-data/")
    answers = {
        "internal.example": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", 80))],
        "mixed.example": [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 80)),
        ],
    }
    monkeypatch.setattr("argo.network.socket.getaddrinfo", lambda host, *a, **k: answers[host])
    internal = HTTPBroker(engage("http://internal.example"))
    with pytest.raises(ScopeError, match="Private targets"):
        internal.request("http://internal.example/")
    mixed = HTTPBroker(engage("http://mixed.example"))
    with pytest.raises(ScopeError, match="Private targets"):
        mixed.request("http://mixed.example/")
    assert metadata.requests == internal.requests == mixed.requests == 0


def test_broker_refuses_carrier_grade_nat_resolved_from_a_name(monkeypatch):
    answers = {
        "cgnat.example": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.95.160.100", 80))],
        "mixed-cgnat.example": [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.9", 80)),
        ],
    }
    monkeypatch.setattr("argo.network.socket.getaddrinfo", lambda host, *a, **k: answers[host])
    for name in answers:
        broker = HTTPBroker(engage("http://" + name))
        with pytest.raises(ScopeError, match="Carrier-grade NAT"):
            broker.request("http://" + name + "/")
        assert broker.requests == 0


def test_carrier_grade_nat_covers_only_the_shared_address_block():
    assert carrier_grade_nat(ipaddress.ip_address("100.64.0.1"))
    assert carrier_grade_nat(ipaddress.ip_address("100.127.255.254"))
    assert not carrier_grade_nat(ipaddress.ip_address("100.63.255.255"))
    assert not carrier_grade_nat(ipaddress.ip_address("100.128.0.1"))
    assert not carrier_grade_nat(ipaddress.ip_address(PUBLIC))
    assert not carrier_grade_nat(ipaddress.ip_address("fd7a:115c:a1e0::1"))


def test_dns_rebinding_is_refused_after_a_pinned_request(monkeypatch):
    resolutions = iter([
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 80))],
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", 80))],
    ])
    monkeypatch.setattr("argo.network.socket.getaddrinfo", lambda *a, **k: next(resolutions))

    class Response:
        status = 200

        def getheaders(self):
            return [("Content-Type", "text/plain")]

        def read(self, limit):
            return b"ok"

    calls = []

    class Connection:
        def __init__(self, host, port, address, timeout):
            calls.append(address)
            self.sock = None

        def request(self, method, path, body=None, headers=None):
            self.method = method

        def getresponse(self):
            return Response()

        def close(self):
            pass

    monkeypatch.setattr("argo.network.PinnedHTTP", Connection)
    broker = HTTPBroker(engage("http://rebind.example"))
    first = broker.request("http://rebind.example/")
    assert first["status"] == 200 and first["peer_ip"] == PUBLIC
    assert calls == [PUBLIC]
    with pytest.raises(ScopeError, match="Private targets"):
        broker.request("http://rebind.example/")
    assert calls == [PUBLIC]
    assert broker.requests == 1


def test_redirects_stay_in_scope_and_consume_the_request_budget():
    with website() as (endpoint, _):
        broker = HTTPBroker(engage(endpoint))
        followed = broker.request(endpoint + "/redirect")
        assert followed["status"] == 200 and followed["url"] == endpoint + "/next"
        assert broker.requests == 2
        with pytest.raises(ScopeError, match="outside the authorized scope"):
            broker.request(endpoint + "/redirect-away")
        assert broker.requests == 3
        with pytest.raises(ScopeError, match="Redirect budget exhausted"):
            broker.request(endpoint + "/loop", redirects=3)
        assert broker.requests == 7
        with pytest.raises(ScopeError, match="Redirect budget exhausted"):
            broker.request(endpoint + "/redirect", redirects=0)
        assert broker.requests == 8


def test_transient_failures_retry_within_the_budget():
    with website() as (endpoint, hits):
        broker = HTTPBroker(engage(endpoint))
        retried = broker.request(endpoint + "/flaky", retries=1)
        assert retried["status"] == 200 and retried["body"] == b"recovered"
        assert broker.requests == 2
        hits["flaky"] = 0
        direct = HTTPBroker(engage(endpoint))
        assert direct.request(endpoint + "/flaky", retries=0)["status"] == 503
        assert direct.requests == 1
        tight = HTTPBroker(engage(endpoint, budget=2))
        hits["flaky"] = 0
        assert tight.request(endpoint + "/flaky", retries=1)["status"] == 200
        assert tight.requests == 2
        with pytest.raises(ScopeError, match="budget exhausted"):
            tight.request(endpoint + "/")


def test_transport_failure_retry_is_bounded(monkeypatch):
    attempts = []

    class Connection:
        def __init__(self, *args):
            attempts.append(args)
            self.sock = None

        def request(self, *args, **kwargs):
            raise ConnectionRefusedError()

        def close(self):
            pass

    monkeypatch.setattr("argo.network.PinnedHTTP", Connection)
    broker = HTTPBroker(engage("http://unreachable.example"))
    monkeypatch.setattr(
        "argo.network.socket.getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 80))],
    )
    with pytest.raises(ScopeError, match="HTTP transport failed: ConnectionRefusedError"):
        broker.request("http://unreachable.example/", retries=1)
    assert len(attempts) == 2 and broker.requests == 2


def test_session_evidence_filters_headers_and_truncates_body(tmp_path):
    with website() as (endpoint, _):
        config = engage(endpoint)
        store = EvidenceStore(tmp_path / "state", config.id, "a" * 64, 10)
        try:
            session = WebSession(config, store)
            big = session.request(endpoint + "/big")
            assert big["status"] == 200 and big["body_truncated"] is True
            assert len(big["body"]) == 8192 and big["body_bytes"] == 20000
            assert "x-api-key" not in big["headers"]
            stored = read_evidence(store.path, big["evidence_id"])["data"]
            assert stored["requests_used"] == 1 and "body" not in stored
            for path in store.path.rglob("*"):
                if path.is_file() and path.suffix != ".sqlite":
                    assert b"synthetic-sensitive-header" not in path.read_bytes()
            small = session.request(endpoint + "/")
            assert small["body_truncated"] is False and small["status"] == 200
            head = session.request(endpoint + "/", method="HEAD")
            assert head["method"] == "HEAD" and head["body"] == "" and head["body_truncated"] is False
            assert head["evidence_id"] != small["evidence_id"]
            with pytest.raises(ScopeError, match="credential-free"):
                session.request(endpoint.replace("http://", "http://user:secret@") + "/")
            with pytest.raises(ScopeError, match="outside the authorized scope"):
                session.request("http://127.0.0.1:9/")
            with pytest.raises(ScopeError, match="excluded"):
                session.request(endpoint + "/logout")
        finally:
            store.close()


def test_crawl_follows_same_origin_links_within_limits(tmp_path):
    with website() as (endpoint, _):
        config = engage(endpoint)
        store = EvidenceStore(tmp_path / "state", config.id, "a" * 64, 10)
        try:
            session = WebSession(config, store)
            shallow = session.crawl(endpoint + "/", depth=1, max_pages=4)
            urls = [page["url"] for page in shallow["pages"] if "status" in page]
            assert urls == [endpoint + "/", endpoint + "/next"]
            assert shallow["fetched"] == 2 and shallow["truncated"] is False
            assert endpoint + "/logout" not in urls and endpoint + "/payments/1" not in urls
            assert any(value == "https://elsewhere.example/x" for value in shallow["not_followed"])
            assert any(value == "mailto:ops@example.invalid" for value in shallow["not_followed"])
            assert all(url.startswith(endpoint) for url in urls)
            deep = session.crawl(endpoint + "/", depth=2, max_pages=10)
            deep_urls = [page["url"] for page in deep["pages"] if "status" in page]
            assert deep_urls == [endpoint + "/", endpoint + "/next", endpoint + "/deep"]
            capped = session.crawl(endpoint + "/", depth=2, max_pages=2)
            assert capped["fetched"] == 2 and capped["truncated"] is True
            assert endpoint + "/deep" in capped["not_followed"]
            assert session.requests_used == 2 + 3 + 2
            for page in deep["pages"]:
                assert read_evidence(store.path, page["evidence_id"])["kind"] == "web_observation"
            with pytest.raises(ScopeError, match="excluded"):
                session.crawl(endpoint + "/logout")
            with pytest.raises(ValueError, match="depth"):
                session.crawl(endpoint + "/", depth=5)
            with pytest.raises(ValueError, match="max_pages"):
                session.crawl(endpoint + "/", max_pages=50)
            with pytest.raises(ScopeError, match="outside the authorized scope"):
                session.crawl("http://127.0.0.1:9/")
        finally:
            store.close()


def test_crawl_stops_at_the_engagement_request_budget(tmp_path):
    with website() as (endpoint, _):
        config = engage(endpoint, budget=2)
        store = EvidenceStore(tmp_path / "state", config.id, "a" * 64, 10)
        try:
            session = WebSession(config, store)
            result = session.crawl(endpoint + "/", depth=2, max_pages=10)
            assert result["requests_used"] == 2
            assert any("budget exhausted" in page.get("error", "") for page in result["pages"])
            assert result["truncated"] is True
        finally:
            store.close()


def test_agent_offers_web_tools_only_with_an_authorized_engagement(tmp_path):
    with website() as (endpoint, _):
        config = engage(endpoint)
        schemas = web_tool_schemas(config)
        assert "web.request" not in TOOLS and "web.crawl" not in TOOLS
        assert schemas["web.request"]["properties"]["method"]["enum"] == ["GET", "HEAD", "OPTIONS"]
        assert schemas["web.crawl"]["properties"]["depth"]["maximum"] == 2
        assert web_tool_schemas(engage(endpoint, methods=("GET",)))["web.request"]["properties"]["method"]["enum"] == ["GET"]
        draft = engage(endpoint, authorized=False)
        with pytest.raises(ValueError, match="draft, changed, or lacks recorded authorization"):
            run_agent("Check the owned fixture", tmp_path, engagement=draft, use_mcp=False, max_steps=1)
        with pytest.raises(ValueError, match="Engagement loaded"):
            run_agent("Check the owned fixture", tmp_path, engagement={"id": "web-agent"}, use_mcp=False, max_steps=1)
        no_methods = engage(endpoint, methods=())
        with pytest.raises(ValueError, match="no permitted HTTP method"):
            run_agent("Check the owned fixture", tmp_path, engagement=no_methods, use_mcp=False, max_steps=1)


class FakeWorkspace:
    def __init__(self, *args, **kwargs):
        self.active = True
        self.image = "sha256:" + "0" * 64
        self.name = "fake-worker"
        self.worker = None
        self.database = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def inspect(self):
        return {"Id": "fake", "Mounts": [], "HostConfig": {"NetworkMode": "none"}, "Config": {"User": "65532:65532"}}

    def call(self, action, **arguments):
        if action in {"export", "manifests"}:
            return {"files": {}}
        raise AssertionError("Unexpected worker call: " + action)


def test_agent_loop_executes_scoped_web_tools_and_reports_refusals(tmp_path, monkeypatch):
    with website() as (endpoint, _):
        config = engage(endpoint)
        seen = []
        actions = iter([
            {"tool": "web.request", "arguments": {"url": endpoint + "/big"}},
            {"tool": "finish", "arguments": {"summary": "Observed the owned fixture"}},
        ])

        def planner(model, messages, schema, check, **kwargs):
            if any("Summarize an ongoing" in message["content"] for message in messages):
                return {"summary": "The owned fixture is being inspected for one scoped request."}
            seen.append(messages)
            action = next(actions)
            return {"action": action["tool"], "parameters": action["arguments"]}

        monkeypatch.setattr("argo.agent.Workspace", FakeWorkspace)
        monkeypatch.setattr("argo.agent.structured", planner)
        result = run_agent(
            "Inspect the owned fixture", tmp_path, engagement=config, use_mcp=False, max_steps=2,
            coordinator=FIXTURE,
        )
        assert result["status"] == "complete", result
        root = Path(result["report"]).parent
        report = json.loads((root / "report.json").read_text())
        assert [event["tool"] for event in report["tools"]] == ["web.request"]
        assert report["web"]["requests_used"] == 1 and report["web"]["engagement"] == "web-agent"
        evidence = read_evidence(root, report["tools"][0]["evidence_id"])["data"]["result"]
        assert evidence["status"] == 200 and evidence["body_truncated"] is True
        assert len(evidence["body"]) == 8192
        refused = iter([
            {"tool": "web.request", "arguments": {"url": endpoint + "/logout"}},
            {"tool": "finish", "arguments": {"summary": "Excluded route refused"}},
        ])
        def refusing(model, messages, schema, check, **kwargs):
            if any("Summarize an ongoing" in message["content"] for message in messages):
                return {"summary": "The excluded route was refused by the broker."}
            item = next(refused)
            return {"action": item["tool"], "parameters": item["arguments"]}

        monkeypatch.setattr("argo.agent.structured", refusing)
        denied = run_agent(
            "Inspect the owned fixture", tmp_path, engagement=config, use_mcp=False, max_steps=2,
            coordinator=FIXTURE,
        )
        assert denied["status"] == "complete", denied
        root = Path(denied["report"]).parent
        report = json.loads((root / "report.json").read_text())
        assert report["tools"] == []
        assert len(report["action_errors"]) == 1
        error = read_evidence(root, report["action_errors"][0])["data"]
        assert "excluded" in error["error"]


def test_pinned_connection_rejects_a_different_peer(monkeypatch):
    class Sock:
        closed = False

        def getpeername(self):
            return ("10.0.0.9", 80)

        def close(self):
            self.closed = True

    sock = Sock()
    monkeypatch.setattr("argo.network.socket.create_connection", lambda *a, **k: sock)
    connection = PinnedHTTP("rebind.example", 80, PUBLIC, 5)
    with pytest.raises(ScopeError, match="differs from approved address"):
        connection.connect()
    assert sock.closed
