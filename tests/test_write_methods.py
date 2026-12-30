import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from argo.agent import web_tool_schemas
from argo.contracts import Actions, Engagement, Limits, Scope
from argo.network import MAX_REQUEST_BODY, HTTPBroker
from argo.scope import ScopeError, authorize, normalize
from argo.webrepro import _validate_probe


@contextmanager
def writes():
    seen = {"methods": [], "bodies": [], "echo": 0, "flaky": 0}

    class Handler(BaseHTTPRequestHandler):
        def reply(self, body, status=200, headers=None):
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def handle_any(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            seen["methods"].append(self.command)
            seen["bodies"].append(body)
            path = urlsplit(self.path).path
            if path == "/echo":
                seen["echo"] += 1
                self.reply(("ok " + self.command).encode())
            elif path == "/redirect":
                self.reply(b"", 302, {"Location": "/echo"})
            elif path == "/flaky":
                seen["flaky"] += 1
                self.reply(b"unavailable", 503)
            else:
                self.reply(b"missing", 404)

        do_GET = handle_any
        do_POST = handle_any
        do_PUT = handle_any
        do_PATCH = handle_any

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def engage(endpoint, methods=("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH")):
    config = Engagement(
        id="write-methods",
        purpose="Owned local fixture",
        scope=Scope(web_origins=[endpoint], http_methods=list(methods)),
        actions=Actions(local_audit=False, web_observe=True),
        limits=Limits(max_requests_per_second_per_target=10, max_total_target_requests=50),
    )
    return authorize(config, "test", "fixture")


def test_scope_accepts_non_destructive_writes_and_refuses_delete():
    endpoint = "http://127.0.0.1:9"
    config = Engagement(
        id="scope", purpose="Write method scope", scope=Scope(web_origins=[endpoint], http_methods=["GET", "POST", "PUT", "PATCH"]),
        actions=Actions(local_audit=False, web_observe=True),
    )
    assert normalize(config).scope.http_methods == ["GET", "POST", "PUT", "PATCH"]
    for destructive in (["DELETE"], ["TRACE"], ["CONNECT"]):
        broken = Engagement(
            id="scope", purpose="Write method scope", scope=Scope(web_origins=[endpoint], http_methods=destructive),
            actions=Actions(local_audit=False, web_observe=True),
        )
        with pytest.raises(ScopeError, match="non-destructive"):
            normalize(broken)


def test_broker_sends_a_declared_write_with_its_bounded_body():
    with writes() as (endpoint, seen):
        broker = HTTPBroker(engage(endpoint))
        result = broker.request(endpoint + "/echo", method="POST", body='{"id": 1}', content_type="application/json")
        assert result["method"] == "POST" and result["status"] == 200
        assert result["followed_redirects"] == 0 and len(result["request_body_sha256"]) == 64
        assert seen["bodies"][-1] == b'{"id": 1}'
        patch = broker.request(endpoint + "/echo", method="PATCH", body="a=1", content_type="application/x-www-form-urlencoded")
        assert patch["status"] == 200 and seen["bodies"][-1] == b"a=1"
        empty = broker.request(endpoint + "/echo", method="PUT")
        assert empty["status"] == 200 and seen["bodies"][-1] == b""
        assert broker.requests == 3


def test_broker_never_follows_a_write_redirect():
    with writes() as (endpoint, seen):
        broker = HTTPBroker(engage(endpoint))
        result = broker.request(endpoint + "/redirect", method="POST", body="{}")
        assert result["status"] == 302
        assert seen["echo"] == 0 and seen["methods"] == ["POST"]
        assert broker.requests == 1


def test_broker_never_retries_a_write():
    with writes() as (endpoint, seen):
        broker = HTTPBroker(engage(endpoint))
        failed = broker.request(endpoint + "/flaky", method="PUT", body="{}")
        assert failed["status"] == 503 and seen["flaky"] == 1
        broker.request(endpoint + "/flaky")
        assert seen["flaky"] == 3


def test_broker_refuses_a_write_outside_the_declared_methods():
    with writes() as (endpoint, seen):
        broker = HTTPBroker(engage(endpoint, methods=("GET",)))
        for method in ("POST", "PUT", "PATCH"):
            with pytest.raises(ScopeError, match="method is not permitted"):
                broker.request(endpoint + "/echo", method=method, body="{}")
        assert broker.requests == 0 and seen["methods"] == []


def test_broker_bounds_and_validates_write_bodies():
    with writes() as (endpoint, seen):
        broker = HTTPBroker(engage(endpoint))
        with pytest.raises(ScopeError, match="exceeds the write limit"):
            broker.request(endpoint + "/echo", method="POST", body="x" * (MAX_REQUEST_BODY + 1))
        with pytest.raises(ScopeError, match="requires a non-destructive write method"):
            broker.request(endpoint + "/echo", method="GET", body="{}")
        with pytest.raises(ScopeError, match="Unsupported request content type"):
            broker.request(endpoint + "/echo", method="POST", body="{}", content_type="text/html")
        assert broker.requests == 0 and seen["methods"] == []


def test_write_methods_reach_the_web_request_schema_only_when_declared():
    with writes() as (endpoint, _):
        read_only = web_tool_schemas(engage(endpoint, methods=("GET", "HEAD")))
        assert read_only["web.request"]["properties"]["method"]["enum"] == ["GET", "HEAD"]
        assert "body" not in read_only["web.request"]["properties"]
        writable = web_tool_schemas(engage(endpoint))
        schema = writable["web.request"]["properties"]
        assert schema["method"]["enum"] == ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"]
        assert schema["body"]["maxLength"] == MAX_REQUEST_BODY
        assert "application/json" in schema["content_type"]["enum"]


def test_probe_validation_accepts_a_bounded_write_body():
    with writes() as (endpoint, _):
        engagement = engage(endpoint)
        probe = {"role": "anonymous", "method": "POST", "url": endpoint + "/echo", "expect": "allowed", "body": '{"id": 1}'}
        normalized = _validate_probe(engagement, "regression", probe)
        assert normalized["body"] == '{"id": 1}' and normalized["content_type"] == "application/json"
        with pytest.raises(ValueError, match="exceeds the write limit"):
            _validate_probe(engagement, "regression", {**probe, "body": "x" * (MAX_REQUEST_BODY + 1)})
        with pytest.raises(ValueError, match="only with POST, PUT or PATCH"):
            _validate_probe(engagement, "regression", {**probe, "method": "GET"})
        with pytest.raises(ValueError, match="content type is not permitted"):
            _validate_probe(engagement, "regression", {**probe, "content_type": "text/html"})
