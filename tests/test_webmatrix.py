import json
import os
import subprocess
import sys
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest
from pydantic import ValidationError

from argo.agent import web_tool_schemas
from argo.agent_findings import tool_findings
from argo.contracts import (
    Actions,
    CredentialRef,
    Engagement,
    Limits,
    MatrixCheck,
    Scope,
)
from argo.evidence import EvidenceStore
from argo.network import HTTPBroker
from argo.scope import ScopeError, authorize, normalize
from argo.webagent import WebSession
from argo.webmatrix import run_matrix

TOKENS = {"tok-alice": "alice", "tok-bob": "bob", "tok-admin": "admin"}
EXTRA = {"internal_note": "synthetic", "ssn_like": "000-00-0000", "service_account_token": "synthetic-service"}
FORBIDDEN = ["internal_note", "ssn_like", "service_account_token"]


@contextmanager
def lab(mode, tokens=TOKENS, redirect_to=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, payload, mime="application/json"):
            body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def role(self):
            header = self.headers.get("Authorization", "")
            return tokens.get(header.removeprefix("Bearer ").strip())

        def handle_any(self):
            path = urlsplit(self.path).path
            variant = mode["value"] if isinstance(mode, dict) else mode
            if path.startswith("/api/files/"):
                if redirect_to and path == "/api/files/redirect":
                    self.send_response(302)
                    self.send_header("Location", redirect_to + "/landing")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if variant == "secure" and not self.role():
                    return self.reply(401, {"error": "authentication required"})
                return self.reply(200, b"private file content", "text/plain")
            if path.startswith("/api/accounts/"):
                try:
                    uid = int(path.rsplit("/", 1)[1])
                except ValueError:
                    return self.reply(400, {"error": "bad id"})
                users = {1: "alice", 2: "bob", 99: "admin"}
                if uid not in users:
                    return self.reply(404, {"error": "not found"})
                me = self.role()
                if not me:
                    return self.reply(401, {"error": "authentication required"})
                record = {"id": uid, "username": users[uid], "role": "admin" if uid == 99 else "user"}
                if variant == "vulnerable":
                    return self.reply(200, {**record, **EXTRA})
                if me != users[uid] and me != "admin":
                    return self.reply(403, {"error": "forbidden"})
                return self.reply(200, record)
            if path == "/echo-auth":
                return self.reply(200, {"received": self.headers.get("Authorization", "")})
            if path == "/always":
                return self.reply(200, {"ok": True})
            return self.reply(404, {"error": "not found"})

        do_GET = handle_any
        do_HEAD = handle_any
        do_OPTIONS = handle_any

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def matrix_rows(endpoint):
    return [
        MatrixCheck(id="alice-own", origin=endpoint, role="alice", path="/api/accounts/1", expect="allowed", forbidden_fields=FORBIDDEN),
        MatrixCheck(id="alice-bob", origin=endpoint, role="alice", path="/api/accounts/2", expect="denied"),
        MatrixCheck(id="bob-own", origin=endpoint, role="bob", path="/api/accounts/2", expect="allowed", forbidden_fields=FORBIDDEN),
        MatrixCheck(id="bob-alice", origin=endpoint, role="bob", path="/api/accounts/1", expect="denied"),
        MatrixCheck(id="admin-alice", origin=endpoint, role="admin", path="/api/accounts/1", expect="allowed", forbidden_fields=FORBIDDEN),
        MatrixCheck(id="anon-account", origin=endpoint, role="anonymous", path="/api/accounts/1", expect="denied"),
        MatrixCheck(id="alice-file", origin=endpoint, role="alice", path="/api/files/private-alice.txt", expect="allowed"),
        MatrixCheck(id="anon-file", origin=endpoint, role="anonymous", path="/api/files/private-alice.txt", expect="denied"),
    ]


def matrix_engagement(endpoint, rows=None, max_requests=200):
    return authorize(
        Engagement(
            id="matrix-fixture",
            purpose="Local authorized authorization-matrix fixture",
            scope=Scope(web_origins=[endpoint]),
            actions=Actions(local_audit=False, web_validate=True),
            limits=Limits(max_requests_per_second_per_target=10, max_total_target_requests=max_requests),
            credential_refs=[
                CredentialRef(name="alice", hush_ref="ARGO_TEST_ALICE", origin=endpoint, role="alice"),
                CredentialRef(name="bob", hush_ref="ARGO_TEST_BOB", origin=endpoint, role="bob"),
                CredentialRef(name="admin", hush_ref="ARGO_TEST_ADMIN", origin=endpoint, role="admin"),
            ],
            authorization_matrix=rows if rows is not None else matrix_rows(endpoint),
        ),
        "test",
        "fixture",
    )


@pytest.fixture
def hush_child(monkeypatch):
    secrets = {"ARGO_TEST_ALICE": "tok-alice", "ARGO_TEST_BOB": "tok-bob", "ARGO_TEST_ADMIN": "tok-admin"}
    calls = []

    def fake_hush(args, timeout, check, stdin=None):
        calls.append(args)
        assert args[0] == "hush"
        assert args[1:3] == ["run", "--name"]
        assert args[4:8] == ["--env", "ARGO_WEB_CREDENTIAL", "--redact", "--"]
        assert args[-3:] == ["-I", "-m", "argo.webauth_worker"]
        child = [sys.executable, "-I", "-m", "argo.webauth_worker"]
        process = subprocess.run(
            child, input=stdin, capture_output=True, timeout=timeout,
            env={**os.environ, "ARGO_WEB_CREDENTIAL": secrets[args[3]]},
        )
        return process.returncode, process.stdout, process.stderr

    monkeypatch.setattr("argo.webprobe.hush_binary", lambda: "hush")
    monkeypatch.setattr("argo.webprobe.command", fake_hush)
    return calls, secrets


def test_matrix_normalization_rejects_unbound_or_unsafe_rows():
    endpoint = "http://127.0.0.1:9"
    credential = CredentialRef(name="alice", hush_ref="ARGO_TEST_ALICE", origin=endpoint, role="alice")

    def build(**overrides):
        values = dict(
            id="fixture", purpose="Matrix validation fixture", scope=Scope(web_origins=[endpoint]),
            actions=Actions(local_audit=False, web_validate=True), credential_refs=[credential],
        )
        values.update(overrides)
        return Engagement(**values)

    with pytest.raises(ScopeError, match="require web validation"):
        normalize(build(actions=Actions(local_audit=False, web_validate=False)))
    with pytest.raises(ScopeError, match="Credential origin"):
        normalize(build(credential_refs=[CredentialRef(name="alice", hush_ref="ARGO_TEST_ALICE", origin="http://127.0.0.1:10", role="alice")]))
    with pytest.raises(ScopeError, match="only one credential"):
        normalize(build(credential_refs=[credential, CredentialRef(name="alice2", hush_ref="ARGO_TEST_ALICE2", origin=endpoint, role="alice")]))
    with pytest.raises(ScopeError, match="anonymous role"):
        normalize(build(credential_refs=[CredentialRef(name="anon", hush_ref="ARGO_TEST_ANON", origin=endpoint, role="anonymous")]))
    with pytest.raises(ValidationError):
        CredentialRef(name="alice", hush_ref="has space", origin=endpoint, role="alice")
    with pytest.raises(ScopeError, match="no credential bound"):
        normalize(build(authorization_matrix=[MatrixCheck(id="bob-x", origin=endpoint, role="bob", path="/api/x", expect="denied")]))
    with pytest.raises(ScopeError, match="not permitted"):
        normalize(build(scope=Scope(web_origins=[endpoint], http_methods=["GET"]),
                        authorization_matrix=[MatrixCheck(id="row", origin=endpoint, role="alice", path="/api/x", expect="allowed", method="HEAD")]))
    with pytest.raises(ScopeError, match="excluded"):
        normalize(build(authorization_matrix=[MatrixCheck(id="row", origin=endpoint, role="alice", path="/logout", expect="denied")]))
    with pytest.raises(ScopeError, match="Forbidden fields"):
        normalize(build(authorization_matrix=[MatrixCheck(id="row", origin=endpoint, role="alice", path="/api/x", expect="denied", forbidden_fields=["secret"])]))
    with pytest.raises(ScopeError, match="unique"):
        normalize(build(authorization_matrix=[
            MatrixCheck(id="row", origin=endpoint, role="alice", path="/api/x", expect="allowed"),
            MatrixCheck(id="row", origin=endpoint, role="alice", path="/api/y", expect="allowed"),
        ]))
    with pytest.raises(ScopeError, match="Invalid or duplicate forbidden"):
        normalize(build(authorization_matrix=[MatrixCheck(id="row", origin=endpoint, role="alice", path="/api/x", expect="allowed", forbidden_fields=["Bad-Field"])]))
    normalized = normalize(build(authorization_matrix=[MatrixCheck(id="row", origin=endpoint, role="alice", path="/api/x", expect="allowed", forbidden_fields=["internal_note"])]))
    assert normalized.authorization_matrix[0].path == "/api/x"


def test_live_matrix_detects_seeded_defects_only_when_vulnerable(tmp_path, hush_child):
    calls, secrets = hush_child
    with lab("vulnerable") as endpoint:
        engagement = matrix_engagement(endpoint)
        store = EvidenceStore(tmp_path / "vulnerable", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        result = run_matrix(session)
        store.close()
    assert result["status"] == "completed"
    assert len(result["checks"]) == 8
    assert all(row["verdict"] in {"pass", "violation"} for row in result["checks"])
    rules = sorted((row["id"], row["verdict"]) for row in result["checks"] if row["verdict"] == "violation")
    assert rules == [
        ("admin-alice", "violation"), ("alice-bob", "violation"), ("alice-own", "violation"),
        ("anon-file", "violation"), ("bob-alice", "violation"), ("bob-own", "violation"),
    ]
    assert {finding["rule"] for finding in result["findings"]} == {"argo.web.matrix-access", "argo.web.matrix-fields"}
    assert len(result["findings"]) == 6
    fields_row = next(row for row in result["checks"] if row["id"] == "alice-own")
    assert fields_row["fields"] == FORBIDDEN
    for path in (tmp_path / "vulnerable").rglob("*"):
        if path.is_file():
            content = path.read_bytes()
            for token in secrets.values():
                assert token.encode() not in content
    assert len(calls) == 6  # 8 rows minus the two anonymous rows
    assert "tok-" not in json.dumps(result)

    with lab("secure") as endpoint:
        engagement = matrix_engagement(endpoint)
        store = EvidenceStore(tmp_path / "secure", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        result = run_matrix(session)
        store.close()
    assert result["status"] == "completed"
    assert result["findings"] == []
    assert all(row["verdict"] == "pass" for row in result["checks"])


def test_matrix_denied_without_allowed_control_is_not_a_finding(tmp_path, hush_child):
    with lab("vulnerable") as endpoint:
        rows = [MatrixCheck(id="alice-bob", origin=endpoint, role="alice", path="/api/accounts/2", expect="denied")]
        engagement = matrix_engagement(endpoint, rows)
        store = EvidenceStore(tmp_path / "control", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        result = run_matrix(session)
        store.close()
    assert result["status"] == "partial"
    assert result["findings"] == []
    assert result["checks"][0]["verdict"] == "unverified"
    assert any("no passing allowed control" in gap for gap in result["gaps"])


def test_matrix_unexpected_status_is_a_gap_not_a_pass(tmp_path, hush_child):
    with lab("secure") as endpoint:
        rows = [MatrixCheck(id="bob-alice", origin=endpoint, role="bob", path="/api/accounts/1", expect="allowed")]
        engagement = matrix_engagement(endpoint, rows)
        store = EvidenceStore(tmp_path / "unexpected", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        result = run_matrix(session)
        store.close()
    assert result["status"] == "partial"
    assert result["checks"][0]["verdict"] == "unexpected"
    assert any("expected allowed but observed HTTP 403" in gap for gap in result["gaps"])


def test_matrix_respects_the_aggregate_request_budget(tmp_path, hush_child):
    with lab("secure") as endpoint:
        engagement = matrix_engagement(endpoint, max_requests=3)
        store = EvidenceStore(tmp_path / "budget", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        result = run_matrix(session)
        store.close()
    assert session.broker.requests <= 3
    assert result["status"] == "partial"
    assert any("budget exhausted" in gap for gap in result["gaps"])
    assert len([row for row in result["checks"] if row["verdict"] == "error"]) >= 1


def test_worker_binds_credential_to_origin_and_redacts_output():
    with lab("secure") as endpoint, lab("secure") as other:
        engagement = authorize(
            Engagement(
                id="matrix-worker", purpose="Credential worker binding fixture",
                scope=Scope(web_origins=[endpoint, other]), actions=Actions(local_audit=False, web_validate=True),
                limits=Limits(max_requests_per_second_per_target=10),
                credential_refs=[CredentialRef(name="alice", hush_ref="ARGO_TEST_ALICE", origin=endpoint, role="alice")],
            ),
            "test", "fixture",
        ).model_dump(mode="json")
        payload = {"engagement": engagement, "credential": "alice", "url": endpoint + "/echo-auth", "method": "GET"}
        process = subprocess.run(
            [sys.executable, "-I", "-m", "argo.webauth_worker"], input=json.dumps(payload), text=True,
            capture_output=True, timeout=15, env={**os.environ, "ARGO_WEB_CREDENTIAL": "tok-alice"},
        )
        assert process.returncode == 0
        reply = json.loads(process.stdout)
        assert "tok-alice" not in process.stdout + process.stderr
        assert "[redacted]" in reply["result"]["body"]
        assert reply["result"]["status"] == 200
        payload["url"] = other + "/echo-auth"
        process = subprocess.run(
            [sys.executable, "-I", "-m", "argo.webauth_worker"], input=json.dumps(payload), text=True,
            capture_output=True, timeout=15, env={**os.environ, "ARGO_WEB_CREDENTIAL": "tok-alice"},
        )
        assert json.loads(process.stdout)["error"] == "Credential is bound to a different origin"
        process = subprocess.run(
            [sys.executable, "-I", "-m", "argo.webauth_worker"], input=json.dumps(payload), text=True,
            capture_output=True, timeout=15, env={**os.environ},
        )
        assert "empty or unavailable" in json.loads(process.stdout)["error"]


def test_cross_origin_redirect_does_not_leak_credential(tmp_path, hush_child):
    seen = []

    @contextmanager
    def landing():
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                seen.append(self.headers.get("Authorization"))
                body = b"landed"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    with landing() as target, lab("secure", redirect_to=target) as endpoint:
        rows = [MatrixCheck(id="alice-redirect", origin=endpoint, role="alice", path="/api/files/redirect", expect="allowed")]
        engagement = authorize(
            Engagement(
                id="matrix-redirect", purpose="Redirect credential binding fixture",
                scope=Scope(web_origins=[endpoint, target]), actions=Actions(local_audit=False, web_validate=True),
                limits=Limits(max_requests_per_second_per_target=10),
                credential_refs=[CredentialRef(name="alice", hush_ref="ARGO_TEST_ALICE", origin=endpoint, role="alice")],
                authorization_matrix=rows,
            ),
            "test", "fixture",
        )
        store = EvidenceStore(tmp_path / "redirect", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        result = run_matrix(session)
        store.close()
    assert result["checks"][0]["verdict"] == "pass"
    assert seen == [None]


def test_broker_rejects_arbitrary_injected_headers():
    with lab("secure") as endpoint:
        config = matrix_engagement(endpoint)
        broker = HTTPBroker(config)
        with pytest.raises(ScopeError, match="Invalid injected headers"):
            broker.request(endpoint + "/always", extra_headers={"X-Evil": "value"})
        with pytest.raises(ScopeError, match="Invalid injected headers"):
            broker.request(endpoint + "/always", extra_headers={"Authorization": "Bearer bad\r\nInjected: yes"})
        response = broker.request(endpoint + "/echo-auth", extra_headers={"Authorization": "Bearer tok-alice"}, header_origin=endpoint)
        assert json.loads(response["body"])["received"] == "Bearer tok-alice"
        unbound = broker.request(endpoint + "/echo-auth", extra_headers={"Authorization": "Bearer tok-alice"}, header_origin="http://127.0.0.1:10")
        assert json.loads(unbound["body"])["received"] == ""


def test_matrix_tool_schema_and_finding_mapping():
    with lab("secure") as endpoint:
        engagement = matrix_engagement(endpoint)
    schemas = web_tool_schemas(engagement)
    assert "web.matrix" in schemas and "web.nuclei" in schemas
    no_matrix = engagement.model_copy(update={"authorization_matrix": []})
    assert "web.matrix" not in web_tool_schemas(no_matrix)
    record = {
        "action": {"tool": "web.matrix"},
        "result": {
            "status": "completed",
            "findings": [{
                "title": "Authorization matrix: alice can access GET /api/accounts/2 where the matrix requires denial",
                "path": "/api/accounts/2", "severity": "high", "cwe": "CWE-639",
                "rule": "argo.web.matrix-access", "explanation": "synthetic", "remediation": "fix",
            }],
        },
    }
    findings = tool_findings(record, "b" * 64)
    assert len(findings) == 1
    assert findings[0]["rule"] == "argo.web.matrix-access"
    assert findings[0]["status"] == "suspected"
    assert findings[0]["cwe"] == "CWE-639"
