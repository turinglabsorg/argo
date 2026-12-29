import json
import subprocess
import sys
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from argo.contracts import Actions, CredentialRef, Engagement, Limits, Scope
from argo.scope import ScopeError, authorize, normalize


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/api/preview/login":
            length = int(self.headers.get("Content-Length") or 0)
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                data = {}
            if data.get("password") == "preview-good":
                self._json(200, {"session": "preview-session", "enabled": True, "authorized": True})
            elif data.get("password") == "preview-cookie":
                body = json.dumps({"enabled": True, "authorized": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", "__Host-portal_preview=preview-cookie-session; Path=/; Secure; HttpOnly")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._json(401, {"error": "Accesso non riuscito"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            data = {}
        if self.path == "/api/auth/magic-link/verify":
            if data.get("token") == "magic-good":
                self._json(200, {"accessToken": "access-issued", "refreshToken": "refresh-issued"})
            else:
                self._json(401, {"error": "Invalid token"})
        elif self.path == "/api/auth/refresh":
            if data.get("refreshToken") in {"refresh-good", "refresh-issued"}:
                self._json(200, {"accessToken": "access-refreshed"})
            else:
                self._json(401, {"error": "Invalid token"})
        else:
            self._json(404, {})

    def do_GET(self):
        if self.path == "/api/me":
            if self.headers.get("Authorization") in {"Bearer access-issued", "Bearer access-refreshed"}:
                self._json(200, {"ok": True})
            else:
                self._json(401, {"error": "unauthorized"})
        else:
            self._json(404, {})


@contextmanager
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_port}"
    finally:
        srv.shutdown()
        srv.server_close()


def engagement(endpoint, **cred_kw):
    return authorize(
        Engagement(
            id="magic-link-fixture",
            purpose="Magic-link worker fixture",
            scope=Scope(web_origins=[endpoint], http_methods=["GET", "POST"], active_non_destructive=True),
            actions=Actions(local_audit=False, web_validate=True),
            limits=Limits(max_requests_per_second_per_target=10),
            credential_refs=[
                CredentialRef(
                    name="citizen", hush_ref="RAGUSAPASS_MAGIC", origin=endpoint, role="citizen", **cred_kw
                )
            ],
        ),
        "test",
        "fixture",
    ).model_dump(mode="json")


def run_worker(payload, secret, cache_dir=None):
    env = {**__import__("os").environ, "ARGO_WEB_CREDENTIAL": secret}
    if cache_dir:
        env["ARGO_WEB_AUTH_CACHE_DIR"] = str(cache_dir)
    return subprocess.run(
        [sys.executable, "-I", "-m", "argo.webauth_worker"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=15,
        env=env,
    )


def test_magic_link_requires_post_active():
    cred = CredentialRef(
        name="c", hush_ref="RAGUSAPASS_MAGIC", origin="http://127.0.0.1:9", role="citizen", auth="magic_link"
    )
    with pytest.raises(ScopeError, match="Magic-link credentials require POST"):
        normalize(
            Engagement(
                id="x",
                purpose="x",
                scope=Scope(web_origins=["http://127.0.0.1:9"], http_methods=["GET"]),
                actions=Actions(local_audit=False, web_validate=True),
                credential_refs=[cred],
            )
        )


def test_magic_link_exchange_then_bearer():
    with server() as endpoint:
        payload = {
            "engagement": engagement(endpoint, auth="magic_link"),
            "credential": "citizen",
            "url": endpoint + "/api/me",
            "method": "GET",
        }
        process = run_worker(payload, "magic-good")
        assert process.returncode == 0, process.stderr
        assert "magic-good" not in process.stdout and "access-issued" not in process.stdout
        reply = json.loads(process.stdout)
        assert reply["result"]["status"] == 200
        assert reply["result"]["requests_used"] == 2  # verify + protected request


def test_magic_link_refresh_fallback():
    with server() as endpoint:
        payload = {
            "engagement": engagement(endpoint, auth="magic_link"),
            "credential": "citizen",
            "url": endpoint + "/api/me",
            "method": "GET",
        }
        reply = json.loads(run_worker(payload, "refresh-good").stdout)
        assert reply["result"]["status"] == 200


def test_magic_link_bad_secret_fails_closed():
    with server() as endpoint:
        payload = {
            "engagement": engagement(endpoint, auth="magic_link"),
            "credential": "citizen",
            "url": endpoint + "/api/me",
            "method": "GET",
        }
        reply = json.loads(run_worker(payload, "nope").stdout)
        assert "Magic-link exchange failed" in reply["error"]


def test_header_auth_unchanged():
    with server() as endpoint:
        payload = {
            "engagement": engagement(endpoint),
            "credential": "citizen",
            "url": endpoint + "/api/me",
            "method": "GET",
        }
        reply = json.loads(run_worker(payload, "whatever").stdout)
        assert reply["result"]["status"] == 401  # no exchange, plain Bearer of secret


def test_preview_helper_exchanges_password_for_session():
    import os

    with server() as endpoint:
        eng = engagement(endpoint, auth="magic_link", preview_hush_ref="RAGUSAPASS_PREVIEW")
        payload = {"engagement": eng, "credential": "citizen"}
        process = subprocess.run(
            [sys.executable, "-I", "-m", "argo.preview_helper"],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            timeout=15,
            env={**os.environ, "ARGO_PREVIEW_PASSWORD": "preview-good"},
        )
        assert process.returncode == 0, process.stderr
        assert process.stdout.strip() == "preview-session"
        assert "preview-good" not in process.stdout + process.stderr


def test_exchange_sends_preview_session_header():
    from argo.contracts import CredentialRef
    from argo.webauth_worker import _exchange

    calls = []

    class FakeBroker:
        def request(self, url, method, **kwargs):
            calls.append((url, method, kwargs))
            return {"status": 200, "body": json.dumps({"accessToken": "access-issued"}).encode()}

    credential = CredentialRef(
        name="citizen", hush_ref="RAGUSAPASS_MAGIC", origin="https://app.example", role="citizen"
    )
    assert _exchange(FakeBroker(), credential, "magic-good", preview_session="preview-session") == "access-issued"
    assert calls[0][2]["extra_headers"] == {"X-Portal-Preview": "preview-session"}
    assert _exchange(FakeBroker(), credential, "magic-good") == "access-issued"


def test_preview_helper_reads_portal_preview_cookie():
    import os
    with server() as endpoint:
        eng = engagement(endpoint, auth="magic_link", preview_hush_ref="RAGUSAPASS_PREVIEW")
        process = subprocess.run(
            [sys.executable, "-I", "-m", "argo.preview_helper"],
            input=json.dumps({"engagement": eng, "credential": "citizen"}),
            text=True, capture_output=True, timeout=15,
            env={**os.environ, "ARGO_PREVIEW_PASSWORD": "preview-cookie"},
        )
        assert process.returncode == 0, process.stderr
        assert process.stdout.strip() == "preview-cookie-session"
        assert process.stderr == ""


def test_magic_link_second_request_reuses_cached_refresh(tmp_path):
    with server() as endpoint:
        payload = {
            "engagement": engagement(endpoint, auth="magic_link"),
            "credential": "citizen",
            "url": endpoint + "/api/me",
            "method": "GET",
        }
        first = json.loads(run_worker(payload, "magic-good", cache_dir=tmp_path).stdout)
        assert first["result"]["status"] == 200
        assert first["result"]["requests_used"] == 2  # verify + protected request
        cached = list(tmp_path.iterdir())
        assert len(cached) == 1 and cached[0].stat().st_mode & 0o777 == 0o600
        # Magic token is single-use: second call must refresh, not re-verify.
        second = json.loads(run_worker(payload, "magic-good", cache_dir=tmp_path).stdout)
        assert second["result"]["status"] == 200
        assert second["result"]["requests_used"] == 2  # refresh + protected request
