"""Credential-bound web request child.

Invoked through Hush with a single named secret. The value is removed from the
environment after reading, attached only to the request for the credential's
declared origin, and scrubbed from every byte returned to the controller.
"""

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from argo.contracts import Engagement
from argo.network import HTTPBroker
from argo.scope import ScopeError, origin
from argo.webagent import clean_url
from argo.webprobe import hush_binary

SNIPPET_BYTES = 8192
MAX_INPUT_BYTES = 1024 * 1024


def _preview_session(engagement, credential):
    """Log in to the preview gate through a nested Hush child; session stays in memory."""
    binary = hush_binary()
    payload = json.dumps({"engagement": engagement.model_dump(mode="json"), "credential": credential.name})
    process = subprocess.run(
        [
            binary,
            "run",
            "--name",
            credential.preview_hush_ref,
            "--env",
            "ARGO_PREVIEW_PASSWORD",
            "--redact",
            "--",
            sys.executable,
            "-I",
            "-m",
            "argo.preview_helper",
        ],
        input=payload,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if process.returncode != 0:
        raise ScopeError("Preview login failed")
    session = process.stdout.strip()
    if not session or session.startswith("{"):
        raise ScopeError("Preview login returned no session")
    return session


def _exchange_idempotency(secret):
    return "magic-" + hashlib.sha256(secret.encode()).hexdigest()[:32]


def _session_cache_path(credential):
    base = Path(os.environ.get("ARGO_WEB_AUTH_CACHE_DIR") or (Path.home() / ".cache" / "argo" / "webauth"))
    key = hashlib.sha256(f"{credential.hush_ref}|{credential.origin}".encode()).hexdigest()[:32]
    return base / (key + ".refresh")


def _read_cached_refresh(credential):
    try:
        value = _session_cache_path(credential).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value or None


def _store_cached_refresh(credential, refresh_token):
    try:
        path = _session_cache_path(credential)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.parent.chmod(0o700)
        path.write_text(refresh_token, encoding="utf-8")
        path.chmod(0o600)
    except OSError:
        pass  # Cache is an optimization; the magic-link exchange still works.


def _post_token(broker, credential, path, field, value, preview_session):
    try:
        response = broker.request(
            credential.origin + path,
            "POST",
            body=json.dumps({field: value}),
            content_type="application/json",
            idempotency_key=_exchange_idempotency(value),
            extra_headers=({"X-Portal-Preview": preview_session} if preview_session else None),
        )
    except ScopeError:
        raise
    if response["status"] not in {200, 201}:
        return None
    try:
        parsed = json.loads(response["body"].decode("utf-8", errors="replace"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    token = parsed.get("accessToken") or parsed.get("access_token")
    if not isinstance(token, str) or not token:
        return None
    refresh = parsed.get("refreshToken") or parsed.get("refresh_token")
    if isinstance(refresh, str) and refresh:
        _store_cached_refresh(credential, refresh)
    return token


def _exchange(broker, credential, secret, preview_session=None):
    """Exchange a magic-link token (or, as fallback, a refresh token) for an access token.

    Magic-link tokens are single-use, so the refresh token issued by the first
    exchange is cached locally (mode 600) and reused for later requests; the
    secret itself is only spent again when the cached refresh token fails.
    """
    cached = _read_cached_refresh(credential)
    if cached:
        token = _post_token(broker, credential, "/api/auth/refresh", "refreshToken", cached, preview_session)
        if token:
            return token
    token = _post_token(broker, credential, "/api/auth/magic-link/verify", "token", secret, preview_session)
    if token:
        return token
    token = _post_token(broker, credential, "/api/auth/refresh", "refreshToken", secret, preview_session)
    if token:
        return token
    raise ScopeError("Magic-link exchange failed")


def send(
    engagement,
    credential_name,
    url,
    method,
    key,
    remaining_budget=None,
    body=None,
    content_type=None,
    idempotency_key=None,
):
    credential = next((item for item in engagement.credential_refs if item.name == credential_name), None)
    if credential is None:
        raise ScopeError("Unknown credential reference")
    target = clean_url(url)
    parsed = urlsplit(target)
    endpoint = origin(f"{parsed.scheme}://{parsed.netloc}")
    if endpoint != credential.origin:
        raise ScopeError("Credential is bound to a different origin")
    broker = HTTPBroker(engagement)
    broker.deadline = time.monotonic() + engagement.limits.max_tool_seconds
    offset = 0
    if isinstance(remaining_budget, int) and remaining_budget > 0:
        total = engagement.limits.max_total_target_requests
        if remaining_budget < total:
            offset = total - remaining_budget
            broker.requests = offset
    secrets = [key]
    preview_session = None
    if credential.preview_hush_ref:
        preview_session = _preview_session(engagement, credential)
        secrets.append(preview_session)
    if credential.auth == "magic_link":
        if method == "POST" and parsed.path in {"/api/auth/magic-link/verify", "/api/auth/refresh"}:
            raise ScopeError("Magic-link exchange is handled internally; request a protected path")
        access_token = _exchange(broker, credential, key, preview_session)
        secrets.append(access_token)
        header = {"Authorization": "Bearer " + access_token}
        if preview_session:
            header["X-Portal-Preview"] = preview_session
    else:
        header = {credential.header: ("Bearer " + key) if credential.header == "Authorization" else key}
        if preview_session:
            header["X-Portal-Preview"] = preview_session
    response = broker.request(
        target,
        method,
        extra_headers=header,
        header_origin=credential.origin,
        body=body,
        content_type=content_type,
        idempotency_key=idempotency_key,
    )
    body = response["body"]
    text = body[:SNIPPET_BYTES].decode("utf-8", errors="replace")
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[redacted]")
    headers = {name: value for name, value in response["headers"].items()}
    for secret in secrets:
        if secret:
            headers = {name: value.replace(secret, "[redacted]") for name, value in headers.items()}
    return {
        "url": response["url"],
        "method": response["method"],
        "status": response["status"],
        "headers": headers,
        "peer_ip": response["peer_ip"],
        "body": text,
        "body_bytes": len(body),
        "body_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "body_truncated": len(body) > SNIPPET_BYTES,
        "requests_used": broker.requests - offset,
    }


def main():
    key = os.environ.pop("ARGO_WEB_CREDENTIAL", "")
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError("Credential request exceeds the input budget")
        data = json.loads(raw)
        if not key:
            raise ValueError("Credential value is empty or unavailable")
        engagement = Engagement.model_validate(data["engagement"])
        method = data.get("method", "GET")
        if (
            method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"}
            or method not in engagement.scope.http_methods
        ):
            raise ValueError("Method is not permitted")
        result = send(
            engagement,
            str(data["credential"]),
            str(data["url"]),
            method,
            key,
            data.get("remaining_budget"),
            data.get("body"),
            data.get("content_type"),
            data.get("idempotency_key"),
        )
        reply = {"result": result}
    except ScopeError as exc:
        reply = {"error": str(exc)}
    except (ValueError, KeyError, TypeError) as exc:
        reply = {"error": str(exc)[:300]}
    except Exception:
        reply = {"error": "Credential request failed before a valid response could be read"}
    text = json.dumps(reply)
    print(text.replace(key, "[redacted]") if key else text)


if __name__ == "__main__":
    main()
