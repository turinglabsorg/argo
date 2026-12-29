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


def _exchange(broker, credential, secret, preview_session=None):
    """Exchange a magic-link token (or, as fallback, a refresh token) for an access token.

    The secret and every issued token stay in this child process only; only the
    resulting Bearer header is used, on the credential's own origin.
    """
    for path, field in (("/api/auth/magic-link/verify", "token"), ("/api/auth/refresh", "refreshToken")):
        try:
            response = broker.request(
                credential.origin + path,
                "POST",
                body=json.dumps({field: secret}),
                idempotency_key=_exchange_idempotency(secret),
                extra_headers=(
                    {"X-Portal-Preview": preview_session} if preview_session else None
                ),
            )
        except ScopeError:
            raise
        if response["status"] not in {200, 201}:
            continue
        try:
            parsed = json.loads(response["body"].decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            continue
        token = parsed.get("accessToken") or parsed.get("access_token") if isinstance(parsed, dict) else None
        if isinstance(token, str) and token:
            return token
        raise ScopeError("Magic-link exchange failed")
    raise ScopeError("Magic-link exchange failed")


def send(
    engagement, credential_name, url, method, key, remaining_budget=None, body=None, idempotency_key=None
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
