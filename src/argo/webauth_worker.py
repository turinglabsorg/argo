"""Credential-bound web request child.

Invoked through Hush with a single named secret. The value is removed from the
environment after reading, attached only to the request for the credential's
declared origin, and scrubbed from every byte returned to the controller.
"""

import hashlib
import json
import os
import sys
import time
from urllib.parse import urlsplit

from argo.contracts import Engagement
from argo.network import HTTPBroker
from argo.scope import ScopeError, origin
from argo.webagent import clean_url

SNIPPET_BYTES = 8192
MAX_INPUT_BYTES = 1024 * 1024


def send(engagement, credential_name, url, method, key, remaining_budget=None, body=None, idempotency_key=None):
    credential = next((item for item in engagement.credential_refs if item.name == credential_name), None)
    if credential is None:
        raise ScopeError("Unknown credential reference")
    target = clean_url(url)
    parsed = urlsplit(target)
    endpoint = origin(f"{parsed.scheme}://{parsed.netloc}")
    if endpoint != credential.origin:
        raise ScopeError("Credential is bound to a different origin")
    value = ("Bearer " + key) if credential.header == "Authorization" else key
    broker = HTTPBroker(engagement)
    broker.deadline = time.monotonic() + engagement.limits.max_tool_seconds
    offset = 0
    if isinstance(remaining_budget, int) and remaining_budget > 0:
        total = engagement.limits.max_total_target_requests
        if remaining_budget < total:
            offset = total - remaining_budget
            broker.requests = offset
    response = broker.request(
        target, method, extra_headers={credential.header: value}, header_origin=credential.origin,
        body=body, idempotency_key=idempotency_key,
    )
    body = response["body"]
    text = body[:SNIPPET_BYTES].decode("utf-8", errors="replace")
    if key:
        text = text.replace(key, "[redacted]")
    headers = {
        name: value.replace(key, "[redacted]") if key else value
        for name, value in response["headers"].items()
    }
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
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"} or method not in engagement.scope.http_methods:
            raise ValueError("Method is not permitted")
        result = send(engagement, str(data["credential"]), str(data["url"]), method, key, data.get("remaining_budget"), data.get("body"), data.get("idempotency_key"))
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
