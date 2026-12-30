"""Preview-gate login helper, run only through Hush.

Reads the gate password from ARGO_PREVIEW_PASSWORD (injected by Hush, never
printed), exchanges it for the X-Portal-Preview session on the credential's
origin, and prints only that session token to stdout. The caller keeps it in
memory and never forwards it to the controller or evidence.
"""

import hashlib
import json
import os
import sys

from argo.contracts import Engagement
from argo.network import HTTPBroker
from argo.scope import ScopeError


def main():
    password = os.environ.pop("ARGO_PREVIEW_PASSWORD", "")
    try:
        data = json.loads(sys.stdin.buffer.read(1024 * 1024))
        engagement = Engagement.model_validate(data["engagement"])
        credential = next(
            (item for item in engagement.credential_refs if item.name == data["credential"]), None
        )
        if credential is None or not credential.preview_hush_ref:
            raise ScopeError("No preview credential configured")
        if not password:
            raise ValueError("Preview password is empty or unavailable")
        broker = HTTPBroker(engagement)
        response = broker.request(
            credential.origin + "/api/preview/login",
            "POST",
            body=json.dumps({"password": password}),
            content_type="application/json",
            idempotency_key="preview-" + hashlib.sha256(password.encode()).hexdigest()[:24],
            include_set_cookie=True,
        )
        if response["status"] not in {200, 201}:
            raise ScopeError("Preview login failed")
        session = None
        raw_cookies = next((v for k, v in response["headers"].items() if k.lower() == "set-cookie"), "")
        for raw in raw_cookies.split(","):
            name, sep, value = raw.strip().split(";", 1)[0].partition("=")
            if sep and name == "__Host-portal_preview" and value:
                session = value
                break
        if not session:
            try:
                parsed = json.loads(response["body"].decode("utf-8", errors="replace"))
            except ValueError:
                parsed = None
            session = parsed.get("session") if isinstance(parsed, dict) else None
        if not isinstance(session, str) or not session:
            raise ScopeError("Preview login returned no session")
        print(session)
    except ScopeError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(1)
    except Exception:
        print(json.dumps({"error": "Preview login failed"}), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
