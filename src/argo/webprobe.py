"""Shared brokered request helpers for the authorization matrix and web verification.

Anonymous requests use HTTPBroker directly. Any other role resolves the one
credential bound to that role and origin and executes the request in a fixed
Hush child process, so the secret never enters the controller, model context,
evidence or reports. Every request shares the session's broker budget and
deadline.
"""

import json
import shutil
import sys
import time
from pathlib import Path

from argo.sandbox import AdapterTimeoutError, command
from argo.scope import ScopeError, origin
from argo.webagent import clean_url

DENIED_STATUSES = {401, 403, 404}
MAX_WORKER_SECONDS = 30


def status_class(status):
    if 200 <= status < 300:
        return "allowed"
    if status in DENIED_STATUSES:
        return "denied"
    return "other"


def json_fields(body, truncated):
    if truncated:
        return None
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return None
    if not isinstance(parsed, (dict, list)):
        return None
    found, stack, depth = set(), [parsed], 0
    while stack and depth < 6:
        current = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                found.add(str(key))
                if isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(current, list):
            for value in current:
                if isinstance(value, (dict, list)):
                    stack.append(value)
        depth += 1
    return found


def hush_binary():
    binary = shutil.which("hush") or str(Path.home() / ".local/bin/hush")
    if not Path(binary).is_file():
        raise ScopeError("Hush is required for an authenticated request")
    return binary


def is_web_finding(item):
    rule = str(item.get("rule", ""))
    asset = str(item.get("asset", ""))
    return rule.startswith(("argo.web.", "nuclei.", "zap.", "agent.web.")) or asset.startswith(("http://", "https://"))


def credential_for(engagement, role, origin_value):
    return next(
        (credential for credential in engagement.credential_refs
         if credential.role == role and credential.origin == origin_value),
        None,
    )


def _pace(broker, endpoint, check):
    pause = 1 / broker.engagement.limits.max_requests_per_second_per_target - (
        time.monotonic() - broker.last.get(endpoint, 0)
    )
    while pause > 0:
        check()
        time.sleep(min(pause, 0.05))
        pause -= 0.05


def _credential_request(
    session, credential, method, url, endpoint, body=None, content_type=None, idempotency_key=None
):
    broker = session.broker
    check = session.check
    remaining = broker.deadline - time.monotonic()
    if remaining <= 1:
        raise ScopeError("HTTP adapter deadline exceeded")
    budget = broker.engagement.limits.max_total_target_requests - broker.requests
    if budget <= 0:
        raise ScopeError("Aggregate target request budget exhausted")
    _pace(broker, endpoint, check)
    payload = {
        "engagement": session.engagement.model_dump(mode="json"),
        "credential": credential.name,
        "url": url,
        "method": method,
        "remaining_budget": budget,
        "body": body,
        "idempotency_key": idempotency_key,
    }
    if body is not None:
        payload["body"] = body
    if content_type is not None:
        payload["content_type"] = content_type
    arguments = [
        hush_binary(), "run", "--name", credential.hush_ref, "--env", "ARGO_WEB_CREDENTIAL",
        "--redact", "--", sys.executable, "-I", "-m", "argo.webauth_worker",
    ]
    try:
        code, output, error = command(
            arguments, max(1, min(MAX_WORKER_SECONDS, int(remaining))), check, json.dumps(payload).encode()
        )
    except AdapterTimeoutError:
        raise ScopeError("Credential request exceeded the tool deadline") from None
    broker.last[endpoint] = time.monotonic()
    if code:
        detail = error.decode(errors="replace").strip().splitlines()
        raise ScopeError("Credential process failed (exit " + str(code) + (" " + detail[0][:160] if detail else "") + ")")
    try:
        reply = json.loads(output.decode())
    except ValueError:
        raise ScopeError("Credential process returned invalid output") from None
    if not isinstance(reply, dict):
        raise ScopeError("Credential process returned invalid output")
    if "error" in reply:
        raise ScopeError(str(reply["error"])[:300])
    result = reply.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("status"), int):
        raise ScopeError("Credential process returned an incomplete response")
    used = result.get("requests_used")
    used = used if isinstance(used, int) and 0 < used <= budget else 1
    broker.requests += used
    return result


def _anonymous_request(broker, method, url, body=None, content_type=None, idempotency_key=None):
    if broker.requests >= broker.engagement.limits.max_total_target_requests:
        raise ScopeError("Aggregate target request budget exhausted")
    response = broker.request(
        clean_url(url), method, body=body, content_type=content_type, idempotency_key=idempotency_key
    )
    body = response["body"]
    return {
        "url": response["url"],
        "method": response["method"],
        "status": response["status"],
        "headers": response["headers"],
        "peer_ip": response["peer_ip"],
        "body": body[:8192].decode("utf-8", errors="replace"),
        "body_bytes": len(body),
        "body_sha256": response["body_sha256"],
        "body_truncated": len(body) > 8192,
    }


def fetch(session, role, method, url, body=None, content_type=None, idempotency_key=None):
    """Execute one bounded request for a role, counting its budget through the session."""
    broker = session.broker
    target = clean_url(url)
    parsed_parts = target.split("://", 1)
    endpoint = origin(parsed_parts[0] + "://" + parsed_parts[1].split("/", 1)[0])
    if role == "anonymous":
        return _anonymous_request(broker, method, target, body, content_type, idempotency_key), 1
    credential = credential_for(session.engagement, role, endpoint)
    if credential is None:
        raise ScopeError("Role has no credential bound to this origin")
    before = broker.requests
    response = _credential_request(
        session, credential, method, target, endpoint, body, content_type, idempotency_key
    )
    return response, max(1, broker.requests - before)
