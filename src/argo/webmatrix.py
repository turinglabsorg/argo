"""Operator-declared authorization matrix executed through the engagement broker.

Each row names a role, an origin, a read-only request and the expected access
decision. Anonymous rows use the broker directly; every other role is bound to
one Hush credential for its origin, injected by a separate child process that
never returns the secret. A denied-expectation row that receives an allowed
status is only reported when an allowed control on the same method and path
passed, so a catch-all or broken route is not mistaken for an access-control
defect. Results remain suspected until independently reproduced.
"""

import json
import shutil
import sys
import time
from pathlib import Path

from argo.evidence import clean, redact
from argo.sandbox import AdapterTimeoutError, command
from argo.scope import ScopeError, check_authorization
from argo.webagent import clean_url

DENIED_STATUSES = {401, 403, 404}
EXCERPT_CHARS = 2048
MAX_WORKER_SECONDS = 30


def _hush_binary():
    binary = shutil.which("hush") or str(Path.home() / ".local/bin/hush")
    if not Path(binary).is_file():
        raise ScopeError("Hush is required for an authenticated matrix row")
    return binary


def _credential_for(engagement, item):
    return next(
        (credential for credential in engagement.credential_refs
         if credential.role == item.role and credential.origin == item.origin),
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


def _credential_request(session, item, credential, url):
    broker = session.broker
    check = session.check
    remaining = broker.deadline - time.monotonic()
    if remaining <= 1:
        raise ScopeError("HTTP adapter deadline exceeded")
    budget = broker.engagement.limits.max_total_target_requests - broker.requests
    if budget <= 0:
        raise ScopeError("Aggregate target request budget exhausted")
    _pace(broker, item.origin, check)
    payload = {
        "engagement": session.engagement.model_dump(mode="json"),
        "credential": credential.name,
        "url": url,
        "method": item.method,
        "remaining_budget": budget,
    }
    arguments = [
        _hush_binary(), "run", "--name", credential.hush_ref, "--env", "ARGO_WEB_CREDENTIAL",
        "--redact", "--", sys.executable, "-I", "-m", "argo.webauth_worker",
    ]
    try:
        code, output, error = command(
            arguments, max(1, min(MAX_WORKER_SECONDS, int(remaining))), check, json.dumps(payload).encode()
        )
    except AdapterTimeoutError:
        raise ScopeError("Credential request exceeded the tool deadline") from None
    broker.last[item.origin] = time.monotonic()
    if code:
        detail = redact(error.decode(errors="replace")).strip().splitlines()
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


def _anonymous_request(session, item, url):
    broker = session.broker
    if broker.requests >= broker.engagement.limits.max_total_target_requests:
        raise ScopeError("Aggregate target request budget exhausted")
    response = broker.request(clean_url(url), item.method)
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


def _status_class(status):
    if 200 <= status < 300:
        return "allowed"
    if status in DENIED_STATUSES:
        return "denied"
    return "other"


def _json_fields(body, truncated):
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


def run_matrix(session):
    engagement = session.engagement
    store = session.store
    broker = session.broker
    check_authorization(engagement)
    if not engagement.actions.web_validate:
        raise ScopeError("Active web validation is not enabled by the engagement")
    if not engagement.authorization_matrix:
        raise ScopeError("No authorization matrix is declared by the engagement")
    broker.deadline = time.monotonic() + engagement.limits.max_tool_seconds
    gaps, observations, findings, rows = [], [], [], []
    for item in engagement.authorization_matrix:
        url = item.origin + item.path
        try:
            if item.role == "anonymous":
                response = _anonymous_request(session, item, url)
            else:
                credential = _credential_for(engagement, item)
                if credential is None:
                    raise ScopeError("Matrix role has no credential bound to its origin")
                response = _credential_request(session, item, credential, url)
        except ScopeError as exc:
            message = redact(str(exc))[:200]
            gaps.append(f"matrix {item.id}: {message}")
            observations.append({"item": item, "error": message, "response": None, "evidence_id": None})
            continue
        except (OSError, ValueError) as exc:
            message = redact(str(exc))[:200]
            gaps.append(f"matrix {item.id}: {message}")
            observations.append({"item": item, "error": message, "response": None, "evidence_id": None})
            continue
        evidence = store.add(
            "web_matrix_check",
            {
                "check": item.model_dump(),
                "status": response["status"],
                "body_sha256": response["body_sha256"],
                "body_bytes": response["body_bytes"],
                "body_truncated": response["body_truncated"],
                "body_excerpt": response["body"][:EXCERPT_CHARS],
                "peer_ip": response["peer_ip"],
                "requests_used": broker.requests,
            },
        )
        observations.append({"item": item, "error": None, "response": response, "evidence_id": evidence})
    controls = {
        (entry["item"].origin, entry["item"].method, entry["item"].path)
        for entry in observations
        if entry["item"].expect == "allowed"
        and entry["response"] is not None
        and _status_class(entry["response"]["status"]) == "allowed"
    }
    for entry in observations:
        item = entry["item"]
        if entry["response"] is None:
            rows.append({"id": item.id, "role": item.role, "method": item.method, "path": item.path,
                         "expect": item.expect, "observed": "error", "verdict": "error", "evidence_id": None})
            continue
        response, evidence_id = entry["response"], entry["evidence_id"]
        status = response["status"]
        observed = _status_class(status)
        fields = []
        verdict = "pass"
        if item.expect == "allowed":
            if observed == "allowed":
                if item.forbidden_fields:
                    present = _json_fields(response["body"], response["body_truncated"])
                    fields = [name for name in item.forbidden_fields if present is not None and name in present]
                if fields:
                    verdict = "violation"
                    findings.append({
                        "title": f"Authorization matrix: {item.role} response exposes forbidden fields {', '.join(fields)} on {item.path}"[:200],
                        "path": item.path,
                        "severity": "medium",
                        "cwe": "CWE-200",
                        "rule": "argo.web.matrix-fields",
                        "explanation": (
                            f"The operator matrix allows {item.role} on {item.method} {item.origin}{item.path} but forbids the "
                            f"fields {', '.join(fields)}. The response was HTTP {status} and contained them. "
                            "Field names are reported, never their values."
                        ),
                        "remediation": "Return only the fields this role is allowed to see for this object, then rerun the same matrix row.",
                        "evidence_ids": [evidence_id],
                    })
            else:
                verdict = "unexpected"
                gaps.append(f"matrix {item.id}: expected allowed but observed HTTP {status}; the row is not a valid pass or finding")
        else:
            if observed == "denied":
                verdict = "pass"
            elif observed == "allowed":
                if (item.origin, item.method, item.path) in controls:
                    verdict = "violation"
                    findings.append({
                        "title": f"Authorization matrix: {item.role} can access {item.method} {item.path} where the matrix requires denial"[:200],
                        "path": item.path,
                        "severity": "high",
                        "cwe": "CWE-639",
                        "rule": "argo.web.matrix-access",
                        "explanation": (
                            f"The operator matrix requires denial for {item.role} on {item.method} {item.origin}{item.path}, "
                            f"but the request returned HTTP {status}. An allowed control on the same method and path also "
                            "succeeded, so the route and object are reachable."
                        ),
                        "remediation": "Enforce object-level authorization on the server for this role and object, then rerun the same matrix row.",
                        "evidence_ids": [evidence_id],
                    })
                else:
                    verdict = "unverified"
                    gaps.append(
                        f"matrix {item.id}: {item.role} received HTTP {status} where denial was expected, but no passing "
                        "allowed control exists on the same method and path; the defect is unverified"
                    )
            else:
                verdict = "unexpected"
                gaps.append(f"matrix {item.id}: expected denied but observed HTTP {status}; the row is not a valid pass or finding")
        rows.append({
            "id": item.id, "role": item.role, "method": item.method, "path": item.path,
            "expect": item.expect, "status": status, "observed": observed, "verdict": verdict,
            "fields": fields, "evidence_id": evidence_id,
        })
    findings = clean(findings)
    status = "completed" if all(row["verdict"] in {"pass", "violation"} for row in rows) else "partial"
    return {
        "status": status,
        "checks": rows,
        "findings": findings,
        "gaps": list(dict.fromkeys(gaps)),
        "requests_used": broker.requests,
    }
