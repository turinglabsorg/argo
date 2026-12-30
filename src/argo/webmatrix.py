"""Operator-declared authorization matrix executed through the engagement broker.

Each row names a role, an origin, a read-only request and the expected access
decision. Anonymous rows use the broker directly; every other role is bound to
one Hush credential for its origin, injected by a separate child process that
never returns the secret. A denied-expectation row that receives an allowed
status is only reported when an allowed control on the same method and path
passed, so a catch-all or broken route is not mistaken for an access-control
defect. Results remain suspected until independently reproduced.
"""

import time

from argo.evidence import clean, redact
from argo.scope import ScopeError, check_authorization
from argo.webprobe import fetch, json_fields, status_class

EXCERPT_CHARS = 2048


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
            idempotency_key = f"matrix-{item.id}" if item.method in {"POST", "PUT", "PATCH"} else None
            response, _ = fetch(session, item.role, item.method, url, body=item.body, idempotency_key=idempotency_key)
        except (ScopeError, OSError, ValueError) as exc:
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
        and status_class(entry["response"]["status"]) == "allowed"
    }
    for entry in observations:
        item = entry["item"]
        if entry["response"] is None:
            rows.append({"id": item.id, "role": item.role, "method": item.method, "path": item.path,
                         "expect": item.expect, "observed": "error", "verdict": "error", "evidence_id": None})
            continue
        response, evidence_id = entry["response"], entry["evidence_id"]
        status = response["status"]
        observed = status_class(status)
        fields = []
        verdict = "pass"
        if item.expect == "allowed":
            if observed == "allowed":
                if item.forbidden_fields:
                    present = json_fields(response["body"], response["body_truncated"])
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
