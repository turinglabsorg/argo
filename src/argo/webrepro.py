"""Independent controller-executed verification of web findings.

Web findings from the authorization matrix or active scanners are reproduced
with three fresh probes recorded as bounded evidence: a positive control
(allowed access works), a negative control (denial path works) and the
regression asserting expected secure behavior. All probes exit through the
engagement broker with the same role-bound Hush credentials as web.matrix.
The configured reviewer must approve a conclusive interpretation before the verdict is accepted,
and the reproduction probes are locked so a fix is retested with the same
requests. Findings keep separate confirmed, rejected and incomplete outcomes.
"""

import hashlib
import json
import time
from urllib.parse import urlsplit

import httpx
from jsonschema import ValidationError

import argo.finding_review as finding_review
import argo.webretest as webretest
from argo.agent_models import review_error, review_response
from argo.context_budget import estimate_tokens
from argo.contracts import SUPPORTED_HTTP_METHODS, WRITE_METHODS
from argo.evidence import clean, read_evidence
from argo.finding_review import (
    SCHEMA as REVIEW_SCHEMA,
)
from argo.finding_review import (
    SHARED_CONTEXT,
    approved_review,
    reviewer_label,
    reviewer_model,
)
from argo.finding_review import (
    SYSTEM as REVIEW_SYSTEM,
)
from argo.finding_validation import ROLES, TEXT, contract, state
from argo.model_activity import review_text
from argo.network import EVIDENCE_HEADERS, MAX_REQUEST_BODY, REQUEST_CONTENT_TYPES
from argo.review_payload import review_payload
from argo.scope import ScopeError, check_authorization, check_path, check_write_path, origin
from argo.webagent import clean_url
from argo.webprobe import fetch, is_web_finding, json_fields, status_class

HEADER_NAMES = {
    "type": "array",
    "items": {"type": "string", "pattern": "^[a-z0-9-]{1,64}$"},
    "maxItems": 10, "uniqueItems": True,
}
BODY_TEXT = {
    "type": "array",
    "items": {"type": "string", "minLength": 1, "maxLength": 128},
    "maxItems": 10, "uniqueItems": True,
}
BODY_SNIPPET = 8192
PROBE = {
    "type": "object",
    "properties": {
        "role": {"type": "string", "minLength": 1, "maxLength": 32},
        "method": {"enum": list(SUPPORTED_HTTP_METHODS)},
        "body": {"type": "string", "maxLength": MAX_REQUEST_BODY},
        "content_type": {"enum": sorted(REQUEST_CONTENT_TYPES)},
        "url": {"type": "string", "minLength": 8, "maxLength": 2048},
        "expect": {"enum": ["allowed", "denied"]},
        "forbidden_fields": {
            "type": "array", "items": {"type": "string", "pattern": "^[a-z_][a-z0-9_]{0,63}$"},
            "maxItems": 10, "uniqueItems": True,
        },
        "required_headers": HEADER_NAMES,
        "forbidden_headers": HEADER_NAMES,
        "required_body_contains": BODY_TEXT,
        "forbidden_body_contains": BODY_TEXT,
        "forbidden_header_values": {
            "type": "array",
            "maxItems": 10,
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string", "pattern": "^[a-z0-9-]{1,64}$"},
                    "contains": {"type": "string", "minLength": 1, "maxLength": 128},
                },
                "required": ["name", "contains"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["role", "method", "url", "expect"],
    "additionalProperties": False,
}
IDENTITY = {"type": "string", "pattern": "^[a-f0-9]{16}$"}
EVIDENCE = {"type": "string", "pattern": "^[a-f0-9]{64}$"}

TOOLS = {
    "findings.web_test": contract({
        "finding_id": IDENTITY,
        "hypothesis": TEXT,
        "expected_secure_behavior": TEXT,
        "probes": {
            "type": "object",
            "properties": {role: PROBE for role in ROLES},
            "required": list(ROLES), "additionalProperties": False,
        },
    }),
    "findings.web_verdict": contract({
        "finding_id": IDENTITY,
        "test_evidence_id": EVIDENCE,
        "interpretation": {"enum": ["reproduced", "refuted", "fixed", "inconclusive"]},
        "explanation": TEXT,
    }),
    "findings.web_retest": contract({"finding_id": IDENTITY}),
}

GUIDANCE = """
Web findings (authorization matrix, Nuclei, ZAP or recorded web observations) are verified with fresh
controller-executed probes, not source tests. Call findings.web_test with the finding_id, hypothesis,
expected_secure_behavior and exactly three separate probes: positive_control (allowed access works, for
example the owner reading their own object), negative_control (denial works, for example an anonymous or
missing-object request refused) and regression (asserts EXPECTED secure behavior for the suspect access,
such as the other role being denied or the response omitting forbidden fields). Each probe names role
("anonymous" or a role bound to a Hush credential for that origin), method, url, expect (allowed|denied)
and, when the engagement declares POST, PUT or PATCH, an optional bounded body and content_type for that
write probe; a write probe is sent once, never redirected and never retried. A probe may also name
forbidden_fields, required_headers, forbidden_headers or forbidden_header_values for allowed
probes (header assertions only see the broker's recorded security headers such as content-security-policy,
strict-transport-security and cache-control, so header findings are confirmed or refuted by the response
headers the probe observed). Probes leave through the engagement broker, consume its
request budget and are recorded as evidence; never include secrets or credentials in a URL.
A declared string must be inside the 8 KiB window the probe records: a quote that cannot be
recorded there is refused when the finding is tested, so shorten it or probe a smaller response.
Inspect the observed statuses and fields, then call findings.web_retest with the same finding_id. The
retest needs no arguments: lane 1 replays the recorded proof and baseline exchanges three times and
confirms only when the expected string returns in every fresh proof response and in no fresh baseline
response; without a verbatim string, lane 2 asks a separate isolated session that sees only the recorded
exchanges. A failed replay never refutes the finding: it falls back to the reviewer gate.
Then call findings.web_verdict with the exact latest
test evidence ID and the interpretation the probes support: reproduced (controls passed, regression
failed), refuted (controls and regression passed), fixed (the original reproduction probes, unchanged,
now all pass) or inconclusive. Conclusive verdicts require bound reviewer approval, exactly like source
findings. Original reproduction probes are locked for retesting a fix. Reports separate a finding confirmed by
clean-room replay from one only the reviewer confirmed. Defer only for an observed
blocker with evidence. Pending web findings block finish; resolve each one.
"""


def _canonical(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _probe_text(role, probe):
    parts = [f"{probe['method']} {probe['url']} as {probe['role']} expect {probe['expect']}"]
    if probe.get("body") is not None:
        digest = hashlib.sha256(probe["body"].encode("utf-8")).hexdigest()[:16]
        parts.append(
            "sends a %d-byte %s body (sha256 %s)" % (len(probe["body"].encode("utf-8")), probe["content_type"], digest)
        )
    fields = probe.get("forbidden_fields") or []
    if fields:
        parts.append("without " + ",".join(fields))
    if probe.get("required_headers"):
        parts.append("requires headers " + ",".join(probe["required_headers"]))
    if probe.get("forbidden_headers"):
        parts.append("forbids headers " + ",".join(probe["forbidden_headers"]))
    for rule in probe.get("forbidden_header_values", ()):
        parts.append(f"header {rule['name']} excludes {rule['contains']!r}")
    for text in probe.get("required_body_contains", ()):
        parts.append(f"body contains {text!r}")
    for text in probe.get("forbidden_body_contains", ()):
        parts.append(f"body excludes {text!r}")
    return "; ".join(parts)


def _validate_probe(engagement, role, probe):
    if not isinstance(probe, dict):
        raise ValueError("Probe " + role + " must be an object")
    target = clean_url(probe.get("url"))
    method = probe.get("method")
    if method not in SUPPORTED_HTTP_METHODS or method not in engagement.scope.http_methods:
        raise ValueError("Probe " + role + " method is not permitted by the engagement")
    body = probe.get("body")
    content_type = probe.get("content_type")
    if body is not None:
        if method not in WRITE_METHODS:
            raise ValueError("Probe " + role + " can carry a body only with POST, PUT or PATCH")
        if not isinstance(body, str) or len(body.encode("utf-8")) > MAX_REQUEST_BODY:
            raise ValueError("Probe " + role + " body exceeds the write limit")
        content_type = content_type or "application/json"
    if content_type is not None and (method not in WRITE_METHODS or content_type not in REQUEST_CONTENT_TYPES):
        raise ValueError("Probe " + role + " content type is not permitted")
    parsed = urlsplit(target)
    endpoint = origin(f"{parsed.scheme}://{parsed.netloc}")
    if endpoint not in engagement.scope.web_origins:
        raise ValueError("Probe " + role + " origin is outside the authorized scope")
    check_path(parsed.path or "/", engagement.scope.excluded_path_prefixes)
    if method in WRITE_METHODS:
        check_write_path(parsed.path or "/", engagement.scope.write_path_prefixes)
    if probe.get("role") == "anonymous":
        credential = None
    else:
        credential = next(
            (item for item in engagement.credential_refs
             if item.role == probe["role"] and item.origin == endpoint),
            None,
        )
        if credential is None:
            raise ValueError("Probe " + role + " role has no credential bound to its origin")
    expect = probe.get("expect")
    if expect not in {"allowed", "denied"}:
        raise ValueError("Probe " + role + " expectation must be allowed or denied")
    fields = probe.get("forbidden_fields") or []
    if expect == "denied" and fields:
        raise ValueError("Probe " + role + " cannot forbid fields on a denied expectation")
    required_headers = probe.get("required_headers") or []
    forbidden_headers = probe.get("forbidden_headers") or []
    forbidden_values = probe.get("forbidden_header_values") or []
    for name in [*required_headers, *forbidden_headers, *(item.get("name") for item in forbidden_values)]:
        if name not in EVIDENCE_HEADERS:
            raise ValueError("Probe " + role + " asserts header " + str(name) + " that the broker does not record")
    if expect == "denied" and (required_headers or forbidden_headers or forbidden_values):
        raise ValueError("Probe " + role + " cannot assert headers on a denied expectation")
    if set(required_headers) & set(forbidden_headers):
        raise ValueError("Probe " + role + " both requires and forbids the same header")
    required_body = probe.get("required_body_contains") or []
    forbidden_body = probe.get("forbidden_body_contains") or []
    for text in [*required_body, *forbidden_body]:
        if not isinstance(text, str) or not 1 <= len(text) <= 128 or not text.strip():
            raise ValueError("Probe " + role + " body assertion text must be 1 to 128 characters")
    if expect == "denied" and (required_body or forbidden_body):
        raise ValueError("Probe " + role + " cannot assert body text on a denied expectation")
    if set(required_body) & set(forbidden_body):
        raise ValueError("Probe " + role + " both requires and forbids the same body text")
    normalized = {
        "role": probe["role"], "method": method, "url": target, "expect": expect,
        "forbidden_fields": sorted(set(fields)),
    }
    if body is not None:
        normalized["body"] = body
        normalized["content_type"] = content_type
    if required_headers:
        normalized["required_headers"] = sorted(set(required_headers))
    if forbidden_headers:
        normalized["forbidden_headers"] = sorted(set(forbidden_headers))
    if forbidden_values:
        normalized["forbidden_header_values"] = sorted(
            ({"name": item["name"], "contains": item["contains"]} for item in forbidden_values),
            key=lambda item: (item["name"], item["contains"]),
        )
    if required_body:
        normalized["required_body_contains"] = sorted(set(required_body))
    if forbidden_body:
        normalized["forbidden_body_contains"] = sorted(set(forbidden_body))
    return normalized


def header_failures(probe, headers):
    headers = headers or {}
    failures = []
    for name in probe.get("required_headers", ()):
        if name not in headers:
            failures.append("missing:" + name)
    for name in probe.get("forbidden_headers", ()):
        if name in headers:
            failures.append("present:" + name)
    for rule in probe.get("forbidden_header_values", ()):
        if rule["contains"].lower() in str(headers.get(rule["name"], "")).lower():
            failures.append("value:" + rule["name"])
    return failures


def body_failures(probe, body):
    body = (body or "")[:BODY_SNIPPET]
    failures = []
    for text in probe.get("required_body_contains", ()):
        if text not in body:
            failures.append("missing:" + text)
    for text in probe.get("forbidden_body_contains", ()):
        if text in body:
            failures.append("present:" + text)
    return failures


def _outcome(probe, response):
    if response is None:
        return "error"
    observed = status_class(response["status"])
    if probe["expect"] == "allowed":
        if observed == "allowed":
            if probe["forbidden_fields"]:
                present = json_fields(response["body"], response["body_truncated"])
                leaked = [name for name in probe["forbidden_fields"] if present is not None and name in present]
                if leaked:
                    return "assertion_failed"
            if header_failures(probe, response.get("headers")):
                return "assertion_failed"
            if body_failures(probe, response.get("body")):
                return "assertion_failed"
            return "passed"
        return "assertion_failed" if observed == "denied" else "error"
    return "passed" if observed == "denied" else ("assertion_failed" if observed == "allowed" else "error")


def run_web_probes(session, item, arguments):
    engagement = session.engagement
    store = session.store
    check = session.check
    check_authorization(engagement)
    if not engagement.actions.web_validate:
        raise ScopeError("Active web validation is not enabled by the engagement")
    if not is_web_finding(item):
        raise ValueError("findings.web_test applies only to web findings")
    probes = {}
    for role in ROLES:
        probes[role] = _validate_probe(engagement, role, arguments["probes"][role])
    session.broker.deadline = time.monotonic() + engagement.limits.max_tool_seconds
    cases = {}
    for role in ROLES:
        probe = probes[role]
        check()
        error, response, evidence_id = None, None, None
        try:
            response, _ = fetch(
                session, probe["role"], probe["method"], probe["url"],
                probe.get("body"), probe.get("content_type"),
            )
        except (ScopeError, OSError, ValueError) as exc:
            error = str(exc)[:300]
        status = response["status"] if response else None
        leaked = []
        if response and probe["expect"] == "allowed" and probe["forbidden_fields"]:
            present = json_fields(response["body"], response["body_truncated"])
            leaked = [name for name in probe["forbidden_fields"] if present is not None and name in present]
        asserted = sorted(
            set(probe.get("required_headers", ())) | set(probe.get("forbidden_headers", ()))
            | {rule["name"] for rule in probe.get("forbidden_header_values", ())}
        )
        observed_headers = {
            name: response["headers"].get(name) for name in asserted
        } if response and asserted else {}
        failed_headers = header_failures(probe, response["headers"]) if response else []
        failed_body = body_failures(probe, response.get("body")) if response else []
        outside = webretest.unverifiable_strings(probe, response)
        if outside:
            raise ValueError(
                "Declared string cannot be inside the recorded 8 KiB body window (truncated at "
                + str(response["body_bytes"]) + " bytes): " + ", ".join(outside)
                + ". Shorten the quote or probe a response that fits the window"
            )
        observation = {
            "finding_id": item["id"], "case": role, "probe": probe, "status": status,
            "observed": status_class(status) if status is not None else None,
            "error": error, "fields": leaked, "header_failures": failed_headers,
            "body_failures": failed_body, "observed_headers": observed_headers,
        }
        if response:
            observation.update(
                body_sha256=response["body_sha256"], body_bytes=response["body_bytes"],
                body_excerpt=response["body"][:1024], peer_ip=response["peer_ip"],
            )
        evidence_id = store.add("web_probe", observation)
        outcome = _outcome(probe, response) if error is None else "error"
        cases[role] = {
            "outcome": outcome, "status": status, "fields": leaked,
            "evidence_id": evidence_id, "probe": probe, "error": error,
        }
    texts = {role: _probe_text(role, probes[role]) for role in ROLES}
    hashes = {role: _canonical(probes[role]) for role in ROLES}
    baseline = (item.get("verification") or {}).get("reproduction")
    if baseline and (hashes != baseline.get("test_hashes") or texts != baseline.get("tests")):
        raise ValueError("Retest the original reproduction with unchanged probes")
    return {
        "finding_id": item["id"],
        "hypothesis": arguments["hypothesis"],
        "expected_secure_behavior": arguments["expected_secure_behavior"],
        "probes": probes,
        "tests": texts,
        "test_hashes": hashes,
        "probe_sha256": _canonical(probes),
        "cases": cases,
        "budget_used": session.broker.requests,
        "scope": "Controller-executed probes through the engagement broker; the target may change between runs and deployment is not attested.",
        "next_step": "Inspect the probe outcomes, run findings.web_retest, then call findings.web_verdict with the exact test evidence ID.",
    }


def run_web_retest(session, item, arguments):
    """Re-check a recorded web finding without letting its author reword the check."""
    engagement = session.engagement
    check_authorization(engagement)
    if not engagement.actions.web_validate:
        raise ScopeError("Active web validation is not enabled by the engagement")
    if not is_web_finding(item):
        raise ValueError("findings.web_retest applies only to web findings")
    verification = item.get("verification") or {}
    identity = verification.get("test_evidence_id")
    if not identity or state(item) == "stale":
        raise ValueError("Retest needs this finding's latest unchanged findings.web_test evidence")
    recorded = read_evidence(session.store.path, identity)["data"]["result"]
    if recorded.get("finding_id") != item["id"]:
        raise ValueError("Probe evidence belongs to a different finding")
    session.broker.deadline = time.monotonic() + engagement.limits.max_tool_seconds
    replay = webretest.replay(session, item, recorded, fetch)
    isolated = {"lane": "isolated_model", "applicable": False,
                "reason": "not needed: the deterministic replay applies to this finding"}
    if not replay.get("applicable"):
        isolated = webretest.isolated(session, recorded, session.store.path)
    elif not replay.get("passed"):
        isolated = {"lane": "isolated_model", "applicable": False,
                    "reason": "the deterministic replay did not pass; the finding falls back to the reviewer gate"}
    return {
        "finding_id": item["id"],
        "replay": replay,
        "isolated": isolated,
        "confirmation": "clean_room_replay" if replay.get("passed") else "reviewer_only",
        "note": "A retest never refutes: it can only confirm or return the finding to the reviewer gate.",
    }


def apply_web_retest(item, result, evidence_id):
    old = item.get("verification") or {}
    replay = {key: value for key, value in (result.get("replay") or {}).items() if key != "evidence_ids"}
    entry = {"evidence_id": evidence_id, "replay": replay,
             "isolated": dict(result.get("isolated") or {}), "confirmation": result.get("confirmation")}
    old["retests"] = [*(old.get("retests") or []), entry]
    old["evidence_ids"] = list(dict.fromkeys([
        *old.get("evidence_ids", []), evidence_id, *((result.get("replay") or {}).get("evidence_ids") or []),
    ]))
    item["verification"] = old
    item["evidence_ids"] = list(dict.fromkeys([*item.get("evidence_ids", []), *old["evidence_ids"]]))


def web_verdict(item, arguments, result):
    verification = item.get("verification") or {}
    if verification.get("test_evidence_id") != arguments["test_evidence_id"] or state(item) == "stale":
        raise ValueError("Use this finding's latest unchanged findings.web_test evidence")
    if result.get("finding_id") != item["id"]:
        raise ValueError("Probe evidence belongs to a different finding")
    interpretation = arguments["interpretation"]
    baseline = verification.get("reproduction")
    if interpretation == "refuted" and baseline:
        raise ValueError("A reproduced web finding must be retested as fixed or remain reproduced/inconclusive; it cannot be relabeled refuted")
    if interpretation == "fixed":
        if not baseline or set(baseline.get("tests", {})) != set(ROLES):
            raise ValueError("A verified web fix requires an earlier reproduced finding with all three probe roles")
        if result["test_hashes"] != baseline["test_hashes"] or result["tests"] != baseline["tests"]:
            raise ValueError("A verified web fix requires the unchanged original reproduction probes")
    cases = result["cases"]
    if interpretation != "inconclusive":
        if any(cases[role].get("outcome") != "passed" for role in ROLES[:2]):
            raise ValueError("Conclusive interpretation requires both passing controls")
        expected = "assertion_failed" if interpretation == "reproduced" else "passed"
        if cases["regression"].get("outcome") != expected:
            raise ValueError("Interpretation contradicts the observed regression probe outcome")
    return {**arguments, "state": interpretation, "note": "Model interpretation of controller-executed web probes; independent confirmation and deployment applicability remain separate."}


def apply_web_result(item, tool, result, evidence_id):
    old = item.get("verification") or {}
    linked = list(dict.fromkeys([*old.get("evidence_ids", []), evidence_id]))
    if tool == "findings.web_test":
        item["verification"] = {
            **old,
            "state": "tested", "test_evidence_id": evidence_id, "evidence_ids": linked,
            "source_hashes": {}, "test_hashes": result["test_hashes"], "source_paths": [],
            "tests": result.get("tests", {}), "support_hashes": {},
            "explanation": "Web probes executed. Inspect controls and regression before recording a verdict.",
        }
    elif tool == "findings.web_verdict":
        if result["state"] == "reproduced" and not old.get("reproduction"):
            old["reproduction"] = {
                "test_evidence_id": old.get("test_evidence_id"),
                "verdict_evidence_id": evidence_id,
                "source_hashes": {}, "test_hashes": old.get("test_hashes", {}),
                "source_paths": [], "tests": old.get("tests", {}),
            }
        old.update(state=result["state"], explanation=result["explanation"], evidence_ids=linked)
        item["verification"] = old
        if result["state"] in {"reproduced", "fixed"}:
            item["status"] = "confirmed"
        elif result["state"] == "refuted":
            item["status"] = "rejected"
    item["evidence_ids"] = list(dict.fromkeys([*item.get("evidence_ids", []), *item["verification"].get("evidence_ids", [])]))


def web_verdict_guidance(item, result, require_review=True):
    verification = item.get("verification") or {}
    guidance = {
        "finding_id": item["id"], "state": state(item),
        "latest_test_evidence_id": verification.get("test_evidence_id"),
        "allowed_interpretations": [],
        "next_step": "Run findings.web_test for this finding with three separate probes; do not invent or borrow an evidence ID.",
    }
    if result is None:
        return guidance
    guidance["outcomes"] = {role: result["cases"][role]["outcome"] for role in ROLES}
    guidance["probe_arguments"] = {key: result[key] for key in ("finding_id", "hypothesis", "expected_secure_behavior", "probes")}
    for interpretation in ("reproduced", "refuted", "fixed", "inconclusive"):
        try:
            web_verdict(item, {"finding_id": item["id"], "test_evidence_id": verification.get("test_evidence_id"), "interpretation": interpretation, "explanation": "Controller eligibility check"}, result)
        except ValueError:
            continue
        guidance["allowed_interpretations"].append(interpretation)
    if guidance["allowed_interpretations"] == ["inconclusive"]:
        guidance["next_step"] = "Inspect the failing probe diagnostics, repair the actual probe/credential/environment issue and rerun findings.web_test, or record inconclusive with the latest evidence ID."
    elif guidance["allowed_interpretations"]:
        guidance["next_step"] = "Inspect the probe outcomes, then use the exact latest_test_evidence_id with an eligible interpretation. Eligibility is not proof." + (" Conclusive verdicts still require bound reviewer approval." if require_review else " Model reviews were disabled by the operator; runtime gates still apply.")
    return guidance


def ensure_web_review(item, arguments, result, evidence_path, record_result, check, on_progress):
    context = {
        "finding": {key: item[key] for key in ("id", "asset", "title", "explanation", "remediation")},
        "proposed_verdict": arguments["interpretation"],
        "explanation": arguments["explanation"],
        "test_evidence_id": arguments["test_evidence_id"],
        "runtime": result,
        "mode": "web_probes",
    }
    if arguments["interpretation"] == "fixed":
        baseline = item["verification"]["reproduction"]
        original = approved_review(item, "reproduced", baseline["test_evidence_id"])
        if not original:
            raise ValueError("The original reproduction has no approved reviewer finding assessment")
        before = read_evidence(evidence_path, baseline["test_evidence_id"])["data"]["result"]
        context["before"] = {
            "finding": context["finding"], "proposed_verdict": "reproduced",
            "runtime": before, "test_evidence_id": baseline["test_evidence_id"],
        }
    context = clean(context)
    fingerprint = hashlib.sha256(json.dumps(context, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    metadata = {
        "finding_id": item["id"], "phase": "fix" if arguments["interpretation"] == "fixed" else "finding",
        "proposed_verdict": arguments["interpretation"],
        "test_evidence_id": arguments["test_evidence_id"], "context_sha256": fingerprint,
    }
    cached = approved_review(item, arguments["interpretation"])
    if cached and cached["context_sha256"] == fingerprint:
        read_evidence(evidence_path, cached["evidence_id"])
        return cached["evidence_id"]
    if finding_review.REVIEWER is None:
        raise ValueError("No reviewer role is configured. Set one with: argo models --set-role reviewer PROFILE")
    on_progress(status=reviewer_label() + " · " + metadata["phase"] + " review", text=item["title"], provisional=True)
    payload, encoding = review_payload(context)
    instructions = REVIEW_SYSTEM + ("\n" + SHARED_CONTEXT if encoding != "json" else "")
    instructions += "\nReturn ONLY a JSON object matching this exact schema; do not infer the field names:\n" + json.dumps(REVIEW_SCHEMA)
    messages = [{"role": "system", "content": instructions}, {"role": "user", "content": payload}]
    try:
        answer = {"model": reviewer_model(), "status": "complete", **review_response(
            finding_review.REVIEWER, messages, REVIEW_SCHEMA, check,
            on_text=lambda text: on_progress(text=text, provisional=True),
            on_reasoning=lambda text: on_progress(reasoning=text),
            on_status=lambda text: on_progress(status=text),
        )}
    except (httpx.HTTPError, OSError, RuntimeError, ValueError, ValidationError) as exc:
        message = str(exc) if type(exc) is ValueError else review_error(exc)
        answer = {"model": reviewer_model(), "status": "failed", "decision": "insufficient_context", "summary": message, "error": message}
    check()
    answer.update(
        finding_review=metadata, review_context=context,
        review_input={"encoding": encoding, "sha256": hashlib.sha256(payload.encode()).hexdigest(), "estimated_input_tokens": estimate_tokens(messages)},
    )
    identity = record_result(answer)
    on_progress(text=review_text(answer), provisional=False, error=answer["status"] == "failed")
    if answer["status"] != "complete" or answer["decision"] != "agree":
        concerns = " ".join(answer.get("remaining_concerns", []))
        raise ValueError(reviewer_label() + " " + metadata["phase"] + " review did not approve (evidence " + identity + "): " + answer["summary"] + " " + concerns)
    return identity
