"""Standalone re-verification scripts for findings in a run report.

Every finding gets an entry in the run's ``verification/`` directory. Web
findings with locked ``findings.web_test`` probes get a stdlib-only Python
script that re-runs exactly those three probes (positive control, negative
control, regression) against the live target and reports CONFIRMED /
REFUTED / INCONCLUSIVE with the same eligibility rules as ``web_verdict``:
both controls must pass before the regression probe can decide. Scripts
never embed credentials: non-anonymous roles read a bearer token from an
environment variable named ``ARGO_VERIFY_<ROLE>_TOKEN``. Other findings
get a script that states plainly that they cannot be re-verified this way
and what evidence would be needed instead.

Scripts are generated from the locked test evidence of the run, not from
model text, so a fix is retested with byte-identical probes.
"""

import json
import re
from pathlib import Path

from argo.contracts import SUPPORTED_HTTP_METHODS
from argo.evidence import read_evidence, write_private

ROLES = ("positive_control", "negative_control", "regression")
SAFE_METHODS = set(SUPPORTED_HTTP_METHODS)
DENIED_STATUSES = (401, 403, 404)


def _slug(finding_id):
    return re.sub(r"[^a-f0-9]", "", finding_id)[:16] or "finding"


def probe_spec_from_evidence(run_dir, test_evidence_id):
    """Return the locked probes of a findings.web_test evidence record."""
    record = read_evidence(Path(run_dir), test_evidence_id)
    result = record["data"]["result"]
    probes = result.get("probes") or {}
    if set(probes) != set(ROLES):
        raise ValueError("web_test evidence does not hold all three locked probes")
    for role in ROLES:
        probe = probes[role]
        if probe.get("method") not in SAFE_METHODS or not str(probe.get("url", "")).startswith(("http://", "https://")):
            raise ValueError(f"probe {role} is not a supported http(s) probe")
    return probes


def _script_header(finding, probes):
    lines = [
        "#!/usr/bin/env python3",
        '"""Re-verify Argo finding %s: %s' % (finding["id"], finding.get("title", "")),
        "",
        "Locked probes from the original findings.web_test evidence (sha256-verified",
        "against the report's test_hashes by Argo). Exit 0 = REFUTED (secure behavior",
        "observed), 1 = CONFIRMED (regression probe failed, controls passed),",
        "2 = INCONCLUSIVE (controls failed or request error).",
        "Non-anonymous roles: set ARGO_VERIFY_<ROLE>_TOKEN (bearer) before running.",
        '"""',
        "import json, os, sys, urllib.error, urllib.request",
        "",
        "FINDING_ID = %r" % finding["id"],
        "PROBES = %s" % json.dumps(probes, indent=2, sort_keys=True),
        "TIMEOUT = 15",
    ]
    return "\n".join(lines) + "\n"


_SCRIPT_BODY = '''

def status_class(status):
    if 200 <= status < 300:
        return "allowed"
    if status in (401, 403, 404):
        return "denied"
    return "other"


def json_fields(body):
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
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
            stack.append(current)
        depth += 1
    return found


def request(probe):
    body = probe.get("body")
    req = urllib.request.Request(
        probe["url"], data=body.encode("utf-8") if body is not None else None, method=probe["method"]
    )
    if body is not None:
        req.add_header("Content-Type", probe.get("content_type", "application/json"))
    token = os.environ.get("ARGO_VERIFY_" + probe["role"].upper() + "_TOKEN")
    if probe["role"] != "anonymous" and token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
            return response.status, headers, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, headers, exc.read().decode("utf-8", "replace")
    except (OSError, ValueError) as exc:
        return None, {}, str(exc)


def header_failures(probe, headers):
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
    body = (body or "")[:8192]
    failures = []
    for text in probe.get("required_body_contains", ()):
        if text not in body:
            failures.append("missing:" + text)
    for text in probe.get("forbidden_body_contains", ()):
        if text in body:
            failures.append("present:" + text)
    return failures


def outcome(probe, status, headers, body):
    if status is None:
        return "error"
    observed = status_class(status)
    if probe["expect"] == "allowed":
        if observed == "allowed":
            if probe.get("forbidden_fields"):
                present = json_fields(body)
                leaked = [name for name in probe["forbidden_fields"] if present is not None and name in present]
                if leaked:
                    return "assertion_failed"
            if header_failures(probe, headers):
                return "assertion_failed"
            if body_failures(probe, body):
                return "assertion_failed"
            return "passed"
        return "assertion_failed" if observed == "denied" else "error"
    return "passed" if observed == "denied" else ("assertion_failed" if observed == "allowed" else "error")


def main():
    results = {}
    for role in ("positive_control", "negative_control", "regression"):
        probe = PROBES[role]
        status, headers, body = request(probe)
        results[role] = {
            "probe": probe, "status": status, "outcome": outcome(probe, status, headers, body),
            "header_failures": header_failures(probe, headers),
            "body_failures": body_failures(probe, body),
        }
        detail = (" " + ",".join(results[role]["header_failures"] + results[role]["body_failures"])) if (results[role]["header_failures"] or results[role]["body_failures"]) else ""
        print(f"{role}: {probe['method']} {probe['url']} as {probe['role']} expect {probe['expect']} -> {status} ({results[role]['outcome']}{detail})")
    controls_ok = all(results[role]["outcome"] == "passed" for role in ("positive_control", "negative_control"))
    if not controls_ok:
        print("INCONCLUSIVE: a control probe did not pass; the target or credentials changed, re-run the original engagement.")
        return 2
    if results["regression"]["outcome"] == "assertion_failed":
        print("CONFIRMED: controls pass and the regression probe fails - the vulnerable behavior is still observable.")
        return 1
    if results["regression"]["outcome"] == "passed":
        print("REFUTED: all three probes pass - expected secure behavior observed.")
        return 0
    print("INCONCLUSIVE: regression probe returned an unexpected status.")
    return 2


if __name__ == "__main__":
    sys.exit(main())
'''


def _unverifiable_script(finding, reason):
    return (
        "#!/usr/bin/env python3\n"
        '"""Finding %s: %s\n\n'
        "This finding has no locked re-verification probes, so it cannot be\n"
        "re-checked automatically: %s\n"
        "Do not treat this finding as confirmed or refuted on the basis of this\n"
        "script. Re-run the original engagement, or supply the missing evidence.\n"
        '"""\n'
        "import sys\n\n"
        "print(%r)\n"
        "sys.exit(2)\n" % (finding["id"], finding.get("title", ""), reason, reason)
    )


def build_verification(run_dir, findings, run_id):
    """Write verification/ scripts + index for a finished run; return index."""
    target = Path(run_dir) / "verification"
    target.mkdir(mode=0o700, exist_ok=True)
    target.chmod(0o700)
    index = {"run_id": run_id, "findings": []}
    for item in findings:
        entry = {
            "finding_id": item["id"], "title": item.get("title", ""), "rule": item.get("rule", ""),
            "severity": item.get("severity", "info"), "status": item.get("status", "suspected"),
            "script": None, "verifiable": False, "reason": "",
        }
        verification = item.get("verification") or {}
        test_id = verification.get("test_evidence_id")
        if test_id and set(verification.get("tests", {})) == set(ROLES):
            try:
                probes = probe_spec_from_evidence(run_dir, test_id)
            except Exception as exc:  # evidence missing/corrupt: say so, never guess probes
                entry["reason"] = f"locked probes unavailable from evidence {test_id}: {exc}"
            else:
                name = f"verify_{_slug(item['id'])}.py"
                write_private(target / name, _script_header(item, probes) + _SCRIPT_BODY)
                entry.update(script=f"verification/{name}", verifiable=True)
        else:
            entry["reason"] = (
                "no findings.web_test with all three locked probes"
                if not test_id else "verification record holds no complete probe set"
            )
            name = f"verify_{_slug(item['id'])}.py"
            write_private(target / name, _unverifiable_script(item, entry["reason"]))
            entry["script"] = f"verification/{name}"
        index["findings"].append(entry)
    write_private(target / "index.json", json.dumps(index, indent=2) + "\n")
    lines = [
        "# Finding re-verification",
        "",
        f"Run `{run_id}`. Each script re-runs the locked probes recorded by Argo for",
        "one finding and prints CONFIRMED, REFUTED or INCONCLUSIVE. Scripts only use",
        "the declared methods (POST, PUT and PATCH only when the engagement allowed them) and",
        "`ARGO_VERIFY_<ROLE>_TOKEN` (bearer) in the environment. Exit codes:",
        "0 = refuted, 1 = confirmed, 2 = inconclusive / not verifiable.",
        "",
    ]
    for entry in index["findings"]:
        lines.append(
            f"- `{entry['finding_id']}` {entry['title']} ({entry['status']} / {entry['severity']})"
            + (f": `{entry['script']}`" if entry["verifiable"] else f": not verifiable - {entry['reason']} (`{entry['script']}`)")
        )
    lines.append("")
    write_private(target / "README.md", "\n".join(lines))
    return index
