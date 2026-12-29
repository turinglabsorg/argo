import hashlib
import json
import re
from pathlib import Path

from argo.contracts import Finding
from argo.evidence import clean, read_evidence
from argo.finding_review import apply_review
from argo.finding_validation import RESOLVED, apply_result, selected_finding, state
from argo.workspace import validate_path

FINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string", "minLength": 1, "maxLength": 200},
        "path": {"type": "string", "minLength": 1, "maxLength": 240},
        "line": {"type": ["integer", "null"], "minimum": 1},
        "severity": {"enum": ["info", "low", "medium", "high", "critical"]},
        "explanation": {"type": "string", "minLength": 1, "maxLength": 3000},
        "remediation": {"type": "string", "minLength": 1, "maxLength": 2000},
        "evidence_ids": {"type": "array", "minItems": 1, "maxItems": 10, "uniqueItems": True, "items": {"type": "string", "pattern": "^[a-f0-9]{64}$"}},
    },
    "required": ["title", "path", "severity", "explanation", "remediation", "evidence_ids"],
    "additionalProperties": False,
}


def proposed_finding(value, evidence_id, rule="agent.observation"):
    if not isinstance(value, dict):
        raise ValueError("Finding must be an object")
    asset = value.get("path", value.get("file", ""))
    title = value.get("title", value.get("issue", value.get("titolo", "")))
    if not isinstance(asset, str) or not isinstance(title, str) or not title.strip():
        raise ValueError("Finding requires a source path and title")
    asset = validate_path(asset.split(",")[0].strip())
    identity = hashlib.sha256(f"{rule}:{asset}:{title}".encode()).hexdigest()[:16]
    explanation = value.get("explanation", value.get("evidenza", title))
    severity = value.get("severity", "info")
    line = value.get("line")
    return Finding(
        id=identity, asset=asset, rule=rule, title=title[:200],
        severity=severity, status="suspected", line=line,
        evidence_ids=list(dict.fromkeys([evidence_id, *value.get("evidence_ids", [])])),
        explanation=str(explanation)[:3000],
        remediation=str(value.get("remediation", "Validate the observation with a controlled runtime test, then select a targeted fix."))[:2000],
        validation="Model or script observation. Tool execution and passing generated tests do not establish exploitability. Severity is unassessed when shown as info.",
    ).model_dump()


def web_findings(result, evidence_id, tool):
    if not isinstance(result, dict) or result.get("status") != "completed":
        return []
    findings = []
    for value in (result.get("findings") or [])[:100]:
        try:
            title = str(value["title"]).strip()[:200]
            asset = str(value["path"]).strip()[:240]
            if not title or not asset:
                continue
            rule = str(value.get("rule") or tool)[:200]
            severity = value.get("severity", "info")
            if severity not in {"info", "low", "medium", "high", "critical"}:
                severity = "info"
            cwe = value.get("cwe")
            identity = hashlib.sha256(f"{rule}:{asset}:{title}".encode()).hexdigest()[:16]
            findings.append(Finding(
                id=identity, asset=asset, rule=rule, title=title, severity=severity, status="suspected",
                cwe=str(cwe)[:40] if cwe else None,
                evidence_ids=[evidence_id],
                explanation=str(value.get("explanation") or title)[:3000],
                remediation=str(value.get("remediation") or "Review the scanner evidence, fix the reported condition, and rerun the scan.")[:2000],
                validation="Active scanner observation recorded through the engagement broker; exploitability is unverified until independently reproduced.",
            ).model_dump())
        except (ValueError, TypeError, KeyError):
            continue
    return clean(findings)


CARRIED_TEXT_FIELDS = ("title", "asset", "rule", "severity", "status", "explanation", "remediation")


def previous_report(state_root, run_id, engagement_id=None):
    """The saved report a verify block continues, read and validated."""
    if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise ValueError("Invalid previous run ID")
    root = Path(state_root) / run_id
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Previous run is unavailable")
    try:
        report = json.loads((root / "report.json").read_text())
    except (OSError, ValueError) as exc:
        raise ValueError("Previous run report is unreadable") from exc
    if report.get("kind") != "isolated_agent":
        raise ValueError("Previous run is not an isolated agent report")
    web = report.get("web") or {}
    if engagement_id is not None and web.get("engagement") != engagement_id:
        raise ValueError("Previous run belongs to a different engagement")
    return report


def previous_findings(report, key="findings"):
    """The findings under one report key, checked for identity and completeness."""
    values = report.get(key)
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > 500:
        raise ValueError("Previous run findings are invalid")
    checked, seen = [], set()
    for item in values:
        if not isinstance(item, dict):
            raise ValueError("Previous finding must be an object")
        identity = item.get("id")
        if not isinstance(identity, str) or not re.fullmatch(r"[a-f0-9]{16}", identity) or identity in seen:
            raise ValueError("Previous finding has an invalid or duplicate ID")
        if any(not isinstance(item.get(key), str) or not item[key] for key in CARRIED_TEXT_FIELDS):
            raise ValueError("Previous finding is incomplete")
        seen.add(identity)
        checked.append(item)
    return checked


def carried_findings(state_root, run_id, engagement_id=None):
    """Unresolved findings of an earlier saved run in the same state directory.

    A verify block continues the scan and matrix blocks: findings keep their IDs and
    locked claims, while new test evidence and verdicts belong to the new run.
    """
    report = previous_report(state_root, run_id, engagement_id)
    return clean([item for item in previous_findings(report) if state(item) not in RESOLVED])


def settled_findings(state_root, run_id, engagement_id=None):
    """Findings the chain already decided, each with the run that decided it.

    A verify block re-tests only the unresolved findings, so the ones settled by an earlier
    block would vanish from every later report and the last artifact of a chain would
    under-report the engagement. They travel forward read-only: the block reports them with
    the evidence and the source run, and never tests them again.
    """
    report = previous_report(state_root, run_id, engagement_id)
    settled, seen = [], set()
    for item in previous_findings(report, "inherited_findings"):
        source = item.get("verified_in_run")
        if not isinstance(source, str) or not re.fullmatch(r"[a-f0-9]{32}", source):
            raise ValueError("Inherited finding has no source run")
        if item["id"] in seen:
            continue
        seen.add(item["id"])
        settled.append(clean(item))
    for item in previous_findings(report):
        if item["id"] in seen or state(item) not in RESOLVED:
            continue
        seen.add(item["id"])
        settled.append(clean({**item, "verified_in_run": report.get("run_id")}))
    return settled


def validate_inherited(inherited):
    """Findings inherited from earlier blocks, kept read-only and never re-tested."""
    if inherited is None:
        return []
    if not isinstance(inherited, list) or len(inherited) > 500:
        raise ValueError("inherited_findings must be a list of at most 500 findings")
    checked, seen = [], set()
    for item in inherited:
        if not isinstance(item, dict):
            raise ValueError("Inherited finding must be an object")
        identity = item.get("id")
        if not isinstance(identity, str) or not re.fullmatch(r"[a-f0-9]{16}", identity) or identity in seen:
            raise ValueError("Inherited finding has an invalid or duplicate ID")
        if any(not isinstance(item.get(key), str) or not item[key] for key in CARRIED_TEXT_FIELDS):
            raise ValueError("Inherited finding is incomplete")
        source = item.get("verified_in_run")
        if not isinstance(source, str) or not re.fullmatch(r"[a-f0-9]{32}", source):
            raise ValueError("Inherited finding has no source run")
        if state(item) not in RESOLVED:
            raise ValueError("Inherited findings must already be decided")
        seen.add(identity)
        checked.append(clean(item))
    return checked


def inherited_lines(inherited):
    """Report sections for the findings earlier blocks of the same chain already decided.

    The source run travels with every entry, so a reader of the last artifact of a chain
    knows the block did not confirm anything by itself.
    """
    if not inherited:
        return []
    sections = (
        ("Confirmed earlier in this engagement", ("reproduced", "fixed")),
        ("Refuted earlier in this engagement", ("refuted",)),
        ("Inconclusive earlier in this engagement", ("inconclusive",)),
    )
    lines = []
    for heading, states in sections:
        items = [item for item in inherited if state(item) in states]
        if not items:
            continue
        lines += ["### " + heading, ""]
        for item in items:
            lines += [
                "#### " + item["title"], "",
                f"{state(item)} · {item['severity']} · {item['asset']}", "",
                item["explanation"], "",
                "Remediation: " + item["remediation"], "",
                "Evidence: " + ", ".join(item["evidence_ids"]) + " (stored in the run below)", "",
                f"Verified in run: `{item['verified_in_run']}`. Settled by an earlier block of this engagement and not retested here.", "",
            ]
    return lines


def tool_findings(data, evidence_id):
    tool = data.get("action", {}).get("tool")
    result = data.get("result", {})
    if not isinstance(result, dict):
        return []
    if tool == "security.review":
        values = result.get("suspected_findings", [])
    elif tool == "security.cves":
        return [Finding(
            id=item["id"], asset=validate_path(item["package"]["path"]), rule="agent.cve",
            title=f"{', '.join(item['cve_ids']) or item['advisory_id']}: {item['package']['name']}@{item['package']['version']}"[:200],
            severity=item["severity"], status="suspected", evidence_ids=[evidence_id],
            explanation=(item["match"] + ". " + item["summary"] + "\n" + item["details"])[:3000],
            remediation="Review applicability and the upstream advisory. Reported fixed versions: " + (", ".join(item["fixed_versions"]) or "consult the advisory") + ". Verify compatibility and rerun regression tests.",
            validation="CVE candidate; runtime reachability and exploitability are unverified. Source freshness: " + item["freshness"],
            advisory_ids=list(dict.fromkeys([item["advisory_id"], *item["cve_ids"]])),
        ).model_dump() for item in result.get("candidates", [])]
    elif tool == "findings.record":
        values = result.get("findings", [])
    elif tool in {"web.nuclei", "web.zap", "web.matrix"}:
        return web_findings(result, evidence_id, tool)
    elif tool == "python.run" and result.get("exit_code") == 0:
        try:
            output = json.loads(result.get("stdout", ""))
        except (ValueError, TypeError):
            return []
        values = output.get("findings", []) if isinstance(output, dict) else []
    else:
        return []
    if not isinstance(values, list):
        return []
    findings = []
    for value in values[:100]:
        try:
            # Only the executed tool record supplies evidence; its text cannot cite other records.
            value = {**value, "evidence_ids": []}
            if value.get("verdict") == "mitigato":
                continue
            findings.append(proposed_finding(value, evidence_id, "agent." + tool))
        except (ValueError, TypeError):
            continue
    return clean(findings)


def merge_findings(existing, additional):
    merged = {item["id"]: item for item in existing}
    for item in additional:
        if item["id"] in merged:
            item = {**item, "evidence_ids": list(dict.fromkeys([*merged[item["id"]]["evidence_ids"], *item["evidence_ids"]])), "assessments": merged[item["id"]].get("assessments", []) + item.get("assessments", [])}
            item["verification"] = merged[item["id"]].get("verification", item.get("verification"))
            if (item["verification"].get("test_evidence_id") or item["verification"].get("reviews")) and any(item[key] != merged[item["id"]][key] for key in ("asset", "title", "explanation", "remediation")):
                item["verification"] = {**item["verification"], "state": "stale", "explanation": "The tested claim changed. Retest under the current review policy."}
            if item["rule"] == "agent.cve":
                item["validation"] = merged[item["id"]]["validation"]
        merged[item["id"]] = item
    return list(merged.values())


def apply_cve_reviews(findings, result, evidence_id):
    indexed = {item["id"]: item for item in findings}
    for assessment in result.get("cve_assessments", []):
        if assessment["candidate_id"] not in indexed:
            continue
        item = indexed[assessment["candidate_id"]]
        value = {key: assessment[key] for key in ("assessment", "reason", "prerequisites", "test_plan")}
        value.update(model=result["model"], evidence_id=evidence_id)
        item.setdefault("assessments", []).append(value)
        item["evidence_ids"] = list(dict.fromkeys([*item["evidence_ids"], evidence_id]))
        previous_runtime = item.get("validation", "").partition("\n\nRuntime evidence attached.")
        item["validation"] = "Model applicability assessments; exploitability remains unverified.\n" + "\n\n".join(
            f"{review['model']}: {review['assessment']}\n{review['reason']}\nPrerequisites: {review['prerequisites']}\nLocal test: {review['test_plan']}"
            for review in item["assessments"]
        )
        if previous_runtime[1]:
            item["validation"] += previous_runtime[1] + previous_runtime[2]
    return list(indexed.values())


def load_agent_findings(path, report):
    if report.get("kind") != "isolated_agent" or report.get("findings"):
        return report.get("findings", [])
    findings = []
    for event in report.get("tools", []):
        tool = event.get("tool")
        mutating = tool in {"code.edit", "python.run", "python.tests", "node.tests", "project.tests", "findings.test"}
        if not mutating and tool not in {"security.review", "security.cves", "findings.record", "findings.verdict", "findings.defer"}:
            continue
        identity = event["evidence_id"]
        record = read_evidence(path, identity)
        if record.get("kind") != "agent_tool":
            continue
        if mutating:
            invalidated = record["data"].get("verification_invalidated")
            for item in findings:
                if (item.get("verification") or {}).get("test_evidence_id") and (invalidated is None or item["id"] in invalidated):
                    explanation = "Recovered validation preceded a potentially mutating tool. Retest the current workspace." if invalidated is None else "Source or associated tests changed after validation. Run findings.test again."
                    item["verification"].update(state="stale", explanation=explanation)
        if record.get("kind") == "agent_tool":
            findings = merge_findings(findings, tool_findings(record["data"], identity))
            if event.get("tool") == "security.review":
                findings = apply_cve_reviews(findings, record["data"]["result"], identity)
                apply_review(findings, record["data"]["result"], identity)
            if event.get("tool") in {"findings.test", "findings.verdict", "findings.defer"}:
                result = record["data"]["result"]
                apply_result(selected_finding(findings, result["finding_id"]), event["tool"], result, identity)
    return findings
