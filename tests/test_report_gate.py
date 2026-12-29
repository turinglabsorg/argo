import json
from pathlib import Path

import pytest

from argo.formal_report import ReportGateError, check_report, generate, merge_reports, render_markdown


def _finding(state="reproduced", **overrides):
    item = {
        "id": "abc123",
        "title": "CSP: Wildcard Directive",
        "severity": "medium",
        "status": "suspected",
        "asset": "https://app.example/",
        "rule": "zap.10055",
        "cwe": "CWE-693",
        "explanation": "Wildcard CSP.",
        "remediation": "Set an explicit allowlist.",
        "evidence_ids": ["e" * 64],
        "verification": {"state": state, "explanation": "Probe evidence."},
    }
    item.update(overrides)
    return item


def _report(run_id, findings, **overrides):
    report = {
        "run_id": run_id,
        "engagement_id": "eng-1",
        "status": "complete",
        "findings": findings,
        "web": {"origins": ["https://app.example"], "scans": ["web.zap"]},
    }
    report.update(overrides)
    return report


def _write(tmp_path, name, report):
    path = tmp_path / name
    path.mkdir()
    (path / "report.json").write_text(json.dumps(report))
    return path


def test_zero_day_without_a_public_identifier_stops_the_export(tmp_path):
    run = _write(tmp_path, "run", _report("a" * 32, [_finding(explanation="A real zero-day in the parser.")]))
    with pytest.raises(ReportGateError) as refused:
        generate([run], tmp_path / "out", formats=("md", "pdf"))
    assert "zero-day" in str(refused.value)
    assert not (tmp_path / "out" / "formal-report.md").exists()
    assert not (tmp_path / "out" / "formal-report.pdf").exists()


@pytest.mark.parametrize(
    "field, value",
    [
        ("references", ["https://nvd.nist.gov/vuln/detail/CVE-2024-12345"]),
        ("title", "CVE-2024-12345 in the parser (zero-day)"),
        ("explanation", "A real zero-day in the parser, assigned CVE-2024-12345."),
        ("remediation", "Vendor advisory on the zero-day: https://example.test/security/advisory-2026-01"),
        ("references", ["ZDI-26-0042"]),
    ],
)
def test_zero_day_passes_when_the_same_finding_cites_a_public_identifier(tmp_path, field, value):
    finding = _finding(explanation="A real zero-day in the parser.")
    finding[field] = value
    run = _write(tmp_path, "run", _report("a" * 32, [finding]))
    result = generate([run], tmp_path / "out", formats=("md",))
    assert result["findings"] == 1 and "gate_override" not in result


def test_an_identifier_in_another_finding_does_not_license_the_claim():
    claimed = _finding(id="first", explanation="A real zero-day in the parser.")
    cited = _finding(id="second", explanation="Known bug.", references=["https://example.test/CVE-2024-12345"])
    problems = check_report({"findings": [claimed, cited], "coverage_gaps": []})
    assert any("first" in problem and "zero-day" in problem for problem in problems)


@pytest.mark.parametrize(
    "text, phrase",
    [
        ("The application is 100% secure.", "100% secure"),
        ("The deployment is fully compliant.", "fully compliant"),
        ("The endpoint is unexploitable.", "unexploitable"),
        ("We found no vulnerabilities.", "no vulnerabilities"),
        ("There is no risk for the customer.", "no risk"),
    ],
)
def test_absolute_claims_are_refused_and_named(text, phrase):
    problems = check_report({"findings": [_finding(explanation=text)], "coverage_gaps": []})
    assert any(phrase in problem for problem in problems)


def test_model_text_and_verification_text_are_gated():
    finding = _finding(verification={"state": "reproduced", "explanation": "The path is fully secure."})
    problems = check_report({"findings": [finding], "coverage_gaps": []})
    assert any("verification" in problem and "fully secure" in problem for problem in problems)


def test_empty_gap_list_is_refused_when_findings_are_unverified(tmp_path):
    run = _write(tmp_path, "run", _report("a" * 32, [_finding("pending")]))
    with pytest.raises(ReportGateError) as refused:
        generate([run], tmp_path / "out", formats=("md",))
    assert "unverified" in str(refused.value) or "not verified" in str(refused.value)


def test_empty_gap_list_is_refused_when_reviews_were_skipped(tmp_path):
    report = _report("a" * 32, [_finding()], reviews="skipped_by_operator")
    run = _write(tmp_path, "run", report)
    with pytest.raises(ReportGateError) as refused:
        generate([run], tmp_path / "out", formats=("md",))
    assert "reviews were skipped" in str(refused.value)


def test_empty_gap_list_is_refused_when_a_finding_has_no_evidence(tmp_path):
    run = _write(tmp_path, "run", _report("a" * 32, [_finding(evidence_ids=[])]))
    with pytest.raises(ReportGateError) as refused:
        generate([run], tmp_path / "out", formats=("md",))
    assert "no evidence" in str(refused.value)


def test_declared_gaps_satisfy_the_gate(tmp_path):
    report = _report(
        "a" * 32,
        [_finding("pending")],
        coverage_gaps=["Runtime verification unresolved for 1/1 findings: abc123 (suspected)"],
        reviews="skipped_by_operator",
        findings_extra=None,
    )
    report["coverage_gaps"].append("Model reviews were skipped by operator choice.")
    run = _write(tmp_path, "run", report)
    result = generate([run], tmp_path / "out", formats=("md",))
    assert "gate_override" not in result


def test_override_is_recorded_in_both_documents(tmp_path):
    run = _write(tmp_path, "run", _report("a" * 32, [_finding(explanation="A zero-day in the parser.")]))
    result = generate([run], tmp_path / "out", formats=("md", "pdf"), override="Customer already knows this bug")
    assert result["gate_override"] and "zero-day" in result["gate_override"][0]
    markdown = Path(result["md"]).read_text()
    assert "## Export override" in markdown and "Customer already knows this bug" in markdown
    pdf = Path(result["pdf"]).read_bytes()
    assert b"Export override" in pdf and b"zero-day" in pdf


def test_a_blank_override_does_not_unlock_the_export(tmp_path):
    run = _write(tmp_path, "run", _report("a" * 32, [_finding(explanation="A zero-day in the parser.")]))
    with pytest.raises(ReportGateError):
        generate([run], tmp_path / "out", formats=("md",), override="   ")


def test_the_gate_reads_the_merged_data_the_renderers_share():
    merged = merge_reports([_report("a" * 32, [_finding(explanation="A zero-day in the parser.")])])
    with pytest.raises(ReportGateError):
        render_markdown(merged)
    assert any("zero-day" in problem for problem in check_report(merged))
