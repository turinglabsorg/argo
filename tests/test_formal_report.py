import json
from pathlib import Path

from argo.formal_report import generate, merge_reports, render_markdown, verdict_of


def _finding(state, **overrides):
    item = {
        "id": "abc", "title": "CSP: Wildcard Directive", "severity": "medium",
        "status": "suspected", "asset": "https://app.example/", "rule": "zap.10055",
        "cwe": "CWE-693", "explanation": "Wildcard CSP.", "remediation": "Set an explicit allowlist.",
        "evidence_ids": ["e" * 64], "verification": {"state": state, "explanation": "Probe evidence."},
    }
    item.update(overrides)
    return item


def _report(run_id, findings, **overrides):
    report = {"run_id": run_id, "engagement_id": "eng-1", "status": "complete",
              "findings": findings, "web": {"origins": ["https://app.example"], "scans": ["web.zap"]}}
    report.update(overrides)
    return report


def test_latest_terminal_verdict_wins_and_pending_never_overwrites():
    merged = merge_reports([
        _report("1" * 32, [_finding("pending")]),
        _report("2" * 32, [_finding("reproduced")]),
        _report("3" * 32, [_finding("pending")]),
    ])
    assert [f["verdict"] for f in merged["findings"]] == ["reproduced"]
    assert merged["findings"][0]["_verdict_in"] == "2" * 32


def test_verdict_mapping_for_controller_reports():
    assert verdict_of({"status": "confirmed"}) == "reproduced"
    assert verdict_of({"status": "rejected"}) == "refuted"
    assert verdict_of({"status": "suspected"}) == "pending"


def test_generate_writes_md_and_pdf(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()
    (first / "report.json").write_text(json.dumps(_report("a" * 32, [_finding("pending")])))
    (second / "report.json").write_text(json.dumps(_report("b" * 32, [_finding("reproduced")])))
    result = generate([first, second], tmp_path / "out", formats=("md", "pdf"), title="Formal test")
    assert result["findings"] == 1
    md = Path(result["md"]).read_text()
    assert "# Formal test" in md and "Confirmed (reproduced)" in md and "Pending verification" not in md.split("## Findings")[1].split("###")[0]
    pdf = Path(result["pdf"]).read_bytes()
    assert pdf.startswith(b"%PDF-1.4") and b"%%EOF" in pdf and b"Formal test" in pdf


def test_render_markdown_escapes_counts():
    md = render_markdown(_report("x", [_finding("refuted"), _finding("inconclusive", id="def")]))
    assert "Refuted (1)" in md and "Inconclusive (1)" in md


def test_inherited_findings_from_a_later_block_keep_their_source_run():
    inherited = _finding("reproduced", id="cafebabe12345678")
    inherited["verified_in_run"] = "4" * 32
    merged = merge_reports([
        _report("5" * 32, [_finding("pending", id="cafebabe12345678")], inherited_findings=[inherited]),
    ])
    assert [f["verdict"] for f in merged["findings"]] == ["reproduced"]
    assert merged["findings"][0]["_verdict_in"] == "4" * 32
    assert "Verified in run:** `" + "4" * 32 + "`" in render_markdown(merged)
