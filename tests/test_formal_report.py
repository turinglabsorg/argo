import json
from pathlib import Path

from argo.formal_report import generate, merge_reports, plain_text, render_markdown, verdict_of


def _finding(state, **overrides):
    item = {
        "id": "abc", "title": "CSP: Wildcard Directive", "severity": "medium",
        "status": "suspected", "asset": "https://app.example/", "rule": "zap.10055",
        "cwe": "CWE-693", "explanation": "<p>Wildcard CSP.</p> ZAP baseline alert 10055 on https://app.example/.",
        "remediation": "<p>Set an explicit allowlist.</p>",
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


def test_plain_text_strips_scanner_html_but_keeps_code_tokens():
    text = plain_text("<p>External stylesheet <link> loading fonts.</p> ZAP baseline alert 90003 on https://x.example/a.js. Passive scanner output; exploitability is unverified until independently reproduced.")
    assert text == "External stylesheet <link> loading fonts."
    assert "<p>" not in text and "ZAP baseline alert" not in text


def test_generate_writes_clean_md_and_pdf(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()
    (first / "report.json").write_text(json.dumps(_report("a" * 32, [_finding("pending")])))
    (second / "report.json").write_text(json.dumps(_report("b" * 32, [_finding("reproduced")])))
    result = generate([first, second], tmp_path / "out", formats=("md", "pdf"), title="Formal test")
    assert result["findings"] == 1
    md = Path(result["md"]).read_text()
    assert "# Formal test" in md and "Confirmed (1)" in md and "Pending" not in md.split("## Findings overview")[1].split("###")[0]
    assert "<p>" not in md and "a" * 32 not in md and "e" * 64 not in md
    assert "Evidence" not in md
    pdf = Path(result["pdf"]).read_bytes()
    assert pdf.startswith(b"%PDF-") and b"%%EOF" in pdf


def test_render_markdown_localizes_labels_and_counts():
    md = render_markdown(_report("x", [_finding("refuted"), _finding("inconclusive", id="def")]), lang="it")
    assert "Segnalazioni" in md and "Confutate (1)" in md and "Non conclusive (1)" in md
    assert "Refuted" not in md and "Confirmed" not in md


def test_generate_uses_translator_for_other_language(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (run / "report.json").write_text(json.dumps(_report("c" * 32, [_finding("reproduced")])))
    translated = {}

    def translator(texts, lang):
        translated.update({text: f"[{lang}] {text}" for text in texts})
        return translated

    result = generate([run], tmp_path / "out", formats=("md",), title="Prova", lang="it", translator=translator)
    md = Path(result["md"]).read_text()
    assert "Wildcard CSP." in md
    assert "[it] CSP: Wildcard Directive" in md
    assert "[it] Probe evidence." in md
    assert "<p>" not in md
