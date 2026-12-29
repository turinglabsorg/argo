import json
import re
from pathlib import Path

from argo.formal_report import generate, merge_reports, render_markdown, render_pdf, verdict_of


def _finding(state, **overrides):
    item = {
        "id": "abc",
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


def test_latest_terminal_verdict_wins_and_pending_never_overwrites():
    merged = merge_reports(
        [
            _report("1" * 32, [_finding("pending")]),
            _report("2" * 32, [_finding("reproduced")]),
            _report("3" * 32, [_finding("pending")]),
        ]
    )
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
    assert (
        "# Formal test" in md
        and "Confirmed (reproduced)" in md
        and "Pending verification" not in md.split("## Findings")[1].split("###")[0]
    )
    pdf = Path(result["pdf"]).read_bytes()
    assert pdf.startswith(b"%PDF-1.4") and b"%%EOF" in pdf and b"Formal test" in pdf


def test_render_markdown_escapes_counts():
    md = render_markdown(_report("x", [_finding("refuted"), _finding("inconclusive", id="def")]))
    assert "Refuted (1)" in md and "Inconclusive (1)" in md


def test_inherited_findings_from_a_later_block_keep_their_source_run():
    inherited = _finding("reproduced", id="cafebabe12345678")
    inherited["verified_in_run"] = "4" * 32
    merged = merge_reports(
        [
            _report("5" * 32, [_finding("pending", id="cafebabe12345678")], inherited_findings=[inherited]),
        ]
    )
    assert [f["verdict"] for f in merged["findings"]] == ["reproduced"]
    assert merged["findings"][0]["_verdict_in"] == "4" * 32
    assert "Verified in run:** `" + "4" * 32 + "`" in render_markdown(merged)


def _pdf_objects(pdf):
    pattern = rb"(?ms)^(\d+) 0 obj\n(.*?)\nendobj\n"
    return {int(match.group(1)): match.group(2) for match in re.finditer(pattern, pdf)}


def test_pdf_multi_page_object_ids_are_unique_and_resolved():
    findings = [
        _finding("reproduced", id=f"f{index}", title=f"Finding {index}", explanation="Detail " * 60)
        for index in range(12)
    ]
    pdf = render_pdf(_report("c" * 32, findings), title="Long formal report")
    objects = _pdf_objects(pdf)
    assert sorted(objects) == list(range(1, len(objects) + 1))
    page_objects = [body for body in objects.values() if b"/Type /Page " in body]
    assert len(page_objects) > 2
    for body in page_objects:
        content_id = int(re.search(rb"/Contents (\d+) 0 R", body).group(1))
        assert objects[content_id].startswith(b"<< /Length ")
        assert b"stream" in objects[content_id]
        assert objects[int(re.search(rb"/F1 (\d+) 0 R", body).group(1))].startswith(b"<< /Type /Font ")
        assert objects[int(re.search(rb"/F2 (\d+) 0 R", body).group(1))].startswith(b"<< /Type /Font ")
    pages_body = next(body for body in objects.values() if b"/Type /Pages" in body)
    assert b"/Count %d >>" % len(page_objects) in pages_body


def test_pdf_text_is_single_byte_winansi():
    pdf = render_pdf(_report("d" * 32, [_finding("reproduced", explanation="Parola — città — 100 %")]))
    assert b"\x97" in pdf
    assert "—".encode() not in pdf
    render_pdf(_report("e" * 32, [_finding("reproduced", explanation="emoji \U0001f600")]))


def test_engagement_name_comes_from_the_web_engagement():
    named = _report("f" * 32, [_finding("pending")], engagement_id="isolated-agent")
    named["web"] = {"engagement": "ragusapass-active-2026-12-29", "origins": [], "scans": []}
    assert merge_reports([named])["engagement_id"] == "ragusapass-active-2026-12-29"
    assert merge_reports([_report("g" * 32, [_finding("pending")])])["engagement_id"] == "eng-1"


def test_gaps_contradicted_by_the_merged_runs_disappear():
    scans_not_run = (
        "Active web scans not executed in this run: nuclei, zap. Their coverage is absent, not clean."
    )
    unresolved = "Runtime verification unresolved for 1/2 findings: abc (pending)"
    reports = [
        _report("h" * 32, [_finding("reproduced")], coverage_gaps=[scans_not_run, unresolved]),
        _report("i" * 32, [_finding("reproduced")], web={"origins": [], "scans": ["web.nuclei", "web.zap"]}),
    ]
    gaps = merge_reports(reports)["coverage_gaps"]
    assert scans_not_run not in gaps
    assert unresolved not in gaps


def test_unresolved_gap_keeps_only_findings_still_pending():
    gap = "Runtime verification unresolved for 2/2 findings: abc (pending), def (pending)"
    reports = [
        _report("j" * 32, [_finding("reproduced"), _finding("pending", id="def")], coverage_gaps=[gap]),
    ]
    gaps = merge_reports(reports)["coverage_gaps"]
    assert gaps == ["Runtime verification unresolved for these findings: def (pending)"]


def test_pdf_lines_stay_inside_the_printable_width():
    long_title = "RagusaPass web security validation and remediation record " * 2
    runs = {
        "run_ids": ["a" * 32, "b" * 32],
        "engagement_id": "e",
        "origins": ["https://app.example"],
        "scans": [],
    }
    data = merge_reports([_report("k" * 32, [_finding("reproduced")], **runs)])
    pdf = render_pdf(data, title=long_title)
    factor = {b"1": 0.52, b"2": 0.56}
    drawn = re.findall(rb"BT /F(\d) (\d+) Tf 56 [\d.]+ Td \((.*)\) Tj ET", pdf)
    assert drawn
    for font, size, text in drawn:
        assert len(text) * factor[font] * int(size) <= 483, text[:60]


def test_scanner_html_prose_is_printed_as_text():
    finding = _finding(
        "reproduced",
        explanation="<p>Header is permissive.</p> ZAP 10055.",
        remediation="<p>Set an allowlist.</p>",
    )
    md = render_markdown(_report("l" * 32, [finding]))
    pdf = render_pdf(_report("l" * 32, [finding]))
    assert "<p>" not in md.split("## Findings")[1]
    assert "Header is permissive. ZAP 10055." in md
    assert "**Remediation:** Set an allowlist." in md
    assert b"<p>" not in pdf


def test_confirmation_line_only_belongs_to_confirmed_findings():
    confirmed = _finding(
        "reproduced",
        verification={
            "state": "reproduced",
            "explanation": "Probe evidence.",
            "reviews": [{"status": "complete", "decision": "agree", "proposed_verdict": "reproduced"}],
        },
    )
    refuted = _finding(
        "refuted", id="def", verification={"state": "refuted", "explanation": "Not reproduced."}
    )
    md = render_markdown(_report("m" * 32, [confirmed, refuted]))
    confirmed_block, refuted_block = md.split("## Refuted (1)")
    assert "**Confirmation:** Confirmed by reviewer only" in confirmed_block
    assert "Confirmation" not in refuted_block
    pdf = render_pdf(_report("m" * 32, [confirmed, refuted]))
    assert b"Confirmation: Confirmed by reviewer only" in pdf
