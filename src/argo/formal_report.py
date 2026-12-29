"""Formal, client-facing reports generated directly from Argo run reports.

The raw ``report.md``/``report.json`` files are the machine-readable record.
This module turns one or more of them -- in chronological order -- into a
single formal document in Markdown and/or PDF, without re-running any scan.
When several runs cover the same finding (scan, then successive verify
blocks), the latest terminal verdict wins: a ``pending`` placeholder never
overwrites a ``reproduced``/``refuted``/``inconclusive`` result.
"""

import json
import textwrap
from collections import Counter
from pathlib import Path

from argo.evidence import clean

TERMINAL = ("reproduced", "refuted", "inconclusive")
ORDER = ("reproduced", "refuted", "inconclusive", "pending")
LABELS = {
    "reproduced": "Confirmed (reproduced)",
    "refuted": "Refuted",
    "inconclusive": "Inconclusive",
    "pending": "Pending verification",
}


def verdict_of(finding):
    verification = finding.get("verification") or {}
    state = str(verification.get("state") or "").lower()
    if state in ORDER:
        return state
    status = str(finding.get("status") or "").lower()
    return {"confirmed": "reproduced", "rejected": "refuted"}.get(status, "pending")


def load_report(run_path):
    path = Path(run_path)
    if path.is_file():
        return json.loads(path.read_text())
    return json.loads((path / "report.json").read_text())


def merge_reports(reports):
    """Merge reports in chronological order, latest terminal verdict wins."""
    merged = {}
    order = []
    run_ids = []
    engagement_id = None
    origins = []
    scans = []
    for report in reports:
        report = clean(report)
        run_ids.append(report.get("run_id"))
        engagement_id = engagement_id or report.get("engagement_id")
        web = report.get("web") or {}
        for origin in web.get("origins") or []:
            if origin not in origins:
                origins.append(origin)
        for scan in web.get("scans") or []:
            if scan not in scans:
                scans.append(scan)
        entries = [(item, item.get("verified_in_run")) for item in report.get("inherited_findings") or []]
        entries += [(item, report.get("run_id")) for item in report.get("findings") or []]
        for finding, source in entries:
            key = finding.get("id")
            if not key:
                continue
            if key not in merged:
                merged[key] = dict(finding)
                merged[key]["_seen_in"] = [source]
                merged[key]["_verdict_in"] = source if verdict_of(finding) in TERMINAL else None
                order.append(key)
                continue
            if source in merged[key].get("_seen_in", []):
                continue
            current = merged[key]
            current.setdefault("_seen_in", []).append(source)
            new_verdict, old_verdict = verdict_of(finding), verdict_of(current)
            if new_verdict in TERMINAL or (new_verdict != "pending" and old_verdict == "pending"):
                current.update(finding)
                current["_seen_in"] = [r for r in current.get("_seen_in", []) if r]
                current["_verdict_in"] = source
    findings = []
    for key in order:
        item = merged[key]
        item["verdict"] = verdict_of(item)
        findings.append(item)
    return {
        "engagement_id": engagement_id or "argo",
        "run_ids": run_ids,
        "origins": origins,
        "scans": scans,
        "findings": findings,
        "coverage_gaps": sorted({gap for r in reports for gap in (r.get("coverage_gaps") or [])}),
    }


def _counts(findings):
    by_verdict = Counter(f["verdict"] for f in findings)
    by_severity = Counter(str(f.get("severity") or "unknown").lower() for f in findings)
    return by_verdict, by_severity


def _severity_rank(severity):
    return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(str(severity).lower(), 5)


def _sorted(findings, verdict):
    return sorted(
        (f for f in findings if f["verdict"] == verdict),
        key=lambda f: (_severity_rank(f.get("severity")), str(f.get("asset") or ""), str(f.get("title") or "")),
    )


def _with_verdicts(data):
    data = clean(data)
    normalized = dict(data)
    normalized["findings"] = [{**f, "verdict": f.get("verdict") or verdict_of(f)} for f in data.get("findings") or []]
    return normalized


def render_markdown(data, title=None):
    data = _with_verdicts(data)
    findings = data.get("findings") or []
    by_verdict, by_severity = _counts(findings)
    lines = [
        f"# {title or 'Argo Security Report'}",
        "",
        f"**Engagement:** `{data.get('engagement_id')}`",
        "",
        f"**Run(s):** {', '.join(f'`{r}`' for r in data.get('run_ids') or [])}",
        "",
        f"**Scope:** {', '.join(f'`{o}`' for o in data.get('origins') or []) or 'not recorded'}",
        "",
        f"**Scanners:** {', '.join(data.get('scans') or []) or 'not recorded'}",
        "",
        "## Executive summary",
        "",
        f"Findings: **{len(findings)}** — "
        + ", ".join(f"{by_verdict.get(v, 0)} {LABELS[v].lower()}" for v in ORDER),
        "",
        "By severity: " + ", ".join(f"{k}: {by_severity[k]}" for k in sorted(by_severity, key=_severity_rank)),
        "",
        "Confirmed findings were reproduced against the live target with the "
        "recorded probes and reviewer assessment. Refuted findings did not "
        "reproduce at verification time. Inconclusive findings could not be "
        "decided with the evidence the probes expose. Pending findings were "
        "not verified in the supplied runs.",
        "",
        "## Findings",
        "",
        "| # | Severity | Verdict | Title | Asset |",
        "|---:|---|---|---|---|",
    ]
    for index, finding in enumerate(findings, 1):
        lines.append(
            f"| {index} | {str(finding.get('severity') or '').upper()} | {LABELS.get(finding['verdict'], finding['verdict'])} "
            f"| {finding.get('title') or ''} | `{finding.get('asset') or ''}` |"
        )
    for verdict in ORDER:
        group = _sorted(findings, verdict)
        if not group:
            continue
        lines += ["", f"## {LABELS[verdict]} ({len(group)})", ""]
        for finding in group:
            lines += [
                f"### {finding.get('title') or ''}",
                "",
                f"**Severity:** {str(finding.get('severity') or '').upper()} · "
                f"**Verdict:** {LABELS.get(verdict, verdict)} · **Asset:** `{finding.get('asset') or ''}`",
                "",
            ]
            if finding.get("rule"):
                lines.append(f"**Rule:** `{finding['rule']}`")
            if finding.get("cwe"):
                lines.append(f"**CWE:** {finding['cwe']}")
            if finding.get("_verdict_in"):
                lines.append(f"**Verified in run:** `{finding['_verdict_in']}`")
            lines.append("")
            if finding.get("explanation"):
                lines += [str(finding["explanation"]), ""]
            verification = finding.get("verification") or {}
            if verification.get("explanation"):
                lines += [f"**Verification:** {verification['explanation']}", ""]
            if finding.get("remediation"):
                lines += [f"**Remediation:** {finding['remediation']}", ""]
            if finding.get("evidence_ids"):
                lines += ["**Evidence:** " + ", ".join(f"`{e[:12]}`" for e in finding["evidence_ids"]), ""]
    if data.get("coverage_gaps"):
        lines += ["## Coverage and limitations", ""]
        lines += [f"- {gap}" for gap in data["coverage_gaps"]]
        lines.append("")
    lines += [
        "## Method note",
        "",
        "Verdicts are derived only from the supplied Argo `report.json` files; "
        "no new scan was run to produce this document. Evidence identifiers "
        "refer to the evidence store of the run that produced each verdict.",
        "",
    ]
    return "\n".join(lines)


def _blocks(data, title):
    """(level, text) blocks shared by the Markdown and PDF renderers."""
    data = _with_verdicts(data)
    findings = data.get("findings") or []
    by_verdict, by_severity = _counts(findings)
    blocks = [
        (1, title or "Argo Security Report"),
        (2, f"Engagement: {data.get('engagement_id')}"),
        (2, "Runs: " + ", ".join(data.get("run_ids") or [])),
        (2, "Scope: " + ", ".join(data.get("origins") or []) or "Scope: not recorded"),
        (2, "Scanners: " + ", ".join(data.get("scans") or []) or "Scanners: not recorded"),
        (1, "Executive summary"),
        (0, f"Findings: {len(findings)} - " + ", ".join(f"{by_verdict.get(v, 0)} {LABELS[v].lower()}" for v in ORDER)),
        (0, "By severity: " + ", ".join(f"{k}: {by_severity[k]}" for k in sorted(by_severity, key=_severity_rank))),
        (0, "Confirmed findings were reproduced against the live target. Refuted findings did not reproduce at verification time. Inconclusive findings could not be decided with the evidence the probes expose."),
    ]
    for verdict in ORDER:
        group = _sorted(findings, verdict)
        if not group:
            continue
        blocks.append((1, f"{LABELS[verdict]} ({len(group)})"))
        for finding in group:
            blocks.append((2, str(finding.get("title") or "")))
            blocks.append((0, f"Severity: {str(finding.get('severity') or '').upper()}  |  Asset: {finding.get('asset') or ''}"))
            if finding.get("rule"):
                blocks.append((0, f"Rule: {finding['rule']}"))
            if finding.get("cwe"):
                blocks.append((0, f"CWE: {finding['cwe']}"))
            if finding.get("explanation"):
                blocks.append((0, str(finding["explanation"])))
            verification = finding.get("verification") or {}
            if verification.get("explanation"):
                blocks.append((0, "Verification: " + str(verification["explanation"])))
            if finding.get("remediation"):
                blocks.append((0, "Remediation: " + str(finding["remediation"])))
            if finding.get("evidence_ids"):
                blocks.append((0, "Evidence: " + ", ".join(e[:12] for e in finding["evidence_ids"])))
    if data.get("coverage_gaps"):
        blocks.append((1, "Coverage and limitations"))
        blocks += [(0, "- " + gap) for gap in data["coverage_gaps"]]
    blocks += [
        (1, "Method note"),
        (0, "Verdicts are derived only from the supplied Argo report.json files; no new scan was run to produce this document."),
    ]
    return blocks


def _pdf_escape(text):
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_pdf(data, title=None):
    """Minimal dependency-free PDF (Helvetica, A4) from the same blocks."""
    data = clean(data)
    pages = []
    lines = []
    y = 780.0
    for level, text in _blocks(data, title):
        size = {1: 16, 2: 12}.get(level, 10)
        width = 96 if level == 0 else 100
        wrapped = textwrap.wrap(str(text), width=width) or [""]
        for chunk in wrapped:
            if y < 60:
                pages.append(lines)
                lines, y = [], 780.0
            lines.append(f"BT /F{1 if level == 0 else 2} {size} Tf 56 {y:.1f} Td ({_pdf_escape(chunk)}) Tj ET")
            y -= size + 6
        y -= 8 if level else 2
    pages.append(lines)
    objects = []
    page_ids = []
    for index, page_lines in enumerate(pages):
        content_id = 3 + index * 2
        page_id = 2 + index * 2
        page_ids.append(page_id)
        objects.append(
            (page_id, f"<< /Type /Page /Parent 1 0 R /MediaBox [0 0 595 842] "
             f"/Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents {content_id} 0 R >>")
        )
        stream = "\n".join(page_lines)
        objects.append((content_id, f"<< /Length {len(stream.encode())} >>\nstream\n{stream}\nendstream"))
    objects.append((1, "<< /Type /Catalog /Pages 6 0 R >>"))
    objects.append((6, f"<< /Type /Pages /Kids [{' '.join(f'{i} 0 R' for i in page_ids)}] /Count {len(page_ids)} >>"))
    objects.append((4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"))
    objects.append((5, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"))
    out = bytearray(b"%PDF-1.4\n")
    offsets = {}
    for object_id, body in sorted(objects):
        offsets[object_id] = len(out)
        out += f"{object_id} 0 obj\n{body}\nendobj\n".encode()
    xref = len(out)
    out += f"xref\n0 {max(offsets) + 1}\n0000000000 65535 f \n".encode()
    for object_id in range(1, max(offsets) + 1):
        out += f"{offsets.get(object_id, 0):010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {max(offsets) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def generate(run_paths, output_dir, formats=("md",), title=None):
    reports = [load_report(p) for p in run_paths]
    data = merge_reports(reports)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    written = {}
    if "md" in formats:
        path = output_dir / "formal-report.md"
        path.write_text(render_markdown(data, title=title))
        written["md"] = str(path)
    if "pdf" in formats:
        path = output_dir / "formal-report.pdf"
        path.write_bytes(render_pdf(data, title=title))
        written["pdf"] = str(path)
    written["findings"] = len(data["findings"])
    written["engagement_id"] = data["engagement_id"]
    return written
