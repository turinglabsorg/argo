"""Formal, client-facing reports generated directly from Argo run reports.

The raw ``report.md``/``report.json`` files are the machine-readable record.
This module turns one or more of them -- in chronological order -- into a
single formal document in Markdown and/or PDF, without re-running any scan.
When several runs cover the same finding (scan, then successive verify
blocks), the latest terminal verdict wins: a ``pending`` placeholder never
overwrites a ``reproduced``/``refuted``/``inconclusive`` result.
"""

import html
import json
import re
import textwrap
from collections import Counter
from pathlib import Path

from argo.confirmation import CLEAN, REVIEWER, confirmation_of, describe
from argo.confirmation import LABELS as CONFIRMATION_LABELS
from argo.evidence import clean

TERMINAL = ("reproduced", "refuted", "inconclusive")
CONFIRMED_VERDICTS = ("reproduced", "fixed")
ORDER = ("reproduced", "refuted", "inconclusive", "pending")
LABELS = {
    "reproduced": "Confirmed (reproduced)",
    "refuted": "Refuted",
    "inconclusive": "Inconclusive",
    "pending": "Pending verification",
}
FINDING_TEXT_FIELDS = ("title", "summary", "explanation", "remediation")
ZERO_DAY = re.compile(r"\bzero[-\s]?day\b|\b0-day\b", re.IGNORECASE)
PUBLIC_IDENTIFIER = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3,}|ZDI-\d{2}-\d{3,}|VU#\d{4,}|MSRC-\d{5,})\b",
    re.IGNORECASE,
)
ADVISORY_URL = re.compile(
    r"https?://[^\s)\]>]*\b(?:advisor(?:y|ies)|bulletin|bulletins)\b[^\s)\]>]*",
    re.IGNORECASE,
)
ABSOLUTE_CLAIMS = (
    re.compile(r"\b(?:100\s*%|100\s*percent)\s*(?:secure|safe|protected|compliant)\b", re.IGNORECASE),
    re.compile(r"\bfully\s+(?:secure|protected|safe|compliant|hardened|covered)\b", re.IGNORECASE),
    re.compile(r"\b(?:completely|totally|entirely)\s+(?:secure|safe|compliant|protected)\b", re.IGNORECASE),
    re.compile(r"\bunexploitable\b", re.IGNORECASE),
    re.compile(r"\b(?:no|zero)\s+(?:known\s+|remaining\s+|other\s+)?vulnerabilit(?:y|ies)\b", re.IGNORECASE),
    re.compile(r"\b(?:no|zero)\s+(?:security\s+)?risk\b", re.IGNORECASE),
    re.compile(r"\b(?:no|nothing)\s+(?:left\s+)?to\s+exploit\b", re.IGNORECASE),
)
GAP_KEYWORDS = {
    "unverified": ("verif", "unresolved", "pending", "not decided", "unevaluated"),
    "evidence": ("evidence", "screenshot", "proof"),
    "reviews": ("review", "skipped", "operator"),
}

SCANS_NOT_RUN = re.compile(
    r"^Active web scans not executed in this run: (?P<names>.+?)\. (?:Its|Their) coverage is absent, not clean\.$"
)
UNRESOLVED = re.compile(r"^Runtime verification unresolved for \d+/\d+ findings: (?P<ids>.+)$")


class ReportGateError(ValueError):
    def __init__(self, problems):
        self.problems = list(problems)
        super().__init__("Formal report refused: " + "; ".join(self.problems))


def plain(text):
    """Scanner prose arrives as HTML fragments; the document prints sentences."""
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", str(text))).split())


def _finding_texts(finding):
    texts = []
    for name in FINDING_TEXT_FIELDS:
        value = finding.get(name)
        if value:
            texts.append((name, str(value)))
    verification = finding.get("verification") or {}
    if isinstance(verification, dict) and verification.get("explanation"):
        texts.append(("verification", str(verification["explanation"])))
    references = finding.get("references") or finding.get("reference")
    if isinstance(references, (list, tuple)):
        joined = " ".join(str(item) for item in references if item)
    else:
        joined = str(references or "")
    if joined.strip():
        texts.append(("references", joined))
    return texts


def _cites_public_identifier(finding):
    corpus = " ".join(text for _, text in _finding_texts(finding))
    return bool(PUBLIC_IDENTIFIER.search(corpus) or ADVISORY_URL.search(corpus))


def required_gaps(data):
    """Coverage limitations the report must print, whatever the run declared."""
    findings = data.get("findings") or []
    requirements = []
    unverified = [f for f in findings if (f.get("verdict") or verdict_of(f)) == "pending"]
    if unverified:
        requirements.append(
            ("unverified", f"{len(unverified)} finding(s) were not verified in the supplied runs")
        )
    unevidenced = [f for f in findings if not f.get("evidence_ids")]
    if unevidenced:
        requirements.append(("evidence", f"{len(unevidenced)} finding(s) cite no evidence"))
    if "skipped" in str(data.get("reviews") or "").lower():
        requirements.append(("reviews", "model reviews were skipped by operator choice"))
    return requirements


def check_report(data):
    """Wording and coverage gate on the data the Markdown and the PDF share."""
    problems = []
    for finding in data.get("findings") or []:
        label = str(finding.get("id") or finding.get("title") or "unknown finding")
        texts = _finding_texts(finding)
        if any(ZERO_DAY.search(text) for _, text in texts) and not _cites_public_identifier(finding):
            problems.append(
                f"{label}: 'zero-day' without a public identifier (CVE, GHSA, ZDI, VU# or a vendor advisory URL)"
            )
        for name, text in texts:
            for pattern in ABSOLUTE_CLAIMS:
                match = pattern.search(text)
                if match:
                    problems.append(f"{label} ({name}): absolute claim '{match.group(0)}'")
    declared = " ".join(str(gap) for gap in data.get("coverage_gaps") or []).lower()
    for kind, message in required_gaps(data):
        if not declared.strip():
            problems.append(f"coverage gaps are empty but {message}; the gap list must be printed")
        elif not any(keyword in declared for keyword in GAP_KEYWORDS[kind]):
            problems.append(f"coverage gaps do not declare that {message}")
    return problems


def _gate(data, override=None):
    data = _with_verdicts(data)
    problems = check_report(data)
    if not problems:
        return data
    reason = str(override or "").strip()
    if not reason:
        raise ReportGateError(problems)
    return {**data, "gate_override": {"reason": reason, "problems": problems}}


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


def _gap_true_in(gap, scans, verdicts):
    """A per-run gap that the merged data contradicts is not printed again."""
    text = str(gap)
    match = SCANS_NOT_RUN.match(text)
    if match and scans:
        names = [name.strip() for name in (match.group("names") or match.group("names2")).split(",")]
        missing = [name for name in names if not any(scan.split(".")[-1] == name for scan in scans)]
        if not missing:
            return None
        return (
            "Active web scans not executed in the supplied runs: "
            + ", ".join(missing)
            + ". Their coverage is absent, not clean."
        )
    match = UNRESOLVED.match(text)
    if match:
        kept = []
        for entry in match.group("ids").split(","):
            entry = entry.strip()
            name = entry.split(" ")[0].strip("()")
            if verdicts.get(name) == "pending":
                kept.append(entry)
        if not kept:
            return None
        return "Runtime verification unresolved for these findings: " + ", ".join(kept)
    return text


def merge_reports(reports):
    """Merge reports in chronological order, latest terminal verdict wins."""
    merged = {}
    order = []
    run_ids = []
    engagement_id = None
    web_engagement = None
    origins = []
    scans = []
    reviews = set()
    for report in reports:
        report = clean(report)
        run_ids.append(report.get("run_id"))
        engagement_id = engagement_id or report.get("engagement_id")
        if report.get("reviews"):
            reviews.add(str(report["reviews"]))
        web = report.get("web") or {}
        if not web_engagement and web.get("engagement"):
            web_engagement = str(web["engagement"])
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
    coverage = sorted({gap for r in reports for gap in (r.get("coverage_gaps") or [])})
    verdicts = {finding.get("id"): finding["verdict"] for finding in findings}
    kept = [gap for gap in (_gap_true_in(gap, scans, verdicts) for gap in coverage) if gap]
    return {
        "engagement_id": web_engagement or engagement_id or "argo",
        "run_ids": run_ids,
        "origins": origins,
        "scans": scans,
        "findings": findings,
        "coverage_gaps": sorted(set(kept)),
        "reviews": sorted(reviews),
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
        key=lambda f: (
            _severity_rank(f.get("severity")),
            str(f.get("asset") or ""),
            str(f.get("title") or ""),
        ),
    )


def _with_verdicts(data):
    data = clean(data)
    normalized = dict(data)
    normalized["findings"] = [
        {**f, "verdict": f.get("verdict") or verdict_of(f)} for f in data.get("findings") or []
    ]
    return normalized


def render_markdown(data, title=None, override=None):
    data = _gate(data, override)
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
        "By severity: "
        + ", ".join(f"{k}: {by_severity[k]}" for k in sorted(by_severity, key=_severity_rank)),
        "",
        "Confirmed findings were reproduced against the live target with the "
        "recorded probes and reviewer assessment. Refuted findings did not "
        "reproduce at verification time. Inconclusive findings could not be "
        "decided with the evidence the probes expose. Pending findings were "
        "not verified in the supplied runs.",
        "",
    ]
    confirmed_by = Counter(confirmation_of(f) for f in findings if f["verdict"] in CONFIRMED_VERDICTS)
    if any(confirmed_by.get(kind) for kind in (CLEAN, REVIEWER)):
        lines += [
            f"Confirmation: {confirmed_by.get(CLEAN, 0)} confirmed by clean-room replay, "
            f"{confirmed_by.get(REVIEWER, 0)} by reviewer assessment only.",
            "",
        ]
    lines += [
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
                lines += [plain(finding["explanation"]), ""]
            verification = finding.get("verification") or {}
            if verification.get("explanation"):
                lines += [f"**Verification:** {plain(verification['explanation'])}", ""]
            if finding.get("remediation"):
                lines += [f"**Remediation:** {plain(finding['remediation'])}", ""]
            confirmation = confirmation_of(finding) if verdict in CONFIRMED_VERDICTS else None
            if confirmation:
                detail = describe(finding)
                lines += [
                    f"**Confirmation:** {CONFIRMATION_LABELS[confirmation]}"
                    + (f" — {detail}" if detail else ""),
                    "",
                ]
            if finding.get("evidence_ids"):
                lines += ["**Evidence:** " + ", ".join(f"`{e[:12]}`" for e in finding["evidence_ids"]), ""]
    if data.get("coverage_gaps"):
        lines += ["## Coverage and limitations", ""]
        lines += [f"- {gap}" for gap in data["coverage_gaps"]]
        lines.append("")
    if data.get("gate_override"):
        override = data["gate_override"]
        lines += [
            "## Export override",
            "",
            "The wording and coverage gate refused this report and the export was forced. "
            f"Reason given: {override['reason']}",
            "",
        ]
        lines += [f"- {problem}" for problem in override["problems"]]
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


def _blocks(data, title, override=None):
    """(level, text) blocks shared by the Markdown and PDF renderers."""
    data = _gate(data, override)
    findings = data.get("findings") or []
    by_verdict, by_severity = _counts(findings)
    blocks = [
        (1, title or "Argo Security Report"),
        (2, f"Engagement: {data.get('engagement_id')}"),
        (2, "Runs: " + ", ".join(data.get("run_ids") or [])),
        (2, "Scope: " + ", ".join(data.get("origins") or []) or "Scope: not recorded"),
        (2, "Scanners: " + ", ".join(data.get("scans") or []) or "Scanners: not recorded"),
        (1, "Executive summary"),
        (
            0,
            f"Findings: {len(findings)} - "
            + ", ".join(f"{by_verdict.get(v, 0)} {LABELS[v].lower()}" for v in ORDER),
        ),
        (
            0,
            "By severity: "
            + ", ".join(f"{k}: {by_severity[k]}" for k in sorted(by_severity, key=_severity_rank)),
        ),
        (
            0,
            "Confirmed findings were reproduced against the live target. Refuted findings did not reproduce at verification time. Inconclusive findings could not be decided with the evidence the probes expose.",
        ),
    ]
    for verdict in ORDER:
        group = _sorted(findings, verdict)
        if not group:
            continue
        blocks.append((1, f"{LABELS[verdict]} ({len(group)})"))
        for finding in group:
            blocks.append((2, str(finding.get("title") or "")))
            blocks.append(
                (
                    0,
                    f"Severity: {str(finding.get('severity') or '').upper()}  |  Asset: {finding.get('asset') or ''}",
                )
            )
            if finding.get("rule"):
                blocks.append((0, f"Rule: {finding['rule']}"))
            if finding.get("cwe"):
                blocks.append((0, f"CWE: {finding['cwe']}"))
            if finding.get("explanation"):
                blocks.append((0, plain(finding["explanation"])))
            verification = finding.get("verification") or {}
            if verification.get("explanation"):
                blocks.append((0, "Verification: " + plain(verification["explanation"])))
            if finding.get("remediation"):
                blocks.append((0, "Remediation: " + plain(finding["remediation"])))
            confirmation = confirmation_of(finding) if verdict in CONFIRMED_VERDICTS else None
            if confirmation:
                detail = describe(finding)
                blocks.append(
                    (
                        0,
                        "Confirmation: "
                        + CONFIRMATION_LABELS[confirmation]
                        + (f" - {detail}" if detail else ""),
                    )
                )
            if finding.get("evidence_ids"):
                blocks.append((0, "Evidence: " + ", ".join(e[:12] for e in finding["evidence_ids"])))
    if data.get("coverage_gaps"):
        blocks.append((1, "Coverage and limitations"))
        blocks += [(0, "- " + gap) for gap in data["coverage_gaps"]]
    if data.get("gate_override"):
        forced = data["gate_override"]
        blocks.append((1, "Export override"))
        blocks.append(
            (
                0,
                "The wording and coverage gate refused this report and the export was forced. Reason given: "
                + forced["reason"],
            )
        )
        blocks += [(0, "- " + problem) for problem in forced["problems"]]
    blocks += [
        (1, "Method note"),
        (
            0,
            "Verdicts are derived only from the supplied Argo report.json files; no new scan was run to produce this document.",
        ),
    ]
    return blocks


PDF_TEXT_WIDTH = 483.0
PDF_GLYPH = {0: 0.52, 1: 0.56, 2: 0.56}


def _pdf_text(text):
    return str(text).encode("cp1252", "replace")


def _pdf_escape(data):
    out = bytearray()
    for byte in data:
        if byte in (0x28, 0x29, 0x5C):
            out.append(0x5C)
        out.append(byte)
    return bytes(out)


def render_pdf(data, title=None, override=None):
    """Minimal dependency-free PDF (Helvetica, A4) from the same blocks."""
    data = clean(data)
    pages = []
    lines = []
    y = 780.0
    for level, text in _blocks(data, title, override):
        size = {1: 16, 2: 12}.get(level, 10)
        width = int(PDF_TEXT_WIDTH / (PDF_GLYPH[level] * size))
        wrapped = textwrap.wrap(str(text), width=width) or [""]
        for chunk in wrapped:
            if y < 60:
                pages.append(lines)
                lines, y = [], 780.0
            lines.append((1 if level == 0 else 2, size, y, chunk))
            y -= size + 6
        y -= {2: 10}.get(level, 14 if level == 1 else 2)
    pages.append(lines)

    bodies = {}
    page_ids = []
    next_id = 5
    for page_lines in pages:
        page_id, content_id = next_id, next_id + 1
        next_id += 2
        stream = b"\n".join(
            b"BT /F%d %d Tf 56 %.1f Td (" % (font, size, line_y) + _pdf_escape(_pdf_text(chunk)) + b") Tj ET"
            for font, size, line_y, chunk in page_lines
        )
        bodies[page_id] = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>" % content_id
        )
        bodies[content_id] = b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"
        page_ids.append(page_id)
    bodies[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
    bodies[2] = (
        b"<< /Type /Pages /Kids ["
        + b" ".join(b"%d 0 R" % page_id for page_id in page_ids)
        + b"] /Count %d >>" % len(page_ids)
    )
    bodies[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    bodies[4] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"

    out = bytearray(b"%PDF-1.4\n")
    offsets = {}
    for object_id in sorted(bodies):
        offsets[object_id] = len(out)
        out += b"%d 0 obj\n" % object_id + bodies[object_id] + b"\nendobj\n"
    count = len(bodies)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (count + 1)
    for object_id in range(1, count + 1):
        out += b"%010d 00000 n \n" % offsets[object_id]
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (count + 1, xref)
    return bytes(out)


def generate(run_paths, output_dir, formats=("md",), title=None, override=None):
    reports = [load_report(p) for p in run_paths]
    data = merge_reports(reports)
    problems = check_report(_with_verdicts(data))
    if problems and not str(override or "").strip():
        raise ReportGateError(problems)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    written = {}
    if "md" in formats:
        path = output_dir / "formal-report.md"
        path.write_text(render_markdown(data, title=title, override=override))
        written["md"] = str(path)
    if "pdf" in formats:
        path = output_dir / "formal-report.pdf"
        path.write_bytes(render_pdf(data, title=title, override=override))
        written["pdf"] = str(path)
    if problems:
        written["gate_override"] = problems
    written["findings"] = len(data["findings"])
    written["engagement_id"] = data["engagement_id"]
    return written
