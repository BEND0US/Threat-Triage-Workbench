"""Markdown output for tickets and wikis.

Sample-derived text is written as code spans, which Markdown renders literally:
no HTML, links, images or mentions. Other text is escaped.
"""

import re
from collections.abc import Sequence

from app.core.text import defang_schemes, printable
from app.models.analysis import AnalysisRecord, Finding, Indicator
from app.models.case import AnalystText, AttackMapping, CaseReport
from app.reporting.common import (
    MODE_TEXT,
    TRUST_TEXT,
    case_references,
    case_summary,
    count_severities,
    not_performed,
    record_references,
    when,
)

_SPECIAL = re.compile(r"([\\`*_{}\[\]<>()#|~!&@$])")
_MAX_STRINGS = 100


def esc(value: object) -> str:
    """Plain text that Markdown and GitHub extensions leave alone."""
    text = defang_schemes(printable(" ".join(str(value).split())))
    text = _SPECIAL.sub(r"\\\1", text)
    text = re.sub(r"\bwww\.", r"www\\.", text, flags=re.IGNORECASE)  # bare www. autolinks
    text = re.sub(r"^([-+=])", r"\\\1", text)  # list or heading at line start
    return re.sub(r"^(\d+)\.(?=\s|$)", r"\1\\.", text)  # ordered list


def code(value: object) -> str:
    """A code span that the content cannot close."""
    text = defang_schemes(printable(str(value)))
    if not text.strip():
        return "-"
    fence = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text[0] in "` " or text[-1] in "` " else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _table(columns: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    # GitHub splits cells before it reads code spans, so pipes need escaping there too.
    def cell(text: str) -> str:
        return re.sub(r"(?<!\\)\|", r"\\|", text) or "-"

    return [
        "| " + " | ".join(columns) + " |",
        "|" + " --- |" * len(columns),
        *("| " + " | ".join(cell(c) for c in row) + " |" for row in rows),
        "",
    ]


def _subject(record: AnalysisRecord) -> list[str]:
    subject = record.subject
    lines = [f"- Input: {code(subject.filename)} ({esc(subject.kind)})"]
    if subject.size is not None:
        lines.append(f"- Size: {subject.size} bytes")
    if subject.hashes:
        lines += [
            f"- MD5: {code(subject.hashes.md5)}",
            f"- SHA-1: {code(subject.hashes.sha1)}",
            f"- SHA-256: {code(subject.hashes.sha256)}",
        ]
    return [
        *lines,
        f"- Analyzed: {record.analyzed_at:%Y-%m-%d %H:%M:%S} UTC, tool {esc(record.tool_version)}",
        f"- Analysis ID: {code(record.analysis_id)}",
        "",
    ]


def _warnings(records: Sequence[AnalysisRecord]) -> list[str]:
    lines = []
    for record in records:
        if not record.complete:
            lines.append(f"**Incomplete analysis:** {code(record.subject.filename)}")
            lines += ["", *(f"- {esc(w)}" for w in record.warnings), ""]
        if record.threat_intel and record.threat_intel.mode.value == "sample":
            lines += ["**Synthetic sample data.** The lookup answers are invented.", ""]
    return lines


def _findings(findings: Sequence[Finding]) -> list[str]:
    lines = []
    for f in findings:
        lines += [
            f"**{f.severity.value.upper()}: {esc(f.title)}** "
            f"({esc(f.rule_id)}, confidence {f.confidence.value})",
            "",
            f"- Why: {esc(f.rationale)}",
            *(f"- Evidence, {esc(e.source)}: {code(e.value)}" for e in f.evidence),
        ]
        if f.limitations:
            lines.append(f"- Caveat: {esc(f.limitations)}")
        lines.append("")
    return lines or ["No rule matched. This does not mean the sample is safe.", ""]


def _indicators(items: Sequence[Indicator]) -> list[str]:
    if not items:
        return ["None.", ""]
    return [
        "Observed and shown defanged. Being listed does not imply malice.",
        "",
        *_table(
            ["Type", "Value", "Seen in"],
            [[i.type.value, code(i.defanged), code(", ".join(i.sources))] for i in items],
        ),
    ]


def _email(record: AnalysisRecord) -> list[str]:
    mail = record.email
    if not mail:
        return []

    def people(name: str) -> str:
        return ", ".join(
            code(f"{a.display_name} <{a.address}>" if a.display_name else a.address)
            for a in getattr(mail, name)
        )

    lines = [f"- Subject: {code(mail.subject or '')}", f"- Date: {code(mail.date or '')}"]
    for label, name in (("From", "from_"), ("To", "to"), ("Cc", "cc"), ("Reply-To", "reply_to"),
                        ("Return-Path", "return_path")):  # fmt: skip
        lines.append(f"- {label}: {people(name) or '-'}")
    lines += [
        f"- Message-ID: {code(mail.message_id or '')}",
        f"- Authentication source: {esc(TRUST_TEXT[mail.authentication.trust])}",
        "",
    ]
    if mail.authentication.assessments:
        lines += _table(
            ["Method", "Result", "Domain", "Meaning"],
            [
                [a.method.upper(), code(a.result), code(a.domain or ""), esc(a.interpretation)]
                for a in mail.authentication.assessments
            ],
        )
    if mail.received:
        lines += ["Received chain, oldest first. Early hops are claims by the sender.", ""]
        lines += _table(
            ["#", "From", "IP", "By", "Time (UTC)"],
            [
                [
                    str(h.index),
                    code(h.from_host or ""),
                    code(", ".join(h.ips)),
                    code(h.by_host or ""),
                    f"{h.timestamp:%Y-%m-%d %H:%M:%S}" if h.timestamp else "-",
                ]
                for h in mail.received
            ],
        )
    if mail.urls:
        lines += _table(
            ["Part", "Found in", "URL", "Link text"],
            [
                [u.part, code(u.context), code(u.defanged), code(u.link_text or "")]
                for u in mail.urls
            ],
        )
    if mail.attachments:
        lines += _table(
            ["Attachment", "Declared type", "Size", "SHA-256"],
            [
                [
                    code(a.filename or "(unnamed)"),
                    code(a.declared_type),
                    str(a.size),
                    code(a.hashes.sha256 if a.hashes else ""),
                ]
                for a in mail.attachments
            ],
        )
    return lines


def _file(record: AnalysisRecord) -> list[str]:
    item = record.file
    if not item:
        return []
    lines = [
        f"- Content type: {esc(item.type.description)}",
        f"- Extension: {code(item.extension)}",
        f"- Entropy: {item.entropy:.2f} of 8 bits per byte",
    ]
    if item.archive:
        protected = "password protected" if item.archive.encrypted else "not encrypted"
        lines.append(f"- Archive: {item.archive.entry_count} entries, {protected}")
    if pe := item.pe:
        compiled = f"{pe.timestamp:%Y-%m-%d %H:%M:%S} UTC" if pe.timestamp else "-"
        signature = "present, not validated" if pe.has_signature else "none embedded"
        lines += [
            f"- PE: {esc(pe.format)}, {esc(pe.machine)}, {'DLL' if pe.is_dll else 'EXE'}",
            f"- Compile time: {compiled} (can be forged)",
            f"- Entry point: {code(hex(pe.entry_point))} in {code(pe.entry_section or '')}",
            f"- Imphash: {code(pe.imphash or '')}",
            f"- Signature: {signature}",
            *(f"- {esc(k)}: {code(v)}" for k, v in pe.version_info.items()),
            *(f"- Imports {code(i.library)}: {code(', '.join(i.functions))}" for i in pe.imports),
            "",
            *_table(
                ["Section", "Raw size", "Entropy", "Writable", "Executable"],
                [
                    [
                        code(s.name),
                        str(s.raw_size),
                        f"{s.entropy:.2f}",
                        "yes" if s.writable else "no",
                        "yes" if s.executable else "no",
                    ]
                    for s in pe.sections
                ],
            ),
        ]
    strings = item.strings
    lines += [
        "",
        f"{strings.ascii_count} ASCII and {strings.utf16le_count} UTF-16LE strings. "
        f"First {min(len(strings.items), _MAX_STRINGS)} listed.",
        "",
        *(f"- {code(hex(s.offset))} {code(s.value[:300])}" for s in strings.items[:_MAX_STRINGS]),
        "",
    ]
    return lines


def _yara_findings(record: AnalysisRecord) -> list[Finding]:
    return [f for f in record.findings if f.rule_id.startswith("FIL-YAR")]


def _yara(record: AnalysisRecord) -> list[str]:
    scan = record.file.yara if record.file else None
    if scan is None:
        return ["No YARA rules were supplied.", ""]
    lines = [f"{len(scan.matches)} match(es) from {len(scan.rule_files)} rule file(s).", ""]
    for match in scan.matches:
        lines += [
            f"**{esc(match.rule)}** in {code(match.rule_file)}",
            "",
            *(f"- {esc(k)}: {code(v)}" for k, v in match.meta.items()),
            *(
                f"- {code(s.identifier)} at {code(hex(s.offset))}: {code(s.preview)}"
                for s in match.strings
            ),
            "",
        ]
    return lines


def _intel(record: AnalysisRecord) -> list[str]:
    intel = record.threat_intel
    if not intel:
        return []
    lines = [f"Mode: {esc(MODE_TEXT[intel.mode])}. Sources are not combined into a score.", ""]
    for lookup in intel.lookups:
        lines += [f"**{lookup.type.value}:** {code(lookup.defanged)}", ""]
        lines += _table(
            ["Source", "Status", "Answer", "Context", "Queried"],
            [
                [
                    esc(r.source),
                    esc(r.status.value),
                    esc(r.summary),
                    ", ".join(code(c) for c in r.context),
                    esc(when(r)),
                ]
                for r in lookup.results
            ],
        )
    return lines


def _counts(records: Sequence[AnalysisRecord]) -> str:
    return ", ".join(f"{n} {name}" for name, n in count_severities(records))


def _finish(lines: list[str]) -> str:
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip() + "\n"


def render_markdown(record: AnalysisRecord) -> str:
    lines = [
        "# Triage report",
        "",
        "## Executive Summary",
        "",
        f"Observations for analyst review: {_counts([record])}.",
        "",
        esc(record.disclaimer),
        "",
        *_warnings([record]),
        "## Analysis Information",
        "",
        *_subject(record),
        f"Not performed: {esc(not_performed([record]))}.",
        "",
        "## Findings",
        "",
        *_findings(record.findings),
        "## Identified Indicators",
        "",
        *_indicators(record.indicators),
    ]
    if record.file:
        lines += ["## File Analysis Findings", "", *_file(record)]
        lines += ["## Detection Findings", "", *_yara(record)]
    if record.email:
        lines += ["## Email Analysis Findings", "", *_email(record)]
    if record.threat_intel:
        lines += ["## Threat Intelligence Results", "", *_intel(record)]
        lines += ["## Source References", "", *(f"- {code(r)}" for r in record_references(record))]
    return _finish(lines)


def _mapping(item: AttackMapping) -> list[str]:
    review = "none yet"
    if item.reviewed_by and item.reviewed_at:
        review = (
            f"{esc(item.reviewed_by)}, {item.reviewed_at:%Y-%m-%d %H:%M} UTC: "
            f"{esc(item.review_note or '')}"
        )
        if item.status.value == "predicted":
            review += " (reopened)"
    lines = [
        f"### {item.status.value.upper()}: {item.technique_id} {esc(item.technique_name)}",
        "",
        f"- Tactic: {esc(', '.join(item.tactics))}",
    ]
    for o in item.observations:
        rule = f" ({esc(o.rule_id)})" if o.rule_id else ""
        lines += [f"- Observation: {code(o.text)}{rule}", f"  - Why: {esc(o.rationale)}"]
    return [
        *lines,
        f"- Confidence: {item.confidence.value}",
        f"- Origin: {item.origin.value} ({esc(item.id)})",
        f"- Analyst review: {review}",
        "",
    ]


def _texts(items: Sequence[AnalystText]) -> list[str]:
    lines = []
    for item in items:
        lines += [f"**{esc(item.analyst)}**, {item.at:%Y-%m-%d %H:%M} UTC", ""]
        for paragraph in item.text.splitlines():
            lines += [esc(paragraph), ""]
    return lines


def render_case_markdown(report: CaseReport) -> str:
    case, risk = report.case, report.risk
    records = case.analyses
    lines = [f"# Case report: {esc(case.title)}", "", "## Executive Summary", ""]
    for line in case_summary(report):
        lines += [esc(line), ""]
    lines += [f"Findings by severity: {_counts(records)}.", "", esc(report.disclaimer), ""]
    lines += _warnings(records)
    lines += [
        "## Analysis Information",
        "",
        f"- Case ID: {code(case.case_id)}",
        f"- Report generated: {report.generated_at:%Y-%m-%d %H:%M} UTC",
        f"- Not performed: {esc(not_performed(records, mapped=True))}",
        "",
    ]
    for record in records:
        lines += _subject(record)
    lines += ["## Identified Indicators", ""]
    if report.shared_indicators:
        lines += ["Seen in more than one analysis:", ""]
        lines += [
            f"- {s.indicator.type.value}: {code(s.indicator.defanged)}"
            for s in report.shared_indicators
        ]
        lines.append("")
    lines += _indicators(report.indicators)

    def section(title: str, parts: list[list[str]], empty: str) -> None:
        lines.extend([f"## {title}", ""])
        for part in parts:
            lines.extend(part)
        if not parts:
            lines.extend([empty, ""])

    def named(record: AnalysisRecord, *parts: list[str]) -> list[str]:
        return [f"### {code(record.subject.filename)}", "", *(x for p in parts for x in p)]

    files = [r for r in records if r.file]
    section(
        "File Analysis Findings",
        [
            named(
                r,
                _findings([f for f in r.findings if not f.rule_id.startswith("FIL-YAR")]),
                _file(r),
            )
            for r in files
        ],
        "No file was analysed in this case.",
    )
    section(
        "Email Analysis Findings",
        [named(r, _findings(r.findings), _email(r)) for r in records if r.email],
        "No email was analysed in this case.",
    )
    section(
        "Threat Intelligence Results",
        [
            named(r, _findings(r.findings) if r.findings else [], _intel(r))
            for r in records
            if r.threat_intel
        ],
        "No lookups are part of this case.",
    )
    section(
        "MITRE ATT\\&CK Mapping",
        [
            [
                f"ATT\\&CK Enterprise {esc(case.attack_source.version)}. "
                "PREDICTED means a suggestion without analyst approval.",
                "",
            ],
            *([_mapping(m) for m in case.mappings] or [["No technique was mapped.", ""]]),
        ],
        "",
    )
    section(
        "Detection Findings",
        [named(r, _findings(y) if (y := _yara_findings(r)) else [], _yara(r)) for r in files],
        "No file was scanned with YARA.",
    )
    lines += ["## Risk Assessment", "", f"Computed level: **{risk.level.value}**"]
    lines += [f"({risk.points} points)", ""]
    if decision := case.risk_decision:
        lines += [
            f"Analyst level: **{decision.level.value}**, {esc(decision.analyst)}: "
            f"{esc(decision.reason)}",
            "",
        ]
    if risk.contributions:
        lines += _table(
            ["Area", "Points", "Strongest finding"],
            [[esc(c.area), str(c.points), esc(c.reason)] for c in risk.contributions],
        )
    lines += [esc(risk.explanation), "", *(f"- {esc(c)}" for c in risk.caveats), ""]
    lines += ["## Analyst Notes", "", *(_texts(case.notes) or ["None.", ""])]
    lines += ["## Recommendations", "", *_texts(case.recommendations)]
    if report.suggested_actions:
        lines += ["Suggested by the tool, not reviewed:", ""]
        lines += [f"- {esc(a.text)} Because: {code(a.because)}" for a in report.suggested_actions]
        lines.append("")
    elif not case.recommendations:
        lines += ["None.", ""]
    lines += ["## Source References", "", *(f"- {code(r)}" for r in case_references(report)), ""]
    lines += ["### Case history", ""]
    lines += [
        f"- {e.at:%Y-%m-%d %H:%M} UTC{', ' + esc(e.analyst) if e.analyst else ''}: {esc(e.action)}"
        for e in case.history
    ]
    return _finish(lines)
