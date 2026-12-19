"""Terminal output. All sample-derived text goes through ``_safe``."""

from rich.console import Console, Group, RenderableType
from rich.table import Table
from rich.text import Text

from app.core.text import defang_schemes, printable
from app.models.analysis import AnalysisRecord, Severity
from app.models.case import CaseReport
from app.models.email import Address, EmailAnalysis
from app.models.file import FileAnalysis
from app.models.intel import ThreatIntel
from app.reporting.common import MODE_TEXT, TRUST_TEXT, case_summary, when

_STYLE = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_TEXT_STRINGS = 20


def _safe(value: object, style: str = "") -> Text:
    # A Text object is never interpreted as Rich markup.
    return Text(defang_schemes(printable(str(value))), style=style)


def _heading(title: str) -> Text:
    return Text(f"\n{title}", style="bold underline")


def _fields(rows: list[tuple[str, object]]) -> Table:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold", no_wrap=True)
    table.add_column(overflow="fold")
    for name, value in rows:
        table.add_row(name, value if isinstance(value, Text) else _safe(value))
    return table


def _grid(columns: list[str], rows: list[list[object]]) -> Table:
    table = Table(box=None, padding=(0, 2, 0, 0), header_style="bold")
    for column in columns:
        table.add_column(column, overflow="fold")
    for row in rows:
        table.add_row(*(_safe("-" if cell in (None, "") else cell) for cell in row))
    return table


def _addresses(items: list[Address]) -> str:
    return (
        ", ".join(f"{a.display_name} <{a.address}>" if a.display_name else a.address for a in items)
        or "-"
    )


def render_text(record: AnalysisRecord, console: Console) -> None:
    console.print(Group(*_blocks(record)))


def _blocks(record: AnalysisRecord) -> list[RenderableType]:
    subject = record.subject
    blocks: list[RenderableType] = [
        Text("Threat Triage Workbench", style="bold"),
        _heading("Analysis Information"),
        _fields(
            [
                ("Input", subject.filename),
                *([("Size", f"{subject.size} bytes")] if subject.size is not None else []),
                *(
                    [
                        ("MD5", subject.hashes.md5),
                        ("SHA-1", subject.hashes.sha1),
                        ("SHA-256", subject.hashes.sha256),
                    ]
                    if subject.hashes
                    else []
                ),
                ("Analyzed", record.analyzed_at.strftime("%Y-%m-%d %H:%M:%S UTC")),
                ("Analysis ID", record.analysis_id),
            ]
        ),
    ]
    if not record.complete:
        blocks.append(_heading("INCOMPLETE ANALYSIS"))
        blocks.extend(_safe(f"! {w}", "yellow") for w in record.warnings)
    if record.email:
        blocks.extend(_email_blocks(record.email))
    if record.file:
        blocks.extend(_file_blocks(record.file))
    if record.threat_intel:
        blocks.extend(_intel_blocks(record.threat_intel))

    blocks.append(_heading(f"Findings ({len(record.findings)})"))
    if not record.findings:
        blocks.append(Text("No rule matched. This does not mean the sample is safe."))
    for finding in record.findings:
        title = Text(f"[{finding.severity.upper()}] ", style=_STYLE[finding.severity])
        title.append_text(_safe(finding.title, "bold"))
        title.append(f"  {finding.rule_id}, confidence {finding.confidence}", style="dim")
        rows: list[tuple[str, object]] = [("  Why", finding.rationale)]
        rows += [("  Evidence", f"{e.source}: {e.value}") for e in finding.evidence]
        if finding.limitations:
            rows.append(("  Caveat", finding.limitations))
        blocks += [title, _fields(rows)]

    blocks.append(_heading(f"Observed Indicators ({len(record.indicators)})"))
    if record.indicators:
        blocks.append(
            _grid(
                ["Type", "Value (defanged)", "Seen in"],
                [[i.type, i.defanged, ", ".join(i.sources)] for i in record.indicators],
            )
        )
    blocks.append(_safe(f"\n{record.disclaimer}".strip(), "italic"))
    return blocks


def _email_blocks(mail: EmailAnalysis) -> list[RenderableType]:
    auth = mail.authentication
    blocks: list[RenderableType] = [
        _heading("Message"),
        _fields(
            [
                ("Subject", mail.subject or "-"),
                ("Date", mail.date or "-"),
                ("From", _addresses(mail.from_)),
                ("To", _addresses(mail.to)),
                ("Reply-To", _addresses(mail.reply_to)),
                ("Return-Path", _addresses(mail.return_path)),
                ("Message-ID", mail.message_id or "-"),
            ]
        ),
        _heading("Authentication"),
        _fields([("Source", TRUST_TEXT[auth.trust])]),
    ]
    if auth.assessments:
        aligned = {True: "yes", False: "no", None: "-"}
        blocks.append(
            _grid(
                ["Method", "Result", "Domain", "Aligned", "Meaning"],
                [
                    [a.method.upper(), a.result, a.domain, aligned[a.aligned_with_from],
                     a.interpretation]
                    for a in auth.assessments
                ],
            )
        )  # fmt: skip
    blocks.append(_heading(f"Received Chain, oldest first ({len(mail.received)})"))
    if mail.received:
        blocks.append(
            Text("Hops before your own mail servers are claims by the sender.", style="dim")
        )
        blocks.append(
            _grid(
                ["#", "From", "IP", "By", "Time (UTC)", "Delay"],
                [
                    [
                        h.index,
                        h.from_host,
                        ", ".join(h.ips),
                        h.by_host,
                        h.timestamp.strftime("%Y-%m-%d %H:%M:%S") if h.timestamp else None,
                        f"{h.delay_seconds:.0f}s" if h.delay_seconds is not None else None,
                    ]
                    for h in mail.received
                ],
            )
        )
    blocks.append(_heading(f"URLs ({len(mail.urls)})"))
    if mail.urls:
        blocks.append(
            _grid(
                ["Part", "Found in", "URL (defanged)", "Link text"],
                [[u.part, u.context, u.defanged, u.link_text] for u in mail.urls],
            )
        )
    blocks.append(_heading(f"Attachments ({len(mail.attachments)})"))
    for item in mail.attachments:
        rows: list[tuple[str, object]] = [
            ("Name", item.filename or "(unnamed)"),
            ("  Type", f"{item.declared_type} (declared), {item.size} bytes, part {item.part}"),
        ]
        if item.hashes:
            rows += [
                ("  MD5", item.hashes.md5),
                ("  SHA-1", item.hashes.sha1),
                ("  SHA-256", item.hashes.sha256),
            ]
        if item.note:
            rows.append(("  Note", item.note))
        blocks.append(_fields(rows))
    return blocks


def _file_blocks(item: FileAnalysis) -> list[RenderableType]:
    rows: list[tuple[str, object]] = [
        ("Content type", item.type.description),
        ("Extension", item.extension or "-"),
        ("Entropy", f"{item.entropy:.2f} of 8 bits per byte"),
        ("First bytes", item.leading_bytes),
    ]
    if item.modified_at:
        rows.append(("Modified", item.modified_at.strftime("%Y-%m-%d %H:%M:%S UTC")))
    if item.archive:
        protected = "password protected" if item.archive.encrypted else "not encrypted"
        rows.append(("Archive", f"{item.archive.entry_count} entries, {protected}"))
    blocks: list[RenderableType] = [_heading("File"), _fields(rows)]
    if pe := item.pe:
        kind = "DLL" if pe.is_dll else "EXE"
        timestamp = pe.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if pe.timestamp else "-"
        blocks += [
            _heading("PE Metadata"),
            _fields(
                [
                    ("Format", f"{pe.format}, {pe.machine}, {kind}, {pe.subsystem}"),
                    ("Compile time", f"{timestamp} (can be forged)"),
                    ("Entry point", f"{pe.entry_point:#x} in {pe.entry_section or '(no section)'}"),
                    ("Imphash", pe.imphash or "-"),
                    ("Signature", "present, NOT validated" if pe.has_signature else "none"),
                    ("Overlay", f"{pe.overlay_size} bytes"),
                    ("PDB path", pe.pdb_path or "-"),
                    *pe.version_info.items(),
                    *((f"Imports {i.library}", ", ".join(i.functions)) for i in pe.imports),
                ]
            ),
            _grid(
                ["Section", "Address", "Virtual", "Raw", "Entropy", "Access"],
                [
                    [
                        s.name,
                        f"{s.virtual_address:#x}",
                        s.virtual_size,
                        s.raw_size,
                        f"{s.entropy:.2f}",
                        " ".join(
                            n for n, on in (("write", s.writable), ("exec", s.executable)) if on
                        ),
                    ]
                    for s in pe.sections
                ],
            ),
        ]
    strings = item.strings
    blocks.append(_heading(f"Strings ({strings.ascii_count + strings.utf16le_count})"))
    if strings.items:
        blocks.append(
            Text(
                f"{strings.ascii_count} ASCII, {strings.utf16le_count} UTF-16LE. "
                f"First {min(len(strings.items), _TEXT_STRINGS)} shown; use JSON or HTML for more.",
                style="dim",
            )
        )
        blocks.append(
            _grid(
                ["Offset", "Encoding", "Value"],
                [
                    [f"{s.offset:#x}", s.encoding, s.value[:200]]
                    for s in strings.items[:_TEXT_STRINGS]
                ],
            )
        )
    blocks.append(_heading("YARA"))
    if item.yara is None:
        blocks.append(Text("Not scanned: no rules supplied (--yara)."))
    else:
        blocks.append(
            Text(
                f"{len(item.yara.matches)} match(es) from {len(item.yara.rule_files)} rule file(s)."
            )
        )
        blocks.append(
            _grid(
                ["Rule", "File", "Tags", "String hits"],
                [
                    [m.rule, m.rule_file, ", ".join(m.tags), m.string_match_count]
                    for m in item.yara.matches
                ],
            )
            if item.yara.matches
            else Text("")
        )
    return blocks


def _intel_blocks(intel: ThreatIntel) -> list[RenderableType]:
    blocks: list[RenderableType] = [
        _heading("Threat Intelligence Results"),
        _fields([("Mode", MODE_TEXT[intel.mode])]),
        Text("Sources are shown separately and are not combined into a score.", style="dim"),
    ]
    for lookup in intel.lookups:
        blocks.append(Text(""))
        blocks.append(_safe(f"{lookup.type.value}  {lookup.defanged}", "bold"))
        blocks.append(
            _grid(
                ["Source", "Status", "Answer", "Source data from", "Queried"],
                [
                    [
                        r.source,
                        r.status.value,
                        r.summary + "".join(f" [{c}]" for c in r.context[:3]),
                        r.source_updated_at.strftime("%Y-%m-%d") if r.source_updated_at else None,
                        when(r),
                    ]
                    for r in lookup.results
                ],
            )
        )
    return blocks


def render_case_text(report: CaseReport, console: Console) -> None:
    """Short overview for working on a case; the full report is HTML or Markdown."""
    case = report.case
    blocks: list[RenderableType] = [
        _safe(case.title, "bold"),
        *(_safe(line) for line in case_summary(report)),
        _heading(f"Analyses ({len(case.analyses)})"),
        _grid(
            ["Kind", "Input", "Findings", "Complete", "ID"],
            [
                [
                    a.subject.kind,
                    a.subject.filename,
                    len(a.findings),
                    "yes" if a.complete else "NO",
                    a.analysis_id,
                ]
                for a in case.analyses
            ],
        ),
        _heading(f"MITRE ATT&CK {case.attack_source.version} Mapping ({len(case.mappings)})"),
        _grid(
            ["ID", "Status", "Technique", "Tactic", "Confidence", "Observation"],
            [
                [
                    m.id,
                    m.status.value.upper(),
                    f"{m.technique_id} {m.technique_name}",
                    ", ".join(m.tactics),
                    m.confidence.value,
                    " | ".join(o.text for o in m.observations)[:300],
                ]
                for m in case.mappings
            ],
        ),
        _heading("Risk Assessment"),
        _fields(
            [
                ("Computed level", f"{report.risk.level.value} ({report.risk.points} points)"),
                *((f"  {c.area}", f"+{c.points}  {c.reason}") for c in report.risk.contributions),
                *(
                    [
                        (
                            "Analyst level",
                            f"{case.risk_decision.level.value} ({case.risk_decision.analyst}): "
                            f"{case.risk_decision.reason}",
                        )
                    ]
                    if case.risk_decision
                    else []
                ),
            ]
        ),
        *(_safe(f"- {c}", "dim") for c in report.risk.caveats),
    ]
    if report.shared_indicators:
        blocks.append(_heading("Indicators in more than one analysis"))
        blocks.extend(
            _safe(f"{s.indicator.type.value}  {s.indicator.defanged}")
            for s in report.shared_indicators
        )
    if case.notes:
        blocks.append(_heading("Analyst Notes"))
        blocks.extend(_safe(f"{n.analyst}: {' / '.join(n.text.splitlines())}") for n in case.notes)
    blocks.append(_heading("Recommendations"))
    blocks.extend(
        _safe(f"- {n.analyst}: {' / '.join(n.text.splitlines())}") for n in case.recommendations
    )
    blocks.extend(_safe(f"- (suggested) {a.text}") for a in report.suggested_actions)
    console.print(Group(*blocks))
