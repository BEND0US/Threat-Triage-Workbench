"""Explainable findings. Rule IDs are documented in docs/FILE_ANALYZER.md."""

from collections.abc import Iterator
from datetime import UTC, datetime

from app.analyzers.file.filetype import extension_conflicts
from app.analyzers.filenames import extensions, has_bidi_controls, hidden_executable
from app.models.analysis import Confidence, Evidence, Finding, Severity
from app.models.file import FileAnalysis, FileCategory, PeInfo

HIGH, MEDIUM, LOW, INFO = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO
HIGH_ENTROPY = 7.2
_INJECTION = {
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
    "NtCreateThreadEx", "QueueUserAPC", "NtMapViewOfSection", "NtUnmapViewOfSection",
    "SetThreadContext",
}  # fmt: skip


def evaluate(filename: str, item: FileAnalysis) -> list[Finding]:
    """Run all rules; most severe first, stable within a severity."""
    order = [HIGH, MEDIUM, LOW, INFO]
    findings = [*_name(filename, item), *_content(item), *_yara(item)]
    if item.pe:
        findings += _pe(item.pe)
    return sorted(findings, key=lambda f: order.index(f.severity))


def _name(filename: str, item: FileAnalysis) -> Iterator[Finding]:
    name_evidence = Evidence(source="file name", value=filename)
    type_evidence = Evidence(source="content type", value=item.type.description)
    if has_bidi_controls(filename):
        yield Finding(
            rule_id="FIL-NAM-001",
            title="File name contains text-direction controls",
            severity=HIGH,
            confidence=Confidence.HIGH,
            rationale="These invisible characters can make the real extension appear elsewhere in "
            "the name.",
            evidence=[name_evidence],
            limitations="Can occur in names written in right-to-left languages.",
        )
    if hidden_executable(parts := extensions(filename)):
        yield Finding(
            rule_id="FIL-NAM-002",
            title="Executable type behind a double extension",
            severity=HIGH,
            confidence=Confidence.HIGH,
            rationale=f"The name ends in .{parts[-2]}.{parts[-1]}. Systems that hide known "
            f"extensions would show it as a .{parts[-2]} file.",
            evidence=[name_evidence, type_evidence],
        )
    if extension_conflicts(item.type, item.extension):
        runnable = item.type.category is FileCategory.EXECUTABLE
        yield Finding(
            rule_id="FIL-TYP-001",
            title="Executable content under a different extension"
            if runnable
            else "Content does not match the file extension",
            severity=HIGH if runnable else LOW,
            confidence=Confidence.MEDIUM,
            rationale=f"The extension .{item.extension} normally belongs to another format, while "
            f"the content was identified as: {item.type.description}.",
            evidence=[name_evidence, type_evidence],
            limitations="Files are also misnamed by accident, and some applications use a familiar "
            "extension for their own format.",
        )


def _content(item: FileAnalysis) -> Iterator[Finding]:
    archive = item.archive
    if archive and archive.macro_project:
        yield Finding(
            rule_id="FIL-DOC-001",
            title="Office document contains a VBA macro project",
            severity=MEDIUM,
            confidence=Confidence.MEDIUM,
            rationale="Macros can run code when the document is opened and enabled.",
            evidence=[Evidence(source="content type", value=item.type.description)],
            limitations="Macro code was not extracted or judged. Many business files use macros.",
        )
    if archive and archive.encrypted:
        yield Finding(
            rule_id="FIL-ARC-001",
            title="Archive has password-protected entries",
            severity=LOW,
            confidence=Confidence.MEDIUM,
            rationale="Encryption stops mail and endpoint filters from inspecting the contents.",
            limitations="Also the normal way to protect confidential files.",
        )
    if archive and archive.executable_entries and item.type.id == "zip":
        yield Finding(
            rule_id="FIL-ARC-002",
            title=f"Archive lists executable or script files ({len(archive.executable_entries)})",
            severity=MEDIUM,
            confidence=Confidence.LOW,
            rationale="Archives are a common way to deliver programs past attachment filters.",
            evidence=[
                Evidence(source="archive entry", value=n) for n in archive.executable_entries[:10]
            ],
            limitations="Based on entry names only. Software is usually distributed this way.",
        )
    if item.entropy >= HIGH_ENTROPY and item.type.id in {"unknown", "dos", "elf", "macho"}:
        yield Finding(
            rule_id="FIL-ENT-001",
            title="High entropy content",
            severity=LOW,
            confidence=Confidence.LOW,
            rationale="Near-random bytes indicate compressed or encrypted data.",
            evidence=[Evidence(source="entropy", value=f"{item.entropy:.2f} of 8 bits per byte")],
            limitations="Media, compressed and legitimately encrypted files look the same.",
        )


def _yara(item: FileAnalysis) -> Iterator[Finding]:
    for match in item.yara.matches if item.yara else []:
        description = next(
            (v for k, v in match.meta.items() if k.lower() in {"description", "desc"}), None
        )
        evidence = [Evidence(source="rule file", value=match.rule_file)]
        evidence += [
            Evidence(source=f"{s.identifier} at offset {s.offset:#x}", value=s.preview)
            for s in match.strings[:10]
        ]
        yield Finding(
            rule_id="FIL-YAR-001",
            title=f"YARA rule matched: {match.rule}",
            severity=MEDIUM,
            confidence=Confidence.MEDIUM,
            rationale="The condition of a rule you supplied is true for this file. "
            + (
                f"The rule describes itself as: {description}"
                if description
                else "The rule has no description; read its source to interpret the match."
            ),
            evidence=evidence,
            limitations="Severity is fixed, not taken from the rule. A match is only as reliable "
            "as the rule, and broad rules also match harmless files.",
        )


def _pe(pe: PeInfo) -> Iterator[Finding]:
    packed = [s for s in pe.sections if s.raw_size >= 1024 and s.entropy >= HIGH_ENTROPY]
    if packed:
        code = any(s.executable for s in packed)
        yield Finding(
            rule_id="FIL-PE-001",
            title="High entropy code section" if code else "High entropy data section",
            severity=MEDIUM if code else LOW,
            confidence=Confidence.MEDIUM if code else Confidence.LOW,
            rationale="Near-random section content suggests that the program is packed or carries "
            "compressed or encrypted data, which hides it from static analysis.",
            evidence=[
                Evidence(source=f"section {s.name}", value=f"entropy {s.entropy:.2f}")
                for s in packed[:10]
            ],
            limitations="Commercial protectors, installers and embedded images cause this too.",
        )
    if loose := [s for s in pe.sections if s.executable and s.writable]:
        yield Finding(
            rule_id="FIL-PE-002",
            title="Section is both writable and executable",
            severity=MEDIUM,
            confidence=Confidence.MEDIUM,
            rationale="Code that can modify itself is typical of packers; compilers normally keep "
            "these permissions apart.",
            evidence=[Evidence(source="section", value=s.name) for s in loose[:10]],
            limitations="Some legitimate protectors and old toolchains do this.",
        )
    entry = next((s for s in pe.sections if s.name == pe.entry_section), None)
    if pe.entry_point and not (entry and entry.executable):
        yield Finding(
            rule_id="FIL-PE-003",
            title="Entry point is outside executable sections",
            severity=MEDIUM,
            confidence=Confidence.MEDIUM,
            rationale="Execution would start at an address that the headers do not mark as code.",
            evidence=[
                Evidence(source="entry point", value=f"{pe.entry_point:#x}"),
                Evidence(source="section", value=pe.entry_section or "(none)"),
            ],
            limitations="Malformed but harmless files exist, especially very small ones.",
        )
    names = {f.removesuffix("W").removesuffix("A") for i in pe.imports for f in i.functions}
    if len(used := sorted(names & _INJECTION)) >= 2:
        yield Finding(
            rule_id="FIL-PE-004",
            title="Imports functions that can alter other processes",
            severity=MEDIUM,
            confidence=Confidence.LOW,
            rationale="Together these functions allow writing to or starting code in another "
            "process.",
            evidence=[Evidence(source="imports", value=", ".join(used))],
            limitations="Debuggers, security and accessibility software need them. An import does "
            "not show that the function is called.",
        )
    if pe.overlay_size:
        yield Finding(
            rule_id="FIL-PE-005",
            title="Data appended after the last section",
            severity=INFO,
            confidence=Confidence.HIGH,
            rationale="The overlay is not mapped by the loader but the program can read it.",
            evidence=[Evidence(source="overlay", value=f"{pe.overlay_size} bytes")],
            limitations="Normal for installers and self-extracting archives.",
        )
    if pe.timestamp and pe.timestamp > datetime.now(UTC):
        yield Finding(
            rule_id="FIL-PE-006",
            title="Compile time is in the future",
            severity=INFO,
            confidence=Confidence.HIGH,
            rationale="The header timestamp cannot be used to date this file.",
            evidence=[Evidence(source="TimeDateStamp", value=pe.timestamp.isoformat())],
            limitations="Reproducible builds store a hash in this field.",
        )
    if not pe.has_signature:
        yield Finding(
            rule_id="FIL-PE-007",
            title="No embedded Authenticode signature",
            severity=INFO,
            confidence=Confidence.HIGH,
            rationale="The file does not name a publisher.",
            limitations="Much legitimate software is unsigned, and Windows components may be "
            "signed through separate catalogue files.",
        )
