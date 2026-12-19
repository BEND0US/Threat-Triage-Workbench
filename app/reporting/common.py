"""Wording and derived text shared by all report formats."""

from collections import Counter
from collections.abc import Sequence

from app.models.analysis import AnalysisRecord, Severity
from app.models.case import CaseReport, MappingStatus
from app.models.email import AuthTrust
from app.models.intel import LookupMode, SourceResult

ATTACK_NOTICE = (
    "\u00a9 2026 The MITRE Corporation. This work is reproduced and distributed with the "
    "permission of The MITRE Corporation."
)
TRUST_TEXT = {
    AuthTrust.ANALYST_TRUSTED: "from a server you marked as trusted",
    AuthTrust.UNVERIFIED_TOPMOST: "UNVERIFIED: topmost header used, origin not confirmed",
    AuthTrust.NO_TRUSTED_HEADER: "not evaluated: no header from a trusted server",
    AuthTrust.ABSENT: "no Authentication-Results header",
}
MODE_TEXT = {
    LookupMode.LIVE: "live lookup; recent answers come from the local cache",
    LookupMode.OFFLINE: "offline; local cache only, answers may be old",
    LookupMode.SAMPLE: "SYNTHETIC SAMPLE DATA, not real intelligence",
}


def when(result: SourceResult) -> str:
    """Query time of a result, with a note when it was cached."""
    if not result.queried_at:
        return "-"
    note = " (cached)" if result.from_cache else ""
    return result.queried_at.strftime("%Y-%m-%d %H:%M UTC") + note


def count_severities(records: Sequence[AnalysisRecord]) -> list[tuple[str, int]]:
    counts = Counter(f.severity for r in records for f in r.findings)
    return [(s.value, counts[s]) for s in reversed(Severity)]


def not_performed(records: Sequence[AnalysisRecord], *, mapped: bool = False) -> str:
    """Say plainly what a report does not cover."""
    missing = []
    if any(r.file or r.email for r in records):
        missing.append("execution of samples")
    if any(r.threat_intel for r in records):
        missing.append("contact with the indicators themselves")
    else:
        missing.append("threat intelligence lookups")
    if not mapped:
        missing.append("MITRE ATT&CK mapping (add this analysis to a case)")
    if any(r.file and not r.file.yara for r in records):
        missing.append("YARA scan of at least one file (no rules supplied)")
    return ", ".join(missing)


def record_references(record: AnalysisRecord) -> list[str]:
    """Pages behind the lookup results. Written without a scheme, so never clickable."""
    lookups = record.threat_intel.lookups if record.threat_intel else []
    return [
        f"{result.source}: {result.reference.removeprefix('https://')}"
        for lookup in lookups
        for result in lookup.results
        if result.reference
    ]


def case_references(report: CaseReport) -> list[str]:
    case = report.case
    found = [text for a in case.analyses for text in record_references(a)]
    found += [
        f"MITRE ATT&CK {m.technique_id}: {m.reference.removeprefix('https://')}"
        for m in case.mappings
    ]
    source = case.attack_source
    found.append(
        f"ATT&CK Enterprise {source.version} ({source.modified}), "
        f"{source.source.removeprefix('https://')}. {ATTACK_NOTICE}"
    )
    return list(dict.fromkeys(found))


def case_summary(report: CaseReport) -> list[str]:
    case = report.case
    kinds = Counter(a.subject.kind for a in case.analyses)
    parts = ", ".join(f"{n} {kind}" for kind, n in kinds.items()) or "none"
    total = sum(len(a.findings) for a in case.analyses)
    statuses = Counter(m.status for m in case.mappings)
    lines = [
        f"Analyses in this case: {parts}. Observations for review: {total}.",
        f"Computed review priority: {report.risk.level.value}.",
        f"ATT&CK techniques: {statuses[MappingStatus.CONFIRMED]} confirmed by an analyst, "
        f"{statuses[MappingStatus.PREDICTED]} predicted and not confirmed, "
        f"{statuses[MappingStatus.REJECTED]} rejected.",
    ]
    if case.risk_decision:
        lines.insert(
            2, f"Level set by {case.risk_decision.analyst}: {case.risk_decision.level.value}."
        )
    return lines
