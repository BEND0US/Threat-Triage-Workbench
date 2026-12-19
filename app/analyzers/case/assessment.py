"""Risk assessment, suggested actions and links between analyses.

The level orders work; it is not a malware verdict. Each area of evidence counts
once, through its strongest finding, so many similar findings do not add up, and
"high" needs at least two areas, so no single detection or reputation score can
reach it.
"""

from collections.abc import Iterator

from app.models.analysis import AnalysisRecord, Confidence, Finding, Indicator, Severity
from app.models.base import IndicatorType
from app.models.case import (
    Case,
    CaseReport,
    MappingStatus,
    RiskAssessment,
    RiskContribution,
    RiskLevel,
    SharedIndicator,
    SuggestedAction,
)
from app.models.intel import LookupMode

_AREAS = [
    ("Sender identity", ("EML-SND", "EML-DOM", "EML-AUT", "EML-SPF", "EML-DKIM", "EML-DMARC",
                         "EML-RCV")),
    ("Links", ("EML-URL",)),
    ("Files and attachments", ("EML-ATT", "FIL-NAM", "FIL-TYP", "FIL-DOC", "FIL-ARC", "FIL-ENT",
                               "FIL-PE")),
    ("YARA detections", ("FIL-YAR",)),
    ("Reputation", ("INT-",)),
]  # fmt: skip
_POINTS = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3}
_CONFIRMED_POINTS = 2


def area_of(rule_id: str) -> str | None:
    return next((name for name, prefixes in _AREAS if rule_id.startswith(prefixes)), None)


def _points(finding: Finding) -> int:
    return max(_POINTS[finding.severity] - (finding.confidence is Confidence.LOW), 0)


def is_synthetic(record: AnalysisRecord) -> bool:
    return bool(record.threat_intel and record.threat_intel.mode is LookupMode.SAMPLE)


def assess_risk(case: Case) -> RiskAssessment:
    findings = [f for a in case.analyses if not is_synthetic(a) for f in a.findings]
    contributions = []
    for area, _ in _AREAS:
        in_area = [f for f in findings if area_of(f.rule_id) == area]
        strongest = max(in_area, key=_points, default=None)
        if strongest and _points(strongest):
            contributions.append(
                RiskContribution(
                    area=area,
                    points=_points(strongest),
                    reason=f"{strongest.title} ({strongest.rule_id}, {strongest.severity.value}, "
                    f"confidence {strongest.confidence.value})",
                )
            )
    # Confirmed techniques rest on the same findings, so they are not an area of their own.
    strong = sum(c.points >= 2 for c in contributions)
    confirmed = [m for m in case.mappings if m.status is MappingStatus.CONFIRMED]
    if confirmed:
        contributions.append(
            RiskContribution(
                area="Analyst-confirmed techniques",
                points=_CONFIRMED_POINTS,
                reason=", ".join(m.technique_id for m in confirmed),
            )
        )
    total = sum(c.points for c in contributions)
    if strong >= 2 and total >= 5:
        level = RiskLevel.HIGH
    elif total >= 3:
        level = RiskLevel.MODERATE
    else:
        level = RiskLevel.LOW if total else RiskLevel.NONE_OBSERVED

    caveats = ["The level sets a priority for review. It is not a verdict on the sample."]
    if any(not a.complete for a in case.analyses):
        caveats.append("At least one analysis is incomplete, so the level may be too low.")
    if any(is_synthetic(a) for a in case.analyses):
        caveats.append("Synthetic sample data is in this case and was left out of the level.")
    if len(case.analyses) > 1:
        caveats.append("The level assumes that all analyses in the case belong together.")
    return RiskAssessment(
        level=level,
        points=total,
        contributions=contributions,
        explanation="Each area counts once, with its strongest finding: high 3, medium 2, low 1, "
        "one less if confidence is low. Confirmed techniques add 2 but are not an area. High needs "
        "5 points and two areas with at least 2; moderate needs 3 points.",
        caveats=caveats,
    )


def _actions(case: Case) -> Iterator[SuggestedAction]:
    """Suggestions tied to what was found. They describe checks, not conclusions."""
    by_rule: dict[str, str] = {}
    for record in case.analyses:
        if not is_synthetic(record):
            for finding in record.findings:
                if finding.severity is not Severity.INFO:
                    by_rule.setdefault(finding.rule_id, finding.title)

    def first(*prefixes: str) -> str | None:
        return next((f"{t} ({r})" for r, t in by_rule.items() if r.startswith(prefixes)), None)

    table = [
        (("EML-SND", "EML-DOM", "EML-DMARC", "EML-SPF", "EML-AUT"),
         "Verify the request with the claimed sender through a known, separate channel, and search "
         "the mail gateway for other messages from the same sender or Reply-To."),
        (("EML-URL",),
         "Search proxy and DNS logs for the listed hosts to see whether anyone opened the links. "
         "If credentials may have been entered, reset them and review sign-in logs."),
        (("EML-ATT",),
         "Search mailboxes and endpoints for the attachment's SHA-256, and find out whether a "
         "recipient opened it."),
        (("FIL-NAM", "FIL-TYP", "FIL-PE", "FIL-DOC", "FIL-ENT", "FIL-ARC"),
         "Search endpoints for the file's SHA-256. If static results stay inconclusive, hand the "
         "file to malware analysis in an isolated environment."),
        (("FIL-YAR",),
         "Read the matching YARA rule and check the matched strings in context before relying on "
         "the detection."),
        (("INT-",),
         "Open the source's own page for each reported indicator, check how recent the reports "
         "are, and search logs for contact before blocking."),
    ]  # fmt: skip
    for prefixes, text in table:
        if reason := first(*prefixes):
            yield SuggestedAction(text=text, because=reason)
    waiting = [m.id for m in case.mappings if m.status is MappingStatus.PREDICTED]
    if waiting:
        yield SuggestedAction(
            text="Review the predicted ATT&CK mappings and confirm or reject each one.",
            because=f"Not reviewed: {', '.join(waiting)}",
        )
    if incomplete := [a.subject.filename for a in case.analyses if not a.complete]:
        yield SuggestedAction(
            text="Resolve the warnings and repeat the incomplete analyses.",
            because=f"Incomplete: {', '.join(incomplete)[:500]}",
        )


def _merge_indicators(case: Case) -> tuple[list[Indicator], list[SharedIndicator]]:
    merged: dict[tuple[IndicatorType, str], Indicator] = {}
    seen_in: dict[tuple[IndicatorType, str], list[str]] = {}
    for record in case.analyses:
        for item in record.indicators:
            key = (item.type, item.value)
            sources = [f"{record.subject.filename}: {s}" for s in item.sources]
            if key in merged:
                merged[key].sources.extend(sources)
            else:
                merged[key] = item.model_copy(update={"sources": sources})
            names = seen_in.setdefault(key, [])
            if record.analysis_id not in names:
                names.append(record.analysis_id)
    shared = [
        SharedIndicator(indicator=merged[key], analyses=ids)
        for key, ids in seen_in.items()
        if len(ids) > 1
    ]
    return list(merged.values()), shared


def build_report(case: Case) -> CaseReport:
    indicators, shared = _merge_indicators(case)
    return CaseReport(
        case=case,
        risk=assess_risk(case),
        suggested_actions=list(_actions(case)),
        indicators=indicators,
        shared_indicators=shared,
    )
