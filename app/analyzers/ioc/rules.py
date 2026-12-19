"""Explainable findings. Rule IDs are documented in docs/IOC_INTELLIGENCE.md.

Severity never exceeds medium: reputation alone is not proof.
"""

from collections.abc import Iterator

from app.models.analysis import Confidence, Evidence, Finding, Severity
from app.models.intel import IndicatorLookup, Signal, SourceResult, ThreatIntel

_VT_MANY = 3
_ABUSE_HIGH = 25


def evaluate(intel: ThreatIntel) -> list[Finding]:
    order = [Severity.MEDIUM, Severity.LOW, Severity.INFO]
    findings = [
        finding
        for lookup in intel.lookups
        for result in lookup.results
        if result.signal is Signal.REPORTED
        for finding in _finding(lookup, result)
    ]
    return sorted(findings, key=lambda f: order.index(f.severity))


def _number(result: SourceResult, name: str) -> int:
    value = result.metrics.get(name)
    return value if isinstance(value, int) else 0


def _finding(lookup: IndicatorLookup, result: SourceResult) -> Iterator[Finding]:
    evidence = [
        Evidence(source=lookup.type.value, value=lookup.defanged),
        Evidence(source=result.source, value=result.summary),
    ]
    if result.source == "VirusTotal":
        many = _number(result, "malicious") >= _VT_MANY
        yield Finding(
            rule_id="INT-VTL-001",
            title="Flagged by engines on VirusTotal",
            severity=Severity.MEDIUM if many else Severity.LOW,
            confidence=Confidence.MEDIUM if many else Confidence.LOW,
            rationale="Security vendors classify this indicator as malicious or suspicious."
            + ("" if many else " So few detections are often false positives."),
            evidence=evidence,
            limitations="Engines copy each other's results, and shared hosting can give harmless "
            "sites a bad reputation.",
        )
    elif result.source == "AbuseIPDB":
        high = _number(result, "abuse_confidence_score") >= _ABUSE_HIGH
        yield Finding(
            rule_id="INT-ABU-001",
            title="Reported to AbuseIPDB",
            severity=Severity.MEDIUM if high else Severity.LOW,
            confidence=Confidence.MEDIUM if high else Confidence.LOW,
            rationale="Users reported abusive traffic from this address.",
            evidence=evidence,
            limitations="Addresses are reassigned and shared (NAT, VPN, cloud). Reports are not "
            "verified.",
        )
    else:
        listed_good = result.metrics.get("whitelisted") is True
        yield Finding(
            rule_id="INT-OTX-001",
            title="Mentioned in OTX community pulses",
            severity=Severity.INFO if listed_good else Severity.LOW,
            confidence=Confidence.LOW,
            rationale="Community members included this indicator in threat reports, which may give "
            "context on related activity.",
            evidence=evidence,
            limitations="Anyone can publish a pulse, and very popular legitimate sites appear in "
            "many of them.",
        )
