"""Suggests ATT&CK techniques for findings.

Every suggestion starts as a prediction: static traits show what a sample could
be used for, not what an adversary did. Only an analyst can confirm one.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from app.core.errors import InputError
from app.integrations.attack_data import AttackIndex
from app.models.analysis import AnalysisRecord, Confidence, Finding, Severity
from app.models.case import Observation

LOW, MEDIUM = Confidence.LOW, Confidence.MEDIUM


@dataclass(frozen=True)
class Suggestion:
    technique_id: str
    confidence: Confidence
    observation: Observation


@dataclass(frozen=True)
class _Rule:
    technique: str
    confidence: Confidence
    rationale: str
    minimum: Severity = Severity.INFO


_ATTACHMENT = (
    "The message delivers a file of a kind that can run code or show a fake page when opened."
)
_LINK = "The message contains a link built in a way that hides or disguises its destination."
_DOUBLE = "The name shows a harmless extension in front of the real, executable one."
_RTLO = "Text-direction characters in the name can hide its real extension."
_PACKED = "The program's sections look packed, which hides code from static analysis."
_RULES: dict[str, list[_Rule]] = {
    "EML-SND-003": [
        _Rule("T1684.001", LOW, "The display name presents the sender as someone else.")
    ],
    "EML-DMARC-001": [
        _Rule(
            "T1684.002",
            LOW,
            "The receiving server could not confirm the visible From domain, as with a forged "
            "sender address.",
            Severity.HIGH,
        )
    ],
    "EML-URL-001": [_Rule("T1566.002", MEDIUM, _LINK)],
    "EML-URL-003": [_Rule("T1566.002", MEDIUM, _LINK)],
    "EML-URL-005": [_Rule("T1566.002", LOW, _LINK)],
    "EML-ATT-001": [_Rule("T1566.001", MEDIUM, _ATTACHMENT), _Rule("T1036.002", MEDIUM, _RTLO)],
    "EML-ATT-002": [_Rule("T1566.001", MEDIUM, _ATTACHMENT), _Rule("T1036.007", MEDIUM, _DOUBLE)],
    "EML-ATT-003": [_Rule("T1566.001", MEDIUM, _ATTACHMENT)],
    "EML-ATT-004": [
        _Rule("T1566.001", MEDIUM, _ATTACHMENT),
        _Rule("T1036.008", MEDIUM, "Executable content is named as another file type."),
    ],
    "EML-ATT-005": [_Rule("T1566.001", LOW, _ATTACHMENT)],
    "EML-ATT-006": [_Rule("T1566.001", LOW, _ATTACHMENT)],
    "FIL-NAM-001": [_Rule("T1036.002", MEDIUM, _RTLO)],
    "FIL-NAM-002": [_Rule("T1036.007", MEDIUM, _DOUBLE)],
    "FIL-TYP-001": [
        _Rule(
            "T1036.008",
            MEDIUM,
            "Executable content is named as another file type.",
            Severity.HIGH,
        )
    ],
    "FIL-DOC-001": [
        _Rule("T1059.005", LOW, "The document carries VBA macros; their content was not examined.")
    ],
    "FIL-PE-001": [_Rule("T1027.002", LOW, _PACKED, Severity.MEDIUM)],
    "FIL-PE-002": [_Rule("T1027.002", LOW, _PACKED)],
    "FIL-PE-004": [
        _Rule(
            "T1055",
            LOW,
            "The program imports functions used to run code in other processes. An import does "
            "not show that it is used this way.",
        )
    ],
}
MAPPED_RULES = {rule: [r.technique for r in rules] for rule, rules in _RULES.items()}
_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH]
_TECHNIQUE_ID = re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?![0-9])")


def suggest(record: AnalysisRecord, index: AttackIndex) -> list[Suggestion]:
    result = [s for f in record.findings for s in _from_finding(record, f)]
    result += _from_yara(record, index)
    return result


def _from_finding(record: AnalysisRecord, finding: Finding) -> Iterator[Suggestion]:
    for rule in _RULES.get(finding.rule_id, []):
        if _ORDER.index(finding.severity) < _ORDER.index(rule.minimum):
            continue
        detail = "; ".join(e.value for e in finding.evidence[:2])[:400]
        yield Suggestion(
            rule.technique,
            rule.confidence,
            Observation(
                analysis_id=record.analysis_id,
                rule_id=finding.rule_id,
                text=f"{finding.title}: {detail}" if detail else finding.title,
                rationale=rule.rationale,
            ),
        )


def _from_yara(record: AnalysisRecord, index: AttackIndex) -> Iterator[Suggestion]:
    """Use technique IDs that a matching rule's author wrote into its metadata."""
    matches = record.file.yara.matches if record.file and record.file.yara else []
    for match in matches:
        text = " ".join([*match.tags, *(f"{k} {v}" for k, v in match.meta.items())])
        for found in dict.fromkeys(_TECHNIQUE_ID.findall(text.replace("_", "."))):
            try:
                technique = index.resolve(found)
            except InputError:
                continue  # not in this ATT&CK version; the rule text stays in the report
            note = f" MITRE has since replaced {found}." if technique.id != found else ""
            yield Suggestion(
                technique.id,
                LOW,
                Observation(
                    analysis_id=record.analysis_id,
                    rule_id="FIL-YAR-001",
                    text=f"YARA rule matched: {match.rule} ({match.rule_file})",
                    rationale=f"The rule's author names {found} in its metadata.{note}",
                ),
            )
