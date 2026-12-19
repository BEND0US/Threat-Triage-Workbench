from pathlib import Path

import pytest

from app.analyzers.attack.mapper import MAPPED_RULES, suggest
from app.analyzers.case import service
from app.analyzers.case.assessment import area_of, assess_risk, build_report
from app.analyzers.email.analyzer import analyze_email_bytes
from app.analyzers.file.analyzer import analyze_file_bytes
from app.analyzers.ioc.analyzer import lookup_indicators
from app.analyzers.ioc.indicators import parse_indicator
from app.core.config import IntelSettings, Limits
from app.core.errors import InputError
from app.integrations.attack_data import build_index, load_index
from app.models.analysis import AnalysisRecord, Confidence, Finding, Severity
from app.models.case import MappingStatus, RiskLevel
from app.models.intel import LookupMode
from tests.builders import build_pe

ANALYST = "Ayşe"


def email(suspicious: Path) -> AnalysisRecord:
    return analyze_email_bytes(suspicious.read_bytes(), suspicious.name, Limits())


def with_findings(*items: tuple[str, Severity, Confidence]) -> AnalysisRecord:
    record = analyze_file_bytes(b"plain", "a.txt", Limits())
    record.findings = [
        Finding(rule_id=r, title="t", severity=s, confidence=c, rationale="r") for r, s, c in items
    ]
    return record


# --- ATT&CK data ---


def test_every_rule_points_to_a_current_technique() -> None:
    index = load_index()
    for techniques in MAPPED_RULES.values():
        for technique_id in techniques:
            technique = index.techniques[technique_id]
            assert not technique.revoked and not technique.deprecated
            assert technique.tactics


def test_index_resolves_revoked_and_rejects_unknown() -> None:
    index = load_index()
    assert index.resolve("t1672").id == "T1684.002"
    assert index.resolve("T1566.001").url == "https://attack.mitre.org/techniques/T1566/001/"
    assert index.display_name(index.resolve("T1566.001")) == "Phishing: Spearphishing Attachment"
    with pytest.raises(InputError):
        index.resolve("T9999")


def test_build_index_from_stix() -> None:
    def pattern(stix_id: str, number: str, **extra: object) -> dict[str, object]:
        return {
            "type": "attack-pattern", "id": stix_id, "name": f"N{number}",
            "external_references": [{"source_name": "mitre-attack", "external_id": number}],
            "kill_chain_phases": [{"phase_name": "execution"}], **extra,
        }  # fmt: skip

    index = build_index(
        {
            "objects": [
                {"type": "x-mitre-collection", "x_mitre_version": "1.0", "modified": "2026-01-02T"},
                {"type": "marking-definition", "definition": {"statement": "(c)"}},
                {"type": "x-mitre-tactic", "x_mitre_shortname": "execution", "name": "Execution"},
                pattern("a", "T1001", revoked=True),
                pattern("b", "T1002", revoked=True),
                pattern("c", "T1003"),
                pattern("d", "T1004", revoked=True),
                {"type": "relationship", "relationship_type": "revoked-by",
                 "source_ref": "a", "target_ref": "b"},
                {"type": "relationship", "relationship_type": "revoked-by",
                 "source_ref": "b", "target_ref": "c"},
            ]
        }
    )  # fmt: skip
    assert index.resolve("T1001").id == "T1003"
    assert index.resolve("T1003").tactics == ["Execution"]
    with pytest.raises(InputError, match="without a replacement"):
        index.resolve("T1004")


# --- mapping ---


def test_automatic_mappings_are_explained_predictions(suspicious: Path) -> None:
    case = service.create_case("c", [email(suspicious)])
    assert {m.technique_id for m in case.mappings} == {
        "T1684.002", "T1566.002", "T1566.001", "T1036.007",
    }  # fmt: skip
    for mapping in case.mappings:
        assert mapping.status is MappingStatus.PREDICTED and mapping.reviewed_by is None
        assert mapping.confidence is not Confidence.HIGH
        assert all(o.rationale and o.text and o.rule_id for o in mapping.observations)


def test_minimum_severity_is_respected() -> None:
    index = load_index()
    weak = with_findings(("FIL-TYP-001", Severity.LOW, Confidence.MEDIUM))
    strong = with_findings(("FIL-TYP-001", Severity.HIGH, Confidence.MEDIUM))
    assert suggest(weak, index) == []
    assert [s.technique_id for s in suggest(strong, index)] == ["T1036.008"]


def test_yara_metadata_mapping(tmp_path: Path) -> None:
    rule = tmp_path / "r.yar"
    rule.write_text('rule r : T1059_001 { meta: mitre = "T1672, T9999, XT1055" condition: true }')
    record = analyze_file_bytes(b"x", "a", Limits(), [rule])
    found = {s.technique_id: s for s in suggest(record, load_index())}
    assert set(found) == {"T1059.001", "T1684.002"}
    assert "replaced T1672" in found["T1684.002"].observation.rationale


def test_review_records_who_when_and_why(suspicious: Path) -> None:
    case = service.create_case("c", [email(suspicious)])
    service.review_mapping(
        case, ANALYST, "m2", MappingStatus.CONFIRMED, "checked", "T1598.003", Confidence.HIGH
    )
    mapping = case.mappings[1]
    assert (mapping.technique_id, mapping.status, mapping.confidence) == (
        "T1598.003", "confirmed", "high",
    )  # fmt: skip
    assert mapping.tactics == ["Reconnaissance"]
    assert (mapping.reviewed_by, mapping.review_note) == (ANALYST, "checked")
    event = case.history[-1]
    assert event.analyst == ANALYST and "T1566.002 -> T1598.003" in event.action


@pytest.mark.parametrize(
    ("analyst", "mapping", "note", "technique"),
    [("", "M1", "n", None), (ANALYST, "M99", "n", None), (ANALYST, "M1", " ", None),
     (ANALYST, "M1", "n", "T1566.001"), (ANALYST, "M1", "n", "nope")],
)  # fmt: skip
def test_invalid_review_changes_nothing(
    suspicious: Path, analyst: str, mapping: str, note: str, technique: str | None
) -> None:
    case = service.create_case("c", [email(suspicious)])
    before = case.model_dump()
    with pytest.raises(InputError):
        service.review_mapping(case, analyst, mapping, MappingStatus.CONFIRMED, note, technique)
    assert case.model_dump() == before


def test_new_evidence_reopens_a_reviewed_mapping(suspicious: Path) -> None:
    case = service.create_case("c", [email(suspicious)])
    target = next(m for m in case.mappings if m.technique_id == "T1036.007")
    service.review_mapping(case, ANALYST, target.id, MappingStatus.REJECTED, "no")
    service.add_analysis(case, analyze_file_bytes(build_pe(), "a.pdf.exe", Limits()))
    assert target.status is MappingStatus.PREDICTED
    assert len(target.observations) == 2
    assert any("review again" in e.action for e in case.history)


def test_analyst_mapping_starts_as_prediction(suspicious: Path) -> None:
    record = email(suspicious)
    case = service.create_case("c", [record])
    args = ("seen", "because", Confidence.LOW)
    item = service.add_mapping(case, ANALYST, "T1598.003", *args, record.analysis_id)
    assert (item.id, item.status, item.origin) == ("M5", "predicted", "analyst")
    for technique, analysis in (("T1598.003", None), ("T1055", "unknown")):
        with pytest.raises(InputError):
            service.add_mapping(case, ANALYST, technique, *args, analysis)


def test_same_analysis_cannot_be_added_twice(suspicious: Path) -> None:
    record = email(suspicious)
    with pytest.raises(InputError, match="already"):
        service.create_case("c", [record, record])


# --- risk ---

H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW
CH, CL = Confidence.HIGH, Confidence.LOW


@pytest.mark.parametrize(
    ("findings", "level"),
    [
        ([], RiskLevel.NONE_OBSERVED),
        ([("FIL-YAR-001", L, CH)], RiskLevel.LOW),
        ([("FIL-YAR-001", H, CH)], RiskLevel.MODERATE),
        ([("INT-VTL-001", H, CH)], RiskLevel.MODERATE),
        ([("EML-URL-001", H, CH), ("EML-URL-002", H, CH), ("EML-URL-003", H, CH)],
         RiskLevel.MODERATE),
        ([("EML-URL-001", H, CH), ("EML-ATT-002", H, CH)], RiskLevel.HIGH),
        ([("EML-URL-001", H, CL), ("EML-ATT-002", M, CH)], RiskLevel.MODERATE),
        ([("EML-URL-004", L, CL)], RiskLevel.NONE_OBSERVED),
    ],
)  # fmt: skip
def test_risk_levels(findings: list[tuple[str, Severity, Confidence]], level: RiskLevel) -> None:
    assert assess_risk(service.create_case("c", [with_findings(*findings)])).level is level


def test_confirming_a_single_finding_cannot_reach_high() -> None:
    case = service.create_case("c", [with_findings(("EML-ATT-002", H, CH))])
    for mapping in list(case.mappings):
        service.review_mapping(case, ANALYST, mapping.id, MappingStatus.CONFIRMED, "ok")
    assert assess_risk(case).level is RiskLevel.MODERATE


def test_every_rule_family_has_a_risk_area() -> None:
    for prefix in ("EML-SND", "EML-DOM", "EML-AUT", "EML-SPF", "EML-DKIM", "EML-DMARC", "EML-RCV",
                   "EML-URL", "EML-ATT", "FIL-NAM", "FIL-TYP", "FIL-DOC", "FIL-ARC", "FIL-ENT",
                   "FIL-PE", "FIL-YAR", "INT-VTL", "INT-ABU", "INT-OTX"):  # fmt: skip
        assert area_of(f"{prefix}-001"), prefix


def test_sample_intelligence_is_left_out_of_risk() -> None:
    record = lookup_indicators(
        [parse_indicator("198.51.100.23")], IntelSettings(), mode=LookupMode.SAMPLE
    )
    risk = assess_risk(service.create_case("c", [record]))
    assert record.findings and risk.level is RiskLevel.NONE_OBSERVED
    assert any("Synthetic" in c for c in risk.caveats)


def test_incomplete_analysis_is_mentioned() -> None:
    record = with_findings()
    record.complete, record.warnings = False, ["x"]
    report = build_report(service.create_case("c", [record]))
    assert any("incomplete" in c for c in report.risk.caveats)
    assert any("incomplete" in a.text for a in report.suggested_actions)


def test_analyst_level_does_not_hide_computed_level(suspicious: Path) -> None:
    case = service.create_case("c", [email(suspicious)])
    service.set_risk(case, ANALYST, RiskLevel.LOW, "training mail")
    report = build_report(case)
    assert report.risk.level is RiskLevel.HIGH
    assert report.case.risk_decision and report.case.risk_decision.level is RiskLevel.LOW


def test_shared_indicators(suspicious: Path) -> None:
    other = analyze_file_bytes(b"see http://login.collector.test/x", "n.txt", Limits())
    report = build_report(service.create_case("c", [email(suspicious), other]))
    assert [s.indicator.value for s in report.shared_indicators] == ["login.collector.test"]
    values = [(i.type, i.value) for i in report.indicators]
    assert len(values) == len(set(values))
    # merging must not change the stored analyses
    assert report.case.analyses[1].indicators[0].sources == ["analysed file"]
