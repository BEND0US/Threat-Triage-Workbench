"""Operations on a case. Each analyst action is recorded in the case history."""

from app.analyzers.attack.mapper import suggest
from app.core.errors import InputError
from app.integrations.attack_data import AttackIndex, Technique, load_index
from app.models.analysis import AnalysisRecord, Confidence
from app.models.case import (
    AnalystText,
    AttackMapping,
    AttackSource,
    Case,
    CaseEvent,
    MappingOrigin,
    MappingStatus,
    Observation,
    RiskDecision,
    RiskLevel,
    now,
)

_MAX_TEXT = 10_000


def create_case(title: str, records: list[AnalysisRecord]) -> Case:
    index = load_index()
    case = Case(
        title=_text(title, "title"),
        attack_source=AttackSource(
            version=index.version, modified=index.modified, source=index.source
        ),
        history=[CaseEvent(action="Case created")],
    )
    for record in records:
        add_analysis(case, record)
    return case


def add_analysis(case: Case, record: AnalysisRecord) -> None:
    if any(a.analysis_id == record.analysis_id for a in case.analyses):
        raise InputError(f"analysis {record.analysis_id} is already in the case")
    index = load_index()
    case.analyses.append(record)
    case.history.append(
        CaseEvent(action=f"Added {record.subject.kind} analysis {record.analysis_id}")
    )
    for item in suggest(record, index):
        technique = index.resolve(item.technique_id)
        mapping = next((m for m in case.mappings if m.technique_id == technique.id), None)
        if mapping is None:
            mapping = _new_mapping(case, index, technique, item.confidence, MappingOrigin.AUTOMATIC)
        elif mapping.status is not MappingStatus.PREDICTED:
            # A review covered the evidence known at the time, not this.
            case.history.append(
                CaseEvent(
                    action=f"{mapping.id} {technique.id}: new observation, "
                    f"{mapping.status.value} -> predicted, review again"
                )
            )
            mapping.status = MappingStatus.PREDICTED
        elif mapping.confidence is Confidence.LOW and mapping.origin is MappingOrigin.AUTOMATIC:
            mapping.confidence = item.confidence
        mapping.observations.append(item.observation)


def _new_mapping(
    case: Case,
    index: AttackIndex,
    technique: Technique,
    confidence: Confidence,
    origin: MappingOrigin,
) -> AttackMapping:
    number = max((int(m.id[1:]) for m in case.mappings if m.id[1:].isdigit()), default=0) + 1
    mapping = AttackMapping(
        id=f"M{number}",
        technique_id=technique.id,
        technique_name=index.display_name(technique),
        tactics=technique.tactics,
        reference=technique.url,
        observations=[],
        confidence=confidence,
        origin=origin,
    )
    case.mappings.append(mapping)
    return mapping


def add_mapping(
    case: Case,
    analyst: str,
    technique_id: str,
    observation: str,
    rationale: str,
    confidence: Confidence,
    analysis_id: str | None = None,
) -> AttackMapping:
    """Add an analyst's own mapping. It is a prediction until someone confirms it."""
    analyst = _text(analyst, "analyst")
    index = load_index()
    technique = index.resolve(technique_id)
    if analysis_id and all(a.analysis_id != analysis_id for a in case.analyses):
        raise InputError("no analysis with this ID in the case")
    if existing := next((m for m in case.mappings if m.technique_id == technique.id), None):
        raise InputError(f"{technique.id} is already mapped as {existing.id}; review that instead")
    item = Observation(
        analysis_id=analysis_id,
        text=_text(observation, "observation"),
        rationale=_text(rationale, "rationale"),
    )
    mapping = _new_mapping(case, index, technique, confidence, MappingOrigin.ANALYST)
    mapping.observations.append(item)
    case.history.append(CaseEvent(analyst=analyst, action=f"Added {mapping.id} {technique.id}"))
    return mapping


def review_mapping(
    case: Case,
    analyst: str,
    mapping_id: str,
    status: MappingStatus,
    note: str,
    technique_id: str | None = None,
    confidence: Confidence | None = None,
) -> AttackMapping:
    """Confirm, reject or reopen a mapping, optionally correcting it."""
    analyst, note = _text(analyst, "analyst"), _text(note, "note")
    mapping = next((m for m in case.mappings if m.id.lower() == mapping_id.lower()), None)
    if mapping is None:
        raise InputError("no mapping with this ID in the case")
    changes = []
    if technique_id:
        index = load_index()
        technique = index.resolve(technique_id)
        if any(m.technique_id == technique.id and m is not mapping for m in case.mappings):
            raise InputError(f"{technique.id} is already mapped in this case")
        if technique.id != mapping.technique_id:
            changes.append(f"technique {mapping.technique_id} -> {technique.id}")
            mapping.technique_id = technique.id
            mapping.technique_name = index.display_name(technique)
            mapping.tactics = technique.tactics
            mapping.reference = technique.url
    if confidence and confidence is not mapping.confidence:
        changes.append(f"confidence {mapping.confidence.value} -> {confidence.value}")
        mapping.confidence = confidence
    changes.append(f"status {mapping.status.value} -> {status.value}")
    mapping.status = status
    mapping.reviewed_by, mapping.reviewed_at, mapping.review_note = analyst, now(), note
    case.history.append(
        CaseEvent(analyst=analyst, action=f"Reviewed {mapping.id}: {', '.join(changes)}. {note}")
    )
    return mapping


def add_note(case: Case, analyst: str, text: str) -> None:
    case.notes.append(AnalystText(analyst=_text(analyst, "analyst"), text=_text(text, "note")))
    case.history.append(CaseEvent(analyst=analyst.strip(), action="Added a note"))


def add_recommendation(case: Case, analyst: str, text: str) -> None:
    case.recommendations.append(
        AnalystText(analyst=_text(analyst, "analyst"), text=_text(text, "recommendation"))
    )
    case.history.append(CaseEvent(analyst=analyst.strip(), action="Added a recommendation"))


def set_risk(case: Case, analyst: str, level: RiskLevel, reason: str) -> None:
    case.risk_decision = RiskDecision(
        analyst=_text(analyst, "analyst"), level=level, reason=_text(reason, "reason")
    )
    case.history.append(
        CaseEvent(analyst=analyst.strip(), action=f"Set risk level to {level.value}: {reason}")
    )


def _text(value: str, name: str) -> str:
    value = value.strip()
    if not value or len(value) > _MAX_TEXT:
        raise InputError(f"{name} must have 1 to {_MAX_TEXT} characters")
    return value
