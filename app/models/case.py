"""A case: several analyses plus the analyst's mapping, notes and decisions."""

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import Field

from app import __version__
from app.models.analysis import DISCLAIMER, AnalysisRecord, Confidence, Indicator
from app.models.base import Model

CASE_SCHEMA_VERSION = "0.4"


def now() -> datetime:
    return datetime.now(UTC)


class MappingStatus(StrEnum):
    PREDICTED = "predicted"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class MappingOrigin(StrEnum):
    AUTOMATIC = "automatic"
    ANALYST = "analyst"


class Observation(Model):
    """What was seen and why it suggests the technique."""

    analysis_id: str | None = None
    rule_id: str | None = None
    text: str
    rationale: str


class AttackMapping(Model):
    id: str
    technique_id: str
    technique_name: str
    tactics: list[str]
    reference: str
    observations: list[Observation]
    confidence: Confidence
    status: MappingStatus = MappingStatus.PREDICTED
    origin: MappingOrigin
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    review_note: str | None = None


class AttackSource(Model):
    version: str
    modified: str
    source: str


class AnalystText(Model):
    at: datetime = Field(default_factory=now)
    analyst: str
    text: str


class RiskLevel(StrEnum):
    NONE_OBSERVED = "none observed"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"


class RiskDecision(Model):
    """The analyst's own level. Shown next to the computed one, never instead of it."""

    at: datetime = Field(default_factory=now)
    analyst: str
    level: RiskLevel
    reason: str


class CaseEvent(Model):
    at: datetime = Field(default_factory=now)
    analyst: str | None = None
    action: str


class Case(Model):
    schema_version: str = CASE_SCHEMA_VERSION
    tool_version: str = __version__
    case_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    created_at: datetime = Field(default_factory=now)
    attack_source: AttackSource
    analyses: list[AnalysisRecord] = Field(default_factory=list)
    mappings: list[AttackMapping] = Field(default_factory=list)
    notes: list[AnalystText] = Field(default_factory=list)
    recommendations: list[AnalystText] = Field(default_factory=list)
    risk_decision: RiskDecision | None = None
    history: list[CaseEvent] = Field(default_factory=list)


# --- computed for reports, never stored in the case file ---


class RiskContribution(Model):
    area: str
    points: int
    reason: str


class RiskAssessment(Model):
    level: RiskLevel
    points: int
    contributions: list[RiskContribution]
    explanation: str
    caveats: list[str]


class SuggestedAction(Model):
    text: str
    because: str


class SharedIndicator(Model):
    indicator: Indicator
    analyses: list[str]


class CaseReport(Model):
    generated_at: datetime = Field(default_factory=now)
    disclaimer: str = DISCLAIMER
    case: Case
    risk: RiskAssessment
    suggested_actions: list[SuggestedAction]
    indicators: list[Indicator]
    shared_indicators: list[SharedIndicator]
