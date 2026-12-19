"""Common analysis model.

Every analyzer returns an ``AnalysisRecord`` and every renderer reads one. A
later module adds its own optional section next to ``threat_intel`` and raises
``SCHEMA_VERSION``.
"""

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import Field

from app import __version__
from app.models.base import FileHashes, IndicatorType, Model
from app.models.email import EmailAnalysis
from app.models.file import FileAnalysis
from app.models.intel import ThreatIntel

SCHEMA_VERSION = "0.3"

DISCLAIMER = (
    "Findings are observations for analyst review. No single finding, and no "
    "absence of findings, is a verdict on whether the sample is malicious."
)


class Severity(StrEnum):
    """How much attention the observation deserves if it holds."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Confidence(StrEnum):
    """How strongly the evidence supports the concern behind the finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Evidence(Model):
    source: str
    value: str


class Finding(Model):
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    rationale: str
    evidence: list[Evidence] = Field(default_factory=list)
    limitations: str | None = None


class Indicator(Model):
    """Something observed in the sample. Being listed does not imply malice."""

    type: IndicatorType
    value: str
    defanged: str
    sources: list[str]


class Subject(Model):
    """The analysed input. For files only the name is kept, never the full path."""

    kind: str
    filename: str = Field(description="File name, or a label when the input is not a file.")
    size: int | None = None
    hashes: FileHashes | None = None


class AnalysisRecord(Model):
    schema_version: str = SCHEMA_VERSION
    tool_version: str = __version__
    analysis_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    disclaimer: str = DISCLAIMER
    subject: Subject
    complete: bool = Field(description="False when a limit or defect left something unexamined.")
    warnings: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    indicators: list[Indicator] = Field(default_factory=list)
    email: EmailAnalysis | None = None
    file: FileAnalysis | None = None
    threat_intel: ThreatIntel | None = None
