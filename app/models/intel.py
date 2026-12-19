"""Threat intelligence section of the common analysis model."""

from datetime import datetime
from enum import StrEnum

from pydantic import Field

from app.models.base import IndicatorType, Model


class LookupStatus(StrEnum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    NOT_CACHED = "not_cached"
    NOT_CONFIGURED = "not_configured"
    UNSUPPORTED = "unsupported"
    ERROR = "error"


class Signal(StrEnum):
    """Normalised meaning of one source's answer. Never merged across sources."""

    REPORTED = "reported"
    NOT_REPORTED = "not_reported"
    UNKNOWN = "unknown"


class SourceResult(Model):
    source: str
    status: LookupStatus
    signal: Signal = Signal.UNKNOWN
    summary: str
    metrics: dict[str, int | float | str | bool | None] = Field(
        default_factory=dict, description="The source's own figures, unchanged."
    )
    context: list[str] = Field(default_factory=list)
    source_updated_at: datetime | None = Field(
        default=None, description="When the source last analysed or received a report."
    )
    queried_at: datetime | None = Field(
        default=None, description="When the source answered; older than now if cached."
    )
    from_cache: bool = False
    reference: str | None = None


class IndicatorLookup(Model):
    type: IndicatorType
    value: str
    defanged: str
    results: list[SourceResult]


class LookupMode(StrEnum):
    LIVE = "live"
    OFFLINE = "offline"
    SAMPLE = "sample"


class ThreatIntel(Model):
    mode: LookupMode
    lookups: list[IndicatorLookup]
