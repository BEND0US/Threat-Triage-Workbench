"""VirusTotal, AlienVault OTX and AbuseIPDB.

Each provider builds one read-only request and normalises the answer. The
endpoints return existing records; they do not make the service scan anything.
"""

import base64
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import quote

from pydantic import BaseModel, Field, SecretStr, ValidationError

from app.core.config import IntelSettings
from app.core.domains import organizational_domain
from app.core.text import clean_unicode
from app.integrations.http import ApiClient, NotFoundError, ProviderError, Quota
from app.models.base import IndicatorType
from app.models.intel import LookupStatus, Signal, SourceResult

_ALL = frozenset(IndicatorType)
_MAX_CONTEXT = 10


def _context(*values: str | None) -> list[str]:
    cleaned = (clean_unicode(v).strip()[:200] for v in values if v)
    return list(dict.fromkeys(v for v in cleaned if v))[:_MAX_CONTEXT]


def _aware(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value and value.tzinfo is None else value


class Provider(ABC):
    name: ClassVar[str]
    key_variable: ClassVar[str]
    supported: ClassVar[frozenset[IndicatorType]] = _ALL

    def __init__(self, key: SecretStr | None, settings: IntelSettings) -> None:
        self.key = key
        self.settings = settings

    @property
    def variant(self) -> str:
        """Request settings that change the answer; part of the cache key."""
        return ""

    @abstractmethod
    def fetch(self, client: ApiClient, kind: IndicatorType, value: str) -> Any:
        """Return the decoded JSON answer."""

    @abstractmethod
    def normalize(self, data: Any, kind: IndicatorType, value: str) -> SourceResult:
        """Translate the answer. May raise ValidationError."""

    def lookup(self, client: ApiClient, kind: IndicatorType, value: str) -> SourceResult:
        """Query the source. Failures become an ``error`` result, never an exception."""
        try:
            return self.normalize(self.fetch(client, kind, value), kind, value)
        except NotFoundError:
            return SourceResult(
                source=self.name,
                status=LookupStatus.NOT_FOUND,
                summary="No record. This is not evidence that the indicator is safe.",
            )
        except ProviderError as exc:
            problem = str(exc)
        except (ValidationError, ValueError, OverflowError, OSError):
            problem = "response has an unexpected format"
        return SourceResult(source=self.name, status=LookupStatus.ERROR, summary=problem)

    def _secret(self) -> str:
        if self.key is None:
            raise ProviderError("API key is not configured")
        return self.key.get_secret_value()


# --- VirusTotal (https://docs.virustotal.com/reference) ---


class _VtStats(BaseModel):
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0


class _VtThreat(BaseModel):
    suggested_threat_label: str | None = None


class _VtAttributes(BaseModel):
    last_analysis_stats: _VtStats | None = None
    last_analysis_date: datetime | None = None
    reputation: int | None = None
    meaningful_name: str | None = None
    popular_threat_classification: _VtThreat | None = None


class _VtObject(BaseModel):
    id: str
    attributes: _VtAttributes


class _VtResponse(BaseModel):
    data: _VtObject


class VirusTotal(Provider):
    name = "VirusTotal"
    key_variable = "TTW_VIRUSTOTAL_API_KEY"
    _PATHS: ClassVar = {
        IndicatorType.IP: ("ip_addresses", "ip-address"),
        IndicatorType.DOMAIN: ("domains", "domain"),
        IndicatorType.URL: ("urls", "url"),
        IndicatorType.FILE_HASH: ("files", "file"),
    }

    def fetch(self, client: ApiClient, kind: IndicatorType, value: str) -> Any:
        if kind is IndicatorType.URL:
            identifier = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        else:
            identifier = quote(value, safe="")
        return client.get_json(
            self.name,
            f"https://www.virustotal.com/api/v3/{self._PATHS[kind][0]}/{identifier}",
            headers={"x-apikey": self._secret()},
            quota=Quota(self.settings.virustotal_per_minute, self.settings.virustotal_per_day),
        )

    def normalize(self, data: Any, kind: IndicatorType, value: str) -> SourceResult:
        item = _VtResponse.model_validate(data).data
        facts = item.attributes
        stats = facts.last_analysis_stats
        total = (
            stats.malicious + stats.suspicious + stats.harmless + stats.undetected if stats else 0
        )
        if not stats or not total:
            signal, summary = Signal.UNKNOWN, "Known, but no analysis results are available."
        else:
            flagged = stats.malicious + stats.suspicious
            signal = Signal.REPORTED if flagged else Signal.NOT_REPORTED
            summary = (
                f"{stats.malicious} of {total} engines say malicious, "
                f"{stats.suspicious} suspicious."
            )
        threat = facts.popular_threat_classification
        identifier = item.id if kind in (IndicatorType.URL, IndicatorType.FILE_HASH) else value
        return SourceResult(
            source=self.name,
            status=LookupStatus.FOUND,
            signal=signal,
            summary=summary,
            metrics={
                "malicious": stats.malicious if stats else None,
                "suspicious": stats.suspicious if stats else None,
                "harmless": stats.harmless if stats else None,
                "undetected": stats.undetected if stats else None,
                "community_reputation": facts.reputation,
            },
            context=_context(
                threat.suggested_threat_label if threat else None, facts.meaningful_name
            ),
            source_updated_at=_aware(facts.last_analysis_date),
            reference=f"https://www.virustotal.com/gui/{self._PATHS[kind][1]}/"
            + quote(identifier, safe=""),
        )


# --- AlienVault OTX (https://otx.alienvault.com/api and the official Python SDK) ---


class _OtxPulse(BaseModel):
    name: str = ""
    modified: datetime | None = None


class _OtxPulses(BaseModel):
    count: int
    pulses: list[_OtxPulse] = Field(default_factory=list)


class _OtxValidation(BaseModel):
    source: str = ""
    name: str = ""


class _OtxResponse(BaseModel):
    pulse_info: _OtxPulses
    validation: list[_OtxValidation] = Field(default_factory=list)


class Otx(Provider):
    name = "AlienVault OTX"
    key_variable = "TTW_OTX_API_KEY"

    def _section(self, kind: IndicatorType, value: str) -> tuple[str, str]:
        """API and web page names of an indicator type."""
        if kind is IndicatorType.IP:
            return ("IPv6" if ":" in value else "IPv4"), "ip"
        if kind is IndicatorType.DOMAIN:
            name = "domain" if organizational_domain(value) == value else "hostname"
            return name, name
        return ("url", "url") if kind is IndicatorType.URL else ("file", "file")

    def fetch(self, client: ApiClient, kind: IndicatorType, value: str) -> Any:
        section = self._section(kind, value)[0]
        return client.get_json(
            self.name,
            f"https://otx.alienvault.com/api/v1/indicators/{section}/"
            f"{quote(value, safe='')}/general",
            headers={"X-OTX-API-KEY": self._secret()},
            quota=Quota(),  # no published figure; the service's 429 answers are honoured
        )

    def normalize(self, data: Any, kind: IndicatorType, value: str) -> SourceResult:
        answer = _OtxResponse.model_validate(data)
        info = answer.pulse_info
        known_good = any(v.source in {"whitelist", "false_positive"} for v in answer.validation)
        dates = [d for p in info.pulses if (d := _aware(p.modified))]
        summary = (
            # Answers were observed to stop counting at 50.
            f"Listed in {info.count}{' or more' if info.count >= 50 else ''} community pulse(s)."
            if info.count
            else "Not listed in any community pulse."
        )
        if known_good:
            summary += " OTX also marks it as whitelisted or a known false positive."
        return SourceResult(
            source=self.name,
            status=LookupStatus.FOUND if info.count or known_good else LookupStatus.NOT_FOUND,
            signal=Signal.REPORTED if info.count else Signal.NOT_REPORTED,
            summary=summary,
            metrics={"pulse_count": info.count, "whitelisted": known_good},
            context=_context(*(p.name for p in info.pulses)),
            source_updated_at=max(dates, default=None),
            reference=f"https://otx.alienvault.com/indicator/{self._section(kind, value)[1]}/"
            + quote(value, safe=""),
        )


# --- AbuseIPDB (https://docs.abuseipdb.com) ---


class _AbuseData(BaseModel):
    abuseConfidenceScore: int = Field(ge=0, le=100)
    totalReports: int
    numDistinctUsers: int
    isWhitelisted: bool | None = None
    isTor: bool | None = None
    countryCode: str | None = None
    usageType: str | None = None
    isp: str | None = None
    lastReportedAt: datetime | None = None


class _AbuseResponse(BaseModel):
    data: _AbuseData


class AbuseIpDb(Provider):
    name = "AbuseIPDB"
    key_variable = "TTW_ABUSEIPDB_API_KEY"
    supported = frozenset({IndicatorType.IP})

    @property
    def variant(self) -> str:
        return f"days={self.settings.abuseipdb_max_age_days}"

    def fetch(self, client: ApiClient, kind: IndicatorType, value: str) -> Any:
        return client.get_json(
            self.name,
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": self._secret()},
            params={
                "ipAddress": value,
                "maxAgeInDays": str(self.settings.abuseipdb_max_age_days),
            },
            quota=Quota(per_day=self.settings.abuseipdb_per_day),
        )

    def normalize(self, data: Any, kind: IndicatorType, value: str) -> SourceResult:
        item = _AbuseResponse.model_validate(data).data
        days = self.settings.abuseipdb_max_age_days
        return SourceResult(
            source=self.name,
            status=LookupStatus.FOUND if item.totalReports else LookupStatus.NOT_FOUND,
            signal=Signal.REPORTED if item.totalReports else Signal.NOT_REPORTED,
            summary=f"{item.totalReports} report(s) from {item.numDistinctUsers} user(s) in "
            f"{days} days; abuse confidence {item.abuseConfidenceScore}%.",
            metrics={
                "abuse_confidence_score": item.abuseConfidenceScore,
                "total_reports": item.totalReports,
                "distinct_users": item.numDistinctUsers,
                "whitelisted": item.isWhitelisted,
                "tor": item.isTor,
                "period_days": days,
            },
            context=_context(item.isp, item.usageType, item.countryCode),
            source_updated_at=_aware(item.lastReportedAt),
            reference=f"https://www.abuseipdb.com/check/{quote(value, safe='')}",
        )


def build_providers(settings: IntelSettings) -> dict[str, Provider]:
    """All sources by their command line name."""
    return {
        "virustotal": VirusTotal(settings.virustotal_api_key, settings),
        "otx": Otx(settings.otx_api_key, settings),
        "abuseipdb": AbuseIpDb(settings.abuseipdb_api_key, settings),
    }
