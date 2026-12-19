"""Looks up the indicators the analyst typed, and nothing else."""

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from pydantic import SecretStr

from app.analyzers.ioc import rules
from app.analyzers.ioc.indicators import Query
from app.core.config import IntelSettings
from app.core.errors import InputError
from app.core.text import defang
from app.integrations.http import ApiClient
from app.integrations.providers import Provider, build_providers
from app.integrations.samples import sample_transport
from app.models.analysis import AnalysisRecord, Indicator, Subject
from app.models.base import IndicatorType
from app.models.intel import (
    IndicatorLookup,
    LookupMode,
    LookupStatus,
    SourceResult,
    ThreatIntel,
)
from app.storage.database import Database, default_path, utc


@dataclass
class Environment:
    """Replaceable edges to the outside world, for tests."""

    database_path: Path = field(default_factory=default_path)
    transport: httpx.BaseTransport | None = None
    clock: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep
    notify: Callable[[str], None] = lambda _message: None


def lookup_indicators(
    queries: Sequence[Query],
    settings: IntelSettings,
    *,
    mode: LookupMode = LookupMode.LIVE,
    sources: Sequence[str] = (),
    refresh: bool = False,
    environment: Environment | None = None,
) -> AnalysisRecord:
    env = environment or Environment()
    queries = list(dict.fromkeys(queries))
    if not queries:
        raise InputError("no indicators given")
    if len(queries) > settings.max_lookups:
        raise InputError(f"more than {settings.max_lookups} indicators (TTW_MAX_LOOKUPS)")

    transport = env.transport
    database_path: Path | None = env.database_path
    if mode is LookupMode.SAMPLE:
        # Fixed settings, no real key in use, and nothing written to the real cache.
        dummy = SecretStr("sample-data-no-key")
        settings = IntelSettings(
            virustotal_api_key=dummy, otx_api_key=dummy, abuseipdb_api_key=dummy,
            virustotal_per_minute=100_000,
        )  # fmt: skip
        transport, database_path = sample_transport(), None
    available = build_providers(settings)
    chosen = [available[name] for name in dict.fromkeys(sources or available)]
    if mode is LookupMode.LIVE and not any(p.key for p in chosen):
        names = ", ".join(p.key_variable for p in chosen)
        raise InputError(f"no API key configured; set {names}, or try --sample-data")

    if mode is LookupMode.LIVE:
        active = ", ".join(p.name for p in chosen if p.key)
        env.notify(f"Looking up {len(queries)} indicator(s) at: {active}")
    database = Database(database_path)
    client = ApiClient(
        database,
        timeout=settings.request_timeout_seconds,
        transport=transport,
        clock=env.clock,
        sleep=env.sleep,
        notify=env.notify,
    )
    try:
        lookups = [
            IndicatorLookup(
                type=q.type,
                value=q.value,
                defanged=q.value if q.type is IndicatorType.FILE_HASH else defang(q.value),
                results=[
                    _one(p, q, settings, mode, refresh, database, client, env) for p in chosen
                ],
            )
            for q in queries
        ]
    finally:
        client.close()
        database.close()
    return _record(ThreatIntel(mode=mode, lookups=lookups))


def _one(
    provider: Provider,
    query: Query,
    settings: IntelSettings,
    mode: LookupMode,
    refresh: bool,
    database: Database,
    client: ApiClient,
    env: Environment,
) -> SourceResult:
    def plain(status: LookupStatus, summary: str) -> SourceResult:
        return SourceResult(source=provider.name, status=status, summary=summary)

    if query.type not in provider.supported:
        return plain(LookupStatus.UNSUPPORTED, f"Does not cover {query.type.value} indicators.")
    offline = mode is LookupMode.OFFLINE
    if offline or not refresh:
        cached = database.get(
            provider.name,
            query.type.value,
            query.value,
            provider.variant,
            None if offline else settings.cache_ttl_hours * 3600,
            env.clock(),
        )
        if cached:
            return cached
    if offline:
        return plain(LookupStatus.NOT_CACHED, "Not in the local cache; no request was made.")
    if provider.key is None:
        return plain(LookupStatus.NOT_CONFIGURED, f"{provider.key_variable} is not set.")
    result = provider.lookup(client, query.type, query.value)
    if result.status in (LookupStatus.FOUND, LookupStatus.NOT_FOUND):
        now = env.clock()
        result = result.model_copy(update={"queried_at": utc(now)})
        database.put(query.type.value, query.value, provider.variant, result, now)
    return result


def _record(intel: ThreatIntel) -> AnalysisRecord:
    warnings = [
        f"{result.source}, {lookup.defanged}: {result.summary}"
        for lookup in intel.lookups
        for result in lookup.results
        if result.status in (LookupStatus.ERROR, LookupStatus.NOT_CACHED)
    ]
    count = len(intel.lookups)
    return AnalysisRecord(
        subject=Subject(
            kind="indicator lookup", filename=f"{count} indicator{'s' if count != 1 else ''}"
        ),
        complete=not warnings,
        warnings=warnings,
        findings=rules.evaluate(intel),
        indicators=[
            Indicator(type=q.type, value=q.value, defanged=q.defanged, sources=["analyst input"])
            for q in intel.lookups
        ],
        threat_intel=intel,
    )
