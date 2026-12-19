import base64
import json
import logging
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.analyzers.ioc.analyzer import Environment, lookup_indicators
from app.analyzers.ioc.indicators import Query, parse_indicator
from app.core.config import IntelSettings
from app.core.errors import InputError
from app.models.analysis import AnalysisRecord
from app.models.intel import LookupMode, SourceResult
from app.reporting.html_report import render_html
from app.reporting.json_report import render_json
from app.storage.database import DAY, Database

KEYS = {
    "TTW_VIRUSTOTAL_API_KEY": "vtSECRETvtSECRETvtSECRET",
    "TTW_OTX_API_KEY": "otxSECRETotxSECRETotxSECRET",
    "TTW_ABUSEIPDB_API_KEY": "abuseSECRETabuseSECRET",
}
IP = parse_indicator("198.51.100.23")
VT_OK = {
    "data": {"id": "x", "attributes": {"last_analysis_stats": {"malicious": 5, "harmless": 9}}}
}
Handler = Callable[[httpx.Request], httpx.Response]


class World:
    """Fake network and clock around a real database file."""

    def __init__(self, folder: Path) -> None:
        self.now = 1_800_000_000.0
        self.requests: list[httpx.Request] = []
        self.slept: list[float] = []
        self.messages: list[str] = []
        self.folder = folder
        self.handler: Handler = lambda _r: httpx.Response(200, json=VT_OK)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    def _sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def run(
        self, *queries: Query, env: dict[str, str] | None = None, **kwargs: Any
    ) -> AnalysisRecord:
        kwargs.setdefault("sources", ["virustotal"])
        return lookup_indicators(
            queries or (IP,),
            IntelSettings.from_env({**KEYS, **(env or {})}),
            environment=Environment(
                database_path=self.folder / "db" / "intel.sqlite3",
                transport=httpx.MockTransport(self._handle),
                clock=lambda: self.now,
                sleep=self._sleep,
                notify=self.messages.append,
            ),
            **kwargs,
        )


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def only(record: AnalysisRecord) -> SourceResult:
    assert record.threat_intel
    return record.threat_intel.lookups[0].results[0]


# --- requests ---


def test_requests_go_only_to_the_providers(world: World) -> None:
    url = "http://evil.test/a b".replace(" ", "%20")
    world.handler = lambda _r: httpx.Response(404)
    world.run(IP, parse_indicator(url), parse_indicator("sub.evil.test"), sources=[])
    seen = {(r.method, r.url.host, r.url.raw_path.decode()) for r in world.requests}
    encoded = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    vt, otx = "www.virustotal.com", "otx.alienvault.com"
    assert seen == {
        ("GET", vt, "/api/v3/ip_addresses/198.51.100.23"),
        ("GET", vt, f"/api/v3/urls/{encoded}"),
        ("GET", vt, "/api/v3/domains/sub.evil.test"),
        ("GET", otx, "/api/v1/indicators/IPv4/198.51.100.23/general"),
        ("GET", otx, "/api/v1/indicators/url/http%3A%2F%2Fevil.test%2Fa%2520b/general"),
        ("GET", otx, "/api/v1/indicators/hostname/sub.evil.test/general"),
        ("GET", "api.abuseipdb.com", "/api/v2/check?ipAddress=198.51.100.23&maxAgeInDays=30"),
    }
    assert all(r.url.scheme == "https" for r in world.requests)


def test_each_key_goes_only_to_its_own_service(world: World) -> None:
    world.run(sources=[])
    header = {"www.virustotal.com": "x-apikey", "otx.alienvault.com": "x-otx-api-key",
              "api.abuseipdb.com": "key"}  # fmt: skip
    for request, key in zip(world.requests, KEYS.values(), strict=True):
        assert request.headers[header[request.url.host]] == key
        text = str(request.url) + str(list(request.headers.raw))
        assert sum(k in text for k in KEYS.values()) == 1


def test_keys_never_leak(
    world: World, caplog: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.DEBUG)

    def echo(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": str(request.headers.raw)})

    world.handler = echo
    record = world.run(sources=[])
    stored = b"".join(p.read_bytes() for p in (world.folder / "db").iterdir())
    captured = capfd.readouterr()
    everything = "".join(
        [render_json(record), render_html(record), caplog.text, *world.messages, captured.out,
         captured.err, repr(IntelSettings.from_env(KEYS)), stored.decode("latin-1")]
    )  # fmt: skip
    assert "SECRET" not in everything


def test_malformed_key_is_rejected_without_showing_it() -> None:
    with pytest.raises(InputError, match="TTW_OTX_API_KEY") as caught:
        IntelSettings.from_env({"TTW_OTX_API_KEY": "SECRET\r\nX-Evil: 1"})
    assert "SECRET" not in str(caught.value)
    assert IntelSettings.from_env({"TTW_OTX_API_KEY": " "}).otx_api_key is None


def test_redirects_are_not_followed(world: World) -> None:
    world.handler = lambda _r: httpx.Response(302, headers={"Location": "https://evil.test/"})
    assert only(world.run()).status == "error"
    assert len(world.requests) == 1


# --- errors ---


@pytest.mark.parametrize(
    ("status", "text"),
    [(401, "rejected"), (402, "plan"), (403, "rejected"), (422, "rejected"), (418, "unexpected")],
)
def test_permanent_errors_are_not_retried(world: World, status: int, text: str) -> None:
    world.handler = lambda _r: httpx.Response(status)
    record = world.run()
    assert only(record).status == "error" and text in only(record).summary
    assert len(world.requests) == 1
    assert not record.complete and record.warnings


def test_not_found_differs_from_error(world: World) -> None:
    world.handler = lambda _r: httpx.Response(404)
    record = world.run()
    assert only(record).status == "not_found" and only(record).signal == "unknown"
    assert record.complete


def test_transient_errors_are_retried(world: World) -> None:
    answers = iter([httpx.Response(503), httpx.Response(429, headers={"Retry-After": "7"}),
                    httpx.Response(200, json=VT_OK)])  # fmt: skip
    world.handler = lambda _r: next(answers)
    assert only(world.run()).status == "found"
    assert world.slept == [2, 7]


def test_retries_are_bounded(world: World) -> None:
    def fail(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("SECRET detail")

    world.handler = fail
    result = only(world.run())
    assert result.status == "error" and "timed out after 3 attempts" in result.summary
    assert len(world.requests) == 3


def test_long_retry_after_fails_at_once(world: World) -> None:
    world.handler = lambda _r: httpx.Response(429, headers={"Retry-After": "7200"})
    assert "2h 0min" in only(world.run()).summary
    assert world.slept == []


@pytest.mark.parametrize(
    "body",
    [b"<html>", b"[]", b"{}", b'{"data": null}', b'{"data": {"id": 1, "attributes": 5}}',
     b'{"data":{"id":"x","attributes":{"last_analysis_date":1e30}}}', b"[" * 100_000],
)  # fmt: skip
def test_unexpected_answers_become_errors(world: World, body: bytes) -> None:
    world.handler = lambda _r: httpx.Response(200, content=body)
    record = world.run(sources=[])
    assert record.threat_intel
    assert {r.status.value for r in record.threat_intel.lookups[0].results} == {"error"}


def test_one_failing_source_does_not_stop_the_others(world: World) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "www.virustotal.com":
            return httpx.Response(200, json=VT_OK)
        return httpx.Response(401)

    world.handler = handler
    record = world.run(sources=[])
    assert record.threat_intel
    statuses = [r.status.value for r in record.threat_intel.lookups[0].results]
    assert statuses == ["found", "error", "error"]


# --- cache and quotas ---


def test_cache_lifetime_and_refresh(world: World) -> None:
    first = only(world.run())
    world.now += 3600
    cached = only(world.run())
    assert len(world.requests) == 1
    assert cached.from_cache and cached.queried_at == first.queried_at
    world.run(refresh=True)
    assert len(world.requests) == 2
    world.now += 25 * 3600
    assert not only(world.run()).from_cache


def test_errors_are_not_cached(world: World) -> None:
    world.handler = lambda _r: httpx.Response(401)
    world.run()
    world.run()
    assert len(world.requests) == 2


def test_cache_respects_report_period(world: World) -> None:
    body = {"data": {"abuseConfidenceScore": 1, "totalReports": 1, "numDistinctUsers": 1}}
    world.handler = lambda _r: httpx.Response(200, json=body)
    world.run(sources=["abuseipdb"])
    world.run(sources=["abuseipdb"], env={"TTW_ABUSEIPDB_MAX_AGE_DAYS": "7"})
    assert len(world.requests) == 2


def test_offline_mode_sends_nothing(world: World) -> None:
    miss = world.run(mode=LookupMode.OFFLINE)
    assert only(miss).status == "not_cached" and not miss.complete
    assert world.requests == []
    world.run()
    world.now += 400 * DAY
    assert only(world.run(mode=LookupMode.OFFLINE)).from_cache
    assert len(world.requests) == 1


def test_per_minute_limit_waits(world: World) -> None:
    queries = [parse_indicator(f"198.51.100.{i}") for i in range(5)]
    world.run(*queries)
    assert len(world.requests) == 5
    assert world.slept == [60]


def test_limit_is_shared_between_runs(world: World) -> None:
    for i in range(5):
        world.run(parse_indicator(f"198.51.100.{i}"))
    assert world.slept == [60]


def test_daily_limit_stops_requests(world: World) -> None:
    env = {"TTW_VIRUSTOTAL_PER_DAY": "1"}
    record = world.run(IP, parse_indicator("198.51.100.1"), env=env)
    assert record.threat_intel
    assert "daily quota" in record.threat_intel.lookups[1].results[0].summary
    assert len(world.requests) == 1
    world.now += DAY
    world.run(parse_indicator("198.51.100.1"), env=env)
    assert len(world.requests) == 2


def test_database_is_private_and_reports_corruption(tmp_path: Path) -> None:
    path = tmp_path / "new" / "x.sqlite3"
    Database(path).close()
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    path.write_bytes(b"not a database" * 100)
    with pytest.raises(InputError, match="cannot be used"):
        Database(path)


def test_old_database_layout_is_replaced(tmp_path: Path) -> None:
    path = tmp_path / "x.sqlite3"
    old = sqlite3.connect(path)
    old.executescript("CREATE TABLE results (a); PRAGMA user_version = 99;")
    old.close()
    database = Database(path)
    assert database.clear_results() == 0
    database.close()


# --- configuration and meaning ---


def test_missing_keys(world: World) -> None:
    no_keys = dict.fromkeys(KEYS, "")
    with pytest.raises(InputError, match="no API key"):
        world.run(env=no_keys, sources=[])
    record = world.run(env={**no_keys, "TTW_VIRUSTOTAL_API_KEY": "a" * 20}, sources=[])
    assert record.threat_intel
    assert [r.status.value for r in record.threat_intel.lookups[0].results] == [
        "found", "not_configured", "not_configured",
    ]  # fmt: skip


def test_indicator_count_is_limited(world: World) -> None:
    with pytest.raises(InputError, match="TTW_MAX_LOOKUPS"):
        world.run(IP, parse_indicator("198.51.100.1"), env={"TTW_MAX_LOOKUPS": "1"})


def test_reputation_alone_is_never_high(world: World) -> None:
    body = json.loads(json.dumps(VT_OK))
    body["data"]["attributes"]["last_analysis_stats"] = {"malicious": 90}
    world.handler = lambda _r: httpx.Response(200, json=body)
    assert [f.severity.value for f in world.run().findings] == ["medium"]


def test_whitelisted_otx_entry_is_informational(world: World) -> None:
    body = {
        "pulse_info": {"count": 50, "pulses": [{"name": "<script>x</script>"}]},
        "validation": [{"source": "whitelist", "name": "Whitelisted IP"}],
    }
    world.handler = lambda _r: httpx.Response(200, json=body)
    record = world.run(sources=["otx"])
    assert "50 or more" in only(record).summary
    assert [f.severity.value for f in record.findings] == ["info"]
    assert "<script>" not in render_html(record)


def test_no_analysis_is_unknown_not_clean(world: World) -> None:
    world.handler = lambda _r: httpx.Response(200, json={"data": {"id": "x", "attributes": {}}})
    assert only(world.run()).signal == "unknown"


def test_sample_mode_uses_no_network_or_cache(world: World) -> None:
    record = world.run(mode=LookupMode.SAMPLE, sources=[], env=dict.fromkeys(KEYS, ""))
    assert record.threat_intel
    assert [r.status.value for r in record.threat_intel.lookups[0].results] == ["found"] * 3
    assert world.requests == [] and not (world.folder / "db").exists()
    assert "Synthetic sample data" in render_html(record)
