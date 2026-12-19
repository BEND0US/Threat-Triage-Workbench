"""Shared HTTP behaviour: timeouts, size limit, retries, quotas and safe errors."""

import json
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx

from app.storage.database import Database

MAX_RESPONSE_BYTES = 20 * 1024 * 1024
MAX_ATTEMPTS = 3
MAX_WAIT_SECONDS = 65.0
# At debug level these libraries log request headers, which carry API keys.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)

_RETRYABLE = {500, 502, 503, 504}


class ProviderError(Exception):
    """A lookup failed. Messages are fixed text: never URLs, headers or bodies."""


class NotFoundError(ProviderError):
    """The source has no record of the indicator."""


@dataclass(frozen=True)
class Quota:
    per_minute: int | None = None
    per_day: int | None = None


class ApiClient:
    """GET-only JSON client for fixed provider hosts."""

    def __init__(
        self,
        database: Database,
        *,
        timeout: float,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        notify: Callable[[str], None] = lambda _message: None,
    ) -> None:
        self._database = database
        self._timeout = timeout
        self._clock = clock
        self._sleep = sleep
        self._notify = notify
        # Redirects stay off so that a key is never forwarded to another host.
        self._client = httpx.Client(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            headers={"Accept": "application/json", "User-Agent": "ttw"},
        )

    def close(self) -> None:
        self._client.close()

    def get_json(
        self,
        source: str,
        url: str,
        *,
        headers: Mapping[str, str],
        params: Mapping[str, str] | None = None,
        quota: Quota,
    ) -> Any:
        for attempt in range(1, MAX_ATTEMPTS + 1):
            self._wait_for_quota(source, quota)
            try:
                status, retry_after, body = self._request(url, headers, params)
            except httpx.TimeoutException:
                problem, delay = "request timed out", 2.0**attempt
            except httpx.HTTPError as exc:
                problem, delay = f"connection failed ({type(exc).__name__})", 2.0**attempt
            else:
                if status == 200:
                    try:
                        return json.loads(body)
                    except (ValueError, RecursionError):
                        raise ProviderError("response is not valid JSON") from None
                if status == 429:
                    problem = "rate limit or quota exceeded"
                    delay = retry_after if retry_after is not None else 2.0**attempt
                    if delay > MAX_WAIT_SECONDS:
                        raise ProviderError(f"{problem}; try again in {_duration(delay)}")
                elif status in _RETRYABLE:
                    problem, delay = f"service error (HTTP {status})", 2.0**attempt
                else:
                    raise _permanent(status)
            if attempt < MAX_ATTEMPTS:
                self._notify(f"{source}: {problem}; retrying in {delay:.0f}s")
                self._sleep(delay)
        raise ProviderError(f"{problem} after {MAX_ATTEMPTS} attempts")

    def _wait_for_quota(self, source: str, quota: Quota) -> None:
        while wait := self._database.reserve_request(
            source, quota.per_minute, quota.per_day, self._clock()
        ):
            if wait > MAX_WAIT_SECONDS:
                raise ProviderError(f"local daily quota used up; resets in {_duration(wait)}")
            self._notify(f"{source}: waiting {wait:.0f}s for the per-minute limit")
            self._sleep(wait)

    def _request(
        self, url: str, headers: Mapping[str, str], params: Mapping[str, str] | None
    ) -> tuple[int, float | None, bytes]:
        deadline = time.monotonic() + self._timeout
        with self._client.stream("GET", url, headers=dict(headers), params=params) as response:
            retry_after = response.headers.get("Retry-After", "")
            seconds = (
                float(retry_after) if retry_after.isascii() and retry_after.isdigit() else None
            )
            if response.status_code != 200:
                return response.status_code, seconds, b""
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_RESPONSE_BYTES:
                    raise ProviderError("response is too large")
                if time.monotonic() > deadline:  # httpx limits each read, not the total
                    raise httpx.ReadTimeout("total time exceeded")
            return 200, seconds, bytes(body)


def _permanent(status: int) -> ProviderError:
    if status == 404:
        return NotFoundError("no record")
    reason = {
        400: "the service rejected the indicator",
        401: "API key was rejected",
        402: "request exceeds the limits of your plan",
        403: "API key was rejected or lacks permission",
        422: "the service rejected the indicator",
    }.get(status, "unexpected response")
    return ProviderError(f"{reason} (HTTP {status})")


def _duration(seconds: float) -> str:
    minutes = max(1, round(seconds / 60))
    return f"{minutes // 60}h {minutes % 60}min" if minutes >= 60 else f"{minutes}min"
