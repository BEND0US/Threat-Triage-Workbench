"""Offline stand-in for the providers, using recorded-style synthetic answers.

Requests go through the real client and normalisation code; only the network
transport is replaced. All data describes reserved example names and addresses.
"""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx

_FILE = Path(__file__).parent / "sample_responses.json"


@lru_cache(maxsize=1)
def _responses() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(_FILE.read_text(encoding="utf-8"))
    return loaded


def _answer(request: httpx.Request) -> httpx.Response:
    path = request.url.raw_path.decode()
    body = _responses().get(f"{request.url.host}{path}")
    if body is not None:
        return httpx.Response(200, json=body)
    if request.url.host == "otx.alienvault.com":  # OTX answers 200 for unknown indicators
        return httpx.Response(200, json={"pulse_info": {"count": 0, "pulses": []}})
    if request.url.host == "api.abuseipdb.com":
        data = {"abuseConfidenceScore": 0, "totalReports": 0, "numDistinctUsers": 0}
        return httpx.Response(200, json={"data": data})
    return httpx.Response(404, json={"error": {"code": "NotFoundError"}})


def sample_transport() -> httpx.BaseTransport:
    return httpx.MockTransport(_answer)
