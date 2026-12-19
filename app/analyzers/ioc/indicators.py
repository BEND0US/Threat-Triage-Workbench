"""Parsing indicators and refusing to disclose internal ones."""

import ipaddress
import re
from dataclasses import dataclass

from app.core.domains import (
    is_internal_ip,
    normalize_domain,
    numeric_host,
    url_has_userinfo,
    url_host,
)
from app.core.errors import InputError
from app.models.base import IndicatorType

_HASH = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})", re.IGNORECASE)
_SCHEME = re.compile(r"^(hxxp|http|fxp|ftp)(s?):", re.IGNORECASE)
_INTERNAL_SUFFIXES = (
    "local", "localhost", "localdomain", "internal", "intranet", "lan", "corp", "home", "private",
    "home.arpa", "in-addr.arpa", "ip6.arpa",
)  # fmt: skip


@dataclass(frozen=True)
class Query:
    type: IndicatorType
    value: str


def refang(text: str) -> str:
    """Undo common defanging: ``hxxp://evil[.]test`` -> ``http://evil.test``."""
    value = text.strip()
    for old, new in (("[.]", "."), ("(.)", "."), ("[:]", ":"), ("[://]", "://")):
        value = value.replace(old, new)
    if match := _SCHEME.match(value):
        scheme = "http" if match[1].lower() in {"hxxp", "http"} else "ftp"
        value = f"{scheme}{match[2].lower()}:" + value[match.end() :]
    return value


def parse_indicator(
    text: str, *, private_domains: tuple[str, ...] = (), allow_url_query: bool = False
) -> Query:
    """Classify one indicator. Raises InputError when it is unclear or must stay local."""
    value = refang(text)
    if not value or len(value) > 4096 or re.search(r"[\x00-\x20\x7f]", value):
        raise InputError("indicator is empty, too long or contains spaces or control characters")
    if _HASH.fullmatch(value):
        return Query(IndicatorType.FILE_HASH, value.lower())
    if ip := numeric_host(value.strip("[]")) if re.search(r"[.:]", value) else None:
        _check_ip(ip)
        return Query(IndicatorType.IP, ip)
    if "://" in value:
        _check_url(value, private_domains, allow_url_query)
        return Query(IndicatorType.URL, value)
    domain = normalize_domain(value)
    if domain and (ip := numeric_host(domain)):  # look-alike digits become ASCII here
        _check_ip(ip)
        return Query(IndicatorType.IP, ip)
    if domain and "." in domain and not domain.rpartition(".")[2].isdigit():
        _check_domain(domain, private_domains)
        return Query(IndicatorType.DOMAIN, domain)
    raise InputError(
        "indicator is not an IP address, domain, URL (with http://) or MD5/SHA-1/SHA-256 hash"
    )


def _check_ip(value: str) -> None:
    ip = ipaddress.ip_address(value)
    mapped = getattr(ip, "ipv4_mapped", None)
    if is_internal_ip(str(mapped or ip)) or ip.is_multicast:
        raise InputError("internal IP addresses are not sent to external services")


def _check_domain(domain: str, private_domains: tuple[str, ...]) -> None:
    if any(domain == s or domain.endswith("." + s) for s in _INTERNAL_SUFFIXES):
        raise InputError("internal domain names are not sent to external services")
    if any(domain == s or domain.endswith("." + s) for s in private_domains):
        raise InputError("domain is listed in TTW_PRIVATE_DOMAINS and is not sent")


def _check_url(url: str, private_domains: tuple[str, ...], allow_query: bool) -> None:
    if not _SCHEME.match(url):
        raise InputError("only http, https and ftp URLs are supported")
    host, is_ip = url_host(url)
    if not host:
        raise InputError("URL has no valid host")
    if is_ip:
        _check_ip(host)
    elif "." not in host:
        raise InputError("internal host names are not sent to external services")
    else:
        _check_domain(host, private_domains)
    if url_has_userinfo(url):
        raise InputError("URL contains login data; remove the part before @ first")
    if ("?" in url or "#" in url) and not allow_query:
        raise InputError(
            "URL has a query string or fragment, which may hold personal data or tokens; "
            "shorten it, or use --allow-url-query to send it as is"
        )
