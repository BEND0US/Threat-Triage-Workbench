"""Domain, address and URL host helpers. Nothing here performs DNS or HTTP."""

import ipaddress
import re
import socket
from functools import lru_cache
from urllib.parse import unquote, urlsplit

from publicsuffixlist import PublicSuffixList

_HOST = re.compile(r"^(?=.{1,253}$)[^\s.@/\\:]{1,63}(?:\.[^\s.@/\\:]{1,63})*$")
_INTERNAL = [
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10",
    )
]  # fmt: skip


@lru_cache(maxsize=1)
def _psl() -> PublicSuffixList:
    return PublicSuffixList()  # list bundled with the package; no download


def normalize_domain(value: str) -> str | None:
    """Lower-case a domain and convert it to its ASCII (punycode) form."""
    domain = value.strip().rstrip(".").lower()
    if not domain or not _HOST.match(domain):
        return None
    if not domain.isascii():
        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    return domain


def domain_of_address(address: str) -> str | None:
    """Domain of ``user@domain`` (or of a bare ``domain``)."""
    return normalize_domain(address.strip("<> ").rpartition("@")[2])


def organizational_domain(domain: str) -> str:
    """Registrable domain per the Public Suffix List, e.g. ``a.b.co.uk`` -> ``b.co.uk``."""
    return _psl().privatesuffix(domain) or domain


def same_organization(left: str, right: str) -> bool:
    """Relaxed alignment as used by DMARC."""
    return organizational_domain(left) == organizational_domain(right)


def is_idn(domain: str) -> bool:
    return any(label.startswith("xn--") for label in domain.split("."))


def parse_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def is_internal_ip(value: str) -> bool:
    """Private, loopback, link-local or shared address space."""
    ip = ipaddress.ip_address(value)
    return any(ip.version == net.version and ip in net for net in _INTERNAL)


def numeric_host(host: str) -> str | None:
    """IP address behind a host name, or None.

    Covers what browsers accept as IPv4: a trailing dot, and integer, octal or
    hexadecimal parts such as ``2130706433`` or ``0x7f.1``.
    """
    host = host.rstrip(".")
    if ip := parse_ip(host):
        return ip
    if re.fullmatch(
        r"(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}", host, re.IGNORECASE
    ):
        try:
            return socket.inet_ntoa(socket.inet_aton(host))  # pure conversion, no lookup
        except OSError:
            return None
    return None


def url_host(url: str) -> tuple[str | None, bool]:
    """Return ``(host, host_is_ip)`` as a browser would read it.

    Browsers treat backslashes as slashes, decode percent escapes in the host and
    map look-alike digits and dots to ASCII; all of these are used to hide hosts.
    """
    try:
        host = urlsplit(url.replace("\\", "/")).hostname
    except ValueError:
        return None, False
    if not host:
        return None, False
    host = unquote(host)
    if ip := numeric_host(host):
        return ip, True
    domain = normalize_domain(host)
    if domain and (ip := numeric_host(domain)):
        return ip, True
    return domain, False


def url_has_userinfo(url: str) -> bool:
    try:
        return "@" in urlsplit(url.replace("\\", "/")).netloc
    except ValueError:
        return False
