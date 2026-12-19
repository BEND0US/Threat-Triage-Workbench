"""Authentication-Results (RFC 8601) parsing and SPF/DKIM/DMARC interpretation.

Results are read from the message, not recomputed: doing so would need DNS. A
sender can insert a forged header, so the analyst can name the authserv-id of
their own mail gateway; otherwise results are labelled unverified.
"""

import re
from collections.abc import Sequence

from app.core.domains import domain_of_address, same_organization
from app.models.email import (
    AuthAssessment,
    AuthHeader,
    AuthResult,
    AuthTrust,
    EmailAuthentication,
)

METHODS = ("spf", "dkim", "dmarc")

_RESULT = re.compile(r"^([A-Za-z][\w-]*)(?:\s*/\s*\d+)?\s*=\s*([A-Za-z]+)")
_PROPERTY = re.compile(r'([A-Za-z][\w-]*(?:\.[\w-]+)?)\s*=\s*("[^"]*"|[^\s;]+)')
_DOMAIN_PROPERTIES = {
    "spf": ("smtp.mailfrom", "smtp.helo"),
    "dkim": ("header.d", "header.i"),
    "dmarc": ("header.from",),
}
_MEANING = {
    "pass": "check passed",
    "fail": "check failed",
    "hardfail": "check failed",
    "softfail": "sending host is probably not authorised (soft fail)",
    "neutral": "domain makes no assertion about the sending host",
    "none": "no policy or signature was found",
    "temperror": "temporary error; result is unknown",
    "permerror": "permanent error, usually a broken record; result is unknown",
    "policy": "rejected or overridden by local policy",
    "bestguesspass": "no policy published; receiver guessed a pass",
}


def _split(value: str) -> list[str]:
    """Split on semicolons, dropping comments and respecting quoted strings."""
    segments, current, depth, quoted, escaped = [], "", 0, False, False
    for ch in value:
        if escaped:
            escaped = False
            if not depth:
                current += ch
        elif ch == "\\" and (quoted or depth):
            escaped = True
        elif ch == '"' and not depth:
            quoted = not quoted
            current += ch
        elif ch == "(" and not quoted:
            depth += 1
        elif ch == ")" and depth and not quoted:
            depth -= 1
            current += " "
        elif depth:
            continue
        elif ch == ";" and not quoted:
            segments.append(current.strip())
            current = ""
        else:
            current += ch
    segments.append(current.strip())
    return [s for s in segments if s]


def parse_header(value: str) -> AuthHeader:
    segments = _split(value)
    authserv_id = None
    # Microsoft 365 omits the authserv-id and starts directly with a result.
    if segments and not _RESULT.match(segments[0]):
        authserv_id = segments.pop(0).split()[0].strip('"').lower()
    results = []
    for segment in segments:
        if match := _RESULT.match(segment):
            properties = {
                key.lower(): val.strip('"')
                for key, val in _PROPERTY.findall(segment[match.end() :])
            }
            results.append(
                AuthResult(method=match[1].lower(), result=match[2].lower(), properties=properties)
            )
    return AuthHeader(authserv_id=authserv_id, results=results, raw=value)


def _domain(result: AuthResult) -> str | None:
    for name in _DOMAIN_PROPERTIES[result.method]:
        if value := result.properties.get(name):
            return domain_of_address(value)
    return None


def _assess(results: list[AuthResult], from_domain: str | None) -> AuthAssessment:
    def aligned(result: AuthResult) -> bool | None:
        domain = _domain(result)
        return same_organization(domain, from_domain) if domain and from_domain else None

    # Several DKIM signatures are normal; one aligned pass is what matters.
    best = max(results, key=lambda r: (r.result == "pass", aligned(r) is True))
    # Alignment only carries meaning for a check that passed.
    domain, alignment = _domain(best), aligned(best) if best.result == "pass" else None
    text = _MEANING.get(best.result, "unrecognised result value")
    if alignment is False:
        text += f", but for {domain}, which is not aligned with the visible From domain"
    elif alignment:
        text += " and is aligned with the visible From domain"
    return AuthAssessment(
        method=best.method,
        result=best.result,
        domain=domain,
        aligned_with_from=alignment,
        interpretation=text,
    )


def analyze_authentication(
    values: list[str], from_domain: str | None, trusted_ids: Sequence[str] = ()
) -> EmailAuthentication:
    """``values`` are in message order, so the most recently added one is first."""
    headers = [parse_header(v) for v in values]
    if not headers:
        return EmailAuthentication(trust=AuthTrust.ABSENT)
    if trusted_ids:
        wanted: set[str | None] = {t.strip().lower() for t in trusted_ids}
        trust = AuthTrust.ANALYST_TRUSTED
    else:
        wanted = {headers[0].authserv_id}
        trust = AuthTrust.UNVERIFIED_TOPMOST
    selected = [h for h in headers if h.authserv_id in wanted]
    if not selected:
        return EmailAuthentication(trust=AuthTrust.NO_TRUSTED_HEADER, headers=headers)

    assessments = []
    for method in METHODS:
        # Only the topmost selected header with this method counts: a copy
        # further down was added earlier and is easier to forge.
        for header in selected:
            if results := [r for r in header.results if r.method == method]:
                header.evaluated = True
                assessments.append(
                    _assess(results if method == "dkim" else results[:1], from_domain)
                )
                break
    return EmailAuthentication(trust=trust, headers=headers, assessments=assessments)
