"""Email analyzer entry points."""

from collections.abc import Sequence
from email import policy
from email.message import Message
from email.parser import BytesParser
from pathlib import Path

from app.analyzers.email import rules
from app.analyzers.email.authentication import analyze_authentication
from app.analyzers.email.content import extract_content
from app.analyzers.email.headers import decode_words, parse_addresses, parse_received, raw_values
from app.core.config import Limits
from app.core.domains import is_internal_ip
from app.core.errors import AnalysisError, InputError
from app.core.isolation import run_isolated
from app.core.safe_io import read_untrusted_file
from app.core.text import clean_unicode, defang
from app.models.analysis import AnalysisRecord, Indicator, Subject
from app.models.base import FileHashes, IndicatorType
from app.models.email import EmailAnalysis, HeaderField


def analyze_email_file(
    path: Path, limits: Limits, trusted_authserv_ids: Sequence[str] = ()
) -> AnalysisRecord:
    """Analyse a local EML file in a separate, time-limited process."""
    result = run_isolated(
        _worker, (str(path), limits, tuple(trusted_authserv_ids)), limits.timeout_seconds
    )
    return AnalysisRecord.model_validate_json(result)


def _worker(path: str, limits: Limits, trusted: tuple[str, ...]) -> bytes:
    data = read_untrusted_file(Path(path), limits.max_email_bytes)
    record = analyze_email_bytes(data, Path(path).name, limits, trusted)
    return record.model_dump_json(by_alias=True).encode()


def analyze_email_bytes(
    data: bytes, filename: str, limits: Limits, trusted_authserv_ids: Sequence[str] = ()
) -> AnalysisRecord:
    """Analyse message bytes in the current process. Performs no file or network I/O."""
    try:
        # compat32 tolerates malformed headers that make the newer policies raise.
        message = BytesParser(policy=policy.compat32).parsebytes(data)
        return _analyze(message, data, filename, limits, trusted_authserv_ids)
    except RecursionError:
        raise AnalysisError("message structure is nested too deeply") from None


def _analyze(
    message: Message, data: bytes, filename: str, limits: Limits, trusted: Sequence[str]
) -> AnalysisRecord:
    all_headers = message.items()
    if not all_headers:
        raise InputError("no email headers found; is this an EML file?")
    warnings: list[str] = []
    cap = limits.max_text_length
    if len(all_headers) > limits.max_headers:
        warnings.append(f"header limit ({limits.max_headers}) reached; later headers not listed")

    headers = []
    for name, value in all_headers[: limits.max_headers]:
        text = decode_words(" ".join(clean_unicode(str(value)).split()))
        if len(text) > cap:
            warnings.append(f"header values longer than {cap} characters were truncated")
        headers.append(HeaderField(name=clean_unicode(name), value=text[:cap]))

    def values(name: str) -> list[str]:
        return [v[:cap] for v in raw_values(message, name)[: limits.max_headers]]

    def first(name: str) -> str | None:
        found = values(name)
        return decode_words(found[0]) if found else None

    content = extract_content(message, limits)
    senders = parse_addresses(values("From"))
    mail = EmailAnalysis.model_validate(
        {
            "subject": first("Subject"),
            "date": first("Date"),
            "message_id": first("Message-ID"),
            "from": senders,
            "to": parse_addresses(values("To")),
            "cc": parse_addresses(values("Cc")),
            "reply_to": parse_addresses(values("Reply-To")),
            "return_path": parse_addresses(values("Return-Path")),
            "from_header_count": len(values("From")),
            "has_html_form": content.has_html_form,
            "received": parse_received(values("Received")),
            "authentication": analyze_authentication(
                values("Authentication-Results"), senders[0].domain if senders else None, trusted
            ),
            "urls": content.urls,
            "attachments": content.attachments,
            "headers": headers,
        }
    )
    warnings = list(dict.fromkeys(warnings + content.warnings))
    return AnalysisRecord(
        subject=Subject(
            kind="email",
            filename=clean_unicode(filename),
            size=len(data),
            hashes=FileHashes.of(data),
        ),
        complete=not warnings,
        warnings=warnings,
        findings=rules.evaluate(mail),
        indicators=_indicators(mail),
        email=mail,
    )


def _indicators(mail: EmailAnalysis) -> list[Indicator]:
    """Deduplicated observables. Recipients and internal addresses are left out."""
    found: dict[tuple[IndicatorType, str], list[str]] = {}

    def add(kind: IndicatorType, value: str | None, source: str) -> None:
        if value:
            sources = found.setdefault((kind, value), [])
            if source not in sources:
                sources.append(source)

    for label, addresses in (
        ("From", mail.from_),
        ("Reply-To", mail.reply_to),
        ("Return-Path", mail.return_path),
    ):
        for address in addresses:
            add(IndicatorType.DOMAIN, address.domain, label)
    for hop in mail.received:
        for ip in hop.ips:
            if not is_internal_ip(ip):
                add(IndicatorType.IP, ip, f"Received hop {hop.index}")
    for url in mail.urls:
        if url.host:
            add(IndicatorType.URL, url.url, f"body part {url.part}")
            if not url.host_is_ip:
                add(IndicatorType.DOMAIN, url.host, "URL host")
            elif not is_internal_ip(url.host):
                add(IndicatorType.IP, url.host, "URL host")
    for item in mail.attachments:
        if item.hashes:
            add(IndicatorType.FILE_HASH, item.hashes.sha256, f"attachment part {item.part}")
    return [
        Indicator(
            type=kind,
            value=value,
            defanged=value if kind is IndicatorType.FILE_HASH else defang(value),
            sources=sources,
        )
        for (kind, value), sources in found.items()
    ]
