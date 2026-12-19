"""Header decoding, address parsing and the Received chain."""

import re
from datetime import UTC, datetime
from email.header import decode_header
from email.message import Message
from email.utils import getaddresses, parsedate_to_datetime

from app.core.domains import domain_of_address, parse_ip
from app.core.text import clean_unicode
from app.models.email import Address, ReceivedHop

_FOLD = re.compile(r"\s*[\r\n]+\s*")
_ANGLE = re.compile(r"^(?P<name>.*)<(?P<addr>[^<>]*)>\s*$", re.DOTALL)
_BRACKETED_IP = re.compile(r"[\[(](?:IPv6:)?([0-9A-Fa-f:.]{3,45})[\])]", re.IGNORECASE)


def raw_values(message: Message, name: str) -> list[str]:
    """All values of a header, unfolded, RFC 2047 words still encoded."""
    return [_FOLD.sub(" ", clean_unicode(str(v))).strip() for v in message.get_all(name, [])]


def decode_words(value: str) -> str:
    """Decode RFC 2047 encoded words, tolerating malformed input."""
    if "=?" not in value:
        return value
    pieces: list[str] = []
    try:
        for chunk, charset in decode_header(value):
            if isinstance(chunk, str):
                pieces.append(chunk)
                continue
            try:
                pieces.append(chunk.decode(charset or "ascii", "replace"))
            except (LookupError, ValueError):
                pieces.append(chunk.decode("latin-1"))
    except Exception:  # decode_header raises several types on corrupt input
        return value
    return clean_unicode("".join(pieces))


def parse_addresses(values: list[str]) -> list[Address]:
    """Parse address headers.

    Encoded words are decoded only after the structure is parsed, so an encoded
    comma or address in a display name cannot create an extra address.
    """
    result: list[Address] = []
    for value in values:
        pairs = [(n, a) for n, a in getaddresses([value]) if a]
        # The strict parser rejects `ceo@bank.example <x@evil.example>`, a form
        # seen in phishing. Mail clients display it, so recover it.
        if not pairs and (match := _ANGLE.match(value)):
            pairs = [(match["name"].strip().strip('"'), match["addr"].strip())]
        for name, addr in pairs:
            if addr:
                result.append(
                    Address(
                        display_name=decode_words(name),
                        address=addr,
                        domain=domain_of_address(addr) if "@" in addr else None,
                    )
                )
    return result


def _token(pattern: str, text: str) -> str | None:
    match = re.search(pattern, text, re.IGNORECASE)
    return match.group(1).rstrip(";") if match else None


def _timestamp(value: str) -> datetime | None:
    try:
        parsed = parsedate_to_datetime(value.strip())
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)
    except (ValueError, TypeError, IndexError, OverflowError):
        return None


def parse_received(values: list[str]) -> list[ReceivedHop]:
    """Parse Received headers (newest first in the message) into oldest-first hops."""
    hops: list[ReceivedHop] = []
    previous: datetime | None = None
    for index, raw in enumerate(reversed(values), start=1):
        body, _, date = raw.rpartition(";")
        if not body:
            body, date = raw, ""
        timestamp = _timestamp(date) if date else None
        sender = re.split(r"\sby\s", body, maxsplit=1, flags=re.IGNORECASE)[0]
        has_sender = sender.lower().startswith("from ")
        ips: list[str] = []
        if has_sender:
            for candidate in _BRACKETED_IP.findall(sender):
                ip = parse_ip(candidate)
                if ip and ip not in ips:
                    ips.append(ip)
        hops.append(
            ReceivedHop(
                index=index,
                from_host=_token(r"^from\s+(\S+)", sender),
                by_host=_token(r"(?:^|\s)by\s+(\S+)", body),
                protocol=_token(r"\swith\s+(\S+)", body),
                ips=ips,
                timestamp=timestamp,
                delay_seconds=(timestamp - previous).total_seconds()
                if timestamp and previous
                else None,
                raw=raw,
            )
        )
        previous = timestamp or previous
    return hops
