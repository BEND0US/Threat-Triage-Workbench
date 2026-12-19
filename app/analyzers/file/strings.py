"""Entropy and printable string extraction."""

import math
import re
from collections import Counter
from collections.abc import Iterator
from heapq import merge

from app.core.config import Limits
from app.models.file import ExtractedString, StringsInfo

# UTF-16LE: ASCII, Latin-1 letters and the Turkish letters of Latin Extended-A.
_WIDE = rb"(?:[\x20-\x7e\xc0-\xff]\x00|[\x1e\x1f\x30\x31\x5e\x5f]\x01)"

RawString = tuple[int, str, str]


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte."""
    if not data:
        return 0.0
    size = len(data)
    value = -sum(n / size * math.log2(n / size) for n in Counter(data).values())
    return round(max(value, 0.0), 3)


def _find(pattern: bytes, data: bytes, encoding: str, cap: int) -> Iterator[RawString]:
    for match in re.finditer(pattern, data):
        raw = data[match.start() : min(match.end(), match.start() + cap)]
        yield match.start(), encoding, raw.decode(encoding, "replace")


def find_strings(data: bytes, limits: Limits) -> Iterator[RawString]:
    """Yield every string in file order as ``(offset, encoding, value)``."""
    n, cap = limits.min_string_length, limits.max_text_length // 2 * 2
    return merge(
        _find(rb"[\x20-\x7e\t]{%d,}" % n, data, "ascii", cap),
        _find(_WIDE + rb"{%d,}" % n, data, "utf-16-le", cap),
    )


def extract_strings(data: bytes, limits: Limits) -> tuple[StringsInfo, list[RawString]]:
    """Count all strings and list the first ones.

    Also returns every string that may hold a URL or IPv4 address, so the list
    limit never hides an indicator.
    """
    counts = {"ascii": 0, "utf-16-le": 0}
    items: list[ExtractedString] = []
    candidates: list[RawString] = []
    for found in find_strings(data, limits):
        offset, encoding, value = found
        counts[encoding] += 1
        if len(items) < limits.max_strings:
            items.append(ExtractedString(offset=offset, encoding=encoding, value=value))
        if "://" in value or value.count(".") >= 3:
            candidates.append(found)
    info = StringsInfo(
        min_length=limits.min_string_length,
        ascii_count=counts["ascii"],
        utf16le_count=counts["utf-16-le"],
        items=items,
    )
    return info, candidates
