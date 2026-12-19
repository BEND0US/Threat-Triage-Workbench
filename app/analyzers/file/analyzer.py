"""File analyzer entry points."""

import os
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from app.analyzers.file import rules
from app.analyzers.file.filetype import identify, list_archive
from app.analyzers.file.pe import analyze_pe
from app.analyzers.file.strings import RawString, entropy, extract_strings
from app.analyzers.file.yara_scan import scan
from app.analyzers.filenames import extensions
from app.core.config import Limits
from app.core.domains import is_internal_ip, parse_ip, url_host
from app.core.isolation import run_isolated
from app.core.safe_io import read_untrusted_file
from app.core.text import clean_unicode, defang
from app.models.analysis import AnalysisRecord, Indicator, Subject
from app.models.base import FileHashes, IndicatorType
from app.models.file import FileAnalysis

_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`|{}\\^]+", re.IGNORECASE)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def analyze_file(path: Path, limits: Limits, yara_paths: Sequence[Path] = ()) -> AnalysisRecord:
    """Analyse a local file in a separate, time-limited process."""
    args = (str(path), limits, tuple(str(p) for p in yara_paths))
    return AnalysisRecord.model_validate_json(run_isolated(_worker, args, limits.timeout_seconds))


def _worker(path: str, limits: Limits, yara_paths: tuple[str, ...]) -> bytes:
    data = read_untrusted_file(Path(path), limits.max_file_bytes)
    modified = datetime.fromtimestamp(os.stat(path).st_mtime, UTC)
    record = analyze_file_bytes(
        data, Path(path).name, limits, [Path(p) for p in yara_paths], modified
    )
    return record.model_dump_json(by_alias=True).encode()


def analyze_file_bytes(
    data: bytes,
    filename: str,
    limits: Limits,
    yara_paths: Sequence[Path] = (),
    modified_at: datetime | None = None,
) -> AnalysisRecord:
    """Analyse bytes in the current process. Reads no file except the YARA rules."""
    filename = clean_unicode(filename)
    parts = extensions(filename)
    extension = parts[-1] if parts else ""
    warnings: list[str] = []

    archive = None
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        archive = list_archive(data)
        if archive is None:
            warnings.append("ZIP directory is unreadable; entries not listed")
    file_type = identify(data, archive)

    pe = None
    if file_type.id == "pe":
        pe, notes = analyze_pe(data)
        warnings += notes
    strings, candidates = extract_strings(data, limits)
    yara_result = None
    if yara_paths:
        yara_result, notes = scan(data, filename, extension, yara_paths, limits)
        warnings += notes

    result = FileAnalysis(
        type=file_type,
        extension=extension,
        modified_at=modified_at,
        leading_bytes=data[:16].hex(),
        entropy=entropy(data),
        archive=archive,
        pe=pe,
        strings=strings,
        yara=yara_result,
    )
    hashes = FileHashes.of(data)
    indicators, notes = _indicators(hashes.sha256, candidates, limits)
    warnings = list(dict.fromkeys(warnings + notes))
    return AnalysisRecord(
        subject=Subject(kind="file", filename=filename, size=len(data), hashes=hashes),
        complete=not warnings,
        warnings=warnings,
        findings=rules.evaluate(filename, result),
        indicators=indicators,
        file=result,
    )


def _indicators(
    sha256: str, strings: list[RawString], limits: Limits
) -> tuple[list[Indicator], list[str]]:
    """The file's own hash plus URLs, hosts and IPv4 addresses seen in strings."""
    found: dict[tuple[IndicatorType, str], str] = {
        (IndicatorType.FILE_HASH, sha256): "analysed file"
    }
    full = False
    seen: set[str] = set()  # large logs repeat the same value millions of times

    def add(kind: IndicatorType, value: str, source: str) -> None:
        nonlocal full
        if len(found) > limits.max_urls:
            full = True
        else:
            found.setdefault((kind, value), source)

    for offset, _, value in strings:
        if full:
            break
        if value in seen:
            continue
        seen.add(value)
        source = f"string at {offset:#x}"
        for match in _URL.finditer(value):
            url = match.group().rstrip(".,;:!?)]")
            host, is_ip = url_host(url)
            if not host:
                continue
            add(IndicatorType.URL, url, source)
            if not is_ip:
                add(IndicatorType.DOMAIN, host, source)
            elif not is_internal_ip(host):
                add(IndicatorType.IP, host, source)
        for match in _IPV4.finditer(_URL.sub(" ", value)):
            ip = parse_ip(match.group())
            if ip and not is_internal_ip(ip):
                add(IndicatorType.IP, ip, f"{source} (may be a version number)")
    warnings = [f"indicator limit ({limits.max_urls}) reached; later ones not listed"]
    return [
        Indicator(
            type=kind,
            value=value,
            defanged=value if kind is IndicatorType.FILE_HASH else defang(value),
            sources=[source],
        )
        for (kind, value), source in found.items()
    ], warnings if full else []
