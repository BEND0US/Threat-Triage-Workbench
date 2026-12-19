"""Scanning with YARA rules supplied by the analyst.

Only rule source is accepted: compiled rules carry bytecode and cannot be
reviewed. ``include`` is disabled so a rule cannot pull in other files.
"""

import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yara

from app.core.config import Limits
from app.core.errors import InputError, LimitExceededError, TriageError
from app.core.safe_io import read_untrusted_file
from app.core.text import clean_unicode
from app.models.base import FileHashes
from app.models.file import YaraMatch, YaraRuleFile, YaraScan, YaraStringMatch

_SUFFIXES = {".yar", ".yara"}
_MAX_STRINGS_PER_RULE = 50
_MAX_DATA = 64


def collect_rule_files(paths: Sequence[Path], limits: Limits) -> list[tuple[str, Path]]:
    """Expand directories into ``(display name, path)`` pairs."""
    files: list[tuple[str, Path]] = []
    for path in paths:
        if path.is_dir():
            found = sorted(p for p in path.rglob("*") if p.suffix.lower() in _SUFFIXES)
            if not found:
                raise InputError(f"no .yar or .yara files in rule directory {path.name!r}")
            files += [(str(p.relative_to(path)), p) for p in found]
        else:
            files.append((path.name, path))
    if len(files) > limits.max_yara_files:
        raise LimitExceededError(f"more than {limits.max_yara_files} YARA rule files")
    return files


def scan(
    data: bytes, filename: str, extension: str, paths: Sequence[Path], limits: Limits
) -> tuple[YaraScan, list[str]]:
    """Compile every rule file and scan ``data``. Any invalid rule file is an error."""
    deadline = time.monotonic() + limits.timeout_seconds
    externals = {"filename": filename, "extension": f".{extension}" if extension else ""}
    rule_files, matches, warnings = [], [], []

    def on_warning(kind: int, detail: Any) -> int:
        if kind == yara.CALLBACK_TOO_MANY_MATCHES:
            warnings.append(
                f"YARA: too many matches for {detail.string} in rule {detail.rule}; "
                "the rule's result may be incomplete"
            )
        return int(yara.CALLBACK_CONTINUE)

    for name, path in collect_rule_files(paths, limits):
        try:
            source = read_untrusted_file(path, limits.max_yara_file_bytes)
        except TriageError as exc:
            raise type(exc)(f"YARA rule file {name!r}: {exc}") from None
        if source.startswith(b"YARA"):
            raise InputError(f"YARA rule file {name!r}: compiled rules are not accepted")
        try:
            rules = yara.compile(source=source.decode("utf-8"), includes=False, externals=externals)
        except UnicodeDecodeError:
            raise InputError(f"YARA rule file {name!r}: not valid UTF-8") from None
        except yara.Error as exc:
            raise InputError(f"YARA rule file {name!r}: {exc}") from None
        rule_files.append(YaraRuleFile(name=name, sha256=FileHashes.of(source).sha256))
        try:
            found = rules.match(
                data=data,
                timeout=max(1, int(deadline - time.monotonic())),
                warnings_callback=on_warning,
                console_callback=lambda _message: None,  # would otherwise print to stdout
            )
        except yara.TimeoutError:
            raise LimitExceededError("YARA scan exceeded the time limit") from None
        except yara.Error as exc:
            warnings.append(f"YARA rule file {name!r} failed during the scan: {exc}")
            continue
        matches += [_match(m, name) for m in found]
    return YaraScan(rule_files=rule_files, matches=matches), warnings


def _match(match: Any, rule_file: str) -> YaraMatch:
    hits = [
        (string.identifier, hit.offset, hit.matched_length, hit.matched_data)
        for string in match.strings
        for hit in string.instances
    ]
    hits.sort(key=lambda h: h[1])
    return YaraMatch(
        rule=match.rule,
        rule_file=rule_file,
        tags=list(match.tags),
        meta={clean_unicode(str(k)): clean_unicode(str(v))[:1000] for k, v in match.meta.items()},
        string_match_count=len(hits),
        strings=[
            YaraStringMatch(
                identifier=identifier,
                offset=offset,
                length=length,
                data_hex=raw[:_MAX_DATA].hex(),
                preview="".join(chr(b) if 32 <= b < 127 else "." for b in raw[:_MAX_DATA]),
            )
            for identifier, offset, length, raw in hits[:_MAX_STRINGS_PER_RULE]
        ],
    )
