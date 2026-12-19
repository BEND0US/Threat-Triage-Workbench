"""Bounded reads of untrusted files and careful writes of reports."""

import errno
import os
import stat
import tempfile
from pathlib import Path

from app.core.errors import InputError, LimitExceededError

# Flags missing on some platforms degrade to 0 (no effect).
_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)  # do not hang when opening a FIFO
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_BINARY", 0)
)


def read_untrusted_file(path: Path, max_bytes: int) -> bytes:
    """Read a regular file of at most ``max_bytes``; refuse links and devices."""
    try:
        fd = os.open(path, _READ_FLAGS)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise InputError("refusing to follow a symbolic link") from None
        raise InputError(f"cannot open input file: {exc.strerror}") from None
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise InputError("input is not a regular file")
    with os.fdopen(fd, "rb") as handle:
        too_large = LimitExceededError(f"input exceeds the {max_bytes} byte limit")
        if info.st_size > max_bytes:
            raise too_large
        # The file may grow after fstat, so the read itself is bounded too.
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise too_large
    if not data:
        raise InputError("input file is empty")
    return data


def write_report(path: Path, content: str, *, overwrite: bool, source: Path | None) -> None:
    """Write a report readable only by its owner. Never replaces the analysed sample."""
    if path.exists():
        if source and path.samefile(source):
            raise InputError("output path is the analysed file")
        if not overwrite:
            raise InputError("output file already exists (use --force to replace it)")
        if not path.is_file():
            raise InputError("output path is not a regular file")
    try:
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".ttw-")  # created with mode 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
            os.replace(tmp, path)
        except BaseException:
            os.unlink(tmp)
            raise
    except OSError as exc:
        raise InputError(f"cannot write output file: {exc.strerror}") from None
