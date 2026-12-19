"""SQLite store for cached lookup results and request quotas.

The file records which indicators were looked up, so it is private to the user.
API keys are never stored.
"""

import os
import sqlite3
from collections.abc import Mapping
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from app.core.errors import InputError
from app.models.intel import SourceResult

# Raise when the table layout or the meaning of SourceResult changes.
_VERSION = 1
_SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    source TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, variant TEXT NOT NULL,
    stored_at REAL NOT NULL, body TEXT NOT NULL,
    PRIMARY KEY (source, type, value, variant)
);
CREATE TABLE IF NOT EXISTS requests (source TEXT NOT NULL, at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS requests_by_source ON requests (source, at);
"""
DAY = 86_400


def default_path(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    if custom := env.get("TTW_CACHE_DIR"):
        return Path(custom) / "intel.sqlite3"
    base = env.get("XDG_CACHE_HOME")
    return (Path(base) if base else Path.home() / ".cache") / "ttw" / "intel.sqlite3"


class Database:
    """One connection. Pass ``None`` for a private in-memory database."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        try:
            if path:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                # Create the file ourselves so that it is never group or world readable.
                os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
            self._db = sqlite3.connect(path or ":memory:", timeout=10, isolation_level=None)
            found = self._db.execute("PRAGMA user_version").fetchone()[0]
            if found not in (0, _VERSION):
                self._db.executescript(
                    "DROP TABLE IF EXISTS results; DROP TABLE IF EXISTS requests;"
                )
            self._db.executescript(_SCHEMA + f"PRAGMA user_version = {_VERSION};")
        except (OSError, sqlite3.Error) as exc:
            raise self._unusable(exc) from None

    def _unusable(self, exc: Exception) -> InputError:
        return InputError(
            f"cache database {self.path} cannot be used ({type(exc).__name__}); "
            "delete it or set TTW_CACHE_DIR"
        )

    def close(self) -> None:
        self._db.close()

    def get(
        self, source: str, kind: str, value: str, variant: str, max_age: float | None, now: float
    ) -> SourceResult | None:
        """Cached result, or None. ``max_age=None`` accepts any age."""
        try:
            row = self._db.execute(
                "SELECT stored_at, body FROM results "
                "WHERE source=? AND type=? AND value=? AND variant=?",
                (source, kind, value, variant),
            ).fetchone()
        except sqlite3.Error as exc:
            raise self._unusable(exc) from None
        if row is None or (max_age is not None and not 0 <= now - row[0] <= max_age):
            return None
        try:
            result = SourceResult.model_validate_json(row[1])
        except ValidationError:
            return None
        return result.model_copy(update={"from_cache": True})

    def put(self, kind: str, value: str, variant: str, result: SourceResult, now: float) -> None:
        try:
            self._db.execute(
                "INSERT OR REPLACE INTO results VALUES (?, ?, ?, ?, ?, ?)",
                (result.source, kind, value, variant, now, result.model_dump_json()),
            )
        except sqlite3.Error as exc:
            raise self._unusable(exc) from None

    def reserve_request(
        self, source: str, per_minute: int | None, per_day: int | None, now: float
    ) -> float:
        """Record a request if quotas allow it.

        Returns 0 when recorded, otherwise the seconds until a slot frees up.
        Shared by all processes using the file. Days are UTC, as at the providers.
        """
        midnight = now - now % DAY
        try:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("DELETE FROM requests WHERE at < ?", (midnight - 60,))
                times = [
                    r[0]
                    for r in self._db.execute(
                        "SELECT at FROM requests WHERE source=? ORDER BY at", (source,)
                    )
                ]
                wait = 0.0
                recent = [t for t in times if t > now - 60]
                if per_minute is not None and len(recent) >= per_minute:
                    wait = max(recent[-per_minute] + 60 - now, 0.1)
                if per_day is not None and sum(t >= midnight for t in times) >= per_day:
                    wait = midnight + DAY - now
                if not wait:
                    self._db.execute("INSERT INTO requests VALUES (?, ?)", (source, now))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        except sqlite3.Error as exc:
            raise self._unusable(exc) from None
        return wait

    def clear_results(self) -> int:
        """Delete cached results. Request counts stay, since the quotas still apply."""
        try:
            with closing(self._db.execute("DELETE FROM results")) as cursor:
                count = cursor.rowcount
            self._db.execute("VACUUM")  # do not leave old indicators in free pages
        except sqlite3.Error as exc:
            raise self._unusable(exc) from None
        return count


def utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, UTC)
