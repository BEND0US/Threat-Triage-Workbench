"""Loading and saving analysis and case files (JSON)."""

from pathlib import Path
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from app.core.errors import InputError, TriageError
from app.core.safe_io import read_untrusted_file, write_report
from app.models.analysis import AnalysisRecord
from app.models.case import Case

_MAX_BYTES = 256 * 1024 * 1024
T = TypeVar("T", bound=BaseModel)


def _load(path: Path, model: type[T], what: str) -> T:
    try:
        return model.model_validate_json(read_untrusted_file(path, _MAX_BYTES))
    except ValidationError as exc:
        first = exc.errors(include_input=False, include_url=False)[0]
        where = ".".join(str(p) for p in first["loc"])[:100] or "document"
        raise InputError(f"{path.name!r} is not a valid {what} file (at {where})") from None
    except TriageError as exc:
        raise type(exc)(f"{path.name!r}: {exc}") from None


def load_record(path: Path) -> AnalysisRecord:
    return _load(path, AnalysisRecord, "analysis JSON")


def load_case(path: Path) -> Case:
    return _load(path, Case, "case")


def save_case(path: Path, case: Case, *, create: bool = False) -> None:
    if create and path.exists():
        raise InputError("case file already exists")
    content = case.model_dump_json(by_alias=True, indent=1)
    write_report(path, content + "\n", overwrite=True, source=None)
