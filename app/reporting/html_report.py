"""Self-contained HTML report.

Every template expression passes through ``_finalize`` and then autoescaping,
so a template cannot forget to neutralise sample-derived text. The page has no
scripts, links or external resources, and its CSP forbids them.
"""

import base64
import hashlib
from functools import lru_cache
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup

from app.core.text import defang_schemes, printable
from app.models.analysis import AnalysisRecord
from app.models.case import CaseReport, MappingStatus
from app.reporting.common import (
    MODE_TEXT,
    TRUST_TEXT,
    case_references,
    case_summary,
    count_severities,
    not_performed,
    record_references,
    when,
)

_TEMPLATES = Path(__file__).parent / "templates"
MAX_STRINGS = 500


def _finalize(value: object) -> object:
    if isinstance(value, Markup):  # output of our own macros, already escaped
        return value
    return defang_schemes(printable("" if value is None else str(value)))


@lru_cache(maxsize=1)
def _environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(_TEMPLATES),
        autoescape=True,
        finalize=_finalize,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _render(template: str, **values: Any) -> str:
    css = (_TEMPLATES / "report.css").read_text(encoding="utf-8")
    return (
        _environment()
        .get_template(template)
        .render(
            # Trusted, static file shipped with the package.
            css=Markup(css),  # noqa: S704
            css_hash=base64.b64encode(hashlib.sha256(css.encode()).digest()).decode(),
            trust_text=TRUST_TEXT,
            mode_text=MODE_TEXT,
            max_strings=MAX_STRINGS,
            when=when,
            **values,
        )
    )


def render_html(record: AnalysisRecord) -> str:
    return _render(
        "report.html.j2",
        r=record,
        counts=count_severities([record]),
        not_performed=not_performed([record]),
        references=record_references(record),
    )


def render_case_html(report: CaseReport) -> str:
    return _render(
        "case.html.j2",
        p=report,
        c=report.case,
        summary=case_summary(report),
        counts=count_severities(report.case.analyses),
        not_performed=not_performed(report.case.analyses, mapped=True),
        references=case_references(report),
        status_style={
            MappingStatus.PREDICTED: "medium",
            MappingStatus.CONFIRMED: "low",
            MappingStatus.REJECTED: "info",
        },
    )
