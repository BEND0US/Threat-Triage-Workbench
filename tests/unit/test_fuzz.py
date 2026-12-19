"""Property tests: hostile input may be refused, but never crashes or escapes a report.

``TTW_FUZZ_EXAMPLES`` raises the number of cases for a longer run.
"""

import contextlib
import os
import time
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.analyzers.case.assessment import build_report
from app.analyzers.case.service import create_case
from app.analyzers.email.analyzer import analyze_email_bytes
from app.analyzers.file.analyzer import analyze_file_bytes
from app.analyzers.ioc.indicators import parse_indicator
from app.core.config import Limits
from app.core.domains import url_host
from app.core.errors import TriageError
from app.models.analysis import AnalysisRecord
from app.models.base import IndicatorType
from app.reporting.html_report import render_case_html, render_html
from app.reporting.json_report import render_json
from app.reporting.markdown_report import code, esc, render_case_markdown, render_markdown
from tests.builders import build_pe, build_zip
from tests.unit.test_html_report import check
from tests.unit.test_markdown_report import check_markdown

EXAMPLES = int(os.environ.get("TTW_FUZZ_EXAMPLES", "60"))
fuzz = settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=[HealthCheck.too_slow])
SAMPLE = (Path(__file__).parents[2] / "examples/emails/suspicious_invoice.eml").read_bytes()

NASTY = st.sampled_from(
    [b"<script>", b"`", b"```", b"|", b"\x1b[31m", "\u202e".encode(), b"=?utf-8?b?", b"?=", b"\x00",
     b"\r\n", b"\n\n", b"--outer", b'"', b"(", b";", b"=", b"http://", b"https://www.e.test/",
     b"xn--", b"\xff\xfe", b"[", b"](", b"%s", b"{{7*7}}", b"@", b"\\", b"<a href=", b"filename*="]
)  # fmt: skip
FRAGMENT = st.one_of(NASTY, st.binary(max_size=12))


@st.composite
def mutated(draw: st.DrawFn, original: bytes) -> bytes:
    data = bytearray(original)
    for _ in range(draw(st.integers(1, 8))):
        start = draw(st.integers(0, len(data)))
        end = min(len(data), start + draw(st.integers(0, 20)))
        data[start:end] = draw(FRAGMENT)
    return (
        bytes(data[: draw(st.integers(1, max(len(data), 1)))])
        if draw(st.booleans())
        else bytes(data)
    )


HEADER = st.sampled_from(
    [b"From", b"To", b"Reply-To", b"Return-Path", b"Received", b"Authentication-Results",
     b"Subject", b"Date", b"Content-Type", b"Content-Disposition", b"Content-Transfer-Encoding"]
)  # fmt: skip
EMAIL = st.builds(
    lambda headers, body: b"".join(n + b": " + v + b"\r\n" for n, v in headers) + b"\r\n" + body,
    st.lists(st.tuples(HEADER, st.lists(FRAGMENT, max_size=6).map(b"".join)), min_size=1),
    st.lists(FRAGMENT, max_size=12).map(b"".join),
)


def check_record(record: AnalysisRecord) -> None:
    AnalysisRecord.model_validate_json(record.model_dump_json(by_alias=True))
    assert render_json(record).isascii()
    check(render_html(record))
    check_markdown(render_markdown(record))
    report = build_report(create_case("case", [record]))
    check(render_case_html(report))
    check_markdown(render_case_markdown(report))


@fuzz
@given(data=st.one_of(mutated(SAMPLE), EMAIL), name=st.text(min_size=1, max_size=30))
def test_email_analyzer(data: bytes, name: str) -> None:
    try:
        record = analyze_email_bytes(data, name, Limits())
    except TriageError:
        return
    check_record(record)


@fuzz
@given(
    data=st.one_of(
        st.binary(min_size=1, max_size=300),
        mutated(build_pe()),
        mutated(build_zip("[Content_Types].xml", "word/vbaProject.bin", "a.exe")),
    ),
    name=st.text(min_size=1, max_size=30),
)
def test_file_analyzer(data: bytes, name: str) -> None:
    check_record(analyze_file_bytes(data, name, Limits()))


@fuzz
@given(st.text(max_size=80))
def test_markdown_helpers(text: str) -> None:
    check_markdown(esc(text))
    check_markdown(code(text))


@fuzz
@given(
    st.one_of(
        st.text(max_size=60),
        st.builds(
            "{}://{}{}".format,
            st.sampled_from(["http", "hxxps", "HTTP", "ftp"]),
            st.sampled_from(
                ["10.0.0.1", "0x7f.1", "[::1]", "x.corp.test", "corp%2etest", "e.test"]
            ),
            st.text(alphabet="/\\@:#?.a[]%", max_size=8),
        ),
    )
)
def test_indicators_never_disclose_private_hosts(text: str) -> None:
    try:
        query = parse_indicator(text, private_domains=("corp.test",))
    except TriageError:
        return
    host = url_host(query.value)[0] or query.value
    assert host != "corp.test" and not host.endswith(".corp.test")
    if query.type is IndicatorType.URL:
        assert "?" not in query.value and "#" not in query.value
        assert url_host(query.value)[0] not in {"10.0.0.1", "127.0.0.1", "::1"}


@pytest.mark.parametrize("size", [50_000])
@pytest.mark.parametrize(
    "unit", [b"(", b"<", b"<!--", b"=?a?q?", b"a@", b"http://a", b'";', b"[", b"&#", b"\r\n "]
)
def test_repetition_stays_fast(unit: bytes, size: int) -> None:
    """Quadratic behaviour in the analyser itself would show up here as a timeout."""
    for prefix in (b"From: ", b"From: a@a.test\r\nAuthentication-Results: ",
                   b"From: a@a.test\r\nReceived: ",
                   b"From: a@a.test\r\nContent-Type: text/html\r\n\r\n"):  # fmt: skip
        started = time.monotonic()
        with contextlib.suppress(TriageError):
            analyze_email_bytes(prefix + unit * size + b"\r\n\r\nx", "a", Limits())
        assert time.monotonic() - started < 10, prefix
