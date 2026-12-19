from pathlib import Path

import pytest
from markdown_it import MarkdownIt
from markdown_it.token import Token

from app.analyzers.case import service
from app.analyzers.case.assessment import build_report
from app.analyzers.email.analyzer import analyze_email_bytes
from app.analyzers.file.analyzer import analyze_file_bytes
from app.core.config import Limits
from app.models.case import MappingStatus, RiskLevel
from app.reporting.html_report import render_case_html
from app.reporting.markdown_report import code, esc, render_case_markdown, render_markdown
from tests.unit.test_html_report import check

HOSTILE = "a|b`c``d <script>x</script> [l](http://e.test) ![i](//e.test) @team www.e.test *b* \\"
SECTIONS = [
    "Executive Summary", "Analysis Information", "Identified Indicators", "File Analysis Findings",
    "Email Analysis Findings", "Threat Intelligence Results", "MITRE ATT&CK Mapping",
    "Detection Findings", "Risk Assessment", "Analyst Notes", "Recommendations",
    "Source References",
]  # fmt: skip


def parse(text: str) -> list[Token]:
    flat = []
    for token in MarkdownIt("commonmark", {"html": True}).enable("table").parse(text):
        flat += [token, *(token.children or [])]
    return flat


def check_markdown(text: str) -> None:
    kinds = {t.type for t in parse(text)}
    assert not kinds & {"html_inline", "html_block", "link_open", "image"}
    assert "http://" not in text and "https://" not in text


def hostile_email() -> bytes:
    return (
        f'From: "{HOSTILE[:-2]}" <a@b.test>\r\nSubject: {HOSTILE}\r\n'
        "Content-Type: text/html\r\n\r\n"
        "<a href='http://evil.test/|`x`'>`|www.bank.example</a>"
    ).encode()


@pytest.mark.parametrize("value", [HOSTILE, "`", "``", "# x", "1. x", "- x", "+ x", "20.1", "a\nb"])
def test_escaping_round_trips(value: str) -> None:
    for text in (esc(value), code(value)):
        tokens = [t for t in parse(text) if t.type in ("text", "code_inline", "text_special")]
        shown = "".join(t.content for t in tokens)
        assert shown.replace("\\u000a", " ") == value.replace("\n", " ").replace("http", "hxxp")
        check_markdown(text)


def test_code_in_table_keeps_columns() -> None:
    text = render_markdown(analyze_email_bytes(hostile_email(), HOSTILE, Limits()))
    check_markdown(text)
    rows = [t for t in parse(text) if t.type in ("tr_open", "td_open", "th_open")]
    assert rows


def test_case_reports_have_all_sections_and_are_inert(suspicious: Path, tmp_path: Path) -> None:
    rule = tmp_path / "r.yar"
    rule.write_text('rule r { meta: description = "<b>|`" condition: true }')
    case = service.create_case(
        HOSTILE,
        [
            analyze_email_bytes(suspicious.read_bytes(), suspicious.name, Limits()),
            analyze_email_bytes(hostile_email(), HOSTILE, Limits()),
            analyze_file_bytes(HOSTILE.encode(), HOSTILE, Limits(), [rule]),
        ],
    )
    service.add_note(case, HOSTILE, f"line one\n{HOSTILE}")
    service.add_recommendation(case, "A", HOSTILE)
    service.set_risk(case, "A", RiskLevel.LOW, HOSTILE)
    service.review_mapping(case, "A", "M1", MappingStatus.REJECTED, HOSTILE)
    report = build_report(case)
    markdown, html = render_case_markdown(report), render_case_html(report)
    check_markdown(markdown)
    check(html)
    for title in SECTIONS:
        assert f"## {title.replace('&', chr(92) + '&')}\n" in markdown
        assert f"<h2>{title.replace('&', '&amp;')}</h2>" in html
    for output in (markdown, html):
        assert output.count("redistributed") == 0 and "The MITRE Corporation" in output
        assert "line one" in output and "Severity is fixed" in output


def test_unreviewed_mapping_never_looks_final(suspicious: Path) -> None:
    record = analyze_email_bytes(suspicious.read_bytes(), suspicious.name, Limits())
    report = build_report(service.create_case("c", [record]))
    markdown, html = render_case_markdown(report), render_case_html(report)
    assert "### CONFIRMED" not in markdown and markdown.count("### PREDICTED") == 4
    assert ">confirmed</span>" not in html and html.count(">predicted</span>") == 4


def test_empty_case_sections_say_so() -> None:
    report = build_report(service.create_case("c", [analyze_file_bytes(b"x", "a", Limits())]))
    markdown = render_case_markdown(report)
    for text in ("No email was analysed", "No lookups are part", "No technique was mapped",
                 "No YARA rules were supplied"):  # fmt: skip
        assert text in markdown
