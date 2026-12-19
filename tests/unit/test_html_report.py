import re
from html.parser import HTMLParser
from pathlib import Path

from app.analyzers.email.analyzer import analyze_email_bytes
from app.analyzers.file.analyzer import analyze_file_bytes
from app.core.config import Limits
from app.reporting.html_report import render_html
from tests.builders import build_pe

ATTACK = "</td><script>alert(1)</script><img src=x onerror=alert(1)>"
ALLOWED = set(
    [
        "html",
        "head",
        "meta",
        "title",
        "style",
        "body",
        "main",
        "h1",
        "h2",
        "h3",
        "p",
        "ul",
        "li",
        "b",
        "strong",
        "dl",
        "dt",
        "dd",
        "div",
        "section",
        "span",
        "code",
        "table",
        "thead",
        "tbody",
        "tr",
        "th",
        "td",
        "details",
        "summary",
    ]
)


class Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: set[str] = set()
        self.attributes: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.add(tag)
        self.attributes |= {name for name, _ in attrs}


def check(html: str) -> None:
    parser = Tags()
    parser.feed(html)
    assert parser.tags <= ALLOWED
    assert parser.attributes <= {"lang", "charset", "http-equiv", "content", "name", "scope",
                                 "class"}  # fmt: skip
    assert not re.search(r"https?://", html)


def test_email_report_neutralises_hostile_content() -> None:
    data = (
        f'From: "{ATTACK}" <a@b.test>\r\nSubject: {ATTACK} \x1b[31m =?utf-8?b?4oCu?=\r\n'
        f"Received: from {ATTACK} by x; nonsense\r\n"
        f"Authentication-Results: mx; spf=fail smtp.mailfrom={ATTACK}\r\n"
        'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
        "--b\r\nContent-Type: text/html\r\n\r\n"
        '<a href="http://evil.test/&quot;&gt;&lt;script&gt;">&lt;script&gt;http://x.test</a>\r\n'
        f'--b\r\nContent-Disposition: attachment; filename="<script>.exe"\r\n\r\nx\r\n--b--'
    ).encode()
    html = render_html(analyze_email_bytes(data, "<script>.eml", Limits()))
    check(html)
    assert "&lt;script&gt;alert(1)" in html
    assert "\x1b" not in html and "\u202e" not in html
    assert "\\u202e" in html


def test_file_report_neutralises_hostile_content(tmp_path: Path) -> None:
    rule = tmp_path / "<img src=x>.yar"
    rule.write_text(
        'rule r { meta: description = "<script>alert(1)</script>" '
        'strings: $a = "<script>" condition: $a }'
    )
    data = build_pe(functions=("<script>alert(1)</script>",), overlay=ATTACK.encode())
    html = render_html(analyze_file_bytes(data, "<b>.exe", Limits(), [rule]))
    check(html)
    assert "PE metadata" in html and "YARA rule matched" in html


def test_report_sections_and_honest_gaps(suspicious: Path) -> None:
    html = render_html(analyze_email_bytes(suspicious.read_bytes(), suspicious.name, Limits()))
    for title in ("Executive Summary", "Analysis Information", "Identified Indicators",
                  "Email Analysis Findings"):  # fmt: skip
        assert f"<h2>{title}</h2>" in html
    assert "File Analysis Findings" not in html
    assert "threat intelligence lookups" in html  # listed as not performed
    assert "hxxps://login[.]collector[.]test/session" in html
    assert "Content-Security-Policy" in html


def test_incomplete_analysis_is_visible() -> None:
    record = analyze_file_bytes(b"PK\x03\x04 broken", "a.zip", Limits())
    assert "Incomplete analysis" in render_html(record)
