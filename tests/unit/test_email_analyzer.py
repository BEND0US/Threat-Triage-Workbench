import hashlib
import time
from email.message import EmailMessage
from pathlib import Path

import pytest

from app.analyzers.email.analyzer import analyze_email_bytes
from app.core.config import Limits
from app.core.errors import InputError
from app.models.analysis import AnalysisRecord, Severity
from app.models.base import IndicatorType

HEAD = (
    b"From: A <a@a.example>\r\nReceived: from x by y; Mon, 5 Oct 2026 10:00:00 +0000\r\n"
    b"Authentication-Results: mx; dmarc=pass header.from=a.example\r\nMIME-Version: 1.0\r\n"
)


def run(data: bytes, **limits: int) -> AnalysisRecord:
    return analyze_email_bytes(data, "t.eml", Limits.model_validate(limits))


def html(body: str) -> AnalysisRecord:
    return run(HEAD + b"Content-Type: text/html; charset=utf-8\r\n\r\n" + body.encode())


def rules(record: AnalysisRecord) -> set[str]:
    return {f.rule_id for f in record.findings}


def attachment(name: str, data: bytes = b"text") -> AnalysisRecord:
    message = EmailMessage()
    message["From"] = "a@a.example"
    message.set_content("hi")
    message.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return run(message.as_bytes())


def test_suspicious_example(suspicious: Path) -> None:
    record = analyze_email_bytes(suspicious.read_bytes(), suspicious.name, Limits())
    mail = record.email
    assert mail and record.complete
    assert mail.subject == "Ödeme hatırlatması"  # noqa: RUF001
    assert rules(record) == {
        "EML-DOM-001", "EML-DOM-002", "EML-DMARC-001", "EML-DKIM-001", "EML-URL-001",
        "EML-URL-002", "EML-URL-006", "EML-ATT-002",
    }  # fmt: skip
    (item,) = mail.attachments
    content = b"Harmless synthetic text. Not an executable.\n"
    assert item.size == len(content)
    assert item.hashes and item.hashes.sha256 == hashlib.sha256(content).hexdigest()
    assert item.hashes.md5 == hashlib.md5(content, usedforsecurity=False).hexdigest()
    ips = {i.value for i in record.indicators if i.type is IndicatorType.IP}
    assert ips == {"203.0.113.45", "198.51.100.7"}  # internal 192.168.1.20 left out
    domains = {i.value for i in record.indicators if i.type is IndicatorType.DOMAIN}
    assert "corp.example" not in domains  # recipients are not indicators
    assert all(f.rationale for f in record.findings)


def test_ordinary_example_has_no_findings(ordinary: Path) -> None:
    record = analyze_email_bytes(ordinary.read_bytes(), ordinary.name, Limits())
    assert record.findings == []
    assert record.disclaimer  # silence is not presented as "clean"


def test_html_links() -> None:
    record = html(
        '<style>http://css.test</style><a href="http://evil.test/&amp;x">www.bank.example</a>'
        '<a href="https://ok.example/a">https://www.ok.example</a>'
        '<a href="https://x.test/f">notes.md</a><a href="mailto:a@b.test">m</a>'
        '<a href="java\nscript:alert(1)">c</a><a href="//cdn.test/a">d</a>'
        '<meta http-equiv=refresh content="0;url=http://next.test/"> see http://text.test/a).'
    )
    assert record.email
    urls = {u.url for u in record.email.urls}
    assert urls == {
        "http://evil.test/&x", "https://ok.example/a", "https://x.test/f", "javascript:alert(1)",
        "https://cdn.test/a", "http://next.test/", "http://text.test/a",
    }  # fmt: skip
    (mismatch,) = [f for f in record.findings if f.rule_id == "EML-URL-001"]
    assert len(mismatch.evidence) == 1
    assert "EML-URL-005" in rules(record)


def test_url_userinfo_and_idn() -> None:
    found = rules(html('<a href="http://bank.example@evil.test/">x</a> http://xn--bcher-kva.test/'))
    assert {"EML-URL-003", "EML-URL-004"} <= found


@pytest.mark.parametrize(
    ("name", "data", "rule"),
    [
        ("fdp.\u202eexe", b"x", "EML-ATT-001"),
        ("scan.PDF.js", b"x", "EML-ATT-002"),
        ("setup.exe", b"MZ", "EML-ATT-003"),
        ("setup.exe. ", b"MZ", "EML-ATT-003"),
        ("report.pdf", b"MZ\x90\x00", "EML-ATT-004"),
        ("budget.xlsm", b"PK", "EML-ATT-005"),
        ("login.html", b"<html>", "EML-ATT-006"),
        ("files.iso", b"x", "EML-ATT-007"),
    ],
)
def test_attachment_rules(name: str, data: bytes, rule: str) -> None:
    assert rule in rules(attachment(name, data))


def test_plain_attachment_has_no_attachment_finding() -> None:
    assert not any(r.startswith("EML-ATT") for r in rules(attachment("report.pdf", b"%PDF-1.7")))


def test_sender_rules() -> None:
    spoof = run(b'From: "ceo@bank.example" <x@evil.test>\r\n\r\nhi')
    assert "EML-SND-003" in rules(spoof)
    assert "EML-SND-001" in rules(run(b"Subject: x\r\n\r\nhi"))
    assert "EML-SND-002" in rules(run(b"From: a@a.test\r\nFrom: b@b.test\r\n\r\nhi"))
    assert "EML-AUT-003" in rules(
        run(
            b"Authentication-Results: mx; spf=pass smtp.mailfrom=evil.test\r\n"
            b"From: a@bank.example\r\n\r\nhi"
        )
    )


def test_backwards_received_time() -> None:
    record = run(
        b"Received: from b by c; Mon, 5 Oct 2026 08:00:00 +0000\r\n"
        b"Received: from a by b; Mon, 5 Oct 2026 10:00:00 +0000\r\nFrom: a@a.test\r\n\r\nhi"
    )
    assert "EML-RCV-002" in rules(record)


def test_nested_message_is_listed_and_examined() -> None:
    inner = EmailMessage()
    inner["From"] = "i@i.test"
    inner.set_content("http://inner.test/a")
    outer = EmailMessage()
    outer["From"] = "a@a.example"
    outer.set_content("see attached")
    outer.add_attachment(inner)
    mail = run(outer.as_bytes()).email
    assert mail and [u.url for u in mail.urls] == ["http://inner.test/a"]
    assert mail.attachments[0].declared_type == "message/rfc822"
    assert mail.attachments[0].note and mail.attachments[0].hashes


def test_limits_are_reported_not_silent() -> None:
    body = b" ".join(b"http://h%d.test/" % i for i in range(5))
    record = run(HEAD + b"\r\n" + body, max_urls=2)
    assert record.email and len(record.email.urls) == 2
    assert not record.complete and "URL limit" in record.warnings[0]

    parts = b"".join(b"--b\r\n\r\nx\r\n" for _ in range(5)) + b"--b--\r\n"
    record = run(HEAD + b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n' + parts,
                 max_mime_parts=3)  # fmt: skip
    assert any("part limit" in w for w in record.warnings)


def test_deep_nesting_is_bounded() -> None:
    data = HEAD
    for i in range(60):
        data += b'Content-Type: multipart/mixed; boundary="b%d"\r\n\r\n--b%d\r\n' % (i, i)
    record = run(data + b"\r\nhi")
    assert any("depth limit" in w for w in record.warnings)


@pytest.mark.parametrize(
    "data",
    [
        b"From: \xff\xfe <a@\xff.test>\r\nSubject: =?bogus?b?####?=\r\n\r\n\xff\xfe",
        b"From: a@a.test\r\nContent-Type: text/html; charset=nope\r\n\r\n<a href='http://[x'>",
        b"From: a@a.test\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!not base64",
        b"From: a@a.test\r\nContent-Type: multipart/mixed\r\n\r\nno boundary",
        b"From: a@a.test\r\nContent-Disposition: attachment; filename*=x'y'%FF%00\r\n\r\nz",
        b"From: a@a.test\r\nContent-Type: message/rfc822\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\nRnJvbTogYkBiLnRlc3QNCg0KaGk=",
        b'From: a@a.test\r\nReceived: ;;;\r\nAuthentication-Results: ;;((("\r\n\r\n',
        b'From: a@a.test\r\nAuthentication-Results: "\r\nReceived: x; Mon, 99 Foo 99999\r\n\r\n',
    ],
)
def test_malformed_input_never_crashes(data: bytes) -> None:
    record = run(data)
    AnalysisRecord.model_validate_json(record.model_dump_json(by_alias=True))


def test_non_email_is_rejected() -> None:
    with pytest.raises(InputError):
        run(b"\x00\x01\x02 binary")


def test_single_signal_is_not_a_verdict() -> None:
    record = attachment("setup.exe")
    assert any(f.severity is Severity.HIGH for f in record.findings)
    assert "verdict" not in record.model_dump(exclude={"disclaimer"})


def test_dmarc_pass_for_another_domain_is_flagged() -> None:
    record = run(
        b"Authentication-Results: mx; dmarc=pass header.from=evil.test\r\n"
        b"From: a@bank.example\r\n\r\nhi"
    )
    assert "EML-AUT-003" in rules(record)


def test_failed_check_is_not_shown_as_aligned(suspicious: Path) -> None:
    record = analyze_email_bytes(suspicious.read_bytes(), suspicious.name, Limits())
    assert record.email
    dmarc = record.email.authentication.get("dmarc")
    assert dmarc and dmarc.result == "fail" and dmarc.aligned_with_from is None


def test_url_trimming_is_linear() -> None:
    started = time.monotonic()
    record = run(HEAD + b"\r\n(http://a.test/b_(c)) http://d.test/" + b")" * 2_000_000)
    assert time.monotonic() - started < 5
    assert record.email
    assert [u.url for u in record.email.urls] == ["http://a.test/b_(c)", "http://d.test/"]
