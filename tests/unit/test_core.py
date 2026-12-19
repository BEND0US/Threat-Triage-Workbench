import os
import time
from pathlib import Path

import pytest

from app.core.config import Limits
from app.core.domains import (
    is_internal_ip,
    normalize_domain,
    organizational_domain,
    same_organization,
    url_host,
)
from app.core.errors import AnalysisError, InputError, LimitExceededError
from app.core.isolation import run_isolated
from app.core.safe_io import read_untrusted_file, write_report
from app.core.text import clean_unicode, defang, defang_schemes, printable


def test_read_accepts_exact_limit_and_rejects_one_more(tmp_path: Path) -> None:
    sample = tmp_path / "a"
    sample.write_bytes(b"12345")
    assert read_untrusted_file(sample, 5) == b"12345"
    with pytest.raises(LimitExceededError):
        read_untrusted_file(sample, 4)


def test_read_rejects_special_inputs(tmp_path: Path) -> None:
    target = tmp_path / "t"
    target.write_bytes(b"x")
    link, fifo, empty = tmp_path / "l", tmp_path / "f", tmp_path / "e"
    link.symlink_to(target)
    os.mkfifo(fifo)
    empty.touch()
    for path in (link, fifo, empty, tmp_path, tmp_path / "missing"):
        with pytest.raises(InputError):
            read_untrusted_file(path, 100)


def test_write_report_is_private_and_careful(tmp_path: Path) -> None:
    source, out = tmp_path / "s.eml", tmp_path / "r.json"
    source.write_text("sample")
    write_report(out, "one", overwrite=False, source=source)
    assert out.stat().st_mode & 0o777 == 0o600
    with pytest.raises(InputError, match="already exists"):
        write_report(out, "two", overwrite=False, source=source)
    write_report(out, "two", overwrite=True, source=source)
    assert out.read_text() == "two"
    with pytest.raises(InputError, match="analysed file"):
        write_report(source, "x", overwrite=True, source=source)
    assert source.read_text() == "sample"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["r.json", "s.eml"]


def _sleep() -> bytes:
    time.sleep(60)
    return b""


def _crash() -> bytes:
    os._exit(1)


def _leaky() -> bytes:
    raise ValueError("secret sample content")


def _big() -> bytes:
    return b"x" * 3_000_000


def test_isolation_kills_overrunning_work() -> None:
    started = time.monotonic()
    with pytest.raises(LimitExceededError):
        run_isolated(_sleep, (), timeout=1)
    assert time.monotonic() - started < 10


def test_isolation_reports_crash_and_hides_exception_text() -> None:
    with pytest.raises(AnalysisError, match="without a result"):
        run_isolated(_crash, (), timeout=20)
    with pytest.raises(AnalysisError) as caught:
        run_isolated(_leaky, (), timeout=20)
    assert "ValueError" in str(caught.value)
    assert "secret" not in str(caught.value)


def test_isolation_returns_large_results() -> None:
    assert len(run_isolated(_big, (), timeout=20)) == 3_000_000


def test_limits_from_environment() -> None:
    assert Limits.from_env({"TTW_MAX_URLS": "7"}).max_urls == 7
    with pytest.raises(InputError, match="TTW_MAX_URLS") as caught:
        Limits.from_env({"TTW_MAX_URLS": "hunter2"})
    assert "hunter2" not in str(caught.value)


def test_text_helpers() -> None:
    assert printable("a\x1b[31m\u202eb") == "a\\u001b[31m\\u202eb"
    assert printable("Ödeme 日本") == "Ödeme 日本"
    clean_unicode("\udcff\ud800").encode("utf-8")
    assert defang("https://a.example/x.html") == "hxxps://a[.]example/x.html"
    assert defang_schemes("xhttp://a ahttps://b sftp://c") == "xhxxp://a ahxxps://b sfxp://c"
    assert defang("192.0.2.1") == "192[.]0[.]2[.]1"


def test_domains() -> None:
    assert organizational_domain("a.b.co.uk") == "b.co.uk"
    assert same_organization("mail.bank.example", "bank.example")
    assert not same_organization("bank.co.uk", "evil.co.uk")
    assert normalize_domain("BÜCHER.example.") == "xn--bcher-kva.example"
    assert normalize_domain("bad domain") is None


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://Example.COM:80/a", ("example.com", False)),
        ("http://bank.example@evil.test/", ("evil.test", False)),
        (r"http:\\evil.test\x", ("evil.test", False)),
        ("http://2130706433/", ("127.0.0.1", True)),
        ("http://0x7f.0.0.1/", ("127.0.0.1", True)),
        ("http://[2001:db8::1]/", ("2001:db8::1", True)),
        ("http://[broken/", (None, False)),
    ],
)
def test_url_host(url: str, expected: tuple[str | None, bool]) -> None:
    assert url_host(url) == expected


def test_internal_ip() -> None:
    assert is_internal_ip("10.1.2.3") and is_internal_ip("::1")
    assert not is_internal_ip("203.0.113.5")
