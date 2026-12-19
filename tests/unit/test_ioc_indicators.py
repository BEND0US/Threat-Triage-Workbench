import contextlib

import pytest

from app.analyzers.ioc.indicators import parse_indicator, refang
from app.core.errors import InputError
from app.models.base import IndicatorType


@pytest.mark.parametrize(
    ("text", "kind", "value"),
    [
        (" 198[.]51[.]100[.]1 ", IndicatorType.IP, "198.51.100.1"),
        ("2001:DB8::1", IndicatorType.IP, "2001:db8::1"),
        ("Evil[.]Test.", IndicatorType.DOMAIN, "evil.test"),
        ("bücher.test", IndicatorType.DOMAIN, "xn--bcher-kva.test"),
        ("hxxps://evil[.]test/A", IndicatorType.URL, "https://evil.test/A"),
        ("AB" * 16, IndicatorType.FILE_HASH, "ab" * 16),
        ("a" * 64, IndicatorType.FILE_HASH, "a" * 64),
    ],
)  # fmt: skip
def test_parse(text: str, kind: IndicatorType, value: str) -> None:
    query = parse_indicator(text)
    assert (query.type, query.value) == (kind, value)


def test_refang_leaves_path_alone() -> None:
    assert refang("hxxp://a.test/hxxp") == "http://a.test/hxxp"


@pytest.mark.parametrize(
    "text",
    [
        "10.0.0.1", "127.0.0.1", "fe80::1", "::ffff:192.168.1.1", "224.0.0.1",
        "server.corp", "db.internal", "printer.local", "x.mycompany.test", "mycompany.test",
        "http://10.1.1.1/a", "http://2130706433/", "http://intranet/a", "http://a.mycompany.test/",
        "http://user:secret@evil.test/", "http://evil.test/?token=secret", "http://evil.test/#secret",
        # Found by fuzzing, and variants of it
        "http://10.0.0.1./", "10.0.0.1.", "http://%31%30.0.0.1/",
        "http://\uff110.0.0.1/", "10\u30020\u30020\u30021",
        "127.0x1", "0x7f.0.0.1", "http://corp%2emycompany.test/", "http://x.corp./",
        "http://a.test?",
        "justaword", "999.1.1.1", "a b.test", "", "file:///etc/passwd", "javascript://x.test/a",
        "http://evil.test/\r\nX: y",
    ],
)  # fmt: skip
def test_internal_or_unclear_input_is_refused(text: str) -> None:
    with pytest.raises(InputError) as caught:
        parse_indicator(text, private_domains=("mycompany.test",))
    assert "secret" not in str(caught.value)


def test_similar_name_is_not_private() -> None:
    assert parse_indicator("notmycompany.test", private_domains=("mycompany.test",))


def test_url_query_needs_consent() -> None:
    url = "http://evil.test/?a=1"
    assert parse_indicator(url, allow_url_query=True).value == url


def test_stray_bracket_does_not_crash() -> None:
    # Python versions disagree on whether this URL is valid; both outcomes are fine.
    with contextlib.suppress(InputError):
        assert parse_indicator("http://a.test\\[").type is IndicatorType.URL
