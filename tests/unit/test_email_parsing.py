from app.analyzers.email.authentication import analyze_authentication, parse_header
from app.analyzers.email.headers import parse_addresses, parse_received
from app.models.email import AuthTrust


def test_address_with_encoded_name_is_not_split() -> None:
    # Encoded text is: ceo@bank.example, Boss
    (one,) = parse_addresses(["=?utf-8?q?ceo=40bank=2Eexample=2C_Boss?= <x@evil.test>"])
    assert one.address == "x@evil.test"
    assert one.display_name == "ceo@bank.example, Boss"


def test_unquoted_address_as_display_name_is_recovered() -> None:
    (one,) = parse_addresses(["ceo@bank.example <x@evil.test>"])
    assert (one.display_name, one.domain) == ("ceo@bank.example", "evil.test")


def test_null_return_path_and_garbage() -> None:
    assert parse_addresses(["<>"]) == []
    assert parse_addresses([""]) == []


def test_received_chain_is_oldest_first_with_delays() -> None:
    hops = parse_received(
        [
            "from b.test (b.test [203.0.113.2]) by c.test with ESMTPS id 2; "
            "Mon, 5 Oct 2026 10:00:10 +0000",
            "from a (unknown [IPv6:2001:db8::5]) by b.test with SMTP id 1; "
            "Mon, 5 Oct 2026 13:00:00 +0300",
        ]
    )
    assert [h.by_host for h in hops] == ["b.test", "c.test"]
    assert hops[0].ips == ["2001:db8::5"]
    assert hops[1].ips == ["203.0.113.2"]
    assert hops[1].protocol == "ESMTPS"
    assert hops[1].delay_seconds == 10


def test_received_tolerates_garbage() -> None:
    (hop,) = parse_received(["total nonsense; not a date"])
    assert hop.timestamp is None and hop.from_host is None


def test_auth_header_comments_quotes_and_version() -> None:
    header = parse_header(
        'mx.test 1; spf=fail (a; dkim=pass (nested)) reason="x; dmarc=pass" '
        "smtp.mailfrom=a@evil.test; dkim/1=pass header.d=a.test"
    )
    assert header.authserv_id == "mx.test"
    assert [(r.method, r.result) for r in header.results] == [("spf", "fail"), ("dkim", "pass")]
    assert header.results[0].properties["smtp.mailfrom"] == "a@evil.test"


def test_auth_microsoft_format_without_server_name() -> None:
    header = parse_header(
        "spf=pass (sender IP is 192.0.2.1) smtp.mailfrom=a.test; dmarc=pass action=none "
        "header.from=a.test;compauth=pass reason=100"
    )
    assert header.authserv_id is None
    assert [r.method for r in header.results] == ["spf", "dmarc", "compauth"]


def test_auth_no_results() -> None:
    assert parse_header("mx.test; none").results == []


def test_forged_lower_header_does_not_override_topmost() -> None:
    auth = analyze_authentication(
        ["mx.test; dmarc=fail header.from=bank.example", "mx.test; dmarc=pass; spf=fail"],
        "bank.example",
    )
    assert auth.trust is AuthTrust.UNVERIFIED_TOPMOST
    assert auth.get("dmarc").result == "fail"  # type: ignore[union-attr]


def test_trusted_server_selection() -> None:
    values = ["evil.test; dmarc=pass", "MX.corp.example; dmarc=fail"]
    auth = analyze_authentication(values, "bank.example", ["mx.corp.example"])
    assert auth.trust is AuthTrust.ANALYST_TRUSTED
    assert auth.get("dmarc").result == "fail"  # type: ignore[union-attr]
    none = analyze_authentication(values, "bank.example", ["other.example"])
    assert none.trust is AuthTrust.NO_TRUSTED_HEADER
    assert none.assessments == []


def test_aligned_dkim_signature_is_preferred() -> None:
    auth = analyze_authentication(
        ["mx; dkim=pass header.d=esp.test; dkim=pass header.i=@mail.bank.example"], "bank.example"
    )
    dkim = auth.get("dkim")
    assert dkim and dkim.domain == "mail.bank.example" and dkim.aligned_with_from
