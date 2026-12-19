"""Making attacker-controlled text safe to store and display."""

import re
import unicodedata

# No word boundary: some programs also link "xhttp://..." from the "http" on.
_SCHEME = re.compile(r"(h)tt(ps?)(?=:)", re.IGNORECASE)
_FTP = re.compile(r"ftp(?=:)", re.IGNORECASE)

BIDI_CONTROLS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)


def clean_unicode(value: str) -> str:
    """Return valid Unicode: undecodable bytes smuggled as surrogates become U+FFFD."""
    try:
        return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    except UnicodeEncodeError:
        return value.encode("utf-8", "replace").decode("utf-8")


def printable(value: str) -> str:
    """Show control, format and bidi characters as escapes.

    Prevents ANSI escape injection and visually reordered text.
    """
    return "".join(
        f"\\u{ord(ch):04x}" if unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp", "Cs"} else ch
        for ch in value
    )


def defang_schemes(value: str) -> str:
    """Make URLs in free text unclickable without altering anything else."""
    return _FTP.sub("fxp", _SCHEME.sub(r"\1xx\2", value))


def defang(value: str) -> str:
    """Defang a single indicator value (URL, domain or IP address)."""
    scheme, sep, rest = value.partition("://")
    if not sep:
        return value.replace(".", "[.]")
    host, slash, path = rest.partition("/")
    return defang_schemes(scheme + sep) + host.replace(".", "[.]") + slash + path
