"""Walk MIME parts; list URLs and attachments without opening or running them."""

import re
from dataclasses import dataclass, field
from email.message import Message
from html.parser import HTMLParser

from app.analyzers.email.headers import decode_words
from app.core.config import Limits
from app.core.domains import url_host
from app.core.text import clean_unicode, defang
from app.models.base import FileHashes
from app.models.email import Attachment, ExtractedUrl

_TEXT_URL = re.compile(r"(?:\b(?:https?|ftp)://|\bwww\.)[^\s<>\"'`]+", re.IGNORECASE)
_META_REFRESH = re.compile(r"url\s*=\s*['\"]?([^'\"\s]+)", re.IGNORECASE)
_URL_ATTRIBUTES = {
    "a": "href", "area": "href", "base": "href", "link": "href", "img": "src", "script": "src",
    "iframe": "src", "frame": "src", "embed": "src", "source": "src", "object": "data",
    "form": "action", "button": "formaction", "input": "formaction",
}  # fmt: skip
_HIDDEN_TEXT = {"script", "style"}


@dataclass
class Content:
    urls: list[ExtractedUrl] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    has_html_form: bool = False
    warnings: list[str] = field(default_factory=list)

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)


class _LinkParser(HTMLParser):
    """Tokenises HTML only. No rendering, scripting or resource loading."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str, str | None]] = []  # context, url, link text
        self.text: list[str] = []
        self.has_form = False
        self._anchor: str | None = None
        self._anchor_text: list[str] = []
        self._hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(reversed(attrs))  # browsers keep the first duplicate attribute
        self.has_form |= tag == "form"
        if tag in _HIDDEN_TEXT:
            self._hidden += 1
        if tag == "meta" and (values.get("http-equiv") or "").lower() == "refresh":
            if match := _META_REFRESH.search(values.get("content") or ""):
                self.links.append(("meta[refresh]", match[1], None))
            return
        name = _URL_ATTRIBUTES.get(tag)
        url = (values.get(name) or "").strip() if name else ""
        if tag == "a":
            self._close_anchor()
            self._anchor = url or None
        elif url:
            self.links.append((f"{tag}[{name}]", url, None))

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._close_anchor()
        elif tag in _HIDDEN_TEXT and self._hidden:
            self._hidden -= 1

    def handle_data(self, data: str) -> None:
        if self._hidden:
            return
        (self._anchor_text if self._anchor else self.text).append(data)

    def close(self) -> None:
        super().close()
        self._close_anchor()

    def _close_anchor(self) -> None:
        if self._anchor:
            text = " ".join("".join(self._anchor_text).split())
            self.links.append(("a[href]", self._anchor, text))
        self._anchor, self._anchor_text = None, []


def _trim(url: str) -> str:
    """Remove sentence punctuation and unbalanced brackets after a URL in text."""
    surplus = {c: url.count(c) - url.count(o) for o, c in ("()", "[]", "{}")}
    end = len(url)
    while end:
        last = url[end - 1]
        if surplus.get(last, 0) > 0:
            surplus[last] -= 1
        elif last not in ".,;:!?*":
            break
        end -= 1
    return url[:end]


class _Collector:
    def __init__(self, limits: Limits) -> None:
        self.limits = limits
        self.out = Content()
        self._seen: set[tuple[str, str, str | None]] = set()

    def add_url(self, url: str, context: str, part: str, link_text: str | None = None) -> None:
        # Browsers drop tabs and newlines inside URLs.
        url = clean_unicode(re.sub(r"[\t\r\n]", "", url))
        if url.startswith("//"):
            url = "https:" + url
        scheme = url.partition(":")[0].lower()
        if not url or url.startswith("#") or scheme in {"cid", "mailto", "tel"}:
            return
        key = (url, context, link_text)
        if key in self._seen:
            return
        if len(self.out.urls) >= self.limits.max_urls:
            self.out.warn(f"URL limit ({self.limits.max_urls}) reached; further URLs not listed")
            return
        self._seen.add(key)
        cap = self.limits.max_text_length
        if len(url) > cap:
            self.out.warn(f"URLs longer than {cap} characters were truncated")
        host_url = "http://" + url if scheme.startswith("www.") else url
        host, is_ip = url_host(host_url)
        self.out.urls.append(
            ExtractedUrl(
                url=url[:cap],
                defanged=defang(url[:cap]),
                host=host,
                host_is_ip=is_ip,
                context=context,
                part=part,
                link_text=clean_unicode(link_text)[:500] if link_text else None,
            )
        )

    def add_text(self, text: str, part: str) -> None:
        for match in _TEXT_URL.finditer(text):
            self.add_url(_trim(match.group()), "text", part)

    def add_html(self, html: str, part: str) -> None:
        parser = _LinkParser()
        parser.feed(html)
        parser.close()
        self.out.has_html_form |= parser.has_form
        for context, url, text in parser.links:
            self.add_url(url, context, part, text)
        self.add_text(" ".join(parser.text), part)

    def add_body(self, message: Message, data: bytes, part: str) -> None:
        charset = message.get_content_charset() or "utf-8"
        try:
            text = data.decode(charset, "replace")
        except (LookupError, ValueError):
            self.out.warn(f"part {part}: unknown character set; decoded as Latin-1")
            text = data.decode("latin-1")
        if message.get_content_type() == "text/html":
            self.add_html(text, part)
        else:
            self.add_text(text, part)

    def add_attachment(
        self, message: Message, data: bytes | None, part: str, note: str | None = None
    ) -> None:
        self.out.attachments.append(
            Attachment(
                part=part,
                filename=_filename(message),
                declared_type=clean_unicode(message.get_content_type()),
                disposition=message.get_content_disposition(),
                size=len(data or b""),
                hashes=FileHashes.of(data) if data is not None else None,
                note=note,
                leading_bytes=(data or b"")[:16].hex(),
            )
        )

    def visit_leaf(self, message: Message, part: str) -> None:
        payload = message.get_payload(decode=True)
        data = payload if isinstance(payload, bytes) else b""
        kind, disposition = message.get_content_type(), message.get_content_disposition()
        is_text = kind in {"text/plain", "text/html"}
        # An inline text part with a file name is both shown and saveable.
        if is_text and disposition != "attachment":
            self.add_body(message, data, part)
        if not is_text or disposition == "attachment" or _filename(message):
            self.add_attachment(message, data, part)

    def visit_nested_message(self, message: Message, part: str) -> None:
        try:
            nested = message.get_payload(0)
            data = nested.as_bytes() if isinstance(nested, Message) else None
        except Exception:  # generator fails in several ways on malformed input
            data = None
        if data is None:
            self.out.warn(f"part {part}: attached message could not be serialised for hashing")
        self.add_attachment(
            message, data, part, "attached message; hashes are of its re-serialised form"
        )
        encoding = str(message.get("content-transfer-encoding", "")).strip().lower()
        if encoding in {"base64", "quoted-printable"}:
            self.out.warn(f"part {part}: attached message is {encoding} encoded; not examined")


def _filename(message: Message) -> str | None:
    try:
        name = message.get_filename()
    except Exception:  # malformed RFC 2231 parameters
        return None
    return clean_unicode(decode_words(name))[:500] if name else None


def extract_content(root: Message, limits: Limits) -> Content:
    collector = _Collector(limits)
    out = collector.out
    stack: list[tuple[Message, str, int]] = [(root, "1", 1)]
    visited = 0
    while stack:
        message, part, depth = stack.pop()
        visited += 1
        if visited > limits.max_mime_parts:
            out.warn(f"MIME part limit ({limits.max_mime_parts}) reached; later parts not examined")
            break
        if message.defects:
            names = sorted({type(d).__name__ for d in message.defects})
            out.warn(f"part {part}: malformed MIME ({', '.join(names)})")
        if message.get_content_type() == "message/rfc822" and message.is_multipart():
            collector.visit_nested_message(message, part)
        if not message.is_multipart():
            collector.visit_leaf(message, part)
            continue
        if depth >= limits.max_mime_depth:
            out.warn(f"part {part}: MIME depth limit ({limits.max_mime_depth}) reached")
            continue
        children = message.get_payload()
        if isinstance(children, list):
            numbered = [
                (child, f"{part}.{i}", depth + 1)
                for i, child in enumerate(children, start=1)
                if isinstance(child, Message)
            ]
            stack.extend(reversed(numbered))
    return out
