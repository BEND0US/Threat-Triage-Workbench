"""Explainable findings. Rule IDs are documented in docs/EMAIL_ANALYZER.md."""

import re
from collections.abc import Iterator

from app.analyzers.filenames import (
    DECOY_EXTENSIONS,
    EXECUTABLE_EXTENSIONS,
    extensions,
    has_bidi_controls,
    hidden_executable,
)
from app.core.domains import (
    is_idn,
    normalize_domain,
    same_organization,
    url_has_userinfo,
)
from app.models.analysis import Confidence, Evidence, Finding, Severity
from app.models.email import AuthTrust, EmailAnalysis

_MACRO = {"docm", "dotm", "xlsm", "xltm", "xlam", "xlsb", "pptm", "potm", "ppam", "ppsm"}
_CONTAINER = {
    "zip", "rar", "7z", "gz", "tar", "cab", "ace", "iso", "img", "vhd", "vhdx", "one",
}  # fmt: skip
_WEB = {"html", "htm", "xhtml", "shtml", "svg", "mht", "mhtml"}
# Also common file extensions, so "notes.md" is not mistaken for a domain.
_AMBIGUOUS_TLDS = {"zip", "md", "mov", "sh", "pl", "py", "rs", "app", "ps"}
_EMBEDDED_ADDRESS = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_LINK_TEXT_HOST = re.compile(
    r"^(?P<scheme>https?://)?(?P<host>[\w-]+(?:\.[\w-]+)+)(?::\d+)?(?:[/?#]\S*)?$", re.IGNORECASE
)
_ACTIVE_SCHEMES = {"javascript", "vbscript", "data", "file"}

HIGH, MEDIUM, LOW, INFO = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO


def evaluate(mail: EmailAnalysis) -> list[Finding]:
    """Run all rules; most severe first, stable within a severity."""
    order = [HIGH, MEDIUM, LOW, INFO]
    findings = [
        *_sender(mail),
        *_authentication(mail),
        *_received(mail),
        *_urls(mail),
        *_attachments(mail),
    ]
    return sorted(findings, key=lambda f: order.index(f.severity))


def _sender(mail: EmailAnalysis) -> Iterator[Finding]:
    senders = mail.from_
    if not senders:
        yield Finding(
            rule_id="EML-SND-001",
            title="From address is missing or cannot be parsed",
            severity=MEDIUM,
            confidence=Confidence.HIGH,
            rationale="Every message needs a valid From address. Without one the claimed sender, "
            "and domain alignment, cannot be assessed.",
        )
        return
    if mail.from_header_count > 1 or len(senders) > 1:
        yield Finding(
            rule_id="EML-SND-002",
            title="More than one From header or address",
            severity=MEDIUM,
            confidence=Confidence.MEDIUM,
            rationale="Mail clients and filters may pick different senders, so the address that "
            "was authenticated may not be the one the recipient saw.",
            evidence=[Evidence(source="From", value=a.address) for a in senders[:10]],
            limitations="Several authors in a single From header are legal, though rare.",
        )
    sender = senders[0]
    if not sender.domain:
        return

    for match in _EMBEDDED_ADDRESS.finditer(sender.display_name):
        shown = normalize_domain(match[1])
        if shown and not same_organization(shown, sender.domain):
            yield Finding(
                rule_id="EML-SND-003",
                title="Display name shows a different email address",
                severity=HIGH,
                confidence=Confidence.MEDIUM,
                rationale="Many clients show only the display name, so the recipient may believe "
                f"the message came from {shown} rather than {sender.domain}.",
                evidence=[
                    Evidence(source="From display name", value=sender.display_name),
                    Evidence(source="From address", value=sender.address),
                ],
                limitations="Mailing lists and ticketing systems sometimes rewrite From this way.",
            )
            break
    if is_idn(sender.domain):
        yield Finding(
            rule_id="EML-SND-004",
            title="Sender uses an internationalised domain",
            severity=LOW,
            confidence=Confidence.LOW,
            rationale="Non-Latin characters can imitate a familiar domain. Compare the rendered "
            "name with the punycode form.",
            evidence=[Evidence(source="From domain", value=sender.domain)],
            limitations="Internationalised domains are normal in many languages.",
        )
    for address in mail.reply_to:
        if address.domain and not same_organization(address.domain, sender.domain):
            yield Finding(
                rule_id="EML-DOM-001",
                title="Reply-To domain differs from From domain",
                severity=MEDIUM,
                confidence=Confidence.MEDIUM,
                rationale=f"Replies would go to {address.domain}, not to the apparent sender "
                f"{sender.domain}. This redirects conversations in fraud attempts.",
                evidence=[
                    Evidence(source="From", value=sender.address),
                    Evidence(source="Reply-To", value=address.address),
                ],
                limitations="Newsletters, help desks and mailing lists do this legitimately.",
            )
            break
    for address in mail.return_path[:1]:
        if address.domain and not same_organization(address.domain, sender.domain):
            yield Finding(
                rule_id="EML-DOM-002",
                title="Return-Path domain differs from From domain",
                severity=LOW,
                confidence=Confidence.LOW,
                rationale="The envelope sender, which SPF checks, belongs to a different "
                "organisation than the visible sender.",
                evidence=[
                    Evidence(source="From", value=sender.address),
                    Evidence(source="Return-Path", value=address.address),
                ],
                limitations="Very common with bulk mail providers; weigh it together with DKIM "
                "and DMARC results.",
            )


def _authentication(mail: EmailAnalysis) -> Iterator[Finding]:
    auth = mail.authentication
    if auth.trust in (AuthTrust.ABSENT, AuthTrust.NO_TRUSTED_HEADER):
        absent = auth.trust is AuthTrust.ABSENT
        yield Finding(
            rule_id="EML-AUT-001" if absent else "EML-AUT-002",
            title="No Authentication-Results header"
            if absent
            else "No Authentication-Results header from a trusted server",
            severity=INFO if absent else MEDIUM,
            confidence=Confidence.HIGH,
            rationale="SPF, DKIM and DMARC outcomes are unknown. Unknown is neither pass nor fail."
            if absent
            else "Headers exist, but none carries a server name you marked as trusted. They may "
            "have been supplied by the sender and were not evaluated.",
            evidence=[
                Evidence(source="authserv-id", value=h.authserv_id or "(none)")
                for h in auth.headers[:10]
            ],
            limitations="Exported or internally relayed messages often lack the header."
            if absent
            else "Check that the trusted authserv-id matches what your gateway writes.",
        )
        return

    trusted = auth.trust is AuthTrust.ANALYST_TRUSTED
    confidence = Confidence.HIGH if trusted else Confidence.MEDIUM
    note = (
        None
        if trusted
        else "The header's origin was not verified; pass --trusted-authserv-id to confirm it."
    )
    for item in auth.assessments:
        name = item.method.upper()
        severity: Severity | None = None
        if item.result in {"fail", "hardfail", "policy"}:
            severity = HIGH if item.method == "dmarc" else MEDIUM
        elif item.result == "softfail":
            severity = LOW
        elif item.result in {"none", "neutral", "temperror", "permerror"}:
            severity = LOW if item.method == "dmarc" else INFO
        if severity is None:
            continue
        reasons = {
            "spf": "SPF checks whether the sending host may use the envelope sender domain.",
            "dkim": "DKIM checks whether a domain signed the message and it was not altered.",
            "dmarc": "DMARC checks whether SPF or DKIM passed for the visible From domain.",
        }
        yield Finding(
            rule_id=f"EML-{name}-001",
            title=f"{name} result: {item.result}",
            severity=severity,
            confidence=confidence,
            rationale=f"{reasons[item.method]} Reported outcome: {item.interpretation}.",
            evidence=[
                Evidence(
                    source="Authentication-Results",
                    value=f"{item.method}={item.result}"
                    + (f" ({item.domain})" if item.domain else ""),
                )
            ],
            limitations=" ".join(
                filter(None, ["Forwarding and mailing lists can break SPF and DKIM.", note])
            ),
        )

    spf, dkim, dmarc = auth.get("spf"), auth.get("dkim"), auth.get("dmarc")
    # DMARC covers the visible sender, so when present it is the only one that matters.
    passes = [a for a in ([dmarc] if dmarc else [spf, dkim]) if a and a.result == "pass"]
    if passes and all(a.aligned_with_from is False for a in passes):
        yield Finding(
            rule_id="EML-AUT-003",
            title="Passing checks do not cover the visible sender",
            severity=MEDIUM,
            confidence=confidence,
            rationale="A check passed, but for a domain unrelated to the From address, and no "
            "result covers the From domain itself. The pass says nothing about "
            "the sender the user sees.",
            evidence=[
                Evidence(source=a.method.upper(), value=a.domain or "(unknown)") for a in passes
            ],
            limitations=note,
        )


def _received(mail: EmailAnalysis) -> Iterator[Finding]:
    if not mail.received:
        yield Finding(
            rule_id="EML-RCV-001",
            title="No Received headers",
            severity=INFO,
            confidence=Confidence.HIGH,
            rationale="The delivery path cannot be reconstructed.",
            limitations="Drafts, sent items and some exports have no Received headers.",
        )
    # Small differences are ordinary clock skew.
    backwards = [h for h in mail.received if h.delay_seconds is not None and h.delay_seconds < -300]
    if backwards:
        yield Finding(
            rule_id="EML-RCV-002",
            title="Received timestamps run backwards",
            severity=LOW,
            confidence=Confidence.LOW,
            rationale="A later hop is dated more than five minutes before an earlier one. Forged "
            "Received headers can cause this.",
            evidence=[
                Evidence(source=f"Received hop {h.index}", value=f"{h.delay_seconds:.0f} seconds")
                for h in backwards[:10]
            ],
            limitations="Misconfigured server clocks have the same effect.",
        )


def _displayed_host(text: str) -> str | None:
    """Host a reader would expect from link text, if the text looks like a link."""
    match = _LINK_TEXT_HOST.match(text.strip())
    if not match:
        return None
    host = normalize_domain(match["host"])
    if not host:
        return None
    if match["scheme"] or host.startswith("www."):
        return host
    tld = host.rpartition(".")[2]
    file_like = (_AMBIGUOUS_TLDS | DECOY_EXTENSIONS | EXECUTABLE_EXTENSIONS) - {"com"}
    return host if tld.isalpha() and tld not in file_like else None


def _urls(mail: EmailAnalysis) -> Iterator[Finding]:
    mismatched, on_ip, userinfo, idn, active = [], [], [], [], []
    for item in mail.urls:
        source = f"part {item.part}, {item.context}"
        evidence = Evidence(source=source, value=item.url[:500])
        shown = _displayed_host(item.link_text) if item.link_text else None
        if shown and item.host and not same_organization(shown, item.host):
            mismatched.append(
                Evidence(source=source, value=f"text: {item.link_text} -> link: {item.url[:500]}")
            )
        if item.host_is_ip:
            on_ip.append(evidence)
        if url_has_userinfo(item.url):
            userinfo.append(evidence)
        if item.host and not item.host_is_ip and is_idn(item.host):
            idn.append(evidence)
        if item.url.partition(":")[0].strip().lower() in _ACTIVE_SCHEMES and not (
            item.context == "img[src]" and item.url.lower().startswith("data:image/")
        ):
            active.append(evidence)
    table: list[tuple[str, str, Severity, Confidence, str, str | None, list[Evidence]]] = [
        (
            "EML-URL-001", "Link text shows a different domain than its target", HIGH,
            Confidence.MEDIUM,
            "The reader sees one domain but the link leads to another.",
            "Click-tracking and link-protection services rewrite links in the same way.",
            mismatched,
        ),
        (
            "EML-URL-002", "URL uses an IP address instead of a domain", MEDIUM,
            Confidence.MEDIUM,
            "Public services are normally reached by name; a bare address avoids domain "
            "reputation and registration records.",
            "Internal tools and devices are often linked by address.",
            on_ip,
        ),
        (
            "EML-URL-003", "URL contains text before an @ sign in its host part", MEDIUM,
            Confidence.MEDIUM,
            "Everything before the @ is ignored as login data, so a trusted name placed there "
            "can hide the real host.",
            None,
            userinfo,
        ),
        (
            "EML-URL-004", "URL uses an internationalised domain", LOW, Confidence.LOW,
            "Non-Latin characters can imitate a familiar domain.",
            "Internationalised domains are normal in many languages.",
            idn,
        ),
        (
            "EML-URL-005", "Link uses a script, data or file scheme", MEDIUM, Confidence.MEDIUM,
            "These schemes carry content or reach local resources rather than open a web page, "
            "and have little legitimate use in email.",
            "Most mail clients block them.",
            active,
        ),
    ]  # fmt: skip
    for rule_id, title, severity, confidence, rationale, limitations, evidence_list in table:
        if evidence_list:
            yield Finding(
                rule_id=rule_id,
                title=f"{title} ({len(evidence_list)})",
                severity=severity,
                confidence=confidence,
                rationale=rationale,
                limitations=limitations,
                evidence=evidence_list[:10],
            )
    if mail.has_html_form:
        yield Finding(
            rule_id="EML-URL-006",
            title="HTML body contains a form",
            severity=MEDIUM,
            confidence=Confidence.MEDIUM,
            rationale="A form inside a message can collect credentials without a visible web page.",
            limitations="Some surveys embed forms. Many clients disable them.",
        )


def _attachments(mail: EmailAnalysis) -> Iterator[Finding]:
    for item in mail.attachments:
        parts = extensions(item.filename or "")
        extension = parts[-1] if parts else ""
        evidence = [Evidence(source=f"attachment, part {item.part}", value=item.filename or "-")]
        if item.hashes:
            evidence.append(Evidence(source="SHA-256", value=item.hashes.sha256))

        def make(
            number: int,
            title: str,
            severity: Severity,
            confidence: Confidence,
            rationale: str,
            limitations: str | None = None,
            evidence: list[Evidence] = evidence,
        ) -> Finding:
            return Finding(
                rule_id=f"EML-ATT-{number:03d}",
                title=title,
                severity=severity,
                confidence=confidence,
                rationale=rationale,
                limitations=limitations,
                evidence=evidence,
            )

        if has_bidi_controls(item.filename or ""):
            yield make(
                1, "Attachment name contains text-direction controls", HIGH, Confidence.HIGH,
                "These invisible characters can make the real extension appear elsewhere in the "
                "name, for example showing 'exe' as part of a document name.",
                "Can occur in names written in right-to-left languages.",
            )  # fmt: skip
        if extension in EXECUTABLE_EXTENSIONS:
            if hidden_executable(parts):
                yield make(
                    2, "Attachment hides an executable type behind a double extension", HIGH,
                    Confidence.HIGH,
                    f"The name ends in .{parts[-2]}.{extension}. Systems that hide known "
                    f"extensions would show it as a .{parts[-2]} file.",
                )  # fmt: skip
            else:
                yield make(
                    3, "Attachment has an executable or script extension", HIGH, Confidence.MEDIUM,
                    f"Opening a .{extension} file can run code.",
                    "Based on the name only; the content was not classified.",
                )  # fmt: skip
        elif item.leading_bytes.startswith(("4d5a", "7f454c46")):
            yield make(
                4, "Attachment content looks executable but its name does not", HIGH,
                Confidence.MEDIUM,
                "The content starts with the signature of a Windows (MZ) or Linux (ELF) "
                "executable, which the file name does not indicate.",
                "Only the first bytes were checked.",
            )  # fmt: skip
        elif extension in _MACRO:
            yield make(
                5, "Attachment is an Office format that can contain macros", MEDIUM,
                Confidence.MEDIUM,
                f"The .{extension} format can carry macro code.",
                "The document was not inspected for macros.",
            )  # fmt: skip
        elif extension in _WEB:
            yield make(
                6, "Attachment is a web document", MEDIUM, Confidence.LOW,
                "HTML and SVG attachments can show fake login pages or assemble files locally, "
                "outside web filtering.",
                "The attachment's content and links were not inspected.",
            )  # fmt: skip
        elif extension in _CONTAINER:
            yield make(
                7, "Attachment is an archive or disk image", LOW, Confidence.LOW,
                "Containers can hide their contents from mail filters.",
                "The container was not opened.",
            )  # fmt: skip
