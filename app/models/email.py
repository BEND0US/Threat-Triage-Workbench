"""Email section of the common analysis model."""

from datetime import datetime
from enum import StrEnum

from pydantic import Field

from app.models.base import FileHashes, Model


class HeaderField(Model):
    name: str
    value: str


class Address(Model):
    display_name: str = ""
    address: str
    domain: str | None = None


class ReceivedHop(Model):
    """One Received header. ``index`` 1 is the oldest claimed hop."""

    index: int
    from_host: str | None = None
    by_host: str | None = None
    protocol: str | None = None
    ips: list[str] = Field(default_factory=list)
    timestamp: datetime | None = None
    delay_seconds: float | None = None
    raw: str


class AuthTrust(StrEnum):
    """Why the evaluated Authentication-Results header was selected."""

    ANALYST_TRUSTED = "analyst_trusted"
    UNVERIFIED_TOPMOST = "unverified_topmost"
    NO_TRUSTED_HEADER = "no_trusted_header"
    ABSENT = "absent"


class AuthResult(Model):
    method: str
    result: str
    properties: dict[str, str] = Field(default_factory=dict)


class AuthHeader(Model):
    authserv_id: str | None
    evaluated: bool = False
    results: list[AuthResult] = Field(default_factory=list)
    raw: str


class AuthAssessment(Model):
    """One method as reported by the receiving server; not re-verified here."""

    method: str
    result: str
    domain: str | None = None
    aligned_with_from: bool | None = None
    interpretation: str


class EmailAuthentication(Model):
    trust: AuthTrust
    headers: list[AuthHeader] = Field(default_factory=list)
    assessments: list[AuthAssessment] = Field(default_factory=list)

    def get(self, method: str) -> AuthAssessment | None:
        return next((a for a in self.assessments if a.method == method), None)


class ExtractedUrl(Model):
    url: str
    defanged: str
    host: str | None = None
    host_is_ip: bool = False
    context: str = Field(description="Where it was found, e.g. 'text' or 'a[href]'.")
    part: str
    link_text: str | None = None


class Attachment(Model):
    part: str
    filename: str | None
    declared_type: str
    disposition: str | None
    size: int
    hashes: FileHashes | None
    note: str | None = None
    leading_bytes: str = Field(default="", description="First 16 bytes, hexadecimal.")


class EmailAnalysis(Model):
    subject: str | None = None
    date: str | None = None
    message_id: str | None = None
    from_: list[Address] = Field(default_factory=list, alias="from", serialization_alias="from")
    to: list[Address] = Field(default_factory=list)
    cc: list[Address] = Field(default_factory=list)
    reply_to: list[Address] = Field(default_factory=list)
    return_path: list[Address] = Field(default_factory=list)
    from_header_count: int = 0
    has_html_form: bool = False
    received: list[ReceivedHop] = Field(default_factory=list)
    authentication: EmailAuthentication
    urls: list[ExtractedUrl] = Field(default_factory=list)
    attachments: list[Attachment] = Field(default_factory=list)
    headers: list[HeaderField] = Field(default_factory=list)
