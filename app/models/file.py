"""File section of the common analysis model."""

from datetime import datetime
from enum import StrEnum

from pydantic import Field

from app.models.base import Model


class FileCategory(StrEnum):
    EXECUTABLE = "executable"
    DOCUMENT = "document"
    ARCHIVE = "archive"
    IMAGE = "image"
    TEXT = "text"
    UNKNOWN = "unknown"


class FileType(Model):
    """Type derived from content, not from the file name."""

    id: str
    description: str
    category: FileCategory


class ArchiveInfo(Model):
    """Directory listing of a ZIP-based file. Members are not decompressed."""

    entry_count: int
    encrypted: bool
    macro_project: bool
    entries: list[str] = Field(description="First names only; see entry_count.")
    executable_entries: list[str]


class ExtractedString(Model):
    offset: int
    encoding: str
    value: str


class StringsInfo(Model):
    min_length: int
    ascii_count: int
    utf16le_count: int
    items: list[ExtractedString] = Field(description="First strings only; see the counts.")


class PeSection(Model):
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    entropy: float
    executable: bool
    writable: bool


class PeImport(Model):
    library: str
    functions: list[str]


class PeInfo(Model):
    machine: str
    format: str
    is_dll: bool
    subsystem: str
    timestamp: datetime | None
    entry_point: int
    entry_section: str | None
    image_base: int
    imphash: str | None
    sections: list[PeSection]
    imports: list[PeImport]
    exports: list[str]
    version_info: dict[str, str]
    pdb_path: str | None
    overlay_offset: int | None
    overlay_size: int
    has_signature: bool = Field(description="A signature is present; it was NOT validated.")


class YaraStringMatch(Model):
    identifier: str
    offset: int
    length: int
    data_hex: str = Field(description="First 64 matched bytes.")
    preview: str


class YaraMatch(Model):
    rule: str
    rule_file: str
    tags: list[str]
    meta: dict[str, str]
    strings: list[YaraStringMatch]
    string_match_count: int


class YaraRuleFile(Model):
    name: str
    sha256: str


class YaraScan(Model):
    rule_files: list[YaraRuleFile]
    matches: list[YaraMatch]


class FileAnalysis(Model):
    type: FileType
    extension: str
    modified_at: datetime | None = None
    leading_bytes: str
    entropy: float = Field(description="Shannon entropy in bits per byte, 0 to 8.")
    archive: ArchiveInfo | None = None
    pe: PeInfo | None = None
    strings: StringsInfo
    yara: YaraScan | None = Field(default=None, description="Null when no rules were supplied.")
