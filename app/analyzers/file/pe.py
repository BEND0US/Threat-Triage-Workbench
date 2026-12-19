"""PE header metadata through pefile. Nothing is loaded or executed."""

from datetime import UTC, datetime
from typing import Any

import pefile

from app.analyzers.file.strings import entropy
from app.core.text import clean_unicode
from app.models.file import PeImport, PeInfo, PeSection

_MAX_SECTIONS = 96
_MAX_LIBRARIES = 500
_MAX_FUNCTIONS = 5_000
_DIRECTORIES = ("IMPORT", "EXPORT", "RESOURCE", "DEBUG")


def _text(value: object, cap: int = 500) -> str:
    if isinstance(value, bytes):
        value = value.rstrip(b"\x00").decode("utf-8", "replace")
    return clean_unicode(str(value))[:cap]


def analyze_pe(data: bytes) -> tuple[PeInfo | None, list[str]]:
    """Return metadata and warnings. Corrupt parts are skipped and reported."""
    warnings: list[str] = []
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as exc:  # pefile also raises struct and index errors
        return None, [f"PE headers could not be parsed ({type(exc).__name__})"]
    for name in _DIRECTORIES:
        try:
            index = pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{name}"]
            pe.parse_data_directories(directories=[index])
        except Exception as exc:
            warnings.append(f"PE {name.lower()} directory unreadable ({type(exc).__name__})")
    try:
        return _collect(pe, data, warnings), warnings
    except Exception as exc:
        return None, [*warnings, f"PE metadata could not be read ({type(exc).__name__})"]


def _collect(pe: Any, data: bytes, warnings: list[str]) -> PeInfo:
    header, optional = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    if len(pe.sections) > _MAX_SECTIONS:
        warnings.append(f"PE section limit ({_MAX_SECTIONS}) reached; later sections not listed")
    sections = []
    entry_section = None
    for section in pe.sections[:_MAX_SECTIONS]:
        item = PeSection(
            name=_text(section.Name),
            virtual_address=section.VirtualAddress,
            virtual_size=section.Misc_VirtualSize,
            raw_size=section.SizeOfRawData,
            entropy=entropy(section.get_data()[: section.SizeOfRawData]),
            executable=bool(section.Characteristics & 0x20000000),
            writable=bool(section.Characteristics & 0x80000000),
        )
        size = max(item.virtual_size, item.raw_size)
        if item.virtual_address <= optional.AddressOfEntryPoint < item.virtual_address + size:
            entry_section = entry_section or item.name
        sections.append(item)

    imports = []
    libraries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    for library in libraries[:_MAX_LIBRARIES]:
        functions = [
            _text(f.name) if f.name else f"#{f.ordinal}" for f in library.imports[:_MAX_FUNCTIONS]
        ]
        imports.append(PeImport(library=_text(library.dll or b""), functions=functions))
    symbols = getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])
    if (
        len(libraries) > _MAX_LIBRARIES
        or len(symbols) > _MAX_FUNCTIONS
        or any(len(x.imports) > _MAX_FUNCTIONS for x in libraries)
    ):
        warnings.append("PE import or export list is very long and was truncated")

    signature = optional.DATA_DIRECTORY[4] if len(optional.DATA_DIRECTORY) > 4 else None
    signed = bool(signature and signature.VirtualAddress and signature.Size)
    overlay = pe.get_overlay_data_start_offset()
    overlay_size = len(data) - overlay if overlay is not None else 0
    if signed and signature and overlay is not None:
        # The certificate table lives after the last section; it is not extra data.
        certificate_end = signature.VirtualAddress + signature.Size
        if overlay <= signature.VirtualAddress and certificate_end <= len(data):
            overlay_size -= signature.Size
    return PeInfo(
        machine=pefile.MACHINE_TYPE.get(header.Machine, hex(header.Machine)),
        format="PE32+" if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else "PE32",
        is_dll=bool(header.Characteristics & 0x2000),
        subsystem=pefile.SUBSYSTEM_TYPE.get(optional.Subsystem, str(optional.Subsystem)),
        timestamp=datetime.fromtimestamp(header.TimeDateStamp, UTC)
        if header.TimeDateStamp
        else None,
        entry_point=optional.AddressOfEntryPoint,
        entry_section=entry_section,
        image_base=optional.ImageBase,
        imphash=pe.get_imphash() or None,
        sections=sections,
        imports=imports,
        exports=[_text(s.name) if s.name else f"#{s.ordinal}" for s in symbols[:_MAX_FUNCTIONS]],
        version_info=_version_info(pe),
        pdb_path=_pdb_path(pe),
        overlay_offset=overlay if overlay_size > 0 else None,
        overlay_size=max(overlay_size, 0),
        has_signature=signed,
    )


def _version_info(pe: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    for group in getattr(pe, "FileInfo", None) or []:
        for entry in group:
            for table in getattr(entry, "StringTable", []):
                for key, value in list(table.entries.items())[:50]:
                    result[_text(key, 100)] = _text(value)
    return result


def _pdb_path(pe: Any) -> str | None:
    for item in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        if name := getattr(item.entry, "PdbFileName", None):
            return _text(name)
    return None
