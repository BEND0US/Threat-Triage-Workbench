"""Content-based file type identification and ZIP directory listing."""

import io
import struct
import zipfile

from app.analyzers.filenames import EXECUTABLE_EXTENSIONS, extensions
from app.core.text import clean_unicode
from app.models.file import ArchiveInfo, FileCategory, FileType

_EXE, _DOC, _ARC, _IMG, _TXT = (
    FileCategory.EXECUTABLE,
    FileCategory.DOCUMENT,
    FileCategory.ARCHIVE,
    FileCategory.IMAGE,
    FileCategory.TEXT,
)
_TEXT_EXTENSIONS = (
    "txt csv tsv json xml html htm xhtml svg js vbs ps1 psm1 bat cmd hta wsf py sh pl rb php css "
    "md log ini cfg conf yml yaml toml eml reg url yar yara sql c h cpp cs java go rs ts"
)
# id: (description, category, usual extensions)
_TYPES: dict[str, tuple[str, FileCategory, str]] = {
    "pe": ("Windows PE executable", _EXE,
           "exe dll sys scr cpl ocx drv efi com mui ax pyd node xll tsp acm"),
    "dos": ("DOS executable (no valid PE header)", _EXE, "exe com sys ovl"),
    "elf": ("Linux/Unix ELF binary", _EXE, "elf so o ko run axf"),
    "macho": ("macOS Mach-O binary", _EXE, "dylib bundle o"),
    "javaclass": ("Java class file", _EXE, "class"),
    "lnk": ("Windows shortcut", _EXE, "lnk"),
    "pdf": ("PDF document", _DOC, "pdf ai"),
    "ole": ("OLE2 compound file (legacy Office, MSI, MSG)", _DOC,
            "doc dot xls xlt xla ppt pps pot msi msp msg"),
    "word": ("Word document (OOXML)", _DOC, "docx docm dotx dotm"),
    "excel": ("Excel workbook (OOXML)", _DOC, "xlsx xlsm xltx xltm xlsb xlam"),
    "powerpoint": ("PowerPoint presentation (OOXML)", _DOC,
                   "pptx pptm potx potm ppsx ppsm ppam"),
    "rtf": ("Rich Text Format document", _DOC, "rtf"),
    "onenote": ("OneNote section", _DOC, "one"),
    "jar": ("Java archive", _ARC, "jar war ear"),
    "apk": ("Android package", _ARC, "apk"),
    "zip": ("ZIP archive", _ARC, "zip odt ods odp epub xpi whl nupkg appx msix vsix"),
    "7z": ("7-Zip archive", _ARC, "7z"),
    "rar": ("RAR archive", _ARC, "rar"),
    "gzip": ("gzip data", _ARC, "gz tgz svgz"),
    "bzip2": ("bzip2 data", _ARC, "bz2 tbz2"),
    "xz": ("XZ data", _ARC, "xz txz"),
    "cab": ("Microsoft cabinet", _ARC, "cab msu"),
    "tar": ("tar archive", _ARC, "tar"),
    "iso": ("ISO 9660 disk image", _ARC, "iso img"),
    "png": ("PNG image", _IMG, "png"),
    "jpeg": ("JPEG image", _IMG, "jpg jpeg jpe jfif"),
    "gif": ("GIF image", _IMG, "gif"),
    "html": ("HTML document", _TXT, _TEXT_EXTENSIONS),
    "script": ("Script with interpreter line", _TXT, _TEXT_EXTENSIONS),
    "text": ("Text", _TXT, _TEXT_EXTENSIONS),
    "empty": ("No data", FileCategory.UNKNOWN, ""),
    "unknown": ("Unrecognised data", FileCategory.UNKNOWN, ""),
}  # fmt: skip
_KNOWN_EXTENSIONS = {ext for _, _, exts in _TYPES.values() for ext in exts.split()}

_MAGIC = [
    (b"\x7fELF", "elf"),
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"\xfe\xed\xfa\xcf", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"{\\rt", "rtf"),
    (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3", "onenote"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"MSCF\x00\x00\x00\x00", "cab"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
]
_MAX_LISTED = 200


def has_pe_header(data: bytes) -> bool:
    if len(data) < 64 or data[:2] != b"MZ":
        return False
    offset = struct.unpack_from("<I", data, 60)[0]
    return data[offset : offset + 4] == b"PE\x00\x00"


def _is_text(data: bytes) -> bool:
    sample = data[:65536]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if any(b < 32 and b not in (9, 10, 12, 13) for b in sample):
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        # A character may be cut at the end of the sample; legacy 8-bit text is
        # accepted when it is mostly ASCII.
        if exc.start < len(sample) - 3:
            return sum(b > 127 for b in sample) / len(sample) < 0.3
    return True


def _identify(data: bytes, archive: ArchiveInfo | None) -> str:
    if data[:2] == b"MZ":
        return "pe" if has_pe_header(data) else "dos"
    if data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 8:
        # Shared magic: a small number here is a Mach-O architecture count,
        # a Java class version is 45 or more.
        return "macho" if struct.unpack_from(">I", data, 4)[0] < 45 else "javaclass"
    for magic, name in _MAGIC:
        if data.startswith(magic):
            return name
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        names = set(archive.entries) if archive else set()
        if "[Content_Types].xml" in names:
            for folder, name in (("word/", "word"), ("xl/", "excel"), ("ppt/", "powerpoint")):
                if any(n.startswith(folder) for n in names):
                    return name
        if "AndroidManifest.xml" in names:
            return "apk"
        return "jar" if "META-INF/MANIFEST.MF" in names else "zip"
    if data[257:262] == b"ustar":
        return "tar"
    if data[0x8001:0x8006] == b"CD001":
        return "iso"
    if b"%PDF-" in data[:1024]:  # readers tolerate leading bytes
        return "pdf"
    if _is_text(data):
        head = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
        if head.startswith((b"<!doctype html", b"<html")) or b"<script" in head:
            return "html"
        return "script" if head.startswith(b"#!") else "text"
    return "unknown"


def identify(data: bytes, archive: ArchiveInfo | None) -> FileType:
    name = _identify(data, archive) if data else "empty"
    description, category, _ = _TYPES[name]
    return FileType(id=name, description=description, category=category)


def extension_conflicts(file_type: FileType, extension: str) -> bool:
    """True when a well-known extension belongs to some other type."""
    usual = _TYPES[file_type.id][2].split()
    return extension in _KNOWN_EXTENSIONS and extension not in usual


def list_archive(data: bytes) -> ArchiveInfo | None:
    """Read the ZIP central directory. Returns None when it is unreadable."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
    except Exception:  # zipfile raises many types on corrupt input
        return None
    names = [clean_unicode(i.filename)[:300] for i in infos]
    # Names that decide the file type go first so that the cap cannot hide them.
    names.sort(key=lambda n: not n.startswith(("[Content_Types]", "AndroidM", "META-INF/MANIF")))
    runnable = [n for n in names if (e := extensions(n)) and e[-1] in EXECUTABLE_EXTENSIONS]
    return ArchiveInfo(
        entry_count=len(names),
        encrypted=any(i.flag_bits & 0x1 for i in infos),
        macro_project=any(n.lower().endswith("vbaproject.bin") for n in names),
        entries=names[:_MAX_LISTED],
        executable_entries=runnable[:_MAX_LISTED],
    )
