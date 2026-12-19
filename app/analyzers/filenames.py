"""File name knowledge shared by the email and file analyzers."""

from app.core.text import BIDI_CONTROLS

EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "com", "pif", "cpl", "msi", "msp", "dll", "bat", "cmd", "ps1", "psm1", "vbs",
    "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "lnk", "reg", "chm", "url", "scf", "iqy",
    "app", "pkg", "command", "sh", "apk", "appx", "msix", "xll",
}  # fmt: skip
DECOY_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png",
    "gif", "csv", "htm", "html", "zip", "mp3", "mp4",
}  # fmt: skip


def has_bidi_controls(name: str) -> bool:
    return any(c in BIDI_CONTROLS for c in name)


def extensions(name: str) -> list[str]:
    """Lower-case extensions in order: ``a.PDF.exe`` -> ``["pdf", "exe"]``.

    Windows ignores trailing dots and spaces; bidi marks only affect display.
    """
    visible = "".join(c for c in name if c not in BIDI_CONTROLS).rstrip(". ")
    return [p.strip().lower() for p in visible.split(".")[1:]]


def hidden_executable(parts: list[str]) -> bool:
    """True for a decoy extension followed by an executable one."""
    return len(parts) > 1 and parts[-1] in EXECUTABLE_EXTENSIONS and parts[-2] in DECOY_EXTENSIONS
