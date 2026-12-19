"""Synthetic inputs built in memory. No real program or sample is stored in the repository."""

import io
import struct
import zipfile


def build_pe(
    *,
    code: bytes = b"\xc3",
    code_flags: int = 0x60000020,
    entry: int = 0x1000,
    functions: tuple[str, ...] = ("ExitProcess",),
    timestamp: int = 1_600_000_000,
    overlay: bytes = b"",
) -> bytes:
    """Minimal PE32 whose only code is a return instruction."""

    def pad(data: bytes) -> bytes:
        return data.ljust(-(-max(len(data), 1) // 0x200) * 0x200, b"\0")

    text = pad(code)
    idata_rva = 0x1000 + -(-len(text) // 0x1000) * 0x1000
    # descriptor + terminator, lookup table, address table, names
    tables = 4 * (len(functions) + 1)
    lookup, address = 40, 40 + tables
    cursor = address + tables
    names, pointers = b"", []
    for name in functions:
        pointers.append(idata_rva + cursor + len(names))
        names += struct.pack("<H", 0) + name.encode() + b"\0"
    library = idata_rva + cursor + len(names)
    names += b"KERNEL32.dll\0"
    thunks = struct.pack(f"<{len(functions) + 1}I", *pointers, 0)
    idata = pad(
        struct.pack("<5I", idata_rva + lookup, 0, 0, library, idata_rva + address)
        + b"\0" * 20
        + thunks
        + thunks
        + names
    )
    dos = b"MZ".ljust(60, b"\0") + struct.pack("<I", 64)
    coff = struct.pack("<HHIIIHH", 0x14C, 2, timestamp, 0, 0, 0xE0, 0x102)
    optional = struct.pack(
        "<HBBIIIIII", 0x10B, 14, 0, len(text), len(idata), 0, entry, 0x1000, idata_rva
    ) + struct.pack(
        "<IIIHHHHHHIIIIHHIIIIII",
        0x400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, idata_rva + 0x1000, 0x200, 0, 3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )  # fmt: skip
    directories = [(0, 0)] * 16
    directories[1] = (idata_rva, 40)
    optional += b"".join(struct.pack("<II", *d) for d in directories)

    def section(name: bytes, rva: int, data: bytes, offset: int, flags: int) -> bytes:
        return name.ljust(8, b"\0") + struct.pack(
            "<IIIIIIHHI", len(data), rva, len(data), offset, 0, 0, 0, 0, flags
        )

    head = dos + b"PE\0\0" + coff + optional
    head += section(b".text", 0x1000, text, 0x200, code_flags)
    head += section(b".idata", idata_rva, idata, 0x200 + len(text), 0xC0000040)
    return pad(head) + text + idata + overlay


def build_zip(*names: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, "x")
    return buffer.getvalue()
