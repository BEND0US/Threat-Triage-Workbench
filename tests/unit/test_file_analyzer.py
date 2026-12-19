import hashlib
import random
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.analyzers.file.analyzer import analyze_file_bytes
from app.analyzers.file.strings import entropy
from app.core.config import Limits
from app.core.errors import InputError, LimitExceededError
from app.models.analysis import AnalysisRecord
from app.models.base import IndicatorType
from app.models.file import FileAnalysis
from tests.builders import build_pe, build_zip

NOISE = random.Random(1).randbytes(8192)  # noqa: S311


def run(data: bytes, name: str = "sample", **limits: int) -> AnalysisRecord:
    return analyze_file_bytes(data, name, Limits.model_validate(limits))


def info(record: AnalysisRecord) -> FileAnalysis:
    assert record.file
    return record.file


def rules(record: AnalysisRecord) -> set[str]:
    return {f.rule_id for f in record.findings}


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (build_pe(), "pe"),
        (b"MZ" + b"\0" * 100, "dos"),
        (b"\x7fELF\x02", "elf"),
        (b"\xca\xfe\xba\xbe\0\0\0\x02", "macho"),
        (b"\xca\xfe\xba\xbe\0\0\0\x41", "javaclass"),
        (b"junk\n%PDF-1.7", "pdf"),
        (build_zip("[Content_Types].xml", "word/document.xml"), "word"),
        (build_zip("a.txt"), "zip"),
        (build_zip("META-INF/MANIFEST.MF"), "jar"),
        (b"PK\x03\x04broken", "zip"),
        (b" <!DOCTYPE html><p>", "html"),
        (b"#!/bin/sh\n", "script"),
        ("düz metin, ğüşıöç".encode(), "text"),
        ("düz metin, sekiz bitlik bir dosya".encode("latin-1"), "text"),
        (NOISE, "unknown"),
    ],
)
def test_type_is_taken_from_content(data: bytes, expected: str) -> None:
    assert info(run(data)).type.id == expected


def test_office_type_is_found_behind_many_entries() -> None:
    data = build_zip(*(f"word/{i}.xml" for i in range(300)), "[Content_Types].xml")
    assert info(run(data, "a.docx")).type.id == "word"


def test_hashes_and_entropy() -> None:
    record = run(b"abc")
    assert record.subject.hashes.sha256 == hashlib.sha256(b"abc").hexdigest()
    assert entropy(b"") == 0
    assert entropy(b"aaaa") == 0
    assert entropy(bytes(range(256))) == 8


def test_strings() -> None:
    data = b"\x00\x01hello world\x00\x00" + "İğne şifre".encode("utf-16-le") + b"\x00\x00ab\x00"
    strings = info(run(data)).strings
    assert [(s.offset, s.encoding, s.value) for s in strings.items] == [
        (2, "ascii", "hello world"),
        (15, "utf-16-le", "İğne şifre"),
    ]


def test_string_list_limit_does_not_hide_indicators() -> None:
    data = b"\x00".join([b"string%d" % i for i in range(9)] + [b"http://late.test/"])
    record = run(data, max_strings=4)
    assert len(info(record).strings.items) == 4
    assert info(record).strings.ascii_count == 10
    assert record.complete
    assert "http://late.test/" in {i.value for i in record.indicators}


def test_pe_metadata() -> None:
    record = run(build_pe(overlay=b"tail"), "a.exe")
    pe = info(record).pe
    assert pe and record.complete, record.warnings
    assert (pe.format, pe.machine, pe.is_dll) == ("PE32", "IMAGE_FILE_MACHINE_I386", False)
    assert pe.timestamp == datetime.fromtimestamp(1_600_000_000, UTC)
    assert [s.name for s in pe.sections] == [".text", ".idata"]
    assert pe.entry_section == ".text"
    assert pe.imports[0].library == "KERNEL32.dll"
    assert pe.imports[0].functions == ["ExitProcess"]
    assert pe.imphash == hashlib.md5(b"kernel32.exitprocess").hexdigest()  # noqa: S324
    assert pe.overlay_size == 4
    assert rules(record) == {"FIL-PE-005", "FIL-PE-007"}


@pytest.mark.parametrize(
    ("data", "rule"),
    [
        (build_pe(code=NOISE), "FIL-PE-001"),
        (build_pe(code_flags=0xE0000020), "FIL-PE-002"),
        (build_pe(entry=0x9000), "FIL-PE-003"),
        (build_pe(functions=("WriteProcessMemory", "CreateRemoteThread")), "FIL-PE-004"),
        (build_pe(timestamp=0xF0000000), "FIL-PE-006"),
    ],
)
def test_pe_rules(data: bytes, rule: str) -> None:
    assert rule in rules(run(data, "a.exe"))
    assert rule not in rules(run(build_pe(), "a.exe"))


def test_mutated_pe_never_crashes() -> None:
    rng = random.Random(7)  # noqa: S311
    original = build_pe()
    for _ in range(400):
        data = bytearray(original)
        for _ in range(rng.randint(1, 12)):
            data[rng.randrange(64, 1200)] = rng.randrange(256)
        record = run(bytes(data[: rng.randint(80, len(data))]))
        AnalysisRecord.model_validate_json(record.model_dump_json(by_alias=True))


@pytest.mark.parametrize(
    ("name", "data", "expected"),
    [
        ("holiday.jpg", build_pe(), {"FIL-TYP-001"}),
        ("report.pdf", b"plain text", {"FIL-TYP-001"}),
        ("report.pdf", b"%PDF-1.7", set()),
        ("notes.docx", build_zip("[Content_Types].xml", "word/a.xml"), set()),
        ("script.js", b"var a = 1", set()),
        ("a.pdf.js", b"var a = 1", {"FIL-NAM-002"}),
        ("gpj.\u202ejs", b"var a = 1", {"FIL-NAM-001"}),
        ("a.docm", build_zip("[Content_Types].xml", "word/vbaProject.bin"), {"FIL-DOC-001"}),
        ("a.zip", build_zip("invoice/open.vbs"), {"FIL-ARC-002"}),
        ("a.zip", build_zip("photo.jpg"), set()),
        ("a.bin", NOISE, {"FIL-ENT-001"}),
    ],
)
def test_name_and_content_rules(name: str, data: bytes, expected: set[str]) -> None:
    assert {r for r in rules(run(data, name)) if not r.startswith("FIL-PE")} == expected


def test_executable_mismatch_outranks_ordinary_mismatch() -> None:
    def severity(data: bytes) -> str:
        return next(f for f in run(data, "a.pdf").findings if f.rule_id == "FIL-TYP-001").severity

    assert (severity(build_pe()), severity(b"plain text")) == ("high", "low")


def test_indicators_from_strings() -> None:
    record = run(b"GET http://evil.test/a?b=1, 10.0.0.1 198.51.100.9 999.1.1.1 http://127.0.0.1/x")
    found = {(i.type, i.value) for i in record.indicators}
    assert found == {
        (IndicatorType.FILE_HASH, record.subject.hashes.sha256),
        (IndicatorType.URL, "http://evil.test/a?b=1"),
        (IndicatorType.DOMAIN, "evil.test"),
        (IndicatorType.IP, "198.51.100.9"),
        (IndicatorType.URL, "http://127.0.0.1/x"),
    }


# --- YARA ---

RULE = """
import "console"
rule Demo : one two {
    meta:
        description = "demo rule"
        score = 5
    strings:
        $a = "needle"
        $h = { 00 FF }
    condition:
        console.log("noise") and any of them and extension == ".bin"
}
"""


def yara_run(tmp_path: Path, source: str | bytes, data: bytes = b"x needle \x00\xff") -> (
    AnalysisRecord
):  # fmt: skip
    path = tmp_path / "r.yar"
    path.write_bytes(source if isinstance(source, bytes) else source.encode())
    return analyze_file_bytes(data, "a.bin", Limits(), [path])


def test_yara_match_is_explained(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    record = yara_run(tmp_path, RULE)
    scan = info(record).yara
    assert scan and scan.rule_files[0].name == "r.yar"
    (match,) = scan.matches
    assert (match.rule, match.tags, match.meta["score"]) == ("Demo", ["one", "two"], "5")
    assert [(s.identifier, s.offset, s.data_hex) for s in match.strings] == [
        ("$a", 2, b"needle".hex()),
        ("$h", 9, "00ff"),
    ]
    (finding,) = [f for f in record.findings if f.rule_id == "FIL-YAR-001"]
    assert "demo rule" in finding.rationale
    assert finding.severity == "medium"
    assert capfd.readouterr().out == ""  # console.log must not pollute JSON output


def test_yara_no_match_differs_from_not_scanned(tmp_path: Path) -> None:
    scan = info(yara_run(tmp_path, RULE, b"nothing")).yara
    assert scan and scan.matches == []
    assert info(run(b"nothing")).yara is None


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ('include "/etc/passwd"', "includes are disabled"),
        ("rule broken {", "syntax error"),
        ("rule x { condition: owner }", "undefined identifier"),
        (b"YARA\x00\x01", "compiled rules"),
        (b"\xff\xfe", "UTF-8"),
        (b"", "empty"),
    ],
)
def test_bad_yara_rules_stop_the_analysis(
    tmp_path: Path, source: str | bytes, message: str
) -> None:
    with pytest.raises(InputError, match=message) as caught:
        yara_run(tmp_path, source)
    assert "r.yar" in str(caught.value)


def test_yara_directories(tmp_path: Path) -> None:
    with pytest.raises(InputError, match=r"no \.yar"):
        analyze_file_bytes(b"x", "a", Limits(), [tmp_path])
    (tmp_path / "sub").mkdir()
    for name in ("a.yar", "sub/b.YARA"):
        (tmp_path / name).write_text("rule r { condition: true }")
    (tmp_path / "ignored.txt").write_text("not a rule")
    scan = info(analyze_file_bytes(b"x", "a", Limits(), [tmp_path])).yara
    assert scan and [m.rule_file for m in scan.matches] == ["a.yar", "sub/b.YARA"]
    with pytest.raises(LimitExceededError):
        analyze_file_bytes(b"x", "a", Limits(max_yara_files=1), [tmp_path])
