import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from app import __version__
from app.cli.main import app
from app.models.analysis import AnalysisRecord
from tests.builders import build_pe

runner = CliRunner()


def test_version() -> None:
    assert __version__ in runner.invoke(app, ["--version"]).output


def test_json_round_trips_through_the_common_model(suspicious: Path) -> None:
    result = runner.invoke(app, ["email", "analyze", str(suspicious), "-f", "json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["email"]["from"][0]["domain"] == "bank.example"
    AnalysisRecord.model_validate_json(result.stdout)
    assert str(suspicious.parent) not in result.stdout  # full path is not disclosed


def test_trusted_server_option(suspicious: Path) -> None:
    args = ["email", "analyze", str(suspicious), "-f", "json", "--trusted-authserv-id"]
    trusted = json.loads(runner.invoke(app, [*args, "mx.corp.example"]).stdout)
    assert trusted["email"]["authentication"]["trust"] == "analyst_trusted"
    other = json.loads(runner.invoke(app, [*args, "mx.other.example"]).stdout)
    assert "EML-AUT-002" in {f["rule_id"] for f in other["findings"]}


def test_text_output_neutralises_hostile_content(tmp_path: Path) -> None:
    sample = tmp_path / "x.eml"
    sample.write_bytes(
        b"From: a@a.test\r\nSubject: \x1b]0;owned\x07[red]markup[/red] =?utf-8?q?=1b[2J?=\r\n\r\n"
        b"http://evil.test/a"
    )
    out = runner.invoke(app, ["email", "analyze", str(sample)], env={"COLUMNS": "200"}).stdout
    assert "\x1b]" not in out and "\x07" not in out and "\x1b[2J" not in out
    assert "[red]markup[/red]" in out
    assert "http://evil" not in out and "hxxp://evil[.]test/a" in out


def test_output_file(suspicious: Path, tmp_path: Path) -> None:
    target = tmp_path / "r.txt"
    args = ["email", "analyze", str(suspicious), "-o", str(target)]
    assert runner.invoke(app, args).exit_code == 0
    assert "Observed Indicators" in target.read_text()
    assert runner.invoke(app, args).exit_code == 3
    assert runner.invoke(app, [*args, "--force"]).exit_code == 0


@pytest.mark.parametrize(
    ("env", "code"),
    [({"TTW_MAX_EMAIL_BYTES": "10"}, 4), ({"TTW_TIMEOUT_SECONDS": "0.001"}, 4),
     ({"TTW_TIMEOUT_SECONDS": "abc"}, 3)],
)  # fmt: skip
def test_limits_and_exit_codes(suspicious: Path, env: dict[str, str], code: int) -> None:
    result = runner.invoke(app, ["email", "analyze", str(suspicious)], env=env)
    assert result.exit_code == code
    assert "Traceback" not in result.output


def test_missing_file() -> None:
    assert runner.invoke(app, ["email", "analyze", "/nonexistent.eml"]).exit_code == 3


def test_as_real_process(ordinary: Path) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "app.cli.main", "email", "analyze", str(ordinary), "-f", "json"],
        capture_output=True, text=True, timeout=60, env={**os.environ}, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["findings"] == []


FILES = Path(__file__).parents[2] / "examples" / "files"
RULES = Path(__file__).parents[2] / "rules" / "examples"


def test_file_analysis_with_example_rule() -> None:
    args = ["file", "analyze", str(FILES / "report.pdf"), "--yara", str(RULES), "-f", "json"]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    record = AnalysisRecord.model_validate_json(result.stdout)
    assert {f.rule_id for f in record.findings} == {"FIL-TYP-001", "FIL-YAR-001"}
    assert record.file and record.file.modified_at


def test_file_text_output_for_pe(tmp_path: Path) -> None:
    sample = tmp_path / "a.exe"
    sample.write_bytes(build_pe())
    result = runner.invoke(app, ["file", "analyze", str(sample)], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "KERNEL32.dll" in result.stdout and "Not scanned" in result.stdout


def test_html_output_for_both_analyzers(suspicious: Path, tmp_path: Path) -> None:
    for kind, sample in (("email", suspicious), ("file", FILES / "report.pdf")):
        target = tmp_path / f"{kind}.html"
        args = [kind, "analyze", str(sample), "-f", "html", "-o", str(target)]
        assert runner.invoke(app, args).exit_code == 0
        assert target.read_text().startswith("<!DOCTYPE html>")


def test_bad_rule_exit_code(tmp_path: Path) -> None:
    rule = tmp_path / "bad.yar"
    rule.write_text("rule {")
    result = runner.invoke(app, ["file", "analyze", str(FILES / "report.pdf"), "--yara", str(rule)])
    assert result.exit_code == 3 and "bad.yar" in result.output


def test_slow_yara_rule_is_stopped(tmp_path: Path) -> None:
    rule, sample = tmp_path / "slow.yar", tmp_path / "s.bin"
    rule.write_text(
        "rule s { condition: for all i in (1..100000000) : (uint8(i % filesize) != 1) }"
    )
    sample.write_bytes(b"x" * 1000)
    result = runner.invoke(
        app,
        ["file", "analyze", str(sample), "--yara", str(rule)],
        env={"TTW_TIMEOUT_SECONDS": "2"},
    )
    assert result.exit_code == 4


NO_KEYS = {f"TTW_{n}_API_KEY": "" for n in ("VIRUSTOTAL", "OTX", "ABUSEIPDB")}


@pytest.fixture
def ioc_env(tmp_path: Path) -> dict[str, str]:
    return {**NO_KEYS, "TTW_CACHE_DIR": str(tmp_path / "cache"), "COLUMNS": "200"}


@pytest.mark.parametrize("output_format", ["text", "json", "html"])
def test_ioc_sample_lookup(ioc_env: dict[str, str], output_format: str) -> None:
    args = ["ioc", "lookup", "198.51.100.23", "collector[.]test", "--sample-data", "-f"]
    result = runner.invoke(app, [*args, output_format], env=ioc_env)
    assert result.exit_code == 0, result.output
    assert "6 of 87 engines" in result.stdout
    assert "sample" in result.stdout.lower()


def test_ioc_refusals(ioc_env: dict[str, str]) -> None:
    for args, text in (
        (["10.0.0.1"], "internal"),
        (["198.51.100.23"], "no API key"),
        (["http://a.test/?x=1"], "--allow-url-query"),
    ):
        result = runner.invoke(app, ["ioc", "lookup", *args], env=ioc_env)
        assert result.exit_code == 3 and text in result.output
    both = ["ioc", "lookup", "a.test", "--offline", "--refresh"]
    assert runner.invoke(app, both, env=ioc_env).exit_code == 2


def test_ioc_offline_and_clear_cache(ioc_env: dict[str, str]) -> None:
    assert "Deleted 0" in runner.invoke(app, ["ioc", "clear-cache"], env=ioc_env).output
    offline = runner.invoke(app, ["ioc", "lookup", "a.test", "--offline"], env=ioc_env)
    assert offline.exit_code == 0 and "not_cached" in offline.stdout
    assert runner.invoke(app, ["ioc", "clear-cache"], env=ioc_env).exit_code == 0


def test_case_workflow(suspicious: Path, tmp_path: Path) -> None:
    mail, file, case = (str(tmp_path / n) for n in ("m.json", "f.json", "case.json"))
    env = {"TTW_ANALYST": "A. Analyst", "COLUMNS": "200"}

    def run(*args: str, code: int = 0) -> str:
        result = runner.invoke(app, list(args), env=env)
        assert result.exit_code == code, result.output
        return result.output

    run("email", "analyze", str(suspicious), "-f", "json", "-o", mail)
    run("file", "analyze", str(FILES / "report.pdf"), "-f", "json", "-o", file)
    run("case", "create", case, mail, "--title", "T")
    assert Path(case).stat().st_mode & 0o777 == 0o600
    assert "already exists" in run("case", "create", case, mail, "--title", "T", code=3)
    run("case", "add", case, file)
    run("case", "review", case, "M1", "--status", "confirmed", "--note", "ok")
    run("case", "map", case, "T1598.003", "--observation", "o", "--rationale", "r")
    run("case", "note", case, "a note")
    run("case", "recommend", case, "do this")
    run("case", "risk", case, "moderate", "--reason", "because")
    text = run("case", "report", case)
    for expected in ("CONFIRMED", "PREDICTED", "a note", "do this", "A. Analyst"):
        assert expected in text
    for output_format in ("json", "html", "markdown"):
        assert "a note" in run("case", "report", case, "-f", output_format)
    assert "analysed file" in run("case", "report", case, "-o", case, "--force", code=3)


def test_case_needs_an_analyst_and_valid_files(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"secret": "SECRET"}')
    result = runner.invoke(app, ["case", "create", str(tmp_path / "c"), str(bad), "--title", "T"])
    assert result.exit_code == 3 and "SECRET" not in result.output
    result = runner.invoke(app, ["case", "note", str(bad), "x"], env={"TTW_ANALYST": ""})
    assert result.exit_code in (2, 3)


def test_attack_commands() -> None:
    assert "T1684.002" in runner.invoke(app, ["attack", "search", "email spoof"]).output
    assert "20.1" in runner.invoke(app, ["attack", "info"]).output


def test_markdown_for_single_analysis(suspicious: Path) -> None:
    result = runner.invoke(app, ["email", "analyze", str(suspicious), "-f", "markdown"])
    assert result.exit_code == 0 and result.stdout.startswith("# Triage report")
