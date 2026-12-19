"""Regenerate examples/reports and docs/images/terminal.svg from synthetic samples.

Run from the repository root:  python -m scripts.make_examples
"""

import io
import random
import re
from pathlib import Path

from rich.console import Console

from app.analyzers.case import service
from app.analyzers.case.assessment import build_report
from app.analyzers.email.analyzer import analyze_email_bytes
from app.analyzers.file.analyzer import analyze_file_bytes
from app.analyzers.ioc.analyzer import lookup_indicators
from app.analyzers.ioc.indicators import parse_indicator
from app.core.config import IntelSettings, Limits
from app.models.case import MappingStatus
from app.models.intel import LookupMode
from app.reporting.html_report import render_case_html
from app.reporting.markdown_report import render_case_markdown
from app.reporting.text_report import render_case_text
from tests.builders import build_pe

ROOT = Path(__file__).parent.parent
ANALYST = "Example Analyst"


def main() -> None:
    mail = ROOT / "examples/emails/suspicious_invoice.eml"
    # Random bytes after a single return instruction: looks packed, does nothing.
    program = build_pe(
        code=b"\xc3" + random.Random(1).randbytes(8192) + b"TTW-SYNTHETIC-SAMPLE",  # noqa: S311
        code_flags=0xE0000020,
        functions=("CreateRemoteThread", "WriteProcessMemory"),
    )
    rules = [ROOT / "rules/examples"]
    lookups = [parse_indicator(v) for v in ("collector.test", "198.51.100.23")]
    case = service.create_case(
        "Synthetic invoice email",
        [
            analyze_email_bytes(mail.read_bytes(), mail.name, Limits()),
            analyze_file_bytes(program, "synthetic.exe", Limits(), rules),
            lookup_indicators(lookups, IntelSettings(), mode=LookupMode.SAMPLE),
        ],
    )
    service.review_mapping(
        case, ANALYST, "M1", MappingStatus.CONFIRMED, "Compared with the gateway log."
    )
    service.review_mapping(
        case, ANALYST, "M6", MappingStatus.REJECTED, "Imports only; no supporting evidence."
    )
    service.add_note(case, ANALYST, "All data in this case is synthetic.")
    service.add_recommendation(case, ANALYST, "Block the sender domain at the gateway.")
    report = build_report(case)
    folder = ROOT / "examples/reports"
    (folder / "case.html").write_text(render_case_html(report), encoding="utf-8")
    (folder / "case.md").write_text(render_case_markdown(report), encoding="utf-8")
    console = Console(record=True, width=130, file=io.StringIO(), force_terminal=True)
    render_case_text(report, console)
    svg = console.export_svg(title="ttw case report case.json")
    svg = re.sub(r"@font-face\s*\{.*?\}", "", svg, flags=re.DOTALL)  # would load remote fonts
    (ROOT / "docs/images/terminal.svg").write_text(svg, encoding="utf-8")


if __name__ == "__main__":
    main()
