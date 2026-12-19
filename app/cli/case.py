"""``ttw case`` and ``ttw attack`` commands."""

from pathlib import Path
from typing import Annotated

import typer

from app.analyzers.case import service
from app.analyzers.case.assessment import build_report
from app.cli.common import (
    ForceOption,
    FormatOption,
    OutputFormat,
    OutputOption,
    emit,
    errors_to_exit_codes,
)
from app.core.text import printable
from app.integrations.attack_data import load_index
from app.models.analysis import Confidence
from app.models.case import MappingStatus, RiskLevel
from app.reporting.common import ATTACK_NOTICE
from app.reporting.html_report import render_case_html
from app.reporting.json_report import render_json
from app.reporting.markdown_report import render_case_markdown
from app.reporting.text_report import render_case_text
from app.storage.case_file import load_case, load_record, save_case

case_app = typer.Typer(
    help="Combine analyses, review ATT&CK mappings and write case reports.", no_args_is_help=True
)
attack_app = typer.Typer(help="Look up MITRE ATT&CK techniques offline.", no_args_is_help=True)

CaseArgument = Annotated[Path, typer.Argument(help="Case file.", show_default=False)]
RecordsArgument = Annotated[
    list[Path],
    typer.Argument(help="Analyses saved with --format json.", show_default=False),
]
AnalystOption = Annotated[
    str,
    typer.Option(envvar="TTW_ANALYST", help="Your name, kept in the case.", show_default=False),
]


@case_app.command("create")
def create(
    case_file: CaseArgument,
    records: RecordsArgument,
    title: Annotated[str, typer.Option(help="Case title.", show_default=False)],
) -> None:
    """Start a case from saved analyses and suggest ATT&CK mappings."""
    with errors_to_exit_codes():
        case = service.create_case(title, [load_record(p) for p in records])
        save_case(case_file, case, create=True)
        typer.echo(f"Case created with {len(case.mappings)} predicted mapping(s).")


@case_app.command("add")
def add(case_file: CaseArgument, records: RecordsArgument) -> None:
    """Add more analyses. Reviewed mappings with new evidence return to predicted."""
    with errors_to_exit_codes():
        case = load_case(case_file)
        for path in records:
            service.add_analysis(case, load_record(path))
        save_case(case_file, case)
        typer.echo(f"Case now has {len(case.analyses)} analyses.")


@case_app.command("review")
def review(
    case_file: CaseArgument,
    mapping_id: Annotated[str, typer.Argument(help="Such as M1.", show_default=False)],
    status: Annotated[MappingStatus, typer.Option(show_default=False)],
    note: Annotated[str, typer.Option(help="Reason for the decision.", show_default=False)],
    analyst: AnalystOption,
    technique: Annotated[
        str | None, typer.Option(help="Correct the technique, such as T1566.002.")
    ] = None,
    confidence: Annotated[Confidence | None, typer.Option(help="Correct the confidence.")] = None,
) -> None:
    """Confirm, reject, reopen or correct a mapping."""
    with errors_to_exit_codes():
        case = load_case(case_file)
        item = service.review_mapping(
            case, analyst, mapping_id, status, note, technique, confidence
        )
        save_case(case_file, case)
        typer.echo(f"{item.id} {item.technique_id} is now {item.status.value}.")


@case_app.command("map")
def add_mapping(
    case_file: CaseArgument,
    technique: Annotated[str, typer.Argument(help="Such as T1566.002.", show_default=False)],
    observation: Annotated[str, typer.Option(help="What was observed.", show_default=False)],
    rationale: Annotated[str, typer.Option(help="Why it fits.", show_default=False)],
    analyst: AnalystOption,
    confidence: Annotated[Confidence, typer.Option()] = Confidence.LOW,
    analysis: Annotated[str | None, typer.Option(help="ID of the related analysis.")] = None,
) -> None:
    """Add your own mapping. It stays predicted until confirmed with 'review'."""
    with errors_to_exit_codes():
        case = load_case(case_file)
        item = service.add_mapping(
            case, analyst, technique, observation, rationale, confidence, analysis
        )
        save_case(case_file, case)
        typer.echo(f"Added {item.id} {item.technique_id} {item.technique_name} as predicted.")


@case_app.command("note")
def note(
    case_file: CaseArgument,
    text: Annotated[str, typer.Argument(show_default=False)],
    analyst: AnalystOption,
) -> None:
    """Add an analyst note."""
    with errors_to_exit_codes():
        case = load_case(case_file)
        service.add_note(case, analyst, text)
        save_case(case_file, case)
        typer.echo("Note added.")


@case_app.command("recommend")
def recommend(
    case_file: CaseArgument,
    text: Annotated[str, typer.Argument(show_default=False)],
    analyst: AnalystOption,
) -> None:
    """Add your own recommendation."""
    with errors_to_exit_codes():
        case = load_case(case_file)
        service.add_recommendation(case, analyst, text)
        save_case(case_file, case)
        typer.echo("Recommendation added.")


@case_app.command("risk")
def risk(
    case_file: CaseArgument,
    level: Annotated[RiskLevel, typer.Argument(show_default=False)],
    reason: Annotated[str, typer.Option(show_default=False)],
    analyst: AnalystOption,
) -> None:
    """Record your own risk level. The computed level stays visible."""
    with errors_to_exit_codes():
        case = load_case(case_file)
        service.set_risk(case, analyst, level, reason)
        save_case(case_file, case)
        typer.echo(f"Analyst level set to {level.value}.")


@case_app.command("report")
def report(
    case_file: CaseArgument,
    output_format: FormatOption = OutputFormat.TEXT,
    output: OutputOption = None,
    force: ForceOption = False,
) -> None:
    """Show a short overview, or write the full report as HTML, Markdown or JSON."""
    with errors_to_exit_codes():
        content = build_report(load_case(case_file))
        emit(
            output_format,
            {
                OutputFormat.JSON: lambda: render_json(content),
                OutputFormat.HTML: lambda: render_case_html(content),
                OutputFormat.MARKDOWN: lambda: render_case_markdown(content),
            },
            lambda console: render_case_text(content, console),
            output,
            force,
            case_file,
        )


@attack_app.command("search")
def search(
    text: Annotated[str, typer.Argument(help="Part of a name, or an ID.", show_default=False)],
) -> None:
    """Find current techniques by name or ID."""
    index = load_index()
    found = index.search(text)
    for item in found[:50]:
        typer.echo(f"{item.id:<11}{index.display_name(item)}  [{', '.join(item.tactics)}]")
    if not found:
        typer.echo(f"No current technique matches {printable(text)!r}.")
    elif len(found) > 50:
        typer.echo(f"... and {len(found) - 50} more")


@attack_app.command("info")
def info() -> None:
    """Show which ATT&CK data is in use."""
    index = load_index()
    typer.echo(f"ATT&CK Enterprise {index.version} ({index.modified})\n{index.source}")
    typer.echo(ATTACK_NOTICE)
