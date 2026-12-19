"""``ttw`` command line."""

from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from app import __version__
from app.analyzers.email.analyzer import analyze_email_file
from app.analyzers.file.analyzer import analyze_file
from app.analyzers.ioc.analyzer import Environment, lookup_indicators
from app.analyzers.ioc.indicators import parse_indicator
from app.cli.case import attack_app, case_app
from app.cli.common import (
    ForceOption,
    FormatOption,
    OutputFormat,
    OutputOption,
    emit,
    errors_to_exit_codes,
)
from app.core.config import IntelSettings, Limits
from app.core.errors import InputError
from app.models.analysis import AnalysisRecord
from app.models.intel import LookupMode
from app.reporting.html_report import render_html
from app.reporting.json_report import render_json
from app.reporting.markdown_report import render_markdown
from app.reporting.text_report import render_text
from app.storage.database import Database, default_path

app = typer.Typer(
    name="ttw",
    help="Threat Triage Workbench: pre-triage of suspicious content, offline by default.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,  # tracebacks with locals could expose sample content
)
email_app = typer.Typer(help="Analyse local EML files.", no_args_is_help=True)
app.add_typer(email_app, name="email")
file_app = typer.Typer(help="Analyse local files statically.", no_args_is_help=True)
app.add_typer(file_app, name="file")
ioc_app = typer.Typer(
    help="Look up indicators at threat intelligence services.", no_args_is_help=True
)
app.add_typer(ioc_app, name="ioc")
app.add_typer(case_app, name="case")
app.add_typer(attack_app, name="attack")


class Source(StrEnum):
    VIRUSTOTAL = "virustotal"
    OTX = "otx"
    ABUSEIPDB = "abuseipdb"


def _version(value: bool) -> None:
    if value:
        typer.echo(f"ttw {__version__}")
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    """Threat Triage Workbench: pre-triage of suspicious content, offline by default."""


def _run(
    analyze: Callable[[], AnalysisRecord],
    source: Path | None,
    output_format: OutputFormat,
    output: Path | None,
    force: bool,
) -> None:
    with errors_to_exit_codes():
        record = analyze()
        emit(
            output_format,
            {
                OutputFormat.JSON: lambda: render_json(record),
                OutputFormat.HTML: lambda: render_html(record),
                OutputFormat.MARKDOWN: lambda: render_markdown(record),
            },
            lambda console: render_text(record, console),
            output,
            force,
            source,
        )


@email_app.command("analyze")
def analyze_email_command(
    file: Annotated[Path, typer.Argument(help="Local .eml file.", show_default=False)],
    output_format: FormatOption = OutputFormat.TEXT,
    output: OutputOption = None,
    force: ForceOption = False,
    trusted_authserv_id: Annotated[
        list[str] | None,
        typer.Option(
            help="Server name your own mail gateway writes in Authentication-Results. "
            "Repeatable. Without it, results are reported as unverified."
        ),
    ] = None,
) -> None:
    """Analyse an EML file offline. Links are not opened; attachments are not run or saved.

    Exit codes: 0 analysis finished (whatever it found), 2 usage error,
    3 input or output problem, 4 limit exceeded or analysis failed.
    """
    _run(
        lambda: analyze_email_file(file, Limits.from_env(), trusted_authserv_id or []),
        file,
        output_format,
        output,
        force,
    )


@file_app.command("analyze")
def analyze_file_command(
    file: Annotated[Path, typer.Argument(help="Local file.", show_default=False)],
    yara: Annotated[
        list[Path] | None,
        typer.Option(help="YARA rule file, or directory of .yar/.yara files. Repeatable."),
    ] = None,
    output_format: FormatOption = OutputFormat.TEXT,
    output: OutputOption = None,
    force: ForceOption = False,
) -> None:
    """Analyse a file statically and offline. It is never executed or unpacked.

    Exit codes: 0 analysis finished (whatever it found), 2 usage error,
    3 input, rule or output problem, 4 limit exceeded or analysis failed.
    """
    _run(
        lambda: analyze_file(file, Limits.from_env(), yara or []),
        file,
        output_format,
        output,
        force,
    )


@ioc_app.command("lookup")
def lookup_command(
    indicators: Annotated[
        list[str],
        typer.Argument(
            help="IP addresses, domains, URLs or file hashes. Defanged input is accepted.",
            show_default=False,
        ),
    ],
    source: Annotated[
        list[Source] | None,
        typer.Option(help="Only ask this service. Repeatable. Default: all with a key."),
    ] = None,
    offline: Annotated[
        bool, typer.Option("--offline", help="Use the local cache only; send nothing.")
    ] = False,
    sample_data: Annotated[
        bool,
        typer.Option("--sample-data", help="Answer from built-in synthetic data; send nothing."),
    ] = False,
    refresh: Annotated[
        bool, typer.Option("--refresh", help="Ask again even if a cached answer is recent.")
    ] = False,
    allow_url_query: Annotated[
        bool,
        typer.Option("--allow-url-query", help="Permit sending URLs with a query or fragment."),
    ] = False,
    output_format: FormatOption = OutputFormat.TEXT,
    output: OutputOption = None,
    force: ForceOption = False,
) -> None:
    """Send the given indicators to VirusTotal, OTX and AbuseIPDB and show their answers.

    Only what you type here is sent. The indicators themselves are never
    contacted and nothing is submitted for scanning. API keys come from
    TTW_VIRUSTOTAL_API_KEY, TTW_OTX_API_KEY and TTW_ABUSEIPDB_API_KEY.

    Exit codes: 0 lookup finished (single sources may have failed, see the
    warnings), 2 usage error, 3 input or configuration problem.
    """
    if sum((offline, sample_data, refresh)) > 1:
        raise typer.BadParameter("--offline, --sample-data and --refresh exclude each other")

    def run() -> AnalysisRecord:
        settings = IntelSettings.from_env()
        # Validate everything before the first request leaves the machine.
        queries = []
        for number, text in enumerate(indicators, start=1):
            try:
                queries.append(
                    parse_indicator(
                        text,
                        private_domains=settings.private_domains,
                        allow_url_query=allow_url_query or offline or sample_data,
                    )
                )
            except InputError as exc:
                raise InputError(f"indicator {number}: {exc}") from None
        mode = (
            LookupMode.OFFLINE if offline else LookupMode.SAMPLE if sample_data else LookupMode.LIVE
        )
        return lookup_indicators(
            queries,
            settings,
            mode=mode,
            sources=[s.value for s in source or []],
            refresh=refresh,
            environment=Environment(notify=lambda message: typer.echo(message, err=True)),
        )

    _run(run, None, output_format, output, force)


@ioc_app.command("clear-cache")
def clear_cache_command() -> None:
    """Delete all cached answers, and with them the record of what was looked up."""
    with errors_to_exit_codes():
        path = default_path()
        count = 0
        if path.exists():
            database = Database(path)
            try:
                count = database.clear_results()
            finally:
                database.close()
        typer.echo(f"Deleted {count} cached answer(s).")


if __name__ == "__main__":
    app()
