"""Output options and error handling shared by all commands."""

import io
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from app.core.errors import InputError, TriageError
from app.core.safe_io import write_report
from app.core.text import printable

EXIT_INPUT_ERROR = 3
EXIT_ANALYSIS_ERROR = 4


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    HTML = "html"
    MARKDOWN = "markdown"


FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]
OutputOption = Annotated[
    Path | None, typer.Option("--output", "-o", help="Write to this file instead of stdout.")
]
ForceOption = Annotated[bool, typer.Option("--force", help="Replace an existing output file.")]


@contextmanager
def errors_to_exit_codes() -> Iterator[None]:
    try:
        yield
    except TriageError as exc:
        typer.echo(f"Error: {printable(str(exc))}", err=True)
        raise typer.Exit(
            EXIT_INPUT_ERROR if isinstance(exc, InputError) else EXIT_ANALYSIS_ERROR
        ) from None


def emit(
    output_format: OutputFormat,
    renderers: dict[OutputFormat, Callable[[], str]],
    render_text: Callable[[Console], None],
    output: Path | None,
    force: bool,
    source: Path | None,
) -> None:
    """Render a report and write it to stdout or a file."""
    if output_format is not OutputFormat.TEXT:
        content = renderers[output_format]().rstrip("\n") + "\n"
    elif output:
        buffer = io.StringIO()
        render_text(Console(file=buffer, width=120, color_system=None))
        content = buffer.getvalue()
    else:
        render_text(Console())
        return
    if output:
        write_report(output, content, overwrite=force, source=source)
        typer.echo(f"Report written to {printable(str(output))}", err=True)
    else:
        typer.echo(content, nl=False)
