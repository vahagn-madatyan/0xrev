"""0xrev report command."""

from typing import Annotated

import typer
from rich.console import Console

console = Console()


def report(
    sha256: Annotated[str, typer.Argument(help="SHA256 of the analyzed sample")],
    format: Annotated[str, typer.Option(help="Report format: json|md|pdf|stix|yara|attack")] = "json",
) -> None:
    """Re-generate a report for a previously analyzed sample."""
    console.print(f"[bold]Generating report[/bold] for {sha256[:16]}... (format={format})")
    console.print("[yellow]Report generation not yet implemented.[/yellow]")
