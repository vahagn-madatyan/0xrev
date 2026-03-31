"""0xrev analyze command."""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

console = Console()


def analyze(
    file: Annotated[Path, typer.Argument(help="Binary file to analyze")],
    sandbox: Annotated[bool, typer.Option(help="Enable dynamic analysis")] = False,
    depth: Annotated[str, typer.Option(help="Analysis depth: quick|standard|deep")] = "standard",
    model: Annotated[str | None, typer.Option(help="Override LLM model")] = None,
    resume: Annotated[bool, typer.Option(help="Resume from last checkpoint")] = False,
    max_functions: Annotated[int, typer.Option(help="Max functions to analyze")] = 500,
    output: Annotated[Path | None, typer.Option(help="Output directory")] = None,
    format: Annotated[str, typer.Option(help="Report format: json|md|pdf|stix")] = "json",
) -> None:
    """Run the full analysis pipeline on a binary."""
    console.print(f"[bold]Analyzing[/bold] {file} (depth={depth}, sandbox={sandbox})")
    console.print("[yellow]Full pipeline not yet implemented. Use 'triage' for quick scan.[/yellow]")
