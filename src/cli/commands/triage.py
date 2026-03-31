"""0xrev triage command — quick triage scan (Layer 1 only)."""

from __future__ import annotations

import json
import sys
from pathlib import Path  # noqa: TC003 - Typer needs Path at runtime
from typing import Annotated

import typer
from rich.console import Console

console = Console()


def triage(
    file: Annotated[Path, typer.Argument(help="Binary file to triage")],
    format: Annotated[str, typer.Option("--format", "-f", help="Output format: json|rich")] = "rich",
    rules_dir: Annotated[
        Path | None, typer.Option("--rules", "-r", help="Base rules directory (contains yara/, capa/ subdirs)")
    ] = None,
) -> None:
    """Quick triage scan (Layer 1 only)."""
    if not file.is_file():
        console.print(f"[red]Error:[/red] File not found: {file}")
        raise typer.Exit(code=1)

    console.print(f"[bold]Triaging[/bold] {file.name} ({file.stat().st_size:,} bytes)")

    try:
        from src.ingest.triage import triage_sync

        result = triage_sync(file, rules_dir=rules_dir)
    except Exception as exc:
        console.print(f"[red]Triage failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    if format == "json":
        console.print(json.dumps(result.model_dump(mode="json"), indent=2, default=str))
    else:
        from src.cli.display import display_triage

        display_triage(result)

    # Exit with non-zero if critical
    if result.risk_level.value == "critical":
        sys.exit(0)  # Still success, but could be used for CI gating
