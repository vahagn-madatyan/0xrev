"""0xrev config command."""

from typing import Annotated

import typer
from rich.console import Console

console = Console()


def config_cmd(
    init: Annotated[bool, typer.Option(help="Create default .env file")] = False,
    check: Annotated[bool, typer.Option(help="Verify tool availability")] = False,
) -> None:
    """Show or edit configuration."""
    if init:
        console.print("[bold]Creating default .env file...[/bold]")
        console.print("[yellow]Config init not yet implemented.[/yellow]")
    elif check:
        console.print("[bold]Checking tool availability...[/bold]")
        console.print("[yellow]Config check not yet implemented.[/yellow]")
    else:
        from src.core.config import AgentConfig

        cfg = AgentConfig()
        console.print(cfg.model_dump_json(indent=2))
