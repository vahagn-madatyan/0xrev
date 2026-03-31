"""0xrev knowledge command."""

from typing import Annotated

import typer
from rich.console import Console

console = Console()


def knowledge(
    query: Annotated[str, typer.Argument(help="Search query")],
    type: Annotated[str, typer.Option(help="Search type: function|sample|ioc|ttp")] = "function",
    limit: Annotated[int, typer.Option(help="Maximum results")] = 10,
) -> None:
    """Search the knowledge base."""
    console.print(f"[bold]Searching knowledge base[/bold]: '{query}' (type={type}, limit={limit})")
    console.print("[yellow]Knowledge search not yet implemented.[/yellow]")
