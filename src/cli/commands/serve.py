"""0xrev serve command."""

from typing import Annotated

import typer
from rich.console import Console

console = Console()


def serve(
    host: Annotated[str, typer.Option(help="Bind host")] = "0.0.0.0",
    port: Annotated[int, typer.Option(help="Bind port")] = 8080,
    workers: Annotated[int, typer.Option(help="Number of workers")] = 4,
    mcp: Annotated[bool, typer.Option(help="Enable MCP server")] = False,
) -> None:
    """Start the API and optional MCP server."""
    console.print(f"[bold]Starting server[/bold] on {host}:{port} (workers={workers}, mcp={mcp})")
    console.print("[yellow]Server not yet implemented.[/yellow]")
