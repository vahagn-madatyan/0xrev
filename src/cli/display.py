"""Rich console output formatters."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

if TYPE_CHECKING:
    from src.core.models import TriageResult

console = Console()


def display_triage(result: TriageResult) -> None:
    """Render a triage result as a Rich panel."""
    table = Table(title="Triage Result", show_header=True)
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="green")

    table.add_row("SHA256", result.sample.sha256)
    table.add_row("Format", result.sample.format.value)
    table.add_row("Architecture", result.sample.arch.value)
    table.add_row("Size", f"{result.sample.size_bytes:,} bytes")
    table.add_row("Risk Score", f"{result.risk_score:.1f} / 100")
    table.add_row("Risk Level", result.risk_level.value.upper())
    table.add_row("Route", result.route_decision)

    if result.family_hypothesis:
        conf = f" ({result.family_confidence:.0%})" if result.family_confidence else ""
        table.add_row("Family", f"{result.family_hypothesis}{conf}")

    if result.yara_matches:
        names = ", ".join(m.rule_name for m in result.yara_matches[:5])
        table.add_row("YARA", names)

    if result.capa_capabilities:
        caps = ", ".join(c.name for c in result.capa_capabilities[:5])
        table.add_row("Capabilities", caps)

    console.print(Panel(table))
