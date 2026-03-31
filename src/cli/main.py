"""0xrev CLI entry point."""

import typer

from .commands import analyze, config, knowledge, report, serve, triage

app = typer.Typer(
    name="0xrev",
    help="AI-powered malware reverse engineering for everyone.",
    no_args_is_help=True,
)

app.command()(triage.triage)
app.command()(analyze.analyze)
app.command()(report.report)
app.command(name="config")(config.config_cmd)
app.command()(serve.serve)
app.command()(knowledge.knowledge)


def main() -> None:
    """Main entry point."""
    app()


if __name__ == "__main__":
    main()
