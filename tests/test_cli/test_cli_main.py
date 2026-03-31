"""Tests for CLI commands."""

from typer.testing import CliRunner

from src.cli.main import app

runner = CliRunner()


class TestCLI:
    def test_help(self) -> None:
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "AI-powered malware reverse engineering" in result.stdout

    def test_triage_help(self) -> None:
        result = runner.invoke(app, ["triage", "--help"])
        assert result.exit_code == 0
        assert "Quick triage scan" in result.stdout

    def test_analyze_help(self) -> None:
        result = runner.invoke(app, ["analyze", "--help"])
        assert result.exit_code == 0
        assert "full analysis pipeline" in result.stdout.lower()

    def test_report_help(self) -> None:
        result = runner.invoke(app, ["report", "--help"])
        assert result.exit_code == 0

    def test_serve_help(self) -> None:
        result = runner.invoke(app, ["serve", "--help"])
        assert result.exit_code == 0

    def test_knowledge_help(self) -> None:
        result = runner.invoke(app, ["knowledge", "--help"])
        assert result.exit_code == 0
