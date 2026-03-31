"""Tests for src/ingest/yara_scanner."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from src.ingest.yara_scanner import compile_rules, scan_all_rule_dirs, scan_data

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def rules_dir(tmp_path: Path) -> Path:
    """Create a temp rules directory with a test YARA rule."""
    yara_dir = tmp_path / "yara" / "community"
    yara_dir.mkdir(parents=True)

    rule = yara_dir / "test_rule.yar"
    rule.write_text(
        'rule test_malware {\n'
        '    meta:\n'
        '        author = "test"\n'
        '        description = "Test rule"\n'
        '    strings:\n'
        '        $magic = "EVIL"\n'
        '    condition:\n'
        '        $magic\n'
        '}\n'
    )
    return tmp_path


@pytest.fixture
def rules_dir_with_custom(rules_dir: Path) -> Path:
    """Add a custom rule."""
    custom_dir = rules_dir / "yara" / "custom"
    custom_dir.mkdir(parents=True)

    rule = custom_dir / "custom_rule.yar"
    rule.write_text(
        'rule custom_detection {\n'
        '    strings:\n'
        '        $s1 = "CUSTOM"\n'
        '    condition:\n'
        '        $s1\n'
        '}\n'
    )
    return rules_dir


class TestCompileRules:
    def test_compiles_from_directory(self, rules_dir: Path) -> None:
        yara_dir = rules_dir / "yara" / "community"
        compiled = compile_rules(yara_dir)
        assert compiled is not None

    def test_caches_compilation(self, rules_dir: Path) -> None:
        yara_dir = rules_dir / "yara" / "community"
        r1 = compile_rules(yara_dir)
        r2 = compile_rules(yara_dir)
        # Same object due to caching
        assert r1 is r2

    def test_empty_directory(self, tmp_path: Path) -> None:
        empty_dir = tmp_path / "empty"
        empty_dir.mkdir()
        # Should return an empty rule set (no matches), not raise
        compiled = compile_rules(empty_dir)
        assert compiled is not None


class TestScanData:
    def test_matching_data(self, rules_dir: Path) -> None:
        yara_dir = rules_dir / "yara" / "community"
        data = b"\x00\x00EVIL\x00\x00"
        matches = scan_data(data, yara_dir)
        assert len(matches) == 1
        assert matches[0].rule_name == "test_malware"
        assert matches[0].meta.get("author") == "test"

    def test_no_match(self, rules_dir: Path) -> None:
        yara_dir = rules_dir / "yara" / "community"
        data = b"\x00" * 100
        matches = scan_data(data, yara_dir)
        assert len(matches) == 0

    def test_nonexistent_rules_dir(self) -> None:
        data = b"EVIL"
        matches = scan_data(data, "/nonexistent/rules")
        assert matches == []


class TestScanAllRuleDirs:
    def test_scans_community_and_custom(self, rules_dir_with_custom: Path) -> None:
        data = b"\x00EVIL\x00CUSTOM\x00"
        matches = scan_all_rule_dirs(data, rules_dir_with_custom)
        rule_names = {m.rule_name for m in matches}
        assert "test_malware" in rule_names
        assert "custom_detection" in rule_names

        # Check sources are correct
        sources = {m.rule_name: m.rule_source for m in matches}
        assert sources["test_malware"] == "community"
        assert sources["custom_detection"] == "custom"

    def test_only_community(self, rules_dir: Path) -> None:
        data = b"\x00EVIL\x00"
        matches = scan_all_rule_dirs(data, rules_dir)
        assert len(matches) == 1
        assert matches[0].rule_source == "community"
