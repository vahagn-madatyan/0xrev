"""Tests for src/ingest/triage orchestrator."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from src.core.exceptions import TriageError
from src.core.models import CapaCapability, RiskLevel, YaraMatch
from src.ingest.triage import (
    _score_capa,
    _score_entropy,
    _score_imports,
    _score_yara,
    compute_entropy,
    compute_risk_score,
    determine_risk_level,
    determine_route,
    triage_sync,
)

if TYPE_CHECKING:
    from pathlib import Path


class TestComputeEntropy:
    def test_uniform_bytes(self) -> None:
        data = bytes(range(256)) * 4
        entropy = compute_entropy(data)
        assert 7.9 < entropy <= 8.0

    def test_all_zeros(self) -> None:
        assert compute_entropy(b"\x00" * 1024) == 0.0

    def test_empty(self) -> None:
        assert compute_entropy(b"") == 0.0


class TestScoreYARA:
    def test_no_matches(self) -> None:
        assert _score_yara([]) == 0.0

    def test_single_generic_match(self) -> None:
        matches = [YaraMatch(rule_name="generic_rule", rule_source="community")]
        score = _score_yara(matches)
        assert 0 < score <= 100

    def test_family_match_bonus(self) -> None:
        generic = [YaraMatch(rule_name="generic_rule", rule_source="community")]
        family = [YaraMatch(rule_name="win.emotet", rule_source="community")]
        assert _score_yara(family) > _score_yara(generic)

    def test_multiple_matches(self) -> None:
        single = [YaraMatch(rule_name="rule1", rule_source="community")]
        multi = [
            YaraMatch(rule_name="rule1", rule_source="community"),
            YaraMatch(rule_name="rule2", rule_source="community"),
            YaraMatch(rule_name="rule3", rule_source="community"),
        ]
        assert _score_yara(multi) > _score_yara(single)


class TestScoreCapa:
    def test_no_capabilities(self) -> None:
        assert _score_capa([]) == 0.0

    def test_high_risk_techniques(self) -> None:
        caps = [
            CapaCapability(
                name="inject into process",
                namespace="host-interaction/process",
                attack_techniques=["T1055"],
            )
        ]
        score = _score_capa(caps)
        assert score > 20

    def test_more_caps_higher_score(self) -> None:
        one = [CapaCapability(name="cap1", namespace="test")]
        many = [CapaCapability(name=f"cap{i}", namespace="test") for i in range(5)]
        assert _score_capa(many) > _score_capa(one)


class TestScoreEntropy:
    def test_low_entropy(self) -> None:
        score = _score_entropy(3.0, [])
        assert score == 0.0

    def test_high_entropy(self) -> None:
        score = _score_entropy(7.6, [])
        assert score >= 60.0

    def test_high_entropy_section(self) -> None:
        sections = [{"name": ".text", "entropy": 7.8}]
        score = _score_entropy(4.0, sections)
        assert score >= 50.0


class TestScoreImports:
    def test_no_imports(self) -> None:
        assert _score_imports([]) == 0.0

    def test_suspicious_combo(self) -> None:
        imports = [
            "kernel32.dll:VirtualAlloc",
            "kernel32.dll:WriteProcessMemory",
            "kernel32.dll:CreateRemoteThread",
        ]
        score = _score_imports(imports)
        assert score >= 50.0

    def test_debug_detection(self) -> None:
        imports = ["kernel32.dll:IsDebuggerPresent"]
        score = _score_imports(imports)
        assert score >= 30.0

    def test_benign_imports(self) -> None:
        imports = ["kernel32.dll:GetModuleHandle", "user32.dll:MessageBox"]
        score = _score_imports(imports)
        assert score == 0.0


class TestComputeRiskScore:
    def test_all_zero(self) -> None:
        score = compute_risk_score([], [], 0.0, [], [])
        assert score == 0.0

    def test_max_capped_at_100(self) -> None:
        yara = [YaraMatch(rule_name=f"win.malware{i}", rule_source="community") for i in range(10)]
        capa = [
            CapaCapability(name=f"cap{i}", namespace="test", attack_techniques=["T1055"])
            for i in range(10)
        ]
        score = compute_risk_score(yara, capa, 7.9, [], [])
        assert score <= 100.0


class TestDetermineRiskLevel:
    def test_benign(self) -> None:
        assert determine_risk_level(5.0) == RiskLevel.BENIGN

    def test_low(self) -> None:
        assert determine_risk_level(25.0) == RiskLevel.LOW

    def test_medium(self) -> None:
        assert determine_risk_level(50.0) == RiskLevel.MEDIUM

    def test_high(self) -> None:
        assert determine_risk_level(65.0) == RiskLevel.HIGH

    def test_critical(self) -> None:
        assert determine_risk_level(90.0) == RiskLevel.CRITICAL


class TestDetermineRoute:
    def test_skip_known(self) -> None:
        matches = [YaraMatch(rule_name="win.emotet", rule_source="community")]
        route, family, conf = determine_route(85.0, matches)
        assert route == "skip_known"
        assert family == "Emotet"
        assert conf is not None
        assert conf > 0.0

    def test_skip_benign(self) -> None:
        route, family, conf = determine_route(10.0, [])
        assert route == "skip_benign"
        assert family is None
        assert conf is None

    def test_full_analysis(self) -> None:
        route, _family, _conf = determine_route(50.0, [])
        assert route == "full_analysis"

    def test_full_analysis_with_hint(self) -> None:
        matches = [YaraMatch(rule_name="win.emotet", rule_source="community")]
        route, family, conf = determine_route(50.0, matches)
        assert route == "full_analysis"
        assert family == "Emotet"
        assert conf is not None


class TestTriageSync:
    def test_triage_pe_file(self, tmp_path: Path) -> None:
        """End-to-end triage of a minimal PE file."""
        pe_offset = 0x80
        data = bytearray(b"MZ" + b"\x00" * 0x80 + b"PE\x00\x00")
        struct.pack_into("<I", data, 0x3C, pe_offset)
        struct.pack_into("<H", data, pe_offset + 4, 0x8664)
        data += b"\x00" * 256

        sample = tmp_path / "test.exe"
        sample.write_bytes(bytes(data))

        result = triage_sync(sample)

        assert result.sample.sha256
        assert result.risk_score >= 0.0
        assert result.risk_level in RiskLevel
        assert result.route_decision in ("skip_known", "skip_benign", "full_analysis")

    def test_triage_nonexistent(self) -> None:
        with pytest.raises(TriageError):
            triage_sync("/nonexistent/file.bin")
