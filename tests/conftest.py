"""Shared test fixtures."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.core.models import (
    AnalysisMetadata,
    Architecture,
    BinaryFormat,
    CapaCapability,
    FunctionAnalysis,
    FunctionInfo,
    RiskLevel,
    SampleMetadata,
    SynthesisResult,
    TriageResult,
    YaraMatch,
)


@pytest.fixture
def sample_metadata() -> SampleMetadata:
    return SampleMetadata(
        sha256="a" * 64,
        md5="b" * 32,
        sha1="c" * 40,
        format=BinaryFormat.PE,
        arch=Architecture.X86_64,
        size_bytes=245760,
        first_seen=datetime(2026, 3, 20, tzinfo=timezone.utc),
        file_name="test_sample.exe",
    )


@pytest.fixture
def yara_match() -> YaraMatch:
    return YaraMatch(
        rule_name="win.emotet",
        rule_source="community",
        tags=["malware", "trojan"],
        meta={"author": "test"},
        strings_matched=["$s1", "$s2"],
    )


@pytest.fixture
def capa_capability() -> CapaCapability:
    return CapaCapability(
        name="persist via Run registry key",
        namespace="persistence/registry",
        attack_techniques=["T1547.001"],
        mbc_behaviors=["B0033"],
    )


@pytest.fixture
def triage_result(
    sample_metadata: SampleMetadata,
    yara_match: YaraMatch,
    capa_capability: CapaCapability,
) -> TriageResult:
    return TriageResult(
        sample=sample_metadata,
        risk_score=87.5,
        risk_level=RiskLevel.HIGH,
        yara_matches=[yara_match],
        capa_capabilities=[capa_capability],
        extracted_strings=["http://evil.com", "cmd.exe"],
        family_hypothesis="Emotet",
        family_confidence=0.82,
        route_decision="full_analysis",
    )


@pytest.fixture
def function_info() -> FunctionInfo:
    return FunctionInfo(
        address="0x00401230",
        original_name="sub_401230",
        size_bytes=256,
        callers=["0x00401000"],
        callees=["0x00401500", "0x00401600"],
        decompiled_code="void sub_401230(void) { ... }",
    )


@pytest.fixture
def function_analysis() -> FunctionAnalysis:
    return FunctionAnalysis(
        address="0x00401230",
        original_name="sub_401230",
        ai_name="decrypt_c2_config",
        ai_summary="Decrypts embedded C2 configuration using RC4.",
        confidence=0.91,
        mitre_techniques=["T1140"],
        variables_renamed=7,
        model_used="claude-sonnet-4-20250514",
        tokens_consumed=1200,
        analysis_time_ms=3500,
    )


@pytest.fixture
def synthesis_result() -> SynthesisResult:
    return SynthesisResult(
        narrative="The malware establishes persistence and communicates with C2.",
        family_classification="Emotet",
        family_confidence=0.94,
        mitre_attack_layer={},
        generated_yara_rule="rule test { condition: true }",
    )


@pytest.fixture
def analysis_metadata() -> AnalysisMetadata:
    return AnalysisMetadata(
        analysis_duration_seconds=127.3,
        llm_tokens_consumed=48230,
        llm_cost_usd=0.14,
        models_used=["claude-sonnet-4-20250514"],
        agent_version="0.1.0",
        timestamp=datetime(2026, 3, 20, tzinfo=timezone.utc),
    )
