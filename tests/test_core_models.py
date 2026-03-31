"""Tests for core Pydantic model serialization round-trips."""

from __future__ import annotations

import json

import pytest

from src.core.models import (
    AnalysisMetadata,
    AnalysisReport,
    Architecture,
    BinaryFormat,
    DeobfuscationResult,
    FunctionAnalysis,
    FunctionInfo,
    NetworkIOC,
    RiskLevel,
    SampleMetadata,
    SandboxResult,
    SynthesisResult,
    TriageResult,
)


class TestSampleMetadata:
    def test_roundtrip(self, sample_metadata: SampleMetadata) -> None:
        data = sample_metadata.model_dump_json()
        restored = SampleMetadata.model_validate_json(data)
        assert restored == sample_metadata

    def test_fields(self, sample_metadata: SampleMetadata) -> None:
        assert sample_metadata.format == BinaryFormat.PE
        assert sample_metadata.arch == Architecture.X86_64
        assert sample_metadata.size_bytes == 245760


class TestTriageResult:
    def test_roundtrip(self, triage_result: TriageResult) -> None:
        data = triage_result.model_dump_json()
        restored = TriageResult.model_validate_json(data)
        assert restored == triage_result

    def test_risk_score_bounds(self, sample_metadata: SampleMetadata) -> None:
        with pytest.raises(Exception):  # noqa: B017
            TriageResult(
                sample=sample_metadata,
                risk_score=150,  # > 100
                risk_level=RiskLevel.HIGH,
                route_decision="full_analysis",
            )

    def test_route_decisions(self, triage_result: TriageResult) -> None:
        assert triage_result.route_decision in ("skip_known", "skip_benign", "full_analysis")


class TestFunctionInfo:
    def test_roundtrip(self, function_info: FunctionInfo) -> None:
        data = function_info.model_dump_json()
        restored = FunctionInfo.model_validate_json(data)
        assert restored == function_info

    def test_defaults(self) -> None:
        fi = FunctionInfo(address="0x0", original_name="sub_0", size_bytes=10)
        assert fi.is_stdlib is False
        assert fi.callers == []
        assert fi.decompiled_code == ""


class TestFunctionAnalysis:
    def test_roundtrip(self, function_analysis: FunctionAnalysis) -> None:
        data = function_analysis.model_dump_json()
        restored = FunctionAnalysis.model_validate_json(data)
        assert restored == function_analysis

    def test_confidence_bounds(self) -> None:
        with pytest.raises(Exception):  # noqa: B017
            FunctionAnalysis(
                address="0x0",
                original_name="sub_0",
                ai_name="bad",
                ai_summary="bad",
                confidence=1.5,  # > 1
            )


class TestDeobfuscationResult:
    def test_roundtrip(self) -> None:
        dr = DeobfuscationResult(
            address="0x00401230",
            obfuscation_type="string_encryption",
            strategy_applied="rc4_decrypt",
            iterations=2,
            success=True,
            original_code="encrypted",
            deobfuscated_code="decrypted",
            recovered_strings=["http://evil.com"],
        )
        data = dr.model_dump_json()
        restored = DeobfuscationResult.model_validate_json(data)
        assert restored == dr


class TestNetworkIOC:
    def test_roundtrip(self) -> None:
        ioc = NetworkIOC(type="domain", value="evil.com", port=443, context="c2_beacon")
        data = ioc.model_dump_json()
        restored = NetworkIOC.model_validate_json(data)
        assert restored == ioc


class TestSandboxResult:
    def test_roundtrip(self, sample_metadata: SampleMetadata) -> None:
        sr = SandboxResult(
            sandbox_name="cape",
            execution_duration_seconds=180,
            network_iocs=[NetworkIOC(type="ip", value="10.0.0.1")],
            behavioral_summary="Ransomware behavior detected",
        )
        data = sr.model_dump_json()
        restored = SandboxResult.model_validate_json(data)
        assert restored == sr


class TestAnalysisReport:
    def test_roundtrip(
        self,
        sample_metadata: SampleMetadata,
        triage_result: TriageResult,
        synthesis_result: SynthesisResult,
        analysis_metadata: AnalysisMetadata,
    ) -> None:
        report = AnalysisReport(
            sample=sample_metadata,
            triage=triage_result,
            static_analysis={"functions_total": 342},
            synthesis=synthesis_result,
            metadata=analysis_metadata,
        )
        data = report.model_dump_json()
        restored = AnalysisReport.model_validate_json(data)
        assert restored == report

    def test_json_serializable(
        self,
        sample_metadata: SampleMetadata,
        triage_result: TriageResult,
        synthesis_result: SynthesisResult,
        analysis_metadata: AnalysisMetadata,
    ) -> None:
        report = AnalysisReport(
            sample=sample_metadata,
            triage=triage_result,
            static_analysis={},
            synthesis=synthesis_result,
            metadata=analysis_metadata,
        )
        # Ensure full JSON round-trip works
        json_str = report.model_dump_json()
        parsed = json.loads(json_str)
        assert parsed["sample"]["sha256"] == "a" * 64
