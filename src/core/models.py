"""Canonical data structures shared across all layers."""

from __future__ import annotations

from datetime import datetime  # noqa: TC003
from enum import Enum

from pydantic import BaseModel, Field


class BinaryFormat(str, Enum):
    PE = "pe"
    ELF = "elf"
    MACHO = "macho"
    DEX = "dex"
    UNKNOWN = "unknown"


class Architecture(str, Enum):
    X86 = "x86"
    X86_64 = "x86-64"
    ARM = "arm"
    ARM64 = "arm64"
    MIPS = "mips"
    UNKNOWN = "unknown"


class RiskLevel(str, Enum):
    BENIGN = "benign"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SampleMetadata(BaseModel):
    sha256: str
    md5: str
    sha1: str
    ssdeep: str | None = None
    tlsh: str | None = None
    format: BinaryFormat
    arch: Architecture
    size_bytes: int
    first_seen: datetime
    file_name: str | None = None


class YaraMatch(BaseModel):
    rule_name: str
    rule_source: str  # "community" | "custom"
    tags: list[str] = []
    meta: dict = {}
    strings_matched: list[str] = []


class CapaCapability(BaseModel):
    name: str
    namespace: str  # e.g., "persistence/registry"
    attack_techniques: list[str] = []  # e.g., ["T1547.001"]
    mbc_behaviors: list[str] = []


class TriageResult(BaseModel):
    sample: SampleMetadata
    risk_score: float = Field(ge=0, le=100)
    risk_level: RiskLevel
    yara_matches: list[YaraMatch] = []
    capa_capabilities: list[CapaCapability] = []
    extracted_strings: list[str] = []
    family_hypothesis: str | None = None
    family_confidence: float | None = Field(default=None, ge=0, le=1)
    route_decision: str  # "skip_known" | "skip_benign" | "full_analysis"
    analysis_priority_functions: list[str] = []


class FunctionInfo(BaseModel):
    address: str  # hex address "0x00401230"
    original_name: str  # "sub_401230" or symbol name
    size_bytes: int
    callers: list[str] = []  # addresses
    callees: list[str] = []  # addresses
    is_stdlib: bool = False
    is_thunk: bool = False
    capa_matches: list[str] = []
    strings_referenced: list[str] = []
    imports_called: list[str] = []
    decompiled_code: str = ""
    cyclomatic_complexity: int | None = None


class FunctionAnalysis(BaseModel):
    address: str
    original_name: str
    ai_name: str
    ai_summary: str
    confidence: float = Field(ge=0, le=1)
    mitre_techniques: list[str] = []
    variables_renamed: int = 0
    decompiled_annotated: str = ""
    reasoning_chain: str = ""
    model_used: str = ""
    tokens_consumed: int = 0
    analysis_time_ms: int = 0


class DeobfuscationResult(BaseModel):
    address: str
    obfuscation_type: str  # "string_encryption" | "cff" | "api_hashing" | ...
    strategy_applied: str
    iterations: int
    success: bool
    original_code: str
    deobfuscated_code: str
    recovered_strings: list[str] = []
    recovered_apis: list[str] = []


class NetworkIOC(BaseModel):
    type: str  # "domain" | "ip" | "url"
    value: str
    port: int | None = None
    protocol: str | None = None
    context: str = ""  # "c2_beacon" | "exfiltration" | "download"


class SandboxResult(BaseModel):
    sandbox_name: str  # "cape" | "anyrun"
    execution_duration_seconds: int
    network_iocs: list[NetworkIOC] = []
    file_iocs: list[dict] = []
    registry_iocs: list[dict] = []
    process_tree: list[dict] = []
    extracted_payloads: list[SampleMetadata] = []
    behavioral_summary: str = ""
    capa_dynamic_matches: list[CapaCapability] = []


class SynthesisResult(BaseModel):
    narrative: str  # High-level behavioral narrative
    family_classification: str
    family_confidence: float = Field(ge=0, le=1)
    mitre_attack_layer: dict = {}  # ATT&CK Navigator JSON
    generated_yara_rule: str = ""
    ioc_summary: dict = {}
    low_confidence_functions: list[str] = []  # flagged for human review


class AnalysisMetadata(BaseModel):
    analysis_duration_seconds: float
    llm_tokens_consumed: int
    llm_cost_usd: float
    models_used: list[str]
    agent_version: str
    timestamp: datetime
    pipeline_checkpoints: list[str] = []


class AnalysisReport(BaseModel):
    """Top-level report combining all layers."""

    sample: SampleMetadata
    triage: TriageResult
    static_analysis: dict  # function_analyses, callgraph stats
    dynamic_analysis: SandboxResult | None = None
    synthesis: SynthesisResult
    metadata: AnalysisMetadata
