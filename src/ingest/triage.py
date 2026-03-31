"""Triage orchestrator — runs all Layer 1 scanners and produces a TriageResult."""

from __future__ import annotations

import asyncio
import logging
import math
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING

from src.core.models import (
    CapaCapability,
    RiskLevel,
    TriageResult,
    YaraMatch,
)

from .detector import detect_sample

if TYPE_CHECKING:
    from src.core.config import AgentConfig

logger = logging.getLogger(__name__)

# --- Risk score weights (from design spec) ---
WEIGHT_YARA = 0.40
WEIGHT_CAPA = 0.35
WEIGHT_ENTROPY = 0.15
WEIGHT_IMPORTS = 0.10

# Route decision thresholds
KNOWN_THRESHOLD = 80.0  # skip_known: high-confidence YARA match
BENIGN_THRESHOLD = 20.0  # skip_benign: low risk

# Suspicious API combinations that indicate process injection, etc.
SUSPICIOUS_API_COMBOS: list[set[str]] = [
    {"VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"},
    {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"},
    {"NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx"},
    {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory"},
    {"CreateFile", "WriteFile", "ShellExecute"},
    {"RegSetValue", "RegCreateKey"},
    {"InternetOpen", "InternetConnect", "HttpSendRequest"},
    {"URLDownloadToFile"},
    {"WinExec"},
    {"ShellExecuteA"},
    {"ShellExecuteW"},
]


def compute_entropy(data: bytes) -> float:
    """Compute Shannon entropy of binary data (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def _score_yara(matches: list[YaraMatch]) -> float:
    """Score YARA matches: 0-100 based on count and match confidence."""
    if not matches:
        return 0.0
    # Each match adds score, with diminishing returns
    base = min(len(matches) * 25.0, 100.0)
    # Bonus for malware-family matches (rules often contain "win." or "mal." prefix)
    family_matches = [m for m in matches if any(
        prefix in m.rule_name.lower()
        for prefix in ("win.", "mal.", "apt.", "trojan.", "ransom.", "backdoor.")
    )]
    if family_matches:
        base = min(base + 30.0, 100.0)
    return base


def _score_capa(capabilities: list[CapaCapability]) -> float:
    """Score capa capabilities: 0-100 based on count and severity."""
    if not capabilities:
        return 0.0

    # High-risk ATT&CK technique prefixes
    high_risk_prefixes = {
        "T1055",  # Process injection
        "T1059",  # Command and scripting interpreter
        "T1547",  # Boot/logon autostart
        "T1140",  # Deobfuscate/decode
        "T1027",  # Obfuscated files
        "T1071",  # Application layer protocol (C2)
        "T1105",  # Ingress tool transfer
        "T1486",  # Data encrypted for impact (ransomware)
        "T1082",  # System information discovery
    }

    score = min(len(capabilities) * 10.0, 60.0)

    high_risk_count = 0
    for cap in capabilities:
        for tech in cap.attack_techniques:
            if any(tech.startswith(prefix) for prefix in high_risk_prefixes):
                high_risk_count += 1

    score += min(high_risk_count * 15.0, 40.0)
    return min(score, 100.0)


def _score_entropy(entropy: float, sections: list[dict]) -> float:
    """Score entropy: high entropy suggests packing/encryption."""
    # Overall entropy > 7.0 is suspicious (packed/encrypted)
    overall_score = 0.0
    if entropy > 7.5:
        overall_score = 80.0
    elif entropy > 7.0:
        overall_score = 60.0
    elif entropy > 6.5:
        overall_score = 30.0

    # Check for individual high-entropy sections
    section_score = 0.0
    for section in sections:
        sect_entropy = section.get("entropy", 0.0)
        if sect_entropy > 7.5:
            section_score = max(section_score, 70.0)
        elif sect_entropy > 7.0:
            section_score = max(section_score, 50.0)

    return min(max(overall_score, section_score), 100.0)


def _score_imports(imports: list[str]) -> float:
    """Score suspicious import combinations."""
    if not imports:
        return 0.0

    # Extract just the function names (strip library prefix)
    func_names = set()
    for imp in imports:
        if ":" in imp:
            func_names.add(imp.split(":")[-1])
        else:
            func_names.add(imp)

    score = 0.0
    for combo in SUSPICIOUS_API_COMBOS:
        overlap = len(combo.intersection(func_names))
        if overlap == len(combo):
            score = max(score, 80.0)
        elif len(combo) >= 2 and overlap >= len(combo) - 1:
            score = max(score, 50.0)

    # Individual suspicious APIs
    single_suspicious = {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess", "GetTickCount",
        "OutputDebugString",
    }
    if single_suspicious.intersection(func_names):
        score = max(score, 30.0)

    return min(score, 100.0)


def compute_risk_score(
    yara_matches: list[YaraMatch],
    capa_capabilities: list[CapaCapability],
    entropy: float,
    sections: list[dict],
    imports: list[str],
) -> float:
    """Compute composite risk score (0-100) from all triage signals."""
    yara_score = _score_yara(yara_matches)
    capa_score = _score_capa(capa_capabilities)
    entropy_score = _score_entropy(entropy, sections)
    import_score = _score_imports(imports)

    composite = (
        yara_score * WEIGHT_YARA
        + capa_score * WEIGHT_CAPA
        + entropy_score * WEIGHT_ENTROPY
        + import_score * WEIGHT_IMPORTS
    )
    return round(min(composite, 100.0), 1)


def determine_risk_level(score: float) -> RiskLevel:
    """Map numeric risk score to risk level."""
    if score >= 80:
        return RiskLevel.CRITICAL
    if score >= 60:
        return RiskLevel.HIGH
    if score >= 40:
        return RiskLevel.MEDIUM
    if score >= 20:
        return RiskLevel.LOW
    return RiskLevel.BENIGN


def determine_route(
    risk_score: float,
    yara_matches: list[YaraMatch],
) -> tuple[str, str | None, float | None]:
    """Determine analysis route decision.

    Returns:
        Tuple of (route_decision, family_hypothesis, family_confidence).
    """
    # High-confidence YARA family match → skip to IOC extraction + report
    family_matches = [
        m for m in yara_matches
        if any(
            prefix in m.rule_name.lower()
            for prefix in ("win.", "mal.", "apt.", "trojan.", "ransom.", "backdoor.")
        )
    ]
    if family_matches and risk_score >= KNOWN_THRESHOLD:
        best = family_matches[0]
        # Extract family name from rule (e.g., "win.emotet" → "Emotet")
        family = best.rule_name.split(".")[-1].capitalize() if "." in best.rule_name else best.rule_name
        confidence = min(risk_score / 100.0, 0.95)
        return "skip_known", family, confidence

    if risk_score < BENIGN_THRESHOLD:
        return "skip_benign", None, None

    # Check if YARA provides a family hint even at lower confidence
    family = None
    confidence = None
    if family_matches:
        best = family_matches[0]
        family = best.rule_name.split(".")[-1].capitalize() if "." in best.rule_name else best.rule_name
        confidence = min(risk_score / 100.0 * 0.8, 0.7)

    return "full_analysis", family, confidence


async def _run_yara_async(data: bytes, rules_dir: Path) -> list[YaraMatch]:
    """Run YARA scanner in thread pool."""
    from .yara_scanner import scan_all_rule_dirs

    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, scan_all_rule_dirs, data, rules_dir)


async def _run_capa_async(file_path: Path, rules_dir: Path | None, timeout: int) -> list[CapaCapability]:
    """Run capa in thread pool."""
    from .capa_runner import run_capa

    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        None,
        lambda: run_capa(file_path, rules_dir=rules_dir, timeout=timeout),
    )


async def _run_floss_async(file_path: Path, timeout: int) -> list[str]:
    """Run FLOSS in thread pool."""
    from .floss_runner import run_floss

    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(
        None,
        lambda: run_floss(file_path, timeout=timeout),
    )


async def triage_async(
    file_path: str | Path,
    *,
    rules_dir: str | Path | None = None,
    config: AgentConfig | None = None,
) -> TriageResult:
    """Run the full triage pipeline with parallel scanner execution.

    Args:
        file_path: Path to binary file.
        rules_dir: Base rules directory (contains yara/, capa/ subdirs).
        config: Optional AgentConfig for timeouts, etc.

    Returns:
        Complete TriageResult.
    """
    p = Path(file_path)

    # Step 1: Detect format, compute hashes, extract metadata
    logger.info("Detecting sample: %s", p.name)
    metadata, data, sections, imports, entropy = detect_sample(p)

    # Step 2: Run scanners in parallel
    rules_base = Path(rules_dir) if rules_dir else Path("rules")
    capa_rules = rules_base / "capa" / "community" if rules_base.is_dir() else None
    timeout = config.sandbox_timeout_seconds if config else 300

    tasks = [
        _run_yara_async(data, rules_base),
        _run_capa_async(p, capa_rules, timeout),
        _run_floss_async(p, timeout),
    ]

    logger.info("Running YARA, capa, FLOSS in parallel")
    yara_matches, capa_capabilities, extracted_strings = await asyncio.gather(
        *tasks, return_exceptions=False
    )

    # Step 3: Compute risk score
    risk_score = compute_risk_score(
        yara_matches, capa_capabilities, entropy, sections, imports
    )
    risk_level = determine_risk_level(risk_score)

    # Step 4: Determine route
    route_decision, family_hypothesis, family_confidence = determine_route(
        risk_score, yara_matches
    )

    logger.info(
        "Triage complete: %s | risk=%.1f (%s) | route=%s",
        metadata.sha256[:16],
        risk_score,
        risk_level.value,
        route_decision,
    )

    return TriageResult(
        sample=metadata,
        risk_score=risk_score,
        risk_level=risk_level,
        yara_matches=yara_matches,
        capa_capabilities=capa_capabilities,
        extracted_strings=extracted_strings[:500],  # cap at 500 strings
        family_hypothesis=family_hypothesis,
        family_confidence=family_confidence,
        route_decision=route_decision,
    )


def triage_sync(
    file_path: str | Path,
    *,
    rules_dir: str | Path | None = None,
    config: AgentConfig | None = None,
) -> TriageResult:
    """Synchronous wrapper for triage_async."""
    return asyncio.run(triage_async(file_path, rules_dir=rules_dir, config=config))
