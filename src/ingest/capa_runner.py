"""capa capability extraction — shells out to capa binary or uses Python API."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from pathlib import Path

from src.core.models import CapaCapability

logger = logging.getLogger(__name__)

# Default capa rules location inside Docker image (set by Dockerfile)
_DEFAULT_CAPA_RULES = Path("/opt/capa-rules")


def _find_capa_rules() -> Path | None:
    """Locate the capa rules directory.

    Returns the bundled /opt/capa-rules if it exists (Docker),
    otherwise None (capa will use its embedded rules or fail).
    """
    if _DEFAULT_CAPA_RULES.is_dir():
        return _DEFAULT_CAPA_RULES
    return None


def is_capa_available() -> bool:
    """Check if capa binary is on PATH."""
    return shutil.which("capa") is not None


def run_capa(
    file_path: str | Path,
    *,
    rules_dir: str | Path | None = None,
    timeout: int = 300,
) -> list[CapaCapability]:
    """Run capa on a binary file and parse results into CapaCapability models.

    Args:
        file_path: Path to the binary to analyze.
        rules_dir: Optional path to custom capa rules directory.
            Falls back to /opt/capa-rules if present (Docker image).
        timeout: Maximum seconds to wait for capa to complete.

    Returns:
        List of CapaCapability objects extracted from capa output.
    """
    if not is_capa_available():
        logger.warning("capa binary not found on PATH, skipping capability extraction")
        return []

    p = Path(file_path)
    if not p.is_file():
        logger.warning("File not found for capa analysis: %s", p)
        return []

    # Resolve rules directory: explicit > bundled > none (let capa decide)
    effective_rules = Path(rules_dir) if rules_dir else _find_capa_rules()

    # Validate that the rules directory actually contains rule files;
    # fall back to bundled /opt/capa-rules when the caller-supplied path is empty.
    if effective_rules and not any(effective_rules.rglob("*.yml")):
        logger.debug("capa rules directory %s contains no .yml rules, trying bundled rules", effective_rules)
        effective_rules = _find_capa_rules()

    cmd = ["capa", "--json", str(p)]
    if effective_rules:
        cmd.extend(["--rules", str(effective_rules)])

    logger.info("Running capa on %s", p.name)
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("capa timed out after %ds on %s", timeout, p.name)
        return []
    except FileNotFoundError:
        logger.warning("capa binary not found")
        return []

    if result.returncode != 0:
        logger.warning("capa exited with code %d: %s", result.returncode, result.stderr[:500])
        return []

    return parse_capa_json(result.stdout)


def parse_capa_json(raw_json: str) -> list[CapaCapability]:
    """Parse capa JSON output into CapaCapability models.

    Handles both capa v6+ and v4+ JSON formats.
    """
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        logger.warning("Failed to parse capa JSON output")
        return []

    capabilities: list[CapaCapability] = []

    # capa v6+ format: data["rules"] is a dict keyed by rule name
    rules = data.get("rules", {})
    for rule_name, rule_data in rules.items():
        meta = rule_data.get("meta", {}) if isinstance(rule_data, dict) else {}

        # Extract MITRE ATT&CK technique IDs
        attack_techniques = _extract_attack_ids(meta)

        # Extract MBC behavior IDs
        mbc_behaviors = _extract_mbc_ids(meta)

        # Build namespace from meta
        namespace = meta.get("namespace", "")
        if isinstance(namespace, list):
            namespace = "/".join(namespace)

        capabilities.append(
            CapaCapability(
                name=rule_name,
                namespace=namespace,
                attack_techniques=attack_techniques,
                mbc_behaviors=mbc_behaviors,
            )
        )

    return capabilities


def _extract_attack_ids(meta: dict) -> list[str]:
    """Extract MITRE ATT&CK technique IDs from capa rule metadata."""
    techniques = []

    # capa stores ATT&CK references in meta.att&ck or meta.attack
    for key in ("att&ck", "attack", "ATT&CK"):
        attack_data = meta.get(key, [])
        if isinstance(attack_data, list):
            for item in attack_data:
                if isinstance(item, dict):
                    tid = item.get("id", "") or item.get("technique", "")
                    if tid:
                        techniques.append(tid)
                elif isinstance(item, str):
                    # Extract technique ID pattern like T1547.001
                    import re

                    match = re.search(r"T\d{4}(?:\.\d{3})?", item)
                    if match:
                        techniques.append(match.group())

    return techniques


def _extract_mbc_ids(meta: dict) -> list[str]:
    """Extract MBC behavior IDs from capa rule metadata."""
    behaviors = []

    for key in ("mbc", "MBC"):
        mbc_data = meta.get(key, [])
        if isinstance(mbc_data, list):
            for item in mbc_data:
                if isinstance(item, dict):
                    bid = item.get("id", "") or item.get("behavior", "")
                    if bid:
                        behaviors.append(bid)
                elif isinstance(item, str):
                    behaviors.append(item)

    return behaviors
