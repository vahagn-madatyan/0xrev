"""FLOSS (FLARE Obfuscated String Solver) string extraction."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from pathlib import Path

logger = logging.getLogger(__name__)


def is_floss_available() -> bool:
    """Check if floss binary is on PATH."""
    return shutil.which("floss") is not None


def run_floss(
    file_path: str | Path,
    *,
    timeout: int = 300,
    min_length: int = 4,
) -> list[str]:
    """Run FLOSS on a binary and return extracted strings.

    FLOSS extracts strings that standard `strings` misses: stack strings,
    decoded strings, and tight loops that construct strings char-by-char.

    Args:
        file_path: Path to the binary to analyze.
        timeout: Maximum seconds to wait for floss to complete.
        min_length: Minimum string length to include.

    Returns:
        List of extracted strings (deduplicated).
    """
    if not is_floss_available():
        logger.warning("floss binary not found on PATH, falling back to basic string extraction")
        return extract_strings_basic(Path(file_path).read_bytes(), min_length=min_length)

    p = Path(file_path)
    if not p.is_file():
        logger.warning("File not found for FLOSS analysis: %s", p)
        return []

    cmd = ["floss", "--json", str(p)]

    logger.info("Running FLOSS on %s", p.name)
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("FLOSS timed out after %ds on %s", timeout, p.name)
        return extract_strings_basic(p.read_bytes(), min_length=min_length)
    except FileNotFoundError:
        logger.warning("floss binary not found")
        return extract_strings_basic(p.read_bytes(), min_length=min_length)

    if result.returncode != 0:
        logger.warning("FLOSS exited with code %d, falling back to basic extraction", result.returncode)
        return extract_strings_basic(p.read_bytes(), min_length=min_length)

    return parse_floss_json(result.stdout, min_length=min_length)


def parse_floss_json(raw_json: str, *, min_length: int = 4) -> list[str]:
    """Parse FLOSS JSON output and return deduplicated strings."""
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        logger.warning("Failed to parse FLOSS JSON output")
        return []

    all_strings: set[str] = set()

    # FLOSS JSON has different string categories
    for category in ("static_strings", "decoded_strings", "stack_strings", "tight_strings"):
        strings = data.get(category, [])
        if isinstance(strings, list):
            for item in strings:
                s = item if isinstance(item, str) else item.get("string", "") if isinstance(item, dict) else ""
                if len(s) >= min_length:
                    all_strings.add(s)

    return sorted(all_strings)


def extract_strings_basic(data: bytes, *, min_length: int = 4) -> list[str]:
    """Basic ASCII + wide string extraction (fallback when FLOSS unavailable).

    Extracts both ASCII and UTF-16LE strings from raw binary data.
    """
    strings: set[str] = set()

    # ASCII strings
    current: list[str] = []
    for byte in data:
        if 0x20 <= byte <= 0x7E:
            current.append(chr(byte))
        else:
            if len(current) >= min_length:
                strings.add("".join(current))
            current = []
    if len(current) >= min_length:
        strings.add("".join(current))

    # UTF-16LE strings (common in Windows PE)
    try:
        i = 0
        while i < len(data) - 1:
            current_wide: list[str] = []
            while i < len(data) - 1:
                char = data[i]
                null = data[i + 1]
                if 0x20 <= char <= 0x7E and null == 0:
                    current_wide.append(chr(char))
                    i += 2
                else:
                    break
            if len(current_wide) >= min_length:
                strings.add("".join(current_wide))
            i += 2
    except IndexError:
        pass

    return sorted(strings)
