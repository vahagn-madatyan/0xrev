"""YARA rule scanning with compilation caching."""

from __future__ import annotations

import logging
import time
import warnings
from pathlib import Path

import yara  # type: ignore[import-untyped]

from src.core.exceptions import TriageError
from src.core.models import YaraMatch

logger = logging.getLogger(__name__)

# Module-level cache for compiled rules
_compiled_rules: dict[str, tuple[yara.Rules, float]] = {}


def _get_rule_source(path: Path) -> str:
    """Determine rule source from directory name."""
    parts = [p.name for p in path.parents]
    if "custom" in parts:
        return "custom"
    return "community"


def compile_rules(rules_dir: str | Path) -> yara.Rules:
    """Compile YARA rules from a directory, with caching.

    Caches compiled rules keyed by directory path. Recompiles
    if any .yar/.yara file has been modified since last compilation.
    """
    rules_path = Path(rules_dir)
    if not rules_path.is_dir():
        msg = f"YARA rules directory not found: {rules_path}"
        raise TriageError(msg)

    cache_key = str(rules_path.resolve())
    current_mtime = _get_latest_mtime(rules_path)

    if cache_key in _compiled_rules:
        cached_rules, cached_mtime = _compiled_rules[cache_key]
        if cached_mtime >= current_mtime:
            return cached_rules

    # Collect all .yar and .yara files
    rule_files: dict[str, str] = {}
    for ext in ("*.yar", "*.yara"):
        for rule_file in rules_path.rglob(ext):
            namespace = rule_file.stem
            rule_files[namespace] = str(rule_file)

    if not rule_files:
        logger.warning("No YARA rules found in %s", rules_path)
        # Return empty compiled rules
        return yara.compile(source="rule empty { condition: false }")

    logger.info("Compiling %d YARA rule files from %s", len(rule_files), rules_path)
    start = time.monotonic()

    # Try batch compilation first (fastest path)
    try:
        compiled = yara.compile(filepaths=rule_files)
    except yara.SyntaxError:
        # Some community rules use YARA modules (elf, pe, etc.) or have
        # syntax issues.  Fall back to compiling one-by-one and skip broken files.
        logger.warning("Batch YARA compile failed, falling back to per-file compilation")
        good_files: dict[str, str] = {}
        for ns, filepath in rule_files.items():
            try:
                yara.compile(filepaths={ns: filepath})
                good_files[ns] = filepath
            except yara.SyntaxError as exc:
                logger.debug("Skipping %s: %s", filepath, exc)
        if good_files:
            compiled = yara.compile(filepaths=good_files)
            logger.info(
                "Compiled %d/%d YARA files (%d skipped due to errors)",
                len(good_files), len(rule_files), len(rule_files) - len(good_files),
            )
        else:
            compiled = yara.compile(source="rule empty { condition: false }")
            logger.warning("All YARA files failed to compile")

    elapsed = time.monotonic() - start
    logger.info("YARA compilation took %.2fs", elapsed)

    _compiled_rules[cache_key] = (compiled, current_mtime)
    return compiled


def _get_latest_mtime(directory: Path) -> float:
    """Get the most recent modification time of any rule file."""
    latest = 0.0
    for ext in ("*.yar", "*.yara"):
        for f in directory.rglob(ext):
            latest = max(latest, f.stat().st_mtime)
    return latest


def scan_data(data: bytes, rules_dir: str | Path) -> list[YaraMatch]:
    """Scan binary data against YARA rules in a directory.

    Args:
        data: Raw binary data to scan.
        rules_dir: Path to directory containing .yar/.yara files.

    Returns:
        List of YaraMatch objects for each matching rule.
    """
    rules_path = Path(rules_dir)
    if not rules_path.is_dir():
        logger.warning("YARA rules directory not found: %s", rules_path)
        return []

    try:
        compiled = compile_rules(rules_path)
    except Exception:
        logger.warning("Failed to compile YARA rules from %s", rules_path, exc_info=True)
        return []

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        matches = compiled.match(data=data)
    for w in caught:
        logger.debug("YARA match warning: %s", w.message)

    results = []
    for match in matches:
        strings_matched = []
        for string_match in match.strings:
            strings_matched.append(string_match.identifier)

        results.append(
            YaraMatch(
                rule_name=match.rule,
                rule_source=_get_rule_source(rules_path),
                tags=list(match.tags),
                meta=dict(match.meta) if match.meta else {},
                strings_matched=strings_matched,
            )
        )

    return results


def scan_file(file_path: str | Path, rules_dir: str | Path) -> list[YaraMatch]:
    """Scan a file on disk against YARA rules."""
    p = Path(file_path)
    if not p.is_file():
        msg = f"File not found for YARA scan: {p}"
        raise TriageError(msg)

    data = p.read_bytes()
    return scan_data(data, rules_dir)


def scan_all_rule_dirs(data: bytes, base_rules_dir: str | Path) -> list[YaraMatch]:
    """Scan data against all rule subdirectories (community + custom).

    Expects structure:
        base_rules_dir/
        ├── yara/
        │   ├── community/
        │   └── custom/
    """
    base = Path(base_rules_dir)
    all_matches: list[YaraMatch] = []

    for subdir in ("yara/community", "yara/custom"):
        rules_path = base / subdir
        if rules_path.is_dir():
            matches = scan_data(data, rules_path)
            # Override source based on directory
            source = "custom" if "custom" in subdir else "community"
            for m in matches:
                m.rule_source = source
            all_matches.extend(matches)

    return all_matches
