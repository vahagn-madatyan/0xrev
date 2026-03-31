"""LIEF-based binary format detection and metadata extraction."""

from __future__ import annotations

import logging
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from src.core.exceptions import TriageError
from src.core.models import Architecture, BinaryFormat, SampleMetadata

from .hasher import compute_all_hashes

logger = logging.getLogger(__name__)

# Lazy-load LIEF to keep import time fast when not needed
_lief = None


def _get_lief():
    global _lief
    if _lief is None:
        try:
            import lief  # type: ignore[import-untyped]

            _lief = lief
        except ImportError as exc:
            msg = "LIEF is not installed. Install with: uv add lief"
            raise TriageError(msg) from exc
    return _lief


def detect_format_lief(data: bytes) -> BinaryFormat:
    """Detect binary format using LIEF for robust parsing."""
    lief = _get_lief()
    binary = lief.parse(data)
    if binary is None:
        # Fallback to magic bytes
        return _detect_format_magic(data)

    fmt = binary.format  # pyright: ignore[reportAttributeAccessIssue]
    if fmt == lief.Binary.FORMATS.PE:
        return BinaryFormat.PE
    if fmt == lief.Binary.FORMATS.ELF:
        return BinaryFormat.ELF
    if fmt == lief.Binary.FORMATS.MACHO:
        return BinaryFormat.MACHO
    return BinaryFormat.UNKNOWN


def _detect_format_magic(data: bytes) -> BinaryFormat:
    """Fallback format detection via magic bytes."""
    if data[:2] == b"MZ":
        return BinaryFormat.PE
    if data[:4] == b"\x7fELF":
        return BinaryFormat.ELF
    if data[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        return BinaryFormat.MACHO
    if data[:4] == b"dex\n":
        return BinaryFormat.DEX
    return BinaryFormat.UNKNOWN


def detect_architecture_lief(data: bytes, fmt: BinaryFormat) -> Architecture:
    """Detect architecture using LIEF."""
    lief = _get_lief()
    binary = lief.parse(data)
    if binary is None:
        return Architecture.UNKNOWN

    header = getattr(binary, "header", None)
    if header is None:
        return Architecture.UNKNOWN

    if fmt == BinaryFormat.PE:
        machine = header.machine
        pe_map = {
            lief.PE.Header.MACHINE_TYPES.I386: Architecture.X86,
            lief.PE.Header.MACHINE_TYPES.AMD64: Architecture.X86_64,
            lief.PE.Header.MACHINE_TYPES.ARM: Architecture.ARM,
            lief.PE.Header.MACHINE_TYPES.ARM64: Architecture.ARM64,
        }
        return pe_map.get(machine, Architecture.UNKNOWN)

    if fmt == BinaryFormat.ELF:
        arch = header.machine_type
        elf_map = {
            lief.ELF.ARCH.I386: Architecture.X86,
            lief.ELF.ARCH.X86_64: Architecture.X86_64,
            lief.ELF.ARCH.ARM: Architecture.ARM,
            lief.ELF.ARCH.AARCH64: Architecture.ARM64,
            lief.ELF.ARCH.MIPS: Architecture.MIPS,
        }
        return elf_map.get(arch, Architecture.UNKNOWN)

    return Architecture.UNKNOWN


def extract_sections(data: bytes) -> list[dict]:
    """Extract section info (name, size, entropy, permissions) via LIEF."""
    lief = _get_lief()
    binary = lief.parse(data)
    if binary is None:
        return []

    sections = []
    for section in binary.sections:
        sections.append({
            "name": section.name,
            "size": section.size,
            "entropy": section.entropy,
            "virtual_size": getattr(section, "virtual_size", section.size),
        })
    return sections


def extract_imports(data: bytes) -> list[str]:
    """Extract imported API names via LIEF."""
    lief = _get_lief()
    binary = lief.parse(data)
    if binary is None:
        return []

    imports = []
    if hasattr(binary, "imports"):
        for lib in binary.imports:
            for entry in lib.entries:
                if entry.name:
                    imports.append(f"{lib.name}:{entry.name}")
    return imports


def compute_entropy(data: bytes) -> float:
    """Compute Shannon entropy of the binary data (0.0 to 8.0)."""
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


def detect_sample(path: str | Path) -> tuple[SampleMetadata, bytes, list[dict], list[str], float]:
    """Full sample detection: metadata, sections, imports, entropy.

    Returns:
        Tuple of (metadata, raw_data, sections, imports, entropy).
    """
    p = Path(path)
    if not p.is_file():
        msg = f"Sample not found: {p}"
        raise TriageError(msg)

    data = p.read_bytes()
    if not data:
        msg = f"Sample is empty: {p}"
        raise TriageError(msg)

    hashes = compute_all_hashes(data)
    fmt = detect_format_lief(data)
    arch = detect_architecture_lief(data, fmt)
    sections = extract_sections(data)
    imports = extract_imports(data)
    entropy = compute_entropy(data)

    # These are always non-None (hashlib always produces output)
    assert hashes["sha256"] is not None
    assert hashes["md5"] is not None
    assert hashes["sha1"] is not None

    metadata = SampleMetadata(
        sha256=hashes["sha256"],
        md5=hashes["md5"],
        sha1=hashes["sha1"],
        ssdeep=hashes.get("ssdeep"),
        tlsh=hashes.get("tlsh"),
        format=fmt,
        arch=arch,
        size_bytes=len(data),
        first_seen=datetime.now(tz=timezone.utc),
        file_name=p.name,
    )

    return metadata, data, sections, imports, entropy
