"""Sample handling: loading files, computing hashes, building metadata."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path

from .exceptions import TriageError
from .models import Architecture, BinaryFormat, SampleMetadata


def compute_hashes(data: bytes) -> dict[str, str]:
    """Compute SHA256, MD5, and SHA1 hashes for raw bytes."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
    }


def detect_format(data: bytes) -> BinaryFormat:
    """Detect binary format from magic bytes."""
    if data[:2] == b"MZ":
        return BinaryFormat.PE
    if data[:4] == b"\x7fELF":
        return BinaryFormat.ELF
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                     b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return BinaryFormat.MACHO
    if data[:4] == b"dex\n":
        return BinaryFormat.DEX
    return BinaryFormat.UNKNOWN


def detect_architecture(data: bytes, fmt: BinaryFormat) -> Architecture:
    """Best-effort architecture detection from headers."""
    if fmt == BinaryFormat.ELF and len(data) > 18:
        e_machine = int.from_bytes(data[18:20], byteorder="little")
        arch_map = {0x03: Architecture.X86, 0x3E: Architecture.X86_64,
                    0x28: Architecture.ARM, 0xB7: Architecture.ARM64}
        return arch_map.get(e_machine, Architecture.UNKNOWN)
    if fmt == BinaryFormat.PE and len(data) > 64:
        pe_offset = int.from_bytes(data[60:64], byteorder="little")
        if pe_offset + 6 <= len(data):
            machine = int.from_bytes(data[pe_offset + 4:pe_offset + 6],
                                     byteorder="little")
            pe_map = {0x14C: Architecture.X86, 0x8664: Architecture.X86_64,
                      0x1C0: Architecture.ARM, 0xAA64: Architecture.ARM64}
            return pe_map.get(machine, Architecture.UNKNOWN)
    return Architecture.UNKNOWN


def load_sample(path: str | Path) -> SampleMetadata:
    """Load a binary sample from disk and build its metadata."""
    p = Path(path)
    if not p.is_file():
        msg = f"Sample not found: {p}"
        raise TriageError(msg)

    data = p.read_bytes()
    hashes = compute_hashes(data)
    fmt = detect_format(data)
    arch = detect_architecture(data, fmt)

    return SampleMetadata(
        sha256=hashes["sha256"],
        md5=hashes["md5"],
        sha1=hashes["sha1"],
        format=fmt,
        arch=arch,
        size_bytes=len(data),
        first_seen=datetime.now(tz=timezone.utc),
        file_name=p.name,
    )
