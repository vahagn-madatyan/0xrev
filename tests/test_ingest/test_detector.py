"""Tests for src/ingest/detector."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from src.core.exceptions import TriageError
from src.core.models import BinaryFormat
from src.ingest.detector import (
    _detect_format_magic,
    compute_entropy,
    detect_sample,
)

if TYPE_CHECKING:
    from pathlib import Path


class TestDetectFormatMagic:
    def test_pe(self) -> None:
        assert _detect_format_magic(b"MZ" + b"\x00" * 100) == BinaryFormat.PE

    def test_elf(self) -> None:
        assert _detect_format_magic(b"\x7fELF" + b"\x00" * 100) == BinaryFormat.ELF

    def test_macho_le(self) -> None:
        assert _detect_format_magic(b"\xce\xfa\xed\xfe" + b"\x00" * 100) == BinaryFormat.MACHO

    def test_macho_be(self) -> None:
        assert _detect_format_magic(b"\xfe\xed\xfa\xce" + b"\x00" * 100) == BinaryFormat.MACHO

    def test_macho_64_le(self) -> None:
        assert _detect_format_magic(b"\xcf\xfa\xed\xfe" + b"\x00" * 100) == BinaryFormat.MACHO

    def test_dex(self) -> None:
        assert _detect_format_magic(b"dex\n" + b"\x00" * 100) == BinaryFormat.DEX

    def test_unknown(self) -> None:
        assert _detect_format_magic(b"\x00\x00\x00\x00") == BinaryFormat.UNKNOWN

    def test_empty(self) -> None:
        assert _detect_format_magic(b"") == BinaryFormat.UNKNOWN


class TestComputeEntropy:
    def test_zero_entropy(self) -> None:
        """All same bytes → entropy 0."""
        data = b"\x00" * 1024
        assert compute_entropy(data) == 0.0

    def test_max_entropy(self) -> None:
        """All 256 byte values equally distributed → entropy ~8.0."""
        data = bytes(range(256)) * 4
        entropy = compute_entropy(data)
        assert 7.9 < entropy <= 8.0

    def test_low_entropy(self) -> None:
        """Mostly zeros with a few different bytes → low entropy."""
        data = b"\x00" * 1000 + b"\x01" * 10 + b"\x02" * 5
        entropy = compute_entropy(data)
        assert 0.0 < entropy < 1.0

    def test_empty(self) -> None:
        assert compute_entropy(b"") == 0.0


class TestDetectSample:
    def test_valid_pe(self, tmp_path: Path) -> None:
        """Create a minimal PE-like file and detect it."""
        # Minimal PE: MZ header + PE signature at offset 0x80
        pe_offset = 0x80
        data = bytearray(b"MZ" + b"\x00" * 0x80 + b"PE\x00\x00")
        # Set e_lfanew (offset 0x3C) to point to PE signature
        struct.pack_into("<I", data, 0x3C, pe_offset)
        # Set machine type at PE+4 (AMD64 = 0x8664)
        struct.pack_into("<H", data, pe_offset + 4, 0x8664)
        # Pad to reasonable size
        data += b"\x00" * 256

        sample = tmp_path / "test.exe"
        sample.write_bytes(bytes(data))

        metadata, raw_data, _sections, _imports, entropy = detect_sample(sample)

        assert metadata.format == BinaryFormat.PE
        assert metadata.sha256
        assert metadata.md5
        assert metadata.sha1
        assert metadata.size_bytes == len(data)
        assert metadata.file_name == "test.exe"
        assert raw_data == bytes(data)
        assert isinstance(entropy, float)

    def test_valid_elf(self, tmp_path: Path) -> None:
        """Create a minimal ELF-like file."""
        # Minimal ELF header
        data = bytearray(b"\x7fELF")
        data += b"\x02"  # 64-bit
        data += b"\x01"  # little-endian
        data += b"\x01"  # ELF version
        data += b"\x00" * 9  # padding
        data += b"\x02\x00"  # e_type: ET_EXEC
        data += struct.pack("<H", 0x3E)  # e_machine: x86-64
        data += b"\x00" * 256  # padding

        sample = tmp_path / "test.elf"
        sample.write_bytes(bytes(data))

        metadata, _raw_data, _sections, _imports, _entropy = detect_sample(sample)

        assert metadata.format == BinaryFormat.ELF
        assert metadata.size_bytes == len(data)

    def test_empty_file(self, tmp_path: Path) -> None:
        sample = tmp_path / "empty.bin"
        sample.write_bytes(b"")
        with pytest.raises(TriageError, match="empty"):
            detect_sample(sample)

    def test_nonexistent_file(self) -> None:
        with pytest.raises(TriageError, match="not found"):
            detect_sample("/nonexistent/file.bin")
