"""Tests for sample loading and format detection."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from src.core.models import Architecture, BinaryFormat
from src.core.sample import compute_hashes, detect_architecture, detect_format, load_sample

if TYPE_CHECKING:
    from pathlib import Path


class TestComputeHashes:
    def test_known_empty(self) -> None:
        hashes = compute_hashes(b"")
        assert hashes["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert len(hashes["md5"]) == 32
        assert len(hashes["sha1"]) == 40

    def test_deterministic(self) -> None:
        data = b"hello world"
        h1 = compute_hashes(data)
        h2 = compute_hashes(data)
        assert h1 == h2


class TestDetectFormat:
    def test_pe(self) -> None:
        assert detect_format(b"MZ" + b"\x00" * 100) == BinaryFormat.PE

    def test_elf(self) -> None:
        assert detect_format(b"\x7fELF" + b"\x00" * 100) == BinaryFormat.ELF

    def test_macho_le(self) -> None:
        assert detect_format(b"\xcf\xfa\xed\xfe" + b"\x00" * 100) == BinaryFormat.MACHO

    def test_dex(self) -> None:
        assert detect_format(b"dex\n" + b"\x00" * 100) == BinaryFormat.DEX

    def test_unknown(self) -> None:
        assert detect_format(b"\x00\x00\x00\x00") == BinaryFormat.UNKNOWN


class TestDetectArchitecture:
    def test_elf_x86_64(self) -> None:
        header = b"\x7fELF" + b"\x00" * 14 + struct.pack("<H", 0x3E) + b"\x00" * 100
        assert detect_architecture(header, BinaryFormat.ELF) == Architecture.X86_64

    def test_elf_arm64(self) -> None:
        header = b"\x7fELF" + b"\x00" * 14 + struct.pack("<H", 0xB7) + b"\x00" * 100
        assert detect_architecture(header, BinaryFormat.ELF) == Architecture.ARM64

    def test_unknown_format(self) -> None:
        assert detect_architecture(b"\x00" * 100, BinaryFormat.UNKNOWN) == Architecture.UNKNOWN


class TestLoadSample:
    def test_load_valid_file(self, tmp_path: Path) -> None:
        sample = tmp_path / "test.bin"
        sample.write_bytes(b"MZ" + b"\x00" * 100)
        meta = load_sample(sample)
        assert meta.format == BinaryFormat.PE
        assert meta.size_bytes == 102
        assert meta.file_name == "test.bin"

    def test_load_nonexistent(self) -> None:
        from src.core.exceptions import TriageError

        with pytest.raises(TriageError):
            load_sample("/nonexistent/file.exe")
