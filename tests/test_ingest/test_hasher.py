"""Tests for src/ingest/hasher."""

from __future__ import annotations

from src.ingest.hasher import compute_all_hashes


class TestComputeAllHashes:
    def test_returns_sha256_md5_sha1(self) -> None:
        data = b"hello world"
        result = compute_all_hashes(data)
        assert "sha256" in result
        assert "md5" in result
        assert "sha1" in result
        assert result["sha256"] is not None
        assert result["md5"] is not None
        assert result["sha1"] is not None

    def test_known_sha256(self) -> None:
        data = b""
        result = compute_all_hashes(data)
        assert result["sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_deterministic(self) -> None:
        data = b"\x00\x01\x02\x03"
        r1 = compute_all_hashes(data)
        r2 = compute_all_hashes(data)
        assert r1["sha256"] == r2["sha256"]
        assert r1["md5"] == r2["md5"]
        assert r1["sha1"] == r2["sha1"]

    def test_ssdeep_and_tlsh_optional(self) -> None:
        """ssdeep and tlsh should gracefully return None if not installed."""
        data = b"x" * 1024
        result = compute_all_hashes(data)
        # These are optional — they should be None or a string, never raise
        assert result["ssdeep"] is None or isinstance(result["ssdeep"], str)
        assert result["tlsh"] is None or isinstance(result["tlsh"], str)
