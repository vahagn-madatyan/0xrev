"""Tests for src/ingest/floss_runner."""

from __future__ import annotations

import json

from src.ingest.floss_runner import extract_strings_basic, parse_floss_json


class TestExtractStringsBasic:
    def test_ascii_strings(self) -> None:
        data = b"\x00\x00Hello World\x00\x00This is a test\x00\x00"
        strings = extract_strings_basic(data, min_length=4)
        assert "Hello World" in strings
        assert "This is a test" in strings

    def test_min_length_filter(self) -> None:
        data = b"\x00Hi\x00Hello\x00"
        strings = extract_strings_basic(data, min_length=4)
        assert "Hi" not in strings
        assert "Hello" in strings

    def test_wide_strings(self) -> None:
        """UTF-16LE encoded strings (common in Windows PE)."""
        wide = "Hello".encode("utf-16-le")
        data = b"\x00\x00" + wide + b"\x00\x00\x00\x00"
        strings = extract_strings_basic(data, min_length=4)
        assert "Hello" in strings

    def test_empty_data(self) -> None:
        assert extract_strings_basic(b"") == []

    def test_no_printable(self) -> None:
        data = bytes(range(0, 20))  # no printable ASCII
        strings = extract_strings_basic(data, min_length=4)
        assert strings == []

    def test_deduplicated(self) -> None:
        data = b"\x00Hello\x00Hello\x00"
        strings = extract_strings_basic(data, min_length=4)
        assert strings.count("Hello") == 1


class TestParseFLOSSJson:
    def test_all_categories(self) -> None:
        floss_output = json.dumps({
            "static_strings": ["http://evil.com", "cmd.exe"],
            "decoded_strings": ["secret_key_123"],
            "stack_strings": ["registry_path"],
            "tight_strings": [],
        })
        strings = parse_floss_json(floss_output, min_length=4)
        assert "http://evil.com" in strings
        assert "cmd.exe" in strings  # 7 chars, above min_length=4
        assert "secret_key_123" in strings
        assert "registry_path" in strings

    def test_dict_format_strings(self) -> None:
        floss_output = json.dumps({
            "decoded_strings": [
                {"string": "decoded_password", "offset": 1234},
                {"string": "key", "offset": 5678},  # too short
            ],
        })
        strings = parse_floss_json(floss_output, min_length=4)
        assert "decoded_password" in strings
        assert "key" not in strings

    def test_invalid_json(self) -> None:
        assert parse_floss_json("not json") == []

    def test_empty_output(self) -> None:
        floss_output = json.dumps({})
        assert parse_floss_json(floss_output) == []

    def test_min_length_applied(self) -> None:
        floss_output = json.dumps({
            "static_strings": ["ab", "abcdef"],
        })
        strings = parse_floss_json(floss_output, min_length=4)
        assert "ab" not in strings
        assert "abcdef" in strings
