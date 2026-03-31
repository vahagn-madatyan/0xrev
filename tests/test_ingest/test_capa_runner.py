"""Tests for src/ingest/capa_runner."""

from __future__ import annotations

import json

from src.ingest.capa_runner import _extract_attack_ids, _extract_mbc_ids, parse_capa_json


class TestParseCAPAJson:
    def test_basic_rules(self) -> None:
        capa_output = json.dumps({
            "rules": {
                "persist via Run registry key": {
                    "meta": {
                        "namespace": "persistence/registry",
                        "att&ck": [{"id": "T1547.001"}],
                        "mbc": [{"id": "B0033"}],
                    }
                },
                "encrypt data using AES": {
                    "meta": {
                        "namespace": "data-manipulation/encryption",
                        "att&ck": [{"id": "T1027"}],
                        "mbc": [],
                    }
                },
            }
        })

        caps = parse_capa_json(capa_output)
        assert len(caps) == 2

        names = {c.name for c in caps}
        assert "persist via Run registry key" in names
        assert "encrypt data using AES" in names

        # Check ATT&CK extraction
        persist_cap = next(c for c in caps if c.name == "persist via Run registry key")
        assert "T1547.001" in persist_cap.attack_techniques
        assert "B0033" in persist_cap.mbc_behaviors

    def test_empty_rules(self) -> None:
        capa_output = json.dumps({"rules": {}})
        caps = parse_capa_json(capa_output)
        assert caps == []

    def test_invalid_json(self) -> None:
        caps = parse_capa_json("not json at all")
        assert caps == []

    def test_missing_rules_key(self) -> None:
        capa_output = json.dumps({"version": "6.0"})
        caps = parse_capa_json(capa_output)
        assert caps == []


class TestExtractAttackIds:
    def test_dict_format(self) -> None:
        meta = {"att&ck": [{"id": "T1055"}, {"id": "T1547.001"}]}
        ids = _extract_attack_ids(meta)
        assert "T1055" in ids
        assert "T1547.001" in ids

    def test_string_format(self) -> None:
        meta = {"att&ck": ["Defense Evasion::Obfuscated Files T1027"]}
        ids = _extract_attack_ids(meta)
        assert "T1027" in ids

    def test_empty(self) -> None:
        assert _extract_attack_ids({}) == []

    def test_alternate_key(self) -> None:
        meta = {"attack": [{"id": "T1059"}]}
        ids = _extract_attack_ids(meta)
        assert "T1059" in ids


class TestExtractMBCIds:
    def test_dict_format(self) -> None:
        meta = {"mbc": [{"id": "B0033"}, {"id": "C0027"}]}
        ids = _extract_mbc_ids(meta)
        assert "B0033" in ids
        assert "C0027" in ids

    def test_string_format(self) -> None:
        meta = {"mbc": ["Process Injection"]}
        ids = _extract_mbc_ids(meta)
        assert "Process Injection" in ids

    def test_empty(self) -> None:
        assert _extract_mbc_ids({}) == []
