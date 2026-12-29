"""Baysöz Labs <baysozlabs@proton.me> — encrypted-file metadata tests."""

from __future__ import annotations

import json

from sopslattice.metadata import parse_encrypted_file, should_be_encrypted
from sopslattice.rules import audit

from .conftest import make_enc, make_pq_recipient


def test_clean_project_has_zero_findings(project) -> None:
    result = audit(project / ".sops.yaml", project)
    assert result.findings == []
    assert len(result.encrypted) == 2
    assert result.counts() == {"error": 0, "warning": 0, "info": 0}


def test_plaintext_leak_and_enc_defect(tmp_path) -> None:
    key = make_pq_recipient(31)
    doc = tmp_path / "secret.yaml"
    doc.write_text(
        "password: plain-text-password-value\n"
        "broken: ENC[AES256_GCM,data:AAAA,iv:AA==,tag:AAAA,type:str]\n"
        "sops:\n"
        f"  age:\n    - recipient: {key}\n      enc: {make_enc('dk')}\n"
        "  lastmodified: '2026-12-29T00:00:00Z'\n"
        "  mac: " + make_enc("mac") + "\n",
        encoding="utf-8",
    )
    meta = parse_encrypted_file(doc)
    assert meta is not None
    assert "password" in meta.plaintext_leaks
    assert any("iv must be 16 bytes" in defect for defect in meta.enc_defects)
    result = audit(tmp_path / "missing.sops.yaml", tmp_path)
    ids = {finding.rule_id for finding in result.findings}
    assert "SL-FILE-PLAINTEXT-LEAK" in ids
    assert "SL-FILE-ENC-DEFECT" in ids


def test_unquoted_timestamp_and_mac_defect(tmp_path) -> None:
    key = make_pq_recipient(32)
    cfg = tmp_path / ".sops.yaml"
    cfg.write_text(f"creation_rules:\n  - age: {key}\n", encoding="utf-8")
    doc = tmp_path / "secret.yaml"
    doc.write_text(
        "token: " + make_enc("t") + "\n"
        "sops:\n"
        f"  age:\n    - recipient: {key}\n      enc: {make_enc('dk')}\n"
        "  lastmodified: 2026-12-29T00:00:00Z\n"
        "  mac: not-encrypted\n",
        encoding="utf-8",
    )
    meta = parse_encrypted_file(doc)
    assert meta is not None and meta.lastmodified_is_timestamp
    ids = {finding.rule_id for finding in audit(cfg, tmp_path).findings}
    assert "SL-FILE-META-TIMESTAMP" in ids
    assert "SL-FILE-MAC-INVALID" in ids


def test_json_document_and_crypt_selector(tmp_path) -> None:
    key = make_pq_recipient(33)
    cfg = tmp_path / ".sops.yaml"
    cfg.write_text(f"creation_rules:\n  - encrypted_suffix: _secret\n    age: {key}\n", encoding="utf-8")
    doc = tmp_path / "config.json"
    doc.write_text(
        json.dumps(
            {
                "db_password_secret": make_enc("v"),
                "public_name": "plain-ok",
                "sops": {
                    "encrypted_suffix": "_secret",
                    "age": [{"recipient": key, "enc": make_enc("dk")}],
                    "lastmodified": "2026-12-29T00:00:00Z",
                    "mac": make_enc("mac"),
                },
            }
        ),
        encoding="utf-8",
    )
    meta = parse_encrypted_file(doc)
    assert meta is not None and meta.crypt_selector == "encrypted_suffix"
    assert meta.plaintext_leaks == ()
    assert should_be_encrypted(("db_password_secret",), "encrypted_suffix", "_secret")
    assert not should_be_encrypted(("public_name",), "encrypted_suffix", "_secret")
    assert audit(cfg, tmp_path).findings == []
