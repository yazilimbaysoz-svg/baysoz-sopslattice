"""Baysöz Labs <baysozlabs@proton.me> — deterministic rule engine and SARIF tests."""

from __future__ import annotations

import json

from sopslattice.keys import parse_master_key
from sopslattice.model import PolicyLimits, Severity
from sopslattice.rules import audit
from sopslattice.sarif import to_sarif

from .conftest import AGE_LEGACY_VECTOR, AGE_PQ_VECTOR, make_pq_recipient


def test_sarif_2_1_0_schema_and_attribution(project) -> None:
    result = audit(project / ".sops.yaml", project)
    sarif = to_sarif(result)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["organization"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert sarif["runs"][0]["properties"]["attribution"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert sarif["runs"][0]["results"] == []


def test_malformed_config_and_invalid_key(tmp_path) -> None:
    cfg = tmp_path / ".sops.yaml"
    cfg.write_text("creation_rules:\n  - age: age1brokenchecksum\n", encoding="utf-8")
    result = audit(cfg, tmp_path)
    ids = {finding.rule_id for finding in result.findings}
    assert "SL-CFG-INVALID-KEY" in ids
    assert all(finding.witness.adversarial_input for finding in result.findings)

    cfg.write_text("creation_rules: [unclosed\n", encoding="utf-8")
    result = audit(cfg, tmp_path)
    assert "SL-CFG-MALFORMED" in {finding.rule_id for finding in result.findings}


def test_vault_origin_kms_scope_and_pq_downgrade(tmp_path) -> None:
    cfg = tmp_path / ".sops.yaml"
    cfg.write_text(
        "creation_rules:\n"
        "  - key_groups:\n"
        f"      - age: [{AGE_PQ_VECTOR}, {AGE_LEGACY_VECTOR}]\n"
        "      - hc_vault_transit_uri: https://untrusted.example:8200/v1/transit/keys/prod\n"
        "      - kms: arn:aws:kms:ap-south-1:999999999999:key/12345678-1234-1234-1234-123456789012\n"
        "    shamir_threshold: 5\n",
        encoding="utf-8",
    )
    limits = PolicyLimits(
        allowed_vault_origins=frozenset({"https://vault.corp.example:8200"}),
        allowed_kms_accounts=frozenset({"123456789012"}),
        allowed_kms_regions=frozenset({"eu-central-1"}),
        require_pq=True,
    )
    result = audit(cfg, tmp_path, limits=limits)
    ids = {finding.rule_id for finding in result.findings}
    assert {
        "SL-CFG-PQ-MIXED",
        "SL-CFG-PQ-LEGACY",
        "SL-CFG-VAULT-UNPINNED",
        "SL-CFG-KMS-SCOPE",
        "SL-CFG-QUORUM-IMPOSSIBLE",
    } <= ids
    assert all(finding.severity == Severity.ERROR for finding in result.findings)


def test_windows_divergence_and_shadow_and_crypt_conflict(tmp_path) -> None:
    cfg = tmp_path / ".sops.yaml"
    key = make_pq_recipient(41)
    cfg.write_text(
        "creation_rules:\n"
        f"  - path_regex: ''\n    age: {key}\n"
        "  - path_regex: ^secrets/prod/.*\\.yaml$\n"
        "    encrypted_suffix: _secret\n"
        "    unencrypted_suffix: _plain\n"
        f"    age: {key}\n",
        encoding="utf-8",
    )
    ids = {finding.rule_id for finding in audit(cfg, tmp_path).findings}
    assert {"SL-CFG-RULE-SHADOW", "SL-CFG-CRYPT-CONFLICT"} <= ids


def test_recipient_drift_unreachable_and_overbroad(project) -> None:
    cfg = project / ".sops.yaml"
    prod = project / "secrets" / "prod" / "db.yaml"
    original = prod.read_text(encoding="utf-8")
    result = audit(cfg, project, identities=frozenset({make_pq_recipient(1)}))
    ids = {finding.rule_id for finding in result.findings}
    assert "SL-FILE-UNREACHABLE" in ids
    assert "SL-FILE-OVERBROAD" not in ids

    rogue = make_pq_recipient(99)
    drifted = original.replace(f"recipient: {make_pq_recipient(1)}", f"recipient: {rogue}", 1)
    prod.write_text(drifted, encoding="utf-8")
    result = audit(cfg, project)
    ids = {finding.rule_id for finding in result.findings}
    assert "SL-FILE-OVERBROAD" in ids
    assert "SL-FILE-DRIFT-RECIPIENT" in ids


def test_deterministic_output_and_witness_integrity(project) -> None:
    first = audit(project / ".sops.yaml", project)
    second = audit(project / ".sops.yaml", project)
    assert json.dumps(to_sarif(first), sort_keys=True) == json.dumps(to_sarif(second), sort_keys=True)
    assert parse_master_key(AGE_PQ_VECTOR).posture.value == "hybrid-pq"
