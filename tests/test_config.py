"""Baysöz Labs <baysozlabs@proton.me> — SOPS creation-rule resolution tests."""

from __future__ import annotations

from sopslattice.config import (
    effective_threshold,
    find_shadowed_rules,
    load_sops_config,
    parse_creation_rules,
    resolve_for_file,
)
from sopslattice.quorum import adversarial_path_witness

from .conftest import make_pq_recipient


def test_first_match_wins_and_catch_all(project) -> None:
    config, errors = load_sops_config(project / ".sops.yaml")
    assert not errors
    rules = parse_creation_rules(config)
    prod = resolve_for_file(rules, project / ".sops.yaml", "secrets/prod/db.yaml")
    assert prod is not None and prod.rule_index == 0
    assert prod.effective_threshold == 2
    assert len(prod.groups) == 3
    staging = resolve_for_file(rules, project / ".sops.yaml", "secrets/staging/api.yaml")
    assert staging is not None and staging.rule_index == 1
    other = resolve_for_file(rules, project / ".sops.yaml", "misc/values.yaml")
    assert other is not None and other.rule_index == 2 and other.path_regex == ""


def test_windows_separator_divergence_witness(tmp_path) -> None:
    cfg = tmp_path / ".sops.yaml"
    key = make_pq_recipient(7)
    cfg.write_text(
        f"creation_rules:\n  - path_regex: ^secrets/prod/.*\\.yaml$\n    age: {key}\n"
        f"  - path_regex: \"\"\n    age: {make_pq_recipient(8)}\n",
        encoding="utf-8",
    )
    rules = parse_creation_rules(load_sops_config(cfg)[0])
    resolved = resolve_for_file(rules, cfg, "secrets/prod/db.yaml")
    assert resolved is not None and resolved.posix_match and not resolved.windows_match
    assert resolved.windows_divergence
    witness = adversarial_path_witness(resolved.path_regex, resolved.relative_path)
    assert witness is not None
    assert witness.adversarial_input == "secrets\\prod\\db.yaml"
    assert witness.kind == "path-separator-divergence"


def test_shadowed_rules_and_crypt_conflict(tmp_path) -> None:
    cfg = tmp_path / ".sops.yaml"
    key = make_pq_recipient(11)
    cfg.write_text(
        "creation_rules:\n"
        f"  - path_regex: \"\"\n    encrypted_suffix: _enc\n    unencrypted_suffix: _plain\n    age: {key}\n"
        "  - path_regex: ^secrets/db\\.yaml$\n"
        f"    age: {key}\n",
        encoding="utf-8",
    )
    rules = parse_creation_rules(load_sops_config(cfg)[0])
    assert rules[0].crypt_rule_count == 2
    shadowed = find_shadowed_rules(rules)
    assert len(shadowed) == 1 and shadowed[0][0] == 1


def test_key_groups_merge_flattening(tmp_path) -> None:
    cfg = tmp_path / ".sops.yaml"
    k1, k2, k3 = make_pq_recipient(21), make_pq_recipient(22), make_pq_recipient(23)
    cfg.write_text(
        "creation_rules:\n"
        "  - key_groups:\n"
        f"      - merge: [{{age: {k1}}}, {{age: {k2}}}]\n"
        f"      - age: {k3}\n"
        "    shamir_threshold: 2\n",
        encoding="utf-8",
    )
    rules = parse_creation_rules(load_sops_config(cfg)[0])
    assert len(rules) == 1
    assert len(rules[0].groups) == 2
    assert len(rules[0].groups[0].keys) == 2
    assert effective_threshold(rules[0].groups, 2) == 2
    assert effective_threshold(rules[0].groups, 0) == 2
