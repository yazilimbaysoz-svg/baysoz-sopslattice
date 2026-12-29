"""Baysöz Labs <baysozlabs@proton.me> — CLI contract and live adversarial tests."""

from __future__ import annotations

import json

import pytest

from sopslattice.cli import build_parser, main

from .conftest import make_pq_recipient


def test_version_and_help_attribution(capsys) -> None:
    parser = build_parser()
    assert "Baysöz Labs <baysozlabs@proton.me>" in parser.epilog
    for name in ("scan", "resolve", "reach", "keys", "pq", "witness"):
        sub = parser._subparsers._group_actions[0].choices[name]  # type: ignore[attr-defined]
        assert "Baysöz Labs <baysozlabs@proton.me>" in sub.epilog
        assert "Baysöz Labs <baysozlabs@proton.me>" in sub.description
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "Baysöz Labs <baysozlabs@proton.me>" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "Baysöz Labs <baysozlabs@proton.me>" in capsys.readouterr().out


def test_scan_clean_and_sarif(project, capsys, tmp_path) -> None:
    cfg = str(project / ".sops.yaml")
    root = str(project)
    assert main(["scan", "--config", cfg, "--root", root, "--require-pq"]) == 0
    out = capsys.readouterr().out
    assert "PASS: zero findings" in out
    assert "Baysöz Labs <baysozlabs@proton.me>" in out

    sarif_path = tmp_path / "out.sarif"
    assert main(["scan", "--config", cfg, "--root", root, "--format", "sarif", "--output", str(sarif_path)]) == 0
    doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["organization"] == "Baysöz Labs <baysozlabs@proton.me>"

    assert main(["scan", "--config", cfg, "--root", root, "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["attribution"] == "Baysöz Labs <baysozlabs@proton.me>"
    assert payload["counts"]["error"] == 0


def test_scan_fails_on_adversarial_config(tmp_path, capsys) -> None:
    cfg = tmp_path / ".sops.yaml"
    cfg.write_text(
        "creation_rules:\n"
        "  - path_regex: ^secrets/prod/.*\\.yaml$\n"
        "    age: age1broken\n"
        "  - path_regex: \"\"\n"
        "    age: age1broken2\n",
        encoding="utf-8",
    )
    assert main(["scan", "--config", str(cfg), "--root", str(tmp_path)]) == 1
    text = capsys.readouterr().out
    assert "SL-CFG-INVALID-KEY" in text
    assert "SL-CFG-WIN-DIVERGENCE" in text
    assert main(["scan", "--config", str(cfg), "--root", str(tmp_path), "--fail-on", "never"]) == 0


def test_resolve_reach_keys_witness_and_pq(project, capsys) -> None:
    cfg = str(project / ".sops.yaml")
    file = "secrets/prod/db.yaml"
    assert main(["resolve", "--config", cfg, "--file", file, "--format", "json"]) == 0
    resolved = json.loads(capsys.readouterr().out)
    assert resolved["resolved"]["rule_index"] == 0
    assert resolved["attribution"] == "Baysöz Labs <baysozlabs@proton.me>"

    k1 = make_pq_recipient(1)
    k3 = make_pq_recipient(3)
    assert main(["reach", "--config", cfg, "--file", file, "--available", k1, "--available", k3]) == 0
    reach = capsys.readouterr().out
    assert "recoverable: True" in reach
    assert "minimal adversarial failure witnesses" in reach

    assert main(["reach", "--config", cfg, "--file", file, "--from-metadata", "--available", k1]) == 1
    assert "recoverable: False" in capsys.readouterr().out

    assert main(["keys", "--config", cfg, "--format", "json"]) == 0
    keys = json.loads(capsys.readouterr().out)
    assert keys["count"] == 4
    assert all(item["posture"] == "hybrid-pq" for item in keys["keys"])

    assert main(["witness", "--config", cfg, "--file", file, "--format", "json"]) == 0
    witnesses = json.loads(capsys.readouterr().out)
    assert witnesses["witness_count"] == 3
    assert witnesses["attribution"] == "Baysöz Labs <baysozlabs@proton.me>"

    assert main(["pq", "--config", cfg, "--root", str(project), "--require-pq", "--format", "json"]) == 0
    pq = json.loads(capsys.readouterr().out)
    assert pq["compatibility_matrix"][0]["component"] == "age"
