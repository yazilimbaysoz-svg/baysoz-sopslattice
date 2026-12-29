# PLAN — Baysöz Labs <baysozlabs@proton.me>

## Phase 1 — Research and specification (complete)
- Mine 100 prior Baysöz Labs repositories and live GitHub trend/issue signals.
- Pin upstream SOPS config resolution, Shamir quorum, crypt selector, and C2SP age v1 PQ specs.

## Phase 2 — Core library (complete)
- Implement Bech32 checksum + X25519 identity derivation, key classification, config algebra,
  encrypted-file metadata replay, quorum cut sets, deterministic rules, and SARIF 2.1.0.

## Phase 3 — Enterprise packaging and gates (complete)
- Provide `pyproject.toml`, MIT `LICENSE`, `README.md`, `SECURITY.md`, `CHANGELOG.md`,
  `PLAN.md`, `docs/MARKET_RESEARCH.md`, `docs/ARCHITECTURE.md`, `.github/workflows/ci.yml`.
- Enforce `uv venv`, `uv pip install -e .`, `pytest -q`, `ruff check --select E,F,W,S,B .`,
  and `semgrep --config p/default --error .` with zero findings.

## Phase 4 — Supreme Grand Jury Tribunal (complete before release)
- Execute every CLI subcommand against real adversarial fixtures: Windows path divergence,
  legacy X25519 mixing with `age1pq`, invalid Bech32 checksum, unpinned Vault Transit origin,
  Shamir quorum collapse, recipient drift, plaintext secret leak, malformed ENC envelope,
  and unquoted YAML timestamp metadata.
- Require unanimous PASS with no stubs, no placeholders, and verified SARIF 2.1.0 structure.

## Phase 5 — Publication
- Publish public repository under `yazilimbaysoz-svg` with crisp description and topics.
- Write strictly valid JSON result to the showcase workspace.

---
Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-sopslattice
