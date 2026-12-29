# baysoz-sopslattice

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-sopslattice/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-sopslattice/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://json.schemastore.org/sarif-2.1.0.json)
[![Baysöz Labs](https://img.shields.io/badge/maintainer-Bays%C3%B6z%20Labs-orange.svg)](mailto:baysozlabs@proton.me)

**Offline SOPS `.sops.yaml` creation-rule, Shamir quorum, recipient-drift and post-quantum age
migration oracle with deterministic adversarial witnesses and SARIF 2.1.0 CI gates.**

Maintained by **Baysöz Labs <baysozlabs@proton.me>** · https://github.com/yazilimbaysoz-svg/baysoz-sopslattice

## Why it exists

`getsops/sops` (24k stars) is the de facto standard for GitOps secret encryption, but its policy
surface has sharp edges: first-match-wins `creation_rules`, `filepath.Separator`-dependent
`path_regex` matching (POSIX vs Windows recipient drift), Shamir `key_groups` quorums,
`updatekeys` partial failures, unpinned `hc_vault_transit_uri` origins, and the 2026 migration
from legacy X25519 `age1...` recipients to post-quantum `age1pq1...` (MLKEM768-X25519).
`baysoz-sopslattice` verifies all of these offline — **no decryption keys, no network, no services**.

Full ecosystem evidence: [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Install

```bash
uv venv
uv pip install -e .
# or from PyPI-compatible wheel builds
uv pip install baysoz-sopslattice
```

Requires Python 3.13+. Runtime dependency: `PyYAML>=6.0.2`.

## Architecture

```
cli.py ──► config.py ──► keys.py (Bech32 + RFC 7748 X25519)
   │            │
   ├──► identity.py ──► quorum.py (Shamir reachability + minimal cut sets)
   ├──► metadata.py (ENC blobs, crypt selectors, plaintext leaks)
   └──► rules.py ──► report.py (text/JSON) ──► sarif.py (SARIF 2.1.0)
```

Module contracts: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Commands

```bash
sopslattice --version
sopslattice --help
sopslattice scan --config .sops.yaml --root . --format text
sopslattice scan --config .sops.yaml --root . --format sarif --output sops.sarif --require-pq
sopslattice resolve --config .sops.yaml --file secrets/prod.yaml
sopslattice reach --config .sops.yaml --file secrets/prod.yaml --identity operators.age
sopslattice keys --config .sops.yaml --format json
sopslattice pq --config .sops.yaml --root . --require-pq
sopslattice witness --config .sops.yaml --file secrets/prod.yaml
```

Policy limits (optional JSON): `allowed_vault_origins`, `allowed_kms_accounts`,
`allowed_kms_regions`, `require_pq` via `--policy policy.json`.

## Rule catalog

| Rule ID | Severity | Detects |
| --- | --- | --- |
| `SL-CFG-MALFORMED` | error | Invalid `.sops.yaml` YAML or root type |
| `SL-CFG-INVALID-RULE` | error | Invalid regex, threshold type, or key field |
| `SL-CFG-CRYPT-CONFLICT` | error | Multiple mutually exclusive crypt selectors |
| `SL-CFG-QUORUM-IMPOSSIBLE` | error | `shamir_threshold` > key group count |
| `SL-CFG-EMPTY-GROUP` | error | Key group with zero master keys |
| `SL-CFG-INVALID-KEY` | error | Bad age Bech32 checksum or unrecognized key URI |
| `SL-CFG-VAULT-UNPINNED` | error | Unpinned `hc_vault_transit_uri` origin |
| `SL-CFG-KMS-SCOPE` | error | AWS KMS ARN outside approved account/region |
| `SL-CFG-DUP-KEY` | warning | Duplicate canonical key across groups |
| `SL-CFG-PQ-LEGACY` | warning/error | Legacy non-PQ age/SSH recipient (`--require-pq` → error) |
| `SL-CFG-PQ-MIXED` | error | Hybrid PQ recipient mixed with non-PQ recipient |
| `SL-CFG-WIN-DIVERGENCE` | error | `path_regex` POSIX/Windows separator divergence |
| `SL-CFG-RULE-SHADOW` | warning | Unreachable creation rule shadowed by earlier rule |
| `SL-FILE-META-MISSING` | error | Missing/malformed `sops` metadata |
| `SL-FILE-META-TIMESTAMP` | error | Unquoted YAML `lastmodified` timestamp (SOPS 3.13) |
| `SL-FILE-MAC-INVALID` | error | Missing or malformed encrypted MAC |
| `SL-FILE-ENC-DEFECT` | error | Corrupted `ENC[AES256_GCM,...]` envelope |
| `SL-FILE-PLAINTEXT-LEAK` | error | Plaintext secret value in encrypted document |
| `SL-FILE-NO-RULE` | error | No matching creation rule for path |
| `SL-FILE-OVERBROAD` | error | Encrypted to unauthorized master key |
| `SL-FILE-DRIFT-RECIPIENT` | error | File recipients differ from `.sops.yaml` |
| `SL-FILE-DRIFT-QUORUM` | error | File Shamir threshold differs from policy |
| `SL-FILE-UNREACHABLE` | error | Operator identities cannot recover data key |
| `SL-FILE-PQ-LEGACY` | warning/error | Legacy non-PQ wrapped data key |
| `SL-FILE-PQ-MIXED` | error | File mixes PQ and non-PQ recipients |

## Real CLI output

```console
$ sopslattice --version
baysoz-sopslattice 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
```

```console
$ sopslattice resolve --config examples/.sops.yaml --file secrets/prod/db.yaml
baysoz-sopslattice resolve — Baysöz Labs <baysozlabs@proton.me>
file: secrets/prod/db.yaml
relative path: secrets/prod/db.yaml
creation rule: #0 path_regex='^secrets[\\\\/]prod[\\\\/].*\\.yaml$'
key groups: 2
effective threshold: 2-of-2
POSIX match: True; Windows match: True
windows_divergence: False
master keys:
  group[0]:
    - age-x25519 [legacy-non-pq] age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj valid=True
    - age-x25519 [legacy-non-pq] age1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc54sr4 valid=True
  group[1]:
    - age-x25519 [legacy-non-pq] age1qvqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq7j9xe2 valid=True
```

```console
$ sopslattice reach --config examples/.sops.yaml --file secrets/prod/db.yaml --from-metadata --available age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj --available age1qvqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq7j9xe2
baysoz-sopslattice reach — Baysöz Labs <baysozlabs@proton.me>
file: secrets/prod/db.yaml
recoverable: True
quorum: 2 key group(s) required
satisfied groups: [0, 1]
unsatisfied groups: []
proof: SOPS quorum 2-of-2 groups: satisfied=[0, 1], unsatisfied=[]; available_keys=2
minimal adversarial failure witnesses:
  1. revoke 1 identity key(s) to break the 2-of-2 Shamir quorum
     satisfied_groups_after_cut=1/2
     revoke: age1qvqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq7j9xe2
  2. revoke 1 identity key(s) to break the 2-of-2 Shamir quorum
     satisfied_groups_after_cut=1/2
     revoke: age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj
```

```console
$ sopslattice scan --config examples/.sops.yaml --root examples --format text --fail-on never
baysoz-sopslattice v1.0.0 — Baysöz Labs <baysozlabs@proton.me>
config: examples/.sops.yaml
root: examples
scanned: 2 encrypted file(s), 2 rule resolution(s)
findings: 2 error(s), 7 warning(s), 0 info

[ERROR  ] SL-CFG-WIN-DIVERGENCE examples/.sops.yaml:11
  SOPS uses filepath.Separator when matching creation_rules; on Windows a '/' regex silently skips the rule and selects the wrong recipients
  witness (path-separator-divergence): path_regex='^secrets/staging/.*\\.yaml$'; POSIX=True; Windows=False
  adversarial input: secrets\staging\example.yaml
  fix: Use platform-neutral path_regex such as '[\\/]' or '[secrets]' to avoid separator-dependent recipient drift

[ERROR  ] SL-FILE-PLAINTEXT-LEAK examples/secrets/staging/api.yaml:1
  value at api_token is not encrypted despite matching the active crypt selector
  witness (plaintext-leak): field=api_token; crypt_selector=unencrypted_suffix
  adversarial input: api_token
  fix: Remove the unencrypted value or fix the crypt selector and re-encrypt with sops -e -i

[WARNING] SL-CFG-PQ-LEGACY examples/.sops.yaml:6
  age-x25519 recipient age1zvkyg2lqzraa2lnjvq...exvn73equnujwj is vulnerable to harvest-now-decrypt-later; age 1.4 warns and future versions will block encryption
  witness (pq-legacy-key): posture=legacy-non-pq; recipient=age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj
  adversarial input: age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj
  fix: Migrate to age >= 1.4 post-quantum recipient (age1pq1) and re-encrypt all wrapped data keys

[WARNING] SL-CFG-PQ-LEGACY examples/.sops.yaml:6
  age-x25519 recipient age1zvkyg2lqzraa2lnjvq...exvn73equnujwj is vulnerable to harvest-now-decrypt-later; age 1.4 warns and future versions will block encryption
  witness (pq-legacy-key): posture=legacy-non-pq; recipient=age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj
  adversarial input: age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj
  fix: Migrate to age >= 1.4 post-quantum recipient (age1pq1) and re-encrypt all wrapped data keys

[WARNING] SL-CFG-PQ-LEGACY examples/.sops.yaml:7
  age-x25519 recipient age1qgqqqqqqqqqqqqqqqq...qqqqqqqqc54sr4 is vulnerable to harvest-now-decrypt-later; age 1.4 warns and future versions will block encryption
  witness (pq-legacy-key): posture=legacy-non-pq; recipient=age1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc54sr4
  adversarial input: age1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc54sr4
  fix: Migrate to age >= 1.4 post-quantum recipient (age1pq1) and re-encrypt all wrapped data keys

[WARNING] SL-CFG-PQ-LEGACY examples/.sops.yaml:7
  age-x25519 recipient age1qgqqqqqqqqqqqqqqqq...qqqqqqqqc54sr4 is vulnerable to harvest-now-decrypt-later; age 1.4 warns and future versions will block encryption
  witness (pq-legacy-key): posture=legacy-non-pq; recipient=age1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc54sr4
  adversarial input: age1qgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc54sr4
  fix: Migrate to age >= 1.4 post-quantum recipient (age1pq1) and re-encrypt all wrapped data keys

[WARNING] SL-CFG-PQ-LEGACY examples/.sops.yaml:9
  age-x25519 recipient age1qvqqqqqqqqqqqqqqqq...qqqqqqqq7j9xe2 is vulnerable to harvest-now-decrypt-later; age 1.4 warns and future versions will block encryption
  witness (pq-legacy-key): posture=legacy-non-pq; recipient=age1qvqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq7j9xe2
  adversarial input: age1qvqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq7j9xe2
  fix: Migrate to age >= 1.4 post-quantum recipient (age1pq1) and re-encrypt all wrapped data keys

[WARNING] SL-FILE-PQ-LEGACY examples/secrets/prod/db.yaml:1
  3 legacy recipient(s) wrap this file's data key
  witness (pq-legacy-key): recipients=['age1zvkyg2lqzraa2lnjvqej32nkuu0u', 'age1qgqqqqqqqqqqqqqqqqqqqqqqqqqq', 'age1qvqqqqqqqqqqqqqqqqqqqqqqqqqq']
  adversarial input: age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj
  fix: Migrate to age1pq1 recipients and run sops updatekeys / rotate

[WARNING] SL-FILE-PQ-LEGACY examples/secrets/staging/api.yaml:1
  1 legacy recipient(s) wrap this file's data key
  witness (pq-legacy-key): recipients=['age1zvkyg2lqzraa2lnjvqej32nkuu0u']
  adversarial input: age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj
  fix: Migrate to age1pq1 recipients and run sops updatekeys / rotate
```

## Library usage

```python
from sopslattice import PolicyLimits, audit, evaluate_reachability, parse_master_key, to_sarif

key = parse_master_key("age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj")
assert key.valid and key.posture.value == "legacy-non-pq"

result = audit(".sops.yaml", ".", limits=PolicyLimits(require_pq=False))
sarif = to_sarif(result)
```

## Quality gates

```bash
uv venv && uv pip install -e . && uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## License

MIT — Copyright (c) 2026 **Baysöz Labs <baysozlabs@proton.me>**. See [LICENSE](LICENSE).
