# Architecture — Baysöz Labs <baysozlabs@proton.me>

## Module topology

```
src/sopslattice/
├── __init__.py     public API + attribution
├── __main__.py     python -m sopslattice
├── cli.py          argparse commands: scan, resolve, reach, keys, pq, witness
├── model.py        frozen domain dataclasses, Severity/KeyKind/QuantumPosture enums
├── keys.py         Bech32 (BIP-173), RFC 7748 X25519 pubkey derivation, SOPS key parsing,
│                   ENC[AES256_GCM,...] structural validation
├── config.py       safe YAML loading, first-match-wins creation_rules, key_groups.merge,
│                   POSIX/Windows separator divergence, literal-prefix shadow probes
├── identity.py     operator identity resolution (AGE-SECRET-KEY-1 -> age1..., recipients, ARNs)
├── metadata.py     encrypted YAML/JSON sops metadata extraction, crypt selector replay,
│                   plaintext-secret leak detection, unquoted timestamp detection
├── quorum.py       exact SOPS Shamir reachability and minimal adversarial cut sets
├── rules.py        deterministic rule engine (24 stable SL-* IDs) + file discovery
├── policy.py       optional JSON policy limits (Vault origins, KMS scope, PQ gate)
├── report.py       text/JSON renderers
└── sarif.py        SARIF 2.1.0 emitter
```

## Core formal model

A SOPS **master key** is parsed into a canonical identity `(kind, normalized_id, posture, origin)`.
age recipients are verified with real Bech32 checksum validation (`BECH32_CONST = 1`) and
payload-length checks derived from C2SP age v1:

- `age` → 32-byte X25519, `legacy-non-pq`
- `age1pq` → 1216-byte MLKEM768-X25519, `hybrid-pq`
- `age1tag` → 33-byte P-256, `legacy-non-pq`
- `age1tagpq` → 1249-byte MLKEM768-P256, `hybrid-pq`
- `AGE-SECRET-KEY-` → 32-byte X25519 scalar; public recipient derived with pure-Python
  RFC 7748 Montgomery ladder (verified against the C2SP age spec test vector)

A **creation rule** resolves to a family of key groups `G_0..G_{n-1}` and threshold `T`:
`T = 1` if `n <= 1`, else `T = shamir_threshold` when positive, otherwise `n`.
Given an operator identity set `A`, the data key is recoverable iff at least `T` distinct
groups contain a member of `A` (SOPS `Metadata.GetDataKeyWithKeyServicesContext`).

**Adversarial cut sets.** For `s` currently satisfied groups, every combination of
`s - T + 1` satisfied groups defines an inclusion-minimal identity-removal set equal to the
union of available keys in those groups. Removing that set drives satisfied groups below `T`.
This gives machine-checkable witnesses for availability incidents.

**Divergence witness.** SOPS matches `path_regex` against the config-relative path using
`filepath.Separator`. For a candidate relative path `p`, evaluating the regex on `p` and on
`p.replace("/", "\\")` yields a concrete POSIX/Windows divergence witness when the boolean
results differ.

## Security boundaries

- `yaml.safe_load` only; no arbitrary code execution, no `subprocess`, no network I/O.
- File size caps: 2 MiB config, 4 MiB encrypted document, 1 MiB identity file, 5,000 files.
- Findings carry adversarial witnesses and remediation hints but never print secret values
  or private identity material.

## Determinism

All output is sorted by severity, rule ID, path, line, and witness evidence. No timestamps,
randomness, or environment-dependent paths leak into reports. SARIF output is stable for CI
diffing.

---
Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-sopslattice
