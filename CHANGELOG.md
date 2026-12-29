# Changelog — Baysöz Labs <baysozlabs@proton.me>

## 1.0.0 (2026-12-29)
- Initial release of `baysoz-sopslattice`, the offline SOPS creation-rule, Shamir quorum,
  recipient-drift and post-quantum age migration oracle.
- Bech32 checksum verification for `age`, `age1pq`, `age1tag`, `age1tagpq`, plus pure-Python
  RFC 7748 X25519 age identity derivation.
- Exact SOPS first-match-wins rule resolution, `key_groups.merge` flattening, Shamir quorum
  evaluation, and inclusion-minimal adversarial identity-loss witnesses.
- POSIX/Windows `path_regex` separator divergence detection and concrete path witnesses.
- Encrypted-file metadata replay: `ENC[AES256_GCM,...]` structural checks, plaintext secret
  leak detection, recipient/quorum drift, unquoted YAML timestamp detection.
- Six CLI commands (`scan`, `resolve`, `reach`, `keys`, `pq`, `witness`) with deterministic
  text, JSON, and SARIF 2.1.0 output.

---
Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-sopslattice
