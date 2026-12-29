# Security Policy — Baysöz Labs <baysozlabs@proton.me>

## Scope
`baysoz-sopslattice` is an offline static analysis and verification tool for SOPS
configuration and encrypted-file metadata. It is designed to run in untrusted CI
environments without secrets.

## Threat model
- **Input trust boundary:** `.sops.yaml`, encrypted YAML/JSON documents, operator identity
  files, and JSON policy limits are untrusted. All YAML is parsed with `yaml.safe_load`;
  inputs are size-bounded; no shell commands, network calls, or dynamic imports are used.
- **Secret hygiene:** Private age identities (`AGE-SECRET-KEY-1...`) are used solely to derive
  public recipients in memory via RFC 7748 X25519; private key bytes are never logged,
  serialized, or written to findings.
- **Denial of service:** Regex evaluation is bounded by file caps and a 5,000-file discovery
  limit. Query regexes are parsed and invalid patterns are reported as findings.

## Reporting
Report vulnerabilities privately to **baysozlabs@proton.me**. Do not open public issues for
exploitable vulnerabilities. Include a minimal reproducer and affected version.

## Supported versions
Only the latest `1.x` release receives security fixes.

---
Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-sopslattice
