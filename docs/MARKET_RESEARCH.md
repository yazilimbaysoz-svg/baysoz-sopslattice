# Market Research — Baysöz Labs <baysozlabs@proton.me>

Project: **baysoz-sopslattice** (`devops-platform`)

## 1. Ecosystem signal (live GitHub mining, December 2026)

`gh search repos` and `gh search issues` were mined across the CNCF secrets/platform ecosystem. The
relevant high-star production projects are actively maintained in late December 2026:

| Project | Stars | Last push | Relevance |
| --- | ---: | --- | --- |
| `getsops/sops` | 24,173 | 2026-12-28 | Defining multi-master-key file encryption standard; CNCF Sandbox |
| `argoproj/argo-cd` | 24,945 | 2026-12-28 | GitOps delivery of SOPS-encrypted manifests |
| `cilium/cilium` | 26,082 | 2026-12-27 | Identity/network plinth for cluster secrets |
| `openbao/openbao` | 9,887 | 2026-12-28 | Alternative secret backend; migration pressure on SOPS |
| `external-secrets/external-secrets` | 7,039 | 2026-12-28 | Secret synchronization into Kubernetes |
| `Mic92/sops-nix` | 3,369 | 2026-12-27 | Declarative SOPS + age identity deployment |
| `onedr0p/cluster-template` | 2,854 | 2026-12-28 | Reference GitOps cluster using SOPS + age + Flux |
| `jkroepke/helm-secrets` | 2,050 | 2026-12-25 | SOPS-backed Helm release secrets |

The **100 previously published Baysöz Labs repositories** (audited from
`existing-repos.json`) cover Kubernetes admission/RBAC/network policy, OTLP/Prometheus
conformance, GitHub Actions trust boundaries, VEX/SBOM/CBOM, post-quantum *inventory*
(`baysoz-pqgate`), and Terraform blast radius. None of them audit SOPS `.sops.yaml`
creation-rule resolution, master-key Shamir quorum algebra, encrypted-file recipient drift,
or post-quantum age recipient migration. This is a distinct, high-value gap.

## 2. Concrete 2026 pain points from live open issues

1. **Windows path-separator recipient drift** — `getsops/sops#2378`
   ("`creation_rules path_regex` not matched against forward-slash paths on Windows") and
   `DevSecNinja/truenas-apps#1713`
   ("Windows `sops.exe` skips path-prefixed `.sops.yaml` rules and silently picks the wrong recipients").
   `config.parseCreationRuleForFile` trims the config directory using `filepath.Separator`,
   so a POSIX `path_regex` silently misses on Windows and falls through to a catch-all rule
   with different master keys. That is a **confidentiality failure**, not a lint warning.
2. **Post-quantum age migration urgency** — `FiloSottile/age` README warns that age 1.4.0
   emits warnings on legacy X25519 keys and future versions will block encrypting with them;
   C2SP age v1 defines `age1pq` (MLKEM768-X25519, X-Wing), `age1tag` (P-256), and
   `age1tagpq` (MLKEM768-P256), and explicitly states that the same file SHOULD NOT be
   encrypted to both a hybrid PQ recipient and a non-PQ recipient. Live operator issues
   confirm active migrations: `tfwe/pi-nixos#86`, `DevSecNinja/truenas-apps#1554`,
   `stubbedev/dotfiles` (age recipients migration), `sspeaks/nixos-config` (age1pq).
3. **Untrusted Vault Transit origin** — `Trac-Systems/intercom-kempt` open finding on
   unpinned `hc_vault_transit_uri`: SOPS sends the base64-encoded data key to the configured
   host, so an unpinned host becomes a plaintext data-key exfiltration endpoint.
4. **Failed in-place key rotation** — `getsops/sops#2359` ("Preserve the original encrypted
   file if `updatekeys` or `rotate --in-place` fails to save") and `getsops/sops#2288`
   ("Add a dry-run validation command for encrypted files"). Fleet-wide recipient drift is
   invisible until an operator tries to decrypt during an incident.
5. **SOPS 3.13 metadata decode** — `getsops/sops#2368` ("unquoted lastmodified/created_at
   in YAML metadata fail to decode"). Unquoted timestamps decode as `datetime` objects,
   breaking strict string metadata parsers.
6. **Regex footguns** — `getsops/sops#2375` (`path_regex` list support), `getsops/sops#2254`
   (subcommand option shadowing), and SOPS `shouldBeEncrypted` treating invalid encryption
   regexes as never-match, which can silently leave secrets in plaintext.

## 3. Why a deep offline oracle is the right product

- **No key material, no network, no services.** SOPS metadata, `.sops.yaml`, and age
  recipient strings are public by design. Determining whether the declared recipient lattice
  is internally consistent, reachable by a given operator identity set, post-quantum clean,
  and free of separator/path drift requires *zero* decryption.
- **Exact upstream semantics.** Resolution is first-match-wins on the config-relative path;
  key groups implement SOPS Shamir secret sharing (`shamir_threshold` groups required when
  more than one group exists, otherwise any single key); `merge` is flattened recursively;
  CSV and list key fields are both accepted; crypt selector exclusivity and `shouldBeEncrypted`
  component matching mirror `getsops/sops` source.
- **Adversarial witnesses, not generic lint.** Every finding carries a concrete adversarial
  input: the exact path that triggers Windows/POSIX divergence, the exact canonical identities
  whose loss breaks a Shamir quorum, and the exact out-of-policy recipient that drifts.
- **CI-native enforcement.** Deterministic text/JSON/SARIF 2.1.0 outputs and stable rule IDs
  let platform teams gate GitOps PRs without running `sops` or holding production keys in CI.

## 4. Non-goals

Not a secrets manager, not a decryption engine, not an age/PGP implementation, and not a
replacement for `sops`. It is the independent verification plane for SOPS policy and
recipient topology.

---
Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-sopslattice
