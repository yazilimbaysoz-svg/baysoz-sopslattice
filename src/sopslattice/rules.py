"""Baysöz Labs <baysozlabs@proton.me> — deterministic SOPS lattice rule engine."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .config import find_shadowed_rules, load_sops_config, parse_creation_rules, resolve_for_file
from .metadata import parse_encrypted_file
from .model import (
    AuditResult,
    EncryptedMetadata,
    Finding,
    KeyKind,
    KeyGroupSpec,
    MasterKey,
    PolicyLimits,
    QuantumPosture,
    ResolvedPolicy,
    Severity,
    Witness,
)
from .quorum import adversarial_path_witness, evaluate_reachability

ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
VERSION = "1.0.0"
MAX_SCAN_FILES = 5000
SKIP_DIRS = {".git", ".venv", "__pycache__", "node_modules", ".mypy_cache", ".ruff_cache", ".pytest_cache"}
CANDIDATE_SUFFIXES = {".yaml", ".yml", ".json", ".env", ".ini"}


def _line_of(text: str, needle: str, default: int = 1) -> int:
    if not needle:
        return default
    for idx, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return idx
    return default


def _finding(
    rule_id: str,
    severity: Severity,
    title: str,
    path: str,
    line: int,
    message: str,
    witness: Witness,
    remediation: str,
    cwe: str,
    tags: tuple[str, ...] = (),
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title=title,
        path=path,
        line=line,
        message=message,
        witness=witness,
        remediation=remediation,
        cwe=cwe,
        tags=tags,
    )


def _key_witness(key: MasterKey, context: str) -> Witness:
    return Witness(
        kind="malformed-key",
        summary=f"invalid master key in {context}",
        evidence=key.error,
        adversarial_input=key.raw,
    )


def _check_vault_origin(key: MasterKey, limits: PolicyLimits, path: str, line: int) -> Finding | None:
    if key.kind != KeyKind.VAULT_TRANSIT or not limits.allowed_vault_origins:
        return None
    if key.origin in limits.allowed_vault_origins:
        return None
    return _finding(
        "SL-CFG-VAULT-UNPINNED",
        Severity.ERROR,
        "Vault Transit origin is not pinned to an approved host",
        path,
        line,
        f"{key.raw} sends the base64-encoded data key to unpinned origin {key.origin}",
        Witness(
            kind="untrusted-origin",
            summary="plaintext data key wrapped by unapproved Vault Transit host",
            evidence=f"origin={key.origin}; allowed={sorted(limits.allowed_vault_origins)}",
            adversarial_input=key.raw,
        ),
        "Pin hc_vault_transit_uri to an approved Vault origin in policy limits",
        "CWE-918",
        ("vault", "ssrf"),
    )


def _check_kms_scope(key: MasterKey, limits: PolicyLimits, path: str, line: int) -> Finding | None:
    if key.kind != KeyKind.AWS_KMS:
        return None
    match = re.match(r"^arn:[^:]+:kms:([^:]+):(\d{12}):key/", key.raw.strip())
    if not match:
        return None
    region, account = match.group(1), match.group(2)
    account_bad = limits.allowed_kms_accounts and account not in limits.allowed_kms_accounts
    region_bad = limits.allowed_kms_regions and region not in limits.allowed_kms_regions
    if not (account_bad or region_bad):
        return None
    return _finding(
        "SL-CFG-KMS-SCOPE",
        Severity.ERROR,
        "AWS KMS key outside approved account or region boundary",
        path,
        line,
        f"KMS ARN {key.raw} violates configured account/region allowlist",
        Witness(
            kind="scope-violation",
            summary="cross-account or cross-region KMS wrapping",
            evidence=f"account={account}; region={region}",
            adversarial_input=key.raw,
        ),
        "Restrict creation_rules to approved KMS ARNs or update policy limits",
        "CWE-284",
        ("kms",),
    )


def _pq_severity(limits: PolicyLimits) -> Severity:
    return Severity.ERROR if limits.require_pq else Severity.WARNING


def _config_findings(
    config_path: Path,
    config_text: str,
    config: dict[str, Any],
    rules: list[Any],
    limits: PolicyLimits,
    findings: list[Finding],
) -> None:
    path = str(config_path)
    for rule in rules:
        for error in rule.errors:
            findings.append(
                _finding(
                    "SL-CFG-INVALID-RULE",
                    Severity.ERROR,
                    "Invalid SOPS creation rule",
                    path,
                    _line_of(config_text, rule.path_regex),
                    f"creation_rules[{rule.index}]: {error}",
                    Witness(
                        kind="invalid-rule",
                        summary="SOPS would reject or silently misapply this rule",
                        evidence=error,
                        adversarial_input=rule.path_regex or f"creation_rules[{rule.index}]",
                    ),
                    "Correct the malformed creation_rule field",
                    "CWE-20",
                )
            )
        if rule.crypt_rule_count > 1:
            findings.append(
                _finding(
                    "SL-CFG-CRYPT-CONFLICT",
                    Severity.ERROR,
                    "Conflicting encryption selectors in one creation rule",
                    path,
                    _line_of(config_text, rule.path_regex),
                    f"creation_rules[{rule.index}] sets {rule.crypt_rule_count} crypt selectors",
                    Witness(
                        kind="crypt-conflict",
                        summary="SOPS refuses to load a rule with multiple crypt selectors",
                        evidence=f"selectors={[k for k in rule.raw if 'suffix' in k or 'regex' in k]}",
                        adversarial_input=rule.path_regex or f"creation_rules[{rule.index}]",
                    ),
                    "Keep exactly one of encrypted_suffix, unencrypted_suffix, encrypted_regex, or unencrypted_regex",
                    "CWE-1188",
                )
            )
        if len(rule.groups) > 0 and rule.shamir_threshold > len(rule.groups):
            findings.append(
                _finding(
                    "SL-CFG-QUORUM-IMPOSSIBLE",
                    Severity.ERROR,
                    "Shamir threshold exceeds available key groups",
                    path,
                    _line_of(config_text, "shamir_threshold"),
                    (
                        f"creation_rules[{rule.index}] requires {rule.shamir_threshold} groups "
                        f"but defines {len(rule.groups)}"
                    ),
                    Witness(
                        kind="quorum-unsatisfiable",
                        summary="data key can never be recovered under this rule",
                        evidence=f"threshold={rule.shamir_threshold}; groups={len(rule.groups)}",
                        adversarial_input=f"shamir_threshold: {rule.shamir_threshold}",
                    ),
                    "Set shamir_threshold <= number of key_groups",
                    "CWE-1188",
                )
            )
        for group in rule.groups:
            if not group.keys:
                findings.append(
                    _finding(
                        "SL-CFG-EMPTY-GROUP",
                        Severity.ERROR,
                        "Empty SOPS key group",
                        path,
                        _line_of(config_text, "key_groups"),
                        f"creation_rules[{rule.index}] key_groups[{group.index}] contains no master keys",
                        Witness(
                            kind="empty-key-group",
                            summary="SOPS aborts encryption on an empty key group",
                            evidence=f"rule={rule.index} group={group.index}",
                            adversarial_input=f"creation_rules[{rule.index}].key_groups[{group.index}]",
                        ),
                        "Populate the key group or remove it",
                        "CWE-1188",
                    )
                )
            non_pq = [key for key in group.keys if key.posture == QuantumPosture.LEGACY_NON_PQ]
            pq = [key for key in group.keys if key.posture == QuantumPosture.HYBRID_PQ]
            if pq and non_pq:
                findings.append(
                    _finding(
                        "SL-CFG-PQ-MIXED",
                        Severity.ERROR,
                        "Post-quantum recipient mixed with non-PQ recipient in one key group",
                        path,
                        _line_of(config_text, "age:"),
                        "age v1 forbids mixing MLKEM768-X25519 with legacy X25519/SSH recipients; "
                        "the non-PQ stanza downgrades harvest-now-decrypt-later resistance",
                        Witness(
                            kind="pq-downgrade",
                            summary="legacy recipient enables future retrospective decryption",
                            evidence=f"pq={[k.short for k in pq]}; legacy={[k.short for k in non_pq]}",
                            adversarial_input=non_pq[0].raw,
                        ),
                        "Use only age1pq1 (or age1tagpq) recipients in PQ key groups",
                        "CWE-327",
                        ("post-quantum", "age"),
                    )
                )
        for key in rule.keys:
            line = _line_of(config_text, key.raw) if key.raw else _line_of(config_text, rule.path_regex)
            if not key.valid:
                findings.append(
                    _finding(
                        "SL-CFG-INVALID-KEY",
                        Severity.ERROR,
                        "Malformed SOPS master key identifier",
                        path,
                        line,
                        f"creation_rules[{rule.index}]: {key.error}",
                        _key_witness(key, f"creation_rules[{rule.index}]"),
                        "Replace with a valid age recipient, KMS ARN, or Vault Transit URI",
                        "CWE-20",
                    )
                )
            vault_finding = _check_vault_origin(key, limits, path, line)
            if vault_finding:
                findings.append(vault_finding)
            kms_finding = _check_kms_scope(key, limits, path, line)
            if kms_finding:
                findings.append(kms_finding)
            if key.posture == QuantumPosture.LEGACY_NON_PQ:
                findings.append(
                    _finding(
                        "SL-CFG-PQ-LEGACY",
                        _pq_severity(limits),
                        "Legacy non-post-quantum age recipient in creation rule",
                        path,
                        line,
                        f"{key.kind.value} recipient {key.short} is vulnerable to harvest-now-decrypt-later; "
                        "age 1.4 warns and future versions will block encryption",
                        Witness(
                            kind="pq-legacy-key",
                            summary="non-PQ wrapped data key exposed to future cryptanalysis",
                            evidence=f"posture={key.posture.value}; recipient={key.canonical}",
                            adversarial_input=key.raw,
                        ),
                        "Migrate to age >= 1.4 post-quantum recipient (age1pq1) and re-encrypt all wrapped data keys",
                        "CWE-327",
                        ("post-quantum", "migration"),
                    )
                )
        canonical = [key.canonical for key in rule.keys if key.valid and key.canonical]
        if len(canonical) != len(set(canonical)):
            dupes = sorted({item for item in canonical if canonical.count(item) > 1})
            findings.append(
                _finding(
                    "SL-CFG-DUP-KEY",
                    Severity.WARNING,
                    "Duplicate canonical master key in one creation rule",
                    path,
                    _line_of(config_text, dupes[0]),
                    f"master key appears more than once: {', '.join(dupes)}",
                    Witness(
                        kind="duplicate-key",
                        summary="duplicate shares do not increase Shamir availability or entropy",
                        evidence=f"duplicates={dupes}",
                        adversarial_input=dupes[0],
                    ),
                    "Deduplicate recipients across key_groups",
                    "CWE-1188",
                )
            )
        if rule.path_regex and rule.path_regex != "":
            divergence = adversarial_path_witness(rule.path_regex)
            if divergence:
                findings.append(
                    _finding(
                        "SL-CFG-WIN-DIVERGENCE",
                        Severity.ERROR,
                        "path_regex matches POSIX but not Windows separator paths",
                        path,
                        _line_of(config_text, rule.path_regex),
                        "SOPS uses filepath.Separator when matching creation_rules; on Windows a '/' regex "
                        "silently skips the rule and selects the wrong recipients",
                        divergence,
                        "Use platform-neutral path_regex such as '[\\\\/]' or '[secrets]' "
                        "to avoid separator-dependent recipient drift",
                        "CWE-706",
                        ("windows", "recipient-drift"),
                    )
                )
    for shadowed_idx, witness_path, reason in find_shadowed_rules(rules):
        findings.append(
            _finding(
                "SL-CFG-RULE-SHADOW",
                Severity.WARNING,
                "Unreachable creation rule shadowed by an earlier rule",
                path,
                _line_of(config_text, rules[shadowed_idx].path_regex),
                f"creation_rules[{shadowed_idx}] can never be selected: {reason}",
                Witness(
                    kind="shadowed-rule",
                    summary="first-match-wins resolution bypasses intended recipient policy",
                    evidence=f"rule={shadowed_idx}; reason={reason}",
                    adversarial_input=witness_path,
                ),
                "Order creation_rules from most specific to least specific and place catch-all last",
                "CWE-1188",
            )
        )


def _metadata_groups_as_specs(meta: EncryptedMetadata) -> tuple[KeyGroupSpec, ...]:
    return tuple(
        KeyGroupSpec(
            index=idx,
            keys=tuple(
                MasterKey(
                    raw=entry.raw,
                    canonical=entry.canonical,
                    kind=entry.kind,
                    posture=entry.posture,
                    origin=entry.raw,
                    valid=entry.valid,
                    error=entry.error,
                )
                for entry in group
            ),
        )
        for idx, group in enumerate(meta.groups)
    )


def _file_findings(
    meta: EncryptedMetadata,
    resolved: ResolvedPolicy | None,
    identities: frozenset[str],
    limits: PolicyLimits,
) -> list[Finding]:
    findings: list[Finding] = []
    path = meta.path
    for error in meta.errors:
        rule_id = "SL-FILE-META-TIMESTAMP" if "timestamp" in error else "SL-FILE-META-MISSING"
        if "sops.mac" in error:
            rule_id = "SL-FILE-MAC-INVALID"
        if "shamir_threshold" in error:
            rule_id = "SL-FILE-QUORUM-IMPOSSIBLE"
        if "conflicting crypt selectors" in error:
            rule_id = "SL-FILE-CRYPT-CONFLICT"
        findings.append(
            _finding(
                rule_id,
                Severity.ERROR,
                "SOPS encrypted-file metadata defect",
                path,
                1,
                error,
                Witness(
                    kind="metadata-defect",
                    summary="encrypted file metadata would fail SOPS decryption or decoding",
                    evidence=error,
                    adversarial_input=path,
                ),
                "Re-encrypt with a current SOPS version and quoted RFC3339 lastmodified timestamp",
                "CWE-20",
            )
        )
    for defect in meta.enc_defects:
        findings.append(
            _finding(
                "SL-FILE-ENC-DEFECT",
                Severity.ERROR,
                "Malformed SOPS ENC[AES256_GCM] envelope",
                path,
                1,
                defect,
                Witness(
                    kind="enc-defect",
                    summary="corrupted or truncated ciphertext envelope",
                    evidence=defect,
                    adversarial_input=path,
                ),
                "Restore the file from a clean encrypted copy and re-encrypt",
                "CWE-345",
            )
        )
    for leak in meta.plaintext_leaks:
        findings.append(
            _finding(
                "SL-FILE-PLAINTEXT-LEAK",
                Severity.ERROR,
                "Plaintext secret value inside a SOPS-encrypted document",
                path,
                1,
                f"value at {leak} is not encrypted despite matching the active crypt selector",
                Witness(
                    kind="plaintext-leak",
                    summary="sensitive value committed in cleartext",
                    evidence=f"field={leak}; crypt_selector={meta.crypt_selector or 'unencrypted_suffix'}",
                    adversarial_input=leak,
                ),
                "Remove the unencrypted value or fix the crypt selector and re-encrypt with sops -e -i",
                "CWE-312",
                ("secret-leak",),
            )
        )
    file_keys = {entry.canonical for group in meta.groups for entry in group if entry.valid and entry.canonical}
    file_non_pq = [
        entry
        for group in meta.groups
        for entry in group
        if entry.posture == QuantumPosture.LEGACY_NON_PQ and entry.valid
    ]
    file_pq = [
        entry
        for group in meta.groups
        for entry in group
        if entry.posture == QuantumPosture.HYBRID_PQ and entry.valid
    ]
    if file_pq and file_non_pq:
        findings.append(
            _finding(
                "SL-FILE-PQ-MIXED",
                Severity.ERROR,
                "File wraps data key to both PQ and non-PQ recipients",
                path,
                1,
                "age v1 prohibits mixing MLKEM768-X25519 stanzas with legacy X25519/SSH stanzas",
                Witness(
                    kind="pq-downgrade",
                    summary="legacy stanza downgrades file to harvest-now-decrypt-later exposure",
                    evidence=f"legacy={[e.canonical[:32] for e in file_non_pq]}",
                    adversarial_input=file_non_pq[0].raw,
                ),
                "Re-encrypt with post-quantum recipients only",
                "CWE-327",
            )
        )
    if file_non_pq:
        findings.append(
            _finding(
                "SL-FILE-PQ-LEGACY",
                _pq_severity(limits),
                "Encrypted file has legacy non-PQ wrapped data key",
                path,
                1,
                f"{len(file_non_pq)} legacy recipient(s) wrap this file's data key",
                Witness(
                    kind="pq-legacy-key",
                    summary="retrospective decryption risk for recorded ciphertext",
                    evidence=f"recipients={[e.canonical[:32] for e in file_non_pq]}",
                    adversarial_input=file_non_pq[0].raw,
                ),
                "Migrate to age1pq1 recipients and run sops updatekeys / rotate",
                "CWE-327",
                ("post-quantum",),
            )
        )
    if resolved is None:
        findings.append(
            _finding(
                "SL-FILE-NO-RULE",
                Severity.ERROR,
                "No SOPS creation rule matches this file",
                path,
                1,
                "SOPS refuses to encrypt new files with no matching creation_rule",
                Witness(
                    kind="missing-rule",
                    summary="file cannot be provisioned under current .sops.yaml",
                    evidence=f"relative_path={path}",
                    adversarial_input=path,
                ),
                "Add a creation_rules path_regex covering this path or a final catch-all rule",
                "CWE-1188",
            )
        )
    else:
        policy_keys = {key.canonical for key in resolved.keys if key.valid and key.canonical}
        unexpected = sorted(file_keys - policy_keys)
        missing = sorted(policy_keys - file_keys)
        if unexpected:
            findings.append(
                _finding(
                    "SL-FILE-OVERBROAD",
                    Severity.ERROR,
                    "File is encrypted to keys not authorized by .sops.yaml",
                    path,
                    1,
                    f"unauthorized recipients: {', '.join(k[:48] for k in unexpected)}",
                    Witness(
                        kind="recipient-drift",
                        summary="plaintext data key exposed to unapproved master keys",
                        evidence=f"unexpected={unexpected}; rule_index={resolved.rule_index}",
                        adversarial_input=unexpected[0],
                    ),
                    "Run sops updatekeys and remove stale recipients",
                    "CWE-284",
                    ("recipient-drift",),
                )
            )
        if missing or unexpected:
            findings.append(
                _finding(
                    "SL-FILE-DRIFT-RECIPIENT",
                    Severity.ERROR,
                    "Encrypted file recipient set drifted from creation rule",
                    path,
                    1,
                    f"missing_recipients={len(missing)}; unexpected_recipients={len(unexpected)}",
                    Witness(
                        kind="recipient-drift",
                        summary="partial updatekeys failure leaves recipients inconsistent with policy",
                        evidence=f"missing={missing[:3]}; unexpected={unexpected[:3]}",
                        adversarial_input=(missing or unexpected)[0],
                    ),
                    "Run sops updatekeys -y on every encrypted file after rotating .sops.yaml",
                    "CWE-1188",
                    ("recipient-drift",),
                )
            )
        if meta.effective_threshold != resolved.effective_threshold:
            findings.append(
                _finding(
                    "SL-FILE-DRIFT-QUORUM",
                    Severity.ERROR,
                    "File Shamir threshold differs from policy threshold",
                    path,
                    1,
                    (
                        f"file requires {meta.effective_threshold}-of-{len(meta.groups)}, "
                        f"policy requires {resolved.effective_threshold}-of-{len(resolved.groups)}"
                    ),
                    Witness(
                        kind="quorum-drift",
                        summary="availability or security quorum diverges from declared policy",
                        evidence=(
                            f"file={meta.effective_threshold}/{len(meta.groups)}; "
                            f"policy={resolved.effective_threshold}/{len(resolved.groups)}"
                        ),
                        adversarial_input=f"shamir_threshold: {meta.shamir_threshold}",
                    ),
                    "Re-encrypt the file with the current key_groups and shamir_threshold",
                    "CWE-1188",
                )
            )
    if identities:
        spec_groups = _metadata_groups_as_specs(meta)
        reach = evaluate_reachability(path, spec_groups, meta.shamir_threshold, identities)
        if not reach.recoverable:
            findings.append(
                _finding(
                    "SL-FILE-UNREACHABLE",
                    Severity.ERROR,
                    "Operator identity set cannot recover this file's data key",
                    path,
                    1,
                    reach.proof,
                    Witness(
                        kind="unreachable-data-key",
                        summary="availability incident: decryption fails for supplied identities",
                        evidence=reach.proof,
                        adversarial_input=",".join(sorted(identities))[:200],
                    ),
                    "Restore the missing master key or run sops updatekeys to include an available recipient",
                    "CWE-1188",
                    ("availability",),
                )
            )
    return findings


def discover_encrypted_files(
    root: Path, config_path: Path, rule_patterns: list[str]
) -> list[Path]:
    """Discover SOPS-encrypted documents and declared-protected files under root."""
    found: list[Path] = []
    config_resolved = config_path.resolve()
    compiled: list[re.Pattern[str]] = []
    for pattern in rule_patterns:
        if pattern:
            try:
                compiled.append(re.compile(pattern))
            except re.error:
                continue
    catch_all = not rule_patterns or any(pattern == "" for pattern in rule_patterns)
    for candidate in sorted(root.rglob("*")):
        if len(found) >= MAX_SCAN_FILES:
            break
        if not candidate.is_file() or candidate.resolve() == config_resolved:
            continue
        if any(part in SKIP_DIRS for part in candidate.parts):
            continue
        if candidate.suffix.lower() not in CANDIDATE_SUFFIXES:
            continue
        rel = candidate.relative_to(root).as_posix()
        if catch_all or any(pattern.search(rel) for pattern in compiled):
            found.append(candidate)
    return found


def audit(
    config_path: str | Path,
    root: str | Path,
    identities: frozenset[str] | None = None,
    limits: PolicyLimits | None = None,
) -> AuditResult:
    """Run the complete offline SOPS lattice audit."""
    policy_limits = limits or PolicyLimits()
    operator_keys = identities or frozenset()
    cfg = Path(config_path)
    root_path = Path(root)
    text = cfg.read_text(encoding="utf-8") if cfg.is_file() else ""
    config, load_errors = load_sops_config(cfg)
    rules = parse_creation_rules(config)
    result = AuditResult(
        version=VERSION,
        attribution=ATTRIBUTION,
        root=str(root_path),
        config=str(cfg),
    )
    for error in load_errors:
        result.findings.append(
            _finding(
                "SL-CFG-MALFORMED",
                Severity.ERROR,
                "Malformed SOPS .sops.yaml configuration",
                str(cfg),
                1,
                error,
                Witness(
                    kind="malformed-config",
                    summary="SOPS cannot load creation rules",
                    evidence=error,
                    adversarial_input=str(cfg),
                ),
                "Fix the YAML syntax or file permissions of .sops.yaml",
                "CWE-20",
            )
        )
    _config_findings(cfg, text, config, rules, policy_limits, result.findings)
    patterns = [rule.path_regex for rule in rules]
    for file in discover_encrypted_files(root_path, cfg, patterns):
        resolved = resolve_for_file(rules, cfg, file)
        if resolved is not None:
            result.files.append(resolved)
        meta = parse_encrypted_file(file)
        if meta is None:
            continue
        result.encrypted.append(meta)
        result.findings.extend(_file_findings(meta, resolved, operator_keys, policy_limits))

    inventory: dict[str, dict[str, Any]] = {}
    for meta in result.encrypted:
        for group in meta.groups:
            for entry in group:
                key_id = entry.canonical or entry.raw
                record = inventory.setdefault(
                    key_id,
                    {
                        "canonical": key_id,
                        "kind": entry.kind.value,
                        "posture": entry.posture.value,
                        "valid": entry.valid,
                        "files": [],
                        "count": 0,
                    },
                )
                record["files"].append(meta.path)
                record["count"] += 1
    for rule in rules:
        for key in rule.keys:
            key_id = key.canonical or key.raw
            record = inventory.setdefault(
                key_id,
                {
                    "canonical": key_id,
                    "kind": key.kind.value,
                    "posture": key.posture.value,
                    "valid": key.valid,
                    "files": [],
                    "count": 0,
                },
            )
            record["count"] += 1
    result.pq_inventory = [inventory[key] for key in sorted(inventory)]
    return result
