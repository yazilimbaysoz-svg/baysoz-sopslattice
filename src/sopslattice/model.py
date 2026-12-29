"""Baysöz Labs <baysozlabs@proton.me> — SOPS lattice domain model."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class KeyKind(str, Enum):
    AGE_PQ = "age-pq"
    AGE_X25519 = "age-x25519"
    AGE_PLUGIN = "age-plugin"
    AGE_TAG = "age-tag"
    AGE_TAG_PQ = "age-tag-pq"
    SSH = "ssh"
    PGP = "pgp"
    AWS_KMS = "aws-kms"
    GCP_KMS = "gcp-kms"
    AZURE_KV = "azure-kv"
    HUAWEI_KMS = "huawei-kms"
    VAULT_TRANSIT = "vault-transit"
    UNKNOWN = "unknown"


class QuantumPosture(str, Enum):
    HYBRID_PQ = "hybrid-pq"
    LEGACY_NON_PQ = "legacy-non-pq"
    EXTERNAL_INVENTORY = "external-inventory"
    UNKNOWN = "unknown"


@dataclass(frozen=True, order=True)
class MasterKey:
    raw: str
    canonical: str
    kind: KeyKind
    posture: QuantumPosture
    origin: str
    valid: bool = True
    error: str = ""
    note: str = ""

    @property
    def short(self) -> str:
        if len(self.canonical) <= 42:
            return self.canonical
        return self.canonical[:22] + "..." + self.canonical[-14:]


@dataclass(frozen=True)
class KeyGroupSpec:
    index: int
    keys: tuple[MasterKey, ...]
    merge_path: tuple[int, ...] = ()


@dataclass(frozen=True)
class CreationRuleSpec:
    index: int
    path_regex: str
    raw: dict[str, Any]
    keys: tuple[MasterKey, ...]
    groups: tuple[KeyGroupSpec, ...]
    shamir_threshold: int
    crypt_selector: str
    crypt_rule_count: int
    errors: tuple[str, ...] = ()

    @property
    def is_catch_all(self) -> bool:
        return self.path_regex == ""


@dataclass(frozen=True)
class ResolvedPolicy:
    file_path: str
    relative_path: str
    rule_index: int
    path_regex: str
    keys: tuple[MasterKey, ...]
    groups: tuple[KeyGroupSpec, ...]
    shamir_threshold: int
    effective_threshold: int
    crypt_selector: str
    posix_match: bool
    windows_match: bool
    windows_divergence: bool
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class EncryptedKeyEntry:
    raw: str
    canonical: str
    kind: KeyKind
    posture: QuantumPosture
    enc: str
    valid: bool
    error: str


@dataclass(frozen=True)
class EncryptedMetadata:
    path: str
    format: str
    version: str
    lastmodified: str
    lastmodified_is_timestamp: bool
    mac: str
    mac_is_encrypted: bool
    shamir_threshold: int
    effective_threshold: int
    groups: tuple[tuple[EncryptedKeyEntry, ...], ...]
    crypt_selector: str
    mac_only_encrypted: bool
    plaintext_leaks: tuple[str, ...]
    enc_defects: tuple[str, ...]
    errors: tuple[str, ...] = ()


@dataclass(frozen=True, order=True)
class Witness:
    kind: str
    summary: str
    evidence: str
    adversarial_input: str


@dataclass(frozen=True, order=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    path: str
    line: int
    message: str
    witness: Witness
    remediation: str
    cwe: str = ""
    tags: tuple[str, ...] = ()


@dataclass
class AuditResult:
    version: str
    attribution: str
    root: str
    config: str
    findings: list[Finding] = field(default_factory=list)
    files: list[ResolvedPolicy] = field(default_factory=list)
    encrypted: list[EncryptedMetadata] = field(default_factory=list)
    pq_inventory: list[dict[str, Any]] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        result = {s.value: 0 for s in Severity}
        for finding in self.findings:
            result[finding.severity.value] += 1
        return result

    def sorted_findings(self) -> list[Finding]:
        rank = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.INFO: 2}
        return sorted(
            self.findings,
            key=lambda f: (rank[f.severity], f.rule_id, f.path, f.line, f.witness.evidence),
        )


@dataclass(frozen=True)
class Reachability:
    path: str
    recoverable: bool
    available_keys: frozenset[str]
    satisfied_groups: tuple[int, ...]
    unsatisfied_groups: tuple[int, ...]
    effective_threshold: int
    proof: str
    minimal_failure_witnesses: tuple[Witness, ...]


@dataclass(frozen=True)
class PolicyLimits:
    allowed_vault_origins: frozenset[str] = frozenset()
    allowed_kms_accounts: frozenset[str] = frozenset()
    allowed_kms_regions: frozenset[str] = frozenset()
    require_pq: bool = False
    max_shamir_threshold: int = 0
    min_key_groups: int = 0
