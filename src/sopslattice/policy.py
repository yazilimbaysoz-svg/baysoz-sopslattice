"""Baysöz Labs <baysozlabs@proton.me> — policy limit loading."""

from __future__ import annotations

import json
from pathlib import Path

from .model import PolicyLimits

MAX_POLICY_BYTES = 256 * 1024


def load_policy(path: str | Path | None) -> PolicyLimits:
    """Load optional JSON policy limits for Vault origins, KMS scope and PQ gates."""
    if path is None:
        return PolicyLimits()
    data = json.loads(Path(path).read_bytes()[:MAX_POLICY_BYTES].decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("policy must be a JSON object")
    return PolicyLimits(
        allowed_vault_origins=frozenset(str(x) for x in data.get("allowed_vault_origins", [])),
        allowed_kms_accounts=frozenset(str(x) for x in data.get("allowed_kms_accounts", [])),
        allowed_kms_regions=frozenset(str(x) for x in data.get("allowed_kms_regions", [])),
        require_pq=bool(data.get("require_pq", False)),
        max_shamir_threshold=int(data.get("max_shamir_threshold", 0)),
        min_key_groups=int(data.get("min_key_groups", 0)),
    )
