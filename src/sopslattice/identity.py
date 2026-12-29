"""Baysöz Labs <baysozlabs@proton.me> — operator identity and capability loading."""

from __future__ import annotations

from pathlib import Path

from .keys import parse_master_key, public_key_from_age_identity

MAX_IDENTITY_BYTES = 1024 * 1024


def load_identities(paths: list[str], explicit: list[str] | None = None) -> frozenset[str]:
    """Resolve operator identities into canonical master-key identifiers."""
    available: set[str] = set()
    for raw_path in paths:
        file = Path(raw_path)
        if not file.is_file():
            continue
        content = file.read_bytes()[:MAX_IDENTITY_BYTES].decode("utf-8", "replace")
        for line in content.splitlines():
            entry = line.strip()
            if not entry or entry.startswith("#") or entry.startswith(";") or entry.startswith("//"):
                continue
            if entry.startswith("AGE-SECRET-KEY-"):
                try:
                    available.add(public_key_from_age_identity(entry))
                except ValueError:
                    continue
            elif entry.startswith("AGE-SECRET-KEY-PQ-"):
                continue
            else:
                key = parse_master_key(entry)
                if key.valid:
                    available.add(key.canonical)
    for item in explicit or []:
        candidate = item.strip()
        if not candidate:
            continue
        if candidate.startswith("AGE-SECRET-KEY-"):
            try:
                available.add(public_key_from_age_identity(candidate))
            except ValueError:
                continue
        else:
            key = parse_master_key(candidate)
            if key.valid:
                available.add(key.canonical)
    return frozenset(available)
