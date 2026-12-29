"""Baysöz Labs <baysozlabs@proton.me> — offline SOPS encrypted-file metadata oracle."""

from __future__ import annotations

import datetime
import json
import re
from pathlib import Path
from typing import Any

import yaml

from .keys import parse_master_key, validate_enc_blob
from .model import EncryptedKeyEntry, EncryptedMetadata

MAX_FILE_BYTES = 4 * 1024 * 1024
METADATA_KEYS = {
    "age": "recipient",
    "pgp": "fingerprint",
    "kms": "arn",
    "gcp_kms": "resource_id",
    "azure_kv": "vaultUrl",
    "hckms": "key_id",
    "hc_vault": "vault_address",
}
CRYPT_SELECTORS = (
    "unencrypted_suffix",
    "encrypted_suffix",
    "unencrypted_regex",
    "encrypted_regex",
    "unencrypted_comment_regex",
    "encrypted_comment_regex",
)
SENSITIVE_KEY_RE = re.compile(
    r"(?:pass(word|phrase)?|secret|token|credential|private|api[_-]?key|auth|cert)",
    re.IGNORECASE,
)


def _load_document(path: Path) -> dict[str, Any] | None:
    raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        return None
    text = raw.decode("utf-8")
    try:
        if path.suffix.lower() == ".json":
            doc = json.loads(text)
        else:
            doc = yaml.safe_load(text)
    except (UnicodeDecodeError, ValueError, yaml.YAMLError):
        return None
    return doc if isinstance(doc, dict) else None


def _entry_identifier(kind: str, entry: dict[str, Any]) -> str:
    field = METADATA_KEYS.get(kind, "")
    value = entry.get(field, "")
    if kind == "hc_vault":
        return str(value or entry.get("vault_uri", ""))
    if kind == "azure_kv":
        return str(value)
    return str(value)


def _entries_to_keys(kind: str, raw_entries: Any, defects: list[str], location: str) -> list[EncryptedKeyEntry]:
    if raw_entries is None:
        return []
    if not isinstance(raw_entries, list):
        defects.append(f"{location}.{kind} must be a list")
        return []
    result: list[EncryptedKeyEntry] = []
    for idx, entry in enumerate(raw_entries):
        if not isinstance(entry, dict):
            defects.append(f"{location}.{kind}[{idx}] must be a mapping")
            continue
        identifier = _entry_identifier(kind, entry)
        key = parse_master_key(identifier)
        enc = str(entry.get("enc") or "")
        enc_defects = validate_enc_blob(enc) if enc else ["missing encrypted data key (enc)"]
        if not key.valid:
            defects.append(f"{location}.{kind}[{idx}]: {key.error}")
        if enc_defects:
            defects.append(f"{location}.{kind}[{idx}].enc: {'; '.join(enc_defects)}")
        result.append(
            EncryptedKeyEntry(
                raw=identifier,
                canonical=key.canonical or identifier,
                kind=key.kind,
                posture=key.posture,
                enc=enc,
                valid=key.valid and not enc_defects,
                error="; ".join(([key.error] if not key.valid else []) + enc_defects),
            )
        )
    return result


def _crypt_selector(meta: dict[str, Any]) -> tuple[str, int, bool]:
    selectors = [name for name in CRYPT_SELECTORS if meta.get(name)]
    mac_only = bool(meta.get("mac_only_encrypted", False))
    return (selectors[0] if len(selectors) == 1 else ""), len(selectors), mac_only


def should_be_encrypted(path_parts: tuple[str, ...], selector: str, selector_value: str = "") -> bool:
    """Mirror SOPS Tree.shouldBeEncrypted for a single crypt rule."""
    if selector == "unencrypted_suffix":
        suffix = selector_value or "_unencrypted"
        return not any(part.endswith(suffix) for part in path_parts)
    if selector == "encrypted_suffix":
        suffix = selector_value or "_encrypted"
        return any(part.endswith(suffix) for part in path_parts)
    if selector == "unencrypted_regex":
        return True
    if selector == "encrypted_regex":
        return False
    return True


def _plaintext_leaks(
    doc: dict[str, Any], selector: str, selector_value: str, invert: bool, defects: list[str]
) -> tuple[str, ...]:
    leaks: list[str] = []

    def walk(node: Any, path: tuple[str, ...]) -> None:
        if len(leaks) >= 24:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if path == () and key == "sops":
                    continue
                walk(value, path + (str(key),))
        elif isinstance(node, list):
            for idx, value in enumerate(node):
                walk(value, path + (f"[{idx}]",))
        else:
            encrypted = should_be_encrypted(path, selector, selector_value)
            if selector in {"unencrypted_regex", "encrypted_regex"} and selector_value:
                try:
                    matched = any(re.search(selector_value, part) for part in path if not part.startswith("["))
                except re.error:
                    matched = False
                if selector == "unencrypted_regex":
                    encrypted = not matched if invert else matched
                else:
                    encrypted = matched if not invert else not matched
            if not encrypted:
                return
            text = str(node)
            if text.startswith("ENC[AES256_GCM,"):
                for defect in validate_enc_blob(text):
                    defects.append(f"{':'.join(path)}: {defect}")
                return
            leaf_name = path[-1] if path else ""
            if SENSITIVE_KEY_RE.search(leaf_name) or len(text) >= 24:
                leaks.append(":".join(path))

    walk(doc, ())
    return tuple(leaks)


def parse_encrypted_file(path: str | Path) -> EncryptedMetadata | None:
    """Parse a SOPS-encrypted YAML/JSON document and validate its key wrapping offline."""
    file = Path(path)
    if not file.is_file():
        return None
    try:
        doc = _load_document(file)
    except OSError:
        return None
    if doc is None:
        return None
    meta = doc.get("sops")
    if not isinstance(meta, dict):
        return None

    errors: list[str] = []
    defects: list[str] = []
    groups: list[tuple[EncryptedKeyEntry, ...]] = []
    raw_groups = meta.get("key_groups")
    if isinstance(raw_groups, list) and raw_groups:
        for idx, group in enumerate(raw_groups):
            if not isinstance(group, dict):
                errors.append(f"key_groups[{idx}] must be a mapping")
                continue
            entries: list[EncryptedKeyEntry] = []
            for kind in METADATA_KEYS:
                entries.extend(_entries_to_keys(kind, group.get(kind), defects, f"key_groups[{idx}]"))
            groups.append(tuple(entries))
    else:
        entries = []
        for kind in METADATA_KEYS:
            entries.extend(_entries_to_keys(kind, meta.get(kind), defects, "sops"))
        if entries:
            groups.append(tuple(entries))
    if not groups:
        errors.append("no master key entries found in sops metadata")

    lastmodified_raw = meta.get("lastmodified")
    lastmodified_is_timestamp = isinstance(lastmodified_raw, (datetime.datetime, datetime.date))
    if lastmodified_is_timestamp:
        errors.append("unquoted YAML timestamp in sops.lastmodified breaks SOPS 3.13 decoding")
    if meta.get("created_at") is not None:
        errors.append("unquoted created_at field is non-standard in SOPS metadata")

    mac = str(meta.get("mac") or "")
    mac_is_encrypted = bool(mac) and not validate_enc_blob(mac)
    if not mac_is_encrypted:
        errors.append("sops.mac is missing or not a valid ENC[AES256_GCM,...] envelope")

    threshold_raw = meta.get("shamir_threshold") or 0
    threshold = (
        threshold_raw
        if isinstance(threshold_raw, int) and not isinstance(threshold_raw, bool) and threshold_raw > 0
        else 0
    )
    effective = 1 if len(groups) <= 1 else (threshold or len(groups))
    if threshold > len(groups):
        errors.append(f"shamir_threshold={threshold} exceeds key_groups count={len(groups)}")

    selector, crypt_count, mac_only = _crypt_selector(meta)
    if crypt_count > 1:
        errors.append(f"conflicting crypt selectors in metadata: {crypt_count}")
    selector_value = str(meta.get(selector) or "")
    invert = selector == "unencrypted_regex"
    leaks = _plaintext_leaks(doc, selector or "unencrypted_suffix", selector_value, invert, defects)

    version = str(meta.get("version") or "")
    return EncryptedMetadata(
        path=str(file),
        format="json" if file.suffix.lower() == ".json" else "yaml",
        version=version,
        lastmodified=str(lastmodified_raw or ""),
        lastmodified_is_timestamp=lastmodified_is_timestamp,
        mac=mac,
        mac_is_encrypted=mac_is_encrypted,
        shamir_threshold=threshold,
        effective_threshold=effective,
        groups=tuple(groups),
        crypt_selector=selector,
        mac_only_encrypted=mac_only,
        plaintext_leaks=leaks,
        enc_defects=tuple(defects),
        errors=tuple(errors),
    )
