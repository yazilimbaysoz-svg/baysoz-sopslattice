"""Baysöz Labs <baysozlabs@proton.me> — SOPS .sops.yaml rule algebra and resolution."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from .keys import parse_key_field, parse_master_key
from .model import CreationRuleSpec, KeyGroupSpec, MasterKey, ResolvedPolicy

MAX_CONFIG_BYTES = 2 * 1024 * 1024
CRYPT_SELECTORS = (
    "unencrypted_suffix",
    "encrypted_suffix",
    "unencrypted_regex",
    "encrypted_regex",
    "unencrypted_comment_regex",
    "encrypted_comment_regex",
)
_KEY_FIELDS = (
    "age",
    "pgp",
    "kms",
    "gcp_kms",
    "azure_keyvault",
    "hckms",
    "hc_vault_transit_uri",
)


def load_sops_config(path: str | Path) -> tuple[dict[str, Any], list[str]]:
    """Load a SOPS config file with yaml.safe_load and strict size/type checks."""
    file = Path(path)
    if not file.is_file():
        return {}, [f"config file not found: {file}"]
    raw = file.read_bytes()
    if len(raw) > MAX_CONFIG_BYTES:
        return {}, [f"config file exceeds {MAX_CONFIG_BYTES} bytes"]
    try:
        loaded = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        return {}, [f"malformed YAML: {exc}"]
    if loaded is None:
        return {}, []
    if not isinstance(loaded, dict):
        return {}, ["config root must be a YAML mapping"]
    return loaded, []


def _extract_group_keys(group: dict[str, Any], merge_path: tuple[int, ...], errors: list[str]) -> list[MasterKey]:
    keys: list[MasterKey] = []
    for idx, sub in enumerate(group.get("merge") or []):
        if not isinstance(sub, dict):
            errors.append(f"key_groups.merge[{idx}] must be a mapping")
            continue
        keys.extend(_extract_group_keys(sub, merge_path + (idx,), errors))
    keys.extend(_flat_keys(group, errors))
    return keys


def _flat_keys(rule: dict[str, Any], errors: list[str]) -> list[MasterKey]:
    keys: list[MasterKey] = []
    for field_name in _KEY_FIELDS:
        raw_value = rule.get(field_name)
        if raw_value is None or field_name == "hckms":
            continue
        try:
            entries = parse_key_field(raw_value, field_name)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        for entry in entries:
            key = parse_master_key(entry)
            keys.append(key)
            if not key.valid:
                errors.append(f"{field_name}: {key.error}: {entry!r}")
    for entry in rule.get("hckms") or []:
        if not isinstance(entry, str):
            errors.append("hckms entries must be strings")
            continue
        key = parse_master_key(entry)
        keys.append(key)
        if not key.valid:
            errors.append(f"hckms: {key.error}: {entry!r}")
    return keys


def _group_spec(index: int, group: dict[str, Any], errors: list[str]) -> KeyGroupSpec:
    if not isinstance(group, dict):
        errors.append(f"key_groups[{index}] must be a mapping")
        return KeyGroupSpec(index=index, keys=())
    return KeyGroupSpec(index=index, keys=tuple(_extract_group_keys(group, (), errors)))


def parse_creation_rules(config: dict[str, Any]) -> list[CreationRuleSpec]:
    """Parse creation_rules mirroring SOPS config.getKeyGroupsFromCreationRule."""
    raw_rules = config.get("creation_rules")
    if raw_rules is None:
        return []
    if not isinstance(raw_rules, list):
        return []
    specs: list[CreationRuleSpec] = []
    for index, raw in enumerate(raw_rules):
        errors: list[str] = []
        if not isinstance(raw, dict):
            specs.append(
                CreationRuleSpec(
                    index=index,
                    path_regex="",
                    raw={},
                    keys=(),
                    groups=(),
                    shamir_threshold=0,
                    crypt_selector="",
                    crypt_rule_count=0,
                    errors=(f"creation_rules[{index}] must be a mapping",),
                )
            )
            continue
        path_regex = raw.get("path_regex") or ""
        if not isinstance(path_regex, str):
            errors.append("path_regex must be a string")
            path_regex = ""
        else:
            try:
                re.compile(path_regex)
            except re.error as exc:
                errors.append(f"invalid path_regex: {exc}")
        threshold = raw.get("shamir_threshold") or 0
        if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 0:
            errors.append("shamir_threshold must be a non-negative integer")
            threshold = 0
        selectors = [name for name in CRYPT_SELECTORS if raw.get(name)]
        for name in selectors:
            value = raw[name]
            if value and isinstance(value, str):
                try:
                    re.compile(value)
                except re.error as exc:
                    errors.append(f"invalid {name}: {exc}")
        raw_groups = raw.get("key_groups")
        if raw_groups:
            if not isinstance(raw_groups, list):
                errors.append("key_groups must be a list of mappings")
                groups: tuple[KeyGroupSpec, ...] = ()
                keys: tuple[MasterKey, ...] = ()
            else:
                parsed = [_group_spec(idx, grp, errors) for idx, grp in enumerate(raw_groups)]
                groups = tuple(parsed)
                keys = tuple(key for group in parsed for key in group.keys)
        else:
            flat = _flat_keys(raw, errors)
            groups = (KeyGroupSpec(index=0, keys=tuple(flat)),) if flat else ()
            keys = tuple(flat)
        specs.append(
            CreationRuleSpec(
                index=index,
                path_regex=path_regex,
                raw=raw,
                keys=keys,
                groups=groups,
                shamir_threshold=threshold,
                crypt_selector=selectors[0] if len(selectors) == 1 else "",
                crypt_rule_count=len(selectors),
                errors=tuple(errors),
            )
        )
    return specs


def effective_threshold(groups: tuple[KeyGroupSpec, ...], shamir_threshold: int) -> int:
    """SOPS semantics: 1 group -> any single key; >1 groups -> shamir_threshold or len(groups)."""
    if len(groups) <= 1:
        return 1
    return shamir_threshold if shamir_threshold > 0 else len(groups)


def _relative_path(config_path: str | Path, file_path: str | Path) -> str:
    """Mirror SOPS parseCreationRuleForFile relative-path normalization."""
    config_dir = Path(config_path).resolve().parent
    candidate = Path(file_path)
    resolved = candidate.resolve() if candidate.is_absolute() else (Path.cwd() / candidate).resolve()
    try:
        return resolved.relative_to(config_dir).as_posix()
    except ValueError:
        raw = str(file_path).replace("\\", "/")
        while raw.startswith("./"):
            raw = raw[2:]
        return raw


def _regex_matches(path_regex: str, path: str) -> bool:
    if path_regex == "":
        return True
    try:
        return re.search(path_regex, path) is not None
    except re.error:
        return False


def resolve_for_file(
    rules: list[CreationRuleSpec], config_path: str | Path, file_path: str | Path
) -> ResolvedPolicy | None:
    """First-match-wins creation_rule resolution with POSIX vs Windows divergence detection."""
    rel = _relative_path(config_path, file_path)
    win_rel = rel.replace("/", "\\")
    for rule in rules:
        posix_ok = _regex_matches(rule.path_regex, rel)
        win_ok = _regex_matches(rule.path_regex, win_rel)
        if posix_ok or win_ok:
            return ResolvedPolicy(
                file_path=str(file_path),
                relative_path=rel,
                rule_index=rule.index,
                path_regex=rule.path_regex,
                keys=rule.keys,
                groups=rule.groups,
                shamir_threshold=rule.shamir_threshold,
                effective_threshold=effective_threshold(rule.groups, rule.shamir_threshold),
                crypt_selector=rule.crypt_selector,
                posix_match=posix_ok,
                windows_match=win_ok,
                windows_divergence=posix_ok != win_ok,
                errors=rule.errors,
            )
    return None


def literal_probe_paths(path_regex: str) -> list[str]:
    """Derive concrete paths from a regex literal prefix for shadowing witnesses."""
    if not path_regex:
        return [""]
    chars: list[str] = []
    idx = 0
    if path_regex.startswith("^"):
        idx = 1
    while idx < len(path_regex):
        char = path_regex[idx]
        if char == "\\" and idx + 1 < len(path_regex):
            chars.append(path_regex[idx + 1])
            idx += 2
            continue
        if char in ".^$*+?{}[]|()":
            break
        chars.append(char)
        idx += 1
    prefix = "".join(chars)
    if not prefix:
        return []
    return [prefix, prefix + "example.yaml"]


def find_shadowed_rules(rules: list[CreationRuleSpec]) -> list[tuple[int, str, str]]:
    """Return (shadowed_index, witness_path, reason) for rules unreachable by earlier ones."""
    shadowed: list[tuple[int, str, str]] = []
    for idx, rule in enumerate(rules):
        probes = literal_probe_paths(rule.path_regex)
        for earlier in rules[:idx]:
            if earlier.is_catch_all:
                shadowed.append(
                    (
                        idx,
                        probes[0] if probes and probes[0] else "example.yaml",
                        f"catch-all creation_rules[{earlier.index}]",
                    )
                )
                break
            if probes and probes[0] and all(_regex_matches(earlier.path_regex, probe) for probe in probes):
                shadowed.append((idx, probes[0], f"creation_rules[{earlier.index}] subsumes path_regex"))
                break
    return shadowed
