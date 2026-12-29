"""Baysöz Labs <baysozlabs@proton.me> — SOPS lattice command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .config import load_sops_config, parse_creation_rules, resolve_for_file
from .identity import load_identities
from .keys import parse_master_key
from .metadata import parse_encrypted_file
from .model import AuditResult, PolicyLimits, Severity
from .policy import load_policy
from .quorum import adversarial_path_witness, evaluate_reachability
from .report import dump_json, render_reachability, render_resolution, render_text
from .rules import ATTRIBUTION, VERSION, audit
from .sarif import dump_sarif

FAIL_LEVELS = {
    "error": {Severity.ERROR},
    "warning": {Severity.ERROR, Severity.WARNING},
    "info": {Severity.ERROR, Severity.WARNING, Severity.INFO},
    "never": set(),
}


def _version() -> str:
    return f"baysoz-sopslattice {VERSION} — {ATTRIBUTION}"


def _base_parser(name: str, description: str) -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog=name,
        description=description + " " + ATTRIBUTION,
        epilog=ATTRIBUTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = _base_parser("sopslattice", "Offline SOPS creation-rule, quorum and post-quantum oracle.")
    parser.add_argument("--version", action="version", version=_version())
    sub = parser.add_subparsers(dest="command", required=True)

    def add_sub(name: str, description: str) -> argparse.ArgumentParser:
        return sub.add_parser(
            name,
            description=description + " " + ATTRIBUTION,
            epilog=ATTRIBUTION,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )

    scan = add_sub("scan", "Audit .sops.yaml creation rules, encrypted files, recipient drift and PQ posture.")
    scan.add_argument("--config", default=".sops.yaml")
    scan.add_argument("--root", default=".")
    scan.add_argument("--identity", action="append", default=[], help="operator identity file (repeatable)")
    scan.add_argument("--available", action="append", default=[], help="canonical master key ID (repeatable)")
    scan.add_argument("--policy", default=None, help="JSON policy limits")
    scan.add_argument("--require-pq", action="store_true")
    scan.add_argument("--allowed-vault-origin", action="append", default=[])
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--output", default=None)
    scan.add_argument("--fail-on", choices=tuple(FAIL_LEVELS), default="error")

    resolve = add_sub("resolve", "Resolve the first matching SOPS creation rule and Shamir key groups for a path.")
    resolve.add_argument("--config", default=".sops.yaml")
    resolve.add_argument("--file", required=True)
    resolve.add_argument("--format", choices=("text", "json"), default="text")

    reach = add_sub("reach", "Evaluate exact SOPS data-key recovery and minimal adversarial failure witnesses.")
    reach.add_argument("--config", default=".sops.yaml")
    reach.add_argument("--file", required=True)
    reach.add_argument("--identity", action="append", default=[])
    reach.add_argument("--available", action="append", default=[])
    reach.add_argument("--from-metadata", action="store_true", help="evaluate against encrypted file sops metadata")
    reach.add_argument("--format", choices=("text", "json"), default="text")

    keys = add_sub("keys", "Inventory canonical master keys and post-quantum posture from config or encrypted file.")
    keys.add_argument("--config", default=None)
    keys.add_argument("--input", default=None)
    keys.add_argument("--format", choices=("text", "json"), default="text")

    pq = add_sub("pq", "Report post-quantum age migration exposure and emit SARIF CI gates.")
    pq.add_argument("--config", default=".sops.yaml")
    pq.add_argument("--root", default=".")
    pq.add_argument("--require-pq", action="store_true")
    pq.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    pq.add_argument("--output", default=None)
    pq.add_argument("--fail-on", choices=tuple(FAIL_LEVELS), default="error")

    witness = add_sub("witness", "Generate concrete adversarial witnesses against creation rules and Shamir quorums.")
    witness.add_argument("--config", default=".sops.yaml")
    witness.add_argument("--file", required=True)
    witness.add_argument("--identity", action="append", default=[])
    witness.add_argument("--available", action="append", default=[])
    witness.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _resolve_input_file(config: str | None, file: str) -> str:
    candidate = Path(file)
    if candidate.is_file():
        return file
    if config:
        adjacent = Path(config).resolve().parent / candidate
        if adjacent.is_file():
            return str(adjacent)
    return file


def _limits_from_args(args: argparse.Namespace) -> PolicyLimits:
    limits = load_policy(getattr(args, "policy", None))
    origins = set(limits.allowed_vault_origins)
    origins.update(getattr(args, "allowed_vault_origin", []))
    require_pq = limits.require_pq or getattr(args, "require_pq", False)
    return PolicyLimits(
        allowed_vault_origins=frozenset(origins),
        allowed_kms_accounts=limits.allowed_kms_accounts,
        allowed_kms_regions=limits.allowed_kms_regions,
        require_pq=require_pq,
        max_shamir_threshold=limits.max_shamir_threshold,
        min_key_groups=limits.min_key_groups,
    )


def _render_audit(result: AuditResult, fmt: str, output: str | None) -> str:
    if fmt == "sarif":
        return dump_sarif(result, output)
    text = dump_json(result) if fmt == "json" else render_text(result)
    _emit(text, output)
    return text


def _exit_for_findings(result: AuditResult, fail_on: str) -> int:
    severities = {finding.severity for finding in result.findings}
    return 1 if severities & FAIL_LEVELS[fail_on] else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    identities = load_identities(args.identity, args.available)
    result = audit(args.config, args.root, identities, _limits_from_args(args))
    _render_audit(result, args.format, args.output)
    return _exit_for_findings(result, args.fail_on)


def _cmd_resolve(args: argparse.Namespace) -> int:
    config, errors = load_sops_config(args.config)
    rules = parse_creation_rules(config)
    resolved = resolve_for_file(rules, args.config, args.file)
    if args.format == "json":
        payload: dict[str, Any] = {
            "attribution": ATTRIBUTION,
            "config_errors": errors,
            "resolved": None if resolved is None else {
                "file": resolved.file_path,
                "relative_path": resolved.relative_path,
                "rule_index": resolved.rule_index,
                "path_regex": resolved.path_regex,
                "effective_threshold": resolved.effective_threshold,
                "posix_match": resolved.posix_match,
                "windows_match": resolved.windows_match,
                "windows_divergence": resolved.windows_divergence,
                "groups": [
                    [
                        {
                            "canonical": key.canonical,
                            "kind": key.kind.value,
                            "posture": key.posture.value,
                        }
                        for key in group.keys
                    ]
                    for group in resolved.groups
                ],
            },
        }
        _emit(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", None)
    else:
        _emit(render_resolution(resolved, args.file), None)
        for error in errors:
            _emit(f"config error: {error}\n", None)
    return 0 if resolved is not None and not errors else 1


def _cmd_reach(args: argparse.Namespace) -> int:
    identities = load_identities(args.identity, args.available)
    groups: Any
    threshold = 0
    if args.from_metadata:
        meta = parse_encrypted_file(_resolve_input_file(args.config, args.file))
        if meta is None:
            _emit(f"error: no SOPS metadata in {args.file} ({ATTRIBUTION})\n", None)
            return 1
        from .rules import _metadata_groups_as_specs

        groups = _metadata_groups_as_specs(meta)
        threshold = meta.shamir_threshold
    else:
        config, errors = load_sops_config(args.config)
        if errors:
            _emit(f"error: {errors[0]} ({ATTRIBUTION})\n", None)
            return 1
        resolved = resolve_for_file(parse_creation_rules(config), args.config, args.file)
        if resolved is None:
            _emit(f"error: no matching creation rule for {args.file} ({ATTRIBUTION})\n", None)
            return 1
        groups = resolved.groups
        threshold = resolved.shamir_threshold
    reach = evaluate_reachability(args.file, groups, threshold, identities)
    if args.format == "json":
        payload = {
            "attribution": ATTRIBUTION,
            "file": reach.path,
            "recoverable": reach.recoverable,
            "effective_threshold": reach.effective_threshold,
            "satisfied_groups": list(reach.satisfied_groups),
            "unsatisfied_groups": list(reach.unsatisfied_groups),
            "proof": reach.proof,
            "minimal_failure_witnesses": [
                {
                    "kind": w.kind,
                    "summary": w.summary,
                    "evidence": w.evidence,
                    "adversarial_input": w.adversarial_input,
                }
                for w in reach.minimal_failure_witnesses
            ],
        }
        _emit(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", None)
    else:
        _emit(render_reachability(reach), None)
    return 0 if reach.recoverable else 1


def _cmd_keys(args: argparse.Namespace) -> int:
    source = args.input or args.config
    if args.input:
        source = _resolve_input_file(args.config, args.input)
    if source is None:
        _emit(f"error: --config or --input required ({ATTRIBUTION})\n", None)
        return 1
    keys: list[Any] = []
    if source.endswith(".yaml") or source.endswith(".yml"):
        meta = parse_encrypted_file(source)
        if meta is not None:
            for group in meta.groups:
                for entry in group:
                    keys.append(parse_master_key(entry.raw))
        else:
            config, errors = load_sops_config(source)
            if errors:
                _emit(f"error: {errors[0]} ({ATTRIBUTION})\n", None)
                return 1
            for rule in parse_creation_rules(config):
                keys.extend(rule.keys)
    else:
        meta = parse_encrypted_file(source)
        if meta is None:
            _emit(f"error: unsupported input {source} ({ATTRIBUTION})\n", None)
            return 1
        for group in meta.groups:
            for entry in group:
                keys.append(parse_master_key(entry.raw))
    seen: set[str] = set()
    unique = []
    for key in keys:
        if key.canonical not in seen:
            seen.add(key.canonical)
            unique.append(key)
    if args.format == "json":
        payload = {
            "attribution": ATTRIBUTION,
            "source": source,
            "count": len(unique),
            "keys": [
                {
                    "canonical": key.canonical,
                    "kind": key.kind.value,
                    "posture": key.posture.value,
                    "origin": key.origin,
                    "valid": key.valid,
                    "error": key.error,
                }
                for key in unique
            ],
        }
        _emit(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", None)
    else:
        lines = [f"baysoz-sopslattice keys — {ATTRIBUTION}", f"source: {source}", f"unique keys: {len(unique)}"]
        for key in unique:
            lines.append(f"  {key.kind.value:14} {key.posture.value:19} valid={key.valid} {key.canonical}")
        _emit("\n".join(lines) + "\n", None)
    return 0 if all(key.valid for key in unique) else 1


def _cmd_pq(args: argparse.Namespace) -> int:
    result = audit(args.config, args.root, frozenset(), _limits_from_args(args))
    pq_rules = {
        "SL-CFG-PQ-LEGACY",
        "SL-CFG-PQ-MIXED",
        "SL-FILE-PQ-LEGACY",
        "SL-FILE-PQ-MIXED",
    }
    pq_result = AuditResult(
        version=result.version,
        attribution=result.attribution,
        root=result.root,
        config=result.config,
        findings=[f for f in result.findings if f.rule_id in pq_rules],
        files=result.files,
        encrypted=result.encrypted,
        pq_inventory=result.pq_inventory,
    )
    if args.format == "sarif":
        dump_sarif(pq_result, args.output)
        return _exit_for_findings(pq_result, args.fail_on)
    if args.format == "json":
        payload = json.loads(dump_json(pq_result))
        payload["compatibility_matrix"] = [
            {"component": "age", "version": ">=1.3.0", "capability": "age1pq1 MLKEM768-X25519 hybrid recipients"},
            {"component": "age", "version": ">=1.4.0", "capability": "warns on legacy non-PQ X25519/SSH recipients"},
            {
                "component": "age-plugin-pq",
                "version": "any",
                "capability": "PQ recipient support for older age binaries",
            },
            {"component": "SOPS", "version": ">=3.10.0", "capability": "age recipient parsing via filippo.io/age"},
        ]
        _emit(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", args.output)
    else:
        _emit(render_text(pq_result), args.output)
    return _exit_for_findings(pq_result, args.fail_on)


def _cmd_witness(args: argparse.Namespace) -> int:
    identities = load_identities(args.identity, args.available)
    config, errors = load_sops_config(args.config)
    if errors:
        _emit(f"error: {errors[0]} ({ATTRIBUTION})\n", None)
        return 1
    rules = parse_creation_rules(config)
    resolved = resolve_for_file(rules, args.config, args.file)
    if resolved is None:
        _emit(f"error: no matching creation rule for {args.file} ({ATTRIBUTION})\n", None)
        return 1
    witnesses: list[dict[str, str]] = []
    if resolved.windows_divergence:
        divergence = adversarial_path_witness(resolved.path_regex, resolved.relative_path)
        if divergence:
            witnesses.append(
                {
                    "kind": divergence.kind,
                    "summary": divergence.summary,
                    "evidence": divergence.evidence,
                    "adversarial_input": divergence.adversarial_input,
                }
            )
    baseline = identities or frozenset(key.canonical for key in resolved.keys if key.valid)
    reach = evaluate_reachability(args.file, resolved.groups, resolved.shamir_threshold, baseline)
    for witness in reach.minimal_failure_witnesses:
        witnesses.append(
            {
                "kind": witness.kind,
                "summary": witness.summary,
                "evidence": witness.evidence,
                "adversarial_input": witness.adversarial_input,
            }
        )
    payload = {
        "attribution": ATTRIBUTION,
        "file": args.file,
        "rule_index": resolved.rule_index,
        "quorum": f"{resolved.effective_threshold}-of-{len(resolved.groups)}",
        "witness_count": len(witnesses),
        "witnesses": witnesses,
    }
    if args.format == "json":
        _emit(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", None)
    else:
        lines = [
            f"baysoz-sopslattice witness — {ATTRIBUTION}",
            f"file: {args.file}",
            f"quorum: {payload['quorum']} (rule #{resolved.rule_index})",
            f"adversarial witnesses: {len(witnesses)}",
        ]
        for idx, item in enumerate(witnesses, 1):
            lines.extend(
                [
                    f"  {idx}. [{item['kind']}] {item['summary']}",
                    f"     {item['evidence']}",
                    f"     input: {item['adversarial_input']}",
                ]
            )
        _emit("\n".join(lines) + "\n", None)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "scan": _cmd_scan,
        "resolve": _cmd_resolve,
        "reach": _cmd_reach,
        "keys": _cmd_keys,
        "pq": _cmd_pq,
        "witness": _cmd_witness,
    }
    try:
        return handlers[args.command](args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"baysoz-sopslattice error: {exc} ({ATTRIBUTION})\n")
        return 2
