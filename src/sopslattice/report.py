"""Baysöz Labs <baysozlabs@proton.me> — text and JSON report rendering."""

from __future__ import annotations

import json
from typing import Any

from .model import AuditResult, Finding, Reachability, ResolvedPolicy


def to_dict(result: AuditResult) -> dict[str, Any]:
    return {
        "tool": "baysoz-sopslattice",
        "version": result.version,
        "attribution": result.attribution,
        "root": result.root,
        "config": result.config,
        "counts": result.counts(),
        "files_resolved": [
            {
                "file": item.file_path,
                "relative_path": item.relative_path,
                "rule_index": item.rule_index,
                "path_regex": item.path_regex,
                "groups": len(item.groups),
                "effective_threshold": item.effective_threshold,
                "keys": [key.canonical for key in item.keys],
                "windows_divergence": item.windows_divergence,
            }
            for item in result.files
        ],
        "encrypted_files": [
            {
                "path": item.path,
                "version": item.version,
                "groups": len(item.groups),
                "effective_threshold": item.effective_threshold,
                "mac_is_encrypted": item.mac_is_encrypted,
                "plaintext_leaks": list(item.plaintext_leaks),
                "keys": [entry.canonical for group in item.groups for entry in group],
            }
            for item in result.encrypted
        ],
        "pq_inventory": result.pq_inventory,
        "findings": [_finding_dict(item) for item in result.sorted_findings()],
    }


def _finding_dict(finding: Finding) -> dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity.value,
        "title": finding.title,
        "path": finding.path,
        "line": finding.line,
        "message": finding.message,
        "cwe": finding.cwe,
        "remediation": finding.remediation,
        "witness": {
            "kind": finding.witness.kind,
            "summary": finding.witness.summary,
            "evidence": finding.witness.evidence,
            "adversarial_input": finding.witness.adversarial_input,
        },
    }


def dump_json(result: AuditResult) -> str:
    return json.dumps(to_dict(result), indent=2, ensure_ascii=False) + "\n"


def render_text(result: AuditResult) -> str:
    counts = result.counts()
    lines = [
        "baysoz-sopslattice v" + result.version + " — Baysöz Labs <baysozlabs@proton.me>",
        f"config: {result.config}",
        f"root: {result.root}",
        f"scanned: {len(result.encrypted)} encrypted file(s), {len(result.files)} rule resolution(s)",
        f"findings: {counts['error']} error(s), {counts['warning']} warning(s), {counts['info']} info",
        "",
    ]
    for finding in result.sorted_findings():
        lines.append(
            f"[{finding.severity.value.upper():7}] {finding.rule_id} {finding.path}:{finding.line}"
        )
        lines.append(f"  {finding.message}")
        lines.append(f"  witness ({finding.witness.kind}): {finding.witness.evidence}")
        lines.append(f"  adversarial input: {finding.witness.adversarial_input}")
        lines.append(f"  fix: {finding.remediation}")
        lines.append("")
    if not result.findings:
        lines.append("PASS: zero findings across all SOPS lattice invariants.")
    return "\n".join(lines).rstrip() + "\n"


def render_reachability(reach: Reachability) -> str:
    lines = [
        "baysoz-sopslattice reach — Baysöz Labs <baysozlabs@proton.me>",
        f"file: {reach.path}",
        f"recoverable: {reach.recoverable}",
        f"quorum: {reach.effective_threshold} key group(s) required",
        f"satisfied groups: {list(reach.satisfied_groups)}",
        f"unsatisfied groups: {list(reach.unsatisfied_groups)}",
        f"proof: {reach.proof}",
        "minimal adversarial failure witnesses:",
    ]
    for idx, witness in enumerate(reach.minimal_failure_witnesses, 1):
        lines.append(f"  {idx}. {witness.summary}")
        lines.append(f"     {witness.evidence}")
        lines.append(f"     revoke: {witness.adversarial_input}")
    return "\n".join(lines) + "\n"


def render_resolution(resolved: ResolvedPolicy | None, file: str) -> str:
    lines = ["baysoz-sopslattice resolve — Baysöz Labs <baysozlabs@proton.me>", f"file: {file}"]
    if resolved is None:
        lines.append("status: NO MATCHING CREATION RULE")
        return "\n".join(lines) + "\n"
    lines.extend(
        [
            f"relative path: {resolved.relative_path}",
            f"creation rule: #{resolved.rule_index} path_regex={resolved.path_regex!r}",
            f"key groups: {len(resolved.groups)}",
            f"effective threshold: {resolved.effective_threshold}-of-{len(resolved.groups)}",
            f"POSIX match: {resolved.posix_match}; Windows match: {resolved.windows_match}",
            f"windows_divergence: {resolved.windows_divergence}",
            "master keys:",
        ]
    )
    for group in resolved.groups:
        lines.append(f"  group[{group.index}]:")
        for key in group.keys:
            lines.append(
                f"    - {key.kind.value} [{key.posture.value}] {key.canonical} valid={key.valid}"
            )
    return "\n".join(lines) + "\n"
