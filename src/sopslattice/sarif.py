"""Baysöz Labs <baysozlabs@proton.me> — deterministic SARIF 2.1.0 emitter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .model import AuditResult, Finding, Severity

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_URI = "https://github.com/yazilimbaysoz-svg/baysoz-sopslattice"


def _level(severity: Severity) -> str:
    return {
        Severity.ERROR: "error",
        Severity.WARNING: "warning",
        Severity.INFO: "note",
    }[severity]


def _relative_uri(path: str, root: str) -> str:
    candidate = Path(path)
    base = Path(root)
    try:
        return candidate.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return candidate.as_posix()


def _rule_descriptor(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.rule_id,
        "name": finding.rule_id.replace("-", "_"),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.title + " — Baysöz Labs <baysozlabs@proton.me>"},
        "defaultConfiguration": {"level": _level(finding.severity)},
        "helpUri": TOOL_URI,
        "properties": {"tags": ["security", "sops", "baysöz-labs", *finding.tags], "cwe": finding.cwe},
    }


def _sarif_result(finding: Finding, root: str) -> dict[str, Any]:
    return {
        "ruleId": finding.rule_id,
        "level": _level(finding.severity),
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _relative_uri(finding.path, root)},
                    "region": {"startLine": max(1, finding.line)},
                }
            }
        ],
        "properties": {
            "attribution": "Baysöz Labs <baysozlabs@proton.me>",
            "remediation": finding.remediation,
            "cwe": finding.cwe,
            "witness": {
                "kind": finding.witness.kind,
                "summary": finding.witness.summary,
                "evidence": finding.witness.evidence,
                "adversarial_input": finding.witness.adversarial_input,
            },
        },
    }


def to_sarif(result: AuditResult) -> dict[str, Any]:
    """Render an AuditResult as a valid SARIF 2.1.0 document."""
    findings = result.sorted_findings()
    descriptors: dict[str, dict[str, Any]] = {}
    for finding in findings:
        descriptors.setdefault(finding.rule_id, _rule_descriptor(finding))
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-sopslattice",
                        "version": result.version,
                        "informationUri": TOOL_URI,
                        "organization": "Baysöz Labs <baysozlabs@proton.me>",
                        "rules": [descriptors[key] for key in sorted(descriptors)],
                    }
                },
                "results": [_sarif_result(finding, result.root) for finding in findings],
                "properties": {
                    "attribution": "Baysöz Labs <baysozlabs@proton.me>",
                    "files_scanned": len(result.encrypted),
                    "rules_resolved": len(result.files),
                    "counts": result.counts(),
                },
            }
        ],
    }


def dump_sarif(result: AuditResult, output: str | Path | None = None) -> str:
    text = json.dumps(to_sarif(result), indent=2, ensure_ascii=False) + "\n"
    if output is not None:
        Path(output).write_text(text, encoding="utf-8")
    return text
