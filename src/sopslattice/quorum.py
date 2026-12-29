"""Baysöz Labs <baysozlabs@proton.me> — SOPS Shamir quorum and adversarial witness algebra."""

from __future__ import annotations

import re
from itertools import combinations

from .config import effective_threshold, literal_probe_paths
from .model import KeyGroupSpec, Reachability, Witness

MAX_WITNESSES = 16


def _group_keys(group: KeyGroupSpec) -> tuple[str, ...]:
    return tuple(key.canonical for key in group.keys if key.valid and key.canonical)


def minimal_failure_witnesses(
    groups: tuple[KeyGroupSpec, ...],
    shamir_threshold: int,
    available: frozenset[str],
) -> tuple[Witness, ...]:
    """Compute inclusion-minimal identity-removal sets that break data-key recovery.

    SOPS decrypts a data key iff at least T distinct key groups each contain one
    usable master key. A minimal failure witness removes every available key of
    exactly (satisfied_groups - T + 1) satisfied groups.
    """
    if not groups:
        return ()
    threshold = effective_threshold(groups, shamir_threshold)
    per_group = [tuple(key for key in _group_keys(group) if key in available) for group in groups]
    satisfied = [idx for idx, keys in enumerate(per_group) if keys]
    deficit = len(satisfied) - threshold + 1
    if deficit <= 0:
        return (
            Witness(
                kind="already-unreachable",
                summary="data key is unrecoverable under current identity set",
                evidence=f"threshold={threshold}, satisfied_groups={satisfied}",
                adversarial_input="no additional key removals required",
            ),
        )
    cuts: set[frozenset[str]] = set()
    for killed in combinations(satisfied, deficit):
        cut: set[str] = set()
        for group_idx in killed:
            cut.update(per_group[group_idx])
        cuts.add(frozenset(cut))
    minimal = sorted(
        (cut for cut in cuts if not any(other < cut for other in cuts)),
        key=lambda cut: (len(cut), sorted(cut)),
    )
    witnesses: list[Witness] = []
    for cut in minimal[:MAX_WITNESSES]:
        remaining = available - cut
        remaining_ok = sum(1 for keys in per_group if any(k in remaining for k in keys))
        witnesses.append(
            Witness(
                kind="identity-loss",
                summary=f"revoke {len(cut)} identity key(s) to break the {threshold}-of-{len(groups)} Shamir quorum",
                evidence=f"satisfied_groups_after_cut={remaining_ok}/{threshold}",
                adversarial_input=",".join(sorted(cut)),
            )
        )
    return tuple(witnesses)


def evaluate_reachability(
    path: str,
    groups: tuple[KeyGroupSpec, ...],
    shamir_threshold: int,
    available: frozenset[str],
) -> Reachability:
    """Evaluate exact SOPS data-key recovery for an operator identity set."""
    threshold = effective_threshold(groups, shamir_threshold)
    satisfied: list[int] = []
    unsatisfied: list[int] = []
    for group in groups:
        if any(key.canonical in available for key in group.keys if key.valid):
            satisfied.append(group.index)
        else:
            unsatisfied.append(group.index)
    recoverable = len(groups) > 0 and len(satisfied) >= threshold
    proof = (
        f"SOPS quorum {threshold}-of-{len(groups)} groups: "
        f"satisfied={satisfied}, unsatisfied={unsatisfied}; "
        f"available_keys={len(available)}"
    )
    return Reachability(
        path=path,
        recoverable=recoverable,
        available_keys=available,
        satisfied_groups=tuple(satisfied),
        unsatisfied_groups=tuple(unsatisfied),
        effective_threshold=threshold,
        proof=proof,
        minimal_failure_witnesses=minimal_failure_witnesses(groups, shamir_threshold, available),
    )


def adversarial_path_witness(path_regex: str, relative_path: str = "") -> Witness | None:
    """Construct a concrete POSIX/Windows separator divergence witness."""
    probes = literal_probe_paths(path_regex) if not relative_path else [relative_path]
    for probe in probes:
        posix = probe
        windows = probe.replace("/", "\\")
        if not posix or posix == windows:
            continue
        try:
            posix_matches = re.search(path_regex, posix) is not None
            win_matches = re.search(path_regex, windows) is not None
        except re.error:
            return None
        if posix_matches != win_matches:
            return Witness(
                kind="path-separator-divergence",
                summary="creation_rule matches on POSIX but diverges on Windows (or vice versa)",
                evidence=f"path_regex={path_regex!r}; POSIX={posix_matches}; Windows={win_matches}",
                adversarial_input=windows if posix_matches else posix,
            )
    return None
