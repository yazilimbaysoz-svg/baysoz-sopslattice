"""Baysöz Labs <baysozlabs@proton.me> — Shamir quorum and adversarial cut-set tests."""

from __future__ import annotations

from sopslattice.config import load_sops_config, parse_creation_rules, resolve_for_file
from sopslattice.model import KeyGroupSpec, MasterKey
from sopslattice.quorum import evaluate_reachability, minimal_failure_witnesses


def _spec(groups: list[list[str]], threshold: int) -> tuple[tuple[KeyGroupSpec, ...], int, frozenset[str]]:
    specs = tuple(
        KeyGroupSpec(
            index=idx,
            keys=tuple(
                MasterKey(raw=name, canonical=name, kind="age-pq", posture="hybrid-pq", origin="age")
                for name in names
            ),
        )
        for idx, names in enumerate(groups)
    )
    all_keys = frozenset(name for names in groups for name in names)
    return specs, threshold, all_keys


def test_single_group_any_key_recovers() -> None:
    groups, threshold, all_keys = _spec([["k1", "k2", "k3"]], 0)
    reach = evaluate_reachability("secret.yaml", groups, threshold, frozenset({"k3"}))
    assert reach.recoverable and reach.effective_threshold == 1
    assert reach.satisfied_groups == (0,)
    cuts = minimal_failure_witnesses(groups, threshold, all_keys)
    assert cuts and cuts[0].adversarial_input == "k1,k2,k3"


def test_shamir_two_of_three_and_minimal_cuts() -> None:
    groups, threshold, all_keys = _spec([["a1", "a2"], ["b1"], ["c1", "c2"]], 2)
    reach = evaluate_reachability("prod.yaml", groups, threshold, all_keys)
    assert reach.recoverable and reach.effective_threshold == 2
    cuts = minimal_failure_witnesses(groups, threshold, all_keys)
    exact = {frozenset(cut.adversarial_input.split(",")) for cut in cuts}
    assert exact == {
        frozenset({"a1", "a2", "b1"}),
        frozenset({"a1", "a2", "c1", "c2"}),
        frozenset({"b1", "c1", "c2"}),
    }
    for cut in cuts:
        revoked = set(cut.adversarial_input.split(","))
        remaining = all_keys - revoked
        after = evaluate_reachability("prod.yaml", groups, threshold, remaining)
        assert not after.recoverable
        for key in revoked:
            one_back = remaining | {key}
            assert evaluate_reachability("prod.yaml", groups, threshold, one_back).recoverable


def test_default_threshold_equals_group_count() -> None:
    groups, threshold, all_keys = _spec([["a"], ["b"], ["c"]], 0)
    reach = evaluate_reachability("x.yaml", groups, threshold, frozenset({"a", "b"}))
    assert not reach.recoverable and reach.effective_threshold == 3
    assert reach.minimal_failure_witnesses[0].kind == "already-unreachable"


def test_reachability_from_project_config(project) -> None:
    rules = parse_creation_rules(load_sops_config(project / ".sops.yaml")[0])
    resolved = resolve_for_file(rules, project / ".sops.yaml", "secrets/prod/db.yaml")
    assert resolved is not None
    keys = [key.canonical for key in resolved.keys]
    reach = evaluate_reachability("secrets/prod/db.yaml", resolved.groups, resolved.shamir_threshold, frozenset(keys))
    assert reach.recoverable
    assert len(reach.minimal_failure_witnesses) == 3
