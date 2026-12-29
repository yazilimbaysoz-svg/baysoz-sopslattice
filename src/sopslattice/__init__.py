"""baysoz-sopslattice — Offline SOPS creation-rule, quorum and post-quantum oracle.

Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-sopslattice
"""

from .config import load_sops_config, parse_creation_rules, resolve_for_file
from .identity import load_identities
from .keys import bech32_decode, bech32_encode, parse_master_key, public_key_from_age_identity
from .model import (
    AuditResult,
    Finding,
    KeyKind,
    MasterKey,
    PolicyLimits,
    QuantumPosture,
    ResolvedPolicy,
    Severity,
    Witness,
)
from .quorum import adversarial_path_witness, evaluate_reachability, minimal_failure_witnesses
from .rules import ATTRIBUTION, VERSION, audit
from .sarif import to_sarif

__version__ = VERSION
__attribution__ = ATTRIBUTION

__all__ = [
    "ATTRIBUTION",
    "AuditResult",
    "Finding",
    "KeyKind",
    "MasterKey",
    "PolicyLimits",
    "QuantumPosture",
    "ResolvedPolicy",
    "Severity",
    "VERSION",
    "Witness",
    "__attribution__",
    "__version__",
    "adversarial_path_witness",
    "audit",
    "bech32_decode",
    "bech32_encode",
    "evaluate_reachability",
    "load_identities",
    "load_sops_config",
    "minimal_failure_witnesses",
    "parse_creation_rules",
    "parse_master_key",
    "public_key_from_age_identity",
    "resolve_for_file",
    "to_sarif",
]
