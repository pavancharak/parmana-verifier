"""Signature algorithms the verifier can check, and the trust-anchor key types it accepts.

This mirrors src/algorithms.mjs. A record names the algorithm of each signature, and a trust file names
the algorithm of each key. Both are looked up here. An algorithm is accepted only if it is listed in
this registry. Records and trust files cannot add one at runtime.

To support a new algorithm: add an entry here, add the matching entry to src/algorithms.mjs, and add
shared conformance vectors that both verifiers pass.
"""

from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
except ImportError:  # cryptography older than the ML-DSA release
    MLDSA65PublicKey = None


@dataclass(frozen=True)
class SignatureAlgorithm:
    name: str
    key_class: Optional[type]
    commitment: bool
    anchor: bool
    available: bool
    unavailable_reason: Optional[str] = None


_REGISTRY = {
    "ed25519": SignatureAlgorithm(
        name="ed25519",
        key_class=Ed25519PublicKey,
        commitment=True,
        anchor=True,
        available=True,
    ),
    "ml-dsa-65": SignatureAlgorithm(
        name="ml-dsa-65",
        key_class=MLDSA65PublicKey,
        commitment=False,
        anchor=True,
        available=MLDSA65PublicKey is not None,
        unavailable_reason="algorithm ml-dsa-65 needs cryptography 48.0.0 or later.",
    ),
}


def signature_algorithm(name) -> Optional[SignatureAlgorithm]:
    """The entry for a signature algorithm name, or None if the name is not registered."""
    if not isinstance(name, str):
        return None
    return _REGISTRY.get(name)


def signature_algorithm_names() -> list:
    return list(_REGISTRY.keys())


def trust_anchor_algorithm(public_key) -> Optional[SignatureAlgorithm]:
    """The registered algorithm whose key class a trust anchor must belong to, or None."""
    for algorithm in _REGISTRY.values():
        if algorithm.anchor and algorithm.key_class is not None and isinstance(public_key, algorithm.key_class):
            return algorithm
    return None
