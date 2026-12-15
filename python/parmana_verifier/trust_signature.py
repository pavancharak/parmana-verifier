"""Trust-file signing (decision D30), matching src/trust-signature.mjs.

A trust file is trusted only with a detached signature over its exact bytes, in `<trust>.sig`,
made by the key given as the trust anchor. The anchor may be any registered algorithm (see algorithms.py).
The anchor is supplied by the operator, outside the trust file, so changing the file alone cannot change
which keys it trusts.
"""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from .algorithms import signature_algorithm_names, trust_anchor_algorithm

TRUST_SIGNATURE_SUFFIX = ".sig"


def verify_trust_file_signature(trust_bytes, signature_bytes, anchor_pem):
    """Returns {"valid": True} or {"valid": False, "reason": ...}. Never raises for a bad anchor or signature."""
    try:
        anchor = serialization.load_pem_public_key(anchor_pem)
    except (ValueError, TypeError):
        return {"valid": False, "reason": "the trust anchor is not a valid PEM public key."}

    algorithm = trust_anchor_algorithm(anchor)

    if algorithm is None or not algorithm.available:
        names = ", ".join(signature_algorithm_names())
        return {"valid": False, "reason": f"the trust anchor must be a public key of a supported algorithm: {names}."}

    try:
        anchor.verify(signature_bytes, trust_bytes)
    except InvalidSignature:
        return {"valid": False, "reason": "the trust file's signature does not verify against the trust anchor."}

    return {"valid": True}
