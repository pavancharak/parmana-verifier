"""Signed verifier policy (see parmana-core docs/internal/designs/VERIFIER-POLICY.md, sections 2.1 to 2.3).

Mirrors src/policy.mjs. This step checks the policy file itself: it must be
signed by the owner's public key (held in the verifier's own configuration, not
in the file), be a supported version, and be well formed. Judging records by the
policy's phases is not done here yet.
"""

import base64
import binascii
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from .canonical import canonical_bytes
from .timestamps import parse_timestamp

SUPPORTED_POLICY_VERSION = 1
SUPPORTED_POLICY_SCHEMA_VERSION = 3

_BASE64 = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")


def verify_verifier_policy(policy, owner_public_key_pem):
    """Return {valid, errors, phases}. Valid only when the signature verifies with the owner key and every field is well formed."""
    errors = []

    if not isinstance(policy, dict):
        return {"valid": False, "errors": ["policy must be a JSON object"], "phases": []}

    if owner_public_key_pem is None:
        errors.append("no owner policy key configured: the policy cannot be checked.")
    else:
        signature = policy.get("signature")

        if (
            not isinstance(signature, dict)
            or signature.get("algorithm") != "ed25519"
            or not isinstance(signature.get("value"), str)
            or not _BASE64.match(signature["value"])
        ):
            errors.append("policy signature must be an ed25519 signature with a base64 value.")
        else:
            unsigned = {key: value for key, value in policy.items() if key != "signature"}
            signature_valid = False

            try:
                public_key = serialization.load_pem_public_key(owner_public_key_pem.encode("utf-8"))
                public_key.verify(base64.b64decode(signature["value"], validate=True), canonical_bytes(unsigned))
                signature_valid = True
            except (ValueError, TypeError, binascii.Error, InvalidSignature):
                signature_valid = False

            if not signature_valid:
                errors.append("policy signature does not verify with the owner policy key.")

    if policy.get("policyVersion") != SUPPORTED_POLICY_VERSION:
        errors.append(
            f"unsupported policyVersion {policy.get('policyVersion')!r}: this verifier supports {SUPPORTED_POLICY_VERSION}."
        )

    if policy.get("schemaVersion") != SUPPORTED_POLICY_SCHEMA_VERSION:
        errors.append(
            f"unsupported schemaVersion {policy.get('schemaVersion')!r}: this verifier supports {SUPPORTED_POLICY_SCHEMA_VERSION}."
        )

    phases = policy.get("phases")

    if not isinstance(phases, list) or len(phases) == 0:
        errors.append("policy must have a non-empty phases array.")
    else:
        previous = None

        for index, phase in enumerate(phases):
            at = None
            if isinstance(phase, dict) and isinstance(phase.get("validFrom"), str) and phase["validFrom"].endswith("Z"):
                at = parse_timestamp(phase["validFrom"])

            if at is None:
                errors.append(f'phase {index}: validFrom must be an ISO-8601 UTC timestamp ending in "Z".')
                continue

            if previous is not None and at <= previous:
                errors.append(
                    f"phase {index}: validFrom must be later than the previous phase (phases only move forward)."
                )
            previous = at

            required = phase.get("requiredAlgorithms")
            allowed = phase.get("allowedAlgorithms")

            if not _is_string_list(required) or not _is_string_list(allowed):
                errors.append(f"phase {index}: requiredAlgorithms and allowedAlgorithms must be arrays of strings.")
                continue

            for name in required:
                if name not in allowed:
                    errors.append(f"phase {index}: required algorithm {name} is not in allowedAlgorithms.")

    return {"valid": not errors, "errors": errors, "phases": phases if not errors else []}


def _is_string_list(value):
    return isinstance(value, list) and all(isinstance(entry, str) for entry in value)
