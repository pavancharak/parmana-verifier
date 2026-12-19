"""Trust set: the keys a verifier accepts, each pinned by fingerprint.

Mirrors src/trust.mjs. A key is used only when all of these hold:
  - its PEM hashes to the pinned fingerprint (SHA-256 of the SPKI DER);
  - its algorithm matches the algorithm the signature names;
  - it is not marked compromised;
  - the record's createdAt falls within [validFrom, validUntil).

The trust set is supplied by the caller. The verifier never fetches keys.
"""

import hashlib
import re
from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.primitives import serialization

from .algorithms import signature_algorithm, signature_algorithm_names
from .timestamps import parse_timestamp

ALGORITHM_NAMES = signature_algorithm_names()
_FINGERPRINT = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass
class TrustEntry:
    key_id: str
    algorithm: str
    public_key_pem: str
    fingerprint: str
    valid_from: str
    valid_until: Optional[str]
    compromised: bool
    # The business source this key belongs to. Set only for entries of the sources section (D40).
    source: Optional[str] = None


@dataclass
class TrustPolicy:
    keys: dict = field(default_factory=dict)
    hybrid_required_from: Optional[str] = None
    approvers: list = field(default_factory=list)
    sources: dict = field(default_factory=dict)


def key_fingerprint(public_key_pem):
    """Return the "sha256:..." value to pin for a PEM public key."""
    public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    return fingerprint_of_key(public_key)


def fingerprint_of_key(public_key):
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return "sha256:" + hashlib.sha256(der).hexdigest()


def _parse_key_entries(entries, label, require_source=False):
    """Parse a list of key entries into a dict keyId -> TrustEntry (the keys and sources sections, D40)."""
    if not isinstance(entries, list):
        raise ValueError(f"{label} must be an array")

    keys = {}

    for index, entry in enumerate(entries):
        at = f"{label}[{index}]"

        if not isinstance(entry, dict):
            raise ValueError(f"{at} must be an object")

        key_id = entry.get("keyId")
        if not isinstance(key_id, str) or key_id == "":
            raise ValueError(f"{at}.keyId must be a non-empty string")

        if key_id in keys:
            raise ValueError(f'duplicate keyId "{key_id}" in {label}')

        source = entry.get("source")
        if require_source and (not isinstance(source, str) or source == ""):
            raise ValueError(f"{at}.source must be a non-empty string")

        if signature_algorithm(entry.get("algorithm")) is None:
            raise ValueError(f"{at}.algorithm must be one of {', '.join(ALGORITHM_NAMES)}")

        if not isinstance(entry.get("publicKeyPem"), str):
            raise ValueError(f"{at}.publicKeyPem must be a PEM string")

        fingerprint = entry.get("fingerprint")
        if not isinstance(fingerprint, str) or not _FINGERPRINT.match(fingerprint):
            raise ValueError(f'{at}.fingerprint must be "sha256:" followed by 64 lowercase hex digits')

        if parse_timestamp(entry.get("validFrom")) is None:
            raise ValueError(f"{at}.validFrom must be an ISO timestamp")

        valid_until = entry.get("validUntil")
        if valid_until is not None and parse_timestamp(valid_until) is None:
            raise ValueError(f"{at}.validUntil must be an ISO timestamp or null")

        compromised = entry.get("compromised", False)
        if compromised is None:
            compromised = False
        if not isinstance(compromised, bool):
            raise ValueError(f"{at}.compromised must be true or false")

        keys[key_id] = TrustEntry(
            key_id=key_id,
            algorithm=entry["algorithm"],
            public_key_pem=entry["publicKeyPem"],
            fingerprint=fingerprint,
            valid_from=entry["validFrom"],
            valid_until=valid_until,
            compromised=compromised,
            source=source if require_source else None,
        )
    return keys


def parse_trust_policy(document):
    """Parse a trust-set document into a TrustPolicy. Raises ValueError when malformed."""
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise ValueError('trust set must be an object with a "keys" array')

    hybrid_required_from = None
    cutover = document.get("hybridRequiredFrom")
    if cutover is not None:
        if not isinstance(cutover, str) or not cutover.endswith("Z") or parse_timestamp(cutover) is None:
            raise ValueError('hybridRequiredFrom must be an ISO-8601 UTC timestamp ending in "Z"')
        hybrid_required_from = cutover

    # The legacy flags allowLegacyOnly and allowLegacyV2 were removed under decision D24 (trust records are
    # schema version 3 only). A trust file that still sets them is refused, so an old file cannot silently
    # change what is accepted.
    for removed in ("allowLegacyOnly", "allowLegacyV2"):
        if removed in document:
            raise ValueError(
                f"{removed} is no longer supported: trust records are schema version 3 only (decision D24). "
                "Remove this field from the trust file."
            )

    keys = _parse_key_entries(document["keys"], "keys")
    sources = _parse_key_entries(document.get("sources") or [], "sources", require_source=True)

    return TrustPolicy(
        keys=keys,
        hybrid_required_from=hybrid_required_from,
        approvers=_parse_approvers(document.get("approvers")),
        sources=sources,
    )


_APPROVER_ALGORITHMS = ("ed25519", "ml-dsa-65")


def _parse_approvers(section):
    """The approvers section (decision D39). Mirrors parseApprovers in src/trust.mjs.

    Each key is valid for a record created inside its validFrom and validUntil window, and not when revoked.
    """
    if section is None:
        return []
    if not isinstance(section, list):
        raise ValueError("approvers must be an array")

    seen = set()
    approvers = []
    for index, entry in enumerate(section):
        at = f"approvers[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{at} must be an object")
        if not isinstance(entry.get("approverId"), str) or entry["approverId"] == "":
            raise ValueError(f"{at}.approverId must be a non-empty string")
        if not isinstance(entry.get("keyId"), str) or entry["keyId"] == "":
            raise ValueError(f"{at}.keyId must be a non-empty string")
        identity = (entry["approverId"], entry["keyId"])
        if identity in seen:
            raise ValueError(f'duplicate approver key "{entry["keyId"]}" for "{entry["approverId"]}"')
        seen.add(identity)
        if entry.get("algorithm") not in _APPROVER_ALGORITHMS:
            raise ValueError(f"{at}.algorithm must be one of {', '.join(_APPROVER_ALGORITHMS)}")
        if not isinstance(entry.get("publicKeyPem"), str):
            raise ValueError(f"{at}.publicKeyPem must be a PEM string")
        capabilities = entry.get("capabilities")
        if not isinstance(capabilities, list) or not all(isinstance(item, str) for item in capabilities):
            raise ValueError(f"{at}.capabilities must be an array of strings")
        for window in ("validFrom", "validUntil"):
            value = entry.get(window)
            if value is not None and (not isinstance(value, str) or parse_timestamp(value) is None):
                raise ValueError(f"{at}.{window} must be an ISO timestamp or null")
        if "revoked" in entry and not isinstance(entry["revoked"], bool):
            raise ValueError(f"{at}.revoked must be true or false")
        approvers.append(
            {
                "approverId": entry["approverId"],
                "keyId": entry["keyId"],
                "algorithm": entry["algorithm"],
                "publicKeyPem": entry["publicKeyPem"],
                "capabilities": capabilities,
                "validFrom": entry.get("validFrom"),
                "validUntil": entry.get("validUntil"),
                "revoked": entry.get("revoked") is True,
            }
        )
    return approvers
