"""Policy change approval records (D40). Mirrors src/policy-change.mjs.

Checks: Parmana's signature over the record's signed fields, including the embedded step-up authorization; and
the step-up authorization against the checker key the record names (approverKeyId), with its timing. The nonce is
single-use across records, so it is reported as not checked.
"""

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from .canonical import canonical_bytes
from .signatures import Context, verify_entry, verify_envelope
from .timestamps import parse_timestamp
from .trust import TrustEntry, fingerprint_of_key

_EARLIEST = "1970-01-01T00:00:00.000Z"


def verify_policy_change_approval(record, trust_keys, approvers=None):
    """Check a policy change approval record. trust_keys maps keyId -> TrustEntry (the Parmana keys)."""
    errors = []
    checks = {"recordSignature": False, "stepUpAuthorization": None}

    if not isinstance(record, dict) or not isinstance(record.get("signature"), dict):
        return {"valid": False, "checks": checks, "errors": ["the record has no signature object."], "notChecked": ["nonce"]}

    signature = record["signature"]

    # Parmana's signature over the record's signed fields. Fields that are absent are left out of the bytes, as in core.
    signed_fields = (
        "policyChangeApprovalRecordId",
        "pendingPolicyChangeId",
        "policyName",
        "policyVersion",
        "proposedBy",
        "approvedBy",
        "approverKeyId",
        "proposedAt",
        "approvedAt",
        "contentHashBefore",
        "contentHashAfter",
        "previousRecordHash",
        "stepUpAuthorization",
    )
    signed = {name: record[name] for name in signed_fields if record.get(name) is not None}

    checks["recordSignature"] = verify_entry(
        {"algorithm": signature.get("algorithm"), "keyId": signature.get("keyId"), "signature": signature.get("value")},
        canonical_bytes(signed),
        Context(trust_keys, signature.get("signedAt") or record.get("approvedAt")),
        errors,
    )

    if record.get("stepUpAuthorization") is not None:
        result = _verify_step_up_authorization(record, approvers or [])
        checks["stepUpAuthorization"] = result["valid"]
        errors.extend(result["errors"])

    return {
        "valid": bool(checks["recordSignature"] and checks["stepUpAuthorization"] is not False),
        "checks": checks,
        "errors": errors,
        "notChecked": ["nonce"],
    }


def _verify_step_up_authorization(record, approvers):
    errors = []
    step_up = record["stepUpAuthorization"]
    payload = step_up.get("payload") if isinstance(step_up, dict) else None

    if not isinstance(payload, dict):
        return {"valid": False, "errors": ["stepUpAuthorization has no payload."]}

    if payload.get("pendingPolicyChangeId") != record.get("pendingPolicyChangeId"):
        errors.append("the step-up authorization is for a different pending change.")

    if payload.get("action") != "approve":
        errors.append(f'the step-up authorization is for "{payload.get("action")}", not approve.')

    approver = next((key for key in approvers if _approver_key_id(key["publicKeyPem"]) == record.get("approverKeyId")), None)

    if approver is None:
        errors.append("the record's approverKeyId matches no approver in the trust file.")
        return {"valid": False, "errors": errors}

    checker_keys = _checker_trust_map(approvers)
    authorized_at = payload.get("authorizedAt")
    message = canonical_bytes(payload)
    signed_by = False

    if payload.get("version") == 1:
        signed_by = step_up.get("keyId") == approver["keyId"]
        if not signed_by:
            errors.append("the step-up authorization was not signed by the approver key the record names.")
        ok = verify_entry(
            {"algorithm": step_up.get("algorithm"), "keyId": step_up.get("keyId"), "signature": step_up.get("signature")},
            message,
            Context(checker_keys, authorized_at),
            errors,
        )
        if not ok:
            return {"valid": False, "errors": errors}
    elif payload.get("version") == 2:
        signatures = step_up.get("signatures")
        if not isinstance(signatures, list):
            return {"valid": False, "errors": ["a version 2 step-up authorization needs a signatures array."]}
        signed_by = any(isinstance(entry, dict) and entry.get("keyId") == approver["keyId"] for entry in signatures)
        if not signed_by:
            errors.append("the step-up authorization was not signed by the approver key the record names.")
        ok = verify_envelope(signatures, message, Context(checker_keys, authorized_at), errors)
        if not ok:
            return {"valid": False, "errors": errors}
    else:
        return {"valid": False, "errors": [f"unsupported step-up authorization version {payload.get('version')!r}."]}

    authorized = parse_timestamp(authorized_at)
    approved = parse_timestamp(record.get("approvedAt"))
    expires = parse_timestamp(payload.get("expiresAt"))

    if authorized is None or approved is None or expires is None:
        errors.append("the step-up authorization or the record has no valid time.")
    else:
        if authorized > approved:
            errors.append("the approval was recorded before the step-up authorization was made.")
        if approved >= expires:
            errors.append("the approval was recorded after the step-up authorization expired.")

    return {"valid": not errors and signed_by, "errors": errors}


def _checker_trust_map(approvers):
    trust = {}
    for key in approvers:
        public_key = load_pem_public_key(key["publicKeyPem"].encode("utf-8"))
        trust[key["keyId"]] = TrustEntry(
            key_id=key["keyId"],
            algorithm=key["algorithm"],
            public_key_pem=key["publicKeyPem"],
            fingerprint=fingerprint_of_key(public_key),
            valid_from=key.get("validFrom") or _EARLIEST,
            valid_until=key.get("validUntil"),
            compromised=key.get("revoked") is True,
        )
    return trust


def _approver_key_id(public_key_pem):
    public_key = load_pem_public_key(public_key_pem.encode("utf-8"))
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()
