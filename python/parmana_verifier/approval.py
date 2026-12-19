"""Offline check for an Approval Artifact (version 2 or 3), produced by parmana-core.

Mirrors src/approval.mjs. Uses only the approval, a snapshot of the trusted issuers, the time you give
it, and optionally a nonce store. It checks what parmana-core's ApprovalVerifier checks:

  - the issuer's key is in the snapshot for that approver, is not revoked, and the snapshot gives the
    algorithm it is registered for;
  - every signature names that algorithm (the downgrade guard) and verifies over the canonical bytes of
    the payload. Version 3 has a signatures array; version 2 has one signature, under the payload's issuer;
  - the approval has not expired at `now` (expiresAt is strict, as in core).

With a request, it also checks the capability and resource, that the issuer may grant the capability,
the request digest, and the scope. With a nonce store, it consumes the nonce, but only when every other
check has passed. Without a store, the nonce is reported in not_checked.

This check does not decide whether a record should be refused for a failing approval; a trust record
does not embed an approval.
"""

import base64
import binascii
import hashlib
from datetime import UTC, datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from .canonical import canonical_bytes
from .timestamps import parse_timestamp

_ALGORITHMS = {"ed25519", "ml-dsa-65"}


def approval_request_digest(facts):
    """SHA-256 over the canonical form of the action, target and parameters (as parmana-core)."""
    return hashlib.sha256(
        canonical_bytes(
            {
                "action": facts["action"],
                "intentTarget": facts.get("intentTarget"),
                "intentParameters": facts.get("intentParameters") or {},
            }
        )
    ).hexdigest()


def approval_scope_satisfied(actual, scope):
    """Whether a scope is satisfied by a value, as parmana-core's evaluateApprovalScope."""
    comparator = scope.get("comparator")
    value = scope.get("value")
    if comparator == "eq":
        return actual == value
    if type(actual) not in (int, float):
        return False
    if comparator == "between":
        return (
            isinstance(value, dict)
            and type(value.get("min")) in (int, float)
            and type(value.get("max")) in (int, float)
            and value["min"] <= actual <= value["max"]
        )
    if type(value) not in (int, float):
        return False
    return {
        "lte": actual <= value,
        "gte": actual >= value,
        "lt": actual < value,
        "gt": actual > value,
    }.get(comparator, False)


class MemoryNonceStore:
    """Consumed nonces, kept in memory until each one's expiry. Use one store for the life of the process."""

    def __init__(self):
        self._consumed = {}

    def check_and_record(self, nonce, expires_at, now):
        """True if the nonce was unseen and is now recorded; False if it was already used."""
        for seen, until in list(self._consumed.items()):
            if until <= now:
                del self._consumed[seen]
        if nonce in self._consumed:
            return False
        self._consumed[nonce] = parse_timestamp(expires_at)
        return True


def _key_for(issuer):
    try:
        return serialization.load_pem_public_key(issuer["publicKeyPem"].encode("utf-8"))
    except Exception:  # noqa: BLE001 -- a bad key is a refusal, not an error
        return None


def _verify_entry(entry, issuer, message):
    if not isinstance(entry, dict) or not isinstance(entry.get("signature"), str):
        return False
    algorithm = entry.get("algorithm")
    if algorithm not in _ALGORITHMS or issuer.get("algorithm") != algorithm:
        return False
    key = _key_for(issuer)
    if key is None:
        return False
    # Downgrade guard: the key's own type must be the algorithm the entry names.
    if algorithm == "ed25519" and not isinstance(key, Ed25519PublicKey):
        return False
    if algorithm == "ml-dsa-65" and not isinstance(key, MLDSA65PublicKey):
        return False
    try:
        signature = base64.b64decode(entry["signature"], validate=True)
    except (binascii.Error, ValueError):
        return False
    try:
        key.verify(signature, message)
    except InvalidSignature:
        return False
    return True


def verify_approval_signature(
    approval, issuers, now=None, request=None, nonce_store=None
):
    """Verifies an approval offline. Returns a dict with valid, checks, errors and not_checked.

    issuers: a list of {approverId, keyId, algorithm, publicKeyPem, revoked?, capabilities?}.
    now: a datetime or an ISO-8601 string; defaults to the current time.
    request: {action, resourceId, requestFacts, requestedValue, scopeField?}; omit to skip request checks.
    nonce_store: anything with check_and_record(nonce, expires_at, now); omit to leave the nonce unchecked.
    """
    errors = []
    checks = {}
    not_checked = []

    moment = _as_datetime(now) if now is not None else datetime.now(UTC)
    payload = approval.get("payload") if isinstance(approval, dict) else None
    if (
        not isinstance(payload, dict)
        or type(payload.get("version")) is not int
        or payload["version"] not in (2, 3)
    ):
        return _result(False, checks, ["payload.version must be 2 or 3."], not_checked)

    issuer_ref = (
        payload.get("issuer") if isinstance(payload.get("issuer"), dict) else {}
    )
    if not isinstance(issuers, list):
        return _result(
            False,
            checks,
            ["issuers must be a list of trusted issuer keys."],
            not_checked,
        )

    if payload["version"] == 2:
        sig = approval.get("signature")
        entries = (
            [
                {
                    "algorithm": sig.get("algorithm"),
                    "keyId": issuer_ref.get("keyId"),
                    "signature": sig.get("value"),
                }
            ]
            if isinstance(sig, dict)
            else []
        )
    else:
        raw = approval.get("signatures")
        entries = (
            [
                {
                    "algorithm": e.get("algorithm"),
                    "keyId": e.get("keyId"),
                    "signature": e.get("signature"),
                }
                if isinstance(e, dict)
                else {}
                for e in raw
            ]
            if isinstance(raw, list)
            else []
        )
    if not entries:
        return _result(False, checks, ["the approval has no signature."], not_checked)

    message = canonical_bytes(payload)

    resolved = [
        next(
            (
                issuer
                for issuer in issuers
                if isinstance(issuer, dict)
                and issuer.get("approverId") == issuer_ref.get("approverId")
                and issuer.get("keyId") == entry.get("keyId")
            ),
            None,
        )
        for entry in entries
    ]

    checks["issuerKnown"] = all(issuer is not None for issuer in resolved)
    if not checks["issuerKnown"]:
        errors.append("an entry's key is not a trusted issuer for this approver.")

    checks["notRevoked"] = all(
        issuer is not None and issuer.get("revoked") is not True for issuer in resolved
    )
    if not checks["notRevoked"]:
        errors.append("an issuer key is revoked.")

    checks["signaturesVerified"] = all(
        issuer is not None and _verify_entry(entry, issuer, message)
        for entry, issuer in zip(entries, resolved)
    )
    if not checks["signaturesVerified"]:
        errors.append(
            "a signature does not verify, or names an algorithm its key does not have."
        )

    expires = parse_timestamp(payload.get("expiresAt"))
    checks["notExpired"] = expires is not None and moment < expires
    if not checks["notExpired"]:
        errors.append("the approval has expired.")

    if request is not None:
        checks["capabilityMatches"] = payload.get("capability") == request.get("action")
        if not checks["capabilityMatches"]:
            errors.append("the approval is for a different capability.")

        checks["capabilityGranted"] = checks["issuerKnown"] and all(
            request.get("action") in (issuer.get("capabilities") or [])
            for issuer in resolved
        )
        if not checks["capabilityGranted"]:
            errors.append("the issuer may not grant this capability.")

        if request.get("resourceId") is not None:
            checks["resourceMatches"] = payload.get("resourceId") == request["resourceId"]
            if not checks["resourceMatches"]:
                errors.append("the approval covers a different resource.")
        else:
            not_checked.append("resource")

        checks["requestMatches"] = payload.get(
            "requestDigest"
        ) == approval_request_digest(request["requestFacts"])
        if not checks["requestMatches"]:
            errors.append("the request does not match the one the approver reviewed.")

        if request.get("requestedValue") is not None:
            scope = payload.get("scope") if isinstance(payload.get("scope"), dict) else {}
            checks["scopeSatisfied"] = (
                request.get("scopeField") is None
                or scope.get("field") == request.get("scopeField")
            ) and approval_scope_satisfied(request["requestedValue"], scope)
            if not checks["scopeSatisfied"]:
                errors.append("the requested value is outside the approval's scope.")
        else:
            not_checked.append("scope")
    else:
        not_checked.append("request")

    prior_passed = all(checks.values())
    if nonce_store is not None:
        checks["nonceUnseen"] = prior_passed and nonce_store.check_and_record(
            payload.get("nonce"), payload.get("expiresAt"), moment
        )
        if prior_passed and not checks["nonceUnseen"]:
            errors.append("the nonce was already used.")
    else:
        not_checked.append("nonce")

    return _result(all(checks.values()), checks, errors, not_checked)


def _result(valid, checks, errors, not_checked):
    return {
        "valid": valid,
        "checks": checks,
        "errors": errors,
        "notChecked": not_checked,
    }


def _as_datetime(value):
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    parsed = parse_timestamp(value)
    if parsed is None:
        raise ValueError("now must be a datetime or an ISO-8601 time with a zone")
    return parsed


def verify_record_approval(approval, record, approvers):
    """Verifies an approval a trust record embeds (D39). Mirrors verifyRecordApproval in src/approval.mjs.

    The record's transaction.intent is the request. The approval's keys must have been valid at the record's
    createdAt: inside validFrom and validUntil, and not revoked. Resource and scope are not checked, and the
    nonce is not consumed.
    """
    intent = (record.get("transaction") or {}).get("intent")
    if not isinstance(intent, dict) or not isinstance(intent.get("action"), str):
        return _result(False, {}, ["the record has no intent to check the approval against."], [])

    created = parse_timestamp(record.get("createdAt"))
    payload = approval.get("payload") if isinstance(approval, dict) else None
    issuer = payload.get("issuer") if isinstance(payload, dict) and isinstance(payload.get("issuer"), dict) else {}
    if isinstance(payload, dict) and payload.get("version") == 2:
        used = {issuer.get("keyId")}
    else:
        used = {entry.get("keyId") for entry in (approval.get("signatures") or []) if isinstance(entry, dict)}

    if created is not None:
        for key in approvers or []:
            if key.get("keyId") not in used or key.get("approverId") != issuer.get("approverId"):
                continue
            valid_from = parse_timestamp(key["validFrom"]) if key.get("validFrom") else None
            valid_until = parse_timestamp(key["validUntil"]) if key.get("validUntil") else None
            outside = (valid_from is not None and valid_from > created) or (
                valid_until is not None and valid_until <= created
            )
            if key.get("revoked") is True or outside:
                return _result(
                    False,
                    {"keyWindowValid": False},
                    [
                        f"the approver key {key['keyId']} was not valid when the record was created (it is revoked, or outside its validity window)."
                    ],
                    [],
                )

    return verify_approval_signature(
        approval,
        approvers or [],
        now=record.get("createdAt"),
        request={
            "action": intent["action"],
            "requestFacts": {
                "action": intent["action"],
                "intentTarget": intent.get("target"),
                "intentParameters": intent.get("parameters"),
            },
        },
    )

