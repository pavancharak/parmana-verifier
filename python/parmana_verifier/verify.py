"""Offline verification of an Execution Trust Record (schema version 3 only, decision D24).

Mirrors src/verify.mjs. Checks run on the record alone:
  1. trustRecordHash equals the SHA-256 (hex) of the canonical record fields.
  2. signatures is a list of one or two entries, each for a different algorithm.
     Every entry is a valid signature over the whole record, made by a trusted
     key named by its keyId (see trust.py for the trust rules). A single valid
     entry is accepted.
  3. If a cutover is given (hybrid_required_from, from the trust file), a record
     created at or after it must carry both entries (ADR-0016).

Schema version 3 signs every top-level field except signatures, schemaVersion,
verifications and receipts, plus the schema version itself. There is no legacy
signature, and schema versions 2 and unversioned records are refused.

Supported algorithms:
  ed25519     Ed25519 keys. Messages over 4096 bytes may be signed as a
              commitment: the prefix below followed by the SHA-512 digest of
              the message. A raw signature is also accepted. A commitment over
              a small message is rejected.
  ml-dsa-65  ML-DSA-65 keys, verified over the same message as the ed25519
              entry. There is no commitment form. Needs cryptography 48.0.0 or
              later.

The verifier reads no environment variables and private keys, and makes no
network calls.
"""

import base64
import binascii
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from .algorithms import signature_algorithm
from .canonical import canonical_bytes
from .correspondence import correspondence_report
from .phases import phase_in_force, phases_from_cutover
from .timestamps import parse_timestamp
from .trust import fingerprint_of_key

RAW_MESSAGE_LIMIT_BYTES = 4096
COMMITMENT_PREFIX = b"PARMANA-ED25519-LARGE-MESSAGE-V1\x00"
WHOLE_RECORD_SCHEMA_VERSION = 3

# The fields covered by trustRecordHash.
HASH_FIELDS = ("trustRecordId", "businessTransactionId", "transaction", "authorization", "executions", "createdAt")
# Top-level fields that a version 3 message does not cover. "signature" is listed so the exclusion
# matches parmana-core, which once carried that field.
WHOLE_RECORD_EXCLUDED_FIELDS = ("signature", "signatures", "schemaVersion", "verifications", "receipts")




class _Context:
    def __init__(self, trust_keys, created_at):
        self.trust_keys = trust_keys
        self.created_at = created_at


def canonical_trust_record(record):
    """The fields covered by trustRecordHash."""
    # A field the record does not have is left out, as JSON.stringify leaves out undefined values in the JavaScript verifier.
    return {key: record[key] for key in HASH_FIELDS if key in record}


def hybrid_message(record):
    """The message the signatures array covers: every top-level field except the excluded ones, plus schemaVersion 3."""
    covered = {key: value for key, value in record.items() if key not in WHOLE_RECORD_EXCLUDED_FIELDS}
    covered["schemaVersion"] = WHOLE_RECORD_SCHEMA_VERSION
    return canonical_bytes(covered)


def verify_execution_trust_record(record, trust_keys, hybrid_required_from=None, verified_policy=None):
    """Check a record and return the verdict with its correspondence report. The report is computed after the verdict,
    so every caller gets the gated result: "not_checked" for a record that does not verify. `valid` alone decides the
    exit code."""
    result = _verify_trust_record_checks(record, trust_keys, hybrid_required_from, verified_policy)
    result["correspondence"] = correspondence_report(record, result["valid"])
    return result


def _verify_trust_record_checks(record, trust_keys, hybrid_required_from=None, verified_policy=None):
    """Verify a record against a trust set (a dict keyId -> TrustEntry).

    hybrid_required_from is the optional cutover from the trust file. Returns a dict with valid, errors and
    checks, the same shape as the Node verifier's result.
    """
    errors = []

    if not isinstance(record, dict):
        return {"valid": False, "errors": ["record must be a JSON object"], "checks": {}}

    # Schema version 3 only (decision D24). Any other version, or none, is refused before any signature is read.
    if record.get("schemaVersion") != WHOLE_RECORD_SCHEMA_VERSION:
        return {
            "valid": False,
            "errors": [
                f"unsupported schemaVersion {record.get('schemaVersion')!r}: only schemaVersion 3 is accepted (decision D24)."
            ],
            "checks": {},
        }

    # The record must name its hash algorithm (decision D28). This verifier implements only sha256.
    # The name is covered by the whole-record signatures, so it cannot be changed without breaking them.
    hash_algorithm_valid = record.get("hashAlgorithm") == "sha256"
    if not hash_algorithm_valid:
        errors.append(
            f"unsupported or missing hashAlgorithm {record.get('hashAlgorithm')!r}: this verifier implements sha256 (decision D28)."
        )

    expected_hash = hashlib.sha256(canonical_bytes(canonical_trust_record(record))).hexdigest()
    hash_valid = hash_algorithm_valid and expected_hash == record.get("trustRecordHash")

    if hash_algorithm_valid and not hash_valid:
        errors.append(f"trustRecordHash mismatch: expected {expected_hash}.")

    context = _Context(trust_keys, record.get("createdAt"))
    signatures_valid = False

    if record.get("signatures") is None:
        errors.append("schemaVersion 3 record has no signatures array: a whole-record signature is required.")
    else:
        signatures_valid = _verify_envelope(record["signatures"], hybrid_message(record), context, errors)

    # Downgrade guard (decision D30). Every trusted key that was valid at createdAt must have signed the
    # record. The signatures array is not covered by the signatures, so an entry could otherwise be removed.
    if signatures_valid:
        for key_id in _missing_required_signers(record["signatures"], context):
            errors.append(
                f'keyId "{key_id}" was valid when the record was created but did not sign it (downgrade guard, decision D30).'
            )
            signatures_valid = False

    # A verified policy (VERIFIER-POLICY.md) decides which algorithms the record needs, from its createdAt.
    # Without one, the hybridRequiredFrom cutover applies (ADR-0016), as before.
    if verified_policy is not None:
        if verified_policy.get("valid") is not True:
            errors.append("the policy was not verified: a record cannot be judged by an unverified policy.")
            signatures_valid = False
        elif signatures_valid:
            policy_errors = _judge_by_policy(record, verified_policy["phases"])
            errors.extend(policy_errors)
            signatures_valid = not policy_errors
    else:
        # The signature-requirement phase in force for this record's createdAt (ADR-0016 cutover; see phases.py).
        # A record created before the cutover is judged by the single phase and is not re-judged.
        phase = phase_in_force(record.get("createdAt"), phases_from_cutover(hybrid_required_from))

        if signatures_valid and phase.required_signatures == 2 and len(record["signatures"]) != 2:
            errors.append(
                f"record created at or after hybridRequiredFrom ({phase.valid_from}) must carry both hybrid signatures."
            )
            signatures_valid = False

    # An embedded execution authorization must verify (D29). A record with none is not refused: core leaves
    # it out for a transaction that never reached execution, so the check is reported as None (not checked).
    authorization_valid = None

    if record.get("authorization") is not None:
        authorization = verify_authorization_signature(record["authorization"], trust_keys)
        authorization_valid = authorization["valid"]
        errors.extend(f"authorization: {error}" for error in authorization["errors"])

    return {
        "valid": bool(hash_valid and signatures_valid and authorization_valid is not False),
        "errors": errors,
        "checks": {"trustRecordHash": hash_valid, "signatures": signatures_valid, "authorization": authorization_valid},
    }


def _judge_by_policy(record, phases):
    """Check the record's algorithms against the policy phase in force at its createdAt. Returns error strings."""
    if parse_timestamp(record.get("createdAt")) is None:
        return ["createdAt is not a readable timestamp, so no policy phase can be chosen."]

    created = parse_timestamp(record.get("createdAt"))
    phase = phases[0]

    # The latest phase whose validFrom is at or before createdAt. A record before every phase gets the first one.
    for candidate in phases[1:]:
        cutover = parse_timestamp(candidate["validFrom"])
        if cutover is not None and created >= cutover:
            phase = candidate

    names = [entry["algorithm"] for entry in record["signatures"]]
    errors = []

    for required in phase["requiredAlgorithms"]:
        if required not in names:
            errors.append(f"policy phase from {phase['validFrom']} requires a {required} signature, and the record has none.")

    for name in names:
        if name not in phase["allowedAlgorithms"]:
            errors.append(f"policy phase from {phase['validFrom']} does not allow a {name} signature.")

    return errors


def _verify_envelope(entries, message, context, errors):
    if not isinstance(entries, list) or not all(_is_signature_entry(entry) for entry in entries):
        errors.append("malformed signatures: expected an array of entries with string algorithm, keyId and signature.")
        return False

    if len(entries) < 1 or len(entries) > 2:
        errors.append(f"signatures array has {len(entries)} entries, need one or two.")
        return False

    seen = set()
    all_valid = True

    for entry in entries:
        if entry["algorithm"] in seen:
            errors.append(f"duplicate algorithm in signatures array: {entry['algorithm']}.")
            all_valid = False
            continue

        seen.add(entry["algorithm"])
        all_valid = _verify_entry(entry, message, context, errors) and all_valid

    return all_valid


def _verify_entry(entry, message, context, errors):
    signature_text = entry["signature"]
    algorithm_name = entry["algorithm"]
    key_id = entry["keyId"]

    algorithm = signature_algorithm(algorithm_name)

    if algorithm is None:
        errors.append(f"unsupported algorithm: {algorithm_name}.")
        return False

    if not algorithm.available:
        errors.append(algorithm.unavailable_reason or f"algorithm {algorithm_name} is not available in this runtime.")
        return False

    trusted = context.trust_keys.get(key_id)

    if trusted is None:
        errors.append(f'no trusted key for keyId "{key_id}".')
        return False

    if trusted.algorithm != algorithm_name:
        errors.append(f'keyId "{key_id}" is trusted for {trusted.algorithm}, not {algorithm_name}.')
        return False

    if trusted.compromised:
        errors.append(f'keyId "{key_id}" is marked compromised; its signatures are not accepted.')
        return False

    if not _within_validity_window(trusted, context.created_at):
        errors.append(f'createdAt {context.created_at} is outside the validity window of keyId "{key_id}".')
        return False

    try:
        public_key = serialization.load_pem_public_key(trusted.public_key_pem.encode("utf-8"))
    except (ValueError, TypeError):
        errors.append(f'public key for keyId "{key_id}" is not a valid PEM key.')
        return False

    if fingerprint_of_key(public_key) != trusted.fingerprint:
        errors.append(f'public key for keyId "{key_id}" does not match its pinned fingerprint.')
        return False

    if not isinstance(public_key, algorithm.key_class):
        errors.append(f'public key for keyId "{key_id}" has type {type(public_key).__name__}, expected {algorithm_name}.')
        return False

    try:
        signature = base64.b64decode(signature_text, validate=False)
    except (binascii.Error, ValueError):
        signature = b""

    raw_valid = _safe_verify(message, signature, public_key)
    commitment_valid = (
        not raw_valid
        and algorithm.commitment
        and len(message) > RAW_MESSAGE_LIMIT_BYTES
        and _safe_verify(_commitment(message), signature, public_key)
    )

    if not raw_valid and not commitment_valid:
        errors.append(f'signature verification failed for keyId "{key_id}" ({algorithm_name}).')
        return False

    return True


def _missing_required_signers(entries, context):
    """The key IDs that were required to sign: trusted, not compromised, inside their window at createdAt,
    and not among the entries. A record is refused when any is missing (decision D30)."""
    signed = {entry["keyId"] for entry in entries}
    missing = []

    for key_id, trusted in context.trust_keys.items():
        if trusted.compromised:
            continue

        if _within_validity_window(trusted, context.created_at) and key_id not in signed:
            missing.append(key_id)

    return missing


def _within_validity_window(trusted, created_at):
    at = parse_timestamp(created_at)

    if at is None:
        return False

    if at < parse_timestamp(trusted.valid_from):
        return False

    return trusted.valid_until is None or at < parse_timestamp(trusted.valid_until)


def _commitment(message):
    return COMMITMENT_PREFIX + hashlib.sha512(message).digest()


def _safe_verify(message, signature, public_key):
    try:
        public_key.verify(signature, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _is_signature_entry(value):
    return (
        isinstance(value, dict)
        and isinstance(value.get("algorithm"), str)
        and isinstance(value.get("keyId"), str)
        and isinstance(value.get("signature"), str)
    )


def result_to_json(result):
    """Serialize a result the way the Node CLI prints it (no spaces, UTF-8)."""
    return json.dumps(result, separators=(",", ":"), ensure_ascii=False)


def verify_authorization_signature(authorization, trust_keys):
    """Verifies the signature on an execution authorization embedded in a trust record (D29).

    Mirrors verifyAuthorizationSignature in src/verify.mjs. Version 1: one signature with keyId and
    algorithm on the envelope (not signed; the key is selected by keyId and must be trusted for that
    algorithm). Version 2: a signatures array, every entry verified under its trusted key. Both sign the
    canonical bytes of the payload. Returns a dict with valid, version and errors. The record verdict of
    verify_execution_trust_record is not changed by this.
    """
    errors = []
    payload = authorization.get("payload") if isinstance(authorization, dict) else None

    if not isinstance(payload, dict) or not isinstance(payload.get("authorizedAt"), str):
        return {"valid": False, "version": None, "errors": ["authorization has no payload with an authorizedAt time."]}

    message = canonical_bytes(payload)
    context = _Context(trust_keys, payload["authorizedAt"])
    version = payload.get("version")

    # type(...) is int: in Python True == 1, and a JSON true must not pass as version 1.
    if type(version) is int and version == 1:
        if not all(isinstance(authorization.get(field), str) for field in ("keyId", "algorithm", "signature")):
            errors.append("version 1 authorization needs keyId, algorithm and signature.")
            return {"valid": False, "version": 1, "errors": errors}

        entry = {"algorithm": authorization["algorithm"], "keyId": authorization["keyId"], "signature": authorization["signature"]}
        valid = _verify_entry(entry, message, context, errors)
        return {"valid": valid, "version": 1, "errors": errors}

    if type(version) is int and version == 2:
        signatures = authorization.get("signatures")
        valid = _verify_envelope(signatures, message, context, errors)

        # Downgrade guard (decision D30), as for trust records: every key required at authorizedAt must
        # have signed. Version 1 has one signature by design and gets no guard.
        if valid:
            for key_id in _missing_required_signers(signatures, context):
                errors.append(
                    f'keyId "{key_id}" was valid when the authorization was signed but did not sign it (downgrade guard, decision D30).'
                )
                valid = False

        return {"valid": valid, "version": 2, "errors": errors}

    return {"valid": False, "version": version, "errors": [f"unsupported authorization payload version {version}."]}
