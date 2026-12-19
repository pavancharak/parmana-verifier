"""Signature checks shared by the record, authorization, source answer and policy change verifiers.

Mirrors src/signatures.mjs. Each entry is verified against a trusted key from a dict keyId -> TrustEntry, at a
given time. A key is used only when it is not compromised, is inside its validity window at that time, matches
its pinned fingerprint, and has the type its algorithm names. See trust.py for the trust rules.
"""

import base64
import binascii
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from .algorithms import signature_algorithm
from .timestamps import parse_timestamp
from .trust import fingerprint_of_key

RAW_MESSAGE_LIMIT_BYTES = 4096
COMMITMENT_PREFIX = b"PARMANA-ED25519-LARGE-MESSAGE-V1\x00"


class Context:
    def __init__(self, trust_keys, created_at):
        self.trust_keys = trust_keys
        self.created_at = created_at


def verify_envelope(entries, message, context, errors):
    if not isinstance(entries, list) or not all(is_signature_entry(entry) for entry in entries):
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
        all_valid = verify_entry(entry, message, context, errors) and all_valid

    return all_valid


def verify_entry(entry, message, context, errors):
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

    if not within_validity_window(trusted, context.created_at):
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

    raw_valid = safe_verify(message, signature, public_key)
    commitment_valid = (
        not raw_valid
        and algorithm.commitment
        and len(message) > RAW_MESSAGE_LIMIT_BYTES
        and safe_verify(commitment(message), signature, public_key)
    )

    if not raw_valid and not commitment_valid:
        errors.append(f'signature verification failed for keyId "{key_id}" ({algorithm_name}).')
        return False

    return True


def missing_required_signers(entries, context):
    """The key IDs that were required to sign: trusted, not compromised, inside their window at createdAt,
    and not among the entries. A record is refused when any is missing (decision D30)."""
    signed = {entry["keyId"] for entry in entries}
    missing = []

    for key_id, trusted in context.trust_keys.items():
        if trusted.compromised:
            continue

        if within_validity_window(trusted, context.created_at) and key_id not in signed:
            missing.append(key_id)

    return missing


def within_validity_window(trusted, created_at):
    at = parse_timestamp(created_at)

    if at is None:
        return False

    if at < parse_timestamp(trusted.valid_from):
        return False

    return trusted.valid_until is None or at < parse_timestamp(trusted.valid_until)


def commitment(message):
    return COMMITMENT_PREFIX + hashlib.sha512(message).digest()


def safe_verify(message, signature, public_key):
    try:
        public_key.verify(signature, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def is_signature_entry(value):
    return (
        isinstance(value, dict)
        and isinstance(value.get("algorithm"), str)
        and isinstance(value.get("keyId"), str)
        and isinstance(value.get("signature"), str)
    )
