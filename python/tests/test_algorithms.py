"""The algorithm registry: lookups, anchor acceptance, and refusal of anything unregistered.

Mirrors test/algorithms.test.mjs.
"""

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import rsa

from parmana_verifier.algorithms import (
    signature_algorithm,
    signature_algorithm_names,
    trust_anchor_algorithm,
)
from parmana_verifier.trust_signature import verify_trust_file_signature

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
except ImportError:
    MLDSA65PrivateKey = None

requires_mldsa = pytest.mark.skipif(MLDSA65PrivateKey is None, reason="needs cryptography with ML-DSA-65")


def pem_of(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def test_registry_lists_the_two_algorithms():
    assert signature_algorithm_names() == ["ed25519", "ml-dsa-65"]


def test_registered_name_resolves_and_anything_else_does_not():
    assert signature_algorithm("ed25519").commitment is True
    assert signature_algorithm("ml-dsa-65").commitment is False
    assert signature_algorithm("rsa-pss") is None
    assert signature_algorithm("__class__") is None
    assert signature_algorithm(None) is None


def test_only_key_types_of_registered_algorithms_may_anchor():
    assert trust_anchor_algorithm(Ed25519PrivateKey.generate().public_key()).name == "ed25519"
    assert trust_anchor_algorithm(rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()) is None


def test_an_ed25519_anchor_verifies_a_signed_trust_file():
    key = Ed25519PrivateKey.generate()
    data = b'{"keys": []}'
    result = verify_trust_file_signature(data, key.sign(data), pem_of(key.public_key()))
    assert result == {"valid": True}


@requires_mldsa
def test_an_ml_dsa_65_anchor_verifies_a_signed_trust_file():
    key = MLDSA65PrivateKey.generate()
    data = b'{"keys": []}'
    result = verify_trust_file_signature(data, key.sign(data), pem_of(key.public_key()))
    assert result == {"valid": True}


@requires_mldsa
def test_an_ml_dsa_65_anchor_refuses_a_trust_file_changed_after_signing():
    key = MLDSA65PrivateKey.generate()
    signed = b'{"keys": []}'
    changed = b'{"keys": ["added"]}'
    result = verify_trust_file_signature(changed, key.sign(signed), pem_of(key.public_key()))
    assert result["valid"] is False


def test_an_rsa_anchor_is_refused_with_the_supported_list():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    result = verify_trust_file_signature(b"x", b"\x00" * 64, pem_of(rsa_key.public_key()))
    assert result["valid"] is False
    assert "must be a public key of a supported algorithm: ed25519, ml-dsa-65" in result["reason"]
