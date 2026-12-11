# Offline check of the execution authorization signature (D29), against the vectors that the Node suite
# (test/authorization.test.mjs) also reads. Vectors were produced by parmana-core's AuthorizationSigner.
# TEST KEYS ONLY.
import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from parmana_verifier.trust import parse_trust_policy
from parmana_verifier.verify import verify_authorization_signature

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "test" / "vectors" / "parmana-core-generated"


def load(name):
    return json.loads((FIXTURES / name).read_text())


def trust(vector):
    return parse_trust_policy({"keys": vector["trustKeys"]}).keys


def ml_dsa_supported():
    try:
        MLDSA65PrivateKey.generate()
        return True
    except Exception:
        return False


ML_DSA = pytest.mark.skipif(not ml_dsa_supported(), reason="needs ML-DSA-65 support in cryptography")

V1 = load("authorization-v1.json")
V2 = load("authorization-v2.json")


def test_version_1_from_parmana_core_verifies():
    assert verify_authorization_signature(V1["authorization"], trust(V1)) == {"valid": True, "version": 1, "errors": []}


def test_version_1_with_changed_payload_is_refused():
    authorization = copy.deepcopy(V1["authorization"])
    authorization["payload"]["policyName"] = "policy-other"
    result = verify_authorization_signature(authorization, trust(V1))
    assert result["valid"] is False
    assert "signature verification failed" in "\n".join(result["errors"])


def test_version_1_relabelled_with_another_trusted_key_is_refused():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from parmana_verifier.trust import fingerprint_of_key

    authorization = copy.deepcopy(V1["authorization"])
    authorization["keyId"] = "auth-other"
    other = Ed25519PrivateKey.generate().public_key()
    other_pem = other.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    keys = [*V1["trustKeys"], {"keyId": "auth-other", "algorithm": "ed25519", "publicKeyPem": other_pem,
                               "fingerprint": fingerprint_of_key(other), "validFrom": "2026-01-01T00:00:00.000Z",
                               "validUntil": None, "compromised": False}]
    result = verify_authorization_signature(authorization, parse_trust_policy({"keys": keys}).keys)
    assert result["valid"] is False


def test_version_1_with_untrusted_key_is_refused():
    result = verify_authorization_signature(V1["authorization"], parse_trust_policy({"keys": []}).keys)
    assert result["valid"] is False
    assert "no trusted key" in "\n".join(result["errors"])


def test_version_1_with_compromised_key_is_refused():
    keys = [{**V1["trustKeys"][0], "compromised": True}]
    result = verify_authorization_signature(V1["authorization"], parse_trust_policy({"keys": keys}).keys)
    assert result["valid"] is False
    assert "compromised" in "\n".join(result["errors"])


def test_version_1_before_key_validity_window_is_refused():
    keys = [{**V1["trustKeys"][0], "validFrom": "2099-01-01T00:00:00.000Z"}]
    result = verify_authorization_signature(V1["authorization"], parse_trust_policy({"keys": keys}).keys)
    assert result["valid"] is False
    assert "validity window" in "\n".join(result["errors"])


@ML_DSA
def test_version_2_from_parmana_core_verifies_every_entry():
    assert verify_authorization_signature(V2["authorization"], trust(V2)) == {"valid": True, "version": 2, "errors": []}


@ML_DSA
def test_version_2_with_changed_payload_is_refused():
    authorization = copy.deepcopy(V2["authorization"])
    authorization["payload"]["businessTransactionId"] = "txn-other"
    assert verify_authorization_signature(authorization, trust(V2))["valid"] is False


@ML_DSA
def test_version_2_entry_with_wrong_algorithm_is_refused():
    authorization = copy.deepcopy(V2["authorization"])
    authorization["signatures"][1]["algorithm"] = "ed25519"
    result = verify_authorization_signature(authorization, trust(V2))
    assert result["valid"] is False


@ML_DSA
def test_version_2_entry_with_another_entrys_signature_is_refused():
    authorization = copy.deepcopy(V2["authorization"])
    authorization["signatures"][1]["signature"] = authorization["signatures"][0]["signature"]
    assert verify_authorization_signature(authorization, trust(V2))["valid"] is False


@ML_DSA
def test_known_gap_removing_one_version_2_entry_still_verifies():
    # The downgrade guard (D30): removing either entry leaves a required key unsigned, so it is refused.
    for kept in (0, 1):
        authorization = copy.deepcopy(V2["authorization"])
        authorization["signatures"] = [authorization["signatures"][kept]]
        result = verify_authorization_signature(authorization, trust(V2))
        assert result["valid"] is False
        assert "downgrade guard, decision D30" in "\n".join(result["errors"])


def test_unsupported_payload_version_is_refused():
    authorization = copy.deepcopy(V1["authorization"])
    authorization["payload"]["version"] = 3
    result = verify_authorization_signature(authorization, trust(V1))
    assert result["valid"] is False
    assert "unsupported authorization payload version 3" in "\n".join(result["errors"])


def test_boolean_true_is_not_version_1():
    authorization = copy.deepcopy(V1["authorization"])
    authorization["payload"]["version"] = True
    result = verify_authorization_signature(authorization, trust(V1))
    assert result["valid"] is False


def test_authorization_without_payload_is_refused():
    assert verify_authorization_signature({}, trust(V1))["valid"] is False
