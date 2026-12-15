"""Judging records by the signed policy's phases (see test/policy-judgement.test.mjs).

Single-signature cases only. The hybrid cases are covered by the TypeScript suite, which runs with ML-DSA-65.
"""

import base64
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).parent))

from parmana_verifier.canonical import canonical_bytes
from parmana_verifier.policy import verify_verifier_policy
from parmana_verifier.policy_owner_key import OWNER_POLICY_KEY_PATH
from parmana_verifier.verify import verify_execution_trust_record
from test_verifier import signed_record, trust_entry, trust_map
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
OWNER = (ROOT / OWNER_POLICY_KEY_PATH).read_text(encoding="utf-8")
SAMPLE_KEY = serialization.load_pem_private_key((ROOT / "test/fixtures/policy-sample-private.pem").read_bytes(), password=None)
BOTH = ["ed25519", "ml-dsa-65"]
EDONLY_THEN_BOTH = [
    {"validFrom": "2025-01-01T00:00:00Z", "requiredAlgorithms": ["ed25519"], "allowedAlgorithms": BOTH},
    {"validFrom": "2026-06-01T00:00:00Z", "requiredAlgorithms": BOTH, "allowedAlgorithms": BOTH},
]


def verified_policy(phases):
    unsigned = {"policyVersion": 1, "schemaVersion": 3, "phases": phases, "timestamp": {"required": False, "trustedAuthorityCertificateSha256": None}}
    value = base64.b64encode(SAMPLE_KEY.sign(canonical_bytes(unsigned))).decode()
    return verify_verifier_policy({**unsigned, "signature": {"algorithm": "ed25519", "keyId": "owner-policy-key", "value": value}}, OWNER)


KEY = Ed25519PrivateKey.generate()
TRUST = trust_map(trust_entry("ed-key", KEY, validFrom="2025-01-01T00:00:00.000Z"))


def single(created):
    return signed_record(KEY, "ed-key", {"amount": 1}, created=created)


def test_a_single_signature_record_in_the_first_phase_passes():
    result = verify_execution_trust_record(single("2025-03-01T00:00:00.000Z"), TRUST, verified_policy=verified_policy(EDONLY_THEN_BOTH))
    assert result["valid"] is True, result["errors"]


def test_a_single_signature_record_in_a_phase_that_requires_both_is_refused():
    result = verify_execution_trust_record(single("2026-07-01T00:00:00.000Z"), TRUST, verified_policy=verified_policy(EDONLY_THEN_BOTH))
    assert result["valid"] is False
    assert any("requires a ml-dsa-65 signature" in error for error in result["errors"])


def test_no_older_records_are_re_judged():
    result = verify_execution_trust_record(single("2026-03-01T00:00:00.000Z"), TRUST, verified_policy=verified_policy(EDONLY_THEN_BOTH))
    assert result["valid"] is True, result["errors"]


def test_a_policy_that_does_not_allow_the_signature_algorithm_refuses_the_record():
    policy = verified_policy([{"validFrom": "2025-01-01T00:00:00Z", "requiredAlgorithms": ["ml-dsa-65"], "allowedAlgorithms": ["ml-dsa-65"]}])
    result = verify_execution_trust_record(single("2026-03-01T00:00:00.000Z"), TRUST, verified_policy=policy)
    assert result["valid"] is False
    assert any("does not allow a ed25519 signature" in error for error in result["errors"])


def test_an_unverified_policy_is_refused_not_used():
    result = verify_execution_trust_record(single("2026-03-01T00:00:00.000Z"), TRUST, verified_policy={"valid": False, "errors": ["bad"], "phases": []})
    assert result["valid"] is False
    assert any("the policy was not verified" in error for error in result["errors"])


def test_a_verified_policy_takes_precedence_over_the_cutover():
    policy = verified_policy([{"validFrom": "2025-01-01T00:00:00Z", "requiredAlgorithms": ["ed25519"], "allowedAlgorithms": BOTH}])
    result = verify_execution_trust_record(
        single("2026-07-01T00:00:00.000Z"), TRUST, hybrid_required_from="2026-01-01T00:00:00Z", verified_policy=policy
    )
    assert result["valid"] is True, result["errors"]
