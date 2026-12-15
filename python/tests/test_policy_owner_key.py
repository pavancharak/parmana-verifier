"""The sample owner public key matches the sample private fixture (see test/policy-owner-key.test.mjs)."""

from pathlib import Path

from cryptography.hazmat.primitives import serialization

from parmana_verifier.policy_owner_key import OWNER_POLICY_KEY_PATH

ROOT = Path(__file__).resolve().parents[2]


def test_the_sample_owner_public_key_matches_the_private_fixture():
    public_key = serialization.load_pem_public_key((ROOT / OWNER_POLICY_KEY_PATH).read_bytes())
    private_key = serialization.load_pem_private_key((ROOT / "test/fixtures/policy-sample-private.pem").read_bytes(), password=None)
    message = b"probe"
    public_key.verify(private_key.sign(message), message)
