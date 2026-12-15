"""The CLI with a signed policy: --policy and --policy-key (see test/cli-policy.test.mjs)."""

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from parmana_verifier.canonical import canonical_bytes
from parmana_verifier.cli import main
from parmana_verifier.policy_owner_key import OWNER_POLICY_KEY_PATH

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "test/vectors/parmana-core-generated"
SAMPLE_KEY = serialization.load_pem_private_key((ROOT / "test/fixtures/policy-sample-private.pem").read_bytes(), password=None)
OWNER_KEY_PATH = str(ROOT / OWNER_POLICY_KEY_PATH)
BOTH = ["ed25519", "ml-dsa-65"]
ED_ONLY = [{"validFrom": "2025-01-01T00:00:00Z", "requiredAlgorithms": ["ed25519"], "allowedAlgorithms": BOTH}]
BOTH_FROM_JUNE = [
    {"validFrom": "2025-01-01T00:00:00Z", "requiredAlgorithms": ["ed25519"], "allowedAlgorithms": BOTH},
    {"validFrom": "2026-06-01T00:00:00Z", "requiredAlgorithms": BOTH, "allowedAlgorithms": BOTH},
]


def policy_file(tmp_path, name, phases, key=SAMPLE_KEY):
    unsigned = {"policyVersion": 1, "schemaVersion": 3, "phases": phases, "timestamp": {"required": False, "trustedAuthorityCertificateSha256": None}}
    value = base64.b64encode(key.sign(canonical_bytes(unsigned))).decode()
    path = tmp_path / name
    path.write_text(json.dumps({**unsigned, "signature": {"algorithm": "ed25519", "keyId": "owner-policy-key", "value": value}}))
    return str(path)


def run(capsys, extra):
    code = main([str(FIXTURES / "v3-single-record.json"), str(FIXTURES / "trust-v3-single.json"), "--unsigned-trust", *extra])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_a_verified_policy_the_record_satisfies_is_accepted(tmp_path, capsys):
    code, out, _ = run(capsys, ["--policy", policy_file(tmp_path, "ed.json", ED_ONLY), "--policy-key", OWNER_KEY_PATH])
    assert code == 0, out
    assert json.loads(out)["policyVerified"] is True


def test_a_verified_policy_the_record_does_not_satisfy_refuses_it(tmp_path, capsys):
    code, out, _ = run(capsys, ["--policy", policy_file(tmp_path, "both.json", BOTH_FROM_JUNE), "--policy-key", OWNER_KEY_PATH])
    assert code == 1
    assert "requires a ml-dsa-65 signature" in out


def test_a_policy_signed_by_another_key_is_refused_with_exit_2(tmp_path, capsys):
    other = Ed25519PrivateKey.generate()
    code, _, err = run(capsys, ["--policy", policy_file(tmp_path, "other.json", ED_ONLY, other), "--policy-key", OWNER_KEY_PATH])
    assert code == 2
    assert "policy error:" in err and "does not verify" in err


def test_policy_without_policy_key_is_a_usage_error(tmp_path, capsys):
    code, _, err = run(capsys, ["--policy", policy_file(tmp_path, "ed.json", ED_ONLY)])
    assert code == 2
    assert "must be given together" in err
