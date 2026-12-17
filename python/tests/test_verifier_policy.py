"""Signed verifier policy: shared vectors, read by both verifiers (see test/verifier-policy.test.mjs)."""

import json
from pathlib import Path

import pytest

from parmana_verifier.policy import verify_verifier_policy
from parmana_verifier.policy_owner_key import OWNER_POLICY_KEY_PATH

ROOT = Path(__file__).resolve().parents[2]
OWNER = (ROOT / OWNER_POLICY_KEY_PATH).read_text(encoding="utf-8")
CASES = json.loads((ROOT / "test/vectors/verifier-policy/cases.json").read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_shared_policy_vector(case):
    result = verify_verifier_policy(case["policy"], OWNER)
    assert result["valid"] is case["expect"]["valid"]
    expected = case["expect"].get("errorIncludes")
    if expected:
        assert any(expected in error for error in result["errors"]), result["errors"]


def test_no_owner_key_configured_is_refused_not_defaulted():
    result = verify_verifier_policy(CASES[0]["policy"], None)
    assert result["valid"] is False
    assert any("no owner policy key configured" in error for error in result["errors"])


def test_a_valid_policy_returns_its_phases():
    result = verify_verifier_policy(CASES[0]["policy"], OWNER)
    assert len(result["phases"]) == 1
    assert result["phases"][0]["validFrom"] == "2026-12-01T00:00:00Z"
