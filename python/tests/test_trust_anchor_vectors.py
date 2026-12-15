"""Shared trust-anchor vectors. The Node suite reads the same file (test/trust-anchor-vectors.test.mjs)."""

import base64
import json
from pathlib import Path

import pytest

from parmana_verifier.algorithms import signature_algorithm
from parmana_verifier.trust_signature import verify_trust_file_signature

VECTORS = Path(__file__).resolve().parents[2] / "test" / "vectors" / "trust-anchor" / "cases.json"
CASES = json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_anchor_vector(case):
    required = case.get("requires")
    if required and not signature_algorithm(required).available:
        pytest.skip(f"needs {required} in this runtime")

    result = verify_trust_file_signature(
        case["trustFile"].encode("utf-8"),
        base64.b64decode(case["signature"]),
        case["anchorPem"].encode("utf-8"),
    )

    assert result["valid"] is case["expect"]["valid"]
    if "reasonIncludes" in case["expect"]:
        assert case["expect"]["reasonIncludes"] in result.get("reason", ""), result
