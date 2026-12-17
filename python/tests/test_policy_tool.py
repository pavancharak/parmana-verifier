"""A policy signed by the Node policy tool (bin/parmana-policy.mjs) verifies in Python.

test/vectors/verifier-policy/tool-signed.json was produced by `parmana-policy sign` with the sample key. This
checks that the two implementations agree on the signed bytes.
"""

import json
from pathlib import Path

from parmana_verifier.policy import verify_verifier_policy
from parmana_verifier.policy_owner_key import OWNER_POLICY_KEY_PATH

ROOT = Path(__file__).resolve().parents[2]


def test_a_policy_signed_by_the_node_tool_verifies_in_python():
    signed = json.loads((ROOT / "test/vectors/verifier-policy/tool-signed.json").read_text(encoding="utf-8"))
    owner = (ROOT / OWNER_POLICY_KEY_PATH).read_text(encoding="utf-8")
    result = verify_verifier_policy(signed, owner)
    assert result["valid"] is True, result["errors"]
