# Approvals embedded in a trust record (decision D39), mirroring test/record-approvals.test.mjs.
# The fixtures are parmana-core's. TEST KEYS ONLY.
import copy
import json
from pathlib import Path

import pytest

from parmana_verifier.trust import parse_trust_policy
from parmana_verifier.verify import verify_execution_trust_record

ROOT = Path(__file__).resolve().parents[2]
DIR = ROOT / "test" / "vectors" / "parmana-core-generated"


def load(name):
    return json.loads((DIR / name).read_text())


TRUST_DOCUMENT = load("approval-trust.json")


def verify(record, document=TRUST_DOCUMENT):
    policy = parse_trust_policy(copy.deepcopy(document))
    return verify_execution_trust_record(
        record, policy.keys, policy.hybrid_required_from, policy.approvers
    )


def test_embedded_approvals_verify():
    result = verify(load("approval-record.json"))
    assert result["valid"] is True, result["errors"]
    assert result["checks"]["approvals"] is True


def test_approval_for_another_intent_refuses_the_record_alone():
    result = verify(load("approval-record-wrong-intent.json"))
    assert result["valid"] is False
    assert result["checks"]["approvals"] is False
    assert result["checks"]["signatures"] is True
    assert any("the request does not match" in error for error in result["errors"])


def test_changed_approval_breaks_the_signature():
    record = load("approval-record.json")
    record["approvals"][0]["payload"]["resourceId"] = "9999"
    result = verify(record)
    assert result["valid"] is False
    assert result["checks"]["signatures"] is False


def test_removed_approvals_break_the_signature():
    record = load("approval-record.json")
    del record["approvals"]
    result = verify(record)
    assert result["valid"] is False
    assert result["checks"]["signatures"] is False


def test_revoked_approver_refuses_the_record():
    document = copy.deepcopy(TRUST_DOCUMENT)
    for approver in document["approvers"]:
        approver["revoked"] = True
    result = verify(load("approval-record.json"), document)
    assert result["valid"] is False
    assert result["checks"]["approvals"] is False


def test_approver_window_ended_before_the_record_refuses_it():
    document = copy.deepcopy(TRUST_DOCUMENT)
    for approver in document["approvers"]:
        approver["validUntil"] = "2026-01-01T00:00:00.000Z"
    result = verify(load("approval-record.json"), document)
    assert result["valid"] is False
    assert result["checks"]["approvals"] is False


def test_record_with_approvals_but_no_approvers_is_refused():
    document = copy.deepcopy(TRUST_DOCUMENT)
    del document["approvers"]
    result = verify(load("approval-record.json"), document)
    assert result["valid"] is False
    assert result["checks"]["approvals"] is False


def test_record_without_approvals_reports_not_checked():
    record = load("approval-record.json")
    del record["approvals"]
    # The signatures fail without the approvals, so only the approvals field is meaningful here.
    assert verify(record)["checks"]["approvals"] is None


def test_malformed_approvers_section_is_refused():
    duplicate = copy.deepcopy(TRUST_DOCUMENT)
    duplicate["approvers"].append(copy.deepcopy(duplicate["approvers"][0]))
    with pytest.raises(ValueError, match="duplicate approver key"):
        parse_trust_policy(duplicate)

    bad_algorithm = copy.deepcopy(TRUST_DOCUMENT)
    bad_algorithm["approvers"][0]["algorithm"] = "dilithium3"
    with pytest.raises(ValueError, match="algorithm must be one of"):
        parse_trust_policy(bad_algorithm)

    not_array = copy.deepcopy(TRUST_DOCUMENT)
    not_array["approvers"] = {}
    with pytest.raises(ValueError, match="approvers must be an array"):
        parse_trust_policy(not_array)
