"""D40: business source answers on an authorization, and policy change approval records with the checker's step-up
authorization. Mirrors test/d40.test.mjs. The vectors come from parmana-core (scripts/generate-d40-vectors.ts)."""

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from parmana_verifier.canonical import canonical_bytes
from parmana_verifier.policy_change import verify_policy_change_approval
from parmana_verifier.source_answer import (
    verify_business_conditions,
    verify_source_answer,
)
from parmana_verifier.trust import parse_trust_policy
from parmana_verifier.verify import verify_execution_trust_record

VECTORS = Path(__file__).resolve().parent.parent.parent / "test" / "vectors" / "parmana-core-d40"
SOURCE = json.loads((VECTORS / "source-answer.json").read_text())
POLICY = json.loads((VECTORS / "policy-change.json").read_text())


def sources_of(entries):
    return parse_trust_policy({"keys": [], "sources": entries}).sources


def trust_keys():
    return parse_trust_policy({"keys": POLICY["keys"]}).keys


def test_a_source_answer_from_parmana_core_verifies():
    result = verify_business_conditions([SOURCE["condition"]], sources_of(SOURCE["sources"]))
    assert result["valid"] is True, result["errors"]
    assert result["checked"] == 1


def test_a_condition_with_no_source_answer_is_not_checked():
    plain = {k: v for k, v in SOURCE["condition"].items() if k != "sourceAnswer"}
    assert verify_business_conditions([plain], sources_of(SOURCE["sources"])) == {"valid": True, "checked": 0, "errors": []}


def test_a_changed_value_is_refused():
    condition = copy.deepcopy(SOURCE["condition"])
    condition["value"] = False
    result = verify_business_conditions([condition], sources_of(SOURCE["sources"]))
    assert result["valid"] is False
    assert "value" in " ".join(result["errors"])


def test_an_answer_altered_after_signing_breaks_its_signature():
    condition = copy.deepcopy(SOURCE["condition"])
    condition["sourceAnswer"]["answer"]["observedAt"] = "2026-12-19T09:10:00.000Z"
    result = verify_source_answer(condition, sources_of(SOURCE["sources"]))
    assert result["valid"] is False
    assert "signature verification failed" in " ".join(result["errors"])


def test_a_source_key_outside_its_window_is_refused():
    entries = copy.deepcopy(SOURCE["sources"])
    entries[0]["validFrom"] = "2026-12-20T00:00:00.000Z"
    result = verify_business_conditions([SOURCE["condition"]], sources_of(entries))
    assert result["valid"] is False
    assert "validity window" in " ".join(result["errors"])


def test_a_compromised_source_key_is_refused():
    entries = copy.deepcopy(SOURCE["sources"])
    entries[0]["compromised"] = True
    result = verify_business_conditions([SOURCE["condition"]], sources_of(entries))
    assert result["valid"] is False
    assert "compromised" in " ".join(result["errors"])


def test_an_answer_with_no_sources_to_check_it_against_is_refused():
    result = verify_business_conditions([SOURCE["condition"]], {})
    assert result["valid"] is False
    assert "no source key is registered" in " ".join(result["errors"])


def test_a_condition_outliving_the_answer_is_refused():
    condition = copy.deepcopy(SOURCE["condition"])
    condition["validUntil"] = "2026-12-19T12:00:00.000Z"
    result = verify_business_conditions([condition], sources_of(SOURCE["sources"]))
    assert result["valid"] is False
    assert "outlives" in " ".join(result["errors"])


def test_a_sources_entry_without_a_source_name_is_refused():
    entries = copy.deepcopy(SOURCE["sources"])
    del entries[0]["source"]
    with pytest.raises(ValueError, match="source must be a non-empty string"):
        parse_trust_policy({"keys": [], "sources": entries})


def test_a_policy_change_approval_from_parmana_core_verifies():
    result = verify_policy_change_approval(POLICY["record"], trust_keys(), POLICY["approvers"])
    assert result["valid"] is True, result["errors"]
    assert result["checks"] == {"recordSignature": True, "stepUpAuthorization": True}
    assert result["notChecked"] == ["nonce"]


def test_an_approval_changed_after_signing_is_refused():
    record = copy.deepcopy(POLICY["record"])
    record["approvedBy"] = "someone-else"
    result = verify_policy_change_approval(record, trust_keys(), POLICY["approvers"])
    assert result["valid"] is False
    assert result["checks"]["recordSignature"] is False


def test_a_step_up_altered_after_signing_is_refused():
    record = copy.deepcopy(POLICY["record"])
    record["stepUpAuthorization"]["payload"]["action"] = "reject"
    result = verify_policy_change_approval(record, trust_keys(), POLICY["approvers"])
    assert result["valid"] is False
    assert result["checks"]["recordSignature"] is False


def test_an_approver_key_id_naming_no_approver_is_refused():
    record = copy.deepcopy(POLICY["record"])
    record["approverKeyId"] = "0" * 64
    result = verify_policy_change_approval(record, trust_keys(), POLICY["approvers"])
    assert result["valid"] is False
    assert "matches no approver" in " ".join(result["errors"])


def test_a_revoked_checker_key_refuses_the_step_up():
    approvers = copy.deepcopy(POLICY["approvers"])
    approvers[0]["revoked"] = True
    result = verify_policy_change_approval(POLICY["record"], trust_keys(), approvers)
    assert result["valid"] is False
    assert result["checks"]["stepUpAuthorization"] is False


def _sign_record(record, parmana_private):
    signed = {k: v for k, v in record.items() if k != "signature"}
    raw = parmana_private.sign(canonical_bytes(signed))
    record = dict(record)
    record["signature"] = {
        "algorithm": "ed25519",
        "keyId": "parmana-default",
        "value": base64.b64encode(raw).decode("ascii"),
        "signedAt": record["approvedAt"],
    }
    return record


def _keys_for(private_key):
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    der = private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    fingerprint = "sha256:" + hashlib.sha256(der).hexdigest()
    return parse_trust_policy(
        {
            "keys": [
                {
                    "keyId": "parmana-default",
                    "algorithm": "ed25519",
                    "publicKeyPem": public_pem,
                    "fingerprint": fingerprint,
                    "validFrom": "2026-01-01T00:00:00.000Z",
                    "validUntil": None,
                }
            ]
        }
    ).keys


def test_a_record_with_no_step_up_authorization_is_not_refused_for_it():
    parmana = Ed25519PrivateKey.generate()
    base = copy.deepcopy(POLICY["record"])
    del base["stepUpAuthorization"]
    del base["signature"]
    result = verify_policy_change_approval(_sign_record(base, parmana), _keys_for(parmana), [])
    assert result["valid"] is True, result["errors"]
    assert result["checks"]["stepUpAuthorization"] is None


def test_a_step_up_for_another_pending_change_is_refused():
    parmana = Ed25519PrivateKey.generate()
    record = copy.deepcopy(POLICY["record"])
    record["pendingPolicyChangeId"] = "ppc-other"
    del record["signature"]
    result = verify_policy_change_approval(_sign_record(record, parmana), _keys_for(parmana), POLICY["approvers"])
    assert result["valid"] is False
    assert "different pending change" in " ".join(result["errors"])


def test_the_record_verdict_reads_source_answers_on_the_authorization():
    record = {
        "schemaVersion": 3,
        "hashAlgorithm": "sha256",
        "createdAt": "2026-12-19T09:30:00.000Z",
        "authorization": {
            "payload": {"version": 1, "authorizedAt": "2026-12-19T09:20:00.000Z", "businessConditions": [SOURCE["condition"]]}
        },
    }
    result = verify_execution_trust_record(record, {}, sources=sources_of(SOURCE["sources"]))
    assert result["checks"]["sourceAnswers"] is True, result["errors"]

    refused = verify_execution_trust_record(record, {}, sources={})
    assert refused["checks"]["sourceAnswers"] is False
