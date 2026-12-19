# Offline approval check (version 2 and 3), against the vectors the Node suite (test/approval.test.mjs)
# also reads. Every negative case changes one thing from a real artifact. TEST KEYS ONLY.
import copy
import json
from datetime import UTC, datetime
from pathlib import Path

from parmana_verifier.approval import (
    MemoryNonceStore,
    approval_request_digest,
    approval_scope_satisfied,
    verify_approval_signature,
)

ROOT = Path(__file__).resolve().parents[2]
VECTORS = json.loads(
    (ROOT / "test" / "vectors" / "approval" / "signed-approvals.json").read_text()
)
BEFORE = datetime(2026, 12, 19, 9, 30, tzinfo=UTC)
AFTER = datetime(2026, 12, 19, 11, 0, tzinfo=UTC)
REQUEST = {
    "action": "hubspot:deal-update",
    "resourceId": "9005",
    "requestFacts": {"action": "hubspot:deal-update"},
    "scopeField": "amountDeltaAbs",
    "requestedValue": 40000,
}


def issuer_for(vector, **overrides):
    return {
        "approverId": vector["approverId"],
        "keyId": vector["keyId"],
        "algorithm": vector["algorithm"],
        "publicKeyPem": vector["publicKeyPem"],
        "capabilities": ["hubspot:deal-update"],
        **overrides,
    }


def _cases(kind):
    return [(v["algorithm"], v) for v in VECTORS[kind]]


def test_the_request_digest_is_the_one_parmana_core_uses():
    assert (
        approval_request_digest({"action": "hubspot:deal-update"})
        == VECTORS["approvals"][0]["artifact"]["payload"]["requestDigest"]
    )


def test_scope_comparators_match_parmana_core():
    assert approval_scope_satisfied(5, {"comparator": "lte", "value": 5})
    assert not approval_scope_satisfied(6, {"comparator": "lte", "value": 5})
    assert not approval_scope_satisfied(5, {"comparator": "lt", "value": 5})
    assert approval_scope_satisfied(
        5, {"comparator": "between", "value": {"min": 1, "max": 5}}
    )
    assert not approval_scope_satisfied("5", {"comparator": "lte", "value": 5})


for kind in ("approvals", "approvalsV2"):
    for algorithm, vector in _cases(kind):
        label = f"{kind} {algorithm}"

        def test_verifies(vector=vector, label=label):
            result = verify_approval_signature(
                vector["artifact"], [issuer_for(vector)], now=BEFORE, request=REQUEST
            )
            assert result["valid"], (label, result["errors"])
            assert result["notChecked"] == ["nonce"]

        def test_tampered_payload_is_refused(vector=vector, label=label):
            artifact = copy.deepcopy(vector["artifact"])
            artifact["payload"]["resourceId"] = "9006"
            assert not verify_approval_signature(
                artifact, [issuer_for(vector)], now=BEFORE
            )["valid"], label

        def test_downgrade_is_refused(vector=vector, label=label):
            other = "ml-dsa-65" if vector["algorithm"] == "ed25519" else "ed25519"
            result = verify_approval_signature(
                vector["artifact"], [issuer_for(vector, algorithm=other)], now=BEFORE
            )
            assert not result["valid"], label

        def test_expired_is_refused(vector=vector, label=label):
            assert not verify_approval_signature(
                vector["artifact"], [issuer_for(vector)], now=AFTER
            )["valid"], label

        def test_revoked_is_refused(vector=vector, label=label):
            result = verify_approval_signature(
                vector["artifact"], [issuer_for(vector, revoked=True)], now=BEFORE
            )
            assert not result["valid"], label

        def test_unknown_issuer_is_refused(vector=vector, label=label):
            result = verify_approval_signature(vector["artifact"], [], now=BEFORE)
            assert not result["valid"] and result["checks"]["issuerKnown"] is False, (
                label
            )

        def test_out_of_scope_is_refused(vector=vector, label=label):
            result = verify_approval_signature(
                vector["artifact"],
                [issuer_for(vector)],
                now=BEFORE,
                request={**REQUEST, "requestedValue": 60000},
            )
            assert (
                not result["valid"] and result["checks"]["scopeSatisfied"] is False
            ), label

        globals()[f"test_{kind}_{algorithm.replace('-', '_')}_verifies"] = test_verifies
        globals()[f"test_{kind}_{algorithm.replace('-', '_')}_tampered"] = (
            test_tampered_payload_is_refused
        )
        globals()[f"test_{kind}_{algorithm.replace('-', '_')}_downgrade"] = (
            test_downgrade_is_refused
        )
        globals()[f"test_{kind}_{algorithm.replace('-', '_')}_expired"] = (
            test_expired_is_refused
        )
        globals()[f"test_{kind}_{algorithm.replace('-', '_')}_revoked"] = (
            test_revoked_is_refused
        )
        globals()[f"test_{kind}_{algorithm.replace('-', '_')}_unknown"] = (
            test_unknown_issuer_is_refused
        )
        globals()[f"test_{kind}_{algorithm.replace('-', '_')}_scope"] = (
            test_out_of_scope_is_refused
        )


def test_a_nonce_store_refuses_a_second_use():
    vector = VECTORS["approvals"][0]
    store = MemoryNonceStore()
    first = verify_approval_signature(
        vector["artifact"],
        [issuer_for(vector)],
        now=BEFORE,
        request=REQUEST,
        nonce_store=store,
    )
    second = verify_approval_signature(
        vector["artifact"],
        [issuer_for(vector)],
        now=BEFORE,
        request=REQUEST,
        nonce_store=store,
    )
    assert first["valid"], first["errors"]
    assert not second["valid"]
    assert second["checks"]["nonceUnseen"] is False
    assert first["notChecked"] == []


def test_a_refused_approval_does_not_use_up_its_nonce():
    vector = VECTORS["approvals"][0]
    store = MemoryNonceStore()
    refused = verify_approval_signature(
        vector["artifact"],
        [issuer_for(vector)],
        now=BEFORE,
        request={**REQUEST, "requestedValue": 60000},
        nonce_store=store,
    )
    assert not refused["valid"]
    retry = verify_approval_signature(
        vector["artifact"],
        [issuer_for(vector)],
        now=BEFORE,
        request=REQUEST,
        nonce_store=store,
    )
    assert retry["valid"], retry["errors"]


def test_a_payload_version_other_than_2_or_3_is_refused():
    vector = VECTORS["approvals"][0]
    artifact = copy.deepcopy(vector["artifact"])
    artifact["payload"]["version"] = 1
    result = verify_approval_signature(artifact, [issuer_for(vector)], now=BEFORE)
    assert not result["valid"]
    assert "must be 2 or 3" in result["errors"][0]
