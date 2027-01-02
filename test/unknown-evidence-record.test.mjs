import { test } from "node:test";
import assert from "node:assert/strict";

import { verifyExecutionTrustRecord } from "../src/verify.mjs";
import { makeKeyPair, makeRecord, trustEntry, trustSet } from "./helpers.mjs";

// D45: parmana-core signs an execution whose outcome is unknown with evidence outcome "unknown"
// and success false. These tests verify whole signed records that carry that evidence, end to
// end through verifyExecutionTrustRecord, and check that changing the outcome breaks the signature.

const CREATED = "2026-01-02T10:00:00.000Z";

function unknownExecution(outcome = "unknown", success = false) {
  return {
    executionId: "exe-unknown-1",
    status: "PROCESSING",
    evidence: {
      businessTransactionId: "bt_unknown_1",
      action: "release-goods",
      target: "invoices/INV-1",
      parameters: { amount: 100, currency: "INR" },
      success,
      outcome,
      executedAt: CREATED,
    },
  };
}

function signedRecord(executions) {
  const key = makeKeyPair();
  const trust = trustSet(trustEntry("core-key", "ed25519", key, { validFrom: "2025-01-01T00:00:00.000Z" }));
  const record = makeRecord(
    { businessTransactionId: "bt_unknown_1", createdAt: CREATED, updatedAt: CREATED, executions },
    key,
    "core-key",
  );
  return { record, trust };
}

test("a signed record whose execution has unknown evidence verifies", () => {
  const { record, trust } = signedRecord([unknownExecution()]);
  const result = verifyExecutionTrustRecord(record, trust);
  assert.equal(result.valid, true, result.errors.join("\n"));
});

test("a signed record whose execution has final failed evidence verifies", () => {
  const { record, trust } = signedRecord([unknownExecution("failed", false)]);
  const result = verifyExecutionTrustRecord(record, trust);
  assert.equal(result.valid, true, result.errors.join("\n"));
});

test("changing unknown evidence to success breaks the signature", () => {
  const { record, trust } = signedRecord([unknownExecution()]);
  record.executions[0].evidence.outcome = "success";
  record.executions[0].evidence.success = true;
  const result = verifyExecutionTrustRecord(record, trust);
  assert.equal(result.valid, false);
});

test("dropping the outcome from unknown evidence breaks the signature", () => {
  const { record, trust } = signedRecord([unknownExecution()]);
  delete record.executions[0].evidence.outcome;
  const result = verifyExecutionTrustRecord(record, trust);
  assert.equal(result.valid, false);
});
