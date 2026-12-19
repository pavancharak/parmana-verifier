// Approvals embedded in a trust record (decision D39). The fixtures are parmana-core's: a hybrid record
// that embeds two signed approvals for its own intent, and a record whose signatures are valid but whose
// approval was made for another intent. TEST KEYS ONLY.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseTrustPolicy } from "../src/trust.mjs";
import { verifyExecutionTrustRecord } from "../src/verify.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const dir = join(here, "vectors", "parmana-core-generated");
const load = (name) => JSON.parse(readFileSync(join(dir, name), "utf8"));
const clone = (value) => JSON.parse(JSON.stringify(value));

const trustDocument = load("approval-trust.json");
const trust = () => parseTrustPolicy(clone(trustDocument));
const verify = (record, policy = trust()) =>
  verifyExecutionTrustRecord(record, policy.keys, {
    hybridRequiredFrom: policy.hybridRequiredFrom ?? undefined,
    approvers: policy.approvers,
  });

test("a record that embeds its approvals verifies, and the approvals check passes", () => {
  const result = verify(load("approval-record.json"));
  assert.equal(result.valid, true, result.errors.join("; "));
  assert.equal(result.checks.approvals, true);
});

test("a record whose approval was made for another intent is refused by the approval check alone", () => {
  const result = verify(load("approval-record-wrong-intent.json"));
  assert.equal(result.valid, false);
  assert.equal(result.checks.approvals, false);
  // Its whole-record signatures are valid: only the approval is wrong.
  assert.equal(result.checks.signatures, true);
  assert.match(
    result.errors.join("; "),
    /approval: the request does not match/,
  );
});

test("changing an embedded approval breaks the record signature", () => {
  const record = load("approval-record.json");
  record.approvals[0].payload.resourceId = "9999";
  const result = verify(record);
  assert.equal(result.valid, false);
  assert.equal(result.checks.signatures, false);
});

test("removing the approvals from a record that signed them breaks the record signature", () => {
  const record = load("approval-record.json");
  delete record.approvals;
  const result = verify(record);
  assert.equal(result.valid, false);
  assert.equal(result.checks.signatures, false);
});

test("an approver key that is revoked refuses the record", () => {
  const document = clone(trustDocument);
  for (const approver of document.approvers) approver.revoked = true;
  const result = verify(
    load("approval-record.json"),
    parseTrustPolicy(document),
  );
  assert.equal(result.valid, false);
  assert.equal(result.checks.approvals, false);
  assert.match(
    result.errors.join("; "),
    /was not valid when the record was created/,
  );
});

test("an approver key whose window ended before the record was created refuses the record", () => {
  const document = clone(trustDocument);
  for (const approver of document.approvers)
    approver.validUntil = "2026-01-01T00:00:00.000Z";
  const result = verify(
    load("approval-record.json"),
    parseTrustPolicy(document),
  );
  assert.equal(result.valid, false);
  assert.equal(result.checks.approvals, false);
});

test("a record with approvals but no approvers in the trust file is refused", () => {
  const document = clone(trustDocument);
  delete document.approvers;
  const result = verify(
    load("approval-record.json"),
    parseTrustPolicy(document),
  );
  assert.equal(result.valid, false);
  assert.equal(result.checks.approvals, false);
});

test("parseTrustPolicy reads approvers and refuses a malformed section", () => {
  const policy = trust();
  assert.equal(policy.approvers.length, 2);
  assert.deepEqual(
    policy.approvers.map((approver) => approver.algorithm).sort(),
    ["ed25519", "ml-dsa-65"],
  );

  const duplicate = clone(trustDocument);
  duplicate.approvers.push(clone(duplicate.approvers[0]));
  assert.throws(() => parseTrustPolicy(duplicate), /duplicate approver key/);

  const badAlgorithm = clone(trustDocument);
  badAlgorithm.approvers[0].algorithm = "dilithium3";
  assert.throws(
    () => parseTrustPolicy(badAlgorithm),
    /algorithm must be one of/,
  );

  const notArray = clone(trustDocument);
  notArray.approvers = {};
  assert.throws(() => parseTrustPolicy(notArray), /approvers must be an array/);
});

test("a record with no approvals reports the approvals check as not checked", () => {
  const record = load("approval-record.json");
  delete record.approvals;
  // Without the approvals, the signatures no longer verify, so check the field's value only.
  const result = verify(record);
  assert.equal(result.checks.approvals, null);
});
