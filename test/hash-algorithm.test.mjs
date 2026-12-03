// Decision D28: a schema version 3 record must name the hash it was made with, and this verifier
// implements only sha256. A missing, unknown or different name is refused, never guessed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyExecutionTrustRecord } from "../src/verify.mjs";
import { makeKeyPair, makeRecord, trustEntry, trustSet } from "./helpers.mjs";

const key = makeKeyPair();
const trust = trustSet(trustEntry("test-key", "ed25519", key));

test("a record that names sha256 verifies", () => {
  const record = makeRecord({}, key);
  assert.equal(record.hashAlgorithm, "sha256");
  assert.equal(verifyExecutionTrustRecord(record, trust).valid, true);
});

test("a record with no hashAlgorithm is refused", () => {
  const record = makeRecord({}, key);
  delete record.hashAlgorithm;
  const result = verifyExecutionTrustRecord(record, trust);
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /missing hashAlgorithm/);
});

test("a record naming a hash this verifier does not implement is refused", () => {
  const record = makeRecord({ hashAlgorithm: "sha3-512" }, key);
  const result = verifyExecutionTrustRecord(record, trust);
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /unsupported or missing hashAlgorithm sha3-512/);
});

test("changing hashAlgorithm on a signed record fails, because the signature covers it", () => {
  const record = makeRecord({}, key);
  record.hashAlgorithm = "blake3";
  assert.equal(verifyExecutionTrustRecord(record, trust).valid, false);
});
