// D40: business source answers carried on an authorization, and policy change approval records carrying
// the checker's step-up authorization. The vectors come from parmana-core (scripts/generate-d40-vectors.ts).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { createHash, createPublicKey, generateKeyPairSync, sign } from "node:crypto";

import { parseTrustPolicy } from "../src/trust.mjs";
import { verifyBusinessConditions, verifySourceAnswer } from "../src/source-answer.mjs";
import { verifyPolicyChangeApproval } from "../src/policy-change.mjs";
import { canonicalBytes } from "../src/canonical.mjs";
import { verifyExecutionTrustRecord } from "../src/verify.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const vectors = path.join(here, "vectors", "parmana-core-d40");
const load = (name) => JSON.parse(readFileSync(path.join(vectors, name), "utf8"));

const sourceVector = load("source-answer.json");
const policyVector = load("policy-change.json");

function sourcesMap(entries) {
  return parseTrustPolicy({ keys: [], sources: entries }).sources;
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

// ---------------------------------------------------------------------------
// Source answers
// ---------------------------------------------------------------------------

test("a source answer from parmana-core verifies against the sources section", () => {
  const result = verifyBusinessConditions([sourceVector.condition], sourcesMap(sourceVector.sources));
  assert.equal(result.valid, true, result.errors.join("; "));
  assert.equal(result.checked, 1);
});

test("a condition with no source answer is not checked, and is not refused", () => {
  const { sourceAnswer, ...plain } = sourceVector.condition;
  assert.equal(sourceAnswer !== undefined, true);
  const result = verifyBusinessConditions([plain], sourcesMap(sourceVector.sources));
  assert.deepEqual(result, { valid: true, checked: 0, errors: [] });
});

test("a condition whose value differs from the answered value is refused", () => {
  const condition = clone(sourceVector.condition);
  condition.value = false;
  const result = verifyBusinessConditions([condition], sourcesMap(sourceVector.sources));
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /value/);
});

test("a condition about another subject is refused", () => {
  const condition = clone(sourceVector.condition);
  condition.subject = "INV-9999";
  const result = verifyBusinessConditions([condition], sourcesMap(sourceVector.sources));
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /subject/);
});

test("an answer altered after the source signed it breaks its signature", () => {
  const condition = clone(sourceVector.condition);
  condition.sourceAnswer.answer.observedAt = "2026-12-19T09:10:00.000Z";
  condition.observedAt = undefined;
  const result = verifySourceAnswer(condition, sourcesMap(sourceVector.sources));
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /signature verification failed/);
});

test("a source key outside its validity window at observedAt is refused", () => {
  const entries = clone(sourceVector.sources);
  entries[0].validFrom = "2026-12-20T00:00:00.000Z";
  const result = verifyBusinessConditions([sourceVector.condition], sourcesMap(entries));
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /validity window/);
});

test("a compromised source key is refused", () => {
  const entries = clone(sourceVector.sources);
  entries[0].compromised = true;
  const result = verifyBusinessConditions([sourceVector.condition], sourcesMap(entries));
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /compromised/);
});

test("an answer with no source keys to check it against is refused", () => {
  const result = verifyBusinessConditions([sourceVector.condition], new Map());
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /no source key is registered/);
});

test("a key registered for another source cannot sign this source's answer", () => {
  const entries = clone(sourceVector.sources);
  entries[0].source = "other-erp";
  const result = verifyBusinessConditions([sourceVector.condition], sourcesMap(entries));
  assert.equal(result.valid, false);
});

test("a condition that outlives the source's validUntil is refused", () => {
  const condition = clone(sourceVector.condition);
  condition.validUntil = "2026-12-19T12:00:00.000Z";
  const result = verifyBusinessConditions([condition], sourcesMap(sourceVector.sources));
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /outlives/);
});

test("a sources section entry without a source name is refused", () => {
  const entries = clone(sourceVector.sources);
  delete entries[0].source;
  assert.throws(() => parseTrustPolicy({ keys: [], sources: entries }), /source must be a non-empty string/);
});

// ---------------------------------------------------------------------------
// Policy change approval records
// ---------------------------------------------------------------------------

const trustKeys = (() => {
  const { keys } = parseTrustPolicy({ keys: policyVector.keys });
  return keys;
})();

test("a policy change approval from parmana-core verifies, and reports the nonce as not checked", () => {
  const result = verifyPolicyChangeApproval(policyVector.record, trustKeys, policyVector.approvers);
  assert.equal(result.valid, true, result.errors.join("; "));
  assert.deepEqual(result.checks, { recordSignature: true, stepUpAuthorization: true });
  assert.deepEqual(result.notChecked, ["nonce"]);
});

test("an approval whose approvedBy was changed after signing is refused", () => {
  const record = clone(policyVector.record);
  record.approvedBy = "someone-else";
  const result = verifyPolicyChangeApproval(record, trustKeys, policyVector.approvers);
  assert.equal(result.valid, false);
  assert.equal(result.checks.recordSignature, false);
});

test("an embedded step-up authorization altered after signing is refused", () => {
  const record = clone(policyVector.record);
  record.stepUpAuthorization.payload.action = "reject";
  const result = verifyPolicyChangeApproval(record, trustKeys, policyVector.approvers);
  assert.equal(result.valid, false);
  assert.equal(result.checks.recordSignature, false);
});

test("an approverKeyId that names no approver in the trust file is refused", () => {
  const record = clone(policyVector.record);
  record.approverKeyId = "0".repeat(64);
  const result = verifyPolicyChangeApproval(record, trustKeys, policyVector.approvers);
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /approverKeyId matches no approver/);
});

test("a revoked checker key refuses the step-up authorization", () => {
  const approvers = clone(policyVector.approvers);
  approvers[0].revoked = true;
  const result = verifyPolicyChangeApproval(policyVector.record, trustKeys, approvers);
  assert.equal(result.valid, false);
  assert.equal(result.checks.stepUpAuthorization, false);
});

// Signs a record with the verifier's own canonical bytes, for the cases the vector does not cover.
function signRecord(record, parmanaPrivateKey) {
  const signed = { ...record };
  delete signed.signature;
  return {
    ...record,
    signature: {
      algorithm: "ed25519",
      keyId: "parmana-default",
      value: sign(null, canonicalBytes(signed), parmanaPrivateKey).toString("base64"),
      signedAt: record.approvedAt,
    },
  };
}

test("a record with no step-up authorization (written before D40) is not refused for it", () => {
  const parmana = generateKeyPairSync("ed25519");
  const keys = new Map([
    ["parmana-default", {
      keyId: "parmana-default",
      algorithm: "ed25519",
      publicKeyPem: parmana.publicKey.export({ type: "spki", format: "pem" }),
      fingerprint: `sha256:${createHash("sha256").update(parmana.publicKey.export({ type: "spki", format: "der" })).digest("hex")}`,
      validFrom: "2026-01-01T00:00:00.000Z",
      validUntil: null,
      compromised: false,
    }],
  ]);
  const base = clone(policyVector.record);
  delete base.stepUpAuthorization;
  delete base.signature;
  const record = signRecord(base, parmana.privateKey);
  const result = verifyPolicyChangeApproval(record, keys, []);
  assert.equal(result.valid, true, result.errors.join("; "));
  assert.equal(result.checks.stepUpAuthorization, null);
});

test("a step-up authorization for another pending change is refused", () => {
  const parmana = generateKeyPairSync("ed25519");
  const keys = new Map([
    ["parmana-default", {
      keyId: "parmana-default",
      algorithm: "ed25519",
      publicKeyPem: parmana.publicKey.export({ type: "spki", format: "pem" }),
      fingerprint: `sha256:${createHash("sha256").update(parmana.publicKey.export({ type: "spki", format: "der" })).digest("hex")}`,
      validFrom: "2026-01-01T00:00:00.000Z",
      validUntil: null,
      compromised: false,
    }],
  ]);
  const record = clone(policyVector.record);
  record.pendingPolicyChangeId = "ppc-other";
  const signed = signRecord(record, parmana.privateKey);
  const result = verifyPolicyChangeApproval(signed, keys, policyVector.approvers);
  assert.equal(result.valid, false);
  assert.match(result.errors.join(" "), /different pending change/);
});

// ---------------------------------------------------------------------------
// The record verdict reads the source answers on its embedded authorization.
// ---------------------------------------------------------------------------

function recordWithConditions(conditions) {
  return {
    schemaVersion: 3,
    hashAlgorithm: "sha256",
    createdAt: "2026-12-19T09:30:00.000Z",
    authorization: {
      payload: { version: 1, authorizedAt: "2026-12-19T09:20:00.000Z", businessConditions: conditions },
    },
  };
}

test("the record verdict reports the source answer check, and it passes for a valid answer", () => {
  const record = recordWithConditions([sourceVector.condition]);
  const result = verifyExecutionTrustRecord(record, new Map(), { sources: sourcesMap(sourceVector.sources) });
  assert.equal(result.checks.sourceAnswers, true, result.errors.join("; "));
});

test("the record verdict refuses a record whose source answer fails, and says why", () => {
  const condition = clone(sourceVector.condition);
  condition.value = false;
  const record = recordWithConditions([condition]);
  const result = verifyExecutionTrustRecord(record, new Map(), { sources: sourcesMap(sourceVector.sources) });
  assert.equal(result.checks.sourceAnswers, false);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.startsWith("source answer: ")));
});

test("the record verdict refuses a source answer when no sources section was given", () => {
  const record = recordWithConditions([sourceVector.condition]);
  const result = verifyExecutionTrustRecord(record, new Map(), {});
  assert.equal(result.checks.sourceAnswers, false);
});

test("the record verdict reports the source answer check as null when no condition carries one", () => {
  const { sourceAnswer, ...plain } = sourceVector.condition;
  assert.equal(sourceAnswer !== undefined, true);
  const record = recordWithConditions([plain]);
  const result = verifyExecutionTrustRecord(record, new Map(), {});
  assert.equal(result.checks.sourceAnswers, null);
});
