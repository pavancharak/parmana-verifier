// Offline check of the execution authorization signature (D29), against vectors
// produced by parmana-core's AuthorizationSigner. TEST KEYS ONLY.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { verifyAuthorizationSignature } from "../src/verify.mjs";
import { keyFingerprint, parseTrustSet } from "../src/trust.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const vector = (name) => JSON.parse(readFileSync(join(here, "vectors", "parmana-core-generated", name), "utf8"));
const clone = (value) => structuredClone(value);

const mlDsaSupported = (() => {
  try {
    generateKeyPairSync("ml-dsa-65");
    return true;
  } catch {
    return false;
  }
})();

const v1 = vector("authorization-v1.json");
const v2 = vector("authorization-v2.json");
const trustV1 = parseTrustSet({ keys: v1.trustKeys });
const trustV2 = parseTrustSet({ keys: v2.trustKeys });

test("a version 1 authorization from parmana-core verifies under its trusted key", () => {
  const result = verifyAuthorizationSignature(v1.authorization, trustV1);
  assert.deepEqual(result, { valid: true, version: 1, errors: [] });
});

test("a version 1 authorization with a changed payload field is refused", () => {
  const authorization = clone(v1.authorization);
  authorization.payload.policyName = "policy-other";
  const result = verifyAuthorizationSignature(authorization, trustV1);
  assert.equal(result.valid, false);
  assert.match(result.errors.join("\n"), /signature verification failed/);
});

test("a version 1 authorization relabelled with another trusted key id is refused", () => {
  const authorization = clone(v1.authorization);
  authorization.keyId = "auth-other";
  // A different key, trusted under the other key id: the signature must not verify under it.
  const other = generateKeyPairSync("ed25519");
  const otherPem = other.publicKey.export({ format: "pem", type: "spki" }).toString();
  const trust = parseTrustSet({
    keys: [
      ...v1.trustKeys,
      { keyId: "auth-other", algorithm: "ed25519", publicKeyPem: otherPem, fingerprint: keyFingerprint(otherPem), validFrom: "2026-01-01T00:00:00.000Z", validUntil: null, compromised: false },
    ],
  });
  const result = verifyAuthorizationSignature(authorization, trust);
  assert.equal(result.valid, false);
});

test("a version 1 authorization whose key is not trusted is refused", () => {
  const result = verifyAuthorizationSignature(v1.authorization, parseTrustSet({ keys: [] }));
  assert.equal(result.valid, false);
  assert.match(result.errors.join("\n"), /no trusted key/);
});

test("a version 1 authorization is refused when its key is marked compromised", () => {
  const trust = parseTrustSet({ keys: [{ ...v1.trustKeys[0], compromised: true }] });
  const result = verifyAuthorizationSignature(v1.authorization, trust);
  assert.equal(result.valid, false);
  assert.match(result.errors.join("\n"), /compromised/);
});

test("a version 1 authorization is refused when authorizedAt is before the key's validity window", () => {
  const trust = parseTrustSet({ keys: [{ ...v1.trustKeys[0], validFrom: "2099-01-01T00:00:00.000Z" }] });
  const result = verifyAuthorizationSignature(v1.authorization, trust);
  assert.equal(result.valid, false);
  assert.match(result.errors.join("\n"), /validity window/);
});

test("a version 2 authorization from parmana-core verifies, every entry under its trusted key", { skip: !mlDsaSupported && "needs Node 24 with OpenSSL 3.5 for ml-dsa-65" }, () => {
  const result = verifyAuthorizationSignature(v2.authorization, trustV2);
  assert.deepEqual(result, { valid: true, version: 2, errors: [] });
});

test("a version 2 authorization with one changed payload field is refused", { skip: !mlDsaSupported && "needs ml-dsa-65" }, () => {
  const authorization = clone(v2.authorization);
  authorization.payload.businessTransactionId = "txn-other";
  const result = verifyAuthorizationSignature(authorization, trustV2);
  assert.equal(result.valid, false);
});

test("a version 2 authorization with an entry naming the wrong algorithm is refused", { skip: !mlDsaSupported && "needs ml-dsa-65" }, () => {
  const authorization = clone(v2.authorization);
  authorization.signatures[1].algorithm = "ed25519";
  const result = verifyAuthorizationSignature(authorization, trustV2);
  assert.equal(result.valid, false);
  assert.match(result.errors.join("\n"), /duplicate algorithm|trusted for ml-dsa-65/);
});

test("a version 2 authorization with an entry's signature replaced by another entry's is refused", { skip: !mlDsaSupported && "needs ml-dsa-65" }, () => {
  const authorization = clone(v2.authorization);
  authorization.signatures[1].signature = authorization.signatures[0].signature;
  const result = verifyAuthorizationSignature(authorization, trustV2);
  assert.equal(result.valid, false);
});

// Known gap, recorded here so it is visible: an authorization's signatures array
// is not itself covered by its signatures. The downgrade guard (D30) refuses an
// authorization where a key required at authorizedAt did not sign.
test("a version 2 authorization with one entry removed is refused (downgrade guard, D30)", { skip: !mlDsaSupported && "needs ml-dsa-65" }, () => {
  for (const kept of [0, 1]) {
    const authorization = clone(v2.authorization);
    authorization.signatures = [authorization.signatures[kept]];
    const result = verifyAuthorizationSignature(authorization, trustV2);
    assert.equal(result.valid, false);
    assert.match(result.errors.join("\n"), /did not sign it \(downgrade guard, decision D30\)/);
  }
});

test("a version 2 authorization with both entries still verifies under the guard", { skip: !mlDsaSupported && "needs ml-dsa-65" }, () => {
  assert.equal(verifyAuthorizationSignature(v2.authorization, trustV2).valid, true);
});

test("an unsupported payload version is refused", () => {
  const authorization = clone(v1.authorization);
  authorization.payload.version = 3;
  const result = verifyAuthorizationSignature(authorization, trustV1);
  assert.equal(result.valid, false);
  assert.match(result.errors.join("\n"), /unsupported authorization payload version 3/);
});

test("an authorization without a payload is refused", () => {
  const result = verifyAuthorizationSignature({}, trustV1);
  assert.equal(result.valid, false);
});

// D29: an embedded execution authorization is checked as part of the record verdict.
import { makeKeyPair, makeRecord, trustEntry } from "./helpers.mjs";
import { verifyExecutionTrustRecord } from "../src/verify.mjs";

// Before the authorization key's validFrom (2026-01-01), so that key is not a required signer.
const RECORD_CREATED = "2025-06-01T00:00:00.000Z";

function recordWith(authorization) {
  const key = makeKeyPair();
  const trust = parseTrustSet({
    keys: [trustEntry("rec-key", "ed25519", key, { validFrom: "2025-01-01T00:00:00.000Z" }), ...v1.trustKeys],
  });
  const record = makeRecord({ createdAt: RECORD_CREATED, updatedAt: RECORD_CREATED, authorization }, key, "rec-key");
  return { record, trust };
}

test("a record with a valid embedded authorization is valid, and reports the check", () => {
  const { record, trust } = recordWith(v1.authorization);
  const result = verifyExecutionTrustRecord(record, trust);
  assert.equal(result.valid, true, result.errors.join("\n"));
  assert.equal(result.checks.authorization, true);
});

test("a record whose embedded authorization fails is refused, and says why", () => {
  const tampered = clone(v1.authorization);
  tampered.payload.policyName = "policy-other";
  const { record, trust } = recordWith(tampered);
  const result = verifyExecutionTrustRecord(record, trust);
  assert.equal(result.valid, false);
  assert.equal(result.checks.authorization, false);
  assert.match(result.errors.join("\n"), /authorization: signature verification failed/);
});

test("a record with no embedded authorization is not refused for it", () => {
  const { record, trust } = recordWith(undefined);
  const result = verifyExecutionTrustRecord(record, trust);
  assert.equal(result.valid, true, result.errors.join("\n"));
  assert.equal(result.checks.authorization, null);
});
