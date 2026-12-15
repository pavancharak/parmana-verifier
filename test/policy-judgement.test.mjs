// Judging records by the signed policy's phases (VERIFIER-POLICY.md section 2.2, step 4).
// Records are judged by the phase in force at their createdAt. Hybrid cases need ML-DSA-65 (Node 24+, OpenSSL 3.5+).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { verifyExecutionTrustRecord } from "../src/verify.mjs";
import { verifyVerifierPolicy } from "../src/policy.mjs";
import { canonicalBytes } from "../src/canonical.mjs";
import { OWNER_POLICY_KEY_PATH } from "../src/policy-owner-key.mjs";
import { makeHybridRecord, makeKeyPair, makeMlDsaKeyPair, makeRecord, trustEntry, trustSet } from "./helpers.mjs";

const mlDsaSupported = (() => {
  try {
    generateKeyPairSync("ml-dsa-65");
    return true;
  } catch {
    return false;
  }
})();
const HYBRID = mlDsaSupported ? {} : { skip: "needs Node 24+ with OpenSSL 3.5+ (ML-DSA-65)" };

const owner = readFileSync(OWNER_POLICY_KEY_PATH, "utf8");
const sampleKey = createPrivateKey(readFileSync("test/fixtures/policy-sample-private.pem", "utf8"));
const BOTH = ["ed25519", "ml-dsa-65"];

// Signs a policy with the sample owner key and verifies it, as a real verifier would before using it.
function verifiedPolicy(phases) {
  const unsigned = { policyVersion: 1, schemaVersion: 3, phases, timestamp: { required: false, trustedAuthorityCertificateSha256: null } };
  const signature = sign(null, canonicalBytes(unsigned), sampleKey).toString("base64");
  return verifyVerifierPolicy({ ...unsigned, signature: { algorithm: "ed25519", keyId: "owner-policy-key", value: signature } }, owner);
}

const EDONLY_THEN_BOTH = [
  { validFrom: "2025-01-01T00:00:00Z", requiredAlgorithms: ["ed25519"], allowedAlgorithms: BOTH },
  { validFrom: "2026-06-01T00:00:00Z", requiredAlgorithms: BOTH, allowedAlgorithms: BOTH },
];

const ed = makeKeyPair();
const ml = mlDsaSupported ? makeMlDsaKeyPair() : null;
// Single-signature records need a trust set with only the Ed25519 key: the downgrade guard (D30) requires
// every trusted key valid at createdAt to sign the record.
const singleTrust = trustSet(trustEntry("ed-key", "ed25519", ed));
const hybridTrust = mlDsaSupported ? trustSet(trustEntry("ed-key", "ed25519", ed), trustEntry("ml-key", "ml-dsa-65", ml)) : singleTrust;

const singleRecord = (createdAt) => makeRecord({ createdAt, schemaVersion: 3 }, ed, "ed-key");
const hybridRecord = (createdAt) => makeHybridRecord({ createdAt, schemaVersion: 3 }, { ed, ml: ml ?? ed }, {});

test("a verified policy: a single-signature record in the first phase passes", () => {
  const result = verifyExecutionTrustRecord(singleRecord("2025-03-01T00:00:00Z"), singleTrust, {
    verifiedPolicy: verifiedPolicy(EDONLY_THEN_BOTH),
  });
  assert.equal(result.valid, true, result.errors.join("; "));
});

test("a single-signature record created in a phase that requires both algorithms is refused", () => {
  const result = verifyExecutionTrustRecord(singleRecord("2026-07-01T00:00:00Z"), singleTrust, {
    verifiedPolicy: verifiedPolicy(EDONLY_THEN_BOTH),
  });
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("requires a ml-dsa-65 signature")), result.errors.join("; "));
});

test("no older records: a single-signature record created before the stricter phase still passes", () => {
  const result = verifyExecutionTrustRecord(singleRecord("2026-03-01T00:00:00Z"), singleTrust, {
    verifiedPolicy: verifiedPolicy(EDONLY_THEN_BOTH),
  });
  assert.equal(result.valid, true, result.errors.join("; "));
});

test("a policy that does not allow ml-dsa-65 refuses a hybrid record", HYBRID, () => {
  const policy = verifiedPolicy([{ validFrom: "2025-01-01T00:00:00Z", requiredAlgorithms: ["ed25519"], allowedAlgorithms: ["ed25519"] }]);
  const result = verifyExecutionTrustRecord(hybridRecord("2026-07-01T00:00:00Z"), hybridTrust, { verifiedPolicy: policy });
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("does not allow a ml-dsa-65 signature")), result.errors.join("; "));
});

test("a hybrid record satisfies a phase that requires both algorithms", HYBRID, () => {
  const result = verifyExecutionTrustRecord(hybridRecord("2026-07-01T00:00:00Z"), hybridTrust, {
    verifiedPolicy: verifiedPolicy(EDONLY_THEN_BOTH),
  });
  assert.equal(result.valid, true, result.errors.join("; "));
});

test("a record whose createdAt cannot be read is refused, not judged by the first phase", () => {
  const result = verifyExecutionTrustRecord(singleRecord("not a time"), singleTrust, { verifiedPolicy: verifiedPolicy(EDONLY_THEN_BOTH) });
  // Refused. An unreadable createdAt also fails the key validity window check first, so only the refusal is asserted.
  assert.equal(result.valid, false);
});

test("an unverified policy is refused, not used", () => {
  const result = verifyExecutionTrustRecord(singleRecord("2026-03-01T00:00:00Z"), singleTrust, {
    verifiedPolicy: { valid: false, errors: ["bad"], phases: [] },
  });
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("the policy was not verified")));
});

test("a verified policy takes precedence over hybridRequiredFrom", () => {
  const result = verifyExecutionTrustRecord(singleRecord("2026-07-01T00:00:00Z"), singleTrust, {
    hybridRequiredFrom: "2026-01-01T00:00:00Z",
    verifiedPolicy: verifiedPolicy([{ validFrom: "2025-01-01T00:00:00Z", requiredAlgorithms: ["ed25519"], allowedAlgorithms: BOTH }]),
  });
  assert.equal(result.valid, true, result.errors.join("; "));
});
