// The algorithm registry: lookups, anchor acceptance, and refusal of anything unregistered.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { signatureAlgorithm, signatureAlgorithmNames, trustAnchorAlgorithm } from "../src/algorithms.mjs";
import { verifyTrustFileSignature } from "../src/trust-signature.mjs";

const mlDsaSupported = (() => {
  try {
    generateKeyPairSync("ml-dsa-65");
    return true;
  } catch {
    return false;
  }
})();

test("the registry lists the two algorithms the verifier checks", () => {
  assert.deepEqual(signatureAlgorithmNames(), ["ed25519", "ml-dsa-65"]);
});

test("a registered name resolves to its entry; anything else does not", () => {
  assert.equal(signatureAlgorithm("ed25519").keyType, "ed25519");
  assert.equal(signatureAlgorithm("ed25519").commitment, true);
  assert.equal(signatureAlgorithm("ml-dsa-65").commitment, false);
  assert.equal(signatureAlgorithm("rsa-pss"), undefined);
  assert.equal(signatureAlgorithm("constructor"), undefined, "prototype names are not algorithms");
  assert.equal(signatureAlgorithm("__proto__"), undefined);
  assert.equal(signatureAlgorithm(undefined), undefined);
});

test("only key types of registered algorithms may anchor a trust file", () => {
  assert.equal(trustAnchorAlgorithm("ed25519").name, "ed25519");
  assert.equal(trustAnchorAlgorithm("ml-dsa-65").name, "ml-dsa-65");
  assert.equal(trustAnchorAlgorithm("rsa"), undefined);
  assert.equal(trustAnchorAlgorithm("ec"), undefined);
});

test("an Ed25519 anchor verifies a signed trust file", () => {
  const anchor = generateKeyPairSync("ed25519");
  const bytes = Buffer.from('{"keys":[]}');
  const signature = sign(null, bytes, anchor.privateKey);
  const result = verifyTrustFileSignature(bytes, signature, anchor.publicKey.export({ format: "pem", type: "spki" }));
  assert.equal(result.valid, true);
});

test("an ML-DSA-65 anchor verifies a signed trust file", { skip: !mlDsaSupported && "needs Node 24 with OpenSSL 3.5 for ml-dsa-65" }, () => {
  const anchor = generateKeyPairSync("ml-dsa-65");
  const bytes = Buffer.from('{"keys":[]}');
  const signature = sign(null, bytes, anchor.privateKey);
  const result = verifyTrustFileSignature(bytes, signature, anchor.publicKey.export({ format: "pem", type: "spki" }));
  assert.equal(result.valid, true);
});

test("an ML-DSA-65 anchor refuses a trust file changed after signing", { skip: !mlDsaSupported && "needs ml-dsa-65" }, () => {
  const anchor = generateKeyPairSync("ml-dsa-65");
  const bytes = Buffer.from('{"keys":[]}');
  const signature = sign(null, bytes, anchor.privateKey);
  const changed = Buffer.from('{"keys":["added"]}');
  const result = verifyTrustFileSignature(changed, signature, anchor.publicKey.export({ format: "pem", type: "spki" }));
  assert.equal(result.valid, false);
});
