// Generates test/vectors/trust-anchor/cases.json: trust-file signatures checked against trust anchors.
// Private keys are generated here and discarded. The file keeps only public keys, trust bytes,
// signatures and the expected result. TEST KEYS ONLY: do not use these keys for anything else.
//
// Run: node scripts/generate-anchor-vectors.mjs
import { generateKeyPairSync, sign } from "node:crypto";
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "..", "test", "vectors", "trust-anchor", "cases.json");

const TRUST = JSON.stringify({ keys: [{ keyId: "anchor-test", algorithm: "ed25519" }] }, null, 2);
const CHANGED = JSON.stringify({ keys: [{ keyId: "anchor-test", algorithm: "ed25519" }, { keyId: "added" }] }, null, 2);

const pem = (key) => key.export({ format: "pem", type: "spki" });

const ed = generateKeyPairSync("ed25519");
const edOther = generateKeyPairSync("ed25519");
const ml = generateKeyPairSync("ml-dsa-65");
const mlOther = generateKeyPairSync("ml-dsa-65");
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });

const edSig = sign(null, Buffer.from(TRUST), ed.privateKey).toString("base64");
const edSigOther = sign(null, Buffer.from(TRUST), edOther.privateKey).toString("base64");
const mlSig = sign(null, Buffer.from(TRUST), ml.privateKey).toString("base64");
const mlSigOther = sign(null, Buffer.from(TRUST), mlOther.privateKey).toString("base64");

const cases = [
  {
    name: "Ed25519 anchor verifies a trust file it signed",
    anchorPem: pem(ed.publicKey), trustFile: TRUST, signature: edSig,
    expect: { valid: true },
  },
  {
    name: "Ed25519 anchor refuses a trust file changed after signing",
    anchorPem: pem(ed.publicKey), trustFile: CHANGED, signature: edSig,
    expect: { valid: false, reasonIncludes: "does not verify against the trust anchor" },
  },
  {
    name: "Ed25519 anchor refuses a signature made by another key",
    anchorPem: pem(ed.publicKey), trustFile: TRUST, signature: edSigOther,
    expect: { valid: false, reasonIncludes: "does not verify against the trust anchor" },
  },
  {
    name: "Ed25519 anchor refuses a truncated signature",
    anchorPem: pem(ed.publicKey), trustFile: TRUST, signature: Buffer.from(edSig, "base64").subarray(0, 32).toString("base64"),
    expect: { valid: false, reasonIncludes: "does not verify against the trust anchor" },
  },
  {
    name: "ML-DSA-65 anchor verifies a trust file it signed",
    anchorPem: pem(ml.publicKey), trustFile: TRUST, signature: mlSig,
    expect: { valid: true },
    requires: "ml-dsa-65",
  },
  {
    name: "ML-DSA-65 anchor refuses a trust file changed after signing",
    anchorPem: pem(ml.publicKey), trustFile: CHANGED, signature: mlSig,
    expect: { valid: false, reasonIncludes: "does not verify against the trust anchor" },
    requires: "ml-dsa-65",
  },
  {
    name: "ML-DSA-65 anchor refuses a signature made by another key",
    anchorPem: pem(ml.publicKey), trustFile: TRUST, signature: mlSigOther,
    expect: { valid: false, reasonIncludes: "does not verify against the trust anchor" },
    requires: "ml-dsa-65",
  },
  {
    name: "ML-DSA-65 anchor refuses a truncated signature",
    anchorPem: pem(ml.publicKey), trustFile: TRUST, signature: Buffer.from(mlSig, "base64").subarray(0, 64).toString("base64"),
    expect: { valid: false, reasonIncludes: "does not verify against the trust anchor" },
    requires: "ml-dsa-65",
  },
  {
    name: "RSA anchor is refused as an unsupported key type",
    anchorPem: pem(rsa.publicKey), trustFile: TRUST, signature: edSig,
    expect: { valid: false, reasonIncludes: "must be a public key of a supported algorithm" },
  },
  {
    name: "a value that is not a PEM public key is refused",
    anchorPem: "not a key", trustFile: TRUST, signature: edSig,
    expect: { valid: false, reasonIncludes: "not a valid PEM public key" },
  },
];

writeFileSync(out, JSON.stringify({
  note: "TEST KEYS ONLY. Public keys, trust bytes and signatures for checking trust-file anchors. Both verifiers must return the expected result for every case.",
  cases,
}, null, 2) + "\n");
console.log(`wrote ${cases.length} cases to ${out}`);
