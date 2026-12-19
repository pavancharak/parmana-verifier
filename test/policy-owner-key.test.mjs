// Checks the sample owner key pair: the public key in config/ matches the private fixture, so tests
// can sign policies that the verifier will accept once the signature check exists.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { OWNER_POLICY_KEY_PATH } from "../src/policy-owner-key.mjs";

test("the sample owner public key matches the sample private fixture", () => {
  const publicKey = createPublicKey(readFileSync(OWNER_POLICY_KEY_PATH, "utf8"));
  const privateKey = createPrivateKey(readFileSync("test/fixtures/policy-sample-private.pem", "utf8"));
  const message = Buffer.from("probe");
  assert.equal(verify(null, message, publicKey, sign(null, message, privateKey)), true);
});
