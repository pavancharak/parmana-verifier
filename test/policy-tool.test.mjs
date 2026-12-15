// The owner's policy tool (bin/parmana-policy.mjs): sign, attach a signature made elsewhere, and check.
// Uses the sample owner key pair in test/fixtures (public by design; see config/README.md).
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { OWNER_POLICY_KEY_PATH } from "../src/policy-owner-key.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const tool = join(here, "..", "bin", "parmana-policy.mjs");
const samplePrivate = join(here, "fixtures", "policy-sample-private.pem");
const owner = join(here, "..", OWNER_POLICY_KEY_PATH);
const scratch = mkdtempSync(join(tmpdir(), "parmana-policy-tool-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

const unsigned = () => ({
  policyVersion: 1,
  schemaVersion: 3,
  phases: [
    {
      validFrom: "2026-12-01T00:00:00Z",
      requiredAlgorithms: ["ed25519"],
      allowedAlgorithms: ["ed25519", "ml-dsa-65"],
    },
  ],
  timestamp: { required: false, trustedAuthorityCertificateSha256: null },
});

let counter = 0;
function write(object) {
  const path = join(scratch, `policy-${counter++}.json`);
  writeFileSync(path, JSON.stringify(object));
  return path;
}

function run(args) {
  const result = spawnSync(process.execPath, [tool, ...args], { encoding: "utf8" });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

test("sign then check: the signed policy verifies against the owner key", () => {
  const out = join(scratch, "signed-a.json");
  const signed = run(["sign", write(unsigned()), "--private-key", samplePrivate, "--owner-key", owner, "--out", out]);
  assert.equal(signed.status, 0, signed.stderr);
  const checked = run(["check", out, "--owner-key", owner]);
  assert.equal(checked.status, 0, checked.stdout);
  assert.equal(JSON.parse(checked.stdout).valid, true);
});

test("attach: a signature made outside the tool (as a hardware token would) is accepted", () => {
  const payloadRun = run(["payload", write(unsigned())]);
  assert.equal(payloadRun.status, 0, payloadRun.stderr);
  // The token signs the raw payload bytes. Here the sample key stands in for the token.
  const payload = Buffer.from(payloadRun.stdout.trim(), "base64");
  const signature = sign(null, payload, createPrivateKey(readFileSync(samplePrivate, "utf8"))).toString("base64");
  const out = join(scratch, "signed-b.json");
  const attached = run(["attach", write(unsigned()), "--signature", signature, "--owner-key", owner, "--out", out]);
  assert.equal(attached.status, 0, attached.stderr);
  assert.equal(run(["check", out, "--owner-key", owner]).status, 0);
});

test("attach refuses a signature that does not verify", () => {
  const other = generateKeyPairSync("ed25519").privateKey;
  const payloadRun = run(["payload", write(unsigned())]);
  const bad = sign(null, Buffer.from(payloadRun.stdout.trim(), "base64"), other).toString("base64");
  const attached = run(["attach", write(unsigned()), "--signature", bad, "--owner-key", owner]);
  assert.equal(attached.status, 2);
  assert.match(attached.stderr, /would not verify/);
});

test("sign refuses a private key that is not the owner's pair", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const otherPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const keyPath = join(scratch, "other-private.pem");
  writeFileSync(keyPath, otherPem);
  const signed = run(["sign", write(unsigned()), "--private-key", keyPath, "--owner-key", owner]);
  assert.equal(signed.status, 2);
  assert.match(signed.stderr, /does not match the owner policy public key/);
});

test("sign refuses a policy that the verifier would not accept", () => {
  const bad = unsigned();
  bad.phases[0].requiredAlgorithms = ["ml-dsa-65"];
  bad.phases[0].allowedAlgorithms = ["ed25519"];
  const signed = run(["sign", write(bad), "--private-key", samplePrivate, "--owner-key", owner]);
  assert.equal(signed.status, 2);
  assert.match(signed.stderr, /is not in allowedAlgorithms/);
});

test("sign refuses a policy that already has a signature field", () => {
  const already = { ...unsigned(), signature: { algorithm: "ed25519", keyId: "x", value: "AAAA" } };
  const signed = run(["sign", write(already), "--private-key", samplePrivate, "--owner-key", owner]);
  assert.equal(signed.status, 2);
  assert.match(signed.stderr, /already has a signature field/);
});

test("check exits 1 for a policy altered after signing", () => {
  const out = join(scratch, "signed-c.json");
  run(["sign", write(unsigned()), "--private-key", samplePrivate, "--owner-key", owner, "--out", out]);
  const altered = JSON.parse(readFileSync(out, "utf8"));
  altered.phases[0].allowedAlgorithms = ["ed25519", "ml-dsa-65", "rsa"];
  const path = write(altered);
  const checked = run(["check", path, "--owner-key", owner]);
  assert.equal(checked.status, 1);
  assert.equal(JSON.parse(checked.stdout).valid, false);
});

test("--out never overwrites an existing file", () => {
  const out = join(scratch, "exists.json");
  writeFileSync(out, "keep me");
  const signed = run(["sign", write(unsigned()), "--private-key", samplePrivate, "--owner-key", owner, "--out", out]);
  assert.equal(signed.status, 2);
  assert.equal(readFileSync(out, "utf8"), "keep me");
});

test("an unknown flag or a missing argument is a usage error", () => {
  assert.equal(run(["sign", write(unsigned()), "--nope"]).status, 2);
  assert.equal(run(["check"]).status, 2);
});
