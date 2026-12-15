// Trust-file signing (decision D30). The trust file is trusted only with a detached Ed25519 signature
// over its exact bytes, made by the trust anchor. Uses the shared downgrade-guard vectors as records.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyTrustFileSignature } from "../src/trust-signature.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, "..", "bin", "parmana-verify.mjs");
const vector = JSON.parse(
  readFileSync(
    join(here, "vectors", "downgrade-guard", "hybrid-both-required.json"),
    "utf8",
  ),
);

const anchor = generateKeyPairSync("ed25519");
const anchorPem = anchor.publicKey.export({ format: "pem", type: "spki" });

function signTrust(bytes, privateKey = anchor.privateKey) {
  return sign(null, bytes, privateKey);
}

test("a signature over the exact trust bytes verifies against the anchor", () => {
  const bytes = Buffer.from(JSON.stringify(vector.trust));
  assert.deepEqual(
    verifyTrustFileSignature(bytes, signTrust(bytes), anchorPem),
    { valid: true },
  );
});

test("a signature does not verify once the trust bytes change", () => {
  const bytes = Buffer.from(JSON.stringify(vector.trust));
  const sig = signTrust(bytes);
  const changed = Buffer.from(
    JSON.stringify(vector.trust).replace("2025-01-01", "2020-01-01"),
  );
  assert.equal(verifyTrustFileSignature(changed, sig, anchorPem).valid, false);
});

test("a signature by another key is refused", () => {
  const bytes = Buffer.from(JSON.stringify(vector.trust));
  const other = generateKeyPairSync("ed25519");
  assert.equal(
    verifyTrustFileSignature(
      bytes,
      signTrust(bytes, other.privateKey),
      anchorPem,
    ).valid,
    false,
  );
});

test("an RSA anchor is refused", () => {
  const bytes = Buffer.from(JSON.stringify(vector.trust));
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsaPem = rsa.publicKey.export({ format: "pem", type: "spki" });
  const result = verifyTrustFileSignature(bytes, Buffer.alloc(64), rsaPem);
  assert.equal(result.valid, false);
  assert.match(result.reason, /must be a public key of a supported algorithm/);
});

test("an anchor that is not a PEM key is refused without throwing", () => {
  const result = verifyTrustFileSignature(
    Buffer.from("x"),
    Buffer.alloc(64),
    "not a key",
  );
  assert.equal(result.valid, false);
});

// --- the CLI ---

function workdir() {
  const dir = mkdtempSync(join(tmpdir(), "parmana-trust-sig-"));
  writeFileSync(join(dir, "anchor.pem"), anchorPem);
  writeFileSync(join(dir, "proof.json"), JSON.stringify(vector.record));
  return dir;
}

function runCli(args) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
}

test("the CLI accepts a record when the trust file is signed by the anchor", () => {
  const dir = workdir();
  try {
    const trustBytes = Buffer.from(JSON.stringify(vector.trust));
    writeFileSync(join(dir, "trust.json"), trustBytes);
    writeFileSync(join(dir, "trust.json.sig"), signTrust(trustBytes));

    const run = runCli([
      join(dir, "proof.json"),
      join(dir, "trust.json"),
      "--trust-anchor",
      join(dir, "anchor.pem"),
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(JSON.parse(run.stdout).trustSigned, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the CLI refuses a trust file with no signature file", () => {
  const dir = workdir();
  try {
    writeFileSync(join(dir, "trust.json"), JSON.stringify(vector.trust));
    const run = runCli([
      join(dir, "proof.json"),
      join(dir, "trust.json"),
      "--trust-anchor",
      join(dir, "anchor.pem"),
    ]);
    assert.equal(run.status, 2);
    assert.match(run.stderr, /missing or unreadable/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the CLI refuses a trust file edited after it was signed", () => {
  const dir = workdir();
  try {
    const trustBytes = Buffer.from(JSON.stringify(vector.trust));
    writeFileSync(join(dir, "trust.json.sig"), signTrust(trustBytes));
    writeFileSync(
      join(dir, "trust.json"),
      JSON.stringify(vector.trust).replace("2025-01-01", "2020-01-01"),
    );
    const run = runCli([
      join(dir, "proof.json"),
      join(dir, "trust.json"),
      "--trust-anchor",
      join(dir, "anchor.pem"),
    ]);
    assert.equal(run.status, 2);
    assert.match(run.stderr, /does not verify against the trust anchor/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the CLI requires --trust-anchor unless --unsigned-trust is given", () => {
  const dir = workdir();
  try {
    writeFileSync(join(dir, "trust.json"), JSON.stringify(vector.trust));
    const run = runCli([join(dir, "proof.json"), join(dir, "trust.json")]);
    assert.equal(run.status, 2);
    assert.match(run.stderr, /must be signed/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("--unsigned-trust works, warns, and reports trustSigned false", () => {
  const dir = workdir();
  try {
    writeFileSync(join(dir, "trust.json"), JSON.stringify(vector.trust));
    const run = runCli([
      join(dir, "proof.json"),
      join(dir, "trust.json"),
      "--unsigned-trust",
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stderr, /not signed/);
    assert.equal(JSON.parse(run.stdout).trustSigned, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("--trust-anchor and --unsigned-trust together are a usage error", () => {
  const dir = workdir();
  try {
    writeFileSync(join(dir, "trust.json"), JSON.stringify(vector.trust));
    const run = runCli([
      join(dir, "proof.json"),
      join(dir, "trust.json"),
      "--trust-anchor",
      join(dir, "anchor.pem"),
      "--unsigned-trust",
    ]);
    assert.equal(run.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
