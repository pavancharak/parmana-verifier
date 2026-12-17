// The CLI with a signed policy: --policy and --policy-key (see bin/parmana-verify.mjs). Test key material only.
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalBytes } from "../src/canonical.mjs";
import { OWNER_POLICY_KEY_PATH } from "../src/policy-owner-key.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "vectors", "parmana-core-generated");
const cli = join(here, "..", "bin", "parmana-verify.mjs");
const scratch = mkdtempSync(join(tmpdir(), "parmana-cli-policy-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

const sampleKey = createPrivateKey(readFileSync(join(here, "fixtures", "policy-sample-private.pem"), "utf8"));
const BOTH = ["ed25519", "ml-dsa-65"];

// The single-signature vector is created 2026-11-21, so a phase starting 2026-06-01 requires both algorithms for it.
function policyFile(name, phases, key = sampleKey) {
  const unsigned = { policyVersion: 1, schemaVersion: 3, phases, timestamp: { required: false, trustedAuthorityCertificateSha256: null } };
  const value = sign(null, canonicalBytes(unsigned), key).toString("base64");
  const path = join(scratch, name);
  writeFileSync(path, JSON.stringify({ ...unsigned, signature: { algorithm: "ed25519", keyId: "owner-policy-key", value } }));
  return path;
}

function run(args) {
  const run = spawnSync(process.execPath, [cli, join(fixtures, "v3-single-record.json"), join(fixtures, "trust-v3-single.json"), "--unsigned-trust", ...args], { encoding: "utf8" });
  return { exitCode: run.status, stdout: run.stdout, stderr: run.stderr };
}

const ED_ONLY = [{ validFrom: "2025-01-01T00:00:00Z", requiredAlgorithms: ["ed25519"], allowedAlgorithms: BOTH }];
const BOTH_FROM_JUNE = [
  { validFrom: "2025-01-01T00:00:00Z", requiredAlgorithms: ["ed25519"], allowedAlgorithms: BOTH },
  { validFrom: "2026-06-01T00:00:00Z", requiredAlgorithms: BOTH, allowedAlgorithms: BOTH },
];

test("a verified policy the record satisfies: the CLI accepts it and reports the policy was used", () => {
  const { exitCode, stdout } = run(["--policy", policyFile("ed-only.json", ED_ONLY), "--policy-key", OWNER_POLICY_KEY_PATH]);
  assert.equal(exitCode, 0, stdout);
  assert.equal(JSON.parse(stdout).policyVerified, true);
});

test("a verified policy the record does not satisfy: the CLI refuses the record", () => {
  const { exitCode, stdout } = run(["--policy", policyFile("both.json", BOTH_FROM_JUNE), "--policy-key", OWNER_POLICY_KEY_PATH]);
  assert.equal(exitCode, 1);
  assert.match(stdout, /requires a ml-dsa-65 signature/);
});

test("a policy signed by another key is refused with a policy error, exit 2", () => {
  const other = generateKeyPairSync("ed25519").privateKey;
  const { exitCode, stderr } = run(["--policy", policyFile("other.json", ED_ONLY, other), "--policy-key", OWNER_POLICY_KEY_PATH]);
  assert.equal(exitCode, 2);
  assert.match(stderr, /policy error: .*does not verify/);
});

test("--policy without --policy-key is a usage error, exit 2", () => {
  const { exitCode, stderr } = run(["--policy", policyFile("ed-only.json", ED_ONLY)]);
  assert.equal(exitCode, 2);
  assert.match(stderr, /must be given together/);
});

test("the trust file's hybridRequiredFrom is ignored with a policy, and the CLI says so", () => {
  const trustPath = join(scratch, "trust-with-cutover.json");
  writeFileSync(trustPath, JSON.stringify({ ...JSON.parse(readFileSync(join(fixtures, "trust-v3-single.json"), "utf8")), hybridRequiredFrom: "2026-01-01T00:00:00Z" }));
  const { status: exitCode, stderr } = spawnSync(process.execPath, [cli, join(fixtures, "v3-single-record.json"), trustPath, "--unsigned-trust", "--policy", policyFile("ed-only.json", ED_ONLY), "--policy-key", OWNER_POLICY_KEY_PATH], { encoding: "utf8" });
  assert.equal(exitCode, 0, stderr);
  assert.match(stderr, /hybridRequiredFrom in the trust file is ignored/);
});
