// Signed verifier policy: shared vectors, read by both verifiers (see python/tests/test_verifier_policy.py).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { verifyVerifierPolicy } from "../src/policy.mjs";
import { OWNER_POLICY_KEY_PATH } from "../src/policy-owner-key.mjs";

const owner = readFileSync(OWNER_POLICY_KEY_PATH, "utf8");
const { cases } = JSON.parse(readFileSync("test/vectors/verifier-policy/cases.json", "utf8"));

for (const { name, policy, expect } of cases) {
  test(`verifier policy: ${name}`, () => {
    const result = verifyVerifierPolicy(policy, owner);
    assert.equal(result.valid, expect.valid);
    if (expect.errorIncludes) {
      assert.ok(
        result.errors.some((error) => error.includes(expect.errorIncludes)),
        `expected an error containing "${expect.errorIncludes}", got ${JSON.stringify(result.errors)}`,
      );
    }
  });
}

test("verifier policy: no owner key configured is refused, not defaulted", () => {
  const { policy } = cases[0];
  const result = verifyVerifierPolicy(policy, null);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("no owner policy key configured")));
});

test("verifier policy: a valid policy returns its phases", () => {
  const result = verifyVerifierPolicy(cases[0].policy, owner);
  assert.equal(result.phases.length, 1);
  assert.equal(result.phases[0].validFrom, "2026-12-01T00:00:00Z");
});
