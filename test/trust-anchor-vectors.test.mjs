// Shared trust-anchor vectors. The Python suite reads the same file (python/tests/test_trust_anchor_vectors.py).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { signatureAlgorithm } from "../src/algorithms.mjs";
import { verifyTrustFileSignature } from "../src/trust-signature.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const { cases } = JSON.parse(readFileSync(join(here, "vectors", "trust-anchor", "cases.json"), "utf8"));

for (const c of cases) {
  const unavailable = c.requires && !signatureAlgorithm(c.requires).available();
  test(`anchor vector: ${c.name}`, { skip: unavailable && `needs ${c.requires} in this runtime` }, () => {
    const result = verifyTrustFileSignature(
      Buffer.from(c.trustFile, "utf8"),
      Buffer.from(c.signature, "base64"),
      c.anchorPem,
    );
    assert.equal(result.valid, c.expect.valid);
    if (c.expect.reasonIncludes) assert.ok(result.reason?.includes(c.expect.reasonIncludes), `reason was: ${result.reason}`);
  });
}
