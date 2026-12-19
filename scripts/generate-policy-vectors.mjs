// Generates test/vectors/verifier-policy/cases.json: signed policy files that both verifiers must judge
// the same way. Signing uses the sample owner key (test/fixtures) and one unrelated key. Run from the repo root.
import { createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { canonicalBytes } from "../src/canonical.mjs";

const sample = createPrivateKey(readFileSync("test/fixtures/policy-sample-private.pem", "utf8"));
const other = generateKeyPairSync("ed25519").privateKey;

function base() {
  return {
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
  };
}

function signed(policy, key = sample) {
  const value = sign(null, canonicalBytes(policy), key).toString("base64");
  return { ...policy, signature: { algorithm: "ed25519", keyId: "owner-policy-key", value } };
}

const cases = [];
const add = (name, policy, expect) => cases.push({ name, policy, expect });

add("a policy signed by the owner key is valid", signed(base()), { valid: true });

{
  const tampered = signed(base());
  tampered.phases[0].allowedAlgorithms = ["ed25519", "ml-dsa-65", "rsa"];
  add("a changed field after signing is refused", tampered, { valid: false, errorIncludes: "does not verify" });
}

add("a policy signed by another key is refused", signed(base(), other), {
  valid: false,
  errorIncludes: "does not verify",
});

{
  const { signature, ...unsigned } = signed(base());
  add("an unsigned policy is refused", unsigned, { valid: false, errorIncludes: "must be an ed25519 signature" });
}

add("an unsupported policyVersion is refused", signed({ ...base(), policyVersion: 2 }), {
  valid: false,
  errorIncludes: "unsupported policyVersion",
});

add("an unsupported schemaVersion is refused", signed({ ...base(), schemaVersion: 2 }), {
  valid: false,
  errorIncludes: "unsupported schemaVersion",
});

{
  const policy = base();
  policy.phases[0].requiredAlgorithms = ["ml-dsa-65"];
  policy.phases[0].allowedAlgorithms = ["ed25519"];
  add("a required algorithm missing from allowedAlgorithms is refused", signed(policy), {
    valid: false,
    errorIncludes: "is not in allowedAlgorithms",
  });
}

{
  const policy = base();
  policy.phases.push({ ...base().phases[0], validFrom: "2026-06-01T00:00:00Z" });
  add("phases that do not move forward are refused", signed(policy), {
    valid: false,
    errorIncludes: "phases only move forward",
  });
}

add("a policy with no phases is refused", signed({ ...base(), phases: [] }), {
  valid: false,
  errorIncludes: "non-empty phases array",
});

add("a phase validFrom without a Z is refused", signed({ ...base(), phases: [{ ...base().phases[0], validFrom: "2026-12-01T00:00:00" }] }), {
  valid: false,
  errorIncludes: 'ending in "Z"',
});

mkdirSync("test/vectors/verifier-policy", { recursive: true });
writeFileSync("test/vectors/verifier-policy/cases.json", JSON.stringify({ cases }, null, 2) + "\n");
console.log(`wrote ${cases.length} cases`);
