// Offline approval check (version 3). The vectors are approvals parmana-core signed under
// each algorithm, with the public keys. Every negative case changes one thing from a real artifact.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MemoryNonceStore,
  approvalRequestDigest,
  approvalScopeSatisfied,
  verifyApprovalSignature,
} from "../src/approval.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const vectorFile = JSON.parse(
  readFileSync(
    join(here, "vectors", "approval", "signed-approvals.json"),
    "utf8",
  ),
);
const { approvals } = vectorFile;

const BEFORE_EXPIRY = "2026-12-19T09:30:00.000Z";
const AFTER_EXPIRY = "2026-12-19T11:00:00.000Z";

// The trusted-issuer snapshot for one vector, as an operator would write it.
function issuerFor(vector, overrides = {}) {
  return {
    approverId: vector.approverId,
    keyId: vector.keyId,
    algorithm: vector.algorithm,
    publicKeyPem: vector.publicKeyPem,
    capabilities: ["hubspot:deal-update"],
    ...overrides,
  };
}

const request = {
  action: "hubspot:deal-update",
  resourceId: "9005",
  requestFacts: { action: "hubspot:deal-update" },
  scopeField: "amountDeltaAbs",
  requestedValue: 40000,
};

const clone = (value) => JSON.parse(JSON.stringify(value));

for (const vector of approvals) {
  const label = vector.algorithm;

  test(`${label}: a real approval verifies, with its request`, () => {
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector)],
      {
        now: BEFORE_EXPIRY,
        request,
      },
    );
    assert.equal(result.valid, true, result.errors.join("; "));
    assert.deepEqual(result.notChecked, ["nonce"]);
  });

  test(`${label}: a tampered payload is refused`, () => {
    const artifact = clone(vector.artifact);
    artifact.payload.resourceId = "9006";
    const result = verifyApprovalSignature(artifact, [issuerFor(vector)], {
      now: BEFORE_EXPIRY,
    });
    assert.equal(result.valid, false);
    assert.equal(result.checks.signaturesVerified, false);
  });

  test(`${label}: a signature under another key is refused`, () => {
    const other = approvals.find((v) => v !== vector);
    const artifact = clone(vector.artifact);
    artifact.signatures[0].signature = other.artifact.signatures[0].signature;
    const result = verifyApprovalSignature(artifact, [issuerFor(vector)], {
      now: BEFORE_EXPIRY,
    });
    assert.equal(result.valid, false);
  });

  test(`${label}: an entry that names the wrong algorithm is refused (downgrade guard)`, () => {
    const other = vector.algorithm === "ed25519" ? "ml-dsa-65" : "ed25519";
    const artifact = clone(vector.artifact);
    artifact.signatures[0].algorithm = other;
    const result = verifyApprovalSignature(artifact, [issuerFor(vector)], {
      now: BEFORE_EXPIRY,
    });
    assert.equal(result.valid, false);
    assert.equal(result.checks.signaturesVerified, false);
  });

  test(`${label}: a key registered under the wrong algorithm is refused`, () => {
    const other = vector.algorithm === "ed25519" ? "ml-dsa-65" : "ed25519";
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector, { algorithm: other })],
      {
        now: BEFORE_EXPIRY,
      },
    );
    assert.equal(result.valid, false);
  });

  test(`${label}: an expired approval is refused`, () => {
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector)],
      {
        now: AFTER_EXPIRY,
        request,
      },
    );
    assert.equal(result.valid, false);
    assert.equal(result.checks.notExpired, false);
  });

  test(`${label}: a revoked issuer is refused`, () => {
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector, { revoked: true })],
      {
        now: BEFORE_EXPIRY,
      },
    );
    assert.equal(result.valid, false);
    assert.equal(result.checks.notRevoked, false);
  });

  test(`${label}: an unknown issuer is refused`, () => {
    const result = verifyApprovalSignature(vector.artifact, [], {
      now: BEFORE_EXPIRY,
    });
    assert.equal(result.valid, false);
    assert.equal(result.checks.issuerKnown, false);
  });

  test(`${label}: a different request than the one approved is refused`, () => {
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector)],
      {
        now: BEFORE_EXPIRY,
        request: {
          ...request,
          requestFacts: { action: "hubspot:deal-update", intentTarget: "x" },
        },
      },
    );
    assert.equal(result.valid, false);
    assert.equal(result.checks.requestMatches, false);
  });

  test(`${label}: a value outside the approved scope is refused`, () => {
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector)],
      {
        now: BEFORE_EXPIRY,
        request: { ...request, requestedValue: 60000 },
      },
    );
    assert.equal(result.valid, false);
    assert.equal(result.checks.scopeSatisfied, false);
  });

  test(`${label}: an issuer that may not grant the capability is refused`, () => {
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector, { capabilities: [] })],
      {
        now: BEFORE_EXPIRY,
        request,
      },
    );
    assert.equal(result.valid, false);
    assert.equal(result.checks.capabilityGranted, false);
  });
}

const { approvalsV2: v2 } = vectorFile;

for (const vector of v2) {
  const label = `version 2 ${vector.algorithm}`;

  test(`${label}: a real approval verifies, with its request`, () => {
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector)],
      {
        now: BEFORE_EXPIRY,
        request,
      },
    );
    assert.equal(result.valid, true, result.errors.join("; "));
  });

  test(`${label}: a tampered payload is refused`, () => {
    const artifact = clone(vector.artifact);
    artifact.payload.resourceId = "9006";
    const result = verifyApprovalSignature(artifact, [issuerFor(vector)], {
      now: BEFORE_EXPIRY,
    });
    assert.equal(result.valid, false);
  });

  test(`${label}: a downgrade to another algorithm is refused`, () => {
    const other = vector.algorithm === "ed25519" ? "ml-dsa-65" : "ed25519";
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector, { algorithm: other })],
      {
        now: BEFORE_EXPIRY,
      },
    );
    assert.equal(result.valid, false);
  });

  test(`${label}: an expired approval is refused`, () => {
    const result = verifyApprovalSignature(
      vector.artifact,
      [issuerFor(vector)],
      {
        now: AFTER_EXPIRY,
      },
    );
    assert.equal(result.valid, false);
  });
}

test("a payload version other than 2 or 3 is refused", () => {
  const artifact = clone(approvals[0].artifact);
  artifact.payload.version = 1;
  const result = verifyApprovalSignature(artifact, [issuerFor(approvals[0])], {
    now: BEFORE_EXPIRY,
  });
  assert.equal(result.valid, false);
  assert.match(result.errors[0], /must be 2 or 3/);
});

test("the nonce is reported as not checked when no store is given", () => {
  const result = verifyApprovalSignature(
    approvals[0].artifact,
    [issuerFor(approvals[0])],
    {
      now: BEFORE_EXPIRY,
      request,
    },
  );
  assert.deepEqual(result.notChecked, ["nonce"]);
});

test("a nonce store refuses a second use of the same approval", () => {
  const store = new MemoryNonceStore();
  const options = { now: BEFORE_EXPIRY, request, nonceStore: store };
  const first = verifyApprovalSignature(
    approvals[0].artifact,
    [issuerFor(approvals[0])],
    options,
  );
  const second = verifyApprovalSignature(
    approvals[0].artifact,
    [issuerFor(approvals[0])],
    options,
  );
  assert.equal(first.valid, true, first.errors.join("; "));
  assert.equal(second.valid, false);
  assert.equal(second.checks.nonceUnseen, false);
  assert.deepEqual(first.notChecked, []);
});

test("a refused approval does not use up its nonce", () => {
  const store = new MemoryNonceStore();
  const refused = verifyApprovalSignature(
    approvals[0].artifact,
    [issuerFor(approvals[0])],
    {
      now: BEFORE_EXPIRY,
      request: { ...request, requestedValue: 60000 },
      nonceStore: store,
    },
  );
  assert.equal(refused.valid, false);
  const retry = verifyApprovalSignature(
    approvals[0].artifact,
    [issuerFor(approvals[0])],
    {
      now: BEFORE_EXPIRY,
      request,
      nonceStore: store,
    },
  );
  assert.equal(retry.valid, true, retry.errors.join("; "));
});

test("the request digest is the one parmana-core uses", () => {
  assert.equal(
    approvalRequestDigest({ action: "hubspot:deal-update" }),
    approvals[0].artifact.payload.requestDigest,
  );
});

test("scope comparators match parmana-core", () => {
  assert.equal(
    approvalScopeSatisfied(5, { comparator: "lte", value: 5 }),
    true,
  );
  assert.equal(
    approvalScopeSatisfied(6, { comparator: "lte", value: 5 }),
    false,
  );
  assert.equal(
    approvalScopeSatisfied(5, { comparator: "lt", value: 5 }),
    false,
  );
  assert.equal(
    approvalScopeSatisfied(5, {
      comparator: "between",
      value: { min: 1, max: 5 },
    }),
    true,
  );
  assert.equal(
    approvalScopeSatisfied("a", { comparator: "eq", value: "a" }),
    true,
  );
  assert.equal(
    approvalScopeSatisfied("5", { comparator: "lte", value: 5 }),
    false,
  );
});
