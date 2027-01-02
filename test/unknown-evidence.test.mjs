import { test } from "node:test";
import assert from "node:assert/strict";

import { checkTrustRecordCorrespondence } from "../src/correspondence.mjs";

// D45: an execution whose outcome is unknown carries evidence with outcome "unknown" and
// success false. The verifier must not read that as a failed release: it is a release whose
// outcome is not known. The correspondence check reports it as not checked, never as failed.

const AUTHORIZATION = {
  payload: {
    nonce: "n-unknown",
    businessTransactionHash: "h-unknown",
    policyContentHash: "p-unknown",
    authorityGrantId: "g-unknown",
  },
};

function record(evidence) {
  return {
    authorization: AUTHORIZATION,
    executions: [{ executionId: "exe-1", status: "PROCESSING", evidence }],
  };
}

test("unknown evidence with no correspondence is not checked, and is not reported as failed", () => {
  const result = checkTrustRecordCorrespondence(
    record({ businessTransactionId: "btx-1", action: "release-goods", success: false, outcome: "unknown" }),
  );

  assert.equal(result.executions[0].result.status, "not_checked");
  assert.notEqual(result.status, "failed");
});

test("evidence with a final failed outcome is also not checked when it has no correspondence", () => {
  const result = checkTrustRecordCorrespondence(
    record({ businessTransactionId: "btx-1", action: "release-goods", success: false, outcome: "failed" }),
  );

  assert.equal(result.executions[0].result.status, "not_checked");
  assert.notEqual(result.status, "failed");
});
