// Offline check for a version 3 Approval Artifact, produced by parmana-core.
//
// An approval is a payload that an approver signed with one or more of their
// registered keys. This check does what parmana-core's ApprovalVerifier does for
// a version 3 approval, using only the approval, a snapshot of the trusted
// issuers and the time you give it:
//   - the payload is version 3;
//   - the issuer's key is in the snapshot for that approver, is not revoked, and
//     the snapshot gives the algorithm it is registered for;
//   - every signature entry names that algorithm (the downgrade guard) and
//     verifies over the canonical bytes of the payload;
//   - the approval has not expired at `now` (expiresAt is strict, as in core);
//   and, when you pass the request it covers:
//   - the capability and resource match, and the issuer may grant the capability;
//   - the requestDigest matches the request facts;
//   - the scope is satisfied by the requested value.
//
// What this cannot check offline: the nonce. Core burns each nonce on first use,
// which needs a store that remembers past uses. This check reports the nonce
// as not checked. It does not check any record that the approval may be
// attached to, because a trust record does not embed the approval.
//
// Algorithms: ed25519 and ml-dsa-65, each checked against the key's own type.
// The vectors in test/vectors/approval were produced by parmana-core.

import { createHash, createPublicKey, verify } from "node:crypto";
import { canonicalBytes } from "./canonical.mjs";

const ALGORITHMS = new Set(["ed25519", "ml-dsa-65"]);

const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");

/**
 * The request digest an approval covers: SHA-256 over the canonical form of the
 * action, the target and the parameters. This is the same formula parmana-core
 * uses (approvalRequestDigest), so the approver and this check agree.
 */
export function approvalRequestDigest(facts) {
  return sha256Hex(
    canonicalBytes({
      action: facts.action,
      intentTarget: facts.intentTarget ?? null,
      intentParameters: facts.intentParameters ?? {},
    }),
  );
}

/** Whether a scope is satisfied by a value, as parmana-core's evaluateApprovalScope. */
export function approvalScopeSatisfied(actual, scope) {
  const { comparator, value } = scope;
  if (comparator === "eq") return actual === value;
  if (typeof actual !== "number") return false;
  if (comparator === "between") {
    return (
      typeof value === "object" &&
      value !== null &&
      typeof value.min === "number" &&
      typeof value.max === "number" &&
      actual >= value.min &&
      actual <= value.max
    );
  }
  if (typeof value !== "number") return false;
  switch (comparator) {
    case "lte":
      return actual <= value;
    case "gte":
      return actual >= value;
    case "lt":
      return actual < value;
    case "gt":
      return actual > value;
    default:
      return false;
  }
}

/**
 * Verifies a version 3 approval offline.
 *
 * @param {object} approval  { payload, signatures }, as parmana-core writes it.
 * @param {object[]} issuers Snapshot of trusted issuer keys. Each entry:
 *   { approverId, keyId, algorithm, publicKeyPem, revoked?, capabilities? }.
 *   `revoked: true` refuses the key. `capabilities` lists the actions the approver
 *   may grant; it is required when a request is given.
 * @param {object} [options]
 * @param {Date|string} [options.now]  The time to check expiry at. Defaults to the
 *   current time. Pass it explicitly to get a repeatable result.
 * @param {object} [options.request]   The request the approval covers:
 *   { action, resourceId, requestFacts: { action, intentTarget?, intentParameters? },
 *     scopeField?, requestedValue }. Omit it to check the signature alone.
 * @returns {{valid: boolean, checks: object, errors: string[], notChecked: string[]}}
 */
export function verifyApprovalSignature(approval, issuers, options = {}) {
  const errors = [];
  const checks = {};
  const notChecked = ["nonce"];
  const now = new Date(options.now ?? Date.now());
  const payload = approval?.payload;

  if (!payload || payload.version !== 3) {
    errors.push("payload.version must be 3.");
    return finish(false);
  }
  if (!Array.isArray(approval.signatures) || approval.signatures.length === 0) {
    errors.push("signatures must be a non-empty array.");
    return finish(false);
  }
  if (!Array.isArray(issuers)) {
    errors.push("issuers must be an array of trusted issuer keys.");
    return finish(false);
  }

  const bytes = canonicalBytes(payload);

  // Resolve each entry to its registered key, as core does.
  const resolved = approval.signatures.map((entry) =>
    issuers.find(
      (issuer) =>
        issuer.approverId === payload.issuer?.approverId &&
        issuer.keyId === entry.keyId,
    ),
  );

  checks.issuerKnown =
    resolved.every((issuer) => issuer !== undefined) &&
    approval.signatures.some((entry) => entry.keyId === payload.issuer?.keyId);
  if (!checks.issuerKnown) {
    errors.push(
      "an entry's key is not in the trusted issuers for this approver, or the issuer key is not among the entries.",
    );
  }

  checks.notRevoked = resolved.every(
    (issuer) => issuer !== undefined && issuer.revoked !== true,
  );
  if (!checks.notRevoked) errors.push("an issuer key is revoked.");

  checks.signaturesVerified = approval.signatures.every((entry, index) => {
    const issuer = resolved[index];
    if (issuer === undefined) return false;
    if (!ALGORITHMS.has(entry.algorithm)) return false;
    // Downgrade guard: the entry must name the algorithm of its key's own type.
    const key = createPublicKey(issuer.publicKeyPem);
    if (issuer.algorithm !== entry.algorithm) return false;
    if (key.asymmetricKeyType !== entry.algorithm) return false;
    try {
      return verify(null, bytes, key, Buffer.from(entry.signature, "base64"));
    } catch {
      return false;
    }
  });
  if (!checks.signaturesVerified) {
    errors.push(
      "a signature does not verify, or names an algorithm its key does not have.",
    );
  }

  checks.notExpired = now.getTime() < Date.parse(payload.expiresAt);
  if (!checks.notExpired) errors.push("the approval has expired.");

  const request = options.request;
  if (request !== undefined) {
    checks.capabilityMatches = payload.capability === request.action;
    if (!checks.capabilityMatches) {
      errors.push("the approval is for a different capability.");
    }

    checks.capabilityGranted =
      checks.issuerKnown &&
      resolved.every(
        (issuer) => issuer.capabilities?.includes(request.action) === true,
      );
    if (!checks.capabilityGranted) {
      errors.push("the issuer may not grant this capability.");
    }

    checks.resourceMatches = payload.resourceId === request.resourceId;
    if (!checks.resourceMatches) {
      errors.push("the approval covers a different resource.");
    }

    checks.requestMatches =
      payload.requestDigest === approvalRequestDigest(request.requestFacts);
    if (!checks.requestMatches) {
      errors.push("the request does not match the one the approver reviewed.");
    }

    checks.scopeSatisfied =
      (request.scopeField === undefined ||
        payload.scope?.field === request.scopeField) &&
      approvalScopeSatisfied(request.requestedValue, payload.scope ?? {});
    if (!checks.scopeSatisfied) {
      errors.push("the requested value is outside the approval's scope.");
    }
  } else {
    notChecked.push("request (not given)");
  }

  return finish(Object.values(checks).every((value) => value === true));

  function finish(valid) {
    return { valid, checks, errors, notChecked };
  }
}
