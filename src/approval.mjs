// Offline check for an Approval Artifact, produced by parmana-core.
//
// An approval is a payload that an approver signed with a registered key. Two
// versions exist, and both are checked the way parmana-core's ApprovalVerifier
// checks them, using only the approval, a snapshot of the trusted issuers, the
// time you give it, and (optionally) a nonce store:
//   - version 3: a `signatures` array, one entry per approver key;
//   - version 2: one `signature` object, verified with the key the payload's
//     issuer names. Core no longer issues these, but still verifies them.
// For either version:
//   - the issuer's key is in the snapshot for that approver, is not revoked, and
//     the snapshot gives the algorithm it is registered for;
//   - every signature names that algorithm (the downgrade guard) and verifies
//     over the canonical bytes of the payload;
//   - the approval has not expired at `now` (expiresAt is strict, as in core).
// With a `request`, it also checks the capability and resource, that the issuer
// may grant the capability, the request digest, and the scope.
// With a `nonceStore`, it consumes the nonce, but only when every other check
// has passed, so a refused request does not use up the approval. Without a
// store, the nonce is reported in `notChecked`: a single-use check needs a store
// that remembers past uses, and a stateless check cannot provide one.
//
// This check does not decide whether a record should be refused for a failing
// approval. A trust record does not embed an approval, so that is a decision for
// the record format (docs/REMAINING-WORK.md).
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
 * A nonce store that remembers consumed nonces in memory, until each one's
 * expiry. Use one store for as long as the process runs: a nonce consumed in one
 * store is not known to another. Matches the `checkAndRecord` interface that
 * `verifyApprovalSignature` expects.
 */
export class MemoryNonceStore {
  #consumed = new Map();

  /** True if the nonce was unseen and is now recorded; false if it was already used. */
  checkAndRecord(nonce, expiresAt, now = new Date()) {
    for (const [seen, until] of this.#consumed) {
      if (until <= now.getTime()) this.#consumed.delete(seen);
    }
    if (this.#consumed.has(nonce)) return false;
    this.#consumed.set(nonce, Date.parse(expiresAt));
    return true;
  }
}

/**
 * Verifies an approval offline.
 *
 * @param {object} approval  A version 3 `{ payload, signatures }`, or a version 2
 *   `{ payload, signature }`, as parmana-core writes it.
 * @param {object[]} issuers Snapshot of trusted issuer keys. Each entry:
 *   { approverId, keyId, algorithm, publicKeyPem, revoked?, capabilities? }.
 *   `revoked: true` refuses the key. `capabilities` lists the actions the approver
 *   may grant; it must include the request's action when a request is given.
 * @param {object} [options]
 * @param {Date|string|number} [options.now]  The time to check expiry at. Defaults
 *   to the current time. Pass it explicitly to get a repeatable result.
 * @param {object} [options.request]  The request the approval covers:
 *   { action, resourceId, requestFacts: { action, intentTarget?, intentParameters? },
 *     scopeField?, requestedValue }. Omit it to check the signature alone.
 * @param {{checkAndRecord: Function}} [options.nonceStore]  Consumes the nonce
 *   (see MemoryNonceStore). Omit it to leave the nonce unchecked.
 * @returns {{valid: boolean, checks: object, errors: string[], notChecked: string[]}}
 */
export function verifyApprovalSignature(approval, issuers, options = {}) {
  const errors = [];
  const checks = {};
  const notChecked = [];
  const now = new Date(options.now ?? Date.now());
  const payload = approval?.payload;

  if (!payload || (payload.version !== 2 && payload.version !== 3)) {
    errors.push("payload.version must be 2 or 3.");
    return finish(false);
  }
  if (!Array.isArray(issuers)) {
    errors.push("issuers must be an array of trusted issuer keys.");
    return finish(false);
  }

  // Version 2 has one signature under the payload's issuer key. Version 3 has
  // one entry per approver key. Both become the same list of entries here.
  let entries;
  if (payload.version === 2) {
    const sig = approval.signature;
    entries =
      sig && typeof sig === "object"
        ? [
            {
              algorithm: sig.algorithm,
              keyId: payload.issuer?.keyId,
              signature: sig.value,
            },
          ]
        : [];
  } else {
    entries = Array.isArray(approval.signatures)
      ? approval.signatures.map((entry) => ({
          algorithm: entry?.algorithm,
          keyId: entry?.keyId,
          signature: entry?.signature,
        }))
      : [];
  }
  if (entries.length === 0) {
    errors.push("the approval has no signature.");
    return finish(false);
  }

  const bytes = canonicalBytes(payload);

  // Each entry resolves to the key registered for this approver, as core does.
  const resolved = entries.map((entry) =>
    issuers.find(
      (issuer) =>
        issuer?.approverId === payload.issuer?.approverId &&
        issuer?.keyId === entry.keyId,
    ),
  );

  checks.issuerKnown = resolved.every((issuer) => issuer !== undefined);
  if (!checks.issuerKnown) {
    errors.push("an entry's key is not a trusted issuer for this approver.");
  }

  checks.notRevoked = resolved.every(
    (issuer) => issuer !== undefined && issuer.revoked !== true,
  );
  if (!checks.notRevoked) errors.push("an issuer key is revoked.");

  checks.signaturesVerified = entries.every((entry, index) => {
    const issuer = resolved[index];
    if (issuer === undefined) return false;
    if (!ALGORITHMS.has(entry.algorithm)) return false;
    // Downgrade guard: the entry must name the algorithm of its key's own type.
    if (issuer.algorithm !== entry.algorithm) return false;
    let key;
    try {
      key = createPublicKey(issuer.publicKeyPem);
    } catch {
      return false;
    }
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
    notChecked.push("request");
  }

  // The nonce is consumed last, and only when every other check has passed.
  const priorChecksPassed = Object.values(checks).every(
    (value) => value === true,
  );
  if (options.nonceStore !== undefined) {
    checks.nonceUnseen =
      priorChecksPassed &&
      options.nonceStore.checkAndRecord(
        payload.nonce,
        payload.expiresAt,
        now,
      ) === true;
    if (!checks.nonceUnseen && priorChecksPassed) {
      errors.push("the nonce was already used.");
    }
  } else {
    notChecked.push("nonce");
  }

  return finish(
    Object.values(checks).every((value) => value === true) &&
      (options.nonceStore === undefined || checks.nonceUnseen === true),
  );

  function finish(valid) {
    return { valid, checks, errors, notChecked };
  }
}
