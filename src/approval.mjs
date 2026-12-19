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
 * Verifies the approval a trust record embeds (D39). The record gives the intent it was made for, so the
 * check binds the approval to that intent: the capability, the grant to the approver, and the request
 * digest. The resource and the scope are not checked, because the record does not hold the policy that
 * names them. The check uses the record's own time, createdAt, so an approval that has since expired still
 * proves the action was approved in time. The nonce is not consumed: this is a check of the record.
 *
 * @param {object} approval  An approval the record embeds.
 * @param {object} record    The trust record. Its transaction.intent is the request.
 * @param {object[]} approvers The approvers section of the trust file.
 */
export function verifyRecordApproval(approval, record, approvers) {
  const intent = record?.transaction?.intent;
  if (
    intent === undefined ||
    intent === null ||
    typeof intent.action !== "string"
  ) {
    return {
      valid: false,
      checks: {},
      errors: ["the record has no intent to check the approval against."],
      notChecked: [],
    };
  }
  // The keys the approval is signed with must be valid when the record was created (D39): inside
  // their validFrom and validUntil window, and not revoked.
  const created = Date.parse(record.createdAt);
  const used = new Set(
    approval?.payload?.version === 2
      ? [approval.payload.issuer?.keyId]
      : (approval?.signatures ?? []).map((entry) => entry?.keyId),
  );
  const outside = approvers.filter(
    (key) =>
      used.has(key.keyId) &&
      key.approverId === approval?.payload?.issuer?.approverId &&
      (key.revoked === true ||
        (key.validFrom && Date.parse(key.validFrom) > created) ||
        (key.validUntil && Date.parse(key.validUntil) <= created)),
  );
  if (outside.length > 0) {
    return {
      valid: false,
      checks: { keyWindowValid: false },
      errors: [
        `the approver key ${outside[0].keyId} was not valid when the record was created (it is revoked, or outside its validity window).`,
      ],
      notChecked: [],
    };
  }

  return verifyApprovalSignature(approval, approvers, {
    now: record.createdAt,
    request: {
      action: intent.action,
      requestFacts: {
        action: intent.action,
        intentTarget: intent.target,
        intentParameters: intent.parameters,
      },
    },
  });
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

    // The resource and the scope are checked only when the caller gives them. A trust record
    // does not hold the policy that names the resource and the scope, so a record check omits both.
    if (request.resourceId !== undefined) {
      checks.resourceMatches = payload.resourceId === request.resourceId;
      if (!checks.resourceMatches) {
        errors.push("the approval covers a different resource.");
      }
    } else {
      notChecked.push("resource");
    }

    checks.requestMatches =
      payload.requestDigest === approvalRequestDigest(request.requestFacts);
    if (!checks.requestMatches) {
      errors.push("the request does not match the one the approver reviewed.");
    }

    if (request.requestedValue !== undefined) {
      checks.scopeSatisfied =
        (request.scopeField === undefined ||
          payload.scope?.field === request.scopeField) &&
        approvalScopeSatisfied(request.requestedValue, payload.scope ?? {});
      if (!checks.scopeSatisfied) {
        errors.push("the requested value is outside the approval's scope.");
      }
    } else {
      notChecked.push("scope");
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
