// Policy change approval records (D40).
//
// A record is written when a checker approves a pending policy change. Parmana signs the record's fields, and
// the record carries the checker's step-up authorization, so the approval can be checked offline:
//
//   1. the record's signature verifies over its signed fields, under a trusted Parmana key (the keys section);
//   2. the step-up authorization names this pending change and action "approve", was signed by the approver
//      key the record names (approverKeyId: SHA-256 of that key's SPKI DER), and was authorized no later than
//      the approval and not expired when the approval was recorded.
//
// The step-up nonce is single-use across records, so it cannot be checked from one record alone. It is reported
// in notChecked. A record with no stepUpAuthorization (written before D40) is reported as not checked, not refused.

import { createHash, createPublicKey } from "node:crypto";
import { canonicalBytes } from "./canonical.mjs";
import { verifyEntry, verifyEnvelope } from "./signatures.mjs";
import { fingerprintOfKey } from "./trust.mjs";
import { parseTimestamp } from "./timestamp.mjs";

const EARLIEST = "1970-01-01T00:00:00.000Z";

/**
 * @param {object} record     A policy change approval record, as JSON.
 * @param {Map<string, object>} trustKeys The Parmana keys (the keys section of the trust file, trust.mjs).
 * @param {object[]} approvers The approvers section of the trust file. Checker step-up keys are listed here.
 * @returns {{ valid: boolean, checks: object, errors: string[], notChecked: string[] }}
 */
export function verifyPolicyChangeApproval(record, trustKeys, approvers = []) {
  const errors = [];
  const checks = { recordSignature: false, stepUpAuthorization: null };

  if (!isObject(record) || !isObject(record.signature)) {
    return { valid: false, checks, errors: ["the record has no signature object."], notChecked: ["nonce"] };
  }

  const signature = record.signature;

  // 1. Parmana's signature over the record's signed fields. Undefined fields are left out of the bytes, as in core.
  const signed = {
    policyChangeApprovalRecordId: record.policyChangeApprovalRecordId,
    pendingPolicyChangeId: record.pendingPolicyChangeId,
    policyName: record.policyName,
    policyVersion: record.policyVersion,
    proposedBy: record.proposedBy,
    approvedBy: record.approvedBy,
    approverKeyId: record.approverKeyId,
    proposedAt: record.proposedAt,
    approvedAt: record.approvedAt,
    contentHashBefore: record.contentHashBefore,
    contentHashAfter: record.contentHashAfter,
    previousRecordHash: record.previousRecordHash,
    stepUpAuthorization: record.stepUpAuthorization,
  };

  checks.recordSignature = verifyEntry(
    { algorithm: signature.algorithm, keyId: signature.keyId, signature: signature.value },
    canonicalBytes(signed),
    { trustKeys, createdAt: signature.signedAt ?? record.approvedAt },
    errors,
  );

  // 2. The checker's step-up authorization.
  if (record.stepUpAuthorization !== undefined && record.stepUpAuthorization !== null) {
    const stepUp = verifyStepUpAuthorization(record, approvers);
    checks.stepUpAuthorization = stepUp.valid;
    errors.push(...stepUp.errors);
  }

  return {
    valid: checks.recordSignature && checks.stepUpAuthorization !== false,
    checks,
    errors,
    notChecked: ["nonce"],
  };
}

function verifyStepUpAuthorization(record, approvers) {
  const errors = [];
  const stepUp = record.stepUpAuthorization;
  const payload = stepUp?.payload;

  if (!isObject(payload)) {
    return { valid: false, errors: ["stepUpAuthorization has no payload."] };
  }

  if (payload.pendingPolicyChangeId !== record.pendingPolicyChangeId) {
    errors.push("the step-up authorization is for a different pending change.");
  }

  if (payload.action !== "approve") {
    errors.push(`the step-up authorization is for "${String(payload.action)}", not approve.`);
  }

  // The approver key the record names, found among the approvers by the hash of its SPKI DER.
  const approver = approvers.find((key) => approverKeyIdOf(key.publicKeyPem) === record.approverKeyId);

  if (approver === undefined) {
    errors.push("the record's approverKeyId matches no approver in the trust file.");
    return { valid: false, errors };
  }

  const checkerKeys = checkerTrustMap(approvers);
  const authorizedAt = payload.authorizedAt;
  const message = canonicalBytes(payload);
  let signedBy = false;

  if (payload.version === 1) {
    signedBy = stepUp.keyId === approver.keyId;
    if (!signedBy) {
      errors.push("the step-up authorization was not signed by the approver key the record names.");
    }
    const ok = verifyEntry(
      { algorithm: stepUp.algorithm, keyId: stepUp.keyId, signature: stepUp.signature },
      message,
      { trustKeys: checkerKeys, createdAt: authorizedAt },
      errors,
    );
    if (!ok) {
      return { valid: false, errors };
    }
  } else if (payload.version === 2) {
    if (!Array.isArray(stepUp.signatures)) {
      return { valid: false, errors: ["a version 2 step-up authorization needs a signatures array."] };
    }
    signedBy = stepUp.signatures.some((entry) => entry?.keyId === approver.keyId);
    if (!signedBy) {
      errors.push("the step-up authorization was not signed by the approver key the record names.");
    }
    const ok = verifyEnvelope(stepUp.signatures, message, { trustKeys: checkerKeys, createdAt: authorizedAt }, errors);
    if (!ok) {
      return { valid: false, errors };
    }
  } else {
    return { valid: false, errors: [`unsupported step-up authorization version ${String(payload.version)}.`] };
  }

  // Timing: authorized before the approval was recorded, and not expired when it was.
  const authorized = parseTimestamp(authorizedAt);
  const approved = parseTimestamp(record.approvedAt);
  const expires = parseTimestamp(payload.expiresAt);

  if (Number.isNaN(authorized) || Number.isNaN(approved) || Number.isNaN(expires)) {
    errors.push("the step-up authorization or the record has no valid time.");
  } else {
    if (authorized > approved) {
      errors.push("the approval was recorded before the step-up authorization was made.");
    }
    if (approved >= expires) {
      errors.push("the approval was recorded after the step-up authorization expired.");
    }
  }

  return { valid: errors.length === 0 && signedBy, errors };
}

// The approvers section as trust entries: each key is valid over its own window, and revoked means compromised.
function checkerTrustMap(approvers) {
  const map = new Map();

  for (const key of approvers) {
    map.set(key.keyId, {
      keyId: key.keyId,
      algorithm: key.algorithm,
      publicKeyPem: key.publicKeyPem,
      fingerprint: fingerprintOfKey(createPublicKey(key.publicKeyPem)),
      validFrom: key.validFrom ?? EARLIEST,
      validUntil: key.validUntil ?? null,
      compromised: key.revoked === true,
    });
  }

  return map;
}

function approverKeyIdOf(publicKeyPem) {
  const der = createPublicKey(publicKeyPem).export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex");
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
