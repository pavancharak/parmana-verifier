// Signed verifier policy (see parmana-core docs/internal/designs/VERIFIER-POLICY.md, sections 2.1 to 2.3).
//
// This step checks the policy file itself: it must be signed by the owner's public key (held in the
// verifier's own configuration, not in the file), be a supported version, and be well formed. Judging
// records by the policy's phases is not done here yet.
import { createPublicKey, verify as verifyEd25519 } from "node:crypto";
import { canonicalBytes } from "./canonical.mjs";
import { parseTimestamp } from "./timestamp.mjs";

export const SUPPORTED_POLICY_VERSION = 1;
export const SUPPORTED_POLICY_SCHEMA_VERSION = 3;

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

// Returns { valid, errors, phases }. The policy is valid only when its signature verifies with
// ownerPublicKeyPem and every field below is well formed. A missing owner key is an error, not a default.
export function verifyVerifierPolicy(policy, ownerPublicKeyPem) {
  const errors = [];

  if (!isObject(policy)) {
    return { valid: false, errors: ["policy must be a JSON object"], phases: [] };
  }

  if (ownerPublicKeyPem === undefined || ownerPublicKeyPem === null) {
    errors.push("no owner policy key configured: the policy cannot be checked.");
  } else {
    const signature = policy.signature;

    if (!isObject(signature) || signature.algorithm !== "ed25519" || typeof signature.value !== "string" || !BASE64.test(signature.value)) {
      errors.push("policy signature must be an ed25519 signature with a base64 value.");
    } else {
      const unsigned = Object.fromEntries(Object.entries(policy).filter(([key]) => key !== "signature"));
      let signatureValid = false;

      try {
        signatureValid = verifyEd25519(
          null,
          canonicalBytes(unsigned),
          createPublicKey(ownerPublicKeyPem),
          Buffer.from(signature.value, "base64"),
        );
      } catch {
        signatureValid = false;
      }

      if (!signatureValid) {
        errors.push("policy signature does not verify with the owner policy key.");
      }
    }
  }

  if (policy.policyVersion !== SUPPORTED_POLICY_VERSION) {
    errors.push(`unsupported policyVersion ${String(policy.policyVersion)}: this verifier supports ${SUPPORTED_POLICY_VERSION}.`);
  }

  if (policy.schemaVersion !== SUPPORTED_POLICY_SCHEMA_VERSION) {
    errors.push(`unsupported schemaVersion ${String(policy.schemaVersion)}: this verifier supports ${SUPPORTED_POLICY_SCHEMA_VERSION}.`);
  }

  const phases = Array.isArray(policy.phases) ? policy.phases : null;

  if (phases === null || phases.length === 0) {
    errors.push("policy must have a non-empty phases array.");
  } else {
    let previous = -Infinity;

    phases.forEach((phase, index) => {
      const at = isObject(phase) && typeof phase.validFrom === "string" && /Z$/.test(phase.validFrom)
        ? parseTimestamp(phase.validFrom)
        : NaN;

      if (Number.isNaN(at)) {
        errors.push(`phase ${index}: validFrom must be an ISO-8601 UTC timestamp ending in "Z".`);
        return;
      }

      if (at <= previous) {
        errors.push(`phase ${index}: validFrom must be later than the previous phase (phases only move forward).`);
      }
      previous = at;

      const required = phase.requiredAlgorithms;
      const allowed = phase.allowedAlgorithms;

      if (!isStringArray(required) || !isStringArray(allowed)) {
        errors.push(`phase ${index}: requiredAlgorithms and allowedAlgorithms must be arrays of strings.`);
        return;
      }

      for (const name of required) {
        if (!allowed.includes(name)) {
          errors.push(`phase ${index}: required algorithm ${name} is not in allowedAlgorithms.`);
        }
      }
    });
  }

  return { valid: errors.length === 0, errors, phases: errors.length === 0 ? phases : [] };
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isStringArray(value) {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}
