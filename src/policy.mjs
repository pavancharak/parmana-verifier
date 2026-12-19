// Signed verifier policy (see parmana-core docs/internal/designs/VERIFIER-POLICY.md, sections 2.1 to 2.3).
//
// This step checks the policy file itself: it must be signed by the owner's public key (held in the
// verifier's own configuration, not in the file), be a supported version, and be well formed. Judging
// records by the policy's phases is not done here yet.
import { createPrivateKey, createPublicKey, sign as signEd25519, verify as verifyEd25519 } from "node:crypto";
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

// Signing support for the owner (see bin/parmana-policy.mjs). The verifier, not the signer, decides whether a
// policy is acceptable: every signed result is passed through verifyVerifierPolicy before it is returned.

export const POLICY_KEY_ID = "owner-policy-key";

// The bytes the owner's key signs: the canonical JSON of the policy, without a signature field.
export function policySigningPayload(unsigned) {
  if (!isObject(unsigned)) {
    throw new Error("policy must be a JSON object");
  }

  if (Object.prototype.hasOwnProperty.call(unsigned, "signature")) {
    throw new Error("the policy already has a signature field: remove it before signing.");
  }

  return canonicalBytes(unsigned);
}

// Adds a signature made elsewhere (for example on a hardware token) and returns the signed policy, or throws
// with the verifier's reasons when the signed policy would not verify against ownerPublicKeyPem.
export function attachPolicySignature(unsigned, signatureBase64, ownerPublicKeyPem, keyId = POLICY_KEY_ID) {
  policySigningPayload(unsigned); // rejects a non-object or an already-signed policy
  const signed = {
    ...unsigned,
    signature: { algorithm: "ed25519", keyId, value: signatureBase64 },
  };
  const result = verifyVerifierPolicy(signed, ownerPublicKeyPem);

  if (!result.valid) {
    throw new Error(`the policy would not verify: ${result.errors.join(" ")}`);
  }

  return signed;
}

// Signs the policy with a private key, after checking that the key is the owner's public key's pair.
export function signVerifierPolicy(unsigned, privateKeyPem, ownerPublicKeyPem, keyId = POLICY_KEY_ID) {
  const payload = policySigningPayload(unsigned);
  const privateKey = createPrivateKey(privateKeyPem);
  const ownerKey = createPublicKey(ownerPublicKeyPem);

  if (privateKey.asymmetricKeyType !== "ed25519" || ownerKey.asymmetricKeyType !== "ed25519") {
    throw new Error("the policy key must be an Ed25519 key.");
  }

  const derivedDer = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  const ownerDer = ownerKey.export({ type: "spki", format: "der" });

  if (!derivedDer.equals(ownerDer)) {
    throw new Error("the private key does not match the owner policy public key: refusing to sign.");
  }

  const value = signEd25519(null, payload, privateKey).toString("base64");
  return attachPolicySignature(unsigned, value, ownerPublicKeyPem, keyId);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isStringArray(value) {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string");
}
