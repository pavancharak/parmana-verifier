// Signature checks shared by the record, authorization, source answer and policy change verifiers.
//
// Each entry is verified against a trusted key from a Map keyId -> { algorithm, publicKeyPem,
// fingerprint, validFrom, validUntil, compromised }, at a given time (context.createdAt). A key is
// used only when it is not compromised, is inside its validity window at that time, matches its pinned
// fingerprint, and has the type its algorithm names. See trust.mjs for the trust rules.

import { createHash, createPublicKey, generateKeyPairSync, verify as verifySignature } from "node:crypto";
import { fingerprintOfKey } from "./trust.mjs";
import { parseTimestamp } from "./timestamp.mjs";

export const RAW_MESSAGE_LIMIT_BYTES = 4096;
const COMMITMENT_PREFIX = Buffer.from("PARMANA-ED25519-LARGE-MESSAGE-V1\0", "utf8");

export const ALGORITHMS = {
  ed25519: { keyType: "ed25519", commitment: true },
  "ml-dsa-65": { keyType: "ml-dsa-65", commitment: false },
};

export function verifyEnvelope(entries, message, context, errors) {
  if (!Array.isArray(entries) || !entries.every(isSignatureEntry)) {
    errors.push("malformed signatures: expected an array of entries with string algorithm, keyId and signature.");
    return false;
  }

  if (entries.length < 1 || entries.length > 2) {
    errors.push(`signatures array has ${entries.length} entries, need one or two.`);
    return false;
  }

  const seen = new Set();
  let allValid = true;

  for (const entry of entries) {
    if (seen.has(entry.algorithm)) {
      errors.push(`duplicate algorithm in signatures array: ${entry.algorithm}.`);
      allValid = false;
      continue;
    }

    seen.add(entry.algorithm);
    allValid = verifyEntry(entry, message, context, errors) && allValid;
  }

  return allValid;
}

// Accepts { algorithm, keyId, signature } entries.
export function verifyEntry(entry, message, context, errors) {
  const algorithm = ALGORITHMS[entry.algorithm];

  if (!algorithm) {
    errors.push(`unsupported algorithm: ${entry.algorithm}.`);
    return false;
  }

  const trusted = context.trustKeys.get(entry.keyId);

  if (!trusted) {
    errors.push(`no trusted key for keyId "${entry.keyId}".`);
    return false;
  }

  if (trusted.algorithm !== entry.algorithm) {
    errors.push(`keyId "${entry.keyId}" is trusted for ${trusted.algorithm}, not ${entry.algorithm}.`);
    return false;
  }

  if (trusted.compromised) {
    errors.push(`keyId "${entry.keyId}" is marked compromised; its signatures are not accepted.`);
    return false;
  }

  if (!withinValidityWindow(trusted, context.createdAt)) {
    errors.push(`createdAt ${context.createdAt} is outside the validity window of keyId "${entry.keyId}".`);
    return false;
  }

  if (entry.algorithm === "ml-dsa-65" && !mlDsaSupported()) {
    errors.push("algorithm ml-dsa-65 needs Node 24 or later with OpenSSL 3.5 or later.");
    return false;
  }

  let publicKey;

  try {
    publicKey = createPublicKey(trusted.publicKeyPem);
  } catch {
    errors.push(`public key for keyId "${entry.keyId}" is not a valid PEM key.`);
    return false;
  }

  if (fingerprintOfKey(publicKey) !== trusted.fingerprint) {
    errors.push(`public key for keyId "${entry.keyId}" does not match its pinned fingerprint.`);
    return false;
  }

  if (publicKey.asymmetricKeyType !== algorithm.keyType) {
    errors.push(`public key for keyId "${entry.keyId}" has type ${publicKey.asymmetricKeyType}, expected ${algorithm.keyType}.`);
    return false;
  }

  const sigBytes = Buffer.from(entry.signature, "base64");

  const rawValid = safeVerify(message, sigBytes, publicKey);

  const commitmentValid =
    !rawValid &&
    algorithm.commitment &&
    message.length > RAW_MESSAGE_LIMIT_BYTES &&
    safeVerify(commitment(message), sigBytes, publicKey);

  if (!rawValid && !commitmentValid) {
    errors.push(`signature verification failed for keyId "${entry.keyId}" (${entry.algorithm}).`);
    return false;
  }

  return true;
}

// The keyIds that were required to sign: trusted, not compromised, inside their window at createdAt, and
// not among the entries. A record is refused when any is missing.
export function missingRequiredSigners(entries, context) {
  const signed = new Set(entries.map((entry) => entry.keyId));
  const missing = [];

  for (const [keyId, trusted] of context.trustKeys) {
    if (trusted.compromised) {
      continue;
    }

    if (withinValidityWindow(trusted, context.createdAt) && !signed.has(keyId)) {
      missing.push(keyId);
    }
  }

  return missing;
}

export function withinValidityWindow(trusted, createdAt) {
  const at = parseTimestamp(createdAt);

  if (Number.isNaN(at)) {
    return false;
  }

  if (at < parseTimestamp(trusted.validFrom)) {
    return false;
  }

  return trusted.validUntil === null || at < parseTimestamp(trusted.validUntil);
}

function commitment(message) {
  return Buffer.concat([
    COMMITMENT_PREFIX,
    createHash("sha512").update(message).digest(),
  ]);
}

function safeVerify(message, sigBytes, publicKey) {
  try {
    return verifySignature(null, Buffer.from(message), publicKey, sigBytes);
  } catch {
    return false;
  }
}

let mlDsa;

function mlDsaSupported() {
  if (mlDsa === undefined) {
    try {
      generateKeyPairSync("ml-dsa-65");
      mlDsa = true;
    } catch {
      mlDsa = false;
    }
  }

  return mlDsa;
}

function isSignatureEntry(value) {
  return (
    isObject(value) &&
    typeof value.algorithm === "string" &&
    typeof value.keyId === "string" &&
    typeof value.signature === "string"
  );
}


function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
