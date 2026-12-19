// Trust set: the keys a verifier accepts, each pinned by fingerprint.
//
// A key is used only when all of these hold:
//   - its PEM hashes to the pinned fingerprint (SHA-256 of the SPKI DER);
//   - its algorithm matches the algorithm the signature names;
//   - it is not marked compromised;
//   - the record's createdAt falls within [validFrom, validUntil).
//
// The trust set is supplied by the caller. The verifier never fetches keys.

import { createHash, createPublicKey } from "node:crypto";
import { parseTimestamp } from "./timestamp.mjs";

import { signatureAlgorithm, signatureAlgorithmNames } from "./algorithms.mjs";

export const ALGORITHM_NAMES = signatureAlgorithmNames();

export function keyFingerprint(publicKeyPem) {
  return fingerprintOfKey(createPublicKey(publicKeyPem));
}

export function fingerprintOfKey(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return `sha256:${createHash("sha256").update(der).digest("hex")}`;
}

// Parses a trust-set document into a Map keyId -> entry. Throws an Error with
// a readable message when the document is malformed.
export function parseTrustSet(document) {
  return parseTrustPolicy(document).keys;
}

// Parses a trust-set document into { keys, hybridRequiredFrom }. keys is the
// Map that parseTrustSet returns. hybridRequiredFrom is the optional cutover:
// a record created at or after it must carry both signatures (two entries in
// the signatures array). It is null when the document does not set one. It
// must be an ISO-8601 UTC timestamp ending in "Z", so that it means the same
// time everywhere.
//
// The legacy flags allowLegacyOnly and allowLegacyV2 were removed under decision
// D24 (trust records are schema version 3 only). A trust file that still sets
// them is refused, so an old file cannot silently change what is accepted.
export function parseTrustPolicy(document) {
  if (
    document === null ||
    typeof document !== "object" ||
    !Array.isArray(document.keys)
  ) {
    throw new Error('trust set must be an object with a "keys" array');
  }

  let hybridRequiredFrom = null;

  if (
    document.hybridRequiredFrom !== undefined &&
    document.hybridRequiredFrom !== null
  ) {
    if (
      typeof document.hybridRequiredFrom !== "string" ||
      !/Z$/.test(document.hybridRequiredFrom) ||
      Number.isNaN(parseTimestamp(document.hybridRequiredFrom))
    ) {
      throw new Error(
        'hybridRequiredFrom must be an ISO-8601 UTC timestamp ending in "Z"',
      );
    }

    hybridRequiredFrom = document.hybridRequiredFrom;
  }

  for (const removed of ["allowLegacyOnly", "allowLegacyV2"]) {
    if (Object.prototype.hasOwnProperty.call(document, removed)) {
      throw new Error(
        `${removed} is no longer supported: trust records are schema version 3 only (decision D24). Remove this field from the trust file.`,
      );
    }
  }

  const trustKeys = parseKeyEntries(document.keys, "keys");
  const sources = parseSources(document.sources);

  const approvers = parseApprovers(document.approvers);

  return { keys: trustKeys, hybridRequiredFrom, approvers, sources };
}

// Parses a list of key entries into a Map keyId -> entry. Used for the keys section and, with
// requireSource, for the sources section (D29 step 13): each source key names the business source it
// belongs to.
function parseKeyEntries(list, label, requireSource = false) {
  if (!Array.isArray(list)) {
    throw new Error(`${label} must be an array`);
  }

  const trustKeys = new Map();

  for (const [index, entry] of list.entries()) {
    const at = `${label}[${index}]`;

    if (entry === null || typeof entry !== "object") {
      throw new Error(`${at} must be an object`);
    }

    if (typeof entry.keyId !== "string" || entry.keyId === "") {
      throw new Error(`${at}.keyId must be a non-empty string`);
    }

    if (trustKeys.has(entry.keyId)) {
      throw new Error(`duplicate keyId "${entry.keyId}" in ${label}`);
    }

    if (requireSource && (typeof entry.source !== "string" || entry.source === "")) {
      throw new Error(`${at}.source must be a non-empty string`);
    }

    if (!signatureAlgorithm(entry.algorithm)) {
      throw new Error(`${at}.algorithm must be one of ${ALGORITHM_NAMES.join(", ")}`);
    }

    if (typeof entry.publicKeyPem !== "string") {
      throw new Error(`${at}.publicKeyPem must be a PEM string`);
    }

    if (
      typeof entry.fingerprint !== "string" ||
      !/^sha256:[0-9a-f]{64}$/.test(entry.fingerprint)
    ) {
      throw new Error(
        `${at}.fingerprint must be "sha256:" followed by 64 lowercase hex digits`,
      );
    }

    if (
      typeof entry.validFrom !== "string" ||
      Number.isNaN(parseTimestamp(entry.validFrom))
    ) {
      throw new Error(`${at}.validFrom must be an ISO timestamp`);
    }

    if (
      entry.validUntil !== undefined &&
      entry.validUntil !== null &&
      (typeof entry.validUntil !== "string" ||
        Number.isNaN(parseTimestamp(entry.validUntil)))
    ) {
      throw new Error(`${at}.validUntil must be an ISO timestamp or null`);
    }

    if (
      entry.compromised !== undefined &&
      typeof entry.compromised !== "boolean"
    ) {
      throw new Error(`${at}.compromised must be true or false`);
    }

    trustKeys.set(entry.keyId, {
      keyId: entry.keyId,
      ...(requireSource ? { source: entry.source } : {}),
      algorithm: entry.algorithm,
      publicKeyPem: entry.publicKeyPem,
      fingerprint: entry.fingerprint,
      validFrom: entry.validFrom,
      validUntil: entry.validUntil ?? null,
      compromised: entry.compromised ?? false,
    });
  }
  return trustKeys;
}

// The sources section (D29 step 13): the keys that business source answers embedded in an authorization
// may be signed with. Each entry names the source it belongs to. Optional: absent, no source answer can be
// checked, and a record whose authorization carries one is refused.
function parseSources(section) {
  if (section === undefined || section === null) {
    return new Map();
  }

  return parseKeyEntries(section, "sources", true);
}

// The approvers section (decision D39): the keys that approvals embedded in a record may be signed with.
// Each entry is trust-anchored by the trust file's own signature. A key is valid for a record created
// inside its validFrom and validUntil window, and not when revoked.
const APPROVER_ALGORITHMS = ["ed25519", "ml-dsa-65"];

function parseApprovers(section) {
  if (section === undefined || section === null) {
    return [];
  }

  if (!Array.isArray(section)) {
    throw new Error("approvers must be an array");
  }

  const seen = new Set();
  const approvers = [];

  for (const [index, entry] of section.entries()) {
    const at = `approvers[${index}]`;

    if (entry === null || typeof entry !== "object") {
      throw new Error(`${at} must be an object`);
    }

    if (typeof entry.approverId !== "string" || entry.approverId === "") {
      throw new Error(`${at}.approverId must be a non-empty string`);
    }

    if (typeof entry.keyId !== "string" || entry.keyId === "") {
      throw new Error(`${at}.keyId must be a non-empty string`);
    }

    const identity = `${entry.approverId}\u0000${entry.keyId}`;

    if (seen.has(identity)) {
      throw new Error(
        `duplicate approver key "${entry.keyId}" for "${entry.approverId}"`,
      );
    }

    seen.add(identity);

    if (!APPROVER_ALGORITHMS.includes(entry.algorithm)) {
      throw new Error(
        `${at}.algorithm must be one of ${APPROVER_ALGORITHMS.join(", ")}`,
      );
    }

    if (typeof entry.publicKeyPem !== "string") {
      throw new Error(`${at}.publicKeyPem must be a PEM string`);
    }

    if (
      !Array.isArray(entry.capabilities) ||
      !entry.capabilities.every((item) => typeof item === "string")
    ) {
      throw new Error(`${at}.capabilities must be an array of strings`);
    }

    if (
      entry.validFrom !== undefined &&
      entry.validFrom !== null &&
      (typeof entry.validFrom !== "string" ||
        Number.isNaN(parseTimestamp(entry.validFrom)))
    ) {
      throw new Error(`${at}.validFrom must be an ISO timestamp or null`);
    }

    if (
      entry.validUntil !== undefined &&
      entry.validUntil !== null &&
      (typeof entry.validUntil !== "string" ||
        Number.isNaN(parseTimestamp(entry.validUntil)))
    ) {
      throw new Error(`${at}.validUntil must be an ISO timestamp or null`);
    }

    if (entry.revoked !== undefined && typeof entry.revoked !== "boolean") {
      throw new Error(`${at}.revoked must be true or false`);
    }

    approvers.push({
      approverId: entry.approverId,
      keyId: entry.keyId,
      algorithm: entry.algorithm,
      publicKeyPem: entry.publicKeyPem,
      capabilities: entry.capabilities,
      validFrom: entry.validFrom ?? null,
      validUntil: entry.validUntil ?? null,
      revoked: entry.revoked === true,
    });
  }

  return approvers;
}
