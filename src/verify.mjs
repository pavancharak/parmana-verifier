// Offline verification of an Execution Trust Record (schema version 3 only, decision D24).
//
// Checks run on the record alone:
//   1. trustRecordHash equals the SHA-256 (hex) of the canonical record fields.
//   2. signatures is an array of one or two entries, each for a different algorithm. Every entry is
//      a valid signature over the whole record, made by a trusted key named by its keyId (see
//      trust.mjs for the trust rules). A single valid entry is accepted.
//   3. If a cutover is given (options.hybridRequiredFrom, from the trust file), a record created at or
//      after it must carry both entries (ADR-0016).
//
// Schema version 3 signs every top-level field except signatures, schemaVersion, verifications and
// receipts, plus the schema version itself. There is no legacy signature, and schema versions 2 and
// unversioned records are refused.
//
// Each record's `valid` is true only when the hash and every check above pass.
//
// Supported algorithms:
//   ed25519     Ed25519 keys. Messages over 4096 bytes may be signed as a
//               commitment: the prefix below followed by the SHA-512 digest of
//               the canonical bytes. A raw signature over a large message is
//               also accepted. A commitment over a small message is rejected.
//   ml-dsa-65  ML-DSA-65 keys (Node 24+ with OpenSSL 3.5+). Raw signatures
//               only.
//
// The verifier reads no environment variables, no private keys, and makes no
// network calls.

import {
  createHash,
  createPublicKey,
  verify as verifySignature,
} from "node:crypto";
import { canonicalBytes } from "./canonical.mjs";
import { correspondenceReport } from "./correspondence.mjs";
import { fingerprintOfKey } from "./trust.mjs";
import { parseTimestamp } from "./timestamp.mjs";
import { phaseInForce, phasesFromCutover } from "./phases.mjs";

import { signatureAlgorithm } from "./algorithms.mjs";

const RAW_MESSAGE_LIMIT_BYTES = 4096;
const COMMITMENT_PREFIX = Buffer.from("PARMANA-ED25519-LARGE-MESSAGE-V1\0", "utf8");
const WHOLE_RECORD_SCHEMA_VERSION = 3;

// Top-level fields that a version 3 message does not cover. verifications and
// receipts are attached after signing; receipts carry their own signature. "signature"
// is listed so the exclusion matches parmana-core, which once carried that field.
const WHOLE_RECORD_EXCLUDED_FIELDS = ["signature", "signatures", "schemaVersion", "verifications", "receipts"];

// The fields covered by trustRecordHash.
export function canonicalTrustRecord(record) {
  return {
    trustRecordId: record.trustRecordId,
    businessTransactionId: record.businessTransactionId,
    transaction: record.transaction,
    authorization: record.authorization,
    executions: record.executions,
    createdAt: record.createdAt,
  };
}

// The message the signatures array covers: every top-level field except the excluded ones, plus the schema version.
export function hybridMessage(record, schemaVersion) {
  const covered = Object.entries(record).filter(([key]) => !WHOLE_RECORD_EXCLUDED_FIELDS.includes(key));

  return canonicalBytes({ ...Object.fromEntries(covered), schemaVersion });
}

// options.verifiedPolicy is the result of verifyVerifierPolicy (policy.mjs). When it is given and valid, the
// phase in force at createdAt decides which algorithms the record must carry and may carry, and
// hybridRequiredFrom is not used. A record whose createdAt cannot be read is refused.
// trustKeys is a Map from keyId to a trust entry, as returned by parseTrustSet.
// options.hybridRequiredFrom is an ISO-8601 UTC timestamp from the trust file
// (see parseTrustPolicy); records created at or after it need a hybrid envelope.
// Checks a record and returns the verdict with its correspondence report. The report is computed here, after the
// verdict, so every caller gets the gated result: "not_checked" for a record that does not verify (see
// correspondenceReport in correspondence.mjs). `valid` alone decides the exit code.
export function verifyExecutionTrustRecord(record, trustKeys, options = {}) {
  const result = verifyTrustRecordChecks(record, trustKeys, options);
  return { ...result, correspondence: correspondenceReport(record, result) };
}

function verifyTrustRecordChecks(record, trustKeys, options = {}) {
  const errors = [];

  if (!isObject(record)) {
    return { valid: false, errors: ["record must be a JSON object"], checks: {} };
  }

  // Schema version 3 only (decision D24). Any other version, or none, is refused before any signature is read.
  if (record.schemaVersion !== WHOLE_RECORD_SCHEMA_VERSION) {
    return {
      valid: false,
      errors: [
        `unsupported schemaVersion ${String(record.schemaVersion)}: only schemaVersion 3 is accepted (decision D24).`,
      ],
      checks: {},
    };
  }

  // The record must name its hash algorithm (decision D28). This verifier implements only sha256.
  // The name is covered by the whole-record signatures, so it cannot be changed without breaking them.
  const hashAlgorithmValid = record.hashAlgorithm === "sha256";

  if (!hashAlgorithmValid) {
    errors.push(
      `unsupported or missing hashAlgorithm ${String(record.hashAlgorithm)}: this verifier implements sha256 (decision D28).`,
    );
  }

  const canonical = canonicalBytes(canonicalTrustRecord(record));
  const expectedHash = createHash("sha256").update(canonical).digest("hex");
  const hashValid = hashAlgorithmValid && expectedHash === record.trustRecordHash;

  if (hashAlgorithmValid && !hashValid) {
    errors.push(`trustRecordHash mismatch: expected ${expectedHash}.`);
  }

  const context = { trustKeys, createdAt: record.createdAt };
  let signaturesValid = false;

  if (record.signatures === undefined || record.signatures === null) {
    errors.push("schemaVersion 3 record has no signatures array: a whole-record signature is required.");
  } else {
    signaturesValid = verifyEnvelope(
      record.signatures,
      hybridMessage(record, WHOLE_RECORD_SCHEMA_VERSION),
      context,
      errors,
    );
  }

  // Downgrade guard (decision D30). Every trusted key that was valid at createdAt must have signed the
  // record. The signatures array is not covered by the signatures, so an entry could otherwise be removed.
  if (signaturesValid) {
    for (const keyId of missingRequiredSigners(record.signatures, context)) {
      errors.push(
        `keyId "${keyId}" was valid when the record was created but did not sign it (downgrade guard, decision D30).`,
      );
      signaturesValid = false;
    }
  }

  // A verified policy (VERIFIER-POLICY.md) decides which algorithms the record needs, from its createdAt.
  // Without one, the hybridRequiredFrom cutover applies (ADR-0016), as before.
  if (options.verifiedPolicy !== undefined && options.verifiedPolicy !== null) {
    if (options.verifiedPolicy.valid !== true) {
      errors.push("the policy was not verified: a record cannot be judged by an unverified policy.");
      signaturesValid = false;
    } else if (signaturesValid) {
      const policyErrors = judgeByPolicy(record, options.verifiedPolicy.phases);
      errors.push(...policyErrors);
      signaturesValid = policyErrors.length === 0;
    }
  } else {
    // The signature-requirement phase in force for this record's createdAt (ADR-0016 cutover; see phases.mjs).
    // A record created before the cutover is judged by the single phase and is not re-judged.
    const phase = phaseInForce(record.createdAt, phasesFromCutover(options.hybridRequiredFrom));

    if (signaturesValid && phase.requiredSignatures === 2 && record.signatures.length !== 2) {
      errors.push(
        `record created at or after hybridRequiredFrom (${phase.validFrom}) must carry both hybrid signatures.`,
      );
      signaturesValid = false;
    }
  }

  // An embedded execution authorization must verify (D29). A record with none is not refused: core
  // leaves it out for a transaction that never reached execution (a policy rejection), so the check is
  // reported as null, meaning not checked. When one is present, it must verify.
  let authorizationValid = null;

  if (record.authorization !== undefined && record.authorization !== null) {
    const authorization = verifyAuthorizationSignature(record.authorization, trustKeys);
    authorizationValid = authorization.valid;
    for (const error of authorization.errors) {
      errors.push(`authorization: ${error}`);
    }
  }

  return {
    valid: hashValid && signaturesValid && authorizationValid !== false,
    errors,
    checks: { trustRecordHash: hashValid, signatures: signaturesValid, authorization: authorizationValid },
  };
}


// Checks the record's algorithms against the policy phase in force at its createdAt. Returns error strings.
function judgeByPolicy(record, phases) {
  if (Number.isNaN(parseTimestamp(record.createdAt))) {
    return ["createdAt is not a readable timestamp, so no policy phase can be chosen."];
  }

  const phase = phaseInForce(record.createdAt, phases);
  const names = record.signatures.map((entry) => entry.algorithm);
  const errors = [];

  for (const required of phase.requiredAlgorithms) {
    if (!names.includes(required)) {
      errors.push(`policy phase from ${phase.validFrom} requires a ${required} signature, and the record has none.`);
    }
  }

  for (const name of names) {
    if (!phase.allowedAlgorithms.includes(name)) {
      errors.push(`policy phase from ${phase.validFrom} does not allow a ${name} signature.`);
    }
  }

  return errors;
}

function verifyEnvelope(entries, message, context, errors) {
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
function verifyEntry(entry, message, context, errors) {
  const algorithm = signatureAlgorithm(entry.algorithm);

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

  if (!algorithm.available()) {
    errors.push(algorithm.unavailableReason ?? `algorithm ${algorithm.name} is not available in this runtime.`);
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
function missingRequiredSigners(entries, context) {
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

function withinValidityWindow(trusted, createdAt) {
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

/**
 * Verifies the signature on an execution authorization (D29). An authorization
 * is embedded in an Execution Trust Record. The record's whole-record signature
 * does not cover the authorization's own signature, so this check is separate.
 *
 * Version 1: one signature, with keyId and algorithm on the envelope. Those two
 * fields are not signed; the key is selected by keyId, and must be trusted for
 * that algorithm, so relabelling them selects a different key and fails.
 *
 * Version 2: a signatures array. Every entry is verified under its trusted key,
 * as a trust record entry is.
 *
 * Both versions sign the canonical bytes of the payload. Each key must be
 * trusted, not compromised, inside its validity window at the payload's
 * authorizedAt, and match its pinned fingerprint. Version 2 also applies the
 * downgrade guard: every key required at authorizedAt must have signed.
 *
 * Returns { valid, version, errors }. Nothing here changes the record verdict
 * of verifyExecutionTrustRecord.
 */
export function verifyAuthorizationSignature(authorization, trustKeys) {
  const errors = [];
  const payload = authorization?.payload;

  if (!isObject(payload) || typeof payload.authorizedAt !== "string") {
    return { valid: false, version: undefined, errors: ["authorization has no payload with an authorizedAt time."] };
  }

  const message = canonicalBytes(payload);
  const context = { trustKeys, createdAt: payload.authorizedAt };

  if (payload.version === 1) {
    if (typeof authorization.keyId !== "string" || typeof authorization.algorithm !== "string" || typeof authorization.signature !== "string") {
      errors.push("version 1 authorization needs keyId, algorithm and signature.");
      return { valid: false, version: 1, errors };
    }

    const entry = { algorithm: authorization.algorithm, keyId: authorization.keyId, signature: authorization.signature };
    const valid = verifyEntry(entry, message, context, errors);
    return { valid, version: 1, errors };
  }

  if (payload.version === 2) {
    let valid = verifyEnvelope(authorization.signatures, message, context, errors);

    // Downgrade guard (decision D30), as for trust records: every trusted key valid at authorizedAt
    // must have signed. The signatures array is not covered by the signatures, so an entry could
    // otherwise be removed. Version 1 has one signature by design and gets no guard.
    if (valid) {
      for (const keyId of missingRequiredSigners(authorization.signatures, context)) {
        errors.push(
          `keyId "${keyId}" was valid when the authorization was signed but did not sign it (downgrade guard, decision D30).`,
        );
        valid = false;
      }
    }

    return { valid, version: 2, errors };
  }

  return { valid: false, version: payload.version, errors: [`unsupported authorization payload version ${String(payload.version)}.`] };
}
