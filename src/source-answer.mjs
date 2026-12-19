// Business source answers carried on an authorization (D40).
//
// An authorization's business condition may carry the source's own signed answer: the answer object as the
// source signed it, and its signature entries. A verifier checks it offline against the sources section of
// the trust file, so Parmana's signature on the authorization is not the only evidence the fact existed.
//
// A condition is accepted only when all of these hold:
//   - the answer is observed, and names the same signal key, claim, source and subject as the condition;
//   - the condition's value is the answer's value, byte for byte in canonical form;
//   - the condition does not outlive the answer's own validUntil, when the answer gives one;
//   - every signature entry names a key registered for the answer's source, verifies over the canonical
//     answer, and is inside that key's validity window at the answer's observedAt;
//   - every key registered for the source that was valid at observedAt signed it (the downgrade guard,
//     decision D30, applied per source).
//
// A condition with no sourceAnswer is not checked here: it is covered only by the authorization's signature.

import { canonicalBytes } from "./canonical.mjs";
import { missingRequiredSigners, verifyEnvelope } from "./signatures.mjs";
import { parseTimestamp } from "./timestamp.mjs";

/**
 * Checks every business condition of an authorization that carries a source answer.
 *
 * @param {object[]} conditions The authorization's businessConditions.
 * @param {Map<string, object>} sources The sources section of the trust file, keyId -> entry (trust.mjs).
 * @returns {{ valid: boolean, checked: number, errors: string[] }}
 */
export function verifyBusinessConditions(conditions, sources) {
  const errors = [];
  let checked = 0;
  let valid = true;

  for (const [index, condition] of conditions.entries()) {
    if (condition?.sourceAnswer === undefined) {
      continue;
    }

    checked += 1;
    const result = verifySourceAnswer(condition, sources);

    if (!result.valid) {
      valid = false;
      for (const error of result.errors) {
        errors.push(`businessConditions[${index}]: ${error}`);
      }
    }
  }

  return { valid, checked, errors };
}

/**
 * Checks one business condition's source answer. See the header for the rules.
 *
 * @param {object} condition A business condition with a sourceAnswer.
 * @param {Map<string, object>} sources The trust file's sources.
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function verifySourceAnswer(condition, sources) {
  const errors = [];
  const sourceAnswer = condition.sourceAnswer;

  if (!isObject(sourceAnswer) || !isObject(sourceAnswer.answer) || !Array.isArray(sourceAnswer.signatures)) {
    return { valid: false, errors: ["sourceAnswer must have an answer object and a signatures array."] };
  }

  const answer = sourceAnswer.answer;

  if (answer.status !== "observed") {
    errors.push(`the source's answer is "${String(answer.status)}", not observed.`);
  }

  for (const field of ["signalKey", "claim", "source", "subject"]) {
    if (answer[field] !== condition[field]) {
      errors.push(`the source's answer names ${field} "${String(answer[field])}", but the condition names "${String(condition[field])}".`);
    }
  }

  if (!sameJson(answer.value, condition.value)) {
    errors.push("the condition's value is not the value the source answered.");
  }

  const observedAt = parseTimestamp(answer.observedAt);

  if (Number.isNaN(observedAt)) {
    errors.push("the source's answer has no valid observedAt.");
  }

  if (answer.validUntil !== undefined && condition.validUntil !== undefined) {
    const answerValidUntil = parseTimestamp(answer.validUntil);
    const conditionValidUntil = parseTimestamp(condition.validUntil);

    if (Number.isNaN(answerValidUntil) || conditionValidUntil > answerValidUntil) {
      errors.push("the condition outlives the source's answer (validUntil).");
    }
  }

  if (Number.isNaN(observedAt)) {
    return { valid: false, errors };
  }

  // Each entry must be a key registered for this source, not any key in the trust file.
  for (const entry of sourceAnswer.signatures) {
    const key = sources.get(entry?.keyId);

    if (key === undefined) {
      errors.push(`no registered source key for keyId "${String(entry?.keyId)}".`);
    } else if (key.source !== answer.source) {
      errors.push(`keyId "${String(entry?.keyId)}" is registered for source "${key.source}", not "${String(answer.source)}".`);
    }
  }

  const scoped = new Map([...sources].filter(([, key]) => key.source === answer.source));

  if (scoped.size === 0) {
    errors.push(`no source key is registered for source "${String(answer.source)}".`);
  }

  if (errors.length === 0) {
    const createdAt = answer.observedAt;
    const verified = verifyEnvelope(sourceAnswer.signatures, canonicalBytes(answer), { trustKeys: sources, createdAt }, errors);

    if (verified) {
      for (const keyId of missingRequiredSigners(sourceAnswer.signatures, { trustKeys: scoped, createdAt })) {
        errors.push(`source key "${keyId}" was valid when the source answered but did not sign it (downgrade guard, decision D30).`);
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

function sameJson(a, b) {
  return Buffer.from(canonicalBytes(a)).equals(Buffer.from(canonicalBytes(b)));
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
