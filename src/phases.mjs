// Signature-requirement phases. This is the first step of the signed verifier policy (see
// parmana-core docs/internal/designs/VERIFIER-POLICY.md). A phase says how many signatures a record
// must carry. Phases only move forward, and a record is judged by the latest phase whose validFrom is
// at or before its createdAt. A record created before a phase's validFrom is never judged by that
// phase (no older records are re-judged).
//
// For now the only phases come from the existing hybridRequiredFrom cutover (ADR-0016), so the
// result matches the earlier behaviour exactly. The signed policy file and its phase table are not
// implemented yet.
import { parseTimestamp } from "./timestamp.mjs";

export const SINGLE_PHASE = Object.freeze({ name: "single", validFrom: null, requiredSignatures: 1 });

// Returns the phases in force, oldest first. With no cutover, only the single-signature phase applies.
export function phasesFromCutover(hybridRequiredFrom) {
  if (hybridRequiredFrom === undefined || hybridRequiredFrom === null) {
    return [SINGLE_PHASE];
  }

  return [SINGLE_PHASE, { name: "hybrid-required", validFrom: hybridRequiredFrom, requiredSignatures: 2 }];
}

// Returns the latest phase whose validFrom is at or before createdAt. A createdAt that does not parse
// gets the first phase, so an unreadable time never raises a requirement.
export function phaseInForce(createdAt, phases) {
  const created = parseTimestamp(createdAt);
  let current = phases[0];

  if (Number.isNaN(created)) {
    return current;
  }

  for (const phase of phases.slice(1)) {
    if (created >= parseTimestamp(phase.validFrom)) {
      current = phase;
    }
  }

  return current;
}
