// Signature-requirement phases (first step of the signed verifier policy). See src/phases.mjs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { phaseInForce, phasesFromCutover, SINGLE_PHASE } from "../src/phases.mjs";

const CUTOVER = "2026-01-01T00:00:00.000Z";

test("with no cutover, only the single-signature phase applies", () => {
  assert.deepEqual(phasesFromCutover(null), [SINGLE_PHASE]);
  assert.deepEqual(phasesFromCutover(undefined), [SINGLE_PHASE]);
  assert.equal(phaseInForce("2999-01-01T00:00:00.000Z", phasesFromCutover(null)).requiredSignatures, 1);
});

test("the cutover is inclusive: a record created exactly at it is judged by the hybrid phase", () => {
  const phases = phasesFromCutover(CUTOVER);
  assert.equal(phaseInForce(CUTOVER, phases).requiredSignatures, 2);
  assert.equal(phaseInForce("2025-12-31T23:59:59.999Z", phases).requiredSignatures, 1);
});

test("no older records: a record created before the cutover stays in the single phase", () => {
  const phases = phasesFromCutover(CUTOVER);
  assert.equal(phaseInForce("2020-06-01T00:00:00.000Z", phases), SINGLE_PHASE);
});

test("an unreadable createdAt gets the first phase and raises no requirement", () => {
  const phases = phasesFromCutover(CUTOVER);
  assert.equal(phaseInForce("not a time", phases), SINGLE_PHASE);
  assert.equal(phaseInForce(undefined, phases), SINGLE_PHASE);
});
