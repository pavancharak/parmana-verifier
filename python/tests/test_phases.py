"""Signature-requirement phases (first step of the signed verifier policy). See parmana_verifier/phases.py."""

from parmana_verifier.phases import SINGLE_PHASE, phase_in_force, phases_from_cutover

CUTOVER = "2026-01-01T00:00:00.000Z"


def test_with_no_cutover_only_the_single_phase_applies():
    assert phases_from_cutover(None) == [SINGLE_PHASE]
    assert phase_in_force("2999-01-01T00:00:00.000Z", phases_from_cutover(None)).required_signatures == 1


def test_the_cutover_is_inclusive():
    phases = phases_from_cutover(CUTOVER)
    assert phase_in_force(CUTOVER, phases).required_signatures == 2
    assert phase_in_force("2025-12-31T23:59:59.999Z", phases).required_signatures == 1


def test_no_older_records_are_re_judged():
    phases = phases_from_cutover(CUTOVER)
    assert phase_in_force("2020-06-01T00:00:00.000Z", phases) == SINGLE_PHASE


def test_an_unreadable_created_at_gets_the_first_phase():
    phases = phases_from_cutover(CUTOVER)
    assert phase_in_force("not a time", phases) == SINGLE_PHASE
    assert phase_in_force(None, phases) == SINGLE_PHASE
