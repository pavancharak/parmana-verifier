"""Signature-requirement phases: first step of the signed verifier policy.

Mirrors src/phases.mjs. A phase says how many signatures a record must carry.
Phases only move forward, and a record is judged by the latest phase whose
valid_from is at or before its created_at. A record created before a phase's
valid_from is never judged by that phase.

For now the only phases come from the existing hybridRequiredFrom cutover
(ADR-0016), so the result matches the earlier behaviour exactly.
"""

from dataclasses import dataclass
from typing import List, Optional

from .timestamps import parse_timestamp


@dataclass(frozen=True)
class Phase:
    name: str
    valid_from: Optional[str]
    required_signatures: int


SINGLE_PHASE = Phase(name="single", valid_from=None, required_signatures=1)


def phases_from_cutover(hybrid_required_from: Optional[str]) -> List[Phase]:
    """Return the phases in force, oldest first. With no cutover, only the single-signature phase applies."""
    if hybrid_required_from is None:
        return [SINGLE_PHASE]

    return [SINGLE_PHASE, Phase(name="hybrid-required", valid_from=hybrid_required_from, required_signatures=2)]


def phase_in_force(created_at, phases: List[Phase]) -> Phase:
    """Return the latest phase whose valid_from is at or before created_at.

    A created_at that does not parse gets the first phase, so an unreadable
    time never raises a requirement.
    """
    created = parse_timestamp(created_at)
    current = phases[0]

    if created is None:
        return current

    for phase in phases[1:]:
        cutover = parse_timestamp(phase.valid_from)
        if cutover is not None and created >= cutover:
            current = phase

    return current
