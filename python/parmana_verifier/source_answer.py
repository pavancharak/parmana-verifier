"""Business source answers carried on an authorization (D40). Mirrors src/source-answer.mjs.

An authorization's business condition may carry the source's own signed answer. Each one is checked against the
sources section of the trust file. The rules are in the Node module's header; the checks are the same.
"""

from .canonical import canonical_bytes
from .signatures import Context, missing_required_signers, verify_envelope
from .timestamps import parse_timestamp


def verify_business_conditions(conditions, sources):
    """Check every business condition that carries a source answer.

    sources maps keyId -> TrustEntry (the sources section, trust.py). Returns valid, checked and errors.
    """
    errors = []
    checked = 0
    valid = True

    for index, condition in enumerate(conditions):
        if not isinstance(condition, dict) or condition.get("sourceAnswer") is None:
            continue

        checked += 1
        result = verify_source_answer(condition, sources)

        if not result["valid"]:
            valid = False
            errors.extend(f"businessConditions[{index}]: {error}" for error in result["errors"])

    return {"valid": valid, "checked": checked, "errors": errors}


def verify_source_answer(condition, sources):
    """Check one business condition's source answer. Returns valid and errors."""
    errors = []
    source_answer = condition.get("sourceAnswer")

    if not isinstance(source_answer, dict) or not isinstance(source_answer.get("answer"), dict) or not isinstance(
        source_answer.get("signatures"), list
    ):
        return {"valid": False, "errors": ["sourceAnswer must have an answer object and a signatures array."]}

    answer = source_answer["answer"]

    if answer.get("status") != "observed":
        errors.append(f"the source's answer is \"{answer.get('status')}\", not observed.")

    for field in ("signalKey", "claim", "source", "subject"):
        if answer.get(field) != condition.get(field):
            errors.append(
                f'the source\'s answer names {field} "{answer.get(field)}", but the condition names "{condition.get(field)}".'
            )

    if canonical_bytes(answer.get("value")) != canonical_bytes(condition.get("value")):
        errors.append("the condition's value is not the value the source answered.")

    observed_at = parse_timestamp(answer.get("observedAt"))

    if observed_at is None:
        errors.append("the source's answer has no valid observedAt.")

    if answer.get("validUntil") is not None and condition.get("validUntil") is not None:
        answer_valid_until = parse_timestamp(answer["validUntil"])
        condition_valid_until = parse_timestamp(condition["validUntil"])

        if answer_valid_until is None or condition_valid_until is None or condition_valid_until > answer_valid_until:
            errors.append("the condition outlives the source's answer (validUntil).")

    if observed_at is None:
        return {"valid": False, "errors": errors}

    # Each entry must be a key registered for this source, not any key in the trust file.
    for entry in source_answer["signatures"]:
        key = sources.get(entry.get("keyId")) if isinstance(entry, dict) else None

        if key is None:
            errors.append(f'no registered source key for keyId "{entry.get("keyId") if isinstance(entry, dict) else None}".')
        elif key.source != answer.get("source"):
            errors.append(
                f'keyId "{entry.get("keyId")}" is registered for source "{key.source}", not "{answer.get("source")}".'
            )

    scoped = {key_id: key for key_id, key in sources.items() if key.source == answer.get("source")}

    if not scoped:
        errors.append(f'no source key is registered for source "{answer.get("source")}".')

    if not errors:
        created_at = answer["observedAt"]
        verified = verify_envelope(
            source_answer["signatures"],
            canonical_bytes(answer),
            Context(sources, created_at),
            errors,
        )

        if verified:
            for key_id in missing_required_signers(source_answer["signatures"], Context(scoped, created_at)):
                errors.append(
                    f'source key "{key_id}" was valid when the source answered but did not sign it '
                    "(downgrade guard, decision D30)."
                )

    return {"valid": not errors, "errors": errors}
