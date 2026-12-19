"""Command-line interface, matching bin/parmana-verify.mjs.

  parmana-verify <proof.json> <trust.json> --trust-anchor <public-key.pem>
  parmana-verify <proof.json> <trust.json> --unsigned-trust   (local tests only)
  parmana-verify <proof.json> <trust.json> --trust-anchor <key.pem> --policy <policy.json> --policy-key <owner.pem>
  parmana-verify key-fingerprint <public-key.pem>

verify exits 0 when the record is valid, 1 when it is invalid, and 2 for a
usage, read or trust-file error. The trust file must be signed: <trust.json>.sig
is a detached signature over its exact bytes, made by the trust anchor
(decision D30). --unsigned-trust skips that check and says so. key-fingerprint prints the "sha256:..." value to pin in a
trust file.
"""

import json
import sys

from .policy import verify_verifier_policy
from .policy_v2 import verify_evidence_chain, verify_review_outcome
from .trust import key_fingerprint, parse_trust_policy
from .trust_signature import TRUST_SIGNATURE_SUFFIX, verify_trust_file_signature
from .verify import result_to_json, verify_execution_trust_record

USAGE = (
    "usage: parmana-verify <proof.json> <trust.json> --trust-anchor <public-key.pem>\n"
    "       parmana-verify <proof.json> <trust.json> --unsigned-trust   (local tests only)\n"
    "       parmana-verify key-fingerprint <public-key.pem>"
)


def _take_trust_flags(args):
    """Pulls --trust-anchor, --unsigned-trust, --policy and --policy-key out of the arguments, wherever they appear.

    Returns (anchor_path, unsigned, policy_path, policy_key_path, rest), or None when a value flag has no value.
    """
    anchor_path = None
    unsigned = False
    policy_path = None
    policy_key_path = None
    rest = []
    i = 0
    while i < len(args):
        if args[i] in ("--trust-anchor", "--policy", "--policy-key"):
            if i + 1 >= len(args) or args[i + 1].startswith("--"):
                return None
            value = args[i + 1]
            if args[i] == "--trust-anchor":
                anchor_path = value
            elif args[i] == "--policy":
                policy_path = value
            else:
                policy_key_path = value
            i += 2
            continue
        if args[i] == "--unsigned-trust":
            unsigned = True
        else:
            rest.append(args[i])
        i += 1
    return anchor_path, unsigned, policy_path, policy_key_path, rest


def _reject_non_standard_constant(value):
    # JSON.parse rejects NaN and Infinity, so the Python reader does too.
    raise ValueError(f"invalid JSON constant {value}")


def _read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.loads(handle.read(), parse_constant=_reject_non_standard_constant)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv

    if args and args[0] == "key-fingerprint":
        if len(args) != 2:
            print(USAGE, file=sys.stderr)
            return 2
        try:
            with open(args[1], "r", encoding="utf-8") as handle:
                print(key_fingerprint(handle.read()))
            return 0
        except (OSError, ValueError, TypeError) as error:
            print(f"key error: {error}", file=sys.stderr)
            return 2

    if args and args[0] == "policy-v2":
        # evidence.json: {"records": [...], "outcome": {...} (optional)}
        if len(args) != 2:
            print(USAGE, file=sys.stderr)
            return 2
        try:
            file = _read_json(args[1])
        except (OSError, ValueError) as error:
            print(f"read error: {error}", file=sys.stderr)
            return 2
        if not isinstance(file, dict) or not isinstance(file.get("records"), list):
            print('read error: the file must hold a "records" list.', file=sys.stderr)
            return 2
        chain = verify_evidence_chain(file["records"])
        outcome = (
            verify_review_outcome(file["outcome"], file["records"])
            if "outcome" in file
            else None
        )
        valid = chain["valid"] and (outcome is None or outcome["valid"])
        report = {"valid": valid, "chain": chain}
        if outcome is not None:
            report["outcome"] = outcome
        print(json.dumps(report, separators=(",", ":")))
        return 0 if valid else 1

    flags = _take_trust_flags(args)
    if flags is None:
        print(USAGE, file=sys.stderr)
        return 2
    anchor_path, unsigned, policy_path, policy_key_path, rest = flags

    if len(rest) != 2 or not rest[0] or not rest[1] or (anchor_path is not None and unsigned):
        print(USAGE, file=sys.stderr)
        return 2

    if anchor_path is None and not unsigned:
        print(
            "read error: the trust file must be signed. Pass --trust-anchor <public-key.pem>, the key that signs <trust>.sig. "
            "--unsigned-trust is for local tests only.",
            file=sys.stderr,
        )
        return 2

    proof_path, trust_path = rest

    try:
        proof = _read_json(proof_path)
        with open(trust_path, "rb") as handle:
            trust_bytes = handle.read()
        policy = parse_trust_policy(json.loads(trust_bytes.decode("utf-8"), parse_constant=_reject_non_standard_constant))
        anchor_pem = None
        if anchor_path is not None:
            with open(anchor_path, "rb") as handle:
                anchor_pem = handle.read()
    except (OSError, ValueError) as error:
        print(f"read error: {error}", file=sys.stderr)
        return 2

    trust_signed = False
    if unsigned:
        print("warning: the trust file is not signed (--unsigned-trust). Do not rely on this result outside local tests.", file=sys.stderr)
    else:
        try:
            with open(trust_path + TRUST_SIGNATURE_SUFFIX, "rb") as handle:
                signature = handle.read()
        except OSError as error:
            print(f"read error: {trust_path}{TRUST_SIGNATURE_SUFFIX} is missing or unreadable: {error}", file=sys.stderr)
            return 2
        check = verify_trust_file_signature(trust_bytes, signature, anchor_pem)
        if not check["valid"]:
            print(f"trust error: {check['reason']}", file=sys.stderr)
            return 2
        trust_signed = True

    # With --policy, the signed policy decides which signatures a record needs, and the trust file's
    # hybridRequiredFrom is ignored. The policy is checked against the owner key given as --policy-key.
    verified_policy = None
    if policy_path is not None or policy_key_path is not None:
        if policy_path is None or policy_key_path is None:
            print("read error: --policy and --policy-key must be given together.", file=sys.stderr)
            return 2
        try:
            policy_document = _read_json(policy_path)
            with open(policy_key_path, "r", encoding="utf-8") as handle:
                owner_key_pem = handle.read()
        except (OSError, ValueError) as error:
            print(f"read error: {error}", file=sys.stderr)
            return 2
        verified_policy = verify_verifier_policy(policy_document, owner_key_pem)
        if not verified_policy["valid"]:
            print(f"policy error: {' '.join(verified_policy['errors'])}", file=sys.stderr)
            return 2
        if policy.hybrid_required_from is not None:
            print(
                "warning: hybridRequiredFrom in the trust file is ignored: the policy decides which signatures are required.",
                file=sys.stderr,
            )

    if verified_policy is None:
        result = verify_execution_trust_record(
            proof, policy.keys, policy.hybrid_required_from, approvers=policy.approvers, sources=policy.sources
        )
    else:
        result = verify_execution_trust_record(
            proof, policy.keys, approvers=policy.approvers, sources=policy.sources, verified_policy=verified_policy
        )
    # The result carries the correspondence report, which is reported only for a record that verifies (see
    # verify_execution_trust_record). It does not change "valid" or the exit code.
    report = dict(json.loads(result_to_json(result)))
    report["trustSigned"] = trust_signed
    if verified_policy is not None:
        report["policyVerified"] = True
    print(json.dumps(report, separators=(",", ":")))

    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
