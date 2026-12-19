# Remaining work

Status as of 2026-12-15.

## Done

- **Owner's policy tool (`parmana-policy`, 2026-12-15).** Signs and checks policy files: `payload`, `attach` (a signature made on a hardware token), `sign` (key file; refused unless it is the owner's pair), and `check`. Every signed result is checked by the verifier before it is written. Source: `bin/parmana-policy.mjs`, `src/policy.mjs`. Tests: `test/policy-tool.test.mjs`, and `python/tests/test_policy_tool.py` for the Node-signed vector.

- **Signed verifier policy (VERIFIER-POLICY.md sections 2.1 to 2.3, 2026-12-15).** The policy file is checked against the owner key, and records are judged by the phase in force at their `createdAt`. The CLI takes `--policy` and `--policy-key`. Source: `src/policy.mjs`, `src/phases.mjs`, `python/parmana_verifier/policy.py`, `python/parmana_verifier/phases.py`. Tests: `test/policy-judgement.test.mjs`, `test/verifier-policy.test.mjs`, `test/cli-policy.test.mjs`, `python/tests/test_policy_judgement.py`, `python/tests/test_verifier_policy.py`, `python/tests/test_cli_policy.py`, and the shared vectors in `test/vectors/verifier-policy/`.
- **Sample owner policy key (2026-12-15).** A labelled development key, replaced in one place when the owner's key is known. See `config/README.md`.
- **Algorithm registry and trust-anchor vectors (PR #58, merged).** Both verifiers use one registry, and the trust-anchor vectors run as a CI step that must not skip.
- **Signature-requirement phases (PR #59, merged).** The `hybridRequiredFrom` cutover is expressed as phases, with unchanged results.

- **Signed trust file (decision D30, 2026-12-03).** `parmana-verify` requires a detached Ed25519 signature (`<trust>.sig`) that verifies against `--trust-anchor`. `--unsigned-trust` is an explicit opt-out for local tests. Source: `src/trust-signature.mjs` and `python/parmana_verifier/trust_signature.py`. Tests: `test/trust-signature.test.mjs`, `python/tests/test_trust_signature.py`.
- **Downgrade guard (decision D30, 2026-12-03).** Every trusted key valid at a record's `createdAt` must have signed the record. Checked by the shared vectors in `test/vectors/downgrade-guard/`, in both verifiers. Source: `src/verify.mjs` and `python/parmana_verifier/verify.py`.

- **Execution authorization signature (D29, 2026-12-11).** An embedded authorization must verify, and a version 2 authorization applies the downgrade guard (D30). A failing one refuses the record. Source: `verifyAuthorizationSignature` in `src/verify.mjs`, `verify_authorization_signature` in `python/parmana_verifier/verify.py`. Tests: `test/authorization.test.mjs`, `python/tests/test_authorization.py`.
- **Strict timestamps (VF-001).** The Node verifier now parses timestamps strictly, as the Python verifier does. A timestamp must carry `Z` or a `±hh:mm` offset, and impossible dates are rejected. Merged in PR #32 (`80498b9`). Source: `src/timestamp.mjs`, with tests in `test/timestamp.test.mjs`.
- **ML-DSA-65 checks.** Merged in PR #31. Issue #28 is done.
- **Execution correspondence report (PR #39, merged).** Both verifiers report `correspondence`. A record with no embedded authorization is `not_checked`, not `failed`.
- **Python quick start (merged).** The sample trust file sets `allowLegacyV2`, so the documented command verifies. Both suites test it.
- **Records from parmana-core (merged).** `test/vectors/parmana-core-generated` holds 22 cases over records exported from parmana-core `7e9a54fb`, run by both suites, which must agree.
- **Published verifiers read schema version 3 (2026-11-15).** Checked by running the published 2.0.1 CLIs, and by reading the source of the 0.3.0 npm and 0.1.0 and 1.6.3 PyPI releases.

## Open

- **Backdated `createdAt` (VERIFIER-POLICY.md section 2.4, owner question 6).** A signed `createdAt` can be set to an earlier date, which places the record in an earlier phase. Needs a trusted timestamp (section 2.5, owner question 2) or the owner's decision on question 6. Not started.
- **Policy key (owner question 1).** The bundled key is a sample. The owner's public key or fingerprint is needed to replace it, and the private key must stay on the owner's hardware token.
- **Refusing records without a policy (section 2.2, step 1).** Not done. The CLI and library still accept records without a policy, so existing callers keep working. Needs a decision on when to switch.
- **`hybridRequiredFrom` deprecation warning (migration step 2).** Not done. The cutover is still read without a warning when no policy is given.
- **`phaseUnproven` result state (section 2.4 and question 6).** Not done. It depends on the backdating decision.
- **Third-party verifiers.** They do not read the policy yet. Until they do, they cannot enforce a phase.
- **Offline checks for approvals, step-up authorizations and source answers (D29).** Approvals are checked standalone in both verifiers, for versions 2 and 3, with a nonce store. A trust record now embeds its approvals and refuses a record whose approval does not verify (D39): the `approvers` section of the trust file, the `approvals` field, and `checks.approvals`. Still open: (1) step-up authorizations and source answers. Each needs its own vectors and the same decision. (2) Core's runtime must populate `approvals` on the record for each action that used one; this is in parmana-core (D39), and the verifier's fixtures show the shape.
- **Schema v3 records (issue #27).** Closed on 2026-11-15. Both verifiers read and verify schema version 3, and the fixtures are in `test/vectors/parmana-core-generated`. The fixtures were exported by parmana-core's test harness, not by the deployed server.
- **Node version.** ML-DSA-65 (`ml-dsa-65`) checks need Node 24 or later with OpenSSL 3.5 or later. On an earlier Node, a record signed with `ml-dsa-65` is refused with an error that says so, not accepted.

## Notes for the next change

- A change to the timestamp rules affects every record check. Run the full test suite, and compare the Node and Python verifiers on the same records.
