# Changelog

## [6.0.10]

- Version aligned with the 6.0.10 SDK release. No change to verification behaviour.

## [6.0.9]

- Version aligned with the 6.0.9 SDK release. No change to verification behaviour.

## [6.0.0] - 2026-12-04

- **Breaking (CRYPTO-D2): ML-DSA-65 is named `ml-dsa-65`.** The algorithm name `dilithium3` is removed, with no alias and no verify-only fallback, because no signed records exist. Records and trust files must use `ml-dsa-65`. Core issues the new name only after this verifier is released.
- **Breaking (decision D30): the trust file must be signed.** `parmana-verify` requires `--trust-anchor <public-key.pem>` and a detached Ed25519 signature in `<trust.json>.sig` over the file's exact bytes. A missing or invalid signature, or a non-Ed25519 anchor, exits `2`. `--unsigned-trust` is the explicit opt-out for local tests; it warns and reports `trustSigned: false`. The Node and Python CLIs behave the same way. The library API is unchanged: `parseTrustPolicy` does not check a signature, so a caller that loads trust files itself must check them with `verifyTrustFileSignature` (Node) or `verify_trust_file_signature` (Python).
- **Breaking (decision D30): downgrade guard.** Every trusted key that is valid at a record's `createdAt` (not compromised, inside its window) must have signed the record. A record without that signature is refused, even when its other entries verify. Before this change, a key with an open or covering window could be left unsigned. Check each trust file: set each key's `validFrom` to its first use, and `validUntil` to its retirement, so that only the keys in use at a record's creation are required. The Node and Python verifiers apply the same rule, checked against the shared vectors in `test/vectors/downgrade-guard/`.
- **Breaking (decision D28): records must name their hash.** A schema version 3 record must carry `hashAlgorithm` set to `sha256`, which the signatures cover. A record with a missing or different value is refused, before the hash is checked. Records made before this change must be re-issued by parmana-core.
- Test vectors now carry `hashAlgorithm`. `test/hash-algorithm.test.mjs` pins the refusal in Node, and `python/tests/test_verifier.py` pins it in Python.

## [Unreleased]

## [6.0.8]

- Version aligned with the 6.0.8 SDK release. No change to verification behaviour.

## [6.0.6] - 2026-12-22

- **Release: CI publishes the packages.** On a published `verifier-v6.0.6` release, the release workflow downloads the npm and PyPI files attached to the release, checks them against the build's SHA-256 hashes, and publishes those exact files with trusted publishing. Publishing no longer needs a manual step.

- **Added (D40): business source answers and policy change step-up authorizations are checked offline.** An authorization's business condition may carry the source's signed answer (`sourceAnswer`). The trust file's new optional `sources` section lists the keys those answers are signed with, each naming its business source. A failing source answer refuses the record, reported as `source answer: ...`, and `checks.sourceAnswers` reports it (`null` when none is present). A policy change approval record carries the checker's step-up authorization (`stepUpAuthorization`), and `verifyPolicyChangeApproval` (Node) and `verify_policy_change_approval` (Python) check it against the checker key the record names, with its timing. The step-up nonce is single-use across records, so it is reported as not checked. Vectors are parmana-core's, in `test/vectors/parmana-core-d40`.
- **Changed: the signature helpers move to `src/signatures.mjs` (Node) and `parmana_verifier/signatures.py` (Python)**, so the new modules share them. No behaviour change.
- **Added: a trust record may embed the approvals it relied on, and a failing one refuses the record (D39).** A record's `approvals` field is checked against its own intent and the trust file's new `approvers` section, at the record's `createdAt`. `checks.approvals` reports it, `null` when no approval is embedded. The trust file's `approvers` section is optional, and when absent no approver is trusted. The result gains `checks.approvals`, so output for records with no approval changes by that one field.
- **Added: approval checks offline, in Node and Python.** `verifyApprovalSignature` (Node) and `verify_approval_signature` (Python) check version 2 and version 3 approvals against a trusted-issuer snapshot and the time given. They check the approver's key, the downgrade guard (each signature names its key's own algorithm, `ed25519` or `ml-dsa-65`), the signatures over the canonical payload, and expiry. With a request they also check the capability, resource, request digest and scope. With a nonce store they consume the nonce, only after every other check has passed. A trust record does not embed an approval, so no record verdict changes. Vectors are parmana-core's signed approvals, in `test/vectors/approval`.
- **Library: `verifyExecutionTrustRecord` (Node) and `verify_execution_trust_record` (Python) return a `correspondence` field** with the same gated report the CLI prints. Additive: the existing fields and their values are unchanged. Callers who compared the whole result object need to compare fields instead.
- **Behaviour change: correspondence is reported only for a record that verifies.** For a record whose signatures or trust-record hash fail, `correspondence` is now `not_checked` with a reason, not the status its fields would give. Before this change a tampered record reported `valid: false` and `correspondence: passed`, so a reader who looked at `correspondence` alone saw a pass. `valid`, the exit code and every other check are unchanged. Both verifiers. Shared rule: `correspondenceReport` (Node, `src/correspondence.mjs`) and `correspondence_report` (Python, `parmana_verifier/correspondence.py`). Found by the 2026-12-06 refund check; issue #53.
- **Added: signed verifier policy (VERIFIER-POLICY.md, sections 2.1 to 2.3).** A policy file says which signatures a record must carry from a given date. It is checked by `verifyVerifierPolicy` (Node, `src/policy.mjs`) and `verify_verifier_policy` (Python, `python/parmana_verifier/policy.py`). It is refused unless it is signed (ed25519) by the owner policy key, which the verifier holds in its own configuration, is a supported `policyVersion` and `schemaVersion`, and is well formed. With no owner key configured, the policy is refused.
- **Added: judging records by policy phases.** With a verified policy (`options.verifiedPolicy` in Node, `verified_policy` in Python), each record is judged by the phase in force at its `createdAt`: every `requiredAlgorithms` entry must be present, and no signature may use an algorithm outside `allowedAlgorithms`. A record created before the first phase is judged by the first phase, and no older record is re-judged by a stricter phase. A record whose `createdAt` cannot be read is refused. An unverified policy is refused.
- **Changed: `hybridRequiredFrom` is ignored when a policy is given.** Without a policy, the cutover applies as before.
- **Added: the CLI takes `--policy <policy.json>` and `--policy-key <owner.pem>`.** The two flags must be given together. A policy that does not verify exits `2`. The JSON output carries `policyVerified: true` when a policy was used. Both CLIs warn when a trust file's `hybridRequiredFrom` is ignored.
- **Added: phase helpers (`src/phases.mjs`, `python/parmana_verifier/phases.py`).** They map the `hybridRequiredFrom` cutover to two phases, so the cutover is judged the same way it was before.
- **Added: sample owner policy key (`config/policy-owner-key.sample.pem`).** Development only. Its private half is in `test/fixtures/` and is public. It must be replaced with the owner's key before real use (see `config/README.md`).
- **Added: shared policy vectors (`test/vectors/verifier-policy/`),** generated by `scripts/generate-policy-vectors.mjs`. Both suites read them. Hybrid policy cases run only in Node, because they need ML-DSA-65.
- **Added: `parmana-policy`, the owner's policy tool (`bin/parmana-policy.mjs`).** Commands: `payload` (the bytes to sign, base64), `attach` (add a signature made elsewhere, for example on a hardware token), `sign` (sign with a private key file, refused unless the key is the owner's pair), and `check`. Every signed result is checked by the verifier before it is written. `--out` never overwrites. Tests: `test/policy-tool.test.mjs`. The Node-signed vector `test/vectors/verifier-policy/tool-signed.json` is verified by the Python suite too.
- **Known limit: backdated `createdAt`.** `createdAt` is signed by the record holder, so a record can claim an earlier date and be judged by an earlier phase. The fix needs a trusted timestamp (VERIFIER-POLICY.md section 2.5) or an owner decision on question 6. Not yet implemented.

- **Breaking (D29): an embedded execution authorization must verify.** If a record embeds an authorization whose signature fails, the record is refused, the reason is listed as `authorization: ...`, and `checks.authorization` is `false`. A record with no authorization is not refused, because core leaves it out for a transaction that never executed; its `checks.authorization` is `null`. Result objects gain the `checks.authorization` field.
- **Added: `verifyAuthorizationSignature` (Node) and `verify_authorization_signature` (Python).** They check an authorization's signature for version 1 (one signature) and version 2 (a signatures array). Each key must be trusted, not compromised, inside its window at `authorizedAt`, and match its pinned fingerprint.
- **Added: the downgrade guard (D30) for version 2 authorizations.** A key that was valid at `authorizedAt` must sign, so removing an entry from a version 2 authorization is refused. Version 1 has one signature and gets no guard.
- **Changed: the downgrade-guard vectors are regenerated** by `scripts/generate-downgrade-vectors.mjs`, without the placeholder authorization they carried. The test record helpers no longer embed one either.

## [5.0.0] - 2026-11-21

- **Breaking (decision D24): schema version 3 only.** Both verifiers accept only `schemaVersion` 3. Records with `schemaVersion` 2, or with none, are refused before any signature is read. The legacy top-level `signature` field is no longer read, and the `value` name of a signature entry is no longer accepted. No customer or vendor received an earlier record, so there is no migration path.
- **Breaking: the `signatures` array is the whole-record signature.** It has one or two entries. Single mode uses one entry; hybrid uses two (Ed25519 and ML-DSA-65). A two-entry record is never accepted on one valid entry. `hybridRequiredFrom` (ADR-0016) requires both entries at or after the cutover, and one valid entry before it.
- **Breaking: removed trust-file flags.** `allowLegacyOnly` and `allowLegacyV2` are refused with exit `2`. Remove them from trust files.
- **Breaking: result fields.** `coverage` is removed. `checks.signature` and `checks.hybridSignatures` are replaced by `checks.signatures`. The Node and Python results have the same shape.
- The schema version 3 message covers every top-level field except `signatures`, `schemaVersion`, `verifications` and `receipts`, and includes `updatedAt`.
- Replaces the vectors in `test/vectors/parmana-core-generated` with two records signed by parmana-core's own signing code (hybrid and single mode). `cases.json` now has 16 cases, read by both suites. The Node suite's `test/vectors.test.mjs` is removed; its cases are in `test/whole-record.test.mjs` and `test/parmana-core-records.test.mjs`.
- Replaces the quick-start record with the single-mode v3 record. Examples 01 to 09 are rewritten for schema version 3 and run in `npm run examples`.
- Documents: `docs/FORMAT.md` and `docs/OPERATING-MODES.md` describe single mode and the cutover only. `test/vectors/README.md` lists the current vectors.
- `docs/agentrust-fixture-crosscheck.md` and `docs/SECURITY-REVIEW.md` are dated records of earlier checks. Notes at the top say which parts no longer apply.

- Added: `parmana-verify policy-v2` checks a Policy version 2 evidence chain and a review outcome that refers to a decision in it. The checks are the same hashes parmana-core writes; the vectors in `test/vectors/policy-v2` were produced by parmana-core. The Python package does not have this command yet.

## [2.0.3] - 2026-11-15

- Changes the correspondence result for a record that embeds no authorization from `failed` to `not_checked`, in both verifiers. Nothing was compared, so it is not a mismatch. `valid`, the exit code and every other check are unchanged. A record with no authorization is never reported as `passed`. parmana-core's offline check (`ExecutionCorrespondenceOffline`) makes the same change.
- Fixes the Python quick start. `test/vectors/trust-python-ed25519.json` now sets `allowLegacyV2`, because its record is schema version 2 and the verifier refuses that by default. Without it, the command in `python/README.md` exited 1 with `valid: false`. Adds quick-start tests in both suites (`test/quickstart.test.mjs`, `python/tests/test_quickstart.py`).
- Adds `test/vectors/parmana-core-generated`: 22 cases over records exported from parmana-core at `7e9a54fb`, covering schema version 3 (valid), schema version 2 and single-algorithm (refused by default, accepted with the allowances), tampered copies, and trust-file edits. The Node and Python suites read the same cases and must agree.
- Documents what `coverage` means (full only when the hybrid signatures verify) and what `checks.signature` covers (the legacy fields only). No verification behaviour changed.
- Adds an execution correspondence report to the output of both verifiers (Node `src/correspondence.mjs`, Python `parmana_verifier/correspondence.py`). For each execution it checks that the dispatched content hash equals the authorized one, and that the nonce, the business transaction hash, the policy content hash and the authority grant match the record's authorization. Statuses: `passed`, `failed`, and `not_checked`, which is never reported as passed. It mirrors parmana-core's offline check (`ExecutionCorrespondenceOffline`), which is in [parmana-core PR #654](https://github.com/pavancharak/parmana-core/pull/654), not yet merged at the time of writing.
- The report does not change `valid`, the exit code, or any existing check. The command-line output gains a `correspondence` field.
- Version number: not changed here. The release version is a decision for the owner.

## [2.0.1] - 2026-11-10

- Version aligned with the Parmana SDK packages, all at 2.0.1 (`@parmana/sdk`, `parmana`, `@parmana/connector-sdk`, `parmana-connector-sdk`, `@parmana/cli`, `@parmana/shared`, `@parmana/crypto`). Both verifier packages carry 2.0.1: `@parmana/verifier` on npm and `parmana-verifier` on PyPI.
- No verification behavior changed in this release. The 2.0.0 breaking changes below still apply.

## [2.0.0] - 2026-11-07

- **Breaking:** a record with no `schemaVersion`, or with `schemaVersion` 2, is refused by default in both the Node and Python verifiers. Schema version 2 signs only seven top-level fields, so a record outside those fields could be altered without detection. Migration: re-issue the record as schemaVersion 3, or set `"allowLegacyV2": true` in the trust file (Node: `allowLegacyV2` option; Python: `allow_legacy_v2`). The CLI reads the same trust-file field.
- Adds the optional `allowLegacyV2` trust-file field (a boolean, `false` when omitted), validated in both parsers.
- Test vectors and examples that use schema version 2 now opt in explicitly. The AgenTrust cross-check vector opts in in its test, since its trust file is external to this repository.
- Version number: not changed here. The release version is a decision for the owner, because the package versions are aligned with the Parmana SDK packages.

## [1.6.3] - 2026-11-01

- **Breaking:** a record with no hybrid envelope is refused by default. Before, it passed whenever its hash and legacy signature verified, even with no `hybridRequiredFrom` set, so a stripped envelope was accepted. Now it is accepted only if it predates a `hybridRequiredFrom` cutover, or the trust file sets `"allowLegacyOnly": true` and no cutover is set. Migration: if you verify legacy-only records and have no cutover, add `"allowLegacyOnly": true` to your trust file.
- Adds the optional `allowLegacyOnly` trust-file field (a boolean, `false` when omitted), and the matching `allowLegacyOnly` option on `verifyExecutionTrustRecord`.
- The Python package (`python/`) has the same change: the same default refusal, the same `allowLegacyOnly` trust-file field, and the same rules for a record created before or after `hybridRequiredFrom`.
- The sample legacy-only vector `test/vectors/trust-python-ed25519.json` now sets `"allowLegacyOnly": true`, so the README example still verifies.

## [1.6.2] - 2026-10-28

- Version aligned with the Parmana SDK packages (`@parmana/sdk`, `parmana`, `@parmana/connector-sdk`, `parmana-connector-sdk`), all at 1.6.2. The `@parmana/verifier` npm package goes from 0.3.0 to 1.6.2, and the `parmana-verifier` PyPI package from 0.1.0 to 1.6.2.
- No verification code changed. The Node CLI is unchanged since 0.3.0. The Python package has only documentation changes since 0.1.0.

## [0.3.0] - 2026-10-19

- Verifies schema version 3 records: a hybrid envelope over every field except the signature envelope, `verifications` and `receipts`. A change to a field such as `updatedAt` now fails verification.
- Adds `coverage` to the result: `full` for a verified version 3 envelope, `legacy` otherwise.
- Adds an optional `hybridRequiredFrom` cutover to the trust file. Records created at or after it must carry a valid hybrid envelope.
- Rejects records with an unsupported `schemaVersion` (anything other than 2 or 3).
- Adds `test/vectors/record-whole-record-v3.json` and `record-whole-record-v3-updated-at.json`, signed by Parmana's signing code.
- Schema version 2 behavior is unchanged.

## [0.2.0] - 2026-10-18

- Verifies hybrid `signatures` (ML-DSA-65 with Ed25519). Requires Node 24 with OpenSSL 3.5.
- Replaces the public-key map with a trust file. Each key is pinned by SHA-256 fingerprint, with a validity window and a compromised flag.
- Adds `key-fingerprint` to print the pinned value for a PEM key.

## [0.1.0] - 2026-10-18

Initial public release of the proof verifier, separated from the core repository.
