# Parmana Verifier

[![CI](https://github.com/pavancharak/parmana-verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/pavancharak/parmana-verifier/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![Node](https://img.shields.io/badge/node-%3E%3D24-brightgreen)](package.json)

**Parmana makes sure AI agents take only the actions your business has approved, and keeps signed proof of what they did.**

This verifier checks that proof. You give it a record and the keys you trust. It needs no internet connection, no account and no other software.

Parmana signs an **Execution Trust Record** for every action an agent takes through it. The record says what was approved, what ran, and what the result was. The verifier checks two things: that the record hasn't been changed, and that it was signed by keys you chose to trust. It never contacts Parmana, so you don't have to trust Parmana's servers to check a record.

The records come from [Parmana core](https://github.com/pavancharak/parmana-core), which signs them. The verifier works on its own: it needs only a record and a trust file.

Test results, the security review scope and the changelog are listed under [Reports and evidence](#reports-and-evidence).

## Where it fits

Parmana has three repositories. [parmana-core](https://github.com/pavancharak/parmana-core) decides and signs the records. [parmana-executor](https://github.com/pavancharak/parmana-executor) carries out approved actions and calls the vendors. This repository only checks the records that core signs, and it needs nothing from the other two.

## Who it is for

- **Auditors and reviewers** who need to confirm a record without relying on the system that produced it.
- **Operators** who want to check records in their own environment, using keys they chose themselves.
- **Developers** who want a small reference implementation of the record checks, with no dependencies.

## Quick start

You need Node.js 24 or later. Ed25519 signatures work on any Node 24 build. Post-quantum ML-DSA-65 signatures need OpenSSL 3.5 or later. From a copy of this repository, run:

```sh
node bin/parmana-verify.mjs test/vectors/parmana-core-generated/v3-hybrid-record.json test/vectors/parmana-core-generated/trust-v3-hybrid.json --unsigned-trust
```

The trust file in the test vectors is not signed, so the command passes `--unsigned-trust` and prints a warning. A real deployment signs its trust file. See [Trust file signing](#trust-file-signing).

You should see:

```json
{"valid":true,"errors":[],"checks":{"trustRecordHash":true,"signatures":true,"authorization":null,"approvals":null,"sourceAnswers":null},"correspondence":{"status":"not_checked","executions":[]},"trustSigned":false}
```

The exit code is `0`. This sample is a trimmed test record that doesn't include the approval it was made under. So there is nothing to compare, and the correspondence check (see [Does it match the approval?](#does-it-match-the-approval)) reports `not_checked`. That is not a mismatch. A full record from Parmana includes the approval, and the check runs.

A changed record is rejected:

```sh
node bin/parmana-verify.mjs test/vectors/parmana-core-generated/v3-hybrid-record-tampered.json test/vectors/parmana-core-generated/trust-v3-hybrid.json --unsigned-trust
```

The exit code is `1`, and the output lists the failed checks. On 2 January 2027, on Linux, both commands above gave these exit codes. The test vectors are labelled test material. See [test/vectors/README.md](test/vectors/README.md). For real records, use keys you have checked yourself. See [Checking a key before you trust it](#checking-a-key-before-you-trust-it).

On Windows PowerShell, run the same two commands with Windows paths:

```powershell
node bin\parmana-verify.mjs test\vectors\parmana-core-generated\v3-hybrid-record.json test\vectors\parmana-core-generated\trust-v3-hybrid.json --unsigned-trust
node bin\parmana-verify.mjs test\vectors\parmana-core-generated\v3-hybrid-record-tampered.json test\vectors\parmana-core-generated\trust-v3-hybrid.json --unsigned-trust
```

The first prints the valid result above and exits with `0`. The second prints `"valid":false` and exits with `1`.

## Installing and using it

The verifier is published on npm as [`@parmana/verifier`](https://www.npmjs.com/package/@parmana/verifier). Install it, or run it without installing:

```sh
npm install -g @parmana/verifier
parmana-verify <proof.json> <trust.json> --trust-anchor <public-key.pem>
parmana-verify key-fingerprint <public-key.pem>
```

```sh
npx @parmana/verifier <proof.json> <trust.json> --trust-anchor <public-key.pem>
```

From a copy of this repository, use `node bin/parmana-verify.mjs` in place of `parmana-verify`.

A Python version is in [`python/`](python/README.md). It checks the same records and gives the same results, including post-quantum (hybrid) signatures when `cryptography` 48.0.0 or later is installed.

```sh
pip install parmana-verifier
parmana-verify <proof.json> <trust.json> --trust-anchor <public-key.pem>
```

- `proof.json` is the Execution Trust Record.
- `trust.json` is your list of keys. Each key you accept is listed:

  ```json
  {
    "keys": [
      {
        "keyId": "default",
        "algorithm": "ed25519",
        "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
        "fingerprint": "sha256:<64 hex digits>",
        "validFrom": "2026-01-01T00:00:00.000Z",
        "validUntil": null,
        "compromised": false
      }
    ]
  }
  ```

- `key-fingerprint` prints the `sha256:` fingerprint of a key. Use it to check a key before you trust it (see below).

The command prints one line of JSON, including `trustSigned`, and exits with:

- `0`: the record is valid.
- `1`: the record is invalid. The reasons are listed.
- `2`: a usage problem, a missing file, invalid JSON, or a trust file that is unsigned or doesn't verify.

The full input and output rules are in [docs/FORMAT.md](docs/FORMAT.md).

On Windows PowerShell, use the same commands with Windows paths, for example `node bin\parmana-verify.mjs proof.json trust.json --trust-anchor anchor.pem`.

## Trust file signing

The trust file is trusted only if it carries a signature made with a separate trust key. The signature is a file named `<trust.json>.sig`, next to the trust file. The public half of that trust key is the **trust anchor**, given with `--trust-anchor`. Because the anchor is supplied outside the trust file, changing the file alone can't change which keys it trusts. Keep the signing key away from the verifier, and copy only the public key to the machine that checks records.

```sh
openssl genpkey -algorithm ed25519 -out trust-signing.key
openssl pkey -in trust-signing.key -pubout -out trust-anchor.pem
openssl pkeyutl -sign -rawin -inkey trust-signing.key -in trust.json -out trust.json.sig
```

Sign the trust file again after every change to it. The verifier refuses the record (exit `2`) if the signature is missing, doesn't verify, or the anchor is not a public key of a supported algorithm (`ed25519` or `ml-dsa-65`). `--unsigned-trust` skips the check. Use it only for local tests. The verifier prints a warning and reports `trustSigned: false`.

## Signed policy (optional)

A signed policy file says which signatures a record must carry, and from which date. It is the successor to `hybridRequiredFrom`:

```
parmana-verify <proof.json> <trust.json> --trust-anchor <trust-anchor.pem> --policy <policy.json> --policy-key <owner-policy-key.pem>
```

- `--policy` and `--policy-key` must be given together. The policy is checked against the owner's public key, which comes from the verifier's own configuration, never from the policy file. A policy that does not verify stops the run with exit `2`.
- Each record is judged by the phase in force at its `createdAt`: every algorithm in the phase's `requiredAlgorithms` must be present, and no signature may use an algorithm outside its `allowedAlgorithms`. A record created before the first phase is judged by the first phase, and no older record is re-judged by a stricter phase.
- A record whose `createdAt` cannot be read is refused.
- With a policy, the trust file's `hybridRequiredFrom` is ignored, and the CLI warns that it was ignored.
- A successful run reports `policyVerified: true`.

### Signing a policy

The owner signs with `parmana-policy`, which is installed with the package. The verifier never signs anything.

```sh
# Check the policy file as the verifier would, once it is signed.
parmana-policy check signed-policy.json --owner-key config/policy-owner-key.pem

# Option A: the private key is on this machine (test use only; do not do this with the owner's production key).
parmana-policy sign policy.json --private-key owner-private.pem --owner-key config/policy-owner-key.pem --out signed-policy.json

# Option B: the private key stays on a hardware token or other signer.
parmana-policy payload policy.json > payload.b64          # base64 of the bytes to sign
# ...the token signs the raw bytes (base64-decoded from payload.b64) and writes the signature as base64 to sig.b64...
parmana-policy attach policy.json --signature "$(cat sig.b64)" --owner-key config/policy-owner-key.pem --out signed-policy.json
```

`sign` and `attach` refuse unless the result would verify. `sign` also refuses a private key that is not the pair of the owner public key, and a policy that already has a `signature` field. `--out` never overwrites a file. Exit codes: `0` done, `1` the policy did not verify (`check` only), `2` usage or signing error.

The owner-policy-key in this repository is a **sample** key, `config/policy-owner-key.sample.pem`. Its private half is public in `test/fixtures/`, so no policy signed with it may be trusted outside tests. Replace it with the owner's key before real use (see `config/README.md`).

Limitation: `createdAt` is signed by the record holder, so a record can claim an earlier date and be judged by an earlier phase. Closing that gap needs a trusted timestamp, which is not implemented yet. See `docs/internal/designs/VERIFIER-POLICY.md` in parmana-core, section 2.4 and question 6.

## Does it match the approval?

The output also includes a `correspondence` report. It says whether what ran is what was approved. It's checked from the record alone, the same way as the signatures, using the same rules as Parmana's own check.

The report is produced only for a record that verifies. For a record whose signatures or hash fail, `correspondence` is `not_checked` with a reason, whatever the fields say, so a reader who looks at that field alone can't see a `passed` for a refused record. `valid` and the exit code still decide the result.

For each action, the approval recorded in the proof (its unique number, transaction fingerprint, policy fingerprint and permission) is compared with what the action reports it did. Every field must be present and must match. The dispatched content must have the same fingerprint as the approved content. The statuses are:

- `passed`: every field is present and matches the approval.
- `failed`: a field is missing or different. This is a real mismatch.
- `not_checked`: there is nothing to compare, because the action has no matching fields or the record doesn't include the approval. This is not a mismatch, and it is never reported as passed.

The report says `passed` only when every action is checked and matches. The verifier reports the result and leaves the decision to you. A `failed` or `not_checked` result needs your attention. Read it together with `valid`, because it only means something when the signatures also check out.

## Checking a key before you trust it

A signature proves only that a key made it. Before you trust a record, decide which keys you trust, and check that each one is the key its owner published.

1. Get the operator's public key (PEM) and the `sha256:` fingerprint they published. Get the fingerprint from somewhere other than where you got the key, such as a signed message or a call to a number you already know.
2. Run `node bin/parmana-verify.mjs key-fingerprint public-key.pem` on the key you received.
3. Compare the two fingerprints character by character. If they differ, don't use the key.
4. Only then add the key to your trust file, with that fingerprint.

## When a key is accepted

A key is used only if all of these are true:

- its PEM matches the fingerprint you saved for it;
- the algorithm in the signature matches the algorithm in the trust file;
- it is not marked `compromised`;
- the record's `createdAt` falls on or after `validFrom` and before `validUntil`, if that is set.

A compromised key is rejected whatever the date, so signatures it made stay void.

**No missing signatures.** Every trusted key that was valid when the record was created must have signed it. A record without one of those signatures is refused. So removing a key from a record can't make it pass with an older key alone. See [docs/FORMAT.md](docs/FORMAT.md#downgrade-guard-decision-d30).

### Record versions and post-quantum signatures

The verifier accepts only version 3 records. Any other version, or no version, is refused before any signature is read. Older formats, including the old single top-level signature, are no longer accepted.

A version 3 record must also name its hash as `sha256`. A missing or different value is refused.

A version 3 record has one or two signatures, each with a different algorithm:

- **Single mode:** one signature, Ed25519 or ML-DSA-65, whichever is configured. One valid signature is enough.
- **Hybrid mode:** two signatures, Ed25519 and ML-DSA-65. Both must verify. One valid part is never enough.

`hybridRequiredFrom` in the trust file sets the date from which every record must carry both signatures (ADR-0016). A record created before that date is accepted with one valid signature, and a record created on or after it needs both. The date itself counts as "from". When a signed policy is given (see [Signed policy](#signed-policy-optional)), the policy decides instead and `hybridRequiredFrom` is ignored.

A trust file that still sets `allowLegacyOnly` or `allowLegacyV2` is refused with exit `2`. Remove those fields. Which trust setting to use at each stage, and how to move from single mode to hybrid, is in [docs/OPERATING-MODES.md](docs/OPERATING-MODES.md). The trust-file format is in [docs/FORMAT.md](docs/FORMAT.md#trust-set-trustjson).

## Examples

Run every example with:

```sh
npm run examples
```

Each example prints what it checks:

- `01-verify-a-proof.mjs`: verify a record, and explain each check.
- `02-tamper-detection.mjs`: change a signed field, then show that recalculating the fingerprint doesn't help an attacker.
- `03-pinned-keys-and-windows.mjs`: how saved fingerprints, date windows and compromised keys decide what is accepted.
- `04-hybrid-envelope.mjs`: the Ed25519 and ML-DSA-65 signatures of a hybrid record (needs Node 24).
- `05-build-and-verify-a-record.mjs`: build, fingerprint, sign, trust and verify a record from scratch, with a test key made at run time.
- `06-command-line.mjs`: the command-line exit codes, and fingerprinting a key.
- `07-whole-record-coverage.mjs`: what a version 3 signature protects, including a changed `updatedAt` that the fingerprint doesn't catch.
- `08-hybrid-cutover.mjs`: a single-signature record before and after the `hybridRequiredFrom` date.
- `09-unsupported-schema-version.mjs`: a record version other than 3 is refused, not guessed at.

Each example exits with `0` when it behaves as described, so they all run in CI.

## Testing

```sh
npm test
```

Run the tests on Node 24. On Node 22, or any version without ML-DSA-65 support, the post-quantum tests are skipped. Test keys are made at run time, labelled "TEST KEY - NOT FOR PRODUCTION", and never saved to disk.

The tests cover the whole-record fingerprint and signatures, single and hybrid signatures, the cutover date, the trust rules, the removed legacy settings, the correspondence report, the quick start, the test vectors and the command-line exit codes. Each area has its own file under `test/`.

Records from parmana-core are tested in `test/parmana-core-records.test.mjs` and `python/tests/test_parmana_core_records.py`. They use `test/vectors/parmana-core-generated/cases.json`: 16 cases built from two records made with parmana-core's signing code, including tampered copies and edited trust files. Both the JavaScript and Python versions must agree on every case. The quick-start record in `python/README.md` is tested in `test/quickstart.test.mjs` and `python/tests/test_quickstart.py`.

## Limits

- The verifier can only show that a record was signed by the key you saved. It can't show that the key belongs to Parmana. That depends on how you got the key and checked its fingerprint.
- Every top-level field except `signatures`, `schemaVersion`, `verifications` and `receipts` is covered by the signatures. `verifications` and `receipts` are added after signing, so they are not covered.
- An embedded execution authorization must verify. If the record embeds one whose signature fails, the record is refused and `checks.authorization` is `false`. A record with no authorization is not refused: core leaves it out for a transaction that never executed, and `checks.authorization` is `null`. A version 2 authorization is also refused when a key that was valid at `authorizedAt` did not sign it (the downgrade guard, D30).
- The `trustRecordHash` covers six core fields. The signatures cover the whole record, so a change outside those six fields, such as `updatedAt`, is caught by the signatures alone.
- In single mode, a record has one signature, and the verifier can't tell that a second one was expected. Set `hybridRequiredFrom` in the trust file to require both from a given date. Records created before that date are still accepted with one valid signature.
- The date window is checked against the record's `createdAt`, not the time it was actually signed. A record with a false `createdAt` is checked against the window for that false date.
- Keys must be kept current. The verifier doesn't know about key changes or revocations you haven't written into the trust file.
- It doesn't check the policy the record cites, the logic of the approval decision, or the state of any connected business system.
- For policy version 2 evidence, `parmana-verify policy-v2` checks the chain and the outcome fingerprint only. It doesn't evaluate the decisions in it.
- It doesn't confirm that the action in the record was actually carried out.
- The records in `test/vectors/` were produced by Parmana's signing code and are test material only. They show that the checks agree with that code. They are not an independent specification.

## Reports and evidence

Each report is listed once, here. Start with the question you have.

**Test results**

- **Automated runs:** the [CI workflow](https://github.com/pavancharak/parmana-verifier/actions/workflows/ci.yml) runs the tests and examples on every push. The [Python workflow](https://github.com/pavancharak/parmana-verifier/actions/workflows/python.yml) runs the Python tests.
- **Test suite:** what it covers, and how to run it on Node 24, is under [Testing](#testing).
- **Test vectors:** labelled test records and keys, in [test/vectors/](test/vectors/README.md). For tests only, not for production.
- **Examples:** nine runnable examples that check their own behaviour, run by `npm run examples`. See [Examples](#examples).

**Security**

- **Security review scope:** [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) is written for an outside reviewer. It covers what the verifier claims, what to examine, and its known limits.
- **Security policy:** [SECURITY.md](SECURITY.md) explains how to report a problem privately.

**Releases**

- **Current version:** `@parmana/verifier` 6.0.10 on npm (published 1 January 2027). Earlier: 6.0.0 on 4 December 2026 and 5.0.0 on 21 November 2026. The Python package in the repository is at 6.0.10.
- **Changelog:** [CHANGELOG.md](CHANGELOG.md) lists every change to the record formats and the command-line tool.
- **Release process:** [RELEASING.md](RELEASING.md) describes how a release is built, checked and published.

---

## Read the Parmana blog

The [Parmana blog](https://blog.parmanasystems.com) explains how the verifier fits into the wider product, in plain terms. Pick the post for your role:

- **Auditors and risk teams:** [Check a record offline, without trusting us](https://blog.parmanasystems.com/2026/10/25/check-a-record-offline/). How to verify a signed record with only a file and a trust file, and what the check doesn't cover.
- **Engineers:** [Run the checks in an afternoon](https://blog.parmanasystems.com/2026/10/25/run-the-checks-in-an-afternoon/). Build, test and verify a record from source.
- **Anyone who wants the honest picture:** [Lessons from the limits we still have](https://blog.parmanasystems.com/2026/10/25/lessons-from-the-limits-we-still-have/). What we got wrong, and what remains open.

New posts come out regularly, so check the blog for updates.

## Status

The current release is version 6.0.10, published 1 January 2027 on npm. The Python package in `python/pyproject.toml` is also at 6.0.10. Each change to the record formats or the command-line tool is listed in [CHANGELOG.md](CHANGELOG.md). Changes after 6.0.10 are under `[Unreleased]` there, which is empty at present. The check of an embedded execution authorization (D29) is in 6.0.6 and later.

On 29 October 2026, on Node 24.22.1 and Windows PowerShell, the two quick-start commands above gave the output shown, with exit codes `0` and `1`. The release process builds the packages, records their fingerprints, and attaches build provenance. See [RELEASING.md](RELEASING.md) for the steps.

What this version doesn't do is listed under [Limits](#limits).

## Repository layout

| Path        | Contents                                                              |
| ----------- | --------------------------------------------------------------------- |
| `bin/`      | The `parmana-verify` command-line entry point                         |
| `src/`      | The checks: canonical JSON, fingerprints, signatures, trust rules     |
| `test/`     | The test suite, and `test/vectors/`, the labelled test records        |
| `examples/` | Nine runnable examples, run by `npm run examples`                     |
| `docs/`     | `FORMAT.md` (input and output rules) and `SECURITY-REVIEW.md`         |
| `reports/`  | Pointer to the reports index in this README (see Reports and evidence) |

## Security

Don't open a public issue for a security problem. Report it privately through GitHub: open the **Security** tab and choose **Report a vulnerability**. See [SECURITY.md](SECURITY.md). The scope for an outside review is in [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request. Run `npm test` on Node 24 first. Every commit needs a `Signed-off-by` line (`git commit -s`), which certifies the [Developer Certificate of Origin](https://developercertificate.org). Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
