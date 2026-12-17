# Operating modes: which trust policy to use

The verifier reads its policy from the trust file, never from environment variables. A policy is fixed and reviewable, and a change to it shows up in review. This page says which policy to use for each state of a parmana-core deployment, and how to move between them.

Every record is schema version 3 (decision D24) and names its hash as `sha256` (decision D28). The only policy choices are whether one signature is enough, and from when two are required. The tests for both are in `test/operating-modes.test.mjs` and `test/whole-record.test.mjs`.

## The two policies

**1. Single mode.** For a deployment that runs `CRYPTO_MODE=single`. Its records carry one signature, for the configured algorithm (Ed25519 or ML-DSA-65). The trust file lists that key and no cutover:

```json
{
  "keys": [ ... ]
}
```

A record is valid when its hash matches and its one signature verifies over the whole record. Nothing in the record says that a second signature was expected, so this policy gives the assurance of one signature. Say so to anyone who relies on the result.

**2. Hybrid with a cutover.** For a deployment that runs `CRYPTO_MODE=hybrid`. Set the cutover to the moment hybrid signing started:

```json
{
  "keys": [ ... ],
  "hybridRequiredFrom": "2026-11-21T00:00:00Z"
}
```

A record created at or after the cutover must carry both signatures (Ed25519 and ML-DSA-65). A record created before it is accepted with one valid signature, so single-mode records from before the switch keep verifying. That holds only if the ML-DSA key was not valid before the switch; see the downgrade guard below.

## Retiring an algorithm

A trust file can keep an old key so that records signed under it keep verifying, and stop trusting it from a dated instant. Each key has a window: `validFrom` (inclusive) and `validUntil` (exclusive, or omitted for no end).

- **Retire a key:** set its `validUntil` to the retirement instant. Records created at or after it are refused under that key. Records before it keep verifying.
- **Introduce a key:** set its `validFrom` to the instant it is first used to sign, not earlier.
- **Compromise:** set `compromised: true`. Its signatures are refused for every record.

The downgrade guard (FORMAT.md, "Downgrade guard") applies to every key valid at a record's `createdAt`. So while a key is in its window, every record it covers needs that key's signature as well. If a key is listed with an open window from an earlier date and signs nothing, every later record of the other algorithm is refused. Set the windows to the real period of use.

**Trust file signing:** the trust file is trusted only with a detached Ed25519 signature (`trust.json.sig`) that verifies against the anchor given with `--trust-anchor`. See the README, "Trust file signing". The anchor is supplied on the command line, not from the trust file, so the file alone cannot change which keys are trusted.

## Removed flags

Earlier verifier versions had `allowLegacyOnly` and `allowLegacyV2` in the trust file. Decision D24 removed them: schema version 2 records and records with no hybrid envelope are no longer accepted by any setting. A trust file that still sets either flag is refused with exit code `2`, and the error names the flag. Remove the flag from the file.

## Moving from single mode to hybrid

1. **Deploy the trust file first.** Set `hybridRequiredFrom` to the moment hybrid signing starts in the core, not earlier. A cutover earlier than that would refuse single-mode records created in between, which are valid.
2. **Turn on hybrid in the core** (`CRYPTO_MODE=hybrid` and its key settings), at or after the cutover instant.
3. **Check the new records.** A record created after the cutover should show `valid: true` with `checks.signatures: true`, and it has two entries in `signatures`. If it is refused with "must carry both hybrid signatures", the core is still signing one entry: stop and check the core's configuration.

## Signed policy (optional)

A signed policy file replaces `hybridRequiredFrom` as the way to say which signatures are required, and from when. Pass it with `--policy` and `--policy-key`:

```
parmana-verify <proof.json> <trust.json> --trust-anchor <trust-anchor.pem> --policy <policy.json> --policy-key <owner-policy-key.pem>
```

- The policy must be signed with the owner policy key, which the verifier reads from its own configuration. A policy that does not verify stops the run with exit `2`.
- The phase in force at each record's `createdAt` decides which algorithms are required and which are allowed. A record created before a stricter phase is judged by the phase in force at its creation, and is not re-judged by the stricter one.
- With a policy, the trust file's `hybridRequiredFrom` is ignored, and the CLI prints a warning when it is set. Remove it from the trust file once the policy is in use.
- The format is in FORMAT.md, "Verifier policy file".

To make a policy, write the unsigned JSON (`policyVersion`, `schemaVersion`, `phases`, `timestamp`), then sign it with the owner's key using `parmana-policy`. The README, "Signing a policy", shows both signing paths: a hardware token (`payload`, then `attach`) and a key file (test use only). Check the result with `parmana-policy check`.

The bundled owner key is a sample. Replace it before using a policy in production (see `config/README.md`). Do not trust a policy signed with the sample key.

Known limit: `createdAt` is signed by the record holder, so a record can claim an earlier date. A policy does not stop that until a trusted timestamp is in place.

## Checking what a deployment runs

The core logs its effective settings once at startup, in the line `effective_crypto_config`. That line shows whether the deployment runs single or hybrid, so you can choose the policy to match. The core's `docs/developer-portal/security/key-management.md` explains where to find it.
