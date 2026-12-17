# Input and output format

This document specifies what the verifier reads and writes. Anything it doesn't describe here is not checked.

The verifier accepts Execution Trust Records of schema version 3 only (decision D24). Schema version 2 and unversioned records are refused, and the legacy top-level `signature` field is no longer read. There is no migration path for records of an earlier version: no customers or vendors received them.

## Terms

- **Execution Trust Record:** the JSON record produced by Parmana for one executed or refused action. The verifier reads the file named `proof.json` in the examples.
- **Trust set:** the JSON file listing the public keys you accept, each pinned by fingerprint.
- **Canonical bytes:** the bytes that a hash or signature is computed over. They're produced from JSON by sorting object keys by code unit, keeping array order, and encoding the result as UTF-8 with no extra whitespace. Two JSON files that differ only in whitespace or key order produce the same canonical bytes.
- **SPKI DER:** the standard binary encoding of a public key (SubjectPublicKeyInfo). A PEM public key is this encoding in base64 between `BEGIN PUBLIC KEY` lines.
- **Fingerprint:** `sha256:` followed by the SHA-256 of a key's SPKI DER, as 64 lowercase hex digits.
- **Commitment:** a signature over a short fixed-size digest of a large message, used only for Ed25519 (see Algorithms).

## Execution Trust Record (`proof.json`)

The verifier uses these fields:

| Field | Required | Meaning |
|---|---|---|
| `trustRecordId`, `businessTransactionId`, `transaction`, `authorization`, `executions`, `createdAt` | Yes (the hash covers them) | The six canonical fields. A field that is absent is left out of the canonical bytes. |
| `trustRecordHash` | Yes | Lowercase hex SHA-256 of the canonical bytes of the six fields above. |
| `schemaVersion` | Yes | Must be `3`. Any other value, or no value, makes the record invalid before any signature is read. |
| `signatures` | Yes | An array of one or two signature entries, described below. The signatures cover the whole record. |
| `updatedAt` | No | Covered by the signatures, not by `trustRecordHash`. |
| `createdAt` | Yes | An ISO 8601 timestamp. It must parse, and it decides which trust-set validity window applies. |

A signature entry is an object with:

- `algorithm`: `ed25519` or `ml-dsa-65`.
- `keyId`: the trust-set key to use.
- `signature`: base64 text of the signature. The older field name `value` is not read.

## Trust set (`trust.json`)

The file is an object with a `keys` array. Each entry has:

| Field | Required | Rule |
|---|---|---|
| `keyId` | Yes | Non-empty, unique within the file. |
| `algorithm` | Yes | `ed25519` or `ml-dsa-65`. |
| `publicKeyPem` | Yes | A PEM public key. |
| `fingerprint` | Yes | `sha256:` plus 64 lowercase hex digits, equal to the key's fingerprint. |
| `validFrom` | Yes | An ISO 8601 timestamp. The window includes this instant. |
| `validUntil` | No | An ISO 8601 timestamp, or `null`. If omitted or `null`, the window has no end. The window excludes this instant. |
| `compromised` | No | `true` or `false`. If omitted, it is `false`. |

The file may also set one optional top-level field:

| Field | Required | Rule |
|---|---|---|
| `hybridRequiredFrom` | No | An ISO 8601 UTC timestamp ending in `Z` (the cutover, ADR-0016). A record whose `createdAt` is at or after this instant must carry two signature entries. If omitted or `null`, no cutover applies, and one valid entry is enough. |

The fields `allowLegacyOnly` and `allowLegacyV2` were removed under decision D24. A trust file that still sets either one is rejected as a read error (exit code 2), so an old file cannot silently change what is accepted. Remove them.

A file that breaks any of these rules is rejected as a read error (exit code 2).

## Result (standard output)

The command prints one line of JSON:

```json
{"valid":true,"errors":[],"checks":{"trustRecordHash":true,"signatures":true,"authorization":null},"trustSigned":false,"correspondence":{"status":"not_checked","executions":[]}}
```

- `valid`: `true` only if every check that ran passed.
- `errors`: a list of plain-text reasons, empty when valid.
- `checks.trustRecordHash`: whether the hash matched the six canonical fields.
- `checks.signatures`: whether the `signatures` array passed the rules in [Hybrid signatures](#hybrid-signatures), including the cutover.
- `checks.authorization`: whether the embedded execution authorization's own signature verifies. `true` or `false` when the record embeds one; `null` when it has none. See [Execution authorization](#execution-authorization-d29).
- `correspondence`: a separate report on whether what was dispatched is what was authorized. It does not change `valid` or the exit code. It is reported only for a record that verifies: for any other record its status is `not_checked`, so it never shows `passed` for a refused record. See the README.

If the record is not a JSON object, the result is `{"valid":false,"errors":["record must be a JSON object"],"checks":{}}`.

Exit codes: `0` valid, `1` invalid, `2` usage error, missing file, invalid JSON or trust set, or a trust file that sets a removed legacy flag.

## What a signature covers

Every top-level field is covered by the signatures except `signatures`, `schemaVersion`, `verifications` and `receipts`. `verifications` and `receipts` are attached after signing, and each receipt carries its own signature, which this verifier does not check. The schema version is covered as well.

So a change to any covered field, including `updatedAt`, makes the signatures fail, even when `trustRecordHash` still matches. A field added after signing (not `verifications` or `receipts`) fails the signatures too.

`trustRecordHash` covers only the six canonical fields. The signatures are the check that covers the rest of the record.

## Hybrid signatures

The `signatures` array must satisfy these rules:

- It has one or two entries. Single mode uses one entry; hybrid uses two.
- No algorithm appears twice.
- Each entry is verified over the same message: every top-level field except `signatures`, `schemaVersion`, `verifications` and `receipts`, plus `schemaVersion` (as `3`).
- An entry whose `keyId` names a key of a different algorithm is refused.
- Both entries must verify when there are two. One valid entry is never enough for a two-entry record.

With a cutover (`hybridRequiredFrom`), a record created at or after the instant must have two entries. The cutover instant is inclusive. A record created before it may have one valid entry.

## Downgrade guard (decision D30)

The `signatures` array is not itself covered by the signatures, so an entry could be removed without breaking the others. To prevent that, every key in the trust file that was **valid at the record's `createdAt`** must have signed the record. A key is valid at `createdAt` when it is not marked `compromised` and `createdAt` is inside its window (`validFrom` inclusive, `validUntil` exclusive). A record without the signature of such a key is refused, whatever the other entries say.

A compromised key is not required to sign. Its signatures are refused anyway.

Consequence for trust files: a key that was not yet in use at a record's creation must have a `validFrom` no earlier than its first use. Otherwise every record created since then needs its signature. See `OPERATING-MODES.md`, "Retiring an algorithm".

Any failure makes the record invalid.

## Verifier policy file (`--policy`, `--policy-key`)

A policy file says which signatures a record must carry, and from which date. It is the successor to the trust file's `hybridRequiredFrom`, which is ignored when a policy is given.

```json
{
  "policyVersion": 1,
  "schemaVersion": 3,
  "phases": [
    {
      "validFrom": "2026-12-01T00:00:00Z",
      "requiredAlgorithms": ["ed25519"],
      "allowedAlgorithms": ["ed25519", "ml-dsa-65"]
    }
  ],
  "timestamp": { "required": false, "trustedAuthorityCertificateSha256": null },
  "signature": { "algorithm": "ed25519", "keyId": "owner-policy-key", "value": "<base64>" }
}
```

- **Signature.** The `signature` value is an Ed25519 signature over the canonical JSON of the policy without its `signature` field. The verifier checks it with the owner policy key from its own configuration (`--policy-key`), never a key named in the policy file. With no owner key, the policy is refused.
- **Version.** `policyVersion` must be `1` and `schemaVersion` must be `3`. Anything else is refused.
- **Phases.** `phases` is a non-empty list, oldest first. Each `validFrom` is a UTC timestamp ending in `Z`, and each one is later than the one before. `requiredAlgorithms` must be a subset of `allowedAlgorithms`. Phases only move forward.
- **Judging a record.** The phase in force is the latest one whose `validFrom` is at or before the record's `createdAt`. A record created before the first phase is judged by the first phase. Every algorithm in `requiredAlgorithms` must appear among the record's signatures, and no signature may use an algorithm outside `allowedAlgorithms`. A record whose `createdAt` cannot be read is refused. The record cannot change its own required set.
- **Signing.** The owner signs the canonical JSON of the policy without its `signature` field. `parmana-policy payload` prints those bytes as base64, for a hardware token. `parmana-policy attach` adds the resulting signature and checks it. `parmana-policy sign` signs with a key file, and only when that key is the owner's pair. The owner's private key stays on the token.
- **Limit.** `createdAt` is signed by the record holder, so the phase is only as reliable as that field. See the README, "Signed policy (optional)".

## Algorithms

- **`ed25519`:** Ed25519 keys. The signed message is the canonical message. For messages longer than 4,096 bytes, the verifier also accepts a commitment: the signed message is the prefix `PARMANA-ED25519-LARGE-MESSAGE-V1` followed by a zero byte, then the SHA-512 digest of the message. A raw signature over a large message is also accepted. A commitment over a small message is refused.
- **`ml-dsa-65`:** ML-DSA-65 keys. Raw signatures only, with no commitment. It needs Node.js 24 or newer with OpenSSL 3.5 or newer. On an older runtime, a record with a `ml-dsa-65` entry is reported as invalid with the reason "needs Node 24 or later".

## Trust rules

For a signature to be accepted, all of these must hold:

- The `keyId` exists in the trust set.
- The entry's `algorithm` matches the trust entry's `algorithm`.
- The trust entry is not `compromised`.
- The record's `createdAt` is at or after `validFrom` and before `validUntil`, when set.
- The PEM key's fingerprint equals the pinned `fingerprint`.
- The PEM key's type matches the algorithm.

A record whose `createdAt` is at or after the trust file's `hybridRequiredFrom` is also invalid unless it has two valid entries. The instant itself is included in the requirement.

## Policy version 2 evidence (`parmana-verify policy-v2 <evidence.json>`)

The input is an object with a `records` list, the decision records in order, and optionally an `outcome`, a finished review.

- **Evidence record:** `hash` is the lowercase hex SHA-256 of the canonical bytes of the record with `hash` set to `""`. `prevHash` is the `hash` of the record before it, or `"genesis"` for the first.
- **Review outcome:** `outcomeHash` is the lowercase hex SHA-256 of the canonical bytes of `reviewId`, `outcome`, `decidedBy`, `digest`, `at` and `decisionRecord`. `decisionRecord` names the decision it finished, by `recordId` and `hash`. If the chain is given, that record must be in it, with the same hash.

The output is one line of JSON. `valid` is true only if the chain and the outcome, when present, are valid. Exit codes are as for `verify`.

These checks do not evaluate a policy, do not confirm a source's answer, and do not confirm that anything was released.

## Execution authorization (D29)

A record can embed the execution authorization that core issued for the transaction. The record's signatures cover the authorization as a field, but the authorization has its own signature, and the verifier checks that too.

- Version 1 authorizations carry `keyId`, `algorithm` and `signature` on the envelope, beside `payload`. The key is selected by `keyId` and must be trusted for that algorithm.
- Version 2 authorizations carry a `signatures` array of entries, as a trust record does. Every entry is verified under its trusted key.
- Both sign the canonical bytes of `payload`. Each key must be trusted, not compromised, inside its validity window at `authorizedAt`, and match its pinned fingerprint.
- Version 2 applies the downgrade guard (decision D30): every trusted key valid at `authorizedAt` must have signed. Version 1 has one signature by design and gets no guard.

The record verdict depends on this check:

- An embedded authorization that fails refuses the record, and the reason is listed as `authorization: ...`.
- A record with no authorization is not refused. Core leaves the field out for a transaction that never reached execution, so `checks.authorization` is `null`.

The check is also exported on its own as `verifyAuthorizationSignature` (Node) and `verify_authorization_signature` (Python).

Not checked offline by this verifier: approvals, step-up authorizations and source answers.
