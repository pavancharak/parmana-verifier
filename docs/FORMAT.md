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

The file may also have a `sources` array (decision D40), the keys that business source answers may be signed with. Each entry has the same fields as `keys`, and a `source` name. See the section on source answers.

The file may also have an `approvers` array (decision D39). It lists the keys that approvals embedded in a record may be signed with. Each entry has `approverId`, `keyId` (unique together), `algorithm` (`ed25519` or `ml-dsa-65`), `publicKeyPem`, `capabilities` (the actions the approver may grant), and optionally `validFrom`, `validUntil` (the same window rules as `keys`) and `revoked` (`true` or `false`, default `false`). If omitted, no approver is trusted, so a record that embeds an approval is refused. The trust file's own signature covers the section.

The fields `allowLegacyOnly` and `allowLegacyV2` were removed under decision D24. A trust file that still sets either one is rejected as a read error (exit code 2), so an old file cannot silently change what is accepted. Remove them.

A file that breaks any of these rules is rejected as a read error (exit code 2).

## Result (standard output)

The command prints one line of JSON:

```json
{"valid":true,"errors":[],"checks":{"trustRecordHash":true,"signatures":true,"authorization":null,"approvals":null},"trustSigned":false,"correspondence":{"status":"not_checked","executions":[]}}
```

- `valid`: `true` only if every check that ran passed.
- `errors`: a list of plain-text reasons, empty when valid.
- `checks.trustRecordHash`: whether the hash matched the six canonical fields.
- `checks.signatures`: whether the `signatures` array passed the rules in [Hybrid signatures](#hybrid-signatures), including the cutover.
- `checks.authorization`: whether the embedded execution authorization's own signature verifies. `true` or `false` when the record embeds one; `null` when it has none. See [Execution authorization](#execution-authorization-d29).
- `checks.approvals`: whether every approval the record embeds verifies against the record's own intent and the trust file's `approvers`. `true` or `false` when the record embeds approvals; `null` when it has none. See [Approvals in a record](#approvals-in-a-record-d39).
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

## Approvals in a record (D39)

A trust record may embed the signed approvals its action relied on, in `approvals`. The whole-record signatures cover this field, so an approval cannot be swapped or stripped without breaking them.

Each embedded approval must verify, or the record is refused, and the reason is listed as `approval: ...`:

- its keys are in the trust file's `approvers`, and were valid when the record was created (`createdAt`): inside their window, and not revoked;
- its signatures verify, and each names the algorithm of its key's own type (the downgrade guard);
- its capability is the record's `transaction.intent.action`, the approver may grant it, and its request digest matches the record's intent (`action`, `target`, `parameters`).

The resource and the scope are not checked for a record, because the record does not hold the policy that names them. The nonce is not consumed, because a record check is not a use of the approval. A record with no `approvals` is not refused, and `checks.approvals` is `null`.

Node: `verifyExecutionTrustRecord(record, keys, { approvers })`. Python: `verify_execution_trust_record(record, keys, hybrid_required_from, approvers)`. The CLI reads `approvers` from the trust file.

## Source answers and step-up authorizations (D40)

**Source answers.** An authorization's business condition may carry the source's own signed answer, in `sourceAnswer`: `{ answer, signatures }`. The answer is the object the business source signed, and each signature entry names its algorithm and the key id it was made with. The authorization is signed with the condition, so the answer is covered by Parmana's signature too.

The trust file's optional `sources` array lists the keys these answers may be signed with. Each entry has the fields of a `keys` entry, plus `source`: the name of the business source the key belongs to. A source answer is accepted only when:

- the answer is `observed`, and its `signalKey`, `claim`, `source` and `subject` are the condition's;
- the condition's `value` is the answered value, in canonical form;
- the condition does not outlive the answer's `validUntil`, when the answer gives one;
- every signature entry is a key registered for the answer's `source`, verifies over the canonical answer, and was valid at the answer's `observedAt`;
- every key registered for that source and valid at `observedAt` signed it (the downgrade guard, applied per source).

A record whose authorization carries a `sourceAnswer` that fails is refused, and the reason is listed as `source answer: ...`. A record with a `sourceAnswer` and no `sources` section is refused, because the answer cannot be checked. A business condition without `sourceAnswer` is not checked, and is covered only by the authorization's signature. `checks.sourceAnswers` is `null` when no condition carries one.

Node: `verifyBusinessConditions(conditions, sources)` and `verifySourceAnswer(condition, sources)`. Python: `verify_business_conditions(conditions, sources)`. The CLI reads `sources` from the trust file.

**Policy change approvals.** A policy change approval record carries the checker's step-up authorization it was approved with, in `stepUpAuthorization`, version 1 or version 2. The record's signature covers it. `verifyPolicyChangeApproval(record, keys, approvers)` (Node) and `verify_policy_change_approval(record, keys, approvers)` (Python) check:

- Parmana's signature over the record's signed fields, under a trusted key (the `keys` section);
- the step-up authorization names the record's `pendingPolicyChangeId` and the action `approve`;
- the record's `approverKeyId` (the SHA-256 of the approver's SPKI DER) names a key in `approvers`, and that key signed the authorization, with each entry verified over the canonical payload;
- the authorization was made no later than the approval, and had not expired when it was recorded.

The step-up nonce is single-use across records, so it is reported in `notChecked` and not consumed. A record with no `stepUpAuthorization` (written before D40) is reported with `checks.stepUpAuthorization` set to `null`, not refused.

## Approvals (standalone)

`verifyApprovalSignature(approval, issuers, { now, request, nonceStore })` (Node) and `verify_approval_signature(approval, issuers, now=, request=, nonce_store=)` (Python) check an Approval Artifact offline. Both versions are checked, as parmana-core's ApprovalVerifier checks them:

- version 3 carries a `signatures` array, one entry per approver key; version 2 carries one `signature`, verified with the key the payload's issuer names;
- each signature resolves to its approver's key in `issuers`, a snapshot you supply: `approverId`, `keyId`, `algorithm`, `publicKeyPem`, and optionally `revoked` and `capabilities`;
- each signature names the algorithm of its key's own type (`ed25519` or `ml-dsa-65`), and verifies over the canonical bytes of the payload;
- the approval has not expired at `now` (strict, as in core);
- with `request`: the capability and resource match, the issuer may grant the capability, the request digest matches the request facts, and the scope is satisfied;
- with `nonceStore`: the nonce is consumed, but only when every other check has passed, so a refused request does not use up its approval. `MemoryNonceStore` is provided. Without a store, `notChecked` lists `nonce`, because a single-use check needs a store that remembers past uses.

The result lists `checks`, `errors` and `notChecked`. A payload version other than 2 or 3 is refused.

A trust record does not embed an approval, so this check does not change a record's `valid`. Whether a failing approval should refuse a record is a decision still open (see `REMAINING-WORK.md`).

Still not checked offline by this verifier: step-up authorizations and source answers.
