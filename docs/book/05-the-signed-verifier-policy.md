# Chapter 5: The signed verifier policy


### 5.1 The problem

Before this work, each verifier decided which signatures a record needed from the record itself. The cutover was only applied if the caller passed it. The cutover was compared with `createdAt`, a signed field a holder can set. The rule belonged with the verifier, not the record.

### 5.2 What it is

A policy file says which signatures a record must carry, and from which date. Each phase lists the required algorithms and the allowed algorithms, from a `validFrom` time. The policy is signed by the owner's key. The verifier takes that key from its own configuration, never from the policy file.

Format:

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

### 5.3 The rules, as built

Policy check. A policy is refused unless: it is an object; an owner key is configured; the signature is an Ed25519 signature that verifies over the canonical JSON without the `signature` field; `policyVersion` is 1; `schemaVersion` is 3; `phases` is non-empty; each `validFrom` is a UTC time ending in `Z` and later than the one before; and each phase's required algorithms are in its allowed list.

Judging a record, when a verified policy is given. An unverified policy is refused. A record whose `createdAt` cannot be read is refused. The phase in force is the latest whose `validFrom` is at or before `createdAt`; a record created before the first phase is judged by the first phase. Every required algorithm must appear among the record's signatures. No signature may use an algorithm outside the allowed list.

Without a policy, the old cutover rule applies, unchanged.

### 5.4 Decisions made while building

- Records are judged by `createdAt`, not by a timestamp. The design's fail-safe (judge by the latest phase at verification time) would re-judge older records, which the owner ruled out with "No older records".
- Unreadable `createdAt` is refused, not judged by the first phase, because that would fail open.
- A verified policy takes precedence over `hybridRequiredFrom`.
- The CLI accepts a policy as an option. Refusing records without one would break existing callers, so that is not done.

### 5.5 Where it is used

- Library: `verifyExecutionTrustRecord(record, keys, { verifiedPolicy })` in TypeScript, `verify_execution_trust_record(..., verified_policy=...)` in Python.
- CLI: `--policy` and `--policy-key`, given together. A policy that does not verify exits with 2. With a policy, the trust file's `hybridRequiredFrom` is ignored and a warning says so.
