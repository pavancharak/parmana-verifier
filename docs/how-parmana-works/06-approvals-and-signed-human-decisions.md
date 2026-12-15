# Chapter 6: Approvals that need a signed human decision

Some decisions in Parmana cannot be made by a bearer token alone. A person has to sign. This chapter covers the three places where that happens, what each signature covers, and what each one does not prove.

There are two kinds of signed human decision:

1. **Approvals of an action.** An approver signs a bounded fact about one request. The signed approval becomes part of the release (chapter 5).
2. **Approvals of a change.** A checker signs to approve or reject a proposed change to policy, to approver keys, or to external connector registrations. This is maker-checker.

A third, smaller case is the operator resolution of an Execution Intent (section 6).

## 1. Why a token is not enough

Chapter 4 explains that a caller's bearer token is checked against a hash and its allowed lists. A stolen token would pass that check. The signed decisions in this chapter exist so that a stolen token cannot approve anything. The approver or checker must also hold a private key that the token does not reveal. The approval and change paths described below rely on this.

## 2. Approvals of an action

### 2.1 Who signs

An approver is a person, or a service the person controls, with an Ed25519 key. Its public key is registered as an approver key. There are two ways to register one:

- **In code.** `packages/api/src/bootstrap/codeApprovalIssuers.ts` lists approvers, with their `approverId`, `keyId`, public key PEM, `revoked` flag and `capabilities`. The entry is reviewed like any other code.
- **Through maker-checker.** A proposal adds the key to the `approval_issuers` table, with `approverId`, `keyId`, the PEM, and the capabilities. It takes effect only when a different person approves it with a step-up signature (section 3). Nothing is deleted. Revoking a key refuses every approval it ever signed.

The approver's capabilities matter. An approver key that is granted `erp:create-invoice` cannot approve a payment. A key with an empty list grants nothing (G-50).

The code does not require a hardware key. How the approver keeps the private key is the approver's decision. The public key is all Parmana holds.

### 2.2 What an approval covers

An approval is an `ApprovalPayload` (`packages/shared/src/domain/approval-artifact.ts`). The fields that do the binding are:

| Field | What it binds |
|---|---|
| `capability` | The exact capability, such as `hubspot:deal-update`. Prevents capability substitution. |
| `resourceId` | The exact business object, in the same identifier form the capability uses. Not a pattern. |
| `requestDigest` | SHA-256 of the canonical full request the approver reviewed: the action, the target and every parameter. Changing any of them breaks the approval. |
| `scope` | One fact, with a comparator (`eq`, `lte`, `gte`, `lt`, `gt` or `between`) and a value. An approval is never "everything about this request is fine." |
| `issuedAt`, `expiresAt` | When it was granted, and when it stops being valid. `expiresAt` is required. |
| `nonce` | A single-use value. |

The payload has a `version`. Version 2 has one signature. Version 3 has a `signatures` array, one entry per approver key, and every key must grant the capability. Verifiers reject any other version before they check the signature.

Policy version 2 uses a related but separate approval, in `packages/policy/src/v2/approvals.ts`. The approver is shown the whole request, with the value of each fact and where it came from, and confirms after reading. The signature covers a digest of exactly what was shown. An approval is valid for at most 60 minutes (`MAX_APPROVAL_VALIDITY_MINUTES`).

### 2.3 How an approval is verified

`ApprovalVerifier` (`packages/approval/src/ApprovalVerifier.ts`) runs the checks in this order. Each result is reported separately, so a rejection says which check failed.

1. The version is supported.
2. The approval has not expired.
3. The capability matches the request's action.
4. The issuer is granted that capability (G-50).
5. The `resourceId` matches the request.
6. The `requestDigest` equals the digest the verifier computes from the request. The verifier computes it itself, and does not trust a value in the artifact.
7. The scope names the fact being checked, and the requested value satisfies the scope.
8. For version 3, every key is valid at the time of signing. This uses the key-validity file (D30).
9. The nonce has not been used before.

The nonce is checked last, and it is the only step with a side effect. An approval rejected on any earlier ground keeps its nonce, so a legitimate retry still works. This is the same discipline chapter 4 describes for the caller's request.

### 2.4 Where an approval goes

An approval reaches the release through the request's signals. Parmana does not take it on the caller's word. The gateway reads the approvals from the request's signals only after `signalsStillCurrent` is true (`releaseApprovals`, in `packages/execution-gateway/src/ExecutionGateway.ts`). Each approval it reads becomes an entry in `approvedBy` of the release (chapter 5). If the signals are no longer current, the release carries no approvals.

What happens when a policy needs an approval and none is present, as the code does it:

1. **The policy must test an approval.** `PolicyValidator` (`packages/policy/src/PolicyValidator.ts`) requires every `approve` rule to test an approval signal with `is_true`, either as the whole condition or directly inside the top-level `all`. A policy that breaks this fails to load, so every request under it is refused.
2. **No approval, no match.** The caller sets the approval signal to `true` only if it means to supply an approval. If the signal is absent or not `true`, the `approve` rule does not match. The engine falls through to `no_rule_matched`, and the outcome is `REJECT` (`packages/policy/src/PolicyEngine.ts`, around line 148; any outcome other than `APPROVE` maps to `REJECT`).
3. **A signal set to `true` with no usable artifact is refused.** `ApprovalSignalVerifier` (`packages/approval/src/ApprovalSignalVerifier.ts`) reads the artifact from the signal the declaration names, by default the approval artifact signal. If that is not an approval-shaped object, the signal is refused. If a required resource or value path is missing, the violation says `missing: <path>`. A replayed approval is refused with the reason "the signed approval has already been used".
4. **A runtime guard.** If no signal verifier is configured, an `approve` outcome becomes `REJECT` with the rule `approval-verifier-not-configured`, because the approval could not be checked (`packages/runtime/src/RuntimeEngine.ts`, around line 761).
5. **The approver is told.** When a refused request would have been approved had its approval signals been `true`, the runtime sends an `approval.needed` event to the configured notifiers. `findNeededApprovals` (`packages/runtime/src/ApprovalNeededNotifier.ts`) decides this by re-evaluating the policy with the approval signals set to `true`.

So the refusal a caller sees is `REJECT` with reason `no_rule_matched`, and the approver gets a separate notice. I did not trace how the HTTP layer turns that outcome into a status code, so this chapter does not state one.

ADR-0013 states the rule that every policy now needs a signed approval for the action it governs, and the validator enforces that rule as described above.

### 2.5 What an approval does not prove

- It proves that a key registered for the capability signed these bytes, before the expiry, once.
- It does not prove that the approver read the request, unless the approver used the policy v2 flow that shows the full view.
- It does not prove the approver is a particular person. That is decided by who registered the key and who controls it.

## 3. Approvals of a change (maker-checker)

Some changes take effect only after a second person approves them. The changes covered are:

- a policy change, as a pending policy change;
- an approver key added or revoked, through `approval_issuers`;
- an external connector registered or revoked, through `external_connectors`.

The rule is the same in each. One person proposes. A different person approves or rejects. The approval is a **step-up** envelope signed by the checker's own key.

### 3.1 The step-up envelope

`PolicyChangeStepUpAuthorizationPayload` (`packages/shared/src/domain/policy-change-step-up-authorization.ts`) has these fields:

- `nonce`: single-use;
- `pendingPolicyChangeId`: the exact change it approves;
- `action`: `approve` or `reject`;
- `authorizedAt` and `expiresAt`.

The envelope carries a signature, a `keyId` and an algorithm, which is always `ed25519` for step-up keys. The checker's public key is read from the checker's own API key entry, never from a field in the request. The checker's key is generated once by `generate-api-key.ts`. It is held by the checker, and it is not derived from or stored with the bearer token.

### 3.2 How the envelope is verified

`PolicyChangeStepUpVerifier` (`packages/api/src/auth/PolicyChangeStepUpVerifier.ts`) checks:

1. The version is supported.
2. The signature verifies over the canonical payload.
3. The envelope has not expired.
4. The envelope was not issued in the future, allowing a small clock skew.
5. `pendingPolicyChangeId` equals the change in the request. An envelope for one change cannot approve another.
6. `action` equals the action in the request. An `approve` envelope cannot reject, or the reverse.
7. The TTL (`expiresAt` minus `authorizedAt`) is within policy. The default maximum is 120 seconds, because a human signs interactively, not in a long-running service.
8. The nonce is unseen. It is checked last, with its own store, separate from the release nonces.

### 3.3 Who may approve

The pending-change routes require a human caller. `isHumanCaller` is checked on the approve and reject endpoints (`packages/api/src/routes/pending-policy-changes.ts`), and the maker may not be the checker. The approver-key and external-connector routes (`packages/api/src/routes/approval-issuers.ts` and `external-connectors.ts`) apply the same rules: human callers only, maker is not checker, and a step-up signature on approve and reject.

So three things must hold for an approval to take effect: the caller's bearer token is valid, the caller is a human, and the caller signs a fresh envelope for this change and this action with their own key. A bearer token alone cannot approve.

## 4. Why the two parts are separate

Section 2 is about approving an action. Section 3 is about approving a change to the rules. They use different types on purpose. The step-up envelope is not an approval artifact, because an approval has a capability, a resource and a bounded scope, and a change to a rule has none of those. Forcing a change through the approval shape would need an invented always-true scope. The verification pattern is shared: a signed payload, a single-use nonce, and the nonce checked last.

## 5. Open decision: maker-checker on the verifier policy

The signed verifier policy in the verifier repository (`docs/SIGNED-POLICY-PROCESS.md`) has a separate open question: whether the owner's policy file needs two signatures, or a process control, to meet maker-checker. That decision is open and is not covered by the code in parmana-core. Do not read this chapter as a statement that the verifier policy is maker-checker enforced.

## 6. Resolving an Execution Intent by hand

Chapter 2 introduced the Execution Intent statuses. When an intent is stuck in `PREPARED` or `ERRORED`, an operator closes it with `POST /execution-intents/{id}/resolve`. The operator states `NOT_EXECUTED` or `EXECUTED` and gives a note. The route requires a human caller.

This resolution is **not tamper-evident**. It is stored in the unsigned status, and ADR-0012 records it as an attributed operator statement. A signed resolution record was considered and not built. An auditor who needs proof must rely on the attribution in the status, and on the record of who the human caller was.

## 7. What this chapter did not cover

- How the release uses the approvals once they are found. Chapter 5 covers the release.
- How the caller's token and allowed lists are checked. Chapter 4 covers them.
- The GitHub OIDC path, which is a separate login option. Chapter 7 covers it.
- The verifier's policy file, which has its own signature and phase rules. The verifier's documents cover it.
