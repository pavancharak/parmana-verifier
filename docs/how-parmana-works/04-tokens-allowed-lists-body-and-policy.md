# Chapter 4: Tokens, allowed lists, the request body and the policy

This chapter fills in three things chapters 1 to 3 left open: how a bearer token is checked, how a caller's allowed lists are set, what the request body must contain, and how the policy is evaluated inside the execute call. Sources are in parmana-core: `packages/api/src/middleware/caller-auth.ts`, `packages/api/src/auth/StaticKeyAuthenticator.ts`, `packages/api/src/bootstrap/createCallerAuthenticator.ts`, `packages/shared/src/config/ApiKeyEntry.ts`, `openapi/openapi.bundled.yaml`, `packages/runtime/src/RuntimeEngine.ts` and `packages/policy/src/PolicyEngine.ts`.

## 1. How a bearer token is checked

1. The middleware reads the `Authorization` header and takes the value after `Bearer `. If there is no such value, the credential is treated as missing.
2. The configured authenticator is asked whether the credential is valid. The static-key authenticator hashes the credential with SHA-256 and compares the hash with each configured entry, using a constant-time comparison. The raw key is never stored.
3. If the hash matches a configured entry, the authenticator checks whether that key has been revoked. A lookup failure counts as revoked, so the request is refused rather than accepted without a check.
4. If the key is valid and not revoked, the caller's identity is attached to the request: its `callerId` and its allowed lists.
5. If the credential is missing or rejected, the request is refused with `401` and a `WWW-Authenticate: Bearer` header. Each refusal is written to the audit log as `caller.rejected`, with the reason `missing credential` or `invalid credential`.

Startup rules: the server refuses to start with no keys configured, unless authentication is explicitly disabled in local development. Authentication can be disabled only when local mode is on and `NODE_ENV` is `test` or `development`. Authentication cannot be disabled in any other environment.

An optional GitHub OIDC authenticator can be placed in front of the static keys. Its details were not read in this pass.

## 2. How a caller's allowed lists are set

The keys are configured in the `PARMANA_API_KEYS` variable, as a JSON array. Each entry holds a `callerId`, a `keyHash` (the SHA-256 of the key, never the key), and optional lists:

- `allowedPrincipalIds`: the principals the caller may assert in `authority.principalId`. If this is not set, the caller may assert only itself, meaning `principalId` must equal `callerId`.
- `allowedCapabilities`: the actions the caller may invoke, named in `intent.action`. If this is not set or empty, the caller may invoke nothing. The literal value `*` grants every capability and must be chosen on purpose.
- `allowedTenantIds`: the tenants the caller may name in `metadata.tenantId`.
- `credentialHolderType`: set by the operator when the key is issued. It records who was given the credential. A key without it is treated as not human.
- `stepUpPublicKey`: used for signed step-up checks. Not covered here.

Several entries may share a `callerId`, which is how keys are rotated. A new hash is added, the old one stays active during migration, and the old entry is removed to revoke it.

These lists are read on each request. The execute route checks them again at release, so a change takes effect on the next call.

## 3. What the request body must contain

The body for `POST /transactions` is described by the schema `transaction-create-request` in the OpenAPI spec. It is the same body that `POST /execute` accepts.

Required fields:

- `businessTransactionId`: a UUID. Anything else is refused with `400`.
- `metadata`: includes `businessTransactionId`, which must equal the top-level value. It may also carry a `tenantId`, `correlationId`, `sourceSystem` and similar fields.
- `authority`: includes `authorityId` and `principalId`. The `principalId` is what the caller asserts.
- `authorization`: includes `authorizationId` and `authorityId`. Its `authorityId` must equal `authority.authorityId`.
- `intent`: includes `intentId`, `action` and `authorizationId`. The `authorizationId` must equal `authorization.authorizationId`, and `action` must not be empty.
- `policy`: includes `name` and `version`. Both must be non-empty.
- `signals`: the facts the policy needs. Each signal must have the type the policy declares for it.

Parmana assigns `status` and `createdAt`, and the client must not supply them. Other objects are passed through as sent, including extra properties. Only the checks above are made at the boundary. The rest is checked by the policy.

The spec contains a sandbox example with a receipt action. The sandbox refuses it without an approval, and an approval is added to `signals` to release it.

## 4. How the policy is evaluated inside the execute call

When a transaction is released, the runtime evaluates the policy named in the transaction. The engine is in `packages/policy/src/PolicyEngine.ts`.

Order of checks:

1. **Signal types.** Every signal must have the type the policy declares. If not, the policy rejects the request before any rule runs. This stops a number sent as text from making a "reject if" rule pass.
2. **Rules, in order.** The rules are checked from the top. The first rule whose condition is true decides the outcome, and its action and reason are returned. Later rules are not checked.
3. **Missing facts.** If a rule's result depends on a signal the request did not send, the request is rejected with the reason "signal(s) ... were not sent". The engine does not skip to a later rule in that case.
4. **No match.** If no rule matches, the outcome is the default for no match. The reason is `no_rule_matched`.

The runtime also runs a probe first when the caller has declared facts. The probe runs with the declared facts and approvals unused. If it does not approve, the request is refused, and the real decision does not consume its approvals. If the decision approves only because of the caller's own declared facts, the policy is run again with those facts removed, and anything not approved is refused. Facts from a trusted source are still resolved inside the decision. This is how declared facts can refuse an action but never approve one.

Approvals that a rule requires are consumed by the decision. The consumption happens after the probe, and under the transaction lock, so one approval cannot be used twice.

## What this chapter did not cover

- The GitHub OIDC authenticator and its trust settings.
- The step-up signature check.
- The content of individual policy rules and how a policy is written and versioned.
- The signed release format and the connector's checks, which are in chapter 2 and the connector documentation.
