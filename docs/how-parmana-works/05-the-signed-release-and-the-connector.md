# Chapter 5: The signed release and the connector's checks

Chapter 1 described the release step as the point where Parmana hands an approved action to a connector. This chapter explains what is handed over, how it is signed, how the connector checks it, and how Parmana checks the connector's answer.

The chapter describes the external connector path (ADR-0013). That is the general path, and it is the one an operator can use to connect a new system without a change to Parmana's code. Where the older built-in path differs, the chapter says so.

## 1. Two kinds of connector

- **Built-in connectors** were code inside Parmana for specific systems. ADR-0018 moved them out of parmana-core, so they are no longer in this repository. The Paytm refund path, which predates the generic one, sent a signed release with a shared secret. ADR-0013 describes it as specific to Paytm, because its canonical string and parameters were fixed in code.
- **External connectors** are capabilities an operator registers. A registration binds a capability name, an HTTPS endpoint the operator runs, the policy that governs the capability, the parameter names that may be forwarded, and a timeout. Registration goes through maker-checker (chapter 6), and takes effect without a deploy.

The rest of this chapter describes the external connector.

## 2. What the release contains

When a request for a registered capability is approved, the gateway builds a release. The release is the body the endpoint acts on. The fields are in `ExternalRelease` in `packages/execution-gateway/src/connector-execution/GatewayExternalAdapter.ts`:

| Field | What it says |
|---|---|
| `version` | `1`. The format version. |
| `connectorId` | `ext-<capability>`, for example `ext-erp:create-invoice`. |
| `audience` | The endpoint's own URL, as Parmana stored it at registration. |
| `businessTransactionId` | The transaction the release belongs to. The endpoint uses it to recognise a repeat. |
| `authorizationId` | The signed authorization the release rests on. |
| `capability` | The one capability the release is for. |
| `target` | The business object the action applies to. |
| `parameters` | The parameters, after the allowlist check (section 4). |
| `policy` | `name`, `version` and, when present, `contentHash` of the policy in force. |
| `approvedBy` | One entry per signed approval: `approverId`, `keyId`, `approvalId`. |
| `issuedAt`, `expiresAt` | When the release was made, and when it stops being valid. |
| `conditions` | Optional. The business facts the authorization rests on, each with its source and a `validUntil` (section 7). |

The endpoint receives only what is in this body. It does not receive the caller's token, Parmana's internal records, or the policy text.

## 3. How the release is signed

`GatewayExternalAdapter.sign` does the following, in order:

1. Sets `issuedAt` to the current time.
2. Sets `expiresAt` to the earlier of two times: 60 seconds after `issuedAt` (`EXTERNAL_RELEASE_TTL_MS = 60_000`), and the earliest condition's `validUntil`. A release never outlives the facts it rests on.
3. Builds the `release` object.
4. Serializes it with `CanonicalSerializer`, the same canonical form the SDKs use, and passes the bytes to the signer under the signing key (`keyId`, by default the current key).
5. Reads the algorithm from the signer's metadata.

The result is an envelope:

```json
{
  "release": { "version": 1, "connectorId": "ext-erp:create-invoice", "...": "..." },
  "signature": { "algorithm": "Ed25519", "keyId": "default", "value": "<base64>" }
}
```

The signature covers the canonical JSON of `release`. Changing any field, including `audience` or `expiresAt`, breaks it. The public key is published at `GET /keys/default`, so the endpoint can check the signature without contacting Parmana's private material.

## 4. The checks Parmana makes before sending

Before any network call, `GatewayExternalAdapter.execute` refuses the request in these cases. Each one throws, so nothing is sent.

1. **The capability is not this adapter's.** The request names a different capability from the one the adapter was built for.
2. **There is no signed authorization.** `context.release` is missing. A release without a signed authorization behind it is refused.
3. **A parameter is not allowed.** Every key in the request's parameters must be in the registration's `allowedParameters`. The message names each refused parameter.
4. **The endpoint does not resolve to public addresses.** `resolvePublicEndpointAddresses` looks up the host now, at every release, and refuses if any address is private, loopback or link-local. The transport then connects to one of those checked addresses and does not resolve the host again. A DNS change after registration therefore cannot point the release inside Parmana's network.

The adapter's constructor also runs `checkEndpointUrl` (`packages/shared/src/network/externalEndpointAddress.ts`) on the registered URL, and refuses to build an adapter for an endpoint it will not release to. ADR-0013 requires HTTPS and refuses IP literals, `localhost` and private hosts. The release-time address check in section 4 is a second, separate check.

## 5. Sending the release

The release is sent as `POST` with a JSON body, to the registered URL, through the pinned transport. Three properties matter:

- **Redirects are not followed.** A redirect answer is treated as a bad answer.
- **The timeout is the smaller of two values:** the request's timeout and the registration's `timeoutMs` (default 10 seconds, at most 30).
- **There is no shared secret.** The signature is the authentication. Parmana holds no password for the endpoint, and the endpoint holds no password for Parmana.

## 6. The checks the endpoint makes

The endpoint is code an operator runs. It is not inside Parmana. The SDKs provide the check: `verifyParmanaRelease` in TypeScript (`typescript/src/crypto/release.ts`) and `verify_parmana_release` in Python (`python/parmana/crypto/release.py`). The helper runs these checks in order and returns the failed ones together:

1. **The body's shape.** It must be an object with `release` and `signature`.
2. **The algorithm.** `signature.algorithm` must be `ed25519`. Anything else is refused.
3. **The key.** A public key must be supplied for `signature.keyId`. The helper is given a map from key id to public key, so the endpoint decides which keys it trusts.
4. **The signature.** It must verify over the release. The helper reports a signature that cannot be checked as a failure, not as a pass.
5. **The audience.** `release.audience` must equal the endpoint's own URL. A release sent to one endpoint is refused by any other.
6. **The expiry.** `release.expiresAt` must not have passed, allowing 30 seconds of clock skew (`DEFAULT_RELEASE_CLOCK_SKEW_SECONDS = 30`).

Only when all six pass does the helper ask one more question. It calls the endpoint's `isAlreadyExecuted(businessTransactionId)` callback and returns the answer as `alreadyExecuted`. The helper does not store anything itself. The endpoint must persist which transactions it has acted on, because Parmana may retry after a timeout. ADR-0013 sets the rule: a repeated `businessTransactionId` returns the first result again and does not act twice.

After the checks, the endpoint acts only on `capability`, `target` and `parameters` from the verified release. It answers `200` with the echo fields and its result, as section 8 describes.

## 7. Conditions

A release can carry `conditions`. They come from the RFC-0023 phase 4 work. Each condition is a business fact the authorization depends on, for example a balance or a status, with its source, the value the source gave, and a `validUntil`.

The endpoint must check each condition against its own records, in the same transaction as the action. If one no longer holds, the endpoint must not act. It answers `success: false` with `conditionsNotMet: true`. Parmana records that as "did not act", not as a failure to know. The `validUntil` of the earliest condition also sets the release's `expiresAt`, so a release cannot be acted on after a fact it rests on has lapsed.

## 8. The checks Parmana makes on the answer

The endpoint's answer is accepted only when every check in `acceptAnswer` passes:

- HTTP status is `200`. Any other status is refused.
- The body is JSON, and the top level is an object.
- `businessTransactionId` equals the one in the release.
- `capability` equals the one in the release.
- `success` is a boolean.
- `result` is an object, and its JSON form is at most 16 KB (`EXTERNAL_RESULT_MAX_BYTES = 16 * 1024`).
- `executedAt`, if present, is a string.
- `conditionsNotMet`, if present, must be `true` and must come with `success: false`.
- `conditionsChecked`, if present, is validated entry by entry. An invalid entry refuses the whole answer. Unknown fields are dropped.

If any check fails, the adapter throws. The gateway then records the outcome as unknown. The endpoint may have acted, so the outcome is not recorded as a failure. The intent is left as `ERRORED`, and an operator must resolve it (chapter 2 describes the statuses, and chapter 6 describes resolution).

If the answer passes, the adapter returns `success`, and records `result`, `executedAt` and, if the endpoint sent one, `endpointSignature`. The result is stored as connector evidence in the Execution Trust Record.

**The endpoint's signature is recorded, not verified.** ADR-0013 left signing the answer optional in version 1. Parmana keeps the endpoint's signature when it is sent, but does not check it.

## 9. What the connector checks do not prove

- **A compromised endpoint can report a false result.** ADR-0013 says so directly. It cannot widen what was approved, because the release names one capability, one target and one parameter set, all approved by people. But its answer is its own claim. Parmana records the answer, it does not prove it.
- **The endpoint holds its own credentials.** Parmana never holds the endpoint's password for the business system.
- **The release is not a credential for other systems.** The audience ties it to one URL, and the 60-second expiry limits how long it can be used at all.

## 10. Where to find the code

| What | Where |
|---|---|
| Release format, sending, answer checks | `packages/execution-gateway/src/connector-execution/GatewayExternalAdapter.ts` |
| Endpoint helper, TypeScript | `typescript/src/crypto/release.ts` |
| Endpoint helper, Python | `python/parmana/crypto/release.py` |
| Example endpoints | `typescript/examples/07-external-connector-endpoint.ts`, `python/examples/13_external_connector_endpoint.py` |
| Tutorial | `examples/tutorials/123-external-connector/` |
| Design record | `docs/internal/adr/ADR-0013-Generic-External-Connector.md` |

## 11. What this chapter did not cover

- How the approvals that appear in `approvedBy` are created and checked. Chapter 6 covers that.
- The Execution Intent that Parmana writes before the release, and the statuses that follow. Chapter 2 introduces the statuses, and ADR-0012 records the design.
- ADR-0013's last step, the live check against a deployed example endpoint. It is recorded: `examples/live-checks/external-connector/README.md` gives the result "passed" for 2026-10-01, against an example endpoint deployed as a Vercel project. `docs/internal/REMAINING-WORK.md` records the same pass, and that the check found G-84, an approved request taking 24 to 32 seconds. Gap G-133 is separate and still open: `docs/internal/VERIFICATION-GAPS.md` records that there has been no live run between parmana-core and parmana-connect.
