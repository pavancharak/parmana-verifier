# Chapter 7: The GitHub OIDC login option

Chapter 4 explained how a caller presents a static API key, which Parmana checks against a hash. This chapter covers the other login path: a GitHub Actions workflow presents a short-lived token that GitHub issues, and Parmana checks it against GitHub's published keys. The path is built, but it is gated and it has one caller. This chapter states what is in the code, and what is not yet done.

## 1. Status, first

- **Built.** `GitHubOidcAuthenticator` (`packages/api/src/auth/GitHubOidcAuthenticator.ts`) and the composite that routes to it exist, with tests.
- **Off by default.** The server uses the OIDC path only when `PARMANA_PROBE_OIDC_ENABLED` is exactly `true`. Otherwise every caller uses a static key, as before (`createCallerAuthenticator`).
- **One caller only.** The identity it produces is fixed in code: the kill-switch probe, with the capability `kill-switch:probe`. It does not log in any other caller.
- **Design status: a draft.** `docs/internal/designs/PROBE-OIDC-AUTH.md` is headed "Draft for maintainer review. Not approved. No code has been written." That header is out of date, because the code exists. Its amendment dated 2026-12-01 is current. Its rollout plan says the static key stays until phase 5 has been completed. I did not check the production environment or the probe workflow, so this chapter does not say whether phase 5 has happened.
- **Comment out of date.** The doc comment on `GitHubOidcAuthenticator` says "Not wired into production yet." The bootstrap code does wire it when the flag is on. Treat the code as the source of truth.
- **Probe in this repository.** The probe workflow in parmana-core still uses the static key (section 10). Nothing in the repository makes the probe use OIDC yet.

## 2. Why it exists

The kill-switch probe is a scheduled workflow. It logs in to Parmana with a static key stored as a GitHub secret, and a matching entry in the server's key list. Those two copies can drift, the key is long-lived, and rotating it is a manual task. The design lists these failures in its section 1. The OIDC path removes the stored key: each run gets a token that expires within minutes, and that token is accepted only for the one workflow.

## 3. Where the choice is made

`createCallerAuthenticator` (`packages/api/src/bootstrap/createCallerAuthenticator.ts`) builds the caller authenticator at startup:

- If OIDC is not enabled, the authenticator is the static-key authenticator alone.
- If it is enabled, the authenticator is a `CompositeCallerAuthenticator` that holds the OIDC authenticator and the static-key authenticator.

The flag is read from configuration when the authenticator is built. The design proposed a live read on each request. The code I read does not do one, so turning the path off needs a restart or a redeploy.

Enabling the path also requires three settings. Each is checked at startup, and the server refuses to start if one is missing:

| Setting | Requirement |
|---|---|
| `PARMANA_PROBE_REPOSITORY_ID` | Digits only. The numeric id of the repository. The name is not enough, because a name can be reused after a rename or transfer. |
| `PARMANA_PROBE_AUDIENCE` | An `https://` URL. This deployment's own URL. There is no default, so an unset value is refused. |
| `PARMANA_PROBE_JOB_WORKFLOW_REF` | Contains `@`. The probe workflow, as `owner/repo/.github/workflows/file@refs/heads/branch`. There is no default. |

The audience and the workflow were defaults in the first draft. The 2026-12-01 amendment moved them into configuration, so that no deployment accepts another vendor's identity by default.

## 4. How a token is recognised

`CompositeCallerAuthenticator` (`packages/api/src/auth/CompositeCallerAuthenticator.ts`) sends a credential to the OIDC authenticator only when it looks like a JWT: exactly three segments, each made of base64url characters. Any other credential goes to the static-key path.

A credential that looks like a JWT and is refused by the OIDC authenticator is refused outright. It is not retried against the static keys. A rejected token therefore never falls through to another check.

## 5. How a token is checked

`GitHubOidcAuthenticator.verify` runs these checks. Any failure returns no identity, and the caller gets the same `401` as any other refusal. Each refusal reason goes to an `onRejected` callback, which never receives the token, so the reasons are safe to log.

**The token shape and the header:**

1. The token has three non-empty base64url segments, and the header and payload each parse as a JSON object.
2. The header's `alg` is `RS256`. Any other algorithm is refused, including `none`.
3. The header has a `kid`.

**The signature:**

4. The key for that `kid` is looked up in GitHub's JWKS (`https://token.actions.githubusercontent.com/.well-known/jwks`). Only RSA keys are kept, and only keys marked for signing with `RS256`, if they say so.
5. The RS256 signature verifies over the header and payload.

**The claims, pinned to the policy:**

6. `iss` equals GitHub's issuer.
7. `aud` equals this deployment's configured audience. An array is accepted if it contains the audience.
8. `exp` and `iat` are present and numeric. The token is not expired, allowing 60 seconds of clock skew. `iat` is not in the future beyond that skew. `nbf`, if present, is not in the future beyond the skew.
9. The lifetime, `exp` minus `iat`, is positive and at most 600 seconds.
10. `repository_id` equals the configured numeric repository id.
11. `ref` equals `refs/heads/main`.
12. `job_workflow_ref` equals the configured probe workflow.
13. `event_name` is `schedule` or `workflow_dispatch`.

When every check passes, the identity is:

| Field | Value |
|---|---|
| `callerId` | `github-actions:kill-switch-probe` |
| `allowedCapabilities` | `["kill-switch:probe"]` |
| `credentialHolderType` | `SERVICE` |

The identity is built from the policy in code. The token cannot choose a different capability or caller. The identity sets no `allowedPrincipalIds` or `allowedTenantIds`, so the fail-closed defaults described in chapter 4 apply.

## 6. Keys and failures

- **Key cache.** The keys are cached. A token with an unknown `kid` triggers a refetch at most once every 60 seconds, so forged `kid` values cannot make the server call GitHub repeatedly.
- **Fetch.** The fetch goes over HTTPS with a 5-second timeout. Redirects are an error.
- **Unavailable keys.** If the JWKS cannot be fetched, the token is refused. The server does not accept a token it cannot check.
- **Bad keys in the set.** One malformed key is skipped, and the others still verify.

## 7. What the path does not do

- **No revocation list.** OIDC tokens are not stored, so there is nothing to revoke one by. The design relies on the 10-minute lifetime and on turning the path off. The code's lifetime limit is 600 seconds.
- **No other callers.** Only the probe identity exists. Extending it to other capabilities is an open question in the design (its question 3), and the code does not do it.
- **No token issuance.** Parmana never issues a GitHub token. The workflow requests one from GitHub, with `id-token: write` and the audience.
- **No check of the workflow file itself.** Parmana checks the `job_workflow_ref` claim that GitHub sends. It does not read the workflow file.

## 8. Other GitHub tokens in this repository

Four workflows request `id-token: write`: the release, the server image, the CLI image and the scorecard. The design checked them and found that they use the token for signing, not for logging in to Parmana or a cloud provider (design section 7). So nothing in those workflows is a Parmana login. The GitHub OIDC login path described here is new code, with no existing Parmana verification to reuse.

## 9. Open items the design leaves

From the design's open questions and risks, the points that bear on this path are:

- Whether the `ref` pin to `refs/heads/main` is acceptable, or whether a protected release tag should also be allowed.
- Whether a live disable flag exists in production, or only a redeploy. The code reads the flag at startup, so a redeploy is what the code needs.
- Who owns the JWKS cache policy and the claim-pin constants after the change lands.
- Branch protection on `main`. The design records that it was not enabled when the design was written, and says it is a prerequisite. I did not check its current state.

## 10. What this chapter did not cover

- The static-key path. Chapter 4 covers it.
- The probe's behaviour and the kill switch itself. ADR-0017 records the kill switch.
- The workflow file `kill-switch-probe.yml`. Read in parmana-core: it still sends the static key, `Authorization: Bearer $PARMANA_PROBE_KEY`, from the repository secret of that name, and it does not request an OIDC token. So in this repository the probe is not on OIDC.
- The production settings. I did not have access to them, so I cannot say whether `PARMANA_PROBE_OIDC_ENABLED` is set in production. The runbook `docs/internal/runbooks/ENV-VARIABLE-REFERENCE.md` documents the variable, and the repository does not record its production value.
