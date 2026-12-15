# Chapter 1: How a request reaches Parmana

This chapter follows one request from the moment a caller sends it to the point where Parmana releases an action or refuses it. It describes the path in parmana-core as it is in the code. Where a step was not read, the chapter says so.

## 1. Who sends the request

A caller is an agent, an application or a person. There are three ways in:

- the HTTP API, which is the main entry point;
- the TypeScript or Python SDK, which call the HTTP API;
- the MCP tools in parmana-connect, which call the same API.

A caller never calls a business system or a connector directly. It asks Parmana, and Parmana decides.

## 2. The HTTP server

The HTTP app is built in `packages/api/src/app.ts` and started by `packages/api/src/startServer.ts`. Before any route runs, the app does these things, in order:

1. Trusts exactly one proxy hop, the platform's edge, so the client's IP address and protocol are read correctly.
2. Removes the `x-powered-by` header, so the framework is not advertised.
3. Adds security headers.
4. Optionally requires HTTPS, if the configuration asks for it.
5. Optionally applies CORS rules for the configured origins.
6. Parses the JSON body.

Rate limits apply per route group. Each has its own per-minute default, which the configuration can change: execution, health, public routes, and failed authentication attempts.

## 3. Who the caller is

Callers authenticate with a bearer token in the `Authorization` header. The middleware is `packages/api/src/middleware/caller-auth.ts`. It reads the token, asks the identity check for the caller, and sets `req.callerId` on the request. If the token is missing or not accepted, the response is `401` with a `WWW-Authenticate: Bearer` header. The request stops there.

Each verified caller also carries three lists that the routes check later: the principals the caller may act for, the capabilities (intents) it may invoke, and the tenants it may act for. How those lists are set, and how the token is checked, is described in chapter 4.

## 4. Kill switch

The `/transactions` routes sit behind kill-switch guards. The switch is off unless `KILL_SWITCH_ENABLED=true` is set. When it is on, new execution is refused. It stops every caller at once; it does not recall actions already released.

## 5. Declare: the request is recorded, not run

The caller sends `POST /transactions` with a Business Transaction. The route is in `packages/api/src/routes/transactions.ts`. It does three things:

1. Checks that the transaction ID is well formed. If not, it records a `caller.structural_rejected` audit event and refuses.
2. Stamps the caller's ID into the transaction's metadata as `submittedBy`, and records the capability named in the intent as `grantedCapability`.
3. Calls `application.declare(transaction)`. The transaction is stored with the status `RECEIVED`.

The response is `201` with the transaction ID and its status. At this point nothing has been decided, signed or released. The comment in the code says so explicitly: the caller releases the transaction with a separate call.

Declaring first and releasing second is deliberate. The check that the caller may do the action happens again at release.

## 6. Release: the caller asks for execution

The caller sends `POST /transactions/:id/execute`. Before anything runs, the route checks:

1. The transaction exists and was declared by this caller. If not, the response is `404`, so one caller cannot see another caller's transactions.
2. The caller may act for the principal named in `authority.principalId`. If not, `403`.
3. The caller may invoke the capability named in `intent.action`. If not, `403` with the code `CAPABILITY_NOT_ALLOWED`.
4. The caller may act for the tenant named in the metadata. If not, `403` with the code `TENANT_NOT_ALLOWED`.

These checks are repeated at release, because the caller's permissions may have changed since the declare.

## 7. The runtime takes over

If the checks pass, the route calls `application.executeAccepted(id)`, in `packages/runtime/src/ExecutionTrustApplication.ts`. This is where the transaction is processed:

1. **Lock.** The transaction takes a lock for its ID. A second release for the same transaction waits for the lock, and if it cannot get it in time, it is refused with `409`. Two calls cannot both use the same approval.
2. **Status check.** The transaction must be in status `RECEIVED`. A transaction declared before status tracking existed (a "legacy" transaction) is refused, because an earlier release of it would not be recorded.
3. **Runtime.** The runtime runs the policy, releases the action if the policy permits it, and builds the signed record. The policy evaluation is described in chapter 4.
4. **Verification.** The outcome is verified. If verification passes and the outcome is not pending, the status moves to `VERIFIED`.

The status sequence is `RECEIVED`, then `EXECUTING` and `EXECUTED` after a release, then `VERIFIED` when verification passes.

## 8. The response, and the case that needs care

The route returns the signed record of the decision and the outcome. There is one case that a caller must handle differently. If the action ran and its record was signed, but the status could not be written to `EXECUTED`, the response is `202`, with an outcome-pending answer. The transaction is not complete until reconciliation writes the status. A caller should check the status, not retry the release.

## 8a. Why there are two steps

Declare and release are separate so that the check for the caller's permissions happens at release, and so that a transaction is never released without the caller's own request to release it. The declare step records intent. The release step is the one that can cause an action to run.

## 9. After the release: the connector

When the policy permits an action, Parmana releases it to a connector as a signed release. Built-in connectors are not in parmana-core; they run as separate connector services (ADR-0018). The connector checks the signature, the audience, the expiry and whether the release has already been used. It then calls the business system with its own credentials, which Parmana never gives to the caller.

The connector path has not yet been run against a deployed Parmana (G-133). The steps above are the designed flow.

## 10. Summary

1. The caller sends a request over HTTP, through an SDK or through an MCP tool.
2. The server applies security and rate-limit checks, then authenticates the caller.
3. The kill switch is checked on the transaction routes.
4. Declare records the transaction as `RECEIVED`. Nothing runs.
5. Release checks the caller again, then takes a lock and runs the runtime.
6. The runtime applies the policy, releases an approved action to a connector, and signs the record.
7. Verification moves the status to `VERIFIED`. If the status write fails after a release, the caller gets `202` and must reconcile.

## What this chapter did not cover

Each of these is now covered in its own chapter:

- The signed release format and the connector's checks: [chapter 5](05-the-signed-release-and-the-connector.md).
- Approvals that need a signed human decision: [chapter 6](06-approvals-and-signed-human-decisions.md).
- The GitHub OIDC login option: [chapter 7](07-github-oidc-login.md).

Chapter 4 covers token checking, allowed lists, the request body and the policy evaluation.
