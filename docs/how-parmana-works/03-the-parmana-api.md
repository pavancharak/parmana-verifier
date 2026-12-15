# Chapter 3: The Parmana API

This chapter describes the HTTP API that callers use to reach Parmana: what it is, which routes matter, and how a caller uses it. Source: the OpenAPI spec in `openapi/openapi.bundled.yaml` and the route code in `packages/api/src/` in parmana-core.

## What it is

The Parmana API is a web interface on the Parmana core. Callers send JSON requests to it and receive JSON responses. Every request except the public routes must carry a bearer token.

## The routes that matter for a transaction

- `POST /transactions` declares a transaction. It is stored as `RECEIVED`. Nothing is decided or run. The response is `201`.
- `POST /transactions/{id}/execute` releases a declared transaction. Parmana checks the caller, runs the policy, releases an approved action, and records the outcome.
- `GET /transactions/{id}/status` returns where a transaction is now.
- `GET /policies/in-effect` returns which policy version applies to a capability, so an agent does not have to write a version into its code.
- `POST /verify` and `GET /receipt` check a record and return a receipt.
- `GET /kill-switch/status` shows whether new execution is refused.
- `GET /.well-known/jwks.json` publishes the public keys used to check signatures.

## How a caller uses it

1. Send every request with a bearer token in the `Authorization` header. A missing or rejected token gets `401`.
2. Declare the transaction with `POST /transactions`.
3. Release it with `POST /transactions/{id}/execute`.
4. If the release returns `202`, read the status with `GET /transactions/{id}/status`. Do not retry the release.
5. Keep the returned record. Anyone can check it offline with the verifier.

## Example

Placeholders are in square brackets.

```sh
curl -X POST https://[parmana-host]/transactions \
  -H "Authorization: Bearer [token]" \
  -H "Content-Type: application/json" \
  -d '{"businessTransactionId": "[id]", ...}'

curl -X POST https://[parmana-host]/transactions/[id]/execute \
  -H "Authorization: Bearer [token]"
```

## SDKs

The TypeScript and Python SDKs wrap the same calls. They are a convenience and add no separate behaviour.

## What this chapter did not cover

- How bearer tokens are checked and how a caller's allowed lists are set.
- The full request body schema. The OpenAPI spec is the reference for the exact fields.
- The policy evaluation inside the execute call.
