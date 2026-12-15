# Chapter 7: The request flow in parmana-core


This is the path a request takes through the core, from the code read in this session. The policy evaluation and the release inside `runtime.execute` were not read.

**Declare.** `POST /transactions` (`packages/api/src/routes/transactions.ts`). The route checks the transaction ID, stamps the caller's ID into the metadata, and calls `application.declare(transaction)`. The transaction is recorded as `RECEIVED`. Nothing is decided, signed or released. Response `201`.

**Release.** `POST /transactions/:id/execute` (same file). Before anything runs, the route checks the caller: the transaction exists and was declared by this caller (otherwise `404`); the caller may assert the authority's principal (`403`); the caller may invoke the intent's action (`403`, `CAPABILITY_NOT_ALLOWED`); the caller may act for the tenant (`403`, `TENANT_NOT_ALLOWED`). The checks run again at release, because permissions may have changed since the declare.

**Runtime.** `ExecutionTrustApplication.executeAccepted` (`packages/runtime/src/ExecutionTrustApplication.ts`):
- takes a per-transaction lock; a second call waits, then gets `409`, so two calls cannot both use the same approval;
- requires the status to be `RECEIVED`, and refuses legacy transactions declared before status tracking existed;
- calls `runtime.execute`, which runs the policy, releases the action if allowed, and builds the signed record (`BusinessTrustPipeline.execute` validates the context and calls the record builder);
- checks the outcome, and if verification passes, moves the status to `VERIFIED`.

**The `202` case.** If the action ran and its record is signed, but the status could not be written to `EXECUTED`, the caller gets `202` with an outcome-pending answer. The transaction is not complete until reconciliation writes the status. A caller should not simply retry.

**Status states seen in the code:** `RECEIVED`, `EXECUTING`, `EXECUTED`, `VERIFIED`.

**Kill switch.** The `/transactions` route has kill-switch guards. The switch is off unless `KILL_SWITCH_ENABLED=true`, and when on it refuses new execution.

**Connectors.** Built-in connectors are not in parmana-core. They live in connector services outside it (ADR-0018). Parmana releases an approved action to a connector as a signed release. The connector checks the signature, audience, expiry and replay, then calls the business system with its own credentials. The architecture document says this external path has not yet been run against a deployed Parmana (G-133).
