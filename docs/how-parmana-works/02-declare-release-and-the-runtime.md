# Chapter 2: Declare, release and the runtime

This chapter goes one level deeper than chapter 1. It covers how one transaction moves through two steps, declare and release, and what the runtime does in between. Source: `packages/api/src/routes/transactions.ts` and `packages/runtime/src/ExecutionTrustApplication.ts` in parmana-core.

A transaction is handled in two steps. The caller first declares it, then releases it. Each step checks different things, and the release step is the one that can run the action.

## Step 1: declare (`POST /transactions`)

The route checks that the transaction ID is well formed. It stamps the caller's ID into the transaction's metadata, then records the transaction as `RECEIVED`.

Nothing is decided, signed or run at this point. The response is `201` with the ID and that status.

## Step 2: release (`POST /transactions/:id/execute`)

Before anything runs, the route checks four things against the caller's permissions:

- The caller declared this transaction. Otherwise the answer is `404`, so other callers can't see that it exists.
- The caller may act for the authority named in the transaction. Otherwise `403`.
- The caller may use the capability named in the intent. Otherwise `403`, with the code `CAPABILITY_NOT_ALLOWED`.
- The caller may act for the tenant named in the metadata. Otherwise `403`, with the code `TENANT_NOT_ALLOWED`.

These checks happen again at release time, because the caller's permissions may have changed since the declare.

## Step 3: the runtime (`executeAccepted`)

This is where the transaction is actually processed.

- **Lock.** Only one execute or reconcile can run for a given transaction at a time. A second call waits, then gets `409`. The code's comments say this stops two calls from both using the same approval.
- **Status check.** The transaction must still be `RECEIVED`. Legacy transactions, declared before status tracking existed, are refused here, because an earlier release of them would not be recorded.
- **Runtime.** `runtime.execute` runs the policy, releases the action if it is allowed, and builds a signed record. The body of this call was not read in this pass, so this chapter does not describe how the policy and the release are implemented.
- **Verification and status.** The transaction is verified. If that passes, the status moves to `VERIFIED`.

## Statuses

The statuses seen in the code are `RECEIVED`, `EXECUTING`, `EXECUTED` and `VERIFIED`:

1. `RECEIVED` after declare.
2. `EXECUTING` while a release is in progress.
3. `EXECUTED` after a successful release.
4. `VERIFIED` once verification passes.

## The `202` case

If the action ran and its record was signed, but the status could not be written to `EXECUTED`, the caller gets `202` with an outcome-pending answer. The transaction is not complete until reconciliation writes the status. A caller in this case must not retry the release blindly. It should check the status first.

## The kill switch

The `/transactions` routes sit behind kill-switch guards. When the switch is on, these calls are refused. It is off unless `KILL_SWITCH_ENABLED=true` is set.
