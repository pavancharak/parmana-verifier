# Refund record, 6 December 2026

A signed Execution Trust Record for one refund, produced by the Parmana runtime in the test environment with a stand-in payment source and test keys. It holds the approval, so the correspondence check runs.

- `record.json`: the genuine record. Verifies, and correspondence is `passed`.
- `record-tampered.json`: the same record with `amount` changed from 5000 to 6000. Signatures fail, and correspondence must not be reported as `passed`.
- `trust.json`: one Ed25519 key (`default`). Test material only.

Source: `docs/assurance/evidence/2026-12-06-refund-verifier/` in pavancharak/parmana-core.
