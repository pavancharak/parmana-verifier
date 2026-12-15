# Chapter 11: Test state and how to run


Last counts (verifier repository):
- TypeScript: 196 passing, 0 skipped (`npm test`).
- Python: 161 passing (`cd python && python -m pytest`).

Counts by step are in `docs/SIGNED-POLICY-PROCESS.md` section 5.1.

Shared vectors that both suites read: `test/vectors/verifier-policy/` (ten policy cases, plus `tool-signed.json`), `test/vectors/parmana-core-generated/` (record vectors), `test/vectors/trust-anchor/` (trust-file signature vectors), `test/vectors/downgrade-guard/`, `test/vectors/policy-v2/`, and the authorization and agentrust vectors.

Commands:

```sh
npm test
cd python && python -m pytest
node bin/parmana-policy.mjs check signed-policy.json --owner-key config/policy-owner-key.sample.pem
node node_modules/.bin/parmana-verify proof.json trust.json --trust-anchor anchor.pem --policy policy.json --policy-key config/policy-owner-key.pem
```

The CI workflows (`ci.yml`, `python.yml`) run the full suites. CI results for PR #59 and PR #60 are not recorded in this document.
