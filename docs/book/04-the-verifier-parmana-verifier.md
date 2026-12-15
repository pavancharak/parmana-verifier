# Chapter 4: The verifier (`parmana-verifier`)


The verifier checks Execution Trust Records offline. It has a TypeScript implementation (Node 24) and a Python implementation. Both must give the same answer on every shared test vector.

What it checks: the record's hash, its whole-record signatures (one entry in single mode, two in hybrid), the downgrade guard (every trusted key valid at creation must have signed), an embedded execution authorization if present, and the trust file's own signature against a trust anchor given on the command line.

Earlier work, merged before this session's policy work:
- **Algorithm registry** (PR #58). One registry per verifier. Runtime registration is not allowed. Trust-anchor vectors (ten cases) run as a CI step that must not skip.
- **Signature-requirement phases** (PR #59). The `hybridRequiredFrom` cutover was rewritten as phases, with unchanged results.
