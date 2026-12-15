# Chapter 12: Known limits and open items


**Largest gap: backdating.** A record's `createdAt` is signed by the holder. With a policy, a holder with a classical key can set an earlier date and be judged by an earlier phase. Closing it needs a trusted timestamp (design section 2.5, Q2) or a decision on Q6 and the `phaseUnproven` result (section 2.4).

**Owner key.** The bundled key is a sample. The owner's public key is needed. Until then, no policy has real security value.

**Maker-checker.** Not enforced. Options in section 8.2.

**Refusing records without a policy.** Not done (design section 2.2, step 1).

**Deprecation warning** for `hybridRequiredFrom` (design migration step 2). Not done.

**Third-party verifiers** do not read the policy yet, so they cannot enforce a phase.

**Python judgement tests** cover single-signature records only. Hybrid judgement is tested in Node.

**Site.** Full visual review; a copy decision on "Ed25519" wording; re-verification of Developers page links; merge.

**Request flow.** The external connector path has not been run against a deployed Parmana (G-133). The policy evaluation and release inside `runtime.execute` were not read in this pass.

**Design document.** `VERIFIER-POLICY.md` in parmana-core still says "proposed". It needs an update in that repository.
