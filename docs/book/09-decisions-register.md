# Chapter 9: Decisions register


| # | Decision | Status | Who decided, and how |
| --- | --- | --- | --- |
| Q1 | Who holds the policy key? Recommended: a hardware token held by the owner, with a second custodian for recovery. | **Open.** Needs the owner's public key or fingerprint. | Recommended answer approved in principle ("Best long term permanent fix"); the key itself not yet provided. |
| Q2 | Which timestamp authority? | **Open.** Not needed for phase 1. | Owner's choice; not made. |
| Q3 | Which phase on adoption? Phase 1: Ed25519 required, Ed25519 and ML-DSA-65 allowed. | Implemented in code and in the sample policy. | Approved with "Best long term permanent fix". |
| Q4 | Is the policy signed before check-in? | Yes: the verifier checks the signature. | Approved (recommended answer). |
| Q5 | Who may change phases? Owner only, phases move forward only. | Rule implemented (phases must move forward). The decision-record process is not built. | Approved (recommended answer). |
| Q6 | Should older records fail when a stricter phase starts? | **Partly decided.** Older records are not re-judged ("No older records"). Backdating protection (section 2.4 of the design) is not built. | Owner instruction. |
| — | Maker-checker: two signatures, or a process control? | **Open.** | Not decided. |
| — | Refuse records when no policy is given? | **Open.** Not done, because existing callers depend on the old behaviour. | Not decided. |
