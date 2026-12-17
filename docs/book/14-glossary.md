# Chapter 14: Glossary


- **Authority:** what the institution has delegated to an agent.
- **Business transaction:** a proposed action, declared before it runs.
- **Execution Trust Record:** the signed record of a decision and its outcome.
- **Trust file:** the list of keys a verifier accepts, signed by a trust anchor.
- **Trust anchor:** the public key that signs the trust file.
- **Policy (verifier):** the signed file that says which signatures records must carry, from which date.
- **Owner policy key:** the key trusted to sign the verifier policy.
- **Phase:** one stage of the policy, with a start time and required and allowed algorithms.
- **Downgrade guard:** the rule that every trusted key valid at creation must have signed the record.
- **Cutover (`hybridRequiredFrom`):** the older way to set when two signatures became required. Ignored when a policy is given.
- **Maker-checker:** one person prepares a change and a different person approves it.
- **Ed25519, ML-DSA-65:** the classical and post-quantum signature algorithms used.
- **PIV, OpenPGP, FIDO2:** smart-card and token interfaces on hardware keys.
- **Shared vectors:** test cases read by both verifiers, which must agree.
