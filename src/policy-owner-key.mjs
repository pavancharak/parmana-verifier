// The public key that must sign every verifier policy file (VERIFIER-POLICY.md, decision Q1).
// SAMPLE: this is a development key whose private half is public in test/fixtures. Replace it with
// the owner's key before any real use (see config/README.md). The verifier never reads this file
// at run time; the key is pinned here so both verifiers agree.
export const OWNER_POLICY_KEY_PATH = "config/policy-owner-key.sample.pem";
