# Chapter 6: The owner's policy tool


`bin/parmana-policy.mjs` (Node) lets the owner sign and check policies. Four commands:

- `payload`: prints the bytes the owner's key must sign, base64-encoded.
- `attach`: adds a signature made elsewhere (for example on a hardware token), then checks it.
- `sign`: signs with a private key file. It refuses unless the key is the pair of the owner's public key.
- `check`: runs the verifier's policy check on a signed file.

Every signed result goes through the verifier's own check before it is written, so the tool cannot emit a policy the verifier would reject. `--out` never overwrites a file. The private key is read from its file and never printed.

Usage examples are in the README, "Signing a policy". Tests: `test/policy-tool.test.mjs` (nine cases).
