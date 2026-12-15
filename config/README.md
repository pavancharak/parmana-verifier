# Policy owner key

`policy-owner-key.sample.pem` is a **sample** Ed25519 public key for development only. Its private half is in `test/fixtures/policy-sample-private.pem`, used only by tests. Anyone can read that private key, so no policy signed with it may be trusted outside tests.

To replace it with the owner's key:

1. Save the owner's public key (PEM, SPKI format) as `config/policy-owner-key.pem`.
2. Point `OWNER_POLICY_KEY_PATH` in `src/policy-owner-key.mjs` and `python/parmana_verifier/policy_owner_key.py` at that file.
3. Delete `policy-owner-key.sample.pem` and `test/fixtures/policy-sample-private.pem`.

The owner's private key must stay on the owner's hardware token. It must never be committed here.
