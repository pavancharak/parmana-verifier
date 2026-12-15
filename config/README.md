# Policy owner key

`policy-owner-key.sample.pem` is a **sample** Ed25519 public key for development only. Its private half is in `test/fixtures/policy-sample-private.pem`, used only by tests. Anyone can read that private key, so no policy signed with it may be trusted outside tests.

To replace it with the owner's key:

1. Save the owner's public key (PEM, SPKI format) as `config/policy-owner-key.pem`.
2. Point `OWNER_POLICY_KEY_PATH` in `src/policy-owner-key.mjs` and `python/parmana_verifier/policy_owner_key.py` at that file.
3. Update the tests that depend on the sample pair. Several tests sign with `test/fixtures/policy-sample-private.pem`, and they must sign with a separate test key pair instead. Those tests are `test/policy-owner-key.test.mjs`, `test/policy-judgement.test.mjs`, `test/cli-policy.test.mjs`, `test/policy-tool.test.mjs`, and the Python tests `python/tests/test_policy_owner_key.py`, `test_policy_judgement.py`, `test_cli_policy.py`, `test_policy_tool.py`, `test_verifier_policy.py`. The shared vectors `test/vectors/verifier-policy/cases.json` and `tool-signed.json` are signed with the sample key too. Regenerate them with a test key (`scripts/generate-policy-vectors.mjs`, and `parmana-policy sign` with the test key) so the owner's key is not needed to run the suite.
4. Delete `policy-owner-key.sample.pem` and `test/fixtures/policy-sample-private.pem`.
5. Sign real policies with `parmana-policy`, using the owner's key on the token. See the README, "Signing a policy".

The owner's private key must stay on the owner's hardware token. It must never be committed here.
