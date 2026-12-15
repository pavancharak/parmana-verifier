# Test fixtures

`policy-sample-private.pem` is the private half of the **sample** owner key in `config/`. It is public by design and must never sign anything trusted. It exists only so tests can produce signed policies.
