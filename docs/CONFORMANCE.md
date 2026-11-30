# Conformance harness

`scripts/conformance.mjs` runs one set of cases through both verifiers, the Node CLI and the Python CLI. It checks each result against its expectation, and it checks that the two implementations agree with each other.

## Running it

From the repository root, on Node 24, with Python 3 and `cryptography` 48 or later:

```sh
node scripts/conformance.mjs
node scripts/conformance.mjs --vectors /path/to/vectors --out report.json
```

Exit status: `0` when every case matches and the two verifiers agree on every case; `1` otherwise; `2` for a usage or read error. The report (with `--out`) lists each case, each implementation's exit status and `valid` result, and any problems.

The default vectors are `test/vectors/parmana-core-generated`: records signed by parmana-core's own signing code, with test keys only.

## Case format

The vector directory holds `cases.json`. Each case names a record file and a trust file in the same directory:

```json
{
  "name": "human-readable description",
  "record": "record.json",
  "trust": "trust.json",
  "tamper": [{ "path": "transaction.signals.amount", "value": 999 }],
  "trustEdits": [{ "remove": "keyId" }],
  "trustFields": { "hybridRequiredFrom": "2999-01-01T00:00:00.000Z" },
  "expect": {
    "valid": false,
    "checks": { "trustRecordHash": false },
    "correspondence": "not_checked",
    "errorIncludes": "optional text expected in errors"
  }
}
```

- `tamper` edits the record after it is read, so one signed record can yield several cases.
- `trustEdits` and `trustFields` change the trust file in the same way.
- `expect.valid` is required. `checks`, `correspondence` and `errorIncludes` are optional and are checked only when present.

## Running it against records from a live deployment

1. Export the records to a directory, one JSON file per record, with a trust file that pins the keys the deployment actually uses. Do not use test keys.
2. Write a `cases.json` that names each record, with the expected result, which for an unaltered record from the deployment is `valid: true`.
3. Add tampered and wrong-key cases, using `tamper` and `trustEdits`, so the expectation covers refusal as well as acceptance.
4. Run the harness with `--vectors` pointing at that directory, and keep the report with the date and the verifier commit.

Records and keys from a live deployment are not committed to this repository. They stay with the operator. The report records the outcome, not the record contents.

## What a pass shows, and what it does not

A pass shows that the two verifiers give the same answer on these records, and that the answer matches the expectation written in advance. It does not show that the trust file holds the right keys (see the readiness assessment, G-173). It does not replace an independent security review.
