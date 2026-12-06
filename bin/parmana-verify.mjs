#!/usr/bin/env node
// Usage:
//   parmana-verify <proof.json> <trust.json> --trust-anchor <public-key.pem>
//   parmana-verify <proof.json> <trust.json> --unsigned-trust      (local tests only)
//   parmana-verify key-fingerprint <public-key.pem>
//   parmana-verify policy-v2 <evidence.json>   (the evidence chain, and any review outcome in it)
//
// verify exits 0 = valid, 1 = invalid, 2 = usage, read or trust-file error.
// The trust file must be signed: <trust.json>.sig is a detached Ed25519 signature over its exact bytes,
// made by the key given as --trust-anchor (decision D30). --unsigned-trust skips that check and says so.
// key-fingerprint prints the "sha256:..." value to pin in a trust file.

import { readFileSync } from "node:fs";
import { verifyExecutionTrustRecord } from "../src/verify.mjs";
import { keyFingerprint, parseTrustPolicy } from "../src/trust.mjs";
import { correspondenceReport } from "../src/correspondence.mjs";
import { verifyEvidenceChain, verifyReviewOutcome } from "../src/policy-v2.mjs";
import {
  TRUST_SIGNATURE_SUFFIX,
  verifyTrustFileSignature,
} from "../src/trust-signature.mjs";

const args = process.argv.slice(2);
const USAGE =
  "usage: parmana-verify <proof.json> <trust.json> --trust-anchor <public-key.pem>\n" +
  "       parmana-verify <proof.json> <trust.json> --unsigned-trust   (local tests only)\n" +
  "       parmana-verify key-fingerprint <public-key.pem>";

if (args[0] === "key-fingerprint") {
  if (args.length !== 2) {
    console.error(USAGE);
    process.exit(2);
  }

  try {
    console.log(keyFingerprint(readFileSync(args[1], "utf8")));
    process.exit(0);
  } catch (error) {
    console.error(`key error: ${error.message}`);
    process.exit(2);
  }
}

if (args[0] === "policy-v2") {
  // evidence.json: { "records": [...], "outcome": { ... } (optional) }
  if (args.length !== 2) {
    console.error(USAGE);
    process.exit(2);
  }

  let file;

  try {
    file = JSON.parse(readFileSync(args[1], "utf8"));
  } catch (error) {
    console.error(`read error: ${error.message}`);
    process.exit(2);
  }

  if (!Array.isArray(file?.records)) {
    console.error('read error: the file must hold a "records" list.');
    process.exit(2);
  }

  const chain = verifyEvidenceChain(file.records);
  const outcome =
    file.outcome === undefined
      ? undefined
      : verifyReviewOutcome(file.outcome, file.records);
  const valid = chain.valid && (outcome === undefined || outcome.valid);
  console.log(
    JSON.stringify({
      valid,
      chain,
      ...(outcome === undefined ? {} : { outcome }),
    }),
  );
  process.exit(valid ? 0 : 1);
}

// Pulls the trust flags out of the arguments, wherever they appear.
function takeTrustFlags(argv) {
  let anchorPath;
  let unsigned = false;
  const rest = [];

  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--trust-anchor") {
      anchorPath = argv[i + 1];

      if (anchorPath === undefined || anchorPath.startsWith("--")) {
        console.error(USAGE);
        process.exit(2);
      }

      i++;
    } else if (argv[i] === "--unsigned-trust") {
      unsigned = true;
    } else {
      rest.push(argv[i]);
    }
  }

  return { anchorPath, unsigned, rest };
}

const { anchorPath, unsigned, rest } = takeTrustFlags(args);
const [proofPath, trustPath] = rest;

if (
  !proofPath ||
  !trustPath ||
  rest.length !== 2 ||
  (anchorPath !== undefined && unsigned)
) {
  console.error(USAGE);
  process.exit(2);
}

if (anchorPath === undefined && !unsigned) {
  console.error(
    "read error: the trust file must be signed. Pass --trust-anchor <public-key.pem>, the key that signs <trust>.sig. --unsigned-trust is for local tests only.",
  );
  process.exit(2);
}

let proof;
let policy;
let trustBytes;
let anchorPem;

try {
  proof = JSON.parse(readFileSync(proofPath, "utf8"));
  trustBytes = readFileSync(trustPath);
  policy = parseTrustPolicy(JSON.parse(trustBytes.toString("utf8")));

  if (anchorPath !== undefined) {
    anchorPem = readFileSync(anchorPath, "utf8");
  }
} catch (error) {
  console.error(`read error: ${error.message}`);
  process.exit(2);
}

let trustSigned = false;

if (unsigned) {
  console.error(
    "warning: the trust file is not signed (--unsigned-trust). Do not rely on this result outside local tests.",
  );
} else {
  let signature;

  try {
    signature = readFileSync(`${trustPath}${TRUST_SIGNATURE_SUFFIX}`);
  } catch (error) {
    console.error(
      `read error: ${trustPath}${TRUST_SIGNATURE_SUFFIX} is missing or unreadable: ${error.message}`,
    );
    process.exit(2);
  }

  const check = verifyTrustFileSignature(trustBytes, signature, anchorPem);

  if (!check.valid) {
    console.error(`trust error: ${check.reason}`);
    process.exit(2);
  }

  trustSigned = true;
}

const result = verifyExecutionTrustRecord(proof, policy.keys, {
  hybridRequiredFrom: policy.hybridRequiredFrom ?? undefined,
});

// The correspondence report does not change `valid` or the exit code. It is reported only for a record that verifies:
// for any other record it is "not_checked" (see correspondenceReport in src/correspondence.mjs).
console.log(
  JSON.stringify({
    ...result,
    trustSigned,
    correspondence: correspondenceReport(proof, result),
  }),
);

process.exit(result.valid ? 0 : 1);
