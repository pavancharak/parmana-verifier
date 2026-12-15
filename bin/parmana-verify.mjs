#!/usr/bin/env node
// Usage:
//   parmana-verify <proof.json> <trust.json> --trust-anchor <public-key.pem>
//   parmana-verify <proof.json> <trust.json> --unsigned-trust      (local tests only)
//   parmana-verify <proof.json> <trust.json> --trust-anchor <key.pem> --policy <policy.json> --policy-key <owner.pem>
//   parmana-verify key-fingerprint <public-key.pem>
//   parmana-verify policy-v2 <evidence.json>   (the evidence chain, and any review outcome in it)
//
// verify exits 0 = valid, 1 = invalid, 2 = usage, read or trust-file error.
// The trust file must be signed: <trust.json>.sig is a detached Ed25519 signature over its exact bytes,
// made by the key given as --trust-anchor (decision D30). --unsigned-trust skips that check and says so.
// key-fingerprint prints the "sha256:..." value to pin in a trust file.

import { readFileSync } from "node:fs";
import { verifyExecutionTrustRecord } from "../src/verify.mjs";
import { verifyVerifierPolicy } from "../src/policy.mjs";
import { keyFingerprint, parseTrustPolicy } from "../src/trust.mjs";
import { checkTrustRecordCorrespondence } from "../src/correspondence.mjs";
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
  let policyPath;
  let policyKeyPath;
  const rest = [];

  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--trust-anchor" || argv[i] === "--policy" || argv[i] === "--policy-key") {
      const value = argv[i + 1];

      if (value === undefined || value.startsWith("--")) {
        console.error(USAGE);
        process.exit(2);
      }

      if (argv[i] === "--trust-anchor") anchorPath = value;
      else if (argv[i] === "--policy") policyPath = value;
      else policyKeyPath = value;

      i++;
    } else if (argv[i] === "--unsigned-trust") {
      unsigned = true;
    } else {
      rest.push(argv[i]);
    }
  }

  return { anchorPath, unsigned, policyPath, policyKeyPath, rest };
}

const { anchorPath, unsigned, policyPath, policyKeyPath, rest } = takeTrustFlags(args);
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

// With --policy, the signed policy decides which signatures a record needs, and the trust file's
// hybridRequiredFrom is ignored. The policy is checked against the owner key given as --policy-key.
let verifiedPolicy = null;

if (policyPath !== undefined || policyKeyPath !== undefined) {
  if (policyPath === undefined || policyKeyPath === undefined) {
    console.error("read error: --policy and --policy-key must be given together.");
    process.exit(2);
  }

  let policyDocument;
  let ownerKeyPem;

  try {
    policyDocument = JSON.parse(readFileSync(policyPath, "utf8"));
    ownerKeyPem = readFileSync(policyKeyPath, "utf8");
  } catch (error) {
    console.error(`read error: ${error.message}`);
    process.exit(2);
  }

  verifiedPolicy = verifyVerifierPolicy(policyDocument, ownerKeyPem);

  if (!verifiedPolicy.valid) {
    console.error(`policy error: ${verifiedPolicy.errors.join(" ")}`);
    process.exit(2);
  }

  if (policy.hybridRequiredFrom !== null) {
    console.error(
      "warning: hybridRequiredFrom in the trust file is ignored: the policy decides which signatures are required.",
    );
  }
}

const result = verifyExecutionTrustRecord(
  proof,
  policy.keys,
  verifiedPolicy === null ? { hybridRequiredFrom: policy.hybridRequiredFrom ?? undefined } : { verifiedPolicy },
);

// The correspondence report does not change `valid` or the exit code (see src/correspondence.mjs).
console.log(
  JSON.stringify({
    ...result,
    trustSigned,
    ...(verifiedPolicy === null ? {} : { policyVerified: true }),
    correspondence: checkTrustRecordCorrespondence(proof),
  }),
);

process.exit(result.valid ? 0 : 1);
