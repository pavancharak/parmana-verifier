#!/usr/bin/env node
// Signs and checks verifier policy files (VERIFIER-POLICY.md). Run by the policy owner, not by a verifier.
//
//   parmana-policy payload <policy.json>
//       Prints the bytes the owner's key must sign, as base64. Use this with a hardware token or any
//       signer that keeps the private key off this machine.
//
//   parmana-policy attach <policy.json> --signature <base64> --owner-key <owner-public.pem> [--out <file>]
//       Adds a signature made outside this tool. Refuses unless the signed policy verifies against the owner key.
//
//   parmana-policy sign <policy.json> --private-key <owner-private.pem> --owner-key <owner-public.pem> [--out <file>]
//       Signs with a private key file. Refuses unless the key is the pair of the owner public key, and the
//       signed policy verifies. Use this only where the private key may sit on disk, such as a test.
//
//   parmana-policy check <signed-policy.json> --owner-key <owner-public.pem>
//       Prints the verifier's result as JSON. Exit 0 when the policy verifies, 1 when it does not.
//
// Exit codes: 0 done, 1 the policy did not verify (check only), 2 usage, read or signing error.
// The private key is read from its file and never printed. Without --out, the signed policy goes to stdout.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { attachPolicySignature, policySigningPayload, signVerifierPolicy, verifyVerifierPolicy } from "../src/policy.mjs";

const USAGE = [
  "usage: parmana-policy payload <policy.json>",
  "       parmana-policy attach <policy.json> --signature <base64> --owner-key <owner-public.pem> [--out <file>]",
  "       parmana-policy sign <policy.json> --private-key <owner-private.pem> --owner-key <owner-public.pem> [--out <file>]",
  "       parmana-policy check <signed-policy.json> --owner-key <owner-public.pem>",
].join("\n");

function fail(message, code = 2) {
  console.error(message);
  process.exit(code);
}

// Pulls --name <value> flags out of argv. Returns { flags, positional }, or exits on a flag with no value.
function parseArgs(argv) {
  const flags = {};
  const positional = [];
  const valued = new Set(["--signature", "--owner-key", "--private-key", "--out"]);

  for (let i = 0; i < argv.length; i++) {
    if (valued.has(argv[i])) {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) {
        fail(USAGE);
      }
      flags[argv[i]] = value;
      i++;
    } else if (argv[i].startsWith("--")) {
      fail(`unknown flag ${argv[i]}\n${USAGE}`);
    } else {
      positional.push(argv[i]);
    }
  }

  return { flags, positional };
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    fail(`read error: ${path}: ${error.message}`);
  }
}

function readText(path, label) {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    fail(`read error: ${label} ${path}: ${error.message}`);
  }
}

// Writes the signed policy to --out (never overwriting an existing file) or to stdout.
function emit(signed, out) {
  const text = `${JSON.stringify(signed, null, 2)}\n`;

  if (out === undefined) {
    process.stdout.write(text);
    return;
  }

  if (existsSync(out)) {
    fail(`refusing to overwrite ${out}: choose another --out path.`);
  }

  writeFileSync(out, text, { flag: "wx" });
  console.error(`wrote ${out}`);
}

const [command, ...rest] = process.argv.slice(2);
const { flags, positional } = parseArgs(rest);

if (command === "payload") {
  if (positional.length !== 1) fail(USAGE);
  try {
    const payload = policySigningPayload(readJson(positional[0]));
    process.stdout.write(`${Buffer.from(payload).toString("base64")}\n`);
    process.exit(0);
  } catch (error) {
    fail(`policy error: ${error.message}`);
  }
}

if (command === "attach") {
  if (positional.length !== 1 || !flags["--signature"] || !flags["--owner-key"]) fail(USAGE);
  const unsigned = readJson(positional[0]);
  const ownerKey = readText(flags["--owner-key"], "owner key");
  try {
    emit(attachPolicySignature(unsigned, flags["--signature"], ownerKey), flags["--out"]);
    process.exit(0);
  } catch (error) {
    fail(`policy error: ${error.message}`);
  }
}

if (command === "sign") {
  if (positional.length !== 1 || !flags["--private-key"] || !flags["--owner-key"]) fail(USAGE);
  const unsigned = readJson(positional[0]);
  const ownerKey = readText(flags["--owner-key"], "owner key");
  const privateKey = readText(flags["--private-key"], "private key");
  try {
    emit(signVerifierPolicy(unsigned, privateKey, ownerKey), flags["--out"]);
    process.exit(0);
  } catch (error) {
    fail(`policy error: ${error.message}`);
  }
}

if (command === "check") {
  if (positional.length !== 1 || !flags["--owner-key"]) fail(USAGE);
  const signed = readJson(positional[0]);
  const ownerKey = readText(flags["--owner-key"], "owner key");
  const result = verifyVerifierPolicy(signed, ownerKey);
  console.log(JSON.stringify(result));
  process.exit(result.valid ? 0 : 1);
}

fail(USAGE);
