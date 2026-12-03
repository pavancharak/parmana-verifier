// Use the command-line tool the way an auditor would: verify a proof file against a signed trust file,
// and check the exit codes that scripts can rely on.
//
// The trust file must be signed (decision D30). This example signs it with a throwaway key, the way an
// operator would, and passes that key as --trust-anchor. The vectors shipped with this repository are not
// signed, so they are only used here as input.
//
// Run: node examples/06-command-line.mjs
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { heading, loadVector } from "./shared.mjs";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BIN = fileURLToPath(new URL("../bin/parmana-verify.mjs", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "parmana-cli-example-"));
const trust = loadVector("parmana-core-generated/trust-v3-single.json");
const trustPath = join(dir, "trust.json");
const trustBytes = Buffer.from(JSON.stringify(trust));
writeFileSync(trustPath, trustBytes);

// The operator signs the trust file with a key the verifier never holds, and gives the verifier only the public half.
const trustSigning = generateKeyPairSync("ed25519");
const anchorPath = join(dir, "trust-anchor.pem");
writeFileSync(anchorPath, trustSigning.publicKey.export({ format: "pem", type: "spki" }));
writeFileSync(`${trustPath}.sig`, sign(null, trustBytes, trustSigning.privateKey));
const signed = ["--trust-anchor", anchorPath];

function run(args) {
  return spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8" });
}

const proofFile = join(dir, "proof.json");
const tamperedFile = join(dir, "tampered.json");
const record = loadVector("parmana-core-generated/v3-single-record.json");
writeFileSync(proofFile, JSON.stringify(record));
writeFileSync(tamperedFile, JSON.stringify({ ...record, transaction: { ...record.transaction, signals: { amount: 999 } } }));

heading("1. Verify a valid record");
const valid = run([proofFile, trustPath, ...signed]);
console.log(`exit ${valid.status}`);
console.log(valid.stdout.trim());

heading("2. Verify a tampered record");
const tampered = run([tamperedFile, trustPath, ...signed]);
console.log(`exit ${tampered.status}`);
console.log(tampered.stdout.trim());

heading("3. Refuse an unsigned trust file");
const unsigned = run([proofFile, trustPath]);
console.log(`exit ${unsigned.status}`);
console.log(unsigned.stderr.trim());

heading("4. Usage error");
const usage = run([]);
console.log(`exit ${usage.status}`);
console.log(usage.stderr.trim());

heading("5. Fingerprint a public key, for pinning");
const keyPem = trust.keys[0].publicKeyPem;
const keyFile = join(dir, "key.pem");
writeFileSync(keyFile, keyPem);
const fingerprint = run(["key-fingerprint", keyFile]);
console.log(`exit ${fingerprint.status}`);
console.log(fingerprint.stdout.trim());

// The exit codes a script can rely on: 0 valid, 1 invalid, 2 usage or trust-file error.
process.exitCode =
  valid.status === 0 && tampered.status === 1 && unsigned.status === 2 && usage.status === 2 && fingerprint.status === 0
    ? 0
    : 1;
