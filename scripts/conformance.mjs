#!/usr/bin/env node
// Conformance harness: runs one set of cases through BOTH verifiers (the Node CLI and the
// Python CLI), checks each result against its expectation, and checks that the two
// implementations agree with each other.
//
//   node scripts/conformance.mjs [--vectors <dir>] [--out <report.json>]
//
// <dir> holds cases.json in the format used by test/vectors/parmana-core-generated, with the
// record and trust files it names. The default is that directory. The same harness can run
// against records from a live deployment once they are published in that format (see
// docs/CONFORMANCE.md).
//
// Exit status: 0 when every case matches its expectation and the two verifiers agree on
// every case; 1 otherwise; 2 for a usage or read error.
//
// Requires Node 24 (ML-DSA-65 for hybrid records) and Python 3 with `cryptography` 48 or later,
// and the python/ folder of this repository on PYTHONPATH (set by this script).

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const nodeCli = join(root, "bin", "parmana-verify.mjs");
const pythonDir = join(root, "python");
const defaultVectors = join(root, "test", "vectors", "parmana-core-generated");

function parseArgs(argv) {
  const options = { vectors: defaultVectors, out: undefined };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--vectors") options.vectors = resolve(argv[++i] ?? "");
    else if (argv[i] === "--out") options.out = resolve(argv[++i] ?? "");
    else throw new Error(`unknown argument: ${argv[i]}`);
  }
  return options;
}

function setPath(object, path, value) {
  const keys = path.split(".");
  let node = object;
  for (const key of keys.slice(0, -1)) node = Array.isArray(node) ? node[Number(key)] : node[key];
  const last = keys.at(-1);
  if (Array.isArray(node)) node[Number(last)] = value;
  else node[last] = value;
}

function applyTrustEdits(trust, edits = []) {
  let keys = trust.keys;
  for (const edit of edits) {
    if (edit.remove !== undefined) {
      keys = keys.filter((key) => key.keyId !== edit.remove);
    } else {
      for (const key of keys) if (key.keyId === edit.keyId) Object.assign(key, edit.set);
    }
  }
  return { ...trust, keys };
}

function materialize(vectors, spec) {
  const record = JSON.parse(readFileSync(join(vectors, spec.record), "utf8"));
  for (const op of spec.tamper ?? []) setPath(record, op.path, op.value);
  const trust = {
    ...applyTrustEdits(JSON.parse(readFileSync(join(vectors, spec.trust), "utf8")), spec.trustEdits),
    ...(spec.trustFields ?? {}),
  };
  return { record, trust };
}

// Runs one CLI and returns its exit status and parsed JSON result. A result that is not JSON is
// recorded as a problem rather than thrown, so one bad output does not stop the run.
function runCli(command, args, env) {
  const proc = spawnSync(command, args, { encoding: "utf8", env });
  let result = null;
  let parseError = null;
  try {
    result = JSON.parse(proc.stdout);
  } catch (error) {
    parseError = `stdout is not JSON: ${String(error.message)}; stderr: ${(proc.stderr ?? "").trim().slice(0, 300)}`;
  }
  return { exitCode: proc.status, result, parseError };
}

function compare(spec, outcome) {
  const problems = [];
  const expect = spec.expect;
  if (outcome.parseError) problems.push(outcome.parseError);
  if (outcome.result) {
    if (outcome.result.valid !== expect.valid) {
      problems.push(`valid is ${outcome.result.valid}, expected ${expect.valid}`);
    }
    for (const [check, value] of Object.entries(expect.checks ?? {})) {
      if (outcome.result.checks?.[check] !== value) {
        problems.push(`check ${check} is ${outcome.result.checks?.[check]}, expected ${value}`);
      }
    }
    if (expect.correspondence !== undefined && outcome.result.correspondence?.status !== expect.correspondence) {
      problems.push(`correspondence is ${outcome.result.correspondence?.status}, expected ${expect.correspondence}`);
    }
    if (expect.errorIncludes !== undefined) {
      const text = JSON.stringify(outcome.result.errors ?? []);
      if (!text.includes(expect.errorIncludes)) problems.push(`errors do not include "${expect.errorIncludes}"`);
    }
  }
  const expectedExit = expect.valid ? 0 : 1;
  if (outcome.exitCode !== expectedExit) problems.push(`exit ${outcome.exitCode}, expected ${expectedExit}`);
  return problems;
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(String(error.message));
    process.exit(2);
  }

  let cases;
  try {
    cases = JSON.parse(readFileSync(join(options.vectors, "cases.json"), "utf8")).cases;
  } catch (error) {
    console.error(`cannot read cases.json in ${options.vectors}: ${error.message}`);
    process.exit(2);
  }

  const scratch = mkdtempSync(join(tmpdir(), "parmana-conformance-"));
  const pythonEnv = { ...process.env, PYTHONPATH: pythonDir };
  const report = {
    generatedAt: new Date().toISOString(),
    vectors: options.vectors,
    node: process.version,
    python: spawnSync("python3", ["--version"], { encoding: "utf8" }).stdout.trim() ||
      spawnSync("python3", ["--version"], { encoding: "utf8" }).stderr.trim(),
    cases: [],
    summary: { total: 0, passed: 0, failed: 0, disagreements: 0 },
  };

  try {
    cases.forEach((spec, index) => {
      let materialized;
      try {
        materialized = materialize(options.vectors, spec);
      } catch (error) {
        report.cases.push({ name: spec.name, pass: false, agree: false, problems: [`cannot build case: ${error.message}`] });
        return;
      }
      const recordPath = join(scratch, `case-${index}-record.json`);
      const trustPath = join(scratch, `case-${index}-trust.json`);
      writeFileSync(recordPath, JSON.stringify(materialized.record));
      writeFileSync(trustPath, JSON.stringify(materialized.trust));

      const node = runCli(process.execPath, [nodeCli, recordPath, trustPath], process.env);
      const python = runCli("python3", ["-m", "parmana_verifier", recordPath, trustPath], pythonEnv);

      const nodeProblems = compare(spec, node).map((p) => `node: ${p}`);
      const pythonProblems = compare(spec, python).map((p) => `python: ${p}`);
      const agree = node.result?.valid === python.result?.valid && node.exitCode === python.exitCode;
      const problems = [...nodeProblems, ...pythonProblems];
      if (!agree) {
        problems.push(
          `implementations disagree: node valid=${node.result?.valid} exit=${node.exitCode}, python valid=${python.result?.valid} exit=${python.exitCode}`,
        );
      }
      const pass = problems.length === 0;
      report.cases.push({
        name: spec.name,
        expected: { valid: spec.expect.valid },
        node: { exitCode: node.exitCode, valid: node.result?.valid ?? null },
        python: { exitCode: python.exitCode, valid: python.result?.valid ?? null },
        agree,
        pass,
        problems,
      });
    });
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }

  report.summary.total = report.cases.length;
  report.summary.passed = report.cases.filter((c) => c.pass).length;
  report.summary.failed = report.summary.total - report.summary.passed;
  report.summary.disagreements = report.cases.filter((c) => !c.agree).length;

  const text = JSON.stringify(report, null, 2);
  if (options.out) {
    mkdirSync(dirname(options.out), { recursive: true });
    writeFileSync(options.out, `${text}\n`);
  }
  console.log(
    `conformance: ${report.summary.passed}/${report.summary.total} cases match, ` +
      `${report.summary.disagreements} disagreement(s) between Node and Python`,
  );
  for (const c of report.cases.filter((x) => !x.pass)) {
    console.log(`  FAIL ${c.name}`);
    for (const p of c.problems) console.log(`       ${p}`);
  }
  process.exit(report.summary.failed === 0 && report.summary.disagreements === 0 ? 0 : 1);
}

main();
