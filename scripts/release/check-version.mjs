#!/usr/bin/env node
// Checks that every place the verifier's version is written agrees, and that the changelog's
// newest release entry is that version. Run in CI, so a release cannot drift from its fields.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/** Returns a list of problems. An empty list means the versions agree. */
export function checkVersions(root) {
  const read = (file) => readFileSync(join(root, file), "utf8");
  const problems = [];

  const npm = JSON.parse(read("package.json")).version;
  const pyproject = read("python/pyproject.toml").match(/^version\s*=\s*"([^"]+)"/m)?.[1];
  const pyModule = read("python/parmana_verifier/__init__.py").match(/^__version__\s*=\s*"([^"]+)"/m)?.[1];
  const changelogTop = read("CHANGELOG.md").match(/^## \[(\d+\.\d+\.\d+)\]/m)?.[1];

  const fields = { "package.json": npm, "python/pyproject.toml": pyproject, "python/parmana_verifier/__init__.py": pyModule };
  for (const [file, value] of Object.entries(fields)) {
    if (value === undefined) problems.push(`${file}: no version found`);
  }
  const found = Object.values(fields).filter((value) => value !== undefined);
  if (new Set(found).size > 1) {
    problems.push(`versions differ: ${Object.entries(fields).map(([f, v]) => `${f}=${v}`).join(", ")}`);
  }
  if (changelogTop === undefined) {
    problems.push("CHANGELOG.md: no release entry found");
  } else if (npm !== undefined && changelogTop !== npm) {
    problems.push(`CHANGELOG.md newest release is ${changelogTop}, but the version is ${npm}`);
  }
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = fileURLToPath(new URL("../..", import.meta.url));
  const problems = checkVersions(root);
  if (problems.length > 0) {
    for (const problem of problems) console.error(`version check: ${problem}`);
    process.exit(1);
  }
  console.log("version check: all version fields agree with the changelog");
}
