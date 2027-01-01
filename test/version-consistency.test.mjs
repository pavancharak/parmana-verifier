import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { checkVersions } from "../scripts/release/check-version.mjs";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..");

function fixture(overrides = {}) {
  const dir = mkdtempSync(join(tmpdir(), "verifier-version-"));
  const files = {
    "package.json": JSON.stringify({ version: "6.0.9" }),
    "python/pyproject.toml": 'version = "6.0.9"\n',
    "python/parmana_verifier/__init__.py": '__version__ = "6.0.9"\n',
    "CHANGELOG.md": "# Changelog\n\n## [6.0.9]\n\n- Notes.\n",
    ...overrides,
  };
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(join(dir, file, ".."), { recursive: true });
    writeFileSync(join(dir, file), text);
  }
  return dir;
}

test("the repository's version fields and changelog agree", () => {
  assert.deepEqual(checkVersions(repo), []);
});

test("agreeing fixture passes", () => {
  assert.deepEqual(checkVersions(fixture()), []);
});

test("a Python version that differs is refused", () => {
  const problems = checkVersions(fixture({ "python/parmana_verifier/__init__.py": '__version__ = "6.0.8"\n' }));
  assert.ok(problems.some((p) => p.startsWith("versions differ")));
});

test("a changelog whose newest entry is another version is refused", () => {
  const problems = checkVersions(fixture({ "CHANGELOG.md": "# Changelog\n\n## [6.0.8]\n" }));
  assert.ok(problems.some((p) => p.includes("newest release is 6.0.8")));
});

test("a missing field is refused", () => {
  const problems = checkVersions(fixture({ "python/pyproject.toml": "[project]\n" }));
  assert.ok(problems.some((p) => p.includes("python/pyproject.toml: no version found")));
});
