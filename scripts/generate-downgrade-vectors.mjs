// Generates the shared vectors for the downgrade guard (decision D30) under test/vectors/downgrade-guard/.
// Each vector is a record, a trust document and the expected outcome. Both the Node and the Python tests
// read them. Run on Node 24+ with OpenSSL 3.5+, because the ML-DSA-65 signatures need it:
//
//   node scripts/generate-downgrade-vectors.mjs
//
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  makeHybridRecord,
  makeKeyPair,
  makeMlDsaKeyPair,
  makeRecord,
  trustEntry,
} from "../test/helpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = join(here, "..", "test", "vectors", "downgrade-guard");
mkdirSync(outDir, { recursive: true });

const CREATED = "2026-06-01T00:00:00.000Z";
const OPEN_FROM_2025 = "2025-01-01T00:00:00.000Z";

const ed = makeKeyPair();
const ml = makeMlDsaKeyPair();

function edTrust(overrides = {}) {
  return trustEntry("ed-key", "ed25519", ed, {
    validFrom: OPEN_FROM_2025,
    ...overrides,
  });
}

function mlTrust(overrides = {}) {
  return trustEntry("ml-key", "dilithium3", ml, {
    validFrom: OPEN_FROM_2025,
    ...overrides,
  });
}

const vectors = [
  {
    name: "ed-only-ml-required",
    description:
      "Signed by the Ed25519 key only, while the ML-DSA key was valid at creation. Refused: the downgrade guard.",
    record: makeRecord({ createdAt: CREATED }, ed, "ed-key"),
    trust: { keys: [edTrust(), mlTrust()] },
    expect: {
      valid: false,
      errorIncludes: 'keyId "ml-key" was valid when the record was created',
    },
  },
  {
    name: "ed-only-ml-not-yet-valid",
    description:
      "Signed by the Ed25519 key only, and the ML-DSA key's window starts after creation. Accepted.",
    record: makeRecord({ createdAt: CREATED }, ed, "ed-key"),
    trust: {
      keys: [edTrust(), mlTrust({ validFrom: "2026-07-01T00:00:00.000Z" })],
    },
    expect: { valid: true },
  },
  {
    name: "ed-only-ml-retired-before-creation",
    description:
      "Signed by the Ed25519 key only, and the ML-DSA key's window ended before creation. Accepted.",
    record: makeRecord({ createdAt: CREATED }, ed, "ed-key"),
    trust: {
      keys: [edTrust(), mlTrust({ validUntil: "2026-01-01T00:00:00.000Z" })],
    },
    expect: { valid: true },
  },
  {
    name: "ed-only-ml-compromised",
    description:
      "Signed by the Ed25519 key only, and the ML-DSA key is marked compromised. A compromised key is not required to sign. Accepted.",
    record: makeRecord({ createdAt: CREATED }, ed, "ed-key"),
    trust: { keys: [edTrust(), mlTrust({ compromised: true })] },
    expect: { valid: true },
  },
  {
    name: "hybrid-both-required",
    description:
      "Signed by both keys, both windows open at creation. Accepted.",
    record: makeHybridRecord({ createdAt: CREATED }, { ed, ml }),
    trust: { keys: [edTrust(), mlTrust()] },
    expect: { valid: true },
  },
  {
    name: "hybrid-ml-entry-removed",
    description:
      "Signed by both keys, with the ML-DSA entry removed from the signatures array. Refused, as in ed-only-ml-required.",
    record: (() => {
      const full = makeHybridRecord({ createdAt: CREATED }, { ed, ml });
      return {
        ...full,
        signatures: full.signatures.filter((s) => s.algorithm === "ed25519"),
      };
    })(),
    trust: { keys: [edTrust(), mlTrust()] },
    expect: {
      valid: false,
      errorIncludes: 'keyId "ml-key" was valid when the record was created',
    },
  },
];

for (const vector of vectors) {
  writeFileSync(
    join(outDir, `${vector.name}.json`),
    `${JSON.stringify(vector, null, 2)}\n`,
  );
  console.log(`wrote ${vector.name}`);
}
