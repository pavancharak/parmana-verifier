// Signature algorithms the verifier can check, and the trust-anchor key types it accepts.
//
// A record names the algorithm of each signature, and a trust file names the algorithm of each key.
// Both are looked up here. An algorithm is accepted only if it is listed in this registry. Records
// and trust files cannot add one at runtime.
//
// To support a new algorithm: add an entry here, add the matching entry to
// python/parmana_verifier/algorithms.py, and add shared conformance vectors that both verifiers pass.
//
// Fields:
//   name                the name a record or trust file uses
//   keyType             the Node key type a public key must have
//   commitment          whether a message over RAW_MESSAGE_LIMIT_BYTES may be signed as a commitment
//   anchor              whether a public key of this type may be the trust anchor for a trust file
//   available()         whether this runtime can check the algorithm
//   unavailableReason   the error to report when available() is false

import { generateKeyPairSync } from "node:crypto";

let mlDsa;

function mlDsaAvailable() {
  if (mlDsa === undefined) {
    try {
      generateKeyPairSync("ml-dsa-65");
      mlDsa = true;
    } catch {
      mlDsa = false;
    }
  }

  return mlDsa;
}

// A Map, not a plain object, so names such as "constructor" are never found by accident.
const REGISTRY = new Map([
  [
    "ed25519",
    {
      name: "ed25519",
      keyType: "ed25519",
      commitment: true,
      anchor: true,
      available: () => true,
      unavailableReason: null,
    },
  ],
  [
    "ml-dsa-65",
    {
      name: "ml-dsa-65",
      keyType: "ml-dsa-65",
      commitment: false,
      anchor: true,
      available: mlDsaAvailable,
      unavailableReason: "algorithm ml-dsa-65 needs Node 24 or later with OpenSSL 3.5 or later.",
    },
  ],
]);

// The entry for a signature algorithm name, or undefined if the name is not registered.
export function signatureAlgorithm(name) {
  return typeof name === "string" ? REGISTRY.get(name) : undefined;
}

export function signatureAlgorithmNames() {
  return [...REGISTRY.keys()];
}

// The entry whose key type a trust anchor must have, or undefined if no registered algorithm
// may anchor a trust file with that key type.
export function trustAnchorAlgorithm(keyType) {
  for (const algorithm of REGISTRY.values()) {
    if (algorithm.anchor && algorithm.keyType === keyType) return algorithm;
  }

  return undefined;
}
