// Trust-file signing (decision D30). A trust file is trusted only with a detached signature over
// its exact bytes, in `<trust>.sig`, made by the key whose public half is the trust anchor. The anchor is
// supplied by the operator on the command line, outside the trust file, so changing the file alone
// cannot change which keys it trusts.
import { createPublicKey, verify } from "node:crypto";
import { signatureAlgorithmNames, trustAnchorAlgorithm } from "./algorithms.mjs";

export const TRUST_SIGNATURE_SUFFIX = ".sig";

// Returns { valid: true } or { valid: false, reason }. Never throws for a bad anchor or signature.
export function verifyTrustFileSignature(
  trustBytes,
  signatureBytes,
  anchorPem,
) {
  let anchor;

  try {
    anchor = createPublicKey(anchorPem);
  } catch {
    return {
      valid: false,
      reason: "the trust anchor is not a valid PEM public key.",
    };
  }

  const anchorAlgorithm = trustAnchorAlgorithm(anchor.asymmetricKeyType);

  if (!anchorAlgorithm || !anchorAlgorithm.available()) {
    return {
      valid: false,
      reason: `the trust anchor must be a public key of a supported algorithm: ${signatureAlgorithmNames().join(", ")}.`,
    };
  }

  let valid = false;

  try {
    valid = verify(null, trustBytes, anchor, signatureBytes);
  } catch {
    valid = false;
  }

  return valid
    ? { valid: true }
    : {
        valid: false,
        reason:
          "the trust file's signature does not verify against the trust anchor.",
      };
}
