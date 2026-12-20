import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { OAuthClientError } from "./errors.js";

/** RFC 7636 §4.1 minimum code_verifier length in characters. */
export const MIN_CODE_VERIFIER_LENGTH = 43;
/** RFC 7636 §4.1 maximum code_verifier length in characters. */
export const MAX_CODE_VERIFIER_LENGTH = 128;
/** Default entropy bytes for PKCE code_verifier (32 bytes -> 43 base64url chars). */
export const DEFAULT_CODE_VERIFIER_BYTES = 32;
/** Minimum entropy bytes for PKCE code_verifier (32 bytes -> 43 base64url chars). */
export const MIN_CODE_VERIFIER_BYTES = 32;
/** Maximum entropy bytes for PKCE code_verifier (96 bytes -> 128 base64url chars). */
export const MAX_CODE_VERIFIER_BYTES = 96;

/** Minimum entropy bytes for OAuth state parameter (256 bits). */
export const MIN_STATE_BYTES = 32;
/** Default entropy bytes for OAuth state parameter (256 bits -> 43 base64url chars). */
export const DEFAULT_STATE_BYTES = 32;
/** Maximum entropy bytes for OAuth state parameter. */
export const MAX_STATE_BYTES = 128;

/** RFC 7636 §4.1 unreserved character set: ALPHA / DIGIT / "-" / "." / "_" / "~". */
const CODE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
/** Printable non-whitespace ASCII for OAuth state tokens (rejects controls, spaces, non-ASCII). */
const PRINTABLE_ASCII_TOKEN_RE = /^[\x21-\x7e]+$/;

export interface PkcePair {
  readonly codeVerifier: string;
  readonly codeChallenge: string;
  readonly codeChallengeMethod: "S256";
}

/**
 * Generates a cryptographically random RFC 7636 / OAuth 2.1 `code_verifier`
 * using Node's CSPRNG (`crypto.randomBytes`), encoded as base64url.
 *
 * `byteLength` must be an integer between `32` (43 chars) and `96` (128 chars).
 */
export function generateCodeVerifier(byteLength = DEFAULT_CODE_VERIFIER_BYTES): string {
  if (
    !Number.isInteger(byteLength) ||
    byteLength < MIN_CODE_VERIFIER_BYTES ||
    byteLength > MAX_CODE_VERIFIER_BYTES
  ) {
    throw new OAuthClientError(
      "invalid_pkce",
      `PKCE byteLength must be an integer between ${MIN_CODE_VERIFIER_BYTES} and ${MAX_CODE_VERIFIER_BYTES}.`,
    );
  }
  return randomBytes(byteLength).toString("base64url");
}

/**
 * Validates that a caller-supplied `code_verifier` complies with RFC 7636 §4.1
 * (43..128 unreserved ASCII characters: `A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`).
 */
export function validateCodeVerifier(verifier: string): string {
  if (typeof verifier !== "string" || !CODE_VERIFIER_RE.test(verifier)) {
    throw new OAuthClientError(
      "invalid_pkce",
      "PKCE code_verifier must be 43..128 RFC 7636 unreserved ASCII characters.",
      { secrets: typeof verifier === "string" ? [verifier] : undefined },
    );
  }
  return verifier;
}

/**
 * Computes the OAuth 2.1 / RFC 7636 `S256` code challenge:
 * `base64url(SHA-256(ASCII(code_verifier)))`.
 */
export function deriveCodeChallenge(codeVerifier: string): string {
  const valid = validateCodeVerifier(codeVerifier);
  return createHash("sha256").update(valid, "ascii").digest("base64url");
}

/**
 * Creates a fresh OAuth 2.1 PKCE (`S256`) verifier and challenge pair.
 */
export function createPkcePair(byteLength = DEFAULT_CODE_VERIFIER_BYTES): PkcePair {
  const codeVerifier = generateCodeVerifier(byteLength);
  const codeChallenge = deriveCodeChallenge(codeVerifier);
  return Object.freeze({
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256" as const,
  });
}

/**
 * Generates a cryptographically random OAuth `state` parameter (>= 32 random bytes,
 * base64url encoded) for CSRF binding.
 */
export function generateState(byteLength = DEFAULT_STATE_BYTES): string {
  if (
    !Number.isInteger(byteLength) ||
    byteLength < MIN_STATE_BYTES ||
    byteLength > MAX_STATE_BYTES
  ) {
    throw new OAuthClientError(
      "invalid_state",
      `State byteLength must be an integer between ${MIN_STATE_BYTES} and ${MAX_STATE_BYTES}.`,
    );
  }
  return randomBytes(byteLength).toString("base64url");
}

/**
 * Verifies an OAuth `state` callback value in constant time using `crypto.timingSafeEqual`.
 * Rejects empty strings, non-strings, control characters, whitespace, non-ASCII characters,
 * and length mismatches.
 */
export function verifyState(
  expected: string,
  received: string | null | undefined,
): boolean {
  if (
    typeof expected !== "string" ||
    typeof received !== "string" ||
    expected.length === 0 ||
    received.length === 0
  ) {
    return false;
  }
  if (!PRINTABLE_ASCII_TOKEN_RE.test(expected) || !PRINTABLE_ASCII_TOKEN_RE.test(received)) {
    return false;
  }
  const expectedBuf = Buffer.from(expected, "ascii");
  const receivedBuf = Buffer.from(received, "ascii");
  if (expectedBuf.length !== receivedBuf.length) {
    return false;
  }
  return timingSafeEqual(expectedBuf, receivedBuf);
}

/**
 * Throws `OAuthClientError("invalid_state", ...)` if `received` does not match
 * `expected` in constant time.
 */
export function assertValidState(
  expected: string,
  received: string | null | undefined,
): void {
  if (!verifyState(expected, received)) {
    throw new OAuthClientError(
      "invalid_state",
      "OAuth callback state validation failed.",
    );
  }
}
