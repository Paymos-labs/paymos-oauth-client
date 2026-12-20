import { sanitizeForDisplay } from "./redactor.js";

export type OAuthErrorCode =
  | "invalid_url"
  | "invalid_parameter"
  | "invalid_pkce"
  | "invalid_state"
  | "issuer_mismatch"
  | "resource_mismatch"
  | "discovery_failed"
  | "registration_failed"
  | "token_error"
  | "revocation_failed"
  | "loopback_error"
  | "authorization_denied"
  | "authorization_timeout"
  | "authorization_cancelled"
  | "response_too_large"
  | "network_error"
  | "store_error";

export interface OAuthClientErrorOptions {
  readonly status?: number | undefined;
  readonly oauthError?: string | undefined;
  readonly oauthErrorDescription?: string | undefined;
  readonly oauthErrorUri?: string | undefined;
  readonly secrets?: readonly (string | null | undefined)[] | undefined;
  readonly cause?: unknown;
}

/**
 * Wraps an arbitrary error cause into a sanitized `Error` preserving only the
 * redacted `name` and `message`, omitting raw stack traces, nested causes, and
 * arbitrary own properties that could contain unredacted secrets.
 */
export function sanitizeErrorCause(
  cause: unknown,
  secrets?: readonly (string | null | undefined)[],
): Error | undefined {
  if (cause === undefined || cause === null) return undefined;
  if (cause instanceof Error) {
    const safeName = sanitizeForDisplay(cause.name, secrets) || "Error";
    const safeMessage = sanitizeForDisplay(cause.message, secrets) || safeName;
    const wrapped = new Error(safeMessage);
    wrapped.name = safeName;
    delete wrapped.stack;
    return wrapped;
  }
  if (typeof cause === "string") {
    const safeMessage = sanitizeForDisplay(cause, secrets);
    if (safeMessage.length === 0) return undefined;
    const wrapped = new Error(safeMessage);
    wrapped.name = "Error";
    delete wrapped.stack;
    return wrapped;
  }
  return undefined;
}

/**
 * Typed OAuth 2.1 client error whose message, RFC 6749 error fields, and error
 * cause are fail-closed secret-redacted and display-sanitized on construction.
 */
export class OAuthClientError extends Error {
  readonly code: OAuthErrorCode;
  readonly status?: number | undefined;
  readonly oauthError?: string | undefined;
  readonly oauthErrorDescription?: string | undefined;
  readonly oauthErrorUri?: string | undefined;

  constructor(
    code: OAuthErrorCode,
    message: string,
    options: OAuthClientErrorOptions = {},
  ) {
    const safeMessage = sanitizeForDisplay(message, options.secrets) || code;
    const safeCause = sanitizeErrorCause(options.cause, options.secrets);
    super(`${code}: ${safeMessage}`, safeCause !== undefined ? { cause: safeCause } : undefined);
    this.name = "OAuthClientError";
    this.code = code;
    if (options.status !== undefined) {
      this.status = options.status;
    }
    if (options.oauthError !== undefined) {
      this.oauthError = sanitizeForDisplay(options.oauthError, options.secrets);
    }
    if (options.oauthErrorDescription !== undefined) {
      this.oauthErrorDescription = sanitizeForDisplay(
        options.oauthErrorDescription,
        options.secrets,
      );
    }
    if (options.oauthErrorUri !== undefined) {
      this.oauthErrorUri = sanitizeForDisplay(options.oauthErrorUri, options.secrets);
    }
  }
}
