import type { TokenEndpointAuthMethod } from "./dcr.js";
import { OAuthClientError } from "./errors.js";
import {
  cancelResponseBody,
  combineAbortSignals,
  isAbortOrTimeoutError,
  isPlainObject,
  normalizeMaxBytes,
  normalizeTimeoutMs,
  parseOAuthErrorBody,
  parseSafeJson,
  readBoundedResponseText,
  validateExtraHeaders,
} from "./http.js";
import { validateCodeVerifier } from "./pkce.js";
import { containsControlChar, containsLoneSurrogate } from "./redactor.js";
import { InMemoryTokenStore, type StoredTokenSet, type TokenStore } from "./store.js";
import { validateEndpointUrl, validateRedirectUri, validateResourceUrl } from "./url.js";

/** Default HTTP timeout for token & revocation requests (30 seconds). */
export const DEFAULT_TOKEN_TIMEOUT_MS = 30_000;
/** Default streaming response cap for token endpoint responses (1 MiB). */
export const DEFAULT_MAX_TOKEN_RESPONSE_BYTES = 1_048_576;
/** Minimum allowed `expires_in` value in seconds. */
export const MIN_EXPIRES_IN_SECONDS = 1;
/** Maximum allowed `expires_in` value in seconds (1 year). */
export const MAX_EXPIRES_IN_SECONDS = 31_536_000;
/** Default proactive expiry skew window for `TokenManager` (30 seconds). */
export const DEFAULT_EXPIRY_SKEW_MS = 30_000;

const CODE_CHALLENGE_S256_RE = /^[A-Za-z0-9_-]{43}$/;
const PRINTABLE_ASCII_NO_SPACE_RE = /^[\x21-\x7e]+$/;
const RESERVED_AUTH_PARAMS: ReadonlySet<string> = new Set([
  "response_type",
  "client_id",
  "redirect_uri",
  "code_challenge",
  "code_challenge_method",
  "code_verifier",
  "state",
  "scope",
  "resource",
]);

export interface BuildAuthorizationUrlParams {
  readonly authorizationEndpoint: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly codeChallengeMethod?: "S256" | undefined;
  readonly state: string;
  readonly scope?: string | undefined;
  /** Optional RFC 8707 Resource Indicator URL. */
  readonly resource?: string | undefined;
  readonly extraParams?: Readonly<Record<string, string>> | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
}

export interface TokenSet {
  readonly accessToken: string;
  readonly tokenType: "Bearer";
  readonly expiresIn?: number | undefined;
  readonly expiresAt?: number | undefined;
  readonly refreshToken?: string | undefined;
  readonly scope?: string | undefined;
  readonly idToken?: string | undefined;
}

export interface TokenRequestBaseOptions {
  readonly tokenEndpoint: string;
  readonly clientId: string;
  readonly clientSecret?: string | undefined;
  readonly tokenEndpointAuthMethod?: TokenEndpointAuthMethod | undefined;
  readonly resource?: string | undefined;
  readonly fetch?: typeof fetch | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly now?: (() => number) | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
}

export interface ExchangeAuthorizationCodeParams extends TokenRequestBaseOptions {
  readonly code: string;
  readonly redirectUri: string;
  readonly codeVerifier: string;
}

export interface RefreshAccessTokenParams extends TokenRequestBaseOptions {
  readonly refreshToken: string;
  readonly scope?: string | undefined;
  /**
   * When `true` (default), retains the submitted `refreshToken` if the authorization
   * server does not issue a rotated replacement `refresh_token`.
   */
  readonly preserveRefreshToken?: boolean | undefined;
}

export interface RevokeTokenParams {
  readonly revocationEndpoint: string;
  readonly clientId: string;
  readonly token: string;
  readonly tokenTypeHint?: "access_token" | "refresh_token" | undefined;
  readonly clientSecret?: string | undefined;
  readonly tokenEndpointAuthMethod?: TokenEndpointAuthMethod | undefined;
  readonly fetch?: typeof fetch | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
}

function validateCleanNonEmptyToken(
  value: unknown,
  fieldName: string,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    containsControlChar(value) ||
    containsLoneSurrogate(value) ||
    /\s/.test(value)
  ) {
    throw new OAuthClientError(
      "invalid_parameter",
      `${fieldName} must be a non-empty string without whitespace or control characters.`,
      { secrets },
    );
  }
  return value;
}

function validateClientId(clientId: string): string {
  if (
    typeof clientId !== "string" ||
    clientId.trim().length === 0 ||
    clientId.length > 512 ||
    containsControlChar(clientId) ||
    containsLoneSurrogate(clientId)
  ) {
    throw new OAuthClientError(
      "invalid_parameter",
      "clientId must be a non-empty string without control characters.",
    );
  }
  return clientId;
}

function encodeRfc6749FormComponent(value: string): string {
  // RFC 6749 §2.3.1 application/x-www-form-urlencoded encoding: encode ! ' ( ) * ~ and spaces as +
  return encodeURIComponent(value)
    .replace(/[!'()*~]/g, (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`)
    .replace(/%20/g, "+");
}

function applyClientAuth(
  headers: Headers,
  body: URLSearchParams,
  clientId: string,
  clientSecret: string | undefined,
  authMethod: TokenEndpointAuthMethod | undefined,
  secrets: (string | null | undefined)[],
): void {
  const effectiveMethod: TokenEndpointAuthMethod =
    authMethod ?? (clientSecret !== undefined ? "client_secret_basic" : "none");

  if (effectiveMethod === "none") {
    if (clientSecret !== undefined) {
      throw new OAuthClientError(
        "invalid_parameter",
        "clientSecret cannot be provided when tokenEndpointAuthMethod is \"none\".",
        { secrets },
      );
    }
    body.set("client_id", clientId);
    return;
  }

  if (
    typeof clientSecret !== "string" ||
    clientSecret.length === 0 ||
    containsControlChar(clientSecret) ||
    containsLoneSurrogate(clientSecret)
  ) {
    throw new OAuthClientError(
      "invalid_parameter",
      `clientSecret is required for tokenEndpointAuthMethod "${effectiveMethod}".`,
      { secrets },
    );
  }

  if (effectiveMethod === "client_secret_basic") {
    const credentials = `${encodeRfc6749FormComponent(clientId)}:${encodeRfc6749FormComponent(clientSecret)}`;
    const basicValue = Buffer.from(credentials, "utf8").toString("base64");
    secrets.push(basicValue);
    headers.set("Authorization", `Basic ${basicValue}`);
    return;
  }

  if (effectiveMethod === "client_secret_post") {
    body.set("client_id", clientId);
    body.set("client_secret", clientSecret);
    return;
  }

  throw new OAuthClientError(
    "invalid_parameter",
    `Unsupported tokenEndpointAuthMethod "${String(effectiveMethod)}".`,
    { secrets },
  );
}

/**
 * Builds an OAuth 2.1 authorization request URL enforcing `response_type=code`,
 * PKCE `code_challenge_method=S256`, `state`, and optional RFC 8707 `resource`.
 */
export function buildAuthorizationUrl(params: BuildAuthorizationUrlParams): string {
  const urlOpts = {
    allowLoopbackHttp: params.allowLoopbackHttp,
    allowPrivateNetwork: params.allowPrivateNetwork,
  };
  const endpoint = validateEndpointUrl(params.authorizationEndpoint, {
    ...urlOpts,
    allowQuery: true,
  });
  const clientId = validateClientId(params.clientId);
  const redirectUri = validateRedirectUri(params.redirectUri);

  if (params.codeChallengeMethod !== undefined && params.codeChallengeMethod !== "S256") {
    throw new OAuthClientError(
      "invalid_pkce",
      "OAuth 2.1 requires PKCE code_challenge_method to be \"S256\".",
    );
  }
  if (typeof params.codeChallenge !== "string" || !CODE_CHALLENGE_S256_RE.test(params.codeChallenge)) {
    throw new OAuthClientError(
      "invalid_pkce",
      "codeChallenge must be a 43-character base64url-encoded SHA-256 digest.",
    );
  }
  if (typeof params.state !== "string" || !PRINTABLE_ASCII_NO_SPACE_RE.test(params.state)) {
    throw new OAuthClientError(
      "invalid_state",
      "state must be a non-empty printable ASCII token without whitespace or controls.",
    );
  }

  const authUrl = new URL(endpoint);
  for (const existingKey of authUrl.searchParams.keys()) {
    if (RESERVED_AUTH_PARAMS.has(existingKey)) {
      throw new OAuthClientError(
        "invalid_url",
        `authorizationEndpoint must not pre-populate reserved OAuth parameter "${existingKey}".`,
      );
    }
  }

  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("code_challenge", params.codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  authUrl.searchParams.set("state", params.state);

  if (params.scope !== undefined) {
    if (
      typeof params.scope !== "string" ||
      params.scope.trim() === "" ||
      containsControlChar(params.scope) ||
      containsLoneSurrogate(params.scope)
    ) {
      throw new OAuthClientError(
        "invalid_parameter",
        "scope must be a non-empty string without control characters.",
      );
    }
    authUrl.searchParams.set("scope", params.scope.trim());
  }

  if (params.resource !== undefined) {
    authUrl.searchParams.set("resource", validateResourceUrl(params.resource, urlOpts));
  }

  if (params.extraParams !== undefined) {
    for (const [key, value] of Object.entries(params.extraParams)) {
      if (
        typeof key !== "string" ||
        key.length === 0 ||
        RESERVED_AUTH_PARAMS.has(key) ||
        containsControlChar(key) ||
        containsLoneSurrogate(key)
      ) {
        throw new OAuthClientError(
          "invalid_parameter",
          `Invalid or reserved extra authorization parameter "${key}".`,
        );
      }
      if (
        typeof value !== "string" ||
        containsControlChar(value) ||
        containsLoneSurrogate(value)
      ) {
        throw new OAuthClientError(
          "invalid_parameter",
          `Invalid value for extra authorization parameter "${key}".`,
        );
      }
      authUrl.searchParams.set(key, value);
    }
  }

  return authUrl.toString();
}

function parseTokenEndpointResponse(
  rawBody: string,
  status: number,
  now: () => number,
  secrets: readonly (string | null | undefined)[],
  fallbackRefreshToken?: string,
): TokenSet {
  let parsed: unknown;
  try {
    parsed = parseSafeJson(rawBody);
  } catch (cause) {
    throw new OAuthClientError("token_error", "Token endpoint returned invalid JSON.", {
      status,
      secrets,
      cause,
    });
  }

  if (!isPlainObject(parsed)) {
    throw new OAuthClientError("token_error", "Token endpoint response must be a JSON object.", {
      status,
      secrets,
    });
  }

  const allSecrets: (string | null | undefined)[] = [...secrets];
  if (typeof parsed.access_token === "string") allSecrets.push(parsed.access_token);
  if (typeof parsed.refresh_token === "string") allSecrets.push(parsed.refresh_token);
  if (typeof parsed.id_token === "string") allSecrets.push(parsed.id_token);

  if (
    typeof parsed.access_token !== "string" ||
    parsed.access_token.length === 0 ||
    containsControlChar(parsed.access_token) ||
    containsLoneSurrogate(parsed.access_token) ||
    /\s/.test(parsed.access_token)
  ) {
    throw new OAuthClientError(
      "token_error",
      "Token response is missing a valid access_token.",
      { status, secrets: allSecrets },
    );
  }

  if (typeof parsed.token_type !== "string" || parsed.token_type.toLowerCase() !== "bearer") {
    throw new OAuthClientError(
      "token_error",
      "Token response returned a missing or unsupported token_type (expected Bearer).",
      { status, secrets: allSecrets },
    );
  }

  let expiresIn: number | undefined;
  let expiresAt: number | undefined;
  if (parsed.expires_in !== undefined) {
    if (
      typeof parsed.expires_in !== "number" ||
      !Number.isInteger(parsed.expires_in) ||
      parsed.expires_in < MIN_EXPIRES_IN_SECONDS ||
      parsed.expires_in > MAX_EXPIRES_IN_SECONDS
    ) {
      throw new OAuthClientError(
        "token_error",
        `Token response expires_in must be an integer between ${MIN_EXPIRES_IN_SECONDS} and ${MAX_EXPIRES_IN_SECONDS}.`,
        { status, secrets: allSecrets },
      );
    }
    expiresIn = parsed.expires_in;
    expiresAt = now() + expiresIn * 1000;
  }

  let refreshToken: string | undefined;
  if (parsed.refresh_token !== undefined) {
    if (
      typeof parsed.refresh_token !== "string" ||
      parsed.refresh_token.length === 0 ||
      containsControlChar(parsed.refresh_token) ||
      containsLoneSurrogate(parsed.refresh_token) ||
      /\s/.test(parsed.refresh_token)
    ) {
      throw new OAuthClientError(
        "token_error",
        "Token response contains an invalid refresh_token.",
        { status, secrets: allSecrets },
      );
    }
    refreshToken = parsed.refresh_token;
  } else if (fallbackRefreshToken !== undefined) {
    refreshToken = fallbackRefreshToken;
  }

  let scope: string | undefined;
  if (parsed.scope !== undefined) {
    if (
      typeof parsed.scope !== "string" ||
      containsControlChar(parsed.scope) ||
      containsLoneSurrogate(parsed.scope)
    ) {
      throw new OAuthClientError("token_error", "Token response contains an invalid scope.", {
        status,
        secrets: allSecrets,
      });
    }
    scope = parsed.scope;
  }

  let idToken: string | undefined;
  if (parsed.id_token !== undefined) {
    if (
      typeof parsed.id_token !== "string" ||
      parsed.id_token.length === 0 ||
      containsControlChar(parsed.id_token) ||
      containsLoneSurrogate(parsed.id_token) ||
      /\s/.test(parsed.id_token)
    ) {
      throw new OAuthClientError("token_error", "Token response contains an invalid id_token.", {
        status,
        secrets: allSecrets,
      });
    }
    idToken = parsed.id_token;
  }

  return Object.freeze({
    accessToken: parsed.access_token,
    tokenType: "Bearer" as const,
    ...(expiresIn !== undefined ? { expiresIn } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...(refreshToken !== undefined ? { refreshToken } : {}),
    ...(scope !== undefined ? { scope } : {}),
    ...(idToken !== undefined ? { idToken } : {}),
  });
}

async function postTokenEndpoint(
  endpoint: string,
  headers: Headers,
  body: URLSearchParams,
  options: {
    readonly fetch?: typeof fetch | undefined;
    readonly signal?: AbortSignal | undefined;
    readonly timeoutMs?: number | undefined;
    readonly maxResponseBytes?: number | undefined;
  },
  secrets: readonly (string | null | undefined)[],
  errorCode: "token_error" | "revocation_failed",
  actionLabel: string,
): Promise<{ readonly status: number; readonly rawBody: string }> {
  if (options.signal?.aborted) {
    throw new OAuthClientError("authorization_cancelled", `${actionLabel} was cancelled.`, {
      secrets,
    });
  }

  const fetchFn = options.fetch ?? globalThis.fetch;
  const timeoutMs = normalizeTimeoutMs(options.timeoutMs, DEFAULT_TOKEN_TIMEOUT_MS);
  const maxBytes = normalizeMaxBytes(
    options.maxResponseBytes,
    DEFAULT_MAX_TOKEN_RESPONSE_BYTES,
    DEFAULT_MAX_TOKEN_RESPONSE_BYTES,
  );
  const combined = combineAbortSignals(options.signal, timeoutMs);

  let response: Response;
  let rawBody: string;
  try {
    try {
      response = await fetchFn(endpoint, {
        method: "POST",
        headers,
        body: body.toString(),
        credentials: "omit",
        redirect: "error",
        signal: combined.signal,
      });
    } catch (cause) {
      if (isAbortOrTimeoutError(cause, options.signal)) {
        throw new OAuthClientError(
          options.signal?.aborted ? "authorization_cancelled" : errorCode,
          options.signal?.aborted ? `${actionLabel} was cancelled.` : `${actionLabel} timed out.`,
          { secrets, cause },
        );
      }
      throw new OAuthClientError(
        errorCode,
        `${actionLabel} request failed (network error or disallowed redirect).`,
        { secrets, cause },
      );
    }

    if (response.status >= 300 && response.status < 400) {
      await cancelResponseBody(response);
      throw new OAuthClientError(
        errorCode,
        `${actionLabel} returned a disallowed HTTP ${response.status} redirect.`,
        { status: response.status, secrets },
      );
    }

    rawBody = await readBoundedResponseText(response, maxBytes, {
      signal: combined.signal,
      externalSignal: options.signal,
      timeoutErrorCode: errorCode,
      secrets,
    });
  } finally {
    combined.cleanup();
  }

  if (!response.ok) {
    const parsedErr = parseOAuthErrorBody(rawBody, secrets);
    const detail = parsedErr.oauthErrorDescription
      ? `${parsedErr.oauthError ?? "oauth_error"}: ${parsedErr.oauthErrorDescription}`
      : parsedErr.oauthError ?? `HTTP ${response.status}`;
    throw new OAuthClientError(errorCode, `${actionLabel} failed (${detail}).`, {
      status: response.status,
      oauthError: parsedErr.oauthError,
      oauthErrorDescription: parsedErr.oauthErrorDescription,
      oauthErrorUri: parsedErr.oauthErrorUri,
      secrets,
    });
  }

  return { status: response.status, rawBody };
}

/**
 * Exchanges an OAuth 2.1 authorization code + PKCE `code_verifier` for tokens.
 */
export async function exchangeAuthorizationCode(
  params: ExchangeAuthorizationCodeParams,
): Promise<TokenSet> {
  const urlOpts = {
    allowLoopbackHttp: params.allowLoopbackHttp,
    allowPrivateNetwork: params.allowPrivateNetwork,
  };
  const tokenEndpoint = validateEndpointUrl(params.tokenEndpoint, urlOpts);
  const clientId = validateClientId(params.clientId);
  const redirectUri = validateRedirectUri(params.redirectUri);
  const codeVerifier = validateCodeVerifier(params.codeVerifier);
  const secrets: (string | null | undefined)[] = [
    params.code,
    codeVerifier,
    params.clientSecret,
  ];
  const code = validateCleanNonEmptyToken(params.code, "code", secrets);

  const extraHeaders = validateExtraHeaders(params.headers);
  const headers = new Headers(extraHeaders);
  headers.set("Content-Type", "application/x-www-form-urlencoded");
  headers.set("Accept", "application/json");

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier,
  });
  if (params.resource !== undefined) {
    body.set("resource", validateResourceUrl(params.resource, urlOpts));
  }
  applyClientAuth(
    headers,
    body,
    clientId,
    params.clientSecret,
    params.tokenEndpointAuthMethod,
    secrets,
  );

  const { status, rawBody } = await postTokenEndpoint(
    tokenEndpoint,
    headers,
    body,
    params,
    secrets,
    "token_error",
    "Authorization code exchange",
  );
  return parseTokenEndpointResponse(rawBody, status, params.now ?? Date.now, secrets);
}

/**
 * Refreshes an OAuth 2.1 access token using a refresh token (supporting refresh token rotation).
 */
export async function refreshAccessToken(
  params: RefreshAccessTokenParams,
): Promise<TokenSet> {
  const urlOpts = {
    allowLoopbackHttp: params.allowLoopbackHttp,
    allowPrivateNetwork: params.allowPrivateNetwork,
  };
  const tokenEndpoint = validateEndpointUrl(params.tokenEndpoint, urlOpts);
  const clientId = validateClientId(params.clientId);
  const secrets: (string | null | undefined)[] = [params.refreshToken, params.clientSecret];
  const refreshToken = validateCleanNonEmptyToken(
    params.refreshToken,
    "refreshToken",
    secrets,
  );

  const extraHeaders = validateExtraHeaders(params.headers);
  const headers = new Headers(extraHeaders);
  headers.set("Content-Type", "application/x-www-form-urlencoded");
  headers.set("Accept", "application/json");

  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: refreshToken,
  });
  if (params.scope !== undefined) {
    if (
      typeof params.scope !== "string" ||
      params.scope.trim() === "" ||
      containsControlChar(params.scope) ||
      containsLoneSurrogate(params.scope)
    ) {
      throw new OAuthClientError(
        "invalid_parameter",
        "scope must be a non-empty string without control characters.",
        { secrets },
      );
    }
    body.set("scope", params.scope.trim());
  }
  if (params.resource !== undefined) {
    body.set("resource", validateResourceUrl(params.resource, urlOpts));
  }
  applyClientAuth(
    headers,
    body,
    clientId,
    params.clientSecret,
    params.tokenEndpointAuthMethod,
    secrets,
  );

  const { status, rawBody } = await postTokenEndpoint(
    tokenEndpoint,
    headers,
    body,
    params,
    secrets,
    "token_error",
    "Token refresh",
  );

  const fallbackRefresh =
    params.preserveRefreshToken === false ? undefined : refreshToken;
  return parseTokenEndpointResponse(
    rawBody,
    status,
    params.now ?? Date.now,
    secrets,
    fallbackRefresh,
  );
}

/**
 * Revokes an access token or refresh token per RFC 7009 Token Revocation.
 */
export async function revokeToken(params: RevokeTokenParams): Promise<void> {
  const urlOpts = {
    allowLoopbackHttp: params.allowLoopbackHttp,
    allowPrivateNetwork: params.allowPrivateNetwork,
  };
  const revocationEndpoint = validateEndpointUrl(params.revocationEndpoint, urlOpts);
  const clientId = validateClientId(params.clientId);
  const secrets: (string | null | undefined)[] = [params.token, params.clientSecret];
  const token = validateCleanNonEmptyToken(params.token, "token", secrets);

  const extraHeaders = validateExtraHeaders(params.headers);
  const headers = new Headers(extraHeaders);
  headers.set("Content-Type", "application/x-www-form-urlencoded");
  headers.set("Accept", "application/json");

  const body = new URLSearchParams({ token });
  if (params.tokenTypeHint !== undefined) {
    if (
      params.tokenTypeHint !== "access_token" &&
      params.tokenTypeHint !== "refresh_token"
    ) {
      throw new OAuthClientError(
        "invalid_parameter",
        "tokenTypeHint must be \"access_token\" or \"refresh_token\".",
        { secrets },
      );
    }
    body.set("token_type_hint", params.tokenTypeHint);
  }
  applyClientAuth(
    headers,
    body,
    clientId,
    params.clientSecret,
    params.tokenEndpointAuthMethod,
    secrets,
  );

  await postTokenEndpoint(
    revocationEndpoint,
    headers,
    body,
    params,
    secrets,
    "revocation_failed",
    "Token revocation",
  );
}

export interface TokenManagerOptions {
  readonly tokenEndpoint: string | (() => Promise<string>);
  readonly clientId: string;
  readonly clientSecret?: string | undefined;
  readonly tokenEndpointAuthMethod?: TokenEndpointAuthMethod | undefined;
  readonly resource?: string | undefined;
  readonly scope?: string | undefined;
  readonly issuer?: string | undefined;
  readonly store?: TokenStore | undefined;
  readonly storeKey?: string | undefined;
  readonly skewMs?: number | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly fetch?: typeof fetch | undefined;
  readonly now?: (() => number) | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
}

export interface GetValidAccessTokenOptions {
  readonly forceRefresh?: boolean | undefined;
  readonly failedAccessToken?: string | undefined;
  readonly signal?: AbortSignal | undefined;
}

function raceWithSignal<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) {
    return Promise.reject(
      new OAuthClientError("authorization_cancelled", "Token acquisition was cancelled."),
    );
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => {
      reject(
        new OAuthClientError("authorization_cancelled", "Token acquisition was cancelled."),
      );
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (val) => {
        signal.removeEventListener("abort", onAbort);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      },
    );
  });
}

function shouldClearSessionOnRefreshError(cause: unknown): boolean {
  if (!(cause instanceof OAuthClientError)) return false;
  if (cause.oauthError === "invalid_grant" || cause.oauthError === "invalid_token") {
    return true;
  }
  if (cause.status === 401) return true;
  if (cause.status === 400 && cause.oauthError === undefined) return true;
  return false;
}

/**
 * Single-flight OAuth 2.1 access token manager with automatic refresh token
 * rotation, generation-fenced session updates, and deduplication of concurrent
 * refresh requests.
 */
export class TokenManager {
  private readonly tokenEndpointSource: string | (() => Promise<string>);
  private readonly clientId: string;
  private readonly clientSecret?: string | undefined;
  private readonly tokenEndpointAuthMethod?: TokenEndpointAuthMethod | undefined;
  private readonly resource?: string | undefined;
  private readonly issuer?: string | undefined;
  private readonly store: TokenStore;
  private readonly storeKey: string;
  private readonly skewMs: number;
  private readonly timeoutMs?: number | undefined;
  private readonly maxResponseBytes?: number | undefined;
  private readonly fetchFn?: typeof fetch | undefined;
  private readonly now: () => number;
  private readonly allowLoopbackHttp?: boolean | undefined;
  private readonly allowPrivateNetwork?: boolean | undefined;
  private inflightRefresh: Promise<StoredTokenSet> | undefined;
  private generation = 0;

  constructor(options: TokenManagerOptions) {
    const urlOpts = {
      allowLoopbackHttp: options.allowLoopbackHttp,
      allowPrivateNetwork: options.allowPrivateNetwork,
    };
    this.tokenEndpointSource =
      typeof options.tokenEndpoint === "string"
        ? validateEndpointUrl(options.tokenEndpoint, urlOpts)
        : options.tokenEndpoint;
    this.clientId = validateClientId(options.clientId);
    this.clientSecret = options.clientSecret;
    this.tokenEndpointAuthMethod = options.tokenEndpointAuthMethod;
    this.resource =
      options.resource !== undefined ? validateResourceUrl(options.resource, urlOpts) : undefined;
    this.issuer = options.issuer;
    this.store = options.store ?? new InMemoryTokenStore();
    this.storeKey = options.storeKey ?? this.resource ?? this.issuer ?? this.clientId;
    const skewMs = options.skewMs ?? DEFAULT_EXPIRY_SKEW_MS;
    if (!Number.isFinite(skewMs) || skewMs < 0) {
      throw new OAuthClientError("invalid_parameter", "skewMs must be a non-negative finite number.");
    }
    this.skewMs = skewMs;
    this.timeoutMs = options.timeoutMs;
    this.maxResponseBytes = options.maxResponseBytes;
    this.fetchFn = options.fetch;
    this.now = options.now ?? Date.now;
    this.allowLoopbackHttp = options.allowLoopbackHttp;
    this.allowPrivateNetwork = options.allowPrivateNetwork;
  }

  async getTokenSet(): Promise<StoredTokenSet | undefined> {
    return this.store.get(this.storeKey);
  }

  async setTokenSet(tokenSet: StoredTokenSet): Promise<void> {
    this.generation += 1;
    await this.store.set(this.storeKey, tokenSet);
  }

  async clear(): Promise<void> {
    this.generation += 1;
    await this.store.delete(this.storeKey);
  }

  private isFresh(token: StoredTokenSet): boolean {
    if (token.expiresAt === undefined) return true;
    return token.expiresAt > this.now() + this.skewMs;
  }

  /**
   * Returns a valid access token, deduplicating concurrent refresh operations
   * into a single in-flight refresh token request so refresh token rotation
   * never races across parallel callers (even if a caller's `AbortSignal` fires).
   */
  async getValidAccessToken(options: GetValidAccessTokenOptions = {}): Promise<string> {
    if (options.signal?.aborted) {
      throw new OAuthClientError("authorization_cancelled", "Token acquisition was cancelled.");
    }

    const current = await this.store.get(this.storeKey);
    if (!current) {
      throw new OAuthClientError(
        "token_error",
        "No stored OAuth token set is available; authorization is required.",
      );
    }

    const canReuse =
      this.isFresh(current) &&
      options.forceRefresh !== true &&
      (options.failedAccessToken === undefined ||
        current.accessToken !== options.failedAccessToken);

    if (canReuse) {
      return current.accessToken;
    }

    if (this.inflightRefresh) {
      const updated = await raceWithSignal(this.inflightRefresh, options.signal);
      return updated.accessToken;
    }

    const task = this.performRefresh(options.forceRefresh === true, options.failedAccessToken);
    this.inflightRefresh = task;
    const clearInflight = (): void => {
      if (this.inflightRefresh === task) {
        this.inflightRefresh = undefined;
      }
    };
    // Attach cleanup directly to `task` settlement (NOT the caller's race) so aborting one caller
    // neither launches duplicate refresh replays nor triggers an UnhandledPromiseRejection.
    task.then(clearInflight, clearInflight);

    const updated = await raceWithSignal(task, options.signal);
    return updated.accessToken;
  }

  private async performRefresh(
    forceRefresh: boolean,
    failedAccessToken?: string,
  ): Promise<StoredTokenSet> {
    const startGen = this.generation;
    const latest = await this.store.get(this.storeKey);
    if (!latest) {
      throw new OAuthClientError(
        "token_error",
        "No stored OAuth token set is available to refresh.",
      );
    }

    if (
      !forceRefresh &&
      this.isFresh(latest) &&
      (failedAccessToken === undefined || latest.accessToken !== failedAccessToken)
    ) {
      return latest;
    }

    if (!latest.refreshToken) {
      throw new OAuthClientError(
        "token_error",
        "Stored OAuth token has expired and no refresh_token is available.",
      );
    }

    const endpoint =
      typeof this.tokenEndpointSource === "string"
        ? this.tokenEndpointSource
        : await this.tokenEndpointSource();

    let refreshed: TokenSet;
    try {
      // RFC 6749 §6: omit `scope` during automatic refresh so the AS preserves the original grant scope.
      refreshed = await refreshAccessToken({
        tokenEndpoint: endpoint,
        clientId: latest.clientId ?? this.clientId,
        clientSecret: this.clientSecret,
        tokenEndpointAuthMethod: this.tokenEndpointAuthMethod,
        refreshToken: latest.refreshToken,
        resource: this.resource ?? latest.resource,
        fetch: this.fetchFn,
        timeoutMs: this.timeoutMs,
        maxResponseBytes: this.maxResponseBytes,
        now: this.now,
        allowLoopbackHttp: this.allowLoopbackHttp,
        allowPrivateNetwork: this.allowPrivateNetwork,
      });
    } catch (cause) {
      if (this.generation === startGen && shouldClearSessionOnRefreshError(cause)) {
        await this.store.delete(this.storeKey).catch(() => {});
      }
      throw cause;
    }

    // Fence against concurrent clear()/revoke() or newer setTokenSet() during the HTTP round-trip.
    if (this.generation !== startGen) {
      throw new OAuthClientError(
        "token_error",
        "Stored OAuth session changed or was cleared while refresh was in flight.",
      );
    }

    const nextStored: StoredTokenSet = Object.freeze({
      accessToken: refreshed.accessToken,
      tokenType: "Bearer" as const,
      ...(refreshed.refreshToken !== undefined ? { refreshToken: refreshed.refreshToken } : {}),
      ...(refreshed.expiresAt !== undefined ? { expiresAt: refreshed.expiresAt } : {}),
      ...(refreshed.scope !== undefined
        ? { scope: refreshed.scope }
        : latest.scope !== undefined
          ? { scope: latest.scope }
          : {}),
      ...(refreshed.idToken !== undefined ? { idToken: refreshed.idToken } : {}),
      ...(latest.issuer !== undefined
        ? { issuer: latest.issuer }
        : this.issuer !== undefined
          ? { issuer: this.issuer }
          : {}),
      ...(latest.resource !== undefined
        ? { resource: latest.resource }
        : this.resource !== undefined
          ? { resource: this.resource }
          : {}),
      clientId: latest.clientId ?? this.clientId,
    });

    await this.store.set(this.storeKey, nextStored);
    return nextStored;
  }
}
