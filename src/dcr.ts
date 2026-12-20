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
import { containsControlChar, containsLoneSurrogate } from "./redactor.js";
import { validateEndpointUrl, validateRedirectUri } from "./url.js";

/** Default Dynamic Client Registration HTTP timeout (15 seconds). */
export const DEFAULT_DCR_TIMEOUT_MS = 15_000;
/** Default streaming response cap for RFC 7591 registration responses (256 KiB). */
export const DEFAULT_MAX_DCR_RESPONSE_BYTES = 262_144;

export type TokenEndpointAuthMethod =
  | "none"
  | "client_secret_basic"
  | "client_secret_post";

const ALLOWED_AUTH_METHODS: ReadonlySet<string> = new Set([
  "none",
  "client_secret_basic",
  "client_secret_post",
]);

export interface DynamicClientRegistrationRequest {
  readonly redirect_uris: readonly string[];
  readonly client_name?: string | undefined;
  readonly client_uri?: string | undefined;
  readonly grant_types?: readonly string[] | undefined;
  readonly response_types?: readonly string[] | undefined;
  readonly token_endpoint_auth_method?: TokenEndpointAuthMethod | undefined;
  readonly scope?: string | undefined;
  readonly software_id?: string | undefined;
  readonly software_version?: string | undefined;
}

export interface DynamicClientRegistrationResponse {
  readonly client_id: string;
  readonly client_secret?: string | undefined;
  readonly client_id_issued_at?: number | undefined;
  readonly client_secret_expires_at?: number | undefined;
  readonly registration_access_token?: string | undefined;
  readonly registration_client_uri?: string | undefined;
  readonly redirect_uris?: readonly string[] | undefined;
  readonly grant_types?: readonly string[] | undefined;
  readonly response_types?: readonly string[] | undefined;
  readonly token_endpoint_auth_method?: string | undefined;
  readonly scope?: string | undefined;
}

export interface DynamicClientRegistrationOptions {
  readonly fetch?: typeof fetch | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  /** Optional RFC 7591 §3.1 initial access token (never logged or echoed in errors). */
  readonly initialAccessToken?: string | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
}

function validateCleanMetadataString(
  value: unknown,
  fieldName: string,
  maxLength = 512,
): string {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > maxLength ||
    containsControlChar(value) ||
    containsLoneSurrogate(value)
  ) {
    throw new OAuthClientError(
      "invalid_parameter",
      `Registration field "${fieldName}" must be a non-empty string without control characters.`,
    );
  }
  return value;
}

function validateStringArrayInput(
  values: readonly string[],
  fieldName: string,
): readonly string[] {
  if (!Array.isArray(values) || values.length === 0 || values.length > 32) {
    throw new OAuthClientError(
      "invalid_parameter",
      `Registration field "${fieldName}" must be a non-empty array (<= 32 items).`,
    );
  }
  return values.map((entry) => validateCleanMetadataString(entry, fieldName, 128));
}

function parseOptionalEpochSeconds(
  raw: unknown,
  fieldName: string,
  secrets: readonly (string | null | undefined)[],
): number | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
    throw new OAuthClientError(
      "registration_failed",
      `Registration response "${fieldName}" must be a non-negative integer.`,
      { secrets },
    );
  }
  return raw;
}

function parseOptionalCleanResponseString(
  raw: unknown,
  fieldName: string,
  status: number,
  secrets: readonly (string | null | undefined)[],
): string | undefined {
  if (raw === undefined) return undefined;
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw)
  ) {
    throw new OAuthClientError(
      "registration_failed",
      `Dynamic client registration response contains an invalid "${fieldName}" field.`,
      { status, secrets },
    );
  }
  return raw;
}

/**
 * Registers an OAuth 2.1 public (PKCE, `token_endpoint_auth_method: "none"`) or
 * confidential client per RFC 7591 Dynamic Client Registration.
 *
 * Enforces strict request/response schema validation, streaming response size cap
 * with active timeout enforcement, `redirect: "error"`, and fail-closed redaction
 * of `client_secret`, `registration_access_token`, and `initialAccessToken` on all errors.
 */
export async function registerDynamicClient(
  registrationEndpoint: string,
  request: DynamicClientRegistrationRequest,
  options: DynamicClientRegistrationOptions = {},
): Promise<DynamicClientRegistrationResponse> {
  const urlOpts = {
    allowLoopbackHttp: options.allowLoopbackHttp,
    allowPrivateNetwork: options.allowPrivateNetwork,
  };
  const validatedEndpoint = validateEndpointUrl(registrationEndpoint, urlOpts);

  if (!request || typeof request !== "object") {
    throw new OAuthClientError("invalid_parameter", "Registration request must be an object.");
  }
  if (
    !Array.isArray(request.redirect_uris) ||
    request.redirect_uris.length === 0 ||
    request.redirect_uris.length > 32
  ) {
    throw new OAuthClientError(
      "invalid_parameter",
      "Registration request must include at least one valid redirect_uri.",
    );
  }
  const validatedRedirectUris = request.redirect_uris.map((uri) => validateRedirectUri(uri));

  const authMethod = request.token_endpoint_auth_method ?? "none";
  if (!ALLOWED_AUTH_METHODS.has(authMethod)) {
    throw new OAuthClientError(
      "invalid_parameter",
      `Unsupported token_endpoint_auth_method "${String(authMethod)}".`,
    );
  }

  const payload: Record<string, unknown> = {
    redirect_uris: validatedRedirectUris,
    grant_types:
      request.grant_types !== undefined
        ? validateStringArrayInput(request.grant_types, "grant_types")
        : ["authorization_code", "refresh_token"],
    response_types:
      request.response_types !== undefined
        ? validateStringArrayInput(request.response_types, "response_types")
        : ["code"],
    token_endpoint_auth_method: authMethod,
  };

  if (request.client_name !== undefined) {
    payload.client_name = validateCleanMetadataString(request.client_name, "client_name", 256);
  }
  if (request.client_uri !== undefined) {
    payload.client_uri = validateEndpointUrl(request.client_uri, urlOpts);
  }
  if (request.scope !== undefined) {
    payload.scope = validateCleanMetadataString(request.scope, "scope", 512);
  }
  if (request.software_id !== undefined) {
    payload.software_id = validateCleanMetadataString(request.software_id, "software_id", 256);
  }
  if (request.software_version !== undefined) {
    payload.software_version = validateCleanMetadataString(
      request.software_version,
      "software_version",
      128,
    );
  }

  const extraHeaders = validateExtraHeaders(options.headers);
  const headers = new Headers(extraHeaders);
  headers.set("Content-Type", "application/json");
  headers.set("Accept", "application/json");

  const secrets: (string | null | undefined)[] = [];
  if (options.initialAccessToken !== undefined) {
    if (
      typeof options.initialAccessToken !== "string" ||
      options.initialAccessToken.trim() === "" ||
      containsControlChar(options.initialAccessToken) ||
      containsLoneSurrogate(options.initialAccessToken)
    ) {
      throw new OAuthClientError(
        "invalid_parameter",
        "initialAccessToken must be a non-empty string without control characters.",
      );
    }
    secrets.push(options.initialAccessToken);
    headers.set("Authorization", `Bearer ${options.initialAccessToken}`);
  }

  if (options.signal?.aborted) {
    throw new OAuthClientError("authorization_cancelled", "Client registration was cancelled.");
  }

  const fetchFn = options.fetch ?? globalThis.fetch;
  const timeoutMs = normalizeTimeoutMs(options.timeoutMs, DEFAULT_DCR_TIMEOUT_MS);
  const maxBytes = normalizeMaxBytes(
    options.maxResponseBytes,
    DEFAULT_MAX_DCR_RESPONSE_BYTES,
    1_048_576,
  );
  const combined = combineAbortSignals(options.signal, timeoutMs);

  let response: Response;
  let rawBody: string;
  try {
    try {
      response = await fetchFn(validatedEndpoint, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        credentials: "omit",
        redirect: "error",
        signal: combined.signal,
      });
    } catch (cause) {
      if (isAbortOrTimeoutError(cause, options.signal)) {
        throw new OAuthClientError(
          options.signal?.aborted ? "authorization_cancelled" : "registration_failed",
          options.signal?.aborted
            ? "Dynamic client registration was cancelled."
            : "Dynamic client registration timed out.",
          { secrets, cause },
        );
      }
      throw new OAuthClientError(
        "registration_failed",
        "Dynamic client registration request failed (network error or disallowed redirect).",
        { secrets, cause },
      );
    }

    if (response.status >= 300 && response.status < 400) {
      await cancelResponseBody(response);
      throw new OAuthClientError(
        "registration_failed",
        `Dynamic client registration returned a disallowed HTTP ${response.status} redirect.`,
        { status: response.status, secrets },
      );
    }

    rawBody = await readBoundedResponseText(response, maxBytes, {
      signal: combined.signal,
      externalSignal: options.signal,
      timeoutErrorCode: "registration_failed",
      secrets,
    });
  } finally {
    combined.cleanup();
  }

  if (!response.ok) {
    const parsedErr = parseOAuthErrorBody(rawBody, secrets);
    const detail = parsedErr.oauthErrorDescription
      ? `${parsedErr.oauthError ?? "registration_error"}: ${parsedErr.oauthErrorDescription}`
      : parsedErr.oauthError ?? `HTTP ${response.status}`;
    throw new OAuthClientError(
      "registration_failed",
      `Dynamic client registration failed (${detail}).`,
      {
        status: response.status,
        oauthError: parsedErr.oauthError,
        oauthErrorDescription: parsedErr.oauthErrorDescription,
        oauthErrorUri: parsedErr.oauthErrorUri,
        secrets,
      },
    );
  }

  let parsed: unknown;
  try {
    parsed = parseSafeJson(rawBody);
  } catch (cause) {
    throw new OAuthClientError(
      "registration_failed",
      "Dynamic client registration response was not valid JSON.",
      { status: response.status, secrets, cause },
    );
  }

  if (!isPlainObject(parsed)) {
    throw new OAuthClientError(
      "registration_failed",
      "Dynamic client registration response must be a JSON object.",
      { status: response.status, secrets },
    );
  }

  // Capture any returned secrets immediately so subsequent validation errors can never leak them.
  if (typeof parsed.client_secret === "string" && parsed.client_secret.length > 0) {
    secrets.push(parsed.client_secret);
  }
  if (
    typeof parsed.registration_access_token === "string" &&
    parsed.registration_access_token.length > 0
  ) {
    secrets.push(parsed.registration_access_token);
  }

  if (
    typeof parsed.client_id !== "string" ||
    parsed.client_id.trim() === "" ||
    parsed.client_id.length > 512 ||
    containsControlChar(parsed.client_id) ||
    containsLoneSurrogate(parsed.client_id)
  ) {
    throw new OAuthClientError(
      "registration_failed",
      "Dynamic client registration response is missing a valid client_id.",
      { status: response.status, secrets },
    );
  }

  const clientSecret = parseOptionalCleanResponseString(
    parsed.client_secret,
    "client_secret",
    response.status,
    secrets,
  );
  const registrationAccessToken = parseOptionalCleanResponseString(
    parsed.registration_access_token,
    "registration_access_token",
    response.status,
    secrets,
  );

  let registrationClientUri: string | undefined;
  if (parsed.registration_client_uri !== undefined) {
    if (typeof parsed.registration_client_uri !== "string") {
      throw new OAuthClientError(
        "registration_failed",
        "Dynamic client registration response contains an invalid registration_client_uri.",
        { status: response.status, secrets },
      );
    }
    registrationClientUri = validateEndpointUrl(parsed.registration_client_uri, urlOpts);
  }

  const clientIdIssuedAt = parseOptionalEpochSeconds(
    parsed.client_id_issued_at,
    "client_id_issued_at",
    secrets,
  );
  const clientSecretExpiresAt = parseOptionalEpochSeconds(
    parsed.client_secret_expires_at,
    "client_secret_expires_at",
    secrets,
  );

  let returnedRedirectUris: readonly string[] | undefined;
  if (parsed.redirect_uris !== undefined) {
    if (!Array.isArray(parsed.redirect_uris) || parsed.redirect_uris.length > 64) {
      throw new OAuthClientError(
        "registration_failed",
        "Dynamic client registration response contains invalid redirect_uris.",
        { status: response.status, secrets },
      );
    }
    returnedRedirectUris = Object.freeze(
      parsed.redirect_uris.map((item) => {
        if (typeof item !== "string") {
          throw new OAuthClientError(
            "registration_failed",
            "Dynamic client registration response redirect_uris entry must be a string.",
            { status: response.status, secrets },
          );
        }
        return validateRedirectUri(item);
      }),
    );
  }

  const parseRespStringList = (val: unknown, field: string): readonly string[] | undefined => {
    if (val === undefined) return undefined;
    if (!Array.isArray(val) || val.length > 64) {
      throw new OAuthClientError(
        "registration_failed",
        `Dynamic client registration response "${field}" is invalid.`,
        { status: response.status, secrets },
      );
    }
    const items: string[] = [];
    for (const entry of val) {
      if (
        typeof entry !== "string" ||
        entry.length === 0 ||
        containsControlChar(entry) ||
        containsLoneSurrogate(entry)
      ) {
        throw new OAuthClientError(
          "registration_failed",
          `Dynamic client registration response "${field}" contains an invalid item.`,
          { status: response.status, secrets },
        );
      }
      items.push(entry);
    }
    return Object.freeze(items);
  };

  const grantTypes = parseRespStringList(parsed.grant_types, "grant_types");
  const responseTypes = parseRespStringList(parsed.response_types, "response_types");
  const tokenEndpointAuthMethod = parseOptionalCleanResponseString(
    parsed.token_endpoint_auth_method,
    "token_endpoint_auth_method",
    response.status,
    secrets,
  );
  const scope = parseOptionalCleanResponseString(
    parsed.scope,
    "scope",
    response.status,
    secrets,
  );

  return Object.freeze({
    client_id: parsed.client_id,
    ...(clientSecret !== undefined ? { client_secret: clientSecret } : {}),
    ...(clientIdIssuedAt !== undefined ? { client_id_issued_at: clientIdIssuedAt } : {}),
    ...(clientSecretExpiresAt !== undefined
      ? { client_secret_expires_at: clientSecretExpiresAt }
      : {}),
    ...(registrationAccessToken !== undefined
      ? { registration_access_token: registrationAccessToken }
      : {}),
    ...(registrationClientUri !== undefined
      ? { registration_client_uri: registrationClientUri }
      : {}),
    ...(returnedRedirectUris !== undefined ? { redirect_uris: returnedRedirectUris } : {}),
    ...(grantTypes !== undefined ? { grant_types: grantTypes } : {}),
    ...(responseTypes !== undefined ? { response_types: responseTypes } : {}),
    ...(tokenEndpointAuthMethod !== undefined
      ? { token_endpoint_auth_method: tokenEndpointAuthMethod }
      : {}),
    ...(scope !== undefined ? { scope } : {}),
  });
}
