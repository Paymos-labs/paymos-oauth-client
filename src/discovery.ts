import { OAuthClientError } from "./errors.js";
import {
  cancelResponseBody,
  combineAbortSignals,
  isAbortOrTimeoutError,
  isPlainObject,
  normalizeMaxBytes,
  normalizeTimeoutMs,
  parseSafeJson,
  readBoundedResponseText,
  validateExtraHeaders,
} from "./http.js";
import { containsControlChar, containsLoneSurrogate } from "./redactor.js";
import {
  buildAuthorizationServerMetadataUrl,
  buildProtectedResourceMetadataUrl,
  validateEndpointUrl,
  validateIssuerUrl,
  validateOrigin,
  validateResourceUrl,
} from "./url.js";

/** Default discovery HTTP timeout (10 seconds). */
export const DEFAULT_DISCOVERY_TIMEOUT_MS = 10_000;
/** Default streaming response cap for OAuth metadata documents (256 KiB). */
export const DEFAULT_MAX_METADATA_BYTES = 262_144;

const RESERVED_AUTH_QUERY_PARAMS: ReadonlySet<string> = new Set([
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

export interface DiscoveryOptions {
  readonly fetch?: typeof fetch | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
  /**
   * When `true`, enforces that discovered authorization servers / endpoints
   * share the exact same origin as the queried resource or issuer.
   */
  readonly requireSameOriginEndpoints?: boolean | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
}

export interface ProtectedResourceMetadata {
  readonly resource: string;
  readonly authorization_servers: readonly string[];
  readonly scopes_supported?: readonly string[] | undefined;
  readonly bearer_methods_supported?: readonly string[] | undefined;
  readonly jwks_uri?: string | undefined;
  readonly resource_documentation?: string | undefined;
}

export interface AuthorizationServerMetadata {
  readonly issuer: string;
  readonly authorization_endpoint: string;
  readonly token_endpoint: string;
  readonly registration_endpoint?: string | undefined;
  readonly revocation_endpoint?: string | undefined;
  readonly jwks_uri?: string | undefined;
  readonly response_types_supported: readonly string[];
  readonly grant_types_supported?: readonly string[] | undefined;
  readonly token_endpoint_auth_methods_supported?: readonly string[] | undefined;
  readonly code_challenge_methods_supported: readonly string[];
  readonly scopes_supported?: readonly string[] | undefined;
  readonly authorization_response_iss_parameter_supported?: boolean | undefined;
}

export interface DiscoveredOAuthEndpoints {
  readonly resourceMetadata: ProtectedResourceMetadata;
  readonly authorizationServer: AuthorizationServerMetadata;
}

function parseOptionalStringArray(
  raw: unknown,
  fieldName: string,
  maxItems = 256,
): readonly string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length > maxItems) {
    throw new OAuthClientError(
      "discovery_failed",
      `OAuth metadata "${fieldName}" must be a bounded array of strings.`,
    );
  }
  const result: string[] = [];
  for (const item of raw) {
    if (
      typeof item !== "string" ||
      item.length === 0 ||
      item.length > 256 ||
      containsControlChar(item) ||
      containsLoneSurrogate(item)
    ) {
      throw new OAuthClientError(
        "discovery_failed",
        `OAuth metadata "${fieldName}" contains an invalid string entry.`,
      );
    }
    result.push(item);
  }
  return Object.freeze(result);
}

async function fetchMetadataDocument(
  metadataUrl: string,
  options: DiscoveryOptions,
  label: string,
): Promise<Record<string, unknown>> {
  const fetchFn = options.fetch ?? globalThis.fetch;
  const timeoutMs = normalizeTimeoutMs(options.timeoutMs, DEFAULT_DISCOVERY_TIMEOUT_MS);
  const maxBytes = normalizeMaxBytes(options.maxResponseBytes, DEFAULT_MAX_METADATA_BYTES, 1_048_576);
  const extraHeaders = validateExtraHeaders(options.headers);
  const headers = new Headers(extraHeaders);
  headers.set("Accept", "application/json");

  if (options.signal?.aborted) {
    throw new OAuthClientError("authorization_cancelled", `${label} discovery was aborted.`);
  }

  const combined = combineAbortSignals(options.signal, timeoutMs);
  try {
    let response: Response;
    try {
      response = await fetchFn(metadataUrl, {
        method: "GET",
        headers,
        credentials: "omit",
        redirect: "error",
        signal: combined.signal,
      });
    } catch (cause) {
      if (isAbortOrTimeoutError(cause, options.signal)) {
        throw new OAuthClientError(
          options.signal?.aborted ? "authorization_cancelled" : "discovery_failed",
          options.signal?.aborted
            ? `${label} discovery was cancelled.`
            : `${label} discovery timed out.`,
          { cause },
        );
      }
      throw new OAuthClientError(
        "discovery_failed",
        `Failed to fetch ${label} metadata (network error or disallowed redirect).`,
        { cause },
      );
    }

    if (response.status >= 300 && response.status < 400) {
      await cancelResponseBody(response);
      throw new OAuthClientError(
        "discovery_failed",
        `${label} metadata endpoint returned a disallowed HTTP ${response.status} redirect.`,
        { status: response.status },
      );
    }

    if (!response.ok) {
      await cancelResponseBody(response);
      throw new OAuthClientError(
        "discovery_failed",
        `${label} metadata request returned HTTP ${response.status}.`,
        { status: response.status },
      );
    }

    const rawBody = await readBoundedResponseText(response, maxBytes, {
      signal: combined.signal,
      externalSignal: options.signal,
      timeoutErrorCode: "discovery_failed",
    });

    let parsed: unknown;
    try {
      parsed = parseSafeJson(rawBody);
    } catch (cause) {
      throw new OAuthClientError(
        "discovery_failed",
        `${label} metadata response was not valid JSON.`,
        { status: response.status, cause },
      );
    }

    if (!isPlainObject(parsed)) {
      throw new OAuthClientError(
        "discovery_failed",
        `${label} metadata document must be a JSON object.`,
        { status: response.status },
      );
    }
    return parsed;
  } finally {
    combined.cleanup();
  }
}

/**
 * Discovers OAuth 2.1 Protected Resource Metadata per RFC 9728 (`/.well-known/oauth-protected-resource`).
 *
 * Enforces:
 * - Path-aware well-known URL construction preserving query string (RFC 9728 §3.1)
 * - Exact `metadata.resource === expectedResource` verification (RFC 9728 §3.3)
 * - HTTPS and SSRF/private-network validation on all `authorization_servers`
 * - Bounded 256 KiB streaming body cap with active timeout enforcement before JSON parsing
 * - Fail-closed redirect refusal (`redirect: "error"`)
 */
export async function discoverProtectedResourceMetadata(
  resourceUrl: string,
  options: DiscoveryOptions = {},
): Promise<ProtectedResourceMetadata> {
  const urlOpts = {
    allowLoopbackHttp: options.allowLoopbackHttp,
    allowPrivateNetwork: options.allowPrivateNetwork,
  };
  const expectedResource = validateResourceUrl(resourceUrl, urlOpts);
  const expectedOrigin = new URL(expectedResource).origin;
  const metadataUrl = buildProtectedResourceMetadataUrl(expectedResource, urlOpts);

  const body = await fetchMetadataDocument(metadataUrl, options, "Protected resource");

  if (typeof body.resource !== "string" || body.resource.trim() === "") {
    throw new OAuthClientError(
      "resource_mismatch",
      "Protected resource metadata is missing required \"resource\" field.",
    );
  }
  const returnedResource = validateResourceUrl(body.resource, urlOpts);
  if (returnedResource !== expectedResource || body.resource !== expectedResource) {
    throw new OAuthClientError(
      "resource_mismatch",
      "Protected resource metadata \"resource\" does not match the requested resource URL (RFC 9728 §3.3).",
    );
  }

  if (!Array.isArray(body.authorization_servers) || body.authorization_servers.length === 0) {
    throw new OAuthClientError(
      "discovery_failed",
      "Protected resource metadata must include at least one valid authorization server.",
    );
  }
  if (body.authorization_servers.length > 32) {
    throw new OAuthClientError(
      "discovery_failed",
      "Protected resource metadata lists too many authorization servers.",
    );
  }

  const authServers: string[] = [];
  for (const rawServer of body.authorization_servers) {
    if (typeof rawServer !== "string") {
      throw new OAuthClientError(
        "discovery_failed",
        "Protected resource metadata authorization_servers entry must be a string URL.",
      );
    }
    const validatedIssuer = validateIssuerUrl(rawServer, urlOpts);
    if (
      options.requireSameOriginEndpoints === true &&
      validateOrigin(new URL(validatedIssuer).origin, urlOpts) !== expectedOrigin
    ) {
      throw new OAuthClientError(
        "discovery_failed",
        "Protected resource authorization server origin does not match resource origin.",
      );
    }
    authServers.push(validatedIssuer);
  }

  const scopesSupported = parseOptionalStringArray(body.scopes_supported, "scopes_supported");
  const bearerMethodsSupported = parseOptionalStringArray(
    body.bearer_methods_supported,
    "bearer_methods_supported",
  );
  const jwksUri =
    body.jwks_uri !== undefined
      ? validateEndpointUrl(
          typeof body.jwks_uri === "string" ? body.jwks_uri : "",
          urlOpts,
        )
      : undefined;
  const resourceDocumentation =
    body.resource_documentation !== undefined
      ? validateEndpointUrl(
          typeof body.resource_documentation === "string" ? body.resource_documentation : "",
          { ...urlOpts, allowQuery: true },
        )
      : undefined;

  return Object.freeze({
    resource: expectedResource,
    authorization_servers: Object.freeze(authServers),
    ...(scopesSupported !== undefined ? { scopes_supported: scopesSupported } : {}),
    ...(bearerMethodsSupported !== undefined
      ? { bearer_methods_supported: bearerMethodsSupported }
      : {}),
    ...(jwksUri !== undefined ? { jwks_uri: jwksUri } : {}),
    ...(resourceDocumentation !== undefined
      ? { resource_documentation: resourceDocumentation }
      : {}),
  });
}

/**
 * Discovers OAuth 2.1 Authorization Server Metadata per RFC 8414 (`/.well-known/oauth-authorization-server`).
 *
 * Enforces:
 * - Path-aware well-known URL construction (RFC 8414 §3.1)
 * - Exact `metadata.issuer === expectedIssuer` mix-up protection (RFC 8414 §3.3)
 * - Mandatory `"code"` in `response_types_supported` and `"S256"` in `code_challenge_methods_supported`
 * - Strict validation of `authorization_endpoint` (rejecting pre-populated reserved OAuth params),
 *   `token_endpoint`, and optional `registration_endpoint`, `revocation_endpoint`, and `jwks_uri`
 * - Bounded 256 KiB streaming body cap with active timeout enforcement and `redirect: "error"`
 */
export async function discoverAuthorizationServerMetadata(
  issuerUrl: string,
  options: DiscoveryOptions = {},
): Promise<AuthorizationServerMetadata> {
  const urlOpts = {
    allowLoopbackHttp: options.allowLoopbackHttp,
    allowPrivateNetwork: options.allowPrivateNetwork,
  };
  const expectedIssuer = validateIssuerUrl(issuerUrl, urlOpts);
  const expectedOrigin = new URL(expectedIssuer).origin;
  const metadataUrl = buildAuthorizationServerMetadataUrl(expectedIssuer, urlOpts);

  const body = await fetchMetadataDocument(metadataUrl, options, "Authorization server");

  if (typeof body.issuer !== "string" || body.issuer === "") {
    throw new OAuthClientError(
      "issuer_mismatch",
      "Authorization server metadata is missing required \"issuer\" field.",
    );
  }
  if (body.issuer !== expectedIssuer) {
    throw new OAuthClientError(
      "issuer_mismatch",
      "Authorization server metadata \"issuer\" does not exactly match the requested issuer (RFC 8414 §3.3).",
    );
  }

  const responseTypesSupported = parseOptionalStringArray(
    body.response_types_supported,
    "response_types_supported",
  );
  if (!responseTypesSupported || !responseTypesSupported.includes("code")) {
    throw new OAuthClientError(
      "discovery_failed",
      "Authorization server metadata must advertise \"code\" in response_types_supported (RFC 8414 §2 / OAuth 2.1).",
    );
  }

  const codeChallengeMethods = parseOptionalStringArray(
    body.code_challenge_methods_supported,
    "code_challenge_methods_supported",
  );
  if (!codeChallengeMethods || !codeChallengeMethods.includes("S256")) {
    throw new OAuthClientError(
      "discovery_failed",
      "Authorization server metadata must advertise PKCE \"S256\" in code_challenge_methods_supported (OAuth 2.1).",
    );
  }

  const endpointOpts = {
    allowLoopbackHttp: options.allowLoopbackHttp,
    allowPrivateNetwork: options.allowPrivateNetwork,
    ...(options.requireSameOriginEndpoints === true ? { expectedOrigin } : {}),
  };

  if (typeof body.authorization_endpoint !== "string") {
    throw new OAuthClientError(
      "discovery_failed",
      "Authorization server metadata is missing authorization_endpoint.",
    );
  }
  if (typeof body.token_endpoint !== "string") {
    throw new OAuthClientError(
      "discovery_failed",
      "Authorization server metadata is missing token_endpoint.",
    );
  }

  const authorizationEndpoint = validateEndpointUrl(body.authorization_endpoint, {
    ...endpointOpts,
    allowQuery: true,
  });
  const parsedAuthEp = new URL(authorizationEndpoint);
  for (const key of parsedAuthEp.searchParams.keys()) {
    if (RESERVED_AUTH_QUERY_PARAMS.has(key)) {
      throw new OAuthClientError(
        "discovery_failed",
        `Authorization server authorization_endpoint must not pre-populate reserved OAuth parameter "${key}".`,
      );
    }
  }

  const tokenEndpoint = validateEndpointUrl(body.token_endpoint, endpointOpts);

  const registrationEndpoint =
    body.registration_endpoint !== undefined
      ? validateEndpointUrl(
          typeof body.registration_endpoint === "string" ? body.registration_endpoint : "",
          endpointOpts,
        )
      : undefined;
  const revocationEndpoint =
    body.revocation_endpoint !== undefined
      ? validateEndpointUrl(
          typeof body.revocation_endpoint === "string" ? body.revocation_endpoint : "",
          endpointOpts,
        )
      : undefined;
  const jwksUri =
    body.jwks_uri !== undefined
      ? validateEndpointUrl(
          typeof body.jwks_uri === "string" ? body.jwks_uri : "",
          endpointOpts,
        )
      : undefined;

  const grantTypesSupported = parseOptionalStringArray(
    body.grant_types_supported,
    "grant_types_supported",
  );
  const tokenEndpointAuthMethodsSupported = parseOptionalStringArray(
    body.token_endpoint_auth_methods_supported,
    "token_endpoint_auth_methods_supported",
  );
  const scopesSupported = parseOptionalStringArray(body.scopes_supported, "scopes_supported");

  let issParamSupported: boolean | undefined;
  if (body.authorization_response_iss_parameter_supported !== undefined) {
    if (typeof body.authorization_response_iss_parameter_supported !== "boolean") {
      throw new OAuthClientError(
        "discovery_failed",
        "authorization_response_iss_parameter_supported must be a boolean.",
      );
    }
    issParamSupported = body.authorization_response_iss_parameter_supported;
  }

  return Object.freeze({
    issuer: expectedIssuer,
    authorization_endpoint: authorizationEndpoint,
    token_endpoint: tokenEndpoint,
    response_types_supported: responseTypesSupported,
    code_challenge_methods_supported: codeChallengeMethods,
    ...(registrationEndpoint !== undefined
      ? { registration_endpoint: registrationEndpoint }
      : {}),
    ...(revocationEndpoint !== undefined ? { revocation_endpoint: revocationEndpoint } : {}),
    ...(jwksUri !== undefined ? { jwks_uri: jwksUri } : {}),
    ...(grantTypesSupported !== undefined
      ? { grant_types_supported: grantTypesSupported }
      : {}),
    ...(tokenEndpointAuthMethodsSupported !== undefined
      ? { token_endpoint_auth_methods_supported: tokenEndpointAuthMethodsSupported }
      : {}),
    ...(scopesSupported !== undefined ? { scopes_supported: scopesSupported } : {}),
    ...(issParamSupported !== undefined
      ? { authorization_response_iss_parameter_supported: issParamSupported }
      : {}),
  });
}

/**
 * Performs chained RFC 9728 Protected Resource Metadata discovery followed by
 * RFC 8414 Authorization Server Metadata discovery for the primary advertised issuer.
 */
export async function discoverOAuthEndpoints(
  resourceUrl: string,
  options: DiscoveryOptions = {},
): Promise<DiscoveredOAuthEndpoints> {
  const resourceMetadata = await discoverProtectedResourceMetadata(resourceUrl, options);
  const primaryIssuer = resourceMetadata.authorization_servers[0]!;
  const authorizationServer = await discoverAuthorizationServerMetadata(primaryIssuer, options);
  return Object.freeze({ resourceMetadata, authorizationServer });
}
