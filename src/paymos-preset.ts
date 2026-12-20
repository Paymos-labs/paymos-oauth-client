import {
  registerDynamicClient,
  type DynamicClientRegistrationOptions,
  type DynamicClientRegistrationRequest,
  type DynamicClientRegistrationResponse,
  type TokenEndpointAuthMethod,
} from "./dcr.js";
import {
  discoverAuthorizationServerMetadata,
  discoverProtectedResourceMetadata,
  type AuthorizationServerMetadata,
  type DiscoveryOptions,
  type ProtectedResourceMetadata,
} from "./discovery.js";
import { OAuthClientError } from "./errors.js";
import { startLoopbackCallbackServer } from "./loopback.js";
import { createPkcePair, generateState } from "./pkce.js";
import {
  FileTokenStore,
  InMemoryTokenStore,
  type StoredTokenSet,
  type TokenStore,
} from "./store.js";
import {
  buildAuthorizationUrl,
  exchangeAuthorizationCode,
  revokeToken,
  TokenManager,
  type GetValidAccessTokenOptions,
} from "./token.js";
import { validateIssuerUrl, validateOrigin, validateResourceUrl } from "./url.js";

/** Default Paymos Merchant Dashboard / Remote MCP origin. */
export const DEFAULT_PAYMOS_APP_ORIGIN = "https://app.paymos.io";
/** Canonical Paymos Merchant MCP protected resource path. */
export const MERCHANT_MCP_RESOURCE_PATH = "/connect/merchant-mcp";
/** Default OAuth 2.1 scope for Paymos Merchant MCP sessions. */
export const MERCHANT_MCP_SCOPE = "merchant:mcp offline_access";
/** Public loopback client identifier for Paymos Merchant MCP. */
export const MERCHANT_MCP_LOOPBACK_CLIENT_ID = "paymos-merchant-loopback";

export interface OAuthClientOptions {
  /** Authorization Server issuer URL (RFC 8414). Optional when `resource` is supplied. */
  readonly issuer?: string | undefined;
  /** Protected Resource URL (RFC 9728 / RFC 8707). Optional when `issuer` is supplied. */
  readonly resource?: string | undefined;
  /** OAuth 2.1 client identifier (may be omitted initially when using RFC 7591 DCR). */
  readonly clientId?: string | undefined;
  /** Optional confidential client secret (never needed for public PKCE clients). */
  readonly clientSecret?: string | undefined;
  readonly tokenEndpointAuthMethod?: TokenEndpointAuthMethod | undefined;
  /** Default OAuth 2.1 scope string. */
  readonly scope?: string | undefined;
  /** Loopback redirect pathname (default `"/callback"`). */
  readonly callbackPath?: string | undefined;
  /** Token store implementation (defaults to `InMemoryTokenStore`). */
  readonly store?: TokenStore | undefined;
  /** Explicit key used in `TokenStore` (defaults to `resource ?? issuer ?? clientId`). */
  readonly storeKey?: string | undefined;
  /** Require discovered authorization server and endpoints to match origin (default `false`). */
  readonly requireSameOriginEndpoints?: boolean | undefined;
  /**
   * Require RFC 9207 `iss` in loopback authorization callbacks. Defaults to enforcing
   * whenever the server advertises `authorization_response_iss_parameter_supported: true`.
   */
  readonly requireIssuerInCallback?: boolean | undefined;
  /** Permit loopback HTTP/HTTPS endpoints for local tests (default `false`). */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Permit RFC 1918 / CGNAT / ULA private-network HTTPS endpoints (default `false`). */
  readonly allowPrivateNetwork?: boolean | undefined;
  /** Proactive refresh skew window in milliseconds (default `30_000`). */
  readonly skewMs?: number | undefined;
  readonly fetch?: typeof fetch | undefined;
  readonly now?: (() => number) | undefined;
}

export interface AuthorizeWithLoopbackOptions {
  /** Called with the generated OAuth 2.1 authorization URL so the caller can open a browser or print it. */
  readonly onAuthorizationUrl: (authorizationUrl: string) => void | Promise<void>;
  readonly scope?: string | undefined;
  readonly extraParams?: Readonly<Record<string, string>> | undefined;
  readonly timeoutMs?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  readonly rejectOnStateMismatch?: boolean | undefined;
}

export interface OAuthClientDiscoveryResult {
  readonly resourceMetadata?: ProtectedResourceMetadata | undefined;
  readonly authorizationServer: AuthorizationServerMetadata;
}

export interface RevokeSessionOptions {
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  /** Clear stored tokens even if the server does not advertise a revocation endpoint (default `true`). */
  readonly clearStore?: boolean | undefined;
}

/**
 * High-level, generic zero-dependency OAuth 2.1 client orchestrating:
 * - RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata discovery
 * - RFC 7591 Dynamic Client Registration
 * - RFC 7636 PKCE (`S256`) + RFC 8252 Loopback Redirect + RFC 9207 `iss` verification
 * - Authorization code exchange, single-flight refresh token rotation (`TokenManager`), and RFC 7009 revocation
 */
export class OAuthClient {
  readonly issuer?: string | undefined;
  readonly resource?: string | undefined;
  readonly store: TokenStore;
  readonly storeKey: string;
  private clientId?: string | undefined;
  private clientSecret?: string | undefined;
  private tokenEndpointAuthMethod?: TokenEndpointAuthMethod | undefined;
  private readonly scope?: string | undefined;
  private readonly callbackPath: string;
  private readonly requireSameOriginEndpoints: boolean;
  private readonly requireIssuerInCallback?: boolean | undefined;
  private readonly allowLoopbackHttp: boolean;
  private readonly allowPrivateNetwork: boolean;
  private readonly skewMs?: number | undefined;
  private readonly fetchFn?: typeof fetch | undefined;
  private readonly now: () => number;
  private cachedDiscovery?: OAuthClientDiscoveryResult | undefined;
  private tokenManager?: TokenManager | undefined;

  constructor(options: OAuthClientOptions) {
    if (!options || typeof options !== "object") {
      throw new OAuthClientError("invalid_parameter", "OAuthClient options must be an object.");
    }
    const urlOpts = {
      allowLoopbackHttp: options.allowLoopbackHttp,
      allowPrivateNetwork: options.allowPrivateNetwork,
    };
    this.allowLoopbackHttp = options.allowLoopbackHttp === true;
    this.allowPrivateNetwork = options.allowPrivateNetwork === true;
    this.issuer =
      options.issuer !== undefined ? validateIssuerUrl(options.issuer, urlOpts) : undefined;
    this.resource =
      options.resource !== undefined ? validateResourceUrl(options.resource, urlOpts) : undefined;

    if (this.issuer === undefined && this.resource === undefined) {
      throw new OAuthClientError(
        "invalid_parameter",
        "OAuthClient requires at least one of \"issuer\" or \"resource\".",
      );
    }

    this.clientId = options.clientId;
    this.clientSecret = options.clientSecret;
    this.tokenEndpointAuthMethod = options.tokenEndpointAuthMethod;
    this.scope = options.scope;
    this.callbackPath = options.callbackPath ?? "/callback";
    this.store = options.store ?? new InMemoryTokenStore();
    this.storeKey =
      options.storeKey ?? this.resource ?? this.issuer ?? this.clientId ?? "default";
    this.requireSameOriginEndpoints = options.requireSameOriginEndpoints === true;
    this.requireIssuerInCallback = options.requireIssuerInCallback;
    this.skewMs = options.skewMs;
    this.fetchFn = options.fetch;
    this.now = options.now ?? Date.now;
  }

  getClientId(): string | undefined {
    return this.clientId;
  }

  /**
   * Discovers Protected Resource Metadata (when `resource` is configured) and
   * Authorization Server Metadata, caching the validated result on the client.
   */
  async discover(
    options: { readonly forceRefresh?: boolean | undefined; readonly signal?: AbortSignal | undefined; readonly timeoutMs?: number | undefined } = {},
  ): Promise<OAuthClientDiscoveryResult> {
    if (this.cachedDiscovery && options.forceRefresh !== true) {
      return this.cachedDiscovery;
    }

    const discoveryOpts: DiscoveryOptions = {
      fetch: this.fetchFn,
      signal: options.signal,
      timeoutMs: options.timeoutMs,
      allowLoopbackHttp: this.allowLoopbackHttp,
      allowPrivateNetwork: this.allowPrivateNetwork,
      requireSameOriginEndpoints: this.requireSameOriginEndpoints,
    };

    let resourceMetadata: ProtectedResourceMetadata | undefined;
    let targetIssuer = this.issuer;

    if (this.resource !== undefined) {
      resourceMetadata = await discoverProtectedResourceMetadata(this.resource, discoveryOpts);
      if (targetIssuer === undefined) {
        targetIssuer = resourceMetadata.authorization_servers[0]!;
      } else if (!resourceMetadata.authorization_servers.includes(targetIssuer)) {
        throw new OAuthClientError(
          "issuer_mismatch",
          "Configured issuer is not advertised in protected resource authorization_servers.",
        );
      }
    }

    if (targetIssuer === undefined) {
      throw new OAuthClientError(
        "discovery_failed",
        "Could not resolve an authorization server issuer.",
      );
    }

    const authorizationServer = await discoverAuthorizationServerMetadata(
      targetIssuer,
      discoveryOpts,
    );

    const result: OAuthClientDiscoveryResult = Object.freeze({
      ...(resourceMetadata !== undefined ? { resourceMetadata } : {}),
      authorizationServer,
    });
    this.cachedDiscovery = result;
    return result;
  }

  /**
   * Registers this client dynamically via RFC 7591 against the discovered
   * `registration_endpoint` and stores the returned credentials on the client.
   */
  async registerClient(
    request: DynamicClientRegistrationRequest,
    options: Omit<
      DynamicClientRegistrationOptions,
      "fetch" | "allowLoopbackHttp" | "allowPrivateNetwork"
    > = {},
  ): Promise<DynamicClientRegistrationResponse> {
    const { authorizationServer } = await this.discover({ signal: options.signal });
    if (!authorizationServer.registration_endpoint) {
      throw new OAuthClientError(
        "registration_failed",
        "Authorization server does not advertise a registration_endpoint.",
      );
    }

    const registered = await registerDynamicClient(
      authorizationServer.registration_endpoint,
      request,
      {
        ...options,
        fetch: this.fetchFn,
        allowLoopbackHttp: this.allowLoopbackHttp,
        allowPrivateNetwork: this.allowPrivateNetwork,
      },
    );

    this.clientId = registered.client_id;
    this.clientSecret = registered.client_secret;
    if (
      registered.token_endpoint_auth_method === "none" ||
      registered.token_endpoint_auth_method === "client_secret_basic" ||
      registered.token_endpoint_auth_method === "client_secret_post"
    ) {
      this.tokenEndpointAuthMethod = registered.token_endpoint_auth_method;
    } else {
      // Reset stale auth method from any earlier client configuration/registration.
      this.tokenEndpointAuthMethod = undefined;
    }
    this.tokenManager = undefined;
    return registered;
  }

  /**
   * Runs the full interactive OAuth 2.1 Authorization Code + PKCE (`S256`) +
   * RFC 8252 loopback flow, exchanges the code for tokens, and stores them.
   */
  async authorizeWithLoopback(
    options: AuthorizeWithLoopbackOptions,
  ): Promise<StoredTokenSet> {
    if (typeof options?.onAuthorizationUrl !== "function") {
      throw new OAuthClientError(
        "invalid_parameter",
        "authorizeWithLoopback requires an onAuthorizationUrl callback.",
      );
    }

    const { authorizationServer } = await this.discover({ signal: options.signal });
    if (!this.clientId) {
      throw new OAuthClientError(
        "invalid_parameter",
        "clientId is required before starting authorization (configure clientId or call registerClient first).",
      );
    }

    const pkce = createPkcePair();
    const state = generateState();
    const requireIssuer =
      this.requireIssuerInCallback ??
      authorizationServer.authorization_response_iss_parameter_supported === true;

    const loopback = await startLoopbackCallbackServer({
      expectedState: state,
      expectedIssuer: authorizationServer.issuer,
      requireIssuer,
      pathname: this.callbackPath,
      timeoutMs: options.timeoutMs,
      signal: options.signal,
      rejectOnStateMismatch: options.rejectOnStateMismatch,
      allowLoopbackHttpIssuer: this.allowLoopbackHttp,
      allowPrivateNetworkIssuer: this.allowPrivateNetwork,
    });

    let callbackResult;
    try {
      const authUrl = buildAuthorizationUrl({
        authorizationEndpoint: authorizationServer.authorization_endpoint,
        clientId: this.clientId,
        redirectUri: loopback.redirectUri,
        codeChallenge: pkce.codeChallenge,
        codeChallengeMethod: "S256",
        state,
        scope: options.scope ?? this.scope,
        resource: this.resource,
        extraParams: options.extraParams,
        allowLoopbackHttp: this.allowLoopbackHttp,
        allowPrivateNetwork: this.allowPrivateNetwork,
      });

      await options.onAuthorizationUrl(authUrl);
      callbackResult = await loopback.result;
    } catch (cause) {
      await loopback.close().catch(() => {});
      throw cause;
    }

    const tokenSet = await exchangeAuthorizationCode({
      tokenEndpoint: authorizationServer.token_endpoint,
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      tokenEndpointAuthMethod: this.tokenEndpointAuthMethod,
      code: callbackResult.code,
      redirectUri: loopback.redirectUri,
      codeVerifier: pkce.codeVerifier,
      resource: this.resource,
      fetch: this.fetchFn,
      signal: options.signal,
      now: this.now,
      allowLoopbackHttp: this.allowLoopbackHttp,
      allowPrivateNetwork: this.allowPrivateNetwork,
    });

    const stored: StoredTokenSet = Object.freeze({
      accessToken: tokenSet.accessToken,
      tokenType: "Bearer" as const,
      ...(tokenSet.refreshToken !== undefined ? { refreshToken: tokenSet.refreshToken } : {}),
      ...(tokenSet.expiresAt !== undefined ? { expiresAt: tokenSet.expiresAt } : {}),
      ...(tokenSet.scope !== undefined
        ? { scope: tokenSet.scope }
        : (options.scope ?? this.scope) !== undefined
          ? { scope: options.scope ?? this.scope }
          : {}),
      ...(tokenSet.idToken !== undefined ? { idToken: tokenSet.idToken } : {}),
      issuer: authorizationServer.issuer,
      ...(this.resource !== undefined ? { resource: this.resource } : {}),
      clientId: this.clientId,
    });

    // Route through TokenManager when instantiated so any in-flight refresh sees the bumped generation.
    if (this.tokenManager) {
      await this.tokenManager.setTokenSet(stored);
    } else {
      await this.store.set(this.storeKey, stored);
    }
    return stored;
  }

  private getOrCreateTokenManager(): TokenManager {
    if (this.tokenManager) return this.tokenManager;
    if (!this.clientId) {
      throw new OAuthClientError(
        "invalid_parameter",
        "clientId is required to manage and refresh tokens.",
      );
    }
    this.tokenManager = new TokenManager({
      tokenEndpoint: async () => (await this.discover()).authorizationServer.token_endpoint,
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      tokenEndpointAuthMethod: this.tokenEndpointAuthMethod,
      resource: this.resource,
      scope: this.scope,
      issuer: this.issuer,
      store: this.store,
      storeKey: this.storeKey,
      skewMs: this.skewMs,
      fetch: this.fetchFn,
      now: this.now,
      allowLoopbackHttp: this.allowLoopbackHttp,
      allowPrivateNetwork: this.allowPrivateNetwork,
    });
    return this.tokenManager;
  }

  /**
   * Returns a valid access token from the store, transparently executing a
   * single-flight refresh token rotation if the cached token is expired or rejected.
   */
  async getAccessToken(options?: GetValidAccessTokenOptions): Promise<string> {
    return this.getOrCreateTokenManager().getValidAccessToken(options);
  }

  /**
   * Returns the currently stored token set without triggering a refresh.
   */
  async getStoredTokenSet(): Promise<StoredTokenSet | undefined> {
    return this.store.get(this.storeKey);
  }

  /**
   * Revokes the stored session via RFC 7009 (when advertised by the authorization
   * server) and removes the token entry from the store.
   */
  async revoke(options: RevokeSessionOptions = {}): Promise<void> {
    const stored = await this.store.get(this.storeKey);
    const shouldClear = options.clearStore !== false;
    if (!stored) return;

    try {
      const { authorizationServer } = await this.discover({
        signal: options.signal,
        timeoutMs: options.timeoutMs,
      });
      const revocationEndpoint = authorizationServer.revocation_endpoint;
      const effectiveClientId = stored.clientId ?? this.clientId;

      if (revocationEndpoint && effectiveClientId) {
        const tokenToRevoke = stored.refreshToken ?? stored.accessToken;
        const hint = stored.refreshToken ? "refresh_token" : "access_token";
        await revokeToken({
          revocationEndpoint,
          clientId: effectiveClientId,
          clientSecret: this.clientSecret,
          tokenEndpointAuthMethod: this.tokenEndpointAuthMethod,
          token: tokenToRevoke,
          tokenTypeHint: hint,
          fetch: this.fetchFn,
          signal: options.signal,
          timeoutMs: options.timeoutMs,
          allowLoopbackHttp: this.allowLoopbackHttp,
          allowPrivateNetwork: this.allowPrivateNetwork,
        });
      }
    } finally {
      if (shouldClear) {
        if (this.tokenManager) {
          await this.tokenManager.clear();
        } else {
          await this.store.delete(this.storeKey);
        }
      }
    }
  }
}

export interface PaymosMerchantMcpClientOptions {
  /** Paymos Dashboard / MCP origin (defaults to `https://app.paymos.io`). */
  readonly origin?: string | undefined;
  /** Override public client identifier (defaults to `"paymos-merchant-loopback"`). */
  readonly clientId?: string | undefined;
  /** Override OAuth 2.1 scope (defaults to `"merchant:mcp offline_access"`). */
  readonly scope?: string | undefined;
  /** Optional path for private `0600` file-backed token persistence (`FileTokenStore`). */
  readonly tokenFilePath?: string | undefined;
  /** Custom `TokenStore` implementation (takes precedence over `tokenFilePath`). */
  readonly store?: TokenStore | undefined;
  readonly skewMs?: number | undefined;
  readonly fetch?: typeof fetch | undefined;
  readonly now?: (() => number) | undefined;
  /** Permit loopback HTTP origin for automated tests (default `false`). */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Permit RFC 1918 / ULA private-network HTTPS origin (default `false`). */
  readonly allowPrivateNetwork?: boolean | undefined;
}

/**
 * Convenience preset pre-configured for the Paymos Merchant MCP OAuth 2.1 flow:
 * - Origin / Issuer: `https://app.paymos.io`
 * - Protected Resource: `https://app.paymos.io/connect/merchant-mcp`
 * - Scope: `merchant:mcp offline_access`
 * - Public PKCE loopback client: `paymos-merchant-loopback`
 * - Enforces same-origin endpoints and mandatory RFC 9207 `iss` verification.
 */
export function createPaymosMerchantMcpClient(
  options: PaymosMerchantMcpClientOptions = {},
): OAuthClient {
  const origin = validateOrigin(options.origin ?? DEFAULT_PAYMOS_APP_ORIGIN, {
    allowLoopbackHttp: options.allowLoopbackHttp,
    allowPrivateNetwork: options.allowPrivateNetwork,
  });
  const resource = `${origin}${MERCHANT_MCP_RESOURCE_PATH}`;
  const store =
    options.store ??
    (options.tokenFilePath !== undefined
      ? new FileTokenStore(options.tokenFilePath)
      : new InMemoryTokenStore());

  return new OAuthClient({
    issuer: origin,
    resource,
    clientId: options.clientId ?? MERCHANT_MCP_LOOPBACK_CLIENT_ID,
    scope: options.scope ?? MERCHANT_MCP_SCOPE,
    store,
    storeKey: origin,
    requireSameOriginEndpoints: true,
    requireIssuerInCallback: true,
    skewMs: options.skewMs,
    fetch: options.fetch,
    now: options.now,
    allowLoopbackHttp: options.allowLoopbackHttp,
    allowPrivateNetwork: options.allowPrivateNetwork,
  });
}
