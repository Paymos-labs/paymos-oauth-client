export {
  OAuthClientError,
  sanitizeErrorCause,
  type OAuthClientErrorOptions,
  type OAuthErrorCode,
} from "./errors.js";

export {
  createPkcePair,
  DEFAULT_CODE_VERIFIER_BYTES,
  DEFAULT_STATE_BYTES,
  deriveCodeChallenge,
  generateCodeVerifier,
  generateState,
  MAX_CODE_VERIFIER_BYTES,
  MAX_CODE_VERIFIER_LENGTH,
  MAX_STATE_BYTES,
  MIN_CODE_VERIFIER_BYTES,
  MIN_CODE_VERIFIER_LENGTH,
  MIN_STATE_BYTES,
  validateCodeVerifier,
  verifyState,
  assertValidState,
  type PkcePair,
} from "./pkce.js";

export {
  buildAuthorizationServerMetadataUrl,
  buildProtectedResourceMetadataUrl,
  isLoopbackHostname,
  isRfc8252LoopbackIp,
  validateEndpointUrl,
  validateIssuerUrl,
  validateOrigin,
  validateRedirectUri,
  validateResourceUrl,
  verifyAuthorizationResponseIssuer,
  type EndpointUrlValidationOptions,
  type UrlValidationOptions,
  type VerifyIssuerOptions,
} from "./url.js";

export {
  DEFAULT_DISCOVERY_TIMEOUT_MS,
  DEFAULT_MAX_METADATA_BYTES,
  discoverAuthorizationServerMetadata,
  discoverOAuthEndpoints,
  discoverProtectedResourceMetadata,
  type AuthorizationServerMetadata,
  type DiscoveredOAuthEndpoints,
  type DiscoveryOptions,
  type ProtectedResourceMetadata,
} from "./discovery.js";

export {
  DEFAULT_DCR_TIMEOUT_MS,
  DEFAULT_MAX_DCR_RESPONSE_BYTES,
  registerDynamicClient,
  type DynamicClientRegistrationOptions,
  type DynamicClientRegistrationRequest,
  type DynamicClientRegistrationResponse,
  type TokenEndpointAuthMethod,
} from "./dcr.js";

export {
  buildAuthorizationUrl,
  DEFAULT_EXPIRY_SKEW_MS,
  DEFAULT_MAX_TOKEN_RESPONSE_BYTES,
  DEFAULT_TOKEN_TIMEOUT_MS,
  exchangeAuthorizationCode,
  MAX_EXPIRES_IN_SECONDS,
  MIN_EXPIRES_IN_SECONDS,
  refreshAccessToken,
  revokeToken,
  TokenManager,
  type BuildAuthorizationUrlParams,
  type ExchangeAuthorizationCodeParams,
  type GetValidAccessTokenOptions,
  type RefreshAccessTokenParams,
  type RevokeTokenParams,
  type TokenManagerOptions,
  type TokenRequestBaseOptions,
  type TokenSet,
} from "./token.js";

export {
  DEFAULT_LOOPBACK_TIMEOUT_MS,
  startLoopbackCallbackServer,
  type LoopbackCallbackOptions,
  type LoopbackCallbackResult,
  type LoopbackServerHandle,
} from "./loopback.js";

export {
  DEFAULT_MAX_STORE_BYTES,
  FileTokenStore,
  InMemoryTokenStore,
  type FileTokenStoreOptions,
  type StoredTokenSet,
  type TokenStore,
} from "./store.js";

export {
  CHALLENGE_PARAM_NAMES,
  containsControlChar,
  containsLoneSurrogate,
  CREDENTIAL_PREFIXES,
  MAX_DECODE_PASSES,
  MIN_EXPLICIT_SECRET_LENGTH,
  OAUTH_SECRET_FIELD_NAMES,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "./redactor.js";

export {
  createPaymosMerchantMcpClient,
  DEFAULT_PAYMOS_APP_ORIGIN,
  MERCHANT_MCP_LOOPBACK_CLIENT_ID,
  MERCHANT_MCP_RESOURCE_PATH,
  MERCHANT_MCP_SCOPE,
  OAuthClient,
  type AuthorizeWithLoopbackOptions,
  type OAuthClientDiscoveryResult,
  type OAuthClientOptions,
  type PaymosMerchantMcpClientOptions,
  type RevokeSessionOptions,
} from "./paymos-preset.js";
