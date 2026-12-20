import { OAuthClientError } from "./errors.js";
import { containsControlChar, containsLoneSurrogate } from "./redactor.js";

const MAX_URL_LENGTH = 2_048;
const DISALLOWED_RAW_URL_CHARS_RE = /[\s\\<>"{}|^`]/;
const STRICT_PORT_RE = /^[1-9]\d{0,4}$/;
const IPV4_DOTTED_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV4_MAPPED_IPV6_RE = /^\[::ffff:/i;

export interface UrlValidationOptions {
  /**
   * Explicitly permits loopback endpoints (`127.0.0.1`, `localhost`, `[::1]`,
   * including `http://` loopback) for local development or automated mock tests.
   * Defaults to `false` (strict HTTPS public hosts only).
   */
  readonly allowLoopbackHttp?: boolean | undefined;
  /**
   * Explicitly permits RFC 1918 / CGNAT / IPv6 ULA private-network HTTPS endpoints
   * (e.g. self-hosted enterprise OAuth servers on `10.0.0.0/8`, `172.16.0.0/12`,
   * `192.168.0.0/16`, `100.64.0.0/10`, `[fc00::]/7`). Defaults to `false`.
   */
  readonly allowPrivateNetwork?: boolean | undefined;
}

export interface EndpointUrlValidationOptions extends UrlValidationOptions {
  /** Whether a query string is permitted on the endpoint URL (default `false`). */
  readonly allowQuery?: boolean | undefined;
  /** Optional origin that the endpoint URL MUST match exactly. */
  readonly expectedOrigin?: string | undefined;
}

export interface VerifyIssuerOptions extends UrlValidationOptions {
  /** Whether `iss` is mandatory in the authorization response (default `true`). */
  readonly required?: boolean | undefined;
}

export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    lower === "127.0.0.1" ||
    lower === "localhost" ||
    lower === "[::1]" ||
    lower === "::1"
  );
}

/**
 * RFC 8252 §7.3 recommends numeric loopback IP literals (`127.0.0.1` or `[::1]`)
 * for native/CLI loopback redirect URIs rather than `localhost`.
 */
export function isRfc8252LoopbackIp(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
}

function hasDotOrEmptyPathAnomaly(rawPath: string): boolean {
  if (rawPath.includes("\\") || rawPath.includes("//")) return true;
  // Reject percent-encoded C0 controls (%00..%1f), DEL (%7f), dot (%2e), slash (%2f), backslash (%5c)
  if (/%(?:0[0-9a-f]|1[0-9a-f]|7f|2e|2f|5c)/i.test(rawPath)) return true;
  for (const seg of rawPath.split("/")) {
    if (seg === "." || seg === "..") return true;
  }
  return false;
}

type HostClassification = "public" | "loopback" | "private" | "blocked";

function parseIpv6FirstHextet(bracketedHost: string): number | null {
  if (!bracketedHost.startsWith("[") || !bracketedHost.endsWith("]")) return null;
  const inner = bracketedHost.slice(1, -1).toLowerCase();
  if (inner === "::" || inner === "::1") return 0;
  if (inner.startsWith("::")) return 0;
  const firstColon = inner.indexOf(":");
  const firstPart = firstColon < 0 ? inner : inner.slice(0, firstColon);
  if (!/^[0-9a-f]{1,4}$/.test(firstPart)) return null;
  return Number.parseInt(firstPart, 16);
}

function classifyHostname(hostname: string): HostClassification {
  const lower = hostname.toLowerCase();
  const bare = lower.endsWith(".") ? lower.slice(0, -1) : lower;

  if (bare === "localhost" || bare.endsWith(".localhost")) {
    return "loopback";
  }

  if (lower.startsWith("[")) {
    if (IPV4_MAPPED_IPV6_RE.test(lower)) return "blocked";
    if (lower === "[::1]") return "loopback";
    if (lower === "[::]") return "blocked";
    const first = parseIpv6FirstHextet(lower);
    if (first === null) return "blocked";
    // Link-local fe80::/10
    if ((first & 0xffc0) === 0xfe80) return "blocked";
    // Unique local address (ULA) fc00::/7
    if ((first & 0xfe00) === 0xfc00) return "private";
    return "public";
  }

  const ipv4Match = IPV4_DOTTED_RE.exec(lower);
  if (ipv4Match) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    // 127.0.0.0/8 loopback
    if (a === 127) return "loopback";
    // 0.0.0.0/8 unspecified
    if (a === 0) return "blocked";
    // 169.254.0.0/16 link-local / cloud IMDS
    if (a === 169 && b === 254) return "blocked";
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (CGNAT)
    if (
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return "private";
    }
    return "public";
  }

  return "public";
}

function parseStrictHttpUrl(
  raw: string,
  label: string,
): { parsed: URL; rawHost: string; rawPathname: string } {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw.length > MAX_URL_LENGTH ||
    raw !== raw.trim() ||
    containsControlChar(raw) ||
    containsLoneSurrogate(raw) ||
    DISALLOWED_RAW_URL_CHARS_RE.test(raw)
  ) {
    throw new OAuthClientError(
      "invalid_url",
      `${label} must be a well-formed URL without whitespace, control characters, or disallowed characters.`,
    );
  }

  if (raw.includes("#")) {
    throw new OAuthClientError("invalid_url", `${label} must not contain a URI fragment (#).`);
  }

  const schemeSep = raw.indexOf("://");
  if (schemeSep <= 0) {
    throw new OAuthClientError("invalid_url", `${label} must include an explicit scheme.`);
  }
  const rawScheme = raw.slice(0, schemeSep).toLowerCase();
  if (rawScheme !== "https" && rawScheme !== "http") {
    throw new OAuthClientError(
      "invalid_url",
      `${label} must use an https:// (or permitted loopback http://) scheme.`,
    );
  }

  const afterScheme = raw.slice(schemeSep + 3);
  const authEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authEnd < 0 ? afterScheme : afterScheme.slice(0, authEnd);
  if (rawAuthority.length === 0) {
    throw new OAuthClientError("invalid_url", `${label} host is missing.`);
  }
  if (rawAuthority.includes("@")) {
    throw new OAuthClientError("invalid_url", `${label} must not contain userinfo (@).`);
  }

  // Split rawHost and optional rawPort strictly, rejecting leading-zero ports, empty ports, and malformed brackets.
  let rawHost: string;
  let rawPort: string | undefined;
  if (rawAuthority.startsWith("[")) {
    const closeBracket = rawAuthority.indexOf("]");
    if (closeBracket < 0) {
      throw new OAuthClientError("invalid_url", `${label} has a malformed IPv6 host.`);
    }
    rawHost = rawAuthority.slice(0, closeBracket + 1);
    const rest = rawAuthority.slice(closeBracket + 1);
    if (rest.length > 0) {
      if (!rest.startsWith(":")) {
        throw new OAuthClientError("invalid_url", `${label} authority is malformed.`);
      }
      rawPort = rest.slice(1);
    }
  } else {
    const colonIdx = rawAuthority.indexOf(":");
    if (colonIdx >= 0) {
      if (rawAuthority.indexOf(":", colonIdx + 1) >= 0) {
        throw new OAuthClientError("invalid_url", `${label} authority has an invalid port.`);
      }
      rawHost = rawAuthority.slice(0, colonIdx);
      rawPort = rawAuthority.slice(colonIdx + 1);
    } else {
      rawHost = rawAuthority;
    }
  }

  if (rawHost.length === 0) {
    throw new OAuthClientError("invalid_url", `${label} host is missing.`);
  }

  if (rawPort !== undefined) {
    if (!STRICT_PORT_RE.test(rawPort)) {
      throw new OAuthClientError(
        "invalid_url",
        `${label} port must be a valid decimal port (1..65535) without leading zeros.`,
      );
    }
    const portNum = Number(rawPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65_535) {
      throw new OAuthClientError("invalid_url", `${label} port is out of range (1..65535).`);
    }
  }

  const rawRest = authEnd < 0 ? "" : afterScheme.slice(authEnd);
  const queryIdx = rawRest.indexOf("?");
  const rawPathname = queryIdx < 0 ? rawRest : rawRest.slice(0, queryIdx);
  if (rawPathname.length > 0 && hasDotOrEmptyPathAnomaly(rawPathname)) {
    throw new OAuthClientError(
      "invalid_url",
      `${label} path must not contain dot-segments, encoded control bytes, or empty slashes.`,
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new OAuthClientError("invalid_url", `${label} is not a valid URL.`);
  }

  if (
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.hash !== "" ||
    parsed.hostname === "" ||
    parsed.origin === "null"
  ) {
    throw new OAuthClientError(
      "invalid_url",
      `${label} contains disallowed credentials, fragment, or empty host.`,
    );
  }

  // Canonical host enforcement: reject IPv4-mapped IPv6, non-canonical IPv6, and
  // non-canonical IPv4 encodings (octal 0177.0.0.1, hex 0x7f000001, integer 2130706433, short 127.1).
  if (rawHost.startsWith("[")) {
    if (
      IPV4_MAPPED_IPV6_RE.test(rawHost) ||
      IPV4_MAPPED_IPV6_RE.test(parsed.hostname) ||
      rawHost.toLowerCase() !== parsed.hostname
    ) {
      throw new OAuthClientError(
        "invalid_url",
        `${label} IPv6 host must be in canonical compressed form and must not be IPv4-mapped.`,
      );
    }
  } else if (IPV4_DOTTED_RE.test(parsed.hostname)) {
    if (rawHost !== parsed.hostname) {
      throw new OAuthClientError(
        "invalid_url",
        `${label} IPv4 host must be written in canonical dotted-decimal form.`,
      );
    }
  }

  return { parsed, rawHost, rawPathname };
}

function assertAllowedRemoteUrl(
  parsed: URL,
  options: UrlValidationOptions,
  label: string,
): void {
  const allowLoopback = options.allowLoopbackHttp === true;
  const allowPrivate = options.allowPrivateNetwork === true;
  const hostClass = classifyHostname(parsed.hostname);

  if (hostClass === "blocked") {
    throw new OAuthClientError(
      "invalid_url",
      `${label} must not target unspecified, link-local, or IPv4-mapped addresses.`,
    );
  }

  if (hostClass === "loopback") {
    if (!allowLoopback) {
      throw new OAuthClientError(
        "invalid_url",
        `${label} must not target loopback hosts unless allowLoopbackHttp: true is explicitly enabled.`,
      );
    }
    if (parsed.protocol === "http:" && !isLoopbackHostname(parsed.hostname)) {
      throw new OAuthClientError(
        "invalid_url",
        `${label} loopback HTTP is permitted only for 127.0.0.1, localhost, or [::1].`,
      );
    }
    return;
  }

  if (parsed.protocol !== "https:") {
    throw new OAuthClientError(
      "invalid_url",
      `${label} must use https:// (loopback http:// requires explicit allowLoopbackHttp: true).`,
    );
  }

  if (hostClass === "private" && !allowPrivate) {
    throw new OAuthClientError(
      "invalid_url",
      `${label} must not target private network addresses unless allowPrivateNetwork: true is explicitly enabled.`,
    );
  }
}

/**
 * Validates a bare origin URL (no path beyond `/`, no query, no fragment, no userinfo).
 */
export function validateOrigin(raw: string, options: UrlValidationOptions = {}): string {
  const { parsed, rawPathname } = parseStrictHttpUrl(raw, "Origin");
  assertAllowedRemoteUrl(parsed, options, "Origin");
  if (parsed.search !== "" || (rawPathname !== "" && rawPathname !== "/")) {
    throw new OAuthClientError(
      "invalid_url",
      "Origin must not contain a path, query string, or fragment.",
    );
  }
  return parsed.origin;
}

/**
 * Validates an RFC 8414 §2 OAuth 2.1 Authorization Server issuer identifier.
 * Preserves an explicit trailing root `/` (e.g. `https://tenant.auth0.com/`)
 * while forbidding query parameters, fragments, userinfo, and dot-segments.
 */
export function validateIssuerUrl(raw: string, options: UrlValidationOptions = {}): string {
  const { parsed, rawPathname } = parseStrictHttpUrl(raw, "Issuer URL");
  assertAllowedRemoteUrl(parsed, options, "Issuer URL");
  if (parsed.search !== "") {
    throw new OAuthClientError(
      "invalid_url",
      "Issuer URL must not contain a query string (RFC 8414 §2).",
    );
  }
  if (rawPathname === "") {
    return parsed.origin;
  }
  return `${parsed.origin}${parsed.pathname}`;
}

/**
 * Validates an RFC 8707 / RFC 9728 OAuth 2.1 Protected Resource identifier URL.
 * Preserves an explicit trailing root `/` when supplied by the caller.
 */
export function validateResourceUrl(raw: string, options: UrlValidationOptions = {}): string {
  const { parsed, rawPathname } = parseStrictHttpUrl(raw, "Resource URL");
  assertAllowedRemoteUrl(parsed, options, "Resource URL");
  if (rawPathname === "") {
    return `${parsed.origin}${parsed.search}`;
  }
  return `${parsed.origin}${parsed.pathname}${parsed.search}`;
}

/**
 * Validates an OAuth 2.1 remote endpoint URL (`authorization_endpoint`, `token_endpoint`,
 * `registration_endpoint`, `revocation_endpoint`, `jwks_uri`, `resource_documentation`).
 */
export function validateEndpointUrl(
  raw: string,
  options: EndpointUrlValidationOptions = {},
): string {
  const { parsed } = parseStrictHttpUrl(raw, "Endpoint URL");
  assertAllowedRemoteUrl(parsed, options, "Endpoint URL");
  if (options.allowQuery !== true && parsed.search !== "") {
    throw new OAuthClientError(
      "invalid_url",
      "Endpoint URL must not contain a query string.",
    );
  }
  if (options.expectedOrigin !== undefined) {
    const normalizedExpected = validateOrigin(options.expectedOrigin, options);
    if (parsed.origin !== normalizedExpected) {
      throw new OAuthClientError(
        "invalid_url",
        "Endpoint URL origin does not match expected origin.",
      );
    }
  }
  return parsed.toString();
}

/**
 * Validates an OAuth 2.1 / RFC 8252 §7.3 `redirect_uri`.
 *
 * Permits:
 * - `https://...` (non-empty host, no userinfo, no fragment)
 * - `http://127.0.0.1[:port]/...` and `http://[::1][:port]/...` (canonical RFC 8252 §7.3 loopback IP literals)
 *
 * Rejects non-HTTPS non-loopback URIs, `http://localhost`, non-canonical IP encodings
 * (`127.1`, `0177.0.0.1`, `[::ffff:127.0.0.1]`), userinfo, fragments, leading-zero ports,
 * dot-segments, and control characters.
 */
export function validateRedirectUri(raw: string): string {
  const { parsed, rawHost } = parseStrictHttpUrl(raw, "redirect_uri");
  if (parsed.protocol === "https:") {
    return parsed.toString();
  }
  if (
    parsed.protocol === "http:" &&
    (rawHost === "127.0.0.1" || rawHost === "[::1]") &&
    isRfc8252LoopbackIp(parsed.hostname)
  ) {
    return parsed.toString();
  }
  throw new OAuthClientError(
    "invalid_url",
    "redirect_uri must use https:// or an RFC 8252 §7.3 loopback IP literal (http://127.0.0.1 or http://[::1]).",
  );
}

function stripTerminatingSlash(pathname: string): string {
  if (pathname === "/") return "";
  return pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;
}

/**
 * Builds the RFC 9728 §3.1 path-aware Protected Resource Metadata discovery URL,
 * stripping any terminating `/` from the path component and preserving query parameters:
 * - `https://example.com` -> `https://example.com/.well-known/oauth-protected-resource`
 * - `https://example.com/connect/mcp` -> `https://example.com/.well-known/oauth-protected-resource/connect/mcp`
 * - `https://example.com/mcp?tenant=1` -> `https://example.com/.well-known/oauth-protected-resource/mcp?tenant=1`
 */
export function buildProtectedResourceMetadataUrl(
  resourceUrl: string,
  options: UrlValidationOptions = {},
): string {
  const normalized = validateResourceUrl(resourceUrl, options);
  const parsed = new URL(normalized);
  const suffix = stripTerminatingSlash(parsed.pathname);
  return `${parsed.origin}/.well-known/oauth-protected-resource${suffix}${parsed.search}`;
}

/**
 * Builds the RFC 8414 §3.1 path-aware Authorization Server Metadata discovery URL,
 * stripping any terminating `/` from the path component:
 * - `https://example.com` or `https://example.com/` -> `https://example.com/.well-known/oauth-authorization-server`
 * - `https://example.com/tenant1` or `https://example.com/tenant1/` -> `https://example.com/.well-known/oauth-authorization-server/tenant1`
 */
export function buildAuthorizationServerMetadataUrl(
  issuerUrl: string,
  options: UrlValidationOptions = {},
): string {
  const normalized = validateIssuerUrl(issuerUrl, options);
  const parsed = new URL(normalized);
  const suffix = stripTerminatingSlash(parsed.pathname);
  return `${parsed.origin}/.well-known/oauth-authorization-server${suffix}`;
}

/**
 * Verifies the RFC 9207 `iss` parameter in an authorization response to prevent
 * OAuth 2.1 authorization server mix-up attacks. Rejects explicit empty `""`
 * even when `required: false` (RFC 9207 §2.4).
 */
export function verifyAuthorizationResponseIssuer(
  receivedIss: string | null | undefined,
  expectedIssuer: string,
  options: VerifyIssuerOptions = {},
): void {
  const normalizedExpected = validateIssuerUrl(expectedIssuer, options);
  const required = options.required !== false;

  if (receivedIss === undefined || receivedIss === null) {
    if (required) {
      throw new OAuthClientError(
        "issuer_mismatch",
        "Authorization response is missing required RFC 9207 iss parameter.",
      );
    }
    return;
  }

  if (typeof receivedIss !== "string" || receivedIss === "" || receivedIss !== normalizedExpected) {
    throw new OAuthClientError(
      "issuer_mismatch",
      "Authorization response iss parameter is empty or does not match expected issuer.",
    );
  }
}
