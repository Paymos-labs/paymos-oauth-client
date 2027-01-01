# Changelog

All notable changes to `@paymos/oauth-client` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.0] - 2026-12-19

### Added

- Zero-dependency TypeScript / Node.js 20+ OAuth 2.1 client library shipping dual ESM and CommonJS bundles with strict TypeScript declarations.
- `pkce`: RFC 7636 / OAuth 2.1 `S256` PKCE verifier & challenge generation (`crypto.randomBytes`, `SHA-256` base64url), high-entropy `state` generation, and constant-time `timingSafeEqual` state verification.
- `url`: Strict HTTPS and RFC 8252 §7.3 loopback URL validation, path-aware RFC 9728 / RFC 8414 well-known URL builders, and RFC 9207 `iss` verification.
- `discovery`: RFC 9728 Protected Resource Metadata and RFC 8414 Authorization Server Metadata discovery with exact resource/issuer mix-up validation, mandatory PKCE `S256` check, `256 KiB` streaming body cap, `redirect: "error"`, and `AbortSignal` timeout.
- `dcr`: RFC 7591 Dynamic Client Registration for public PKCE (`token_endpoint_auth_method: "none"`) and confidential clients with schema validation and secret redaction on errors.
- `token`: `buildAuthorizationUrl`, `exchangeAuthorizationCode`, `refreshAccessToken` (with refresh token rotation), `revokeToken` (RFC 7009), `expires_in` integer bounds validation (`1..31536000`), `1 MiB` response streaming cap, and single-flight `TokenManager` concurrent refresh deduplication.
- `loopback`: Ephemeral RFC 8252 loopback callback server bound strictly to `127.0.0.1:0` with constant-time `state` check, RFC 9207 `iss` check, static non-reflected HTML, and strict security response headers.
- `store`: Private `FileTokenStore` (`0700` dir, `0600` atomic temp-file write + `rename`, `lstat`/`O_NOFOLLOW` symlink rejection, `1 MiB` read cap, schema validation) and `InMemoryTokenStore`.
- `redactor`: Linear `O(N)` fail-closed secret redactor covering OAuth 2.1 tokens, auth headers, Paymos prefixes, `v1=` hex signatures, explicit secrets (Aho-Corasick), 7-bit/8-bit ANSI control-string splicing with monotonic watermarks, and multi-pass escape decoding.
- `paymos`: High-level generic `OAuthClient` and 3-line `createPaymosMerchantMcpClient()` preset for Paymos Merchant MCP (`https://app.paymos.io/connect/merchant-mcp`).
