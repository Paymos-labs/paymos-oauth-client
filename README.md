# `@paymos/oauth-client`

A **zero-dependency** TypeScript / Node.js 20+ **OAuth 2.1** client library implementing PKCE (`S256`), Protected Resource Metadata (`RFC 9728`), Authorization Server Metadata (`RFC 8414`), Dynamic Client Registration (`RFC 7591`), Loopback Redirects (`RFC 8252`), Resource Indicators (`RFC 8707`), Authorization Server Issuer Identification (`RFC 9207`), and Token Revocation (`RFC 7009`).

Works with **any** standards-compliant OAuth 2.1 authorization server (including MCP servers, CLI tools, and desktop/native apps), and includes a lightweight preset for the [Paymos Merchant MCP](https://paymos.io/docs/mcp) OAuth 2.1 flow.

## Standards Coverage

| Specification | Support | Module |
| --- | --- | --- |
| **OAuth 2.1** | Authorization Code + mandatory PKCE (`S256`), refresh token rotation, strict `redirect_uri` validation | `token`, `pkce`, `url` |
| **RFC 7636** (PKCE) | CSPRNG `code_verifier` (43–128 chars), `S256` challenge, constant-time `state` verification | `pkce` |
| **RFC 9728** (Protected Resource Metadata) | Path-aware `/.well-known/oauth-protected-resource` discovery + exact `resource` match | `discovery` |
| **RFC 8414** (Authorization Server Metadata) | Path-aware `/.well-known/oauth-authorization-server` discovery + exact `issuer` match + `S256` check | `discovery` |
| **RFC 7591** (Dynamic Client Registration) | Public PKCE (`token_endpoint_auth_method: "none"`) and confidential client registration | `dcr` |
| **RFC 8252** (OAuth for Native Apps) | Ephemeral `127.0.0.1:0` loopback callback server + strict loopback IP literal `redirect_uri` | `loopback`, `url` |
| **RFC 8707** (Resource Indicators) | Optional `resource` parameter on authorization, token exchange, and refresh requests | `token`, `url` |
| **RFC 9207** (Issuer Identification) | Exact `iss` parameter verification in authorization callbacks (mix-up protection) | `url`, `loopback` |
| **RFC 7009** (Token Revocation) | Access and refresh token revocation with client authentication | `token` |

## Installation

Requires **Node.js >= 20.0.0** (ships dual ESM + CommonJS builds with strict TypeScript `.d.ts` declarations and **zero runtime dependencies**).

```bash
npm install @paymos/oauth-client
```

## Quickstart: Generic OAuth 2.1 Server (MCP / CLI / Native App)

Use `OAuthClient` with any RFC 8414 / RFC 9728 / RFC 7591 compliant OAuth 2.1 server:

```ts
import { FileTokenStore, OAuthClient } from "@paymos/oauth-client";

const client = new OAuthClient({
  resource: "https://api.example.com/mcp",
  scope: "mcp:read offline_access",
  store: new FileTokenStore("./.paymos/oauth-tokens.json"),
});

// 1. Discover RFC 9728 + RFC 8414 metadata
const { authorizationServer } = await client.discover();

// 2. Optionally register a public PKCE client via RFC 7591 DCR
if (!client.getClientId() && authorizationServer.registration_endpoint) {
  await client.registerClient({
    client_name: "Example CLI",
    redirect_uris: ["http://127.0.0.1/callback"],
    token_endpoint_auth_method: "none",
  });
}

// 3. Run PKCE (S256) + ephemeral RFC 8252 loopback authorization flow
await client.authorizeWithLoopback({
  onAuthorizationUrl: (url) => {
    console.log("Open this URL in your browser to sign in:", url);
  },
});

// 4. Acquire a fresh access token (single-flight concurrent refresh dedup)
const accessToken = await client.getAccessToken();

// 5. Revoke tokens (RFC 7009) and clear local store on sign-out
await client.revoke();
```

## Quickstart: Paymos Merchant MCP Preset (3 Lines)

For [Paymos Merchant MCP](https://paymos.io/docs/mcp) (`https://app.paymos.io/connect/merchant-mcp`, scope `merchant:mcp offline_access`, public loopback client `paymos-merchant-loopback`):

```ts
import { createPaymosMerchantMcpClient } from "@paymos/oauth-client";

const client = createPaymosMerchantMcpClient({
  tokenFilePath: "./.paymos/merchant-oauth.json",
});
const session = await client.authorizeWithLoopback({
  onAuthorizationUrl: (url) => console.log("Open in browser:", url),
});
```

See the [Paymos Overview](https://paymos.io/docs/overview) and [Paymos MCP Documentation](https://paymos.io/docs/mcp) for Merchant MCP usage details.

## Low-Level Composable Primitives

Every protocol step is also exported individually (including subpath exports such as `@paymos/oauth-client/pkce`, `@paymos/oauth-client/discovery`, `@paymos/oauth-client/loopback`, `@paymos/oauth-client/token`, `@paymos/oauth-client/dcr`, `@paymos/oauth-client/store`, `@paymos/oauth-client/url`, and `@paymos/oauth-client/redactor`):

```ts
import {
  buildAuthorizationUrl,
  createPkcePair,
  discoverAuthorizationServerMetadata,
  exchangeAuthorizationCode,
  generateState,
  startLoopbackCallbackServer,
  TokenManager,
} from "@paymos/oauth-client";

const metadata = await discoverAuthorizationServerMetadata("https://auth.example.com");
const pkce = createPkcePair();
const state = generateState();

const loopback = await startLoopbackCallbackServer({
  expectedState: state,
  expectedIssuer: metadata.issuer,
});

const authUrl = buildAuthorizationUrl({
  authorizationEndpoint: metadata.authorization_endpoint,
  clientId: "my-public-client",
  redirectUri: loopback.redirectUri,
  codeChallenge: pkce.codeChallenge,
  state,
  scope: "openid profile offline_access",
});

console.log("Authorize at:", authUrl);
const { code } = await loopback.result;

const tokens = await exchangeAuthorizationCode({
  tokenEndpoint: metadata.token_endpoint,
  clientId: "my-public-client",
  code,
  redirectUri: loopback.redirectUri,
  codeVerifier: pkce.codeVerifier,
});

const manager = new TokenManager({
  tokenEndpoint: metadata.token_endpoint,
  clientId: "my-public-client",
});
await manager.setTokenSet(tokens);
const activeAccessToken = await manager.getValidAccessToken();
```

## Security Highlights

- **Zero runtime dependencies:** Built purely on Node.js 20+ built-ins (`node:crypto`, `node:http`, `node:fs/promises`, `node:path`, native `fetch`).
- **Strict transport & URL validation:** HTTPS required on all remote endpoints (`allowLoopbackHttp: true` opt-in for local tests only), `redirect: "error"` on every fetch call, streaming response caps (`256 KiB` metadata/DCR, `1 MiB` token responses), and `AbortSignal` timeouts.
- **Mix-up & CSRF resistance:** Exact RFC 9728 `resource`, RFC 8414 `issuer`, and RFC 9207 callback `iss` checks; `>= 32`-byte random `state` verified via `crypto.timingSafeEqual`.
- **Hardened loopback HTML:** Static non-reflected HTML (zero XSS) with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'`.
- **Private atomic token file store:** `FileTokenStore` creates a dedicated `0700` parent directory (place the token file inside its own private subdirectory such as `./.paymos/oauth-tokens.json`, since POSIX `0700` permissions and owner `uid` are enforced on the parent directory), writes atomically via a `0600` temp file + `fsync` + `rename`, rejects symlinked ancestors/targets and hardlinks via `lstat` and `O_NOFOLLOW`, and enforces a `1 MiB` read cap and strict schema validation.
- **Fail-closed `O(N)` secret redactor:** Automatically redacts `Bearer`/`Basic`/`Token` credentials, OAuth token fields (`access_token`, `refresh_token`, `client_secret`, `code_verifier`, `id_token`, `registration_access_token`), Paymos credential prefixes, `v1=` signatures, and explicit secrets in linear time without regex backtracking.

See [SECURITY.md](./SECURITY.md) for the full security policy and vulnerability reporting instructions.

## License

MIT — Copyright (c) 2026 Paymos Labs.
