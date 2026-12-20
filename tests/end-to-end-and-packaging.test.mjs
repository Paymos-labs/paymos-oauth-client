import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createPaymosMerchantMcpClient,
  DEFAULT_PAYMOS_APP_ORIGIN,
  FileTokenStore,
  MERCHANT_MCP_LOOPBACK_CLIENT_ID,
  MERCHANT_MCP_RESOURCE_PATH,
  MERCHANT_MCP_SCOPE,
  OAuthClient,
} from "../dist/esm/index.js";

async function startMockOAuth21Server() {
  const issuedCodes = new Map();
  const activeRefreshTokens = new Map();
  const revokedTokens = [];
  const registeredClients = new Map();
  let tokenSeq = 0;

  const server = createServer(async (req, res) => {
    const addr = server.address();
    const origin = `http://127.0.0.1:${addr.port}`;
    const url = new URL(req.url ?? "/", origin);

    const readBody = async () => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      return Buffer.concat(chunks).toString("utf8");
    };

    const sendJson = (status, body) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };

    // RFC 9728 Protected Resource Metadata
    if (
      req.method === "GET" &&
      (url.pathname === `/.well-known/oauth-protected-resource${MERCHANT_MCP_RESOURCE_PATH}` ||
        url.pathname === "/.well-known/oauth-protected-resource/mcp")
    ) {
      const resPath = url.pathname.replace("/.well-known/oauth-protected-resource", "");
      sendJson(200, {
        resource: `${origin}${resPath}`,
        authorization_servers: [origin],
        scopes_supported: ["merchant:mcp", "offline_access", "mcp:read"],
      });
      return;
    }

    // RFC 8414 Authorization Server Metadata
    if (req.method === "GET" && url.pathname === "/.well-known/oauth-authorization-server") {
      sendJson(200, {
        issuer: origin,
        authorization_endpoint: `${origin}/oauth/authorize`,
        token_endpoint: `${origin}/oauth/token`,
        registration_endpoint: `${origin}/oauth/register`,
        revocation_endpoint: `${origin}/oauth/revoke`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        authorization_response_iss_parameter_supported: true,
      });
      return;
    }

    // RFC 7591 Dynamic Client Registration
    if (req.method === "POST" && url.pathname === "/oauth/register") {
      const payload = JSON.parse(await readBody());
      const clientId = `dcr_client_${registeredClients.size + 1}`;
      registeredClients.set(clientId, payload);
      sendJson(201, {
        client_id: clientId,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        redirect_uris: payload.redirect_uris,
        token_endpoint_auth_method: payload.token_endpoint_auth_method ?? "none",
      });
      return;
    }

    // Authorization Endpoint (simulates user approval and redirects to loopback with RFC 9207 iss)
    if (req.method === "GET" && url.pathname === "/oauth/authorize") {
      const clientId = url.searchParams.get("client_id");
      const redirectUri = url.searchParams.get("redirect_uri");
      const codeChallenge = url.searchParams.get("code_challenge");
      const method = url.searchParams.get("code_challenge_method");
      const state = url.searchParams.get("state");
      const resource = url.searchParams.get("resource");
      assert.equal(url.searchParams.get("response_type"), "code");
      assert.equal(method, "S256");

      const code = `code_${++tokenSeq}_${Math.random().toString(16).slice(2)}`;
      issuedCodes.set(code, { clientId, redirectUri, codeChallenge, resource });

      const cbUrl = new URL(redirectUri);
      cbUrl.searchParams.set("code", code);
      cbUrl.searchParams.set("state", state);
      cbUrl.searchParams.set("iss", origin);
      res.writeHead(302, { Location: cbUrl.toString() });
      res.end();
      return;
    }

    // Token Endpoint (PKCE S256 verification + refresh token rotation)
    if (req.method === "POST" && url.pathname === "/oauth/token") {
      const form = new URLSearchParams(await readBody());
      const grantType = form.get("grant_type");

      if (grantType === "authorization_code") {
        const code = form.get("code");
        const verifier = form.get("code_verifier");
        const entry = issuedCodes.get(code);
        issuedCodes.delete(code);
        if (!entry) {
          sendJson(400, { error: "invalid_grant", error_description: "Unknown code" });
          return;
        }
        const computed = createHash("sha256").update(verifier, "ascii").digest("base64url");
        if (computed !== entry.codeChallenge || form.get("client_id") !== entry.clientId) {
          sendJson(400, { error: "invalid_grant", error_description: "PKCE mismatch" });
          return;
        }
        const accessToken = `at_${++tokenSeq}`;
        const refreshToken = `rt_${tokenSeq}`;
        activeRefreshTokens.set(refreshToken, entry.clientId);
        sendJson(200, {
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: 60,
          refresh_token: refreshToken,
          scope: MERCHANT_MCP_SCOPE,
        });
        return;
      }

      if (grantType === "refresh_token") {
        const rt = form.get("refresh_token");
        if (!activeRefreshTokens.has(rt)) {
          sendJson(400, { error: "invalid_grant", error_description: "Invalid refresh token" });
          return;
        }
        const cid = activeRefreshTokens.get(rt);
        activeRefreshTokens.delete(rt);
        const nextAccess = `at_${++tokenSeq}`;
        const nextRefresh = `rt_${tokenSeq}`;
        activeRefreshTokens.set(nextRefresh, cid);
        sendJson(200, {
          access_token: nextAccess,
          token_type: "Bearer",
          expires_in: 300,
          refresh_token: nextRefresh,
        });
        return;
      }

      sendJson(400, { error: "unsupported_grant_type" });
      return;
    }

    // RFC 7009 Revocation Endpoint
    if (req.method === "POST" && url.pathname === "/oauth/revoke") {
      const form = new URLSearchParams(await readBody());
      const tok = form.get("token");
      revokedTokens.push(tok);
      activeRefreshTokens.delete(tok);
      res.writeHead(200);
      res.end();
      return;
    }

    sendJson(404, { error: "not_found" });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  return {
    origin,
    revokedTokens,
    async close() {
      server.closeIdleConnections?.();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

test("end-to-end OAuth 2.1 flow: generic OAuthClient with DCR + PKCE loopback + refresh + revoke", async () => {
  const mock = await startMockOAuth21Server();
  try {
    let clock = 1_766_000_000_000;
    const client = new OAuthClient({
      resource: `${mock.origin}/mcp`,
      scope: "mcp:read offline_access",
      allowLoopbackHttp: true,
      now: () => clock,
    });

    const reg = await client.registerClient({
      client_name: "Generic OAuth 2.1 Test Client",
      redirect_uris: ["http://127.0.0.1/callback"],
      token_endpoint_auth_method: "none",
    });
    assert.equal(reg.client_id, "dcr_client_1");

    const session = await client.authorizeWithLoopback({
      onAuthorizationUrl: async (authUrl) => {
        // Simulate browser following authorization redirect to the loopback server
        const resp = await fetch(authUrl, { redirect: "follow" });
        assert.equal(resp.status, 200);
      },
    });
    assert.ok(session.accessToken.startsWith("at_"));
    assert.ok(session.refreshToken?.startsWith("rt_"));

    // Fast-forward past expiry -> triggers refresh token rotation
    clock += 120_000;
    const refreshedToken = await client.getAccessToken();
    assert.notEqual(refreshedToken, session.accessToken);

    // Revoke session via RFC 7009 and verify store cleared
    const storedBeforeRevoke = await client.getStoredTokenSet();
    await client.revoke();
    assert.equal(await client.getStoredTokenSet(), undefined);
    assert.ok(mock.revokedTokens.includes(storedBeforeRevoke.refreshToken));
  } finally {
    await mock.close();
  }
});

test("Paymos Merchant MCP preset defaults and end-to-end flow with FileTokenStore", async () => {
  assert.equal(DEFAULT_PAYMOS_APP_ORIGIN, "https://app.paymos.io");
  assert.equal(MERCHANT_MCP_RESOURCE_PATH, "/connect/merchant-mcp");
  assert.equal(MERCHANT_MCP_SCOPE, "merchant:mcp offline_access");
  assert.equal(MERCHANT_MCP_LOOPBACK_CLIENT_ID, "paymos-merchant-loopback");

  const defaultClient = createPaymosMerchantMcpClient();
  assert.equal(defaultClient.issuer, "https://app.paymos.io");
  assert.equal(defaultClient.resource, "https://app.paymos.io/connect/merchant-mcp");
  assert.equal(defaultClient.getClientId(), "paymos-merchant-loopback");

  const mock = await startMockOAuth21Server();
  const dir = await mkdtemp(join(tmpdir(), "paymos-preset-e2e-"));
  try {
    const tokenFile = join(dir, "paymos", "merchant-oauth.json");
    const client = createPaymosMerchantMcpClient({
      origin: mock.origin,
      tokenFilePath: tokenFile,
      allowLoopbackHttp: true,
    });
    assert.ok(client.store instanceof FileTokenStore);

    const session = await client.authorizeWithLoopback({
      onAuthorizationUrl: async (authUrl) => {
        const parsed = new URL(authUrl);
        assert.equal(parsed.searchParams.get("client_id"), MERCHANT_MCP_LOOPBACK_CLIENT_ID);
        assert.equal(parsed.searchParams.get("scope"), MERCHANT_MCP_SCOPE);
        assert.equal(
          parsed.searchParams.get("resource"),
          `${mock.origin}${MERCHANT_MCP_RESOURCE_PATH}`,
        );
        const resp = await fetch(authUrl, { redirect: "follow" });
        assert.equal(resp.status, 200);
      },
    });
    assert.equal(await client.getAccessToken(), session.accessToken);
  } finally {
    await mock.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("dual ESM and CommonJS exports parity", () => {
  const require = createRequire(import.meta.url);
  const cjsRoot = require("../dist/cjs/index.js");
  const cjsPkce = require("../dist/cjs/pkce.js");
  const cjsRedactor = require("../dist/cjs/redactor.js");
  const cjsPaymos = require("../dist/cjs/paymos-preset.js");

  assert.equal(typeof cjsRoot.createPkcePair, "function");
  assert.equal(typeof cjsRoot.discoverProtectedResourceMetadata, "function");
  assert.equal(typeof cjsRoot.discoverAuthorizationServerMetadata, "function");
  assert.equal(typeof cjsRoot.registerDynamicClient, "function");
  assert.equal(typeof cjsRoot.exchangeAuthorizationCode, "function");
  assert.equal(typeof cjsRoot.refreshAccessToken, "function");
  assert.equal(typeof cjsRoot.revokeToken, "function");
  assert.equal(typeof cjsRoot.TokenManager, "function");
  assert.equal(typeof cjsRoot.startLoopbackCallbackServer, "function");
  assert.equal(typeof cjsRoot.FileTokenStore, "function");
  assert.equal(typeof cjsRoot.redactSecrets, "function");
  assert.equal(typeof cjsRoot.createPaymosMerchantMcpClient, "function");

  assert.equal(cjsPkce.createPkcePair().codeChallengeMethod, "S256");
  assert.equal(cjsRedactor.REDACTED, "[REDACTED]");
  assert.equal(cjsPaymos.DEFAULT_PAYMOS_APP_ORIGIN, "https://app.paymos.io");
});
