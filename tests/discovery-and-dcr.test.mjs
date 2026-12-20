import assert from "node:assert/strict";
import test from "node:test";
import {
  discoverAuthorizationServerMetadata,
  discoverOAuthEndpoints,
  discoverProtectedResourceMetadata,
  OAuthClientError,
  REDACTED,
  registerDynamicClient,
} from "../dist/esm/index.js";

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders },
  });
}

test("RFC 9728 Protected Resource Metadata discovery validates resource, auth servers, caps, and redirects", async () => {
  const seenUrls = [];
  const mockFetch = async (url, init) => {
    seenUrls.push({ url: String(url), redirect: init?.redirect, credentials: init?.credentials });
    return jsonResponse({
      resource: "https://app.paymos.io/connect/merchant-mcp",
      authorization_servers: ["https://app.paymos.io"],
      scopes_supported: ["merchant:mcp", "offline_access"],
      bearer_methods_supported: ["header"],
    });
  };

  const prm = await discoverProtectedResourceMetadata("https://app.paymos.io/connect/merchant-mcp", {
    fetch: mockFetch,
    requireSameOriginEndpoints: true,
  });
  assert.equal(prm.resource, "https://app.paymos.io/connect/merchant-mcp");
  assert.deepEqual(prm.authorization_servers, ["https://app.paymos.io"]);
  assert.equal(
    seenUrls[0].url,
    "https://app.paymos.io/.well-known/oauth-protected-resource/connect/merchant-mcp",
  );
  assert.equal(seenUrls[0].redirect, "error");
  assert.equal(seenUrls[0].credentials, "omit");

  // Resource mismatch (RFC 9728 §3.3)
  await assert.rejects(
    () =>
      discoverProtectedResourceMetadata("https://app.paymos.io/connect/merchant-mcp", {
        fetch: async () =>
          jsonResponse({
            resource: "https://app.paymos.io/other-resource",
            authorization_servers: ["https://app.paymos.io"],
          }),
      }),
    (err) => err instanceof OAuthClientError && err.code === "resource_mismatch",
  );

  // HTTP downgrade in authorization_servers rejected
  await assert.rejects(
    () =>
      discoverProtectedResourceMetadata("https://app.paymos.io/connect/merchant-mcp", {
        fetch: async () =>
          jsonResponse({
            resource: "https://app.paymos.io/connect/merchant-mcp",
            authorization_servers: ["http://auth.example.com"],
          }),
      }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_url",
  );

  // Streaming size cap enforced BEFORE JSON.parse even without Content-Length
  const oversizedStream = new ReadableStream({
    start(controller) {
      const chunk = new Uint8Array(64 * 1024).fill(0x20);
      for (let i = 0; i < 6; i += 1) controller.enqueue(chunk);
      controller.close();
    },
  });
  await assert.rejects(
    () =>
      discoverProtectedResourceMetadata("https://app.paymos.io/connect/merchant-mcp", {
        fetch: async () => new Response(oversizedStream, { status: 200 }),
      }),
    (err) => err instanceof OAuthClientError && err.code === "response_too_large",
  );

  // Redirect refusal (302)
  await assert.rejects(
    () =>
      discoverProtectedResourceMetadata("https://app.paymos.io/connect/merchant-mcp", {
        fetch: async () =>
          new Response(null, { status: 302, headers: { Location: "https://evil.example.com/" } }),
      }),
    (err) => err instanceof OAuthClientError && err.code === "discovery_failed",
  );

  // Prototype-polluting JSON rejected
  await assert.rejects(
    () =>
      discoverProtectedResourceMetadata("https://app.paymos.io/connect/merchant-mcp", {
        fetch: async () =>
          new Response(
            '{"resource":"https://app.paymos.io/connect/merchant-mcp","authorization_servers":["https://app.paymos.io"],"__proto__":{"polluted":true}}',
            { status: 200 },
          ),
      }),
    (err) => err instanceof OAuthClientError && err.code === "discovery_failed",
  );
});

test("RFC 8414 Authorization Server Metadata discovery enforces exact issuer match and PKCE S256", async () => {
  const seen = [];
  const mockFetch = async (url) => {
    seen.push(String(url));
    return jsonResponse({
      issuer: "https://auth.example.com/tenant1",
      authorization_endpoint: "https://auth.example.com/tenant1/authorize",
      token_endpoint: "https://auth.example.com/tenant1/token",
      registration_endpoint: "https://auth.example.com/tenant1/register",
      revocation_endpoint: "https://auth.example.com/tenant1/revoke",
      response_types_supported: ["code"],
      code_challenge_methods_supported: ["S256"],
      authorization_response_iss_parameter_supported: true,
    });
  };

  const asMeta = await discoverAuthorizationServerMetadata("https://auth.example.com/tenant1", {
    fetch: mockFetch,
  });
  assert.equal(seen[0], "https://auth.example.com/.well-known/oauth-authorization-server/tenant1");
  assert.equal(asMeta.issuer, "https://auth.example.com/tenant1");
  assert.equal(asMeta.authorization_endpoint, "https://auth.example.com/tenant1/authorize");
  assert.equal(asMeta.token_endpoint, "https://auth.example.com/tenant1/token");
  assert.equal(asMeta.registration_endpoint, "https://auth.example.com/tenant1/register");
  assert.equal(asMeta.revocation_endpoint, "https://auth.example.com/tenant1/revoke");
  assert.equal(asMeta.authorization_response_iss_parameter_supported, true);

  // Exact issuer mix-up rejection (RFC 8414 §3.3)
  await assert.rejects(
    () =>
      discoverAuthorizationServerMetadata("https://auth.example.com/tenant1", {
        fetch: async () =>
          jsonResponse({
            issuer: "https://auth.example.com/tenant2",
            authorization_endpoint: "https://auth.example.com/tenant1/authorize",
            token_endpoint: "https://auth.example.com/tenant1/token",
            code_challenge_methods_supported: ["S256"],
          }),
      }),
    (err) => err instanceof OAuthClientError && err.code === "issuer_mismatch",
  );

  // Missing S256 rejected
  await assert.rejects(
    () =>
      discoverAuthorizationServerMetadata("https://auth.example.com", {
        fetch: async () =>
          jsonResponse({
            issuer: "https://auth.example.com",
            authorization_endpoint: "https://auth.example.com/authorize",
            token_endpoint: "https://auth.example.com/token",
            code_challenge_methods_supported: ["plain"],
          }),
      }),
    (err) => err instanceof OAuthClientError && err.code === "discovery_failed",
  );

  // Chained RFC 9728 + RFC 8414 discovery
  const chained = await discoverOAuthEndpoints("https://api.example.com/mcp", {
    fetch: async (url) => {
      const u = String(url);
      if (u.includes("oauth-protected-resource")) {
        return jsonResponse({
          resource: "https://api.example.com/mcp",
          authorization_servers: ["https://auth.example.com"],
        });
      }
      return jsonResponse({
        issuer: "https://auth.example.com",
        authorization_endpoint: "https://auth.example.com/authorize",
        token_endpoint: "https://auth.example.com/token",
        response_types_supported: ["code"],
        code_challenge_methods_supported: ["S256"],
      });
    },
  });
  assert.equal(chained.resourceMetadata.resource, "https://api.example.com/mcp");
  assert.equal(chained.authorizationServer.issuer, "https://auth.example.com");
});

test("RFC 7591 Dynamic Client Registration supports public PKCE and confidential clients with secret redaction", async () => {
  let capturedBody;
  let capturedAuth;
  const initTok = "init_reg_token_supersecret99";

  const reg = await registerDynamicClient(
    "https://auth.example.com/register",
    {
      client_name: "OAuth 2.1 CLI",
      redirect_uris: ["http://127.0.0.1/callback"],
      token_endpoint_auth_method: "none",
      scope: "mcp:read offline_access",
    },
    {
      initialAccessToken: initTok,
      fetch: async (_url, init) => {
        capturedBody = JSON.parse(String(init?.body));
        capturedAuth = new Headers(init?.headers).get("authorization");
        return jsonResponse(
          {
            client_id: "dyn_client_123",
            client_id_issued_at: 1766000000,
            redirect_uris: ["http://127.0.0.1/callback"],
            token_endpoint_auth_method: "none",
          },
          201,
        );
      },
    },
  );

  assert.equal(reg.client_id, "dyn_client_123");
  assert.equal(capturedBody.token_endpoint_auth_method, "none");
  assert.deepEqual(capturedBody.response_types, ["code"]);
  assert.equal(capturedAuth, `Bearer ${initTok}`);

  // Error response leaking client_secret, registration_access_token, and initialAccessToken is redacted fail-closed
  const leakedClientSecret = "cs_leaked_secret_value_888";
  const leakedRegToken = "rat_leaked_token_value_777";
  await assert.rejects(
    () =>
      registerDynamicClient(
        "https://auth.example.com/register",
        { redirect_uris: ["https://client.example.com/cb"], token_endpoint_auth_method: "client_secret_basic" },
        {
          initialAccessToken: initTok,
          fetch: async () =>
            jsonResponse(
              {
                error: "invalid_client_metadata",
                error_description: `rejected token=${initTok} client_secret=${leakedClientSecret} registration_access_token=${leakedRegToken}`,
              },
              400,
            ),
        },
      ),
    (err) => {
      assert.ok(err instanceof OAuthClientError);
      assert.equal(err.code, "registration_failed");
      assert.equal(err.status, 400);
      assert.equal(err.oauthError, "invalid_client_metadata");
      assert.ok(!err.message.includes(initTok));
      assert.ok(!err.message.includes(leakedClientSecret));
      assert.ok(!err.message.includes(leakedRegToken));
      assert.ok(err.message.includes(REDACTED));
      return true;
    },
  );

  // Invalid redirect_uri rejected before sending network request
  await assert.rejects(
    () =>
      registerDynamicClient(
        "https://auth.example.com/register",
        { redirect_uris: ["http://localhost:8080/cb"] },
        {
          fetch: async () => {
            throw new Error("Should not have been called");
          },
        },
      ),
    (err) => err instanceof OAuthClientError && err.code === "invalid_url",
  );
});
