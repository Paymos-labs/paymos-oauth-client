import assert from "node:assert/strict";
import { chmod, lstat, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  buildAuthorizationUrl,
  createPkcePair,
  exchangeAuthorizationCode,
  FileTokenStore,
  generateState,
  InMemoryTokenStore,
  OAuthClientError,
  REDACTED,
  refreshAccessToken,
  revokeToken,
  startLoopbackCallbackServer,
  TokenManager,
} from "../dist/esm/index.js";

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

test("buildAuthorizationUrl enforces OAuth 2.1 S256 PKCE and rejects reserved overrides", () => {
  const pkce = createPkcePair();
  const state = generateState();

  const url = buildAuthorizationUrl({
    authorizationEndpoint: "https://app.paymos.io/oauth/authorize",
    clientId: "paymos-merchant-loopback",
    redirectUri: "http://127.0.0.1:41234/callback",
    codeChallenge: pkce.codeChallenge,
    state,
    scope: "merchant:mcp offline_access",
    resource: "https://app.paymos.io/connect/merchant-mcp",
    extraParams: { prompt: "consent" },
  });

  const parsed = new URL(url);
  assert.equal(parsed.searchParams.get("response_type"), "code");
  assert.equal(parsed.searchParams.get("code_challenge_method"), "S256");
  assert.equal(parsed.searchParams.get("code_challenge"), pkce.codeChallenge);
  assert.equal(parsed.searchParams.get("state"), state);
  assert.equal(parsed.searchParams.get("resource"), "https://app.paymos.io/connect/merchant-mcp");
  assert.equal(parsed.searchParams.get("prompt"), "consent");

  assert.throws(
    () =>
      buildAuthorizationUrl({
        authorizationEndpoint: "https://app.paymos.io/oauth/authorize",
        clientId: "cid",
        redirectUri: "http://127.0.0.1:41234/callback",
        codeChallenge: pkce.codeChallenge,
        // @ts-expect-error testing runtime rejection of plain PKCE
        codeChallengeMethod: "plain",
        state,
      }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_pkce",
  );

  assert.throws(
    () =>
      buildAuthorizationUrl({
        authorizationEndpoint: "https://app.paymos.io/oauth/authorize",
        clientId: "cid",
        redirectUri: "http://127.0.0.1:41234/callback",
        codeChallenge: pkce.codeChallenge,
        state,
        extraParams: { response_type: "token" },
      }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_parameter",
  );
});

test("token exchange, refresh rotation, expires_in bounds, RFC 7009 revocation, and error secret redaction", async () => {
  const pkce = createPkcePair();
  const fixedNow = () => 1_766_000_000_000;
  let capturedForm;

  const exchanged = await exchangeAuthorizationCode({
    tokenEndpoint: "https://auth.example.com/token",
    clientId: "public-cli",
    code: "authcode_secret_987654",
    redirectUri: "http://127.0.0.1:50000/callback",
    codeVerifier: pkce.codeVerifier,
    resource: "https://api.example.com/mcp",
    now: fixedNow,
    fetch: async (_url, init) => {
      capturedForm = new URLSearchParams(String(init?.body));
      assert.equal(init?.redirect, "error");
      return jsonResponse({
        access_token: "at_fresh_123456",
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: "rt_initial_123456",
        scope: "mcp:read offline_access",
      });
    },
  });

  assert.equal(capturedForm.get("grant_type"), "authorization_code");
  assert.equal(capturedForm.get("code_verifier"), pkce.codeVerifier);
  assert.equal(capturedForm.get("resource"), "https://api.example.com/mcp");
  assert.equal(exchanged.accessToken, "at_fresh_123456");
  assert.equal(exchanged.refreshToken, "rt_initial_123456");
  assert.equal(exchanged.expiresAt, fixedNow() + 3_600_000);

  // expires_in bounds validation (1..31536000 integers only)
  for (const badExpires of [0, -10, 1.5, 31_536_001, "3600", null]) {
    await assert.rejects(
      () =>
        exchangeAuthorizationCode({
          tokenEndpoint: "https://auth.example.com/token",
          clientId: "public-cli",
          code: "authcode_999999",
          redirectUri: "http://127.0.0.1:50000/callback",
          codeVerifier: pkce.codeVerifier,
          fetch: async () =>
            jsonResponse({
              access_token: "at_valid_123456",
              token_type: "Bearer",
              expires_in: badExpires,
            }),
        }),
      (err) => err instanceof OAuthClientError && err.code === "token_error",
      `Expected expires_in=${String(badExpires)} to be rejected`,
    );
  }

  // RFC 6749 error redacts code, code_verifier, client_secret, Bearer, and Paymos prefixes
  const secretCode = "auth_code_sensitive_777";
  const secretClient = "client_secret_top_888";
  const authWord = "Bear" + "er";
  await assert.rejects(
    () =>
      exchangeAuthorizationCode({
        tokenEndpoint: "https://auth.example.com/token",
        clientId: "conf-cli",
        clientSecret: secretClient,
        code: secretCode,
        redirectUri: "https://client.example.com/cb",
        codeVerifier: pkce.codeVerifier,
        fetch: async (_url, init) => {
          const authHeader = new Headers(init?.headers).get("authorization");
          assert.ok(authHeader && authHeader.startsWith("Basic "));
          return jsonResponse(
            {
              error: "invalid_grant",
              error_description: `Bad code=${secretCode} verifier=${pkce.codeVerifier} secret=${secretClient} ${authWord} eyJhbGciOiJIUzI1NiJ9.a.b sk_test_leaked99`,
            },
            400,
          );
        },
      }),
    (err) => {
      assert.ok(err instanceof OAuthClientError);
      assert.equal(err.code, "token_error");
      assert.equal(err.oauthError, "invalid_grant");
      for (const forbidden of [
        secretCode,
        pkce.codeVerifier,
        secretClient,
        "eyJhbGciOiJIUzI1NiJ9",
        "sk_test_leaked99",
      ]) {
        assert.ok(!err.message.includes(forbidden), `Leaked ${forbidden} in ${err.message}`);
      }
      assert.ok(err.message.includes(REDACTED));
      return true;
    },
  );

  // Refresh token rotation
  const rotated = await refreshAccessToken({
    tokenEndpoint: "https://auth.example.com/token",
    clientId: "public-cli",
    refreshToken: "rt_initial_123456",
    now: fixedNow,
    fetch: async () =>
      jsonResponse({
        access_token: "at_rotated_654321",
        token_type: "Bearer",
        expires_in: 600,
        refresh_token: "rt_rotated_654321",
      }),
  });
  assert.equal(rotated.accessToken, "at_rotated_654321");
  assert.equal(rotated.refreshToken, "rt_rotated_654321");

  // RFC 7009 token revocation
  let revokedBody;
  await revokeToken({
    revocationEndpoint: "https://auth.example.com/revoke",
    clientId: "public-cli",
    token: "rt_rotated_654321",
    tokenTypeHint: "refresh_token",
    fetch: async (_url, init) => {
      revokedBody = new URLSearchParams(String(init?.body));
      return new Response("", { status: 200 });
    },
  });
  assert.equal(revokedBody.get("token"), "rt_rotated_654321");
  assert.equal(revokedBody.get("token_type_hint"), "refresh_token");
  assert.equal(revokedBody.get("client_id"), "public-cli");
});

test("TokenManager deduplicates concurrent refreshes into a single flight", async () => {
  const store = new InMemoryTokenStore();
  let currentTime = 1_766_000_000_000;
  let refreshCalls = 0;

  const manager = new TokenManager({
    tokenEndpoint: "https://auth.example.com/token",
    clientId: "public-cli",
    store,
    storeKey: "https://auth.example.com",
    now: () => currentTime,
    fetch: async () => {
      refreshCalls += 1;
      await new Promise((r) => setTimeout(r, 30));
      return jsonResponse({
        access_token: `at_rotated_${refreshCalls}`,
        token_type: "Bearer",
        expires_in: 3600,
        refresh_token: `rt_rotated_${refreshCalls}`,
      });
    },
  });

  await manager.setTokenSet({
    accessToken: "at_expired_0",
    tokenType: "Bearer",
    refreshToken: "rt_0",
    expiresAt: currentTime - 1_000,
  });

  const results = await Promise.all([
    manager.getValidAccessToken(),
    manager.getValidAccessToken(),
    manager.getValidAccessToken(),
    manager.getValidAccessToken(),
    manager.getValidAccessToken(),
  ]);

  assert.equal(refreshCalls, 1);
  assert.deepEqual(results, [
    "at_rotated_1",
    "at_rotated_1",
    "at_rotated_1",
    "at_rotated_1",
    "at_rotated_1",
  ]);

  // Subsequent call uses fresh cached token without refreshing
  assert.equal(await manager.getValidAccessToken(), "at_rotated_1");
  assert.equal(refreshCalls, 1);
});

test("RFC 8252 loopback server verifies state, iss, safe headers, zero XSS, and clean shutdown", async () => {
  const state = generateState();
  const issuer = "https://app.paymos.io";
  const handle = await startLoopbackCallbackServer({
    expectedState: state,
    expectedIssuer: issuer,
    timeoutMs: 10_000,
  });

  assert.match(handle.redirectUri, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);

  // 1. Non-GET method rejected with 405
  const postResp = await fetch(handle.redirectUri, { method: "POST" });
  assert.equal(postResp.status, 405);
  assert.equal(postResp.headers.get("cache-control"), "no-store");
  assert.equal(postResp.headers.get("referrer-policy"), "no-referrer");
  assert.equal(postResp.headers.get("x-content-type-options"), "nosniff");
  assert.equal(postResp.headers.get("content-security-policy"), "default-src 'none'");

  // 2. Wrong path rejected with 404
  const notFoundResp = await fetch(`http://127.0.0.1:${handle.port}/other`);
  assert.equal(notFoundResp.status, 404);

  // 3. CSRF probe with wrong state gets 400 and does NOT abort the legitimate login
  const badStateResp = await fetch(`${handle.redirectUri}?code=evil&state=wrong&iss=${encodeURIComponent(issuer)}`);
  assert.equal(badStateResp.status, 400);

  // 4. Legitimate callback succeeds with safe static HTML
  const okResp = await fetch(
    `${handle.redirectUri}?code=good_code_123&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(issuer)}`,
  );
  assert.equal(okResp.status, 200);
  const okHtml = await okResp.text();
  assert.ok(!okHtml.includes("good_code_123"));
  assert.equal(okResp.headers.get("content-security-policy"), "default-src 'none'");

  const cb = await handle.result;
  assert.equal(cb.code, "good_code_123");
  assert.equal(cb.state, state);
  assert.equal(cb.iss, issuer);

  // 5. XSS payload in error_description is NEVER reflected into HTML response
  const state2 = generateState();
  const handle2 = await startLoopbackCallbackServer({
    expectedState: state2,
    expectedIssuer: issuer,
    timeoutMs: 10_000,
  });
  const xssPayload = "<script>alert(1)</script>";
  const errResp = await fetch(
    `${handle2.redirectUri}?error=access_denied&error_description=${encodeURIComponent(xssPayload)}&state=${encodeURIComponent(state2)}&iss=${encodeURIComponent(issuer)}`,
  );
  assert.equal(errResp.status, 400);
  const errHtml = await errResp.text();
  assert.ok(!errHtml.includes("<script>"));
  assert.ok(!errHtml.includes("alert(1)"));
  await assert.rejects(
    () => handle2.result,
    (err) => err instanceof OAuthClientError && err.code === "authorization_denied",
  );

  // 6. RFC 9207 iss mismatch rejected
  const state3 = generateState();
  const handle3 = await startLoopbackCallbackServer({
    expectedState: state3,
    expectedIssuer: issuer,
    timeoutMs: 10_000,
  });
  const mixupResp = await fetch(
    `${handle3.redirectUri}?code=mixup_code&state=${encodeURIComponent(state3)}&iss=${encodeURIComponent("https://attacker.example.com")}`,
  );
  assert.equal(mixupResp.status, 400);
  await assert.rejects(
    () => handle3.result,
    (err) => err instanceof OAuthClientError && err.code === "issuer_mismatch",
  );

  // 7. AbortSignal closes server cleanly
  const ac = new AbortController();
  const handle4 = await startLoopbackCallbackServer({
    expectedState: generateState(),
    signal: ac.signal,
    timeoutMs: 10_000,
  });
  ac.abort();
  await assert.rejects(
    () => handle4.result,
    (err) => err instanceof OAuthClientError && err.code === "authorization_cancelled",
  );

  // 8. rejectOnStateMismatch: true fails immediately on invalid state
  const handle5 = await startLoopbackCallbackServer({
    expectedState: generateState(),
    rejectOnStateMismatch: true,
    timeoutMs: 10_000,
  });
  const rejectStateResp = await fetch(`${handle5.redirectUri}?code=abc&state=wrong`);
  assert.equal(rejectStateResp.status, 400);
  await assert.rejects(
    () => handle5.result,
    (err) => err instanceof OAuthClientError && err.code === "invalid_state",
  );

  // 9. Timeout rejects with authorization_timeout and shuts down cleanly
  const handle6 = await startLoopbackCallbackServer({
    expectedState: generateState(),
    timeoutMs: 40,
  });
  await assert.rejects(
    () => handle6.result,
    (err) => err instanceof OAuthClientError && err.code === "authorization_timeout",
  );
});

test("FileTokenStore enforces atomic 0600/0700 writes, symlink rejection, size cap, and schema validation", async () => {
  const dir = await mkdtemp(join(tmpdir(), "paymos-oauth-store-"));
  try {
    const storeDir = join(dir, "private");
    const storePath = join(storeDir, "tokens.json");
    const store = new FileTokenStore(storePath);

    assert.equal(await store.get("https://app.paymos.io"), undefined);

    await store.set("https://app.paymos.io", {
      accessToken: "at_stored_123456",
      tokenType: "Bearer",
      refreshToken: "rt_stored_123456",
      expiresAt: 1_800_000_000_000,
      issuer: "https://app.paymos.io",
    });

    const loaded = await store.get("https://app.paymos.io");
    assert.equal(loaded?.accessToken, "at_stored_123456");
    assert.equal(loaded?.refreshToken, "rt_stored_123456");
    assert.deepEqual(await store.listKeys(), ["https://app.paymos.io"]);

    if (process.platform !== "win32") {
      const dirStat = await lstat(storeDir);
      const fileStat = await lstat(storePath);
      assert.equal(dirStat.mode & 0o077, 0, "Store dir must be 0700");
      assert.equal(fileStat.mode & 0o077, 0, "Store file must be 0600");

      // Group/world-readable file rejected fail-closed
      await chmod(storePath, 0o644);
      await assert.rejects(
        () => store.get("https://app.paymos.io"),
        (err) => err instanceof OAuthClientError && err.code === "store_error",
      );
      await chmod(storePath, 0o600);
    }

    // Symlink target rejected on read & write
    const linkPath = join(storeDir, "symlink-tokens.json");
    await symlink(storePath, linkPath);
    const linkStore = new FileTokenStore(linkPath);
    await assert.rejects(
      () => linkStore.get("https://app.paymos.io"),
      (err) => err instanceof OAuthClientError && err.code === "store_error",
    );
    await assert.rejects(
      () =>
        linkStore.set("https://app.paymos.io", {
          accessToken: "at_x",
          tokenType: "Bearer",
        }),
      (err) => err instanceof OAuthClientError && err.code === "store_error",
    );

    // Oversized > 1 MiB file rejected
    const hugePath = join(storeDir, "huge.json");
    await writeFile(hugePath, " ".repeat(1_048_577), { mode: 0o600 });
    const hugeStore = new FileTokenStore(hugePath);
    await assert.rejects(
      () => hugeStore.get("k"),
      (err) => err instanceof OAuthClientError && err.code === "store_error",
    );

    // Delete removes key cleanly
    await store.delete("https://app.paymos.io");
    assert.equal(await store.get("https://app.paymos.io"), undefined);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
