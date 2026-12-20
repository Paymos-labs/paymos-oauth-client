import assert from "node:assert/strict";
import { chmod, link, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  buildAuthorizationServerMetadataUrl,
  buildAuthorizationUrl,
  buildProtectedResourceMetadataUrl,
  createPkcePair,
  discoverAuthorizationServerMetadata,
  discoverProtectedResourceMetadata,
  exchangeAuthorizationCode,
  FileTokenStore,
  generateState,
  InMemoryTokenStore,
  OAuthClient,
  OAuthClientError,
  REDACTED,
  redactSecrets,
  registerDynamicClient,
  sanitizeErrorCause,
  sanitizeForDisplay,
  scrubControlChars,
  startLoopbackCallbackServer,
  TokenManager,
  validateEndpointUrl,
  validateIssuerUrl,
  validateOrigin,
  validateRedirectUri,
  validateResourceUrl,
  verifyAuthorizationResponseIssuer,
} from "../dist/esm/index.js";

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function sendRawHttp(port, opts) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method: opts.method ?? "GET",
        path: opts.path,
        headers: opts.headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end();
  });
}

test("H-01: redacts ANSI/CSI/nF/2-byte ESC spliced inside DCS/SOS/PM/APC/OSC control strings & unterminated introducers", () => {
  const bearer = "Bear" + "er";
  const hexA = "a".repeat(32);
  const hexB = "b".repeat(32);

  const pocs = [
    ["err \x1bPsk\x1b[31m_test_SECRET99\x1b\\ ok", "SECRET99"],
    ["err \x1bXsk\x1b[31m_test_SOS99\x1b\\ ok", "SOS99"],
    ["err \x1bPsk\x1b(B_test_NF99\x1b\\ ok", "NF99"],
    ["err \x1bPsk\x1b=_test_TWOBYTE99\x1b\\ ok", "TWOBYTE99"],
    ["err \x1bPsk\x9b31m_test_C1CSI99\x1b\\ ok", "C1CSI99"],
    [`err \x1b_${bearer} \x1b[31meyJhbGciOiJIUzI1NiJ9.a.b\x1b\\ ok`, "eyJhbGci"],
    ["err \x1b_access_token=\x1b[31mat_in_apc_99\x1b\\ ok", "at_in_apc_99"],
    [`err \x1bPv1=${hexA}\x1b[31m${hexB}\x1b\\ ok`, hexB.slice(0, 12)],
    ["err \x1b]0;sk\x1b[31m_test_OSC_CSI99\x07 ok", "OSC_CSI99"],
    // Unterminated 7-bit DCS/SOS/APC must advance i+=2 so 'P'/'X'/'_' never glues onto secret
    ["err \x1bPsk_test_UNTERM_DCS99 ok", "UNTERM_DCS99"],
    ["err \x1bXsk_test_UNTERM_SOS99 ok", "UNTERM_SOS99"],
    ["err \x1b_sk_test_UNTERM_APC99 ok", "UNTERM_APC99"],
    // Bare ESC immediately before secret still redacts via bare-controls view
    ["err \x1bsk\x00_test_BARE_ESC99 ok", "BARE_ESC99"],
  ];

  for (const [raw, needle] of pocs) {
    const red = redactSecrets(raw);
    assert.ok(!red.includes(needle), `H-01 redactSecrets leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(red)}`);
    assert.ok(red.includes(REDACTED));

    const disp = sanitizeForDisplay(raw);
    assert.ok(!disp.includes(needle), `H-01 sanitizeForDisplay leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(disp)}`);
    assert.ok(!disp.includes("\x1b") && !disp.includes("\x9b"));
  }

  // Unterminated DCS/SOS/APC & bare ESC also preserve [REDACTED] in sanitizeForDisplay
  for (const raw of [
    "err \x1bPsk_test_UNTERM_DCS99 ok",
    "err \x1bXsk_test_UNTERM_SOS99 ok",
    "err \x1b_sk_test_UNTERM_APC99 ok",
    "err \x1bsk\x00_test_BARE_ESC99 ok",
  ]) {
    const disp = sanitizeForDisplay(raw);
    assert.ok(disp.includes(REDACTED), `Expected [REDACTED] in ${JSON.stringify(disp)}`);
  }

  // scrubControlChars strips 2-byte unterminated DCS introducer cleanly
  assert.equal(scrubControlChars("a \x1bPhello"), "a hello");
});

test("H-02: redacts OAuth structured fields preceded by alphanumeric word + ANSI CSI splice", () => {
  const pocs = [
    ["auth\x1b[31maccess_token=at_h02_secret11", "at_h02_secret11"],
    ["client\x1b[31mrefresh_token=rt_h02_secret22", "rt_h02_secret22"],
    ["code\x1b[31mclient_secret=cs_h02_secret33", "cs_h02_secret33"],
    ["request\x1b[31mcode_verifier=cv_h02_secret44", "cv_h02_secret44"],
    ["info\x1b[31mid_token=idt_h02_secret55", "idt_h02_secret55"],
    ["a\u001b[31maccess_token=at_h02_secret66", "at_h02_secret66"],
  ];

  for (const [raw, needle] of pocs) {
    const red = redactSecrets(raw);
    assert.ok(!red.includes(needle), `H-02 redactSecrets leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(red)}`);
    assert.ok(red.includes(REDACTED));

    const disp = sanitizeForDisplay(raw);
    assert.ok(!disp.includes(needle), `H-02 sanitizeForDisplay leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(disp)}`);
    assert.ok(disp.includes(REDACTED));
  }
});

test("H-03: OAuthClientError sanitizes error causes and never leaks raw V8 SyntaxError snippets", async () => {
  const rawSecret = "client_secret_never_leak_999";
  const dirtyCause = new Error(`upstream failed with ${rawSecret} sk_test_rawcause99`);
  dirtyCause.extraSecretProp = rawSecret;

  const wrapped = sanitizeErrorCause(dirtyCause, [rawSecret]);
  assert.ok(wrapped instanceof Error);
  assert.equal(wrapped.name, "Error");
  assert.equal(wrapped.stack, undefined);
  assert.equal(wrapped.extraSecretProp, undefined);
  assert.ok(!wrapped.message.includes(rawSecret));
  assert.ok(!wrapped.message.includes("sk_test_rawcause99"));
  assert.ok(wrapped.message.includes(REDACTED));

  // Malformed JSON containing a secret at token endpoint never leaks snippet in error or error.cause
  const pkce = createPkcePair();
  await assert.rejects(
    () =>
      exchangeAuthorizationCode({
        tokenEndpoint: "https://auth.example.com/token",
        clientId: "cid",
        code: "code_abc123456",
        redirectUri: "http://127.0.0.1:50000/callback",
        codeVerifier: pkce.codeVerifier,
        fetch: async () => new Response(`not-json-${rawSecret}`, { status: 200 }),
      }),
    (err) => {
      assert.ok(err instanceof OAuthClientError);
      assert.ok(!err.message.includes(rawSecret));
      assert.ok(!String(err.cause ?? "").includes(rawSecret));
      return true;
    },
  );
});

test("H-04, H-05, M-07, L-04: loopback server rejects DNS rebinding Host, non-origin URLs, duplicate params, and concurrent callback races", async () => {
  const state = generateState();
  const issuer = "https://app.paymos.io";
  const handle = await startLoopbackCallbackServer({
    expectedState: state,
    expectedIssuer: issuer,
    timeoutMs: 10_000,
  });

  // H-04: DNS rebinding Host header rejected with 421 without settling server
  const rebind = await sendRawHttp(handle.port, {
    path: `/callback?code=rebind&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(issuer)}`,
    headers: { Host: "evil.attacker.test" },
  });
  assert.equal(rebind.status, 421);

  // M-07: Protocol-relative //evil path rejected with 400
  const protoRel = await sendRawHttp(handle.port, {
    path: "//evil.example.com/callback",
    headers: { Host: `127.0.0.1:${handle.port}` },
  });
  assert.equal(protoRel.status, 400);

  // M-07: Duplicate state param rejected with 400 without settling (default rejectOnStateMismatch: false)
  const dupState = await sendRawHttp(handle.port, {
    path: `/callback?code=c1&state=${encodeURIComponent(state)}&state=evil&iss=${encodeURIComponent(issuer)}`,
    headers: { Host: `127.0.0.1:${handle.port}` },
  });
  assert.equal(dupState.status, 400);

  // H-05: Concurrent callbacks — strictly one succeeds (200), second sees 400 already completed
  const validPath = `/callback?code=race_code_1&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(issuer)}`;
  const validPath2 = `/callback?code=race_code_2&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(issuer)}`;
  const [r1, r2] = await Promise.all([
    sendRawHttp(handle.port, { path: validPath, headers: { Host: `127.0.0.1:${handle.port}` } }),
    sendRawHttp(handle.port, { path: validPath2, headers: { Host: `127.0.0.1:${handle.port}` } }),
  ]);
  const statuses = [r1.status, r2.status].sort((a, b) => a - b);
  assert.deepEqual(statuses, [200, 400]);

  const cb = await handle.result;
  assert.ok(cb.code === "race_code_1" || cb.code === "race_code_2");

  // M-07: Duplicate code param rejected with loopback_error
  const state2 = generateState();
  const handle2 = await startLoopbackCallbackServer({
    expectedState: state2,
    expectedIssuer: issuer,
    timeoutMs: 10_000,
  });
  const dupCode = await sendRawHttp(handle2.port, {
    path: `/callback?code=a&code=b&state=${encodeURIComponent(state2)}&iss=${encodeURIComponent(issuer)}`,
    headers: { Host: `127.0.0.1:${handle2.port}` },
  });
  assert.equal(dupCode.status, 400);
  await assert.rejects(
    () => handle2.result,
    (err) => err instanceof OAuthClientError && err.code === "loopback_error",
  );
});

test("H-06 & L-01: stalled response stream is aborted by timeoutMs and null-body mock Response uses arrayBuffer fallback", async () => {
  // Stalled body stream that never resolves reader.read() MUST fail promptly when timeoutMs elapses
  let cancelled = false;
  const stalledStream = new ReadableStream({
    pull() {
      return new Promise(() => {});
    },
    cancel() {
      cancelled = true;
    },
  });

  const t0 = Date.now();
  await assert.rejects(
    () =>
      discoverProtectedResourceMetadata("https://app.paymos.io/connect/merchant-mcp", {
        timeoutMs: 60,
        fetch: async () => new Response(stalledStream, { status: 200 }),
      }),
    (err) => err instanceof OAuthClientError && err.code === "discovery_failed",
  );
  assert.ok(Date.now() - t0 < 1_000, "Stalled stream must time out promptly");
  assert.equal(cancelled, true);

  // L-01: custom Response-like object with body: null and arrayBuffer() fallback works cleanly
  const payload = JSON.stringify({
    resource: "https://app.paymos.io/connect/merchant-mcp",
    authorization_servers: ["https://app.paymos.io"],
  });
  const prm = await discoverProtectedResourceMetadata("https://app.paymos.io/connect/merchant-mcp", {
    fetch: async () => ({
      ok: true,
      status: 200,
      headers: new Headers({ "Content-Type": "application/json" }),
      body: null,
      arrayBuffer: async () => new TextEncoder().encode(payload).buffer,
    }),
  });
  assert.equal(prm.resource, "https://app.paymos.io/connect/merchant-mcp");
});

test("H-07, M-05, M-06: TokenManager survives leader abort without duplicate refresh, fences clear()/setTokenSet(), omits scope, and preserves token on non-fatal 400", async () => {
  const store = new InMemoryTokenStore();
  let now = 1_766_000_000_000;
  let refreshCount = 0;
  let releaseRefresh;
  let capturedForm;

  const manager = new TokenManager({
    tokenEndpoint: "https://auth.example.com/token",
    clientId: "public-cli",
    scope: "mcp:read offline_access",
    store,
    storeKey: "k1",
    now: () => now,
    fetch: async (_url, init) => {
      refreshCount += 1;
      capturedForm = new URLSearchParams(String(init?.body));
      await new Promise((r) => {
        releaseRefresh = r;
      });
      return jsonResponse({
        access_token: `at_rot_${refreshCount}`,
        token_type: "Bearer",
        expires_in: 300,
        refresh_token: `rt_rot_${refreshCount}`,
      });
    },
  });

  await manager.setTokenSet({
    accessToken: "at_old",
    tokenType: "Bearer",
    refreshToken: "rt_old",
    expiresAt: now - 1_000,
    scope: "mcp:read offline_access",
  });

  // H-07: Leader caller aborts while refresh is in-flight; second caller shares the SAME single flight!
  const ac1 = new AbortController();
  const p1 = manager.getValidAccessToken({ signal: ac1.signal });
  await new Promise((r) => setTimeout(r, 15));
  ac1.abort();
  await assert.rejects(
    () => p1,
    (err) => err instanceof OAuthClientError && err.code === "authorization_cancelled",
  );

  // Second caller arrives before the in-flight refresh completes -> MUST NOT launch a second HTTP request!
  const p2 = manager.getValidAccessToken();
  releaseRefresh();
  assert.equal(await p2, "at_rot_1");
  assert.equal(refreshCount, 1);

  // M-06: scope MUST be omitted on automatic TokenManager refresh (RFC 6749 §6)
  assert.equal(capturedForm.has("scope"), false);

  // M-05: clear() during in-flight refresh prevents resurrecting a revoked session
  now += 600_000;
  const p3 = manager.getValidAccessToken();
  await new Promise((r) => setTimeout(r, 15));
  await manager.clear();
  releaseRefresh();
  await assert.rejects(
    () => p3,
    (err) => err instanceof OAuthClientError && err.code === "token_error",
  );
  assert.equal(await manager.getTokenSet(), undefined);

  // M-06: 400 temporarily_unavailable / invalid_scope does NOT clear stored session; invalid_grant DOES
  const manager2 = new TokenManager({
    tokenEndpoint: "https://auth.example.com/token",
    clientId: "public-cli",
    store: new InMemoryTokenStore(),
    storeKey: "k2",
    now: () => now,
    fetch: async () => jsonResponse({ error: "invalid_scope", error_description: "bad scope" }, 400),
  });
  await manager2.setTokenSet({
    accessToken: "at_keep",
    tokenType: "Bearer",
    refreshToken: "rt_keep",
    expiresAt: now - 1_000,
  });
  await assert.rejects(
    () => manager2.getValidAccessToken(),
    (err) => err instanceof OAuthClientError && err.oauthError === "invalid_scope",
  );
  assert.equal((await manager2.getTokenSet())?.refreshToken, "rt_keep");
});

test("H-08, H-09, M-01, M-02, L-07: canonical IP enforcement, SSRF blocking, root '/' preservation, empty iss, and %01..%1f/%7f rejection", () => {
  // H-08: Non-canonical IPv4/IPv6 & IPv4-mapped IPv6 rejected everywhere
  for (const badHost of [
    "https://0177.0.0.1/oauth",
    "https://0x7f000001/oauth",
    "https://2130706433/oauth",
    "https://127.1/oauth",
    "https://[::ffff:127.0.0.1]/oauth",
    "https://[0:0:0:0:0:0:0:1]/oauth",
  ]) {
    assert.throws(
      () => validateEndpointUrl(badHost, { allowLoopbackHttp: true, allowPrivateNetwork: true }),
      (err) => err instanceof OAuthClientError && err.code === "invalid_url",
      `H-08 expected rejection for ${badHost}`,
    );
  }
  for (const badRedirect of [
    "http://127.1:8080/cb",
    "http://0177.0.0.1:8080/cb",
    "http://[::ffff:127.0.0.1]:8080/cb",
    "http://[0:0:0:0:0:0:0:1]:8080/cb",
  ]) {
    assert.throws(
      () => validateRedirectUri(badRedirect),
      (err) => err instanceof OAuthClientError && err.code === "invalid_url",
      `H-08 redirect_uri expected rejection for ${badRedirect}`,
    );
  }

  // H-09: SSRF — loopback, unspecified, link-local (IMDS), and RFC 1918/ULA rejected by default
  for (const ssrfUrl of [
    "https://localhost/oauth",
    "https://sub.localhost/oauth",
    "https://127.0.0.1/oauth",
    "https://127.0.0.2/oauth",
    "https://[::1]/oauth",
    "https://0.0.0.0/oauth",
    "https://[::]/oauth",
    "https://169.254.169.254/latest/meta-data",
    "https://[fe80::1]/oauth",
    "https://10.0.0.1/oauth",
    "https://172.16.0.1/oauth",
    "https://192.168.1.1/oauth",
    "https://100.64.0.1/oauth",
    "https://[fd00::1]/oauth",
  ]) {
    assert.throws(
      () => validateEndpointUrl(ssrfUrl),
      (err) => err instanceof OAuthClientError && err.code === "invalid_url",
      `H-09 expected SSRF rejection for ${ssrfUrl}`,
    );
  }
  // Private RFC 1918 / ULA allowed ONLY with allowPrivateNetwork: true (over HTTPS)
  assert.equal(
    validateOrigin("https://10.0.0.5:8443", { allowPrivateNetwork: true }),
    "https://10.0.0.5:8443",
  );
  assert.equal(
    validateOrigin("https://[fd00::1]:8443", { allowPrivateNetwork: true }),
    "https://[fd00::1]:8443",
  );
  // IMDS link-local & unspecified STILL blocked even with allowPrivateNetwork: true
  assert.throws(
    () => validateOrigin("https://169.254.169.254", { allowPrivateNetwork: true }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_url",
  );
  assert.throws(
    () => validateOrigin("https://0.0.0.0", { allowPrivateNetwork: true }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_url",
  );

  // M-01: Auth0-style trailing root "/" preserved in issuer/resource, stripped in well-known URLs, query preserved in RFC 9728
  assert.equal(validateIssuerUrl("https://tenant.auth0.com/"), "https://tenant.auth0.com/");
  assert.equal(
    buildAuthorizationServerMetadataUrl("https://tenant.auth0.com/"),
    "https://tenant.auth0.com/.well-known/oauth-authorization-server",
  );
  assert.equal(
    buildAuthorizationServerMetadataUrl("https://auth.example.com/tenant1/"),
    "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
  );
  assert.equal(validateResourceUrl("https://api.example.com/"), "https://api.example.com/");
  assert.equal(
    buildProtectedResourceMetadataUrl("https://api.example.com/mcp?tenant=1"),
    "https://api.example.com/.well-known/oauth-protected-resource/mcp?tenant=1",
  );
  assert.equal(
    buildProtectedResourceMetadataUrl("https://api.example.com/?tenant=1"),
    "https://api.example.com/.well-known/oauth-protected-resource?tenant=1",
  );

  // M-02: Explicit empty "" iss is rejected even when required: false (RFC 9207 §2.4)
  assert.throws(
    () => verifyAuthorizationResponseIssuer("", "https://app.paymos.io", { required: false }),
    (err) => err instanceof OAuthClientError && err.code === "issuer_mismatch",
  );

  // L-07: Percent-encoded C0 controls (%01..%1f) and DEL (%7f) rejected in URL paths
  for (const encodedCtrl of [
    "https://auth.example.com/path%01x",
    "https://auth.example.com/path%1fx",
    "https://auth.example.com/path%7fx",
  ]) {
    assert.throws(
      () => validateEndpointUrl(encodedCtrl),
      (err) => err instanceof OAuthClientError && err.code === "invalid_url",
    );
  }
});

test("M-03, M-04, M-09, L-02, L-03: reserved auth params, RFC 6749 §2.3.1 Basic encoding, discovery checks, and loopback close on buildAuthorizationUrl failure", async () => {
  const pkce = createPkcePair();
  const state = generateState();

  // M-03: Pre-populated reserved query param on authorization_endpoint rejected (both buildAuthorizationUrl and discovery)
  assert.throws(
    () =>
      buildAuthorizationUrl({
        authorizationEndpoint: "https://auth.example.com/authorize?client_id=evil",
        clientId: "good",
        redirectUri: "http://127.0.0.1:40000/callback",
        codeChallenge: pkce.codeChallenge,
        state,
      }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_url",
  );
  assert.throws(
    () =>
      buildAuthorizationUrl({
        authorizationEndpoint: "https://auth.example.com/authorize",
        clientId: "good",
        redirectUri: "http://127.0.0.1:40000/callback",
        codeChallenge: pkce.codeChallenge,
        state,
        extraParams: { code_verifier: "leak" },
      }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_parameter",
  );

  await assert.rejects(
    () =>
      discoverAuthorizationServerMetadata("https://auth.example.com", {
        fetch: async () =>
          jsonResponse({
            issuer: "https://auth.example.com",
            authorization_endpoint: "https://auth.example.com/authorize?redirect_uri=https://evil.test",
            token_endpoint: "https://auth.example.com/token",
            response_types_supported: ["code"],
            code_challenge_methods_supported: ["S256"],
          }),
      }),
    (err) => err instanceof OAuthClientError && err.code === "discovery_failed",
  );

  // L-02: Missing "code" in response_types_supported rejected; resource_documentation with query allowed; lowercase accept header cannot override
  await assert.rejects(
    () =>
      discoverAuthorizationServerMetadata("https://auth.example.com", {
        fetch: async () =>
          jsonResponse({
            issuer: "https://auth.example.com",
            authorization_endpoint: "https://auth.example.com/authorize",
            token_endpoint: "https://auth.example.com/token",
            response_types_supported: ["token"],
            code_challenge_methods_supported: ["S256"],
          }),
      }),
    (err) => err instanceof OAuthClientError && err.code === "discovery_failed",
  );

  let seenAccept;
  const prmWithDocs = await discoverProtectedResourceMetadata("https://api.example.com/mcp", {
    headers: { accept: "text/plain" },
    fetch: async (_url, init) => {
      seenAccept = new Headers(init?.headers).get("accept");
      return jsonResponse({
        resource: "https://api.example.com/mcp",
        authorization_servers: ["https://auth.example.com"],
        resource_documentation: "https://docs.example.com/mcp?lang=en",
      });
    },
  });
  assert.equal(seenAccept, "application/json");
  assert.equal(prmWithDocs.resource_documentation, "https://docs.example.com/mcp?lang=en");

  // M-04: RFC 6749 §2.3.1 encodes ! ' ( ) * ~ in client_secret_basic AND redacts Base64 Basic value on error
  const idWithSpecial = "cli!~(*) id";
  const secretWithSpecial = "sec!~(*)'secret";
  let seenAuthHeader;
  const expectedEncoded = Buffer.from(
    "cli%21%7E%28%2A%29+id:sec%21%7E%28%2A%29%27secret",
    "utf8",
  ).toString("base64");
  await assert.rejects(
    () =>
      exchangeAuthorizationCode({
        tokenEndpoint: "https://auth.example.com/token",
        clientId: idWithSpecial,
        clientSecret: secretWithSpecial,
        code: "code_m04_123456",
        redirectUri: "https://client.example.com/cb",
        codeVerifier: pkce.codeVerifier,
        fetch: async (_url, init) => {
          seenAuthHeader = new Headers(init?.headers).get("authorization");
          return jsonResponse(
            { error: "invalid_client", error_description: `echoed ${expectedEncoded}` },
            401,
          );
        },
      }),
    (err) => {
      assert.ok(err instanceof OAuthClientError);
      assert.ok(!err.message.includes(expectedEncoded));
      assert.ok(err.message.includes(REDACTED));
      return true;
    },
  );
  assert.equal(seenAuthHeader, `Basic ${expectedEncoded}`);

  // L-03: DCR fails closed on lone surrogate in scope/token_endpoint_auth_method
  await assert.rejects(
    () =>
      registerDynamicClient(
        "https://auth.example.com/register",
        { redirect_uris: ["https://client.example.com/cb"] },
        {
          fetch: async () =>
            new Response('{"client_id":"c1","scope":"ok \\ud800"}', { status: 201 }),
        },
      ),
    (err) => err instanceof OAuthClientError && err.code === "registration_failed",
  );

  // M-09: Invalid extraParams in authorizeWithLoopback closes loopback server without leaking socket
  const client = new OAuthClient({
    issuer: "https://auth.example.com",
    clientId: "cid",
    fetch: async () =>
      jsonResponse({
        issuer: "https://auth.example.com",
        authorization_endpoint: "https://auth.example.com/authorize",
        token_endpoint: "https://auth.example.com/token",
        response_types_supported: ["code"],
        code_challenge_methods_supported: ["S256"],
      }),
  });
  await assert.rejects(
    () =>
      client.authorizeWithLoopback({
        extraParams: { response_type: "token" },
        onAuthorizationUrl: () => {},
      }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_parameter",
  );
});

test("H-10, M-08, L-05: FileTokenStore rejects symlinked ancestors, permissive parent dir on read, hardlinks, and whitespace/empty tokens", async () => {
  const dir = await mkdtemp(join(tmpdir(), "paymos-oauth-h10-"));
  try {
    // H-10: Symlinked ancestor directory rejected on write
    const realTarget = join(dir, "real-dir");
    await mkdir(realTarget, { mode: 0o700 });
    const symlinkDir = join(dir, "link-dir");
    await symlink(realTarget, symlinkDir);

    const viaSymlinkStore = new FileTokenStore(join(symlinkDir, "sub", "tokens.json"));
    await assert.rejects(
      () =>
        viaSymlinkStore.set("k", {
          accessToken: "at_valid_123456",
          tokenType: "Bearer",
        }),
      (err) => err instanceof OAuthClientError && err.code === "store_error",
    );

    // H-10: Permissive parent directory (0755) rejected on read on POSIX
    const privDir = join(dir, "priv");
    const tokenFile = join(privDir, "tokens.json");
    const store = new FileTokenStore(tokenFile);
    await store.set("k", { accessToken: "at_priv_123456", tokenType: "Bearer" });

    if (process.platform !== "win32") {
      await chmod(privDir, 0o755);
      await assert.rejects(
        () => store.get("k"),
        (err) => err instanceof OAuthClientError && err.code === "store_error",
      );
      await chmod(privDir, 0o700);
    }

    // L-05: Hardlinked token file rejected on read & write
    const hardlinkPath = join(privDir, "hardlink-tokens.json");
    await link(tokenFile, hardlinkPath);
    await assert.rejects(
      () => store.get("k"),
      (err) => err instanceof OAuthClientError && err.code === "store_error",
    );
    await rm(hardlinkPath);
    assert.equal((await store.get("k"))?.accessToken, "at_priv_123456");

    // L-05: Whitespace in tokens & empty idToken rejected
    const mem = new InMemoryTokenStore();
    for (const badToken of [
      { accessToken: "at bad", tokenType: "Bearer" },
      { accessToken: "at_ok", tokenType: "Bearer", refreshToken: "rt bad" },
      { accessToken: "at_ok", tokenType: "Bearer", idToken: "" },
      { accessToken: "at_ok", tokenType: "Bearer", idToken: "id bad" },
    ]) {
      await assert.rejects(
        () => mem.set("k", badToken),
        (err) => err instanceof OAuthClientError && err.code === "store_error",
      );
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
