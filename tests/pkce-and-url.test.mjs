import assert from "node:assert/strict";
import test from "node:test";
import {
  assertValidState,
  buildAuthorizationServerMetadataUrl,
  buildProtectedResourceMetadataUrl,
  createPkcePair,
  deriveCodeChallenge,
  generateCodeVerifier,
  generateState,
  isLoopbackHostname,
  isRfc8252LoopbackIp,
  OAuthClientError,
  validateCodeVerifier,
  validateEndpointUrl,
  validateIssuerUrl,
  validateOrigin,
  validateRedirectUri,
  validateResourceUrl,
  verifyAuthorizationResponseIssuer,
  verifyState,
} from "../dist/esm/index.js";

test("RFC 7636 Appendix B S256 PKCE test vector and verifier bounds", () => {
  // RFC 7636 Appendix B canonical vector
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const expectedChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  assert.equal(validateCodeVerifier(verifier), verifier);
  assert.equal(deriveCodeChallenge(verifier), expectedChallenge);

  const pairDefault = createPkcePair();
  assert.equal(pairDefault.codeChallengeMethod, "S256");
  assert.equal(pairDefault.codeVerifier.length, 43);
  assert.equal(pairDefault.codeChallenge, deriveCodeChallenge(pairDefault.codeVerifier));

  const pairMax = createPkcePair(96);
  assert.equal(pairMax.codeVerifier.length, 128);
  assert.equal(pairMax.codeChallenge, deriveCodeChallenge(pairMax.codeVerifier));

  assert.throws(
    () => generateCodeVerifier(31),
    (err) => err instanceof OAuthClientError && err.code === "invalid_pkce",
  );
  assert.throws(
    () => generateCodeVerifier(97),
    (err) => err instanceof OAuthClientError && err.code === "invalid_pkce",
  );
  assert.throws(
    () => validateCodeVerifier("too-short"),
    (err) => err instanceof OAuthClientError && err.code === "invalid_pkce",
  );
  assert.throws(
    () => validateCodeVerifier("a".repeat(129)),
    (err) => err instanceof OAuthClientError && err.code === "invalid_pkce",
  );
  assert.throws(
    () => validateCodeVerifier("a".repeat(42) + "+"),
    (err) => err instanceof OAuthClientError && err.code === "invalid_pkce",
  );
});

test("state generation and constant-time verifyState validation", () => {
  const s1 = generateState();
  const s2 = generateState(48);
  assert.ok(s1.length >= 43);
  assert.ok(s2.length >= 64);
  assert.notEqual(s1, s2);

  assert.equal(verifyState(s1, s1), true);
  assert.equal(verifyState(s1, s1.slice(0, -1) + (s1.endsWith("A") ? "B" : "A")), false);
  assert.equal(verifyState(s1, s1 + "x"), false);
  assert.equal(verifyState(s1, ""), false);
  assert.equal(verifyState("", ""), false);
  assert.equal(verifyState(s1, null), false);
  assert.equal(verifyState(s1, undefined), false);
  assert.equal(verifyState("abc\ndef", "abc\ndef"), false);
  assert.equal(verifyState("abc def", "abc def"), false);
  assert.equal(verifyState("café-state", "café-state"), false);

  assert.doesNotThrow(() => assertValidState(s1, s1));
  assert.throws(
    () => assertValidState(s1, "wrong-state"),
    (err) => err instanceof OAuthClientError && err.code === "invalid_state",
  );
  assert.throws(
    () => generateState(16),
    (err) => err instanceof OAuthClientError && err.code === "invalid_state",
  );
});

test("URL validation enforces HTTPS, explicit loopback opt-in, RFC 8252 redirect_uri, and RFC 9207 iss", () => {
  assert.equal(validateOrigin("https://app.paymos.io"), "https://app.paymos.io");
  assert.equal(validateOrigin("https://app.paymos.io/"), "https://app.paymos.io");
  assert.equal(
    validateOrigin("http://127.0.0.1:8080", { allowLoopbackHttp: true }),
    "http://127.0.0.1:8080",
  );
  assert.equal(
    validateOrigin("http://localhost:3000", { allowLoopbackHttp: true }),
    "http://localhost:3000",
  );
  assert.equal(
    validateOrigin("http://[::1]:8443", { allowLoopbackHttp: true }),
    "http://[::1]:8443",
  );

  // Rejects HTTP without opt-in and non-loopback HTTP even with opt-in
  for (const badOrigin of [
    "http://app.paymos.io",
    "http://127.0.0.1:8080",
    "http://localhost:3000",
    "http://[::1]:8443",
    "https://user:pass@app.paymos.io",
    "https://@app.paymos.io",
    "https://app.paymos.io#frag",
    "https://app.paymos.io:0443",
    "https://app.paymos.io:0",
    "https://app.paymos.io/path",
    "https://app.paymos.io?x=1",
    "https://app.paymos.io\r\n",
    "javascript:alert(1)",
  ]) {
    assert.throws(
      () => validateOrigin(badOrigin),
      (err) => err instanceof OAuthClientError && err.code === "invalid_url",
      `Expected validateOrigin to reject ${badOrigin}`,
    );
  }
  assert.throws(
    () => validateOrigin("http://example.com", { allowLoopbackHttp: true }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_url",
  );

  // RFC 8252 §7.3 loopback redirect_uri allows 127.0.0.1 and [::1], rejects localhost and plain http
  assert.equal(
    validateRedirectUri("http://127.0.0.1:54321/callback"),
    "http://127.0.0.1:54321/callback",
  );
  assert.equal(
    validateRedirectUri("http://[::1]:54321/callback"),
    "http://[::1]:54321/callback",
  );
  assert.equal(
    validateRedirectUri("https://client.example.com/oauth/cb"),
    "https://client.example.com/oauth/cb",
  );
  for (const badRedirect of [
    "http://localhost:54321/callback",
    "http://client.example.com/cb",
    "http://127.0.0.1:080/callback",
    "https://user@client.example.com/cb",
    "https://client.example.com/cb#fragment",
    "https://client.example.com/a/../cb",
  ]) {
    assert.throws(
      () => validateRedirectUri(badRedirect),
      (err) => err instanceof OAuthClientError && err.code === "invalid_url",
      `Expected validateRedirectUri to reject ${badRedirect}`,
    );
  }

  // Issuer & Resource & Well-known URL builders
  assert.equal(validateIssuerUrl("https://auth.example.com/tenant1"), "https://auth.example.com/tenant1");
  assert.throws(
    () => validateIssuerUrl("https://auth.example.com/tenant1?foo=bar"),
    (err) => err instanceof OAuthClientError && err.code === "invalid_url",
  );
  assert.equal(
    buildAuthorizationServerMetadataUrl("https://app.paymos.io"),
    "https://app.paymos.io/.well-known/oauth-authorization-server",
  );
  assert.equal(
    buildAuthorizationServerMetadataUrl("https://auth.example.com/tenant1"),
    "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
  );
  assert.equal(
    buildProtectedResourceMetadataUrl("https://app.paymos.io/connect/merchant-mcp"),
    "https://app.paymos.io/.well-known/oauth-protected-resource/connect/merchant-mcp",
  );
  assert.equal(
    buildProtectedResourceMetadataUrl("https://app.paymos.io"),
    "https://app.paymos.io/.well-known/oauth-protected-resource",
  );

  // Endpoint origin pinning
  assert.equal(
    validateEndpointUrl("https://app.paymos.io/oauth/token", {
      expectedOrigin: "https://app.paymos.io",
    }),
    "https://app.paymos.io/oauth/token",
  );
  assert.throws(
    () =>
      validateEndpointUrl("https://evil.example.com/oauth/token", {
        expectedOrigin: "https://app.paymos.io",
      }),
    (err) => err instanceof OAuthClientError && err.code === "invalid_url",
  );

  // RFC 9207 iss verification
  assert.doesNotThrow(() =>
    verifyAuthorizationResponseIssuer("https://app.paymos.io", "https://app.paymos.io"),
  );
  assert.throws(
    () => verifyAuthorizationResponseIssuer("https://other.example.com", "https://app.paymos.io"),
    (err) => err instanceof OAuthClientError && err.code === "issuer_mismatch",
  );
  assert.throws(
    () => verifyAuthorizationResponseIssuer(null, "https://app.paymos.io"),
    (err) => err instanceof OAuthClientError && err.code === "issuer_mismatch",
  );
  assert.doesNotThrow(() =>
    verifyAuthorizationResponseIssuer(null, "https://app.paymos.io", { required: false }),
  );

  assert.equal(isLoopbackHostname("127.0.0.1"), true);
  assert.equal(isLoopbackHostname("localhost"), true);
  assert.equal(isLoopbackHostname("[::1]"), true);
  assert.equal(isRfc8252LoopbackIp("127.0.0.1"), true);
  assert.equal(isRfc8252LoopbackIp("[::1]"), true);
  assert.equal(isRfc8252LoopbackIp("localhost"), false);
});
