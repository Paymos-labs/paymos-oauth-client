# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in `@paymos/oauth-client`, email **security@paymos.io** with reproduction steps and affected version details. Please do not disclose vulnerabilities publicly before maintainers have had an opportunity to investigate and release a fix.

## Security Design and Invariants

- **Zero runtime dependencies:** `@paymos/oauth-client` ships with `"dependencies": {}` and relies exclusively on Node.js 20+ built-in APIs (`node:crypto`, `node:http`, `node:fs/promises`, `node:path`, and native `fetch`).
- **OAuth 2.1 PKCE (`S256`) only:** Authorization URLs always require `response_type=code` and `code_challenge_method=S256` (RFC 7636 `plain` is rejected). `code_verifier` and `state` values are generated with `crypto.randomBytes` (`>= 32` bytes), and callback `state` verification uses `crypto.timingSafeEqual` after rejecting empty values, length mismatches, whitespace, control characters, and non-ASCII bytes.
- **Mix-up and redirect defense:**
  - RFC 9728 discovery verifies `metadata.resource === requestedResource` (RFC 9728 §3.3).
  - RFC 8414 discovery verifies exact `metadata.issuer === requestedIssuer` (RFC 8414 §3.3), requires `"code"` in `response_types_supported`, requires `"S256"` in `code_challenge_methods_supported`, and rejects pre-populated reserved OAuth parameters on `authorization_endpoint`.
  - RFC 9207 `iss` verification checks exact issuer match in loopback authorization callbacks and rejects explicit empty `""`.
  - All outbound HTTP calls set `redirect: "error"` and `credentials: "omit"` with bounded streaming response caps (`256 KiB` for metadata and DCR, `1 MiB` for token endpoints) and active `AbortSignal` stream cancellation timeouts.
- **Strict origin, SSRF, and RFC 8252 redirect URI validation:** Remote endpoints require `https://` and reject loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`), unspecified (`0.0.0.0/8`, `[::]`), link-local (`169.254.0.0/16`, `[fe80::]/10`), private/ULA (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `[fc00::]/7`), non-canonical IP encodings (`0177.0.0.1`, `127.1`, `2130706433`), and IPv4-mapped IPv6 literals unless explicitly opted in (`allowLoopbackHttp: true` for loopback, `allowPrivateNetwork: true` for RFC 1918/ULA HTTPS). `redirect_uri` permits only `https://` or canonical RFC 8252 §7.3 loopback IP literals (`http://127.0.0.1[:port]/...` and `http://[::1][:port]/...`). Userinfo (`@`), fragments (`#`), leading-zero ports, dot-segments, encoded C0/DEL bytes, backslashes, and control characters are rejected fail-closed.
- **Hardened ephemeral loopback server (`127.0.0.1:0`):** Validates `Host: 127.0.0.1:<port>` (defeating DNS rebinding), enforces `GET` only, strict origin-form request-target, exact pathname matching, and duplicate query-parameter rejection, settles atomically before HTML flush, never reflects untrusted query parameters into HTML (preventing reflected XSS), and responds with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'`.
- **Private atomic token persistence (`FileTokenStore`):** Walks ancestor directories via `lstat` to reject symlinked parents before creating `0700` directories, rejects symlinks and hardlinks (`nlink > 1`) via `lstat` + `O_NOFOLLOW` + `fstat` inode verification, enforces POSIX `0700`/`0600` permissions and owner `uid` on both read and write, serializes read/write operations, enforces a `1 MiB` read cap and strict JSON schema validation, rejects prototype-polluting keys (`__proto__`, `constructor`, `prototype`), and writes atomically through a `0600` temp file + `fsync` + `rename`.
- **Fail-closed `O(N)` secret redaction:** All thrown `OAuthClientError` messages, sanitized `cause` wrappers, and parsed RFC 6749 error descriptions pass through a linear-time `O(N)` multi-pass redactor covering `Bearer`/`Basic`/`Token`/`HMAC-SHA256` credentials, OAuth token fields (`access_token`, `refresh_token`, `client_secret`, `code_verifier`, `id_token`, `registration_access_token`), Paymos credential prefixes (`pk_*`, `rk_*`, `sk_*`, `rs_*`, `whsec_*`, `wgt_*`), `v1=` hex signatures, explicit secrets (via Aho-Corasick), 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC splicing, and up to 6 nested escape passes (failing closed to `"[REDACTED]"` beyond 6 passes or on any post-check residual).
