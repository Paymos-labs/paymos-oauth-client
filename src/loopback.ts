import { createServer, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { OAuthClientError } from "./errors.js";
import { normalizeTimeoutMs } from "./http.js";
import { verifyState } from "./pkce.js";
import { containsControlChar, containsLoneSurrogate, redactAndTruncate } from "./redactor.js";
import { validateIssuerUrl, verifyAuthorizationResponseIssuer } from "./url.js";

/** Default loopback callback timeout (5 minutes). */
export const DEFAULT_LOOPBACK_TIMEOUT_MS = 5 * 60_000;
const MAX_REQUEST_URL_LENGTH = 8_192;
const CALLBACK_PATH_RE = /^\/[A-Za-z0-9._~/-]*$/;

const SAFE_HTML_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Type": "text/html; charset=utf-8",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'",
  Connection: "close",
});

const SAFE_TEXT_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Type": "text/plain; charset=utf-8",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'",
  Connection: "close",
});

export interface LoopbackCallbackOptions {
  /** Expected OAuth `state` parameter verified in constant time. */
  readonly expectedState: string;
  /**
   * Expected RFC 9207 `iss` parameter. When provided, callback responses must
   * include an exact matching `iss` parameter unless `requireIssuer` is `false`.
   */
  readonly expectedIssuer?: string | undefined;
  /** Whether `iss` is mandatory when `expectedIssuer` is provided (default `true`). */
  readonly requireIssuer?: boolean | undefined;
  /** Exact callback pathname (default `"/callback"`). */
  readonly pathname?: string | undefined;
  /** Maximum wait duration in milliseconds (default 5 minutes). */
  readonly timeoutMs?: number | undefined;
  /** Optional `AbortSignal` to cancel waiting and close the server cleanly. */
  readonly signal?: AbortSignal | undefined;
  /**
   * When `true`, an invalid `state` callback immediately rejects the flow with
   * `invalid_state`. Defaults to `false` (returns HTTP 400 and keeps listening
   * so stray/CSRF requests cannot DoS an in-progress browser authorization).
   */
  readonly rejectOnStateMismatch?: boolean | undefined;
  /** Permit loopback HTTP `expectedIssuer` in tests (default `false`). */
  readonly allowLoopbackHttpIssuer?: boolean | undefined;
  /** Permit private-network HTTPS `expectedIssuer` (default `false`). */
  readonly allowPrivateNetworkIssuer?: boolean | undefined;
}

export interface LoopbackCallbackResult {
  readonly code: string;
  readonly state: string;
  readonly iss?: string | undefined;
}

export interface LoopbackServerHandle {
  /** Ephemeral RFC 8252 redirect URI (`http://127.0.0.1:<port><pathname>`). */
  readonly redirectUri: string;
  /** Ephemeral OS-assigned port bound on `127.0.0.1`. */
  readonly port: number;
  /** Resolves with the verified authorization code or rejects on error/timeout/abort. */
  readonly result: Promise<LoopbackCallbackResult>;
  /** Cancels the listener and closes the loopback HTTP server cleanly. */
  close(): Promise<void>;
}

function validateCallbackPathname(rawPathname: string | undefined): string {
  const pathname = rawPathname ?? "/callback";
  if (
    typeof pathname !== "string" ||
    pathname.length === 0 ||
    pathname.length > 256 ||
    !pathname.startsWith("/") ||
    pathname.includes("?") ||
    pathname.includes("#") ||
    pathname.includes("//") ||
    pathname.includes("..") ||
    !CALLBACK_PATH_RE.test(pathname) ||
    containsControlChar(pathname) ||
    containsLoneSurrogate(pathname)
  ) {
    throw new OAuthClientError(
      "invalid_parameter",
      "Loopback callback pathname must be a clean relative path starting with '/'.",
    );
  }
  return pathname;
}

function buildStaticCallbackHtml(title: string, bodyText: string): string {
  // Static pre-defined text only — never interpolates untrusted query params (zero XSS).
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head>` +
    `<body><h1>${title}</h1><p>${bodyText}</p></body></html>`
  );
}

function sendSafeHtml(
  res: ServerResponse,
  status: number,
  title: string,
  bodyText: string,
): Promise<void> {
  return new Promise<void>((resolve) => {
    let done = false;
    const finish = (): void => {
      if (done) return;
      done = true;
      clearTimeout(flushTimer);
      resolve();
    };
    const flushTimer = setTimeout(finish, 250);
    flushTimer.unref();
    res.writeHead(status, SAFE_HTML_HEADERS);
    res.end(buildStaticCallbackHtml(title, bodyText), finish);
  });
}

function closeHttpServer(server: Server): Promise<void> {
  return new Promise<void>((resolve) => {
    if (!server.listening) {
      resolve();
      return;
    }
    server.closeIdleConnections?.();
    const forceTimer = setTimeout(() => {
      server.closeAllConnections?.();
    }, 250);
    forceTimer.unref();
    server.close(() => {
      clearTimeout(forceTimer);
      resolve();
    });
  });
}

/**
 * Starts an ephemeral RFC 8252 loopback OAuth 2.1 callback server strictly bound
 * to `127.0.0.1` on OS-assigned port `0`.
 *
 * Security invariants:
 * - Binds strictly `127.0.0.1:0` and validates `Host: 127.0.0.1:<port>` (DNS rebinding defense).
 * - Enforces `GET` only, strict origin-form request-target, exact callback `pathname`,
 *   and rejects duplicate query parameters (`state`, `iss`, `code`, `error`, `error_description`).
 * - Verifies `state` in constant time (`crypto.timingSafeEqual`) and RFC 9207 `iss`.
 * - Marks callback settled and clears timeout synchronously before flushing HTTP responses.
 * - Never reflects untrusted query parameters in HTML responses (zero XSS) and emits
 *   `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
 *   and `Content-Security-Policy: default-src 'none'`.
 */
export async function startLoopbackCallbackServer(
  options: LoopbackCallbackOptions,
): Promise<LoopbackServerHandle> {
  if (
    typeof options.expectedState !== "string" ||
    options.expectedState.length === 0 ||
    !/^[\x21-\x7e]+$/.test(options.expectedState)
  ) {
    throw new OAuthClientError(
      "invalid_state",
      "expectedState must be a non-empty printable ASCII token.",
    );
  }

  const pathname = validateCallbackPathname(options.pathname);
  const timeoutMs = normalizeTimeoutMs(options.timeoutMs, DEFAULT_LOOPBACK_TIMEOUT_MS);
  const normalizedExpectedIssuer =
    options.expectedIssuer !== undefined
      ? validateIssuerUrl(options.expectedIssuer, {
          allowLoopbackHttp: options.allowLoopbackHttpIssuer,
          allowPrivateNetwork: options.allowPrivateNetworkIssuer,
        })
      : undefined;

  if (options.signal?.aborted) {
    throw new OAuthClientError(
      "authorization_cancelled",
      "Loopback authorization was cancelled before starting.",
    );
  }

  let settle!: {
    resolve: (value: LoopbackCallbackResult) => void;
    reject: (error: Error) => void;
  };
  const resultPromise = new Promise<LoopbackCallbackResult>((resolve, reject) => {
    settle = { resolve, reject };
  });
  // Prevent spurious Node.js unhandledRejection if callback fails/aborts before caller awaits `result`.
  resultPromise.catch(() => {});

  let boundPort = 0;
  let settled = false;
  let promiseSettled = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let closePromise: Promise<void> | undefined;

  const clearWaitTimer = (): void => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
  };

  const cleanup = (): Promise<void> => {
    clearWaitTimer();
    options.signal?.removeEventListener("abort", onAbort);
    if (!closePromise) {
      closePromise = closeHttpServer(server);
    }
    return closePromise;
  };

  const resolveOnce = (value: LoopbackCallbackResult): void => {
    if (promiseSettled) return;
    promiseSettled = true;
    void cleanup().finally(() => settle.resolve(value));
  };

  const rejectOnce = (err: OAuthClientError): void => {
    if (promiseSettled) return;
    promiseSettled = true;
    void cleanup().finally(() => settle.reject(err));
  };

  const finishWithError = (err: OAuthClientError): void => {
    if (settled) return;
    settled = true;
    clearWaitTimer();
    rejectOnce(err);
  };

  const onAbort = (): void => {
    finishWithError(
      new OAuthClientError("authorization_cancelled", "Authorization callback was cancelled."),
    );
  };

  const server = createServer((req, res) => {
    // DNS rebinding defense: strictly require Host to match exact bound loopback socket.
    if (boundPort <= 0 || req.headers.host !== `127.0.0.1:${boundPort}`) {
      res.writeHead(421, SAFE_TEXT_HEADERS);
      res.end("Misdirected request");
      return;
    }

    const rawUrl = req.url ?? "";
    if (rawUrl.length > MAX_REQUEST_URL_LENGTH) {
      res.writeHead(414, SAFE_TEXT_HEADERS);
      res.end("URI too long");
      return;
    }
    if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) {
      res.writeHead(400, SAFE_TEXT_HEADERS);
      res.end("Bad request");
      return;
    }

    let url: URL;
    try {
      url = new URL(rawUrl, "http://127.0.0.1");
    } catch {
      res.writeHead(400, SAFE_TEXT_HEADERS);
      res.end("Bad request");
      return;
    }
    if (url.origin !== "http://127.0.0.1") {
      res.writeHead(400, SAFE_TEXT_HEADERS);
      res.end("Bad request");
      return;
    }

    if (url.pathname !== pathname) {
      res.writeHead(404, SAFE_TEXT_HEADERS);
      res.end("Not found");
      return;
    }

    if (req.method !== "GET") {
      res.writeHead(405, { ...SAFE_TEXT_HEADERS, Allow: "GET" });
      res.end("Method not allowed");
      return;
    }

    if (settled) {
      void sendSafeHtml(
        res,
        400,
        "Authorization complete",
        "This authorization callback has already completed. You may close this window.",
      );
      return;
    }

    // Reject duplicate state parameter before verifying state.
    const stateValues = url.searchParams.getAll("state");
    const gotState = stateValues.length === 1 ? stateValues[0]! : null;
    if (stateValues.length > 1 || !verifyState(options.expectedState, gotState)) {
      const done = sendSafeHtml(
        res,
        400,
        "Authorization failed",
        "State verification failed. Return to your application and retry.",
      );
      if (options.rejectOnStateMismatch === true) {
        settled = true;
        clearWaitTimer();
        void done.then(() =>
          rejectOnce(
            new OAuthClientError(
              "invalid_state",
              stateValues.length > 1
                ? "Callback contained duplicate state parameters."
                : "Callback state parameter did not match expected state.",
            ),
          ),
        );
      }
      return;
    }

    // Reject duplicate OAuth callback parameters (RFC 6749 §3.1 / RFC 9207).
    for (const key of ["iss", "code", "error", "error_description"] as const) {
      if (url.searchParams.getAll(key).length > 1) {
        settled = true;
        clearWaitTimer();
        void sendSafeHtml(
          res,
          400,
          "Authorization failed",
          "Authorization callback contained duplicate parameters. Return to your application and retry.",
        ).then(() =>
          rejectOnce(
            new OAuthClientError(
              "loopback_error",
              `Callback response contained duplicate "${key}" parameters.`,
            ),
          ),
        );
        return;
      }
    }

    const gotIss = url.searchParams.get("iss");
    if (gotIss !== null && (containsControlChar(gotIss) || containsLoneSurrogate(gotIss))) {
      settled = true;
      clearWaitTimer();
      void sendSafeHtml(
        res,
        400,
        "Authorization failed",
        "Issuer verification failed. Return to your application and retry.",
      ).then(() =>
        rejectOnce(
          new OAuthClientError(
            "issuer_mismatch",
            "Callback iss parameter contains disallowed control or surrogate characters.",
          ),
        ),
      );
      return;
    }

    if (normalizedExpectedIssuer !== undefined) {
      try {
        verifyAuthorizationResponseIssuer(gotIss, normalizedExpectedIssuer, {
          required: options.requireIssuer !== false,
          allowLoopbackHttp: options.allowLoopbackHttpIssuer,
          allowPrivateNetwork: options.allowPrivateNetworkIssuer,
        });
      } catch (cause) {
        settled = true;
        clearWaitTimer();
        const err =
          cause instanceof OAuthClientError
            ? cause
            : new OAuthClientError("issuer_mismatch", "Callback issuer validation failed.");
        void sendSafeHtml(
          res,
          400,
          "Authorization failed",
          "Issuer verification failed. Return to your application and retry.",
        ).then(() => rejectOnce(err));
        return;
      }
    }

    const oauthErrorRaw = url.searchParams.get("error");
    if (oauthErrorRaw !== null) {
      settled = true;
      clearWaitTimer();
      const oauthError = redactAndTruncate(oauthErrorRaw, 64);
      const oauthErrorDescription = url.searchParams.has("error_description")
        ? redactAndTruncate(url.searchParams.get("error_description"), 240)
        : undefined;
      void sendSafeHtml(
        res,
        400,
        "Authorization cancelled",
        "Authorization was not approved. You may close this window.",
      ).then(() =>
        rejectOnce(
          new OAuthClientError(
            "authorization_denied",
            oauthErrorDescription
              ? `Authorization denied (${oauthError}: ${oauthErrorDescription}).`
              : `Authorization denied (${oauthError || "access_denied"}).`,
            {
              oauthError: oauthError || "access_denied",
              oauthErrorDescription,
            },
          ),
        ),
      );
      return;
    }

    const code = url.searchParams.get("code");
    if (
      !code ||
      code.trim() === "" ||
      containsControlChar(code) ||
      containsLoneSurrogate(code) ||
      /\s/.test(code)
    ) {
      settled = true;
      clearWaitTimer();
      void sendSafeHtml(
        res,
        400,
        "Authorization failed",
        "Authorization code was missing or invalid. Return to your application and retry.",
      ).then(() =>
        rejectOnce(
          new OAuthClientError(
            "loopback_error",
            "Callback response did not include a valid authorization code.",
          ),
        ),
      );
      return;
    }

    // Lock settlement & clear timeout synchronously BEFORE flushing HTML so concurrent
    // callbacks or the timeout timer can never race a valid authorization response.
    settled = true;
    clearWaitTimer();
    const callbackResult: LoopbackCallbackResult = Object.freeze({
      code,
      state: gotState!,
      ...(gotIss !== null && gotIss !== "" ? { iss: gotIss } : {}),
    });

    void sendSafeHtml(
      res,
      200,
      "Authorization complete",
      "Sign-in is complete. You may close this browser window.",
    ).then(() => resolveOnce(callbackResult));
  });

  // Tighten local HTTP server timeouts and header count against slowloris / local probes.
  server.keepAliveTimeout = 1_000;
  server.headersTimeout = 5_000;
  server.requestTimeout = 10_000;
  server.maxHeadersCount = 64;

  await new Promise<void>((resolve, reject) => {
    const onListenError = (err: Error): void => {
      reject(
        new OAuthClientError("loopback_error", "Could not bind loopback callback server.", {
          cause: err,
        }),
      );
    };
    server.once("error", onListenError);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", onListenError);
      resolve();
    });
  });

  if (options.signal?.aborted) {
    await closeHttpServer(server);
    throw new OAuthClientError(
      "authorization_cancelled",
      "Loopback authorization was cancelled while starting.",
    );
  }

  const address = server.address() as AddressInfo | null;
  if (!address || typeof address.port !== "number" || address.port <= 0) {
    await closeHttpServer(server);
    throw new OAuthClientError("loopback_error", "Loopback callback server failed to assign a port.");
  }
  boundPort = address.port;

  timer = setTimeout(() => {
    finishWithError(
      new OAuthClientError(
        "authorization_timeout",
        "Timed out waiting for OAuth authorization callback.",
      ),
    );
  }, timeoutMs);
  timer.unref();

  if (options.signal) {
    if (options.signal.aborted) {
      onAbort();
    } else {
      options.signal.addEventListener("abort", onAbort, { once: true });
    }
  }

  const redirectUri = `http://127.0.0.1:${boundPort}${pathname}`;

  return {
    redirectUri,
    port: boundPort,
    result: resultPromise,
    async close(): Promise<void> {
      if (!settled) {
        finishWithError(
          new OAuthClientError("authorization_cancelled", "Loopback callback server closed."),
        );
      }
      await cleanup();
    },
  };
}
