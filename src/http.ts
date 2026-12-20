import { OAuthClientError, type OAuthErrorCode } from "./errors.js";
import { containsControlChar, containsLoneSurrogate, redactAndTruncate } from "./redactor.js";

export const DEFAULT_MAX_JSON_DEPTH = 32;
export const MAX_ALLOWED_RESPONSE_CAP_BYTES = 4 * 1024 * 1024; // 4 MiB hard ceiling

const FORBIDDEN_JSON_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

export function normalizeTimeoutMs(
  timeoutMs: number | undefined,
  defaultMs: number,
  maxMs = 600_000,
): number {
  if (timeoutMs === undefined) return defaultMs;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > maxMs) {
    throw new OAuthClientError(
      "invalid_parameter",
      `timeoutMs must be a finite number between 1 and ${maxMs}.`,
    );
  }
  return Math.trunc(timeoutMs);
}

export function normalizeMaxBytes(
  maxBytes: number | undefined,
  defaultBytes: number,
  ceilingBytes = MAX_ALLOWED_RESPONSE_CAP_BYTES,
): number {
  if (maxBytes === undefined) return defaultBytes;
  if (!Number.isInteger(maxBytes) || maxBytes <= 0 || maxBytes > ceilingBytes) {
    throw new OAuthClientError(
      "invalid_parameter",
      `maxResponseBytes must be a positive integer <= ${ceilingBytes}.`,
    );
  }
  return maxBytes;
}

export interface CombinedAbortSignal {
  readonly signal: AbortSignal;
  cleanup(): void;
}

/**
 * Combines an optional caller `AbortSignal` with a bounded timeout signal,
 * returning a `cleanup()` callback to remove fallback listeners without leaks.
 */
export function combineAbortSignals(
  externalSignal: AbortSignal | undefined,
  timeoutMs: number,
): CombinedAbortSignal {
  const controller = new AbortController();
  const onExternal = (): void => {
    if (!controller.signal.aborted) {
      controller.abort(externalSignal?.reason);
    }
  };
  if (externalSignal?.aborted) {
    onExternal();
    return { signal: controller.signal, cleanup: () => {} };
  }

  const timer = setTimeout(() => {
    if (!controller.signal.aborted) {
      controller.abort(
        new DOMException("The operation was aborted due to timeout.", "TimeoutError"),
      );
    }
  }, timeoutMs);

  externalSignal?.addEventListener("abort", onExternal, { once: true });

  return {
    signal: controller.signal,
    cleanup(): void {
      clearTimeout(timer);
      externalSignal?.removeEventListener("abort", onExternal);
    },
  };
}

export function validateExtraHeaders(
  headers: Readonly<Record<string, string>> | undefined,
): Readonly<Record<string, string>> {
  if (!headers) return {};
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (
      typeof key !== "string" ||
      key.length === 0 ||
      !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(key)
    ) {
      throw new OAuthClientError("invalid_parameter", "HTTP header name is invalid.");
    }
    if (
      typeof value !== "string" ||
      containsControlChar(value) ||
      containsLoneSurrogate(value)
    ) {
      throw new OAuthClientError("invalid_parameter", "HTTP header value is invalid.");
    }
    out[key] = value;
  }
  return out;
}

export async function cancelResponseBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore stream cancellation failures
  }
}

export interface ReadBoundedResponseOptions {
  readonly signal?: AbortSignal | undefined;
  readonly externalSignal?: AbortSignal | undefined;
  readonly timeoutErrorCode?: OAuthErrorCode | undefined;
  readonly secrets?: readonly (string | null | undefined)[] | undefined;
}

function makeAbortOrStreamError(
  error: unknown,
  status: number,
  options: ReadBoundedResponseOptions,
): OAuthClientError {
  if (error instanceof OAuthClientError) return error;
  const timeoutCode = options.timeoutErrorCode ?? "network_error";
  if (options.externalSignal?.aborted) {
    return new OAuthClientError("authorization_cancelled", "HTTP response stream was cancelled.", {
      status,
      secrets: options.secrets,
    });
  }
  if (options.signal?.aborted || isAbortOrTimeoutError(error, options.externalSignal)) {
    return new OAuthClientError(timeoutCode, "Timed out reading HTTP response body.", {
      status,
      secrets: options.secrets,
    });
  }
  return new OAuthClientError(timeoutCode, "Failed while reading HTTP response body.", {
    status,
    secrets: options.secrets,
    cause: error,
  });
}

/**
 * Streams an HTTP response body while enforcing a hard byte cap and active
 * abort/timeout cancellation BEFORE decoding or parsing JSON so oversized or
 * stalled upstream responses cannot exhaust memory or hang past `timeoutMs`.
 */
export async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
  options: ReadBoundedResponseOptions = {},
): Promise<string> {
  const { signal, externalSignal, secrets } = options;

  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declared = Number(contentLengthHeader.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      await cancelResponseBody(response);
      throw new OAuthClientError(
        "response_too_large",
        `Response Content-Length exceeds the ${maxBytes}-byte limit.`,
        { status: response.status, secrets },
      );
    }
  }

  if (externalSignal?.aborted || signal?.aborted) {
    await cancelResponseBody(response);
    throw makeAbortOrStreamError(signal?.reason, response.status, options);
  }

  // Fallback for custom Fetch mocks that supply `arrayBuffer()` with `body: null` or `undefined`.
  if (response.body == null) {
    if (typeof response.arrayBuffer !== "function") {
      return "";
    }
    let abortReject: ((err: OAuthClientError) => void) | undefined;
    const onAbort = (): void => {
      abortReject?.(makeAbortOrStreamError(signal?.reason, response.status, options));
    };
    const abortPromise = new Promise<never>((_resolve, reject) => {
      abortReject = reject;
    });
    abortPromise.catch(() => {});
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      const ab = await Promise.race([response.arrayBuffer(), abortPromise]);
      if (ab.byteLength > maxBytes) {
        throw new OAuthClientError(
          "response_too_large",
          `Response body exceeded the ${maxBytes}-byte limit.`,
          { status: response.status, secrets },
        );
      }
      if (ab.byteLength === 0) return "";
      return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(ab));
    } catch (cause) {
      throw makeAbortOrStreamError(cause, response.status, options);
    } finally {
      signal?.removeEventListener("abort", onAbort);
    }
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  let abortReject: ((err: OAuthClientError) => void) | undefined;
  const abortPromise = new Promise<never>((_resolve, reject) => {
    abortReject = reject;
  });
  abortPromise.catch(() => {});

  const onAbort = (): void => {
    void reader.cancel().catch(() => {});
    abortReject?.(makeAbortOrStreamError(signal?.reason, response.status, options));
  };

  if (signal) {
    if (signal.aborted) {
      onAbort();
    } else {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  }

  try {
    while (true) {
      if (signal?.aborted) {
        await reader.cancel().catch(() => {});
        throw makeAbortOrStreamError(signal.reason, response.status, options);
      }
      const step = await Promise.race([reader.read(), abortPromise]);
      if (step.done) break;
      const chunk = step.value;
      if (chunk.byteLength === 0) continue;
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new OAuthClientError(
          "response_too_large",
          `Response body exceeded the ${maxBytes}-byte streaming limit.`,
          { status: response.status, secrets },
        );
      }
      chunks.push(chunk);
    }
  } catch (cause) {
    await reader.cancel().catch(() => {});
    throw makeAbortOrStreamError(cause, response.status, options);
  } finally {
    signal?.removeEventListener("abort", onAbort);
    try {
      reader.releaseLock();
    } catch {
      // Ignore already-released lock
    }
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(combined);
}

/**
 * Parses JSON while rejecting prototype-polluting keys (`__proto__`, `constructor`,
 * `prototype`) and enforcing an iterative nesting depth limit. Never attaches raw
 * V8 `SyntaxError` snippets to thrown errors so secret substrings cannot leak.
 */
export function parseSafeJson(
  raw: string,
  maxDepth = DEFAULT_MAX_JSON_DEPTH,
): unknown {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw, (key, value: unknown) => {
      if (key !== "" && FORBIDDEN_JSON_KEYS.has(key)) {
        throw new OAuthClientError(
          "invalid_parameter",
          `JSON payload contains forbidden property name "${key}".`,
        );
      }
      return value;
    });
  } catch (cause) {
    if (cause instanceof OAuthClientError) throw cause;
    throw new OAuthClientError("invalid_parameter", "Response body was not valid JSON.");
  }

  const stack: Array<{ readonly value: unknown; readonly depth: number }> = [
    { value: parsed, depth: 0 },
  ];
  while (stack.length > 0) {
    const item = stack.pop()!;
    if (item.depth > maxDepth) {
      throw new OAuthClientError(
        "invalid_parameter",
        `JSON payload nesting exceeds maximum depth (${maxDepth}).`,
      );
    }
    if (Array.isArray(item.value)) {
      for (let i = 0; i < item.value.length; i += 1) {
        stack.push({ value: item.value[i], depth: item.depth + 1 });
      }
    } else if (item.value !== null && typeof item.value === "object") {
      for (const [k, v] of Object.entries(item.value)) {
        if (FORBIDDEN_JSON_KEYS.has(k)) {
          throw new OAuthClientError(
            "invalid_parameter",
            `JSON payload contains forbidden property name "${k}".`,
          );
        }
        stack.push({ value: v, depth: item.depth + 1 });
      }
    }
  }

  return parsed;
}

export interface ParsedOAuthErrorBody {
  readonly oauthError?: string | undefined;
  readonly oauthErrorDescription?: string | undefined;
  readonly oauthErrorUri?: string | undefined;
}

/**
 * Parses an RFC 6749 §5.2 / RFC 7591 §3.2.2 error JSON body with fail-closed
 * secret redaction and bounded field truncation.
 */
export function parseOAuthErrorBody(
  rawBody: string,
  secrets?: readonly (string | null | undefined)[],
): ParsedOAuthErrorBody {
  if (rawBody.trim() === "") return {};
  try {
    const parsed = parseSafeJson(rawBody);
    if (!isPlainObject(parsed)) return {};
    const oauthError =
      typeof parsed.error === "string" && parsed.error.trim() !== ""
        ? redactAndTruncate(parsed.error, 64, secrets)
        : undefined;
    const oauthErrorDescription =
      typeof parsed.error_description === "string" && parsed.error_description.trim() !== ""
        ? redactAndTruncate(parsed.error_description, 240, secrets)
        : undefined;
    const oauthErrorUri =
      typeof parsed.error_uri === "string" &&
      parsed.error_uri.trim().startsWith("https://")
        ? redactAndTruncate(parsed.error_uri, 240, secrets)
        : undefined;
    return { oauthError, oauthErrorDescription, oauthErrorUri };
  } catch {
    return {};
  }
}

export function isAbortOrTimeoutError(error: unknown, externalSignal?: AbortSignal): boolean {
  if (externalSignal?.aborted) return true;
  if (
    error instanceof DOMException &&
    (error.name === "AbortError" || error.name === "TimeoutError")
  ) {
    return true;
  }
  if (error instanceof Error && (error.name === "AbortError" || error.name === "TimeoutError")) {
    return true;
  }
  return false;
}
