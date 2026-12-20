/**
 * Strict O(N) fail-closed secret redactor for OAuth 2.1 tokens, auth headers,
 * Paymos credentials, webhook signatures, and explicit secrets.
 *
 * Security invariants:
 * - Strictly linear-time O(N) character scanners with zero catastrophic regex backtracking.
 * - Multi-pass mapped decode views (raw + up to 6 bounded passes of percent-encoding,
 *   4-hex \uXXXX + surrogate pairs, 8-hex \UXXXXXXXX, braced \u{000...HEX}, \xXX, \/,
 *   escaped quotes, control escapes, and odd/even backslash runs) PLUS full-ANSI and
 *   bare-control mapped views on the unmodified input before applying spans in a single pass.
 * - Monotonic nextOscTerm / nextStTerm watermarks guarantee strict O(N) handling of
 *   7-bit and 8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, and 2-byte ESC sequences.
 * - Quote-parity tracking with English contractions/plural possessives (e.g. users'),
 *   double/triple JSON-escaped RFC 9110 challenges (\\\"), and raw-only newline reset.
 * - Aho-Corasick O(N) explicit secret matcher.
 * - Fails closed to "[REDACTED]" on deeply nested escape evasion (> 6 passes) or any
 *   residual sensitive span detected on post-check.
 */

export const REDACTED = "[REDACTED]" as const;
export const MIN_EXPLICIT_SECRET_LENGTH = 6;
export const MAX_DECODE_PASSES = 6;

export const CREDENTIAL_PREFIXES: readonly string[] = Object.freeze([
  "pk_live_",
  "pk_test_",
  "rk_live_",
  "rk_test_",
  "sk_live_",
  "sk_test_",
  "rs_live_",
  "rs_test_",
  "whsec_",
  "wgt_",
]);

export const OAUTH_SECRET_FIELD_NAMES: ReadonlySet<string> = new Set([
  "access_token",
  "refresh_token",
  "client_secret",
  "code_verifier",
  "id_token",
  "registration_access_token",
]);

export const CHALLENGE_PARAM_NAMES: ReadonlySet<string> = new Set([
  "realm",
  "charset",
  "error",
  "error_description",
  "error_uri",
  "scope",
]);

const MAX_CHALLENGE_PARAM_LEN = 17; // "error_description".length
const MAX_CHALLENGE_VALUE_LEN = 128;
const MAX_CONTROL_STRING_LEN = 4_096;
const MAX_ESC_NF_INTERMEDIATES = 16;
const MAX_OAUTH_FIELD_NAME_LEN = 25; // "registration_access_token".length
const REDACTED_UPPER = REDACTED.toUpperCase();

const CREDENTIAL_DELIMITERS = new Set([
  '"',
  "'",
  "`",
  "<",
  ">",
  ",",
  ";",
  "(",
  ")",
  "[",
  "]",
  "{",
  "}",
  "\\",
  "&",
]);

const AUTH_SEPARATORS = new Set([" ", "\t", "\n", "\r", "\x0b", "\x0c", "+"]);
const V1_WHITESPACE = new Set([" ", "\t", "\n", "\r", "\x0b", "\x0c"]);

const AUTH_PROSE_STOPWORDS = new Set([
  "authentication",
  "authorization",
  "basic",
  "bearer",
  "credentials",
  "credential",
  "token",
  "tokens",
  "header",
  "headers",
  "scheme",
  "signature",
  "signing",
  "secret",
  "verification",
  "digest",
  "validation",
  "setup",
  "mode",
  "access",
  "auth",
  "request",
  "payload",
  "mismatch",
  "missing",
  "invalid",
  "required",
  "failed",
  "error",
  "paymos",
  "expired",
  "revoked",
  "refreshed",
  "format",
  "type",
  "prefix",
  "length",
  "status",
]);

const OAUTH_FIELD_PLACEHOLDERS = new Set([
  "null",
  "undefined",
  "true",
  "false",
  "none",
  "missing",
  "required",
  "invalid",
  "expired",
  "revoked",
  "empty",
  "[redacted]",
]);

const CHALLENGE_VALUE_BAD_START = new Set([
  " ",
  "\t",
  "\n",
  "\r",
  ",",
  ";",
  ":",
  "}",
  "]",
  ")",
  '"',
  "'",
  "\\",
]);

const CHALLENGE_AFTER_CLOSE_OK = new Set([
  " ",
  "\t",
  "\n",
  "\r",
  ",",
  ";",
  ")",
  "]",
  "}",
  '"',
  "'",
  "<",
]);

const POSSESSIVE_AFTER_APOSTROPHE = new Set([
  " ",
  "\t",
  "\n",
  "\r",
  ":",
  ",",
  ".",
  ";",
  ")",
  "]",
  "}",
]);

const JSON_CONTROL_ESCAPES: Readonly<Record<string, string>> = Object.freeze({
  n: "\n",
  r: "\r",
  t: "\t",
  b: "\b",
  f: "\f",
});

interface MappedView {
  readonly text: string;
  readonly origStarts: readonly number[];
  readonly origEnds: readonly number[];
}

interface Span {
  readonly start: number;
  readonly end: number;
}

interface ControlStringWatermark {
  nextTerm: number;
  termEnd: number;
}

function isHexCode(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function hexValue(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

function isAsciiUpper(code: number): boolean {
  return code >= 0x41 && code <= 0x5a;
}

function isAsciiLower(code: number): boolean {
  return code >= 0x61 && code <= 0x7a;
}

function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function isAsciiAlpha(code: number): boolean {
  return isAsciiUpper(code) || isAsciiLower(code);
}

function isAsciiAlnum(code: number): boolean {
  return isAsciiAlpha(code) || isAsciiDigit(code);
}

function isAsciiSpace(code: number): boolean {
  return (
    code === 0x20 ||
    code === 0x09 ||
    code === 0x0a ||
    code === 0x0b ||
    code === 0x0c ||
    code === 0x0d
  );
}

function toAsciiLower(input: string): string {
  let out = "";
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

function startsWithAsciiCi(text: string, offset: number, targetLower: string): boolean {
  const tLen = targetLower.length;
  if (offset < 0 || offset + tLen > text.length) return false;
  for (let k = 0; k < tLen; k += 1) {
    let c = text.charCodeAt(offset + k);
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    if (c !== targetLower.charCodeAt(k)) return false;
  }
  return true;
}

function isDisallowedControlCode(code: number): boolean {
  return (
    code <= 0x1f ||
    (code >= 0x7f && code <= 0x9f) ||
    code === 0x2028 ||
    code === 0x2029
  );
}

function isLoneSurrogateAt(text: string, index: number): boolean {
  const code = text.charCodeAt(index);
  if (code >= 0xd800 && code <= 0xdbff) {
    if (index + 1 >= text.length) return true;
    const next = text.charCodeAt(index + 1);
    return next < 0xdc00 || next > 0xdfff;
  }
  if (code >= 0xdc00 && code <= 0xdfff) {
    if (index === 0) return true;
    const prev = text.charCodeAt(index - 1);
    return prev < 0xd800 || prev > 0xdbff;
  }
  return false;
}

/**
 * Returns `true` if `value` contains any unpaired UTF-16 surrogate code unit.
 */
export function containsLoneSurrogate(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return true;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Returns `true` if `value` contains C0 controls, DEL, C1 controls, or U+2028/U+2029.
 */
export function containsControlChar(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    if (isDisallowedControlCode(value.charCodeAt(i))) return true;
  }
  return false;
}

function needsControlScrub(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (isDisallowedControlCode(code)) return true;
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(text, i)) return true;
  }
  return false;
}

function isC1ControlStringIntroducer(code: number): boolean {
  return (
    code === 0x90 || // DCS
    code === 0x98 || // SOS
    code === 0x9d || // OSC
    code === 0x9e || // PM
    code === 0x9f // APC
  );
}

function is7BitStControlStringChar(ch: string): boolean {
  return ch === "P" || ch === "X" || ch === "^" || ch === "_";
}

function matchCsiTailEnd(text: string, start: number): number | null {
  const len = text.length;
  let j = start;
  while (j < len) {
    const c = text.charCodeAt(j);
    if (c >= 0x30 && c <= 0x3f) j += 1;
    else break;
  }
  while (j < len) {
    const c = text.charCodeAt(j);
    if (c >= 0x20 && c <= 0x2f) j += 1;
    else break;
  }
  if (j < len) {
    const c = text.charCodeAt(j);
    if (c >= 0x40 && c <= 0x7e) return j + 1;
  }
  return null;
}

/**
 * Strictly O(N) monotonic-watermark scanner for OSC (BEL | 7-bit ST | C1 ST)
 * and DCS/SOS/PM/APC (7-bit ST | C1 ST). Aborts on nested introducers, CR/LF,
 * or non-ST ESC so repeated unterminated introducers never cause O(N^2) rescanning.
 */
function scanControlStringTerminator(
  text: string,
  bodyStart: number,
  allowBel: boolean,
  wm: ControlStringWatermark,
): number {
  const len = text.length;
  if (bodyStart <= wm.nextTerm) {
    if (wm.termEnd >= 0) {
      if (wm.nextTerm - bodyStart <= MAX_CONTROL_STRING_LEN) {
        return wm.termEnd;
      }
      return -1;
    }
    if (bodyStart < wm.nextTerm) {
      return -1;
    }
  }

  let j = bodyStart;
  while (j < len) {
    const code = text.charCodeAt(j);
    if (code === 0x9c || (allowBel && code === 0x07)) {
      wm.nextTerm = j;
      wm.termEnd = j + 1;
      return j - bodyStart <= MAX_CONTROL_STRING_LEN ? j + 1 : -1;
    }
    if (code === 0x1b) {
      if (j + 1 < len && text.charCodeAt(j + 1) === 0x5c) {
        wm.nextTerm = j;
        wm.termEnd = j + 2;
        return j - bodyStart <= MAX_CONTROL_STRING_LEN ? j + 2 : -1;
      }
      wm.nextTerm = j;
      wm.termEnd = -1;
      return -1;
    }
    if (
      code === 0x0a ||
      code === 0x0d ||
      code === 0x9b ||
      isC1ControlStringIntroducer(code)
    ) {
      wm.nextTerm = j;
      wm.termEnd = -1;
      return -1;
    }
    j += 1;
  }

  wm.nextTerm = len;
  wm.termEnd = -1;
  return -1;
}

function matchNonControlStringEscEnd(
  text: string,
  i: number,
  consumeTwoByteEsc: boolean,
): number | null {
  const len = text.length;
  const code = text.charCodeAt(i);
  if (code === 0x9b) {
    return matchCsiTailEnd(text, i + 1);
  }
  if (code !== 0x1b || i + 1 >= len) return null;
  const next = text[i + 1]!;
  const nextCode = text.charCodeAt(i + 1);
  // 7-bit CSI (never swallow [REDACTED])
  if (next === "[") {
    if (text.startsWith(REDACTED, i + 1)) return null;
    return matchCsiTailEnd(text, i + 2);
  }
  // 7-bit control-string introducers & ST are handled separately by the caller
  if (next === "]" || next === "\\" || is7BitStControlStringChar(next)) {
    return null;
  }
  // ECMA-48 nF ESC: ESC [0x20..0x2F]+ [0x30..0x7E] (e.g. \x1b(B, \x1b)0)
  if (nextCode >= 0x20 && nextCode <= 0x2f) {
    let j = i + 1;
    const limit = Math.min(len, i + 1 + MAX_ESC_NF_INTERMEDIATES);
    while (j < limit) {
      const c = text.charCodeAt(j);
      if (c >= 0x20 && c <= 0x2f) j += 1;
      else break;
    }
    if (j > i + 1 && j < len) {
      const finalCode = text.charCodeAt(j);
      if (finalCode >= 0x30 && finalCode <= 0x7e) {
        return j + 1;
      }
    }
    return null;
  }
  // 2-byte ECMA-48 ESC sequence (Fp/Fe/Fs: ESC [0x30..0x7E], e.g. \x1b=, \x1b>, \x1b7, \x1bM)
  if (consumeTwoByteEsc && nextCode >= 0x30 && nextCode <= 0x7e) {
    return i + 2;
  }
  return null;
}

function matchEscOrC1SequenceEnd(
  text: string,
  i: number,
  oscWm: ControlStringWatermark,
  stWm: ControlStringWatermark,
  consumeTwoByteEsc = true,
): number | null {
  const len = text.length;
  const code = text.charCodeAt(i);

  // 8-bit C1 CSI
  if (code === 0x9b) {
    return matchCsiTailEnd(text, i + 1);
  }
  // 8-bit C1 OSC
  if (code === 0x9d) {
    const end = scanControlStringTerminator(text, i + 1, true, oscWm);
    return end >= 0 ? end : null;
  }
  // 8-bit C1 DCS / SOS / PM / APC
  if (isC1ControlStringIntroducer(code)) {
    const end = scanControlStringTerminator(text, i + 1, false, stWm);
    return end >= 0 ? end : null;
  }
  if (code !== 0x1b || i + 1 >= len) {
    return null;
  }

  const next = text[i + 1]!;
  // 7-bit OSC
  if (next === "]") {
    const end = scanControlStringTerminator(text, i + 2, true, oscWm);
    return end >= 0 ? end : null;
  }
  // 7-bit DCS / SOS / PM / APC
  if (is7BitStControlStringChar(next)) {
    const end = scanControlStringTerminator(text, i + 2, false, stWm);
    return end >= 0 ? end : null;
  }
  // 7-bit ST (\x1b\\)
  if (next === "\\") {
    return i + 2;
  }
  return matchNonControlStringEscEnd(text, i, consumeTwoByteEsc);
}

function is7BitControlStringIntroducerAt(text: string, i: number): boolean {
  if (text.charCodeAt(i) !== 0x1b || i + 1 >= text.length) return false;
  const next = text[i + 1]!;
  return next === "]" || is7BitStControlStringChar(next);
}

/**
 * Strips 7-bit and 8-bit ANSI CSI, OSC, DCS/SOS/PM/APC, nF ESC, 2-byte ESC,
 * lone UTF-16 surrogates, and C0/DEL/C1 controls in strict O(N) time.
 * Unterminated control strings strip only their 2-byte/1-byte introducer so
 * trailing text is never swallowed and introducer chars (e.g. P/X/_) never glue
 * onto following secrets.
 */
export function scrubControlChars(text: string | null | undefined): string {
  if (typeof text !== "string" || text.length === 0) return "";
  const len = text.length;
  const out: string[] = [];
  const oscWm: ControlStringWatermark = { nextTerm: -1, termEnd: -1 };
  const stWm: ControlStringWatermark = { nextTerm: -1, termEnd: -1 };

  let i = 0;
  while (i < len) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(text, i)) {
      i += 1;
      continue;
    }
    if (code === 0x1b || code === 0x9b || isC1ControlStringIntroducer(code)) {
      const seqEnd = matchEscOrC1SequenceEnd(text, i, oscWm, stWm);
      if (seqEnd !== null) {
        i = seqEnd;
      } else if (is7BitControlStringIntroducerAt(text, i)) {
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }
    if (
      code === 0x0d ||
      code === 0x0a ||
      code === 0x09 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      out.push(" ");
    } else if (!isDisallowedControlCode(code)) {
      out.push(text[i]!);
    }
    i += 1;
  }
  return out.join("");
}

type ScrubMode =
  | "full"
  | "preserve-control-string-body"
  | "full-bare-esc"
  | "csi-nf-bare-esc"
  | "bare-controls";

function scrubMappedView(view: MappedView, mode: ScrubMode): MappedView | null {
  const s = view.text;
  if (!needsControlScrub(s)) return null;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const len = s.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];
  const oscWm: ControlStringWatermark = { nextTerm: -1, termEnd: -1 };
  const stWm: ControlStringWatermark = { nextTerm: -1, termEnd: -1 };
  const consumeTwoByteEsc = mode === "full" || mode === "preserve-control-string-body";

  let i = 0;
  while (i < len) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(s, i)) {
      i += 1;
      continue;
    }
    if (mode === "full" || mode === "full-bare-esc") {
      if (code === 0x1b || code === 0x9b || isC1ControlStringIntroducer(code)) {
        const seqEnd = matchEscOrC1SequenceEnd(s, i, oscWm, stWm, consumeTwoByteEsc);
        if (seqEnd !== null) {
          i = seqEnd;
        } else if (is7BitControlStringIntroducerAt(s, i)) {
          i += 2;
        } else {
          i += 1;
        }
        continue;
      }
    } else if (mode === "preserve-control-string-body" || mode === "csi-nf-bare-esc") {
      // Strip 7-bit/C1 control-string introducers & ST without swallowing body bytes,
      // while STILL stripping CSI (\x1b[..., \x9b...), nF ESC (\x1b(B), and (when
      // consumeTwoByteEsc is true) 2-byte ESC (\x1b=) inside the preserved body.
      if (code === 0x1b) {
        if (i + 1 < len) {
          const n = s[i + 1]!;
          if (n === "]" || n === "\\" || is7BitStControlStringChar(n)) {
            i += 2;
            continue;
          }
        }
        const escEnd = matchNonControlStringEscEnd(s, i, consumeTwoByteEsc);
        i = escEnd !== null ? escEnd : i + 1;
        continue;
      }
      if (code === 0x9b) {
        const csiEnd = matchCsiTailEnd(s, i + 1);
        i = csiEnd !== null ? csiEnd : i + 1;
        continue;
      }
      if (isC1ControlStringIntroducer(code) || code === 0x9c) {
        i += 1;
        continue;
      }
    } else if (code === 0x1b) {
      // Bare-controls view: strip only 2-byte control-string introducers/ST or bare ESC,
      // never consuming printable letters after a bare ESC (e.g. "\x1bsk\x00_test_SECRET").
      if (i + 1 < len) {
        const n = s[i + 1]!;
        if (n === "]" || n === "\\" || is7BitStControlStringChar(n)) {
          i += 2;
          continue;
        }
      }
      i += 1;
      continue;
    }
    if (
      code === 0x0d ||
      code === 0x0a ||
      code === 0x09 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      outChars.push(" ");
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i]!);
    } else if (!isDisallowedControlCode(code)) {
      outChars.push(s[i]!);
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i]!);
    }
    i += 1;
  }

  const scrubbedText = outChars.join("");
  if (scrubbedText === s) return null;
  return { text: scrubbedText, origStarts: outStarts, origEnds: outEnds };
}

function hasEscOrC1Introducer(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0x1b || code === 0x9b || isC1ControlStringIntroducer(code)) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Multi-pass O(N) escape decoder with exact original-offset span mapping
// ---------------------------------------------------------------------------

function isValidPercentAt(s: string, i: number): boolean {
  return (
    i + 2 < s.length &&
    s.charCodeAt(i) === 0x25 &&
    isHexCode(s.charCodeAt(i + 1)) &&
    isHexCode(s.charCodeAt(i + 2))
  );
}

function isNHexAt(s: string, start: number, count: number): boolean {
  if (start + count > s.length) return false;
  for (let k = start; k < start + count; k += 1) {
    if (!isHexCode(s.charCodeAt(k))) return false;
  }
  return true;
}

function parseBracedUnicode(s: string, braceIdx: number): { closeBrace: number; cp: number } | null {
  const len = s.length;
  if (braceIdx >= len || s.charCodeAt(braceIdx) !== 0x7b) return null;
  let p = braceIdx + 1;
  let sawZero = false;
  while (p < len && s.charCodeAt(p) === 0x30) {
    sawZero = true;
    p += 1;
  }
  const sigStart = p;
  let sigDigits = 0;
  while (p < len && sigDigits < 6 && isHexCode(s.charCodeAt(p))) {
    p += 1;
    sigDigits += 1;
  }
  if ((!sawZero && sigDigits === 0) || p >= len || s.charCodeAt(p) !== 0x7d) {
    return null;
  }
  const cp = sigDigits === 0 ? 0 : Number.parseInt(s.slice(sigStart, p), 16);
  if (cp > 0x10ffff) return null;
  return { closeBrace: p, cp };
}

function parse8HexUnicode(s: string, start: number): number | null {
  if (!isNHexAt(s, start, 8)) return null;
  const cp = Number.parseInt(s.slice(start, start + 8), 16);
  if (cp > 0x10ffff) return null;
  return cp;
}

function isNonQuoteEscapeTargetAt(s: string, pos: number): boolean {
  if (pos >= s.length) return false;
  const ch = s[pos]!;
  return (
    ch === "/" ||
    Object.prototype.hasOwnProperty.call(JSON_CONTROL_ESCAPES, ch) ||
    ((ch === "x" || ch === "X") && isNHexAt(s, pos + 1, 2)) ||
    (ch === "U" && parse8HexUnicode(s, pos + 1) !== null) ||
    ((ch === "u" || ch === "U") &&
      (isNHexAt(s, pos + 1, 4) || parseBracedUnicode(s, pos + 1) !== null))
  );
}

function hasDecodableEscape(s: string): boolean {
  const len = s.length;
  let i = 0;
  while (i < len) {
    const ch = s[i]!;
    if (ch === "%" && isValidPercentAt(s, i)) return true;
    if (ch === "\\") {
      let runEnd = i + 1;
      while (runEnd < len && s.charCodeAt(runEnd) === 0x5c) runEnd += 1;
      if (runEnd < len) {
        const after = s[runEnd]!;
        if (after === '"' || after === "'") {
          if ((runEnd - i) % 2 === 1) return true;
          i = runEnd + 1;
          continue;
        }
        if (isNonQuoteEscapeTargetAt(s, runEnd)) return true;
      }
      i = runEnd;
      continue;
    }
    i += 1;
  }
  return false;
}

function emitCodePoint(
  cp: number,
  spanStart: number,
  spanEnd: number,
  outChars: string[],
  outStarts: number[],
  outEnds: number[],
): void {
  const emitted =
    cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)
      ? "\ufffd"
      : String.fromCodePoint(cp);
  for (let k = 0; k < emitted.length; k += 1) {
    outChars.push(emitted[k]!);
    outStarts.push(spanStart);
    outEnds.push(spanEnd);
  }
}

function decodeOneMappedPass(view: MappedView): { view: MappedView; changed: boolean } {
  const s = view.text;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const len = s.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];
  let changed = false;
  let i = 0;

  while (i < len) {
    const ch = s[i]!;

    // 1. Contiguous backslash runs (handles double/triple JSON escapes + even runs before quotes)
    if (ch === "\\") {
      let runEnd = i + 1;
      while (runEnd < len && s.charCodeAt(runEnd) === 0x5c) runEnd += 1;
      const runLen = runEnd - i;
      const after = runEnd < len ? s[runEnd]! : "";

      if (after === '"' || after === "'") {
        if (runLen % 2 === 1) {
          const pairs = Math.floor(runLen / 2);
          for (let pairIdx = 0; pairIdx < pairs; pairIdx += 1) {
            const p0 = i + 2 * pairIdx;
            outChars.push("\\");
            outStarts.push(inStarts[p0]!);
            outEnds.push(inEnds[p0 + 1]!);
          }
          outChars.push(after);
          outStarts.push(inStarts[runEnd - 1]!);
          outEnds.push(inEnds[runEnd]!);
          changed = true;
          i = runEnd + 1;
          continue;
        }
        for (let j = i; j < runEnd; j += 1) {
          outChars.push("\\");
          outStarts.push(inStarts[j]!);
          outEnds.push(inEnds[j]!);
        }
        i = runEnd;
        continue;
      }

      if (runLen >= 2) {
        if (isNonQuoteEscapeTargetAt(s, runEnd)) {
          const pairs = Math.floor(runLen / 2);
          for (let pairIdx = 0; pairIdx < pairs; pairIdx += 1) {
            const p0 = i + 2 * pairIdx;
            outChars.push("\\");
            outStarts.push(inStarts[p0]!);
            outEnds.push(inEnds[p0 + 1]!);
          }
          changed = true;
          i = i + 2 * pairs;
          continue;
        }
        for (let j = i; j < runEnd; j += 1) {
          outChars.push("\\");
          outStarts.push(inStarts[j]!);
          outEnds.push(inEnds[j]!);
        }
        i = runEnd;
        continue;
      }
    }

    // 2. Braced Unicode escape \u{000...HEX}
    if (ch === "\\" && i + 1 < len && (s[i + 1] === "u" || s[i + 1] === "U")) {
      const braced = parseBracedUnicode(s, i + 2);
      if (braced !== null) {
        emitCodePoint(
          braced.cp,
          inStarts[i]!,
          inEnds[braced.closeBrace]!,
          outChars,
          outStarts,
          outEnds,
        );
        changed = true;
        i = braced.closeBrace + 1;
        continue;
      }
    }

    // 3a. 8-hex Unicode escape \UXXXXXXXX (decoded BEFORE 4-hex \uXXXX)
    if (ch === "\\" && i + 1 < len && s[i + 1] === "U") {
      const cp8 = parse8HexUnicode(s, i + 2);
      if (cp8 !== null) {
        emitCodePoint(cp8, inStarts[i]!, inEnds[i + 9]!, outChars, outStarts, outEnds);
        changed = true;
        i += 10;
        continue;
      }
    }

    // 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
    if (
      ch === "\\" &&
      i + 1 < len &&
      (s[i + 1] === "u" || s[i + 1] === "U") &&
      isNHexAt(s, i + 2, 4)
    ) {
      const codeUnit = Number.parseInt(s.slice(i + 2, i + 6), 16);
      if (
        codeUnit >= 0xd800 &&
        codeUnit <= 0xdbff &&
        i + 11 < len &&
        s[i + 6] === "\\" &&
        (s[i + 7] === "u" || s[i + 7] === "U") &&
        isNHexAt(s, i + 8, 4)
      ) {
        const lowUnit = Number.parseInt(s.slice(i + 8, i + 12), 16);
        if (lowUnit >= 0xdc00 && lowUnit <= 0xdfff) {
          const combined = 0x10000 + ((codeUnit - 0xd800) << 10) + (lowUnit - 0xdc00);
          emitCodePoint(combined, inStarts[i]!, inEnds[i + 11]!, outChars, outStarts, outEnds);
          changed = true;
          i += 12;
          continue;
        }
      }
      emitCodePoint(codeUnit, inStarts[i]!, inEnds[i + 5]!, outChars, outStarts, outEnds);
      changed = true;
      i += 6;
      continue;
    }

    // 4. 2-hex escape \xXX
    if (
      ch === "\\" &&
      i + 1 < len &&
      (s[i + 1] === "x" || s[i + 1] === "X") &&
      isNHexAt(s, i + 2, 2)
    ) {
      const cp = Number.parseInt(s.slice(i + 2, i + 4), 16);
      outChars.push(String.fromCharCode(cp));
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i + 3]!);
      changed = true;
      i += 4;
      continue;
    }

    // 5. JSON escaped slash \/, escaped quotes, and single-char control escapes
    if (ch === "\\" && i + 1 < len) {
      const nxt = s[i + 1]!;
      if (nxt === "/" || nxt === '"' || nxt === "'") {
        outChars.push(nxt);
        outStarts.push(inStarts[i]!);
        outEnds.push(inEnds[i + 1]!);
        changed = true;
        i += 2;
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(JSON_CONTROL_ESCAPES, nxt)) {
        outChars.push(JSON_CONTROL_ESCAPES[nxt]!);
        outStarts.push(inStarts[i]!);
        outEnds.push(inEnds[i + 1]!);
        changed = true;
        i += 2;
        continue;
      }
    }

    // 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 byte sequence)
    if (ch === "%" && isValidPercentAt(s, i)) {
      const byteVal = (hexValue(s.charCodeAt(i + 1)) << 4) | hexValue(s.charCodeAt(i + 2));
      if (byteVal < 0x80) {
        outChars.push(String.fromCharCode(byteVal));
        outStarts.push(inStarts[i]!);
        outEnds.push(inEnds[i + 2]!);
        changed = true;
        i += 3;
      } else {
        const runStart = i;
        const bytes: number[] = [];
        while (i < len && isValidPercentAt(s, i)) {
          const b = (hexValue(s.charCodeAt(i + 1)) << 4) | hexValue(s.charCodeAt(i + 2));
          if (b < 0x80) break;
          bytes.push(b);
          i += 3;
        }
        const decodedRun = new TextDecoder("utf-8", { fatal: false }).decode(
          Uint8Array.from(bytes),
        );
        const spanStart = inStarts[runStart]!;
        const spanEnd = inEnds[i - 1]!;
        for (let k = 0; k < decodedRun.length; k += 1) {
          outChars.push(decodedRun[k]!);
          outStarts.push(spanStart);
          outEnds.push(spanEnd);
        }
        changed = true;
      }
      continue;
    }

    outChars.push(ch);
    outStarts.push(inStarts[i]!);
    outEnds.push(inEnds[i]!);
    i += 1;
  }

  return {
    view: { text: outChars.join(""), origStarts: outStarts, origEnds: outEnds },
    changed,
  };
}

function appendWithControlScrub(views: MappedView[], view: MappedView): void {
  const seen = new Set<string>([view.text]);
  views.push(view);
  const tryAppend = (mode: ScrubMode): void => {
    const candidate = scrubMappedView(view, mode);
    if (candidate !== null && !seen.has(candidate.text)) {
      seen.add(candidate.text);
      views.push(candidate);
    }
  };
  tryAppend("full");
  if (hasEscOrC1Introducer(view.text)) {
    tryAppend("preserve-control-string-body");
    tryAppend("full-bare-esc");
    tryAppend("csi-nf-bare-esc");
    tryAppend("bare-controls");
  }
}

function buildMappedViews(text: string): { views: MappedView[]; exceededDepth: boolean } {
  const len = text.length;
  const origStarts = new Array<number>(len);
  const origEnds = new Array<number>(len);
  for (let i = 0; i < len; i += 1) {
    origStarts[i] = i;
    origEnds[i] = i + 1;
  }
  const initial: MappedView = { text, origStarts, origEnds };
  const views: MappedView[] = [];
  appendWithControlScrub(views, initial);

  if (!text.includes("\\") && !text.includes("%")) {
    return { views, exceededDepth: false };
  }

  let current = initial;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    if (!hasDecodableEscape(current.text)) {
      return { views, exceededDepth: false };
    }
    const decoded = decodeOneMappedPass(current);
    if (!decoded.changed || decoded.view.text === current.text) {
      return { views, exceededDepth: false };
    }
    appendWithControlScrub(views, decoded.view);
    current = decoded.view;
  }

  if (hasDecodableEscape(current.text)) {
    const probe = decodeOneMappedPass(current);
    if (probe.changed && probe.view.text !== current.text) {
      return { views, exceededDepth: true };
    }
  }

  return { views, exceededDepth: false };
}

// ---------------------------------------------------------------------------
// O(N) Aho-Corasick explicit secret matcher
// ---------------------------------------------------------------------------

interface AhoNode {
  readonly next: Map<number, number>;
  fail: number;
  maxMatchLen: number;
}

class AhoCorasickMatcher {
  private readonly nodes: AhoNode[] = [{ next: new Map(), fail: 0, maxMatchLen: 0 }];

  constructor(patterns: readonly string[]) {
    for (const pattern of patterns) {
      if (pattern.length === 0) continue;
      let state = 0;
      for (let i = 0; i < pattern.length; i += 1) {
        const code = pattern.charCodeAt(i);
        const node = this.nodes[state]!;
        let nxt = node.next.get(code);
        if (nxt === undefined) {
          nxt = this.nodes.length;
          node.next.set(code, nxt);
          this.nodes.push({ next: new Map(), fail: 0, maxMatchLen: 0 });
        }
        state = nxt;
      }
      const endNode = this.nodes[state]!;
      if (pattern.length > endNode.maxMatchLen) {
        endNode.maxMatchLen = pattern.length;
      }
    }

    // BFS to build failure links and propagate maxMatchLen (mathematically lossless under span merge).
    const queue: number[] = [];
    for (const child of this.nodes[0]!.next.values()) {
      this.nodes[child]!.fail = 0;
      queue.push(child);
    }
    let head = 0;
    while (head < queue.length) {
      const current = queue[head]!;
      head += 1;
      const curNode = this.nodes[current]!;
      for (const [code, child] of curNode.next.entries()) {
        let f = curNode.fail;
        while (f !== 0 && !this.nodes[f]!.next.has(code)) {
          f = this.nodes[f]!.fail;
        }
        const failTarget = this.nodes[f]!.next.get(code) ?? 0;
        const childNode = this.nodes[child]!;
        childNode.fail = failTarget;
        const failMatchLen = this.nodes[failTarget]!.maxMatchLen;
        if (failMatchLen > childNode.maxMatchLen) {
          childNode.maxMatchLen = failMatchLen;
        }
        queue.push(child);
      }
    }
  }

  collectSpans(view: MappedView, outSpans: Span[]): void {
    if (this.nodes.length <= 1) return;
    const s = view.text;
    const os = view.origStarts;
    const oe = view.origEnds;
    let state = 0;
    for (let i = 0; i < s.length; i += 1) {
      const code = s.charCodeAt(i);
      while (state !== 0 && !this.nodes[state]!.next.has(code)) {
        state = this.nodes[state]!.fail;
      }
      state = this.nodes[state]!.next.get(code) ?? 0;
      const matchLen = this.nodes[state]!.maxMatchLen;
      if (matchLen > 0) {
        const startIdx = i - matchLen + 1;
        outSpans.push({ start: os[startIdx]!, end: oe[i]! });
      }
    }
  }
}

function safePercentEncodeAll(value: string): string | null {
  if (containsLoneSurrogate(value)) return null;
  try {
    return encodeURIComponent(value).replace(
      /[!'()*]/g,
      (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  } catch {
    return null;
  }
}

function expandExplicitSecrets(
  secrets: readonly (string | null | undefined)[] | undefined,
): string[] {
  if (!secrets || secrets.length === 0) return [];
  const variants = new Set<string>();

  const add = (candidate: string | null | undefined): void => {
    if (!candidate || candidate.length < MIN_EXPLICIT_SECRET_LENGTH) return;
    if (REDACTED_UPPER.includes(candidate.toUpperCase())) return;
    variants.add(candidate);
  };

  const expandOne = (base: string): void => {
    if (
      base.length < MIN_EXPLICIT_SECRET_LENGTH ||
      REDACTED_UPPER.includes(base.toUpperCase())
    ) {
      return;
    }
    add(base);
    if (!containsLoneSurrogate(base)) {
      try {
        const jsonEscaped = JSON.stringify(base).slice(1, -1);
        add(jsonEscaped);
        if (jsonEscaped.includes("/")) {
          add(jsonEscaped.replaceAll("/", "\\/"));
        }
      } catch {
        // Ignore unserializable strings
      }
    }
    if (base.includes("/")) {
      add(base.replaceAll("/", "\\/"));
    }
    const pct = safePercentEncodeAll(base);
    if (pct !== null) {
      add(pct);
      add(toAsciiLower(pct));
      const dblPct = safePercentEncodeAll(pct);
      if (dblPct !== null) add(dblPct);
    }
  };

  for (const item of secrets) {
    if (typeof item !== "string" || item.length === 0) continue;
    expandOne(item);
    const trimmed = item.trim();
    if (trimmed !== item) expandOne(trimmed);
    if (containsControlChar(item) || containsLoneSurrogate(item)) {
      const scrubbed = scrubControlChars(item);
      if (scrubbed.length > 0) {
        expandOne(scrubbed);
        const scrubbedTrimmed = scrubbed.trim();
        if (scrubbedTrimmed !== scrubbed) expandOne(scrubbedTrimmed);
      }
    }
  }

  return [...variants];
}

// ---------------------------------------------------------------------------
// Linear-time span scanners (executed uniformly over EVERY mapped view)
// ---------------------------------------------------------------------------

function hasLeftBoundary(
  s: string,
  os: readonly number[],
  oe: readonly number[],
  i: number,
  allowUnderscore: boolean,
): boolean {
  if (i === 0) return true;
  // Stripped ANSI/control/surrogate gap guarantees a boundary even if preceding text is alphanumeric.
  if (os[i]! > oe[i - 1]!) return true;
  const prevCode = s.charCodeAt(i - 1);
  if (isAsciiAlnum(prevCode)) return false;
  if (!allowUnderscore && prevCode === 0x5f) return false;
  return true;
}

function isCredentialBodyChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  if (code <= 0x20 || code >= 0x7f) return false;
  return !CREDENTIAL_DELIMITERS.has(ch);
}

function isBasicTokenChar(code: number): boolean {
  return (
    isAsciiAlnum(code) ||
    code === 0x2b || // +
    code === 0x2f || // /
    code === 0x3d || // =
    code === 0x3a || // :
    code === 0x2d || // -
    code === 0x5f // _
  );
}

function isRedactedPlaceholderToken(token: string): boolean {
  return token === REDACTED || token === `${REDACTED}.`;
}

function isAuthProseWord(token: string): boolean {
  if (token.length === 0) return false;
  let allLower = true;
  let allUpper = true;
  let isTitle = isAsciiUpper(token.charCodeAt(0));
  for (let i = 0; i < token.length; i += 1) {
    const code = token.charCodeAt(i);
    if (!isAsciiAlpha(code)) return false;
    if (isAsciiUpper(code)) {
      allLower = false;
      if (i > 0) isTitle = false;
    } else {
      allUpper = false;
    }
  }
  if (allLower || allUpper || isTitle) {
    return AUTH_PROSE_STOPWORDS.has(toAsciiLower(token));
  }
  return false;
}

function looksLikeBearerToken(token: string): boolean {
  if (token.length < 4 || isRedactedPlaceholderToken(token) || isAuthProseWord(token)) {
    return false;
  }
  if (token.length >= 6) return true;
  for (let i = 0; i < token.length; i += 1) {
    if (!isAsciiLower(token.charCodeAt(i))) return true;
  }
  return false;
}

function looksLikeBasicToken(token: string): boolean {
  if (token.length < 4 || isRedactedPlaceholderToken(token) || isAuthProseWord(token)) {
    return false;
  }
  let hasUpper = false;
  let hasLower = false;
  let hasSpecial = false;
  for (let i = 0; i < token.length; i += 1) {
    const code = token.charCodeAt(i);
    if (isAsciiUpper(code)) hasUpper = true;
    else if (isAsciiLower(code)) hasLower = true;
    else if (
      isAsciiDigit(code) ||
      code === 0x2b ||
      code === 0x2f ||
      code === 0x3d ||
      code === 0x3a ||
      code === 0x2d ||
      code === 0x5f
    ) {
      hasSpecial = true;
    } else {
      return false;
    }
  }
  if (token.length >= 8) return true;
  return (hasUpper && hasLower) || hasSpecial;
}

function matchAuthSchemeAt(
  s: string,
  offset: number,
): { readonly scheme: "bearer" | "basic" | "token" | "hmac"; readonly len: number } | null {
  const c0 = s[offset];
  if (c0 === "b" || c0 === "B") {
    if (startsWithAsciiCi(s, offset, "bearer")) return { scheme: "bearer", len: 6 };
    if (startsWithAsciiCi(s, offset, "basic")) return { scheme: "basic", len: 5 };
    return null;
  }
  if (c0 === "t" || c0 === "T") {
    if (startsWithAsciiCi(s, offset, "token")) return { scheme: "token", len: 5 };
    return null;
  }
  if (c0 === "h" || c0 === "H") {
    if (startsWithAsciiCi(s, offset, "hmac-sha256")) return { scheme: "hmac", len: 11 };
    return null;
  }
  return null;
}

function isAdjacentAuthScheme(s: string, pos: number, len: number): boolean {
  const matched = matchAuthSchemeAt(s, pos);
  if (matched === null) return false;
  const after = pos + matched.len;
  if (after >= len) return true;
  const ch = s[after]!;
  return AUTH_SEPARATORS.has(ch) || ch === ":" || !isCredentialBodyChar(ch);
}

const SINGLE_CHAR_CONTRACTIONS: ReadonlySet<string> = new Set(["s", "t", "d", "m"]);
const TWO_CHAR_CONTRACTIONS: ReadonlySet<string> = new Set(["re", "ve", "ll"]);
const I_CONTRACTIONS: ReadonlySet<string> = new Set(["m", "d", "ll", "ve"]);

function isEnglishApostrophe(s: string, idx: number, len: number, sqOpen: boolean): boolean {
  if (idx <= 0 || !isAsciiAlpha(s.charCodeAt(idx - 1))) return false;

  let preStart = idx - 1;
  while (preStart > 0 && isAsciiAlpha(s.charCodeAt(preStart - 1))) {
    preStart -= 1;
  }
  const preLen = idx - preStart;

  if (idx + 1 < len && isAsciiAlpha(s.charCodeAt(idx + 1))) {
    // Scan contiguous ASCII suffix (at most 6 chars; any longer alpha run cannot be a contraction).
    let sufEnd = idx + 1;
    while (sufEnd < len && sufEnd - (idx + 1) <= 6 && isAsciiAlpha(s.charCodeAt(sufEnd))) {
      sufEnd += 1;
    }
    const sufLen = sufEnd - (idx + 1);
    if (sufLen > 5) return false;

    const suf = s.slice(idx + 1, sufEnd);
    const sufLower = toAsciiLower(suf);
    let preAllUpper = true;
    for (let k = preStart; k < idx; k += 1) {
      if (!isAsciiUpper(s.charCodeAt(k))) {
        preAllUpper = false;
        break;
      }
    }
    const sufAllLower = suf === sufLower;
    const sufAllUpper = suf === suf.toUpperCase();
    if (!sufAllLower && !(preAllUpper && sufAllUpper)) {
      return false;
    }

    if (preLen === 1) {
      const preChar = s[preStart]!;
      if (preChar === "I" || preChar === "i") {
        return I_CONTRACTIONS.has(sufLower);
      }
      if (preChar === "o" || preChar === "O") {
        return sufLower === "clock";
      }
      // Reject single-letter string prefixes such as E'Auth, b'hdr, a'hdr.
      return false;
    }

    if (sufLen === 1) return SINGLE_CHAR_CONTRACTIONS.has(sufLower);
    if (sufLen === 2) return TWO_CHAR_CONTRACTIONS.has(sufLower);
    return false;
  }

  // Plural possessive (e.g. users', merchants'): require >=2-letter word ending in s/S when not inside '...'.
  const prevChar = s[idx - 1]!;
  if (
    !sqOpen &&
    preLen >= 2 &&
    (prevChar === "s" || prevChar === "S") &&
    (idx + 1 >= len || POSSESSIVE_AFTER_APOSTROPHE.has(s[idx + 1]!))
  ) {
    return true;
  }
  return false;
}

interface QuoteParityState {
  dqOpen: boolean;
  dqOrigLen: number;
  sqOpen: boolean;
  sqOrigLen: number;
  outerQuote: '"' | "'" | null;
}

function isRfc9110ChallengeParamAt(
  view: MappedView,
  schemeStart: number,
  tokStart: number,
  coreEnd: number,
  len: number,
  parity: QuoteParityState,
): boolean {
  const s = view.text;
  const os = view.origStarts;
  const oe = view.origEnds;

  const limit = Math.min(coreEnd, tokStart + MAX_CHALLENGE_PARAM_LEN + 1);
  let eqIdx = -1;
  for (let k = tokStart; k < limit; k += 1) {
    if (s.charCodeAt(k) === 0x3d) {
      eqIdx = k;
      break;
    }
  }
  if (eqIdx <= tokStart) return false;
  if (eqIdx + 1 < len && s.charCodeAt(eqIdx + 1) === 0x3d) return false;
  if (!CHALLENGE_PARAM_NAMES.has(toAsciiLower(s.slice(tokStart, eqIdx)))) return false;

  // Unquoted challenge parameter value (e.g. Basic realm=Paymos)
  if (eqIdx + 1 < coreEnd) return true;

  if (coreEnd >= len) return false;

  const ch = s[coreEnd]!;
  let escapedQuote = false;
  let escBsCount = 0;
  let decodedInnerQuote = false;
  let enclosingOrigLen = 0;
  let quoteChar = "";
  let valStart = -1;

  if (ch === "\\") {
    const bsLimit = Math.min(len, coreEnd + 16);
    let bsEnd = coreEnd + 1;
    while (bsEnd < bsLimit && s.charCodeAt(bsEnd) === 0x5c) bsEnd += 1;
    escBsCount = bsEnd - coreEnd;
    if (escBsCount % 2 === 1 && bsEnd < len && (s[bsEnd] === '"' || s[bsEnd] === "'")) {
      quoteChar = s[bsEnd]!;
      escapedQuote = true;
      valStart = bsEnd + 1;
    } else {
      return false;
    }
  } else if (ch === '"' || ch === "'") {
    quoteChar = ch;
    const qOrigLen = oe[coreEnd]! - os[coreEnd]!;
    const sameQuoteOpen = quoteChar === '"' ? parity.dqOpen : parity.sqOpen;
    enclosingOrigLen = quoteChar === '"' ? parity.dqOrigLen : parity.sqOrigLen;

    if (sameQuoteOpen) {
      if (qOrigLen <= enclosingOrigLen) return false;
      decodedInnerQuote = true;
    } else if (schemeStart > 0 && s[schemeStart - 1] === quoteChar && qOrigLen === 1) {
      return false;
    }
    valStart = coreEnd + 1;
  } else {
    return false;
  }

  if (valStart >= len || CHALLENGE_VALUE_BAD_START.has(s[valStart]!)) return false;

  const scanLimit = Math.min(len, valStart + MAX_CHALLENGE_VALUE_LEN);
  let p = valStart;
  let foundClose = -1;
  let afterClose = -1;

  while (p < scanLimit) {
    const c = s[p]!;
    const code = c.charCodeAt(0);
    if (code <= 0x1f || code >= 0x7f || c === "{" || c === "}" || c === "[" || c === "]") {
      return false;
    }
    if (escapedQuote) {
      if (c === quoteChar) return false;
      if (c === "\\") {
        const rLimit = Math.min(len, p + 16);
        let rEnd = p + 1;
        while (rEnd < rLimit && s.charCodeAt(rEnd) === 0x5c) rEnd += 1;
        const rLen = rEnd - p;
        if (rEnd < len && s[rEnd] === quoteChar) {
          if (rLen === escBsCount) {
            foundClose = p;
            afterClose = rEnd + 1;
            break;
          }
          if (rLen < escBsCount && rLen % 2 === 1) return false;
          p = rEnd + (rLen % 2 === 1 ? 1 : 0);
          continue;
        }
        p = rEnd + (rLen % 2 === 1 && rEnd < len ? 1 : 0);
        continue;
      }
    } else if (decodedInnerQuote) {
      if (c === quoteChar) {
        const cOrigLen = oe[p]! - os[p]!;
        if (cOrigLen <= enclosingOrigLen) return false;
        foundClose = p;
        afterClose = p + 1;
        break;
      }
    } else {
      if (c === "\\") {
        if (p + 1 < len) {
          p += 2;
          continue;
        }
        return false;
      }
      if (c === quoteChar) {
        foundClose = p;
        afterClose = p + 1;
        break;
      }
    }
    p += 1;
  }

  if (foundClose <= valStart) return false;

  if (afterClose < len && !CHALLENGE_AFTER_CLOSE_OK.has(s[afterClose]!)) {
    if (!(escapedQuote && s[afterClose] === "\\")) {
      return false;
    }
  }
  return true;
}

function collectAuthSchemeSpans(
  view: MappedView,
  rawText: string,
  outSpans: Span[],
): void {
  const s = view.text;
  const os = view.origStarts;
  const oe = view.origEnds;
  const len = s.length;
  let i = 0;

  const parity: QuoteParityState = {
    dqOpen: false,
    dqOrigLen: 0,
    sqOpen: false,
    sqOrigLen: 0,
    outerQuote: null,
  };
  let quoteScanned = 0;

  let cachedRunStart = -1;
  let cachedRunEnd = -1;
  let cachedCoreEnd = -1;
  let cachedBasicLastBad = -2;
  let cachedBasicCheckedFrom = -1;

  while (i < len) {
    while (quoteScanned < i) {
      const qc = s[quoteScanned]!;
      // Raw-only newline reset: an actual raw LF/CR (even after scrubMappedView turns
      // it into a space) resets quote parity across log lines, whereas a decoded escape
      // (\n / \r / %0a, orig span len >= 2) inside a JSON string does NOT.
      const origSpanLen = oe[quoteScanned]! - os[quoteScanned]!;
      const rawAtOrig = origSpanLen === 1 ? rawText[os[quoteScanned]!] : "";
      if (rawAtOrig === "\n" || rawAtOrig === "\r") {
        parity.dqOpen = false;
        parity.dqOrigLen = 0;
        parity.sqOpen = false;
        parity.sqOrigLen = 0;
        parity.outerQuote = null;
        quoteScanned += 1;
        continue;
      }
      if (
        qc === "\\" &&
        quoteScanned + 1 < len &&
        (s[quoteScanned + 1] === "\\" ||
          s[quoteScanned + 1] === '"' ||
          s[quoteScanned + 1] === "'")
      ) {
        if (quoteScanned + 1 < i) {
          quoteScanned += 2;
          continue;
        }
        break;
      }
      if (qc === '"') {
        const qLen = oe[quoteScanned]! - os[quoteScanned]!;
        if (!parity.dqOpen) {
          parity.dqOpen = true;
          parity.dqOrigLen = qLen;
          if (parity.outerQuote === null) parity.outerQuote = '"';
        } else if (qLen <= parity.dqOrigLen) {
          parity.dqOpen = false;
          parity.dqOrigLen = 0;
          if (parity.outerQuote === '"') {
            parity.sqOpen = false;
            parity.sqOrigLen = 0;
            parity.outerQuote = null;
          }
        }
      } else if (qc === "'") {
        if (!isEnglishApostrophe(s, quoteScanned, len, parity.sqOpen)) {
          const qLen = oe[quoteScanned]! - os[quoteScanned]!;
          if (!parity.sqOpen) {
            parity.sqOpen = true;
            parity.sqOrigLen = qLen;
            if (parity.outerQuote === null) parity.outerQuote = "'";
          } else if (qLen <= parity.sqOrigLen) {
            parity.sqOpen = false;
            parity.sqOrigLen = 0;
            if (parity.outerQuote === "'") {
              parity.dqOpen = false;
              parity.dqOrigLen = 0;
              parity.outerQuote = null;
            }
          }
        }
      }
      quoteScanned += 1;
    }

    const c0 = s[i]!;
    if (
      c0 !== "b" &&
      c0 !== "B" &&
      c0 !== "t" &&
      c0 !== "T" &&
      c0 !== "h" &&
      c0 !== "H"
    ) {
      i += 1;
      continue;
    }
    if (!hasLeftBoundary(s, os, oe, i, false)) {
      i += 1;
      continue;
    }

    const matched = matchAuthSchemeAt(s, i);
    if (matched === null) {
      i += 1;
      continue;
    }

    const wsStart = i + matched.len;
    let wsEnd = wsStart;
    let sawColon = false;
    while (wsEnd < len) {
      const chSep = s[wsEnd]!;
      if (AUTH_SEPARATORS.has(chSep)) {
        wsEnd += 1;
      } else if (chSep === ":" && !sawColon) {
        sawColon = true;
        wsEnd += 1;
      } else {
        break;
      }
    }

    if (wsEnd === wsStart || wsEnd >= len) {
      i = Math.max(wsEnd, i + 1);
      continue;
    }

    const quoted = s[wsEnd] === '"' || s[wsEnd] === "'";
    const innerStart = quoted ? wsEnd + 1 : wsEnd;
    if (innerStart >= len) {
      i = Math.max(wsEnd, i + 1);
      continue;
    }

    if (isAdjacentAuthScheme(s, innerStart, len)) {
      i = innerStart;
      continue;
    }

    let tokEnd: number;
    let coreEnd: number;
    if (cachedRunStart <= innerStart && innerStart < cachedRunEnd) {
      tokEnd = cachedRunEnd;
      coreEnd = cachedCoreEnd;
    } else {
      tokEnd = innerStart;
      while (tokEnd < len) {
        if (s.startsWith(REDACTED, tokEnd)) {
          tokEnd += REDACTED.length;
        } else if (isCredentialBodyChar(s[tokEnd]!)) {
          tokEnd += 1;
        } else if (s[tokEnd] === "\\" && tokEnd + 1 < len && s[tokEnd + 1] === "/") {
          tokEnd += 2;
        } else {
          break;
        }
      }

      coreEnd = tokEnd;
      if (
        tokEnd === len ||
        isAsciiSpace(s.charCodeAt(tokEnd)) ||
        CREDENTIAL_DELIMITERS.has(s[tokEnd]!)
      ) {
        while (coreEnd > innerStart && s[coreEnd - 1] === ".") {
          coreEnd -= 1;
        }
      }

      cachedRunStart = innerStart;
      cachedRunEnd = tokEnd;
      cachedCoreEnd = coreEnd;
      cachedBasicLastBad = -2;
      cachedBasicCheckedFrom = coreEnd;
    }

    if (coreEnd > innerStart) {
      if (
        !quoted &&
        isRfc9110ChallengeParamAt(view, i, innerStart, coreEnd, len, parity)
      ) {
        i = Math.max(wsEnd, i + 1);
        continue;
      }

      let shouldRedact = false;
      if (matched.scheme === "basic") {
        if (cachedBasicLastBad === -2) {
          let foundBad = -1;
          for (let idx = coreEnd - 1; idx >= innerStart; idx -= 1) {
            if (!isBasicTokenChar(s.charCodeAt(idx))) {
              foundBad = idx;
              break;
            }
          }
          cachedBasicLastBad = foundBad;
          cachedBasicCheckedFrom = foundBad === -1 ? innerStart : foundBad;
        } else if (cachedBasicLastBad === -1 && innerStart < cachedBasicCheckedFrom) {
          for (let idx = cachedBasicCheckedFrom - 1; idx >= innerStart; idx -= 1) {
            if (!isBasicTokenChar(s.charCodeAt(idx))) {
              cachedBasicLastBad = idx;
              break;
            }
          }
          cachedBasicCheckedFrom = innerStart;
        }

        if (cachedBasicLastBad >= innerStart) {
          i = quoted ? innerStart : Math.max(wsEnd, i + 1);
          continue;
        }
        shouldRedact = looksLikeBasicToken(s.slice(innerStart, coreEnd));
      } else if (matched.scheme === "hmac") {
        const token = s.slice(innerStart, coreEnd);
        shouldRedact =
          !isRedactedPlaceholderToken(token) &&
          !isAuthProseWord(token) &&
          (token.includes(":") || token.length >= 6);
      } else {
        shouldRedact = looksLikeBearerToken(s.slice(innerStart, coreEnd));
      }

      if (shouldRedact) {
        outSpans.push({ start: os[innerStart]!, end: oe[coreEnd - 1]! });
        i =
          quoted && tokEnd < len && s[tokEnd] === s[wsEnd] ? tokEnd + 1 : tokEnd;
        continue;
      }
    }

    i = quoted ? innerStart : Math.max(wsEnd, i + 1);
  }
}

function isAllStars(s: string, start: number, end: number): boolean {
  if (end <= start) return false;
  for (let k = start; k < end; k += 1) {
    if (s.charCodeAt(k) !== 0x2a) return false;
  }
  return true;
}

/**
 * Scans OAuth 2.1 structured secret fields (access_token, refresh_token, client_secret,
 * code_verifier, id_token, registration_access_token) across JSON, form-urlencoded, and
 * key=value / key: value log lines in strict O(N) time.
 */
function collectOAuthFieldSpans(view: MappedView, outSpans: Span[]): void {
  const s = view.text;
  const os = view.origStarts;
  const oe = view.origEnds;
  const len = s.length;
  let i = 0;

  while (i < len) {
    const c0 = s[i]!;
    if (
      c0 !== "a" &&
      c0 !== "A" &&
      c0 !== "r" &&
      c0 !== "R" &&
      c0 !== "c" &&
      c0 !== "C" &&
      c0 !== "i" &&
      c0 !== "I"
    ) {
      i += 1;
      continue;
    }
    if (!hasLeftBoundary(s, os, oe, i, false)) {
      i += 1;
      continue;
    }

    let nameEnd = i;
    const nameLimit = Math.min(len, i + MAX_OAUTH_FIELD_NAME_LEN + 1);
    while (nameEnd < nameLimit) {
      const code = s.charCodeAt(nameEnd);
      if (isAsciiAlpha(code) || code === 0x5f) nameEnd += 1;
      else break;
    }

    const fieldName = toAsciiLower(s.slice(i, nameEnd));
    if (!OAUTH_SECRET_FIELD_NAMES.has(fieldName)) {
      // If a stripped ANSI/control gap occurred inside the alphanumeric run (e.g.
      // "auth\x1b[31maccess_token=..."), resume at the first stripped-gap boundary
      // rather than skipping past the OAuth field name.
      let gapIdx = -1;
      for (let k = i + 1; k < nameEnd; k += 1) {
        if (os[k]! > oe[k - 1]!) {
          gapIdx = k;
          break;
        }
      }
      i = gapIdx !== -1 ? gapIdx : Math.max(nameEnd, i + 1);
      continue;
    }

    let p = nameEnd;
    // Allow optional closing quote around JSON/log field name (e.g. "access_token": "..." or \"access_token\":\"...\")
    if (p < len && s[p] === "\\") {
      let bs = p;
      while (bs < len && bs - p < 8 && s[bs] === "\\") bs += 1;
      if (bs < len && (s[bs] === '"' || s[bs] === "'")) {
        p = bs + 1;
      }
    } else if (p < len && (s[p] === '"' || s[p] === "'")) {
      p += 1;
    }

    while (p < len && (s[p] === " " || s[p] === "\t")) p += 1;
    if (p >= len || (s[p] !== ":" && s[p] !== "=")) {
      i = nameEnd;
      continue;
    }
    p += 1; // consume ':' or '='
    while (p < len && (s[p] === " " || s[p] === "\t")) p += 1;
    if (p >= len) break;

    // Case 1: Quoted value ("...", '...', or escaped \"...\")
    let openQuote: string | null = null;
    let escRun = 0;
    let valStart = p;

    if (s[p] === '"' || s[p] === "'") {
      openQuote = s[p]!;
      valStart = p + 1;
    } else if (s[p] === "\\") {
      let bs = p;
      while (bs < len && bs - p < 8 && s[bs] === "\\") bs += 1;
      if ((bs - p) % 2 === 1 && bs < len && (s[bs] === '"' || s[bs] === "'")) {
        openQuote = s[bs]!;
        escRun = bs - p;
        valStart = bs + 1;
      }
    }

    if (openQuote !== null) {
      let q = valStart;
      let valEnd = -1;
      let nextPos = len;
      while (q < len) {
        const ch = s[q]!;
        if (escRun > 0) {
          if (ch === openQuote) {
            valEnd = q;
            nextPos = q + 1;
            break;
          }
          if (ch === "\\") {
            let r = q;
            while (r < len && r - q < 16 && s[r] === "\\") r += 1;
            if (r < len && s[r] === openQuote && r - q === escRun) {
              valEnd = q;
              nextPos = r + 1;
              break;
            }
            q = r + (r < len && (r - q) % 2 === 1 ? 1 : 0);
            continue;
          }
        } else {
          if (ch === "\\") {
            q += q + 1 < len ? 2 : 1;
            continue;
          }
          if (ch === openQuote) {
            valEnd = q;
            nextPos = q + 1;
            break;
          }
        }
        if (ch === "\n" || ch === "\r") {
          valEnd = q;
          nextPos = q + 1;
          break;
        }
        q += 1;
      }
      if (valEnd === -1) valEnd = len;

      if (valEnd > valStart) {
        const rawVal = s.slice(valStart, valEnd);
        const trimmedVal = rawVal.trim();
        if (
          trimmedVal.length > 0 &&
          !OAUTH_FIELD_PLACEHOLDERS.has(toAsciiLower(trimmedVal)) &&
          !isAllStars(trimmedVal, 0, trimmedVal.length)
        ) {
          outSpans.push({ start: os[valStart]!, end: oe[valEnd - 1]! });
        }
      }
      i = Math.max(nextPos, valStart);
      continue;
    }

    // Case 2: Unquoted value (form-urlencoded or log key=value)
    let valEnd = valStart;
    while (valEnd < len) {
      if (s.startsWith(REDACTED, valEnd)) {
        valEnd += REDACTED.length;
      } else if (isCredentialBodyChar(s[valEnd]!)) {
        valEnd += 1;
      } else {
        break;
      }
    }
    let coreEnd = valEnd;
    if (
      valEnd === len ||
      isAsciiSpace(s.charCodeAt(valEnd)) ||
      CREDENTIAL_DELIMITERS.has(s[valEnd]!)
    ) {
      while (coreEnd > valStart && s[coreEnd - 1] === ".") coreEnd -= 1;
    }

    if (coreEnd > valStart) {
      const val = s.slice(valStart, coreEnd);
      if (
        !OAUTH_FIELD_PLACEHOLDERS.has(toAsciiLower(val)) &&
        !isAllStars(val, 0, val.length)
      ) {
        outSpans.push({ start: os[valStart]!, end: oe[coreEnd - 1]! });
      }
    }
    i = Math.max(valEnd, nameEnd);
  }
}

function collectV1HexSpans(view: MappedView, outSpans: Span[]): void {
  const s = view.text;
  const os = view.origStarts;
  const oe = view.origEnds;
  const len = s.length;
  if (len < 19) return;

  let i = 0;
  while (i <= len - 3) {
    const c0 = s[i]!;
    if ((c0 !== "v" && c0 !== "V") || s[i + 1] !== "1") {
      i += 1;
      continue;
    }
    if (!hasLeftBoundary(s, os, oe, i, true)) {
      i += 1;
      continue;
    }
    let p = i + 2;
    while (p < len && V1_WHITESPACE.has(s[p]!)) p += 1;
    if (p >= len || s[p] !== "=") {
      i += 2;
      continue;
    }
    p += 1;
    while (p < len && V1_WHITESPACE.has(s[p]!)) p += 1;
    const quoted = p < len && (s[p] === '"' || s[p] === "'");
    const quoteChar = quoted ? s[p]! : "";
    if (quoted) p += 1;

    const hexStart = p;
    while (p < len && isHexCode(s.charCodeAt(p))) p += 1;
    const hexLen = p - hexStart;
    const rightOk = p === len || !isAsciiAlnum(s.charCodeAt(p));

    if (hexLen >= 64 || (hexLen >= 16 && rightOk)) {
      outSpans.push({ start: os[hexStart]!, end: oe[p - 1]! });
      i = quoted && p < len && s[p] === quoteChar ? p + 1 : p;
    } else {
      i = quoted ? hexStart : Math.max(p, i + 2);
    }
  }
}

function matchCredentialPrefixAt(text: string, offset: number): string | null {
  const c0 = text[offset];
  if (c0 === "p" || c0 === "P") {
    if (startsWithAsciiCi(text, offset, "pk_live_")) return "pk_live_";
    if (startsWithAsciiCi(text, offset, "pk_test_")) return "pk_test_";
    return null;
  }
  if (c0 === "r" || c0 === "R") {
    if (startsWithAsciiCi(text, offset, "rk_live_")) return "rk_live_";
    if (startsWithAsciiCi(text, offset, "rk_test_")) return "rk_test_";
    if (startsWithAsciiCi(text, offset, "rs_live_")) return "rs_live_";
    if (startsWithAsciiCi(text, offset, "rs_test_")) return "rs_test_";
    return null;
  }
  if (c0 === "s" || c0 === "S") {
    if (startsWithAsciiCi(text, offset, "sk_live_")) return "sk_live_";
    if (startsWithAsciiCi(text, offset, "sk_test_")) return "sk_test_";
    return null;
  }
  if (c0 === "w" || c0 === "W") {
    if (startsWithAsciiCi(text, offset, "whsec_")) return "whsec_";
    if (startsWithAsciiCi(text, offset, "wgt_")) return "wgt_";
    return null;
  }
  return null;
}

function collectCredentialPrefixSpans(view: MappedView, outSpans: Span[]): void {
  const s = view.text;
  const os = view.origStarts;
  const oe = view.origEnds;
  const len = s.length;
  if (len < 5) return;

  let i = 0;
  while (i < len) {
    const c0 = s[i]!;
    if (
      c0 !== "p" &&
      c0 !== "P" &&
      c0 !== "r" &&
      c0 !== "R" &&
      c0 !== "s" &&
      c0 !== "S" &&
      c0 !== "w" &&
      c0 !== "W"
    ) {
      i += 1;
      continue;
    }
    if (!hasLeftBoundary(s, os, oe, i, true)) {
      i += 1;
      continue;
    }
    const matchedPrefix = matchCredentialPrefixAt(s, i);
    if (matchedPrefix === null) {
      i += 1;
      continue;
    }

    const bodyStart = i + matchedPrefix.length;
    let bodyEnd = bodyStart;
    while (bodyEnd < len) {
      const ch = s[bodyEnd]!;
      if (ch === "%") {
        if (isValidPercentAt(s, bodyEnd)) {
          const decodedByte =
            (hexValue(s.charCodeAt(bodyEnd + 1)) << 4) |
            hexValue(s.charCodeAt(bodyEnd + 2));
          if (
            decodedByte <= 0x20 ||
            decodedByte === 0x7f ||
            (decodedByte < 0x80 &&
              CREDENTIAL_DELIMITERS.has(String.fromCharCode(decodedByte)))
          ) {
            break;
          }
          bodyEnd += 3;
          continue;
        }
        bodyEnd += 1;
      } else if (isCredentialBodyChar(ch)) {
        bodyEnd += 1;
      } else if (ch === "\\" && bodyEnd + 1 < len && s[bodyEnd + 1] === "/") {
        bodyEnd += 2;
      } else {
        break;
      }
    }

    let coreEnd = bodyEnd;
    if (
      bodyEnd > bodyStart &&
      (bodyEnd === len ||
        isAsciiSpace(s.charCodeAt(bodyEnd)) ||
        CREDENTIAL_DELIMITERS.has(s[bodyEnd]!))
    ) {
      let trimmed = coreEnd;
      while (trimmed > bodyStart && s[trimmed - 1] === ".") trimmed -= 1;
      if (trimmed > bodyStart) coreEnd = trimmed;
    }

    if (coreEnd > bodyStart) {
      if (!isAllStars(s, bodyStart, coreEnd)) {
        outSpans.push({ start: os[i]!, end: oe[coreEnd - 1]! });
      }
    }
    i = Math.max(bodyEnd, bodyStart);
  }
}

function mergeSpans(spans: readonly Span[], textLen: number): Span[] {
  const valid: Span[] = [];
  for (const sp of spans) {
    if (sp.start >= 0 && sp.start < sp.end && sp.end <= textLen) {
      valid.push(sp);
    }
  }
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: Span[] = [valid[0]!];
  for (let i = 1; i < valid.length; i += 1) {
    const cur = valid[i]!;
    const last = merged[merged.length - 1]!;
    if (cur.start <= last.end) {
      if (cur.end > last.end) {
        merged[merged.length - 1] = { start: last.start, end: cur.end };
      }
    } else {
      merged.push(cur);
    }
  }
  return merged;
}

function applySpans(text: string, spans: readonly Span[]): string {
  const merged = mergeSpans(spans, text.length);
  if (merged.length === 0) return text;
  const parts: string[] = [];
  let cursor = 0;
  for (const sp of merged) {
    if (sp.start > cursor) parts.push(text.slice(cursor, sp.start));
    parts.push(REDACTED);
    cursor = sp.end;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return parts.join("");
}

function collectAllSpans(
  views: readonly MappedView[],
  rawText: string,
  explicitMatcher: AhoCorasickMatcher | null,
): Span[] {
  const spans: Span[] = [];
  for (const view of views) {
    explicitMatcher?.collectSpans(view, spans);
    collectAuthSchemeSpans(view, rawText, spans);
    collectOAuthFieldSpans(view, spans);
    collectV1HexSpans(view, spans);
    collectCredentialPrefixSpans(view, spans);
  }
  return spans;
}

/**
 * Redacts OAuth 2.1 tokens, auth headers, Paymos credential prefixes, webhook
 * signatures, and explicit secrets in strict O(N) time. Fails closed to
 * `"[REDACTED]"` on deeply nested escape evasion (> 6 passes) or residual leaks.
 */
export function redactSecrets(
  text: string | null | undefined,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof text !== "string" || text.length === 0) return "";

  const expanded = expandExplicitSecrets(secrets);
  const matcher = expanded.length > 0 ? new AhoCorasickMatcher(expanded) : null;

  const built = buildMappedViews(text);
  if (built.exceededDepth) return REDACTED;

  const spans = collectAllSpans(built.views, text, matcher);
  if (spans.length === 0) return text;
  const result = applySpans(text, spans);

  const check = buildMappedViews(result);
  if (check.exceededDepth) return REDACTED;
  const residual = collectAllSpans(check.views, result, matcher);
  if (residual.length > 0) return REDACTED;
  return result;
}

/**
 * Multi-pass redaction + ANSI/control/surrogate scrubbing + final redaction
 * for safe single-line logging and error messages.
 */
export function sanitizeForDisplay(
  text: string | null | undefined,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof text !== "string" || text.length === 0) return "";
  const effectiveSecrets: (string | null | undefined)[] = secrets ? [...secrets] : [];
  if (secrets) {
    for (const item of secrets) {
      if (
        typeof item === "string" &&
        item.length >= MIN_EXPLICIT_SECRET_LENGTH &&
        (containsControlChar(item) || containsLoneSurrogate(item))
      ) {
        const cleaned = scrubControlChars(item);
        if (cleaned.length >= MIN_EXPLICIT_SECRET_LENGTH) {
          effectiveSecrets.push(cleaned);
        }
        const trimmed = cleaned.trim();
        if (trimmed !== cleaned && trimmed.length >= MIN_EXPLICIT_SECRET_LENGTH) {
          effectiveSecrets.push(trimmed);
        }
      }
    }
  }
  const firstPass = redactSecrets(text, effectiveSecrets);
  const scrubbed = scrubControlChars(firstPass);
  return redactSecrets(scrubbed, effectiveSecrets).trim();
}

/**
 * Redacts secrets, scrubs controls/surrogates, and truncates safely to `<= maxLen`
 * without splitting `"[REDACTED]"` or UTF-16 surrogate pairs.
 */
export function redactAndTruncate(
  text: string | null | undefined,
  maxLen: number,
  secrets?: readonly (string | null | undefined)[],
  ellipsis = "...",
): string {
  if (!Number.isInteger(maxLen) || maxLen < 0) {
    throw new RangeError("maxLen must be a non-negative integer.");
  }
  if (typeof ellipsis !== "string" || containsLoneSurrogate(ellipsis)) {
    throw new TypeError("ellipsis must be a valid string without lone surrogates.");
  }
  if (maxLen === 0 || typeof text !== "string" || text.length === 0) return "";

  const sanitized = sanitizeForDisplay(text, secrets);
  if (sanitized.length <= maxLen) return sanitized;

  const cleanEllipsis = sanitizeForDisplay(ellipsis, secrets);
  const effEllipsis = cleanEllipsis.length <= maxLen ? cleanEllipsis : "";
  let cut = maxLen - effEllipsis.length;

  // Never split a valid UTF-16 surrogate pair
  if (cut > 0 && cut < sanitized.length) {
    const prev = sanitized.charCodeAt(cut - 1);
    const next = sanitized.charCodeAt(cut);
    if (prev >= 0xd800 && prev <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
      cut -= 1;
    }
  }

  // Never split the [REDACTED] marker
  const markerLen = REDACTED.length;
  let searchPos = 0;
  while (true) {
    const found = sanitized.indexOf(REDACTED, searchPos);
    if (found === -1 || found >= cut) break;
    if (found < cut && cut < found + markerLen) {
      cut = found;
      break;
    }
    searchPos = found + markerLen;
  }

  if (effEllipsis.length > 0) {
    while (cut > 0 && sanitized[cut - 1] === " ") cut -= 1;
  }

  const candidate = sanitized.slice(0, cut) + effEllipsis;
  const checked = redactSecrets(candidate, secrets);
  if (checked === candidate) {
    return candidate;
  }
  if (checked.length <= maxLen) {
    return checked;
  }
  return REDACTED.length <= maxLen ? REDACTED : "";
}
