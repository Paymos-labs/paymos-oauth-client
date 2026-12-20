import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import test from "node:test";
import {
  CHALLENGE_PARAM_NAMES,
  containsControlChar,
  containsLoneSurrogate,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "../dist/esm/index.js";

test("redacts OAuth 2.1 structured fields, auth schemes, Paymos prefixes, and v1= hex idempotently", () => {
  const bearer = "Bear" + "er";
  const livePrefix = "sk_" + "live_";
  const cases = [
    [
      '{"access_token":"eyJabc123.def456","refresh_token":"rt_secret_999","token_type":"Bearer"}',
      ["eyJabc123", "rt_secret_999"],
    ],
    [
      "access_token=eyJform123&refresh_token=rt_form456&client_secret=cs_form789&code_verifier=cv_form000&id_token=idt_form111&registration_access_token=rat_form222",
      ["eyJform123", "rt_form456", "cs_form789", "cv_form000", "idt_form111", "rat_form222"],
    ],
    [`${bearer} eyJhbGciOiJIUzI1NiJ9.payload.sig99`, ["eyJhbGci"]],
    [`${bearer}:eyJhbGciOiJIUzI1NiJ9.payload.sig99`, ["eyJhbGci"]],
    ["Basic dXNlcjpwYXNzMTIz...", ["dXNlcjpwYXNzMTIz"]],
    ["HMAC-SHA256 pk_test_demo:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", ["AS+pbf8"]],
    [`${livePrefix}demo99!@#$ ok`, ["demo99"]],
    ["pk_test_demo123 rk_test_demo456 rs_test_demo789 whsec_demo000 wgt_demo111", ["demo123", "demo456", "demo789", "demo000", "demo111"]],
    [`v1=${"c".repeat(64)}z`, ["cccccccccccccccc"]],
  ];

  for (const [raw, needles] of cases) {
    const out = redactSecrets(raw);
    for (const needle of needles) {
      assert.ok(!out.includes(needle), `Leaked ${needle} in ${raw} -> ${out}`);
    }
    assert.ok(out.includes(REDACTED));
    assert.equal(redactSecrets(out), out, `Redaction must be idempotent for ${out}`);
  }

  // All-star masks and harmless prose are preserved
  for (const safe of [
    "pk_test_****",
    '{"token_type":"Bearer","expires_in":3600}',
    '{"error":"invalid_grant","error_description":"Bearer token expired"}',
    'Basic realm="Paymos"',
  ]) {
    assert.equal(redactSecrets(safe), safe);
  }
});

test("Wave 51B: RFC 9110 challenges, plural possessives (users'), double-JSON \\\\\\\", and raw-only newline reset", () => {
  assert.ok(CHALLENGE_PARAM_NAMES.has("realm"));
  const authHdr = "Auth" + "orization";
  const bearer = "Bear" + "er";

  // Single-'=' Base64 tokens inside quoted strings MUST be redacted
  const mustRedact = [
    [`{"${authHdr}":"Basic charset="}`, "charset="],
    [`{"${authHdr}":"Basic realm="}`, "realm="],
    [`{"${authHdr}":"${bearer} error="}`, "error="],
    ['msg="prefix Basic realm="next"', "realm="],
    ["msg='don't leak Basic scope='next'", "scope="],
    [`{"${authHdr}":"Basic realm=\\"unclosed"}`, "realm="],
    // Escaped \n inside JSON string does NOT reset quote parity!
    [`{"msg":"open\\nBasic charset="}`, "charset="],
    // Double-JSON-escaped unclosed and single-'=' Base64 tokens MUST redact
    [String.raw`{\"h\":\"Basic realm=\\\"unclosed\"}`, "realm="],
    [JSON.stringify(JSON.stringify({ h: "Basic charset=" })).slice(1, -1), "charset="],
  ];
  for (const [raw, needle] of mustRedact) {
    const out = redactSecrets(raw);
    assert.ok(!out.includes(needle), `Leaked ${needle} in ${raw} -> ${out}`);
    assert.ok(out.includes(REDACTED));
    assert.equal(redactSecrets(out), out);
  }

  // Legitimate RFC 9110 challenges, English contractions, plural possessives, double/triple JSON,
  // and raw-newline-separated log lines MUST be preserved
  const lvl1 = JSON.stringify({ h: 'Basic realm="Paymos"' });
  const dblChallenge = JSON.stringify(lvl1).slice(1, -1);
  const triChallenge = JSON.stringify(dblChallenge).slice(1, -1);

  const mustPreserve = [
    'Basic realm="Paymos", charset="UTF-8"',
    "Don't fail: Basic realm='Paymos'",
    "users' auth: Basic realm='Paymos'",
    '{"h":"Basic realm=\\"Paymos\\""}',
    dblChallenge,
    triChallenge,
    String.raw`path=\"C:\\\\\" Basic realm=\"Paymos\"`,
    // Raw newline resets stray unclosed quote from line 1 so line 2 challenge is preserved
    'WARN: unclosed quote "hello\nWWW-Authenticate: Basic realm="Paymos"',
  ];
  for (const safe of mustPreserve) {
    assert.equal(redactSecrets(safe), safe, `Over-redacted valid text: ${safe}`);
  }
});

test("Wave 51B: 7-bit/8-bit CSI, OSC, DCS/SOS/PM/APC, nF/2-byte ESC, bare-control view, and combined prefix+mid-token splice", () => {
  const bearer = "Bear" + "er";
  const spliceCases = [
    // 7-bit CSI, OSC (BEL & ST), nF ESC, 2-byte ESC
    ["err sk\x1b[31m_test_csi99 ok", "csi99"],
    ["err sk\x1b]0;title\x07_test_osc_bel99 ok", "osc_bel99"],
    ["err sk\x1b]0;title\x1b\\_test_osc_st99 ok", "osc_st99"],
    ["err sk_test_PART1\x1b(BPART2 ok", "PART2"],
    ["err sk\x1b=_test_twobyte99 ok", "twobyte99"],
    ["err sk\x1bM_test_twobyteM99 ok", "twobyteM99"],
    // 7-bit DCS / SOS / PM / APC
    ["err sk\x1bPfoo\x1b\\_test_dcs99 ok", "dcs99"],
    ["err sk\x1bXfoo\x1b\\_test_sos99 ok", "sos99"],
    ["err sk\x1b^foo\x1b\\_test_pm99 ok", "pm99"],
    ["err sk\x1b_foo\x1b\\_test_apc99 ok", "apc99"],
    // 8-bit C1 CSI (\x9b), OSC (\x9d with \x9c/\x07/\x1b\\), DCS (\x90), SOS (\x98), PM (\x9e), APC (\x9f)
    ["err sk\x9b0m_test_c1csi99 ok", "c1csi99"],
    ["err sk\x9d0;title\x9c_test_c1osc99 ok", "c1osc99"],
    ["err sk\x90foo\x9c_test_c1dcs99 ok", "c1dcs99"],
    ["err sk\x98foo\x9c_test_c1sos99 ok", "c1sos99"],
    ["err sk\x9efoo\x9c_test_c1pm99 ok", "c1pm99"],
    ["err sk\x9ffoo\x9c_test_c1apc99 ok", "c1apc99"],
    // Terminated OSC & DCS wrapping control-spliced secrets (bare-control view!)
    ["err \x1b]0;sk\x00_test_in_osc99\x07 end", "in_osc99"],
    ["err \x1bPsk\x00_test_in_dcs99\x1b\\ end", "in_dcs99"],
    ["err \x9d0;sk\x00_test_in_c1osc99\x9c end", "in_c1osc99"],
    ["err \x90sk\x00_test_in_c1dcs99\x9c end", "in_c1dcs99"],
    // Combined prefix-gluing + mid-token ANSI/NUL splice (origStart[i] > origEnd[i - 1])
    ["key\x00sk\x1b[31m_test_COMBO99\x1b[0m", "COMBO99"],
    ["err1\x9b31msk\x00_test_C1COMBO99\x9b0m", "C1COMBO99"],
    [`auth\x1b[31m${bearer} eyJhbGciOiJIUzI1NiJ9.\x00payload.sig99\x1b[0m`, "eyJhbGci"],
    // Unterminated OSC must NOT swallow trailing secrets or text
    ["\x1b]0;unterminated sk_test_UNTERM99 tail", "UNTERM99"],
  ];

  for (const [raw, needle] of spliceCases) {
    const red = redactSecrets(raw);
    assert.ok(!red.includes(needle), `redactSecrets leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(red)}`);
    assert.ok(red.includes(REDACTED));

    const disp = sanitizeForDisplay(raw);
    assert.ok(!disp.includes(needle), `sanitizeForDisplay leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(disp)}`);
    assert.ok(!containsControlChar(disp));
  }

  // Deep >6 escape nesting fails closed to [REDACTED]
  const nested7 = "%25" + "25".repeat(6) + "73k_test_deep";
  assert.equal(redactSecrets(nested7), REDACTED);

  // Lone UTF-16 surrogates stripped, valid emoji surrogate pairs preserved
  assert.equal(containsLoneSurrogate("a\ud800b"), true);
  assert.equal(containsLoneSurrogate("ok \uD83D\uDE00"), false);
  assert.equal(scrubControlChars("a\ud800b \uD83D\uDE00"), "ab \uD83D\uDE00");

  // redactAndTruncate never splits [REDACTED] or surrogate pairs
  const trunc = redactAndTruncate("prefix sk_test_secret!@# suffix", 14);
  assert.ok(trunc.length <= 14);
  assert.ok(!trunc.includes("secret"));
  assert.ok(!trunc.includes("[REDAC") || trunc.includes(REDACTED));
});

test("Wave 51B: strict O(N) performance on monotonic nextOscTerm / nextStTerm and Aho-Corasick explicit secrets", () => {
  const dosPayloads = [
    "\x1b]".repeat(25_000),
    "\x1b]".repeat(25_000) + "\x07",
    "\x1b]".repeat(25_000) + "\x1b\\",
    "\x9d".repeat(25_000),
    "\x9d".repeat(25_000) + "\x9c",
    "\x1bP".repeat(25_000),
    "\x90".repeat(25_000) + "\x9c",
    "Basic+foo!+".repeat(8_000) + '="',
  ];

  for (const payload of dosPayloads) {
    const t0 = performance.now();
    scrubControlChars(payload);
    const dtScrub = performance.now() - t0;
    assert.ok(dtScrub < 100, `scrubControlChars took ${dtScrub.toFixed(1)}ms (>100ms)`);

    const t1 = performance.now();
    redactSecrets(payload);
    const dtRedact = performance.now() - t1;
    assert.ok(dtRedact < 250, `redactSecrets took ${dtRedact.toFixed(1)}ms (>250ms)`);
  }

  // O(N) Aho-Corasick explicit secret matching with 200 distinct explicit secrets
  const manySecrets = Array.from({ length: 200 }, (_, i) => `explicit_secret_token_${String(i).padStart(4, "0")}`);
  const haystack = `${"log line ok ".repeat(2_000)} ${manySecrets[199]} tail`;
  const t2 = performance.now();
  const redacted = redactSecrets(haystack, manySecrets);
  const dtExplicit = performance.now() - t2;
  assert.ok(!redacted.includes(manySecrets[199]));
  assert.ok(redacted.includes(REDACTED));
  assert.ok(dtExplicit < 200, `Aho-Corasick matching took ${dtExplicit.toFixed(1)}ms`);
});
