import assert from "node:assert/strict";
import test from "node:test";
import {
  discoverProtectedResourceMetadata,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
} from "../dist/esm/index.js";

test("R2-H1: bare-2byte-ESC sibling views redact secrets split by bare ESC + CSI/nF/OSC/DCS", () => {
  const bearer = "Bear" + "er";
  const pocs = [
    ["s\x1bk\x1b[0m_test_SECRET99", "SECRET99"],
    ["s\x1bk\x9b0m_test_SECRET99", "SECRET99"],
    ["err \x1b]0;s\x1bk\x1b[0m_test_OSC\x07 end", "test_OSC"],
    ["s\x1bk\x1b(B_test_SECRET99", "SECRET99"],
    ["\x1bPs\x1bk\x1b[31m_test_DCSBARE99\x1b\\", "DCSBARE99"],
    [`${bearer.slice(0, 3)}\x1b${bearer.slice(3)} \x1b[31meyJ_SECRET99`, "eyJ_SECRET99"],
    ["acc\x1bess_token=\x1b[31mtok_SECRET99", "tok_SECRET99"],
  ];

  for (const [raw, needle] of pocs) {
    const red = redactSecrets(raw);
    assert.ok(
      !red.includes(needle),
      `R2-H1 redactSecrets leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(red)}`,
    );
    assert.ok(red.includes(REDACTED));

    const disp = sanitizeForDisplay(raw);
    assert.ok(
      !disp.includes(needle),
      `R2-H1 sanitizeForDisplay leaked ${needle} in ${JSON.stringify(raw)} -> ${JSON.stringify(disp)}`,
    );
    assert.ok(!disp.includes("\x1b") && !disp.includes("\x9b"));
  }
});

test("R2-H2: strict English apostrophe rules redact single-letter string prefixes while preserving contractions & plural possessives", () => {
  const mustRedact = [
    ["E'Auth: Basic realm='x'", "realm="],
    ["b'hdr: Basic realm='x'", "realm="],
    ['msg="a\'hdr: Basic realm=\'x\'"', "realm="],
    ["s' Basic realm='x'", "realm="],
    ["user' Basic realm='x'", "realm="],
  ];

  for (const [raw, needle] of mustRedact) {
    const out = redactSecrets(raw);
    assert.ok(!out.includes(needle), `R2-H2 leaked ${needle} in ${raw} -> ${out}`);
    assert.ok(out.includes(REDACTED));
    assert.equal(redactSecrets(out), out);
  }

  const mustPreserve = [
    "I'm ready: Basic realm='Paymos'",
    "I'd retry: Basic realm='Paymos'",
    "I'll wait: Basic realm='Paymos'",
    "I've tried: Basic realm='Paymos'",
    "3 o'clock: Basic realm='Paymos'",
    "They're ok: Basic realm='Paymos'",
    "We've seen: Basic realm='Paymos'",
    "You'll see: Basic realm='Paymos'",
    "DON'T FAIL: Basic realm='Paymos'",
    "users' auth: Basic realm='Paymos'",
    "USERS' AUTH: Basic realm='Paymos'",
  ];

  for (const safe of mustPreserve) {
    assert.equal(redactSecrets(safe), safe, `R2-H2 over-redacted valid text: ${safe}`);
  }
});

test("R2-H3: redactAndTruncate sanitizes dirty ellipsis and fails closed on cut-boundary secret concatenation", () => {
  // 1. Dirty ellipsis with Paymos prefix secret
  const t1 = redactAndTruncate("hello world long message here", 20, undefined, "sk_test_ellip99");
  assert.ok(!t1.includes("ellip99"));
  assert.ok(t1.length <= 20);

  // 2. Dirty ellipsis with explicit secret
  const t2 = redactAndTruncate(
    "hello world long message here",
    20,
    ["myEllipSecret99"],
    "myEllipSecret99",
  );
  assert.ok(!t2.includes("myEllipSecret99"));
  assert.ok(t2.length <= 20);

  // 3. Cut-boundary concat forms a Paymos credential whose redacted form fits in maxLen
  const t3 = redactAndTruncate("sk_tXXXXXXXXXXXXX", 16, undefined, "est_secret99");
  assert.ok(!t3.includes("est_secret99"));
  assert.equal(t3, REDACTED);
  assert.ok(t3.length <= 16);

  // 4. Cut-boundary concat where redacted form exceeds maxLen fails closed cleanly
  const t4 = redactAndTruncate("Bearer         more text", 15, undefined, ":tok99999");
  assert.ok(!t4.includes("tok99999"));
  assert.equal(t4, REDACTED);
  assert.ok(t4.length <= 15);

  // 5. Cut-boundary concat where even [REDACTED] exceeds maxLen (<10) fails closed to ""
  const t5 = redactAndTruncate("my_secXXXXXXXX", 9, ["my_secret"], "ret");
  assert.ok(!t5.includes("my_secret"));
  assert.equal(t5, "");
});

test("R2-M1: outer quote closure resets nested quote parity symmetrically", () => {
  const mustPreserve = [
    '{"note":"5\'"} Basic realm=\'Paymos\'',
    'msg=\'5"\' Basic realm="Paymos"',
  ];
  for (const safe of mustPreserve) {
    assert.equal(redactSecrets(safe), safe, `R2-M1 over-redacted: ${safe}`);
  }

  const mustRedact = [
    ['{"note":"5\'"} msg=\'Basic realm=\'x\'', "realm="],
    ['msg=\'5"\' "Auth: Basic realm=" ok " "x"', "realm="],
    ['msg="a\'hdr: Basic realm=\'x\'"', "realm="],
  ];
  for (const [raw, needle] of mustRedact) {
    const out = redactSecrets(raw);
    assert.ok(!out.includes(needle), `R2-M1 leaked ${needle} in ${raw} -> ${out}`);
    assert.ok(out.includes(REDACTED));
  }
});

test("R2-L1: readBoundedResponseText handles custom Response mock with body: undefined", async () => {
  const payload = JSON.stringify({
    resource: "https://app.paymos.io/connect/merchant-mcp",
    authorization_servers: ["https://app.paymos.io"],
  });
  const prm = await discoverProtectedResourceMetadata("https://app.paymos.io/connect/merchant-mcp", {
    fetch: async () => ({
      ok: true,
      status: 200,
      headers: new Headers({ "Content-Type": "application/json" }),
      body: undefined,
      arrayBuffer: async () => new TextEncoder().encode(payload).buffer,
    }),
  });
  assert.equal(prm.resource, "https://app.paymos.io/connect/merchant-mcp");
});
