/**
 * What a consumer of `@azx-pbc/tors` gets when it compiles its own rules: the portable
 * builders, the compiled redactor and key matcher, and the disposal protocol over the
 * WASM handles underneath them.
 *
 * Every case runs against the built package through the manifest's own `exports` map,
 * so it exercises the loader, the boundary guards and the error translation a consumer
 * gets. Run it after building the module and the package:
 *
 * ```sh
 * wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release
 * npm --prefix tors-wasm/js run build && npm --prefix tors-wasm/js test
 * ```
 */

import assert from "node:assert/strict";

import { CompiledKeyMatcher, CompiledRedactor, TorsError } from "@azx-pbc/tors";
import { Replace, Rule, Seg } from "@azx-pbc/tors/builders";

import { refused } from "./support.mjs";

// Bun 1.2's node:test shim throws when called. Select the built-in runner
// without importing node:test into Bun's module graph.
const { test } = await import(process.versions.bun === undefined ? "node:test" : "bun:test");

/** The whole PEM block the truncated-PEM lane consumes. */
const PEM_BLOCK = "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----";

/** A PEM private key header with no footer: the truncation lane redacts to end of text. */
const TRUNCATED_PEM = "failed parsing -----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA12345";

/** A JWT: three base64url segments, the first starting with `eyJ`. */
const JWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLW1hdGVyaWFs";

/** The keys `wfa`'s telemetry scrubber matches as segments of an attribute name. */
const WFA_KEYS = [
  "authorization",
  "cookie",
  "password",
  "passwd",
  "secret",
  "token",
  "credential",
  "credentials",
  "session",
  "api.key",
  "api-key",
  "api_key",
  "apikey",
  "email",
];

// --- the builders ---------------------------------------------------------

test("the builders emit the portable schema's snake_case document", () => {
  assert.deepEqual(Rule.prefix("sk", ["sk-"], { minTail: 4 }), {
    kind: "prefix",
    name: "sk",
    prefixes: ["sk-"],
    min_tail: 4,
    max_tail: null,
    maximal: true,
    tail_charset: "token",
    case_insensitive: false,
    left_boundary: "token",
    right_boundary: "none",
    escape_carveouts: false,
    validator: null,
    allow_prefixes: [],
    allow_exact: [],
    label: null,
    priority: 0,
    stage: 0,
    replace: null,
  });
  assert.deepEqual(Seg.digits(4, 8), {
    kind: "run",
    charset: "digits",
    min: 4,
    max: 8,
    maximal: false,
    capture: false,
  });
  assert.deepEqual(Seg.run("token", { min: 4, max: 8 }), {
    kind: "run",
    charset: "token",
    min: 4,
    max: 8,
    maximal: true,
    capture: false,
  });
  assert.deepEqual(Replace.maskCapture(), { mode: "mask_capture", mask: "***" });
  assert.deepEqual(Replace.token(), { mode: "token", prefix: null });
  assert.deepEqual(Rule.builtin("jwt", "log:jwt_tokens"), {
    kind: "builtin",
    name: "jwt",
    builtin: "log:jwt_tokens",
    label: null,
    priority: 0,
    stage: 0,
    replace: null,
  });
});

test("a bare string is refused rather than becoming single-character entries", () => {
  // `list("sk-")` would be `["s", "k", "-"]`: a rule scanning text the caller never
  // meant, so the builders refuse the spelling the engine refuses.
  for (const build of [
    () => Rule.prefix("p", "sk-"),
    () => Rule.prefix("p", 4),
    () => Rule.segment("s", "abc"),
    () => Rule.context("c", "dob", [Seg.literal("x")]),
    () => Rule.context("c", ["dob"], "digits"),
    () => Rule.kv("k", "password"),
    () => Rule.prefix("p", ["sk-"], { allowPrefixes: "sk-" }),
    () => Rule.kv("k", ["password"], { anchors: "query" }),
    () => Rule.kv("k", ["password"], { quoteModes: "double" }),
  ]) {
    refused("invalid_argument", build);
  }

  // The accepted spelling is copied, so a later mutation of the caller's array cannot
  // change a spec that was already built.
  const prefixes = ["sk-"];
  const rule = Rule.prefix("p", prefixes);
  prefixes.push("pk-");
  assert.deepEqual(rule.prefixes, ["sk-"]);
});

test("every rule kind compiles and redacts what it declares", () => {
  const redactor = CompiledRedactor.fromRules([
    Rule.builtin("jwt", "log:jwt_tokens", {
      label: "JWT token",
      replace: Replace.literal("<jwt>"),
    }),
    Rule.prefix("sk", ["sk-"], { minTail: 4 }),
    Rule.segment("marker", [Seg.literal("account")]),
    Rule.context(
      "dob",
      ["dob"],
      [Seg.digits(2), Seg.literal("/"), Seg.digits(2), Seg.literal("/"), Seg.digits(4)],
      { sepChars: " \t:#-./" },
    ),
    Rule.kv("password", ["password"]),
  ]);

  assert.equal(redactor.scrub(`auth=${JWT}`), "auth=<jwt>");
  assert.equal(
    redactor.scrubReport(`auth=${JWT}`).spans[0].label,
    "JWT token",
    "a built-in rule honours its own label and replacement",
  );
  assert.equal(redactor.scrub("key sk-abc12345 end"), "key *** end");
  assert.equal(redactor.scrub("my account here"), "my *** here");
  assert.equal(
    redactor.scrub("dob 02/29/2024 and dob 13/45/2024"),
    "dob *** and dob ***",
    "the trigger phrase and its separator are kept; only the value is redacted",
  );
  assert.equal(redactor.scrub("?password=hunter2&x=1"), "?password=***&x=1");
});

test("a builder rule and the equivalent literal spec are interchangeable", () => {
  const text = "key sk-abc12345 ?password=hunter2 dob 02/29/2024";
  const built = CompiledRedactor.fromRules([
    Rule.prefix("sk", ["sk-"], { minTail: 4, replace: Replace.literal("<key>") }),
    Rule.kv("password", ["password"], { replace: Replace.maskCapture() }),
    Rule.segment("date", [Seg.literal("02/29/2024")], { replace: Replace.drop() }),
  ]);
  // The same rule set as the portable document a Python service stores or emits.
  const literal = CompiledRedactor.fromJson(
    JSON.stringify({
      rules: [
        {
          kind: "prefix",
          name: "sk",
          prefixes: ["sk-"],
          min_tail: 4,
          replace: { mode: "literal", value: "<key>" },
        },
        {
          kind: "kv",
          name: "password",
          keys: ["password"],
          replace: { mode: "mask_capture" },
        },
        {
          kind: "segment",
          name: "date",
          segments: [{ kind: "literal", value: "02/29/2024" }],
          replace: { mode: "drop" },
        },
      ],
    }),
  );

  assert.equal(built.scrub(text), literal.scrub(text));
  assert.equal(built.scrub(text), "key <key> ?password=*** dob ");
  assert.deepEqual(built.scrubReport(text), literal.scrubReport(text));
  assert.deepEqual(built.findSpans(text), literal.findSpans(text));
  assert.deepEqual(
    built.findSpans(text).map((span) => span.rule),
    ["sk", "password", "date"],
  );
});

test("the segment builders emit documents the engine compiles", () => {
  const redactor = CompiledRedactor.fromRules([
    // `part (delim part)*`: at least two dot-separated digit groups.
    Rule.segment("version", [Seg.delimited(".", "digits", { minParts: 2, maxParts: 4 })], {
      leftBoundary: "none",
      rightBoundary: "none",
    }),
    // A bounded repetition separated by `-`.
    Rule.segment("pair", [Seg.repeat(Seg.literal("ab"), { min: 1, max: 3, sep: "-" })], {
      leftBoundary: "none",
      rightBoundary: "none",
    }),
    // A caller-defined ASCII class.
    Rule.segment("custom", [Seg.run({ chars: "abc-" }, { min: 8 })], {
      leftBoundary: "none",
      rightBoundary: "none",
    }),
  ]);

  assert.equal(redactor.scrub("v1.2.3 end"), "v*** end");
  assert.equal(redactor.scrub("v1 end"), "v1 end", "one part is below the minimum");
  assert.equal(redactor.scrub("ab-ab-ab x"), "*** x");
  assert.equal(redactor.scrub("zz abc-abc-abc-abc zz"), "zz *** zz");
  assert.equal(redactor.scrub("zz xyz zz"), "zz xyz zz", "a shorter run is below the minimum");
});

test("every replacement builder reaches the engine", () => {
  const text = "key sk-abc12345 end";
  const scrubWith = (replace) => {
    const redactor = CompiledRedactor.fromRules([
      Rule.prefix("rk", ["sk-"], { minTail: 4, label: "api key", replace }),
    ]);
    try {
      return redactor.scrub(text);
    } finally {
      redactor.free();
    }
  };

  assert.equal(scrubWith(Replace.literal("<x>")), "key <x> end");
  assert.equal(
    scrubWith(Replace.template("<{rule}:{label}>")),
    "key <rk:api key> end",
    "a template sees the rule's name and label",
  );
  assert.equal(scrubWith(Replace.drop()), "key  end");
  assert.equal(
    scrubWith(Replace.maskCapture("###")),
    "key sk-### end",
    "mask_capture keeps the frame and replaces the captured tail",
  );
  assert.match(scrubWith(Replace.token("pfx")), /^key pfx~[0-9a-f]{12} end$/);
});

test("the salt option is the digest tag token replacements use", () => {
  const text = "sk-abc12345";
  const scrubbedWith = (salt) => {
    const redactor = CompiledRedactor.fromRules(
      [Rule.prefix("rk", ["sk-"], { minTail: 4, replace: Replace.token("pfx") })],
      { salt },
    );
    try {
      return redactor.scrub(text);
    } finally {
      redactor.free();
    }
  };

  assert.equal(scrubbedWith("tag"), scrubbedWith("tag"), "the same secret and salt agree");
  assert.notEqual(scrubbedWith("tag"), scrubbedWith("other"), "another salt changes the digest");
  assert.notEqual(scrubbedWith("tag"), scrubbedWith(undefined), "absent takes the default tag");
});

test("a built-in rule's allowlist filters its own matches", () => {
  // `Rule.builtin` matches Python's builder, which offers no allowlists; a portable
  // document can carry them, and the engine applies them to the built-in rule's own
  // matches — which is why the spec type declares them for every rule kind.
  const redactor = CompiledRedactor.fromJson(
    JSON.stringify({
      rules: [
        { kind: "builtin", name: "jwt", builtin: "log:jwt_tokens", allow_exact: [JWT] },
      ],
    }),
  );
  try {
    assert.equal(redactor.scrub(`auth=${JWT}`), `auth=${JWT}`, "an allowlisted value is left alone");
    assert.equal(redactor.scrub("auth=nope"), "auth=nope");
  } finally {
    redactor.free();
  }
});

// --- policy and replacement ----------------------------------------------

test("allowlist and validator rejections never hide an overlapping secret", () => {
  // An allowlisted high-priority candidate must not suppress the secret inside it.
  const allowlisted = CompiledRedactor.fromRules([
    Rule.prefix("outer", ["aa-"], {
      minTail: 4,
      priority: 10,
      allowPrefixes: ["aa-AAAA"],
      replace: Replace.literal("[outer]"),
    }),
    Rule.prefix("inner", ["secret"], { minTail: 5, leftBoundary: "word" }),
  ]);
  assert.equal(allowlisted.scrub("aa-AAAA-secret12345"), "aa-AAAA-***");

  // The allowlist itself is real: the same candidate alone stays in clear.
  const allowed = CompiledRedactor.fromRules([
    Rule.prefix("sk", ["sk-"], { minTail: 4, allowExact: ["sk-public"] }),
  ]);
  assert.equal(allowed.scrub("sk-public sk-secret99"), "sk-public ***");

  // A validator that rejects a candidate cannot suppress the secret under it either.
  const validated = CompiledRedactor.fromRules([
    Rule.prefix("outer", ["abcdefgh-"], {
      minTail: 4,
      priority: 10,
      validator: "luhn",
      replace: Replace.literal("[outer]"),
    }),
    Rule.prefix("inner", ["secret"], { minTail: 3, leftBoundary: "word" }),
  ]);
  assert.equal(validated.scrub("abcdefgh-secret123"), "abcdefgh-***");

  // And a validator that accepts a real Luhn number still redacts it.
  const card = CompiledRedactor.fromRules([
    Rule.segment("card", [Seg.digits(16, undefined, { capture: true })], {
      validator: "luhn",
    }),
  ]);
  assert.equal(card.scrub("card 4111111111111111 end"), "card *** end");
  assert.equal(card.scrub("card 4111111111111112 end"), "card 4111111111111112 end");
});

test("a partial overlap merges fail-closed, and the unresolved view shows both", () => {
  const redactor = CompiledRedactor.fromRules([
    Rule.segment("outer", [Seg.literal("abcdefghij")], {
      leftBoundary: "none",
      rightBoundary: "none",
      priority: 10,
      replace: Replace.literal("<A>"),
    }),
    Rule.segment("inner", [Seg.literal("fghijklmno")], {
      leftBoundary: "none",
      rightBoundary: "none",
      replace: Replace.literal("<B>"),
    }),
  ]);

  assert.equal(redactor.scrub("abcdefghijklmno!"), "<A>!");
  assert.deepEqual(redactor.scrubReport("abcdefghijklmno!").counts, { outer: 1 });
  assert.deepEqual(redactor.findSpans("abcdefghijklmno!"), [
    { rule: "outer", label: "outer", start: 0, end: 15 },
  ]);
  assert.deepEqual(redactor.findSpans("abcdefghijklmno!", false), [
    { rule: "outer", label: "outer", start: 0, end: 10 },
    { rule: "inner", label: "inner", start: 5, end: 15 },
  ]);
});

test("report spans and findSpans are UTF-16 offsets, exact after an astral scalar", () => {
  const redactor = CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]);
  const text = "🔐 sk-abc12345";

  const report = redactor.scrubReport(text);
  assert.equal(report.text, "🔐 ***");
  assert.deepEqual(report.counts, { sk: 1 });
  assert.equal(report.spans.length, 1);
  const [span] = report.spans;
  assert.equal(text.slice(span.start, span.end), "sk-abc12345");
  assert.deepEqual(redactor.findSpans(text), report.spans);

  assert.equal(redactor.contains(text), true);
  assert.equal(redactor.contains("nothing here"), false);
});

test("compiled report counts preserve a rule named __proto__", () => {
  const redactor = CompiledRedactor.fromRules([
    Rule.prefix("__proto__", ["sk-"], { minTail: 4 }),
  ]);
  try {
    const report = redactor.scrubReport("sk-abc12345");
    assert.equal(Object.hasOwn(report.counts, "__proto__"), true);
    assert.equal(report.counts["__proto__"], 1);
    assert.deepEqual(report.counts, JSON.parse('{"__proto__":1}'));
  } finally {
    redactor.free();
  }
});

test("scrubFolded detects through an invisible scalar and splices the original", () => {
  const redactor = CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]);

  // The zero-width space hides the tail from a raw scan; the fold reveals it, and the
  // original text is what gets redacted.
  assert.equal(redactor.scrub("sk-\u200babc12345"), "sk-\u200babc12345");
  assert.equal(redactor.scrubFolded("sk-\u200babc12345"), "***");
  assert.equal(redactor.scrubFolded("sk-\u200babc12345", "ascii_printable"), "***");
});

test("scrubFolded covers non-ASCII fragments at credential boundaries", () => {
  const redactor = CompiledRedactor.fromRules([
    Rule.context("bare_auth", ["bearer"], [Seg.run("non_ws_delim", { min: 16 })], {
      sepChars: " \t",
      validator: "has_digit",
    }),
  ]);

  try {
    for (const value of ["tok1234567890abcdefé", "étok1234567890abcdef"]) {
      const text = `Bearer ${value}`;
      assert.equal(redactor.scrub(text), "Bearer ***");
      assert.equal(
        redactor.scrubFolded(text, "ascii_printable"),
        "Bearer ***",
        `the lossy fold left a fragment of ${value}`,
      );
    }
  } finally {
    redactor.free();
  }
});

test("scrubFolded separates an exceeded valid limit from an invalid one", () => {
  const redactor = CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]);

  refused("char_limit_exceeded", () => redactor.scrubFolded("abcdef", "ascii_printable", 2));
  refused("char_limit_exceeded", () => redactor.scrubFolded("a", "ascii_printable", 0));
  assert.equal(redactor.scrubFolded("", "ascii_printable", 0), "");
  assert.equal(redactor.scrubFolded("sk-abc12345", "ascii_printable", 64), "***");
  assert.equal(
    redactor.scrubFolded("abc", "ascii_printable", 2 ** 32 - 1),
    "abc",
    "u32::MAX itself remains a valid limit",
  );

  for (const maxChars of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, 2 ** 32]) {
    refused("invalid_argument", () =>
      redactor.scrubFolded("abcdef", "ascii_printable", maxChars),
    );
  }
  refused("invalid_mode", () => redactor.scrubFolded("abcdef", "nope"));
});

test("maxSpans refuses the scan instead of truncating the answer", () => {
  const redactor = CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })], {
    maxSpans: 1,
  });

  assert.equal(redactor.scrub("sk-abc12345"), "***");
  refused("span_limit_exceeded", () => redactor.scrub("sk-abc12345 sk-def67890"));
  refused("span_limit_exceeded", () => redactor.findSpans("sk-abc12345 sk-def67890"));
  refused("span_limit_exceeded", () => redactor.scrubReport("sk-abc12345 sk-def67890"));
});

test("fromRules refuses non-finite numeric fields instead of applying defaults", () => {
  // JSON.stringify writes NaN and infinities as null. In this schema null means
  // "absent", so serialization must not turn a bad limit into an unbounded scan or
  // a bad rule bound into the engine's default before validation can see it.
  for (const value of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    refused("invalid_spec", () => CompiledRedactor.fromRules([], { maxSpans: value }));
    refused("invalid_spec", () =>
      CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: value })]),
    );
  }
});

test("a spec is validated fail-closed before any text is scanned", () => {
  refused("invalid_json", () => CompiledRedactor.fromJson("not json"));
  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(JSON.stringify({ rules: [{ kind: "prefix", name: "p", prefixes: ["sk-"], min_typo: 4 }] })),
  );
  refused("invalid_rule", () =>
    CompiledRedactor.fromJson(JSON.stringify({ rules: [{ kind: "mask", name: "p" }] })),
  );
  // The engine compiles a built-in rule set itself, so a validator on one is refused;
  // the spec type does not offer the field for that reason.
  refused("invalid_spec", () =>
    CompiledRedactor.fromJson(
      JSON.stringify({
        rules: [{ kind: "builtin", name: "jwt", builtin: "log:jwt_tokens", validator: "luhn" }],
      }),
    ),
  );
  refused("invalid_spec", () =>
    CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["token"], matchmode: "exact" })),
  );
});

test("lone surrogates are refused on every compiled-handle string argument", () => {
  const redactor = CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]);
  const matcher = CompiledKeyMatcher.fromKeys(["token"]);

  for (const call of [
    () => redactor.scrub("\ud800"),
    () => redactor.scrubReport("ok \udc00"),
    () => redactor.findSpans("\ud800"),
    () => redactor.contains("\ud800"),
    () => redactor.scrubFolded("\ud800"),
    () => matcher.isSensitive("\ud800"),
    () => matcher.matchingKey("ok \udc00"),
    () => CompiledRedactor.fromJson('{"rules": [], "salt": "\ud800"}'),
  ]) {
    refused("argument_not_utf8", call);
  }

  // A builder spec value is serialized as JSON, so a lone surrogate crosses as an
  // escape the engine cannot decode: refused as undecodable JSON, never silently
  // replaced with U+FFFD and never scanned as different text.
  refused("invalid_json", () =>
    CompiledRedactor.fromRules([Rule.prefix("p", ["\ud800"], { minTail: 4 })]),
  );
});

// --- the key matcher ------------------------------------------------------

test("the key matcher answers the wfa segment contract", () => {
  const matcher = CompiledKeyMatcher.fromKeys(WFA_KEYS, {
    matchMode: "segment",
    separators: "._-",
  });

  for (const key of [
    "http.request.header.authorization",
    "http.request.header.cookie",
    "gen_ai.session.id",
    "user.email",
    "x.api-key.v1",
    "x.api_key",
    "x.api.key.v1",
    "messaging.batch.token",
  ]) {
    assert.equal(matcher.isSensitive(key), true, key);
  }
  // A longer word that merely starts with a configured entry is not that entry.
  assert.equal(matcher.isSensitive("tokenizer.version"), false);
  assert.equal(matcher.matchingKey("tokenizer.version"), undefined);
  assert.equal(matcher.isSensitive("x.api"), false);

  assert.equal(matcher.matchingKey("http.request.header.authorization"), "authorization");
  assert.equal(matcher.matchingKey("x.api-key.v1"), "api-key");
  assert.equal(matcher.matchingKey("x.api.key.v1"), "api.key");
  assert.equal(matcher.matchingKey("x.api_key"), "api_key");
});

test("the key matcher honours exact, substring and case sensitivity", () => {
  const exact = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "exact" });
  assert.equal(exact.isSensitive("token"), true);
  assert.equal(exact.isSensitive("x.token"), false);

  const substring = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "substring" });
  assert.equal(substring.isSensitive("tokenizer"), true);
  assert.equal(substring.matchingKey("my-token-here"), "token");

  assert.equal(CompiledKeyMatcher.fromKeys(["token"], { matchMode: "exact" }).isSensitive("TOKEN"), true);
  assert.equal(
    CompiledKeyMatcher.fromKeys(["token"], {
      matchMode: "exact",
      caseInsensitive: false,
    }).isSensitive("TOKEN"),
    false,
  );

  const custom = CompiledKeyMatcher.fromKeys(["secret"], { separators: "/" });
  assert.equal(custom.isSensitive("config/secret"), true);
  assert.equal(custom.isSensitive("config.secret"), false);

  const withExact = CompiledKeyMatcher.fromKeys(["token"], {
    matchMode: "substring",
    exactKeys: ["authorization"],
  });
  assert.equal(withExact.matchingKey("authorization"), "authorization");
  assert.equal(withExact.isSensitive("tokenizer"), true);
});

// --- the wfa telemetry replacement scenario -------------------------------

/** What a redacted attribute value reads as, the marker `wfa`'s scrubber uses. */
const REDACTED = "[REDACTED]";

/** Runs `wfa`'s `scrubAttributes` over a record, with the engine's two compiled handles. */
function scrubber() {
  const matcher = CompiledKeyMatcher.fromKeys(WFA_KEYS, {
    matchMode: "segment",
    separators: "._-",
    exactKeys: ["internalticket"],
  });
  const redactor = CompiledRedactor.fromRules(
    [
      Rule.builtin("pem", "log:pem_key_truncated"),
      Rule.builtin("userinfo", "log:uri_userinfo"),
      Rule.builtin("auth", "log:auth_headers"),
      Rule.builtin("jwt", "log:jwt_tokens"),
      Rule.builtin("email", "pii:contact_email"),
      Rule.builtin("airtable", "secret:airtable_token"),
      Rule.builtin("sendgrid", "secret:sendgrid_key"),
      Rule.builtin("webhook", "secret:webhook_secret"),
    ],
    { defaultReplace: REDACTED },
  );

  return {
    attribute(name, value) {
      // Built-in segments and the consumer's configured exact keys both fail closed
      // by name alone; exactKeys also applies the matcher's case-insensitive default.
      if (matcher.isSensitive(name)) {
        return REDACTED;
      }
      return typeof value === "string" ? redactor.scrub(value) : value;
    },
    attributes(attributes) {
      return Object.fromEntries(
        Object.entries(attributes).map(([name, value]) => [name, this.attribute(name, value)]),
      );
    },
    dispose() {
      redactor.free();
      matcher.free();
    },
  };
}

test("the compiled handles replace wfa's regex telemetry scrubber end to end", () => {
  const scrub = scrubber();
  try {
    assert.deepEqual(
      scrub.attributes({
        "http.request.method": "GET",
        "http.response.status_code": 200,
        "service.name": "wfa-api",
        "job.attempt": 2,
        "job.retried": false,
        "tokenizer.version": "3.1.0",
      }),
      {
        "http.request.method": "GET",
        "http.response.status_code": 200,
        "service.name": "wfa-api",
        "job.attempt": 2,
        "job.retried": false,
        "tokenizer.version": "3.1.0",
      },
      "ordinary attributes keep their values, and tokenizer.version is not a token key",
    );

    assert.deepEqual(
      scrub.attributes({
        "http.request.header.authorization": "Bearer first-secret",
        "http.request.header.cookie": "session=second-secret",
        "gen_ai.session.id": "third-secret",
        "messaging.batch.token": 42,
        "enduser.email": "not-an-address",
        "db.credential": "key-material",
        "internalTicket": "TCK-123",
      }),
      {
        "http.request.header.authorization": REDACTED,
        "http.request.header.cookie": REDACTED,
        "gen_ai.session.id": REDACTED,
        "messaging.batch.token": REDACTED,
        "enduser.email": REDACTED,
        "db.credential": REDACTED,
        "internalTicket": REDACTED,
      },
      "a sensitive key withholds its value even when the value is not a credential",
    );

    const airtable = `pat${"A".repeat(14)}.${"0123456789abcdef".repeat(4)}`;
    const sendgrid = `SG.${"B".repeat(22)}.${"C".repeat(43)}`;
    const webhook = `whsec_${"D".repeat(32)}`;

    assert.deepEqual(
      scrub.attributes({
        "url.full": "https://worker:hunter2@example.test/jobs/1",
        "http.request.header.x-custom": "Bearer abc123secret456789",
        "client.note": "bearer of bad news",
        "client.subject": "ada@example.test",
        "auth.raw": JWT,
        "client.pem": PEM_BLOCK,
        "client.pem.truncated": TRUNCATED_PEM,
        "vendor.airtable": airtable,
        "vendor.sendgrid": sendgrid,
        "vendor.webhook": webhook,
      }),
      {
        // The user-info span and the email span inside it overlap, so the fail-closed
        // union replaces the whole credential — no fragment of it survives in clear.
        "url.full": `https://worker:${REDACTED}/jobs/1`,
        "http.request.header.x-custom": `Bearer ${REDACTED}`,
        "client.note": "bearer of bad news",
        "client.subject": REDACTED,
        "auth.raw": REDACTED,
        "client.pem": REDACTED,
        "client.pem.truncated": `failed parsing ${REDACTED}`,
        "vendor.airtable": REDACTED,
        "vendor.sendgrid": REDACTED,
        "vendor.webhook": REDACTED,
      },
      "values are scrubbed in place, keeping the surrounding context",
    );

    // Only the sensitive part of a longer value is replaced.
    assert.equal(scrub.attribute("job.name", "notify ada@example.test"), `notify ${REDACTED}`);
    // Nothing to hide stays byte-identical.
    const clean = "POST /v1/realms/abc/records completed in 42 ms";
    assert.equal(scrub.attribute("job.name", clean), clean);
  } finally {
    scrub.dispose();
  }
});

// --- the handle lifetime --------------------------------------------------

test("a compiled redactor releases its handle once, and every later call refuses", () => {
  const redactor = CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]);
  assert.equal(typeof redactor[Symbol.dispose], "function");
  assert.equal(redactor.scrub("sk-abc12345"), "***");

  redactor.free();
  // A double free is a no-op, not a fault: `using` plus an explicit `free()` is safe.
  redactor.free();
  redactor[Symbol.dispose]();

  for (const call of [
    () => redactor.scrub("sk-abc12345"),
    () => redactor.scrubReport("sk-abc12345"),
    () => redactor.findSpans("sk-abc12345"),
    () => redactor.contains("sk-abc12345"),
    () => redactor.scrubFolded("sk-abc12345"),
  ]) {
    const error = refused("handle_disposed", call);
    assert.ok(error instanceof TorsError, "a released handle raises the package's own error");
  }

  // The released handle left the module usable: a fresh compile still scrubs.
  const fresh = CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })]);
  try {
    assert.equal(fresh.scrub("sk-abc12345"), "***");
  } finally {
    fresh.free();
  }
});

test("a compiled key matcher releases its handle once, and every later call refuses", () => {
  const matcher = CompiledKeyMatcher.fromKeys(["token"]);
  assert.equal(typeof matcher[Symbol.dispose], "function");
  assert.equal(matcher.isSensitive("x.token"), true);

  matcher[Symbol.dispose]();
  matcher.free();
  matcher.free();

  for (const call of [() => matcher.isSensitive("x.token"), () => matcher.matchingKey("x.token")]) {
    refused("handle_disposed", call);
  }
});
