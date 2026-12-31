/**
 * Executable tests for the worked examples in `docs/wasm.md`, `tors-wasm/js/README.md`,
 * and the canonical scrub contracts in `docs/api.md`, matching the discipline of
 * `tests/test_docs_examples.py`.
 *
 * Every example is executed against the built `@azx-pbc/tors` package to verify its real
 * runtime behavior and outputs without coupling tests to markdown prose or comment spacing.
 */

import assert from "node:assert/strict";

import {
  CompiledKeyMatcher,
  CompiledRedactor,
  LOG_RULES_ALL,
  LOG_RULES_DEFAULT,
  PII_RULES_STRUCTURED,
  foldWithOffsets,
  hasVisibleInk,
  scrubLogText,
  scrubPii,
  scrubPiiReport,
  scrubSecrets,
  scrubSecretsReport,
  stripControls,
  stripInvisible,
  stripUnstorable,
  unfoldSpans,
} from "@azx-pbc/tors";
import { Replace, Rule, Seg } from "@azx-pbc/tors/builders";

import { refused, test, withHandle } from "./support.mjs";

test("docs built-in scrubbers return their documented outputs", () => {
  assert.equal(scrubLogText("GET /login?password=hunter2"), "GET /login?password=***");
  // The cross-rule corner the docs quote: the first call is already the fixed point.
  assert.equal(scrubLogText("x://u:p&pwd=a/b&x@h"), "x://u:***@h");
  assert.equal(scrubSecrets("AKIAIOSFODNN7EXAMPLE"), "AKIA~d46f248e6407");
  assert.equal(scrubPii("george@example.com"), "@example.com~3efaacf93a33");
  assert.equal(
    scrubPii("4111111111111111", PII_RULES_STRUCTURED),
    "cc~3be2868c8a98",
    "structured PII families are opt-in through PII_RULES_STRUCTURED",
  );
  const token = scrubSecrets("AKIAIOSFODNN7EXAMPLE");
  assert.equal(
    scrubLogText(`Authorization: Bearer ${token}`, "all"),
    `Authorization: Bearer ${token}`,
  );
  assert.equal(
    scrubLogText(`Authorization: Bearer ${token}extra`, "all"),
    "Authorization: Bearer ***",
  );

  const report = scrubSecretsReport("🔐 AKIAIOSFODNN7EXAMPLE");
  assert.equal(report.text, "🔐 AKIA~d46f248e6407");
  assert.deepEqual(report.redacted, { aws_access_key: 1 });
  assert.deepEqual(report.spans[0], { type: "aws_access_key", start: 3, end: 23 });
  assert.equal(
    "🔐 AKIAIOSFODNN7EXAMPLE".slice(report.spans[0].start, report.spans[0].end),
    "AKIAIOSFODNN7EXAMPLE",
  );
});

test("docs builtin namespace presets select a whole family as one rule", () => {
  const family = CompiledRedactor.fromRules([
    Rule.builtin("log", "log:all"),
    Rule.builtin("secrets", "secret:all"),
    Rule.builtin("pii", "pii:all", { allowExact: ["public@example.com"] }),
  ]);
  try {
    assert.equal(
      family.scrub("Bearer status-secret card 4111111111111111"),
      "Bearer *** card ***",
    );
  } finally {
    family.free();
  }

  const preset = CompiledRedactor.fromRules([Rule.builtin("family", "log:all")]);
  try {
    const divergent = "https://u:p@h\\nDETAIL:secret";
    assert.equal(preset.scrub(divergent), "https://******");
    assert.equal(scrubLogText(divergent, "all"), "https://***");
  } finally {
    preset.free();
  }
});

test("docs log-text opt-in lanes and their compiled builtins match runtime behavior", () => {
  assert.equal(
    scrubLogText("connect postgres://worker@db.internal:5432/prod", ["uri_userinfo_full"]),
    "connect postgres://***@db.internal:5432/prod",
  );
  assert.equal(
    scrubLogText("retry with Bearer status-secret", ["bare_bearer"]),
    "retry with Bearer ***",
  );
  assert.equal(scrubLogText("key=x", ["uri_query_creds_bare"]), "key=***");
  assert.equal(
    scrubLogText("Authorization: Basic abc==", ["auth_headers_extended"]),
    "Authorization: Basic ***",
  );
  assert.equal(
    scrubLogText("Authorization: opaque_tok", ["auth_headers_strict"]),
    "Authorization: ***",
  );
  assert.equal(scrubLogText("Bearer 1234567890", ["bare_bearer_strict"]), "Bearer ***");
  assert.equal(scrubLogText("x-api-key: sk-live-1", ["api_key_headers"]), "x-api-key: ***");
  assert.equal(
    scrubLogText("fetch postgres://worker@db:5432/p", ["uri_userinfo_passwordless"]),
    "fetch postgres://***@db:5432/p",
  );

  // Uses `try / finally` rather than `using` so the suite runs on the declared Node 22 floor.
  const worker = CompiledRedactor.fromRules([
    Rule.builtin("userinfo_full", "log:uri_userinfo_full"),
    Rule.builtin("bearer", "log:bare_bearer"),
  ]);
  try {
    assert.equal(
      worker.scrub(
        "connect postgres://worker@db.internal:5432/prod with Bearer status-secret",
      ),
      "connect postgres://***@db.internal:5432/prod with Bearer ***",
    );
  } finally {
    worker.free();
  }
});

test("docs bare Bearer delimiter and residual examples match runtime behavior", () => {
  // The documented right boundary: a direct `:` that closes the phrase plus the
  // punctuation and escaped-whitespace delimiters end a bare credential, while
  // a colon that does not close the phrase stays value content.
  assert.equal(
    scrubLogText("retry with Bearer abc123secret: token expired", ["bare_bearer"]),
    "retry with Bearer ***: token expired",
  );
  assert.equal(scrubLogText("Bearer abc123secret:", ["bare_bearer"]), "Bearer ***:");
  assert.equal(scrubLogText("Bearer abc123secret!", ["bare_bearer_strict"]), "Bearer ***!");
  assert.equal(scrubLogText("Bearer abc123secret\\n", ["bare_bearer"]), "Bearer ***\\n");
  assert.equal(scrubLogText("Bearer YWJjMTIz==:", ["bare_bearer"]), "Bearer ***:");
  for (const text of [
    "Bearer host:8080",
    "Bearer https://example.com",
    "Bearer user:pass",
    'Bearer key:"val"',
    "Bearer abc123secret:expired",
    "Bearer abc123secret:8080",
    '{"msg":"Bearer abc123secret:"}',
    "Bearer realm=`cmd`",
  ]) {
    assert.equal(scrubLogText(text, ["bare_bearer"]), text, text);
  }

  // Each reserved name the docs list keeps its colon under the bare lanes and
  // masks through the lane that owns it under the whole-log preset. An unknown
  // token-shaped name is judged by its own shape, and an `=` anchor stays
  // monotonic under all.
  for (const [text, masked] of [
    ["Bearer Authorization: secret", "Bearer Authorization: ***"],
    ["Bearer Set-Cookie: sid=secret", "Bearer Set-Cookie: ***"],
    ["Bearer x-api-key: secret", "Bearer x-api-key: ***"],
    ["Bearer access_token: secret", "Bearer access_token: ***"],
  ]) {
    assert.equal(scrubLogText(text, ["bare_bearer"]), text, text);
    assert.equal(scrubLogText(text, "all"), masked, text);
  }
  assert.equal(
    scrubLogText("Bearer x-proxy-authorization: secret", ["bare_bearer"]),
    "Bearer x-proxy-authorization: secret",
  );
  assert.equal(
    scrubLogText("Bearer x-proxy-authorization: secret", "all"),
    "Bearer x-proxy-authorization: secret",
  );
  assert.equal(scrubLogText("Bearer custom_key: value", ["bare_bearer"]), "Bearer ***: value");
  assert.equal(scrubLogText("Bearer sessionid: value", ["bare_bearer"]), "Bearer sessionid: value");
  assert.equal(scrubLogText("Bearer sessionid: value", ["bare_bearer_strict"]), "Bearer ***: value");
  assert.equal(scrubLogText("Bearer x-api-key=!secret", "all"), "Bearer x-api-key=***");

  // The documented query residual: the default preset cannot cross an
  // unencoded space, the encoded spellings mask whole, and the bare lanes mask
  // the value.
  const callback = "callback url=https://api.test/cb?auth=Bearer abc123secret&";
  assert.equal(
    scrubLogText(callback),
    "callback url=https://api.test/cb?auth=*** abc123secret&",
  );
  assert.equal(scrubLogText(callback, "all"), "callback url=https://api.test/cb?auth=*** ***&");
  for (const lane of ["bare_bearer", "bare_bearer_strict"]) {
    assert.equal(
      scrubLogText(callback, [lane]),
      "callback url=https://api.test/cb?auth=Bearer ***&",
      lane,
    );
  }
  for (const encoded of ["?auth=Bearer%20abc123secret&", "?auth=Bearer+abc123secret&"]) {
    assert.equal(scrubLogText(encoded), "?auth=***&", encoded);
  }
});

test("docs api-key comma-OWS list examples match runtime behavior", () => {
  assert.equal(scrubLogText("x-api-key: k1, k2", ["api_key_headers"]), "x-api-key: ***");
  assert.equal(
    scrubLogText("x-api-key: k1, k2 request_id=abc", ["api_key_headers"]),
    "x-api-key: *** request_id=abc",
  );
  assert.equal(
    scrubLogText("x-api-key: ***, k2", ["api_key_headers"]),
    "x-api-key: ***, ***",
  );
  // The documented boundaries: an active-owner following header, ordinary
  // prose that masks as value content, a preserved trailing field, quoted and
  // mixed lists that mask atomically, a closer-led preserved control, and the
  // comma-only value that keeps its own text.
  assert.equal(scrubLogText("x-api-key: missing, retrying", ["api_key_headers"]), "x-api-key: ***");
  assert.equal(
    scrubLogText("x-api-key: k1, Cookie: sid=1", ["api_key_headers"]),
    "x-api-key: ***",
  );
  assert.equal(
    scrubLogText("x-api-key: k1, Cookie: sid=1", ["api_key_headers", "cookie_headers"]),
    "x-api-key: ***, Cookie: ***",
  );
  assert.equal(
    scrubLogText("x-api-key: Cookie: \"sid=tok1\"", ["api_key_headers", "cookie_headers"]),
    "x-api-key: Cookie: \"***\"",
  );
  assert.equal(
    scrubLogText("x-api-key: access_token=prefix secret123", "all"),
    "x-api-key: ***",
  );
  assert.equal(
    scrubLogText('x-api-key: Cookie: "sid=tok1" secret2', "all"),
    "x-api-key: ***",
  );
  assert.equal(
    scrubLogText("x-api-key: k1, x-api-key: k2", ["api_key_headers"]),
    "x-api-key: ***, x-api-key: ***",
  );
  assert.equal(
    scrubLogText("x-api-key: k1, k2=pad", ["api_key_headers"]),
    "x-api-key: ***, k2=pad",
  );
  assert.equal(
    scrubLogText('x-api-key: "k1", k2', ["api_key_headers"]),
    'x-api-key: ***',
  );
  assert.equal(
    scrubLogText('x-api-key: k1, "k2"', ["api_key_headers"]),
    'x-api-key: ***',
  );
  assert.equal(
    scrubLogText('x-api-key: k1, "k2", k3', ["api_key_headers"]),
    'x-api-key: ***',
  );
  assert.equal(
    scrubLogText("x-api-key: k1, (k2), k3", ["api_key_headers"]),
    "x-api-key: ***), k3",
  );
  assert.equal(scrubLogText("x-api-key: ,", ["api_key_headers"]), "x-api-key: ,");
  assert.equal(
    scrubLogText("x-api-key: k1,\u00a0k2", ["api_key_headers"]),
    "x-api-key: ***,\u00a0k2",
  );
  // The separate comma/default contracts the docs promise: the default preset
  // and the strict auth lane keep their own rules.
  assert.equal(scrubLogText("x-api-key: k1, k2", LOG_RULES_DEFAULT), "x-api-key: k1, k2");
  assert.equal(
    scrubLogText("Authorization: Bearer k1, k2", ["auth_headers_strict"]),
    "Authorization: Bearer ***, k2",
  );
});

test("docs URI-query header boundaries, correlation tails, and status diagnostics match runtime behavior", () => {
  for (const name of [
    "x-goog-api-key",
    "x_goog_api_key",
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
  ]) {
    const text = `GET https://x/v1?${name}=tok_secret rejected`;
    const expected = `GET https://x/v1?${name}=*** rejected`;
    for (const rules of [["api_key_headers"], "all"]) {
      assert.equal(scrubLogText(text, rules), expected, `${name} in ${JSON.stringify(rules)}`);
      assert.equal(scrubLogText(expected, rules), expected, `${name} fixed point`);
    }
  }
  for (const name of ["proxy-authorization", "proxy_authorization", "authorization"]) {
    for (const [text, expected] of [
      [`GET https://x/v1?${name}=tok_secret rejected`, `GET https://x/v1?${name}=***`],
      [`GET https://x/v1?${name}=CustomScheme SECRETVALUE`, `GET https://x/v1?${name}=***`],
      [
        `GET https://x/v1?${name}=Bearer tok123 rejected`,
        `GET https://x/v1?${name}=Bearer *** rejected`,
      ],
    ]) {
      for (const rules of [["auth_headers_strict"], "all"]) {
        assert.equal(scrubLogText(text, rules), expected, `${name} in ${JSON.stringify(rules)}`);
        assert.equal(scrubLogText(expected, rules), expected, `${name} fixed point`);
      }
    }
  }
  for (const [text, rules, expected] of [
    [
      "GET https://x/v1?x-api-key=tok_secret (401 Unauthorized)",
      "all",
      "GET https://x/v1?x-api-key=*** (401 Unauthorized)",
    ],
    [
      'GET https://x/v1?api_key=S "401 Unauthorized"',
      ["api_key_headers"],
      'GET https://x/v1?api_key=*** "401 Unauthorized"',
    ],
    [
      "GET https://x/v1?authorization=Bearer tok123\trejected",
      ["auth_headers_strict"],
      "GET https://x/v1?authorization=Bearer ***\trejected",
    ],
    ["GET https://x/v1?api_key=tok, retrying", ["api_key_headers"], "GET https://x/v1?api_key=***, retrying"],
    ['GET https://x?api_key="a&token=secret" rejected', "all", 'GET https://x?api_key="***" rejected'],
    ['GET https://x?api_key="tok_secret"SECRETMARK rejected', "all", "GET https://x?api_key=*** rejected"],
    [
      'GET https://x?api_key="a"SECRETMARK;password=secret", "status": 401',
      "all",
      'GET https://x?api_key=***", "status": 401',
    ],
  ]) {
    assert.equal(scrubLogText(text, rules), expected, text);
    assert.equal(scrubLogText(expected, rules), expected, `${text} fixed point`);
  }
  for (const [text, expected] of [
    ['{"url": "https://x?api_key=tok", "status": 401}', '{"url": "https://x?api_key=***", "status": 401}'],
    [
      '{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}',
      '{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}',
    ],
    [
      '{"url":"https://x?api_key=abc;password=secret", "status": 401}',
      '{"url":"https://x?api_key=***", "status": 401}',
    ],
  ]) {
    const out = scrubLogText(text, "all");
    assert.equal(out, expected, text);
    assert.deepEqual(JSON.parse(out), JSON.parse(expected), text);
    assert.equal(out.includes("secret"), false, text);
  }
  for (const spec of ["log:api_key_headers", "log:all"]) {
    withHandle(CompiledRedactor.fromRules([Rule.builtin("cred", spec)]), (redactor) => {
      for (const text of ["?api_key=***", "?api_key=*** rejected"]) {
        assert.equal(redactor.scrub(text), text, `${spec}: ${text}`);
        assert.deepEqual(redactor.findSpans(text), [], `${spec}: ${text}`);
        assert.deepEqual(redactor.scrubReport(text).spans, [], `${spec}: ${text}`);
        assert.equal(redactor.contains(text), false, `${spec}: ${text}`);
      }
    });
  }
  for (const spec of [
    "log:default",
    "log:uri_query_creds_extended",
    "log:uri_query_creds_bare",
  ]) {
    withHandle(CompiledRedactor.fromRules([Rule.builtin("cred", spec)]), (redactor) => {
      const spans = redactor.findSpans("?api_key=***");
      assert.equal(spans.length, 1, spec);
      assert.equal("?api_key=***".slice(spans[0].start, spans[0].end), "***", spec);
      assert.equal(redactor.contains("?api_key=***"), true, spec);
    });
  }

  const token = scrubSecrets("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij");
  assert.equal(token, "Bearer~2cfeea2142b1");
  const correlation = `Authorization: ${token} :: 401`;
  for (const rules of [["auth_headers_strict"], "all"]) {
    assert.equal(scrubLogText(correlation, rules), correlation, JSON.stringify(rules));
  }
  assert.equal(
    scrubLogText(`Authorization: ${token}&hunter2secret`, "all"),
    `Authorization: ${token}&***`,
  );
  assert.equal(
    scrubLogText(`Authorization: ${token} :: 401 : ) )SECRETMARK42`, "all"),
    `Authorization: ${token} ***`,
  );
  for (const rules of [["auth_headers"], ["auth_headers_extended"], ["auth_headers_strict"], "all"]) {
    assert.equal(
      scrubLogText("Authorization: Bearer super_secret_token_987654321 :: 401", rules),
      "Authorization: Bearer *** :: 401",
      JSON.stringify(rules),
    );
  }
  assert.equal(
    scrubLogText("Authorization: Bearer super_secret_token_987654321 :: 600", [
      "auth_headers_extended",
    ]),
    "Authorization: Bearer *** :: 600",
  );
  const extendedQuoted = '{"Authorization": "Bearer~2cfeea2142b1 :: 401"}';
  assert.equal(scrubLogText(extendedQuoted, ["auth_headers_extended"]), extendedQuoted);
});

test("docs escaped-whitespace owner and status-tail lane examples match runtime behavior", () => {
  for (const [text, rules, expected] of [
    ["GET https://x/v1?api_key=\\tSECRETMARK42 rejected", ["api_key_headers"], "GET https://x/v1?api_key=\\t*** rejected"],
    ["GET https://x/v1?api_key=\\tSECRETMARK42 rejected", "all", "GET https://x/v1?api_key=\\t*** rejected"],
    ["GET https://x/v1?api_key=\\t,", ["api_key_headers", "uri_query_creds_extended"], "GET https://x/v1?api_key=***"],
    ["GET https://x/v1?api_key=\\tSECRETMARK42 rejected", "default", "GET https://x/v1?api_key=*** rejected"],
    ["Authorization: opaque_tok :: 401", ["auth_headers_strict"], "Authorization: ***"],
    ["Authorization: opaque_tok :: 401", "all", "Authorization: ***"],
    ["Authorization: opaque_tok :: 401", ["auth_headers"], "Authorization: opaque_tok :: 401"],
    [
      "Authorization: opaque_tok_with_digit_123456 :: 401",
      ["auth_headers_extended"],
      "Authorization: *** :: 401",
    ],
  ]) {
    assert.equal(scrubLogText(text, rules), expected, `${text} under ${JSON.stringify(rules)}`);
  }
});

test("docs non-strict unknown-scheme status diagnostics match runtime behavior", () => {
  const cases = [
    ["Authorization: CustomScheme tok123 :: 401", "Authorization: CustomScheme *** :: 401"],
    ['Authorization: CustomScheme "tok123" :: 401', "Authorization: CustomScheme *** :: 401"],
    ["Authorization: CustomScheme k1, k2 :: 401", "Authorization: CustomScheme *** :: 401"],
    [
      '{"Authorization": "CustomScheme tok123 :: 401"}',
      '{"Authorization": "CustomScheme ***"}',
    ],
  ];
  for (const rules of [["auth_headers"], ["auth_headers_extended"]]) {
    for (const [text, expected] of cases) {
      assert.equal(scrubLogText(text, rules), expected, `${text} under ${JSON.stringify(rules)}`);
    }
  }
});

test("docs quoted and mixed strict header list examples match runtime behavior", () => {
  const keys = ["api_key_headers"];
  const strict = ["auth_headers_strict"];
  const cases = [
    ['x-api-key: "KEY_ONE", "KEY_TWO"', keys, "x-api-key: ***"],
    ['x-api-key: k1, "k2"', keys, "x-api-key: ***"],
    ['x-api-key: k1, "k2", k3', keys, "x-api-key: ***"],
    ['x-api-key: k1, " secret"', keys, "x-api-key: ***"],
    ["x-goog-api-key: k1,k1; \"k2\",\"k2\"", keys, "x-goog-api-key: ***"],
    ['x-api-key: "***", "KEY_TWO"', keys, 'x-api-key: "***", ***'],
    ['x-api-key: "***", "***"', keys, 'x-api-key: "***", "***"'],
    ['x-api-key: "KEY_ONE"extra', keys, "x-api-key: ***"],
    ['x-api-key: "KEY_ONE"extra, "KEY_TWO"', keys, "x-api-key: ***"],
    [
      "curl -H 'x-api-key: \"KEY_ONE\"' https://x",
      keys,
      "curl -H 'x-api-key: \"***\"' https://x",
    ],
    [
      "curl -H 'x-api-key: \"KEY_ONE\", status=500' https://x",
      keys,
      "curl -H 'x-api-key: \"***\", status=500' https://x",
    ],
    [
      "curl -H 'x-api-key: \"KEY_ONE\", \"KEY_TWO\"' https://x",
      keys,
      "curl -H 'x-api-key: ***' https://x",
    ],
    [
      "curl -H 'x-api-key: \"KEY_ONE\"extra' https://x",
      keys,
      "curl -H 'x-api-key: ***' https://x",
    ],
    [String.raw`r'x-api-key: k1, \"k2\"'`, keys, "r'x-api-key: ***'"],
    [String.raw`r'x-api-key: k1, \"secret'`, keys, "r'x-api-key: ***'"],
    [String.raw`r'x-api-key: k1, \"'`, keys, String.raw`r'x-api-key: ***, \"'`],
    [String.raw`x-api-key: k1, \"`, keys, String.raw`x-api-key: ***, \"`],
    ["x-api-key: k1, (k2), k3", keys, "x-api-key: ***), k3"],
    ['Authorization: "KEY_ONE", "KEY_TWO"', strict, "Authorization: ***"],
    ['Authorization: k1, "k2"', strict, "Authorization: ***"],
    ['Authorization: CustomScheme k1, "k2"', strict, "Authorization: ***"],
    ['Authorization: CustomScheme k1, "a status=SECRET"', strict, "Authorization: ***"],
    ['Authorization: CustomScheme k1, "value"', strict, "Authorization: ***"],
    ['Authorization: CustomScheme k1, "k2" extra_secret', strict, "Authorization: ***"],
    [
      'Authorization: CustomScheme k1, "next": "safe"}',
      strict,
      'Authorization: ***, "next": "safe"}',
    ],
    ['Authorization: ***, "k2"', strict, "Authorization: ***, ***"],
  ];
  for (const [text, rules, expected] of cases) {
    const out = scrubLogText(text, rules);
    assert.equal(out, expected, `${text} under ${JSON.stringify(rules)}`);
    assert.equal(scrubLogText(out, rules), out, `${text} fixed point`);
    for (const marker of ["KEY_ONE", "KEY_TWO", "extra_secret"]) {
      if (!expected.includes(marker)) {
        assert.equal(out.includes(marker), false, `${marker} leaked in ${out}`);
      }
    }
  }
});

test("docs comma-joined quoted cookie examples match runtime behavior", () => {
  const cookie = ["cookie_headers"];
  const cases = [
    ['Cookie: theme="dark", session=SECRETVALUE', "Cookie: ***"],
    ['Cookie: a="1", b="SECRET", c=SECRET2', "Cookie: ***"],
    ['Cookie: a="foo\', bar", b=SECRET', "Cookie: ***"],
    [
      'Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE',
      "Cookie: ***",
    ],
    ['Cookie: theme="dark", "user": "ada"', 'Cookie: ***, "user": "ada"'],
    ['Cookie: theme="dark", status=500', "Cookie: ***"],
    [
      'Cookie: theme="dark"\r\nHost: example.com',
      "Cookie: ***\r\nHost: example.com",
    ],
    [String.raw`Cookie: theme="a\\", session=SECRET`, "Cookie: ***"],
  ];
  for (const [text, expected] of cases) {
    const out = scrubLogText(text, cookie);
    assert.equal(out, expected, text);
    assert.equal(scrubLogText(out, cookie), out, `${text} fixed point`);
    assert.equal(out.includes("SECRET"), false, `${text} leaked`);
  }
  const jsonText = '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}';
  const jsonOut = scrubLogText(jsonText, cookie);
  assert.equal(jsonOut, '{"msg": "hdr Cookie: ***", "user": "ada"}');
  assert.deepEqual(JSON.parse(jsonOut), { msg: "hdr Cookie: ***", user: "ada" });
  const reprText = "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}";
  assert.equal(scrubLogText(reprText, cookie), "{'msg': 'hdr Cookie: ***', 'user': 'ada'}");
});

test("docs serialized multi-value header array examples match runtime behavior", () => {
  const cases = [
    [
      '{"x-api-key": ["TOPSECRET1231", "TOPSECRET1232"], "user": "ada"}',
      ["api_key_headers"],
      '{"x-api-key": ["***", "***"], "user": "ada"}',
    ],
    [
      '{"set-cookie": ["session=TOPSECRET123; Path=/"], "user": "ada"}',
      ["cookie_headers"],
      '{"set-cookie": ["***"], "user": "ada"}',
    ],
    [
      "{'set-cookie': ['session=TOPSECRET123; Path=/'], 'user': 'ada'}",
      ["cookie_headers"],
      "{'set-cookie': ['***'], 'user': 'ada'}",
    ],
    [
      '{"cookie": ["analytics", "functional"]}',
      ["cookie_headers"],
      '{"cookie": ["analytics", "functional"]}',
    ],
    [
      '{"cookie": ["analytics", "session=SECRET"], "user": "ada"}',
      ["cookie_headers"],
      '{"cookie": ["analytics", "***"], "user": "ada"}',
    ],
    [
      '{"cookie": ["failed to parse Cookie: sid=SECRET", "a=1"]}',
      ["cookie_headers"],
      '{"cookie": ["failed to parse Cookie: ***", "***"]}',
    ],
    [
      '{"cookie": ["analytics", {"cookie": ["msg: Cookie: sid=SECRET"]}]}',
      ["cookie_headers"],
      '{"cookie": ["analytics", {"cookie": ["msg: Cookie: ***"]}]}',
    ],
    [
      '{"authorization": ["Bearer A", "Bearer B"], "user": "ada"}',
      ["auth_headers"],
      '{"authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}',
    ],
    [
      '{"authorization": ["Bearer t1", "Custom t2"], "user": "ada"}',
      ["auth_headers_strict"],
      '{"authorization": ["Bearer ***", "***"], "user": "ada"}',
    ],
    [
      '{"authorization": ["DPoP t1", "prose"], "user": "ada"}',
      ["auth_headers_extended"],
      '{"authorization": ["DPoP ***", "prose"], "user": "ada"}',
    ],
    [
      '{"authorization": ["msg: Authorization: Bearer SECRET", "Bearer OTHER"]}',
      ["auth_headers"],
      '{"authorization": ["msg: Authorization: Bearer ***", "Bearer ***"]}',
    ],
    [
      '{"x-api-key": [123, null, true, false, "secret"], "user": "ada"}',
      ["api_key_headers"],
      '{"x-api-key": [123, null, true, false, "***"], "user": "ada"}',
    ],
    [
      '{"x-api-key": [{"token": "x"}], "user": "ada"}',
      ["api_key_headers"],
      '{"x-api-key": [{"token": "***"}], "user": "ada"}',
    ],
    [
      '{"x-api-key": ["A", "user": "ada"}',
      ["api_key_headers"],
      '{"x-api-key": ["***", "user": "ada"}',
    ],
    [
      '{"x-api-key": ["A",}',
      ["api_key_headers"],
      '{"x-api-key": ["***",}',
    ],
    ['{"x-api-key": []}', ["api_key_headers"], '{"x-api-key": []}'],
    [
      '{"authorization": ["Bearer ***"]}',
      ["auth_headers"],
      '{"authorization": ["Bearer ***"]}',
    ],
    [
      '{"authorization": ["Bearer Cookie: sid=SECRET"]}',
      "default",
      '{"authorization": ["Bearer Cookie: ***"]}',
    ],
  ];
  for (const [text, rules, expected] of cases) {
    const out = scrubLogText(text, rules);
    assert.equal(out, expected, `${text} under ${JSON.stringify(rules)}`);
    assert.equal(scrubLogText(out, rules), out, `${text} fixed point`);
  }

  const obj = { "x-api-key": ["a", "b"], user: "ada" };
  const expectedObj = { "x-api-key": ["***", "***"], user: "ada" };
  const serializers = {
    compact: [JSON.stringify(obj), JSON.stringify(expectedObj)],
    pretty_lf: [JSON.stringify(obj, null, 2), JSON.stringify(expectedObj, null, 2)],
    pretty_crlf: [
      JSON.stringify(obj, null, 2).replaceAll("\n", "\r\n"),
      JSON.stringify(expectedObj, null, 2).replaceAll("\n", "\r\n"),
    ],
    depth1: [JSON.stringify(JSON.stringify(obj)), JSON.stringify(JSON.stringify(expectedObj))],
  };
  for (const [serializer, [text, expected]] of Object.entries(serializers)) {
    const out = scrubLogText(text, ["api_key_headers"]);
    assert.equal(out, expected, serializer);
    assert.equal(scrubLogText(out, ["api_key_headers"]), out, serializer);
    if (serializer === "depth1") {
      assert.deepEqual(JSON.parse(JSON.parse(out)), expectedObj);
    } else {
      assert.deepEqual(JSON.parse(out), expectedObj);
    }
  }

  const astral = '🔐 {"x-api-key": ["SECRETALPHA", "SECRETBETA"], "user": "ada"}';
  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("keys", "log:api_key_headers")]),
    (redactor) => {
      assert.equal(redactor.scrub(astral), '🔐 {"x-api-key": ["***", "***"], "user": "ada"}');
      assert.deepEqual(
        redactor.scrubReport(astral).spans.map((span) => astral.slice(span.start, span.end)),
        ["SECRETALPHA", "SECRETBETA"],
      );
    },
  );

  withHandle(
    CompiledRedactor.fromRules(
      [
        Rule.builtin("keys", "log:api_key_headers", {
          allowPrefixes: ["public-"],
          allowExact: ["also-ok"],
        }),
      ],
    ),
    (redactor) => {
      const text = '{"x-api-key": ["public-a", "secret-1", "also-ok"], "user": "ada"}';
      assert.equal(
        redactor.scrub(text),
        '{"x-api-key": ["public-a", "***", "also-ok"], "user": "ada"}',
      );
    },
  );

  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("keys", "log:api_key_headers")], { maxSpans: 1 }),
    (redactor) => {
      assert.equal(
        redactor.scrub('{"x-api-key": ["secret-1"], "user": "ada"}'),
        '{"x-api-key": ["***"], "user": "ada"}',
      );
      refused("span_limit_exceeded", () =>
        redactor.scrub('{"x-api-key": ["secret-1", "secret-2"], "user": "ada"}'),
      );
    },
  );

  withHandle(
    CompiledRedactor.fromRules([Rule.builtin("cookie", "log:cookie_headers")], {
      maxSpans: 1,
    }),
    (redactor) => {
      const text = '{"set-cookie": ["session=SECRET1; Path=/", "session=SECRET2; Path=/"]}';
      refused("span_limit_exceeded", () => redactor.scrub(text));
    },
  );

  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("keys", "log:api_key_headers", { replace: Replace.token("tok") }),
    ]),
    (redactor) => {
      const tokenized = JSON.parse(
        redactor.scrub('{"x-api-key": ["SECRETALPHA", "SECRETBETA"], "user": "ada"}'),
      )["x-api-key"];
      assert.notEqual(tokenized[0], tokenized[1]);
      assert.ok(tokenized.every((value) => value.startsWith("tok~")));
    },
  );

  // Explicit out-of-scope deferrals keep their legacy shapes.
  for (const [text, rules, expected] of [
    ['{"access_token": ["t1", "t2"]}', "all", '{"access_token": ***"t1", "t2"]}'],
    ["map[Set-Cookie:[x=1]]", "all", "map[Set-Cookie:[x=1]]"],
    ["x-api-key: [k1]", ["api_key_headers"], "x-api-key: ***]"],
    ["{'x-api-key': ('k1', 'k2')}", ["api_key_headers"], "{'x-api-key': ***)}"],
    [
      '{"authorization": ["msg: Authorization: Bearer ***"]}',
      ["auth_headers"],
      '{"authorization": ["msg: Authorization: Bearer ***"]}',
    ],
  ]) {
    const out = scrubLogText(text, rules);
    assert.equal(out, expected, `${text} under ${JSON.stringify(rules)}`);
    assert.equal(scrubLogText(out, rules), out, `${text} deferral fixed point`);
  }
});

test("docs auth_headers_strict single-credential and staged examples match runtime behavior", () => {
  assert.equal(
    scrubLogText("authorization: granted", ["auth_headers_strict"]),
    "authorization: ***",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer secret1 secret2", ["auth_headers_strict"]),
    "Authorization: Bearer *** secret2",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer *** secretmaterial", ["auth_headers_strict"]),
    "Authorization: Bearer *** secretmaterial",
  );
  assert.equal(
    scrubLogText('Authorization: Bearer *** "secret"', ["auth_headers_strict"]),
    'Authorization: Bearer *** "secret"',
  );
  assert.equal(
    scrubLogText("Authorization: Bearer github~abc1234def56 trailing", ["auth_headers_strict"]),
    "Authorization: Bearer github~abc1234def56 trailing",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer *** Bearer 1234567890", ["auth_headers_strict"]),
    "Authorization: Bearer *** Bearer 1234567890",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer *** Bearer 1234567890", LOG_RULES_ALL),
    "Authorization: Bearer *** Bearer ***",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer CustomScheme secret-value", ["auth_headers_strict"]),
    "Authorization: Bearer *** secret-value",
  );
  assert.equal(
    scrubLogText(
      "Proxy-Authorization: Digest dXNlcjpwYXNz api_\u212aey=hunter2",
      ["auth_headers_strict"],
    ),
    "Proxy-Authorization: Digest *** api_\u212aey=hunter2",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer Token status=500", ["auth_headers_strict"]),
    "Authorization: Bearer ***",
  );

  // Uses `try / finally` rather than `using` so the suite runs on the declared Node 22 floor.
  const staged = CompiledRedactor.fromRules([
    Rule.builtin("extended", "log:auth_headers_extended", { stage: 0 }),
    Rule.builtin("strict", "log:auth_headers_strict", { stage: 1 }),
  ]);
  try {
    assert.equal(
      staged.scrub("Authorization: Bearer Token status=500"),
      "Authorization: Bearer *** status=500",
    );
  } finally {
    staged.free();
  }
});

test("docs auth_headers_strict unknown-scheme fail-closed examples match runtime behavior", () => {
  // The unknown-scheme boundary and padded token68 disclosures from the
  // canonical scrub grammar in `docs/api.md`: a bare comma-OWS list and a bare first
  // token's non-anchor field mask whole, while comma-only values, record-tail
  // commas, the known-scheme comma boundary, repr quotes, and query `&` keep
  // their documented shapes.
  assert.equal(
    scrubLogText("Authorization: CustomScheme k1, k2", ["auth_headers_strict"]),
    "Authorization: ***",
  );
  assert.equal(
    scrubLogText("Authorization: CustomScheme k1, status=200", ["auth_headers_strict"]),
    "Authorization: ***",
  );
  assert.equal(
    scrubLogText("Authorization: opaque_tok status=200", ["auth_headers_strict"]),
    "Authorization: ***",
  );
  assert.equal(
    scrubLogText("Authorization: opaque_tok status=500", ["auth_headers_strict"]),
    "Authorization: ***",
  );
  assert.equal(
    scrubLogText("Authorization: CustomScheme token=secret status=200", ["auth_headers_strict"]),
    "Authorization: *** status=200",
  );
  assert.equal(
    scrubLogText("Authorization: CustomScheme k1, k2 request_id=abc", ["auth_headers_strict"]),
    "Authorization: *** request_id=abc",
  );
  assert.equal(
    scrubLogText("Authorization: opaque_tok access_token=secret", ["auth_headers_strict"]),
    "Authorization: ***",
  );
  assert.equal(
    scrubLogText("Authorization: Cookie: sid=secret123", ["auth_headers_strict"]),
    "Authorization: ***",
  );
  assert.equal(
    scrubLogText("Authorization: Cookie: sid=secret123", [
      "auth_headers_strict",
      "cookie_headers",
    ]),
    "Authorization: Cookie: ***",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer x-api-key: secret123", ["auth_headers_strict"]),
    "Authorization: Bearer ***",
  );
  assert.equal(
    scrubLogText("Authorization: opaque_tok, next=1", ["auth_headers_strict"]),
    "Authorization: ***, next=1",
  );
  assert.equal(scrubLogText("Authorization: ,,", ["auth_headers_strict"]), "Authorization: ,,");
  assert.equal(
    scrubLogText("Authorization: Bearer abc==", ["auth_headers_strict"]),
    "Authorization: Bearer ***",
  );
  assert.equal(
    scrubLogText("Authorization: CustomScheme abc=", ["auth_headers_strict"]),
    "Authorization: ***",
  );
  assert.equal(
    scrubLogText("Error('failed Authorization: opaque_tok' status=200)", ["auth_headers_strict"]),
    "Error('failed Authorization: ***' status=200)",
  );
  assert.equal(
    scrubLogText("Authorization: & status=200", ["auth_headers_strict"]),
    "Authorization: & status=200",
  );
  assert.equal(
    scrubLogText("Authorization=foo&bar token=secret", ["auth_headers_strict"]),
    "Authorization=***&bar token=secret",
  );
  // The padded token68 unification is class-wide across both lanes.
  assert.equal(
    scrubLogText("x-api-key: prefix abc=", ["api_key_headers"]),
    "x-api-key: ***",
  );
  assert.equal(
    scrubLogText("x-api-key: prefix abc==", ["api_key_headers"]),
    "x-api-key: ***",
  );
});

test("docs strict punctuation and empty-quote examples match runtime behavior", () => {
  const strict = ["auth_headers_strict"];
  const cases = [
    ["Authorization: &mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: &mac=TOPSECRET123", "all", "Authorization: ***"],
    ["Authorization: & status=200", strict, "Authorization: & status=200"],
    [
      "Authorization: &mac=TOPSECRET123&next=1",
      strict,
      "Authorization: ***&next=1",
    ],
    ["Authorization: Bearer , TOPSECRET123", strict, "Authorization: Bearer ***"],
    ["Authorization: ) \"\" status=200", strict, "Authorization: ***"],
    ["Authorization: ;;", strict, "Authorization: ;;"],
    ["x-api-key: ;&next=1", ["api_key_headers"], "x-api-key: ***&next=1"],
    ["Authorization: ;&mac=TOPSECRET123", strict, "Authorization: ***&mac=TOPSECRET123"],
    ["Proxy-Authorization: ] mac=TOPSECRET123", strict, "Proxy-Authorization: ***"],
    ["(Authorization: )) status=200", strict, "(Authorization: ***"],
    [
      "[(Authorization: Bearer ), (x-api-key: )] status=200",
      LOG_RULES_ALL,
      "[(Authorization: Bearer ), (x-api-key: )] status=200",
    ],
    [
      "[(Authorization: Bearer secret), (x-api-key: )] status=200",
      LOG_RULES_ALL,
      "[(Authorization: Bearer ***), (x-api-key: )] status=200",
    ],
    [
      '{"msg": "Authorization: ""Zq9SecretMarker"}',
      strict,
      '{"msg": "Authorization: ***"}',
    ],
    [
      'curl -H "Authorization: ""Zq9SecretMarker"',
      strict,
      'curl -H "Authorization: ***"',
    ],
    ["(Authorization: ) \"\" status=200", strict, "(Authorization: ) \"\" status=200"],
    ["Authorization: Bearer \"\" db prose", strict, "Authorization: Bearer \"\" db prose"],
    [
      "Authorization: Bearer Token &mac=TOPSECRET123",
      strict,
      "Authorization: Bearer *** &mac=TOPSECRET123",
    ],
  ];
  for (const [text, rules, expected] of cases) {
    const out = scrubLogText(text, rules);
    assert.equal(out, expected, `${text} under ${JSON.stringify(rules)}`);
    assert.equal(scrubLogText(out, rules), out, `${text} fixed point`);
    if (text.includes("Zq9SecretMarker")) {
      assert.equal(out.includes("Zq9SecretMarker"), false);
    }
  }
});

test("docs auth lane interaction and anchor preservation examples match runtime behavior", () => {
  const cases = [
    ["Authorization: Bearer x-api-key: secret123", "all", "Authorization: Bearer x-api-key: ***"],
    [
      "Authorization: Bearer Cookie: sid=secret123",
      "default",
      "Authorization: Bearer Cookie: ***",
    ],
    [
      "(Authorization: Bearer abcdef123456)",
      "all",
      "(Authorization: Bearer ***)",
    ],
    [
      "Authorization: Bearer x-api-key:secret123",
      ["auth_headers"],
      "Authorization: Bearer ***",
    ],
    [
      "Authorization: Bearer x-api-key:secret123",
      ["auth_headers", "api_key_headers"],
      "Authorization: Bearer x-api-key:***",
    ],
    [
      "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
      "default",
      "Authorization: Bearer ***",
    ],
    [
      "Authorization: Bearer access_token : secret123",
      "default",
      "Authorization: Bearer access_token : ***",
    ],
    [
      "Authorization: Bearer x-api-key=secret123",
      "default",
      "Authorization: Bearer ***",
    ],
    [
      "Authorization: Bearer Authorization=opaque_tok",
      "default",
      "Authorization: Bearer ***",
    ],
    [
      "Authorization: Bearer ***Cookie: sid=secret123",
      "all",
      "Authorization: Bearer ***Cookie: ***",
    ],
    ["X-Authorization: Bearer abc", "all", "X-Authorization: Bearer ***"],
    ["Authorİzation: Bearer abc", "all", "Authorİzation: Bearer ***"],
    ["Authorızation: Bearer abc", "all", "Authorızation: Bearer ***"],
    ["proxy_authorızation: Bearer abc", "all", "proxy_authorızation: Bearer ***"],
    ["bearer foo-bearer ab1234", "all", "bearer *** ***"],
    [
      "Authorization: Bearer *** Bearer 1234567890",
      "all",
      "Authorization: Bearer *** Bearer ***",
    ],
  ];
  for (const [text, rules, expected] of cases) {
    assert.equal(scrubLogText(text, rules), expected, `${text} in ${JSON.stringify(rules)}`);
    assert.equal(scrubLogText(expected, rules), expected, `${expected} is a fixed point`);
  }
});

test("docs active-owner handoff, repr-escape, and deferral examples match runtime behavior", () => {
  assert.equal(
    scrubLogText("Authorization: Bearer X-Authorization: Basic secret123", LOG_RULES_ALL),
    "Authorization: Bearer ***",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer X-Authorization: Basic secret123", LOG_RULES_DEFAULT),
    "Authorization: Bearer X-Authorization: Basic ***",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer X-Authorization: Basic secret123", ["auth_headers"]),
    "Authorization: Bearer X-Authorization: Basic ***",
  );

  for (const [text, expected] of [
    ["x-api-key: access_token=tok&secret2", "x-api-key: ***"],
    ["x_api_key=access_token=tok&secret2", "x_api_key=access_token=***&secret2"],
    [
      "x-api-key: access_token=tok&refresh_token=tok2",
      "x-api-key: access_token=***&refresh_token=***",
    ],
  ]) {
    assert.equal(scrubLogText(text, "all"), expected, text);
    assert.equal(scrubLogText(expected, "all"), expected, `${text} fixed point`);
  }

  const rawTrailing = String.raw`{"hdr": "Authorization: foo\\", "next": "safe"}`;
  const rawTrailingExpected = String.raw`{"hdr": "Authorization: ***", "next": "safe"}`;
  assert.equal(scrubLogText(rawTrailing, ["auth_headers_strict"]), rawTrailingExpected);
  assert.equal(scrubLogText(rawTrailingExpected, ["auth_headers_strict"]), rawTrailingExpected);

  const reprHeader = String.raw`{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}`;
  const reprHeaderExpected = String.raw`{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}`;
  assert.equal(scrubLogText(reprHeader, ["auth_headers_strict"]), reprHeaderExpected);
  assert.equal(scrubLogText(reprHeaderExpected, ["auth_headers_strict"]), reprHeaderExpected);
  const reprBare = String.raw`{'payload': '{"msg": "failed Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}`;
  const reprBareExpected = String.raw`{'payload': '{"msg": "failed Authorization: ***", "next": "safe"}'}`;
  assert.equal(scrubLogText(reprBare, ["auth_headers_strict"]), reprBareExpected);
  const safeLogfmt = String.raw`"Authorization: foo\\" status=200`;
  const safeLogfmtExpected = String.raw`"Authorization: ***" status=200`;
  assert.equal(scrubLogText(safeLogfmt, ["auth_headers_strict"]), safeLogfmtExpected);
  assert.equal(scrubLogText(safeLogfmtExpected, ["auth_headers_strict"]), safeLogfmtExpected);
  const nestedOauth = String.raw`{"payload": "{\"hdr\": \"access_token=\\\"raw-secret\\\"\", \"next\": \"safe\"}"}`;
  const nestedOauthExpected = String.raw`{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}`;
  assert.equal(scrubLogText(nestedOauth, ["oauth_tokens"]), nestedOauthExpected);
  assert.equal(scrubLogText(nestedOauthExpected, ["oauth_tokens"]), nestedOauthExpected);
  const unframedShell = String.raw`curl -H "Authorization: token=\\" https://x`;
  assert.equal(scrubLogText(unframedShell, ["auth_headers_strict"]), String.raw`curl -H "Authorization: ***`);
  assert.equal(
    scrubLogText(String.raw`access_token=\\"raw-secret\\""`, ["oauth_tokens"]),
    String.raw`access_token=***"`,
  );
  assert.equal(
    scrubLogText('Authorization: Bearer token="raw-secret"', ["auth_headers"]),
    "Authorization: Bearer ***",
  );
  assert.equal(
    scrubLogText("Bearer access_token: secret123", ["bare_bearer"]),
    "Bearer access_token: secret123",
  );
});

test("docs rule exemption and kv option examples match runtime behavior", () => {
  const exempting = CompiledRedactor.fromRules([
    Rule.kv("creds", ["password"], {
      allowExact: ["HUNTER2"],
      allowCaseInsensitive: true,
    }),
    Rule.builtin("bearer", "log:bare_bearer", { allowPrefixes: ["trusted-"] }),
  ]);
  try {
    assert.equal(
      exempting.scrub("password=hunter2&password=other"),
      "password=hunter2&password=***",
    );
    assert.equal(
      exempting.scrub("Bearer trusted-token-1234567890"),
      "Bearer trusted-token-1234567890",
    );
  } finally {
    exempting.free();
  }

  // The strict auth lane's allowPrefixes splits bare comma-OWS list elements
  // while quoted values and #auth-param lists stay one candidate.
  const strict = CompiledRedactor.fromRules([
    Rule.builtin("auth", "log:auth_headers_strict", { allowPrefixes: ["CustomScheme public-"] }),
  ]);
  try {
    assert.equal(
      strict.scrub("Authorization: CustomScheme public-a, secret-b"),
      "Authorization: CustomScheme public-a, ***",
    );
    assert.equal(
      strict.scrub('Authorization: CustomScheme "public-a, secret-b"'),
      "Authorization: ***",
    );
    assert.equal(
      strict.scrub("Authorization: CustomScheme public-a=1, secret-b=2"),
      "Authorization: CustomScheme public-a=1, secret-b=2",
    );
  } finally {
    strict.free();
  }
});

test("docs literals rule examples match runtime behavior", () => {
  const known = CompiledRedactor.fromRules([
    Rule.literals("known", ["cg-secret-one", "cg-secret-two"], { caseInsensitive: true }),
    Rule.literals("nested", ["foo", "foo_bar"], { allowExact: ["foo_bar"] }),
  ]);
  try {
    assert.equal(known.scrub("CG-SECRET-ONE and cg-secret-two"), "*** and ***");
    assert.equal(known.scrub("foo_bar"), "***_bar");
    assert.equal(known.scrub("nothing here"), "nothing here");
  } finally {
    known.free();
  }
});

test("docs fold-then-detect and stripInvisible examples match runtime behavior", () => {
  const source = "🔐\u200Bkey AKIAIOSFODNN7EXAMPLE";
  const folded = foldWithOffsets(source, "renderless");
  const report = scrubSecretsReport(folded.text);
  const [span] = unfoldSpans(folded, report.spans);
  assert.equal(source.slice(span.start, span.end), "AKIAIOSFODNN7EXAMPLE");

  assert.equal(stripInvisible("a é\u200bb"), "a éb");
  refused("invalid_mode", () => stripInvisible("a é\u200bb", "ascii_printable"));

  // The lone-surrogate examples.
  assert.equal(hasVisibleInk("\ud800"), false);
  assert.equal(stripInvisible("a\ud800b", "renderless"), "ab");
  assert.equal(hasVisibleInk("\ufffd"), true);
});

test("docs stripControls examples match runtime behavior", () => {
  assert.equal(stripControls("render\u001b[31mred\u0000\u0000text"), "render [31mred text");
  assert.equal(stripControls("line1\nline2\n\nline3"), "line1 line2 line3");
  assert.equal(stripControls("render\u001b[31mred\u001b[0m", "c0", true), "renderred");
  assert.equal(stripControls("line one\u0000\u0000line two", "c0", false, ""), "line oneline two");
  assert.equal(
    stripControls("log\u0085\u2028\u202elinewash", "nonprintable"),
    "log linewash",
  );
  // Additional stripControls boundary examples, verified against the same runtime.
  assert.equal(stripControls("render\u001b[31mred\u0000text"), "render [31mred text");
  assert.equal(stripControls("render\u001b[31mred", "c0", true), "renderred");
  assert.equal(stripControls("log\u0085\u202e\u00a0wash", "nonprintable"), "log wash");
  assert.equal(stripControls("a\u0000b\u0000c", "c0", false, ""), "abc");
  refused("invalid_mode", () => stripControls("text", "minimal"));
  refused("invalid_argument", () => stripControls("text", "c0", false, "x"));
});

test("docs stripUnstorable examples match runtime behavior", () => {
  assert.equal(stripUnstorable("line one\u0000line two"), "line oneline two");
  assert.equal(stripUnstorable("keep \t\r\n and \ufffd"), "keep \t\r\n and \ufffd");
  assert.equal(stripUnstorable("a\ud800b"), "ab");
  // A valid high+low pair is one astral scalar and survives the deletion.
  assert.equal(stripUnstorable("a\ud800\udc00b"), "a\ud800\udc00b");
  refused("invalid_argument", () => stripUnstorable(1));
});

test("docs NFKC fold examples match runtime behavior", () => {
  assert.equal(foldWithOffsets("sk－abc12345", "nfkc_invisible").text, "sk-abc12345");
  assert.deepEqual(unfoldSpans(foldWithOffsets("𝐀", "nfkc_invisible"), [[0, 1]]), [[0, 2]]);
});

test("docs CompiledRedactor and CompiledKeyMatcher examples match runtime behavior", () => {
  // Uses `try / finally` rather than `using` so the suite runs on the declared Node 22 floor.
  const redactor = CompiledRedactor.fromRules([
    Rule.prefix("hold_token", ["sk-"], {
      minTail: 7,
      tailCharset: "token_dot",
      replace: Replace.maskCapture(),
    }),
    Rule.context(
      "dob",
      ["dob"],
      [Seg.digits(2), Seg.literal("/"), Seg.digits(2), Seg.literal("/"), Seg.digits(4)],
      { validator: "calendar_date" },
    ),
  ]);
  const matcher = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "segment" });
  try {
    assert.equal(redactor.scrub("account=sk-abc12345"), "account=sk-***");
    assert.equal(redactor.scrub("dob 02/29/2024"), "dob ***");
    assert.equal(redactor.scrub("dob 02/29/2023"), "dob 02/29/2023");

    const report = redactor.scrubReport("account=sk-abc12345 and sk-sh9H3sK2w1");
    assert.equal(report.text, "account=sk-*** and sk-***");
    assert.deepEqual(report.counts, { hold_token: 2 });
    assert.deepEqual(redactor.findSpans("account=sk-abc12345"), [
      { rule: "hold_token", label: "hold_token", start: 8, end: 19 },
    ]);
    assert.equal(redactor.contains("account=sk-abc12345"), true);
    assert.equal(redactor.containsFolded("sk-\u200babc12345"), true);
    assert.deepEqual(redactor.matchedLabelsFolded("sk-\u200babc12345"), ["hold_token"]);

    assert.equal(matcher.isSensitive("http.request.header.token"), true);
    assert.equal(matcher.isSensitive("tokenizer.version"), false);
    assert.equal(matcher.matchingKey("http.request.header.token"), "token");
  } finally {
    redactor.free();
    matcher.free();
  }

  assert.doesNotThrow(() => redactor.free(), "double free() must be a no-op");
  refused("handle_disposed", () => redactor.scrub("sk-abc12345"));
});

test("docs matched-label classification examples match runtime behavior", () => {
  const classifier = CompiledRedactor.fromRules([
    Rule.prefix("sk", ["sk-"], { minTail: 4, label: "credential" }),
    Rule.kv("password", ["password"], { label: "credential" }),
  ]);
  try {
    assert.deepEqual(classifier.matchedLabels("account=sk-abc12345 password=hunter2"), [
      "credential",
    ]);
    assert.deepEqual(classifier.matchedLabels("nothing sensitive here"), []);
    assert.deepEqual(
      classifier.matchedLabelsFolded("sk-abc\u200b12345", { mode: "ascii_printable" }),
      ["credential"],
    );
  } finally {
    classifier.free();
  }
});

test("docs key-matcher segmentation examples match runtime behavior", () => {
  // The two opt-in segmentations and their one-call composition, as documented.
  const composed = CompiledKeyMatcher.fromKeys(["api_key"], {
    splitCamelCase: true,
    separatorEquivalence: true,
  });
  try {
    assert.equal(composed.matchingKey("xApiKey"), "api_key");
    assert.equal(composed.matchingKey("x-api-key"), "api_key");
    assert.equal(composed.matchingKey("x.apikey"), undefined);
    assert.equal(
      composed.matchingKey("x.api.key"),
      "api_key",
      "separator equivalence folds `.` too",
    );
  } finally {
    composed.free();
  }

  // The portable document Python stores compiles unchanged, snake_case keys included.
  const ported = CompiledKeyMatcher.fromJson(
    JSON.stringify({ keys: ["api_key"], split_camel_case: true, separator_equivalence: true }),
  );
  try {
    assert.equal(ported.matchingKey("x-api-key"), "api_key");
  } finally {
    ported.free();
  }

  // `separatorEquivalence` reaches `exact` mode, where the whole key still has
  // to equal a registration after the fold.
  const exact = CompiledKeyMatcher.fromKeys(["api_key"], {
    matchMode: "exact",
    separatorEquivalence: true,
  });
  try {
    assert.equal(exact.matchingKey("api-key"), "api_key");
    assert.equal(exact.matchingKey("x-api-key"), undefined);
  } finally {
    exact.free();
  }
});

test("docs key-matcher case-fold examples match runtime behavior", () => {
  // The `docs/wasm.md` fold examples, through the built package.
  withHandle(CompiledKeyMatcher.fromKeys(["passwd", "api_key"], { caseFold: "unicode" }), (folded) => {
    assert.equal(folded.matchingKey("x.paſswd"), "passwd");
    assert.equal(folded.matchingKey("api_Key"), "api_key");
    assert.equal(folded.matchingKey("paſſſwd"), undefined);
    // The same option through the portable document Python stores.
    withHandle(
      CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["passwd"], case_fold: "unicode" })),
      (ported) => {
        assert.equal(ported.matchingKey("paſswd"), "passwd");
      },
    );
  });

  // The documented fail-closed error classes for the option.
  refused("invalid_rule", () =>
    CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["a"], case_fold: "full" })),
  );
  refused("invalid_spec", () =>
    CompiledKeyMatcher.fromJson(JSON.stringify({ keys: ["a"], case_fold: null })),
  );
  refused("invalid_spec", () =>
    CompiledKeyMatcher.fromJson(
      JSON.stringify({ keys: ["a"], case_insensitive: false, case_fold: "unicode" }),
    ),
  );
  refused("invalid_spec", () =>
    CompiledKeyMatcher.fromKeys(["a"], { caseInsensitive: false, caseFold: "unicode" }),
  );
});

test("docs key-matcher limit examples match runtime behavior", () => {
  // The `docs/wasm.md` capped examples, through the built package.
  withHandle(CompiledKeyMatcher.fromKeys(["token"], { maxInputChars: 8 }), (capped) => {
    assert.equal(capped.isSensitive("x.token"), true);
    refused("input_limit_exceeded", () =>
      capped.matchingKey("http.request.header.token"),
    );
  });
  withHandle(
    CompiledKeyMatcher.fromKeys(["token"], { maxInputChars: 8, onLimitExceeded: "match" }),
    (closed) => {
      assert.equal(closed.isSensitive("http.request.header.token"), true);
      refused("input_limit_exceeded", () =>
        closed.matchingKey("http.request.header.token"),
      );
    },
  );
});

test("docs lone-surrogate examples match runtime behavior", () => {
  assert.equal(hasVisibleInk("\ud800"), false);
  assert.equal(hasVisibleInk("\ufffd"), true);
  assert.equal(stripInvisible("a\ud800b", "renderless"), "ab");
  assert.equal(stripInvisible("a\ud800b", "minimal"), "a\ufffdb");
  assert.equal(stripControls("a\ud800b", "nonprintable"), "a b");
  assert.equal(stripControls("a\ud800b", "c0"), "a\ufffdb");

  const folded = foldWithOffsets("a\ud800b", "renderless");
  assert.equal(folded.text, "ab");
  assert.deepEqual(folded.origins, [0, 2]);

  const redactor = CompiledRedactor.fromRules([
    { kind: "prefix", name: "sk", prefixes: ["sk-"], min_tail: 4 },
  ]);
  try {
    assert.equal(redactor.contains("sk-\ud800abc12345"), false);
    assert.equal(redactor.containsFolded("sk-\ud800abc12345", "renderless"), true);
    assert.equal(redactor.scrubFolded("sk-\ud800abc12345", "renderless"), "***");
  } finally {
    redactor.free();
  }
});

test("docs error taxonomy examples produce their documented error codes", () => {
  refused("argument_not_utf8", () => stripInvisible("text", "\ud800"));
  refused("invalid_argument", () => foldWithOffsets("abc", undefined, -1));
  refused("char_limit_exceeded", () => foldWithOffsets("abc", undefined, 2));
  refused("invalid_argument", () => foldWithOffsets("abc", "minimal", undefined, true));
  refused("invalid_spec", () =>
    CompiledRedactor.fromRules([{ kind: "prefix", name: "x", nope: 1 }]),
  );
  refused("invalid_rule", () => CompiledRedactor.fromRules([{ kind: "prefx", name: "x" }]));
  refused("invalid_json", () => scrubLogText("text", "nope"));
  refused("invalid_mode", () => foldWithOffsets("abc", "nope"));
});

test("docs built-in scrubbers bound their input by the documented options", () => {
  assert.equal(
    scrubLogText("GET /login?password=hunter2", "default", { maxInputChars: 64 }),
    "GET /login?password=***",
  );
  refused("input_limit_exceeded", () =>
    scrubLogText("GET /login?password=hunter2", "default", { maxInputChars: 8 }),
  );
  assert.equal(
    scrubSecrets("AKIAIOSFODNN7EXAMPLE", null, null, {
      maxInputChars: 8,
      onLimitExceeded: "redact",
      overflowReplacement: "[too long]",
    }),
    "[too long]",
  );
  refused("input_limit_exceeded", () =>
    scrubPiiReport("george@example.com", null, null, null, { maxInputChars: 4 }),
  );
});

test("docs limits, overflow, and folded-span examples match runtime behavior", () => {
  const rules = [Rule.prefix("sk", ["sk-"], { minTail: 4 })];
  withHandle(CompiledRedactor.fromRules(rules, { maxInputChars: 8 }), (budgeted) => {
    assert.equal(budgeted.scrub("sk-abc12"), "***");
    refused("input_limit_exceeded", () => budgeted.scrub("sk-abc123"));
    refused("input_limit_exceeded", () => budgeted.contains("sk-abc123"));
  });

  withHandle(
    CompiledRedactor.fromRules(rules, {
      maxInputChars: 8,
      onLimitExceeded: "redact",
      overflowReplacement: "[too long]",
    }),
    (closed) => {
      assert.equal(closed.scrub("sk-abc123"), "[too long]");
      assert.equal(closed.contains("sk-abc123"), true);
      refused("input_limit_exceeded", () => closed.findSpans("sk-abc123"));
      assert.equal(closed.scrub("\u{1F510}".repeat(8)).length, 16);
      assert.equal(closed.scrub("\u{1F510}".repeat(9)), "[too long]");
    },
  );

  // The limit options travel in the portable document, so `fromJson`
  // inherits the compiled guard state.
  withHandle(
    CompiledRedactor.fromJson(
      JSON.stringify({
        rules: [{ kind: "prefix", name: "sk", prefixes: ["sk-"], min_tail: 4 }],
        max_input_chars: 8,
        on_limit_exceeded: "redact",
        overflow_replacement: "[too long]",
      }),
    ),
    (portable) => {
      assert.equal(portable.scrub("sk-abc123"), "[too long]");
    },
  );

  withHandle(
    CompiledRedactor.fromRules([
      Rule.prefix("cennan_pat", ["wa-", "w-"], { minTail: 32, tailCharset: "token_dot" }),
    ]),
    (cennan) => {
      const token = "w-\u200b" + "a".repeat(32);
      assert.deepEqual(cennan.findSpans(token), []);
      assert.deepEqual(cennan.findSpansFolded(token, { mode: "ascii_printable" }), [
        { rule: "cennan_pat", label: "cennan_pat", start: 0, end: 35 },
      ]);
      assert.equal(cennan.scrubFolded(token, "ascii_printable"), "***");
      assert.deepEqual(cennan.findSpansFolded("🔐" + token, { mode: "nfkc_invisible" }), [
        { rule: "cennan_pat", label: "cennan_pat", start: 2, end: 37 },
      ]);
    },
  );
});

test("docs multi-stage folded redaction examples match runtime behavior", () => {
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("oauth", "log:oauth_tokens", { stage: 0 }),
      Rule.kv("password_kv", ["password"], {
        anchors: ["header", "conninfo"],
        allowSpaces: true,
        stage: 1,
      }),
    ]),
    (staged) => {
      const text = "access_token: tok123\npassword: pwd123";
      assert.equal(staged.scrub(text), "access_token: ***\npassword: ***");
      assert.equal(staged.scrubFolded(text), "access_token: ***");
      assert.equal(
        staged.scrubFolded(text, "nfkc_default_ignorable"),
        "access_token: ***\npassword: ***",
      );
      assert.deepEqual(staged.findSpansFolded(text), [
        { rule: "oauth", label: "oauth", start: 14, end: 30 },
        { rule: "password_kv", label: "password_kv", start: 14, end: 37 },
      ]);
    },
  );
});

test("docs url-rule examples match runtime behavior", () => {
  withHandle(CompiledRedactor.fromRules([Rule.url("link")]), (redactor) => {
    assert.equal(
      redactor.scrub("GET https://example.com/a?b=1#c then http://other.test/x"),
      "GET *** then ***",
    );
    assert.equal(
      redactor.scrub("http://a.test/x ftp://b.test/y https://c.test/z"),
      "*** ftp://b.test/y ***",
    );
  });

  withHandle(
    CompiledRedactor.fromRules([
      Rule.url("link", { allowHosts: ["docs.example.com", "*.internal.test"] }),
    ]),
    (internal) => {
      assert.equal(
        internal.scrub("see https://docs.example.com/a?b=1 now"),
        "see https://docs.example.com/a?b=1 now",
      );
      assert.equal(internal.scrub("see https://internal.test/x now"), "see *** now");
      assert.equal(
        internal.scrub("see https://admin:hunter2@docs.example.com/ now"),
        "see *** now",
      );
      assert.equal(
        internal.scrub("see https://docs.example.com.evil.com/x now"),
        "see *** now",
      );
      // An outer host exemption covers its whole token, embedded URL included.
      const allowedOuter = "bounce https://docs.example.com/r?next=https://secret.test/x end";
      assert.equal(internal.scrub(allowedOuter), allowedOuter);
      // An unlisted outer host redacts that same whole token as one span.
      assert.equal(
        internal.scrub("bounce https://metrics.example.com/r?next=https://secret.test/x end"),
        "bounce *** end",
      );
    },
  );
});

test("docs maxRounds examples match runtime behavior", () => {
  // Stage 1 spells a URL and stage 0 redacts URLs, so the pair converges only
  // on a second round.
  withHandle(
    CompiledRedactor.fromRules(
      [
        Rule.literals("origin", ["PLACEHOLDER"], { stage: 1, replace: "http://b.test" }),
        Rule.url("link", { replace: Replace.drop() }),
      ],
      { maxRounds: 2 },
    ),
    (twoRounds) => {
      assert.equal(twoRounds.scrub("PLACEHOLDER"), "");
    },
  );

  withHandle(
    CompiledRedactor.fromRules([Rule.literals("double", ["a"], { replace: "aa" })], {
      maxRounds: 2,
    }),
    (doubler) => {
      const error = refused("round_limit_exceeded", () => doubler.scrub("a"));
      assert.match(error.message, /still changing after 2 rounds \(rule "double" in stage 0\)/);
    },
  );
});

test("docs unknown-scheme frame and fused allowlist examples match runtime behavior", () => {
  for (const rules of [undefined, ["auth_headers_extended"], ["auth_headers_strict"], "all"]) {
    assert.equal(
      scrubLogText("Authorization: AWS4-HMAC-SHA256 tok123", rules),
      "Authorization: AWS4-HMAC-SHA256 ***",
    );
    assert.equal(scrubLogText("Authorization: ABCD4-HMAC-SHA256 tok123", rules), "Authorization: ***");
    assert.equal(scrubLogText("Authorization: AbcdefGhijKlmnop status=200", rules), "Authorization: ***");
    assert.equal(
      scrubLogText("Authorization: CustomSchemeSignature token=secret status=200", rules),
      "Authorization: *** status=200",
    );
  }
  for (const rules of [undefined, ["auth_headers_extended"]]) {
    assert.equal(
      scrubLogText("Authorization: CustomSchemeSignature tok123 :: 401", rules),
      "Authorization: *** :: 401",
    );
    assert.equal(
      scrubLogText("Authorization: CustomScheme token=secret status=200", rules),
      "Authorization: CustomScheme *** status=200",
    );
    assert.equal(
      scrubLogText('"Authorization: "CustomScheme SECRETALPHA123"', rules),
      '"Authorization: "CustomScheme ***"',
    );
    assert.equal(
      scrubLogText('{"msg": "Authorization: \\"CustomScheme SECRET123\\""}', rules),
      '{"msg": "Authorization: \\"CustomScheme ***\\""}',
    );
  }
  for (const rules of [["auth_headers_strict"], "all"]) {
    assert.equal(
      scrubLogText("Authorization: CustomScheme token=secret status=200", rules),
      "Authorization: *** status=200",
    );
    assert.equal(
      scrubLogText('"Authorization: "CustomScheme SECRETALPHA123"', rules),
      '"Authorization: ***"',
    );
    assert.equal(
      scrubLogText('{"msg": "Authorization: \\"CustomScheme SECRET123\\""}', rules),
      '{"msg": "Authorization: \\"***\\""}',
    );
  }
  for (const rules of [["auth_headers_extended"], ["auth_headers_strict"], "all"]) {
    assert.equal(
      scrubLogText('{"msg": "Authorization: \\"Bearer SECRET123\\""}', rules),
      '{"msg": "Authorization: \\"Bearer ***"}',
    );
  }

  const text = "Authorization: CustomScheme public-a=1, secret-b=2";
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("auth", "log:auth_headers_strict", {
        allowPrefixes: ["CustomScheme public-"],
      }),
    ]),
    (strict) => {
      assert.equal(strict.scrub(text), text);
      assert.deepEqual(strict.scrubReport(text), { text, counts: {}, spans: [] });
    },
  );
  withHandle(
    CompiledRedactor.fromRules([
      Rule.builtin("auth", "log:all", {
        allowPrefixes: ["CustomScheme public-"],
      }),
    ]),
    (fused) => {
      assert.equal(fused.scrub(text), "Authorization: CustomScheme ***");
      assert.deepEqual(fused.scrubReport(text), {
        text: "Authorization: CustomScheme ***",
        counts: { auth: 1 },
        spans: [{ start: 28, end: 50, rule: "auth", label: "auth" }],
      });
    },
  );
});
