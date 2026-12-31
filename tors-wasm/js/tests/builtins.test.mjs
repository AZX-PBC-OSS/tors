/**
 * What the built-in scrub, fold and unfold functions do at the package boundary.
 *
 * Every case runs against the built package — `dist/`, through the manifest's own
 * `exports` map — so it exercises the loader, the boundary guards and the error
 * translation a consumer gets, not only the compiled module underneath. Run it after
 * building the module and the package:
 *
 * ```sh
 * wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release
 * npm --prefix tors-wasm/js run build && npm --prefix tors-wasm/js test
 * ```
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

import {
  AUTH_HEADER_SCHEMES,
  CompiledRedactor,
  LOG_RULES_ALL,
  LOG_RULES_DEFAULT,
  PII_DEFAULT_SALT,
  PII_RULES_ALL,
  PII_RULES_DEFAULT,
  PII_RULES_STRUCTURED,
  REDACTOR_DEFAULT_SALT,
  Rule,
  SECRETS_DEFAULT_SALT,
  SECRET_RULES_ALL,
  SECRET_RULES_DEFAULT,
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
import {
  ANCHOR_NAMES,
  BOUNDARY_NAMES,
  CHARSET_NAMES,
  CONTROL_MODE_NAMES,
  CONTROL_REPLACEMENT_NAMES,
  FOLD_MODE_NAMES,
  FOLD_WITH_OFFSETS_MODE_NAMES,
  KEY_CASE_FOLD_NAMES,
  KEY_MATCH_NAMES,
  KEY_MATCHER_LIMIT_POLICY_NAMES,
  LIMIT_POLICY_NAMES,
  LOG_RULE_PRESET_NAMES,
  PII_RULE_PRESET_NAMES,
  QUOTE_MODE_NAMES,
  REDACT_TARGET_NAMES,
  REPLACE_MODE_NAMES,
  RULE_KIND_NAMES,
  SECRET_RULE_PRESET_NAMES,
  SEGMENT_KIND_NAMES,
  STRIP_MODE_NAMES,
  VALIDATOR_NAMES,
} from "../dist/vocabulary.js";

import { refused, test, withHandle } from "./support.mjs";

/** A well-formed AWS access key: the shape the secret rules match. */
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";

test("scrubLogText redacts the default rules and adds the opt-in lanes under all", () => {
  assert.equal(scrubLogText("password=hunter2"), "password=***");
  assert.equal(
    scrubLogText('{"access_token": "\\u005asecret\\/123", "client_secret": "s3cr3t"}'),
    '{"access_token": "***", "client_secret": "***"}',
  );
  assert.equal(
    scrubLogText("GET /cb?aws_secret_access_key=abc123&ok=1"),
    "GET /cb?aws_secret_access_key=***&ok=1",
  );
  assert.equal(
    scrubLogText("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    "AWS_SECRET_ACCESS_KEY=***",
  );
  assert.equal(
    scrubLogText('Set-Cookie: sid="abc"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly'),
    "Set-Cookie: ***",
  );
  assert.equal(scrubLogText("Cookie: sid=abc; theme=dark", ["cookie_headers"]), "Cookie: ***");
  assert.equal(scrubLogText("cookie: chocolate chip"), "cookie: chocolate chip");

  const line = `password=hunter2 ${AWS_KEY}\n-----BEGIN RSA PRIVATE KEY-----`;
  const byDefault = scrubLogText(line);
  assert.doesNotMatch(byDefault, /hunter2/);
  assert.doesNotMatch(byDefault, /AKIAIOSFODNN7EXAMPLE/);
  assert.match(
    byDefault,
    /BEGIN RSA PRIVATE KEY/,
    "the opt-in truncated-PEM lane stays out of the default set",
  );

  const all = scrubLogText(line, "all");
  assert.doesNotMatch(all, /BEGIN RSA PRIVATE KEY/, "`all` adds the truncated-PEM lane");
});

test("scrubLogText returns the one-call fixed point", () => {
  // A round's replacement can arm a later round's anchor, so the chain's first round is
  // not the fixed point. The packaged call returns the stable value, and a second call is
  // value-equal, so no caller-side retry loop is needed.
  for (const text of [
    // The param mask deletes the `/` that capped the userinfo password run.
    "x://u:p&pwd=a/b&x@h",
    // The quoted conninfo value masks its glued tail and arms userinfo next round:
    // two value-changing rounds.
    "x://u:p&pwd='a'/b&x@h",
  ]) {
    const once = scrubLogText(text);
    assert.equal(once, "x://u:***@h", text);
    assert.equal(scrubLogText(once), once, `${text} is stable on a second call`);
  }
});

test("scrubLogText leaves a log field's email for the contact-email pass", () => {
  // A bare URL followed by a log field stops at the delimiter, so the
  // package surface never swallows the address into a userinfo span. A
  // canonical port followed immediately by the field delimiter stops there
  // too, instead of masking through the address.
  for (const text of [
    "url=https://example.test&email=ada@example.test",
    "url=https://example.test;email=ada@example.test",
    "url=https://example.test&ts=10:00:00&email=ada@example.test",
    "url=https://example.test:8080&email=ada@example.test",
    "url=https://example.test:8080;email=ada@example.test",
    "url=https://example.test:8080,email=ada@example.test",
    "url=https://127.0.0.1:8080&email=ada@example.test",
    "url=https://localhost:8080&email=ada@example.test",
    "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
    '{"url":"https://example.test:8080","email":"ada@example.test"}',
    "{'url':'https://example.test','email':'ada@example.test'}",
  ]) {
    assert.equal(scrubLogText(text), text, text);
  }
  // A password keeps every RFC 3986 sub-delimiter and an IPv6 host's brackets,
  // and a password carrying `@` before its own port stays whole-masked.
  assert.equal(
    scrubLogText("postgres://user:p&ss;w=d@host", ["uri_userinfo"]),
    "postgres://user:***@host",
  );
  assert.equal(scrubLogText("http://u:p@[::1]:8080/x"), "http://u:***@[::1]:8080/x");
  assert.equal(
    scrubLogText("https://u:p@S3CRET:8080&k=v@host", ["uri_userinfo"]),
    "https://u:***@host",
  );
  assert.equal(
    scrubLogText("https://token@host&email=ada@example.test", "all"),
    "https://***@host&email=ada@example.test",
  );
  assert.equal(
    scrubLogText("https://token@host:8080&email=ada@example.test", ["uri_userinfo_full"]),
    "https://***@host:8080&email=ada@example.test",
  );
  assert.equal(
    scrubLogText("https://token@host:8080;email=ada@example.test", ["uri_userinfo_passwordless"]),
    "https://***@host:8080;email=ada@example.test",
  );
});

test("scrubLogText converges in one call for named rule selections", () => {
  // The package parses single-rule and multi-rule selections into the rule set,
  // so both one-round lanes (including fused multi-rule stages) and lanes that
  // need the loop (such as a quoted conninfo value whose tail is consumed next
  // round) converge in a single call.
  for (const [rules, text, expected] of [
    [["uri_userinfo"], "postgres://u:pw@h", "postgres://u:***@h"],
    [
      ["uri_userinfo"],
      "postgresql://user@contoso.com:pass@host/db",
      "postgresql://user@contoso.com:***@host/db",
    ],
    [["uri_userinfo"], "postgresql://user@tenant:p@ss@host/db", "postgresql://user@tenant:***@host/db"],
    [["uri_userinfo"], "https://user@example.com:443", "https://user@example.com:443"],
    [["uri_userinfo"], "http://a?b:c@d", "http://a?b:c@d"],
    [["uri_userinfo"], "http://a#b:c@d", "http://a#b:c@d"],
    [["uri_userinfo"], "pg://u:p\\nDETAIL:x@h')", "pg://u:***\\nDETAIL:x@h')"],
    [
      ["uri_userinfo"],
      "pg://u:hunter2\\n    +   | DETAIL:x@h')",
      "pg://u:***\\n    +   | DETAIL:x@h')",
    ],
    [["uri_userinfo"], "pg://u:hunter2\\nDETAIL:no-at')", "pg://u:***\\nDETAIL:no-at')"],
    [["uri_userinfo_full"], "https://token@host", "https://***@host"],
    [["uri_userinfo_full"], "postgres://user:pass@host/db", "postgres://***@host/db"],
    [["uri_userinfo_full"], "https://@host", "https://@host"],
    [["uri_userinfo_full"], "https://:@host", "https://:@host"],
    [["bare_bearer"], "Bearer status-secret", "Bearer ***"],
    [["bare_bearer"], "BEARER api-token", "BEARER ***"],
    [["bare_bearer"], "bearer status-secret", "bearer status-secret"],
    [["bare_bearer"], "Bearer secretword", "Bearer secretword"],
    [
      ["bare_bearer"],
      'Bearer access_token="my-real-oauth-secret-value"',
      'Bearer access_token="my-real-oauth-secret-value"',
    ],
    [["bare_bearer"], "Bearer password= mysecret", "Bearer password= mysecret"],
    [
      ["bare_bearer"],
      'WWW-Authenticate: Bearer realm="admin", error="invalid_token"',
      'WWW-Authenticate: Bearer realm="admin", error="invalid_token"',
    ],
    [["bare_bearer"], '\\"Bearer dG9rZW4=\\"', '\\"Bearer ***\\"'],
    [
      ["auth_headers", "bare_bearer"],
      "Authorization: Bearer short Bearer ab1234",
      "Authorization: Bearer *** Bearer ***",
    ],
    [
      ["auth_headers", "bare_bearer"],
      "Authorization: Bearer Bearer ab1234",
      "Authorization: Bearer *** ***",
    ],
    [
      ["uri_userinfo", "uri_userinfo_full"],
      "https://token@h postgres://u:pw@db",
      "https://***@h postgres://***@db",
    ],
    [
      ["uri_userinfo", "uri_userinfo_passwordless"],
      "https://token@h postgres://u:pw@db",
      "https://***@h postgres://u:***@db",
    ],
    [["uri_userinfo_passwordless"], "https://token@host", "https://***@host"],
    [
      ["uri_userinfo_passwordless"],
      "postgres://worker@db.internal:5432/prod",
      "postgres://***@db.internal:5432/prod",
    ],
    [["uri_userinfo_passwordless"], "https://user:pass@host", "https://user:pass@host"],
    [["uri_query_creds_bare"], "key=x", "key=***"],
    [["uri_query_creds_bare"], "a=1&token=y", "a=1&token=***"],
    [["uri_query_creds_bare"], " key=x", " key=x"],
    [
      ["auth_headers_extended"],
      "Proxy-Authorization: Basic dXNlcjpwYXNz",
      "Proxy-Authorization: Basic ***",
    ],
    [
      ["auth_headers_extended"],
      'Authorization: Digest username="Mufasa", realm="x"',
      "Authorization: Digest ***",
    ],
    [
      ["auth_headers_extended"],
      "Authorization: abcdefghijklmnop1234",
      "Authorization: ***",
    ],
    [
      ["auth_headers_extended"],
      "Authorization: InvalidSignature",
      "Authorization: InvalidSignature",
    ],
    [
      ["auth_headers_extended"],
      "X-Authorization: Bearer abcdef123456",
      "X-Authorization: Bearer abcdef123456",
    ],
    [
      ["auth_headers", "bare_bearer", "auth_headers_extended"],
      'Authorization: Bearer Bearer ab1234',
      "Authorization: Bearer *** ***",
    ],
    [["uri_query_creds"], "?pwd='a b'c&x=1", "?pwd=***&x=1"],
  ]) {
    const name = rules.join();
    const once = scrubLogText(text, rules);
    assert.equal(once, expected, name);
    assert.equal(scrubLogText(once, rules), once, `${name} is stable on a second call`);
  }

  for (const [text, expected] of [
    ["pg://u:p\\nDETAIL:x@h')", "pg://u:***')"],
    ["pg://u:hunter2\\n    +   | DETAIL:x@h')", "pg://u:***')"],
    ["pg://u:hunter2\\n\t| DETAIL:x@h')", "pg://u:***')"],
    ["pg://u:hunter2\\nDETAIL:no-at')", "pg://u:***')"],
    ["pg://u:foo\\r\\r\\nDETAIL:x@h')", "pg://u:***')"],
    ["pg://u:pw@h\\nDETAIL:email=a@b,ssn=123')", "pg://u:***')"],
    ["pg://u:p@ss\\nDETAIL:x@h')", "pg://u:***')"],
    ["pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')", "pg://u:***')"],
    ["pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')", "pg://u:***@db:5432/app')"],
    ["https://example.com:8080\\nDETAIL:connection refused')", "https://example.com:***')"],
    ["https://example.com:8080/api\\nDETAIL:connection refused')", "https://example.com:8080/api')"],
  ]) {
    const once = scrubLogText(text);
    assert.equal(once, expected, text);
    assert.equal(scrubLogText(once), once, `${text} is stable on a second call`);
  }
});

test("scrubLogText masks bare Bearer credentials that end at a log delimiter", () => {
  // The four reported shapes. Both bare lanes mask the value and leave the
  // surrounding prose alone; the whole-log preset also runs the query lane,
  // which masks the scheme in the callback URL, so no plaintext credential
  // survives on any lane.
  const reported = [
    [
      "upstream said Bearer abc123secret: token expired",
      "upstream said Bearer ***: token expired",
      "upstream said Bearer ***: token expired",
    ],
    ["retry with Bearer abc123secret!", "retry with Bearer ***!", "retry with Bearer ***!"],
    ["Bearer abc123secret#", "Bearer ***#", "Bearer ***#"],
    [
      "callback url=https://api.test/cb?auth=Bearer abc123secret&",
      "callback url=https://api.test/cb?auth=Bearer ***&",
      "callback url=https://api.test/cb?auth=*** ***&",
    ],
  ];
  for (const [text, bare, all] of reported) {
    for (const lane of ["bare_bearer", "bare_bearer_strict"]) {
      const scrubbed = scrubLogText(text, [lane]);
      assert.equal(scrubbed, bare, `${lane}: ${text}`);
      assert.equal(scrubbed.includes("abc123secret"), false, `${lane}: ${text}`);
    }
    const scrubbed = scrubLogText(text, "all");
    assert.equal(scrubbed, all, text);
    assert.equal(scrubbed.includes("abc123secret"), false, text);
  }

  // The default preset runs neither bare lane, so the unencoded-space query
  // residual keeps the value it always did, while the percent- and
  // plus-encoded spellings mask whole.
  assert.equal(
    scrubLogText("callback url=https://api.test/cb?auth=Bearer abc123secret&"),
    "callback url=https://api.test/cb?auth=*** abc123secret&",
  );
  for (const encoded of ["?auth=Bearer%20abc123secret&", "?auth=Bearer+abc123secret&"]) {
    assert.equal(scrubLogText(encoded), "?auth=***&", encoded);
  }

  // A correlation token composes through the isolated bare lanes, which is what
  // lets `scrubSecrets` output pass through, and is masked by the whole-log
  // preset's own auth-header lane.
  for (const text of ["Bearer AKIA~d46f248e6407!", "Bearer AKIA~d46f248e6407&"]) {
    for (const lane of ["bare_bearer", "bare_bearer_strict"]) {
      assert.equal(scrubLogText(text, [lane]), text, `${lane}: ${text}`);
    }
    assert.equal(scrubLogText(text, "all"), "Bearer ***", text);
  }
});

test("scrubLogText masks runs that end at punctuation or escaped whitespace", () => {
  // Every run ends where a log line put its own delimiter: a direct `:` that
  // closes the phrase, the punctuation set, a literal escaped whitespace
  // spelling, or a quote frame whose closing quote is followed by one of them.
  // A padded token carries `=` before the delimiter, so it is never a key
  // anchor. The masked form is its own fixed point.
  for (const [text, expected] of [
    ["Bearer abc123secret:", "Bearer ***:"],
    ["Bearer abc123secret: token expired", "Bearer ***: token expired"],
    ["Bearer abc123secret: ", "Bearer ***: "],
    ["Bearer abc123secret:\\n", "Bearer ***:\\n"],
    ["Bearer abc123secret:\\t", "Bearer ***:\\t"],
    ["Bearer abc123secret!", "Bearer ***!"],
    ["Bearer abc123secret?", "Bearer ***?"],
    ["Bearer abc123secret#", "Bearer ***#"],
    ["Bearer abc123secret&", "Bearer ***&"],
    ["Bearer abc123secret|", "Bearer ***|"],
    ["Bearer abc123secret!!", "Bearer ***!!"],
    ["Bearer abc123secret\\n", "Bearer ***\\n"],
    ["Bearer abc123secret\\r", "Bearer ***\\r"],
    ["Bearer abc123secret\\t", "Bearer ***\\t"],
    ["Bearer abc123secret\\nmore", "Bearer ***\\nmore"],
    ["Bearer YWJjMTIz==:", "Bearer ***:"],
    ["Bearer YWJjMTIz==!", "Bearer ***!"],
    ['"Bearer abc123secret"!', '"Bearer ***"!'],
    ['"Bearer abc123secret"&k=v', '"Bearer ***"&k=v'],
    ["'Bearer abc123secret'#frag", "'Bearer ***'#frag"],
    ['\\"Bearer abc123secret\\"\\n', '\\"Bearer ***\\"\\n'],
    ['{"msg": "retry with Bearer abc123secret!"}', '{"msg": "retry with Bearer ***!"}'],
  ]) {
    for (const lane of ["bare_bearer", "bare_bearer_strict"]) {
      const once = scrubLogText(text, [lane]);
      assert.equal(once, expected, `${lane}: ${text}`);
      assert.equal(scrubLogText(once, [lane]), once, `${lane}: ${text} is stable`);
    }
  }

  // A masked credential ending at each newly admitted delimiter is already the
  // fixed point: `*` is neither a token byte nor a right boundary.
  for (const text of [
    "Bearer ***:",
    "Bearer ***!",
    "Bearer ***?",
    "Bearer ***#",
    "Bearer ***&",
    "Bearer ***|",
    "Bearer ***\\n",
  ]) {
    for (const selection of [["bare_bearer"], ["bare_bearer_strict"], "all"]) {
      assert.equal(scrubLogText(text, selection), text, `${selection}: ${text}`);
    }
  }
});

test("scrubLogText keeps URLs, anchors, and challenges whole at the widened boundary", () => {
  // A colon that does not close the phrase is value content, so URLs, ports,
  // userinfo, and a key-colon-quote frame keep their text on every lane.
  // Credential-shaped, digit-free values reach the new boundary without the
  // older bare auth-header arm answering for them.
  for (const text of [
    "Bearer host-name:port",
    "Bearer https.long://example.com",
    "Bearer user-name:pass",
    'Bearer key_name:"val"',
  ]) {
    for (const rules of [["bare_bearer"], ["bare_bearer_strict"], "default", "all"]) {
      assert.equal(scrubLogText(text, rules), text, `${rules}: ${text}`);
    }
  }

  // A colon with no whitespace after it, and a colon immediately before a
  // closing quote, are the disclosed residuals: the bare lanes keep the text.
  for (const text of ["Bearer abc123secret:expired", '{"msg":"Bearer abc123secret:"}']) {
    for (const lane of ["bare_bearer", "bare_bearer_strict"]) {
      assert.equal(scrubLogText(text, [lane]), text, `${lane}: ${text}`);
    }
  }

  // The bytes the boundary keeps rejecting, even behind a credential-shaped run.
  for (const text of [
    "Bearer abc123secret@example.com",
    "Bearer abc123secret%20",
    "Bearer abc123secret***",
    "Bearer abc123secret(x)",
    "Bearer abc123secret[x]",
    "Bearer abc123secret{x}",
    "Bearer abc123secret<x",
    "Bearer abc123secret$x",
    "Bearer abc123secret^x",
    "Bearer abc123secret`x`",
    "Bearer abc123secret\\x",
    "Bearer abc123secreté",
    "Bearer abc123secret🔐",
  ]) {
    for (const lane of ["bare_bearer", "bare_bearer_strict"]) {
      assert.equal(scrubLogText(text, [lane]), text, `${lane}: ${text}`);
    }
  }

  // A reserved colon anchor keeps its name instead of being masked as a token;
  // where a downstream lane owns the value, the full preset still masks it. An
  // underscore spelling is not the same anchor, so the token-shaped name itself
  // masks (the disclosed tradeoff).
  for (const [text, bare, all] of [
    ["Bearer Authorization: secret", "Bearer Authorization: secret", "Bearer Authorization: ***"],
    ["Bearer Set-Cookie: sid=secret", "Bearer Set-Cookie: sid=secret", "Bearer Set-Cookie: ***"],
    ["Bearer x-api-key: secret", "Bearer x-api-key: secret", "Bearer x-api-key: ***"],
    ["Bearer access_token: secret", "Bearer access_token: secret", "Bearer access_token: ***"],
    [
      "Bearer x-proxy-authorization: secret",
      "Bearer x-proxy-authorization: secret",
      "Bearer x-proxy-authorization: secret",
    ],
    [
      "Bearer my-proxy-authorization: secret",
      "Bearer my-proxy-authorization: secret",
      "Bearer my-proxy-authorization: secret",
    ],
    ["Bearer x-proxy_authorization: secret", "Bearer ***: secret", "Bearer ***: secret"],
    ["Bearer my_authorization: secret", "Bearer ***: secret", "Bearer ***: secret"],
  ]) {
    for (const lane of ["bare_bearer", "bare_bearer_strict"]) {
      assert.equal(scrubLogText(text, [lane]), bare, `${lane}: ${text}`);
    }
    assert.equal(scrubLogText(text, "all"), all, text);
  }

  // The expanded reservation keeps the whole-log masking monotonic: an `=`
  // anchor the API-key or auth lane owns still masks its value.
  for (const [text, all] of [
    ["Bearer x-api-key=!secret", "Bearer x-api-key=***"],
    ["Bearer x-api-key=secret", "Bearer x-api-key=***"],
    ["Bearer api_key= secret", "Bearer api_key= ***"],
    ["Bearer authorization= secret", "Bearer authorization= ***"],
  ]) {
    for (const lane of ["bare_bearer", "bare_bearer_strict"]) {
      assert.equal(scrubLogText(text, [lane]), text, `${lane}: ${text}`);
    }
    assert.equal(scrubLogText(text, "all"), all, text);
  }
  assert.equal(scrubLogText("Bearer password=!secret"), "Bearer password=***");

  // A post-quote punctuation delimiter ends a value only inside the quote
  // frame the scheme opened, so an unframed challenge parameter keeps its text.
  for (const text of [
    'Bearer realm="!admin"',
    'Bearer realm="#1"',
    'Bearer realm="&all"',
    'Bearer realm="\\nval"',
    "Bearer realm=`cmd`",
    // Escaped and mismatched frames extend the plain challenge cases: these
    // values would mask if an unframed or mismatched closing quote admitted
    // the new delimiter.
    'Bearer abc123secret\\"!',
    '\\"Bearer abc123secret\\\'\\n',
  ]) {
    for (const rules of [["bare_bearer"], ["bare_bearer_strict"], "default", "all"]) {
      assert.equal(scrubLogText(text, rules), text, `${rules}: ${text}`);
    }
  }
});

test("scrubLogText takes exactly the named rules", () => {
  const both = `password=hunter2 ${AWS_KEY}`;
  assert.equal(
    scrubLogText(both, ["uri_query_creds"]),
    `password=hunter2 ${AWS_KEY}`,
    "a selection runs only the named rules",
  );
  assert.equal(scrubLogText(both, ["secret_tokens"]), `password=hunter2 ***`);
});

test("the log preset constants select what the module selects", () => {
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK";
  // One synthesized sample per log rule name, with `pem_key_truncated` last
  // because an unterminated PEM block consumes through EOF.
  const samplesByRule = [
    ["uri_userinfo", "postgres://user:hunter2@db.internal/app", "postgres://user:***@db.internal/app"],
    ["pg_detail_lines", "error\nDETAIL:  Key (email)=(a@b) already exists.", "error\n"],
    ["auth_headers", "Authorization: Bearer secret123", "Authorization: Bearer ***"],
    ["cookie_headers", "Cookie: sid=abc; theme=dark", "Cookie: ***"],
    ["oauth_tokens", '{"access_token": "tok123"}', '{"access_token": "***"}'],
    ["jwt_tokens", jwt, "***"],
    [
      "presigned_url_sigs",
      "https://s3.example/obj?X-Amz-Signature=deadbeef",
      "https://s3.example/obj?X-Amz-Signature=***",
    ],
    [
      "uri_query_creds",
      "https://example.com/cb?password=hunter2",
      "https://example.com/cb?password=***",
    ],
    [
      "uri_query_creds_extended",
      "https://example.com/cb?api_key=sekret123",
      "https://example.com/cb?api_key=***",
    ],
    ["libpq_conninfo_creds", "host=db password=hunter2", "host=db password=***"],
    ["secret_tokens", AWS_KEY, "***"],
    ["uri_userinfo_full", "https://token@example.com/api", "https://***@example.com/api"],
    ["bare_bearer", "Bearer status-secret", "Bearer ***"],
    ["uri_query_creds_bare", "key=sekret123", "key=***"],
    ["auth_headers_extended", "Authorization: abcdefghijklmnop1234", "Authorization: ***"],
    [
      "uri_userinfo_passwordless",
      "postgres://worker@db.internal:5432/prod",
      "postgres://***@db.internal:5432/prod",
    ],
    ["auth_headers_strict", "Authorization: opaque_tok", "Authorization: ***"],
    ["bare_bearer_strict", "Bearer 1234567890", "Bearer ***"],
    ["api_key_headers", "x-api-key: sk-live-123456", "x-api-key: ***"],
    ["pem_key_truncated", "-----BEGIN RSA PRIVATE KEY-----\nMII", "***"],
  ];

  // The published scheme table and rule list mirror the compiled crate's own
  // tables, name for name and in order, so the TypeScript mirrors cannot drift
  // from Rust.
  const rawModule = createRequire(import.meta.url)("../dist/pkg/tors_wasm.cjs");
  assert.deepEqual(AUTH_HEADER_SCHEMES, JSON.parse(rawModule.auth_header_schemes_json()));
  assert.deepEqual(LOG_RULES_ALL, JSON.parse(rawModule.log_rules_all_json()));

  // Every rule in LOG_RULES_ALL has a behavioral case, and every case belongs
  // to LOG_RULES_ALL (catching any drift in the published constant or union).
  const ruleNames = samplesByRule.map(([rule]) => rule);
  assert.deepEqual(new Set(ruleNames), new Set(LOG_RULES_ALL));
  assert.deepEqual(ruleNames.toSorted(), [...LOG_RULES_ALL].toSorted());

  const defaultRules = new Set(LOG_RULES_DEFAULT);
  for (const [rule, sample, expected] of samplesByRule) {
    assert.notEqual(expected, sample, `${rule} sample must exercise redaction`);
    assert.equal(scrubLogText(sample, [rule]), expected, `${rule} must fire on its sample`);
    assert.equal(scrubLogText(sample, LOG_RULES_DEFAULT), scrubLogText(sample), `${rule} default`);
    assert.equal(scrubLogText(sample, LOG_RULES_ALL), scrubLogText(sample, "all"), `${rule} all`);
    if (defaultRules.has(rule)) {
      assert.notEqual(scrubLogText(sample, LOG_RULES_DEFAULT), sample, `${rule} is default`);
    } else {
      assert.equal(scrubLogText(sample, LOG_RULES_DEFAULT), sample, `${rule} is opt-in`);
      assert.notEqual(scrubLogText(sample, LOG_RULES_ALL), sample, `${rule} fires under all`);
    }
  }

  const allSamples = samplesByRule.map(([, sample]) => sample).join("\n");
  assert.equal(scrubLogText(allSamples, LOG_RULES_DEFAULT), scrubLogText(allSamples));
  assert.equal(scrubLogText(allSamples, LOG_RULES_ALL), scrubLogText(allSamples, "all"));
  assert.notEqual(
    scrubLogText(allSamples, LOG_RULES_ALL),
    scrubLogText(allSamples, LOG_RULES_DEFAULT),
  );
  assert.doesNotMatch(scrubLogText(allSamples, LOG_RULES_DEFAULT), /sid=abc/);
});

test("published presets, salts, and closed vocabularies match the crate's authoritative tables", () => {
  const rawModule = createRequire(import.meta.url)("../dist/pkg/tors_wasm.cjs");
  const tables = JSON.parse(rawModule.parity_tables_json());

  // The older single-table hooks remain exact views of the same tables.
  assert.deepEqual(JSON.parse(rawModule.auth_header_schemes_json()), tables.auth_header_schemes);
  assert.deepEqual(JSON.parse(rawModule.log_rules_all_json()), tables.log_rules_all);

  assert.deepEqual(LOG_RULES_DEFAULT, tables.log_rules_default);
  assert.deepEqual(LOG_RULES_ALL, tables.log_rules_all);
  assert.deepEqual(AUTH_HEADER_SCHEMES, tables.auth_header_schemes);
  assert.deepEqual(SECRET_RULES_DEFAULT, tables.secret_rules_default);
  assert.deepEqual(SECRET_RULES_ALL, tables.secret_rules_all);
  assert.deepEqual(PII_RULES_DEFAULT, tables.pii_rules_default);
  assert.deepEqual(PII_RULES_STRUCTURED, tables.pii_rules_structured);
  assert.deepEqual(PII_RULES_ALL, tables.pii_rules_all);
  assert.equal(REDACTOR_DEFAULT_SALT, tables.redactor_default_salt);
  assert.equal(SECRETS_DEFAULT_SALT, tables.secrets_default_salt);
  assert.equal(PII_DEFAULT_SALT, tables.pii_default_salt);

  // Every public TypeScript literal union derives from these tables, which the
  // runtime checks here against Rust's authoritative exports.
  assert.deepEqual(CHARSET_NAMES, tables.charset_names);
  assert.deepEqual(BOUNDARY_NAMES, tables.boundary_names);
  assert.deepEqual(VALIDATOR_NAMES, tables.validator_names);
  assert.deepEqual(KEY_MATCH_NAMES, tables.key_match_names);
  assert.deepEqual(ANCHOR_NAMES, tables.anchor_names);
  assert.deepEqual(QUOTE_MODE_NAMES, tables.quote_mode_names);
  assert.deepEqual(REDACT_TARGET_NAMES, tables.redact_target_names);
  assert.deepEqual(KEY_CASE_FOLD_NAMES, tables.key_case_fold_names);
  assert.deepEqual(LOG_RULE_PRESET_NAMES, tables.builtin_presets.log);
  assert.deepEqual(SECRET_RULE_PRESET_NAMES, tables.builtin_presets.secret);
  assert.deepEqual(PII_RULE_PRESET_NAMES, tables.builtin_presets.pii);
  assert.deepEqual(RULE_KIND_NAMES, tables.rule_kind_names);
  assert.deepEqual(SEGMENT_KIND_NAMES, tables.segment_kind_names);
  assert.deepEqual(REPLACE_MODE_NAMES, tables.replace_mode_names);
  assert.deepEqual(LIMIT_POLICY_NAMES, tables.limit_policy_names);
  assert.deepEqual(KEY_MATCHER_LIMIT_POLICY_NAMES, tables.key_matcher_limit_policy_names);
  assert.deepEqual(STRIP_MODE_NAMES, tables.strip_mode_names);
  assert.deepEqual(CONTROL_MODE_NAMES, tables.control_mode_names);
  assert.deepEqual(CONTROL_REPLACEMENT_NAMES, tables.control_replacement_names);
  assert.deepEqual(FOLD_MODE_NAMES, tables.fold_mode_names);
  assert.deepEqual(FOLD_WITH_OFFSETS_MODE_NAMES, tables.fold_with_offsets_mode_names);
});

test("scrubLogText masks an api_key_headers comma-OWS list until a terminator", () => {
  // A bare api-key value masks bare list elements across RFC 9110 comma-OWS
  // separators until a terminator, while a trailing logfmt field, an outer
  // closer, or a closer-led list keeps its boundary. A foreign anchor without
  // its owning lane fails closed.
  const cases = [
    // Multi-value comma-OWS lists, compact commas included.
    ["x-api-key: k1, k2", "x-api-key: ***"],
    ["x-api-key: k1,k2", "x-api-key: ***"],
    ["x-api-key: k1,\tk2", "x-api-key: ***"],
    ["x-api-key: k1, k2, k3", "x-api-key: ***"],
    ["x-api-key=k1, k2&next=1", "x-api-key=***&next=1"],
    // A trailing logfmt field stays outside the mask.
    ["x-api-key: k1, k2 request_id=abc", "x-api-key: *** request_id=abc"],
    ["x-api-key: k1, request_id=abc", "x-api-key: ***, request_id=abc"],
    ["x-api-key: k1, status = 200", "x-api-key: ***, status = 200"],
    // `=` and `==` padding is base64 credential material, never a field.
    [
      "x-api-key: YWJjZGVm==, Z2hpamts== request_id=abc",
      "x-api-key: *** request_id=abc",
    ],
    ["x-api-key: k1, YWJjZGVm=", "x-api-key: ***"],
    ["x-api-key: k1, k2==", "x-api-key: ***"],
    // A preserved `***` or correlation token keeps traversing the list across
    // empty elements, and only an unredacted element masks.
    ["x-api-key: ***, k2", "x-api-key: ***, ***"],
    ["x-api-key: ***, , k2", "x-api-key: ***, , ***"],
    ["x-api-key: ***, , ***", "x-api-key: ***, , ***"],
    [
      "x-api-key: ***, , github~0123456789ab",
      "x-api-key: ***, , github~0123456789ab",
    ],
    [
      "x-api-key: github~abc1234def56, ***, k2",
      "x-api-key: github~abc1234def56, ***, ***",
    ],
    // A value made only of commas and whitespace keeps its own text instead of
    // fabricating a mask.
    ["x-api-key: ,", "x-api-key: ,"],
    ["x-api-key: , , ", "x-api-key: , , "],
    ["x-api-key: , request_id=abc", "x-api-key: , request_id=abc"],
    // Boundaries: an outer closer, an unowned following header (including one
    // glued to punctuation), quoted and closer-led elements, and ordinary
    // prose after a bare header name.
    ["(x-api-key: k1, k2)", "(x-api-key: ***)"],
    ["x-api-key: k1, Cookie: sid=1", "x-api-key: ***"],
    ["x-api-key: k1, |Cookie: sid=1", "x-api-key: ***"],
    ['x-api-key: "k1", k2', 'x-api-key: ***'],
    ['x-api-key: k1, "k2", k3', 'x-api-key: ***'],
    ["x-api-key: k1, (k2), k3", "x-api-key: ***), k3"],
    ["x-api-key: k1 )]sk-live-1", "x-api-key: ***"],
    ["x-api-key: )]sk-live-1", "x-api-key: ***"],
    ['x-api-key: ""secret', "x-api-key: ***"],
    ['x-api-key: ""secret, k3', "x-api-key: ***"],
    ['x-api-key: ""secret, next=1', "x-api-key: ***, next=1"],
    ['x-api-key: """', "x-api-key: ***"],
    ["x-api-key: , ) )SECRETMARK42", "x-api-key: ***"],
    ["x-api-key missing, retrying", "x-api-key missing, retrying"],
  ];
  for (const [text, expected] of cases) {
    assert.equal(scrubLogText(text, ["api_key_headers"]), expected, text);
    // One call is the fixed point, so a later pass over the output changes nothing.
    assert.equal(scrubLogText(expected, ["api_key_headers"]), expected, expected);
  }
  assert.equal(
    scrubLogText("x-api-key: k1, Cookie: sid=1", ["api_key_headers", "cookie_headers"]),
    "x-api-key: ***, Cookie: ***",
    "an active cookie owner receives the complete anchor",
  );

  // The lane is opt-in: the default chain leaves the whole list alone, while
  // `all` and the rule's own name mask it.
  const list = "x-api-key: k1, k2 request_id=abc";
  assert.equal(scrubLogText(list), list);
  assert.equal(scrubLogText(list, LOG_RULES_DEFAULT), list);
  assert.equal(scrubLogText(list, "all"), "x-api-key: *** request_id=abc");
  assert.equal(scrubLogText(list, LOG_RULES_ALL), "x-api-key: *** request_id=abc");

  // `auth_headers_strict` keeps its own comma rule: a known scheme leaves the
  // elements after its one credential, an unknown scheme owns its whole list,
  // and a value holding no credential stays as it is.
  assert.equal(
    scrubLogText("Authorization: Bearer k1, k2", ["auth_headers_strict"]),
    "Authorization: Bearer ***, k2",
  );
  assert.equal(
    scrubLogText("Authorization: CustomScheme k1, k2", ["auth_headers_strict"]),
    "Authorization: ***",
  );
  assert.equal(scrubLogText("Authorization: ,,", ["auth_headers_strict"]), "Authorization: ,,");
});

test("scrubLogText masks quoted and mixed strict header lists across runtime", () => {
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
    assert.equal(out.includes("KEY_ONE"), false, `${text} leaked KEY_ONE`);
    assert.equal(out.includes("KEY_TWO"), false, `${text} leaked KEY_TWO`);
    assert.equal(out.includes("extra_secret"), false, `${text} leaked extra_secret`);
  }
  const detail = '{"detail": "failed x-api-key: \\"KEY_ONE\\", \\"KEY_TWO\\"", "user": "ada"}';
  const scrubbed = scrubLogText(detail, keys);
  assert.equal(scrubbed, '{"detail": "failed x-api-key: ***", "user": "ada"}');
  assert.deepEqual(JSON.parse(scrubbed), {
    detail: "failed x-api-key: ***",
    user: "ada",
  });

  const nested = JSON.stringify(
    JSON.stringify({ detail: 'failed x-api-key: "A", "=\'', user: "ada" }),
  );
  const nestedOut = scrubLogText(nested, keys);
  assert.deepEqual(JSON.parse(JSON.parse(nestedOut)), {
    detail: "failed x-api-key: ***",
    user: "ada",
  });
  assert.equal(scrubLogText(nestedOut, keys), nestedOut);
});

test("scrubLogText masks comma-joined quoted cookies across runtime", () => {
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
    ['Set-Cookie: a="1", b="SECRET"; Path=/', "Set-Cookie: ***"],
    [String.raw`["hdr Cookie: sid=foo\\", "safe"]`, '["hdr Cookie: ***", "safe"]'],
  ];
  for (const [text, expected] of cases) {
    const out = scrubLogText(text, cookie);
    assert.equal(out, expected, text);
    assert.equal(scrubLogText(out, cookie), out, `${text} fixed point`);
    assert.equal(out.includes("SECRET"), false, `${text} leaked`);
    assert.equal(out.includes("opaque_cookie_val"), false, `${text} leaked`);
  }
  const jsonText = '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}';
  const jsonOut = scrubLogText(jsonText, cookie);
  assert.equal(jsonOut, '{"msg": "hdr Cookie: ***", "user": "ada"}');
  assert.deepEqual(JSON.parse(jsonOut), { msg: "hdr Cookie: ***", user: "ada" });

  const reprText = String.raw`'{"msg": "Cookie: theme=\\",0,\\", session=SECRETMARK42", "user": "ada"}'`;
  const reprExpected = String.raw`'{"msg": "Cookie: ***", "user": "ada"}'`;
  const reprOut = scrubLogText(reprText, cookie);
  assert.equal(reprOut, reprExpected);
  assert.equal(reprOut.includes("SECRETMARK42"), false);
  assert.equal(scrubLogText(reprOut, cookie), reprOut);

  const laterText = String.raw`'{"msg": "Cookie: a=\\"1\\", theme=\\",0,\\", session=SECRETMARK42", "user": "ada"}'`;
  const laterOut = scrubLogText(laterText, cookie);
  assert.equal(laterOut, reprExpected);
  assert.equal(laterOut.includes("SECRETMARK42"), false);
  assert.equal(scrubLogText(laterOut, cookie), laterOut);

  const trailingText = String.raw`{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\\\\\"\\\\", "next": "safe"}'}`;
  const trailingExpected = String.raw`{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}`;
  const trailingOut = scrubLogText(trailingText, cookie);
  assert.equal(trailingOut, trailingExpected);
  assert.equal(trailingOut.includes("raw-secret"), false);
  assert.equal(scrubLogText(trailingOut, cookie), trailingOut);
});

test("scrubLogText masks serialized header arrays with JSON.parse roundtrips", () => {
  const lanes = [
    [
      "cookie_headers",
      ["set-cookie", "cookie"],
      "session=SECRETALPHA; Path=/",
      "***",
    ],
    [
      "api_key_headers",
      ["x-goog-api-key", "x_goog_api_key", "x-api-key", "x_api_key", "api-key", "api_key"],
      "SECRETALPHA",
      "***",
    ],
    [
      "auth_headers",
      ["authorization", "proxy-authorization", "proxy_authorization"],
      "Bearer SECRETALPHA",
      "Bearer ***",
    ],
    [
      "auth_headers_extended",
      ["authorization", "proxy-authorization", "proxy_authorization"],
      "DPoP SECRETALPHA",
      "DPoP ***",
    ],
    [
      "auth_headers_strict",
      ["authorization", "proxy-authorization", "proxy_authorization"],
      "Custom SECRETALPHA",
      "***",
    ],
  ];
  for (const [lane, headers, element, masked] of lanes) {
    for (const header of headers) {
      const text = `🔐 {"${header}": ["${element}"], "user": "ada"}`;
      const expected = `🔐 {"${header}": ["${masked}"], "user": "ada"}`;
      const out = scrubLogText(text, [lane]);
      assert.equal(out, expected, `${lane} ${header}`);
      assert.equal(scrubLogText(out, [lane]), out, `${lane} ${header} fixed point`);
      assert.equal(out.includes("SECRETALPHA"), false, `${lane} ${header} leaked`);
      assert.deepEqual(JSON.parse(out.slice(3)), {
        [header]: [masked],
        user: "ada",
      });
    }
  }

  for (const lane of ["auth_headers", "auth_headers_extended", "auth_headers_strict"]) {
    const text = '{"authorization": ["Bearer\\tSECRETMARK42"], "user": "ada"}';
    const expected = '{"authorization": ["Bearer\\t***"], "user": "ada"}';
    const out = scrubLogText(text, [lane]);
    assert.equal(out, expected, `${lane} escaped tab`);
    assert.equal(out.includes("SECRETMARK42"), false, `${lane} escaped tab leaked`);
    assert.equal(scrubLogText(out, [lane]), out, `${lane} escaped tab fixed point`);
    assert.deepEqual(JSON.parse(out), { authorization: ["Bearer\t***"], user: "ada" });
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
    const decoded = serializer === "depth1" ? JSON.parse(JSON.parse(out)) : JSON.parse(out);
    assert.deepEqual(decoded, expectedObj, serializer);
  }

  // A single-quoted Python repr array and the explicit deferrals keep their
  // documented outputs too.
  assert.equal(
    scrubLogText("{'set-cookie': ['session=SECRETALPHA; Path=/'], 'user': 'ada'}", ["cookie_headers"]),
    "{'set-cookie': ['***'], 'user': 'ada'}",
  );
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

test("every published auth scheme masks in both header lanes", () => {
  assert.equal(AUTH_HEADER_SCHEMES.length, 19, "the known scheme table is 19 entries");
  assert.equal(AUTH_HEADER_SCHEMES.at(-1), "Hawk", "Hawk is appended after NTLM");
  for (const scheme of AUTH_HEADER_SCHEMES) {
    const text = `Authorization: ${scheme} sekretvalue123`;
    const masked = `Authorization: ${scheme} ***`;
    for (const lane of ["auth_headers_extended", "auth_headers_strict"]) {
      assert.equal(scrubLogText(text, [lane]), masked, `${scheme} in ${lane}`);
    }
  }
});

test("the Hawk scheme masks its parameters in every auth lane", () => {
  for (const text of [
    'Authorization: Hawk id="abc"',
    'Authorization: Hawk id="abc", mac="secret"',
    "Authorization: Hawk mac=secret",
    "Authorization: Hawk abcdef123456",
    "Proxy-Authorization: Hawk mac=secret",
  ]) {
    const schemeEnd = text.indexOf("Hawk") + "Hawk".length;
    const expected = `${text.slice(0, schemeEnd)} ***`;
    for (const rules of [
      undefined,
      ["auth_headers"],
      ["auth_headers_extended"],
      ["auth_headers_strict"],
    ]) {
      assert.equal(scrubLogText(text, rules), expected, `${text} in ${JSON.stringify(rules)}`);
    }
  }
  assert.equal(
    scrubLogText("Authorization: opaque_tok"),
    "Authorization: opaque_tok",
    "scheme-less opaque tokens stay opt-in",
  );
  assert.equal(
    scrubLogText("Authorization: opaque_tok_with_digit_123456", ["auth_headers_extended"]),
    "Authorization: ***",
  );
});

test("non-strict unknown schemes mask the credential and keep the scheme", () => {
  for (const [text, expected] of [
    ["Authorization: SSWS tok123", "Authorization: SSWS ***"],
    [
      "Proxy-Authorization: CustomScheme k1, k2",
      "Proxy-Authorization: CustomScheme ***",
    ],
    ["Authorization: CustomSchemeSignature tok123", "Authorization: ***"],
    ["Authorization: CustomSchemeSignature token=secret", "Authorization: ***"],
    [
      "Authorization: CustomSchemeSignature token=secret status=200",
      "Authorization: *** status=200",
    ],
    ["Authorization: CustomSchemeSignature tok123 :: 401", "Authorization: *** :: 401"],
    ["Authorization: AbcdefGhijKlmnop status=200", "Authorization: ***"],
    ["Authorization: AbCdEfGhIjKlMnOp status=200", "Authorization: ***"],
    [
      "Authorization: F47AC10B-58CC-4372-A567-0E02B2C3D479 status=200",
      "Authorization: ***",
    ],
    [
      "Authorization: SharedAccessSignature sr=ns&sig=SECRET",
      "Authorization: ***",
    ],
    ["Authorization: X-Custom-Auth-v2 tok123", "Authorization: ***"],
    ["Authorization: CustomAuthSchemeV2 token=secret", "Authorization: ***"],
    ["Authorization: AbcdefGhijKlmnop ***", "Authorization: *** ***"],
    [
      "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1",
      "Authorization: *** Bearer~2cfeea2142b1",
    ],
    [
      "?authorization=AbcdefGhijKlmnop status=200&next=1",
      "?authorization=***&next=1",
    ],
    [
      '{"Authorization": "AbcdefGhijKlmnop status=200"}',
      '{"Authorization": "***"}',
    ],
    [
      '{"authorization": ["SSWS tok123", "CustomScheme k1, k2"]}',
      '{"authorization": ["SSWS ***", "CustomScheme ***"]}',
    ],
    [
      '{"authorization": ["AbcdefGhijKlmnop status=200"]}',
      '{"authorization": ["***"]}',
    ],
    [
      '{"authorization": ["AbcdefGhijKlmnop ***"]}',
      '{"authorization": ["*** ***"]}',
    ],
    [
      "Authorization: AWS4-HMAC-SHA256 tok123",
      "Authorization: AWS4-HMAC-SHA256 ***",
    ],
    [
      "Authorization: aws4-hmac-sha256 Credential=a, Signature=b",
      "Authorization: aws4-hmac-sha256 ***",
    ],
    ["Authorization: OAuth2 tok123", "Authorization: OAuth2 ***"],
    ["Authorization: oauth2 tok123", "Authorization: oauth2 ***"],
    ["Authorization: X-Auth2 tok123", "Authorization: X-Auth2 ***"],
    ["Authorization: x-auth2 tok123", "Authorization: x-auth2 ***"],
    ["Authorization: custom_scheme tok123", "Authorization: custom_scheme ***"],
    ["Authorization: custom.scheme tok123", "Authorization: custom.scheme ***"],
    ["Authorization: custom+scheme tok123", "Authorization: custom+scheme ***"],
    ["Authorization: custom~scheme tok123", "Authorization: custom~scheme ***"],
    ["Authorization: opaque_tok_with_digit_123456 tok123", "Authorization: ***"],
    ["Authorization: TOKEN_ABC_12345678 tok123", "Authorization: ***"],
  ]) {
    for (const rules of [
      undefined,
      ["auth_headers"],
      ["auth_headers_extended"],
    ]) {
      const out = scrubLogText(text, rules);
      assert.equal(out, expected, `${text} in ${JSON.stringify(rules)}`);
      assert.equal(scrubLogText(out, rules), out, `${text} fixed point`);
    }
  }
  for (const [rules, text, expected] of [
    [
      ["auth_headers"],
      "Authorization: opaque_tok_with_digit_123456 :: 401",
      "Authorization: opaque_tok_with_digit_123456 :: 401",
    ],
    [
      ["auth_headers_extended"],
      "Authorization: opaque_tok_with_digit_123456 :: 401",
      "Authorization: *** :: 401",
    ],
    [
      ["auth_headers_extended"],
      "Authorization: TOKEN_ABC_12345678 status=200",
      "Authorization: ***",
    ],
    [
      ["auth_headers_extended"],
      "Authorization: AbcdefGhijKlmnop :: 401",
      "Authorization: *** :: 401",
    ],
    [
      ["auth_headers_strict"],
      "Authorization: CustomSchemeSignature token=secret",
      "Authorization: ***",
    ],
    ["all", "Authorization: CustomSchemeSignature token=secret", "Authorization: ***"],
    ["all", "Authorization: CustomSchemeSignature tok123 :: 401", "Authorization: ***"],
  ]) {
    const out = scrubLogText(text, rules);
    assert.equal(out, expected, `${text} in ${JSON.stringify(rules)}`);
    assert.equal(scrubLogText(out, rules), out, `${text} fixed point`);
  }
});

test("known scheme credentials keep trailing log prose and stay fixed points", () => {
  const lanes = [
    ["auth_headers_strict"],
    ["auth_headers_extended", "auth_headers_strict"],
    LOG_RULES_ALL,
  ];
  // A known scheme introduces one RFC 9110 credential, so diagnostic prose
  // after it survives in every lane that includes the strict rule.
  for (const [text, expected] of [
    [
      "Authorization: Bearer super-secret-jwt db connection dropped",
      "Authorization: Bearer *** db connection dropped",
    ],
    [
      "Authorization: Digest response=deadbeef db connection dropped",
      "Authorization: Digest *** db connection dropped",
    ],
    ['Authorization: Bearer ":secret" db prose', "Authorization: Bearer *** db prose"],
    ['Authorization: Bearer Token ":secret" db prose', "Authorization: Bearer *** db prose"],
    [
      'Authorization: Hawk id="abc", mac="secret" db connection dropped',
      "Authorization: Hawk *** db connection dropped",
    ],
    [
      'Proxy-Authorization: Hawk id="abc", mac="secret" api_\u212aey=hunter2',
      "Proxy-Authorization: Hawk *** api_\u212aey=hunter2",
    ],
    ["Authorization: Bearer Token status=500", "Authorization: Bearer ***"],
    ["Authorization: Bearer Token \\nNext: ok", "Authorization: Bearer *** \\nNext: ok"],
    [
      "Authorization: Bearer abcdef123456, mac=secret",
      "Authorization: Bearer ***, mac=secret",
    ],
    ["Authorization: Bearer ***, next=1", "Authorization: Bearer ***, next=1"],
    ["Authorization=Bearer abcdef123456&next=1", "Authorization=Bearer ***&next=1"],
  ]) {
    for (const lane of lanes) {
      const once = scrubLogText(text, lane);
      assert.equal(once, expected, `${text} in ${lane.join()}`);
      assert.equal(scrubLogText(once, lane), once, `${text} in ${lane.join()} is a fixed point`);
    }
  }
  for (const lane of [["auth_headers_strict"], ["auth_headers_extended", "auth_headers_strict"]]) {
    const once = scrubLogText("(Authorization: Bearer abcdef123456)", lane);
    assert.equal(once, "(Authorization: Bearer ***)");
    assert.equal(scrubLogText(once, lane), once);
  }
  assert.equal(
    scrubLogText("Authorization: Bearer abcdef123456,Cookie: sid=secret", ["auth_headers_strict"]),
    "Authorization: Bearer ***",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer abcdef123456,Cookie: sid=secret", [
      "auth_headers_strict",
      "cookie_headers",
    ]),
    "Authorization: Bearer ***,Cookie: ***",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer abcdef123456,Cookie: sid=secret", LOG_RULES_ALL),
    "Authorization: Bearer ***,Cookie: ***",
  );

  // The preserved prose is text after a resolved credential, never a licence
  // to leave an unparseable credential visible.
  for (const [text, expected] of [
    ['Authorization: Bearer "unclosed secret', "Authorization: Bearer ***"],
    ['Authorization: Bearer ""secret', "Authorization: Bearer ***"],
    ['Authorization: Bearer "public""secret', "Authorization: Bearer ***"],
    ['Authorization: Bearer "secret")secret', "Authorization: Bearer ***"],
    ['Authorization: Bearer ") "secret', "Authorization: Bearer ***"],
    ['Authorization: Bearer "})secret', "Authorization: Bearer ***"],
    ['Authorization: Bearer Token "})secret', "Authorization: Bearer ***"],
    ['Authorization: Bearer Token \\"\\"secret', "Authorization: Bearer ***"],
    ["Authorization: Bearer )secret", "Authorization: Bearer ***"],
    ["Authorization: Bearer }]abcdef123456", "Authorization: Bearer ***"],
    ["Authorization: Bearer ) }abcdef123456", "Authorization: Bearer ***"],
    ['Authorization: Bearer \\", }secret', "Authorization: Bearer ***"],
    ['Authorization: Bearer ) "secret"', "Authorization: Bearer ***"],
    ["Authorization: Bearer :&&SECRETMARK42", "Authorization: Bearer ***"],
    ["Authorization: Bearer Bearer 1234567890", "Authorization: Bearer ***"],
    ["Authorization: Bearer Token expired", "Authorization: Bearer ***"],
    ["Authorization: Bearer ***secret", "Authorization: Bearer ***"],
    ["Authorization: Bearer github~abc1234def56secret", "Authorization: Bearer ***"],
    ['Authorization: Hawk id="unclosed,mac="SECRET', "Authorization: Hawk ***"],
    ['{"Authorization": "Bearer *** secret"}', '{"Authorization": "Bearer ***"}'],
    ["Authorization: Bearer abcdef123456,hunter2secret", "Authorization: Bearer ***"],
    ["Authorization: Bearer Token abcdef123456,hunter2secret", "Authorization: Bearer ***"],
    ["Authorization: Bearer abcdef123456,mac=secret", "Authorization: Bearer ***"],
    ["Authorization: Bearer abcdef123456;mac=secret", "Authorization: Bearer ***"],
    ["Authorization: Hawk abcdef123456,hunter2secret", "Authorization: Hawk ***"],
    ["Authorization: Bearer abcdef123456)hunter2secret", "Authorization: Bearer ***"],
    ["Authorization: Bearer abcdef123456]hunter2secret", "Authorization: Bearer ***"],
    ['Authorization: Bearer abcdef123456"secret', "Authorization: Bearer ***"],
    ["Authorization: Bearer ***,hunter2secret", "Authorization: Bearer ***"],
    ["Authorization=Bearer abcdef123456,hunter2secret&next=1", "Authorization=Bearer ***&next=1"],
    ["Authorization=Bearer abcdef123456)hunter2secret&next=1", "Authorization=Bearer ***&next=1"],
  ]) {
    for (const lane of lanes) {
      const once = scrubLogText(text, lane);
      assert.equal(once, expected, `${text} in ${lane.join()}`);
      assert.equal(scrubLogText(once, lane), once, `${text} in ${lane.join()} is a fixed point`);
    }
  }
  for (const [text, expected] of [
    ['Authorization: Bearer ), "next": 1', 'Authorization: Bearer ), "next": 1'],
    ["[(Authorization: Bearer ), (x-api-key: )]", "[(Authorization: Bearer ), (x-api-key: )]"],
    [
      "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
      "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
    ],
    [
      "[(Authorization: Bearer ), (x-api-key: )] status=200",
      "[(Authorization: Bearer ), (x-api-key: )] status=200",
    ],
    ['{"Authorization": "", "next": "safe"}', '{"Authorization": "", "next": "safe"}'],
  ]) {
    assert.equal(scrubLogText(text, LOG_RULES_ALL), expected, text);
    assert.equal(scrubLogText(expected, LOG_RULES_ALL), expected, `${text} is a fixed point`);
  }
});

/**
 * Asserts the selected rules mask `text` to `expected` and that the masked form
 * is its own fixed point on a second call.
 */
function assertMasks(rules, text, expected) {
  const once = scrubLogText(text, rules);
  assert.equal(once, expected, `${text} in ${rules.join()}`);
  assert.equal(scrubLogText(once, rules), once, `${text} in ${rules.join()} is a fixed point`);
}

/**
 * Asserts `rules` mask `text` to `expected`, preserve every anchor, remove every
 * secret, and leave a fixed point on a second call.
 */
function assertAnchoredMask(rules, text, expected, { anchors = [], secrets = [] } = {}) {
  const once = scrubLogText(text, rules);
  const label = `${text} in ${JSON.stringify(rules)}`;
  assert.equal(once, expected, label);
  assert.equal(scrubLogText(once, rules), once, `${label} is a fixed point`);
  for (const anchor of anchors) {
    assert.ok(once.includes(anchor), `${label} lost anchor ${JSON.stringify(anchor)}`);
  }
  for (const secret of secrets) {
    assert.equal(once.includes(secret), false, `${label} leaked ${JSON.stringify(secret)}`);
  }
  return once;
}

test("scrubLogText fails closed on bare unknown-scheme credentials", () => {
  // A value no scheme vouches for is credential material, so it masks whole.
  // An enclosing quote frame, a trailing logfmt field, a closer, a query
  // boundary, and a record tail keep their own text.
  const rules = ["auth_headers_strict"];
  for (const [text, expected] of [
    ["Authorization: opaque_tok", "Authorization: ***"],
    ["Authorization=opaque_tok", "Authorization=***"],
    ["Authorization=opaque_tok&next=1", "Authorization=***&next=1"],
    ['{"authorization": "short_tok"}', '{"authorization": "***"}'],
    ['"authorization": "short_tok"', '"authorization": "***"'],
    ["Authorization: CustomScheme secret-value", "Authorization: ***"],
    ["Authorization: my_secret_token ***", "Authorization: ***"],
    ["Proxy-Authorization: opaque_tok", "Proxy-Authorization: ***"],
    ["proxy_authorization=opaque_tok", "proxy_authorization=***"],
    // The disclosed tradeoff: an unrecognized scheme word is credential
    // material, so prose behind the header name masks too.
    ["authorization: granted", "authorization: ***"],
    ["curl -H 'Authorization: opaque_tok' https://x", "curl -H 'Authorization: ***' https://x"],
    // An unknown scheme's first `name=value` slot is credential material, so a
    // bare `opaque_tok status=200` masks whole.
    ["Authorization: opaque_tok status=200", "Authorization: ***"],
    ["Authorization: opaque_tok status=500", "Authorization: ***"],
    [
      '{"msg": "failed Authorization: opaque_tok", "level": "INFO"}',
      '{"msg": "failed Authorization: ***", "level": "INFO"}',
    ],
    // Every bare-value terminator leaves the following record alone.
    ["Authorization: opaque_tok, next=1", "Authorization: ***, next=1"],
    ["Authorization: opaque_tok)", "Authorization: ***)"],
    ["Authorization: opaque_tok\r\nNext: ok", "Authorization: ***\r\nNext: ok"],
    ["Authorization: opaque_tok\\nNext: ok", "Authorization: ***\\nNext: ok"],
    ["Authorization: opaque_tok&next=1", "Authorization: ***&next=1"],
    ["Authorization: opaque_tok] next", "Authorization: ***] next"],
    ["Authorization: opaque_tok status = 200", "Authorization: ***"],
    ["Authorization: opaque_tok; next=1", "Authorization: ***; next=1"],
  ]) {
    assertMasks(rules, text, expected);
  }
});

test("unknown-scheme credential lists mask whole", () => {
  // An unknown scheme introduces one credential, so a comma-chained list
  // belongs to it and masks whole while a later logfmt field survives. A value
  // holding only separators has no credential to mask.
  const rules = ["auth_headers_strict"];
  for (const [text, expected] of [
    ["Authorization: CustomScheme k1, k2", "Authorization: ***"],
    ["Authorization: CustomScheme k1, token=secret", "Authorization: ***"],
    ["Authorization: CustomScheme k1, status=200", "Authorization: ***"],
    ['Authorization: CustomScheme k1, msg="ok"', "Authorization: ***"],
    ['Authorization: CustomScheme k1,msg="ok"', "Authorization: ***"],
    ["Authorization: CustomScheme token=secret", "Authorization: ***"],
    ["Authorization: CustomScheme token=secret abc==", "Authorization: ***"],
    ["Authorization: CustomScheme k1, token=secret abc==", "Authorization: ***"],
    ["Authorization=CustomScheme k1, token=secret abc==&next=1", "Authorization=***&next=1"],
    ['Authorization: CustomScheme token="secret" abc==', "Authorization: ***"],
    ["Authorization: CustomScheme token=secret status=200", "Authorization: *** status=200"],
    ["Authorization: CustomScheme k1, status=200 request_id=abc", "Authorization: *** request_id=abc"],
    ["Authorization: CustomScheme k1, k2 request_id=abc", "Authorization: *** request_id=abc"],
    ["Authorization: opaque_tok, k2", "Authorization: ***"],
    ["Authorization: ***, , k2 request_id=abc", "Authorization: ***, , *** request_id=abc"],
    // Unusual but valid `tchar` scheme words are schemes too.
    ["Authorization: Custom! abcdef", "Authorization: ***"],
    ["Authorization: 123 abcdef", "Authorization: ***"],
    ["Authorization: + abcdef", "Authorization: ***"],
    ["Authorization: ~ abcdef", "Authorization: ***"],
    ["Authorization: ,,", "Authorization: ,,"],
  ]) {
    assertMasks(rules, text, expected);
  }
});

test("padded token68 siblings mask on both header lanes", () => {
  // An empty or `=`-padding-shaped `name=` token is base64 credential material
  // rather than a field, so it never terminates the value on any lane.
  for (const [lane, text, expected] of [
    ["auth_headers_strict", "Authorization: CustomScheme dXNlcjpwYXNz==", "Authorization: ***"],
    ["auth_headers_strict", "Authorization: CustomScheme dXNlcjpwYXNz=", "Authorization: ***"],
    ["auth_headers_strict", "Authorization: CustomScheme abc==", "Authorization: ***"],
    ["auth_headers_strict", "Authorization: CustomScheme abc== (invalid)", "Authorization: ***)"],
    ["auth_headers_strict", "Authorization: ) abc==", "Authorization: ***"],
    ["auth_headers_strict", "Authorization: ) abc== status=200", "Authorization: *** status=200"],
    ["auth_headers_strict", "Authorization: &abc==", "Authorization: ***"],
    ["auth_headers_strict", 'Authorization: Bearer "unclosed abc==', "Authorization: Bearer ***"],
    [
      "auth_headers_strict",
      'Authorization: Bearer "unclosed abc== status=200',
      "Authorization: Bearer *** status=200",
    ],
    ["auth_headers_strict", "Authorization: Bearer abcdef123456)abc==", "Authorization: Bearer ***"],
    ["auth_headers_strict", "Authorization: *** abc==", "Authorization: *** ***"],
    [
      "auth_headers_strict",
      'Authorization: *** abc== msg="ok"',
      'Authorization: *** *** msg="ok"',
    ],
    ["api_key_headers", "x-api-key: prefix abc==", "x-api-key: ***"],
    ["api_key_headers", "x-api-key: prefix dXNlcjpwYXNz=", "x-api-key: ***"],
    ["api_key_headers", "x-api-key: prefix abc== status=200", "x-api-key: *** status=200"],
    ["api_key_headers", "x-api-key: prefix abc== status = 200", "x-api-key: *** status = 200"],
    ["api_key_headers", "x-api-key: *** abc==", "x-api-key: *** ***"],
    ["api_key_headers", 'x-api-key: *** abc== msg="ok"', 'x-api-key: *** *** msg="ok"'],
  ]) {
    assertMasks([lane], text, expected);
  }
});

test("unknown-scheme guards keep frames, anchors, and preserved prefixes", () => {
  // The scheme scan excludes the quote and `&` bytes that frame an enclosing
  // repro/JSON string or a flattened query field, never consumes an inline
  // header or PEM anchor, and leaves an owned anchor for its own lane. A
  // preserved prefix is the already-redacted form rather than a scheme.
  const rules = ["auth_headers_strict"];
  for (const [text, expected] of [
    [
      "Error('failed Authorization: opaque_tok' status=200)",
      "Error('failed Authorization: ***' status=200)",
    ],
    ["Authorization: & status=200", "Authorization: & status=200"],
    ["Authorization=foo&bar token=secret", "Authorization=***&bar token=secret"],
    [
      "Authorization: opaque_tok|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
      "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
    ],
    [
      "Authorization: opaque_tok Authorization=Bearer secret",
      "Authorization: *** Authorization=Bearer ***",
    ],
    ["Authorization: opaque_tok x-api-key=k1 k2", "Authorization: ***"],
    ["Authorization: CustomScheme access_token=secret", "Authorization: ***"],
    ["Authorization: opaque_tok Cookie: sid=1", "Authorization: ***"],
    ["Authorization: *** status=200", "Authorization: *** status=200"],
    [
      "Authorization: github~abc1234def56 status=200",
      "Authorization: github~abc1234def56 status=200",
    ],
    // An empty anchor without an active owner masks as credential material.
    ["Authorization: *** x-api-key=", "Authorization: *** ***"],
    ["Authorization: opaque_tok x-api-key=", "Authorization: ***"],
    ["Authorization: *** abc=", "Authorization: *** ***"],
    // A desynchronized quote owns its glued tail, while an outer JSON or repro
    // quote still frames the record.
    ['Authorization: CustomScheme "secret"', "Authorization: ***"],
    ["Authorization: CustomScheme )secret", "Authorization: ***"],
    ['Authorization: CustomScheme "a"secret', "Authorization: ***"],
    ['Authorization: CustomScheme ""secret', "Authorization: ***"],
    ['Authorization: CustomScheme ") "secret', "Authorization: ***"],
    ['Authorization: CustomScheme """secret', "Authorization: ***"],
    ['Authorization: CustomScheme "token=secret', "Authorization: ***"],
    ['Authorization: CustomScheme "abc==', "Authorization: ***"],
    ['Authorization: CustomScheme "a""secret', "Authorization: ***"],
    ["Authorization: CustomScheme token=a)secret", "Authorization: ***"],
    ["Authorization: CustomScheme abc&", "Authorization: ***&"],
    ['Authorization: CustomScheme token="a"&secret', "Authorization: ***"],
    [
      'Authorization: CustomScheme "a"|-----BEGIN RSA PRIVATE KEY-----\nMIIB',
      "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
    ],
    [
      '{"msg": "failed Authorization: CustomScheme \'a\'secret", "level": "INFO"}',
      '{"msg": "failed Authorization: ***", "level": "INFO"}',
    ],
  ]) {
    assertMasks(rules, text, expected);
  }
});

test("strict auth combinations preserve active-owner anchors across schemes and owners", () => {
  const owners = ["api_key_headers", "cookie_headers", "oauth_tokens"];
  const combos = [
    "all",
    LOG_RULES_ALL,
    ["auth_headers", "auth_headers_strict", ...owners],
    ["auth_headers_extended", "auth_headers_strict", ...owners],
  ];

  // The reported scheme/anchor shapes: every auth header scheme delegates to
  // the owning lane instead of overwriting the preserved anchor.
  for (const rules of combos) {
    for (const scheme of ["Bearer", "Token", "Basic", "DPoP"]) {
      for (const [tail, expectedTail, anchor, secret] of [
        ["x-api-key: secret123", "x-api-key: ***", "x-api-key: ***", "secret123"],
        ["Cookie: sid=secret123", "Cookie: ***", "Cookie: ***", "sid=secret123"],
      ]) {
        const text = `Authorization: ${scheme} ${tail}`;
        assertAnchoredMask(rules, text, `Authorization: ${scheme} ${expectedTail}`, {
          anchors: [anchor],
          secrets: [secret],
        });
      }
    }

    for (const scheme of AUTH_HEADER_SCHEMES) {
      for (const [tail, expectedTail, anchor, secret] of [
        ["x-api-key: secret123", "x-api-key: ***", "x-api-key: ***", "secret123"],
        ["Cookie: sid=secret123", "Cookie: ***", "Cookie: ***", "sid=secret123"],
      ]) {
        const text = `Authorization: ${scheme} ${tail}`;
        assertAnchoredMask(rules, text, `Authorization: ${scheme} ${expectedTail}`, {
          anchors: [anchor],
          secrets: [secret],
        });
      }
    }

    for (const name of ["Authorization", "Proxy-Authorization", "proxy_authorization"]) {
      for (const [text, expected, anchor] of [
        [
          `${name}: Bearer x-api-key: secret123`,
          `${name}: Bearer x-api-key: ***`,
          "x-api-key: ***",
        ],
        [
          `${name}=Bearer x-api-key: secret123&next=1`,
          `${name}=Bearer x-api-key: ***&next=1`,
          "x-api-key: ***&next=1",
        ],
      ]) {
        assertAnchoredMask(rules, text, expected, {
          anchors: [anchor],
          secrets: ["secret123"],
        });
      }
    }

    for (const [text, expected, anchor, secret] of [
      [
        "Authorization: x-api-key : secret123",
        "Authorization: x-api-key : ***",
        "x-api-key : ***",
        "secret123",
      ],
      [
        "Authorization: access_token = secret123",
        "Authorization: access_token = ***",
        "access_token = ***",
        "secret123",
      ],
      [
        "Authorization: proxy_authorization : secret123",
        "Authorization: proxy_authorization : ***",
        "proxy_authorization : ***",
        "secret123",
      ],
      [
        "Authorization: Authorization: opaque_tok",
        "Authorization: Authorization: ***",
        "Authorization: Authorization: ***",
        "opaque_tok",
      ],
      [
        "Authorization: Bearer Authorization: opaque_tok",
        "Authorization: Bearer Authorization: ***",
        "Authorization: Bearer Authorization: ***",
        "opaque_tok",
      ],
    ]) {
      assertAnchoredMask(rules, text, expected, {
        anchors: [anchor],
        secrets: [secret],
      });
    }

    for (const name of [
      "x-goog-api-key",
      "x_goog_api_key",
      "x-api-key",
      "x_api_key",
      "api-key",
      "api_key",
    ]) {
      for (const [text, expected] of [
        [`Authorization: ${name}: secret123`, `Authorization: ${name}: ***`],
        [`Authorization: ${name}=secret123`, `Authorization: ${name}=***`],
        [
          `Authorization: Bearer ${name}: secret123`,
          `Authorization: Bearer ${name}: ***`,
        ],
      ]) {
        assertAnchoredMask(rules, text, expected, {
          anchors: [expected.replace(/^Authorization: (Bearer )?/, "")],
          secrets: ["secret123"],
        });
      }
    }

    for (const name of [
      "client_assertion",
      "clientAssertion",
      "refresh_token",
      "client_secret",
      "refreshToken",
      "access_token",
      "clientSecret",
      "accessToken",
      "id_token",
      "idToken",
    ]) {
      for (const [text, expected] of [
        [`Authorization: ${name}: secret123`, `Authorization: ${name}: ***`],
        [`Authorization: ${name}=secret123`, `Authorization: ${name}=***`],
        [
          `Authorization: Bearer ${name}: secret123`,
          `Authorization: Bearer ${name}: ***`,
        ],
      ]) {
        assertAnchoredMask(rules, text, expected, {
          anchors: [expected.replace(/^Authorization: (Bearer )?/, "")],
          secrets: ["secret123"],
        });
      }
    }
  }

  for (const [text, expected] of [
    ["Authorization: Cookie: sid=secret123", "Authorization: ***"],
    ["Authorization: Bearer x-api-key: secret123", "Authorization: Bearer ***"],
    ["Authorization: access_token = secret123", "Authorization: ***"],
  ]) {
    const strictAlone = scrubLogText(text, ["auth_headers_strict"]);
    assert.equal(strictAlone, expected, "strict alone fails closed on an unowned anchor");
    assert.equal(
      scrubLogText(text, ["auth_headers", "auth_headers_strict"]),
      expected,
      "adding auth_headers without an owner keeps strict fail-closed behavior",
    );
  }
});

test("anchor handoffs require active complete owners across lanes", () => {
  for (const [rules, text, expected, secrets] of [
    ["all", "x-api-key: access_token=prefix secret123", "x-api-key: ***", ["secret123"]],
    ["all", "x-api-key: refresh_token=tok1 tok2", "x-api-key: ***", ["tok1", "tok2"]],
    [
      ["auth_headers_strict"],
      "Authorization: Bearer access_token=prefix secret123",
      "Authorization: Bearer ***",
      ["secret123"],
    ],
    ["all", 'x-api-key: access_token="tok1" secret2', "x-api-key: ***", ["tok1", "secret2"]],
    ["all", "x-api-key: access_token=tok1, k2", "x-api-key: ***", ["tok1", "k2"]],
    ["all", "x-api-key: access_token=, secret123", "x-api-key: ***", ["secret123"]],
    [
      "all",
      'x-api-key: Cookie: "sid=tok1" secret2',
      "x-api-key: ***",
      ["tok1", "secret2"],
    ],
    ["all", 'x-api-key: Cookie: "sid=a" access_token=tok2 c', "x-api-key: ***", ["tok2"]],
    ["all", "x-api-key: access_token=s1&secret2", "x-api-key: ***", ["secret2"]],
    [
      ["api_key_headers"],
      "x-api-key: Authorization: Custom secret123",
      "x-api-key: ***",
      ["secret123"],
    ],
    [
      ["api_key_headers"],
      "x-api-key: Cookie: sid=secret123",
      "x-api-key: ***",
      ["sid=secret123"],
    ],
    [
      ["api_key_headers"],
      "x-api-key: access_token=secret123",
      "x-api-key: ***",
      ["secret123"],
    ],
    [
      ["api_key_headers", "auth_headers"],
      "x-api-key: Authorization: Bearer secret123",
      "x-api-key: ***",
      ["secret123"],
    ],
    [
      ["auth_headers_strict"],
      "Authorization: x-api-key: secret123",
      "Authorization: ***",
      ["secret123"],
    ],
  ]) {
    assertAnchoredMask(rules, text, expected, { secrets });
  }

  for (const [rules, text, expected, anchors, secrets] of [
    ["all", "x-api-key: access_token=secret123", "x-api-key: access_token=***", ["access_token=***"], ["secret123"]],
    [
      "all",
      'x-api-key: access_token="secret123"',
      'x-api-key: access_token="***"',
      ['access_token="***"'],
      ["secret123"],
    ],
    [
      "all",
      "x-api-key: access_token=s1&status=200",
      "x-api-key: access_token=***&status=200",
      ["access_token=***&status=200"],
      ["s1"],
    ],
    [
      "all",
      "x-api-key: access_token=s1&refresh_token=s2",
      "x-api-key: access_token=***&refresh_token=***",
      ["refresh_token=***"],
      ["s1", "s2"],
    ],
    [
      "all",
      "x_api_key=access_token=s1&next=1",
      "x_api_key=access_token=***&next=1",
      ["access_token=***&next=1"],
      ["s1"],
    ],
    [
      "all",
      'x-api-key: Cookie: "sid=tok1"',
      'x-api-key: Cookie: "***"',
      ['Cookie: "***"'],
      ["sid=tok1"],
    ],
    [
      "all",
      'Authorization: Cookie: "sid=tok1" status=200',
      'Authorization: Cookie: "***" status=200',
      ['Cookie: "***" status=200'],
      ["sid=tok1"],
    ],
    [
      ["api_key_headers", "auth_headers_strict"],
      "x-api-key: Authorization: Bearer secret123",
      "x-api-key: Authorization: Bearer ***",
      ["Authorization: Bearer ***"],
      ["secret123"],
    ],
    [
      ["api_key_headers", "cookie_headers"],
      "x-api-key: Cookie: sid=secret123",
      "x-api-key: Cookie: ***",
      ["Cookie: ***"],
      ["sid=secret123"],
    ],
    [
      "default",
      "Authorization: Bearer access_token=s1 db connection dropped",
      "Authorization: Bearer *** db connection dropped",
      ["db connection dropped"],
      ["s1"],
    ],
    [
      "default",
      "Authorization: Bearer x-api-key:s1 request failed",
      "Authorization: Bearer *** request failed",
      ["request failed"],
      ["s1"],
    ],
    [
      "default",
      "Authorization: Bearer access_token=s1",
      "Authorization: Bearer access_token=***",
      ["access_token=***"],
      ["s1"],
    ],
    [
      "default",
      "Authorization: Bearer Cookie: sid=secret123",
      "Authorization: Bearer Cookie: ***",
      ["Cookie: ***"],
      ["sid=secret123"],
    ],
  ]) {
    assertAnchoredMask(rules, text, expected, { anchors, secrets });
  }

  for (const header of ["Cookie", "Set-Cookie"]) {
    assertAnchoredMask(
      ["api_key_headers", "cookie_headers", "oauth_tokens"],
      `x-api-key: ${header}: "sid=tok1" access_token=tok2`,
      `x-api-key: ${header}: "***" access_token=***`,
      { anchors: ["access_token=***"], secrets: ["tok1", "tok2"] },
    );
    assertAnchoredMask("all", `x-api-key: ${header}: "sid=tok1" secret2`, "x-api-key: ***", {
      secrets: ["tok1", "secret2"],
    });
  }
});

test("repr-escaped frames mask across sibling lanes and preserve siblings", () => {
  for (const [rules, text, expected, secrets] of [
    [
      ["auth_headers_strict"],
      String.raw`{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}`,
      ["raw-secret"],
    ],
    [
      ["auth_headers_strict"],
      String.raw`{'payload': '{"msg": "failed Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"msg": "failed Authorization: ***", "next": "safe"}'}`,
      ["raw-secret"],
    ],
    [
      ["auth_headers_strict"],
      String.raw`{"hdr": "Authorization: foo\\", "next": "safe"}`,
      String.raw`{"hdr": "Authorization: ***", "next": "safe"}`,
      [],
    ],
    [
      ["auth_headers_strict"],
      String.raw`curl -H "Authorization: token=\\" https://x`,
      String.raw`curl -H "Authorization: ***`,
      [],
    ],
    [
      ["auth_headers_extended"],
      String.raw`{'payload': '{"hdr": "Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "Authorization: Digest ***", "next": "safe"}'}`,
      ["alice", "raw-secret"],
    ],
    [
      ["auth_headers_extended"],
      String.raw`{'payload': '{"msg": "failed Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"msg": "failed Authorization: Digest ***", "next": "safe"}'}`,
      ["alice", "raw-secret"],
    ],
    [
      ["api_key_headers"],
      String.raw`{'payload': '{"hdr": "x-api-key: token=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "x-api-key: ***", "next": "safe"}'}`,
      ["raw-secret"],
    ],
    [
      ["cookie_headers"],
      String.raw`{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}`,
      ["raw-secret"],
    ],
    [
      ["cookie_headers"],
      String.raw`{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"; HttpOnly; auth=\\"secret2\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}`,
      ["raw-secret", "secret2"],
    ],
    [
      ["cookie_headers"],
      String.raw`{"msg":"hdr Cookie: sid=abc\\","level":"INFO"}`,
      String.raw`{"msg":"hdr Cookie: ***","level":"INFO"}`,
      [],
    ],
    [
      ["cookie_headers"],
      String.raw`{\"Cookie\": \"sid=\\\"raw-secret\\\"\"}`,
      String.raw`{\"Cookie\": \"***\"}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{'payload': '{"hdr": "access_token=\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"hdr": "access_token=***", "next": "safe"}'}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{'payload': '{"access_token": "\\"raw-secret\\"", "next": "safe"}'}`,
      String.raw`{'payload': '{"access_token": "***", "next": "safe"}'}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"access_token": "secret\\", "next": "safe"}`,
      String.raw`{"access_token": "***", "next": "safe"}`,
      ["secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`"client_assertion": "\u005aabc\\\\""`,
      String.raw`"client_assertion": "***""`,
      ["abc"],
    ],
    [
      ["oauth_tokens"],
      String.raw`access_token=\\"raw-secret\\""`,
      String.raw`access_token=***"`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", \"sibling\": \"safe\", \"c\": \"raw-secret\"", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\"", "next": "safe"}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", status=200, c=\"raw-secret\"", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\"", "next": "safe"}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true, 3, SECRET2", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***", "next": "safe"}`,
      ["SECRET2"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true, status=200, c=\"raw-secret\"", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\"", "next": "safe"}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true&c=\"raw-secret\"", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\"", "next": "safe"}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true&next=1", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\", true&next=1", "next": "safe"}`,
      [],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true& c=\"raw-secret\"", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\"", "next": "safe"}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true& next=1", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\", true& next=1", "next": "safe"}`,
      [],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true}&c=\"raw-secret\"", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\"", "next": "safe"}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true, status=200&c=\"raw-secret\"", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\"", "next": "safe"}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true, status=200& c=\"raw-secret\"", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\"", "next": "safe"}`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", true, status=200", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\", true, status=200", "next": "safe"}`,
      [],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", {\"next\": \"safe\"}, [\"nested\"]", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\", {\"next\": \"safe\"}, [\"nested\"]", "next": "safe"}`,
      [],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", \"safe\", true", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\", \"safe\", true", "next": "safe"}`,
      [],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\", [\"nested\"], true", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\", [\"nested\"], true", "next": "safe"}`,
      [],
    ],
    ...["}", "]", ")"].map((closer) => [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\"${closer}raw-secret", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***", "next": "safe"}`,
      ["raw-secret"],
    ]),
    [
      ["api_key_headers", "oauth_tokens"],
      String.raw`{"hdr": "x-api-key: access_token=\"a\", status=200, c=\"raw-secret\"", "next": "safe"}`,
      String.raw`{"hdr": "x-api-key: ***", "next": "safe"}`,
      ["raw-secret"],
    ],
    ...["}", "]", ")"].map((closer) => [
      ["api_key_headers", "oauth_tokens"],
      String.raw`{"hdr": "x-api-key: access_token=\"a\"${closer}raw-secret", "next": "safe"}`,
      String.raw`{"hdr": "x-api-key: ***", "next": "safe"}`,
      ["raw-secret"],
    ]),
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"raw-secret\", \"fake\": \"tail-secret", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***", "next": "safe"}`,
      ["raw-secret", "tail-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`{"hdr": "access_token=\"a\" status=200", "next": "safe"}`,
      String.raw`{"hdr": "access_token=\"***\" status=200", "next": "safe"}`,
      [],
    ],
    [
      ["oauth_tokens"],
      String.raw`\"access_token\": \"x\\\\y\" \"next\": \"safe\"`,
      String.raw`\"access_token\": \"***\" \"next\": \"safe\"`,
      [],
    ],
    [
      ["oauth_tokens"],
      String.raw`"\\"access_token=\\\"a\\\"}raw-secret\""`,
      String.raw`"\\"access_token=\\\"***\""`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`"\\"access_token=\\\"a\\\" raw-secret\\\\\""`,
      String.raw`"\\"access_token=\\\"***\""`,
      ["raw-secret"],
    ],
    [
      ["oauth_tokens"],
      String.raw`"\\"access_token=\\\"a\\\" status=200\""`,
      String.raw`"\\"access_token=\\\"***\\\" status=200\""`,
      [],
    ],
  ]) {
    assertAnchoredMask(rules, text, expected, { secrets });
  }
  assertAnchoredMask(
    ["auth_headers_strict"],
    String.raw`Authorization=CustomScheme token=\\"a&b\\"&next=1`,
    "Authorization=***&next=1",
    { secrets: ["a&b"] },
  );
  assertAnchoredMask(
    ["auth_headers_strict"],
    String.raw`Authorization: Digest username=\\"abcdef", realm=\\"x\\"`,
    "Authorization: Digest ***",
    { secrets: ["abcdef"] },
  );
});

test("standalone auth header lanes keep masking anchor-shaped values", () => {
  for (const rules of [["auth_headers"], ["auth_headers_extended"]]) {
    for (const [text, secret] of [
      ["Authorization: Bearer Cookie:sid=secret123", "sid=secret123"],
      ["Authorization: Bearer access_token:secret123", "secret123"],
      ["Authorization: Bearer access_token=secret123", "secret123"],
      ["Authorization: Bearer x-api-key:secret123", "secret123"],
      ["Authorization: Bearer x-api-key=secret123", "secret123"],
      ["Authorization: Bearer Authorization=opaque_tok", "opaque_tok"],
    ]) {
      assertAnchoredMask(rules, text, "Authorization: Bearer ***", { secrets: [secret] });
    }
  }
  for (const [text, secret] of [
    ["Authorization: DPoP Cookie:sid=secret123", "sid=secret123"],
    ["Authorization: DPoP access_token:secret123", "secret123"],
    ["Authorization: DPoP x-api-key:secret123", "secret123"],
  ]) {
    assertAnchoredMask(["auth_headers_extended"], text, "Authorization: DPoP ***", {
      secrets: [secret],
    });
  }
  for (const [text, secret] of [
    ["Bearer Cookie:sid=secret123", "sid=secret123"],
    ["Bearer access_token:secret123", "secret123"],
    ["Bearer access_token=secret123", "secret123"],
  ]) {
    assertAnchoredMask(["auth_headers"], text, "Bearer ***", { secrets: [secret] });
  }

  // Adding the owning lane preserves only that lane's anchor and masks the secret.
  for (const [rules, text, expected, anchor, secret] of [
    [
      ["auth_headers", "cookie_headers"],
      "Authorization: Bearer Cookie:sid=secret123",
      "Authorization: Bearer Cookie:***",
      "Cookie:***",
      "sid=secret123",
    ],
    [
      ["auth_headers", "oauth_tokens"],
      "Authorization: Bearer access_token:secret123",
      "Authorization: Bearer access_token:***",
      "access_token:***",
      "secret123",
    ],
    [
      ["auth_headers", "oauth_tokens"],
      "Authorization: Bearer access_token=secret123",
      "Authorization: Bearer access_token=***",
      "access_token=***",
      "secret123",
    ],
    [
      ["auth_headers", "api_key_headers"],
      "Authorization: Bearer x-api-key:secret123",
      "Authorization: Bearer x-api-key:***",
      "x-api-key:***",
      "secret123",
    ],
    [
      ["auth_headers", "api_key_headers"],
      "Authorization: Bearer x-api-key=secret123",
      "Authorization: Bearer x-api-key=***",
      "x-api-key=***",
      "secret123",
    ],
    [
      ["auth_headers_extended", "cookie_headers"],
      "Authorization: DPoP Cookie:sid=secret123",
      "Authorization: DPoP Cookie:***",
      "Cookie:***",
      "sid=secret123",
    ],
    [
      ["auth_headers_extended", "oauth_tokens"],
      "Authorization: DPoP access_token:secret123",
      "Authorization: DPoP access_token:***",
      "access_token:***",
      "secret123",
    ],
    [
      ["auth_headers_extended", "api_key_headers"],
      "Authorization: DPoP x-api-key:secret123",
      "Authorization: DPoP x-api-key:***",
      "x-api-key:***",
      "secret123",
    ],
    [
      ["auth_headers", "cookie_headers"],
      "Bearer Cookie:sid=secret123",
      "Bearer Cookie:***",
      "Cookie:***",
      "sid=secret123",
    ],
    [
      ["auth_headers", "oauth_tokens"],
      "Bearer access_token=secret123",
      "Bearer access_token=***",
      "access_token=***",
      "secret123",
    ],
  ]) {
    assertAnchoredMask(rules, text, expected, { anchors: [anchor], secrets: [secret] });
  }
});

test("the default chain closes cookie, oauth, and mid-value PEM leaks without regressions", () => {
  for (const [text, expected, anchors, secrets] of [
    [
      "Authorization: Bearer Cookie: sid=secret123",
      "Authorization: Bearer Cookie: ***",
      ["Cookie: ***"],
      ["sid=secret123"],
    ],
    [
      "Authorization: Bearer Set-Cookie: sid=secret123",
      "Authorization: Bearer Set-Cookie: ***",
      ["Set-Cookie: ***"],
      ["sid=secret123"],
    ],
    [
      "Authorization: Bearer access_token : secret123",
      "Authorization: Bearer access_token : ***",
      ["access_token : ***"],
      ["secret123"],
    ],
    [
      "Authorization: Bearer access_token = secret123",
      "Authorization: Bearer access_token = ***",
      ["access_token = ***"],
      ["secret123"],
    ],
    [
      'Authorization: "Bearer Cookie: sid=secret123"',
      'Authorization: "Bearer Cookie: ***"',
      ["Cookie: ***"],
      ["sid=secret123"],
    ],
    [
      "Authorization: Bearer tok|Cookie: sid=secret123",
      "Authorization: Bearer ***|Cookie: ***",
      ["|Cookie: ***"],
      ["tok", "sid=secret123"],
    ],
    [
      "Authorization: Bearer x-api-key:secret123",
      "Authorization: Bearer ***",
      [],
      ["secret123"],
    ],
    [
      "Authorization: Bearer x-api-key=secret123",
      "Authorization: Bearer ***",
      [],
      ["secret123"],
    ],
    [
      "Authorization: Bearer Authorization=opaque_tok",
      "Authorization: Bearer ***",
      [],
      ["opaque_tok"],
    ],
  ]) {
    assertAnchoredMask(LOG_RULES_DEFAULT, text, expected, { anchors, secrets });
  }

  // One chain round keeps the PEM header and masks each segment; the returned
  // fixed point removes the whole value.
  const pem = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
  assertAnchoredMask(
    LOG_RULES_DEFAULT,
    `Authorization: Bearer tok/${pem}`,
    "Authorization: Bearer ***",
    { secrets: ["tok", "BODY", "-----BEGIN PRIVATE KEY-----"] },
  );
});

test("mid-value PEM headers and redacted prefixes stabilize in one round", () => {
  const pem = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";

  for (const [rules, text, expected, anchors, secrets] of [
    [
      LOG_RULES_ALL,
      "Authorization: Bearer tok1234567890|x-api-key: secret123",
      "Authorization: Bearer ***|x-api-key: ***",
      ["x-api-key: ***"],
      ["tok1234567890", "secret123"],
    ],
    [
      LOG_RULES_ALL,
      "Authorization: Bearer Token tok1234567890|x-api-key: secret123",
      "Authorization: Bearer ***|x-api-key: ***",
      ["x-api-key: ***"],
      ["tok1234567890", "secret123"],
    ],
    [
      LOG_RULES_ALL,
      "Authorization: Bearer x-api-key=secret123, secret456",
      "Authorization: Bearer x-api-key=***",
      ["x-api-key=***"],
      ["secret123", "secret456"],
    ],
    [
      LOG_RULES_ALL,
      "Authorization: CustomScheme Bearer x-api-key=secret123, secret456",
      "Authorization: *** x-api-key=***",
      ["x-api-key=***"],
      ["secret123", "secret456"],
    ],
    [
      ["auth_headers_extended", "oauth_tokens"],
      "Authorization: client_assertion = secret123",
      "Authorization: client_assertion = ***",
      ["client_assertion = ***"],
      ["secret123"],
    ],
    [
      LOG_RULES_ALL,
      "Authorization: client_assertion = secret123",
      "Authorization: client_assertion = ***",
      ["client_assertion = ***"],
      ["secret123"],
    ],
    [
      LOG_RULES_ALL,
      "Authorization: proxy_authorization : secret123",
      "Authorization: proxy_authorization : ***",
      ["proxy_authorization : ***"],
      ["secret123"],
    ],
    [
      ["auth_headers_extended", "auth_headers_strict"],
      "Authorization: proxy_authorization : secret123",
      "Authorization: proxy_authorization : ***",
      ["proxy_authorization : ***"],
      ["secret123"],
    ],
    [
      LOG_RULES_ALL,
      `Authorization: tok1234567890/${pem}`,
      "Authorization: ***",
      [],
      ["tok1234567890", "BODY"],
    ],
    [
      ["auth_headers_extended"],
      `Authorization: abcdefghijklmnop1234/${pem}`,
      `Authorization: ***/${pem}`,
      ["-----BEGIN PRIVATE KEY-----"],
      ["abcdefghijklmnop1234"],
    ],
    [
      ["auth_headers_extended", "secret_tokens"],
      `Authorization: tok1234567890/${pem}`,
      "Authorization: tok1234567890/***",
      ["tok1234567890"],
      ["BODY", "-----BEGIN PRIVATE KEY-----"],
    ],
    [
      ["auth_headers"],
      `Authorization: Bearer tok1234567890/${pem}`,
      `Authorization: Bearer ***/${pem}`,
      ["-----BEGIN PRIVATE KEY-----"],
      ["tok1234567890"],
    ],
    [
      ["auth_headers_extended"],
      `Authorization: Bearer tok1234567890/${pem}`,
      `Authorization: Bearer ***/${pem}`,
      ["-----BEGIN PRIVATE KEY-----"],
      ["tok1234567890"],
    ],
    [
      ["auth_headers", "secret_tokens"],
      `Authorization: Bearer tok1234567890/${pem}`,
      "Authorization: Bearer ***",
      [],
      ["tok1234567890", "BODY"],
    ],
    [
      ["auth_headers_extended"],
      `Authorization: Bearer tok/${pem}`,
      `Authorization: Bearer ***/${pem}`,
      ["-----BEGIN PRIVATE KEY-----"],
      ["tok/"],
    ],
    [
      ["bare_bearer"],
      `Bearer abcdef123456/${pem}`,
      `Bearer ***/${pem}`,
      ["-----BEGIN PRIVATE KEY-----"],
      ["abcdef123456"],
    ],
    [
      ["bare_bearer_strict"],
      `Bearer abcdef123456/${pem}`,
      `Bearer ***/${pem}`,
      ["-----BEGIN PRIVATE KEY-----"],
      ["abcdef123456"],
    ],
    [
      ["bare_bearer", "secret_tokens"],
      `Bearer abcdef123456/${pem}`,
      "Bearer ***/***",
      [],
      ["abcdef123456", "BODY"],
    ],
    [
      ["bare_bearer_strict", "secret_tokens"],
      `Bearer abcdef123456/${pem}`,
      "Bearer ***/***",
      [],
      ["abcdef123456", "BODY"],
    ],
    [
      LOG_RULES_ALL,
      `Bearer abcdef123456/${pem}`,
      "Bearer ***/***",
      [],
      ["abcdef123456", "BODY"],
    ],
    [
      ["bare_bearer"],
      `Bearer abcdef123456==/${pem}`,
      `Bearer ***/${pem}`,
      ["-----BEGIN PRIVATE KEY-----"],
      ["abcdef123456=="],
    ],
    [
      ["bare_bearer_strict"],
      `Bearer abcdef123456==/${pem}`,
      `Bearer ***/${pem}`,
      ["-----BEGIN PRIVATE KEY-----"],
      ["abcdef123456=="],
    ],
    [
      ["bare_bearer", "secret_tokens"],
      `Bearer abcdef123456==/${pem}`,
      "Bearer ***/***",
      [],
      ["abcdef123456==", "BODY"],
    ],
    [
      ["bare_bearer_strict", "secret_tokens"],
      `Bearer abcdef123456==/${pem}`,
      "Bearer ***/***",
      [],
      ["abcdef123456==", "BODY"],
    ],
    [
      LOG_RULES_ALL,
      `Bearer abcdef123456==/${pem}`,
      "Bearer ***/***",
      [],
      ["abcdef123456==", "BODY"],
    ],
    [
      ["bare_bearer", "secret_tokens"],
      `Bearer abc/${pem}`,
      "Bearer abc/***",
      [],
      ["BODY", "-----BEGIN PRIVATE KEY-----"],
    ],
  ]) {
    assertAnchoredMask(rules, text, expected, { anchors, secrets });
  }

  for (const [rules, text, expected, anchor, secret] of [
    [
      LOG_RULES_ALL,
      "Authorization: Bearer ***Cookie: sid=secret123",
      "Authorization: Bearer ***Cookie: ***",
      "***Cookie: ***",
      "sid=secret123",
    ],
    [
      LOG_RULES_DEFAULT,
      "Authorization: Bearer ***Cookie: sid=secret123",
      "Authorization: Bearer ***Cookie: ***",
      "***Cookie: ***",
      "sid=secret123",
    ],
    [
      LOG_RULES_ALL,
      "**Cookie: sid=secret123",
      "**Cookie: ***",
      "**Cookie: ***",
      "sid=secret123",
    ],
    [
      LOG_RULES_ALL,
      "****Cookie: sid=secret123",
      "****Cookie: ***",
      "****Cookie: ***",
      "sid=secret123",
    ],
    [
      LOG_RULES_ALL,
      "***x-api-key: secret123",
      "***x-api-key: ***",
      "***x-api-key: ***",
      "secret123",
    ],
  ]) {
    const out = assertAnchoredMask(rules, text, expected, {
      anchors: [anchor],
      secrets: [secret],
    });
    assert.doesNotMatch(out, /\*{5,}/, `star run grew in ${JSON.stringify(out)}`);
  }
});

test("the legacy auth complement covers hyphen, Unicode, bare lanes, and outer closers", () => {
  for (const [text, expected, anchor, secrets] of [
    ["X-Authorization: Bearer abc", "X-Authorization: Bearer ***", "X-Authorization: Bearer", ["abc"]],
    [
      "X-Authorization: Bearer x-api-key: secret123",
      "X-Authorization: Bearer x-api-key: ***",
      "x-api-key: ***",
      ["secret123"],
    ],
    ["Authorİzation: Bearer abc", "Authorİzation: Bearer ***", "Authorİzation: Bearer", ["abc"]],
    ["Authorızation: Bearer abc", "Authorızation: Bearer ***", "Authorızation: Bearer", ["abc"]],
    [
      "proxy_authorızation: Bearer abc",
      "proxy_authorızation: Bearer ***",
      "proxy_authorızation: Bearer",
      ["abc"],
    ],
    [
      "Proxy-Authorization: Bearer x-api-key: secret123",
      "Proxy-Authorization: Bearer x-api-key: ***",
      "x-api-key: ***",
      ["secret123"],
    ],
    [
      "X-Authorization: Bearer abc|Authorization: Bearer opaque_tok",
      "X-Authorization: Bearer ***|Authorization: Bearer ***",
      "Authorization: Bearer ***",
      ["abc", "opaque_tok"],
    ],
    [
      "Bearer abcdefghijklmnop1|Authorization: Bearer opaque_tok",
      "Bearer ***|Authorization: Bearer ***",
      "Authorization: Bearer ***",
      ["abcdefghijklmnop1", "opaque_tok"],
    ],
    [
      "Bearer abcdefghijklmnop1|X-Authorization: Bearer opaque_tok",
      "Bearer ***|X-Authorization: Bearer ***",
      "X-Authorization: Bearer ***",
      ["abcdefghijklmnop1", "opaque_tok"],
    ],
    [
      "Bearer abcdefghijklmnop1|Authorİzation: Bearer opaque_tok",
      "Bearer ***|Authorİzation: Bearer ***",
      "Authorİzation: Bearer ***",
      ["abcdefghijklmnop1", "opaque_tok"],
    ],
    [
      "Authorization: Bearer *** Bearer 1234567890",
      "Authorization: Bearer *** Bearer ***",
      "Authorization: Bearer *** Bearer ***",
      ["1234567890"],
    ],
    [
      "Authorization: Bearer *** Token a123456789012345",
      "Authorization: Bearer *** Token ***",
      "Authorization: Bearer *** Token ***",
      ["a123456789012345"],
    ],
    [
      "bearer foo-bearer ab1234",
      "bearer *** ***",
      "bearer",
      ["foo-bearer", "ab1234"],
    ],
    [
      "(Authorization: Bearer abcdef123456)",
      "(Authorization: Bearer ***)",
      "(Authorization: Bearer ***)",
      ["abcdef123456"],
    ],
    [
      "(Authorization: Bearer abcdef1234567890)",
      "(Authorization: Bearer ***)",
      "(Authorization: Bearer ***)",
      ["abcdef1234567890"],
    ],
    [
      "Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
      "Bearer ***éAuthorization: Bearer ***",
      "éAuthorization: Bearer ***",
      ["abcdef1234567890", "opaque_tok"],
    ],
    [
      "X-Authorization: Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
      "X-Authorization: Bearer ***éAuthorization: Bearer ***",
      "éAuthorization: Bearer ***",
      ["abcdef1234567890", "opaque_tok"],
    ],
    [
      "Bearer abc1éAuthorization: Bearer opaque_tok",
      "Bearer ***éAuthorization: Bearer ***",
      "Authorization: Bearer ***",
      ["opaque_tok"],
    ],
    [
      "Authorization: opaqueéCookie: sid=secret123",
      "Authorization: ***éCookie: ***",
      "éCookie: ***",
      ["sid=secret123"],
    ],
  ]) {
    assertAnchoredMask(LOG_RULES_ALL, text, expected, {
      anchors: [anchor],
      secrets,
    });
  }

  for (const rules of ["all", LOG_RULES_ALL]) {
    assertAnchoredMask(
      rules,
      "(Authorization: Bearer abcdef123456)",
      "(Authorization: Bearer ***)",
      { anchors: ["(Authorization: Bearer ***)"], secrets: ["abcdef123456"] },
    );
  }

  for (const header of [
    "X-Authorization",
    "X-Forwarded-Authorization",
    "Authorİzation",
    "Authorızation",
    "proxy_authorızation",
  ]) {
    const text = `Bearer abcdefghijklmnop1|${header}: Bearer opaque_tok`;
    const expected = `Bearer ***|${header}: Bearer ***`;
    assertAnchoredMask(["auth_headers", "auth_headers_strict"], text, expected, {
      anchors: [`${header}: Bearer ***`],
      secrets: ["abcdefghijklmnop1", "opaque_tok"],
    });
  }

  for (const [text, shaped] of [
    ["Authorization: Bearer X-Authorization: Basic secret123", "X-Authorization: Basic ***"],
    ["Authorization: Bearer Author\u0130zation: Basic secret123", "Author\u0130zation: Basic ***"],
  ]) {
    for (const rules of ["default", ["auth_headers"]]) {
      assertAnchoredMask(rules, text, `Authorization: Bearer ${shaped}`, {
        anchors: [shaped],
        secrets: ["secret123"],
      });
    }
    for (const rules of ["all", ["auth_headers", "auth_headers_strict"]]) {
      assertAnchoredMask(rules, text, "Authorization: Bearer ***", {
        anchors: [],
        secrets: ["secret123"],
      });
    }
  }
  for (const rules of ["default", "all", ["auth_headers"], ["auth_headers", "auth_headers_strict"]]) {
    assertAnchoredMask(
      rules,
      "Authorization: Bearer Authorization: Basic secret123",
      "Authorization: Bearer Authorization: Basic ***",
      { anchors: ["Authorization: Basic ***"], secrets: ["secret123"] },
    );
  }
  for (const rules of ["default", ["auth_headers"]]) {
    assert.equal(
      scrubLogText("Authorization: Bearer Authorization=opaque_tok", rules),
      "Authorization: Bearer ***",
    );
    assert.equal(
      scrubLogText("Authorization: Bearer X-Authorization:opaque_tok", rules),
      "Authorization: Bearer ***",
    );
  }
  for (const rules of ["all", ["auth_headers", "auth_headers_strict"]]) {
    assert.equal(
      scrubLogText("Authorization: Bearer Authorization=opaque_tok", rules),
      "Authorization: Bearer Authorization=***",
    );
    assert.equal(
      scrubLogText("Authorization: Bearer X-Authorization:opaque_tok", rules),
      "Authorization: Bearer ***",
    );
  }
  assert.equal(
    scrubLogText("Authorization: X-Authorization: opaque_tok", "all"),
    "Authorization: ***",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer \\cAuthor\u0131zation=Basic Basic secret123", "all"),
    "Authorization: Bearer ***",
  );
  for (const rules of [["auth_headers", "api_key_headers"], "all"]) {
    assert.equal(
      scrubLogText('x-api-key: x\\cauthorization": Token Bearer secret123', rules),
      "x-api-key: ***",
    );
  }
  for (const [text, expected] of [
    ['"Authorization: "Basic secret123', '"Authorization: "Basic ***'],
    ['"Proxy-Authorization: "Basic secret123', '"Proxy-Authorization: "Basic ***'],
    ['"proxy_authorization: "Basic secret123', '"proxy_authorization: "Basic ***'],
    ['"Authorization= "Basic secret123', '"Authorization= "Basic ***'],
    ['\\"Authorization: \\"Basic secret123', '\\"Authorization: \\"Basic ***'],
    ["'Authorization: 'Basic secret123", "'Authorization: 'Basic ***"],
  ]) {
    for (const rules of ["all", ["auth_headers", "auth_headers_strict"]]) {
      assert.equal(scrubLogText(text, rules), expected);
    }
  }
  assert.equal(
    scrubLogText('x-api-key: "Authorization: "Basic secret123', "all"),
    "x-api-key: ***",
  );
  assert.equal(
    scrubLogText('x-api-key: "Authorization: "Basic secret123', [
      "auth_headers",
      "auth_headers_strict",
    ]),
    'x-api-key: "Authorization: "Basic ***',
  );
  for (const unchanged of [
    '{"msg": "Authorization: "}',
    '{"msg": "Authorization: "} Basic secret123',
  ]) {
    for (const rules of ["all", ["auth_headers", "auth_headers_strict"]]) {
      assert.equal(scrubLogText(unchanged, rules), unchanged);
    }
  }
});

test("the all preset composes the opt-in lanes with the default chain", () => {
  // One assembled payload through the package boundary: a passwordless
  // authority, an escaped DETAIL run, a framed Authorization header, a bare
  // short Bearer token, a JWT, query credentials, and a vendor secret. The
  // default chain spares the opt-in shapes.
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK";
  const text = [
    "provision failed: postgres://worker@db.internal:5432/prod",
    "JobError('duplicate key\\nDETAIL:  Key (email)=(a@b) exists.')",
    "Authorization: Bearer framed-token-1234567890",
    `Bearer status-secret and token ${jwt}`,
    "GET https://api.internal/v1?access_token=t1&password=hunter2",
    "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  ].join("\n");

  assert.equal(
    scrubLogText(text, LOG_RULES_ALL),
    [
      "provision failed: postgres://***@db.internal:5432/prod",
      "JobError('duplicate key')",
      "Authorization: Bearer ***",
      "Bearer *** and token ***",
      "GET https://api.internal/v1?access_token=***&password=***",
      "AWS_SECRET_ACCESS_KEY=***",
    ].join("\n"),
  );
  assert.equal(
    scrubLogText(text),
    [
      "provision failed: postgres://worker@db.internal:5432/prod",
      "JobError('duplicate key')",
      "Authorization: Bearer ***",
      "Bearer status-secret and token ***",
      "GET https://api.internal/v1?access_token=***&password=***",
      "AWS_SECRET_ACCESS_KEY=***",
    ].join("\n"),
  );
});

test("scrubSecrets replaces a vendor secret with a stable token that keeps its head", () => {
  const scrubbed = scrubSecrets(AWS_KEY);
  assert.match(scrubbed, /^AKIA~[0-9a-f]{12}$/);
  assert.equal(scrubbed, scrubSecrets(AWS_KEY), "the same secret scrubs to the same token");
  assert.notEqual(
    scrubbed,
    scrubSecrets(AWS_KEY, undefined, "another-salt"),
    "the salt changes the digest",
  );
});

test("the guarded gateway bands match random tails and leave slugs and digests alone", () => {
  for (const head of ["w-", "wa-"]) {
    const token = head + "aA1z".repeat(8);
    const scrubbed = scrubSecrets(token);
    assert.match(scrubbed, new RegExp(`^${head}~[0-9a-f]{12}$`));
    assert.equal(scrubbed, scrubSecrets(token), "a stable token");
    const report = scrubSecretsReport(token);
    assert.equal(report.spans.length, 1, `${head} is one span`);
    assert.equal(report.spans[0].type, "minted_token");
  }
  for (const slug of [
    "wa-north-west-energy-rfp-2026-annual",
    "wa-State-Department-Of-Ecology-2026",
    "wa-WashingtonStateDeptOfEcologyWaAb",
    "wa-550E8400-e29B-41D4-A716-446655440000",
    "w-0123456789abcdef0123456789abcdef",
  ]) {
    assert.equal(scrubSecrets(slug), slug, slug);
  }
});

test("the secret preset constants select what the module selects across every rule family", () => {
  // One synthesized sample per secret rule family, with `pem_key_truncated` last
  // because an unterminated PEM block consumes through EOF.
  const samplesByRule = [
    ["aws_access_key", AWS_KEY, "aws_access_key"],
    [
      "slack_token",
      ["xox", "b-123456789012-1234567890123-abcdefghijklmnop"].join(""),
      "slack_token",
    ],
    ["stripe_key", ["sk_live_", "4eC39HqLyjWDarjtT1zdp7dc"].join(""), "stripe_live"],
    [
      "github_token",
      ["ghp_", "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF"].join(""),
      "github_token",
    ],
    [
      "pem_key",
      "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
      "pem_private_key",
    ],
    ["github_pat", ["github_pat_", "a".repeat(22)].join(""), "github_pat"],
    [
      "github_legacy_token",
      "0123456789abcdef0123456789abcdef01234567",
      "github_legacy_token",
    ],
    ["airtable_token", ["pat", "a".repeat(14), ".", "a".repeat(64)].join(""), "airtable_token"],
    ["sendgrid_key", ["SG.", "a".repeat(22), ".", "b".repeat(43)].join(""), "sendgrid_key"],
    ["webhook_secret", ["whsec_", "a".repeat(24)].join(""), "webhook_secret"],
    ["huggingface_token", ["hf_", "a".repeat(20)].join(""), "huggingface_token"],
    ["groq_key", ["gsk_", "a".repeat(20)].join(""), "groq_key"],
    ["npm_token", ["npm_", "a".repeat(36)].join(""), "npm_token"],
    ["pypi_token", ["pypi-AgE", "a".repeat(50)].join(""), "pypi_token"],
    ["openai_key", ["sk-proj-", "a".repeat(20)].join(""), "openai_key"],
    ["anthropic_key", ["sk-ant-", "a".repeat(20)].join(""), "anthropic_key"],
    ["google_api_key", ["AIza", "a".repeat(35)].join(""), "google_api_key"],
    ["xai_key", ["xai-", "a".repeat(20)].join(""), "xai_key"],
    ["gcp_oauth_token", ["ya29.", "a".repeat(20)].join(""), "gcp_oauth_token"],
    ["azure_account_key", ["AccountKey=", "a".repeat(40)].join(""), "azure_account_key"],
    ["gitlab_token", ["glpat-", "a".repeat(20)].join(""), "gitlab_token"],
    ["modal_token", ["ak-", "a".repeat(20)].join(""), "modal_token"],
    ["fireworks_key", ["fw-", "a".repeat(20)].join(""), "fireworks_key"],
    ["minted_token", ["azxdev_", "a".repeat(20)].join(""), "minted_token"],
    [
      "jwt_token",
      "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
      "jwt_token",
    ],
    [
      "pem_key_truncated",
      "-----BEGIN RSA PRIVATE KEY-----\nMIIBtruncated",
      "pem_private_key",
    ],
  ];

  // Every rule in SECRET_RULES_ALL has a sample, and each sample fires its own rule.
  assert.deepEqual(
    samplesByRule.map(([rule]) => rule).toSorted(),
    [...SECRET_RULES_ALL].toSorted(),
  );
  for (const [rule, sample, expectedType] of samplesByRule) {
    const single = scrubSecretsReport(sample, [rule]);
    assert.equal(single.spans.length, 1, `${rule} must fire on its sample`);
    assert.equal(single.spans[0].type, expectedType, `${rule} span type`);
  }

  const allSamples = samplesByRule.map(([, sample]) => sample).join("\n");

  const allByPreset = scrubSecretsReport(allSamples, "all");
  const allByConst = scrubSecretsReport(allSamples, SECRET_RULES_ALL);
  assert.deepEqual(allByConst, allByPreset);
  assert.equal(allByPreset.spans.length, SECRET_RULES_ALL.length);
  assert.deepEqual(
    new Set(allByPreset.spans.map((span) => span.type)),
    new Set(samplesByRule.map(([, , type]) => type)),
  );
  assert.equal(allByPreset.redacted.pem_private_key, 2);

  const defaultByPreset = scrubSecretsReport(allSamples, "default");
  const defaultImplicit = scrubSecretsReport(allSamples);
  const defaultByConst = scrubSecretsReport(allSamples, SECRET_RULES_DEFAULT);
  assert.deepEqual(defaultByPreset, defaultImplicit);
  assert.deepEqual(defaultByConst, defaultByPreset);
  assert.equal(defaultByPreset.spans.length, SECRET_RULES_DEFAULT.length);
  assert.equal(defaultByPreset.redacted.pem_private_key, 1);
  assert.equal(defaultByPreset.redacted.github_legacy_token, undefined);

  assert.equal(scrubSecrets(allSamples, SECRET_RULES_DEFAULT), scrubSecrets(allSamples));
  assert.equal(scrubSecrets(allSamples, SECRET_RULES_ALL), scrubSecrets(allSamples, "all"));
  assert.notEqual(scrubSecrets(allSamples, SECRET_RULES_ALL), scrubSecrets(allSamples));
  assert.doesNotMatch(
    allByPreset.text,
    /MIIBtruncated/,
    "`all` adds the truncated-PEM lane",
  );
  assert.match(
    defaultByPreset.text,
    /MIIBtruncated/,
    "`default` keeps the truncated-PEM lane opt-in",
  );
});

test("scrubSecretsReport counts the rule that fired and slices exactly the secret, astral prefix included", () => {
  const text = `🔐 ${AWS_KEY}`;
  const report = scrubSecretsReport(text);

  assert.equal(report.text, `🔐 ${scrubSecrets(AWS_KEY)}`);
  assert.deepEqual(report.redacted, { aws_access_key: 1 });
  assert.equal(report.spans.length, 1);
  const [span] = report.spans;
  assert.equal(span.type, "aws_access_key");
  assert.equal(
    text.slice(span.start, span.end),
    AWS_KEY,
    "span offsets are UTF-16 code units, so slice selects the secret after the emoji",
  );
});

test("scrubSecretsReport handles hyphen-preceded prefixes and blocks underscore glue", () => {
  const hfToken = ["hf_", "a".repeat(20)].join("");
  for (const [lead, token, type] of [
    ["-", AWS_KEY, "aws_access_key"],
    ["build-", hfToken, "huggingface_token"],
  ]) {
    const text = `${lead}${token}`;
    const scrubbed = scrubSecrets(text);
    const report = scrubSecretsReport(text);
    assert.equal(report.text, scrubbed);
    assert.equal(scrubbed, `${lead}${scrubSecrets(token)}`);
    assert.equal(report.spans.length, 1);
    const [span] = report.spans;
    assert.equal(span.type, type);
    assert.equal(span.start, lead.length);
    assert.equal(text.slice(span.start, span.end), token);
  }

  const blocked = `my_${AWS_KEY}`;
  assert.equal(scrubSecrets(blocked), blocked);
  const blockedReport = scrubSecretsReport(blocked);
  assert.equal(blockedReport.text, blocked);
  assert.deepEqual(blockedReport.spans, []);
});

test("scrubPii redacts contacts and keys by default, and structured identifiers only when selected", () => {
  const contact = scrubPii("george@example.com");
  assert.match(contact, /^@example\.com~[0-9a-f]{12}$/);
  assert.equal(contact, scrubPii("george@example.com"), "the default salt is deterministic");

  const mixed = `george@example.com ${AWS_KEY} 4111111111111111`;
  assert.equal(
    scrubPii(mixed, PII_RULES_DEFAULT),
    scrubPii(mixed),
    "the default preset constant selects what the module selects",
  );

  assert.equal(
    scrubPii("4111111111111111"),
    "4111111111111111",
    "the structured identifiers are opt-in",
  );
  assert.match(scrubPii("4111111111111111", PII_RULES_STRUCTURED), /^cc~[0-9a-f]{12}$/);
  assert.match(scrubPii("078-05-1120", PII_RULES_ALL), /^ssn~[0-9a-f]{12}$/);
  assert.equal(
    scrubPii(AWS_KEY, undefined, "shared-salt"),
    scrubSecrets(AWS_KEY, undefined, "shared-salt"),
    "an explicit salt makes the keys rule and the secret rules agree on one token",
  );
});

test("scrubPiiReport names the key family that fired and the families a selection skipped", () => {
  const selected = scrubPiiReport(`aws ${AWS_KEY}`, PII_RULES_DEFAULT, undefined, ["aws"]);
  assert.deepEqual(selected.redacted, { api_keys: 1, aws: 1 });
  assert.deepEqual(selected.skipped, {});
  assert.equal(selected.spans[0].type, "api_keys:aws");

  const skipped = scrubPiiReport(`aws ${AWS_KEY}`, PII_RULES_DEFAULT, undefined, ["openai"]);
  assert.deepEqual(skipped.redacted, {}, "a narrower selection redacts nothing here");
  assert.deepEqual(skipped.skipped, { aws: 1 }, "the match the selection left out is reported");
  assert.equal(skipped.text, `aws ${AWS_KEY}`);
});

test("scrubPii credit_card leaves commit SHAs untouched and keeps clean boundaries", () => {
  const commit = "commit 0f9a4111111111111111b2 merged";
  assert.equal(scrubPii(commit, ["credit_card"], ""), commit);
  const report = scrubPiiReport(commit, ["credit_card"], "");
  assert.equal(report.text, commit);
  assert.deepEqual(report.spans, []);

  const fallback = "4111 1111 1111 1111 003a";
  const fallbackReport = scrubPiiReport(fallback, ["credit_card"], "");
  assert.equal(fallbackReport.spans.length, 1);
  assert.equal(fallbackReport.spans[0].type, "credit_card");
  assert.equal(
    fallback.slice(fallbackReport.spans[0].start, fallbackReport.spans[0].end),
    "4111 1111 1111 1111",
  );
  assert.match(fallbackReport.text, /^cc~[0-9a-f]{12} 003a$/);
});

test("hasVisibleInk answers false for text that is only whitespace and invisible characters", () => {
  assert.equal(hasVisibleInk(" \u200b\u00a0\t\n"), false);
  assert.equal(hasVisibleInk("hi"), true);
});

test("stripInvisible deletes the renderless characters by default", () => {
  assert.equal(stripInvisible("a\u200bb"), "ab");
  assert.equal(stripInvisible("a\u200bb", "renderless"), "ab");
  refused("invalid_mode", () => stripInvisible("a", "nfkc_invisible"));
  refused("invalid_mode", () => stripInvisible("a", "nfkc_default_ignorable"));
});

test("stripControls scrubs control runs under the c0 default and the nonprintable mode", () => {
  // The default is the c0 contract: C0 runs and DEL collapse to one space,
  // including tab, newline and carriage return; C1 passes through.
  assert.equal(stripControls("a\u0000\u001f\u007fb"), "a b");
  assert.equal(stripControls("a\tb\nc\rd"), "a b c d");
  assert.equal(stripControls("a\u0085b"), "a\u0085b");
  assert.equal(stripControls("a\u0000b", "c0"), "a b");

  // The maximal mode additionally scrubs C1, separators, bidi/format controls
  // and non-ASCII spaces; printable text, emoji included, is the identity.
  assert.equal(
    stripControls("a\u0085\u2028\u202e\u00a0b", "nonprintable"),
    "a b",
  );
  assert.equal(stripControls("plain café 🔐 text", "nonprintable"), "plain café 🔐 text");

  refused("invalid_mode", () => stripControls("a", "renderless"));
  refused("invalid_mode", () => stripControls("a", "C0"));
});

test("stripControls removes ANSI sequences and deletes scrubbed runs on request", () => {
  // CSI, OSC with BEL, 8-bit CSI, two-byte escapes and unterminated tails.
  assert.equal(stripControls("render\u001b[31mred\u001b[0m!", "c0", true), "renderred!");
  assert.equal(stripControls("a\u001b]0;title\u0007b", "c0", true), "ab");
  assert.equal(stripControls("a\u009b31mb", "c0", true), "ab");
  assert.equal(stripControls("a\u001bMb", "c0", true), "ab");
  assert.equal(stripControls("a\u001b[31", "c0", true), "a");
  // C0 inside a sequence executes without ending it, and a scrubbed run stays one run
  // across the deleted sequence.
  assert.equal(stripControls("foo\u001b\nbar", "c0", true), "foo ar");
  assert.equal(stripControls("\u0000\u001b[31m\u0000", "c0", true), " ");
  // Text is classified one scalar at a time: "Ü"'s 0x9C continuation byte is not ST.
  assert.equal(stripControls("\u001b]0;\u00dctitle\u0007after", "c0", true), "after");
  assert.equal(stripControls("\u00dc\u001b[31mred", "c0", true), "\u00dcred");
  // Without the flag the escape bytes are just scrubbed C0 characters.
  assert.equal(stripControls("render\u001b[31mred"), "render [31mred");
  // C0 and DEL outside a removed sequence keep the mode's replacement policy.
  assert.equal(stripControls("a\tb\u007f\u001b[31mc", "c0", true), "a b c");

  // replacement "" deletes the scrubbed characters instead of writing spaces.
  assert.equal(stripControls("a\u0000b\u0000c", "c0", false, ""), "abc");
  assert.equal(stripControls("a\u00a0b", "nonprintable", false, ""), "ab");
  assert.equal(stripControls("a\u0000\u001b[31mb\u0000c", "c0", true, ""), "abc");
  assert.equal(stripControls("plain café 🔐 text", "c0", true, ""), "plain café 🔐 text");
  // undefined means the documented defaults.
  assert.equal(stripControls("a\u0000b", "c0", undefined, undefined), "a b");
});

test("stripControls refuses a non-boolean stripAnsi and an invalid replacement", () => {
  for (const invalid of [null, 1, "true", {}, []]) {
    refused("invalid_argument", () => stripControls("text", "c0", invalid));
  }
  for (const invalid of [null, "x", "  ", "_", "\ud800", 1, true]) {
    refused("invalid_argument", () => stripControls("text", "c0", false, invalid));
  }
});

test("stripControls keeps the lone-surrogate mask aligned through ANSI parsing", () => {
  assert.equal(stripControls("a\ud800\u001b[31mb", "nonprintable", true), "a b");
  assert.equal(stripControls("a\ud800\u001b[31mb", "c0", true), "a\ufffdb");
  // The deleted sequence and its astral payload precede the surrogate. A UTF-16
  // code-unit or output-position cursor would misclassify the surrogate or the `b`.
  assert.equal(
    stripControls("a\u001b]0;\u{1f600}\u0007\ud800b", "nonprintable", true),
    "a b",
  );
});

test("stripControls rejects non-string text and mode arguments before the WASM boundary", () => {
  for (const invalid of [null, 1, {}, [], true]) {
    refused("invalid_argument", () => stripControls(invalid));
    refused("invalid_argument", () => stripControls("text", invalid));
  }
});

test("stripUnstorable deletes only U+0000 and lone UTF-16 surrogates", () => {
  // Every NUL goes; newline, tab, CR, the remaining C0 controls and DEL, C1,
  // and a literal U+FFFD stay verbatim.
  assert.equal(stripUnstorable("\u0000"), "");
  assert.equal(stripUnstorable("a\u0000b"), "ab");
  assert.equal(
    stripUnstorable("line\none\ttwo\rthree\u0001\u001f\u007f\u0085\ufffd"),
    "line\none\ttwo\rthree\u0001\u001f\u007f\u0085\ufffd",
  );
  // Lone surrogates are deleted, while an astral scalar beside one survives.
  assert.equal(stripUnstorable("a\ud800b"), "ab");
  assert.equal(stripUnstorable("a\udc00b"), "ab");
  assert.equal(stripUnstorable("a\ud800\u{1f600}b"), "a\u{1f600}b");
  assert.equal(stripUnstorable("a\ufffd\ud800b"), "a\ufffdb");
  // Mask positions count scalars, so astral text before a lone surrogate cannot
  // shift the deletion onto a neighbour.
  assert.equal(
    stripUnstorable("\u{1f600}a\ud800\u{1f600}b\udc00\u{1f600}"),
    "\u{1f600}a\u{1f600}b\u{1f600}",
  );
  // A valid high+low pair is one astral scalar, not a lone surrogate: it stays.
  assert.equal(stripUnstorable("a\ud800\udc00b"), "a\ud800\udc00b");
  // Idempotent, and nothing unstorable survives the first pass.
  const once = stripUnstorable("\u0000a\ud800b\u0000");
  assert.equal(once, "ab");
  assert.equal(stripUnstorable(once), once);
});

test("stripUnstorable rejects a non-string text before the WASM boundary", () => {
  for (const invalid of [null, undefined, 1, {}, [], true]) {
    refused("invalid_argument", () => stripUnstorable(invalid));
  }
});

test("stripControls and stripUnstorable compose on a payload carrying every dirty class", () => {
  // One payload with NUL, lone UTF-16 surrogates on both ends, a literal
  // U+FFFD, SGR, OSC-BEL, and 8-bit C1 ANSI sequences, C0 and non-printable
  // controls, a decomposed Latin accent, Hangul syllables, and an
  // unterminated CSI tail. The store pipeline is display sanitize first
  // (ANSI removed, non-printables collapsed), storage deletion last.
  const payload =
    "\u0000report\u001b[31mFAIL\u001b[0m\u0000"
    + "\ud800\ufffd\u001b]0;title\u0007\u009b31m\t\u0085\u202e"
    + "cafe\u0301 \ud55c\uae00\udc00\u001b[31";

  const display = stripControls(payload, "nonprintable", true);
  assert.equal(display, " reportFAIL \ufffd cafe\u0301 \ud55c\uae00 ");
  // The Hangul syllables and the caller's literal U+FFFD survive. The
  // combining acute survives too: the accent fold has no WASM twin (it
  // stays a Python-side stage), so storage deletion here has nothing to
  // add on top of the display pass.
  const stored = stripUnstorable(display);
  assert.equal(stored, display);

  // The deletion lane composes the same way: ANSI sequences removed, every
  // scrubbed character deleted, lone surrogates neutralized to U+FFFD by
  // the c0 mask (C1 controls pass through, as always in that mode), and
  // the storage deletion then has nothing left to do.
  const deleted = stripControls(payload, "c0", true, "");
  assert.equal(
    deleted,
    "reportFAIL\ufffd\ufffd\u0085\u202ecafe\u0301 \ud55c\uae00\ufffd",
  );
  assert.equal(stripUnstorable(deleted), deleted);

  // The composed output is a fixed point of both functions.
  assert.equal(stripControls(stored, "nonprintable", true), stored);
  assert.equal(stripUnstorable(stored), stored);
});

test("stripControls feeds printable, valid text to the scrubbers", () => {
  // The display-sanitize-then-redact pipeline: one run of C1, a bidi override,
  // non-ASCII spaces, and a lone surrogate collapse to a single space, so the
  // scrubbers see printable text and still find the credentials in it.
  const dirty = "key:\x85\u202e\u00a0\u3000\ud800AKIAIOSFODNN7EXAMPLE\udc00";
  const display = stripControls(dirty, "nonprintable");
  assert.equal(display, "key: AKIAIOSFODNN7EXAMPLE ");
  assert.equal(scrubLogText(display), "key: *** ");
  const secrets = scrubSecrets(display);
  assert.match(secrets, /^key: AKIA~[0-9a-f]+ $/);
  assert.ok(!secrets.includes(AWS_KEY), "the raw key never survives the scrub");

  const emailDisplay = stripControls(
    "reach\x85me@example.com\u202e\u00a0or\ud800",
    "nonprintable",
  );
  assert.equal(emailDisplay, "reach me@example.com or ");
  const pii = scrubPii(emailDisplay);
  assert.match(pii, /^reach @example\.com~[0-9a-f]+ or $/);
  assert.ok(!pii.includes("me@example.com"), "the local part never survives the scrub");
});

test("folding and unfolding round-trip a span onto the source through an astral character", () => {
  const source = `🔐\u200Bkey ${AWS_KEY}\u200B end`;
  const folded = foldWithOffsets(source, "renderless");

  assert.equal(folded.text, `🔐key ${AWS_KEY} end`, "the zero-width spaces are gone");
  assert.equal(folded.utf16Length, folded.text.length);
  assert.ok(folded.origins !== null, "a non-identity fold reports the origin map");

  // Detection runs over the folded text; its span must land on the source's secret,
  // not on the folded coordinates.
  const report = scrubSecretsReport(folded.text);
  const [mapped] = unfoldSpans(folded, report.spans);
  assert.equal(mapped.type, "aws_access_key", "the mapped span keeps the report's type");
  assert.equal(source.slice(mapped.start, mapped.end), AWS_KEY);
});

test("a fold → detect → unfold pipeline lands on the assembled argument's real span", () => {
  // One untrusted line carrying every evasion class at once: a VALID high+low
  // pair (one astral scalar in UTF-16), blank fillers, a zero-width space, the
  // Turkish dotted I, a bidi control inside the split secret, the ideographic
  // full stop, and a trailing lone surrogate.
  const source = `\ud800\udc00user adm\u0130n\u3164\u2800\u200b AKIA\u202eIOSFODNN7EXAMPLE\u3002\ud800`;
  const folded = foldWithOffsets(source, "nfkc_renderless");

  assert.equal(folded.text, `\u{10000}user admin ${AWS_KEY}.`);
  assert.equal(folded.utf16Length, folded.text.length);
  // The pair is one scalar spanning two code units; every later index is the
  // caller's own, so the dropped surrogates and fillers take no folded slot.
  assert.deepEqual(folded.origins?.slice(0, 3), [0, 0, 2]);
  assert.deepEqual(folded.originEnds?.slice(0, 3), [2, 2, 3]);
  assert.equal(folded.origins?.length, folded.text.length);

  // Detection runs on the folded text; the mapped span is the argument's own,
  // bidi control included. Refolding that slice reveals the clean key.
  const report = scrubSecretsReport(folded.text);
  const [span] = unfoldSpans(folded, report.spans);
  assert.equal(span.type, "aws_access_key");
  assert.equal(source.slice(span.start, span.end), `AKIA\u202e${AWS_KEY.slice(4)}`);
  assert.equal(foldWithOffsets(source.slice(span.start, span.end), "nfkc_renderless").text, AWS_KEY);

  // The lone-surrogate variant: a leading `\ud800` with no low unit after it is
  // dropped, never merged, so the first kept character is still code unit 1.
  const loneSource = `\ud800user adm\u0130n\u3164\u2800\u200b\udc00 ${AWS_KEY}\u3002\udc00`;
  const loneFolded = foldWithOffsets(loneSource, "nfkc_renderless");
  assert.equal(loneFolded.text, `user admin ${AWS_KEY}.`);
  assert.equal(loneFolded.origins?.[0], 1);
  assert.equal(loneFolded.originEnds, null, "every kept source scalar is one code unit");
});

test("NFKC folds defeat lookalike evasions with exact UTF-16 source bounds", () => {
  const cases = [
    ["sk－abc12345", "nfkc_invisible", "sk-abc12345"], // fullwidth hyphen
    ["ﬁle", "nfkc_invisible", "file"], // ligature
    ["Kelvin ſun", "nfkc_invisible", "Kelvin sun"], // Kelvin sign, long s
    ["4111\u20631111\n\uff21", "nfkc_default_ignorable", "41111111\nA"], // DI separator + newline kept
    ["sk\u3164abc\u280012345", "nfkc_default_ignorable", "skabc\u280012345"], // DI Hangul filler dropped, braille blank kept
    ["sk\u3164abc\u280012345", "nfkc_renderless", "skabc12345"], // Hangul filler, blank
    ["admİn admın", "nfkc_renderless", "admin admin"], // Turkish dotted/dotless I
  ];
  for (const [source, mode, expected] of cases) {
    const folded = foldWithOffsets(source, mode);
    assert.equal(folded.text, expected, `${source} in ${mode}`);
    assert.equal(folded.utf16Length, folded.text.length);
    const [span] = unfoldSpans(folded, [[0, folded.utf16Length]]);
    assert.equal(source.slice(span[0], span[1]), source, `${source} in ${mode}`);
  }
});

test("an astral scalar folded to BMP unfolds to its whole UTF-16 source range", () => {
  // 𝐀 (U+1D400, two UTF-16 units) folds to A (one); a span on the folded letter must
  // cover both source units, never the lone high surrogate.
  const source = "x\u200b𝐀y";
  const folded = foldWithOffsets(source, "nfkc_invisible");
  assert.equal(folded.text, "xAy");
  assert.equal(folded.origins?.[1], 2, "the folded A starts the source astral scalar");
  const [span] = unfoldSpans(folded, [[1, 2]]);
  assert.deepEqual(span, [2, 4]);
  const unfolded = source.slice(span[0], span[1]);
  assert.equal(unfolded, "𝐀");
  assert.equal(unfolded.isWellFormed(), true, "the unfolded bounds are not a split pair");
});

test("NFKC astral output and multi-scalar expansions unfold to whole source scalars", () => {
  // U+FA6C is one BMP code unit but NFKC maps it to one astral scalar. Both
  // halves of that output must unfold to the whole BMP source, and no end map
  // is needed because the kept source scalar was one code unit wide.
  const bmpToAstral = foldWithOffsets("\uFA6C", "nfkc_invisible");
  assert.equal(bmpToAstral.text, "\u{242EE}");
  assert.equal(bmpToAstral.utf16Length, 2);
  assert.deepEqual(bmpToAstral.origins, [0, 0]);
  assert.equal(bmpToAstral.originEnds, null);
  assert.deepEqual(unfoldSpans(bmpToAstral, [[0, 1], [1, 2], [0, 2]]), [
    [0, 1],
    [0, 1],
    [0, 1],
  ]);

  // A musical half note is one astral scalar whose NFKC expansion is two
  // astral scalars. Every output unit, including a span crossing the two
  // expanded scalars, maps back to both code units of the one source scalar.
  const astralExpansion = foldWithOffsets("\u{1D15E}", "nfkc_invisible");
  assert.equal(astralExpansion.text, "\u{1D157}\u{1D165}");
  assert.equal(astralExpansion.utf16Length, 4);
  assert.deepEqual(astralExpansion.origins, [0, 0, 0, 0]);
  assert.deepEqual(astralExpansion.originEnds, [2, 2, 2, 2]);
  assert.deepEqual(unfoldSpans(astralExpansion, [[0, 1], [1, 3], [2, 4]]), [
    [0, 2],
    [0, 2],
    [0, 2],
  ]);
});

test("nfkc_default_ignorable pins astral kept and astral dropped UTF-16 origins", () => {
  // Astral kept scalar (`🔐`, 2 UTF-16 units) + BMP dropped DI (`\u2063`, 1 unit)
  // + fullwidth A (`\uFF21`, 1 unit -> `A`).
  const keptAstral = "🔐\u2063\uFF21";
  const foldedKept = foldWithOffsets(keptAstral, "nfkc_default_ignorable");
  assert.equal(foldedKept.text, "🔐A");
  assert.equal(foldedKept.utf16Length, 3);
  assert.deepEqual(foldedKept.origins, [0, 0, 3]);
  assert.deepEqual(foldedKept.originEnds, [2, 2, 4]);
  const mappedKept = unfoldSpans(foldedKept, [
    [0, 2],
    [2, 3],
  ]);
  assert.deepEqual(mappedKept, [
    [0, 2],
    [3, 4],
  ]);
  assert.equal(keptAstral.slice(mappedKept[0][0], mappedKept[0][1]), "🔐");
  assert.equal(keptAstral.slice(mappedKept[1][0], mappedKept[1][1]), "\uFF21");

  // Astral dropped Unicode tag (`\u{E0041}`, 2 UTF-16 units) between BMP `x`
  // and fullwidth A: every kept scalar is 1 UTF-16 code unit, so originEnds
  // stays null while origins skips the 2-unit astral tag.
  const droppedTag = "x\u{E0041}\u{FF21}";
  const foldedTag = foldWithOffsets(droppedTag, "nfkc_default_ignorable");
  assert.equal(foldedTag.text, "xA");
  assert.equal(foldedTag.utf16Length, 2);
  assert.deepEqual(foldedTag.origins, [0, 3]);
  assert.equal(foldedTag.originEnds, null);
  const mappedTag = unfoldSpans(foldedTag, [
    [0, 1],
    [1, 2],
  ]);
  assert.deepEqual(mappedTag, [
    [0, 1],
    [3, 4],
  ]);
  assert.equal(droppedTag.slice(mappedTag[0][0], mappedTag[0][1]), "x");
  assert.equal(droppedTag.slice(mappedTag[1][0], mappedTag[1][1]), "\uFF21");
});

test("foldFullstop folds the ideographic full stop only in the NFKC modes", () => {
  assert.equal(foldWithOffsets("end。", "nfkc_invisible").text, "end.");
  assert.equal(foldWithOffsets("end。", "nfkc_default_ignorable").text, "end.");
  assert.equal(foldWithOffsets("end\uFE12", "nfkc_default_ignorable").text, "end.");
  assert.equal(foldWithOffsets("end\uFF61", "nfkc_default_ignorable").text, "end.");
  assert.equal(foldWithOffsets("end。", "nfkc_renderless").text, "end.");
  assert.equal(
    foldWithOffsets("end。", "nfkc_invisible", undefined, false).text,
    "end。",
    "an explicit false keeps the ideographic full stop",
  );
  assert.equal(
    foldWithOffsets("end\uFE12", "nfkc_default_ignorable", undefined, false).text,
    "end。",
    "foldFullstop=false still NFKC-normalizes U+FE12 to U+3002",
  );
  assert.equal(foldWithOffsets("end。", "minimal").text, "end。");
  refused("invalid_argument", () => foldWithOffsets("end。", "minimal", undefined, true));
});

test("foldWithOffsets rejects non-boolean foldFullstop, including explicit null", () => {
  for (const invalid of [null, "yes", 1]) {
    refused("invalid_argument", () =>
      foldWithOffsets("end", "nfkc_invisible", undefined, invalid),
    );
  }
});

test("the options overload applies the search stages in the core's fixed order", () => {
  const folded = foldWithOffsets("“Straße‐1234”", {
    mode: "minimal",
    foldTypographic: true,
    casefold: true,
  });
  assert.equal(folded.text, '"strasse-1234"');
  assert.equal(folded.origins?.length, folded.text.length);

  // `compact_alnum` keeps letters and digits. Case folding runs first, so the
  // combining dot `İ` folds into never reaches the compacted output.
  assert.equal(foldWithOffsets("admİn!", { mode: "compact_alnum" }).text, "admİn");
  assert.equal(
    foldWithOffsets("admİn!", { mode: "compact_alnum", casefold: true }).text,
    "admin",
  );
});

test("the positional form still means no optional stage", () => {
  assert.equal(foldWithOffsets("Straße", "minimal").text, "Straße");
  assert.equal(foldWithOffsets("a  b", "minimal").text, "a  b");
  assert.equal(foldWithOffsets("a-b", "compact_alnum").text, "ab");
});

test("a collapsed whitespace run reports its whole source through originEnds", () => {
  const source = "a  b";
  const folded = foldWithOffsets(source, { mode: "minimal", collapseWhitespace: true });
  assert.equal(folded.text, "a b");
  assert.deepEqual(folded.origins, [0, 1, 3]);
  assert.deepEqual(folded.originEnds, [1, 3, 4]);
  assert.deepEqual(unfoldSpans(folded, [[1, 2]]), [[1, 3]]);
  assert.equal(source.slice(1, 3), "  ", "the mapped span is the whole source run");
});

test("a collapsed run never overwrites an astral scalar's own end", () => {
  // "🔐  b" folds to "🔐 b": the emoji keeps its two-code-unit end and the
  // retained space covers both source spaces.
  const source = "🔐  b";
  const folded = foldWithOffsets(source, { mode: "minimal", collapseWhitespace: true });
  assert.equal(folded.text, "🔐 b");
  assert.deepEqual(folded.origins, [0, 0, 2, 4]);
  assert.deepEqual(folded.originEnds, [2, 2, 4, 5]);
  assert.deepEqual(unfoldSpans(folded, [[2, 3]]), [[2, 4]]);
  assert.equal(source.slice(2, 4), "  ", "the mapped span is the whole source run");
});

test("the options overload refuses unknown keys and non-boolean stages", () => {
  refused("invalid_argument", () => foldWithOffsets("a", { mode: "minimal", caseFold: true }));
  for (const invalid of [null, "yes", 1, 0]) {
    for (const field of ["foldFullstop", "casefold", "collapseWhitespace", "foldTypographic"]) {
      refused("invalid_argument", () => foldWithOffsets("a", { [field]: invalid }));
    }
  }
  refused("invalid_argument", () => foldWithOffsets("a", { mode: 42 }));
});

test("the options overload refuses a non-object options argument", () => {
  refused("invalid_argument", () => foldWithOffsets("abc", []));
});

test("the options overload cannot be mixed with positional arguments", () => {
  refused("invalid_argument", () => foldWithOffsets("ab", { mode: "minimal" }, 1));
  refused("invalid_argument", () =>
    foldWithOffsets("ab", { mode: "minimal" }, undefined, true),
  );
});

test("the options overload keeps the cap and the incompatible-option refusals", () => {
  refused("char_limit_exceeded", () =>
    foldWithOffsets("ab", { mode: "compact_alnum", maxChars: 1 }),
  );
  refused("invalid_argument", () =>
    foldWithOffsets("a", { mode: "compact_alnum", collapseWhitespace: true }),
  );
  refused("invalid_argument", () =>
    foldWithOffsets("a", { mode: "ascii_printable", foldTypographic: true }),
  );
  refused("invalid_argument", () =>
    foldWithOffsets("a", { mode: "compact_alnum", foldFullstop: true }),
  );
});

test("an NFKC expansion bomb aborts at maxChars", () => {
  const bomb = "\u{FDFA}"; // folds to 18 scalars
  assert.equal(foldWithOffsets(bomb, "nfkc_invisible", 18).utf16Length, 18);
  refused("char_limit_exceeded", () => foldWithOffsets(bomb, "nfkc_invisible", 17));
  refused("char_limit_exceeded", () =>
    foldWithOffsets(bomb.repeat(1_000), "nfkc_renderless", 64),
  );
});

test("NFKC folding keeps mostly-ASCII multiline text intact", () => {
  // One `\n` defeats the whole-text ASCII path, so every surviving ASCII scalar goes
  // through the per-character path: its output and offsets must be unchanged.
  const source = "line one\nline two\tｓｋ－ﬁ";
  const folded = foldWithOffsets(source, "nfkc_invisible");
  assert.equal(folded.text, "line one\nline two\tsk-fi");
  const [span] = unfoldSpans(folded, [[18, 23]]);
  assert.equal(source.slice(span[0], span[1]), "ｓｋ－ﬁ");
});

test("unfoldSpans accepts a hand-built BMP origin map without an end map", () => {
  // `originEnds` is optional: with every kept source scalar one UTF-16 code unit wide,
  // `origins[k] + 1` is the exact source end.
  const handBuilt = { text: "ab", utf16Length: 2, origins: [0, 2] };
  assert.deepEqual(unfoldSpans(handBuilt, [[0, 2], [1, 2]]), [[0, 3], [2, 3]]);
  const withEnds = { text: "ab", utf16Length: 2, origins: [0, 2], originEnds: [1, 4] };
  assert.deepEqual(unfoldSpans(withEnds, [[0, 2]]), [[0, 4]]);
});

test("an identity fold reports no origins and maps spans unchanged", () => {
  const folded = foldWithOffsets("prefix secret suffix");
  assert.equal(folded.text, "prefix secret suffix");
  assert.equal(folded.utf16Length, 20);
  assert.equal(folded.origins, null);

  assert.deepEqual(unfoldSpans(folded, [[0, 6]]), [[0, 6]]);
  assert.deepEqual(unfoldSpans(folded, [{ type: "plain", start: 7, end: 13 }]), [
    { type: "plain", start: 7, end: 13 },
  ]);
});

test("an identity fold widens spans that split an astral surrogate pair", () => {
  const source = "a😀b🔐";
  const folded = foldWithOffsets(source, "minimal");
  assert.equal(folded.origins, null);

  const mapped = unfoldSpans(folded, [
    [1, 2],
    [2, 3],
    [0, 2],
    [2, 4],
    [2, 5],
    { rule: "mid", start: 4, end: 5 },
  ]);
  assert.deepEqual(mapped, [
    [1, 3],
    [1, 3],
    [0, 3],
    [1, 4],
    [1, 6],
    { rule: "mid", start: 4, end: 6 },
  ]);
  for (const span of mapped) {
    const [start, end] = Array.isArray(span) ? span : [span.start, span.end];
    assert.equal(source.slice(start, end).isWellFormed(), true);
  }
});

test("unfoldSpans refuses null, undefined, and non-object folded arguments with invalid_argument", () => {
  for (const invalid of [null, undefined, "text", 42, []]) {
    refused("invalid_argument", () => unfoldSpans(invalid, []));
  }
});

test("unfoldSpans accepts span objects without a type and preserves their metadata", () => {
  const folded = foldWithOffsets("a\u200Bb", "minimal");
  const [mapped] = unfoldSpans(folded, [
    { rule: "credential", label: "secret", start: 1, end: 2 },
  ]);

  assert.deepEqual(mapped, { rule: "credential", label: "secret", start: 2, end: 3 });
});

test("unfoldSpans translates span metadata that has no JSON spelling", () => {
  const folded = foldWithOffsets("plain text");
  for (const span of [
    { start: 0, end: 1, id: 1n },
    { start: 0, end: 1, context: { id: 1n } },
  ]) {
    const error = refused("invalid_json", () => unfoldSpans(folded, [span]));
    assert.ok(error.cause instanceof TypeError, "the serialization failure remains the cause");
  }
});

test("unfoldSpans maps accessor-based spans from one coordinate snapshot", () => {
  const folded = foldWithOffsets("plain text");
  let startReads = 0;
  const span = {
    get start() {
      startReads += 1;
      return startReads === 1 ? 0 : 10;
    },
    end: 1,
    label: "secret",
  };

  assert.deepEqual(unfoldSpans(folded, [span]), [{ start: 0, end: 1, label: "secret" }]);
});

test("unfoldSpans refuses cyclic span metadata with the legacy invalid_json error", () => {
  const folded = foldWithOffsets("plain text");
  const metadata = { label: "secret" };
  metadata.self = metadata;

  const error = refused("invalid_json", () =>
    unfoldSpans(folded, [{ start: 0, end: 1, metadata }]),
  );
  assert.ok(error.cause instanceof TypeError, "the serialization failure remains the cause");
});

test("caller-controlled JSON serialization failures are invalid_json, not runtime or WASM failures", () => {
  const folded = foldWithOffsets("ab");

  const foldedError = refused("invalid_json", () =>
    unfoldSpans({ ...folded, utf16Length: 1n }, [[0, 1]]),
  );
  assert.ok(foldedError.cause instanceof TypeError, "the folded document keeps its cause");

  const rulesError = refused("invalid_json", () => scrubLogText("text", [1n]));
  assert.ok(rulesError.cause instanceof TypeError, "the rule selection keeps its cause");
});

test("unfoldSpans translates span accessor failures with their original cause", () => {
  const folded = foldWithOffsets("plain text");
  const cause = new Error("span metadata read failed");
  const span = {
    start: 0,
    end: 1,
    get metadata() {
      throw cause;
    },
  };

  const error = refused("invalid_json", () => unfoldSpans(folded, [span]));
  assert.equal(error.cause, cause);
});

test("unfoldSpans translates folded-field accessor failures with their original cause", () => {
  for (const [field, trusted] of [
    ["utf16Length", false],
    ["origins", false],
    ["utf16Length", true],
  ]) {
    const cause = new Error(`${field} read failed`);
    const folded = trusted
      ? foldWithOffsets("a\u200Bb", "minimal")
      : { text: "ab", origins: null };
    Object.defineProperty(folded, field, {
      get() {
        throw cause;
      },
      enumerable: true,
      configurable: true,
    });

    const error = refused("invalid_json", () => unfoldSpans(folded, [[0, 1]]));
    assert.equal(error.cause, cause);
  }
});

test("unfoldSpans translates origin-map accessor failures with their original cause", () => {
  const cause = new Error("origin entry read failed");
  const origins = [0, 2];
  Object.defineProperty(origins, "1", {
    get() {
      throw cause;
    },
    enumerable: true,
    configurable: true,
  });
  const folded = { text: "ab", utf16Length: 2, origins };

  const error = refused("invalid_json", () => unfoldSpans(folded, [[0, 1]]));
  assert.equal(error.cause, cause);
});

test("unfoldSpans translates BigInt origin-map entries with their original cause", () => {
  for (const folded of [
    { text: "ab", utf16Length: 2, origins: [0, 1n] },
    { text: "ab", utf16Length: 2, origins: [0, 2], originEnds: [1, 3n] },
  ]) {
    const error = refused("invalid_json", () => unfoldSpans(folded, [[0, 1]]));
    assert.ok(error.cause instanceof TypeError, "the origin entry keeps its serialization cause");
  }
});

test("unfoldSpans translates cyclic folded data with its original cause", () => {
  const origins = [0];
  origins.push(origins);
  const cyclicEntry = { text: "ab", utf16Length: 2, origins };
  const cyclicMap = { text: "ab", utf16Length: 2 };
  cyclicMap.origins = cyclicMap;
  const cyclicLength = { text: "ab", origins: null };
  cyclicLength.utf16Length = cyclicLength;

  for (const folded of [cyclicEntry, cyclicMap, cyclicLength]) {
    const error = refused("invalid_json", () => unfoldSpans(folded, [[0, 1]]));
    assert.ok(error.cause instanceof TypeError, "the origin cycle keeps its serialization cause");
  }
});

test("unfoldSpans keeps invalid_json for a non-array span collection", () => {
  const folded = foldWithOffsets("plain text");
  for (const spans of [undefined, null, {}, "not spans"]) {
    refused("invalid_json", () => unfoldSpans(folded, spans));
  }
});

test("unfoldSpans canonicalizes negative zero coordinates", () => {
  const identity = foldWithOffsets("ab");
  assert.deepEqual(unfoldSpans(identity, [[-0, 1]]), [[0, 1]]);

  const mapped = { text: "ab", utf16Length: 2, origins: [-0, 2] };
  assert.deepEqual(unfoldSpans(mapped, [[0, 1]]), [[0, 1]]);
});

test("unfoldSpans refuses malformed numeric spans on both fold kinds", () => {
  const identity = foldWithOffsets("plain text");
  const folded = foldWithOffsets(`🔐\u200Bkey ${AWS_KEY}`, "renderless");

  for (const foldedText of [identity, folded]) {
    for (const span of [
      [0, 0], // empty
      [0, 100], // past the folded length
      [-1, 2], // negative
      [0, 1.5], // fractional
      [0, Number.NaN],
      [0, Number.POSITIVE_INFINITY],
      [0, Number.NEGATIVE_INFINITY],
      [0, 2 ** 32], // above wasm32 usize
      [0, 2 ** 53], // above the safe-integer boundary too
    ]) {
      refused("invalid_argument", () => unfoldSpans(foldedText, [span]));
    }
  }
});

test("unfoldSpans refuses a folded document whose length disagrees with its text", () => {
  const folded = foldWithOffsets("plain text");
  refused("invalid_argument", () => unfoldSpans({ ...folded, utf16Length: 99 }, [[0, 5]]));
});

test("unfoldSpans validates caller-built and tampered folded objects", () => {
  const cases = [
    { text: "ab", utf16Length: 3, origins: [0, 2] }, // length disagrees with text
    { text: "ab", utf16Length: 2, origins: [0] }, // origins length disagrees
    { text: "ab", utf16Length: 2, origins: [2, 0] }, // non-monotonic
    { text: "ab", utf16Length: 2, origins: [0, -1] }, // negative
    { text: "ab", utf16Length: 2, origins: [0, 1.5] }, // fractional
    { text: "ab", utf16Length: 2, origins: [0, 2 ** 32] }, // past the u32 grid
    { text: "ab", utf16Length: 2, origins: null, originEnds: [1, 3] }, // ends without origins
    { text: "ab", utf16Length: 2 }, // missing origins
    { text: "ab", utf16Length: -1, origins: [0, 2] }, // negative length
    { text: "ab", utf16Length: 2, origins: [0, 2], originEnds: [1] }, // end-map length
    { text: "ab", utf16Length: 2, origins: [0, 2], originEnds: [3, 2] }, // non-monotonic ends
    { text: "ab", utf16Length: 2, origins: [0, 2], originEnds: [0, 3] }, // end not after start
    { text: "ab", utf16Length: 2, origins: [0, 2], originEnds: [1, 2 ** 32] }, // past the u32 grid
  ];
  for (const folded of cases) {
    refused("invalid_argument", () => unfoldSpans(folded, [[0, 2]]));
  }

  // A trusted result whose fields or properties were replaced falls back to the
  // same validation instead of reading stale module maps.
  const tamperedLength = foldWithOffsets("a\u200Bb", "minimal");
  tamperedLength.utf16Length = 99;
  refused("invalid_argument", () => unfoldSpans(tamperedLength, [[0, 2]]));

  const tamperedOrigins = foldWithOffsets("a\u200Bb", "minimal");
  Object.defineProperty(tamperedOrigins, "origins", {
    value: [2, 0],
    enumerable: true,
    configurable: true,
  });
  refused("invalid_argument", () => unfoldSpans(tamperedOrigins, [[0, 2]]));
});

test("foldWithOffsets and unfoldSpans do not JSON-encode or parse the fold payload", () => {
  const source = `🔐\u200Bkey ${AWS_KEY} end`;
  const originalStringify = JSON.stringify;
  const originalParse = JSON.parse;
  let stringifyCalls = 0;
  let parseCalls = 0;
  JSON.stringify = (...args) => {
    stringifyCalls += 1;
    return originalStringify(...args);
  };
  JSON.parse = (...args) => {
    parseCalls += 1;
    return originalParse(...args);
  };
  try {
    const folded = foldWithOffsets(source, "renderless");
    const mapped = unfoldSpans(folded, [
      [0, 2],
      [folded.utf16Length - 3, folded.utf16Length],
    ]);
    assert.equal(folded.text, `🔐key ${AWS_KEY} end`);
    assert.deepEqual(mapped, [
      [0, 2],
      [source.length - 3, source.length],
    ]);
  } finally {
    JSON.stringify = originalStringify;
    JSON.parse = originalParse;
  }
  assert.equal(stringifyCalls, 0, "the fold payload is never JSON-stringified");
  assert.equal(parseCalls, 0, "the fold payload is never JSON-parsed");
});

test("unfoldSpans maps a large trusted fold in span count without materializing its map", () => {
  const half = 64 * 1024;
  const source = `${"a".repeat(half)}\u200B${"b".repeat(half)}`;
  const folded = foldWithOffsets(source, "minimal");
  assert.equal(folded.utf16Length, half * 2);
  const originsBefore = Object.getOwnPropertyDescriptor(folded, "origins");
  const endsBefore = Object.getOwnPropertyDescriptor(folded, "originEnds");
  assert.equal(typeof originsBefore?.get, "function", "origins stays lazy until inspected");
  assert.equal(typeof endsBefore?.get, "function", "originEnds stays lazy until inspected");

  const spans = [
    [0, 1],
    [half - 1, half],
    [half, half + 1],
    [folded.utf16Length - 1, folded.utf16Length],
  ];
  const expected = [
    [0, 1],
    [half - 1, half],
    [half + 1, half + 2],
    [source.length - 1, source.length],
  ];
  for (let call = 0; call < 100; call += 1) {
    assert.deepEqual(unfoldSpans(folded, spans), expected, `call ${call}`);
  }
  assert.equal(
    Object.getOwnPropertyDescriptor(folded, "origins")?.get,
    originsBefore?.get,
    "trusted mapping never materialized the origin array",
  );
  assert.equal(
    Object.getOwnPropertyDescriptor(folded, "originEnds")?.get,
    endsBefore?.get,
    "trusted mapping never materialized the origin-end array",
  );

  // Inspection returns plain arrays and caches the same values for later reads.
  const origins = folded.origins;
  assert.equal(Array.isArray(origins), true);
  assert.equal(origins?.length, folded.utf16Length);
  assert.equal(origins?.[half], half + 1);
  assert.equal(folded.originEnds, null);
  assert.equal(folded.origins, origins, "the materialized array is cached");
});

test("folded origin maps remain readable after the result is frozen", () => {
  const folded = foldWithOffsets("a\u200Bb", "minimal");
  Object.freeze(folded);
  assert.deepEqual(folded.origins, [0, 2]);
  assert.equal(folded.originEnds, null);
  assert.equal(folded.origins, folded.origins, "the materialized array is still cached");
  assert.deepEqual(unfoldSpans(folded, [[1, 2]]), [[2, 3]]);
});

test("foldWithOffsets refuses a limit it cannot represent, keeping char_limit_exceeded for a valid cap", () => {
  for (const limit of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 2 ** 32, 2 ** 53]) {
    const error = refused("invalid_argument", () => foldWithOffsets("abc", undefined, limit));
    assert.match(error.message, /max_chars/, "the refusal names the argument");
  }

  assert.equal(foldWithOffsets("abc", undefined, 3).text, "abc", "a limit of exactly the length fits");
  assert.equal(
    foldWithOffsets("abc", undefined, 2 ** 32 - 1).text,
    "abc",
    "u32::MAX is the largest limit the module accepts",
  );
  refused("char_limit_exceeded", () => foldWithOffsets("abc", undefined, 2));
});

test("scrubLogText bounds URI-query header parameters at whitespace and record boundaries", () => {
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
      assert.equal(
        scrubLogText(expected, rules),
        expected,
        `${name} in ${JSON.stringify(rules)} is a fixed point`,
      );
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
        assert.equal(
          scrubLogText(expected, rules),
          expected,
          `${name} in ${JSON.stringify(rules)} is a fixed point`,
        );
      }
    }
  }
  const cases = [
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
      "GET https://x/v1?authorization=Bearer%20tok_secret rejected",
      ["auth_headers_strict"],
      "GET https://x/v1?authorization=***",
    ],
    [
      "GET https://x/v1?authorization=Bearer tok123 rejected",
      ["auth_headers_strict"],
      "GET https://x/v1?authorization=Bearer *** rejected",
    ],
    [
      String.raw`GET https://x/v1?authorization=Bearer tok123\trejected`,
      ["auth_headers_strict"],
      String.raw`GET https://x/v1?authorization=Bearer ***\trejected`,
    ],
    [
      "GET https://x/v1?authorization=Bearer tok123\trejected",
      ["auth_headers_strict"],
      "GET https://x/v1?authorization=Bearer ***\trejected",
    ],
    ["GET https://x/v1?api_key=tok, retrying", ["api_key_headers"], "GET https://x/v1?api_key=***, retrying"],
    ["GET https://x/v1?api_key=tok; retrying", ["api_key_headers"], "GET https://x/v1?api_key=***; retrying"],
    ["GET https://x/v1?api_key=tok1,tok2 rejected", ["api_key_headers"], "GET https://x/v1?api_key=*** rejected"],
    ["GET https://x/v1?api_key=tok1;tok2 rejected", ["api_key_headers"], "GET https://x/v1?api_key=*** rejected"],
    ["(...?api_key=tok) rejected", ["api_key_headers"], "(...?api_key=***) rejected"],
    [String.raw`GET https://x?api_key=S\trejected`, ["api_key_headers"], String.raw`GET https://x?api_key=***\trejected`],
    [String.raw`GET https://x?api_key=S\\trejected`, ["api_key_headers"], "GET https://x?api_key=***"],
    ["GET https://x?api_key=S\u00a0rejected", ["api_key_headers"], "GET https://x?api_key=***\u00a0rejected"],
    ["?api_key=\u00a0secret trailing", ["api_key_headers"], "?api_key=\u00a0*** trailing"],
    ["?authorization=\u00a0Bearer tok123 rejected", ["auth_headers_strict"], "?authorization=\u00a0Bearer *** rejected"],
    ['GET https://x?api_key=\u00a0"secret" rejected', ["api_key_headers"], 'GET https://x?api_key=\u00a0"***" rejected'],
    ["curl -H 'GET https://x?api_key=\u00a0secret' https://y", "all", "curl -H 'GET https://x?api_key=\u00a0***' https://y"],
    ["GET https://x?api_key= rejected", ["api_key_headers"], "GET https://x?api_key= ***"],
    ["?api_key= secret trailing", ["api_key_headers"], "?api_key= *** trailing"],
    ["?api_key=&next=1", ["api_key_headers"], "?api_key=&next=1"],
    ["?api_key=) rejected", ["api_key_headers"], "?api_key=) rejected"],
    ["?api_key=; rejected", ["api_key_headers"], "?api_key=; rejected"],
    ["?api_key=, rejected", ["api_key_headers"], "?api_key=, rejected"],
    ["?api_key=)secret rejected", ["api_key_headers"], "?api_key=*** rejected"],
    ["?api_key=;secret rejected", ["api_key_headers"], "?api_key=*** rejected"],
    ["?api_key=*** rejected", ["api_key_headers"], "?api_key=*** rejected"],
    ["?api_key=***,secret rejected", ["api_key_headers"], "?api_key=***,*** rejected"],
    ["?api_key=***;secret rejected", ["api_key_headers"], "?api_key=***;*** rejected"],
    ["?api_key=***)secret rejected", ["api_key_headers"], "?api_key=***)*** rejected"],
    ['?api_key=***"secret" rejected', ["api_key_headers"], "?api_key=*** rejected"],
    ['GET https://x?api_key=abc"def123 rejected', ["api_key_headers"], "GET https://x?api_key=*** rejected"],
    ["GET https://x?api_key=abc)def123 rejected", ["api_key_headers"], "GET https://x?api_key=*** rejected"],
    ['GET https://x?api_key="a&token=secret" rejected', "all", 'GET https://x?api_key="***" rejected'],
    ['GET https://x?api_key="tok_secret"SECRETMARK rejected', "all", "GET https://x?api_key=*** rejected"],
    [
      'GET https://x?api_key="a"SECRETMARK;password=secret", "status": 401',
      "all",
      'GET https://x?api_key=***", "status": 401',
    ],
    ["Authorization: &api_key=secret1 secret2", "all", "Authorization: ***"],
    ["x-api-key: k1&api_key=secret1 status=200", "all", "x-api-key: ***&api_key=*** status=200"],
  ];
  for (const [text, rules, expected] of cases) {
    assert.equal(scrubLogText(text, rules), expected, text);
    assert.equal(scrubLogText(expected, rules), expected, `${text} is a fixed point`);
  }
  for (const [text, expected] of [
    ['{"url": "https://x?api_key=tok", "status": 401}', '{"url": "https://x?api_key=***", "status": 401}'],
    [
      '{"url":"https://x?api_key=abc;password=secret", "status": 401}',
      '{"url":"https://x?api_key=***", "status": 401}',
    ],
  ]) {
    for (const rules of [["api_key_headers"], "all"]) {
      const out = scrubLogText(text, rules);
      assert.equal(out, expected, `${text} in ${JSON.stringify(rules)}`);
      assert.deepEqual(JSON.parse(out), JSON.parse(expected), `${text} is valid JSON`);
      assert.equal(out.includes("secret"), false, text);
      assert.equal(scrubLogText(out, rules), out, `${text} is a fixed point`);
    }
  }
  const compactJson = '{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}';
  const compactJsonExpected =
    '{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}';
  const compactJsonOut = scrubLogText(compactJson, "all");
  assert.equal(compactJsonOut, compactJsonExpected);
  assert.deepEqual(JSON.parse(compactJsonOut), JSON.parse(compactJsonExpected));
  assert.equal(compactJsonOut.includes("secret"), false, compactJsonOut);
  let serialized = compactJson;
  let serializedExpected = compactJsonExpected;
  for (let depth = 0; depth < 2; depth += 1) {
    serialized = JSON.stringify(serialized);
    serializedExpected = JSON.stringify(serializedExpected);
  }
  const serializedOut = scrubLogText(serialized, "all");
  assert.equal(serializedOut, serializedExpected);
  assert.equal(scrubLogText(serializedOut, "all"), serializedOut);
  const compact = '{"url":"https://x?api_key=tok","next":"https://y?token=secret"}';
  const compactOut = scrubLogText(compact, "all");
  assert.equal(compactOut.includes("secret"), false, compactOut);
  assert.ok(compactOut.includes("?api_key=***"), compactOut);
  assert.equal(
    scrubLogText("curl -H 'GET https://x/v1?api_key=tok_secret' https://y", "all"),
    "curl -H 'GET https://x/v1?api_key=***' https://y",
  );
});

test("scrubLogText preserves narrow HTTP status diagnostics and scheme-collapsed correlation tails", () => {
  const token = scrubSecrets("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij");
  assert.equal(token, "Bearer~2cfeea2142b1");
  const correlation = `Authorization: ${token} :: 401`;
  for (const rules of [["auth_headers_strict"], "all"]) {
    assert.equal(scrubLogText(correlation, rules), correlation, JSON.stringify(rules));
    const depthOne = JSON.stringify({ error: `failed Authorization: ${token} :: 599` });
    const depthTwo = JSON.stringify({ msg: depthOne });
    const serialized = JSON.stringify({ msg: depthTwo });
    assert.equal(scrubLogText(serialized, rules), serialized, JSON.stringify(rules));
  }
  for (const suffix of [
    " :: 401 Unauthorized",
    " :: 401, retrying",
    " :: 401; retrying",
    " :: 401 (Unauthorized)",
    ' :: 401 "Unauthorized"',
    " :: 401 :: 502",
    " rejected",
    " status=401",
    " (401)",
    ", retrying",
    "; retrying",
    " :: status=401",
    "\trejected",
  ]) {
    const text = `Authorization: ${token}${suffix}`;
    assert.equal(scrubLogText(text, "all"), text, suffix);
  }
  for (const glued of ["&hunter2secret", ",hunter2secret", ";hunter2secret", ")hunter2secret"]) {
    const text = `Authorization: ${token}${glued}`;
    const expected = `Authorization: ${token}${glued[0]}***`;
    assert.equal(scrubLogText(text, "all"), expected, text);
  }
  assert.equal(
    scrubLogText(`Authorization: ${token}&next=1`, "all"),
    `Authorization: ${token}&next=1`,
  );
  assert.equal(
    scrubLogText(`?authorization=${token}&hunter2secret`, "all"),
    `?authorization=${token}&hunter2secret`,
  );
  for (const [text, expected] of [
    [`Authorization: ${token}::401`, "Authorization: ***"],
    [`Authorization: ${token}secret`, "Authorization: ***"],
    [`Authorization: ${token}github~0123456789ab&hunter2secret`, "Authorization: ***"],
    [`Authorization: ${token}\\trejected`, "Authorization: ***"],
    [`Authorization: ${token} ::401`, `Authorization: ${token} ***`],
    [`Authorization: ${token} : 401`, `Authorization: ${token} ***`],
    [`Authorization: ${token} ::: 401`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :: 099`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :: 999`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :: 401SECRET`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :: 4010`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :: SECRETMARK42`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :: "SECRETMARK42"`, `Authorization: ${token} ***`],
    [`Authorization: ${token} : ) )SECRETMARK42`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :&&SECRETMARK42`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :: 401 : ) )SECRETMARK42`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :: 401)SECRETMARK42`, `Authorization: ${token} ***`],
    [`Authorization: ${token} :: 401"SECRETMARK42`, `Authorization: ${token} ***`],
    [`Authorization: ${token} Bearer secret_token_123456`, `Authorization: ${token} ***`],
    [`Authorization: ${token} github~0123456789ab&hunter2secret`, `Authorization: ${token} ***`],
    [`Authorization: ${token} ***secret`, `Authorization: ${token} ***`],
    ["Authorization: AKIA~0123456789ab aws_secret", "Authorization: AKIA~0123456789ab ***"],
    ["Authorization: github~0123456789ab trailing", "Authorization: github~0123456789ab ***"],
    ["Authorization: Basic~0123456789ab :: 401", "Authorization: ***"],
    ["Authorization: Token~0123456789ab :: 401", "Authorization: ***"],
    [`Authorization: ${token} Cookie: sid=secret123`, `Authorization: ${token} ***`],
  ]) {
    assert.equal(scrubLogText(text, ["auth_headers_strict"]), expected, text);
    assert.equal(
      scrubLogText(expected, ["auth_headers_strict"]),
      expected,
      `${text} is a fixed point`,
    );
  }
  assert.equal(
    scrubLogText(`Authorization: ${token} Cookie: sid=secret123`, "all"),
    `Authorization: ${token} Cookie: ***`,
  );
  for (const rules of [["auth_headers"], ["auth_headers_extended"], ["auth_headers_strict"], "all"]) {
    const literal = "Authorization: Bearer super_secret_token_987654321 :: 401";
    assert.equal(scrubLogText(literal, rules), "Authorization: Bearer *** :: 401", JSON.stringify(rules));
    assert.equal(
      scrubLogText("Authorization: Bearer *** :: 401", rules),
      "Authorization: Bearer *** :: 401",
      JSON.stringify(rules),
    );
  }
  for (const text of [
    "Authorization: Bearer tok : SECRETMARK42",
    "Authorization: Bearer tok :: SECRETMARK42",
  ]) {
    for (const rules of [["auth_headers"], "all"]) {
      assert.equal(scrubLogText(text, rules), "Authorization: Bearer ***", `${text} in ${JSON.stringify(rules)}`);
    }
  }
  assert.equal(
    scrubLogText("Authorization: Bearer access_token : secret123", ["auth_headers"]),
    "Authorization: Bearer ***",
  );
  assert.equal(
    scrubLogText("Authorization: Bearer access_token : secret123", "all"),
    "Authorization: Bearer access_token : ***",
  );
  for (const [text, expected] of [
    [`{"Authorization": "${token} :: 401"}`, '{"Authorization": "***"}'],
    [`curl -H 'Authorization: ${token} :: 401' https://x`, "curl -H 'Authorization: ***' https://x"],
  ]) {
    const out = scrubLogText(text, "all");
    assert.equal(out, expected, text);
    if (text.startsWith("{")) {
      assert.deepEqual(JSON.parse(out), JSON.parse(expected), text);
    }
  }
  for (const [text, rules, expected] of [
    [`bearer~2cfeea2142b1 :: 401`, ["auth_headers_strict"], `bearer~2cfeea2142b1 :: 401`],
    [`BEARER~2cfeea2142b1 :: 401`, "all", `BEARER~2cfeea2142b1 :: 401`],
    [`Proxy-Authorization: ${token} :: 401`, "all", `Proxy-Authorization: ${token} :: 401`],
    [`proxy_authorization=${token} :: 401`, "all", `proxy_authorization=${token} :: 401`],
    ["Authorization: Bearer : ) )SECRETMARK42", "all", "Authorization: Bearer ***"],
    ["Authorization: Bearer :&&SECRETMARK42", "all", "Authorization: Bearer ***"],
    ["Authorization: Bearer : ]SECRETMARK42", "all", "Authorization: Bearer ***"],
    ["x-api-key: : ) )SECRETMARK42", ["api_key_headers"], "x-api-key: ***"],
  ]) {
    assert.equal(scrubLogText(text, rules), expected, text);
    assert.equal(scrubLogText(expected, rules), expected, `${text} is a fixed point`);
  }
});

test("scrubLogText masks escaped-whitespace queries, nested status tails, and spaced conninfo siblings", () => {
  const rows = [
    ["GET https://x/v1?api_key=\\tSECRETMARK42 rejected", ["api_key_headers"], "GET https://x/v1?api_key=\\t*** rejected"],
    ["GET https://x/v1?api_key=\\tSECRETMARK42 rejected", "all", "GET https://x/v1?api_key=\\t*** rejected"],
    ["GET https://x/v1?api_key=\\tSECRETMARK42 rejected", "default", "GET https://x/v1?api_key=*** rejected"],
    ["GET https://x/v1?api_key=\\t,", ["api_key_headers", "uri_query_creds_extended"], "GET https://x/v1?api_key=***"],
    ["?api_key=,", ["api_key_headers", "uri_query_creds_extended"], "?api_key=,"],
    ["GET https://x/v1?authorization=\\tBearer SECRETMARK42 rejected", ["auth_headers_strict"], "GET https://x/v1?authorization=\\tBearer *** rejected"],
    ["GET https://x/v1?authorization=\\tBearer SECRETMARK42 rejected", ["auth_headers"], "GET https://x/v1?authorization=\\tBearer *** rejected"],
    ["Authorization: Bearer abcdef123456 ApiKey SECRETMARK42", "all", "Authorization: Bearer ***"],
    ["Authorization: Bearer abcdef123456 :: 401 ApiKey SECRETMARK42", ["auth_headers_strict"], "Authorization: Bearer ***"],
    ["Authorization: Bearer~2cfeea2142b1 prose Token SECRETMARK42", ["auth_headers_strict"], "Authorization: Bearer~2cfeea2142b1 ***"],
    ["GET https://x?authorization=Bearer abcdef123456 prose Bearer SECRETMARK42", ["auth_headers_strict"], "GET https://x?authorization=Bearer ***"],
    ['Authorization: Bearer abcdef123456 :: 401 "ApiKey SECRETMARK42"', ["auth_headers_strict"], "Authorization: Bearer ***"],
    ['Authorization: Bearer~2cfeea2142b1 :: 401, "ApiKey SECRETMARK42"', ["auth_headers_strict"], "Authorization: Bearer~2cfeea2142b1 ***"],
    ['Authorization: Bearer abcdef123456 :: 401 "Bearer ***"', ["auth_headers_strict"], 'Authorization: Bearer *** :: 401 "Bearer ***"'],
    ['{"url": "https://x?password=secret", "token": "SECRETMARK42"}', "all", '{"url": "https://x?password=***"}'],
    ['{"url":"https://x?password=secret" , "token":"SECRETMARK42"}', "all", '{"url":"https://x?password=***"}'],
    ['{"url":"https://x?password=secret", "next":"SECRETMARK42', "all", '{"url":"https://x?password=***'],
    ['{"request":{"url":"https://x?password=secret","method":"POST"},"status":200}', "all", '{"request":{"url":"https://x?password=***","method":"POST"},"status":200}'],
    ['{"request":{"url":"https://x?password=secret","method":""},"status":200}', "all", '{"request":{"url":"https://x?password=***","method":""},"status":200}'],
    ['{"url": "https://x?password=secret", "next":"safe"}', "all", '{"url": "https://x?password=***", "next":"safe"}'],
    ["Authorization: opaque_tok :: 401", ["auth_headers"], "Authorization: opaque_tok :: 401"],
    ["Authorization: opaque_tok_with_digit_123456 :: 401", ["auth_headers_extended"], "Authorization: *** :: 401"],
    ["Authorization: opaque_tok :: 401", ["auth_headers_strict"], "Authorization: ***"],
  ];
  for (const [text, rules, expected] of rows) {
    const out = scrubLogText(text, rules);
    assert.equal(out, expected, `${text} under ${JSON.stringify(rules)}`);
    assert.doesNotMatch(out, /SECRETMARK42/, text);
    assert.equal(scrubLogText(out, rules), out, `${text} is a fixed point`);
    if (expected.endsWith("}")) {
      assert.deepEqual(JSON.parse(out), JSON.parse(expected), text);
    }
  }

  const supportedBs = "\\".repeat(7);
  const supported = `{"outer":"{${supportedBs}"u${supportedBs}":${supportedBs}"?password=secret${supportedBs}"}"}`;
  const supportedExpected = supported.replace("password=secret", "password=***");
  const rules = ["uri_query_creds_extended"];
  assert.equal(scrubLogText(supported, rules), supportedExpected);

  const overCapBs = "\\".repeat(9);
  const overCap = `{"outer":"{${overCapBs}"u${overCapBs}":${overCapBs}"?password=secret${overCapBs}"}"}`;
  const overCapExpected = `{"outer":"{${overCapBs}"u${overCapBs}":${overCapBs}"?password=***"}`;
  const out = scrubLogText(overCap, rules);
  assert.equal(out, overCapExpected);
  assert.deepEqual(JSON.parse(out), JSON.parse(overCapExpected));
  assert.equal(scrubLogText(out, rules), out);
});

// --- lone surrogates ------------------------------------------------------

// A JavaScript string is a sequence of UTF-16 code units and may hold an unpaired
// surrogate. The module receives one `U+FFFD` per surrogate, so every offset stays the
// caller's, and the printability-sensitive functions also receive the surrogate's
// scalar position — which is what keeps it non-printable, unlike a literal `U+FFFD`.

/** A lone high surrogate. */
const LONE_HIGH = "\ud800";
/** A lone low surrogate. */
const LONE_LOW = "\udc00";
/** Two lone surrogates in the order that is not a valid pair. */
const LONE_PAIR = "\udc00\ud800";
/** `🔐`: one astral scalar in two UTF-16 code units. */
const ASTRAL = "\ud83d\udd10";
/** What the boundary substitutes for one lone surrogate. */
const REPLACEMENT = "\ufffd";

/** `unit` neutralized 1:1: one `U+FFFD` per lone surrogate in it. */
const neutralized = (unit) => REPLACEMENT.repeat(unit.length);

test("lone surrogates are non-printable text, not a boundary refusal", () => {
  for (const unit of [LONE_HIGH, LONE_LOW, LONE_PAIR]) {
    const label = JSON.stringify(unit);
    const split = `a${unit}b`;

    // Non-printable: alone, surrounded by whitespace, and beside real ink.
    assert.equal(hasVisibleInk(unit), false, label);
    assert.equal(hasVisibleInk(`  ${unit}\t`), false, label);
    assert.equal(hasVisibleInk(`${unit}a`), true, label);

    // `renderless` drops it like any other non-printable; the table modes that only
    // name specific characters keep the replacement; the control scrub collapses it.
    assert.equal(stripInvisible(split), "ab", label);
    assert.equal(stripInvisible(`${unit}a`), "a", label);
    assert.equal(stripInvisible(split, "renderless"), "ab", label);
    assert.equal(stripInvisible(split, "minimal"), `a${neutralized(unit)}b`, label);
    assert.equal(stripInvisible(split, "default_ignorable"), `a${neutralized(unit)}b`, label);
    assert.equal(stripControls(split, "nonprintable"), "a b", label);
    assert.equal(stripControls(split, "c0"), `a${neutralized(unit)}b`, label);

    // The raw scrubbers are total and return the 1:1 neutralization where no rule fires.
    assert.equal(scrubLogText(split), `a${neutralized(unit)}b`, label);
    assert.equal(scrubSecrets(split), `a${neutralized(unit)}b`, label);
    assert.equal(scrubPii(split), `a${neutralized(unit)}b`, label);
    assert.equal(scrubSecretsReport(split).text, `a${neutralized(unit)}b`, label);
    assert.equal(scrubPiiReport(split).text, `a${neutralized(unit)}b`, label);
  }

  assert.equal(hasVisibleInk(ASTRAL), true, "a well-formed astral pair is ink");
});

test("every fold mode treats a lone surrogate as non-printable and keeps UTF-16 offsets exact", () => {
  const source = `a${LONE_HIGH}b`;

  // The modes that delete non-printables drop the surrogate: "ab", with the `b`
  // mapped to its own source code unit (index 2, after the surrogate).
  for (const mode of ["renderless", "nfkc_renderless", "ascii_printable"]) {
    const folded = foldWithOffsets(source, mode);
    assert.equal(folded.text, "ab", mode);
    assert.equal(folded.utf16Length, 2, mode);
    assert.deepEqual(folded.origins, [0, 2], mode);
    assert.equal(folded.originEnds, null, mode);
    const spans = unfoldSpans(folded, [[0, 1], [1, 2]]);
    assert.deepEqual(spans, [[0, 1], [2, 3]], mode);
    assert.equal(source.slice(spans[1][0], spans[1][1]), "b", mode);
  }

  // The others keep the replacement, so this fold is the identity and its
  // coordinates are the source's.
  for (const mode of ["minimal", "default_ignorable", "nfkc_invisible", "nfkc_default_ignorable"]) {
    const folded = foldWithOffsets(source, mode);
    assert.equal(folded.text, `a${REPLACEMENT}b`, mode);
    assert.equal(folded.utf16Length, 3, mode);
    assert.equal(folded.origins, null, `${mode}: the identity fold carries no map`);
    const [[start, end]] = unfoldSpans(folded, [[2, 3]]);
    assert.deepEqual([start, end], [2, 3], mode);
    assert.equal(source.slice(start, end), "b", mode);
  }
});

test("a valid surrogate pair stays one astral scalar, and mask indices count scalars", () => {
  assert.equal(stripInvisible(`a${ASTRAL}b`), `a${ASTRAL}b`);
  assert.equal(stripControls(`a${ASTRAL}b`, "nonprintable"), `a${ASTRAL}b`);

  // The astral scalar is one scalar but two code units, so the lone surrogate after
  // it is scalar index 1: an off-by-one would mask the emoji instead and leave the
  // replacement printable.
  const source = `${ASTRAL}${LONE_HIGH}b`;
  assert.equal(stripInvisible(`${ASTRAL}${LONE_HIGH}`), ASTRAL, "the emoji is not the masked one");
  assert.equal(hasVisibleInk(source), true);
  assert.equal(stripInvisible(source), `${ASTRAL}b`);
  assert.equal(stripControls(source, "nonprintable"), `${ASTRAL} b`);

  const folded = foldWithOffsets(source, "renderless");
  assert.equal(folded.text, `${ASTRAL}b`);
  assert.equal(folded.utf16Length, 3);
  assert.deepEqual(folded.origins, [0, 0, 3]);
  assert.deepEqual(folded.originEnds, [2, 2, 4]);
  const [[start, end]] = unfoldSpans(folded, [[2, 3]]);
  assert.deepEqual([start, end], [3, 4]);
  assert.equal(source.slice(start, end), "b", "the mapped span is the b, never a surrogate");
});

test("NFKC expansions before a lone surrogate preserve its mask and source offsets", () => {
  for (const [prefix, foldedPrefix] of [
    ["ﬁ", "fi"], // one BMP source scalar expands to two folded scalars
    ["𝐀", "A"], // one astral source scalar contracts to one BMP scalar
  ]) {
    const source = `${prefix}${LONE_HIGH}b`;
    const folded = foldWithOffsets(source, "nfkc_renderless");
    assert.equal(folded.text, `${foldedPrefix}b`);
    assert.equal(folded.utf16Length, folded.text.length);

    const [span] = unfoldSpans(folded, [[foldedPrefix.length, folded.utf16Length]]);
    assert.equal(source.slice(span[0], span[1]), "b");
    assert.equal(span[0], prefix.length + 1, "the dropped surrogate still occupies one source unit");
  }
});

test("a literal U+FFFD stays printable under table modes and drops under nfkc_renderless", () => {
  const literal = `a${REPLACEMENT}b`;
  assert.equal(hasVisibleInk(REPLACEMENT), true);
  assert.equal(stripInvisible(literal), literal);
  assert.equal(stripControls(literal, "nonprintable"), literal);
  assert.equal(foldWithOffsets(literal, "renderless").text, literal);
  assert.equal(foldWithOffsets(literal, "renderless").origins, null);
  assert.equal(scrubLogText(literal), literal);

  const folded = foldWithOffsets(literal, "nfkc_renderless");
  assert.equal(folded.text, "ab");
  assert.deepEqual(folded.origins, [0, 2]);
  assert.deepEqual(unfoldSpans(folded, [[0, 2]]), [[0, 3]]);
});

test("report spans index the caller's string when lone surrogates precede the match", () => {
  const secretText = `a${LONE_PAIR} ${AWS_KEY}`;
  const secrets = scrubSecretsReport(secretText);
  const [secretSpan] = secrets.spans;
  assert.equal(secretSpan.type, "aws_access_key");
  assert.equal(secretText.slice(secretSpan.start, secretSpan.end), AWS_KEY);
  assert.equal(secrets.text.slice(0, 4), `a${neutralized(LONE_PAIR)} `, "1:1 neutralized");

  const emailText = `a${LONE_HIGH}${LONE_HIGH}b@example.com`;
  const pii = scrubPiiReport(emailText, ["contact_email"], "");
  const [emailSpan] = pii.spans;
  assert.equal(emailSpan.type, "contact_email");
  assert.equal(emailText.slice(emailSpan.start, emailSpan.end), "b@example.com");
  assert.equal(pii.text.slice(0, 3), `a${neutralized(LONE_HIGH + LONE_HIGH)}`, "1:1 neutralized");
});

test("a lone surrogate in a salt, mode, rule list or folded document is still refused", () => {
  for (const call of [
    // `salt` (and the rule preset word) reach the engine as config, not as text.
    () => scrubSecrets("ok", undefined, "\udc00"),
    () => scrubSecretsReport("ok", undefined, "\ud800"),
    () => scrubPii("ok", undefined, "\udc00"),
    () => scrubPiiReport("ok", undefined, "\ud800"),
    () => scrubLogText("text", "\ud800"),
    () => scrubSecrets("text", "\ud800"),
    // `mode`, for every mode-taking function.
    () => stripInvisible("text", "\ud800"),
    () => stripControls("text", "\ud800"),
    () => foldWithOffsets("text", "\ud800"),
    // `folded.text` is a document the module indexes, not text it scans.
    () => unfoldSpans({ ...foldWithOffsets("ok"), text: "\ud800" }, [[0, 1]]),
  ]) {
    refused("argument_not_utf8", call);
  }
});

test("lone surrogates in rule and family selections are refused before serialization", () => {
  for (const call of [
    () => scrubLogText("text", ["\ud800"]),
    () => scrubSecrets("text", ["\ud800"]),
    () => scrubSecretsReport("text", ["\ud800"]),
    () => scrubPii("text", ["\ud800"]),
    () => scrubPii("text", undefined, undefined, ["\ud800"]),
    () => scrubPiiReport("text", ["\ud800"]),
    () => scrubPiiReport("text", undefined, undefined, ["\ud800"]),
  ]) {
    refused("argument_not_utf8", call);
  }
});

test("foldWithOffsets and CompiledRedactor advertise the exact closed mode sets", () => {
  const EXPECTED_REDACTOR_MODES = [
    "nfkc_invisible",
    "nfkc_default_ignorable",
    "nfkc_renderless",
    "renderless",
    "default_ignorable",
    "minimal",
    "ascii_printable",
  ];
  const EXPECTED_FOLD_WITH_OFFSETS_MODES = [...EXPECTED_REDACTOR_MODES, "compact_alnum"];

  const parseAdvertisedModes = (error) => {
    const match = error.message.match(/mode must be one of \(([^)]+)\)/);
    assert.ok(match, `expected advertised mode list in error message: ${error.message}`);
    return [...match[1].matchAll(/'([^']+)'/g)].map((m) => m[1]);
  };

  const foldModes = parseAdvertisedModes(
    refused("invalid_mode", () => foldWithOffsets("x", "__not_a_mode__")),
  );
  assert.deepEqual(foldModes, EXPECTED_FOLD_WITH_OFFSETS_MODES);
  for (const mode of foldModes) {
    assert.equal(foldWithOffsets("a", mode).text, "a", `foldWithOffsets accepts ${mode}`);
  }

  withHandle(CompiledRedactor.fromRules([Rule.prefix("p", ["p-"])]), (redactor) => {
    const redactorModes = parseAdvertisedModes(
      refused("invalid_mode", () => redactor.containsFolded("x", "__not_a_mode__")),
    );
    assert.deepEqual(redactorModes, EXPECTED_REDACTOR_MODES);
    for (const mode of redactorModes) {
      assert.equal(redactor.containsFolded("a", mode), false, `redactor accepts ${mode}`);
    }
    const extraInFold = foldModes.filter((mode) => !redactorModes.includes(mode));
    const extraInRedactor = redactorModes.filter((mode) => !foldModes.includes(mode));
    assert.deepEqual(extraInFold, ["compact_alnum"]);
    assert.deepEqual(extraInRedactor, []);
    refused("invalid_mode", () => redactor.containsFolded("a", "compact_alnum"));
  });
});

test("an unknown rule, mode or empty family selection is refused by name", () => {
  refused("invalid_rule", () => scrubLogText("text", ["not_a_rule"]));
  refused("invalid_rule", () => scrubSecrets("text", ["not_a_rule"]));
  refused("invalid_rule", () => scrubPii("text", ["not_a_rule"]));
  refused("invalid_argument", () => scrubPii("text", PII_RULES_DEFAULT, undefined, []));
  refused("invalid_mode", () => foldWithOffsets("text", "NFKC_invisible"));
  refused("invalid_argument", () => foldWithOffsets("text", "minimal", undefined, true));
});

test("explicit null rules, families, and salt select defaults, while wrong types are invalid_argument", () => {
  assert.equal(scrubLogText("password=hunter2", null), scrubLogText("password=hunter2"));
  assert.equal(scrubSecrets(AWS_KEY, null, null), scrubSecrets(AWS_KEY));
  assert.deepEqual(scrubSecretsReport(AWS_KEY, null, null), scrubSecretsReport(AWS_KEY));
  assert.equal(scrubPii("a@b.co", null, null, null), scrubPii("a@b.co"));
  assert.deepEqual(scrubPiiReport("a@b.co", null, null, null), scrubPiiReport("a@b.co"));

  for (const invalid of [42, true, {}]) {
    refused("invalid_argument", () => scrubLogText("text", invalid));
    refused("invalid_argument", () => scrubSecrets("text", invalid));
    refused("invalid_argument", () => scrubSecretsReport("text", invalid));
    refused("invalid_argument", () => scrubPii("text", invalid));
    refused("invalid_argument", () => scrubPii("text", undefined, undefined, invalid));
    refused("invalid_argument", () => scrubPiiReport("text", invalid));
    refused("invalid_argument", () => scrubPiiReport("text", undefined, undefined, invalid));
    refused("invalid_argument", () => scrubSecrets("text", undefined, invalid));
    refused("invalid_argument", () => scrubPii("text", undefined, invalid));
  }
});

// --- input limits -------------------------------------------------------

test("the scrubbers bound their input and answer fail-closed past it", () => {
  for (const surface of ["log", "secrets", "pii"]) {
    const scrub = (text, limits) => {
      if (surface === "log") {
        return scrubLogText(text, "default", limits);
      }
      return surface === "secrets" ? scrubSecrets(text, null, null, limits) : scrubPii(text, null, null, null, limits);
    };
    // Unbounded and exactly-fits calls are the existing result, byte for byte.
    const text = "secret AKIAIOSFODNN7EXAMPLE";
    assert.equal(scrub(text, { maxInputChars: [...text].length }), scrub(text));
    // The cap counts scalars: a valid surrogate pair is one, a lone surrogate one.
    assert.equal(scrub("\u{1f510}a", { maxInputChars: 2 }), scrub("\u{1f510}a"));
    refused("input_limit_exceeded", () => scrub("\u{1f510}ab", { maxInputChars: 2 }));
    assert.equal(scrub("\ud800a", { maxInputChars: 2 }), "\ufffda");
    refused("input_limit_exceeded", () => scrub("\ud800ab", { maxInputChars: 2 }));
    // An empty selection is the identity lane and still enforces the cap.
    refused("input_limit_exceeded", () => scrubLogText("four", [], { maxInputChars: 3 }));

    refused("input_limit_exceeded", () => scrub(text, { maxInputChars: 8 }));
    assert.equal(scrub(text, { maxInputChars: 8, onLimitExceeded: "redact" }), "***");
    assert.equal(
      scrub(text, {
        maxInputChars: 8,
        onLimitExceeded: "redact",
        overflowReplacement: "[too long]",
      }),
      "[too long]",
    );
  }

  // A report can never be fabricated from a text the scan did not examine.
  for (const report of [scrubSecretsReport, scrubPiiReport]) {
    const text = "secret AKIAIOSFODNN7EXAMPLE";
    assert.deepEqual(report(text, null, null, null, { maxInputChars: 64 }), report(text));
  }
  refused("input_limit_exceeded", () =>
    scrubSecretsReport(AWS_KEY, null, null, { maxInputChars: 4 }),
  );
  refused("input_limit_exceeded", () =>
    scrubPiiReport("a@b.co", null, null, null, { maxInputChars: 4 }),
  );
});

test("the limit options are a closed bag and are validated before the cap", () => {
  const huge = "a".repeat(4096);
  // An unknown key is refused rather than ignored, so a mistyped marker never
  // silently becomes the "***" default.
  refused("invalid_argument", () =>
    scrubLogText(huge, null, { maxInputChars: 1, overflow_replacement: "*" }),
  );
  // A report has no overflow answer to configure.
  refused("invalid_argument", () =>
    scrubPiiReport(huge, null, null, null, { maxInputChars: 1, onLimitExceeded: "redact" }),
  );
  refused("invalid_argument", () => scrubLogText("text", null, { maxInputChars: "8" }));
  refused("invalid_argument", () =>
    scrubLogText("text", ["__nope__"], { maxInputChars: "8" }),
  );
  refused("invalid_argument", () =>
    scrubLogText("text", null, { maxInputChars: 8, onLimitExceeded: "bogus" }),
  );
  refused("invalid_argument", () =>
    scrubLogText("text", null, { maxInputChars: 8, overflowReplacement: "***" }),
  );
  refused("argument_not_utf8", () =>
    scrubLogText("text", null, { maxInputChars: 8, onLimitExceeded: "redact", overflowReplacement: "\ud800" }),
  );
  // The replacement ceiling is UTF-8 bytes and is still validated by the
  // empty-text call made before an oversized input is answered locally.
  const atByteBudget = "é".repeat(32 * 1024);
  assert.equal(
    scrubLogText("text", null, {
      maxInputChars: 1,
      onLimitExceeded: "redact",
      overflowReplacement: atByteBudget,
    }),
    atByteBudget,
  );
  refused("invalid_argument", () =>
    scrubLogText(huge, null, {
      maxInputChars: 1,
      onLimitExceeded: "redact",
      overflowReplacement: `${atByteBudget}é`,
    }),
  );
  // An unusable cap is the module's own invalid_argument, and an invalid rule
  // selection is reported ahead of the cap rather than hidden behind it.
  for (const maxInputChars of [-1, 1.5, 2 ** 32, Number.NaN]) {
    refused("invalid_argument", () => scrubLogText("text", null, { maxInputChars }));
  }
  refused("invalid_rule", () =>
    scrubLogText(huge, ["__nope__"], { maxInputChars: 1 }),
  );
  refused("invalid_rule", () =>
    scrubSecretsReport(huge, ["__nope__"], null, { maxInputChars: 1 }),
  );
  refused("invalid_rule", () =>
    scrubPii(huge, null, null, ["__nope__"], { maxInputChars: 1 }),
  );
  refused("invalid_rule", () =>
    scrubPiiReport(huge, null, null, ["__nope__"], { maxInputChars: 1 }),
  );
  refused("invalid_argument", () =>
    scrubLogText(huge, null, { maxInputChars: 1, onLimitExceeded: "bogus" }),
  );
});

test("every scrubber rejects an invalid numeric cap", () => {
  const calls = [
    () => scrubLogText("text", null, { maxInputChars: -1 }),
    () => scrubSecrets("text", null, null, { maxInputChars: -1 }),
    () => scrubSecretsReport("text", null, null, { maxInputChars: -1 }),
    () => scrubPii("text", null, null, null, { maxInputChars: -1 }),
    () => scrubPiiReport("text", null, null, null, { maxInputChars: -1 }),
  ];
  for (const call of calls) {
    const error = refused("invalid_argument", call);
    assert.match(error.message, /max_input_chars/);
  }
});

test("rule and family errors precede an invalid numeric cap", () => {
  // Numeric validation is a limit-option concern, not an argument-type concern: a
  // caller with two configuration mistakes must still see the rule selection first.
  const calls = [
    () => scrubLogText("text", ["__nope__"], { maxInputChars: -1 }),
    () => scrubSecrets("text", ["__nope__"], null, { maxInputChars: -1 }),
    () => scrubSecretsReport("text", ["__nope__"], null, { maxInputChars: -1 }),
    () => scrubPii("text", ["__nope__"], null, null, { maxInputChars: -1 }),
    () => scrubPiiReport("text", ["__nope__"], null, null, { maxInputChars: -1 }),
  ];
  for (const call of calls) {
    refused("invalid_rule", call);
  }
  refused("invalid_rule", () =>
    scrubPii("text", null, null, ["__nope__"], { maxInputChars: -1 }),
  );
  refused("invalid_rule", () =>
    scrubPiiReport("text", null, null, ["__nope__"], { maxInputChars: -1 }),
  );
});

test("an oversized text is refused without copying it into WASM", () => {
  const MiB = 1024 * 1024;
  // Sized to dwarf the module's own growth while keeping the uncapped control
  // (a full multi-round chain over the whole text) cheap enough to run per test.
  const huge = "a".repeat(8 * MiB);
  const before = process.memoryUsage();
  refused("input_limit_exceeded", () => scrubLogText(huge, null, { maxInputChars: 8 }));
  refused("input_limit_exceeded", () => scrubSecrets(huge, null, null, { maxInputChars: 8 }));
  refused("input_limit_exceeded", () => scrubPii(huge, null, null, null, { maxInputChars: 8 }));
  refused("input_limit_exceeded", () =>
    scrubSecretsReport(huge, null, null, { maxInputChars: 8 }),
  );
  assert.equal(scrubLogText(huge, null, { maxInputChars: 8, onLimitExceeded: "redact" }), "***");
  const after = process.memoryUsage();
  assert.ok(
    after.external - before.external < 8 * MiB,
    `pre-WASM short-circuit grew external memory by ${((after.external - before.external) / MiB).toFixed(1)} MiB`,
  );

  // Positive control: the same string with no cap crosses into the module.
  const controlBefore = process.memoryUsage();
  assert.equal(scrubLogText(huge).length, huge.length);
  assert.ok(
    process.memoryUsage().external - controlBefore.external >= 8 * MiB,
    "expected the uncapped call to copy the text into WASM",
  );
});

test("the JS pre-copy cap stays in lockstep with the raw WASM module", () => {
  const rawModule = createRequire(import.meta.url)("../dist/pkg/tors_wasm.cjs");
  const rawCode = (call) => {
    try {
      call();
    } catch (thrown) {
      assert.equal(typeof thrown, "string");
      return JSON.parse(thrown).code;
    }
    return assert.fail("expected raw WASM call to throw");
  };

  const text = `secret ${AWS_KEY}`;
  const limit = 8;
  const cases = [
    [
      "scrubLogText",
      (limits) => scrubLogText(text, null, limits),
      (action) => rawModule.scrub_log_text_with_limit(text, null, limit, action, null),
    ],
    [
      "scrubPii",
      (limits) => scrubPii(text, null, null, null, limits),
      (action) => rawModule.scrub_pii_with_limit(text, null, null, null, limit, action, null),
    ],
    [
      "scrubSecrets",
      (limits) => scrubSecrets(text, null, null, limits),
      (action) => rawModule.scrub_secrets_with_limit(text, null, null, limit, action, null),
    ],
  ];

  for (const [name, wrapped, raw] of cases) {
    const rawRedacted = raw("redact");
    assert.equal(rawRedacted, "***", `${name} raw default redact replacement`);
    assert.equal(
      wrapped({ maxInputChars: limit, onLimitExceeded: "redact" }),
      rawRedacted,
      `${name} wrapper matches raw redact replacement`,
    );

    const wrappedError = refused("input_limit_exceeded", () =>
      wrapped({ maxInputChars: limit }),
    );
    assert.equal(
      wrappedError.message,
      `text is longer than maxInputChars (${limit})`,
      `${name} pre-copy throw message`,
    );
    assert.equal(
      wrappedError.code,
      rawCode(() => raw("throw")),
      `${name} wrapper matches raw throw error code`,
    );
  }
});

test("anchor handoffs and repr containers fail closed at the JS boundary", () => {
  const cases = [
    [
      "x-api-key: Authorization: Bearer abc sk_live_S3CRETMARK",
      LOG_RULES_ALL,
      "x-api-key: ***",
    ],
    [
      "x-api-key: Authorization: Bearer , sk_live_S3CRETMARK",
      LOG_RULES_ALL,
      "x-api-key: Authorization: Bearer ***",
    ],
    [
      "x-api-key: Authorization: Bearer abc, sk_live_S3CRETMARK",
      LOG_RULES_ALL,
      "x-api-key: ***",
    ],
    [
      '{"hdr": "Cookie:\\"sid=secret123\\""}',
      ["cookie_headers"],
      '{"hdr": "Cookie:***"}',
    ],
    [
      '["access_token=\\"ZK9SECRET\\"", {"next": "safe"}]',
      LOG_RULES_ALL,
      '["access_token=\\"***\\"", {"next": "safe"}]',
    ],
    [
      '["x-api-key: Authorization: Bearer tok1", 3]',
      ["api_key_headers", "auth_headers_strict"],
      '["x-api-key: Authorization: Bearer ***", 3]',
    ],
    [
      '["Authorization: foo\\\\", {"": null}]',
      ["auth_headers_strict"],
      '["Authorization: ***", {"": null}]',
    ],
    [
      '["Authorization: foo\\\\", {":": null}]',
      ["auth_headers_strict"],
      '["Authorization: ***", {":": null}]',
    ],
    [
      '["Authorization: foo\\\\", {"": {"\\\\": null}}]',
      ["auth_headers_strict"],
      '["Authorization: ***", {"": {"\\\\": null}}]',
    ],
    [
      '["x-api-key: access_token=\\"tok1\\"",3]',
      LOG_RULES_ALL,
      '["x-api-key: access_token=\\"***\\"",3]',
    ],
    [
      '["Authorization: x-api-key: tok1","safe"]',
      LOG_RULES_ALL,
      '["Authorization: x-api-key: ***","safe"]',
    ],
    [
      '["x-api-key: Authorization: Bearer tok1",{"next":["safe",{"a":1}]}]',
      ["api_key_headers", "auth_headers_strict"],
      '["x-api-key: Authorization: Bearer ***",{"next":["safe",{"a":1}]}]',
    ],
    [
      String.raw`x-api-key: access_token="tok1\", 3}SECRET2`,
      LOG_RULES_ALL,
      'x-api-key: access_token="***',
    ],
    [
      String.raw`x-api-key: access_token="tok1\", true]',SECRET2`,
      LOG_RULES_ALL,
      'x-api-key: access_token="***',
    ],
    [
      'access_token=\\"a\\", "\u0001SECRET2"',
      ["oauth_tokens"],
      'access_token=\\"***"',
    ],
    [
      'access_token=\\"a\\", "bad\tSECRET2": true',
      ["oauth_tokens"],
      'access_token=\\"***',
    ],
    [
      'access_token=\\"a\\", "bad\\qSECRET2"',
      ["oauth_tokens"],
      'access_token=\\"***"',
    ],
    [
      String.raw`x-api-key: access_token=\"tok1\", refresh_token=tok2`,
      ["api_key_headers", "oauth_tokens"],
      String.raw`x-api-key: access_token=\"***\", refresh_token=***`,
    ],
    [
      String.raw`access_token=\\"tok1\\"|refresh_token=tok2`,
      ["oauth_tokens"],
      'access_token=***|refresh_token=***',
    ],
    [
      'x-api-key: access_token=tok status=200, c="raw-secret"',
      LOG_RULES_ALL,
      "x-api-key: ***",
    ],
    [
      'x-api-key: Authorization: Bearer tok, status=200, c="raw-secret"',
      LOG_RULES_ALL,
      "x-api-key: ***",
    ],
    [
      'Authorization: access_token=tok status=200, c="raw-secret"',
      LOG_RULES_ALL,
      "Authorization: ***",
    ],
    [
      "x-api-key: access_token=tok, status=200, next=1 refresh_token=tok2",
      ["api_key_headers", "oauth_tokens"],
      "x-api-key: access_token=***, status=200, next=1 refresh_token=***",
    ],
  ];
  for (const [text, rules, expected] of cases) {
    const out = scrubLogText(text, rules);
    assert.equal(out, expected, text);
    assert.equal(scrubLogText(out, rules), out, `${text} fixed point`);
    assert.equal(out.includes("S3CRETMARK"), false);
    assert.equal(out.includes("secret123"), false);
    assert.equal(out.includes("ZK9SECRET"), false);
    assert.equal(out.includes("tok1"), false);
    assert.equal(out.includes("foo"), false);
    assert.equal(out.includes("SECRET2"), false);
    assert.equal(out.includes("raw-secret"), false);
  }

  const adjacent = "'Authorization: Bearer 'Authorization: Bearer 'ab1234";
  withHandle(CompiledRedactor.fromRules([Rule.builtin("family", "log:all")]), (preset) => {
    withHandle(
      CompiledRedactor.fromRules(LOG_RULES_ALL.map((name) => Rule.builtin(name, `log:${name}`))),
      (expanded) => {
        const out = preset.scrub(adjacent);
        assert.equal(out, expanded.scrub(adjacent));
        assert.equal(out.includes("ab1234"), false);
        assert.equal(preset.scrub(out), out, "the fused preset reaches a fixed point");
        assert.equal(expanded.scrub(out), out, "the expanded builtins reach a fixed point");
      },
    );
  });
});

test("strict auth punctuation, container brackets, and empty quotes fail closed at the JS boundary", () => {
  const strict = ["auth_headers_strict"];
  const keys = ["api_key_headers"];
  const cases = [
    // Colon-glued ampersands, query equals fields, and spaced fields.
    ["Authorization: &mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: &next=1", strict, "Authorization: ***"],
    ["Authorization: Bearer &mac=TOPSECRET123", strict, "Authorization: Bearer ***"],
    ["Authorization: CustomScheme &mac=TOPSECRET123", strict, "Authorization: ***"],
    ["x-api-key: &mac=TOPSECRET123", keys, "x-api-key: ***"],
    ["Authorization: &mac=TOPSECRET123&next=1", strict, "Authorization: ***&next=1"],
    ["Authorization: &mac=TOPSECRET123 status=200", strict, "Authorization: *** status=200"],
    ["Authorization: &&mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: &;mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: )&mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: ,&mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: , &mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: ; &mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: ; TOPSECRET123", strict, "Authorization: ***"],
    ["authorization=; TOPSECRET123", strict, "authorization=***"],
    ["x-api-key: , &mac=TOPSECRET123", keys, "x-api-key: ***"],
    ["Authorization: Bearer ,&mac=TOPSECRET123", strict, "Authorization: Bearer ***"],
    ["Authorization: && status=200", strict, "Authorization: ***"],
    ["Authorization: \"\"&mac=TOPSECRET123", strict, "Authorization: ***"],
    ["x-api-key: \"\"&mac=TOPSECRET123", keys, "x-api-key: ***"],
    ["Authorization: Bearer \"\"&mac=TOPSECRET123", strict, "Authorization: Bearer ***"],
    ["Authorization: & status=200", strict, "Authorization: & status=200"],
    ["Authorization: & next=1", strict, "Authorization: & next=1"],
    ["Authorization: \"\"& status=200", strict, "Authorization: \"\"& status=200"],
    ["authorization=&next=1", strict, "authorization=&next=1"],
    ["authorization=&mac=TOPSECRET123", strict, "authorization=&mac=TOPSECRET123"],
    ["authorization=&verbose", strict, "authorization=&verbose"],
    ["Authorization=\"\"&next=1", strict, "Authorization=\"\"&next=1"],
    ["Authorization: opaque_tok&next=1", strict, "Authorization: ***&next=1"],
    ["x-api-key: k1,&status=200", keys, "x-api-key: ***,&status=200"],
    ["Authorization: Bearer Token &next=1", strict, "Authorization: Bearer *** &next=1"],
    ["Authorization: Bearer Token &mac=TOPSECRET123", strict, "Authorization: Bearer *** &mac=TOPSECRET123"],
    ["Authorization: *** &mac=TOPSECRET123", strict, "Authorization: *** &mac=TOPSECRET123"],
    ["x-api-key: ;&next=1", keys, "x-api-key: ***&next=1"],
    ["x-api-key: :&next=1", keys, "x-api-key: ***&next=1"],
    ["Authorization: Bearer :&next=1", strict, "Authorization: Bearer ***&next=1"],
    ["Authorization: ;&mac=TOPSECRET123", strict, "Authorization: ***&mac=TOPSECRET123"],
    ["x-api-key: ;&mac=TOPSECRET123", keys, "x-api-key: ***&mac=TOPSECRET123"],
    ["Authorization: Bearer ;&mac=TOPSECRET123", strict, "Authorization: Bearer ***&mac=TOPSECRET123"],

    // Structural container matching, orphan closers, and excess closers.
    ["Proxy-Authorization: ] mac=TOPSECRET123", strict, "Proxy-Authorization: ***"],
    ["Proxy-Authorization: ] status=200", strict, "Proxy-Authorization: ***"],
    ["Proxy-Authorization: ] mac=TOPSECRET123 status=200", strict, "Proxy-Authorization: *** status=200"],
    ["Authorization: ) mac=TOPSECRET123", strict, "Authorization: ***"],
    ["x-api-key: ] mac=TOPSECRET123", keys, "x-api-key: ***"],
    ["Authorization: Bearer ] mac=TOPSECRET123", strict, "Authorization: Bearer ***"],
    ["Authorization: CustomScheme ] mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: , ] mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: ; ] mac=TOPSECRET123", strict, "Authorization: ***"],
    ["Authorization: Bearer ; ] mac=TOPSECRET123", strict, "Authorization: Bearer ***"],
    ["[2026-12-18] Proxy-Authorization: ] mac=TOPSECRET123", strict, "[2026-12-18] Proxy-Authorization: ***"],
    ["error=\"expected [\" Proxy-Authorization: ] mac=TOPSECRET123", strict, "error=\"expected [\" Proxy-Authorization: ***"],
    ["{\"note\": \"[\"} Authorization: ] mac=TOPSECRET123", strict, "{\"note\": \"[\"} Authorization: ***"],
    ["{\"msg\": \"error=\\\"expected [\\\" Proxy-Authorization: ] mac=TOPSECRET123\"}", strict, "{\"msg\": \"error=\\\"expected [\\\" Proxy-Authorization: ***\"}"],
    ["path=/api/v1/[bad Proxy-Authorization: ] mac=TOPSECRET123", strict, "path=/api/v1/[bad Proxy-Authorization: ***"],
    ["if a < b then Authorization: > mac=TOPSECRET123", strict, "if a < b then Authorization: ***"],
    ["if a < b, Proxy-Authorization: > mac=TOPSECRET123", strict, "if a < b, Proxy-Authorization: ***"],
    ["note=(unclosed prose, Authorization: ) mac=TOPSECRET123", strict, "note=(unclosed prose, Authorization: ***"],
    ["log=[warn; Proxy-Authorization: ] mac=TOPSECRET123", strict, "log=[warn; Proxy-Authorization: ***"],
    ["log=[(ok); Proxy-Authorization: ] mac=TOPSECRET123", strict, "log=[(ok); Proxy-Authorization: ***"],
    ["(Authorization: )) status=200", strict, "(Authorization: ***"],
    ["(Authorization: )) mac=TOPSECRET123", strict, "(Authorization: ***"],
    ["Error(failed Authorization: ) status=200", strict, "Error(failed Authorization: ***"],
    ["(Authorization: ) status=200", strict, "(Authorization: ) status=200"],
    ["[Proxy-Authorization: ] status=200", strict, "[Proxy-Authorization: ] status=200"],
    ["[Proxy-Authorization: ] mac=TOPSECRET123", strict, "[Proxy-Authorization: ] mac=TOPSECRET123"],
    ["{Authorization: } status=200", strict, "{Authorization: } status=200"],
    ["<Authorization: > status=200", strict, "<Authorization: > status=200"],
    ["headers={Authorization: } status=200", strict, "headers={Authorization: } status=200"],
    ["((x-api-key: )) status=200", keys, "((x-api-key: )) status=200"],
    ["[(Authorization: )] status=200", strict, "[(Authorization: )] status=200"],
    ["can't (Authorization: ) status=200", strict, "can't (Authorization: ) status=200"],
    ['{"msg": "(Authorization: ) status=200"}', strict, '{"msg": "(Authorization: ) status=200"}'],
    ["[(Authorization: Bearer ), (x-api-key: )] status=200", LOG_RULES_ALL, "[(Authorization: Bearer ), (x-api-key: )] status=200"],
    ["[(Authorization: Bearer secret), (x-api-key: )] status=200", LOG_RULES_ALL, "[(Authorization: Bearer ***), (x-api-key: )] status=200"],
    ["[(Authorization: Bearer ), (x-api-key: )] trailing", LOG_RULES_ALL, "[(Authorization: Bearer ), (x-api-key: ***"],
    ["(Authorization: ))", strict, "(Authorization: ))"],
    ["Proxy-Authorization: ]", strict, "Proxy-Authorization: ]"],
    ["Error(failed Authorization: )", strict, "Error(failed Authorization: )"],
    ["Authorization: Bearer Token ] status=200", strict, "Authorization: Bearer *** ] status=200"],
    ["(Authorization: ) Cookie: sid=1", strict, "(Authorization: ***"],
    ["(Authorization: ) Cookie: sid=1", LOG_RULES_ALL, "(Authorization: ) Cookie: ***"],

    // Known-scheme leading commas and initial semicolons.
    ["Authorization: Bearer , TOPSECRET123", strict, "Authorization: Bearer ***"],
    ["Authorization: Bearer , TOPSECRET123 status=200", strict, "Authorization: Bearer *** status=200"],
    ["Authorization: Bearer ,", strict, "Authorization: Bearer ,"],
    ["Authorization: Bearer , )", strict, "Authorization: Bearer , )"],
    ["Authorization: Bearer , next=1", strict, "Authorization: Bearer , next=1"],
    ["Authorization: Bearer Token , TOPSECRET123", strict, "Authorization: Bearer ***, TOPSECRET123"],
    ["Authorization: ; status=200", strict, "Authorization: ; status=200"],
    ['x-api-key: , "k2"', keys, 'x-api-key: ***'],
    ['x-api-key: , \\"k2\\"', keys, 'x-api-key: ***'],
    ["Authorization: Bearer Token ; TOPSECRET123", strict, "Authorization: Bearer ***"],
    ["Authorization: *** ; TOPSECRET123", strict, "Authorization: *** ***"],
    ["Authorization: Bearer , &SECRETMARK42", strict, "Authorization: Bearer ***"],
    ["Authorization: ;;", strict, "Authorization: ;;"],
    ["x-api-key: ;;", keys, "x-api-key: ;;"],
    ["Authorization: ;, status=200", strict, "Authorization: ;, status=200"],
    ["Authorization: ; ] mac=TOPSECRET123", strict, "Authorization: ***"],

    // Wrapper-quoted empty quotes and closer-led empty-quote tails.
    ['{"msg": "Authorization: ""Zq9SecretMarker"}', strict, '{"msg": "Authorization: ***"}'],
    ['{"msg": "Authorization: ""Zq9SecretMarker", "next": "safe"}', strict, '{"msg": "Authorization: ***", "next": "safe"}'],
    ['curl -H "Authorization: ""Zq9SecretMarker"', strict, 'curl -H "Authorization: ***"'],
    ["curl -H 'Authorization: ''Zq9SecretMarker'", strict, "curl -H 'Authorization: ***'"],
    ['{"msg": "x-api-key: ""Zq9SecretMarker"}', keys, '{"msg": "x-api-key: ***"}'],
    ['{"msg": "Authorization: ""&mac=TOPSECRET123"}', strict, '{"msg": "Authorization: ***"}'],
    ['{"msg": "Authorization: Bearer ""Zq9SecretMarker"}', strict, '{"msg": "Authorization: Bearer ***"}'],
    ['{"msg": "Authorization: Bearer ""&mac=TOPSECRET123"}', strict, '{"msg": "Authorization: Bearer ***"}'],
    ['{"msg": "Authorization: "}', strict, '{"msg": "Authorization: "}'],
    ['{"msg": "Authorization: ", "next": "safe"}', strict, '{"msg": "Authorization: ", "next": "safe"}'],
    ['{"msg": "Authorization: ""}', strict, '{"msg": "Authorization: ""}'],
    ['{"msg": "Authorization: Bearer "}', strict, '{"msg": "Authorization: Bearer "}'],
    ['Authorization: ) "" TOPSECRET123', strict, "Authorization: ***"],
    ['x-api-key: ) "" TOPSECRET123', keys, "x-api-key: ***"],
    ['Authorization: Bearer ) "" TOPSECRET123', strict, "Authorization: Bearer ***"],
    ['Authorization: ) "" status=200', strict, "Authorization: ***"],
    ['Authorization: ) "" mac=TOPSECRET123', strict, "Authorization: ***"],
    ['x-api-key: ) "" status=200', keys, "x-api-key: ***"],
    ['x-api-key: ) "" mac=TOPSECRET123', keys, "x-api-key: ***"],
    ['Authorization: *** "" TOPSECRET123', strict, "Authorization: *** ***"],
    ['x-api-key: *** "" TOPSECRET123', keys, "x-api-key: *** ***"],
    ['Authorization: CustomScheme "" TOPSECRET123', strict, "Authorization: ***"],
    ['(Authorization: ) "" status=200', strict, '(Authorization: ) "" status=200'],
    ['Authorization: ) ""', strict, 'Authorization: ) ""'],
    ['Authorization: *** "" status=200', strict, 'Authorization: *** "" status=200'],
    ['Authorization: "" TOPSECRET123', strict, 'Authorization: "" TOPSECRET123'],
    ['Authorization: Bearer "" db prose', strict, 'Authorization: Bearer "" db prose'],
    ['Authorization: Bearer \\"\\" db prose', strict, 'Authorization: Bearer \\"\\" db prose'],
    ['Authorization: Bearer Token \\"\\" db prose', strict, 'Authorization: Bearer *** \\"\\" db prose'],
    ['Authorization: x-api-key: "" sk_live_S3CRETMARK', strict, "Authorization: ***"],

    // Monotonicity from the strict lanes to the all preset.
    ["Authorization: Bearer &mac=TOPSECRET123", LOG_RULES_ALL, "Authorization: Bearer ***"],
    ["Authorization: Bearer , TOPSECRET123", LOG_RULES_ALL, "Authorization: Bearer ***"],
    ["Authorization: ; TOPSECRET123", LOG_RULES_ALL, "Authorization: ***"],
    ["authorization=; TOPSECRET123", LOG_RULES_ALL, "authorization=***"],
    ['{"msg": "Authorization: Bearer ""Zq9SecretMarker"}', LOG_RULES_ALL, '{"msg": "Authorization: Bearer ***"}'],
  ];

  for (const [text, rules, expected] of cases) {
    const out = scrubLogText(text, rules);
    assert.equal(out, expected, `${text} under ${JSON.stringify(rules)}`);
    assert.equal(scrubLogText(out, rules), out, `${text} fixed point`);
    for (const marker of ["TOPSECRET123", "Zq9SecretMarker", "SECRETMARK42", "sk_live_S3CRETMARK"]) {
      if (!expected.includes(marker)) {
        assert.equal(out.includes(marker), false, `${marker} leaked in ${out}`);
      }
    }
  }

  for (const scheme of AUTH_HEADER_SCHEMES) {
    const text = `Authorization: ${scheme} , TOPSECRET123`;
    const expected = `Authorization: ${scheme} ***`;
    for (const rules of [strict, LOG_RULES_ALL]) {
      assertMasks(rules, text, expected);
    }
  }
});

test("standalone strict and API-key lanes mask the closer-pair shapes", () => {
  const strict = ["auth_headers_strict"];
  const keys = ["api_key_headers"];
  const cases = [
    ["Authorization: Digest &&Zq9SecretMarker", strict, "Authorization: Digest ***"],
    ["Authorization: Hawk &:Zq9SecretMarker", strict, "Authorization: Hawk ***"],
    ["Authorization: AWS4-HMAC-SHA256 &;Zq9SecretMarker", strict, "Authorization: AWS4-HMAC-SHA256 ***"],
    ["Authorization: Digest ))Zq9SecretMarker", strict, "Authorization: Digest ***"],
    ["Authorization: CustomScheme &&Zq9SecretMarker", strict, "Authorization: ***"],
    ["Authorization: &&Zq9SecretMarker", strict, "Authorization: ***"],
    ["x-api-key: &&Zq9SecretMarker", keys, "x-api-key: ***"],
    ["x-api-key: ))Zq9SecretMarker", keys, "x-api-key: ***"],
  ];
  for (const [text, rules, expected] of cases) {
    const out = scrubLogText(text, rules);
    assert.equal(out, expected, text);
    assert.equal(scrubLogText(out, rules), out, `${text} fixed point`);
    assert.equal(out.includes("Zq9SecretMarker"), false, `${text} leaked`);
  }
});

test("foldWithOffsets and unfoldSpans agree with the cross-surface parity fixture", () => {
  const fixture = JSON.parse(
    readFileSync(new URL("../../../tests/fold_parity.json", import.meta.url), "utf8"),
  );
  assert.ok(fixture.cases.length > 0, "the fixture has fold cases");
  for (const entry of fixture.cases) {
    const options = { mode: entry.mode };
    if (entry.casefold) {
      options.casefold = true;
    }
    if (entry.collapse_whitespace) {
      options.collapseWhitespace = true;
    }
    if (entry.fold_typographic) {
      options.foldTypographic = true;
    }
    const folded = foldWithOffsets(entry.text, options);
    assert.equal(folded.text, entry.folded, entry.name);
    assert.equal(folded.utf16Length, entry.utf16_length, entry.name);
    assert.deepEqual(folded.origins, entry.utf16_origins, entry.name);
    assert.deepEqual(folded.originEnds ?? null, entry.utf16_origin_ends, entry.name);
    for (const [index, span] of entry.unfold.entries()) {
      const [mapped] = unfoldSpans(folded, [span.folded_utf16]);
      assert.deepEqual(mapped, span.source_utf16, `${entry.name}[${index}]`);
      assert.equal(
        entry.text.slice(mapped[0], mapped[1]),
        span.slice,
        `${entry.name}[${index}] slice`,
      );
    }
  }
});
