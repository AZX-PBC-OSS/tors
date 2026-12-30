# `@azx-pbc/tors`

Redaction, secret and PII scrubbing, and evasion-resistant folding for Node and
Bun. This is the WebAssembly binding of
[`tors-core`](https://github.com/AZX-PBC-OSS/tors), with the same rules and
digests as the Python `tors` package and UTF-16 offsets for JavaScript.

## Install

```sh
npm install @azx-pbc/tors
```

Requires Node `>=22` or Bun `>=1.2`. The package has zero runtime dependencies
and loads its compiled module lazily: importing it, reading `VERSION`, or
reading a preset constant instantiates no WebAssembly.

## Quick start

```ts
import {
  scrubLogText,
  scrubSecrets,
  scrubSecretsReport,
  scrubPii,
  PII_RULES_STRUCTURED,
} from "@azx-pbc/tors";

scrubLogText("GET /login?password=hunter2"); // "GET /login?password=***"
scrubSecrets("AKIAIOSFODNN7EXAMPLE");        // "AKIA~d46f248e6407"
scrubPii("george@example.com");              // "@example.com~3efaacf93a33"

const report = scrubSecretsReport("🔐 AKIAIOSFODNN7EXAMPLE");
report.text;     // "🔐 AKIA~d46f248e6407"
report.redacted; // { aws_access_key: 1 }
report.spans[0]; // { type: "aws_access_key", start: 3, end: 23 }

scrubLogText("Authorization: opaque_tok", ["auth_headers_strict"]);
// "Authorization: ***"
scrubLogText("x-api-key: sk-live-1", ["api_key_headers"]);
// "x-api-key: ***"
scrubPii("4111111111111111", PII_RULES_STRUCTURED);
// "cc~3be2868c8a98"
```

`scrubLogText` returns the stable, fully redacted value in one call. The core
repeats the whole rule chain until a round leaves the text unchanged, so a
cross-rule interaction such as `scrubLogText("x://u:p&pwd=a/b&x@h")` returns
`"x://u:***@h"` immediately. The `"default"` and `"all"` presets, explicit rule
arrays, and the exported constants (`LOG_RULES_DEFAULT`, `LOG_RULES_ALL`,
`AUTH_HEADER_SCHEMES`, `SECRET_RULES_DEFAULT`, `SECRET_RULES_ALL`,
`PII_RULES_DEFAULT`, `PII_RULES_STRUCTURED`, `PII_RULES_ALL`) all select the
same closed rule sets as the Python package.

A secret scrubs to a correlation token that keeps the rule's head and adds a
salted digest, so occurrences stay linked without exposing the secret. Pass
`salt` to change the digest's domain separation. `scrubSecretsReport` and
`scrubPiiReport` return the redacted text, what fired, and spans. Structured
PII families (cards, IBANs, SSNs, IPv4) are opt-in through
`PII_RULES_STRUCTURED` (or the `pii:structured` builtin preset when compiling
rules).

The rule grammars, lane choices, precedence, and disclosed residuals are
documented once in the
[API reference](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md):
see
[`tors.scrub_log_text`](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md#torsscrub_log_text),
[`tors.scrub_secrets`](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md#torsscrub_secrets),
and
[`tors.scrub_pii`](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md#torsscrub_pii).

## UTF-16 offsets

Every reported span is a UTF-16 code-unit offset, matching
`String.prototype.slice`, including astral characters that take two code units:

```ts
const text = "🔐 AKIAIOSFODNN7EXAMPLE";
const [span] = scrubSecretsReport(text).spans;
text.slice(span.start, span.end); // "AKIAIOSFODNN7EXAMPLE"
```

Text arguments are total over lone surrogates. Config arguments (`mode`, `salt`,
rule and family names, spec documents, `folded.text`) must be well-formed UTF-16
and refuse a lone surrogate with `argument_not_utf8`.

## Compiled rules and disposal

Compile rules once with `CompiledRedactor` or `CompiledKeyMatcher`, then release
the WebAssembly handle explicitly. Use `free()` in `finally` on Node 22, or
`using` on Node 24+ and Bun:

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const redactor = CompiledRedactor.fromRules([Rule.url("link")]);
try {
  redactor.scrub("GET https://example.com/a then http://other.test/x");
  // "GET *** then ***"
} finally {
  redactor.free();
}
```

A double `free()` is a no-op. Calling a released handle throws
`TorsError("handle_disposed")`. `@azx-pbc/tors/builders` and the preset
constants load without WebAssembly, so rule documents can be assembled for
another runtime.

## Runtimes and bundling

The module runs on Node and Bun and resolves the unsupported-runtime stub in
browser, Edge, and service-worker builds, where importing the package throws
`TorsError("unsupported_runtime")`. Keep the package external in server bundles
so `dist/pkg/` travels beside it:
`serverExternalPackages: ["@azx-pbc/tors"]` in Next.js,
`external: ["@azx-pbc/tors"]` in esbuild and Bun, or
`ssr: { external: ["@azx-pbc/tors"] }` in Vite. An inlined build fails with
`wasm_unavailable` and names the fix in the message.

Every failure is a `TorsError` with a stable `code`. Match on `code`, not on
the message.

## Building from a source checkout

```sh
wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release
npm --prefix tors-wasm/js ci
npm --prefix tors-wasm/js run build
npm --prefix tors-wasm/js test
```

## Documentation

- [Node and Bun (WebAssembly) reference](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/wasm.md):
  full API, folding, sensitive keys, error codes, UTF-16 and lone-surrogate
  semantics, disposal, bundling, and dependency discipline.
- [API reference](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md):
  scrub rule grammars, presets, precedence, disclosed residuals, and the shared
  compiled-redactor specification.
- [Security policy](https://github.com/AZX-PBC-OSS/tors/blob/main/SECURITY.md):
  vulnerability reporting and the security scope.
