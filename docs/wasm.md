# Node and Bun (WebAssembly)

tors's redaction, secret/PII scrubbing, and evasion-resistant folding cores are
OS-free Rust, so they also compile to WebAssembly and ship as the npm package
**`@azx-pbc/tors`** (source: `tors-wasm/`) for Node (>= 22) and Bun (>= 1.2).
The rule grammar, the preset rule sets, the replacement digests, and the error
semantics are the Python package's; the wire format is the exact JSON rule
schema Python's `CompiledRedactor` takes, so a spec written for one service is
portable to the other unchanged. Every offset is a **UTF-16 code-unit** offset,
the unit a JavaScript string indexes with, so `slice` is always exact.

The scrub rule grammars, preset rule sets, precedence, and disclosed residuals
have one canonical home in [the API reference](api.md): see
[`tors.scrub_log_text`](api.md#torsscrub_log_text),
[`tors.scrub_secrets`](api.md#torsscrub_secrets), and
[`tors.scrub_pii`](api.md#torsscrub_pii). This page documents the Node and Bun
API surface, the UTF-16 semantics, disposal, error codes, and bundling.

## Install and build

```sh
npm install @azx-pbc/tors
```

The package has zero runtime dependencies and loads its compiled module lazily:
importing it, reading `VERSION`, or reading a preset constant instantiates no
WebAssembly. Building from a checkout:

```sh
wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release
npm --prefix tors-wasm/js ci
npm --prefix tors-wasm/js run build
```

## Built-in scrubbers

Three one-call scrubbers expose the Python surface's grammar sets:
`scrubLogText` for the credential material a log line carries (auth headers,
URLs, connection strings), `scrubSecrets` for vendor secrets (AWS keys,
provider tokens, PEM keys), and `scrubPii` for contacts and credential keys:

```ts
import { scrubLogText, scrubSecrets, scrubPii } from "@azx-pbc/tors";

scrubLogText("GET /login?password=hunter2"); // "GET /login?password=***"
scrubSecrets("AKIAIOSFODNN7EXAMPLE");        // "AKIA~d46f248e6407"
scrubPii("george@example.com");              // "@example.com~3efaacf93a33"
```

`scrubLogText` returns the stable, fully redacted value in one call: the core
repeats the whole rule chain until a round leaves the text unchanged (at most
32 rounds), so a cross-rule interaction such as
`scrubLogText("x://u:p&pwd=a/b&x@h")` returns `"x://u:***@h"`
immediately, and the result never needs reapplying. A value still changing at
the cap fails closed to `"***"` rather than leaving a partly redacted string.
Every selection converges the same way (the `"default"` and `"all"` presets as
well as an explicit rule array), and the same Rust core backs the Python
surface, so both inherit that contract.

A secret scrubs to a correlation token: the rule's head (`AKIA~…`) plus a
salted digest, so occurrences of the same secret stay linked across lines
without the secret itself leaving the process. Pass `salt` to change the
digest's domain separation. `scrubSecrets` and `scrubPii` have `…Report` twins
that also return what fired and where:

```ts
import { scrubSecretsReport } from "@azx-pbc/tors";

const report = scrubSecretsReport("🔐 AKIAIOSFODNN7EXAMPLE");
report.text;     // "🔐 AKIA~d46f248e6407"
report.redacted; // { aws_access_key: 1 }
report.spans[0]; // { type: "aws_access_key", start: 3, end: 23 }
```

`scrubPii`'s structured identifiers (card numbers, IBANs, SSNs, IPv4) are
opt-in, so a caller redacting card or SSN text passes a selection that names
them; the `scrubPiiReport` twin additionally reports what a narrowed family
selection skipped. `scrubLogText` and `scrubSecrets` take the preset words
`"default"` and `"all"`, an explicit array, or the exported constants;
`scrubPii` takes an array or a constant:

```ts
import { PII_RULES_STRUCTURED, scrubLogText, scrubPii } from "@azx-pbc/tors";

scrubLogText(line, "default");        // the default preset
scrubLogText(line, "all");            // adds the nine opt-in lanes
scrubLogText(line, ["uri_query_creds"]);
scrubPii(text, PII_RULES_STRUCTURED); // card numbers, IBANs, SSNs, IPv4
```

The nine opt-in log lanes stay off by default and are selected by name,
`"all"`, or `LOG_RULES_ALL`: `pem_key_truncated`, `uri_userinfo_full`,
`bare_bearer`, `bare_bearer_strict`, `uri_query_creds_bare`,
`auth_headers_extended`, `auth_headers_strict`, `api_key_headers`, and
`uri_userinfo_passwordless`. Their precise lexical boundaries, fail-closed
shapes, and disclosed residuals are specified in
[`tors.scrub_log_text`](api.md#torsscrub_log_text); every lane is also
available as a compiled `log:<name>` builtin.

```ts
scrubLogText("connect postgres://worker@db.internal:5432/prod", ["uri_userinfo_full"]);
// "connect postgres://***@db.internal:5432/prod"
scrubLogText("retry with Bearer status-secret", ["bare_bearer"]);
// "retry with Bearer ***"
scrubLogText("key=x", ["uri_query_creds_bare"]);
// "key=***"
scrubLogText("Authorization: opaque_tok", ["auth_headers_strict"]);
// "Authorization: ***"
scrubLogText("x-api-key: sk-live-1", ["api_key_headers"]);
// "x-api-key: ***"
scrubLogText("Authorization: Bearer super_secret_token_987654321 :: 401", "all");
// "Authorization: Bearer *** :: 401"
```

`scrubLogText` leaves a value that is exactly one `scrubSecrets` correlation
token unchanged, so the two calls compose; a value holding a token and other
material still masks according to the lane rules in the API reference. The
constants (`LOG_RULES_DEFAULT`, `LOG_RULES_ALL`, `AUTH_HEADER_SCHEMES`,
`SECRET_RULES_DEFAULT`, `SECRET_RULES_ALL`, `PII_RULES_DEFAULT`,
`PII_RULES_STRUCTURED`, `PII_RULES_ALL`) are plain data: reading them
instantiates no WebAssembly.

### Serialized multi-value header arrays

A quoted header key followed by `:` and `[` is masked per string element across
the five header lanes, preserving valid JSON and Python `repr` framing. The
masked lanes, scalar handling, deferrals, and allowlist/span rules are
documented in
[Serialized multi-value header arrays](api.md#serialized-multi-value-header-arrays).
On this surface every reported span, including each emitted span of a masked
array element, is a UTF-16 code-unit offset, so `text.slice(span.start,
span.end)` recovers the exact masked span even after an astral prefix.

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const text = '🔐 {"x-api-key": ["SECRETALPHA", "SECRETBETA"], "user": "ada"}';
const redactor = CompiledRedactor.fromRules([Rule.builtin("keys", "log:api_key_headers")]);
try {
  redactor.scrub(text);
  // '🔐 {"x-api-key": ["***", "***"], "user": "ada"}'
  const report = redactor.scrubReport(text);
  report.spans.map((span) => text.slice(span.start, span.end));
  // ["SECRETALPHA", "SECRETBETA"]
} finally {
  redactor.free();
}
```

### Input limits

The scrubbers take a trailing options bag with the compiled redactor's own
limit vocabulary, so a bounded call answers a limit the same way:

```ts
import { scrubLogText, scrubPiiReport, scrubSecrets } from "@azx-pbc/tors";

scrubLogText("GET /login?password=hunter2", "default", { maxInputChars: 64 });
// "GET /login?password=***"
scrubLogText("GET /login?password=hunter2", "default", { maxInputChars: 8 });
// throws TorsError { code: "input_limit_exceeded" }
scrubSecrets("AKIAIOSFODNN7EXAMPLE", null, null, {
  maxInputChars: 8,
  onLimitExceeded: "redact",
  overflowReplacement: "[too long]",
});
// "[too long]"
scrubPiiReport("george@example.com", null, null, null, { maxInputChars: 4 });
// throws TorsError { code: "input_limit_exceeded" } (a report still refuses)
```

`maxInputChars` counts Unicode scalar values (a valid surrogate pair is one
scalar, a lone surrogate one) and is measured on the caller's own string
*before* it is copied into WASM memory, so an oversized text never crosses the
boundary. Under `"throw"` (the default), the JS pre-copy cap check throws the
same `input_limit_exceeded` code with message
`text is longer than maxInputChars (<limit>)`; the two report twins accept
`maxInputChars` alone and always refuse.

Validation is ordered: argument types and the closed option bag are validated
first (an unknown key or a non-numeric cap is `invalid_argument`), then
`rules` and `families` are validated before an invalid numeric cap value or an
`overflowReplacement` under `"throw"`, and finally the cap is enforced before
scanning.

## Fold, then detect

An attacker hides a credential behind invisible characters so a pattern match
misses it. Folding deletes what a renderer never shows, detection runs over the
folded text, and `unfoldSpans` maps what fired back onto the original:

```ts
import { foldWithOffsets, scrubSecretsReport, unfoldSpans } from "@azx-pbc/tors";

const source = "🔐\u200Bkey AKIAIOSFODNN7EXAMPLE";
const folded = foldWithOffsets(source, "renderless");
const report = scrubSecretsReport(folded.text);
const [span] = unfoldSpans(folded, report.spans);
source.slice(span.start, span.end); // "AKIAIOSFODNN7EXAMPLE"
```

`foldWithOffsets` has two disjoint forms. The positional form
`foldWithOffsets(text, mode?, maxChars?, foldFullstop?)` takes no optional stage;
the options form `foldWithOffsets(text, options?)` takes a
`FoldWithOffsetsOptions` object whose closed key set is `mode`, `maxChars`,
`foldFullstop`, `casefold`, `collapseWhitespace`, and `foldTypographic` (an
unknown key is `invalid_argument`, not a silently applied default). Either form
returns `{ text, utf16Length, origins, originEnds }`; pass the whole object to
`unfoldSpans`, because an identity fold has no origin map to derive a folded
length from. The returned object holds the module's typed origin maps
internally, so `unfoldSpans` indexes only each span's endpoints without
scanning or copying the full document; a hand-built or copied `FoldedText` is
validated against the same length, map and coordinate contract before mapping,
and a malformed one is `invalid_argument`.

`hasVisibleInk` answers the "is this line worth shipping" question, and
`stripInvisible` deletes under the table modes: it takes `"renderless"` (its
default), `"default_ignorable"`, or `"minimal"` — not `"ascii_printable"`,
which is a fold mode alone.

```ts
import { foldWithOffsets } from "@azx-pbc/tors";

foldWithOffsets("“Straße‐1234”", {
  mode: "minimal",
  foldTypographic: true,
  casefold: true,
}).text; // '"strasse-1234"' — quotes, sharp s, and dash fold to ASCII

foldWithOffsets("admİn!", { mode: "compact_alnum", casefold: true }).text;
// "admin" — the combining dot `İ` folds into is not a letter

const collapsed = foldWithOffsets("a  b", {
  mode: "minimal",
  collapseWhitespace: true,
});
collapsed.text;        // "a b" — no trimming at the ends
collapsed.originEnds;  // [1, 3, 4] — the retained space covers both spaces
```

### Control scrubbing

`stripControls(text, mode?, stripAnsi?, replacement?)` replaces every maximal
run of control characters with one ASCII space, or deletes it, the scrub a
single-line log field or display string needs before it is stored or served:

```ts
import { stripControls } from "@azx-pbc/tors";

stripControls("render\u001b[31mred\u0000\u0000text"); // "render [31mred text"
stripControls("line1\nline2\n\nline3");              // "line1 line2 line3"
stripControls("render\u001b[31mred\u001b[0m", "c0", true); // "renderred"
stripControls("line one\u0000\u0000line two", "c0", false, ""); // "line oneline two"
```

`"c0"` (the default) scrubs exactly the C0 controls and DEL, `\t`, `\n` and
`\r` included, so do not reach for it on multi-line prose you want to keep
line-shaped, and leaves C1 (`U+0080`–`U+009F`) alone. `"nonprintable"` is
the maximal scrub: every non-printable scalar (C0, DEL, C1, line and
paragraph separators, bidi and format controls, non-ASCII spaces) collapses
to one space:

```ts
import { stripControls } from "@azx-pbc/tors";

stripControls("log\u0085\u2028\u202elinewash", "nonprintable"); // "log linewash"
```

`stripAnsi` removes ANSI/VT500 escape sequences in the same pass: CSI, OSC
(terminated by BEL, `ESC \` or the 8-bit `U+009C` ST), DCS, SOS/PM/APC,
two-byte escapes, and their 8-bit C1 forms. An unterminated sequence at end of
input is dropped, and a scrubbed run interrupted by a removed sequence stays
one run. Text is classified one scalar at a time, so a UTF-8 continuation byte
that happens to equal `0x9C` never terminates a sequence.

`replacement` is the closed policy for a scrubbed run: `" "` (the default)
writes one space and `""` deletes it. A non-boolean `stripAnsi` or any other
replacement (including `null`) is `invalid_argument`, never silently coerced.

Both modes are total over any string, including one holding a lone surrogate
(see [Lone surrogates in UTF-16 strings](#lone-surrogates-in-utf-16-strings)), and an unknown
mode name is `invalid_mode`, never silently ignored.

### Storage-safe deletion

`stripUnstorable(text)` deletes only the two scalar classes a PostgreSQL
`text`/`varchar` value or a `jsonb` string value cannot hold: `U+0000` and lone
UTF-16 surrogates. Everything else, including `\n`, `\t`, the remaining C0 and
C1 controls, a literal `U+FFFD`, and astral emoji, comes back verbatim. Use
`stripControls` when control runs must become spaces or disappear; this one is
for text bound for storage, and it is not a JSON escaper.

```ts
import { stripUnstorable } from "@azx-pbc/tors";

stripUnstorable("line one\u0000line two");  // "line oneline two"
stripUnstorable("keep \t\r\n and \ufffd");  // unchanged
stripUnstorable("a\ud800b");                // "ab": deleted, not substituted
```

A valid high+low pair (`"\ud800\udc00"`, `"🔐"`) is one astral scalar, not a
lone surrogate, and survives; only an unpaired code unit is deleted. A
non-string argument is `invalid_argument`.

### The fold modes

| Mode | What it does |
| --- | --- |
| `"ascii_printable"` (default) | Keeps only `0x20..=0x7E`; every other scalar is deleted. |
| `"renderless"` | Deletes everything that renders nothing: controls, default-ignorables, blank fillers, non-printable spaces. |
| `"default_ignorable"` | Deletes exactly the Default Ignorable Code Points. |
| `"minimal"` | Deletes the eight invisible characters attackers use most (zero-width space/joiners, bidi marks, word joiner, BOM, soft hyphen). |
| `"nfkc_invisible"` | `"minimal"`, then NFKC per scalar: fullwidth ASCII, ligatures (`ﬁ`), Kelvin `K`, long-s `ſ` and other compatibility forms fold to their NFKC spellings. |
| `"nfkc_default_ignorable"` | `"default_ignorable"`, then NFKC per scalar (preserving ASCII whitespace, controls, literal `U+FFFD`, non-DI fillers, and Turkish `İ`/`ı`): defeats hidden format characters (`U+2063`, `U+034F`, `U+3164`, `U+FFA0`, Unicode Tags) and compatibility lookalikes without gluing tokens across newlines or tabs. |
| `"nfkc_renderless"` | `"renderless"` plus literal `U+FFFD` (so replacement characters cannot split tokens), then NFKC per scalar, also folding the Turkish dotted/dotless I (`İ`, `ı`) to `i`. |
| `"compact_alnum"` | Non-normalizing search mode that keeps only Unicode letters (`Lu`, `Ll`, `Lt`, `Lm`, `Lo`) and decimal digits (`Nd`), dropping punctuation, whitespace, marks, and other numbers: `ABC-12\u200b34` compacts to `ABC1234`. Performs no NFKC normalization (fullwidth `ＡＢＣ` stays fullwidth and `Nl` Roman numerals like `Ⅰ` are dropped rather than normalized). Advertised by `FoldWithOffsetsMode` only — the redactor's folded lanes use `FoldMode` and do not accept it. |

Three optional stage flags run after a base `FoldMode`'s filtering and (for the
NFKC modes) normalization, in this fixed order: `foldTypographic` (the 15
unambiguous dashes and quotes; the primes `U+2032`/`U+2033` stay), `casefold`
(Unicode default full case folding: `ß` to `ss`, `İ` to `i` plus `U+0307`), and
`collapseWhitespace` (collapses each maximal run of Unicode/ASCII whitespace to
one ASCII space without trimming leading or trailing whitespace).

`compact_alnum` is a separate non-normalizing search mode rather than a fourth
composable stage, so it does not combine with the NFKC modes (it does not
NFKC-normalize fullwidth `ＡＢＣ` or Roman numerals like `Ⅰ`). It allows
`casefold`, and runs its letter-and-digit filter after `casefold` so `İ`'s
combining dot is dropped rather than leaked into the compacted text.
`compact_alnum` refuses `foldFullstop`, `foldTypographic`, and
`collapseWhitespace`, and `ascii_printable` refuses `foldTypographic`; an
incompatible option is `invalid_argument`.

The three NFKC modes are what defeat lookalike evasions the table modes cannot
see:

```ts
import { foldWithOffsets, unfoldSpans } from "@azx-pbc/tors";

const folded = foldWithOffsets("sk－abc12345", "nfkc_invisible");
folded.text; // "sk-abc12345" — the fullwidth hyphen is now the real one
```

`foldFullstop` maps the ideographic full stop `U+3002` to `.`. It defaults to
`true` for the NFKC modes and `false` for the table modes, and `true` with a
table mode is `invalid_argument` rather than a silently ignored argument.

### UTF-16 offset semantics

Every span the package returns is in UTF-16 code units, matching
`String.prototype.slice` exactly — including astral characters, which are one
scalar but two UTF-16 code units (`"🔐".length === 2`). In the
`scrubSecretsReport` snippet above, the secret starts at index `3` (after the
two-unit emoji and space), so `slice(3, 23)` extracts `"AKIAIOSFODNN7EXAMPLE"`.
The same holds for every `CompiledRedactor` span, including each emitted span
of a serialized multi-value header array: `text.slice(span.start, span.end)`
recovers the exact masked span even after an astral prefix.

A fold can re-shape a scalar in either direction: `𝐀` (`U+1D400`) is two UTF-16
code units that fold to the one-unit `A`, and `ﬁ` is one unit that folds to the
two-unit `fi`. `unfoldSpans` therefore maps a span onto the *whole* source
scalar it came from, never onto a fragment or a lone surrogate:

```ts
const astral = foldWithOffsets("𝐀", "nfkc_invisible");
unfoldSpans(astral, [[0, 1]]); // [[0, 2]] — both source code units, not [0, 1]
```
`originEnds` carries those source ends and is `null` when every entry's end is
already `origins[k] + 1`, which is every fold whose kept source scalars are one
code unit wide and that collapsed no whitespace run. A collapsed whitespace run
reports its whole source range the same way, so a span over the retained space
unfolds onto every source scalar it replaced.

The mirror-image guarantee: a config argument is never scanned as text. A
string that cannot be spelled in UTF-8 (a lone surrogate) has no place in a
`mode`, `salt`, rule or family selection, a spec document, or `folded.text`, so
the package refuses it there with `argument_not_utf8` rather than letting the
module see a silently substituted `U+FFFD`. Text arguments are the opposite
case, and are total — see below.

```ts
import { TorsError, stripInvisible } from "@azx-pbc/tors";

try {
  stripInvisible("text", "\ud800"); // a lone surrogate is not a mode name
} catch (error) {
  if (error instanceof TorsError && error.code === "argument_not_utf8") {
    // the mode argument is not well-formed UTF-16
  }
}
```

### Lone surrogates in UTF-16 strings

A JavaScript string is a sequence of UTF-16 code units, so it may legally hold
an unpaired surrogate (`"\uD800"`), which has no UTF-8 spelling. Every text
argument is total over them. Each lone surrogate crosses into the compiled
module as exactly one `U+FFFD`, so **every UTF-16 offset stays the caller's**,
and the functions that need that distinction (`hasVisibleInk`, `stripInvisible`,
`stripControls`, `stripUnstorable`, `foldWithOffsets`, and `CompiledRedactor`'s
`scrubFolded`/`containsFolded`) also receive the surrogate's position: the
printability-sensitive ones classify it as non-printable, while `stripUnstorable`
deletes it:

```ts
import { foldWithOffsets, hasVisibleInk, stripControls, stripInvisible, stripUnstorable } from "@azx-pbc/tors";

hasVisibleInk("\ud800");                          // false: a surrogate renders nothing
hasVisibleInk("\ufffd");                          // true: a literal replacement is printable
stripInvisible("a\ud800b", "renderless");         // "ab": dropped with the other non-printables
stripInvisible("a\ud800b", "minimal");            // "a\ufffdb": kept as the replacement
stripControls("a\ud800b", "nonprintable");        // "a b": collapsed as a non-printable run
stripControls("a\ud800b", "c0");                  // "a\ufffdb": not a C0 control
stripUnstorable("a\ud800b");                      // "ab": unstorable, so deleted

const folded = foldWithOffsets("a\ud800b", "renderless");
folded.text;    // "ab"
folded.origins; // [0, 2]: the `b` is still source code unit 2
```

A **valid** high+low pair (`"\ud800\udc00"`, `"🔐"`) is one astral Unicode
scalar, not a lone surrogate: it survives as one scalar, is never masked, and its
two code units map together — exactly as the [UTF-16 offset
semantics](#utf-16-offset-semantics) above describe. Mask positions are
**scalar** indices (a pair counts once), so an astral scalar before a lone
surrogate cannot shift the mask.

A raw scan sees the substituted `U+FFFD`: `CompiledRedactor.scrub`,
`contains`, `findSpans` and `scrubReport` treat it as the printable scalar it
is, and their spans still index the caller's string 1:1. What a lone surrogate
must not do is hide a credential from the folded scans, so `renderless`,
`nfkc_renderless`, and `ascii_printable` drop it first:

```ts
import { CompiledRedactor } from "@azx-pbc/tors";

const redactor = CompiledRedactor.fromRules([{ kind: "prefix", name: "sk", prefixes: ["sk-"], min_tail: 4 }]);
redactor.contains("sk-\ud800abc12345");                // false: the replacement blocks the run
redactor.containsFolded("sk-\ud800abc12345", "renderless"); // true: the fold drops it
redactor.scrubFolded("sk-\ud800abc12345", "renderless");    // "***"
redactor.free();
```

Every string-returning function therefore returns valid UTF-8/UTF-16 — never
a lone surrogate — and a surrogate-bearing input never returns the argument
object itself.

## Compile your own rules

`CompiledRedactor` compiles a rule spec once and scans many texts. Rules are
built with the typed `Rule`/`Seg`/`Replace` builders, which assemble the exact
mappings Python's `CompiledRedactor` takes: snake_case keys included, so
`JSON.parse(JSON.stringify(rule))` is a mapping a Python service can place in
its rules list unchanged:

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule, Seg, Replace } from "@azx-pbc/tors/builders";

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

redactor.scrub("account=sk-abc12345"); // "account=sk-***"
redactor.scrub("dob 02/29/2024");      // "dob ***"
// the handle stays live for the calls below; release it as Disposal shows
```

The seven rule kinds are `builtin`, `prefix`, `segment`, `context`, `kv`,
`literals`, and `url`. The full rule mapping, capture and replacement specs,
validators, limits, and pipeline are shared with the Python surface and
documented in [`tors.CompiledRedactor`](api.md#torscompiledredactor),
[the rule mapping](api.md#the-rule-mapping),
[captures and `mask_capture`](api.md#captures-and-mask_capture),
[replacements](api.md#replacements), and
[the pipeline](api.md#the-pipeline).

The `Rule.*` and `Seg.*` builders check argument shapes (arrays and plain option
objects) and reject unknown option keys immediately with `TorsError("invalid_spec")`,
while the engine validates the compiled spec's grammar and semantic rules at compile
time: an unknown field, a value it cannot accept, or a mistyped enum is a
`TorsError` before any text is scanned, never silently ignored. A charset is a
named class or `{"chars": "<non-empty ASCII>"}`; an empty or non-ASCII `chars`
is refused at compile time as `invalid_spec`. `fromJson` compiles
the raw JSON document, the shape a Python service stores or emits;
`@azx-pbc/tors/builders` imports the builders and the preset constants without
loading WebAssembly at all. A `log:` builtin stages one of `scrubLogText`'s
named rules in the compiled pass, opt-in lanes included:

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const worker = CompiledRedactor.fromRules([
  Rule.builtin("userinfo_full", "log:uri_userinfo_full"),
  Rule.builtin("bearer", "log:bare_bearer"),
]);

try {
  worker.scrub("connect postgres://worker@db.internal:5432/prod with Bearer status-secret");
  // "connect postgres://***@db.internal:5432/prod with Bearer ***"
} finally {
  worker.free();
}
```

A scan can also answer *what it found* without building a report:
`matchedLabels` returns the sorted, deduplicated `label` of every rule that
fires (each rule's `label`, or its `name` when the spec set none), and
`matchedLabelsFolded` is the same classification over the folded scan. A label
classifies where `scrubReport().counts` accounts per rule name: two rules that
share a label merge into one entry, and the order is Unicode codepoint order
(the engine sorts them once, so every surface answers the same list). When the
compared calls complete within their configured budgets, both are non-empty
exactly when `contains`/`containsFolded` is `true`, and equal to the labels
`findSpans`/`findSpansFolded({ resolveOverlaps: false })` report. Every limit
overflow throws, whatever `onLimitExceeded` says (even where
`contains`/`containsFolded` return `true` under `"redact"`), because a
classification the engine could not complete must not look clean, and
`maxSpans` is not consulted.

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const classifier = CompiledRedactor.fromRules([
  Rule.prefix("sk", ["sk-"], { minTail: 4, label: "credential" }),
  Rule.kv("password", ["password"], { label: "credential" }),
]);

try {
  classifier.matchedLabels("account=sk-abc12345&password=hunter2"); // ["credential"]
  classifier.matchedLabels("nothing sensitive here");               // []
  classifier.matchedLabelsFolded("sk-abc\u200b12345", { mode: "ascii_printable" });
  // ["credential"]  (the fold reveals the evasion; no span list is built)
} finally {
  classifier.free();
}
```

A namespace preset selects a whole rule family as one builtin: `log:default`,
`log:all`, `secret:default`, `secret:all`, `pii:default`, `pii:structured`,
and `pii:all`. A preset counts as ONE rule against the rule budget, reports
every match under its own `name` and `label`, and applies its allowlists and
`replace` to each match. An invented alias (`log:none`, `secret:structured`,
or the bare `default`) is an `invalid_rule` refusal whose message names the
accepted set. A log preset scans the stage input once per `CompiledRedactor`
round; it does not run `scrubLogText`'s ordered chain or its
fixed-point rounds, so on `https://u:p@h\nDETAIL:secret` (an escaped
newline) the `log:all` preset splices the adjacent userinfo and DETAIL spans
and answers `https://******`, where `scrubLogText(text, "all")` masks the
userinfo first and then deletes the remainder, answering `https://***`.

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const family = CompiledRedactor.fromRules([
  Rule.builtin("log", "log:all"),
  Rule.builtin("secrets", "secret:all"),
  Rule.builtin("pii", "pii:all", { allowExact: ["public@example.com"] }),
]);

try {
  family.scrub("Bearer status-secret card 4111111111111111");
  // "Bearer *** card ***"
} finally {
  family.free();
}
```

Every rule kind, the built-in one included, also takes an exemption list,
spelled `allowPrefixes`, `allowExact`, and `allowCaseInsensitive` on the
builders (`allow_prefixes`, `allow_exact`, `allow_case_insensitive` in the
portable document). `allowCaseInsensitive` compares the list under ASCII case
folding, the RFC 9110 auth-scheme rule, and its `null` is an `invalid_spec`
refusal rather than a silent default. Matching and per-span semantics on
serialized multi-value header arrays are shared with the Python surface; see
[the rule mapping](api.md#the-rule-mapping) for the full allowlist contract.

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const exempting = CompiledRedactor.fromRules([
  Rule.kv("creds", ["password"], {
    allowExact: ["HUNTER2"],
    allowCaseInsensitive: true,
  }),
  Rule.builtin("bearer", "log:bare_bearer", { allowPrefixes: ["trusted-"] }),
]);

exempting.scrub("password=hunter2&password=other"); // "password=hunter2&password=***"
exempting.scrub("Bearer trusted-token-1234567890"); // "Bearer trusted-token-1234567890"
// then `exempting.free()`
```

`Rule.kv` also takes the key matcher's three key-matching options,
`splitCamelCase`, `separatorEquivalence`, and `caseFold`, with the same
mode/fold validation and canonicalization as the compiled key matcher documents
below: the `kv` rule asks the same engine which registered key ends at a
delimiter. Because `Rule.kv` defaults to `keyMatch: "exact"`,
`separatorEquivalence: true` matches whole-key separator substitutions
(`api-key` and `api.key` for a registered `"api_key"`), whereas a preceding
`.`, `_`, or `-` byte stays inside the exact-mode key word so prefix-separated
spellings such as `x-api-key` and `x.api.key` require `keyMatch: "segment"`.
For legacy compatibility, `segment` matching with ASCII folding and no
`separatorEquivalence` reads the left-boundary `separators` literally. In
`segment` matching, Unicode folding or separator equivalence uses the shared
folded separator set instead.

`Rule.literals` compiles a runtime set of literal strings into one automaton,
so a set of known secrets or hostnames is one rule rather than one rule per
spelling. Each entry must be non-empty, the set is charged against the 64 KiB
spec budget as written, and a literal rule defines no capture (so
`Replace.maskCapture()` is refused on it). `caseInsensitive` folds ASCII
letters only, and its explicit `null` is an `invalid_spec` refusal. A shorter
literal nested inside a longer one is suppressed at the same start, and an
allowlisted or validator-rejected longer literal never hides it:

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const known = CompiledRedactor.fromRules([
  Rule.literals("known", ["cg-secret-one", "cg-secret-two"], { caseInsensitive: true }),
  Rule.literals("nested", ["foo", "foo_bar"], { allowExact: ["foo_bar"] }),
]);
try {
  known.scrub("CG-SECRET-ONE and cg-secret-two"); // "*** and ***"
  known.scrub("foo_bar");                          // "***_bar"
} finally {
  known.free();
}
```

The report twin returns the redacted text, per-rule counts, and UTF-16 spans;
`findSpans`, `contains`, `scrubFolded`, `containsFolded`, `findSpansFolded`,
`matchedLabels`, and `matchedLabelsFolded` cover the questions short of a full
scrub:

```ts
const report = redactor.scrubReport("account=sk-abc12345 and sk-sh9H3sK2w1");
report.text;   // "account=sk-*** and sk-***"
report.counts; // { hold_token: 2 }

redactor.findSpans("account=sk-abc12345"); // [{ rule: "hold_token", label: "hold_token", start: 8, end: 19 }]
redactor.contains("account=sk-abc12345");  // true
redactor.containsFolded("sk-\u200babc12345"); // true: the fold sees past the zero-width space
```

`scrubFolded(text, mode?, maxChars?, foldFullstop?)` folds the text, detects
over the folded *and* the raw text, and splices the *original*, so a fold can
only reveal a match, never rewrite unrelated bytes or hide one: it is
monotonic over `scrub` across every stage and round, redacting everything
`scrub` redacts and whatever else the fold reveals. When an earlier folded edit
consumes a later rule's anchor, boundary, or replacement-created trigger
(including a `\n` or `\t` separator removed by a control-dropping fold), the
raw lane's obligation is projected fail closed over the surviving window and
the overlap collapses to the replacement. The collapsed output keeps only
frames the earlier stage left verbatim, so it can be more compact than
`scrub`'s staged output. Because `"ascii_printable"` (the default) and the
renderless modes delete `\n` and `\t`, an earlier stage can consume the next
line's key; use `"nfkc_default_ignorable"` when multiline boundaries must stay
intact. `containsFolded(text, mode?, maxChars?, foldFullstop?)` is the same
detection without the splice: it folds once and answers whether any candidate
survives. An identity fold runs only the raw scan, and outside a same-stage
strict-auth composition a raw match answers before the folded lane runs, though
a clean input the fold does mutate pays both scans. It answers `true` for any
rule that fires, even one whose replacement reproduces the match, and takes
`mode`, `maxChars` and `foldFullstop` exactly as `scrubFolded` does. Both take
the seven modes the redactor's `FoldMode` advertises, not `compact_alnum`;
absent means `"ascii_printable"` (note that JS folded scans default to
`"ascii_printable"`, whereas Python's folded scans default to
`"nfkc_invisible"`, so pass `mode` explicitly when porting code between
surfaces). The shared lane, allowlist, and validator semantics are documented
under [`scrub_folded`](api.md#scrub_folded),
[`contains_folded`](api.md#contains_folded), and
[`find_spans_folded`](api.md#find_spans_folded).

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const staged = CompiledRedactor.fromRules([
  Rule.builtin("oauth", "log:oauth_tokens", { stage: 0 }),
  Rule.kv("password_kv", ["password"], {
    anchors: ["header", "conninfo"],
    allowSpaces: true,
    stage: 1,
  }),
]);
try {
  const text = "access_token: tok123\npassword: pwd123";
  staged.scrub(text); // "access_token: ***\npassword: ***"
  staged.scrubFolded(text); // "access_token: ***" (default "ascii_printable")
  staged.scrubFolded(text, "nfkc_default_ignorable");
  // "access_token: ***\npassword: ***"
  staged.findSpansFolded(text);
  // [{ rule: "oauth", label: "oauth", start: 14, end: 30 },
  //  { rule: "password_kv", label: "password_kv", start: 14, end: 37 }]
} finally {
  staged.free();
}
```

`Rule.url` redacts each whole RFC 3986 ASCII URL token, scheme through path,
query, and fragment, as one span. `schemes` selects the accepted schemes
(`1..=32` spellings of at most 64 ASCII bytes each, matched case-insensitively;
absent means `["http", "https"]`, and an explicit `null` is refused rather than
read as that default). A URL has no capture and no generic validator, so
`validator`, a `capture` field, and `Replace.maskCapture()` are refused on this
kind at compile time; use `allowExact` for one reviewed credentialed URL.
`allowHosts` names the hosts whose URL tokens stay in the clear: an exact
hostname (ASCII-case-insensitive, one optional trailing FQDN dot normalized),
an IPv4 or IPv6 address compared by address value, or a leading `*.domain`
wildcard matching one or more subdomain labels and never the bare domain. The
scanner's JSON-escape and non-ASCII IRI boundaries and the fixed `allowHosts`
security rules are specified in [`tors.CompiledRedactor`](api.md#torscompiledredactor).

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const redactor = CompiledRedactor.fromRules([Rule.url("link")]);
try {
  redactor.scrub("GET https://example.com/a?b=1#c then http://other.test/x");
  // "GET *** then ***"
  redactor.scrub("http://a.test/x ftp://b.test/y https://c.test/z");
  // "*** ftp://b.test/y ***"  (the default schemes are http and https)
} finally {
  redactor.free();
}

const internal = CompiledRedactor.fromRules([
  Rule.url("link", { allowHosts: ["docs.example.com", "*.internal.test"] }),
]);
try {
  internal.scrub("see https://docs.example.com/a?b=1 now");
  // "see https://docs.example.com/a?b=1 now"  (exact host, in the clear)
  internal.scrub("see https://internal.test/x now");
  // "see *** now"  (the wildcard never matches the bare domain)
  internal.scrub("see https://admin:hunter2@docs.example.com/ now");
  // "see *** now"  (userinfo is never exempt)
  internal.scrub("bounce https://metrics.example.com/r?next=https://secret.test/x end");
  // "bounce *** end"  (an unlisted host redacts the whole token, embedded URL included)
} finally {
  internal.free();
}
```

### Limits and overflow

A spec can bound each scan's input and choose what a scan past a limit does.
`maxInputChars` caps the Unicode scalar values one scan accepts (a valid
surrogate pair counts one, a lone surrogate one) and is measured on the
caller's own string before any copy into the module. It bounds input size
independently of `maxSpans` and any replacement expansion. `maxSpans` counts
edits applied to the scan's output (on a folded scan, every applied edit
including raw-lane detections and projected obligations, while the raw shadow's
own splices are not charged), while the multi-round growth ceiling bounds
later-round expansion on both lanes. On a `log:*` builtin's serialized
multi-value header array, each emitted mask span is a separate edit, so
`maxSpans: 1` refuses a two-element direct-element array such as
`{"x-api-key": ["a", "b"]}` with `span_limit_exceeded`. `onLimitExceeded`
defaults to `"throw"`; under it, `scrub`, `scrubFolded`, `contains`, and
`containsFolded` throw `input_limit_exceeded` when the input is past that cap.
`"redact"` answers fail-closed, so `scrub` and
`scrubFolded` return `overflowReplacement` and `contains`/`containsFolded`
return `true`, while every span report and matched-label classification still
throws, because neither can be fabricated from a text the engine did not scan.
`overflowReplacement`
defaults to `"***"`, is never taken from a rule's `replace`, and setting it
under `"throw"` is `invalid_spec`. A replacement longer than 64 KiB (the same
`MAX_SPEC_BYTES` budget a compiled spec enforces) is refused (`invalid_spec`
in a compiled spec, `invalid_argument` on a standalone scrubber), and a
compiled redactor charges its bytes against that spec budget beside the rules.
Because `"***"` is also the default rule
replacement, configure a distinct marker (such as `"[too long]"`) if callers
need to distinguish overflow from a normal redaction.

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const rules = [Rule.prefix("sk", ["sk-"], { minTail: 4 })];
const budgeted = CompiledRedactor.fromRules(rules, { maxInputChars: 8 });
const closed = CompiledRedactor.fromRules(rules, {
  maxInputChars: 8,
  onLimitExceeded: "redact",
  overflowReplacement: "[too long]",
});
try {
  budgeted.scrub("sk-abc12");      // "***"
  budgeted.scrub("sk-abc123");     // throws input_limit_exceeded
  budgeted.contains("sk-abc123");  // throws input_limit_exceeded

  closed.scrub("sk-abc123");       // "[too long]"
  closed.contains("sk-abc123");    // true
  closed.findSpans("sk-abc123");   // throws input_limit_exceeded
  closed.scrub("\u{1F510}".repeat(8)).length; // 16 UTF-16 units: the eight scalar values fit
  closed.scrub("\u{1F510}".repeat(9));        // "[too long]"
} finally {
  budgeted.free();
  closed.free();
}
```

The portable document carries these options as `max_spans`, `max_input_chars`,
`max_rounds`, `on_limit_exceeded`, and `overflow_replacement`, so `fromJson`
compiles a Python service's spec with its limits intact:

```ts
import { CompiledRedactor } from "@azx-pbc/tors";

const portable = CompiledRedactor.fromJson(
  JSON.stringify({
    rules: [{ kind: "prefix", name: "sk", prefixes: ["sk-"], min_tail: 4 }],
    max_input_chars: 8,
    on_limit_exceeded: "redact",
    overflow_replacement: "[too long]",
  }),
);
portable.scrub("sk-abc123"); // "[too long]"
portable.free();
```

### Rounds

`fromRules` takes one more budget, `maxRounds` (portable `"max_rounds"`):
how many value-changing rounds one scan may run, `1..=32`, defaulting to `1`
(the single pass every earlier release shipped, with no confirmation pass and
no growth-ceiling check). A larger budget repeats the stages over the previous
round's output until a round makes no changing edits (cancelling edits across
or within stages do not count as converged), so a redaction that exposes a
later match converges inside one call. On later rounds, an edit whose
replacement reproduces its source bytes charges nothing, so a rule re-firing on
its own `***` cannot exhaust the budget by itself. A round with no changing
edits stops the scan early without paying the remaining rounds. When the text
is still changing after `maxRounds` value-changing rounds, one final
non-recording confirmation pass runs, and a scan that would
still change the text throws `round_limit_exceeded` (naming the rule and stage
still firing without including matched input bytes) instead of returning a
partly redacted answer. A later round's expansion is also capped at
`max(8 * inputBytes, 65536, 2 * firstRoundOutputBytes)`, refused with the same
code (naming the offending rule and stage without including matched input bytes)
before the bytes are copied. Both refusals route through `onLimitExceeded`:
`"redact"` answers `overflowReplacement` on `scrub`/`scrubFolded`, while every
span report still throws, because a report cannot be fabricated from a scan
that did not converge. The single-input
answers (`contains`, `containsFolded`, `matchedLabels`, `matchedLabelsFolded`,
and the unresolved `findSpans`/`findSpansFolded` with `resolveOverlaps: false`)
keep reporting on the original input's coordinates, and `maxInputChars` bounds
the input only,
never a later round's intermediate or final output (a folded scan's `maxChars`
cap is separate and still applies on every refold).

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule, Replace } from "@azx-pbc/tors/builders";

// Stage 1 spells a URL and stage 0 redacts URLs, so the pair converges only
// on a second round.
const twoRounds = CompiledRedactor.fromRules(
  [
    Rule.literals("origin", ["PLACEHOLDER"], { stage: 1, replace: "http://b.test" }),
    Rule.url("link", { replace: Replace.drop() }),
  ],
  { maxRounds: 2 },
);
try {
  twoRounds.scrub("PLACEHOLDER"); // ""
} finally {
  twoRounds.free();
}

// A rule that keeps doubling its own output never converges; fail closed.
const doubler = CompiledRedactor.fromRules(
  [Rule.literals("double", ["a"], { replace: "aa" })],
  { maxRounds: 2 },
);
try {
  doubler.scrub("a"); // throws round_limit_exceeded
} catch (error) {
  // TorsError: max_rounds exceeded: still changing after 2 rounds (rule "double" in stage 0)
} finally {
  doubler.free();
}
```

### Overlap resolution

Within one stage, overlapping candidates are grouped by their provisional match
union `[min(start), max(end))` and ranked by highest `priority`, longest
original span, earliest start, lowest rule index, and longest capture. The
same-value alternatives, nested builtin suppression, folded provenance rules,
and fail-closed union behavior are specified in [the pipeline](api.md#the-pipeline).

### Folded spans

`findSpansFolded(text, options?)` reports the spans `scrubFolded` replaces, in
UTF-16 code units, so `text.slice(span.start, span.end)` is the matched
original substring. `options.mode` defaults to `"ascii_printable"` (which drops
`\n`, `\t`, and `\r`; prefer `"nfkc_default_ignorable"` when multiline
boundaries must stay intact), and `options.maxChars` and
`options.foldFullstop` mean what they mean in `scrubFolded`. With the default
`options.resolveOverlaps = true`,
overlap resolution is per stage across the staged splice and the report includes
fail-closed obligations projected from an earlier stage's raw lane when its
anchor was consumed, so cross-stage spans can overlap in input coordinates;
`resolveOverlaps: false` runs an input-only, no-splice diagnostic scan over the
raw and folded lanes separately and does not add those projected obligations
(not necessarily a superset of resolved mode). A fold that deletes scalars
immediately before or after a match widens the reported span through that gap
so deleted bytes cannot survive redaction. The compiled `onLimitExceeded`
policy does not apply: every limit overflow throws.

When staging rules across passes, place credential rules (`log:bare_bearer`,
`log:bare_bearer_strict`, `log:auth_headers`, `log:auth_headers_extended`,
`log:auth_headers_strict`, `log:api_key_headers`, and `secret:*` rules) in the
same stage as, or an earlier stage than, `pii:contact_phone`; see
[the pipeline](api.md#the-pipeline) for the overlap and exposure cases.

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const cennan = CompiledRedactor.fromRules([
  Rule.prefix("cennan_pat", ["wa-", "w-"], { minTail: 32, tailCharset: "token_dot" }),
]);
try {
  const token = "w-\u200b" + "a".repeat(32);
  cennan.findSpans(token); // []
  cennan.findSpansFolded(token, { mode: "ascii_printable" });
  // [{ rule: "cennan_pat", label: "cennan_pat", start: 0, end: 35 }]
  cennan.scrubFolded(token, "ascii_printable"); // "***"
  cennan.findSpansFolded("🔐" + token, { mode: "nfkc_invisible" });
  // [{ rule: "cennan_pat", label: "cennan_pat", start: 2, end: 37 }]
  // (the emoji is one scalar but two UTF-16 code units)
} finally {
  cennan.free();
}
```

## Sensitive keys

`CompiledKeyMatcher` decides whether a metadata key names something sensitive —
the question a telemetry pipeline answers per attribute before it scrubs the
value. Keys (and any ASCII letters in `separators`) are matched
ASCII-case-insensitively by default (`caseInsensitive: true`, or
`case_insensitive: true` in JSON). `matchMode` is `"segment"` by default: a
key matches one separator-delimited segment of the path, so
`tokenizer.version` stays clear while `http.request.header.token` fires:

```ts
import { CompiledKeyMatcher } from "@azx-pbc/tors";

const matcher = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "segment" });
matcher.isSensitive("http.request.header.token"); // true
matcher.isSensitive("tokenizer.version");         // false
matcher.matchingKey("http.request.header.token"); // "token" — the entry it matched
// then `matcher.free()`, or `using`, exactly as in Disposal
```

Two opt-in segmentations widen what a key match may cover: `splitCamelCase`
in `segment` mode, and `separatorEquivalence` in `exact` and `segment` mode.
On `fromKeys` they are `splitCamelCase` and `separatorEquivalence`; their
portable JSON keys are `split_camel_case` and `separator_equivalence` — the
same names and `false` defaults as Python's `CompiledKeyMatcher` keywords, with
the same meaning, so these option fields carry over to Python unchanged.

- `splitCamelCase` treats an ASCII camelCase boundary as a virtual separator,
  so `"api"` matches the middle of `userApiKey`. Boundaries are read from the
  key as written, before case folding. With it on, a `segment` matcher may
  compile with `separators: ""` — the camelCase boundaries are then the only
  segmentation, where `separators: ""` alone stays refused.
- `separatorEquivalence` treats every `separators` byte as the first one: in
  `segment` mode a registered `"api_key"` matches `x-api-key` and `x.api.key`,
  while in `exact` mode the whole key must still equal a registration, so
  `"api_key"` matches `api-key` and `api.key` (and not `x-api-key`). It is a
  positional 1-to-1 fold, never a collapse: `apikey` and `api__key` still miss.

`splitCamelCase` is `invalid_spec` outside `"segment"` mode, and
`separatorEquivalence` is `invalid_spec` outside `"exact"` and `"segment"`
mode; `separatorEquivalence` also needs non-empty `separators`. With both on,
the key may be scanned twice —
as written, and with a virtual separator at every camelCase boundary — so one
registration covers every spelling in one call:

```ts
const composed = CompiledKeyMatcher.fromKeys(["api_key"], {
  splitCamelCase: true,
  separatorEquivalence: true,
});
composed.matchingKey("xApiKey");   // "api_key"
composed.matchingKey("x-api-key"); // "api_key"
composed.matchingKey("x.apikey");  // undefined — equivalence never collapses a segment
const exact = CompiledKeyMatcher.fromKeys(["api_key"], {
  matchMode: "exact",
  separatorEquivalence: true,
});
exact.matchingKey("api-key");   // "api_key"
exact.matchingKey("x-api-key"); // undefined — exact still covers the whole key
```

`CompiledKeyMatcher.fromJson` reads a spec document with the same snake_case
keys as Python's keywords, and no camelCase translation: `{"keys": ["api_key"],
"split_camel_case": true, "separator_equivalence": true}`. An absent key takes
its documented default, and `null` or any non-boolean for either segmentation
flag is an `invalid_spec` refusal rather than a coerced truthiness.

`caseFold` (default `"ascii"`; `case_fold` in the portable JSON) selects the
alphabet `caseInsensitive` folds with. `"unicode"` folds every scalar by
Unicode 17.0.0 simple case folding plus the `U+0130`/`U+0131` to `i` tailoring
CPython's `re.IGNORECASE` applies — `ſ`/`s`, `K`/`k`, `İ`/`i`, `ı`/`i`, and
every Cyrillic, Greek, Latin Extended, Cherokee, Deseret, and Adlam pair — and
never full folding: `ß` does not match `ss` and `ﬁ` does not match `fi`.
Folding is fold-first, so registered entries and the key are folded before
separator recognition, while `splitCamelCase` boundaries stay the key's raw
ASCII transitions (a `K` or an `ı` never splits). A match still returns the
entry's registration spelling, and an ASCII query keeps the raw-haystack fast
path the default fold uses, without allocating a folded haystack.

```ts
const folded = CompiledKeyMatcher.fromKeys(["passwd", "api_key"], {
  caseFold: "unicode",
});
try {
  folded.matchingKey("x.paſswd"); // "passwd"
  folded.matchingKey("api_Key");  // "api_key"
  folded.matchingKey("paſſſwd");  // undefined — three ſ fold to three s, so this reads "passswd"
} finally {
  folded.free();
}
```

`case_fold` follows the closed-vocabulary contract: `null` or any non-string is
`invalid_spec`, an unknown spelling such as `"full"` is `invalid_rule`, and
`"unicode"` with `"case_insensitive": false` is `invalid_spec` — Unicode
folding is a case-insensitive notion, while naming the default `"ascii"`
explicitly with `false` is legal. The two spellings are one option, so a spec
document Python stores compiles unchanged, and `fromKeys` with `caseFold`
produces the same matcher as `fromJson` with `case_fold`:

```ts
const ported = CompiledKeyMatcher.fromJson(
  JSON.stringify({ keys: ["passwd"], case_fold: "unicode" }),
);
try {
  ported.matchingKey("paſswd"); // "passwd"
} finally {
  ported.free();
}
```

`maxInputChars` (the portable `max_input_chars`) caps the Unicode scalar
values one queried key may hold, counted the way every other input cap counts
them: a valid surrogate pair is one scalar, and a lone surrogate is one (never
two UTF-16 units). The count is measured on the caller's own string before any
copy into the module, so an oversized key is answered for its length alone.
`onLimitExceeded` (the portable `on_limit_exceeded`) selects the answer past
the cap: `"throw"` (the default) throws `input_limit_exceeded`, while
`"match"` fails closed for `isSensitive`, returning `true` without scanning.
`matchingKey` throws under both policies, because a matched key name can never
be fabricated from a key nobody scanned.

```ts
const capped = CompiledKeyMatcher.fromKeys(["token"], { maxInputChars: 8 });
try {
  capped.isSensitive("x.token");                     // true
  capped.matchingKey("http.request.header.token");   // throws input_limit_exceeded
} finally {
  capped.free();
}
const closed = CompiledKeyMatcher.fromKeys(["token"], {
  maxInputChars: 8,
  onLimitExceeded: "match",
});
try {
  closed.isSensitive("http.request.header.token");   // true, fail-closed, never scanned
  closed.matchingKey("http.request.header.token");   // throws input_limit_exceeded
} finally {
  closed.free();
}
```

Both limit fields are nullable in the portable document: absent or `null`
means unbounded for `max_input_chars` and `"throw"` for `on_limit_exceeded`,
while an unknown policy spelling or a non-integer, negative, or
above-`u32::MAX` cap is `invalid_spec`.

## Disposal

A compiled handle holds memory on the WebAssembly heap that JavaScript's
garbage collector cannot reclaim, so it must be released explicitly. `free()`
in a `finally` does that on every runtime the package supports, and still
releases the handle when a scan throws mid-batch:

```ts
const redactor = CompiledRedactor.fromRules(rules);
try {
  // ... scan as many texts as the batch holds
} finally {
  redactor.free();
}
```

A runtime with explicit resource management — Node 24+, and Bun — can spell
the same lifetime as a `using` binding, which calls the handle's
`[Symbol.dispose]()`, `free()` under another name, however the block exits.
Node 22 rejects that syntax at parse time, so there the `finally` form above is
the one to copy:

```ts
using redactor = CompiledRedactor.fromRules(rules);
// ... scan as many texts as the batch holds; disposal runs at the block's end
```

Releasing twice is harmless — a double `free()` is a no-op — and every call on
a released handle fails immediately with `handle_disposed`, before anything
reaches the freed memory:

```ts
const redactor = CompiledRedactor.fromRules(rules);
redactor.free();
redactor.free(); // no-op
redactor.scrub("sk-abc12345");
// TorsError: code "handle_disposed" — compile a new redactor instead
```

## Errors

Every failure is a `TorsError` with a stable `code` — match on the code, not
the message. The current release emits the closed set of codes below;
`TorsErrorCode` includes `string & {}` so future codes still arrive as
`TorsError`.

| code | meaning |
|---|---|
| `argument_not_utf8` | a config argument (`mode`, `salt`, a selected rule or family name, `specJson`, `folded.text`) holds a lone surrogate and has no UTF-8 spelling |
| `invalid_argument` | a string-typed argument (`text`, `mode`, `salt`, `key`, `specJson`, `folded.text`) is not a string; a numeric limit is negative, fractional, non-finite, or above `u32::MAX`; `foldFullstop` is non-boolean or `true` for a table mode; a folded object's length or origin maps are inconsistent; unfold coordinates are empty or out of bounds |
| `invalid_json` | a JSON argument does not parse: a spec document, a rule-name selection, or a preset word other than `"default"`/`"all"`; the span collection is not an array; folded coordinate/map data or span metadata contains a `BigInt` or a cycle; or reading folded coordinate/map fields, span metadata, or caller-built origin-map entries throws |
| `invalid_spec` | a spec document parses but is not a valid spec (unknown field, missing name, …) |
| `invalid_rule` | an unknown rule or other closed-vocabulary name |
| `invalid_mode` | an unknown fold, strip or control mode name |
| `span_limit_exceeded` | one scan needed more redactions than `maxSpans` allows |
| `round_limit_exceeded` | a multi-round scan did not converge within `maxRounds`, or a later round exceeded its growth ceiling |
| `char_limit_exceeded` | folding exceeded a valid `maxChars` limit |
| `input_limit_exceeded` | a scan's text or a key matcher's query holds more Unicode scalar values than the configured `maxInputChars`; a scrub, compiled `contains`, or key-matcher `isSensitive` call surfaces it only under `"throw"`, while every report and every oversized `matchingKey` query always throws it |
| `handle_disposed` | a compiled handle was used after `free()` |
| `internal_error` | the engine refused a state it should never reach |
| `wasm_unavailable` | the compiled module could not be loaded (a bundled build that inlined it) |
| `wasm_error` | the compiled module itself failed |
| `unsupported_runtime` | a browser/worker/edge-light build resolved the stub entry point |

## Bundling

Keep the package external so `dist/pkg/` (the compiled module) travels beside
it in a server bundle: `serverExternalPackages: ["@azx-pbc/tors"]` in
`next.config.*`, `external: ["@azx-pbc/tors"]` in esbuild and Bun, or
`ssr: { external: ["@azx-pbc/tors"] }` in Vite.
A bundled build that inlined the package fails with `wasm_unavailable` and the
same instruction in its message. A browser, Edge, or service-worker build
resolves the manifest's `browser` condition, which throws
`TorsError("unsupported_runtime", …)` at import.

## Dependency discipline

The crate behind the package (`tors-wasm/`) is a standalone, non-workspace
build over `tors-core`'s `redaction,fold,utf16` feature graph: four direct
dependencies (tors-core, serde, serde_json, wasm-bindgen), plus the held
`unicode-normalization` 0.1.25 (UCD 17.0.0) that `fold` elects, and zero other
forbidden crates in the active normal dependency graph (`cargo tree
--manifest-path tors-wasm/Cargo.toml -e normal`). Its lockfile goes through the
same `cargo deny` license, advisory, ban, and source gate as the rest of the
repository. See [Dependencies and licensing](dependencies.md).
