# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `tors`, please report it
responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, please use [GitHub Security Advisories](https://github.com/AZX-PBC-OSS/tors/security/advisories/new)
to report vulnerabilities privately.

## Response Timeline

- **Acknowledgment:** Within 48 hours
- **Initial Assessment:** Within 5 business days
- **Fix or Mitigation:** Depends on severity, typically within 30 days for high-severity issues

## Scope

This policy covers every artifact `publish.yml` ships: `tors` itself (the Rust
extension and its Python bindings), the second wheel `tors-documents` (the
`tors.documents` payload and its engines), the `@azx-pbc/tors` npm package (the
WebAssembly build), and the `tors-core` crate on crates.io — plus their CI/CD
pipeline. Vulnerabilities in third-party dependencies (PyO3,
`unicode-normalization`, the document engines and HTML/URL parsers
(`pdf_oxide`, `anydoc`, `office_oxide`, `html-to-markdown-rs`, `legible`,
`html5ever`, `url`), or others in `Cargo.lock`/`uv.lock`) should be reported to
their respective maintainers; if you're unsure who owns a dependency, report it to us
and we'll help route it.

The documented log-scrubbing grammar is part of the reviewed contract:
`scrub_log_text`, `CompiledRedactor`, and the `log:*` builtins redact by a
documented lexical grammar rather than a full URL, query-string, or log
parser. Where that grammar cannot tell a credential from surrounding log text
it discloses the residual instead of guessing. `docs/api.md` records each
userinfo lane's boundaries, including the canonical-port glued-field boundary,
how non-canonical port spellings behave across `uri_userinfo`,
`uri_userinfo_full`, and `uri_userinfo_passwordless`, the two residual
ambiguities, and the percent-encoding remedy. Behaviour those entries document
(including fail-closed whole masks and per-lane non-firing shapes) is expected
behaviour, not a vulnerability; under-redaction outside the disclosed
boundaries is in scope. The `api_key_headers` lane's RFC 9110 comma-OWS
handling belongs to the same disclosed grammar: a bare value masks bare list
elements across comma-OWS separators (a comma followed by SP or HTAB) until a
terminator, empty list elements and `=`/`==`-padding-shaped elements mask with
it, and trailing whitespace-delimited non-anchor logfmt fields, active-owner
anchors with complete coverage, following query fields, and outer closers stay outside
the mask. Inactive or owner-declined reserved anchors shadow generic logfmt
preservation and fail closed (`x-api-key: Cookie: sid=secret123` and
`x-api-key: access_token=prefix secret123` become `x-api-key: ***` when their
owning lane is inactive or the tail is incomplete). Its residuals
are disclosed in `docs/api.md` rather than guessed at: ordinary prose after an
explicit header separator and a `, ` separator masks as credential material, a
nonempty generic `name=value` element after comma-OWS is preserved as a
trailing field, and whitespace that is not RFC 9110 OWS ends the list. Quoted
and mixed comma-OWS lists mask atomically (`x-api-key: "KEY_ONE", "KEY_TWO"`,
`x-api-key: k1, "k2"`, `x-api-key: k1, "k2", k3`, and
`x-goog-api-key: k1,k1; "k2","k2"` become `x-api-key: ***` /
`x-goog-api-key: ***`), with preserved `***` or correlation-token first
elements traversing the list, glued quoted tails failing closed over the rest,
and wrapper-quoted lists keeping their outer wrapper (including
raw-string-wrapped headers, where a trailing escaped opener stays preserved
and an unterminated escaped element keeps its closing wrapper); closer-led
lists stay a preserved control. `auth_headers_strict` has its own comma rules (its
single-credential boundary and its breaking unknown-scheme changes are
disclosed below), and `LOG_RULES_DEFAULT` leaves `api_key_headers` untouched.

The header lanes also bound URI-query parameters when a name is immediately
preceded by `?` or `&` with an `=` delimiter. Across the six `api_key_headers`
names the bare value stops at ASCII or Python Unicode whitespace, a literal
`\t`, `&`, and record `,`/`;` boundaries while compact `,`/`;` stay value
content. Across the three `auth_headers_strict` names (`Authorization`,
`Proxy-Authorization`, and `proxy_authorization`), those URI-query whitespace
and record boundaries apply to recognized schemes and scheme-collapsed
correlation tokens, while unknown schemes and opaque or punctuation-led values
fail closed through a closed quote, a structural closer, `&`, a logfmt field, or
end of record. When `api_key_headers` is
active (standalone, composed with `uri_query_creds*`, or under
`LOG_RULES_ALL`), it owns `[?&]api_key=` in the conninfo pass and advances past
the exact owned value extent, so JSON and shell wrappers stay valid, compact
JSON siblings still mask, and a clean `?api_key=***` returns the input unchanged
(`is s` in Python) with zero `CompiledRedactor` spans; `LOG_RULES_DEFAULT`,
standalone `uri_query_creds_extended`, and standalone `uri_query_creds_bare`
keep their existing owned one-span behavior (the shared-six `uri_query_creds`
selection does not match `api_key`). Leading literal `\t`/`\n`/`\r`
whitespace stays outside the owner/auth mask (`?api_key=\t***`,
`?authorization=\tBearer ***`), while standalone conninfo and
`LOG_RULES_DEFAULT` mask the whole token (`?api_key=***`). The query walks,
narrow spaced status-tail walk, and active-owner cursor advance are forward-only
linear scans with
bounded stack state. Clean no-edit fixed points allocate nothing on a
rule-free `Cow::Borrowed` path: standalone `auth_headers_strict`,
`api_key_headers`, clean `[?&]api_key=***`, these URI-query boundary walks,
`:: <status>` walks, active-owner `[?&]api_key=` cursor advances, and
unbracketed conninfo scans. Companion strict+legacy scans keep their strict frames inline
through eight frames and spill linearly above that, while plain bracketed
conninfo lines allocate linearly through the line-scoped bracket index
(including equal-splice fixed points such as
`{"url":"https://x?password=***"}`), and multi-opener/nested conninfo lines
additionally retain bounded line container views for escape arities `0..=8`
(at most 9 `O(N)` builds per line, keeping total work and retained memory
`O(N)` with a fixed constant) with `O(log K)` active-container lookups and
line-scoped sibling-sequence memoization; escape arity above 8 fails closed.

Under `auth_headers_strict` and `LOG_RULES_ALL`, a bare unquoted-key frame
holding a scheme-collapsed `scrub_secrets` correlation token whose head is in
`AUTH_HEADER_SCHEMES` (`Bearer~<12 lowercase
hex>`) is preserved with clean trailing diagnostics, while quoted,
escaped-quoted, double-escaped-quoted, wrapper-quoted, and quoted-key frames
stay excluded. Trailing text after the token is a lexical boundary, not a
certification that the remainder is benign: glued material, a nested known
scheme, a following emitted correlation token, a trailing `***` prefix, and an
inactive reserved anchor fail closed. Known-scheme single-token credentials
across the auth-header lanes and bare scheme-collapsed correlation tokens under
`auth_headers_strict` / `LOG_RULES_ALL` preserve a narrow whitespace-flanked
`:: <HTTP 3-digit status 100..=599>` diagnostic tail at an existing clean
boundary. Under `auth_headers_strict` and `LOG_RULES_ALL` only, scheme-less
and unknown-scheme values still mask whole (`Authorization: opaque_tok :: 401`
becomes `Authorization: ***`); `auth_headers` and `auth_headers_extended`
leave `opaque_tok :: 401` unchanged, while `auth_headers_extended` masks a
credential-shaped scheme-less token (`opaque_tok_with_digit_123456 :: 401`
becomes `*** :: 401`). `auth_headers`, `auth_headers_strict`, and
`LOG_RULES_ALL` fail closed on every other colon form each lane recognizes,
including `:`, `:::`, `::401`, out-of-range statuses, glued status text, and a
structural colon run after the status, with all colon and container-bracket
protections intact.
`auth_headers_extended` keeps its existing single-token trailing-prose behavior
for those other forms.

The auth-header lanes carry the same contract. In non-strict lanes
(`auth_headers`, `auth_headers_extended`, and default `LOG_RULES_DEFAULT`),
an eligible ASCII-alpha-led unknown scheme (including `_ . + ~` punctuation)
followed by horizontal whitespace masks only its proved credential when the
credential clears the structural or single-leading-token proof, and keeps the
scheme word (`Authorization: SSWS tok123` becomes `Authorization: SSWS ***`,
`Authorization: custom_scheme tok123` becomes `Authorization: custom_scheme
***`, while `Authorization: unable to authenticate` stays). A known scheme in
`AUTH_HEADER_SCHEMES` keeps its scheme prefix in every non-strict lane,
including `AWS4-HMAC-SHA256` and `aws4-hmac-sha256`. An unknown scheme
candidate that the scheme-less opaque arm also claims, meaning a token of at
least sixteen bytes carrying an opaque tell such as dense or sparse mixed
case, a hyphenated or UUID shape, a digit, or opaque punctuation (`_ . + ~`),
is ambiguous; when a proved credential follows, the whole value fails closed
while clean trailing diagnostics after the credential survive
(`Authorization: AbcdefGhijKlmnop status=200` becomes `Authorization: ***`,
`Authorization: opaque_tok_with_digit_123456 tok123` becomes
`Authorization: ***`, `Authorization: CustomSchemeSignature token=secret
status=200` becomes `Authorization: *** status=200`, and `Authorization:
CustomSchemeSignature tok123 :: 401` becomes `Authorization: *** :: 401`).
The earlier `CustomSchemeSignature ***` scheme-preservation promise is
withdrawn because the same bytes can be an opaque credential. Exact `***`
markers and `scrub_secrets` correlation tokens are preserved while only the
ambiguous candidate word masks (`Authorization: AbcdefGhijKlmnop ***` becomes
`Authorization: *** ***`). A punctuation-bearing candidate the opaque arm
claims with no proved trailing credential keeps the lane's established opaque
behavior: `Authorization: opaque_tok_with_digit_123456 :: 401` is unchanged
in `auth_headers` and the default rules and becomes `Authorization: *** ::
401` in `auth_headers_extended`. A short plain lowercase
single word after an unknown scheme stays unmasked unless quoted or in a
list. Non-strict unknown-scheme spans are credential-only and atomic for
unambiguous schemes, and whole-value and atomic for ambiguous candidates, so
allowlist subjects follow the same split. `auth_headers_strict` and
`LOG_RULES_ALL` keep their existing canonical-frame outputs on
strict-owned canonical frames (`Authorization`, `Proxy-Authorization`,
`proxy_authorization`); legacy-only complement frames (`X-Authorization:`
and Unicode-folded names) mask unknown-scheme credentials in place under
`LOG_RULES_ALL`, and nested legacy unknown-scheme frames inside
strict/API-key values fail closed as reserved anchors. When selected
together,
`auth_headers_strict` completely subsumes `auth_headers_extended`. Paired with
`auth_headers`, it runs the legacy scan only outside strict-owned header
frames, which preserves hyphen-prefixed `*Authorization:` suffixes, CPython
`re.IGNORECASE` Unicode-folded header names, standalone
`Bearer`/`Token`/`Basic` credentials, and outer structural closers such as `)`
under `LOG_RULES_ALL` without re-masking the strict result. `bare_bearer` and
`bare_bearer_strict` remain independent lanes and both still apply when
selected together. `auth_headers_strict` ends a
known-scheme credential at the RFC 9110 single-token or closed-quote boundary
so trailing diagnostic log prose survives. Nested known schemes, leading,
unclosed, or quote-desynchronized quoted strings, closer-led values, glued
credential suffixes, and quoted header frames retain their fail-closed masks.
Values no scheme vouches for fail closed too, and because the lane cannot tell
a second credential from diagnostic prose behind an unknown scheme word, its
unknown-scheme boundary masks a bare comma-OWS list whole
(`Authorization: CustomScheme k1, k2` and
`Authorization: CustomScheme k1, status=200` become `Authorization: ***`)
and a bare first token masks a following non-anchor field
(`Authorization: opaque_tok status=500` becomes `Authorization: ***`, where
earlier releases returned `Authorization: *** status=500`). A bare
`token68` credential with one or more trailing `=` bytes (`abc=` or `abc==`)
is credential material in both lanes rather than an empty `name=` field
(`Authorization: Bearer abc==` becomes `Authorization: Bearer ***`,
`x-api-key: prefix abc==` becomes `x-api-key: ***`). A value made only of
commas stays unchanged (`Authorization: ,,`) and a known scheme keeps its
single-credential comma boundary (`Authorization: Bearer k1, k2` still
becomes `Authorization: Bearer ***, k2`); trailing logfmt after a resolved
credential or list survives (`Authorization: opaque_tok, next=1` becomes
`Authorization: ***, next=1`, and
`Authorization: CustomScheme k1, k2 request_id=abc` becomes
`Authorization: *** request_id=abc`). On bare-led unknown-scheme or scheme-less
lists, quoted and mixed strict header lists mask atomically
(`Authorization: "KEY_ONE", "KEY_TWO"`, `Authorization: k1, "k2"`,
`Authorization: CustomScheme k1, "k2"`, and
`Authorization: CustomScheme k1, "a status=SECRET"` all become
`Authorization: ***`); a quoted element with trailing credential material or a
glued tail fails closed over the rest of the value
(`Authorization: CustomScheme k1, "k2" extra_secret` becomes
`Authorization: ***`, and
`authorization=CustomScheme k1, "k2" extra_secret&status=500` becomes
`authorization=***&status=500`), while a quoted-key record boundary keeps the
following sibling (`Authorization: CustomScheme k1, "next": "safe"}` becomes
`Authorization: ***, "next": "safe"}`), and a leading `#auth-param` list
(`Authorization: CustomScheme id=1, "value"`) fails closed to
`Authorization: ***`. A `'` and an
`&` never join an unknown scheme name, so repr-style outer quotes and
query-`&` boundaries keep working. The known-scheme single-credential
boundary is itself a breaking change from earlier releases,
which masked the whole suffix after a known-scheme credential. The auth-header frame owner is shared by the lanes and the reference oracle.
A quote immediately after a delimiter that matches an adjacent wrapper quote is
a genuine empty wrapper only when the post-quote tail is clean or delegates to
an active anchor; otherwise it is the value's own quote opener. So
`"Authorization: "CustomScheme SECRETALPHA123"` becomes
`"Authorization: "CustomScheme ***"` in `auth_headers`, default, and extended
lanes, and `"Authorization: ***"` in `auth_headers_strict` and `LOG_RULES_ALL`
(its `X-Authorization` spelling masks through the legacy complement under
`LOG_RULES_ALL`). A plain wrapper followed by an escaped value quote
(`{"msg": "Authorization: \"CustomScheme SECRET123\""}`) is an
escaped-quoted value frame: non-strict lanes preserve the escaped closer and
outer quotes (`{"msg": "Authorization: \"CustomScheme ***\""}`), while
strict and `LOG_RULES_ALL` mask the frame body
(`{"msg": "Authorization: \"***\""}`). Canonical plain and key-quoted frames
keep their established outputs. Malformed escaped-wrapper known-scheme frames
are a reconciled frame class: extended now masks them, strict preserves the
escaped opener and scheme instead of masking the whole wrapper, and a glued
adjacent-wrapper known-scheme frame in standalone extended masks the
credential in place.

Under `CompiledRedactor`, `allow_exact` matches the whole candidate
atomically, while `allow_prefixes` splits bare comma-OWS list elements on
`log:api_key_headers` and `log:auth_headers_strict` only when a prefix matches
the whole candidate from its start (a prefix that matches only a later element
fails closed and masks the whole candidate). The leading shape of the value
decides atomicity: bare-first comma-OWS lists split so each non-exempt element
is judged separately (including mixed lists such as
`CustomScheme public-a, token=secret`), whereas quoted values, frame-led bare
values, and leading `#auth-param` lists such as
`CustomScheme public-a=1, secret-b=2` stay one atomic candidate, exempting
whole when matched (including via a quote-containing prefix like
`CustomScheme "public-`) and masking whole otherwise. In a fused `log:all`
preset, a strict whole-candidate exemption can still be masked by a non-strict
companion credential-only span; standalone `log:auth_headers_strict` preserves
it. Frame punctuation is
read syntactically: an initial colon-glued or repeated `&` run masks
(`Authorization: &mac=TOPSECRET123` becomes `Authorization: ***`), while an
`=`-delimited query field and spaced `& <field>` stay unchanged
(`authorization=&next=1`, `Authorization: & status=200`). Container brackets
are matched structurally on the line, so clean matched frames stay intact
(`(Authorization: ) status=200` and `[(Authorization: Bearer ), (x-api-key: )]
status=200` under `LOG_RULES_ALL`) while orphan or excess leading closers fail
closed (`Proxy-Authorization: ] mac=TOPSECRET123` becomes
`Proxy-Authorization: ***`; `(Authorization: )) status=200` becomes
`(Authorization: ***`); only a comma re-arms an opener of kind `(`, `[`, or
`{` that just closed an item. Known-scheme leading commas mask across all
nineteen schemes (`Authorization: Bearer , TOPSECRET123` becomes
`Authorization: Bearer ***`), and an empty initial semicolon no longer
fabricates a mask (`Authorization: ;;` and `Authorization: ;, status=200` stay
unchanged). `api_key_headers` shares the same punctuation, container, and
empty-quote grammar: `x-api-key: ;;` stays unchanged while its pinned
`x-api-key: ;&next=1` still becomes `x-api-key: ***&next=1`. A glued
`; &<field>=<value>` or orphan `; ] <field>` tail fails closed (a spaced
`; & <field>` stays prose). An immediately empty wrapper quote whose close
glues credential content masks through the bare grammar, closer-led
empty-quote tails fail closed (`Authorization: ) "" status=200` becomes
`Authorization: ***`), and `Authorization: Bearer "" db prose`, a clean empty
wrapper frame, and a matched frame (`(Authorization: ) "" status=200`) stay
unchanged. Punctuation, container-bracket, and empty-quote handling is linear
in the input, with container-frame work on an active line bounded by the
furthest queried offset on that line; cold multi-anchor handoff chains remain
O(N log N), conninfo's line-scoped sibling-sequence verdict memo adds its
`BTreeMap` log factor, and strictly linear time is not claimed when inline
memo span/range/map storage spills to sorted storage (including the cookie
wrapper line index, which spills `plain_spans` to a sorted `Vec` and `encoded`
to a `BTreeMap`, with logarithmic lookups past inline capacity), or when more
than four concurrent strict-tail keys share one probe bank. The `;&<k>=<v>` shape
(`Authorization: ;&mac=TOPSECRET123` becomes
`Authorization: ***&mac=TOPSECRET123`) and a resolved-prefix `&<k>=<v>` shape
(`Authorization: Bearer Token &mac=TOPSECRET123` becomes
`Authorization: Bearer *** &mac=TOPSECRET123`) are disclosed syntactic
boundaries, not accidental leaks. The residual class is disclosed in `docs/api.md`: a second word after a resolved credential
(`Authorization: Bearer secret1 secret2`), an already-masked or correlation
token suffix (`Authorization: Bearer *** secretmaterial`,
`Authorization: Bearer *** "secret"`,
`Authorization: Bearer github~abc1234def56 trailing`), a nested `Bearer`
credential behind an already-masked one
(`Authorization: Bearer *** Bearer 1234567890`), a nested unknown scheme
(`Authorization: Bearer CustomScheme secret-value`), a non-ASCII homoglyph key,
legacy hyphen-prefixed or Unicode-folded auth headers under strict and
API-key lanes (which fail closed across them instead of delegating),
and the difference between default one-round staged `CompiledRedactor` passes
and `scrub_log_text`'s ordered multi-round fixed point. Anchor delegation across
lanes follows the same contract: a valid PEM private-key header
`-----BEGIN PRIVATE KEY-----` or `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----`
is preserved unconditionally. Every other value-start and mid-value anchor
(including post-quote and post-escape) is preserved only when its owning lane
is active and the anchor satisfies that owner's complete-coverage grammar:
`Cookie:`/`Set-Cookie:` with an RFC 6265 `<cookie-name>=` for `cookie_headers`,
an OAuth parameter key with a non-empty value for `oauth_tokens`, an API-key
header for `api_key_headers`, and a nested auth header for
`auth_headers_strict`. The `auth_headers_strict` and `api_key_headers` owner
checks also prove complete coverage through a safe tail boundary before
delegating; an empty frame is delegable only at that same safe boundary.
Partial owners (`oauth_tokens` and
quoted/escaped-quoted `cookie_headers`) require a complete value at a safe
boundary (EOF or EOL, an outer closer, a trailing non-anchor logfmt field, or
a clean iterative anchor chain); multi-word, quoted, list, glued, non-query
`&`, and dirty-chain tails fail closed at the outer lane. Strict and API-key
lanes gate nested `Authorization`/`Proxy-Authorization`/`proxy_authorization`
strictly on `auth_headers_strict` being active, never on the legacy
`auth_headers` lane, and never delegate legacy hyphen-prefixed or Unicode-folded
auth headers. Payloads that fail the owning lane's grammar (for example
`Authorization: Cookie: plainsecretvalue`, `Authorization: -----BEGIN secret123`,
and `Authorization: access_token=, secret123`) fail closed to `***`. Running
`auth_headers_strict` or `api_key_headers` without a companion owning lane
fails closed over foreign anchors (`Authorization: Cookie: sid=secret123` and
`Authorization: access_token=prefix secret123` become `Authorization: ***`,
`Authorization: Bearer x-api-key: secret123` becomes
`Authorization: Bearer ***`, and `x-api-key: Cookie: sid=secret123` becomes
`x-api-key: ***`); composing the owning lanes preserves complete anchors
(`Authorization: Cookie: sid=secret123` becomes `Authorization: Cookie: ***`).
When an owning lane is active, whether from the selected rule set or from
another builtin compiled into the same `CompiledRedactor`, the non-strict auth
scanners preserve that owner's valid anchors so the owning lane masks the
following secret. Non-query `&` ends a colon-framed value only before a
complete active handoff, a non-anchor logfmt field, or an empty record tail,
while `&` in an `=`-delimited query field ends a clean field, with a tail
rejected by the active lane's guard failing closed across the separator;
`x-api-key: access_token=tok&secret2` becomes `x-api-key: ***` while
`x_api_key=access_token=tok&secret2` becomes
`x_api_key=access_token=***&secret2`. Handoff validation is iterative and
keeps one stack-allocated memo per lane scan (two interval slots, one per
query-field context, restricted to
stateless unquoted OAuth spans, an exact last-candidate cache keyed by anchor
context, cold-path `BTreeMap`s for multi-anchor chain verdicts, multi-step
handoff chains, and nested legacy empty-header chains, two verified bare
fail-closed record-suffix ranges, a shared two-slot
verified prose-tail bank recording clean endpoints and negative-rejection
ranges, and conninfo's line-scoped sibling-sequence verdict memo), so ordinary
anchor paths stay linear and cold multi-anchor chains are O(N log N), with no
heap allocation for the memo on ordinary single-anchor paths; deferred `api_key`
owner/fallback suppression's sort/partition path and conninfo's line container
views add their own bounded factor: escape arities `0..=8` build at most 9
`O(N)` line views per line (total `O(N)` work and retained memory), with
`O(log K)` active-container lookup and a stack-inline slot for a single
opener; escape arity above 8 fails closed.
The punctuation, container-bracket, and empty-quote grammar work is linear in
the input and does not change the cold multi-anchor O(N log N) bound.
Strictly linear time is not claimed when inline memo span/range/map storage
spills to sorted storage (including the cookie wrapper line index, which
spills `plain_spans` to a sorted `Vec` and `encoded` to a `BTreeMap`, with
logarithmic lookups past inline capacity), or when more than four concurrent
strict-tail keys share one probe bank. `cookie_headers` masks
comma-joined quoted cookie lists whole (`Cookie: theme="dark",
session=SECRETVALUE` and `Cookie: a="foo', bar", b=SECRET` become
`Cookie: ***`), keeps a quoted-key record boundary
(`Cookie: theme="dark", "user": "ada"` becomes `Cookie: ***, "user": "ada"`),
ends cleanly at real or literal newlines, and is fail-closed when a suffix is
neither a continuation nor a record boundary
(`Cookie: theme="dark", status=500` becomes `Cookie: ***`). Valid
mid-value PEM private-key headers are preserved
unconditionally across the auth and bare-Bearer lanes because the header text
is never credential material; the PEM key block is left to `secret_tokens` or
`pem_key_truncated`. A pre-existing `***` immediately before a preserved anchor
keeps its exact width in one round, so
`Authorization: Bearer ***Cookie: sid=secret123` becomes
`Authorization: Bearer ***Cookie: ***` and never grows to `****Cookie:`.
Under `LOG_RULES_DEFAULT`, the default tuple includes `auth_headers`,
`cookie_headers`, `oauth_tokens`, and `secret_tokens`, so
`Authorization: Bearer Cookie: sid=secret123` becomes
`Authorization: Bearer Cookie: ***` and
`Authorization: Bearer access_token : secret123` becomes
`Authorization: Bearer access_token : ***`, while
`Authorization: Bearer x-api-key:secret123`,
`Authorization: Bearer x-api-key=secret123`, and
`Authorization: Bearer Authorization=opaque_tok` remain fully masked because
`api_key_headers` is opt-in. Standalone `auth_headers` and
`auth_headers_extended` with no companion owning lane keep their existing
behavior on non-PEM anchor-shaped values, such as
`Authorization: Bearer Cookie:sid=secret123` becoming
`Authorization: Bearer ***`. A `CompiledRedactor` unions active owners across
all builtin rules in its spec, so separately composed same-stage or
multi-stage builtins preserve each other's valid anchors just like `log:all`,
while standalone compiled auth builtins keep the same non-regression. Those
are expected behaviour at the documented boundary, not vulnerabilities;
under-redaction outside the disclosed boundaries is in scope.

A serialized multi-value header array (a quoted header key followed by `:` and
`[`) is masked per string element in place across all eleven HTTP credential
header names and the five lanes: `cookie_headers` (`set-cookie`, `cookie`;
cookie-shaped elements mask, non-cookie prose is rescanned), `api_key_headers`,
and the colon-only `authorization`, `proxy-authorization`, and
`proxy_authorization` names in `auth_headers`, `auth_headers_extended`, and
`auth_headers_strict`. Valid JSON and Python `repr` framing is preserved at
compact, pretty LF/CRLF, repr, depth-1 JSON-in-JSON, `repr(json.dumps(...))`,
mixed `json.dumps(repr(json.dumps(...)))`, and depth-2 forms, with JSON/Python
scalars and preserved elements (`"***"`,
empty/whitespace strings, correlation tokens, valid PEM private-key headers)
left verbatim and other bare unquoted tokens failing closed to `***`. In
`CompiledRedactor`, allowlists judge each emitted candidate span
(credential-only for known-scheme auth lanes and unambiguous unknown-scheme
non-strict candidates, whole-value for ambiguous or strict unknown-scheme
candidates, element content for whole-element lanes) and every emitted mask
span is its own edit for
`allow_exact`/`allow_prefixes`, literal/template/token replacements, and
`max_spans`; a prose element or bare-led comma list can emit more than one
span. Every reported span is UTF-16 on the Node/Bun surface, so
`slice(start, end)` recovers the exact masked span.

Explicit out-of-scope deferrals under this serialized-array path (not
supported, and never claimed as fixed):

1. `oauth_tokens` arrays (`{"access_token": ["t1", "t2"]}`).
2. Go `fmt.Printf` unquoted bracket syntax (`map[Set-Cookie:[...]]`) and bare
   unquoted `[` values (`x-api-key: [k1]`).
3. Python tuple serialization (`{'x-api-key': ('k1', 'k2')}`).
4. Closer-led comma lists (`x-api-key: k1, (k2), k3`).
5. The pre-existing scalar Basic `auth_headers` no-op span on
   `Authorization: Bearer ***` (including nested scalar headers reached via
   prose reentry).
6. Arbitrary self-matching custom-replacement idempotence and caller
   replacement JSON-escaping (the engine masks with a destination-safe built-in
   and does not JSON-escape arbitrary caller replacement text).

The compiled redactor's multi-round mode is fail-closed by construction.
`max_rounds` (default `1`, accepted range `1..=32`) bounds how many
value-changing rounds one scan may run; a scan whose text is still changing
after the last round fails with the `round_limit_exceeded` error kind
instead of returning a
partly redacted answer, and a later round's expansion is capped at
`max(8 * input_bytes, 65536, 2 * first_round_output_bytes)`, refused with the
same kind before the bytes are copied. On later rounds, an edit whose
replacement reproduces its source bytes charges nothing, so a rule that
merely re-fires on its own `***` cannot exhaust the budget. A round with no
changing edits stops successfully. Both refusals route through the configured
limit policy, and report and resolved span answers refuse under either policy,
because a report cannot be fabricated from a scan that did not converge.
Single-input inspections (`contains`, `matched_labels`, and unresolved span
reports) never run later rounds.
A partly redacted result is therefore never returned as if it were clean;
the error identifies the rule and stage still firing at the limit without
including matched input bytes so the caller can inspect the rule interaction
or raise `max_rounds` deliberately.

Same-stage overlap resolution in `CompiledRedactor` follows two explicit
boundaries. First, when every surviving candidate in an overlap cluster is
either a `context` rule with `redact_target="value"` and a non-empty value
sharing the same value start, or a capture-targeting `kv` rule
(`preserve_key=True` or `mask_capture`, excluding `drop`) sharing the exact
same non-empty value capture and closing boundary, the candidates act as
alternative grammars for that field and the ranked winner (highest priority,
longest original span, earliest start, lowest rule index, longest capture)
selects the redacted value extent, preserving the anchor or key frame and any
non-secret delimiter outside the winner's value. When a `context` value rule
with a shorter value outranks a longer-value `context` rule on the same field
under that ranking order (higher priority, or at equal priority a longer full
original span including the anchor), the winning rule is authoritative for that
value's extent and leaves any loser-only tail outside the edit; when rules
share the same anchor at equal priority, the longer match still wins
fail-closed, and any incompatible rule overlapping any member of the cluster
reverts the whole cluster to fail-closed union redaction. Second, in every
non-alternative cluster, a frame-preserving winner falls back to whole-union
redaction if the union expands past the winner or if any non-empty losing
candidate's redaction window falls outside the winner's capture (for example,
a secret or PII span inside an unredacted anchor phrase), while exact same-span
full-match priority overrides against a non-empty capture continue to honor the
higher-priority frame. Before clustering, a nested log-builtin candidate that
starts at its anchor frame's value boundary is dropped when an outranking
surviving log-builtin candidate fully covers that anchor frame and either
covers the nested candidate whole or ends at a `&` query separator before its
fail-closed tail, reflecting the canonical ordered chain erasing the nested
anchor; both candidates' own filters run first, so an exempt or rejected outer
owner cannot hide the nested credential.

The `url` rule's `allow_hosts` field carries its own disclosed boundaries.
The rule matches a whole RFC 3986 ASCII URL token (scheme through path,
query, and fragment) by a linear, regex-free scan, and `allow_hosts` (an
exact hostname, an IPv4/IPv6 address, or a `*.domain` wildcard matching one
or more subdomain labels but never the bare domain) keeps a matching host's
tokens in the clear. Five security boundaries are fixed:

- A URL carrying `userinfo@` is never exempt, even on an allowlisted host,
  so credentials cannot ride an allowlisted host.
- A folded scan (`scrub_folded`, `contains_folded`, and the other folded
  lanes) evaluates `allow_hosts` against the original stage text, so an
  invisible character the fold would splice into the host name cannot borrow
  an exemption (`docs.exa\u200bmple.com` does not match
  `docs.example.com`).
- A non-canonical or percent-encoded host, an empty RFC 3986 port before
  `/`, `?`, or `#`, non-framing authority residue after a host or port, or a
  rejected host shape, invalid bracketed literal, or empty host followed by a
  component (`/`, `?`, `#`) or non-framing residue fails closed: a `%2e`
  lookalike, sub-delim host, empty port, port or host residue, repeated
  trailing-dot spelling, `https://a..b/?token=...`, `https://.example.com/?token=...`,
  `https://[:::]/?token=...`, or `https://?token=...` redacts the whole URL
  token rather than matching against `allow_hosts` (while bare or prose
  spellings without a component such as `https://`, `https://, next`,
  `https://.`, `https://.invalid`, and `https://[:::]` remain unmatched).
- Matching is leftmost non-overlapping on the whole URL token, so allowing an
  outer URL's host exempts the entire matched token, including a second URL
  embedded in its query string (`https://metrics.example.com/r?next=https://secret.test/x`
  stays in the clear in full when `metrics.example.com` is allowlisted, and
  is redacted in full otherwise). Allowlist an outer URL only when its whole
  token, embedded URLs included, is safe to expose.
- JSON-escaped URL tokens and unescaped non-ASCII IRIs: the scanner anchors on
  literal `://`, stops at `\` rather than decoding JSON escapes (so
  `\/`-escaped URLs such as `https:\/\/api.test\/v1?token=SECRET` are not
  detected unless decoded or normalized first), and is RFC 3986 ASCII-only,
  stopping at the first non-ASCII scalar so an unescaped IRI such as
  `https://de.example/wiki/München?token=SECRET123` truncates before `ü` and
  leaves any trailing `?query` or `#fragment` unredacted. Scanning with
  `scrub_folded(..., mode="ascii_printable")` recovers non-ASCII scalars
  inside an ASCII host label and any non-ASCII URL with a path, query, or
  fragment (such as `https://ü.example/x?token=SECRET123` or
  `https://例え.jp/reset?token=SECRET123`), while bare non-ASCII host-only URLs
  without a component (such as `https://例え.jp`) drop to a host-only shape
  without a component and are not matched; percent-encode IRIs per RFC 3986
  before logging, or pair `Rule.url` with `Rule.kv` or secret rules to cover
  every escaped or IDN shape.

Behaviour those entries document is expected, not a vulnerability;
under-redaction outside them is in scope.

The opt-in bare-`Bearer` lanes (`bare_bearer`, `bare_bearer_strict`) carry the
same disclosed-grammar contract in the widening direction: they extend what
masks, so their lexical boundaries are stated rather than guessed. A
credential value run ends at end of text, Python whitespace, a structural
closer (`,`, `;`, `'`, `"`, `)`, `]`, `}`, `>`), a punctuation delimiter that
terminates a credential in prose (`!`, `?`, `#`, `&`, `|`), a literal escaped
whitespace spelling (`\n`, `\r`, `\t`), a singly escaped quote, or a direct
`:` that closes the phrase (end of text, whitespace, or escaped whitespace
follows it) unless the run is itself a reserved `key:` anchor. Reserved
assignment anchors keep their names instead of being replaced by a mask. The
`=` guard uses the canonical OAuth and query parameter tables plus the auth
and API-key header names; the `:` guard uses `authorization`, the canonical
OAuth table, and the auth, cookie, and API-key header names. Preserving those
anchors keeps their values visible to any downstream rule that owns them;
it does not create an owner. Both bare lanes clamp a valid mid-value PEM
private-key header before its separator and revalidate the truncated prefix,
so `Bearer <token>/-----BEGIN PRIVATE KEY-----` masks only `<token>` and
leaves the PEM header to `secret_tokens`/`pem_key_truncated`.
`bare_bearer` and `bare_bearer_strict` stay independent lanes and both still
apply when selected together, so `bearer foo-bearer ab1234` becomes
`bearer *** ***` under `LOG_RULES_ALL`. The reserved assignment and reserved
colon guards in the bare-Bearer lanes do not consult active owners:
`Bearer access_token: secret` keeps its anchor even when `oauth_tokens` is
inactive. That remains a documented deferred boundary outside the
active-owner anchor contract. The historical `authorization` suffix rule can
also reserve a hyphenated name whose plain value has no owning lane, such as
`x-proxy-authorization` or `my-proxy-authorization`. Opting in cannot
re-expose a value the default chain already scrubs. A
punctuation delimiter or escaped whitespace spelling after a closing quote
ends the value only inside a quote frame that matches the one the scheme
opened, so an unframed challenge parameter (`Bearer realm="!admin"`) stays
whole. The residuals each boundary cannot cross are disclosed in
`docs/api.md`: an unencoded space in a `LOG_RULES_DEFAULT` query value ends
the value at the space (`?auth=Bearer abc123secret&` masks only `Bearer`;
percent-encode the space or opt into the bare-token lanes), a colon followed
by token material is value content (`Bearer abc123secret:expired`), a colon
immediately before a closing quote does not close the phrase
(`{"msg":"Bearer abc123secret:"}`), a phrase-closing colon after an
unreserved token-shaped key masks the key rather than the value
(`Bearer custom_key: value` becomes `Bearer ***: value`), and a backtick
never ends a run or opens a quote frame. Behaviour those entries document is
expected behaviour at the documented boundary, not a vulnerability;
under-redaction outside the disclosed boundaries is in scope.

Quote-aware framing across the auth-header, API-key, cookie, and OAuth lanes
scans maximal backslash runs rather than consuming pairs. A plain unescaped
outer quote closes an enclosing JSON or Python-repr string, repr-escaped inner
quotes (`\\"`) stay credential content or defer to a later outer quote, and a
real JSON string ending in a literal escaped backslash
(`{"hdr": "Authorization: foo\\", "next": "safe"}`) closes at the true
outer quote with sibling fields intact. Nested escaped frames follow their
modular depth (`1 mod 4` closer and `3 mod 4` inner quote for one escape
level; `2 mod 8` closer and `6 mod 8` inner quote for two), and literal
`\uXXXX` escapes are never decoded into delimiters. Double-escaped OAuth
parameter values (`access_token=\\"raw-secret\\"`) mask whole including
their nested quotes, while a quoted OAuth subframe inside an escaped outer JSON
string preserves its `3 mod 8` delimiter quotes and the outer `1 mod 4` closer.
Trailing escaped backslashes before safe logfmt keep that
logfmt (`"Authorization: foo\\" status=200`), while ambiguous unframed
shell text after `\\"` such as
`curl -H "Authorization: token=\\" https://x` fails closed through the end of
the line. Basic `auth_headers` keeps its single-token grammar and does not
parse `#auth-param` lists, but quoted values and malformed closer/quote-led
tails fail closed: standalone `Authorization: Bearer token="raw-secret"`
becomes `Authorization: Bearer ***` under basic `auth_headers`,
`LOG_RULES_DEFAULT`, and `LOG_RULES_ALL`. These are documented grammar
boundaries; under-redaction outside them is in scope.

When reporting, include:

- **Memory safety** in the Rust extension, especially anything reachable from
  untrusted Python-side input (`tors`'s functions take arbitrary `str`/`bytes`).
  Known upstream complexity limitation: sentence-segmentation entry points
  (`sentence_bounds`, `sentence_bounds_iter`, `sentence_count`,
  `boundary="sentence"` on `truncate_to_bounds` / `truncate_to_bytes` /
  `truncate_suffix_to_bounds`, and `chunk_markdown`'s oversized-prose splitting)
  delegate to `unicode-segmentation` (pinned at 1.14.0), inheriting its upstream
  UAX #29 SB8 quadratic scan on pathological long `Close`/`Sp` runs after `.` /
  `ATerm`; bound untrusted input sizes before calling sentence segmentation.
- **Native parsing of untrusted documents**: `tors.documents` hands five native
  third-party engines (`pdf_oxide`, `anydoc`, `office_oxide`,
  `html-to-markdown-rs`, `legible`) document bytes a caller cannot trust, runs
  zero-DOM `html5ever` and `url` passes for `html_title`, `html_links`, and the
  `html_extract(..., main_content=True)` preflight/filter, parses
  Outlook `.msg` in its own MS-OXMSG engine (`src/msg_impl.rs`), parses ODF
  packages in its own bounded streaming `quick-xml` reader
  (`src/documents_impl/odf.rs`), and parses WebVTT/SRT transcripts in its own
  native transcript parser (`src/documents_impl/vtt.rs`), so parser-level
  memory safety, hangs, and crashes are in scope on every entry point
  (`sniff`, `to_markdown`/`to_text`, `html_title`, `html_extract` (both default
  and `main_content=True`), `html_links`, `document_structure`,
  `document_images`, the PDF-only calls, and
  `page_geometry`/`page_layout`/`page_tables`/`page_images`/
  `page_text_chars`, by `path=` or `data=`). The resource-ceiling
  threat model is part of this surface: the explicit `max_bytes=` pre-read bound
  (every lane), the 32 MiB default post-read ceiling on the amplifying lanes
  (anydoc, office_oxide, html, msg, odf, and the native WebVTT/SRT transcript
  lane; the geometry surfaces' office leg
  included, on `page_geometry`, `page_layout`, `page_tables`, `page_images`, and
  `page_text_chars` alike; their
  PDF row and their other no-geometry rows carry no default ceiling, with the
  content-resolved MSG exception below), and the decompression
  caps: one shared container audit at the seam, run on both office lanes
  (`backend="anydoc"` and `backend="oxide"`) before either engine parses
  anything, refusing more than 100,000 entries, any part declared or actually
  inflating past 128 MiB, parts summing past 512 MiB, a part inflating past
  1,000x the compressed bytes it consumed above a 16 MiB floor, any part
  carrying the strong-encryption bit (`0x40`, even when both headers agree),
  a local file header that disagrees with its central-directory record on the
  file name, compression method, or encryption flag, and a declared span
  running past the end of the input. The declared sizes are checked first, then the parts
  are re-inflated under a hard bound of one byte past what the earlier parts
  left, so a lying header cannot get past it and the audit inflates at most
  one byte past the ceiling. Underneath it stand anydoc's own per-entry and
  total package limits and office_oxide's package/ratio/nesting bounds; the
  structure lane opens a package with lazy pictures, so an image part's
  bytes are not eagerly inflated and retained for a payload that reports
  metadata only. That narrower guarantee is stated honestly: it avoids the
  eager inflate-and-hold, not every read. A
  bypass, degradation, or regression of those caps is a security finding
  here, not just a bug.
  `document_images` (`src/documents_impl/images.rs`, with the OOXML/HTML
  placement walkers) never opens unreferenced archive entries and gates every
  selected part through the hardened seekable/memory ZIP readers (local-header
  match, method/encryption flags, per-part caps, inflate-ratio guard, streaming
  CRC-32, and a 512 MiB cumulative backstop), parses `.rels`/placement XML
  with a checked single-root DTD/entity-refusing driver at depth 100, and
  never fetches `TargetMode="External"` relationships, `http(s)` URLs, or
  local paths. An explicit `max_bytes` binds before ZIP directory inspection
  and every authoritative read; under the default, `path=` reads cap OOXML at
  512 MiB and HTML at 32 MiB, while caller-held `data=` is scanned as
  supplied. Auto-detected path reads inspect at most a bounded 64 KiB prefix
  for non-ZIP capability refusals. The HTML pass enforces a fail-closed
  ceiling of 4,096 simultaneously open tracked context frames (`<template>`
  and foreign-content nesting). Its header-only image probing never decodes
  pixels or allocates from declared dimensions; PNG `pHYs`/JPEG APP0 `JFIF\0`
  DPI and raster dimensions come from bounded header scans (1 MiB cap) behind
  the BMP signed-height, VP8 keyframe/chunk-length and 14-bit dimension, and
  ICO directory-length guards. Returned bytes are raw,
  unsanitized document payloads: an `image/svg+xml` payload can carry active
  script/XSS vectors if rendered unsanitized in a browser or webview. All text
  metadata (`source_path`, `location`, `section_label`, `heading`, `alt_text`,
  `caption`) is untrusted input and must not be joined onto filesystem paths
  without containment checks, injected into HTML, or treated as trusted model
  instructions. No EXIF orientation or downstream pixel cap is enforced, so a
  tiny compressed PNG can legally declare enormous pixel dimensions; renderers
  and vision pipelines must apply their own overflow-safe pixel cap.
  The ODF structure reader runs the same container audit over the ODF
  package before extracting anything, then reads only `content.xml`
  (128 MiB cap) and the optional `META-INF/manifest.xml` (2 MiB cap); it
  never opens `styles.xml`, a media part, or a URL. Its XML walk refuses a
  document type declaration, an entity only a DTD could resolve, element
  nesting past 256 levels, and more than 2,000,000 events, and a
  `<text:s text:c="…">` space run is expanded through the shared emitted-text
  budget rather than the declared repeat count. A readable
  `META-INF/manifest.xml` (within the 2 MiB manifest cap) declaring
  `manifest:encryption-data` refuses the call fail-closed (an encrypted
  package has no plaintext structure to report), while an over-cap (> 2 MiB)
  or unreadable manifest is recorded in `unreadable_parts` without inspecting
  its declarations when plaintext `content.xml` parses cleanly; a body element
  that disagrees with the resolved format is a typed refusal.
  The native WebVTT/SRT transcript lane (`src/documents_impl/vtt.rs`) is pure
  safe Rust: zero DOM, zero regexes, no recursion, and one O(N) pass over the
  metered input. It shares the 32 MiB default input ceiling (explicit
  `max_bytes=` is enforced pre-read on `path=` and pre-parse on `data=`) and
  decodes through the shared BOM-aware `decode_replace` path (UTF-8, UTF-16,
  and UTF-32 BOMs, four-byte BOMs checked before two-byte ones, bounded 64 KiB
  heuristic fallback for legacy encodings), replacing NUL with `U+FFFD` in
  both dialects. Anti-quadratic guarantees: the WebVTT tokenizer is one
  forward pass with a fixed 64-entry iterative node stack (nesting past 64
  skips only that cue with a bounded diagnostic, never recursive descent),
  `STYLE` and `REGION` blocks are skipped in O(1) auxiliary memory, and the
  SRT compatibility tokenizer carries per-line `no_closing_gt` and
  `no_closing_brace` flags so unterminated `<...` or `{\...` sequences scan
  forward at most once. `StructureBudget` charges each emitted cue, every
  distinct speaker within every emitted cue (closing the single-cue-many-voices
  object-count bypass), each `NOTE` body, a nonempty `header`, and each
  diagnostic; metadata fields cap at 32,768 Unicode scalars, prose is omitted
  whole on a budget stop, and `unreadable_parts` stops at 100 diagnostics.
  Both the dedicated `documents_vtt` raw-byte target and the extended
  `documents_nonpdf` framed dispatch target run in the committed CI fuzz loops
  over their committed seed corpora.
  The HTML extraction and link-scanning entry points (`html_extract` and
  `html_links`) carry explicit pre-DOM and output ceilings enforced fail-closed
  with `ValueError`: `html_extract` (both default and `main_content=True`)
  shares the HTML lane's 32 MiB default input ceiling on `path=` and `data=`
  (explicit `max_bytes=` binds pre-read on `path=` and pre-scan on `data=`).
  Under `main_content=True`, a zero-DOM `html5ever` preflight (and, when
  `exclude_tags=` matches a candidate tag, a bounded source-HTML subtree filter)
  runs before `legible` allocates its DOM, enforcing 200,000 elements
  (including parser-synthesized `</br>` and unmatched `</p>`), 256 HTML5
  implicit-close depth, 256 `<h1>`/`<h2>` headings, 256 `<meta>` elements,
  4,096 Unicode scalars per `<title>`, `<h1>`, or `<h2>`, 32 blockquote/list
  prefix depth, 64 MiB of Markdown prefix amplification, and a 256 MiB
  serialized filter output cap. `html_links` runs one zero-DOM `html5ever`
  tokenizer walk and resolves retained links via `url`, allowing only `http`,
  `https`, `mailto`, and `tel` in `resolved_href` (active schemes, malformed
  URLs, and truncated or over-budget fields fail closed to `None`). Under
  `max_bytes=None`, `html_links` applies the 32 MiB default read ceiling on
  `path=` while scanning caller-held `data=` as supplied (explicit `max_bytes=`
  binds pre-read on `path=` and pre-scan on `data=`), refuses nesting past
  4,096 simultaneously open element frames, and bounds retained output through
  `StructureBudget` (up to 200,000 entries, 32,768 Unicode scalars per metadata
  field, and a 64 MiB cumulative text budget). Both `html_links` and
  `html_main_content` run in the committed CI fuzz loops over their committed
  seed corpora.
  The `.msg` lane carries its own bounds, all security findings under the same
  rule: CFB access is non-recursive and guarded before `cfb` materializes the
  container (the directory chain is walked from the FAT under a 50,000-entry
  cap; `cfb`'s `Allocator::validate` and `MiniAllocator::validate` reject
  duplicate-pointee FAT and MiniFAT sector aliases on open, while chain
  walking (`Chain::new`) and open-time duplicate DIFAT/directory-sector
  checks reject cycles); every stream
  is read through a per-stream ceiling (256 KiB metadata string, 2 MiB
  property table, 16 MiB body/RTF) and a cumulative per-parse read budget of
  `min(max(4 × input, 8 MiB), 64 MiB)` capping total bytes read across streams
  as defence in depth;
  LZFu/MELA decompression is capped at 16 MiB, and LZFu's exact CRC-32 is
  verified (IEEE reflected, all-zero initial state, no final XOR) before its
  RTF is trusted; MELA is uncompressed and its protocol zero CRC is not
  checked. A bad header, LZFu CRC, truncation, or cap overflow fails closed;
  the 32 MiB input ceiling covers the lane on every entry point (conversion,
  structure, and the `format=None` geometry sniff); and attachments are
  metadata only — an attachment's `37010102` payload stream is never opened or
  read, with `size_bytes` reporting a by-value payload's container-declared
  length (`None` for every other attach method).
  `MsgAttachment.filename` is untrusted email metadata: never join it to a
  filesystem path without sanitization. `MsgStructure.body_html` is likewise
  untrusted raw email HTML: sanitize it before rendering in a browser or
  webview.
   One crash class was found here and is mitigated in-repo while its
   upstream fix ships: pdf_oxide 0.3.78's `parse_object`/`parse_array`
   recursion has no depth cap (its `max_nesting` config is dead code; a
   trailer nesting `[` arrays 10,659 deep SIGSEGV'd every PDF entry point,
   exit -11, uncatchable from Python). `pdf_impl::open()` refuses
   over-nested documents before pdf_oxide parses them: a linear raw-byte
   nesting scan (100-level cap, pdf_oxide's own intended value; array and
   dictionary nesting counted separately, with the walk's dictionary
   rescans and `Length`-gap skips charged against the scanned size, so
   overlapping dictionaries and shared whitespace runs cannot multiply its
   work), the same scan re-run over FlateDecode object-stream and
   xref-stream payloads
   after inflating them under a hard 256 MiB inflated-bytes ceiling (the
   compressed shape the raw scan cannot see, measured still SIGSEGV-ing
   pre-fix), and the pass itself on a 256 MiB-stack thread with panic
   containment, so every probed shape surfaces as the catchable
   malformed-document `ValueError`, pinned red-first in
   `tests/test_documents_pdf_crashes.py`. Upstream: issue
   yfedoseev/pdf_oxide#1474, fix commit 68da2cf8 on the release/v0.3.79
   branch, unpublished on crates.io at this writing; the in-repo layers
   stay as defense-in-depth once it publishes. One residual remains
   inherent to linear pre-scans: a document crafted with malformed stream
   boundaries (such as `>>` glued to `endstream`) can hide nested
   structure from the pre-scan walks, where the 256 MiB stack headroom
   mitigates rather than mathematically eliminates stack exhaustion.
   Deployments parsing untrusted PDFs should isolate PDF parsing in a
   dedicated worker process or sandbox alongside these seam protections.
   A second upstream `pdf_oxide 0.3.78` resource-exhaustion class is guarded at
   the same seam: both `PdfDocument::extract_images` (reached from
   `PdfDocument::classify_page` -> `gather_page_signals`) and
   `PdfDocument::page_image_handles` recurse into Form XObjects with a per-path
   cycle stack (depth 100) and no total visit or handle budget, so a
   shared-Form DAG can expand exponentially in visit count and allocated image
   data or handles. A document-scoped `DocumentFormGuard` is allocated once per
   call across `pdf_classify` (running at the top of `classify_one_page` before
   `doc.classify_page`, with Pass B/C handle reads hitting its guarded-page set
   in O(1)), `page_layout`, and `page_images` (`to_markdown` uses
   `ConversionOptions::default()` with `include_images = false`, so it does not
   invoke `extract_images`). Pages declaring no Form XObjects skip
   content-stream parsing and Form recursion after checking declared XObject
   subtypes (linear in declared XObjects). On unencrypted documents with Form
   XObjects, `DocumentFormGuard` caches compact parsed `FormSummary` metadata
   across pages (dropping raw decoded bytes immediately) and counts exact Form
   expansion via memoized DFS keyed by `(form_ref, effective_res_owner)`:
   because a Form without its own `/Resources` inherits its caller's resource
   dictionary, the same Form object can expand differently under different
   effective resource owners, so Form-owned scopes persist across pages while
   page-inherited scopes stay local to the current page and cycle-truncated or
   recursion-capped subtrees are never memoized. Per-page caps are 32,768 Form
   XObject visits and 16,384 image handles (on Form-bearing pages); per-call
   cumulative caps across all inspected pages are 262,144 Form XObject visits,
   65,536 distinct `(form_ref, effective_res_owner)` evaluations, and 32 MiB of
   decoded Form stream bytes. On unencrypted PDFs, exceeding any of these
   per-page or cumulative caps fails closed with `InvalidPdf` (`ValueError`)
   naming the 0-based page index on `pdf_classify`, `page_layout`, and
   `page_images`. On encrypted PDFs (where `pdf_oxide` does not expose Form
   stream decryption publicly), the guard never calls
   `Object::decode_stream_data()` on Form streams; it inspects the decrypted
   page content stream and bounds only page-level Form `Do` visits (32,768 per
   page, 262,144 per call) and direct inline or XObject image handles (16,384
   per page), failing closed with `InvalidPdf` (`ValueError`) when those
   page-level caps are exceeded. Nested Form-to-Form fan-out inside encrypted
   Form streams remains an upstream `pdf_oxide` residual until upstream adds an
   internal expansion budget.
   `pdf_outlines` and `pdf_form_fields` (and the handle methods `outlines()`
   and `form_fields()`) walk untrusted PDF object graphs under their own
   request-scoped budgets: at most 100 graph levels (`MAX_GRAPH_DEPTH = 100`),
   at most 200,000 examined graph nodes (`MAX_GRAPH_NODES = 200_000`), and at
   most 16 MiB of cumulative decoded UTF-8 text (`MAX_TEXT_BYTES = 16 MiB`).
   A call at a cap succeeds and one past it fails closed with a `ValueError`
   and no partial output; the 512 MiB input backstop, the 50,000-page document
   safety cap, and the 50-level page-tree cap remain in force in front of
   these walks. The cycle and DAG threat model is fail-closed: outline
   `/First`/`/Next` cycles and shared items, name-tree cycles and shared
   name-tree nodes, AcroForm `/Kids` cycles and shared field/widget nodes, and
   indirect-reference cycles all raise `ValueError` instead of looping or
   expanding. `/Dest` wins over `/A`, only local `/GoTo` actions and `/URI`
   actions resolve, remote `/GoToR` and other actions never map to a local page, and
   named-destination keys match as raw bytes rather than lossy decoded text.
   `/AcroForm /XFA` XML is never parsed and orphan page widgets not linked from
   `/AcroForm /Fields` are not synthesized; only AcroForm terminal fields and
   widgets are read. A stream-valued `/V` on a text or unknown field returns
   `None` rather than decoding the stream. A `signature` field's `True` means
   only that `/V` resolves to a non-empty dictionary: it is presence, not
   cryptographic verification, and checks no signer identity, document
   integrity, certificate chain, or trust; callers that need verification must
   use a dedicated signature verifier. `PdfFormField.__repr__` never prints
   `value` or `tooltip` (form values can carry passwords or other PII),
   reporting only a bounded name preview, the field type, whether a value is
   set, and the options and widgets counts; `.value` and `.tooltip` return the
   form data by design, so treat them as sensitive. The worker-isolation
   advice above applies to these surfaces unchanged: keep parsing untrusted
   PDFs in a dedicated worker process or sandbox.
   The `documents_markdown`
   fuzz target is built, committed, and type-checked on every PR as the
   repro/differential harness (its PDF conversions are checked against
   `pdf_impl::page_markdown`'s per-page join and `pdf_impl::extract`'s
   markdown, and its per-page text against `pdf_impl::page_text`, when
   run) but deliberately kept out of every run list (the
   Makefile's `FUZZ_TARGETS`, ci.yml's smoke loop, fuzz.yml's weekly
   matrix): a target aimed at a known-uncapped parser is a time bomb until
   0.3.79 ships, and the measured bombs are covered by the pin suite
   instead.
- **Supply chain**: the release pipeline (`publish.yml`) publishes every
  artifact through Trusted Publishing (OIDC), each publish job with its own
  identity: both wheels (`tors` and `tors-documents`) to PyPI, `@azx-pbc/tors`
  to npm with `--provenance`, and `tors-core` to crates.io (the
  `crates-io-auth-action` token exchange). There is no long-lived registry token
  to leak, but a compromised GitHub Actions dependency in that workflow's chain
  is in scope.

## Disclosure

We follow coordinated disclosure. Once a fix is released, we will publish a GitHub Security
Advisory with credit to the reporter (unless they prefer to remain anonymous).
