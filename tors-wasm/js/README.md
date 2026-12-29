# `@azx-pbc/tors`

Redaction, secret and PII scrubbing, and evasion-resistant folding for Node and Bun —
the WebAssembly binding of [`tors-core`](https://github.com/AZX-PBC-OSS/tors), with the
same rules and digests as the Python `tors` package and UTF-16 offsets for JavaScript.

## Install

```sh
npm install @azx-pbc/tors
```

`engines`: Node `>=22`, Bun `>=1.2`. The package has no runtime dependencies.

## Scrub

```ts
import { scrubLogText, scrubSecrets, scrubSecretsReport, scrubPii } from "@azx-pbc/tors";

scrubLogText("GET /login?password=hunter2");      // "GET /login?password=***"
scrubSecrets("AKIAIOSFODNN7EXAMPLE");             // "AKIA~d46f248e6407"
scrubPii("george@example.com");                   // "@example.com~3efaacf93a33"

const report = scrubSecretsReport("🔐 AKIAIOSFODNN7EXAMPLE");
report.text;             // "🔐 AKIA~d46f248e6407"
report.redacted;         // { aws_access_key: 1 }
report.spans[0];         // { type: "aws_access_key", start: 3, end: 23 }
```

The same secret scrubs to the same correlation token, so occurrences stay linked across
log lines without the secret itself leaving the process. Pass `salt` to change the digest's
domain separation; the token keeps the rule's head (`AKIA~…`) so the kind stays readable.

Under `auth_headers_strict` and `LOG_RULES_ALL`, a scheme-collapsed `scrub_secrets`
correlation token (`Bearer~<12 lowercase hex>`) in a bare unquoted-key header frame is
treated as already redacted and preserves clean trailing
diagnostics (`Authorization: Bearer~2cfeea2142b1 :: 401` stays unchanged), while quoted,
escaped-quoted, double-escaped-quoted, wrapper-quoted, and quoted-key frames stay excluded.
Trailing text is a lexical boundary, not a certification that the remainder is benign:
glued material (`Authorization: Bearer~2cfeea2142b1&hunter2secret` becomes
`Authorization: Bearer~2cfeea2142b1&***`), a nested known scheme, a following emitted
correlation token, a trailing `***` prefix, and an inactive reserved anchor fail closed.

Presets and scheme tables are exported as constants and run without loading WebAssembly (`LOG_RULES_DEFAULT`, `LOG_RULES_ALL`, `AUTH_HEADER_SCHEMES`, `PII_RULES_DEFAULT`, `PII_RULES_STRUCTURED`, `PII_RULES_ALL`):

```ts
import { LOG_RULES_DEFAULT, PII_RULES_STRUCTURED, scrubLogText, scrubPii } from "@azx-pbc/tors";

scrubLogText(line, "default");       // LOG_RULES_DEFAULT
scrubLogText(line, "all");           // LOG_RULES_ALL, adds the nine opt-in lanes
scrubLogText(line, ["uri_query_creds"]);
scrubPii(text, PII_RULES_STRUCTURED); // card numbers, IBANs, SSNs, IPv4 — opt-in
```

The nine opt-in log lanes stay off by default and are selected by name,
`"all"`, or `LOG_RULES_ALL`: `pem_key_truncated`, `uri_userinfo_full`,
`bare_bearer`, `bare_bearer_strict`, `uri_query_creds_bare`,
`auth_headers_extended`, `auth_headers_strict`, `api_key_headers`, and
`uri_userinfo_passwordless`.

```ts
scrubLogText("connect postgres://worker@db.internal:5432/prod", ["uri_userinfo_full"]);
// "connect postgres://***@db.internal:5432/prod"
scrubLogText("retry with Bearer status-secret", ["bare_bearer"]);
// "retry with Bearer ***"
scrubLogText("key=x", ["uri_query_creds_bare"]);
// "key=***"
scrubLogText("Authorization: Basic abc==", ["auth_headers_extended"]);
// "Authorization: Basic ***"
scrubLogText("Authorization: opaque_tok", ["auth_headers_strict"]);
// "Authorization: ***"
scrubLogText("Authorization: opaque_tok status=500", ["auth_headers_strict"]);
// "Authorization: ***" (a bare unknown-scheme token masks a following field)
scrubLogText("Authorization: CustomScheme k1, k2", ["auth_headers_strict"]);
// "Authorization: ***" (a bare unknown-scheme comma list masks whole)
scrubLogText("Authorization: CustomScheme abc=", ["auth_headers_strict"]);
// "Authorization: ***" (single `=` padding stays credential material)
scrubLogText("Authorization: &mac=TOPSECRET123", ["auth_headers_strict"]);
// "Authorization: ***"
scrubLogText("Authorization: & status=200", ["auth_headers_strict"]);
// "Authorization: & status=200" (unchanged)
scrubLogText("Authorization: Bearer , TOPSECRET123", ["auth_headers_strict"]);
// "Authorization: Bearer ***"
scrubLogText("Authorization: ) \"\" status=200", ["auth_headers_strict"]);
// "Authorization: ***"
scrubLogText("Bearer 1234567890", ["bare_bearer_strict"]);
// "Bearer ***"
scrubLogText("retry with Bearer abc123secret: token expired", ["bare_bearer"]);
// "retry with Bearer ***: token expired"
scrubLogText("callback url=https://api.test/cb?auth=Bearer abc123secret&", "all");
// "callback url=https://api.test/cb?auth=*** ***&"
scrubLogText("x-api-key: sk-live-1", ["api_key_headers"]);
// "x-api-key: ***"
scrubLogText("GET https://x/v1?api_key=tok_secret rejected", ["api_key_headers"]);
// "GET https://x/v1?api_key=*** rejected"
scrubLogText('{"url":"https://x?api_key=abc;password=secret", "status": 401}', "all");
// '{"url":"https://x?api_key=***", "status": 401}' (valid JSON)
scrubLogText("Authorization: Bearer super_secret_token_987654321 :: 401", "all");
// "Authorization: Bearer *** :: 401"
scrubLogText("Authorization: Bearer~2cfeea2142b1 :: 401", ["auth_headers_strict"]);
// "Authorization: Bearer~2cfeea2142b1 :: 401"
scrubLogText("Authorization: Bearer~2cfeea2142b1&hunter2secret", "all");
// "Authorization: Bearer~2cfeea2142b1&***"
scrubLogText("Authorization: Bearer~2cfeea2142b1 :: 401 : ) )SECRETMARK42", "all");
// "Authorization: Bearer~2cfeea2142b1 ***"
scrubLogText("fetch postgres://worker@db:5432/p", ["uri_userinfo_passwordless"]);
// "fetch postgres://***@db:5432/p"
```

A bare `Bearer` credential ends where the log line puts its own delimiter: end
of text, whitespace, a structural closer (`,`, `;`, `'`, `"`, `)`, `]`, `}`,
`>`), the punctuation that terminates a value in prose (`!`, `?`, `#`, `&`,
`|`), or a literal escaped whitespace spelling (`\n`, `\r`, `\t`). A direct
`:` also ends the run when end of text, whitespace, or an escaped whitespace
spelling follows it, so `Bearer abc123secret:` masks while `Bearer host:8080`,
`Bearer https://example.com`, `Bearer user:pass`, and `Bearer key:"val"` keep
their colon as value content. A reserved name keeps its colon instead of being
overwritten by the bare lane. For `Bearer Authorization: secret`, `Bearer
Set-Cookie: sid=secret`, `Bearer x-api-key: secret`, and `Bearer access_token:
secret`, the header, cookie, and OAuth rules can still find the anchors they
own under the full preset. Reserving a name keeps its value visible to any
owning rule without creating an owner, so a hyphenated `authorization` suffix
such as `Bearer x-proxy-authorization: secret` stays unchanged under both
`["bare_bearer"]` and `"all"`.
A padded token (`Bearer YWJjMTIz==:`) is never a name, so its colon needs no
reservation. The same widening keeps two earlier guards
monotonic: a reserved `=` anchor still keeps its name under `LOG_RULES_ALL`
(`Bearer x-api-key=!secret` becomes `Bearer x-api-key=***`), and a punctuation
delimiter after a closing quote only ends a value inside the quote frame the
scheme opened, so an unframed challenge parameter keeps its text.

Some shapes stay readable under the bare lanes, each one deliberate. Under
`LOG_RULES_DEFAULT` alone an unencoded space ends the query value, so
`?auth=Bearer abc123secret&` keeps its value; percent- and plus-encoded
spellings mask whole (`?auth=Bearer%20abc123secret&` becomes `?auth=***&`); and
selecting `bare_bearer` or `bare_bearer_strict` masks the value, while `"all"`
also masks the scheme (`?auth=*** ***&`). A colon with no whitespace after it stays value content, so
`Bearer abc123secret:expired` and `Bearer abc123secret:8080` keep their text,
and the same applies to a colon immediately before a closing quote, as in
`{"msg":"Bearer abc123secret:"}`. An unframed backtick is not a boundary, so
`` Bearer realm=`cmd` `` keeps its text, because admitting a backtick without a
paired quote frame would break ordinary challenge parameters. Under
`bare_bearer`, an unknown colon name masks when it passes the lane's shape
guard (at least 6 bytes carrying a digit, `_ . + / = ~`, or internal mixed
case, or at least 8 bytes hyphenated after uppercase `Bearer`), so `Bearer
custom_key: value` becomes `Bearer ***: value` while `Bearer sessionid: value`
stays unchanged (under `bare_bearer_strict`, any 6+ byte alphanumeric run
masks, so both mask).

URL query parameters are bounded as URI-query fields when a name is
immediately preceded by `?` or `&` with an `=` delimiter. Across the six
`api_key_headers` names the bare value stops at ASCII or Python Unicode
whitespace, a literal `\t`, `&`, and a record `,`/`;` boundary while compact
`,`/`;` stay value content: `GET https://x/v1?api_key=tok_secret rejected`
becomes `GET https://x/v1?api_key=*** rejected`. Across the three
`auth_headers_strict` names (`Authorization`, `Proxy-Authorization`, and
`proxy_authorization`), those URI-query whitespace and record boundaries apply
to recognized schemes and scheme-collapsed correlation tokens, while unknown
schemes and opaque or punctuation-led values fail closed through a closed
quote, a structural closer, `&`, a logfmt field, or end of record:
`GET https://x/v1?authorization=tok_secret rejected` becomes
`GET https://x/v1?authorization=***`. When `api_key_headers` is active, standalone,
composed with `uri_query_creds*`, or under `LOG_RULES_ALL`, it owns
`[?&]api_key=` in the conninfo pass and advances past the exact owned value
extent, so JSON and shell wrappers stay valid and compact JSON siblings still
mask: `{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}`
becomes `{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}`, and
`{"url":"https://x?api_key=abc;password=secret", "status": 401}` becomes
`{"url":"https://x?api_key=***", "status": 401}`. A `CompiledRedactor` reports
zero spans on `?api_key=***` under `log:api_key_headers` and `log:all`, while
`log:default`, `log:uri_query_creds_extended`, and `log:uri_query_creds_bare`
keep their existing one-span behavior. Leading literal `\t`/`\n`/`\r`
whitespace stays outside the owner/auth mask (`?api_key=\t***`,
`?authorization=\tBearer ***`), while standalone conninfo and
`LOG_RULES_DEFAULT` mask the whole token (`?api_key=***`). The query-boundary
walks and active-owner cursor advance are linear with bounded stack state. Clean
no-edit
fixed points allocate nothing on a rule-free `Cow::Borrowed` path: standalone
`auth_headers_strict`, `api_key_headers`, clean `[?&]api_key=***`, these walks,
active-owner `[?&]api_key=` cursor advances, and unbracketed conninfo scans. Companion strict+legacy scans keep strict frames inline
through eight frames and spill linearly above that, while plain bracketed
conninfo lines allocate linearly through the line-scoped bracket index and
multi-opener/nested lines additionally retain bounded line container views for
escape arities `0..=8` (at most 9 `O(N)` builds per line, total `O(N)` work
and retained memory) with `O(log K)` active-container lookups and line-scoped
sibling-sequence memoization; escape arity above 8 fails closed.

`api_key_headers` also masks bare list elements across RFC 9110 comma-OWS list
separators (a comma followed by a space or tab) until a terminator, and a
preserved `***` or correlation token keeps traversing the list:

```ts
scrubLogText("x-api-key: k1, k2", ["api_key_headers"]);
// "x-api-key: ***"
scrubLogText("x-api-key: k1, k2 request_id=abc", ["api_key_headers"]);
// "x-api-key: *** request_id=abc"
scrubLogText("x-api-key: ***, k2", ["api_key_headers"]);
// "x-api-key: ***, ***"
scrubLogText("x-api-key: k1, Cookie: sid=1", ["api_key_headers"]);
// "x-api-key: ***"
scrubLogText("x-api-key: k1, Cookie: sid=1", ["api_key_headers", "cookie_headers"]);
// "x-api-key: ***, Cookie: ***"
scrubLogText("x-api-key: prefix abc=", ["api_key_headers"]);
// "x-api-key: ***" (single `=` padding stays credential material)
scrubLogText("x-api-key: prefix abc==", ["api_key_headers"]);
// "x-api-key: ***" (a padded token68 is credential material, not a field)
```

Trailing whitespace-delimited non-anchor logfmt fields, active-owner anchors
with complete coverage, following query fields, and outer closers stay outside the mask,
while inactive or owner-declined reserved anchors shadow generic logfmt
preservation and fail closed. Under standalone `api_key_headers` the foreign
anchors are unowned: `x-api-key: k1, Cookie: sid=1` and
`x-api-key: Cookie: sid=secret123` become `x-api-key: ***`. With
`cookie_headers` paired, `x-api-key: k1, Cookie: sid=1` becomes
`x-api-key: ***, Cookie: ***` and `x-api-key: Cookie: "sid=tok1"` becomes
`x-api-key: Cookie: "***"`; partial tails fail closed
(`x-api-key: access_token=prefix secret123` and
`x-api-key: Cookie: "sid=tok1" secret2` become `x-api-key: ***`). Nested
own-lane API-key headers remain iterative (`x-api-key: k1, x-api-key: k2`
becomes `x-api-key: ***, x-api-key: ***`), while owner-declined payloads such
as `x-api-key: Cookie: plainsecretvalue` and
`x-api-key: "-----BEGIN secret123"` fail closed to `***`, and a value made only
of commas and whitespace keeps its own text instead of fabricating a `***`.
`auth_headers_strict` masks an unknown-scheme bare comma-OWS list whole
(`Authorization: CustomScheme k1, k2` becomes `Authorization: ***`) while
keeping its known-scheme single-credential comma boundary
(`Authorization: Bearer k1, k2` still becomes `Authorization: Bearer ***, k2`)
and leaving a value made only of commas (`Authorization: ,,`) unchanged, and
`LOG_RULES_DEFAULT` still leaves the lane untouched. The API-key lane's
disclosed residuals: after an explicit header separator, ordinary prose following `, `
is credential material (`x-api-key: missing, retrying` becomes `x-api-key: ***`),
and a nonempty generic `name=value` element after comma-OWS counts as a
trailing field (`x-api-key: k1, k2=pad` becomes `x-api-key: ***, k2=pad`),
and whitespace that is not RFC 9110 OWS ends the list. Quoted and mixed lists
mask atomically: `x-api-key: "KEY_ONE", "KEY_TWO"`, `x-api-key: k1, "k2"`,
`x-api-key: k1, "k2", k3`, `x-api-key: k1, " secret"`, and
`x-goog-api-key: k1,k1; "k2","k2"` become `x-api-key: ***` /
`x-goog-api-key: ***`. A preserved `***` or correlation-token first element
keeps traversing the list (`x-api-key: "***", "KEY_TWO"` becomes
`x-api-key: "***", ***` and `x-api-key: "***", "***"` stays unchanged),
a quoted element with trailing credential material or a glued tail fails
closed over the rest (`x-api-key: "KEY_ONE"extra` and
`x-api-key: "KEY_ONE"extra, "KEY_TWO"` become `x-api-key: ***`), and a
wrapper-quoted header keeps its outer wrapper
(`curl -H 'x-api-key: "KEY_ONE"' https://x` becomes
`curl -H 'x-api-key: "***"' https://x` while
`curl -H 'x-api-key: "KEY_ONE", "KEY_TWO"' https://x` becomes
`curl -H 'x-api-key: ***' https://x`). Escaped repr-quoted elements mask
the same way (`r'x-api-key: k1, \"k2\"'` becomes `r'x-api-key: ***'`),
while a trailing escaped opener stays preserved in bare and
raw-string-wrapped headers (`x-api-key: k1, \"` and
`r'x-api-key: k1, \"'` become `x-api-key: ***, \"` and
`r'x-api-key: ***, \"'`), and an unterminated escaped element keeps its
closing wrapper (`r'x-api-key: k1, \"secret'` becomes `r'x-api-key: ***'`).
Closer-led lists stay a preserved control (`x-api-key: k1, (k2), k3` becomes
`x-api-key: ***), k3`).

In non-strict lanes (`auth_headers`, `auth_headers_extended`, and the default
rules), an eligible ASCII-alpha-led unknown scheme, including `_ . + ~`
punctuation and excluding `'` and `&`, followed by horizontal whitespace keeps its scheme and masks
only its proved credential when the candidate is not claimed by the opaque arm
(`Authorization: SSWS tok123` becomes `Authorization: SSWS ***`,
`Authorization: custom_scheme tok123` becomes `Authorization: custom_scheme
***`). A known scheme in `AUTH_HEADER_SCHEMES` keeps its scheme prefix in every
non-strict lane, including `AWS4-HMAC-SHA256` and `aws4-hmac-sha256`. An
ambiguous opaque-shaped unknown candidate of at least sixteen bytes carrying
an opaque tell, including opaque-punctuation shapes the opaque arm claims
(`opaque_tok_with_digit_123456`, `TOKEN_ABC_12345678`), fails closed across
the whole value while preserving clean trailing diagnostics, wrapper quotes,
and query field cuts (`Authorization: AbcdefGhijKlmnop status=200` becomes
`Authorization: ***`, `Authorization: opaque_tok_with_digit_123456 tok123`
becomes `Authorization: ***`, `Authorization: CustomSchemeSignature
token=secret status=200` becomes `Authorization: *** status=200`, and
`Authorization: CustomSchemeSignature tok123 :: 401` becomes `Authorization:
*** :: 401`). Exact `***` markers and `scrub_secrets` correlation tokens stay
intact while only the candidate word masks (`Authorization:
AbcdefGhijKlmnop ***` becomes `Authorization: *** ***`). A punctuation-bearing
candidate the opaque arm claims with no proved trailing credential keeps the
lane's established opaque behavior (`Authorization:
opaque_tok_with_digit_123456 :: 401` is unchanged in `auth_headers` and the
default rules and becomes `Authorization: *** :: 401` in
`auth_headers_extended`). Allowlist subjects are credential-only and atomic
for unambiguous schemes, and whole-value and atomic for ambiguous candidates.

Under `auth_headers_strict`, a bare known-scheme credential ends at the RFC 9110
single-credential boundary (a single token, a closed quoted string, or an
`#auth-param` list) so trailing diagnostic prose survives, while nested known
schemes, unclosed or quote-desynchronized values, closer-led values, glued
non-boundary tails (such as compact `,`/`;` suffixes without a record tail or
anchor, or glued closers and quotes), and unknown-scheme or scheme-less values
fail closed (an unknown-scheme quoted, comma-chained, or bare comma-OWS list
masks whole, and a bare first token masks a following non-anchor field too:
`Authorization: opaque_tok status=500` becomes `Authorization: ***`, breaking
from the earlier `Authorization: *** status=500`, while a single unquoted
`name=value` first element preserves trailing logfmt fields
(`Authorization: CustomScheme token=secret status=200` becomes
`Authorization: *** status=200`)). Known-scheme single-token credentials across
the auth-header lanes and bare scheme-collapsed correlation tokens under
`auth_headers_strict` / `LOG_RULES_ALL` preserve a narrow whitespace-flanked
`::` diagnostic tail whose status is a three-digit HTTP status `100..=599`
followed by an existing clean boundary:
`Authorization: Bearer super_secret_token_987654321 :: 401` becomes
`Authorization: Bearer *** :: 401`. Non-strict unknown-scheme credentials
(single-token, quoted, and comma-list) preserve the same clean diagnostic in
plain frames, while wrapper-quoted unknown-scheme values fail closed whole
(`{"Authorization": "CustomScheme tok123 :: 401"}` becomes
`{"Authorization": "CustomScheme ***"}`), and under `auth_headers_strict` and
`LOG_RULES_ALL` scheme-less and
unknown-scheme values still mask whole (`Authorization: opaque_tok :: 401` and
`Authorization: CustomScheme "tok123" :: 401` become `Authorization: ***`);
`auth_headers` and `auth_headers_extended` leave `opaque_tok :: 401`
unchanged, while `auth_headers_extended` masks a credential-shaped scheme-less
token (`opaque_tok_with_digit_123456 :: 401` becomes `*** :: 401`).
`auth_headers`, `auth_headers_strict`, and
`LOG_RULES_ALL` fail closed on every other colon form each lane recognizes
(`:`, `:::`, `::401`, `:: 099`, `:: 999`, glued status text, or a structural
run after the status).
`auth_headers_extended` keeps its existing single-token trailing-prose behavior
for those other forms. A `'` and an `&` never join an unknown
scheme name, so repr-style outer quotes and query-`&` boundaries keep working
(`Error('failed Authorization: opaque_tok' status=200)` masks only the token),
and a padded `token68` credential with one or more trailing `=` bytes (`abc=`
or `abc==`, as in `Authorization: Bearer abc==`) masks like any other. This is
a breaking change from earlier releases that masked the
whole suffix after a known-scheme single token. Quoted and mixed strict header
lists mask atomically (`Authorization: "KEY_ONE", "KEY_TWO"`,
`Authorization: k1, "k2"`, `Authorization: CustomScheme k1, "k2"`, and
`Authorization: CustomScheme k1, "a status=SECRET"` all become
`Authorization: ***`); a quoted element with trailing credential material or a
glued tail fails closed over the rest of the value
(`Authorization: CustomScheme k1, "k2" extra_secret` becomes
`Authorization: ***`), while a quoted-key record boundary keeps the following
sibling (`Authorization: CustomScheme k1, "next": "safe"}` becomes
`Authorization: ***, "next": "safe"}`), and a leading `#auth-param` list
(`Authorization: CustomScheme id=1, "value"`) fails closed to
`Authorization: ***`. A valid PEM private-key header
(`-----BEGIN PRIVATE KEY-----` or `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----`)
is preserved unconditionally. Every other value-start and mid-value anchor
(including post-quote and post-escape) is preserved only when its owning lane
is active and the anchor satisfies that lane's complete-coverage grammar:
`Cookie:`/`Set-Cookie:` with an RFC 6265 `<cookie-name>=` delegates to
`cookie_headers`, an OAuth parameter key with a non-empty value delegates to
`oauth_tokens`, an API-key header delegates to `api_key_headers`, and a nested
auth header delegates to `auth_headers_strict`. The `auth_headers_strict` and
`api_key_headers` checks also prove complete coverage through a safe tail
boundary before delegating; an empty frame is delegable only at that same safe
boundary.
Partial owners (`oauth_tokens` and quoted or escaped-quoted `cookie_headers`)
require a complete value at a safe boundary (EOF or EOL, an outer closer, a
trailing non-anchor logfmt field, or a clean iterative anchor chain);
multi-word, quoted, list, glued, non-query `&`, and dirty-chain tails fail
closed at the outer lane. Strict and API-key lanes gate nested
`Authorization`/`Proxy-Authorization`/`proxy_authorization` headers strictly
on `auth_headers_strict` being active, never on the legacy `auth_headers`
lane, and never delegate legacy hyphen-prefixed or Unicode-folded auth
headers (`Authorization: Bearer X-Authorization: Basic secret123` becomes
`Authorization: Bearer ***`). On legacy-only complement frames such as
`X-Authorization:` or Unicode-folded names, the legacy complement masks
unknown-scheme credentials in place under `LOG_RULES_ALL`
(`X-Authorization: SSWS tok123` becomes `X-Authorization: SSWS ***`), while a
nested legacy unknown-scheme frame inside a strict/API-key value fails closed
(`Authorization: Bearer X-Authorization: SSWS tok123` becomes
`Authorization: Bearer ***`). Running `auth_headers_strict` without a companion
owning lane fails closed over foreign anchors
(`Authorization: Cookie: sid=secret123` becomes `Authorization: ***` and
`Authorization: Bearer x-api-key: secret123` becomes
`Authorization: Bearer ***`), while composing the owning lane preserves a
complete anchor (`Authorization: Cookie: sid=secret123` becomes
`Authorization: Cookie: ***`). Inactive or owner-declined reserved anchors
shadow generic logfmt preservation and fail closed
(`x-api-key: k1, access_token=prefix secret123` becomes `x-api-key: ***`).
Payloads that fail the owning lane's grammar (for example
`Authorization: Cookie: plainsecretvalue`,
`Authorization: -----BEGIN secret123`, and
`Authorization: access_token=, secret123`) fail closed to `***`.

The auth-header frame owner is shared by the lanes and the reference oracle.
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

Frame punctuation is read syntactically. A colon-glued or repeated `&` run at
an initial value boundary masks (`Authorization: &mac=TOPSECRET123` becomes
`Authorization: ***`; `Authorization: &mac=TOPSECRET123&next=1` becomes
`Authorization: ***&next=1`), while query `=` fields and spaced `& <field>`
stay unchanged (`authorization=&next=1`, `Authorization: & status=200`).
Container brackets are matched structurally on the line, so a clean matched
frame stays intact (`(Authorization: ) status=200`,
`[(Authorization: Bearer ), (x-api-key: )] status=200` under `LOG_RULES_ALL`)
while an orphan or excess leading closer fails closed
(`Proxy-Authorization: ] mac=TOPSECRET123` becomes `Proxy-Authorization: ***`;
`(Authorization: )) status=200` becomes `(Authorization: ***`); a comma
re-arms only an opener of kind `(`, `[`, or `{` that just closed an item.
Known-scheme leading commas mask across all nineteen schemes
(`Authorization: Bearer , TOPSECRET123` becomes `Authorization: Bearer ***`),
and an empty initial semicolon no longer fabricates a mask (`Authorization: ;;`
and `Authorization: ;, status=200` stay unchanged). `api_key_headers` shares
the same punctuation, container, and empty-quote grammar: `x-api-key: ;;`
stays unchanged while its pinned `x-api-key: ;&next=1` still becomes
`x-api-key: ***&next=1`. A glued
`; &<field>=<value>` or orphan `; ] <field>` tail fails closed (a spaced
`; & <field>` stays prose). An immediately empty wrapper quote whose
close glues credential content masks through the bare grammar (`{"msg":
"Authorization: ""Zq9SecretMarker"}` becomes `{"msg": "Authorization: ***"}`;
`curl -H "Authorization: ""Zq9SecretMarker"` becomes `curl -H "Authorization:
***"`), and closer-led empty-quote tails fail closed (`Authorization: ) ""
status=200` becomes `Authorization: ***`) while `Authorization: Bearer "" db
prose`, a clean empty wrapper frame, and a matched frame (`(Authorization: ) ""
status=200`) stay unchanged. Punctuation, container-bracket, and empty-quote
handling is linear in the input, with container-frame work on an active line
bounded by the furthest queried offset on that line; two verified bare
fail-closed record-suffix ranges and a shared two-slot verified
prose-tail bank record clean endpoints and negative-rejection ranges, cold
multi-anchor and multi-step handoff chains remain O(N log N), deferred
`api_key` owner/fallback suppression adds its
sort/partition factor, conninfo's line-scoped sibling-sequence memo adds its
`BTreeMap` log factor, strictly linear time is not claimed when inline memo
span/range/map storage spills to sorted storage (including the cookie wrapper
line index, which spills `plain_spans` to a sorted `Vec` and `encoded` to a
`BTreeMap`, with logarithmic lookups past inline capacity), or when more than
four concurrent strict-tail keys share one probe bank, and conninfo's line
container views cover escape arities
`0..=8` (at most 9 `O(N)` builds per line, total `O(N)` work and retained
memory) with `O(log K)` active lookup; deeper arities fail closed.
URI-query header boundary and narrow
`:: <HTTP status 100..=599>` diagnostic scans are forward-only linear walks with
bounded stack state, and active-owner `[?&]api_key=` conninfo delegation
advances one monotonic cursor with one bounded owner-extent scan. Clean
no-edit fixed points allocate nothing on a rule-free `Cow::Borrowed` path:
standalone `auth_headers_strict`, `api_key_headers`, clean `[?&]api_key=***`,
these walks, active-owner `[?&]api_key=` cursor advances, and unbracketed
conninfo scans; companion strict+legacy scans keep strict frames
inline through eight frames and spill linearly above that, while plain
bracketed conninfo lines allocate linearly through the line-scoped bracket
index and multi-opener/nested lines additionally retain bounded `0..=8` line
container views with `O(log K)` active-container lookups. The `;&<k>=<v>` shape (`Authorization:
;&mac=TOPSECRET123` becomes `Authorization: ***&mac=TOPSECRET123`) and a
resolved-prefix `&<k>=<v>` shape (`Authorization: Bearer Token
&mac=TOPSECRET123` becomes `Authorization: Bearer *** &mac=TOPSECRET123`) are
explicit syntactic boundaries.

Cookies (`cookie_headers`, selected by default under `LOG_RULES_DEFAULT`) mask
comma-joined quoted cookie lists whole: `Cookie: theme="dark",
session=SECRETVALUE`, `Cookie: a="1", b="SECRET", c=SECRET2`, and
`Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE` all become
`Cookie: ***`. A quoted-key record boundary keeps its sibling
(`Cookie: theme="dark", "user": "ada"` becomes `Cookie: ***, "user": "ada"`),
a real or literal newline ends the mask cleanly
(`Cookie: theme="dark"\r\nHost: example.com` becomes
`Cookie: ***\r\nHost: example.com`), and the contract is fail-closed when a
suffix cannot be proved a continuation or record boundary
(`Cookie: theme="dark", status=500` becomes `Cookie: ***`).

```ts
scrubLogText('Cookie: theme="dark", session=SECRETVALUE', ["cookie_headers"]);
// "Cookie: ***"
scrubLogText('Cookie: theme="dark", "user": "ada"', ["cookie_headers"]);
// 'Cookie: ***, "user": "ada"'
```

When selected with `auth_headers_extended`, `auth_headers_strict` completely
subsumes the extended lane. Paired with `auth_headers`, it runs that legacy scan
only outside strict-owned header frames, which keeps hyphen-prefixed
`*Authorization:` suffixes, Unicode-folded header names, standalone
`Bearer`/`Token`/`Basic` credentials, and outer structural closers such as `)`
working without re-masking the strict result. `bare_bearer` and
`bare_bearer_strict` stay independent lanes and both still apply when selected
together.

When an owning lane is active, whether from the selected rule set or from
another builtin compiled into the same `CompiledRedactor`, the non-strict auth
scanners preserve its valid anchors so the owning lane masks the following
secret. Valid mid-value PEM private-key headers are preserved unconditionally
across the auth and bare-Bearer lanes because the header text is never
credential material; the PEM key block is left to `secret_tokens` or
`pem_key_truncated`. A pre-existing `***` immediately before a preserved anchor
keeps its exact width in one round, so
`Authorization: Bearer ***Cookie: sid=secret123` becomes
`Authorization: Bearer ***Cookie: ***` and never grows to `****Cookie:`.
Standalone `auth_headers` and `auth_headers_extended` with no companion owning
lane keep their existing behavior: non-PEM anchor-shaped values such as
`Authorization: Bearer Cookie:sid=secret123` still mask to
`Authorization: Bearer ***`, while adding the owning lane preserves the anchor
and masks the secret. Under `LOG_RULES_DEFAULT`, the default tuple includes
`auth_headers`, `cookie_headers`, `oauth_tokens`, and `secret_tokens`, so
`Authorization: Bearer Cookie: sid=secret123` becomes
`Authorization: Bearer Cookie: ***` and
`Authorization: Bearer access_token : secret123` becomes
`Authorization: Bearer access_token : ***`, while
`Authorization: Bearer x-api-key:secret123`,
`Authorization: Bearer x-api-key=secret123`, and
`Authorization: Bearer Authorization=opaque_tok` remain fully masked. A
`CompiledRedactor` unions the active owners across all builtin rules in its
spec, so separately composed same-stage or multi-stage builtins preserve each
other's anchors just like `log:all`, while standalone compiled auth builtins
keep the same non-regression as the scrub functions. In a same-stage
strict-auth composition (`log:auth_headers_strict` or `log:all` alongside
`log:auth_headers`, `log:auth_headers_extended`, or `log:default` in the same
stage), a companion candidate is suppressed only after each rule's own
allowlist and validator filters, and only when it lies in a strict-owned header
frame with a surviving strict candidate or is completely covered by a surviving
strict candidate; an uncovered companion prefix or suffix survives. In a folded scan, an
anchor whose spelling the fold repaired (for example an invisible scalar
inside `x-api-key:`) keeps its original spelling while the owning lane masks
the following secret. A separator the fold deletes between a value and an
anchor (such as a newline or invisible scalar before `Cookie:` or
`access_token:`) is restored for the folded owner scan, so each owner still
masks its own value and a folded candidate cannot overwrite another anchor.

Non-query `&` ends a colon-framed value only before a complete active handoff,
a non-anchor logfmt field, or an empty record tail, while a clean `&` in an
`=`-delimited query field ends the field and a tail rejected by the active
strict guard fails closed across the separator:
`x-api-key: access_token=tok&secret2` becomes `x-api-key: ***`, while
`x_api_key=access_token=tok&secret2` becomes
`x_api_key=access_token=***&secret2` and
`x-api-key: access_token=tok&refresh_token=tok2` becomes
`x-api-key: access_token=***&refresh_token=***`.

Across the auth-header, API-key, cookie, and OAuth lanes, quote-aware frames
scan maximal backslash runs rather than consuming pairs. A plain unescaped
outer quote closes an enclosing JSON or Python-repr string, repr-escaped inner
quotes (`\\"`) stay credential content or defer to a later outer quote, and a
real JSON string ending in a literal escaped backslash
(`{"hdr": "Authorization: foo\\", "next": "safe"}`) closes at the true outer
quote with sibling fields intact. Nested escaped frames follow their modular
depth (`1 mod 4` closer and `3 mod 4` inner quote for one escape level;
`2 mod 8` closer and `6 mod 8` inner quote for two), and literal `\uXXXX`
escapes are never decoded into delimiters. Double-escaped OAuth parameter
values (`access_token=\\"raw-secret\\"`) mask whole including their nested
quotes, while a quoted OAuth subframe inside an escaped outer JSON string
preserves its `3 mod 8` delimiter quotes and the outer `1 mod 4` closer.
Trailing escaped backslashes before safe logfmt keep that logfmt
(`"Authorization: foo\\" status=200`), while ambiguous unframed shell text
after `\\"` such as `curl -H "Authorization: token=\\" https://x` fails closed
through the end of the line.

For `Bearer`, `Token`, and `Basic`, basic `auth_headers` keeps its single-token
value grammar and does not parse their `#auth-param` lists (`LOG_RULES_DEFAULT` selects basic
`auth_headers` alongside the other default lanes); its eligible unknown-scheme
arm uses the shared proof and quoted or separator-chained grammar described above.
Quoted values and malformed closer/quote-led tails fail closed: standalone
`Authorization: Bearer token="raw-secret"`,
`Authorization: Bearer ),secret`, `Authorization: Bearer ) "secret"`, and
`Authorization: Bearer }"secret` become `Authorization: Bearer ***`, while the
scheme-less `Authorization: ""secret` becomes `Authorization: ***`; ordinary
single-token trailing prose and genuine empty frames stay intact. The
bare-Bearer lanes still exempt reserved `name=` and `name:` keys such as
`Bearer access_token: secret123` without consulting active owners.

```ts
scrubLogText("Authorization: Bearer x-api-key: secret123", "all");
// "Authorization: Bearer x-api-key: ***"
scrubLogText("Authorization: Bearer Cookie: sid=secret123", "default");
// "Authorization: Bearer Cookie: ***"
scrubLogText("(Authorization: Bearer abcdef123456)", "all");
// "(Authorization: Bearer ***)"
scrubLogText("Authorization: Bearer x-api-key:secret123", ["auth_headers"]);
// "Authorization: Bearer ***"
scrubLogText("Authorization: Bearer x-api-key:secret123", ["auth_headers", "api_key_headers"]);
// "Authorization: Bearer x-api-key:***"
scrubLogText(
  "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
  "default",
);
// "Authorization: Bearer ***"
scrubLogText("Authorization: Cookie: sid=secret123", ["auth_headers_strict"]);
// "Authorization: ***"
scrubLogText("Authorization: Cookie: sid=secret123", ["auth_headers_strict", "cookie_headers"]);
// "Authorization: Cookie: ***"
scrubLogText("x-api-key: access_token=prefix secret123", "all");
// "x-api-key: ***"
scrubLogText('x-api-key: Cookie: "sid=tok1" secret2', "all");
// "x-api-key: ***"
scrubLogText("x-api-key: access_token=tok&secret2", "all");
// "x-api-key: ***"
scrubLogText("x_api_key=access_token=tok&secret2", "all");
// "x_api_key=access_token=***&secret2"
scrubLogText('{"hdr": "Authorization: foo\\\\", "next": "safe"}', ["auth_headers_strict"]);
// '{"hdr": "Authorization: ***", "next": "safe"}'
scrubLogText('Authorization: Bearer token="raw-secret"', ["auth_headers"]);
// "Authorization: Bearer ***"
scrubLogText("Bearer access_token: secret123", ["bare_bearer"]);
// "Bearer access_token: secret123"
```

Disclosed `auth_headers_strict` residuals (material after a resolved single
credential that the lane cannot distinguish from diagnostic prose):

- multi-word secret: `Authorization: Bearer secret1 secret2` becomes
  `Authorization: Bearer *** secret2`
- already-masked or correlation-token suffix:
  `Authorization: Bearer *** secretmaterial`,
  `Authorization: Bearer *** "secret"`, and
  `Authorization: Bearer github~abc1234def56 trailing` stay unchanged
- nested `Bearer` behind an already-masked credential:
  `Authorization: Bearer *** Bearer 1234567890` stays unchanged under
  `["auth_headers_strict"]` and becomes `Authorization: Bearer *** Bearer ***`
  under `LOG_RULES_ALL`
- nested unknown scheme: `Authorization: Bearer CustomScheme secret-value`
  becomes `Authorization: Bearer *** secret-value`
- legacy hyphen-prefixed or Unicode-folded nested auth header:
  `Authorization: Bearer X-Authorization: Basic secret123` and
  `Authorization: Bearer X-Authorization: SSWS tok123` become
  `Authorization: Bearer ***` under `LOG_RULES_ALL`, while standalone
  `auth_headers` preserves the legacy anchor and `X-Authorization: SSWS tok123`
  becomes `X-Authorization: SSWS ***` under `LOG_RULES_ALL`
- non-ASCII homoglyph key:
  `Proxy-Authorization: Digest dXNlcjpwYXNz api_\u212aey=hunter2` becomes
  `Proxy-Authorization: Digest *** api_\u212aey=hunter2`
- glued semicolon query field:
  `Authorization: ;&mac=TOPSECRET123` becomes
  `Authorization: ***&mac=TOPSECRET123` (the identical `x-api-key` and
  `Bearer` spellings keep the same shape; the pinned `x-api-key: ;&next=1`
  becomes `x-api-key: ***&next=1`)
- resolved-prefix ampersand field:
  `Authorization: Bearer Token &mac=TOPSECRET123` becomes
  `Authorization: Bearer *** &mac=TOPSECRET123`, and
  `Authorization: *** &mac=TOPSECRET123` stays unchanged

Staged vs. fixed-point passes also differ: with the default `maxRounds: 1`, a
staged `CompiledRedactor` running `log:auth_headers_extended` before
`log:auth_headers_strict` applies each stage once, turning
`Authorization: Bearer Token status=500` into
`Authorization: Bearer *** status=500`, whereas
`scrubLogText("Authorization: Bearer Token status=500", ["auth_headers_strict"])`
returns `Authorization: Bearer ***`.

### Serialized multi-value header arrays

A quoted header key followed by `:` and `[` is parsed as a serialized
multi-value header array and masked in place per string element, preserving
valid JSON and Python `repr` syntax. All eleven HTTP credential header names
across the five lanes are covered: `cookie_headers` (`set-cookie`, `cookie`),
`api_key_headers` (six spellings), and the colon-only `authorization`,
`proxy-authorization`, and `proxy_authorization` names in `auth_headers`,
`auth_headers_extended`, and `auth_headers_strict`.

- `cookie_headers`: a string element holding a valid RFC 6265 `<cookie-name>=`
  pair masks whole, a non-cookie prose element is re-scanned so embedded
  headers still mask, and a prose array such as
  `{"cookie": ["analytics", "functional"]}` stays unchanged.
- `api_key_headers`: each non-preserved string element masks whole.
- `auth_headers` (also the default preset's basic auth lane): a known-scheme
  credential resolves at its single-credential
  boundary (`{"authorization": ["Bearer A", "Bearer B"]}` becomes
  `{"authorization": ["Bearer ***", "Bearer ***"]}`), an eligible
  non-ambiguous unknown-scheme element masks its credential in place
  (`SSWS tok123` -> `SSWS ***`, listed credential lists atomically), an
  ambiguous opaque-shaped element fails closed whole
  (`["AbcdefGhijKlmnop status=200"]` -> `["***"]`), and a prose element is
  re-scanned.
- `auth_headers_extended`: a known-scheme or opaque credential element masks
  its credential (`{"authorization": ["DPoP t1", "prose"]}` becomes
  `{"authorization": ["DPoP ***", "prose"]}`), an eligible non-ambiguous
  unknown-scheme element masks its credential in place (`SSWS tok123` ->
  `SSWS ***`, listed credential lists atomically), an ambiguous opaque-shaped
  element fails closed whole (`["AbcdefGhijKlmnop status=200"]` ->
  `["***"]`), and prose elements are re-scanned.
- `auth_headers_strict`: a known scheme keeps its prefix and any element no
  scheme vouches for masks whole (`{"authorization": ["Bearer t1", "Custom
  t2"]}` becomes `{"authorization": ["Bearer ***", "***"]}`).

Compact JSON, pretty JSON (LF or CRLF), Python `repr` (single or double
quotes), JSON-in-JSON depth 1, `repr(json.dumps(...))`, mixed
`json.dumps(repr(json.dumps(...)))`, and depth-2
`repr({"payload": json.dumps(..., indent=2)})` all round-trip. Non-string
scalars (`null`, `true`, `false`, `None`, `True`, `False`, numbers) stay
verbatim, and malformed recovery keeps the record shape. Strings inside nested
objects/arrays mask per string in `api_key_headers`, `auth_headers`,
`auth_headers_extended`, and `auth_headers_strict`; `cookie_headers` treats a
non-cookie nested string as prose and re-scans it for embedded headers, so
`{"cookie": [{"a": "SECRET"}]}` stays unchanged. Empty strings, whitespace-only
strings, exact `"***"`, correlation tokens, valid PEM private-key headers, and
JSON/Python scalars stay unchanged; other bare unquoted tokens fail closed to
`***`.

On `CompiledRedactor`, `allowExact` and `allowPrefixes` judge each emitted
candidate span rather than each array element, and every emitted mask span is a
separate edit. Non-strict `auth_headers` and `auth_headers_extended` emit a
credential-only span after the scheme prefix for a known-scheme or unambiguous
unknown-scheme candidate (so `allowExact: ["TRUSTED"]` preserves `"Bearer
TRUSTED"` and `allowExact: ["tok123"]` preserves `Authorization: CustomScheme
tok123`, while `allowExact: ["Bearer TRUSTED"]` and `allowExact:
["CustomScheme tok123"]` do not), an ambiguous opaque-shaped unknown-scheme
candidate emits one atomic whole-value span from the scheme word through the
credential, and `auth_headers_strict` emits credential-only for a known scheme
but one whole-element span for an unknown-scheme element (so `allowExact:
["tok123"]` does not preserve `Authorization: CustomScheme tok123` there
while `allowExact: ["CustomScheme tok123"]` does). A whole-element lane's span
covers the element content. A prose element or bare-led comma list can
emit more than one span. A custom literal, template, or `token` replacement
applies per emitted span, so a `token` replacement digests each matched
credential independently, and `maxSpans` charges one edit per emitted span (so
`maxSpans: 1` throws `span_limit_exceeded` on a two-element array such as
`{"x-api-key": ["a", "b"]}`). Every offset is a UTF-16 code unit, so
`text.slice(span.start, span.end)` recovers the exact masked span (the whole
element content for whole-element lanes, the credential for known-scheme auth
lanes and unambiguous unknown-scheme non-strict candidates, the whole value for
ambiguous or strict unknown-scheme candidates) even after an astral prefix.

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

const two = '{"set-cookie": ["session=SECRET1; Path=/", "session=SECRET2; Path=/"]}';
const cookies = CompiledRedactor.fromRules([Rule.builtin("cookie", "log:cookie_headers")], {
  maxSpans: 1,
});
try {
  cookies.scrub(two); // throws TorsError { code: "span_limit_exceeded" }
} finally {
  cookies.free();
}
```

Explicit out-of-scope deferrals (not supported by this per-element path, and
never claimed as fixed):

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

Each scrubber takes a trailing options bag bounding its input, with the compiled
redactor's own limit vocabulary: `maxInputChars` counts Unicode scalar values on the
caller's own string before anything crosses the WASM boundary, `onLimitExceeded: "throw"`
(the default) refuses with `input_limit_exceeded`, and `"redact"` answers
`overflowReplacement` (default `"***"`). The `…Report` twins take `maxInputChars` only
and always refuse, because a report can never be fabricated from a text no scan read:

```ts
scrubLogText("GET /login?password=hunter2", "default", { maxInputChars: 64 });
// "GET /login?password=***"
scrubSecrets("AKIAIOSFODNN7EXAMPLE", null, null, {
  maxInputChars: 8,
  onLimitExceeded: "redact",
  overflowReplacement: "[too long]",
});
// "[too long]"
```

`stripControls` scrubs control runs out of a single-line log field or display
string: every maximal run of controls becomes one ASCII space, or nothing when
`replacement` is `""`. The default mode `"c0"` covers C0 and DEL (`\t`, `\n`,
`\r` included); `"nonprintable"` is the maximal scrub, collapsing C1,
line/paragraph separators, bidi and format controls, and non-ASCII spaces too.
Pass `stripAnsi` to remove ANSI/VT500 escape sequences (CSI, OSC, DCS,
SOS/PM/APC, two-byte escapes, and their 8-bit C1 forms) in the same pass:

```ts
import { stripControls } from "@azx-pbc/tors";

stripControls("render\u001b[31mred\u0000text");   // "render [31mred text"
stripControls("render\u001b[31mred", "c0", true); // "renderred"
stripControls("log\u0085\u202e\u00a0wash", "nonprintable"); // "log wash"
stripControls("a\u0000b\u0000c", "c0", false, ""); // "abc"
```

`stripUnstorable` deletes only what a PostgreSQL `text`/`varchar` column or a
`jsonb` string value cannot hold: `U+0000` and lone UTF-16 surrogates.
Everything else stays verbatim, `\n`, `\t`, the remaining C0 and C1 controls, a
literal `U+FFFD`, and astral emoji included. Use `stripControls` when control
runs must become spaces or disappear; this one is for text bound for storage,
and it is not a JSON escaper.

```ts
import { stripUnstorable } from "@azx-pbc/tors";

stripUnstorable("line one\u0000line two");  // "line oneline two"
stripUnstorable("keep \t\r\n and \ufffd");  // unchanged
stripUnstorable("a\ud800b");                // "ab": deleted, not substituted
```

A valid high+low pair (`"\ud800\udc00"`, `"🔐"`) is one astral scalar and
survives; only an unpaired code unit is deleted. A non-string argument raises
`TorsError("invalid_argument")`.

## Fold, then detect

An attacker hides a credential behind invisible characters so a pattern match misses it.
Folding deletes what a renderer never shows, detection runs over the folded text, and
`unfoldSpans` maps what fired back onto the original:

```ts
import { foldWithOffsets, scrubSecretsReport, unfoldSpans } from "@azx-pbc/tors";

const source = "🔐\u200Bkey AKIAIOSFODNN7EXAMPLE";
const folded = foldWithOffsets(source, "renderless"); // { text, utf16Length, origins, originEnds }
const report = scrubSecretsReport(folded.text);
const [span] = unfoldSpans(folded, report.spans);
source.slice(span.start, span.end);                   // "AKIAIOSFODNN7EXAMPLE"
```

Every offset is a **UTF-16 code-unit** offset — what a JavaScript string indexes with — so
`slice` is exact for ASCII, BMP multibyte and astral text alike. Pass the object
`foldWithOffsets` returned straight to `unfoldSpans`: it carries the folded length an
identity fold has no origin map to derive. `hasVisibleInk` and `stripInvisible` cover the
"is this line worth shipping" question.

`foldWithOffsets` has two disjoint forms. The positional form
`foldWithOffsets(text, mode?, maxChars?, foldFullstop?)` bounds the folded output. The
options form `foldWithOffsets(text, options?)` takes a `FoldWithOffsetsOptions` object
whose closed key set is `mode`, `maxChars`, `foldFullstop`, `casefold`,
`collapseWhitespace`, and `foldTypographic` (an unknown key is `invalid_argument`); the
three stage flags run after the mode's own filtering, and `collapseWhitespace` reports
any collapsed source run through `originEnds`:

```ts
import { foldWithOffsets } from "@azx-pbc/tors";

foldWithOffsets("“Straße‐1234”", { mode: "minimal", foldTypographic: true, casefold: true }).text;
// '"strasse-1234"'
foldWithOffsets("a  b", { mode: "minimal", collapseWhitespace: true }).originEnds;
// [1, 3, 4]
```

The seven modes are `"ascii_printable"` (the default), `"renderless"`,
`"default_ignorable"`, `"minimal"`, and the three NFKC modes that defeat
lookalike evasions — `"nfkc_invisible"` (fullwidth ASCII, ligatures, Kelvin
`K`, long-s `ſ`), `"nfkc_default_ignorable"` (the same plus all Unicode
`Default_Ignorable_Code_Point` ranges such as `U+2063`, `U+034F`, `U+3164`,
`U+FFA0`, and Unicode Tags while preserving ASCII whitespace and controls), and
`"nfkc_renderless"` (the same plus Turkish dotted/dotless I, every renderless
scalar, and literal `U+FFFD` so replacement characters cannot split tokens).
The fold surface adds one more, the search-only `"compact_alnum"`, which keeps
only letters and decimal digits; it is part of `FoldWithOffsetsMode` and not of
the redactor's `FoldMode`.
The object `foldWithOffsets` returns carries its UTF-16 origin maps internally, so
`unfoldSpans` maps each span from its two endpoints without scanning or copying the
folded document; a hand-built or copied `FoldedText` is validated against the same
contract first. A fold re-shapes scalars in both directions, so `unfoldSpans` maps a
span onto the whole source scalar and never onto a lone surrogate:

```ts
import { foldWithOffsets, hasVisibleInk, stripInvisible, unfoldSpans } from "@azx-pbc/tors";

foldWithOffsets("sk－abc12345", "nfkc_invisible").text; // "sk-abc12345"
unfoldSpans(foldWithOffsets("𝐀", "nfkc_invisible"), [[0, 1]]); // [[0, 2]]

// A lone UTF-16 surrogate has no UTF-8 spelling: it crosses as one U+FFFD (so every
// offset stays the caller's) and classifies as non-printable.
hasVisibleInk("\ud800");                  // false
stripInvisible("a\ud800b", "renderless"); // "ab"
hasVisibleInk("\ufffd");                  // true: a literal replacement is printable
```

## Compile your own rules

The preset functions cover the grammars tors already knows; a caller with its
own rules compiles them. The spec the engine reads is the JSON document
Python's `CompiledRedactor` takes, validated fail closed at compile time — an
unknown field, a bad value, or a mistyped enum is a `TorsError`, never
silently ignored.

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

try {
  redactor.scrub("account=sk-abc12345"); // "account=sk-***"
  redactor.scrub("dob 02/29/2024");      // "dob ***"
} finally {
  redactor.free();
}
```

The seven rule kinds are `builtin`, `prefix`, `segment`, `context`, `kv`,
`literals`, and `url`.
`JSON.parse(JSON.stringify(rule))` is the exact mapping Python's
`tors.CompiledRedactor` accepts in its rules list, so a spec is portable between
the two unchanged; `CompiledRedactor.fromJson` compiles the raw JSON document, and
`@azx-pbc/tors/builders` imports the builders without loading WebAssembly.
A `log:` builtin stages one of `scrubLogText`'s named rules in the compiled
pass, opt-in lanes included:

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
share a label merge into one entry, and the order is Unicode codepoint order.
When the compared calls complete within their configured budgets, both are
non-empty exactly when `contains`/`containsFolded` is `true`, and equal to the
labels `findSpans`/`findSpansFolded({ resolveOverlaps: false })` report. Every
limit overflow throws, whatever `onLimitExceeded` says (even where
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

Every rule kind, the built-in one included, takes an exemption list:
`allowPrefixes`, `allowExact`, and `allowCaseInsensitive` (the portable
`allow_prefixes`, `allow_exact`, `allow_case_insensitive`). An exempt match is
not redacted, and `allowCaseInsensitive` compares the list under ASCII case
folding. On the `log:*` built-in lanes, both allowlists judge each emitted
candidate span of a serialized multi-value header array (credential-only for
known-scheme and unambiguous unknown-scheme non-strict auth lanes, one atomic
whole-value span for ambiguous opaque-shaped unknown candidates, and
whole-element content for whole-element lanes; `auth_headers_strict` emits
credential-only for known schemes and whole-element for unknown schemes; a
prose element or bare-led comma list can emit more than one span;
`allowExact: ["tok123"]` preserves `Authorization: CustomScheme tok123` under
non-strict auth lanes while `allowExact: ["CustomScheme tok123"]` does not,
and for `Authorization: AbcdefGhijKlmnop token=SECRET` the only subject is
`AbcdefGhijKlmnop token=SECRET`).
On the `log:api_key_headers` and `log:auth_headers_strict` built-ins,
`allowExact` matches the whole candidate atomically, while `allowPrefixes`
splits bare comma-OWS list elements only when a prefix matches the whole
candidate from its start (a prefix that matches only a later element fails
closed and masks the whole candidate). Leading shape decides atomicity:
bare-first comma-OWS lists split so each non-exempt element is judged
separately (including mixed lists such as
`CustomScheme public-a, token=secret`), whereas quoted values, frame-led bare
values, and leading `#auth-param` lists stay one atomic candidate, exempting
whole when matched (including via a quote-containing prefix such as
`CustomScheme "public-`) and masking whole otherwise. With
`allowPrefixes: ["CustomScheme public-"]`,
`Authorization: CustomScheme public-a, secret-b` returns
`Authorization: CustomScheme public-a, ***`,
`Authorization: CustomScheme "public-a, secret-b"` masks whole to
`Authorization: ***`, and
`Authorization: CustomScheme public-a=1, secret-b=2` matches as one atomic
`#auth-param` list: under standalone `log:auth_headers_strict` it stays
unchanged with 0 spans and empty `counts`, while `log:all` falls back to the
non-strict `auth_headers` credential-only span and returns
`Authorization: CustomScheme ***` with one span. On the `log:auth_headers`,
`log:auth_headers_extended`, and `log:auth_headers_strict` built-ins, the
allowlist subject is the emitted candidate span. `log:auth_headers` and
`log:auth_headers_extended` emit a credential-only span after the scheme prefix
for known-scheme and unambiguous unknown-scheme candidates and stay atomic
(so `allowExact: ["tok123"]` preserves `Authorization: CustomScheme tok123`
while `allowExact: ["CustomScheme tok123"]` does not), while an ambiguous
opaque-shaped unknown-scheme candidate emits one atomic whole-value span from
the scheme word through the credential (for `Authorization:
AbcdefGhijKlmnop token=SECRET` the only subject is `AbcdefGhijKlmnop
token=SECRET`). `log:auth_headers_strict` emits a credential-only span for a
known scheme but one whole-value span for an unknown-scheme candidate (so
`allowExact: ["tok123"]` does not preserve `Authorization: CustomScheme
tok123` there while `allowExact: ["CustomScheme tok123"]` does), and
non-strict list spans are not split into prefix-exempt elements. `Rule.kv` also takes the key matcher's
three key-matching options: `splitCamelCase`, `separatorEquivalence`, and
`caseFold`, because a `kv` rule asks the same engine which registered key ends
at a delimiter.

```ts
import { Rule } from "@azx-pbc/tors/builders";

Rule.kv("creds", ["api_key"], {
  keyMatch: "segment",
  splitCamelCase: true,
  separatorEquivalence: true,
  allowPrefixes: ["vault:"],
  allowCaseInsensitive: true,
});
```

> **Warning**: an exempt `kv` match skips its entire value span, and an
> unquoted value runs until ASCII whitespace (space, `\t`, `\n`, `\r`), `&`,
> `;`, `,`, `"`, or `'` (not `:` or `=`). With `allowPrefixes: ["vault:"]`,
> `password=vault:x:api_key=secret` exempts the entire run without re-examining
> the nested `api_key=secret` pair inside that rule. Prefer `allowExact` or
> separate rules when untrusted `:`/`=`-adjacent text can follow an allowlisted
> prefix.

`scrubReport` returns counts and UTF-16 spans, `findSpans`/`contains` answer
the questions short of a full scrub, and `scrubFolded`/`containsFolded` fold
first: the scrub splices the original, the predicate only answers whether any
rule fires. Both take the same seven fold modes and `foldFullstop` as
`foldWithOffsets`.

`scrubFolded` is monotonic over `scrub` across every stage and round, not only
within one stage: when an earlier folded edit consumes a later rule's anchor,
boundary, or replacement-created trigger (including a `\n` or `\t` separator
removed by a control-dropping fold), the raw lane's obligation is projected
fail closed over the surviving window and the overlap collapses to the
replacement. The collapsed output keeps only frames the earlier stage left
verbatim, so it can be more compact than `scrub`'s staged output. Because
`"ascii_printable"` (the default) and the renderless modes delete `\n`, `\t`,
and `\r`, use `"nfkc_default_ignorable"` when multiline boundaries must stay
intact.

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

`Rule.url` redacts each whole RFC 3986 ASCII URL token, scheme through path,
query, and fragment, as one span, by a linear regex-free scanner. `schemes`
selects the accepted schemes (default `["http", "https"]`), and `allowHosts`
names the hosts whose tokens stay in the clear: an exact hostname, an IPv4 or
IPv6 address, or a `*.domain` wildcard matching one or more subdomain labels
but never the bare domain. The boundaries are fixed: a URL carrying userinfo
is never exempt, a folded scan judges the host on the original text, a
non-canonical or rejected authority with a component or non-framing residue or
an empty port fails closed, and an exemption covers the whole matched token,
embedded URLs included. The scanner stops at `\` rather than decoding JSON
escapes (so `\/`-escaped URLs are not detected unless decoded first). Because
the scanner is RFC 3986 ASCII-only, an unescaped non-ASCII IRI such as
`https://de.example/wiki/München?token=SECRET123` stops before `ü` and leaves
any trailing `?query` or `#fragment` unredacted. `scrubFolded(..., "ascii_printable")`
recovers non-ASCII scalars inside an ASCII host label and any non-ASCII URL
with a path, query, or fragment (such as `https://ü.example/x?token=SECRET123`
or `https://例え.jp/reset?token=SECRET123`), while bare non-ASCII host-only URLs
without a component (such as `https://例え.jp`) drop to a host-only shape
without a component and are not matched; use RFC 3986 percent-encoding or
paired `Rule.kv`/secret rules to cover those shapes. `validator`, a `capture`
field, and `Replace.maskCapture()` are refused on this kind at compile time;
use `allowExact` for one reviewed credentialed URL.

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const internal = CompiledRedactor.fromRules([
  Rule.url("link", { allowHosts: ["docs.example.com", "*.internal.test"] }),
]);
try {
  internal.scrub("see https://docs.example.com/a?b=1 now");
  // "see https://docs.example.com/a?b=1 now"
  internal.scrub("see https://admin:hunter2@docs.example.com/ now");
  // "see *** now"  (userinfo is never exempt)
} finally {
  internal.free();
}
```

A compiled handle holds memory on the WebAssembly heap the garbage collector
cannot reclaim, so release it explicitly: `free()` in a `finally` (above), which
every supported runtime parses, or a `using` block where the runtime has
explicit resource management (Node 24+, and Bun); Node 22 rejects that syntax
at parse time. A double `free()` is a no-op, and a call on a released handle
fails immediately with `handle_disposed`.

```ts
import { CompiledKeyMatcher } from "@azx-pbc/tors";

const matcher = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "segment" });
try {
  matcher.isSensitive("http.request.header.token"); // true
  matcher.isSensitive("tokenizer.version");         // false
  matcher.matchingKey("http.request.header.token"); // "token"
} finally {
  matcher.free();
}
```

Keys fold ASCII case by default. `caseFold: "unicode"` widens that to Unicode
simple case folding plus CPython `re.IGNORECASE`'s Turkish-I tailoring
(`U+0130` `İ` and `U+0131` `ı` both fold to `"i"`), so one registration covers
every case spelling of a non-ASCII key too (`"x.paſswd"` and `"api_Key"`
below); `case_fold` is the same option in the portable JSON. Non-ASCII
camelCase never splits a segment, and full folding is never applied (`ß` does
not match `ss`).

```ts
const folded = CompiledKeyMatcher.fromKeys(["passwd", "api_key"], {
  caseFold: "unicode",
});
try {
  folded.matchingKey("x.paſswd"); // "passwd"
  folded.matchingKey("api_Key");  // "api_key"
} finally {
  folded.free();
}
```

## Limits and folded spans

`fromRules` takes the portable document's limit options, including
`max_input_chars`, `on_limit_exceeded`, and `overflow_replacement`.
`maxInputChars` caps a scan's Unicode scalar values (a valid surrogate pair
counts one), measured on the caller's own string before any copy into the
module. On a `log:*` builtin's serialized multi-value header array each
emitted mask span is a separate edit, so `maxSpans: 1` refuses a two-element
direct-element array such as `{"x-api-key": ["a", "b"]}` with
`span_limit_exceeded`. `onLimitExceeded` defaults to `"throw"`, which makes a scan past the
input cap throw `input_limit_exceeded`; `"redact"` answers fail-closed —
`scrub`/`scrubFolded`
return `overflowReplacement`, `contains`/`containsFolded` return `true` — while
every span report and matched-label classification still throws.
`overflowReplacement` defaults to `"***"` and
is never taken from a rule's `replace`; because `"***"` is also the default
rule replacement, configure a distinct marker (such as `"[too long]"`) if
callers need to distinguish overflow from a normal redaction.

`fromRules` also takes `maxRounds` (portable `"max_rounds"`), the value-changing
round budget, `1..=32` and defaulting to `1`, the single pass every earlier
release shipped. A larger budget repeats the stages over the previous round's
output until a round makes no changing edits (cancelling edits across or within
stages do not count as converged), so a redaction that exposes a later match
converges inside one call. On later rounds, an edit that reproduces its
source bytes charges nothing, and a round with no changing edits stops early.
A scan still changing after the last round throws `round_limit_exceeded`
rather than returning a partly redacted answer. A later round's expansion is
also capped at `max(8 * inputBytes, 65536, 2 * firstRoundOutputBytes)`. Both
refusals route through `onLimitExceeded`: report and resolved span answers
refuse under either policy, while the single-input answers (`contains`,
`matchedLabels`, and unresolved `findSpans`) inspect only the original text
and never run later rounds.

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule, Replace } from "@azx-pbc/tors/builders";

// Stage 1 spells a URL and stage 0 redacts URLs, so the pair converges only
// on a second round.
const cascade = CompiledRedactor.fromRules(
  [
    Rule.literals("origin", ["PLACEHOLDER"], { stage: 1, replace: "http://b.test" }),
    Rule.url("link", { replace: Replace.drop() }),
  ],
  { maxRounds: 2 },
);
try {
  cascade.scrub("PLACEHOLDER"); // ""
} finally {
  cascade.free();
}
```

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const closed = CompiledRedactor.fromRules([Rule.prefix("sk", ["sk-"], { minTail: 4 })], {
  maxInputChars: 8,
  onLimitExceeded: "redact",
  overflowReplacement: "[too long]",
});
try {
  closed.scrub("sk-abc123");     // "[too long]"
  closed.contains("sk-abc123");  // true
  closed.findSpans("sk-abc123"); // throws input_limit_exceeded
} finally {
  closed.free();
}
```

`CompiledKeyMatcher` takes the same input cap with its own two-arm policy:
`maxInputChars` (portable `max_input_chars`) caps the Unicode scalar values one
queried key may hold, and `onLimitExceeded` (portable `on_limit_exceeded`) is
`"throw"` (the default) or `"match"`. Under `"throw"` both `isSensitive` and
`matchingKey` throw `input_limit_exceeded`; under `"match"` `isSensitive`
returns `true` without scanning the key, while `matchingKey` still throws,
because a matched key name can never be fabricated from a key nobody scanned.
The count is measured on the caller's own string before any copy into the
module, so a valid surrogate pair counts one scalar and a lone surrogate
counts one.

```ts
import { CompiledKeyMatcher } from "@azx-pbc/tors";

const capped = CompiledKeyMatcher.fromKeys(["token"], {
  maxInputChars: 8,
  onLimitExceeded: "match",
});
try {
  capped.isSensitive("http.request.header.token");   // true, fail-closed
  capped.matchingKey("http.request.header.token");   // throws input_limit_exceeded
} finally {
  capped.free();
}
```

`findSpansFolded(text, options?)` returns the spans a folded scan replaces in
the caller's UTF-16 coordinates. `options.mode` defaults to
`"ascii_printable"` (which drops `\n`, `\t`, and `\r`; prefer
`"nfkc_default_ignorable"` when multiline boundaries must stay intact); with
`options.resolveOverlaps` true (the default), overlap resolution is per stage
across the staged splice and the report includes fail-closed obligations
projected from an earlier stage's raw lane when its anchor was consumed (so
cross-stage spans can overlap in input coordinates), while `false` runs an
input-only, no-splice diagnostic scan over the raw and folded lanes separately
and does not add those projected obligations (not necessarily a superset of
resolved mode).

Within a stage, overlapping candidates are grouped by their provisional match
union and ranked by highest `priority`, longest original span, earliest start,
lowest rule index, and longest capture. Before clustering, a nested
log-builtin candidate that starts at its anchor frame's value boundary is
dropped when an outranking surviving log-builtin candidate fully covers that
anchor frame and either covers the nested candidate whole or ends at a `&`
query separator before its fail-closed tail, matching the canonical pass chain
erasing the nested anchor. Both candidates' own filters run first, so an exempt
or rejected outer owner cannot hide the nested credential. Otherwise,
overlapping candidates merge into a fail-closed union except when every member
is either a `context` rule with
`redactTarget: "value"` and a non-empty value capture sharing the same value
start, or a capture-targeting `kv` rule (`preserveKey: true` or `mask_capture`,
excluding `drop`) sharing the exact same non-empty value capture and closing
boundary, in which case the ranked winner preserves its frame and value extent.
For same-value `context` alternatives, equal-priority rules sharing an anchor
pick the longer match, while a higher-priority shorter alternative
intentionally leaves any loser-only tail outside the edit. Any incompatible
candidate joining the cluster reverts it to whole-union redaction. A folded scan
adds provenance to these rules. A fold-only candidate (no raw provenance) never
forms a same-value alternative with a raw-lane or projected obligation, so any
such mixed cluster falls back to the fail-closed union. A projected raw-shadow
obligation keeps its authority when it outranks a competing candidate; a
candidate that displaces it must cover the obligation's capture. At equal
priority, a fold-widened alternative whose geometry changed under folding may
replace the raw winner only when its capture covers the losing capture; higher
priority still outranks geometry. In a non-alternative cluster, a
frame-preserving winner also falls back to whole-union redaction if the union
expands past it or any non-empty losing candidate's redaction window lies
outside its capture, except for an exact same-span full-match priority override
against a non-empty capture; that override applies only to a candidate from the
same lane and never to a projected obligation.

```ts
import { CompiledRedactor } from "@azx-pbc/tors";
import { Rule } from "@azx-pbc/tors/builders";

const cennan = CompiledRedactor.fromRules([
  Rule.prefix("cennan_pat", ["wa-", "w-"], { minTail: 32, tailCharset: "token_dot" }),
]);
try {
  const token = "w-\u200b" + "a".repeat(32);
  cennan.findSpansFolded(token, { mode: "ascii_printable" });
  // [{ rule: "cennan_pat", label: "cennan_pat", start: 0, end: 35 }]
  cennan.scrubFolded(token, "ascii_printable"); // "***"
} finally {
  cennan.free();
}
```

## Errors

Every failure is a `TorsError` with a stable `code`. Match on the code, not the message:

```ts
import { TorsError, foldWithOffsets, stripInvisible } from "@azx-pbc/tors";

try {
  stripInvisible("text", "\ud800"); // a lone surrogate is not a mode name
} catch (error) {
  if (error instanceof TorsError && error.code === "argument_not_utf8") {
    // the config argument is not well-formed UTF-16
  }
}

foldWithOffsets("abc", undefined, -1);   // invalid_argument
foldWithOffsets("abc", undefined, 2);    // char_limit_exceeded
foldWithOffsets("abc", "minimal", undefined, true); // invalid_argument
```

The codes are `argument_not_utf8`, `invalid_argument`, `invalid_json`, `invalid_rule`,
`invalid_mode`, `invalid_spec`, `span_limit_exceeded`, `round_limit_exceeded`,
`char_limit_exceeded`, `input_limit_exceeded`, `handle_disposed`, `internal_error`, plus `wasm_unavailable`,
`wasm_error` and `unsupported_runtime` for the binding itself. `argument_not_utf8` guards config
arguments alone — `mode`, `salt`, a selected rule or family name, a spec document, `folded.text`;
text arguments are total over lone surrogates. See
[`docs/wasm.md`](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/wasm.md) for the
full reference (UTF-16 offset details, lone-surrogate semantics, error table, and
dependency discipline).

## Runtimes and bundling

The module is a `wasm-pack --target nodejs` build, so it runs on Node and Bun and loads
on the first call that needs it — importing the package and reading `VERSION` or a preset
constant instantiates no WebAssembly. A browser, Edge or service-worker build resolves the
manifest's `browser` condition, which throws `TorsError("unsupported_runtime", …)` at
import.

If you bundle the package, keep it external so `dist/pkg/` travels beside it:
`serverExternalPackages: ["@azx-pbc/tors"]` in `next.config.*`,
`external: ["@azx-pbc/tors"]` in esbuild and Bun, or
`ssr: { external: ["@azx-pbc/tors"] }` in Vite. A bundled build that inlined it
fails with `wasm_unavailable` and the same instruction in its message.

## Building from a source checkout

```sh
wasm-pack build tors-wasm --target nodejs --out-dir js/pkg --release
npm --prefix tors-wasm/js ci
npm --prefix tors-wasm/js run build
npm --prefix tors-wasm/js test
```
