//! Named-rule log and exception-text scrubbing, the pure-Rust core of
//! `tors.scrub_log_text`: a hand-rolled scanner over a documented
//! named-rule grammar, for scrubbing `str(exc)`/`repr(exc)`/rendered
//! tracebacks before any of it reaches a log line, a span, or an
//! exported attribute.
//!
//! Twenty rules, one name each. Nineteen are pinned to the documented
//! grammar (the reference implementation this module implements lives in
//! `tests/reference.py` and is differentially enforced by
//! `tests/test_scrub_log_text_parity.py`); `pem_key_truncated` is the opt-in
//! lane of the unified secret pass, which delegates to
//! `secret_impl`'s cited vendor grammars and splices each span to `***`.
//! `RuleSet::DEFAULT` (what `rules=None` / `LOG_RULES_DEFAULT` means) is
//! the eleven high-precision rules; `RuleSet::ALL` / `LOG_RULES_ALL` adds the
//! nine opt-in lanes, `pem_key_truncated`, `uri_userinfo_full`,
//! `bare_bearer`, `bare_bearer_strict`, `uri_query_creds_bare`,
//! `auth_headers_extended`, `auth_headers_strict`, `api_key_headers`, and
//! `uri_userinfo_passwordless`:
//!
//! * `uri_userinfo`: `scheme://user:password@host` →
//!   `scheme://user:***@host`. Scheme and username preserved verbatim,
//!   empty username handled (the `*`-quantified username class), password
//!   ending at the last `@` within the authority component (before a hard
//!   terminator or EOF), and the `\b` word boundary before the
//!   scheme honored exactly (see `WORD_DEMOTE_RANGES` for the Unicode seam
//!   that makes a naive `is_alphanumeric` check under-redact). Two delimiter
//!   tiers end an authority: the unconditional hard terminators
//!   (`is_authority_hard_terminator`: Python whitespace, `/`, `?`, `#`, and
//!   the unencoded framing characters `"`, `<`, `>`, `{`, `}`, `[`, `]`) and
//!   the log delimiters (`is_authority_log_delimiter`: `&`, `;`, `,`, `'`,
//!   `(`, `)`), which end it only before the first `:`. The username stops at
//!   either tier; the password keeps every RFC 3986 sub-delimiter and an
//!   unencoded `@`, so `url=https://example.test&email=ada@example.test`
//!   leaves the address for the contact-email pass while
//!   `postgres://user:p&ss;w=d@host` masks its whole password. The framing
//!   characters are RFC 3986-illegal in userinfo, so that fail-safe boundary
//!   has two visible outcomes when one appears unencoded in a password. When
//!   no `@` precedes the framing character (for example
//!   `postgres://user:p[a]ss@host`, or a JSON-escaped quote in
//!   `{"dsn":"postgres://svc:Xk9\"m2@db.internal/prod"}` where JSON escaping
//!   does not percent-encode `"` for the URI scanner), the authority ends at
//!   that character before any `@` and stays unmasked. When an unencoded `@`
//!   precedes the framing character (`postgres://svc:Xk9@m2[Qz@db.internal/prod`),
//!   the authority still ends at the framing character, so only the prefix
//!   before that earlier `@` masks (`postgres://svc:***@m2[Qz@db.internal/prod`)
//!   and the remainder stays exposed. Percent-encoding the framing character
//!   (`p%5Ba%5Dss`, `%22`, and so on) restores full masking in both cases, as
//!   for a pre-colon delimiter. Further lexical boundaries are
//!   disclosed rather than guessed: an unencoded log delimiter
//!   in a username or bare authority token (`https://token&x@host`) reads as
//!   a field boundary, so a real credential carrying one before the `:` must
//!   percent-encode it (`%26`, `%3B`, and so on). After the first `:`, a
//!   canonical port (`1..=65535`, no leading `0`) followed immediately by
//!   `&`, `;`, or `,` and a `key=` field is read as a glued log field rather
//!   than a password, so `url=https://example.test:8080&email=ada@example.test`
//!   keeps the field's `@` for the contact-email pass, and the passwordless
//!   lane masks `token` in `https://token@host:8080&email=ada@example.test`
//!   instead of leaking it. Two residual ambiguities stay lexical: a password
//!   that is exactly a canonical port followed by `&`/`;`/`,` and a `key=`
//!   (`https://user:8080&email=ada@example.test`) reads as a bare origin, and
//!   an email-shaped username before a port
//!   (`https://user@contoso.com:8080&email=ada@example.test`) cannot be told
//!   from a passwordless token, so `uri_userinfo` leaves it alone while the
//!   wider lanes mask the username. Percent-encode the delimiter (`%26`,
//!   `%3B`, `%2C`) in a real password. A double-quoted JSON, bracket, or angle
//!   field carries a hard terminator before the field and stops cleanly; a
//!   single-quoted Python repr of a ported URL does not, because `'` is a log
//!   delimiter only before the first `:`, so it fails toward masking the
//!   credential whole rather than risking a partial password. If an
//!   authority-inline repr-escaped PostgreSQL `DETAIL:` marker (`(?:\\r)?\\n[ \t|+]*DETAIL:`,
//!   shared with `pg_detail_lines`) starts before the authority ends, its
//!   earliest start acts as an unconditional fail-closed boundary: the span
//!   from `:` up to the marker masks to `***`, leaving the escaped `DETAIL:`
//!   segment intact for `pg_detail_lines` to drop. Both hard terminators and
//!   pre-colon log delimiters (`&`, `;`, `,`, `'`, `(`, `)`) stop the
//!   authority scan before a later escaped `DETAIL:` marker is reached (so
//!   `pg://u&x:hunter2\nDETAIL:y@h` leaves the authority unmasked while
//!   `pg_detail_lines` still drops `\nDETAIL:y@h`), whereas post-colon log
//!   delimiters do not preempt that boundary (`pg://u:hunter2&x\nDETAIL:y@h`
//!   masks to `pg://u:***\nDETAIL:y@h` under `uri_userinfo` and `pg://u:***`
//!   under the default chain).
//! * `uri_userinfo_full` (opt-in): the widest mode of the SAME pass —
//!   `scheme://user:password@host` and the passwordless
//!   `scheme://token@host` both become `scheme://***@host`. The whole
//!   userinfo segment is credential material once a passwordless authority
//!   is possible: a bare token in the authority is a credential, and a
//!   username alone is personal data, so a caller that opts in masks it
//!   whole rather than stopping at the password. Fused with `uri_userinfo`
//!   into ONE pass, widest mode winning, so a selection naming both can
//!   never mask twice or disagree. The authority scan and the escaped
//!   `DETAIL:` boundary are `uri_userinfo`'s (shared helpers, one gutter
//!   grammar), and in this mode `detail_start` is never an independent match
//!   anchor: the marker truncates fail-closed only after a real userinfo
//!   candidate, so `https://u:p@ss\nDETAIL:`,
//!   `postgres://user:secret\nDETAIL:` and `https://token@h\nDETAIL:` mask
//!   through the marker while `https://example.com\nDETAIL:` (a host),
//!   `https://@host\nDETAIL:` (empty userinfo) and
//!   `https://:\nDETAIL:` (empty username and password) stay untouched.
//!   Without an escaped `DETAIL:` marker, text with no `@` in its authority
//!   (`https://example.com:8080/api`), colon-only userinfo
//!   (`https://:@host`), `mailto:a@b`, and an `@` in a path, query, or
//!   fragment stay untouched too, so `host:port` is never mistaken for
//!   userinfo.
//! * `uri_userinfo_passwordless` (opt-in): the authority-token lane
//!   `uri_userinfo` leaves open: a passwordless `scheme://token@host`
//!   becomes `scheme://***@host`. One authority scan per `://` anchor
//!   (shared with the full mask through `scan_authority`) fires iff the
//!   userinfo-ending `@` sits past the authority start AND no `:` precedes it
//!   in the authority, which is what keeps every `user:password@host` shape with
//!   the password rule (`scheme://u:p@ss@host`,
//!   `scheme://user@contoso.com:pass@host`, and `https://:@host` all carry
//!   a colon before their userinfo-ending `@`), and `https://@host` has no
//!   userinfo byte at all. A canonical port glued to a `key=` field records the
//!   last `@` before that first colon as the userinfo end, so a ported token
//!   masks without swallowing the field. The mask runs to an escaped `DETAIL:`
//!   marker when one truncates the authority (fail-closed), otherwise to the
//!   `@` itself, so the `@` and host stay verbatim. Fused with `uri_userinfo`
//!   into one chain stage when both are selected (independent scans, overlap union,
//!   one splice), widest mode still winning over both when
//!   `uri_userinfo_full` joins.
//! * `pg_detail_lines`: PostgreSQL `DETAIL:` lines quote caller-supplied
//!   row values, so the whole line is dropped. Two segmenters under one
//!   name — real-newline lines (`^[ \t|+]*DETAIL:.*$`
//!   under MULTILINE: line content deleted, the newline kept, so a blank
//!   line is left behind, a CRLF line's `\r` is consumed with the content,
//!   and the `[ \t|+]*` gutter class absorbs the `| `/`+ `
//!   indentation `traceback.format_exception` renders for every line of an
//!   `ExceptionGroup`/`except*` sub-exception, one layer per nesting
//!   level), and the `repr()`-flattened runs a traceback's final line
//!   carries (`(?:\\r)?\\n[ \t|+]*DETAIL:...` with the literal two-character
//!   `\n`/`\r\n` separators and optional ExceptionGroup gutter, consumed up
//!   to the first position where the chain's lookahead succeeds: another
//!   escaped separator, or the repr tail — a quote followed by the run of
//!   `)`/`]` closers `repr()` ends with (`')` plain, `')])` once the
//!   exception sits in an ExceptionGroup's list, one more `])` per nesting
//!   level) with only whitespace to the end of the line, which is what
//!   preserves a repr's trailing `')"`.
//!
//!   > [!WARNING]
//!   > Security policy: the lookahead's final bare `$` leg is FAIL-CLOSED. An
//!   > escaped DETAIL run whose tail matches NEITHER safe delimiter — an
//!   > unterminated repr (no closing quote), or one embedded mid-line with
//!   > more text after the quote — is scrubbed THROUGH END OF LINE rather
//!   > than left alone. 0.7.0 pinned the old chain's two non-matches
//!   > ("an unterminated run is left alone; one terminated by a real
//!   > newline with no quote before it is left alone") as specified
//!   > behavior; both are subsumed by the fail-closed leg and both now
//!   > scrub to end of line. The consumer chain made the delimiter-miss
//!   > policy explicit: a lookahead miss must delete MORE text, never
//!   > less of the secret — the 0.7.0 shape let a repr that
//!   > `traceback`/`repr` never actually renders (or hand-built text)
//!   > ship its DETAIL payload verbatim, which is the under-redaction
//!   > direction a scrubber may not take. Both old non-matches were
//!   > unreachable from real `repr()` output; nothing that 0.7.0 scrubbed
//!   > differently survives in the new chain's output.
//! * `auth_headers`: `Authorization` credentials — raw
//!   (`Authorization: Bearer x`), JSON/repr quoted, or escaped — with the
//!   schemes `Bearer`/`Token`/`Basic`, plus a standalone
//!   `Bearer`/`Token`/`Basic` credential. Header name and scheme are
//!   preserved and only the value becomes `***`; the scheme-to-value
//!   separator is horizontal whitespace only, so a mask never crosses a
//!   line. Behind the header name the scheme alone identifies a credential;
//!   standalone it must also carry at least 16 bytes of value with an ASCII
//!   digit, so ordinary prose survives. The header-name frame also admits
//!   `Proxy-Authorization` and `Authorization` behind `=`, and the flattened
//!   dump's underscore spelling `proxy_authorization` behind either
//!   delimiter, each behind the shared header-name left boundary, so a name
//!   that is the tail of a longer one is never a frame. A bare `=`-delimited
//!   value is one field of a flattened `key=value` dump and stops at `&`;
//!   quoted values keep an interior `&`, and the `:` frame runs to the end of
//!   the line. Runs BEFORE
//!   `jwt_tokens`, so `Authorization: Bearer <jwt>` keeps its frame. Every
//!   non-strict auth and bare-scheme scanner preserves active owner anchors and
//!   valid PEM private-key headers by clamping a bare value at the first
//!   anchor-introducing separator, so a composed pass never overwrites the
//!   anchor and strands its trailing credential. Partial owners (`oauth_tokens`
//!   and quoted/escaped-quoted `cookie_headers`) are delegated only when the
//!   owner is active and covers the complete suffix through a safe record,
//!   logfmt, outer-closer, or clean iterative chain boundary; strict and
//!   API-key lanes fail closed over inactive, owner-declined, partial, or
//!   ambiguous anchors, and reserved anchors rejected by their owner shadow
//!   generic logfmt field preservation. An already-redacted `***`
//!   glued to an anchor stays a one-round fixed point. Basic `auth_headers`
//!   keeps its single-token value grammar and does not parse `#auth-param`
//!   lists, but quoted values and malformed closer/quote-led tails fail closed:
//!   `Authorization: Bearer token="raw-secret"` masks to
//!   `Authorization: Bearer ***`, `Authorization: Bearer ),secret`,
//!   `Authorization: Bearer ) "secret"`, and
//!   `Authorization: Bearer }"secret` mask to `Authorization: Bearer ***`, and
//!   the scheme-less `Authorization: ""secret` masks to
//!   `Authorization: ***`. Ordinary single-token trailing prose
//!   (`Authorization: Bearer super-secret-jwt db connection dropped` ->
//!   `Authorization: Bearer *** db connection dropped`) and genuine empty
//!   frames (`Authorization: Bearer "" db prose`) stay intact; compose
//!   `auth_headers_strict` or `auth_headers_extended` for full parameter-list
//!   credential framing.
//!   Across the auth-header, API-key, cookie, and OAuth lanes, quote-aware
//!   frames scan maximal backslash runs by escape depth: a plain unescaped
//!   outer quote closes an enclosing JSON or Python-repr string so repr-escaped
//!   inner quotes (`\\"`) stay content or defer to a later outer quote, and a
//!   real JSON string ending in a literal escaped backslash closes at the true
//!   outer quote with sibling fields intact. Nested escaped frames use the
//!   `1 mod 4` / `3 mod 4` and `2 mod 8` / `6 mod 8` closer and inner-quote
//!   tables, literal `\uXXXX` escapes are never decoded into delimiters,
//!   double-escaped OAuth parameter values mask whole including their nested
//!   quotes, and escaped-wrapper OAuth subframes preserve their `3 mod 8`
//!   delimiter quotes and outer `1 mod 4` closer. Trailing escaped
//!   backslashes before safe logfmt keep that field, and ambiguous unframed
//!   shell text after `\\"` fails closed through the end of the line.
//! * `bare_bearer` (opt-in): a token-shaped bare `Bearer` credential span
//!   masks to `Bearer ***`, covering the short and digit-free credentials
//!   `auth_headers`' conservative bare-scheme guard deliberately spares
//!   (`Bearer status-secret`, `Bearer ab1234`). Standalone `auth_headers`
//!   keeps its existing non-PEM masking contract, and this wider shape is a
//!   separate named rule: when both `auth_headers` and `bare_bearer` are
//!   selected both grammars scan the input and overlapping value spans are
//!   unioned before splicing (keeping `auth_headers`' wider span on shared
//!   matches while ensuring a framed header value never hides a following
//!   bare-Bearer credential). `bare_bearer` and `bare_bearer_strict` remain
//!   independent lanes and both apply when selected together. A mid-token
//!   valid PEM private-key header clamps the token before its separator and
//!   the truncated prefix is revalidated through the shape guard, so
//!   `Bearer <token>/-----BEGIN PRIVATE KEY-----` masks only `<token>`. The
//!   exact matching contract: the protocol
//!   rules' `[A-Za-z0-9_]` left boundary; an ASCII case-insensitive `Bearer`
//!   scheme only (never `Token`/`Basic`); a horizontal-whitespace separator
//!   only; and a value run of RFC 6750 §2.1 `b64token` bytes
//!   (`[A-Za-z0-9._~+/-]+` plus its trailing `=*` padding) ending at end of
//!   text, Python whitespace, a structural closer (`,`, `;`, `'`, `"`, `)`,
//!   `]`, `}`, `>`), one of the punctuation delimiters that terminate a
//!   credential in prose (`!`, `?`, `#`, `&`, `|`), a literal escaped
//!   whitespace spelling (`\n`, `\r`, `\t`), or a singly escaped `\"`/`\'`.
//!   A direct `:` ends the run as well when it closes the phrase (end of
//!   text, whitespace, or an escaped whitespace spelling follows it) and the
//!   run is not itself a `key:` anchor: `Bearer host:8080`, `Bearer
//!   https://example.com`, `Bearer user:pass`, and `Bearer key:"val"` keep
//!   their colon as value content. A reserved colon-anchored name keeps its
//!   name instead of being overwritten by this lane. For `Bearer
//!   Authorization: …`, `Bearer Set-Cookie: …`, `Bearer x-api-key: …`, and
//!   `Bearer access_token: …`, that preserves the anchor for the downstream
//!   `cookie_headers`, `api_key_headers`, `oauth_tokens`, and KV rules under
//!   the full preset. The historical `authorization` suffix rule can also
//!   reserve a hyphenated name whose plain value has no owning lane. A padded
//!   run (`Bearer YWJjMTIz==:`) is never a key, so its colon needs no anchor
//!   check. The run is a VALUE, never an assignment anchor: four local guards
//!   keep the lane monotonic over `LOG_RULES_DEFAULT`, so enabling it never
//!   re-exposes what the default chain scrubs. A spaced or quoted `=`/`:`
//!   after the run marks a key/header frame the token must not overwrite
//!   (`Bearer key = value`, `{"Bearer access_token": "secret"}`,
//!   `\"Bearer access_token\": \"secret\"`); only a delimiter separated from
//!   the run by whitespace or a quote counts, so a direct one stays the
//!   boundary rule's call. A reserved assignment anchor keeps its name for
//!   the downstream rule that owns it, both standalone (`Bearer password=
//!   mysecret`, `Bearer x-api-key=!secret`, `Bearer access_token= ***`) and
//!   as a boundary-clean suffix (`Bearer db.access_token= ...`, `Bearer
//!   svc/password= ...`). The `=` guard uses `OAUTH_KEY_NAMES` and
//!   `PARAM_NAMES` under the word-byte boundary plus `AUTH_HEADER_NAMES` and
//!   `API_KEY_HEADER_NAMES` under the header-name boundary. The `:` guard
//!   uses `authorization` and `OAUTH_KEY_NAMES` under the word-byte boundary
//!   plus `AUTH_HEADER_NAMES`, `COOKIE_HEADER_NAMES`, and
//!   `API_KEY_HEADER_NAMES` under the header-name boundary. A closing quote
//!   ends the value only at a
//!   clean boundary; inside
//!   a frame that matches the quote the scheme opened, a punctuation
//!   delimiter and an escaped whitespace spelling end it too, and the
//!   enclosing outer quote (`\"Bearer dG9rZW4=\"` masks;
//!   `WWW-Authenticate: Bearer realm="admin"` keeps its parameters). An
//!   unframed quoted value whose leading space is content is a KV pair
//!   (`Bearer realm=" admin"`), while an unframed challenge parameter stays
//!   whole (`Bearer realm="#1"`, `Bearer realm="!admin"`), and a spaced quote
//!   after the `=` is a spaced assignment (`Bearer realm= "admin"`). The
//!   disclosed lexical boundary: an unframed `Bearer dG9rZW4=" next` reads as
//!   `key="value"` and stays, while `"Bearer dG9rZW4=" next`,
//!   `curl -H 'Bearer dG9rZW4=' https://x`, and
//!   `{"msg": "failed Bearer dG9rZW4="}` mask cleanly. The run
//!   must carry an ASCII letter and clear
//!   one of two shape guards: the STRONG shape (`len >= 6`, any scheme
//!   case: an ASCII digit, non-hyphen token punctuation (`_ . + / = ~`), or
//!   internal mixed case) or the HYPHENATED shape (`len >= 8`, scheme
//!   starting with an uppercase `B`, a `-` flanked by ASCII alphanumerics on
//!   both sides). A rejected candidate is non-consuming (the scan resumes
//!   one byte later), so it can never swallow a later credential. The
//!   guards' disclosed tradeoffs: a sentence-initial `Bearer
//!   non-transferable` masks, while lowercase prose (`bearer status-secret`,
//!   `bearer of bad news`) and a plain single word (`Bearer secretword`) do
//!   not — the opt-in surface buys coverage of the token shapes downstream
//!   telemetry scrubbers see at the price of some prose specificity.
//! * `auth_headers_extended` (opt-in): `Authorization`,
//!   `Proxy-Authorization`, and the flattened dump's `proxy_authorization`
//!   spelling only (never `WWW-Authenticate`,
//!   `Proxy-Authenticate`, or `Authentication-Info`), ASCII
//!   case-insensitively, under the closed [`AUTH_HEADER_SCHEMES`] table (the
//!   fourteen IANA HTTP Authentication Schemes (RFC 9110 §16.4.1) plus the
//!   five non-IANA de facto schemes `Token`, `ApiKey`, `NTLM`,
//!   `AWS4-HMAC-SHA256`, and `Hawk`)
//!   and the structural value grammar of RFC 9110 §11.4 rather than a
//!   per-scheme parser. Header name and scheme are preserved and only the
//!   credential becomes `***`. All four value frames are honoured: a plain
//!   quote, an escaped quote (one streaming unescape level, so an inner
//!   `\\\"` stays inside the value), the quote that wraps the whole header
//!   (`curl -H 'Authorization: …'`), and a bare value. A known scheme plus
//!   horizontal whitespace is followed by either a comma-separated
//!   `#auth-param` list (`Digest username=…, realm=…`; each parameter value is
//!   a token or a literal/escaped quoted string; `Basic abc==` is one
//!   token68 value, never a parameter list) or a single token (`:` is a
//!   token byte, so `ApiKey acct:secret123` masks whole); a scheme-less
//!   value masks only when it is one complete `token68` run at a clean
//!   boundary (and the whole value inside a quoted frame), at least sixteen
//!   bytes carrying an ASCII letter and a
//!   credential tell. The quoted whole-value rule spares multi-word prose,
//!   and the tells spare two-word PascalCase enum names
//!   (`PermissionDenied`, `InvalidSignature`). Active owner anchors are
//!   preserved in the single-token and opaque bare arms, and a valid
//!   mid-value PEM private-key header clamps the candidate unconditionally.
//!   When `auth_headers_strict` is selected it completely subsumes this lane;
//!   otherwise the lane shares the auth-header slot with `auth_headers` and
//!   the independent `bare_bearer`/`bare_bearer_strict` lanes (overlap union,
//!   one splice), and an already-masked `***` value is left alone so the pass
//!   is a one-round value fixed point. A bare
//!   `=`-delimited value stops at `&`, except inside a quoted auth-param, so
//!   the next flattened field survives.
//! * `auth_headers_strict` (opt-in): the same names, framings, and
//!   delimiter scan, with the scheme table as the only exemption. It completely
//!   subsumes `auth_headers_extended`, and when `auth_headers` is also selected
//!   it pairs with an O(N) legacy complement outside strict-owned header frames
//!   that still masks hyphen-prefixed `*Authorization:`, Unicode-folded header
//!   names, and standalone `Bearer`/`Token`/`Basic` credentials. A value
//!   whose first word is in [`AUTH_HEADER_SCHEMES`] keeps its scheme prefix,
//!   reuses `auth_headers_extended`'s quoted-frame and `#auth-param` spans,
//!   and resolves a bare non-parameter credential at the RFC 9110
//!   single-credential boundary: the credential is one token or one quoted
//!   string, so trailing log prose survives
//!   (`Authorization: Bearer super-secret-jwt db connection dropped` ->
//!   `Authorization: Bearer *** db connection dropped`,
//!   `Authorization: Digest response=deadbeef db connection dropped` ->
//!   `Authorization: Digest *** db connection dropped`), while nested known
//!   schemes (`Authorization: Bearer Token <value>` ->
//!   `Authorization: Bearer ***`), an unclosed or quote-desynchronized value
//!   (`Authorization: Bearer "unclosed secret` -> `Authorization: Bearer ***`),
//!   closer-led values (`Authorization: Bearer )secret` ->
//!   `Authorization: Bearer ***`), and glued non-boundary tails (compact `,`/`;`
//!   without a record tail or recognized anchor, glued closers, quotes, or
//!   backslashes such as `Authorization: Bearer tok,mac=secret`,
//!   `Authorization: Bearer tok;mac=secret`, and
//!   `Authorization: Bearer tok)secret`) fail closed. An exact `***` and a
//!   correlation token are the already-redacted form and stay verbatim
//!   (`Authorization: Bearer ***`,
//!   `Authorization: Bearer <head>~<12 hex>`), which makes the lane a
//!   one-round value fixed point.
//!
//!   A bare value that opens with any other `tchar` scheme word followed by
//!   horizontal whitespace is an unknown scheme, and the credential after that
//!   word masks while a later logfmt field or recognized anchor survives:
//!   `Authorization: CustomScheme token=secret`,
//!   `Authorization: CustomScheme k1, k2`, and
//!   `Authorization: CustomScheme k1, token=secret` become
//!   `Authorization: ***`, while
//!   `Authorization: CustomScheme token=secret status=200` becomes
//!   `Authorization: *** status=200` and
//!   `Authorization: CustomScheme k1, status=200 request_id=abc` becomes
//!   `Authorization: *** request_id=abc`. A single unquoted `name=value` in
//!   that first slot is credential material too, so
//!   `Authorization: opaque_tok status=500` becomes `Authorization: ***`, and a
//!   credential that is not a parameter at all, such as
//!   `Authorization: CustomScheme secret-value`, masks whole as well, while a
//!   recognized active anchor in that slot stays with its own lane
//!   (`Authorization: opaque_tok Cookie: sid=1` ->
//!   `Authorization: *** Cookie: ***` when `cookie_headers` is active, and
//!   `Authorization: ***` when it is not). The scheme scan excludes `'` and
//!   `&` so an enclosing Python/repr quote or a flattened query field keeps
//!   its boundary, and it never consumes an inline header or PEM anchor
//!   (`Authorization: opaque_tok|-----BEGIN RSA PRIVATE KEY-----`), so the
//!   anchor keeps its own lane. A comma-only value such as
//!   `Authorization: ,,` carries no credential and stays unchanged.
//!
//!   A value that opens with no scheme word followed by horizontal
//!   whitespace, such as `Authorization: opaque_tok`,
//!   `Authorization=opaque_tok`, or `{"authorization": "short_tok"}`, masks
//!   whole and runs to the earliest strict terminator: a real or literal
//!   `\r`/`\n` or end of text, `&` at a query-field or safe non-query boundary,
//!   an unquoted structural closer (`)]}>"'`, unless opening a quoted or
//!   closer-led credential), a following nonempty `[ \t]+name[ \t]*=value`
//!   field, an owner-valid anchor at value start or mid-value (including
//!   after a quote, escape, or non-word/non-`-` separator), or a trailing
//!   `,`/`;` before Python whitespace, `&`, or end of text. A valid PEM
//!   private-key header (`-----BEGIN PRIVATE KEY-----` or
//!   `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----`) is preserved
//!   unconditionally. Every other value-start and mid-value anchor is
//!   preserved only when its owning lane is active and the anchor satisfies
//!   that lane's complete-coverage grammar: `Cookie:` / `Set-Cookie:` with an
//!   RFC 6265 `<cookie-name>=` pair for `cookie_headers`, an OAuth parameter
//!   key with a non-empty value for `oauth_tokens`, an API-key header for
//!   `api_key_headers`, or a nested auth header for `auth_headers_strict`.
//!   Payloads that fail the owning lane's grammar (such as
//!   `Authorization: Cookie: plainsecretvalue`,
//!   `Authorization: -----BEGIN secret123`, and
//!   `Authorization: access_token=, secret123`) fail closed to `***`. Strict
//!   and API-key lanes gate nested `Authorization`/`Proxy-Authorization`/
//!   `proxy_authorization` headers strictly on `auth_headers_strict` being
//!   active, never on the legacy `auth_headers` lane, and never delegate
//!   legacy hyphen-prefixed or Unicode-folded auth headers; they fail closed
//!   across them. Running `auth_headers_strict` or `api_key_headers` without
//!   its owning companion lane fails closed over foreign anchors, while
//!   composing the owning lane preserves a complete anchor. When an owning lane
//!   is active, whether from the
//!   selected rule set or from another builtin compiled into the same
//!   `CompiledRedactor`, the non-strict auth scanners preserve that owner's
//!   valid anchors so the owning lane masks the following secret, and valid
//!   mid-value PEM private-key headers are preserved unconditionally across the
//!   auth and bare-Bearer lanes. Each lane scan hoists one stack-allocated
//!   `AnchorScanMemo` holding two interval slots (one per query-field
//!   context) restricted to stateless unquoted OAuth spans, an exact
//!   last-candidate cache keyed by anchor
//!   context, and cold-path `BTreeMap`s for multi-anchor chain verdicts and
//!   nested legacy empty-header chains, keeping the scan strictly linear or
//!   O(N log N) with zero heap allocation on ordinary single-anchor paths. In a
//!   colon-framed value `&` ends the value only before a complete active
//!   handoff, a non-anchor logfmt field, or an empty record tail; in an
//!   `=`-delimited query field it ends the field unconditionally. A
//!   pre-existing `***` immediately before a
//!   preserved anchor keeps its exact width in one round. Under
//!   `LOG_RULES_DEFAULT` the default tuple includes `auth_headers`,
//!   `cookie_headers`, `oauth_tokens`, and `secret_tokens`, so
//!   `Authorization: Bearer Cookie: sid=secret123` becomes
//!   `Authorization: Bearer Cookie: ***` and
//!   `Authorization: Bearer access_token : secret123` becomes
//!   `Authorization: Bearer access_token : ***`, while
//!   `Authorization: Bearer x-api-key:secret123` and
//!   `Authorization: Bearer x-api-key=secret123` remain
//!   `Authorization: Bearer ***` because `api_key_headers` is opt-in. A
//!   `CompiledRedactor` folds every compiled builtin's owned anchors at compile
//!   time and threads that union into each builtin scan, so separately composed
//!   same-stage or multi-stage builtins preserve each other's anchors while each
//!   rule keeps its own name, label, stage, allowlist, priority, and
//!   replacement; standalone compiled auth builtins keep the standalone
//!   non-regression. A quoted
//!   frame masks whole to its closer and fails closed to the line end when
//!   unclosed (exempting only valid PEM private-key headers so multi-line key
//!   bodies stay with `secret_tokens`/`pem_key_truncated`); an empty or
//!   whitespace-only value is not a mask, and an exact `***` or a correlation
//!   token is preserved. A leading redacted prefix at a clean boundary also
//!   survives while the remaining value masks. There is no exemption for an
//!   unknown `<word> ***`: `Authorization: my_secret_token ***` becomes
//!   `Authorization: ***`. A `=`-padding-shaped `name` never ends a value, so
//!   `Authorization: ) abc==`, `Authorization: &abc==`,
//!   `Authorization: *** abc==`, and `Authorization: Bearer abcdef123456)abc==`
//!   mask the padded token. Strictly O(N). The disclosed tradeoff: an
//!   unrecognized scheme word is credential material, so
//!   `authorization: granted` becomes `authorization: ***`.
//! * `bare_bearer_strict` (opt-in): the same left boundary, ASCII-CI
//!   `Bearer` scheme, horizontal-whitespace separator, RFC 6750 `b64token`
//!   run plus `=*` padding, right boundary, four monotonic guards,
//!   `Bearer ***` non-match, and correlation-token preservation as
//!   `bare_bearer`; only the shape predicate changes to
//!   `len >= BARE_BEARER_MIN_STRONG_BYTES` AND one ASCII alphanumeric byte,
//!   which masks `Bearer 1234567890`, `Bearer SECRETTOKENVALUE`, and
//!   `Bearer abcdefghijklmnop` while sparing `Bearer ------` and
//!   `Bearer ......`. A second `Bearer` is the inner token's scheme, so
//!   `Bearer Bearer 1234567890` becomes `Bearer Bearer ***` (the rejected
//!   outer candidate is non-consuming). `log:bare_bearer` alone keeps its
//!   existing non-PEM behavior. Strictly O(N). The disclosed tradeoff: any
//!   plain word of six or more bytes after `Bearer` or `bearer` is masked as
//!   a credential, so English prose such as `Bearer credentials missing`
//!   becomes `Bearer *** missing` and `bearer authentication required`
//!   becomes `bearer *** required`.
//! * `api_key_headers` (opt-in): the six header spellings `x-goog-api-key`,
//!   `x_goog_api_key`, `x-api-key`, `x_api_key`, `api-key`, and `api_key`
//!   (longest first, ASCII case-insensitive, bounded away from identifier
//!   words and `-` so `my_api_key:` and `some-api-key:` are not
//!   frames), behind `:` or `=` in all four value frames. Every value masks up
//!   to its strict bare or quoted record boundary because these headers carry a
//!   bare credential with no scheme. Bare values continue across RFC 9110
//!   comma-OWS list separators, masking every element while preserving trailing
//!   non-anchor logfmt fields, complete active-owner anchors, query fields, and
//!   outer closers.
//!   An exact `***` or correlation token stays, so the lane is a one-pass value
//!   fixed point. Runs as its OWN pass
//!   immediately after
//!   `cookie_headers` and before `oauth_tokens` (never inside the auth-header
//!   union) so `Cookie: sid=1; x-api-key=secret` masks its whole cookie value
//!   and never rescans the masked text.
//! * `cookie_headers`: HTTP `Cookie` and `Set-Cookie` headers — raw,
//!   JSON/repr quoted, escaped, or wrapper-quoted (`curl -H 'Cookie: …'`,
//!   `Error('Cookie: …')`). Header name, optional quotes, and `[ \t]*:[ \t]*`
//!   are preserved verbatim while the entire cookie value (all pairs and
//!   attributes, including `Expires=` dates with commas and colons) masks to
//!   `***`. To avoid false positives on prose (`"cookie: chocolate chip"`)
//!   and keep masked output a strict 1-round fixed point (`"Cookie: ***"`),
//!   the value must begin with an RFC 6265 `<cookie-name>=` token
//!   (`[A-Za-z0-9_.\-$~+]+=`). Runs immediately after `auth_headers`, so
//!   cookie values mask whole before `api_key_headers`, `oauth_tokens`,
//!   `jwt_tokens`, conninfo,
//!   and `secret_tokens`.
//! * `oauth_tokens`: RFC 6749's `access_token`/`refresh_token`, OpenID
//!   Connect's `id_token`, RFC 6749 §2.3.1's `client_secret`,
//!   RFC 7523 §2.2's `client_assertion`, and the camelCase JSON spellings
//!   of each, case-insensitively, behind a `=` (query or bare) or a `:`
//!   (bare, JSON, repr, escaped) — key and delimiter preserved, value `***`.
//!   Backslash escapes in the value (`\u005a`, `\/`, `\\`) are credential
//!   content and mask with it. Normal quoted values consume quote-bearing
//!   escapes too. Escaped-JSON values consume quote-bearing escapes followed
//!   by credential content and stop before their closing escaped quote,
//!   resolving a structural closer against any later quote escape; unquoted
//!   values stop before quote-bearing escapes.
//! * `jwt_tokens`: a bare JWS compact token (two `eyJ`-led base64url
//!   segments plus a signature segment, at word boundaries) becomes `***`; the strict segment grammar
//!   keeps a three-label hostname from matching.
//! * `presigned_url_sigs`: `X-Amz-Signature`, `X-Amz-Security-Token`,
//!   `X-Goog-Signature`, `signature` and `sig` values behind a `=` at an
//!   anchor — name and `=` preserved, value `***`. A value that is already a
//!   correlation token is probed before the narrower signature class, so
//!   `?sig=AKIA~d46f248e6407` is preserved rather than cut to
//!   `?sig=***~d46f248e6407`.
//! * `secret_tokens`: the high-precision `secret_impl` grammars (every
//!   prefixed/marker vendor rule plus complete PEM blocks; NO bare 40-hex
//!   git SHAs), each span spliced to `***`. It runs LAST, after the conninfo
//!   pass, and the opt-in `pem_key_truncated` lane joins it in the SAME
//!   unified scan: a PEM BEGIN whose matching END never arrives redacts
//!   through end of text (fail-closed — a cut-off log line cannot leave key
//!   bytes behind).
//! * `uri_query_creds`: the URI-query anchor of the conninfo credential
//!   pass — `[?&]name=value` → `[?&]name=***` over the six shared
//!   credential names, the grammar documented under
//!   `libpq_conninfo_creds` below.
//! * `uri_query_creds_extended`: the SAME `[?&]` anchor over the
//!   EXTENDED credential-key set — the six shared names plus the
//!   ops-standard query-parameter names the adoption verdict flagged
//!   (`sig=`, `api_key=`, `sas_token=`) and the evidenced cloud, webhook,
//!   OAuth, and signing credential names (`access_key`, `access_token`,
//!   `account_key`, `api_key`, `apikey`, `auth`, `auth_token`,
//!   `aws_session_token`, `bearer_token`,
//!   `client_assertion`, `client_secret`, `key`, `oauth_token`,
//!   `passkey`, `private_key`, `pw`, `refresh_token`, `sas_token`,
//!   `secret`, `secret_access_key`, `secret_key`, `session_token`,
//!   `shared_key`, `sig`, `signing_secret`, `token`, `webhook_secret`).
//!   The names
//!   are the published scanner lists,
//!   transcribed and closed: ESLint `no-credentials-in-query-params`
//!   (eslint-plugin-browser-security)'s default sensitive terms
//!   (`password`, `token`, `secret`, `api_key`/`apiKey`, `auth`),
//!   detect-secrets' AWS secret-keyword list (`key`, `pass`, `password`,
//!   `pw`, `pwd`, `token`), and Azure's own SAS
//!   query grammar (`?sv=...&sig=...`, `sig` the shared-signature
//!   parameter, `sas_token` the wrapper spelling), the credential-in-
//!   URL problem class CWE-598 names (query strings land in access
//!   logs, proxy logs, browser history, and the `Referer` header).
//!   Judicious cuts: no `session`/`sessionid`/`sid` (session
//!   IDENTIFIERS are not credentials; a masked `sid=` corrupts a log
//!   line for nothing). The set stays closed: names arrive as evidence
//!   names them, never by pattern (`access_token=` is the canonical
//!   CWE-598 leak shape; `refresh_token=`/`oauth_token=`/`auth_token=`
//!   its OAuth and session siblings; `aws_secret_access_key=` and
//!   `client_secret=` the cloud and OAuth-client spellings).
//!
//!   WHY A NEW NAME, not a parameter: the design charter ("New scrubs
//!   arrive as new named rules with their own pinned contracts, never
//!   as parameters") closes this choice — an `extra_keys=` parameter
//!   was considered and declined exactly the way the
//!   `CompiledLemmaDict`/`CompiledPatterns` pair was scoped to their
//!   two measured costs. There is no measured re-materialization cost
//!   to amortize (the name lists are static tables, the pass is
//!   stateless per call), and a caller-supplied key list would make
//!   the scrub's guarantee caller-configurable in exactly the way the
//!   named-rule surface exists to refuse: a pinned contract you can
//!   widen is not pinned. The extended set is a SUPERSET of the shared
//!   six, so `["uri_query_creds_extended"]` answers everything
//!   `["uri_query_creds"]` does; when BOTH (or either with
//!   `libpq_conninfo_creds`) are selected the conninfo pass still runs
//!   ONCE, each `=` position matched against the widest list its
//!   anchor selects.
//! * `uri_query_creds_bare` (opt-in): the SAME credential pass in its widest
//!   query mode: the EXTENDED key set, with byte 0 admitted alongside `?`
//!   and `&`, so the un-anchored leading parameter of a query-shaped log
//!   field masks too (`key=…`, `token=…`, `auth=…`, `pw=…`, `secret=…` at
//!   index 0, and the rest of the extended set with them). Nothing else
//!   widens: an occurrence after whitespace or a newline is not anchored, no
//!   percent-decoding or HTML `&amp;` handling happens, `;` is not a
//!   parameter separator, and an empty value is not a mask. The three query
//!   modes are ordered by width (`BareExtended` > `Extended` > `Shared`), so
//!   the widest selected one wins the whole pass and enabling the lane can
//!   never re-expose what a narrower one scrubs. Sources: the OTel semantic
//!   conventions' stable `url.query` attribute (the whole query string is
//!   captured verbatim) and RFC 3986 §3 (the query component), on top of the
//!   CWE-598 class the extended set already names.
//! * `libpq_conninfo_creds`: the keyword/value anchor of the SAME pass —
//!   `name=value` where the name is not the tail of a longer word (the
//!   live chain's `(?<![A-Za-z0-9_])` lookbehind), so libpq conninfo text
//!   (`host=db password='hun ter2'` — no `://`, no `?`) and `=`-delimited
//!   env/INI/logfmt assignments (`AWS_SECRET_ACCESS_KEY=...`) mask too, and
//!   `cpwd=` is not mistaken for `pwd=`. (JSON/YAML colon forms such as
//!   `"aws_secret_access_key": "..."` belong to `CompiledRedactor` /
//!   `Rule.kv`.) The conninfo pass's names select
//!   its anchor grammars and key sets of ONE pass, exactly the live
//!   chain's single combined regex (anchor alternation
//!   `[?&]|(?<![A-Za-z0-9_])`); the
//!   default chain (all selected) is that combined leftmost-first pass,
//!   never two sequential substitutions — a value's `***` splice must not
//!   become a new anchor for the other anchor grammar inside the same round.
//!   Selection is per anchor
//!   grammar and key set, so `["uri_query_creds"]` alone masks only
//!   `?`/`&`-anchored params over the shared six,
//!   `["uri_query_creds_extended"]` the same anchor over the extended
//!   set, and `["libpq_conninfo_creds"]` alone only keyword-anchored
//!   ones.
//!
//!   The shared value grammar, both anchors: the six credential parameter
//!   names (`aws_secret_access_key`, `password`, `passphrase`, `passwd`,
//!   `pwd`, `sslpassword` — `sslpassword` is the client-TLS key's
//!   passphrase, a credential in its own right) matched CASE-INSENSITIVELY
//!   (libpq names are case-insensitive and operators' DSNs and env dumps
//!   echo back whatever casing was written; the one classification seam:
//!   CPython `re.IGNORECASE` also folds exotic Unicode variants of ASCII
//!   letters — `ſ` U+017F folds to `s`, `K` U+212A to `k` — where the
//!   scanner folds ASCII only; the same accepted-seam class as
//!   `WORD_DEMOTE_RANGES`, hyp-lane policed).
//!   `[ \t]*` may surround the `=` (PostgreSQL's conninfo grammar tolerates
//!   `password = 'x'`; horizontal whitespace only, never a newline), and
//!   the value is a libpq single-quoted string — which may
//!   carry spaces, honors the `\'` and `\\` escapes and SQL's `''`
//!   doubling, so the quote run
//!   must be consumed whole or the tail of the secret rides along after
//!   the `***` — a double-quoted string (the same with `\"` and `\"\"`), or
//!   an unquoted token running to whitespace or `&`. The token
//!   deliberately does NOT stop at `@`: a password may legally contain an
//!   unencoded `@`, so stopping at `@` would leave the tail riding after
//!   the `***`.
//!
//!   The unquoted class is unchanged for real plaintext (`key=x;token=y`
//!   still masks whole), and two composed forms are the exception: an
//!   already-masked `***` keeps only the canonical punctuation after it
//!   (`,`, `;`, or a repr's `)`/`]`/`}` closers with an optional trailing
//!   `,`/`;`), through an equal edit so the value is still a fixed point
//!   that returns a fresh object, and a correlation token (below) is preserved
//!   whole, quoted interior included. Anything else after the mask is value
//!   content, so the run masks whole and the pass fails closed.
//!
//! Composing with `scrub_secrets`: every value-masking rule above leaves a
//! value that is exactly one `scrub_secrets` correlation token
//! (`<head>~<12 lowercase hex>`) verbatim, because that value is already the
//! redacted form and overwriting it would destroy the correlation id the
//! caller kept. A value holding a token AND other material is never exempt,
//! except that a strict scheme-less or api-key header value preserves a
//! leading token and its clean boundary while masking the remaining value.
//! A known-scheme credential ends at its own RFC 9110 single-token boundary,
//! so a correlation token there is the whole credential and whatever follows
//! it is trailing log prose.
//!
//! Canonical order (the chain's own application order, not a caller
//! choice): the userinfo pass (`uri_userinfo`, or widest-mode-wins
//! `uri_userinfo_full`; `uri_userinfo` and `uri_userinfo_passwordless` fused
//! into one stage when both are selected), then `pg_detail_lines` (real
//! pass, then escaped
//! pass), then the protocol rules: the auth-header family, where
//! `auth_headers_strict` subsumes `auth_headers_extended` and pairs with
//! `auth_headers`' legacy complement outside strict-owned frames while
//! `bare_bearer` and `bare_bearer_strict` stay independent overlap-union lanes
//! then `cookie_headers`, `api_key_headers` (its own pass),
//! `oauth_tokens`, `jwt_tokens`, `presigned_url_sigs` — then the conninfo
//! credential pass (its anchor
//! grammars and key sets under their four names), then the unified secret
//! pass (`secret_tokens` plus the opt-in `pem_key_truncated` lane) last
//! (its
//! spans ride no other rule's anchors and no established rule sees its
//! masks), each rule a whole pass over the
//! current text before the next begins. The order is a contract because
//! the rules interact: running `uri_userinfo` before `pg_detail_lines`
//! prevents a DETAIL deletion from eating the `@` a userinfo mask anchors
//! on, while `uri_userinfo`'s unconditional fail-closed escaped-DETAIL
//! boundary stops a password mask at the same `(?:\\r)?\\n[ \t|+]*DETAIL:`
//! prefix `pg_detail_lines` recognizes so `pg_detail_lines` still drops
//! the DETAIL payload in full (`pg://u:p\nDETAIL:x@h')`,
//! `pg://u:hunter2\n    +   | DETAIL:x@h')`,
//! `pg://u:hunter2\nDETAIL:no-at')`, and
//! `pg://u:pw@h\nDETAIL:  Key (email)=(a@b)')` all scrub to `pg://u:***')`.
//! Authority hard terminators (`/`, `?`, `#`, whitespace, and the unencoded
//! framing characters) and pre-colon log delimiters (`&`, `;`, `,`, `'`, `(`,
//! `)`) end the authority scan before any later escaped `DETAIL:` marker is
//! reached, so masking before a terminator still requires a genuine `@`
//! before it (preserving host and port:
//! `pg://u:pw@db:5432/app\nDETAIL:  Key (email)=(a@b)')` scrubs to
//! `pg://u:***@db:5432/app')`, `pg://u:pw@h \nDETAIL:x@h')` scrubs to
//! `pg://u:***@h ')`), while authority-shaped text with no `@` before a hard
//! terminator or pre-colon log delimiter is left unmasked
//! (`https://example.com:8080/api\nDETAIL:connection refused')` scrubs to
//! `https://example.com:8080/api')`, `pg://u:pw?x=1\nDETAIL:x@h')` scrubs to
//! `pg://u:pw?x=1')`, `pg://u:s3cret \nDETAIL:x@h')` scrubs to
//! `pg://u:s3cret ')`, and `pg://u&x:hunter2\nDETAIL:y@h` scrubs to
//! `pg://u&x:hunter2`). Post-colon log delimiters stay inside the password
//! scan and do not preempt the escaped `DETAIL:` boundary
//! (`pg://u:hunter2&x\nDETAIL:y@h` scrubs to `pg://u:***`). Likewise `auth_headers` runs before `jwt_tokens` so
//! `Authorization: Bearer <jwt>` keeps its frame, and the userinfo password
//! class claims text a param value
//! would otherwise mask separately — rule interaction is why order is
//! pinned, the same discipline `replace_many`'s order-freedom argument
//! inverts.
//!
//! The passes never rescan their own output (`re.sub`'s no-cascade
//! semantics) and only allocate when they fire. One public call, however,
//! runs those whole chains to a bounded fixed point: a round's replacements
//! can arm a later round's anchor (a param mask deleting the `/` that
//! capped a userinfo password run is the documented case), so `scrub_log_text`
//! repeats the chain until a round leaves the value unchanged, capped at
//! `MAX_SCRUB_ROUNDS`, and fails closed to `***` if the value is still
//! changing when the cap is reached. The crate-wide `Cow` identity
//! convention holds across the whole call: `tors.scrub_log_text(s, rules)`
//! returns the original object exactly when no rule fired in any round —
//! including the `***` fixed points, where a rule fires and splices to an
//! equal value: those return a fresh, equal string (fired is fired; the
//! contract is identity exactly when nothing fired, pinned in
//! `tests/test_scrub_log_text.py`).
//!
//! Two classification seams between CPython's `re` and Rust's std are
//! closed by hand, both empirically derived and both load-bearing for
//! byte-identity (a divergence in either direction is silent
//! under-redaction or over-redaction):
//!
//! * `\w`/`\b`: CPython's `\w` is `L* ∪ N* ∪ _`, while Rust's
//!   `char::is_alphanumeric` is the Unicode `Alphabetic` property (`L* ∪
//!   Nl ∪ Other_Alphabetic`) plus `N*`. The difference — the 6,167
//!   Other_Alphabetic codepoints that are neither letters nor numbers
//!   (Devanagari vowel signs, Hebrew points, circled letters, …) — is
//!   spelled out in `WORD_DEMOTE_RANGES` below; a mark directly before a
//!   scheme is a word boundary for the chain (the mask fires) even though
//!   a naive Rust check would call it a word char and skip the mask.
//! * `\s`: CPython's `\s` additionally accepts the four file-separator
//!   controls `U+001C..U+001F`, which the Unicode `White_Space` property
//!   Rust's `is_whitespace` implements does not; `is_python_space` adds
//!   them back, so a `\x1c` inside a username or param value stops the
//!   class walk exactly where the chain's walk stops.
//!
//! No regex engine at runtime and no new dependency: the scanners are
//! `memchr` (newline and delimiter positions), `memmem` (the literal
//! `"://"`, `b"\n"`, and `"DETAIL:"` needles), and small class walks. The
//! source chain's lookahead is the reason this cannot be a literal-pattern
//! API port; hand-rolled is the point. Every non-memo pass is linear in its
//! input, and the per-lane anchor-handoff memo adds a `BTreeMap` log factor
//! (O(N log N), never quadratic) only on multi-anchor chains and nested
//! legacy empty-header chains; compiled same-stage strict-auth compositions
//! and allowlisted fused strict presets add an `O(N log N)` frame
//! canonicalization/suppression path, and ordinary single-anchor paths
//! allocate nothing for the memo. The escaped DETAIL pass upholds its linear contract by
//! memoizing its per-line scan state across the needle run; that pass's doc
//! carries the war story of why the naive per-needle recomputation was not.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;

use memchr::{memchr, memchr_iter, memchr2_iter, memmem, memrchr};

use crate::fold_impl;
use crate::limit_impl::{self, LimitPolicy};
use crate::pii_impl::{ends_with_re_ci, starts_with_re_ci};
use crate::redactor_error::RedactorError;
use crate::secret_impl;

/// Chars Rust's std classifies as alphanumeric but CPython's `re` `\w`
/// (`L* ∪ N* ∪ _`) does not: the Other_Alphabetic codepoints that are
/// neither letters nor numbers. 19,000 codepoints in 302 sorted,
/// non-adjacent ranges, covering U+0345 through U+3FC3F.
///
/// Provenance: generated 2026-09-12 by intersecting a rustc enumeration of
/// `char::is_alphanumeric()` with the running CPython 3.14's `re.compile(
/// "\\w")` (Unicode 16.0.0, the UCD revision this table pins;
/// the crate doctrine applies — on an older interpreter the only possible
/// divergence is on codepoints that revision leaves unassigned). Regen
/// recipe (both files vendored under tools/): run step 1 against the
/// pinned rustc, then step 2 to fold and diff:
///
/// ```text
/// rustc -O tools/enum.rs -o /tmp/enum && /tmp/enum > /tmp/rust_alnum.txt
/// python3 tools/gen_word_demote_table.py /tmp/rust_alnum.txt
/// ```
///
/// Pinned inputs: rustc 1.100, UCD 16.0.0 (see PINNED_RUSTC /
/// PINNED_UNIDATA in the script and the version-pin test in
/// tests/test_scrub_log_text_parity.py — a toolchain or UCD jump that moves
/// the recomputed ranges is a deliberate re-sync of the table, the pins,
/// and the test together, never a silent edit.
///
/// A rustc that adopts a newer UCD can classify newly-assigned
/// Other_Alphabetic codepoints this table does not list; the crate-side
/// spot-check pins below are the
/// tripwires.
const WORD_DEMOTE_RANGES: &[(u32, u32)] = &[
    (0x0345, 0x0345),
    (0x0363, 0x036F),
    (0x0558, 0x0558),
    (0x058B, 0x058C),
    (0x05B0, 0x05BD),
    (0x05BF, 0x05BF),
    (0x05C1, 0x05C2),
    (0x05C4, 0x05C5),
    (0x05C7, 0x05C9),
    (0x0610, 0x061A),
    (0x064B, 0x0657),
    (0x0659, 0x065F),
    (0x0670, 0x0670),
    (0x06D6, 0x06DC),
    (0x06E1, 0x06E4),
    (0x06E7, 0x06E8),
    (0x06ED, 0x06ED),
    (0x0711, 0x0711),
    (0x0730, 0x073F),
    (0x07A6, 0x07B0),
    (0x0816, 0x0817),
    (0x081B, 0x0823),
    (0x0825, 0x0827),
    (0x0829, 0x082C),
    (0x088F, 0x088F),
    (0x0897, 0x0897),
    (0x08D4, 0x08DF),
    (0x08E3, 0x08E9),
    (0x08F0, 0x0903),
    (0x093A, 0x093B),
    (0x093E, 0x094C),
    (0x094E, 0x094F),
    (0x0955, 0x0957),
    (0x0962, 0x0963),
    (0x0981, 0x0983),
    (0x09BE, 0x09C4),
    (0x09C7, 0x09C8),
    (0x09CB, 0x09CC),
    (0x09D7, 0x09D7),
    (0x09E2, 0x09E3),
    (0x0A01, 0x0A03),
    (0x0A3E, 0x0A42),
    (0x0A47, 0x0A48),
    (0x0A4B, 0x0A4C),
    (0x0A51, 0x0A51),
    (0x0A70, 0x0A71),
    (0x0A75, 0x0A75),
    (0x0A81, 0x0A83),
    (0x0ABE, 0x0AC5),
    (0x0AC7, 0x0AC9),
    (0x0ACB, 0x0ACC),
    (0x0AE2, 0x0AE3),
    (0x0AFA, 0x0AFC),
    (0x0B01, 0x0B03),
    (0x0B3E, 0x0B44),
    (0x0B47, 0x0B48),
    (0x0B4B, 0x0B4C),
    (0x0B56, 0x0B57),
    (0x0B62, 0x0B63),
    (0x0B82, 0x0B82),
    (0x0BBE, 0x0BC2),
    (0x0BC6, 0x0BC8),
    (0x0BCA, 0x0BCC),
    (0x0BD7, 0x0BD7),
    (0x0C00, 0x0C04),
    (0x0C3E, 0x0C44),
    (0x0C46, 0x0C48),
    (0x0C4A, 0x0C4C),
    (0x0C55, 0x0C56),
    (0x0C5C, 0x0C5C),
    (0x0C62, 0x0C63),
    (0x0C81, 0x0C83),
    (0x0CBE, 0x0CC4),
    (0x0CC6, 0x0CC8),
    (0x0CCA, 0x0CCC),
    (0x0CD5, 0x0CD6),
    (0x0CDC, 0x0CDC),
    (0x0CE2, 0x0CE3),
    (0x0CF3, 0x0CF3),
    (0x0D00, 0x0D03),
    (0x0D3E, 0x0D44),
    (0x0D46, 0x0D48),
    (0x0D4A, 0x0D4C),
    (0x0D57, 0x0D57),
    (0x0D62, 0x0D63),
    (0x0D81, 0x0D83),
    (0x0DCF, 0x0DD4),
    (0x0DD6, 0x0DD6),
    (0x0DD8, 0x0DDF),
    (0x0DF2, 0x0DF3),
    (0x0E31, 0x0E31),
    (0x0E34, 0x0E3A),
    (0x0E4D, 0x0E4D),
    (0x0EB1, 0x0EB1),
    (0x0EB4, 0x0EB9),
    (0x0EBB, 0x0EBC),
    (0x0ECD, 0x0ECD),
    (0x0F71, 0x0F83),
    (0x0F8D, 0x0F97),
    (0x0F99, 0x0FBC),
    (0x102B, 0x1036),
    (0x1038, 0x1038),
    (0x103B, 0x103E),
    (0x1056, 0x1059),
    (0x105E, 0x1060),
    (0x1062, 0x1064),
    (0x1067, 0x106D),
    (0x1071, 0x1074),
    (0x1082, 0x108D),
    (0x108F, 0x108F),
    (0x109A, 0x109D),
    (0x1712, 0x1713),
    (0x1732, 0x1733),
    (0x1752, 0x1753),
    (0x1772, 0x1773),
    (0x17B6, 0x17C8),
    (0x1885, 0x1886),
    (0x18A9, 0x18A9),
    (0x1920, 0x192B),
    (0x1930, 0x1938),
    (0x1A17, 0x1A1B),
    (0x1A55, 0x1A5E),
    (0x1A61, 0x1A74),
    (0x1ABF, 0x1AC0),
    (0x1ACC, 0x1ACE),
    (0x1B00, 0x1B04),
    (0x1B35, 0x1B43),
    (0x1B80, 0x1B82),
    (0x1BA1, 0x1BA9),
    (0x1BAC, 0x1BAD),
    (0x1BE7, 0x1BF1),
    (0x1C24, 0x1C36),
    (0x1DD3, 0x1DF4),
    (0x208F, 0x208F),
    (0x209D, 0x209F),
    (0x24B6, 0x24E9),
    (0x2DE0, 0x2DFF),
    (0xA674, 0xA67B),
    (0xA69E, 0xA69F),
    (0xA7CE, 0xA7CF),
    (0xA7D2, 0xA7D2),
    (0xA7D4, 0xA7D4),
    (0xA7DD, 0xA7DD),
    (0xA7E2, 0xA7E2),
    (0xA7F1, 0xA7F1),
    (0xA802, 0xA802),
    (0xA80B, 0xA80B),
    (0xA823, 0xA827),
    (0xA880, 0xA881),
    (0xA8B4, 0xA8C3),
    (0xA8C5, 0xA8C5),
    (0xA8FF, 0xA8FF),
    (0xA926, 0xA92A),
    (0xA947, 0xA952),
    (0xA980, 0xA983),
    (0xA9B4, 0xA9BF),
    (0xA9E5, 0xA9E5),
    (0xAA29, 0xAA36),
    (0xAA43, 0xAA43),
    (0xAA4C, 0xAA4D),
    (0xAA7B, 0xAA7D),
    (0xAAB0, 0xAAB0),
    (0xAAB2, 0xAAB4),
    (0xAAB7, 0xAAB8),
    (0xAABE, 0xAABE),
    (0xAAEB, 0xAAEF),
    (0xAAF5, 0xAAF5),
    (0xAB6C, 0xAB6D),
    (0xABE3, 0xABEA),
    (0xFB1E, 0xFB1E),
    (0x10376, 0x1037A),
    (0x107BB, 0x107BF),
    (0x10940, 0x10959),
    (0x10A01, 0x10A03),
    (0x10A05, 0x10A06),
    (0x10A0C, 0x10A0F),
    (0x10D24, 0x10D27),
    (0x10D69, 0x10D69),
    (0x10EAB, 0x10EAC),
    (0x10EC5, 0x10EC7),
    (0x10ECB, 0x10ECD),
    (0x10ED9, 0x10EEE),
    (0x10EF3, 0x10EF3),
    (0x10EF5, 0x10EF5),
    (0x10EF7, 0x10EF8),
    (0x10EFA, 0x10EFC),
    (0x11000, 0x11002),
    (0x11038, 0x11045),
    (0x11073, 0x11074),
    (0x11080, 0x11082),
    (0x110B0, 0x110B8),
    (0x110C2, 0x110C2),
    (0x11100, 0x11102),
    (0x11127, 0x11132),
    (0x11145, 0x11146),
    (0x11180, 0x11182),
    (0x111B3, 0x111BF),
    (0x111CE, 0x111CF),
    (0x1122C, 0x11234),
    (0x11237, 0x11237),
    (0x1123E, 0x1123E),
    (0x11241, 0x11241),
    (0x112DF, 0x112E8),
    (0x11300, 0x11303),
    (0x1133E, 0x11344),
    (0x11347, 0x11348),
    (0x1134B, 0x1134C),
    (0x11357, 0x11357),
    (0x11362, 0x11363),
    (0x113B8, 0x113C0),
    (0x113C2, 0x113C2),
    (0x113C5, 0x113C5),
    (0x113C7, 0x113CA),
    (0x113CC, 0x113CD),
    (0x11435, 0x11441),
    (0x11443, 0x11445),
    (0x114B0, 0x114C1),
    (0x115AF, 0x115B5),
    (0x115B8, 0x115BE),
    (0x115DC, 0x115DD),
    (0x11630, 0x1163E),
    (0x11640, 0x11640),
    (0x116AB, 0x116B5),
    (0x1171D, 0x1172A),
    (0x1182C, 0x11838),
    (0x11930, 0x11935),
    (0x11937, 0x11938),
    (0x1193B, 0x1193C),
    (0x11940, 0x11940),
    (0x11942, 0x11942),
    (0x119D1, 0x119D7),
    (0x119DA, 0x119DF),
    (0x119E4, 0x119E4),
    (0x11A01, 0x11A0A),
    (0x11A35, 0x11A39),
    (0x11A3B, 0x11A3E),
    (0x11A51, 0x11A5B),
    (0x11A8A, 0x11A97),
    (0x11B0A, 0x11B0A),
    (0x11B60, 0x11B67),
    (0x11C2F, 0x11C36),
    (0x11C38, 0x11C3E),
    (0x11C92, 0x11CA7),
    (0x11CA9, 0x11CB6),
    (0x11D31, 0x11D36),
    (0x11D3A, 0x11D3A),
    (0x11D3C, 0x11D3D),
    (0x11D3F, 0x11D41),
    (0x11D43, 0x11D43),
    (0x11D47, 0x11D47),
    (0x11D8A, 0x11D8E),
    (0x11D90, 0x11D91),
    (0x11D93, 0x11D96),
    (0x11DB0, 0x11DDB),
    (0x11DE0, 0x11DE9),
    (0x11DF0, 0x11DF1),
    (0x11EF3, 0x11EF6),
    (0x11F00, 0x11F01),
    (0x11F03, 0x11F03),
    (0x11F34, 0x11F3A),
    (0x11F3E, 0x11F40),
    (0x1246F, 0x1246F),
    (0x12475, 0x1247F),
    (0x12550, 0x12686),
    (0x1611E, 0x1612E),
    (0x16EA0, 0x16EB8),
    (0x16EBB, 0x16ED3),
    (0x16F4F, 0x16F4F),
    (0x16F51, 0x16F87),
    (0x16F8F, 0x16F92),
    (0x16FF0, 0x16FF6),
    (0x187F8, 0x187FF),
    (0x18CD6, 0x18CDA),
    (0x18D09, 0x18D20),
    (0x18D80, 0x18DF2),
    (0x18E00, 0x19191),
    (0x191A0, 0x191D2),
    (0x1B123, 0x1B128),
    (0x1B168, 0x1B168),
    (0x1BC9E, 0x1BC9E),
    (0x1D6A6, 0x1D6A6),
    (0x1DF1F, 0x1DF24),
    (0x1DF2B, 0x1DF81),
    (0x1DF90, 0x1DF96),
    (0x1DFCD, 0x1E006),
    (0x1E008, 0x1E018),
    (0x1E01B, 0x1E021),
    (0x1E023, 0x1E024),
    (0x1E026, 0x1E02A),
    (0x1E08F, 0x1E08F),
    (0x1E6C0, 0x1E6DE),
    (0x1E6E0, 0x1E6F5),
    (0x1E6FE, 0x1E6FF),
    (0x1E947, 0x1E947),
    (0x1F130, 0x1F149),
    (0x1F150, 0x1F169),
    (0x1F170, 0x1F189),
    (0x2B73A, 0x2B73F),
    (0x2B81E, 0x2B81E),
    (0x2CEA2, 0x2CEAD),
    (0x323B0, 0x33479),
    (0x3D000, 0x3FC3F),
];

/// The selected rules, as a bit set. Construction is the py layer's
/// (name parsing and validation happen under the GIL); the core only
/// consults membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleSet(u32);

impl RuleSet {
    /// The empty selection: `rules=[]`, the identity.
    pub const EMPTY: Self = Self(0);
    /// Drop PostgreSQL DETAIL lines (both spellings of the separator).
    pub const PG_DETAIL_LINES: Self = Self(1);
    /// Mask `scheme://user:password@host` userinfo passwords.
    pub const URI_USERINFO: Self = Self(2);
    /// Mask the whole userinfo segment of `scheme://userinfo@host`
    /// (`uri_userinfo`'s widest mode, covering passwordless authorities
    /// too).
    pub const URI_USERINFO_FULL: Self = Self(4096);
    /// Mask shared credential query parameters (`[?&]`-anchored, the six
    /// shared credential names).
    pub const URI_QUERY_CREDS: Self = Self(4);
    /// Mask shared credential conninfo keywords (libpq lookbehind-anchored;
    /// see the module docs — the two conninfo names select the two anchor
    /// grammars of ONE pass).
    pub const LIBPQ_CONNINFO_CREDS: Self = Self(8);
    /// Mask secret-token material (the `secret_impl` high-precision
    /// grammars: AWS access keys, Slack tokens, Stripe keys, prefixed
    /// GitHub tokens and PATs, PEM private-key blocks and the
    /// major-service vendor grammars), each span spliced to `***`.
    pub const SECRET_TOKENS: Self = Self(16);
    /// Mask the EXTENDED credential-key set under the same `[?&]` anchor
    /// (the shared six plus the ops-standard query-parameter names; see
    /// the module docs for the set's sources and the new-name-not-
    /// parameter decision).
    pub const URI_QUERY_CREDS_EXTENDED: Self = Self(32);
    /// Mask `Authorization:` credentials (raw, JSON/repr quoted, or
    /// escaped) and guarded standalone `Bearer`/`Token`/`Basic`
    /// credentials.
    pub const AUTH_HEADERS: Self = Self(64);
    /// Mask token-shaped bare `Bearer <token>` spans (opt-in: the wider
    /// shape `auth_headers`' bare-scheme guard deliberately spares).
    pub const BARE_BEARER: Self = Self(8192);
    /// Mask the OAuth credential parameters (`access_token`,
    /// `refresh_token`, `id_token`, `client_secret`, `client_assertion` and
    /// their camelCase spellings), backslash escapes included.
    pub const OAUTH_TOKENS: Self = Self(128);
    /// Mask bare JWS compact tokens (two `eyJ`-led base64url segments
    /// plus a signature segment, dot-separated).
    pub const JWT_TOKENS: Self = Self(256);
    /// Mask presigned-URL signature parameters (`X-Amz-Signature`,
    /// `X-Amz-Security-Token`, `X-Goog-Signature`, `signature`, `sig`).
    pub const PRESIGNED_URL_SIGS: Self = Self(512);
    /// Mask a PEM BEGIN header whose matching END never arrives (opt-in:
    /// through end of text, the fail-closed direction).
    pub const PEM_KEY_TRUNCATED: Self = Self(1024);
    /// Mask HTTP `Cookie` and `Set-Cookie` header values whole (raw,
    /// JSON/repr quoted, escaped, or wrapper-quoted), guarded on a leading
    /// RFC 6265 `<cookie-name>=` token.
    pub const COOKIE_HEADERS: Self = Self(2048);
    /// Mask the EXTENDED credential-key set at a byte-0, `?`, or `&` anchor
    /// (opt-in: `uri_query_creds_extended`'s wider anchor, so an index-0
    /// `key=`, `token=`, `auth=`, `pw=`, or `secret=` masks too).
    pub const URI_QUERY_CREDS_BARE: Self = Self(1 << 14);
    /// Mask `Authorization`/`Proxy-Authorization` credentials under the closed
    /// [`AUTH_HEADER_SCHEMES`] table and the structural RFC 9110 §11.4 value
    /// grammar, including scheme-less opaque tokens (opt-in: `auth_headers`'
    /// wider header, scheme, and value set).
    pub const AUTH_HEADERS_EXTENDED: Self = Self(1 << 15);
    /// Mask the userinfo of a passwordless `scheme://token@host` authority
    /// (opt-in: `uri_userinfo` masks only the password of a `user:password`
    /// authority).
    pub const URI_USERINFO_PASSWORDLESS: Self = Self(1 << 16);
    /// Mask every non-empty `Authorization`/`Proxy-Authorization` value that
    /// the closed scheme table does not vouch for, failing closed to the
    /// whole value (opt-in: `auth_headers_extended` spares a scheme-less
    /// value it cannot classify).
    pub const AUTH_HEADERS_STRICT: Self = Self(1 << 17);
    /// Mask token-shaped bare `Bearer` runs whose only credential tell is
    /// their length and a single alphanumeric byte (opt-in: `bare_bearer`
    /// additionally requires one of its two shape guards).
    pub const BARE_BEARER_STRICT: Self = Self(1 << 18);
    /// Mask the values of the six `*api-key`/`api_key` header names (opt-in:
    /// no default rule frames those names).
    pub const API_KEY_HEADERS: Self = Self(1 << 19);
    /// `rules=None` / `LOG_RULES_DEFAULT`: the eleven high-precision rules.
    pub const DEFAULT: Self = Self(
        Self::PG_DETAIL_LINES.0
            | Self::URI_USERINFO.0
            | Self::URI_QUERY_CREDS.0
            | Self::LIBPQ_CONNINFO_CREDS.0
            | Self::SECRET_TOKENS.0
            | Self::URI_QUERY_CREDS_EXTENDED.0
            | Self::AUTH_HEADERS.0
            | Self::COOKIE_HEADERS.0
            | Self::OAUTH_TOKENS.0
            | Self::JWT_TOKENS.0
            | Self::PRESIGNED_URL_SIGS.0,
    );
    /// `LOG_RULES_ALL`: the default plus the nine opt-in lanes (truncated
    /// PEM, full and passwordless userinfo, bare and strict bare bearer, bare
    /// query credentials, and the extended, strict, and api-key header
    /// grammars).
    pub const ALL: Self = Self(
        Self::DEFAULT.0
            | Self::PEM_KEY_TRUNCATED.0
            | Self::URI_USERINFO_FULL.0
            | Self::BARE_BEARER.0
            | Self::URI_QUERY_CREDS_BARE.0
            | Self::AUTH_HEADERS_EXTENDED.0
            | Self::URI_USERINFO_PASSWORDLESS.0
            | Self::AUTH_HEADERS_STRICT.0
            | Self::BARE_BEARER_STRICT.0
            | Self::API_KEY_HEADERS.0,
    );

    fn pg_detail_lines(self) -> bool {
        self.0 & Self::PG_DETAIL_LINES.0 != 0
    }

    fn uri_userinfo(self) -> bool {
        self.0 & Self::URI_USERINFO.0 != 0
    }

    fn uri_userinfo_full(self) -> bool {
        self.0 & Self::URI_USERINFO_FULL.0 != 0
    }

    fn uri_query_creds(self) -> bool {
        self.0 & Self::URI_QUERY_CREDS.0 != 0
    }

    fn uri_query_creds_extended(self) -> bool {
        self.0 & Self::URI_QUERY_CREDS_EXTENDED.0 != 0
    }

    fn uri_query_creds_bare(self) -> bool {
        self.0 & Self::URI_QUERY_CREDS_BARE.0 != 0
    }

    fn auth_headers_extended(self) -> bool {
        self.0 & Self::AUTH_HEADERS_EXTENDED.0 != 0
    }

    fn auth_headers_strict(self) -> bool {
        self.0 & Self::AUTH_HEADERS_STRICT.0 != 0
    }

    fn bare_bearer_strict(self) -> bool {
        self.0 & Self::BARE_BEARER_STRICT.0 != 0
    }

    fn api_key_headers(self) -> bool {
        self.0 & Self::API_KEY_HEADERS.0 != 0
    }

    fn uri_userinfo_passwordless(self) -> bool {
        self.0 & Self::URI_USERINFO_PASSWORDLESS.0 != 0
    }

    fn libpq_conninfo_creds(self) -> bool {
        self.0 & Self::LIBPQ_CONNINFO_CREDS.0 != 0
    }

    fn secret_tokens(self) -> bool {
        self.0 & Self::SECRET_TOKENS.0 != 0
    }

    fn auth_headers(self) -> bool {
        self.0 & Self::AUTH_HEADERS.0 != 0
    }

    fn bare_bearer(self) -> bool {
        self.0 & Self::BARE_BEARER.0 != 0
    }

    fn cookie_headers(self) -> bool {
        self.0 & Self::COOKIE_HEADERS.0 != 0
    }

    fn oauth_tokens(self) -> bool {
        self.0 & Self::OAUTH_TOKENS.0 != 0
    }

    fn jwt_tokens(self) -> bool {
        self.0 & Self::JWT_TOKENS.0 != 0
    }

    fn presigned_url_sigs(self) -> bool {
        self.0 & Self::PRESIGNED_URL_SIGS.0 != 0
    }

    fn pem_key_truncated(self) -> bool {
        self.0 & Self::PEM_KEY_TRUNCATED.0 != 0
    }

    /// The rule set one of [`LOG_RULES_ALL_NAMES`] names, `None` for an
    /// unknown spelling. The name table lives on [`LogRule`], so the
    /// bindings' `rules=` parsers and the error message's accepted set read
    /// the same table as `LogRule::from_name`, and a new rule is one entry
    /// there.
    pub fn from_name(name: &str) -> Option<Self> {
        LogRule::from_name(name).map(Self::from_rule)
    }

    /// The single-rule selection one [`LogRule`] names: the per-rule view of
    /// the bit set the bindings' `rules=` parsers read.
    pub(crate) fn from_rule(rule: LogRule) -> Self {
        match rule {
            LogRule::UriUserinfo => Self::URI_USERINFO,
            LogRule::UriUserinfoFull => Self::URI_USERINFO_FULL,
            LogRule::PgDetailLines => Self::PG_DETAIL_LINES,
            LogRule::AuthHeaders => Self::AUTH_HEADERS,
            LogRule::CookieHeaders => Self::COOKIE_HEADERS,
            LogRule::OauthTokens => Self::OAUTH_TOKENS,
            LogRule::JwtTokens => Self::JWT_TOKENS,
            LogRule::PresignedUrlSigs => Self::PRESIGNED_URL_SIGS,
            LogRule::UriQueryCreds => Self::URI_QUERY_CREDS,
            LogRule::UriQueryCredsExtended => Self::URI_QUERY_CREDS_EXTENDED,
            LogRule::LibpqConninfoCreds => Self::LIBPQ_CONNINFO_CREDS,
            LogRule::SecretTokens => Self::SECRET_TOKENS,
            LogRule::PemKeyTruncated => Self::PEM_KEY_TRUNCATED,
            LogRule::BareBearer => Self::BARE_BEARER,
            LogRule::UriQueryCredsBare => Self::URI_QUERY_CREDS_BARE,
            LogRule::AuthHeadersExtended => Self::AUTH_HEADERS_EXTENDED,
            LogRule::UriUserinfoPasswordless => Self::URI_USERINFO_PASSWORDLESS,
            LogRule::AuthHeadersStrict => Self::AUTH_HEADERS_STRICT,
            LogRule::BareBearerStrict => Self::BARE_BEARER_STRICT,
            LogRule::ApiKeyHeaders => Self::API_KEY_HEADERS,
        }
    }

    /// The preset one of the namespace-preset names (`"default"`, `"all"`)
    /// this namespace publishes, `None` for an unknown spelling: the `log:`
    /// builtin preset string's closed set.
    /// [`BuiltinRule::PRESET_SPECS`](crate::redactor_impl::BuiltinRule::PRESET_SPECS)
    /// is the namespaced list the bindings' refusal messages read.
    pub fn from_preset(name: &str) -> Option<Self> {
        match name {
            "default" => Some(Self::DEFAULT),
            "all" => Some(Self::ALL),
            _ => None,
        }
    }

    /// The input byte spans this selection redacts, as ONE fused single-pass
    /// scan: every active lane scans `text` once, and the start-ordered lane
    /// streams are merged by `(start asc, end desc, lane asc)` with exact
    /// duplicate spans dropped. Overlapping spans stay separate here; the
    /// redactor unions them when it splices, exactly as it does for any other
    /// rule.
    ///
    /// The lanes are the fused spellings [`scrub_log_text_once`] runs, not the
    /// individual [`LogRule`] scanners: the userinfo family is one lane in its
    /// widest selected mode (or the fused password + passwordless union), plus
    /// the narrower password candidate an exempt full span must leave visible, the
    /// conninfo family is one pass over the widest selected query key set plus
    /// the libpq lookbehind, and the secret family is one scan over the union
    /// of the selected secret rules. This is the single source of truth for a
    /// `log:<rule>` builtin too: [`LogRule::spans`] delegates here with the
    /// rule's one-rule selection.
    ///
    /// This is deliberately NOT [`scrub_log_text`]: the preset scans the
    /// original stage text once, while the chain applies its passes in
    /// canonical order to each pass's output and repeats to a fixed point. On
    /// `https://u:p@h\nDETAIL:secret` (an escaped newline), the userinfo mask
    /// and DETAIL deletion stay adjacent here and splice to `https://******`;
    /// the chain masks userinfo first, then deletes the whole remainder and
    /// answers `https://***`.
    pub(crate) fn spans(self, text: &str) -> Vec<(usize, usize)> {
        self.spans_with_allowlist(text, None, PreservedAnchors::default(), false)
            .spans
    }

    /// Whether this selection owns the legacy or extended auth-header lane
    /// without owning `auth_headers_strict`, so a same-stage strict builtin
    /// must subsume it (and fall back to it when the strict candidate is
    /// exempt).
    pub(crate) fn is_strict_auth_companion(self) -> bool {
        !self.auth_headers_strict() && (self.auth_headers() || self.auth_headers_extended())
    }

    /// Whether this one fused selection owns strict auth and its companion.
    pub(crate) fn has_internal_strict_auth_companion(self) -> bool {
        self.auth_headers_strict() && (self.auth_headers() || self.auth_headers_extended())
    }

    /// The owner-valid anchor families whose owning lane is active in this
    /// selection, so non-strict auth scanners preserve those anchors instead
    /// of overwriting them and stranding the trailing credential.
    pub(crate) fn owned_anchors(self) -> PreservedAnchors {
        PreservedAnchors {
            cookie: self.cookie_headers(),
            oauth: self.oauth_tokens(),
            api_key: self.api_key_headers(),
            auth_strict: self.auth_headers_strict(),
            auth_extended: self.auth_headers_extended(),
            auth_legacy: self.auth_headers(),
        }
    }

    /// Anchor frames whose active lanes own a header/key spelling. The folded
    /// scan restores deleted source boundaries before these frames so a
    /// separator fold-deleted between a value and a header cannot glue the
    /// name to the preceding value. Auth headers include the basic and
    /// extended lanes' canonical frames even though nested Authorization
    /// delegation still gates on `auth_strict`.
    pub(crate) fn folded_scan_anchors(self) -> PreservedAnchors {
        let mut anchors = self.owned_anchors();
        if self.auth_headers() || self.auth_headers_extended() || self.auth_headers_strict() {
            anchors.auth_strict = true;
        }
        anchors
    }

    /// Resolve this rule selection into the single fused lane plan shared by
    /// both [`Self::spans_with_allowlist`] and [`scrub_log_text_once`].
    fn fused_lanes(self) -> FusedLanes {
        let userinfo = if self.uri_userinfo_full() {
            UserinfoLane::Full {
                retain_nested_password: self.uri_userinfo(),
            }
        } else if self.uri_userinfo() && self.uri_userinfo_passwordless() {
            UserinfoLane::PasswordAndPasswordless
        } else if self.uri_userinfo() {
            UserinfoLane::PasswordOnly
        } else if self.uri_userinfo_passwordless() {
            UserinfoLane::PasswordlessOnly
        } else {
            UserinfoLane::None
        };
        let query = if self.uri_query_creds_bare() {
            QueryNames::BareExtended
        } else if self.uri_query_creds_extended() {
            QueryNames::Extended
        } else if self.uri_query_creds() {
            QueryNames::Shared
        } else {
            QueryNames::None
        };
        let mut secret_rules = crate::secret_impl::SecretRules::EMPTY;
        if self.secret_tokens() {
            secret_rules |= crate::secret_impl::SECRET_RULES_DEFAULT;
        }
        if self.pem_key_truncated() {
            secret_rules |= crate::secret_impl::SecretRules::PEM_KEY_TRUNCATED;
        }
        let headers = if self.auth_headers_strict() {
            AuthHeaderLane::Strict {
                with_legacy_complement: self.auth_headers(),
            }
        } else if self.auth_headers_extended() {
            AuthHeaderLane::Extended {
                with_auth_headers: self.auth_headers(),
            }
        } else if self.auth_headers() {
            AuthHeaderLane::Basic
        } else {
            AuthHeaderLane::None
        };
        FusedLanes {
            userinfo,
            pg_detail_lines: self.pg_detail_lines(),
            auth: AuthLanes {
                headers,
                bare_bearer: self.bare_bearer(),
                bare_bearer_strict: self.bare_bearer_strict(),
                anchors: self.owned_anchors(),
            },
            cookie_headers: self.cookie_headers(),
            api_key_headers: self.api_key_headers(),
            oauth_tokens: self.oauth_tokens(),
            jwt_tokens: self.jwt_tokens(),
            presigned_url_sigs: self.presigned_url_sigs(),
            query,
            libpq_conninfo_creds: self.libpq_conninfo_creds(),
            secret_rules,
        }
    }

    /// [`Self::spans`] with the enclosing builtin's exemption predicate.
    /// `None` keeps the no-exemption path on the widest lane alone.
    /// An exempt full userinfo span leaves its narrower password candidate
    /// enumerable, and a prefix-exempt bare comma-OWS list on either the API-key
    /// lane or the strict auth-header lane splits its non-exempt elements while
    /// an exact whole-list exemption and every atomic span stay whole.
    ///
    /// The exemption predicate is the only reason a lane records bare spans at
    /// all, so `None` allocates nothing for them. `extra_anchors` carries the
    /// anchor owners other compiled builtins contribute to the same redactor;
    /// it is ORed with this selection's own owners before the auth lanes run.
    /// `strict_companion` marks a legacy/extended companion in a stage with a
    /// strict auth builtin, so it scans only outside the strict frames plus
    /// fallback spans inside them for the redactor to subsume only when a
    /// strict survivor remains after that rule's own filters.
    pub(crate) fn spans_with_allowlist(
        self,
        text: &str,
        mut allow: Option<&mut dyn FnMut(usize, usize) -> AllowMatch>,
        extra_anchors: PreservedAnchors,
        strict_companion: bool,
    ) -> RuleSpans {
        let FusedLanes {
            userinfo,
            pg_detail_lines,
            auth,
            cookie_headers,
            api_key_headers,
            oauth_tokens,
            jwt_tokens,
            presigned_url_sigs,
            query,
            libpq_conninfo_creds,
            secret_rules,
        } = self.fused_lanes();
        let mut lanes: Vec<Vec<(usize, usize)>> = Vec::new();
        // The full mask contains the password span, so ordinary resolution
        // suppresses the narrower duplicate. Retain that duplicate only under
        // an exempt full span. The passwordless lane shares the full span and
        // needs no duplicate.
        match userinfo {
            UserinfoLane::Full {
                retain_nested_password,
            } => {
                let full = mask_uri_userinfo_full_edits(text);
                if retain_nested_password && let Some(allow_fn) = allow.as_deref_mut() {
                    let mut nested = Vec::new();
                    let mut full_index = 0;
                    for candidate in mask_uri_userinfo_edits(text) {
                        while full
                            .get(full_index)
                            .is_some_and(|span| span.1 < candidate.1)
                        {
                            full_index += 1;
                        }
                        if let Some(span) = full.get(full_index)
                            && span.0 <= candidate.0
                            && candidate.1 <= span.1
                            && allow_fn(span.0, span.1).is_allowed()
                        {
                            nested.push(candidate);
                        }
                    }
                    if !nested.is_empty() {
                        lanes.push(nested);
                    }
                }
                lanes.push(full);
            }
            UserinfoLane::PasswordAndPasswordless => {
                lanes.push(mask_uri_userinfo_edits(text));
                lanes.push(mask_uri_userinfo_passwordless_edits(text));
            }
            UserinfoLane::PasswordOnly => {
                lanes.push(mask_uri_userinfo_edits(text));
            }
            UserinfoLane::PasswordlessOnly => {
                lanes.push(mask_uri_userinfo_passwordless_edits(text));
            }
            UserinfoLane::None => {}
        }
        if pg_detail_lines {
            lanes.push(drop_detail_lines_edits(text));
            lanes.push(drop_detail_escaped_edits(text));
        }
        let anchors = auth.anchors | extra_anchors;
        let auth_scan =
            scan_auth_lanes(text, auth, extra_anchors, strict_companion, allow.is_some());
        let mut strict_auth_lanes = Vec::new();
        if let Some(index) = auth_scan.strict_list
            && !auth_scan.lists[index].is_empty()
        {
            strict_auth_lanes.push(auth_scan.lists[index].clone());
        }
        let legacy_free_anchors = anchors.without_legacy();
        let anchor_aware_all = self.single_anchor_aware_rule();
        let mut anchor_aware_lanes: Vec<Vec<(usize, usize)>> = Vec::new();
        let mut container_lanes: Vec<Vec<(usize, usize)>> = Vec::new();
        let mut exempt_regions: Vec<(usize, usize)> = Vec::new();
        if let Some(bare_lists) = &auth_scan.strict_bare_lists
            && let Some(allow_fn) = allow.as_deref_mut()
        {
            let split = split_list_exempt_elements(text, bare_lists, allow_fn, legacy_free_anchors);
            exempt_regions.extend_from_slice(&split.exempt);
            if !split.masked.is_empty() {
                strict_auth_lanes.push(split.masked.clone());
            }
            if !split.masked.is_empty() && !anchor_aware_all {
                anchor_aware_lanes.push(split.masked.clone());
            }
            lanes.push(split.masked);
        }
        // Provenance uses the same linear k-way merge and span order as the
        // emitted lanes, so candidate classification needs no sorting or
        // per-candidate lookup.
        let mut strict_auth_spans = merge_lane_spans(strict_auth_lanes);
        let companion_lists = &auth_scan.lists[..auth_scan.companion_list_count];
        let mut auth_companion_spans = if companion_lists.iter().all(Vec::is_empty) {
            Vec::new()
        } else {
            merge_lane_spans(companion_lists.to_vec())
        };
        for list in auth_scan.lists.into_iter().take(auth_scan.count) {
            if !list.is_empty() {
                if !anchor_aware_all {
                    anchor_aware_lanes.push(list.clone());
                }
                lanes.push(list);
            }
        }
        if cookie_headers {
            let mut containers: Vec<(usize, usize)> = Vec::new();
            lanes.push(mask_cookie_headers_edits_into(text, Some(&mut containers)));
            if !containers.is_empty() {
                container_lanes.push(containers);
            }
        }
        if api_key_headers {
            if let Some(allow_fn) = allow.as_deref_mut() {
                let mut bare_lists = BareListSpans::default();
                let spans =
                    mask_api_key_headers_edits_with_bare_lists(text, &mut bare_lists, anchors);
                let split =
                    split_list_exempt_elements(text, &bare_lists, allow_fn, legacy_free_anchors);
                exempt_regions.extend_from_slice(&split.exempt);
                if !anchor_aware_all {
                    if !split.masked.is_empty() {
                        anchor_aware_lanes.push(split.masked.clone());
                    }
                    if !spans.is_empty() {
                        anchor_aware_lanes.push(spans.clone());
                    }
                }
                lanes.push(split.masked);
                lanes.push(spans);
            } else {
                let spans = mask_api_key_headers_edits(text, anchors);
                if !anchor_aware_all && !spans.is_empty() {
                    anchor_aware_lanes.push(spans.clone());
                }
                lanes.push(spans);
            }
        }
        if oauth_tokens {
            let mut containers: Vec<(usize, usize)> = Vec::new();
            lanes.push(mask_oauth_tokens_edits_into(
                text,
                Some(&mut containers),
                anchors,
            ));
            if !containers.is_empty() {
                container_lanes.push(containers);
            }
        }
        if jwt_tokens {
            lanes.push(mask_jwt_tokens_edits(text));
        }
        if presigned_url_sigs {
            lanes.push(mask_presigned_url_sigs_edits(text));
        }
        if query != QueryNames::None || libpq_conninfo_creds {
            lanes.push(mask_conninfo_creds_edits(text, query, libpq_conninfo_creds));
        }
        if secret_rules != crate::secret_impl::SecretRules::EMPTY {
            if let Some(allow_fn) = allow {
                let spans = crate::secret_impl::scan_secrets_with_allowlist(
                    text,
                    secret_rules,
                    |start, end| allow_fn(start, end).is_allowed(),
                );
                lanes.push(
                    spans
                        .into_iter()
                        .map(|span| (span.start, span.end))
                        .collect(),
                );
            } else {
                lanes.push(secret_spans(text, secret_rules));
            }
        }
        let merged_exempt_regions = if exempt_regions.is_empty() {
            Vec::new()
        } else {
            merge_exempt_regions(exempt_regions)
        };
        if !merged_exempt_regions.is_empty() {
            for lane in &mut lanes {
                lane.retain(|span| !is_inside_exempt_region(*span, &merged_exempt_regions));
            }
            for lane in &mut anchor_aware_lanes {
                lane.retain(|span| !is_inside_exempt_region(*span, &merged_exempt_regions));
            }
            for lane in &mut container_lanes {
                lane.retain(|span| !is_inside_exempt_region(*span, &merged_exempt_regions));
            }
            strict_auth_spans
                .retain(|span| !is_inside_exempt_region(*span, &merged_exempt_regions));
            auth_companion_spans
                .retain(|span| !is_inside_exempt_region(*span, &merged_exempt_regions));
        }
        RuleSpans {
            spans: merge_lane_spans(lanes),
            strict_auth: strict_auth_spans,
            strict_candidate_frames: auth_scan.strict_candidate_frames,
            auth_companion: auth_companion_spans,
            anchor_aware_all,
            anchor_aware: if anchor_aware_all {
                Vec::new()
            } else {
                merge_lane_spans(anchor_aware_lanes)
            },
            quoted_containers: merge_lane_spans(container_lanes),
            exempt_regions: merged_exempt_regions,
        }
    }

    /// True when this selection is exactly one log rule whose own scanner
    /// already consults preserved anchors, so every span it emits is
    /// anchor-aware without a provenance list.
    fn single_anchor_aware_rule(self) -> bool {
        [
            LogRule::AuthHeaders,
            LogRule::AuthHeadersExtended,
            LogRule::AuthHeadersStrict,
            LogRule::ApiKeyHeaders,
            LogRule::BareBearer,
            LogRule::BareBearerStrict,
        ]
        .into_iter()
        .any(|rule| self == Self::from_rule(rule))
    }
}

/// One fused selection's spans plus strict and basic/extended auth provenance.
/// The redactor uses those subsets to subsume companion candidates only after
/// each rule's own exemptions have run.
pub(crate) struct RuleSpans {
    pub(crate) spans: Vec<(usize, usize)>,
    pub(crate) strict_auth: Vec<(usize, usize)>,
    /// Strict-owned frames that produced a strict credential candidate. Both
    /// strict and companion candidates use these to resolve post-filter
    /// ownership without relying on span overlap.
    pub(crate) strict_candidate_frames: Vec<(usize, usize)>,
    /// Basic/extended auth spans that a same-stage strict survivor may
    /// subsume. Other lanes in the same builtin are deliberately excluded.
    pub(crate) auth_companion: Vec<(usize, usize)>,
    /// Whether every emitted span came from an anchor-aware lane.
    pub(crate) anchor_aware_all: bool,
    /// Anchor-aware lane spans when the selection mixes lanes.
    pub(crate) anchor_aware: Vec<(usize, usize)>,
    /// Cookie/OAuth spans whose scanner resolved a quoted or wrapper-quoted
    /// value frame.
    pub(crate) quoted_containers: Vec<(usize, usize)>,
    /// Prefix-exempt list elements preserved by this rule's allowlist, merged
    /// into disjoint ascending intervals. The redactor maps these to original
    /// stage coordinates so another lane of the same rule cannot mask a
    /// preserved list element when only one lane saw the enclosing header.
    pub(crate) exempt_regions: Vec<(usize, usize)>,
}

/// How an enclosing rule's allowlist judged one candidate span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AllowMatch {
    None,
    Exact,
    Prefix,
}

impl AllowMatch {
    pub(crate) fn is_allowed(self) -> bool {
        self != Self::None
    }
}

/// One bare header value span whose walk crossed at least one RFC 9110 list
/// separator, indexing into [`BareListSpans::separators`]. Only a span with
/// recorded separators can be split by a prefix exemption; quoted frames,
/// `#auth-param` lists, known schemes, and frame-led bare values never record
/// separators and stay atomic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SplittableListSpan {
    start: usize,
    end: usize,
    sep_start: usize,
    sep_end: usize,
    query_field: bool,
}

/// Flat CSR storage of splittable bare list spans and the exact `(comma_pos,
/// next_elem_start)` separators their own walk crossed. Allocated only on the
/// allowlist cold path (`allow.is_some()` in [`RuleSet::spans_with_allowlist`]);
/// the normal hot path passes `None` and allocates nothing.
#[derive(Default)]
struct BareListSpans {
    spans: Vec<SplittableListSpan>,
    separators: Vec<(usize, usize)>,
}

/// The resolved userinfo lane for a [`RuleSet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UserinfoLane {
    None,
    Full { retain_nested_password: bool },
    PasswordAndPasswordless,
    PasswordOnly,
    PasswordlessOnly,
}

/// Single-source-of-truth lane selection shared between
/// [`RuleSet::spans_with_allowlist`] and [`scrub_log_text_once`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FusedLanes {
    userinfo: UserinfoLane,
    pg_detail_lines: bool,
    auth: AuthLanes,
    cookie_headers: bool,
    api_key_headers: bool,
    oauth_tokens: bool,
    jwt_tokens: bool,
    presigned_url_sigs: bool,
    query: QueryNames,
    libpq_conninfo_creds: bool,
    secret_rules: crate::secret_impl::SecretRules,
}

/// Owner-valid anchor families whose owning lane is active in the current
/// `RuleSet` or `CompiledRedactor`, so non-strict auth scanners preserve those
/// anchors instead of overwriting them and stranding the trailing credential.
///
/// Valid PEM private-key headers (`-----BEGIN PRIVATE KEY-----` /
/// `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----`) are preserved unconditionally
/// (matching the existing value-start PEM guard) because the constant PEM
/// header label is never credential material.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PreservedAnchors {
    pub(crate) cookie: bool,
    pub(crate) oauth: bool,
    pub(crate) api_key: bool,
    pub(crate) auth_strict: bool,
    /// Extended auth headers are canonical-anchor owners for direct OAuth
    /// handoffs without becoming strict owners in the other auth lanes.
    pub(crate) auth_extended: bool,
    /// Legacy `auth_headers` header forms: hyphen-prefixed `*Authorization:`
    /// suffixes, CPython-IGNORECASE Unicode-folded header names, and
    /// `Authorization:` / `proxy_authorization:` / `=` frames carrying one of
    /// [`AUTH_SCHEMES`] (`Bearer`/`Token`/`Basic`) plus a non-empty value.
    /// Enabled whenever `auth_headers` is active in the selection or compiled
    /// redactor. Strict and API-key lanes clear this flag and never delegate
    /// legacy auth headers; nested `Authorization`/`Proxy-Authorization`/
    /// `proxy_authorization` delegation gates strictly on `auth_strict`.
    pub(crate) auth_legacy: bool,
}

impl PreservedAnchors {
    pub(crate) fn any(self) -> bool {
        self.cookie
            || self.oauth
            || self.api_key
            || self.auth_strict
            || self.auth_extended
            || self.auth_legacy
    }

    /// Pack the six owner flags and the query-field context into one cache
    /// key, so memoized anchor verdicts and spans never leak across probes
    /// with different active owners.
    pub(crate) const fn cache_key(self, query_field: bool) -> u8 {
        (self.cookie as u8)
            | ((self.oauth as u8) << 1)
            | ((self.api_key as u8) << 2)
            | ((self.auth_strict as u8) << 3)
            | ((self.auth_extended as u8) << 4)
            | ((self.auth_legacy as u8) << 5)
            | ((query_field as u8) << 6)
    }

    /// The same active owners with the legacy auth-lane flag cleared, for
    /// strict and API-key lanes whose nested Authorization delegation gates on
    /// `auth_strict` only.
    pub(crate) const fn without_legacy(mut self) -> Self {
        self.auth_legacy = false;
        self
    }

    /// The active owners with strict auth delegation disabled, used when a
    /// companion lane must enumerate its own fallback inside strict frames.
    pub(crate) const fn without_strict(mut self) -> Self {
        self.auth_strict = false;
        self
    }
}

impl std::ops::BitOrAssign for PreservedAnchors {
    fn bitor_assign(&mut self, rhs: Self) {
        self.cookie |= rhs.cookie;
        self.oauth |= rhs.oauth;
        self.api_key |= rhs.api_key;
        self.auth_strict |= rhs.auth_strict;
        self.auth_extended |= rhs.auth_extended;
        self.auth_legacy |= rhs.auth_legacy;
    }
}

impl std::ops::BitOr for PreservedAnchors {
    type Output = Self;

    fn bitor(mut self, rhs: Self) -> Self {
        self |= rhs;
        self
    }
}

/// How the auth-header family resolves its header lanes: `auth_headers_strict`
/// completely subsumes `auth_headers_extended`, while `auth_headers` pairs with
/// it as a legacy complement outside strict-owned header frames. `bare_bearer`
/// and `bare_bearer_strict` remain independent lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthHeaderLane {
    None,
    /// `auth_headers` only.
    Basic,
    /// `auth_headers_extended`, optionally paired with `auth_headers`.
    Extended {
        with_auth_headers: bool,
    },
    /// `auth_headers_strict` (completely subsumes `auth_headers_extended`),
    /// optionally paired with `auth_headers`' strict-complement scan for
    /// standalone `Bearer`/`Token`/`Basic`, hyphen-prefixed `*Authorization:`
    /// (`X-Authorization:`), and Unicode-folded header names (`Authorİzation:`)
    /// outside strict-owned header frames.
    Strict {
        with_legacy_complement: bool,
    },
}

/// The resolved auth-header lanes plus the active owners whose anchors every
/// non-strict scanner preserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AuthLanes {
    headers: AuthHeaderLane,
    bare_bearer: bool,
    bare_bearer_strict: bool,
    anchors: PreservedAnchors,
}

impl AuthLanes {
    /// Whether the family runs at all this round.
    fn any(self) -> bool {
        self.headers != AuthHeaderLane::None || self.bare_bearer || self.bare_bearer_strict
    }
}

/// The most span lists the auth family can contribute: strict values, legacy
/// complement, basic and extended strict-frame fallbacks, `bare_bearer`, and
/// `bare_bearer_strict`.
const AUTH_LANE_CAPACITY: usize = 6;

/// The `LOG_RULES_DEFAULT` tuple: the eleven high-precision rules, in
/// canonical pass order (the extended query key set rides in the single
/// conninfo pass after the protocol rules). The `rules=` error message
/// prints [`LOG_RULES_ALL_NAMES`], which is this tuple plus the opt-in
/// lanes, so the accepted set a caller sees is the same order the docs use.
pub const LOG_RULES_DEFAULT_NAMES: [&str; 11] = [
    "uri_userinfo",
    "pg_detail_lines",
    "auth_headers",
    "cookie_headers",
    "oauth_tokens",
    "jwt_tokens",
    "presigned_url_sigs",
    "uri_query_creds",
    "uri_query_creds_extended",
    "libpq_conninfo_creds",
    "secret_tokens",
];

/// The `LOG_RULES_ALL` tuple: the default rules plus the nine opt-in lanes,
/// appended after them so
/// `LOG_RULES_ALL_NAMES[..LOG_RULES_DEFAULT_NAMES.len()]` stays the default
/// tuple. Exposed as `&[&str]` rather than a fixed-size array so extending the
/// rule set is not a breaking Rust change.
pub const LOG_RULES_ALL_NAMES: &[&str] = &[
    "uri_userinfo",
    "pg_detail_lines",
    "auth_headers",
    "cookie_headers",
    "oauth_tokens",
    "jwt_tokens",
    "presigned_url_sigs",
    "uri_query_creds",
    "uri_query_creds_extended",
    "libpq_conninfo_creds",
    "secret_tokens",
    "pem_key_truncated",
    "uri_userinfo_full",
    "bare_bearer",
    "uri_query_creds_bare",
    "auth_headers_extended",
    "uri_userinfo_passwordless",
    "auth_headers_strict",
    "bare_bearer_strict",
    "api_key_headers",
];

impl std::ops::BitOrAssign for RuleSet {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl std::ops::BitOr for RuleSet {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// CPython `re`'s `\w` for one char: `_`, or alphanumeric under Rust's std
/// MINUS the Other_Alphabetic codepoints Python's letter/number classes
/// reject (see [`WORD_DEMOTE_RANGES`]).
///
/// The crate's single spelling of `\w`: `search_impl`'s word-boundary mode
/// calls it for the same reason the redaction scanners do — one authority, so
/// a pattern searched at a `\w` boundary and a secret masked at a `\w`
/// boundary can never disagree about which scalars are word characters.
pub(crate) fn is_python_word(c: char) -> bool {
    if c.is_ascii() {
        // 1-byte fast path: over ASCII, CPython's `\w` is exactly
        // alphanumeric-or-underscore, so the Unicode classification and the
        // demotion-table search are both skipped.
        return c.is_ascii_alphanumeric() || c == '_';
    }
    c.is_alphanumeric() && !word_demoted(c as u32)
}

fn word_demoted(cp: u32) -> bool {
    WORD_DEMOTE_RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                Ordering::Greater
            } else if cp > hi {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// CPython `re`'s `\s` for one char: the Unicode `White_Space` property
/// Rust's `is_whitespace` implements, plus the four file-separator
/// controls `U+001C..U+001F` that CPython accepts and the property does
/// not (the empirically-verified whole of the disagreement).
pub(crate) fn is_python_space(c: char) -> bool {
    matches!(c, '\u{1c}'..='\u{1f}') || c.is_whitespace()
}

/// A byte of the scheme grammar `[a-zA-Z0-9+.-]` (the same grammar the
/// autolink parser in `gfm_strip_impl` uses and the `url` rule's scanner
/// reads, so one spelling of the class serves all three; ASCII, so a byte
/// check is a char check here).
pub(crate) fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

/// Drop every real-newline line whose content starts with the ExceptionGroup
/// gutter run — repetitions of (spaces/tabs, one `|` or `+`, spaces/tabs) —
/// then optional spaces/tabs and the literal `DETAIL:` — the whole line to
/// (not including) its newline, so a blank line is left behind; a CRLF line's
/// `\r` is part of the deleted content (`.` consumes it). Byte-identical to
/// `re.compile(r"^(?:[ \t]*[|+][ \t]*)*[ \t]*DETAIL:.*$", re.MULTILINE)
/// .sub("", text)`.
///
/// The gutter group: `traceback.format_exception` indents every
/// line of an `ExceptionGroup`/`except*` sub-exception with repeated `| `
/// markers (and `+` on the group's own header/separator lines), one layer
/// per nesting level, so a DETAIL line inside a grouped exception reads
/// `"    +   | DETAIL: row-848"` and the bare `^[ \t]*` anchor never
/// reached past the marker. The walk is the group grammar directly: skip
/// whitespace, take a gutter char, repeat — a gutter char may only follow
/// whitespace, so `DETAIL: a|b`'s interior `|` (no whitespace before it,
/// inside the line's payload) can never be part of a prefix, and the
/// prefix is consumed only when the walk lands on `DETAIL:` — a header
/// line such as `  | ExceptionGroup: ...` does not start with `DETAIL:`
/// and is not touched.
fn drop_detail_lines_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut line_start = 0usize;
    loop {
        let line_end = memchr(b'\n', &bytes[line_start..]).map_or(bytes.len(), |i| line_start + i);
        let mut prefix = line_start;
        loop {
            while prefix < line_end && matches!(bytes[prefix], b' ' | b'\t') {
                prefix += 1;
            }
            if prefix < line_end && matches!(bytes[prefix], b'|' | b'+') {
                prefix += 1;
            } else {
                break;
            }
        }
        while prefix < line_end && matches!(bytes[prefix], b' ' | b'\t') {
            prefix += 1;
        }
        if text[prefix..line_end].starts_with("DETAIL:") {
            edits.push((line_start, line_end));
        }
        if line_end == bytes.len() {
            break;
        }
        line_start = line_end + 1;
    }
    edits
}

fn drop_detail_lines(text: &str) -> Cow<'_, str> {
    splice_edits(text, &drop_detail_lines_edits(text), "")
}

/// The first index of `[line_start, line_end]`'s trailing Python-whitespace
/// run: everything from it to the line's end is `\s`, so a `\s*` that
/// starts at or after it reaches the `$` (the newline or end of text) and
/// the closing-quote lookahead alternative succeeds. `line_end` itself
/// when the line has no trailing whitespace.
fn trailing_ws_start(text: &str, line_start: usize, line_end: usize) -> usize {
    let mut start = line_end;
    for (i, c) in text[line_start..line_end].char_indices().rev() {
        if is_python_space(c) {
            start = line_start + i;
        } else {
            break;
        }
    }
    start
}

/// If `bytes[pos..]` begins a repr-escaped PostgreSQL `DETAIL:` marker
/// (`(?:\\r)?\\n(?:[ \t]*[|+][ \t]*)*[ \t]*DETAIL:`, equivalently
/// `(?:\\r)?\\n[ \t|+]*DETAIL:`), return the byte offset immediately after
/// `DETAIL:`.
///
/// Shared by [`drop_detail_escaped_edits`] and [`mask_uri_userinfo_edits`] so
/// both passes recognize the exact same ExceptionGroup gutter grammar:
/// `traceback`'s grouped exceptions indent every sub-exception line with
/// repeated `| ` markers (and `+` on the group's own header/separator lines),
/// so a repr-flattened DETAIL run reads `...\\n    +   | DETAIL: row-848`.
fn escaped_detail_prefix_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = if bytes[pos..].starts_with(b"\\r\\n") {
        pos + 4
    } else if bytes[pos..].starts_with(b"\\n") {
        pos + 2
    } else {
        return None;
    };
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'|' | b'+') {
        i += 1;
    }
    bytes[i..]
        .starts_with(b"DETAIL:")
        .then_some(i + b"DETAIL:".len())
}

/// Drop the `repr()`-flattened DETAIL runs: from a literal `\n` (or
/// `\r\n`) separator, through the ExceptionGroup gutter run and the
/// literal `DETAIL:`, up to — not including — the first position where the
/// chain's
/// lookahead succeeds: another escaped separator, or the repr tail (a
/// quote, then the run of `)`/`]` closers `repr()` ends with — `')` plain,
/// `')])` inside an ExceptionGroup's list — with only whitespace to the
/// end of the line), or — the FAIL-CLOSED leg —
/// the end of the line itself. The run cannot cross a real newline (`.`
/// does not match one), so a run with no delimiter at all scrubs through
/// end of line: a delimiter miss must delete more text, never less of the
/// secret (the consumer chain's own stated policy). Byte-identical to
/// `re.compile(r"(?:\\r)?\\n(?:[ \t]*[|+][ \t]*)*[ \t]*DETAIL:.*?(?=(?:\\r)?\\n|['\"][)\]]*\s*$|$)",
/// re.MULTILINE).sub("", text)` — the gutter run is `drop_detail_lines`'s
/// own prefix, so one grouped-exception rendering scrubs identically in
/// both spellings.
///
/// The lazy run stops at the FIRST lookahead hit; it cannot cross the
/// line's real newline. `$` in MULTILINE matches before a real newline
/// and at end of text, and `\s*` inside the closing alternative cannot
/// cross a real newline either without landing on another `$` position —
/// both reduce to "everything between the closer run and the line's real
/// newline is whitespace", the form the scan checks. Alternatives are
/// tried at every position in the chain's order (escaped separator, then
/// closer run, then line end), which is the lazy-quantifier contract.
///
/// Linear in the input — the contract this pass's needle loop owes the
/// scrub API, and the war story behind the line-state memo below. The
/// terminator scan needs three per-LINE values: the line's end (the run
/// cannot cross it), its start, and its trailing-whitespace run's start
/// (the quote lookahead's `\s*$` reach). The naive spelling recomputed all
/// three per needle — but the needles are not per-line: a flattened
/// traceback line can carry thousands of `\nDETAIL:` needles, and on that
/// one-line shape each recomputation is a full-line scan (the `memchr`
/// runs to the text's end, the `memrchr` to its start: quadratic, ~480ms
/// without memoization on 704KB of chained needles where the chain's own lazy scan
/// takes ~11ms) while a long trailing-whitespace run adds a per-needle
/// backward walk over the same M chars (K·M). Byte-identity hid the whole
/// cliff — the differential suite was green throughout — which on a scrub
/// API is the worst kind of bug: nothing fails, the attacker-shaped log
/// line just stops being answerable.
///
/// The memo is exact, not approximate, so match semantics are untouched:
/// needles arrive sorted, and a needle that passes the `DETAIL:` check
/// owns a needle/spaces/`DETAIL:` region holding no other needle's
/// backslash, so content positions strictly increase — a memoized
/// `line_end` (the first `\n` at or after an earlier content position in
/// the same line) is therefore also the first `\n` at or after any later
/// content position still inside it, and reusing `(line_start, line_end,
/// ws_start)` while `content <= line_end` yields exactly the values the
/// per-needle recomputation would produce. Recompute windows —
/// `[prev_line_end, content)` for the start, `[content, line_end)` for
/// the end — tile the text disjointly, so every byte of line state is
/// scanned O(1) times total: the chain's own linearity class, pinned by
/// the parity suite's needle-chain lane and its timing cell.
fn drop_detail_escaped_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    // The line state every needle's terminator scan consults, carried
    // across the needle run instead of recomputed per needle: the
    // (line_start, line_end) of the line holding the last needle's
    // content, and that line's trailing-ws start once a quote candidate
    // has first needed it. Valid to reuse while the current needle's
    // content lies inside the memoized line (see the doc above for why
    // that reuse is exact); reset per line crossing, the ws memo with it.
    let mut line: Option<(usize, usize)> = None;
    let mut ws_memo: Option<usize> = None;
    for nl in memmem::find_iter(text.as_bytes(), b"\\n") {
        // `nl` is the backslash of a literal `\n`. A literal `\r` directly
        // before it is consumed too: the chain's earliest-start preference
        // makes the match begin at the `\r` whenever the pair is there.
        let start = if nl >= 2 && &bytes[nl - 2..nl] == b"\\r" {
            nl - 2
        } else {
            nl
        };
        if start < cursor {
            continue;
        }
        let Some(content) = escaped_detail_prefix_end(bytes, start) else {
            continue;
        };
        // The lazy run stops at the first lookahead hit; it cannot cross
        // the line's real newline. Same line as the memo (content inside
        // the memoized line): reuse. A later line (content past the
        // memoized end — a real `\n` was crossed): recompute, with the
        // backward start-scan bounded by the newline the memo already
        // proved, so the recompute windows stay disjoint.
        let (line_start, line_end) = match line {
            Some(cached) if content <= cached.1 => cached,
            prev => {
                let line_end =
                    memchr(b'\n', &bytes[content..]).map_or(bytes.len(), |k| content + k);
                let line_start = match prev {
                    Some((_, prev_end)) => memrchr(b'\n', &bytes[prev_end + 1..content])
                        .map_or(prev_end + 1, |k| prev_end + k + 2),
                    None => memrchr(b'\n', &bytes[..content]).map_or(0, |k| k + 1),
                };
                ws_memo = None; // a new line's trailing-ws run is a new value
                line = Some((line_start, line_end));
                (line_start, line_end)
            }
        };
        let mut q = content;
        let mut terminator = None;
        while q <= line_end {
            // Alternative 1: an escaped separator begins here (`\n`, or
            // `\r\n` whose `\r` the lookahead's optional also accepts).
            if bytes.get(q..q + 2) == Some(b"\\n") || bytes.get(q..q + 4) == Some(b"\\r\\n") {
                terminator = Some(q);
                break;
            }
            // Alternative 2: a quote, then the `)`/`]` closer run a repr's
            // tail is made of (`')` plain, `')])` inside an ExceptionGroup's
            // list, one more `])` per nesting level), then whitespace only
            // up to the end of the line. The run is maximal: a shorter run
            // would put a `)`/`]` (not `\s`, not a `$` position) where the
            // alternative needs `\s*$` to start or hold, so backtracking
            // can never prefer one. When the run is there the without-run
            // path would need a closer char itself to be `\s`, so testing
            // past the run (when present) is the whole backtracking.
            if matches!(bytes.get(q), Some(b'\'') | Some(b'"')) {
                let mut after_closers = q + 1;
                while matches!(bytes.get(after_closers), Some(b')') | Some(b']')) {
                    after_closers += 1;
                }
                let ws_start =
                    *ws_memo.get_or_insert_with(|| trailing_ws_start(text, line_start, line_end));
                if after_closers >= ws_start {
                    terminator = Some(q);
                    break;
                }
            }
            // Alternative 3, the fail-closed leg: the end of the line
            // itself (`$`: before the real newline, or end of text — the
            // positions `q` reaches exactly, `.` not matching a newline
            // and `line_end` being a char boundary). A delimiter miss
            // scrubs through end of line; see the doc above.
            if q == line_end {
                terminator = Some(q);
                break;
            }
            q += text[q..].chars().next().map_or(1, char::len_utf8);
        }
        // The fail-closed leg makes the line end itself a terminator, so
        // the walk above cannot fall out empty (q advances by whole chars
        // and lands exactly on line_end); the `else` is kept loud anyway.
        let Some(q) = terminator else { continue };
        edits.push((start, q));
        cursor = q;
    }
    edits
}

fn drop_detail_escaped(text: &str) -> Cow<'_, str> {
    splice_edits(text, &drop_detail_escaped_edits(text), "")
}

// The composed-token seam.
//
// `scrub_secrets` emits a correlation token (`<head>~<digest>`) for every
// credential it redacts: the value that says which vendor row fired while the
// secret itself is gone. A token is therefore already the redacted form, and a
// value-masking lane that overwrites it destroys the correlation id the caller
// composed the two calls to keep. Every lane below applies one of the two rules
// in this block: drop a span that is exactly one token, or resume past a token
// a lane's narrower value class would otherwise cut through.

/// Drop the spans that are exactly one composed correlation token, leaving the
/// value verbatim. A span holding a token AND other material is never dropped:
/// the composite-container rule, `https://user:<token>@host` under
/// `uri_userinfo_full` and multi-pair cookie values included. In place, so a
/// span-heavy text pays no second allocation.
fn except_correlation_tokens(text: &str, mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.retain(|&(start, end)| !secret_impl::is_secret_correlation_token(&text[start..end]));
    spans
}

/// Whether `rest` is the canonical trailing punctuation a masked (`***`) or
/// preserved (correlation token) value may keep: one `,`/`;`, or one or more
/// `)`/`]`/`}` closers optionally followed by one `,`/`;`.
///
/// The conninfo value class runs to whitespace or `&`, so it would swallow that
/// punctuation from a repr or a comma-delimited record
/// (`dict(password=***)`, `access_token=***, next=1`) and re-emit a different
/// value on the next round. Anything else after the mask (`>`, a quote, a glued
/// payload such as `***,next=1`) is value content, so the whole run masks and
/// the pass fails closed.
fn is_canonical_value_suffix(rest: &[u8]) -> bool {
    match rest {
        // The plain `***` fixed point itself.
        [] => true,
        [b',' | b';'] => true,
        _ => {
            let closers = rest
                .iter()
                .take_while(|&&b| matches!(b, b')' | b']' | b'}'))
                .count();
            closers > 0
                && (rest.len() == closers
                    || (rest.len() == closers + 1 && matches!(rest[closers], b',' | b';')))
        }
    }
}

/// The index of the scheme run's first letter for a `://` anchor at `anchor`,
/// when that letter sits behind a Python `\b` word boundary: the backward
/// scheme run, the letter candidates inside it, and the boundary rule are
/// documented on [`mask_uri_userinfo_edits`]. Shared by both userinfo
/// scanners, so the password and full-userinfo modes cannot disagree about
/// which `://` is a scheme.
fn scheme_start(text: &str, bytes: &[u8], anchor: usize) -> Option<usize> {
    let mut run_start = anchor;
    while run_start > 0 && is_scheme_byte(bytes[run_start - 1]) {
        run_start -= 1;
    }
    (run_start..anchor).find(|&cand| {
        bytes[cand].is_ascii_alphabetic()
            && if cand == run_start {
                run_start == 0
                    || !text[..run_start]
                        .chars()
                        .next_back()
                        .is_some_and(is_python_word)
            } else {
                matches!(bytes[cand - 1], b'+' | b'-' | b'.')
            }
    })
}

/// The unconditional authority terminator set: the RFC 3986 §3.2 authority
/// terminators (`/`, `?`, `#`, and Python whitespace) plus the
/// RFC 3986-illegal unencoded userinfo framing characters (`"`, `<`, `>`,
/// `{`, `}`, `[`, `]`). An escaped `DETAIL:` marker is another conditional
/// boundary the authority scans carry.
///
/// Because they are RFC 3986-illegal inside userinfo, the fail-safe direction
/// is to leave such a password alone: `postgres://user:p[a]ss@host` ends the
/// authority at the `[` before any `@` and stays unmasked. Percent-encode the
/// character (`p%5Ba%5Dss`) as for a pre-colon delimiter. The alternative, not
/// stopping at a framing character, is what let `https://[::1]:8080` read as
/// a masked password.
fn is_authority_hard_terminator(c: char) -> bool {
    is_python_space(c) || matches!(c, '/' | '?' | '#' | '"' | '<' | '>' | '{' | '}' | '[' | ']')
}

/// The log/record delimiter set: the RFC 3986 `sub-delims` that separate the
/// fields of a query string, a semicolon-delimited log line, a comma-delimited
/// record, or a Python `repr`. They end an authority only before its first
/// `:`, so a password keeps every sub-delimiter
/// (`postgres://user:p&ss;w=d@host`) while a bare URL followed by a field
/// (`url=https://example.test&email=ada@example.test`) does not swallow the
/// next field's `@`.
///
/// Disclosed lexical boundary: an unencoded `&`/`;`/`,`/`'`/`(`/`)` in a
/// username or a bare authority token is read as a log delimiter. A real
/// credential carrying one before the `:` must percent-encode it (`%26`,
/// `%3B`, and so on).
///
/// After the first `:` only a narrower set ends the authority: a canonical
/// port followed immediately by `&`, `;`, or `,` and a `key=` field
/// ([`post_port_log_boundary`]). The full set above is deliberately not reused
/// there, so a password keeps `'`, `(`, and `)` and a single-quoted repr of a
/// ported URL still fails closed.
fn is_authority_log_delimiter(c: char) -> bool {
    matches!(c, '&' | ';' | ',' | '\'' | '(' | ')')
}

/// A byte of the host class `[A-Za-z0-9._-]`. The shared spelling, so the
/// ported-origin boundary below and the `url` rule's registered-name walk
/// classify a host byte the same way.
pub(crate) fn is_host_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// Whether `slice` reads as the host part of an authority: non-empty, every
/// byte a host byte, and at least one ASCII alphanumeric.
///
/// The alphanumeric requirement rejects punctuation-only runs (`.`, `-`, `._`)
/// that no host can be, while the class admits single-label names
/// (`localhost`, `pg_primary`), dotted names (`example.test`), IPv4 literals,
/// punycode, and a trailing-dot FQDN.
pub(crate) fn is_valid_host_prefix(slice: &[u8]) -> bool {
    !slice.is_empty()
        && slice.iter().all(|&b| is_host_byte(b))
        && slice.iter().any(u8::is_ascii_alphanumeric)
}

/// Whether `rest` begins with an ASCII field key immediately followed by `=`
/// (`[A-Za-z_][A-Za-z0-9_.-]*=`), with no whitespace skipped: the immediate
/// right context that makes a post-port `&`/`;`/`,` a `key=value` log field
/// rather than the next byte of a password. An empty value (`&a=`) and a
/// doubled `=` (`&op==1`) still qualify; an empty key (`&=`), a digit-led key
/// (`&1=2`), and an `@`-bearing run (`&ada@example.test`) do not.
fn starts_with_kv_key_eq(rest: &[u8]) -> bool {
    let Some((&first, body)) = rest.split_first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    for &b in body {
        if b == b'=' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
            return false;
        }
    }
    false
}

/// The offset of the log delimiter that ends a bare ported origin, or `None`
/// when the authority cannot be told apart from a password.
///
/// A `scheme://host:port` followed immediately by `&`, `;`, or `,` and a
/// `key=` field is a URL with a glued log field, not a credential, so the
/// caller must not let a userinfo scan swallow the field's `@`. Evaluated only
/// at the authority's FIRST `:`; a later colon or `@` never re-arms it. When
/// that first colon is not followed by this exact port-and-field shape, a
/// password carrying later `@` or `:` bytes keeps its whole mask
/// (`postgres://user:p@ss:word@host`).
///
/// `last_at_before_first_colon` is the last `@` before that colon, so an
/// email-shaped username does not have to look like a host: the host prefix
/// starts just after it (`user@contoso.com:8080&email=...`).
///
/// The canonical port is 1..=5 ASCII digits, no leading `0`, value
/// `1..=65_535`; `:0`, `:007`, `:08080`, `:65536`, and `:99999` therefore stay
/// password-shaped. Only `&`, `;`, and `,` count as the delimiter, and the
/// `key=` must start immediately after it. Reads the host run, at most five
/// port bytes, and the key prefix through [`starts_with_kv_key_eq`], allocates
/// nothing, and is strictly linear across the whole input:
/// `starts_with_kv_key_eq` runs at most once per `://` anchor (at its first
/// `:`) and consumes only `[A-Za-z0-9_.-]` before `=`, which cannot contain
/// `:` or `/`, so no `://` anchor can start inside a walked key and walks from
/// distinct anchors are disjoint.
///
/// The crate's other port predicate, `pii_impl::is_ascii_port`, accepts `0` and
/// leading zeros for the phone detector and is not reused: this rule must
/// reject those as non-canonical, and tightening the phone lane's helper would
/// change its classification.
fn post_port_log_boundary(
    bytes: &[u8],
    authority_start: usize,
    first_colon: usize,
    last_at_before_first_colon: Option<usize>,
) -> Option<usize> {
    let host_start = last_at_before_first_colon.map_or(authority_start, |at| at + 1);
    if !is_valid_host_prefix(bytes.get(host_start..first_colon)?) {
        return None;
    }
    let port_start = first_colon + 1;
    let mut end = port_start;
    let mut value = 0u32;
    while end - port_start < 5 {
        let Some(&digit) = bytes.get(end) else {
            break;
        };
        if !digit.is_ascii_digit() {
            break;
        }
        value = value * 10 + u32::from(digit - b'0');
        end += 1;
    }
    if end == port_start {
        return None;
    }
    if bytes[port_start] == b'0' || value > 65_535 {
        return None;
    }
    if !matches!(bytes.get(end), Some(b'&' | b';' | b',')) {
        return None;
    }
    starts_with_kv_key_eq(&bytes[end + 1..]).then_some(end)
}

/// The start of an authority-inline repr-escaped PostgreSQL `DETAIL:` marker
/// at `pos`, or `None`: the marker [`escaped_detail_prefix_end`] recognizes
/// (`(?:\\r)?\\n[ \t|+]*DETAIL:`), reached from a blank authority scan. Shared
/// by both userinfo scanners and the escaped `pg_detail_lines` segmenter so
/// the three recognize one gutter grammar. The `\r\n` leg is tested first, so
/// the `\n` half of a `\r\n` pair is never taken for a second marker start.
fn escaped_detail_start(bytes: &[u8], pos: usize, authority_start: usize) -> Option<usize> {
    let starts_marker = bytes[pos..].starts_with(b"\\r\\n")
        || (bytes[pos..].starts_with(b"\\n")
            && !(pos >= authority_start + 2 && &bytes[pos - 2..pos] == b"\\r"));
    (starts_marker && escaped_detail_prefix_end(bytes, pos).is_some()).then_some(pos)
}

/// Mask the password of `scheme://user:password@host` shapes: the scheme
/// run ending at a `://` (its first char a letter behind a word boundary —
/// a boundary the run's own `+`/`-`/`.` chars also create), the username
/// up to the first `:` or hard terminator or log delimiter (`@` is allowed so
/// email-shaped usernames such as `user@contoso.com:pass@host` mask cleanly),
/// and the password up to the **last** `@` within the authority component
/// (before a hard terminator or EOF, per RFC 3986 §3.2.1; empty usernames are
/// masked and empty passwords are left alone).
///
/// The two delimiter tiers are [`is_authority_hard_terminator`] (unconditional)
/// and [`is_authority_log_delimiter`] (before the first `:` only). The
/// username scan stops at either; the password scan stops only at a hard
/// terminator, so every RFC 3986 sub-delimiter and an unencoded `@` stay
/// inside a password and the lexical boundaries documented on the module
/// apply. The escaped-DETAIL boundary below and [`post_port_log_boundary`] are
/// the conditional ones: the former truncates the mask, while the latter emits
/// no edit at all for a bare ported origin followed by a glued `key=` log
/// field, so the field's `@` survives for the contact-email pass.
///
/// Escaped-DETAIL boundary: if an authority-inline repr-escaped PostgreSQL
/// `DETAIL:` marker (the exact prefix [`escaped_detail_prefix_end`] recognizes
/// for `pg_detail_lines`) appears before a hard terminator, the
/// earliest marker start becomes an unconditional fail-closed boundary and
/// `[colon + 1 .. detail_start]` masks to `***`, leaving the escaped `DETAIL:`
/// run intact for `pg_detail_lines` to drop without leaking either the
/// password or the DETAIL tail.
///
/// Strictly linear in the input: every `://` anchor carries `/` (which
/// terminates both the username and authority scans) and `:` (which
/// terminates both the backward scheme scan and the forward username scan),
/// both delimiter predicates are per-character tests,
/// [`post_port_log_boundary`] runs at most once per anchor at its first `:`
/// and its [`starts_with_kv_key_eq`] walk only consumes `[A-Za-z0-9_.-]`
/// (which cannot contain `:` or `/`, so walks from distinct `://` anchors are
/// disjoint), and
/// [`escaped_detail_prefix_end`] inspects each `[ \t|+]*` run at most once
/// (`\` is not in `[ \t|+]`, and a `\n` immediately preceded by `\r` inside
/// `[auth_start..]` was already tested from that `\r`). Walks at adjacent
/// anchors can re-read the intervening scheme run, but that overlap is only a
/// constant factor; the walks otherwise tile `text`. Each byte is therefore
/// visited a constant number of times even on adversarial inputs such as
/// `"a://u:" * K + "p" * M`, `"a://u:" + "@" * N`, `"a://u:\\n" + "|" * N`,
/// or `"url=https://x:8080&" + "k" * N + "@example.test"`.
fn mask_uri_userinfo_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for anchor in memmem::find_iter(bytes, b"://") {
        if anchor < cursor || scheme_start(text, bytes, anchor).is_none() {
            continue;
        }
        // Username: up to the first `:` (the separator the mask needs), a
        // hard terminator, or a log delimiter; empty is a real shape and `@`
        // is permitted so email-shaped usernames
        // (`user@contoso.com:pass@host`) redact cleanly without crossing into
        // a path, query, fragment, or the next log field.
        let mut colon = None;
        let mut last_at_before_colon = None;
        for (idx, c) in text[anchor + 3..].char_indices() {
            if c == ':' {
                colon = Some(anchor + 3 + idx);
                break;
            }
            if c == '@' {
                last_at_before_colon = Some(anchor + 3 + idx);
            }
            if is_authority_hard_terminator(c) || is_authority_log_delimiter(c) {
                break;
            }
        }
        let Some(colon) = colon else {
            continue;
        };
        // Authority after `:`: scan forward once to the end of the authority
        // component (a hard terminator or EOF). Log delimiters stay password
        // content here, so every RFC 3986 sub-delimiter and an unencoded `@`
        // redact whole. Track both the last `@` (RFC 3986 §3.2.1) and the
        // earliest repr-escaped `DETAIL:` marker (sharing
        // `escaped_detail_prefix_end` with `drop_detail_escaped_edits`). An
        // authority-inline escaped `DETAIL:` marker stops the scan and fails
        // closed unconditionally at `detail_start`, masking
        // `[colon + 1 .. detail_start]` to `***` while leaving the marker
        // intact for `pg_detail_lines`. Require at least one char before the
        // edit end so empty passwords (`user:@host`, `user:\nDETAIL:...`) stay
        // untouched.
        let auth_start = colon + 1;
        let mut last_at = None;
        let mut detail_start = None;
        for (idx, c) in text[auth_start..].char_indices() {
            if is_authority_hard_terminator(c) {
                break;
            }
            let pos = auth_start + idx;
            if c == '\\'
                && let Some(start) = escaped_detail_start(bytes, pos, auth_start)
            {
                detail_start = Some(start);
                break;
            }
            if c == '@' {
                last_at = Some(pos);
            }
        }
        // A bare ported origin (`scheme://host:port&field=...`) ends at the
        // glued log field instead of masking through it, so the field's `@`
        // stays for the contact-email pass. `DETAIL:` keeps precedence, and the
        // predicate is evaluated once, at the first colon.
        if detail_start.is_none()
            && let Some(at) = last_at
            && post_port_log_boundary(bytes, anchor + 3, colon, last_at_before_colon)
                .is_some_and(|delimiter| delimiter < at)
        {
            continue;
        }
        let end = detail_start.or(last_at);
        let Some(end) = end.filter(|&end| end > auth_start) else {
            continue;
        };
        // The password only: the `:` and following `@` (or escaped DETAIL
        // boundary) stay verbatim.
        edits.push((auth_start, end));
        cursor = end + 1;
    }
    except_correlation_tokens(text, edits)
}

fn mask_uri_userinfo(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_uri_userinfo_edits(text), "***")
}

/// True when `[start, end)` holds a userinfo byte that is not the `:`
/// separator: a non-empty username or password. A colon-only userinfo
/// (`https://:@host`) carries no credential bytes. Byte-safe on UTF-8: `:`
/// (0x3A) never appears inside a multi-byte sequence.
fn has_credential_byte(bytes: &[u8], start: usize, end: usize) -> bool {
    bytes[start..end].iter().any(|&b| b != b':')
}

/// The forward scan of one authority component, from just past `://` to the
/// first hard terminator, the first log delimiter before the first `:`, or an
/// escaped `DETAIL:` marker (or EOF). Shared by the full-userinfo and
/// passwordless-userinfo scanners so they cannot disagree about where an
/// authority ends or which marker truncates it. The plain password scanner
/// keeps its own username walk, and the fused
/// password + passwordless stage unions the plain and passwordless spans.
///
/// When [`post_port_log_boundary`] recognizes a bare ported origin followed by
/// a glued `key=` field, `last_at` moves back to the last `@` before the first
/// `:`, so the recorded userinfo ends at the absorbed username and the field's
/// `@` never anchors the widest modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AuthorityScan {
    authority_start: usize,
    first_colon: Option<usize>,
    last_at: Option<usize>,
    detail_start: Option<usize>,
}

fn scan_authority(text: &str, bytes: &[u8], authority_start: usize) -> AuthorityScan {
    let mut first_colon = None;
    let mut last_at = None;
    let mut last_at_before_first_colon = None;
    let mut detail_start = None;
    for (idx, c) in text[authority_start..].char_indices() {
        if is_authority_hard_terminator(c)
            || (first_colon.is_none() && is_authority_log_delimiter(c))
        {
            break;
        }
        let pos = authority_start + idx;
        if c == '\\'
            && let Some(start) = escaped_detail_start(bytes, pos, authority_start)
        {
            detail_start = Some(start);
            break;
        }
        match c {
            '@' => {
                last_at = Some(pos);
                if first_colon.is_none() {
                    last_at_before_first_colon = Some(pos);
                }
            }
            ':' if first_colon.is_none() => first_colon = Some(pos),
            _ => {}
        }
    }
    if detail_start.is_none()
        && let (Some(colon), Some(at)) = (first_colon, last_at)
        && post_port_log_boundary(bytes, authority_start, colon, last_at_before_first_colon)
            .is_some_and(|delimiter| delimiter < at)
    {
        last_at = last_at_before_first_colon;
    }
    AuthorityScan {
        authority_start,
        first_colon,
        last_at,
        detail_start,
    }
}

/// Mask the WHOLE userinfo of `scheme://userinfo@host` shapes to
/// `scheme://***@host` — `uri_userinfo`'s widest mode, covering the
/// passwordless `scheme://token@host` authority `uri_userinfo` leaves alone.
///
/// One authority scan per `://` anchor (sharing [`scheme_start`] and
/// [`escaped_detail_start`] with [`mask_uri_userinfo_edits`]) tracks the last
/// `@` (RFC 3986 §3.2.1: the userinfo ends at the last `@` before a hard
/// terminator or EOF), the first `:`, and the earliest authority-inline
/// escaped `DETAIL:` marker. A bare ported origin whose glued `key=` field is
/// recognized by [`post_port_log_boundary`] records no trailing `@` as
/// userinfo (`https://example.test:8080&email=...` stays untouched, while
/// `https://token@host:8080&email=...` masks only `token`). Without a marker
/// the edit covers
/// `[authority_start, last_at)` and fires only when that span holds a real
/// userinfo byte — not an empty (`https://@host`) or colon-only
/// (`https://:@host`) one — so a `host:port` authority with no `@` is never
/// mistaken for userinfo.
///
/// `detail_start` is NOT an independent match anchor: it exists to fail
/// closed, so it truncates the edit there only when a real candidate was
/// already seen — an `@` with a non-empty userinfo, or (with no `@`) a `:`
/// whose username or password has bytes. `https://u:p@ss\nDETAIL:`,
/// `postgres://user:secret\nDETAIL:` and `https://token@h\nDETAIL:` therefore
/// mask through the marker, while `https://example.com\nDETAIL:`,
/// `https://@host\nDETAIL:` and `https://:\nDETAIL:` stay untouched.
/// Truncating at the marker (not at `last_at`) is the fail-closed direction:
/// text after an `@` may be the tail of a password carrying an unencoded `@`,
/// so a marker never leaves less masked than the plain mask would.
///
/// Strictly linear in the input, by [`mask_uri_userinfo_edits`]'s argument:
/// every forward authority scan stops at the next hard terminator, the first
/// log delimiter before the first `:`, or EOF, and
/// [`escaped_detail_prefix_end`] inspects each gutter run at most once. The
/// credential-byte check re-reads only the matched userinfo span, adding one
/// bounded walk rather than a new complexity class.
fn mask_uri_userinfo_full_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for anchor in memmem::find_iter(bytes, b"://") {
        if anchor < cursor || scheme_start(text, bytes, anchor).is_none() {
            continue;
        }
        let scan = scan_authority(text, bytes, anchor + 3);
        let (end, eligible) = match (scan.detail_start, scan.last_at) {
            (Some(detail), Some(at)) => (
                detail,
                at > scan.authority_start && has_credential_byte(bytes, scan.authority_start, at),
            ),
            (Some(detail), None) => (
                detail,
                scan.first_colon.is_some()
                    && has_credential_byte(bytes, scan.authority_start, detail),
            ),
            (None, Some(at)) => (
                at,
                at > scan.authority_start && has_credential_byte(bytes, scan.authority_start, at),
            ),
            (None, None) => continue,
        };
        if !eligible {
            continue;
        }
        edits.push((scan.authority_start, end));
        cursor = end;
    }
    except_correlation_tokens(text, edits)
}

fn mask_uri_userinfo_full(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_uri_userinfo_full_edits(text), "***")
}

/// Mask the passwordless `scheme://token@host` authority to
/// `scheme://***@host`: the opt-in `uri_userinfo_passwordless` lane, which
/// closes the one hole `uri_userinfo` leaves: a bare token in the authority
/// carries no `:` for the password rule to anchor on.
///
/// One authority scan per `://` anchor (shared with the full mask through
/// [`scan_authority`]) fires iff the userinfo-ending `@` sits past the
/// authority start AND no `:` precedes it in the authority. That second
/// condition is what keeps every `user:password@host` shape out of this lane:
/// `scheme://user:pass@host`, `scheme://u:p@ss@host`,
/// `scheme://user@contoso.com:pass@host`, and `https://:@host` all carry a
/// colon before their userinfo-ending `@`, so the password
/// rule owns them and this one adds nothing. `https://@host` has no userinfo
/// byte at all. A bare ported origin with a glued `key=` field
/// ([`post_port_log_boundary`]) records the last `@` before that first colon,
/// so `https://token@host:8080&email=...` masks `token` instead of skipping
/// the lane on the field's later `@`. The mask runs to `detail_start` when an
/// escaped `DETAIL:` marker truncates the authority (the fail-closed
/// direction), otherwise to the `@` itself, so the `@` and host stay verbatim.
fn mask_uri_userinfo_passwordless_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for anchor in memmem::find_iter(bytes, b"://") {
        if anchor < cursor || scheme_start(text, bytes, anchor).is_none() {
            continue;
        }
        let scan = scan_authority(text, bytes, anchor + 3);
        let Some(at) = scan.last_at else { continue };
        if at <= scan.authority_start || scan.first_colon.is_some_and(|colon| colon < at) {
            continue;
        }
        let end = scan.detail_start.unwrap_or(at);
        edits.push((scan.authority_start, end));
        cursor = end;
    }
    except_correlation_tokens(text, edits)
}

fn mask_uri_userinfo_passwordless(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_uri_userinfo_passwordless_edits(text), "***")
}

/// The fused `uri_userinfo` + `uri_userinfo_passwordless` pass: both scanners
/// run over the input independently and their spans are unioned before the one
/// splice, so a selection naming both masks a password and a passwordless
/// token in one chain stage. The two scanners stay the byte-pinned standalone
/// contracts (the plain password scanner's username scan deliberately does not
/// share [`scan_authority`]), which is why this pass unions their spans rather
/// than deriving both from one scan.
fn mask_uri_userinfo_with_passwordless(text: &str) -> Cow<'_, str> {
    let password = mask_uri_userinfo_edits(text);
    let token = mask_uri_userinfo_passwordless_edits(text);
    match (password.is_empty(), token.is_empty()) {
        (true, true) => Cow::Borrowed(text),
        (false, true) => splice_edits(text, &password, "***"),
        (true, false) => splice_edits(text, &token, "***"),
        (false, false) => {
            let merged = merge_overlapping_spans(&[&password, &token]);
            splice_edits(text, &merged, "***")
        }
    }
}

// --- the protocol rules ---------------------------------------------------
//
// The protocol grammars cover credential shapes that ride structured protocol
// text rather than a `name=value` pair: HTTP authorization and API-key headers,
// HTTP `Cookie`/`Set-Cookie` headers, OAuth token parameters, bare JWS tokens,
// and presigned-URL signatures. Each is one left-to-right scan, and each preserves
// the non-secret frame (header name, scheme, key, delimiter) verbatim while
// replacing only the value with `***`, so a masked log line still says which
// credential to rotate.

/// The `[A-Za-z0-9_]` left-anchor class the protocol rules spell: a
/// candidate may not start in the middle of an identifier.
fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Start of an [`AUTH_HEADER_SCHEMES`] word ending at `region_end` inside
/// `text[region_start..region_end]`, using the same CPython-IGNORECASE folds
/// as the legacy scheme parser. The scheme must start at `region_start` or
/// behind a non-word, non-hyphen separator, so a longer word cannot be
/// mistaken for a scheme suffix.
fn auth_header_scheme_suffix_start(
    text: &str,
    region_start: usize,
    region_end: usize,
) -> Option<usize> {
    let bytes = text.as_bytes();
    AUTH_HEADER_SCHEMES.iter().find_map(|scheme| {
        let scheme_start = ends_with_re_ci(text, region_end, scheme.as_bytes())?;
        if scheme_start < region_start {
            return None;
        }
        (scheme_start == region_start
            || (!is_ascii_word_byte(bytes[scheme_start - 1]) && bytes[scheme_start - 1] != b'-'))
            .then_some(scheme_start)
    })
}

/// `[ \t]*` forward: the horizontal whitespace these grammars allow
/// (never a newline, so no arm crosses a line).
fn skip_hspace(bytes: &[u8], mut i: usize) -> usize {
    while matches!(bytes.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    i
}

/// The quote class at a key or value boundary: a plain `"`/`'` or a singly
/// escaped `\"`/`\'` (the JSON/repr spellings).
///
/// In `bare_bearer`, matching opening and closing frames widens post-quote
/// boundary acceptance to enclosing outer quotes (`'"Bearer token"'`,
/// `"\"Bearer token\""`) and distinguishes framed padded tokens from unframed
/// KV pairs (`"Bearer dG9rZW4=" next` vs `Bearer dG9rZW4=" next`); a matching
/// opening frame is not a precondition for closing at ordinary clean
/// boundaries (such as `{"msg": "failed Bearer dG9rZW4="}`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum QuoteFrame {
    Plain(u8),
    Escaped(u8),
}

/// Whether `pos` is preceded (down to `floor`) by an odd run of `\` bytes.
fn has_odd_preceding_backslashes_since(bytes: &[u8], pos: usize, floor: usize) -> bool {
    let mut count = 0usize;
    let mut i = pos;
    while i > floor && bytes[i - 1] == b'\\' {
        count += 1;
        i -= 1;
    }
    count % 2 == 1
}

/// The quote frame starting at `index` with the bytes it spans: a plain
/// `"`/`'` (length 1) or a singly escaped `\"`/`\'` (length 2). A
/// double-escaped `\\"` returns `None`.
fn quote_frame_at(bytes: &[u8], index: usize) -> Option<(QuoteFrame, usize)> {
    match bytes.get(index) {
        Some(&quote) if matches!(quote, b'"' | b'\'') => Some((QuoteFrame::Plain(quote), 1)),
        Some(b'\\') if matches!(bytes.get(index + 1), Some(b'"' | b'\'')) => {
            Some((QuoteFrame::Escaped(bytes[index + 1]), 2))
        }
        _ => None,
    }
}

/// The quote frame ending at `at` (bounded below by `floor`) with the bytes it
/// spans: `Plain` (length 1) when an even number of backslashes precede the
/// quote (including `\\"`), or `Escaped` (length 2) when an odd number of
/// backslashes precede it (such as `\"` or `\\\"`).
fn quote_frame_before(bytes: &[u8], at: usize, floor: usize) -> Option<(QuoteFrame, usize)> {
    if at <= floor {
        return None;
    }
    let quote = bytes[at - 1];
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    if has_odd_preceding_backslashes_since(bytes, at - 1, floor) {
        Some((QuoteFrame::Escaped(quote), 2))
    } else {
        Some((QuoteFrame::Plain(quote), 1))
    }
}

/// An optional quote frame `(?:\\?["'])?` after a key or separator: the
/// index past it. The JSON/repr spellings put the key or value in quotes,
/// and an escaped repr puts a literal backslash in front of them.
fn skip_quote_frame(bytes: &[u8], i: usize) -> usize {
    quote_frame_at(bytes, i).map_or(i, |(_, len)| i + len)
}

/// The quote frame backwards, bounded by `floor` (the scan cursor): the
/// index of the key's last byte.
fn skip_quote_frame_back(bytes: &[u8], at: usize, floor: usize) -> usize {
    quote_frame_before(bytes, at, floor).map_or(at, |(_, len)| at - len)
}

/// The quote that wraps a whole header before its name, unless the name
/// already has its own closing quote (the JSON/repr key frame).
fn wrapper_quote_frame(
    bytes: &[u8],
    name_start: usize,
    key_had_closing_quote: bool,
) -> Option<QuoteFrame> {
    if key_had_closing_quote {
        return None;
    }
    let (frame, len) = quote_frame_before(bytes, name_start, 0)?;
    (name_start == len || !is_ascii_word_byte(bytes[name_start - len - 1])).then_some(frame)
}

/// The `Authorization` value class: everything up to whitespace or the
/// structural punctuation that ends a header value.
fn is_auth_value_byte(c: char) -> bool {
    !(is_python_space(c) || matches!(c, ',' | ';' | '"' | '\'' | '\\'))
}

/// The OAuth token value class: as [`is_auth_value_byte`], plus `&` (the
/// query-string separator that would otherwise be swallowed as token
/// material). Backslashes are escapes, not delimiters — see
/// [`oauth_value_span`].
fn is_oauth_value_byte(c: char) -> bool {
    is_auth_value_byte(c) && c != '&'
}

/// The span of a non-empty value run at `i`, or `None` when the class does
/// not accept the first char (an empty value is not a mask).
fn value_end(text: &str, i: usize, accepts: fn(char) -> bool) -> Option<(usize, usize)> {
    let start = i;
    let mut end = i;
    while let Some(c) = text[end..].chars().next() {
        if !accepts(c) {
            break;
        }
        end += c.len_utf8();
    }
    (end > start).then_some((start, end))
}

/// The three schemes an `Authorization` header may carry, and the heads a
/// standalone credential may open with. Behind the header name the scheme
/// alone is enough; standalone, ordinary prose ("token revocation",
/// "bearer of bad news") is the common case, so the value must also clear
/// [`BARE_AUTH_MIN_VALUE_BYTES`] and carry an ASCII digit.
const AUTH_SCHEMES: [&[u8]; 3] = [b"Bearer", b"Token", b"Basic"];

/// The shortest value a bare `<scheme> <value>` run may mask: a real
/// credential is long and carries a digit, while the words that follow a
/// scheme word in prose are neither.
const BARE_AUTH_MIN_VALUE_BYTES: usize = 16;

/// The header spellings the auth-header family frames, longest first. Shared
/// by [`auth_header_value`] and every delimiter-driven auth lane, so those
/// lanes cannot disagree about which names are credentials.
/// `proxy_authorization` is the flattened dump's underscore spelling of
/// `Proxy-Authorization`; its last 13 bytes are `authorization`, so the
/// longest-first order is what keeps the full name the one that matches.
/// Never `WWW-Authenticate`, `Proxy-Authenticate`, or `Authentication-Info`:
/// those carry a challenge or metadata, not a caller's credential.
const AUTH_HEADER_NAMES: [&str; 3] = [
    "proxy-authorization",
    "proxy_authorization",
    "authorization",
];

/// The left-boundary rule a header spelling keeps.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderBoundary {
    /// Not preceded by an ASCII word byte (`[A-Za-z0-9_]`), except for
    /// repr/JSON-escaped line breaks and tabs (`\n`, `\r`, `\t` with odd
    /// backslash parity) in flattened dumps. The historical `Authorization:`
    /// arm keeps this rule so `-`-prefixed `Proxy-Authorization:` and
    /// `X-Authorization:` suffix spellings still mask alongside escaped-dump
    /// headers.
    WordByte,
    /// The shared header-name rule ([`header_left_boundary_ok`]): a preceding
    /// `-` also means the candidate is the tail of a longer name, so
    /// `x-proxy-authorization=` never claims a header frame.
    HeaderName,
}

impl HeaderBoundary {
    fn admits(self, bytes: &[u8], name_start: usize) -> bool {
        match self {
            HeaderBoundary::WordByte => {
                if name_start == 0 {
                    return true;
                }
                let prev = bytes[name_start - 1];
                if !is_ascii_word_byte(prev) {
                    return true;
                }
                matches!(prev, b'n' | b'r' | b't')
                    && has_odd_preceding_backslashes(bytes, name_start - 1)
            }
            HeaderBoundary::HeaderName => header_left_boundary_ok(bytes, name_start),
        }
    }
}

/// Parsed components of one legacy `auth_headers` frame before the scheme:
/// header name delimiter, quoting flag, the raw value-frame start (before an
/// optional quote frame), and the start after that quote frame.
#[derive(Clone, Copy)]
struct LegacyHeaderFrame {
    delimiter: u8,
    value_is_quoted: bool,
    value_raw_start: usize,
    value_frame_start: usize,
}

/// Parsed components of one owner-valid legacy `auth_headers` frame: header
/// name, delimiter, quoting flag, scheme start (the value-frame boundary), and
/// the first byte of the credential value.
struct LegacyHeaderSchemeFrame {
    delimiter: u8,
    value_is_quoted: bool,
    value_frame_start: usize,
    val_start: usize,
}

/// Parse one legacy `auth_headers` frame prefix at `pos`: one of `names`
/// (CPython-IGNORECASE) behind `boundary`, optional quote frame, `[ \t]*`, one
/// of `delimiters`, `[ \t]*`, and an optional quote frame.
fn legacy_header_frame(
    text: &str,
    pos: usize,
    names: &[&str],
    delimiters: &[u8],
    boundary: Option<HeaderBoundary>,
) -> Option<LegacyHeaderFrame> {
    let bytes = text.as_bytes();
    let name_end = names
        .iter()
        .find_map(|name| starts_with_re_ci(text, pos, name.as_bytes()))?;
    if let Some(boundary) = boundary
        && !boundary.admits(bytes, pos)
    {
        return None;
    }
    let mut i = skip_quote_frame(bytes, name_end);
    let key_had_closing_quote = i != name_end;
    i = skip_hspace(bytes, i);
    let delimiter = *bytes.get(i)?;
    if !delimiters.contains(&delimiter) {
        return None;
    }
    let value_raw_start = skip_hspace(bytes, i + 1);
    let value_is_quoted = quote_frame_at(bytes, value_raw_start).is_some()
        || wrapper_quote_frame(bytes, pos, key_had_closing_quote).is_some();
    let value_frame_start = skip_quote_frame(bytes, value_raw_start);
    Some(LegacyHeaderFrame {
        delimiter,
        value_is_quoted,
        value_raw_start,
        value_frame_start,
    })
}

/// Parse one owner-valid legacy auth-header frame at `pos`: the single source
/// of truth shared by the auth-header value scanner, the legacy anchor
/// recognizer, and both nested empty-header walks. Three mutually disjoint
/// arms: `Authorization:` behind the historical word-byte boundary,
/// `proxy_authorization:` behind the shared header-name boundary, and any
/// shared auth name behind `=` behind the shared header-name boundary.
fn legacy_auth_header_frame(
    text: &str,
    pos: usize,
    check_boundary: bool,
) -> Option<LegacyHeaderFrame> {
    let word_boundary = check_boundary.then_some(HeaderBoundary::WordByte);
    let header_boundary = check_boundary.then_some(HeaderBoundary::HeaderName);
    legacy_header_frame(text, pos, &["authorization"], b":", word_boundary)
        .or_else(|| legacy_header_frame(text, pos, &["proxy_authorization"], b":", header_boundary))
        .or_else(|| legacy_header_frame(text, pos, &AUTH_HEADER_NAMES, b"=", header_boundary))
}

/// Match the legacy scheme at a parsed header frame, without validating the
/// credential value's first byte.
fn legacy_header_scheme_frame_parts(
    text: &str,
    header: LegacyHeaderFrame,
) -> Option<LegacyHeaderSchemeFrame> {
    let bytes = text.as_bytes();
    let scheme_end = AUTH_SCHEMES
        .iter()
        .find_map(|scheme| starts_with_re_ci(text, header.value_frame_start, scheme))?;
    if !matches!(bytes.get(scheme_end), Some(b' ' | b'\t')) {
        return None;
    }
    let val_start = skip_hspace(bytes, scheme_end);
    Some(LegacyHeaderSchemeFrame {
        delimiter: header.delimiter,
        value_is_quoted: header.value_is_quoted,
        value_frame_start: header.value_frame_start,
        val_start,
    })
}

/// Validate one owner-valid legacy `auth_headers` frame at `pos`: one of
/// `names` (CPython-IGNORECASE) behind `boundary`, optional quote frame,
/// `[ \t]*`, one of `delimiters`, `[ \t]*`, optional quote frame, one of
/// [`AUTH_SCHEMES`], `[ \t]+`, and a non-empty [`is_auth_value_byte`] run
/// (rejecting an unquoted `=` frame whose value starts at `&`). Shared by
/// the legacy anchor recognizer so it cannot drift from the frame spelling.
fn legacy_header_scheme_frame(
    text: &str,
    header: LegacyHeaderFrame,
) -> Option<LegacyHeaderSchemeFrame> {
    let frame = legacy_header_scheme_frame_parts(text, header)?;
    let first = text[frame.val_start..].chars().next()?;
    if !is_auth_value_byte(first)
        || (frame.delimiter == b'=' && !frame.value_is_quoted && first == '&')
    {
        return None;
    }
    Some(frame)
}

/// The value-frame start (scheme offset) of one owner-valid legacy auth-header
/// frame at `pos`, or `None`. Pass `boundary: None` when the caller has already
/// validated the anchor's left boundary (for example, on the original text
/// before a fold-deleted separator).
fn legacy_header_scheme_frame_end(
    text: &str,
    pos: usize,
    names: &[&str],
    delimiters: &[u8],
    boundary: Option<HeaderBoundary>,
) -> Option<usize> {
    let header = legacy_header_frame(text, pos, names, delimiters, boundary)?;
    legacy_header_scheme_frame(text, header).map(|frame| frame.value_frame_start)
}

/// Whether `value` is only structural closer/punctuation bytes (no token
/// material), so a following whitespace run decides whether the tail is an
/// empty outer frame or closer-led credential content.
fn legacy_value_is_frame_only(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| matches!(c, ')' | ']' | '}' | '>' | '&' | ':'))
}

/// Whether `pos` opens a known-scheme legacy header with no credential before
/// its clean record or outer-frame boundary. An unclosed earlier quote must
/// not swallow this empty header and manufacture a fallback-only span.
fn legacy_empty_known_scheme_header_at(text: &str, pos: usize, memo: &mut AnchorScanMemo) -> bool {
    let Some(header) = legacy_auth_header_frame(text, pos, true) else {
        return false;
    };
    let Some(frame) = legacy_header_scheme_frame_parts(text, header) else {
        return false;
    };
    if matches!(
        text.as_bytes().get(frame.val_start),
        None | Some(b'\r' | b'\n')
    ) {
        return true;
    }
    if let Some((quote_frame, open_len)) = auth_param_quote_frame(text.as_bytes(), frame.val_start)
    {
        return is_strict_known_scheme_quote_empty(
            text,
            frame.val_start + open_len,
            quote_frame,
            false,
            PreservedAnchors::default(),
            memo,
        );
    }
    matches!(
        text.as_bytes().get(frame.val_start),
        Some(b')' | b']' | b'}' | b'>')
    ) && frame_run_content_start(
        text,
        frame.val_start,
        true,
        false,
        PreservedAnchors::default(),
        memo,
        None,
    )
    .is_none()
}

fn legacy_empty_chain_verdict(memo: &AnchorScanMemo, pos: usize) -> Option<bool> {
    memo.legacy_empty_chain.get(&pos).copied()
}

fn record_legacy_empty_chain_verdicts(
    memo: &mut AnchorScanMemo,
    positions: impl IntoIterator<Item = usize>,
    verdict: bool,
) {
    for pos in positions {
        memo.legacy_empty_chain.insert(pos, verdict);
    }
}

/// Stack-first visited-offset buffer for the nested empty-header chain walk:
/// ordinary single-anchor values stay inline with no heap allocation, and
/// only a real chain spills into `overflow`.
#[derive(Default)]
struct LegacyChainVisited {
    inline: [usize; 4],
    inline_len: usize,
    overflow: Vec<usize>,
}

impl LegacyChainVisited {
    fn push(&mut self, pos: usize) {
        if self.inline_len < self.inline.len() {
            self.inline[self.inline_len] = pos;
            self.inline_len += 1;
        } else {
            self.overflow.push(pos);
        }
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.inline[..self.inline_len]
            .iter()
            .copied()
            .chain(self.overflow.iter().copied())
    }
}

/// Whether `text[start..]` opens a chain of nested legacy known-scheme
/// headers (optionally through leading nested scheme words or quote frames)
/// that ends in an empty credential, such as adjacent
/// `'Authorization: Bearer 'Authorization: Bearer ` frames. Such frames are
/// not credential material and must not manufacture a fallback span. Verdicts
/// are memoized per chain position only for a traversed nested header frame
/// or a multi-scheme chain, so repeated header candidates in one text walk
/// each suffix once (O(N log N)) while an ordinary single-anchor value stays
/// on the stack and leaves the memo empty.
fn legacy_quoted_content_is_empty_header_chain(
    text: &str,
    mut pos: usize,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let mut visited = LegacyChainVisited::default();
    let mut entered_nested_header = false;
    let mut scheme_steps = 0usize;
    let verdict = loop {
        if let Some(cached) = legacy_empty_chain_verdict(memo, pos) {
            break cached;
        }
        if pos >= bytes.len() || matches!(bytes.get(pos), Some(b'\r' | b'\n')) {
            break true;
        }
        let mut skipped = pos;
        while let Some(&b) = bytes.get(skipped) {
            if matches!(
                b,
                b' ' | b'\t' | b'\x0b' | b'\x0c' | 0x1c
                    ..=0x1f
                        | b','
                        | b';'
                        | b':'
                        | b'&'
                        | b')'
                        | b']'
                        | b'}'
                        | b'>'
                        | b'"'
                        | b'\''
                        | b'\\'
                        | b'*'
            ) {
                skipped += 1;
            } else {
                break;
            }
        }
        if skipped > pos {
            visited.push(pos);
            if let Some(cached) = legacy_empty_chain_verdict(memo, skipped) {
                break cached;
            }
            pos = skipped;
            continue;
        }
        if let Some(header) = legacy_auth_header_frame(text, pos, true)
            && let Some(frame) = legacy_header_scheme_frame_parts(text, header)
        {
            entered_nested_header = true;
            visited.push(pos);
            let value = frame.val_start;
            if matches!(bytes.get(value), None | Some(b'\r' | b'\n')) {
                break true;
            }
            if let Some((quote_frame, open_len)) = auth_param_quote_frame(bytes, value) {
                visited.push(value);
                if is_strict_known_scheme_quote_empty(
                    text,
                    value + open_len,
                    quote_frame,
                    false,
                    PreservedAnchors::default(),
                    memo,
                ) {
                    break true;
                }
                if value + open_len <= pos {
                    break false;
                }
                pos = value + open_len;
                continue;
            }
            if matches!(bytes.get(value), Some(b')' | b']' | b'}' | b'>'))
                && frame_run_content_start(
                    text,
                    value,
                    true,
                    false,
                    PreservedAnchors::default(),
                    memo,
                    None,
                )
                .is_none()
            {
                break true;
            }
            if value <= pos {
                break false;
            }
            pos = value;
            continue;
        }
        let Some(scheme_end) = AUTH_SCHEMES.iter().find_map(|scheme| {
            let end = starts_with_re_ci(text, pos, scheme)?;
            matches!(bytes.get(end), Some(b' ' | b'\t')).then_some(end)
        }) else {
            break false;
        };
        scheme_steps += 1;
        visited.push(pos);
        let next = skip_hspace(bytes, scheme_end);
        if next <= pos {
            break false;
        }
        pos = next;
    };
    if entered_nested_header || scheme_steps > 1 {
        record_legacy_empty_chain_verdicts(memo, visited.iter(), verdict);
    }
    verdict
}

/// Whether a legacy candidate fragment is only record punctuation, whitespace,
/// quotes, backslashes, or redaction stars, with no credential material of its
/// own.
fn legacy_span_is_structural_only(slice: &str) -> bool {
    slice.chars().all(|c| {
        is_python_space(c)
            || matches!(
                c,
                ',' | ';' | ':' | '&' | ')' | ']' | '}' | '>' | '"' | '\'' | '\\' | '*'
            )
    })
}

/// Check a candidate legacy span against the nested empty-header contract so a
/// punctuation-only prefix ending at an empty known-scheme header stays
/// untouched.
fn legacy_accept_span(
    text: &str,
    start: usize,
    end: usize,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    if end <= start {
        return None;
    }
    if legacy_span_is_structural_only(&text[start..end])
        && legacy_quoted_content_is_empty_header_chain(text, end, memo)
    {
        return None;
    }
    Some((start, end))
}

/// The fail-closed end of a malformed legacy auth value from `scan_from`.
/// Uses the comma-OWS list walker so a quote pair, closer run, or compact list
/// tail is masked whole while a clean field, record tail, or anchor still ends
/// the span.
fn legacy_fail_closed_end(
    text: &str,
    scan_from: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    if legacy_empty_known_scheme_header_at(text, scan_from, memo) {
        return scan_from;
    }
    strict_value_end_scan(
        text,
        scan_from,
        StrictCommaMode::LegacyCommaOwsList,
        query_field,
        None,
        anchors,
        memo,
        None,
    )
}

/// Continue a malformed legacy quoted/closer tail past a leading quote run so a
/// desynchronized quote cannot stop the fail-closed scan before its content.
fn legacy_quoted_fail_closed_end(
    text: &str,
    start: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    let end = legacy_fail_closed_end(text, start, query_field, anchors, memo);
    if end != start {
        return end;
    }
    let bytes = text.as_bytes();
    let mut from = start;
    while matches!(bytes.get(from), Some(b'"' | b'\'' | b'\\'))
        && !is_json_outer_quote_closer(text, from, &mut memo.quote_closer)
    {
        from += 1;
    }
    if from > start {
        legacy_fail_closed_end(text, from, query_field, anchors, memo)
    } else {
        end
    }
}

/// Whether the nested-scheme continuation at `start` is an ordinary bare
/// token ending at a clean boundary, so the legacy grammar keeps its historical
/// single-token span instead of extending across a nested scheme's token.
fn legacy_bare_token_ends_cleanly(
    text: &str,
    start: usize,
    query_field: bool,
    stop_at_amp: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    if matches!(
        bytes.get(start),
        None | Some(
            b' ' | b'\t'
                | b'\r'
                | b'\n'
                | b','
                | b';'
                | b'"'
                | b'\''
                | b'\\'
                | b')'
                | b']'
                | b'}'
                | b'>'
                | b'&'
        )
    ) {
        return false;
    }
    let Some((run_start, run_end)) = value_end(text, start, is_auth_value_byte) else {
        return false;
    };
    let Some(mut end) = anchor_prefix_end(text, run_start, run_end, anchors, query_field, memo)
    else {
        return false;
    };
    let clamped = end < run_end;
    if stop_at_amp {
        end = memchr(b'&', &bytes[run_start..end]).map_or(end, |rel| run_start + rel);
    }
    clamped || end < run_end || is_auth_value_tail_boundary(text, end, query_field, anchors, memo)
}

/// The credential value span after a legacy header scheme (or nested scheme) at
/// `start`, or `None` for a genuine empty frame / no credential. A quoted
/// value masks through its clean closer or fails closed when the closer is
/// malformed/glued; a bare single token keeps its clean boundary (ordinary
/// trailing prose, record punctuation, and anchors), while malformed punctuation
/// or quote-led tails mask through the record boundary.
fn legacy_auth_value_span(
    text: &str,
    start: usize,
    query_field: bool,
    stop_at_amp: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if legacy_quoted_content_is_empty_header_chain(text, start, memo)
        || (bytes[start..].starts_with(b"***")
            && legacy_quoted_content_is_empty_header_chain(text, start + 3, memo))
    {
        return None;
    }
    let mut current = start;
    let mut nested_scheme_end: Option<usize> = None;
    loop {
        if let Some((frame, open_len)) = auth_param_quote_frame(bytes, current) {
            let value = current + open_len;
            if legacy_quoted_content_is_empty_header_chain(text, value, memo) {
                return nested_scheme_end.map(|end| (start, end));
            }
            if is_strict_known_scheme_quote_empty(text, value, frame, query_field, anchors, memo) {
                return nested_scheme_end.map(|end| (start, end));
            }
            match scan_auth_quote_closer(text, value, frame, query_field, &mut memo.quote_closer) {
                AuthQuoteCloser::Closed(closer) => {
                    let closer_end = closer + auth_frame_closer_len(frame);
                    if is_strict_known_scheme_quoted_tail_boundary(
                        text,
                        closer_end,
                        query_field,
                        anchors,
                        memo,
                    ) || is_frame_json_outer_quote_closer(
                        text,
                        closer_end,
                        frame,
                        &mut memo.quote_closer,
                    ) {
                        return (start < closer_end).then_some((start, closer_end));
                    }
                    let end =
                        legacy_quoted_fail_closed_end(text, closer_end, query_field, anchors, memo);
                    return (start < end).then_some((start, end));
                }
                AuthQuoteCloser::MalformedAt(pos)
                    if is_frame_json_outer_quote_closer(
                        text,
                        pos,
                        frame,
                        &mut memo.quote_closer,
                    ) =>
                {
                    return (start < pos).then_some((start, pos));
                }
                _ => {
                    let content = frame_run_content_start(
                        text,
                        value,
                        true,
                        query_field,
                        anchors,
                        memo,
                        None,
                    )
                    .unwrap_or(value);
                    if legacy_quoted_content_is_empty_header_chain(text, content, memo) {
                        return nested_scheme_end.map(|end| (start, end));
                    }
                    let end =
                        legacy_quoted_fail_closed_end(text, content, query_field, anchors, memo);
                    return legacy_accept_span(text, start, end, memo);
                }
            }
        }
        let Some((run_start, run_end)) = value_end(text, current, is_auth_value_byte) else {
            let end = legacy_fail_closed_end(text, current, query_field, anchors, memo);
            return legacy_accept_span(text, start, end, memo);
        };
        let mut end = anchor_prefix_end(text, run_start, run_end, anchors, query_field, memo)?;
        let clamped = end < run_end;
        if stop_at_amp {
            end = memchr(b'&', &bytes[run_start..end]).map_or(end, |rel| run_start + rel);
        }
        if clamped || end < run_end {
            return legacy_accept_span(text, start, end, memo);
        }
        if end < bytes.len()
            && matches!(bytes[end], b' ' | b'\t')
            && let Some(scheme_start) = auth_header_scheme_suffix_start(text, current, end)
            && scheme_start > current
        {
            let end = legacy_fail_closed_end(text, scheme_start, query_field, anchors, memo);
            return legacy_accept_span(text, start, end, memo);
        }
        if end < bytes.len()
            && matches!(bytes[end], b' ' | b'\t')
            && AUTH_SCHEMES
                .iter()
                .any(|scheme| bytes[current..end].eq_ignore_ascii_case(scheme))
        {
            let next = skip_hspace(bytes, end);
            if next < bytes.len() && !matches!(bytes[next], b'\r' | b'\n') {
                let clean_empty_frame = matches!(bytes[next], b')' | b']' | b'}' | b'>' | b'&')
                    && frame_run_content_start(text, next, true, query_field, anchors, memo, None)
                        .is_none();
                if !clean_empty_frame
                    && !legacy_bare_token_ends_cleanly(
                        text,
                        next,
                        query_field,
                        stop_at_amp,
                        anchors,
                        memo,
                    )
                {
                    nested_scheme_end = Some(end);
                    current = next;
                    continue;
                }
            }
        }
        if legacy_value_is_frame_only(&text[current..end])
            && let Some(content) =
                frame_run_content_start(text, current, true, query_field, anchors, memo, None)
        {
            if legacy_quoted_content_is_empty_header_chain(text, content, memo) {
                return None;
            }
            let end = legacy_quoted_fail_closed_end(text, content, query_field, anchors, memo);
            return legacy_accept_span(text, start, end, memo);
        }
        if is_auth_value_tail_boundary(text, end, query_field, anchors, memo) {
            return legacy_accept_span(text, start, end, memo);
        }
        let end = legacy_quoted_fail_closed_end(text, end, query_field, anchors, memo);
        return legacy_accept_span(text, start, end, memo);
    }
}

/// One header frame's credential value at `pos`, or `None`: one of `names`
/// (case-insensitive) behind an optional quote frame, `[ \t]*`, one of
/// `delimiters`, `[ \t]*`, an optional quote frame, one of [`AUTH_SCHEMES`],
/// `[ \t]+`, and the value. A scheme-less `Authorization: ""secret` empty
/// quote frame with glued content also fails closed, while a genuine empty
/// quote frame stays untouched.
fn header_scheme_value(
    text: &str,
    header: LegacyHeaderFrame,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let query_field = header.delimiter == b'=';
    if let Some(frame) = legacy_header_scheme_frame_parts(text, header) {
        if is_pem_private_key_header_at(bytes, frame.val_start) {
            return None;
        }
        return legacy_auth_value_span(
            text,
            frame.val_start,
            query_field,
            query_field && !frame.value_is_quoted,
            anchors,
            memo,
        );
    }
    let raw = header.value_raw_start;
    let (frame, open_len) = auth_param_quote_frame(bytes, raw)?;
    let after_open = raw + open_len;
    let (closer_frame, closer_len) = auth_param_quote_frame(bytes, after_open)?;
    if closer_frame != frame {
        return None;
    }
    if is_strict_known_scheme_quote_empty(text, after_open, frame, query_field, anchors, memo) {
        return None;
    }
    let closer_end = after_open + closer_len;
    let end = legacy_quoted_fail_closed_end(text, closer_end, query_field, anchors, memo);
    (raw < end).then_some((raw, end))
}

/// The credential value span of one `auth_headers` frame at `pos`, or `None`.
///
/// Two spellings, tried in order:
///
/// * the historical `Authorization: <scheme> <value>` frame, with its
///   pre-existing word-byte left boundary, so every `*Authorization:` suffix
///   spelling that has always masked still masks;
/// * `proxy_authorization` behind `:` or `=`, plus `Proxy-Authorization` and
///   `Authorization` behind `=`, each behind [`header_left_boundary_ok`] so a
///   name that is the tail of a longer one is never a frame. The historical
///   colon arm above remains the only `Authorization:` spelling.
fn auth_header_value(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let header = legacy_auth_header_frame(text, pos, true)?;
    header_scheme_value(text, header, anchors, memo)
}

/// A standalone `<scheme> <value>` credential's value span at `pos`, or
/// `None` when the value fails the bare-scheme guards: without a header
/// frame nothing distinguishes a credential from the prose word after a
/// scheme ("bearer of bad news"), so the unclamped value token must be at
/// least [`BARE_AUTH_MIN_VALUE_BYTES`] long AND carry an ASCII digit. An
/// active anchor then clamps the span so the prefix before it still masks.
fn bare_scheme_value(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if pos > 0 && is_ascii_word_byte(bytes[pos - 1]) {
        return None;
    }
    let i = AUTH_SCHEMES
        .iter()
        .find_map(|scheme| starts_with_re_ci(text, pos, scheme))?;
    if !matches!(bytes.get(i), Some(b' ' | b'\t')) {
        return None;
    }
    let (start, raw_end) = value_end(text, skip_hspace(bytes, i), is_auth_value_byte)?;
    let guarded = raw_end - start >= BARE_AUTH_MIN_VALUE_BYTES
        && bytes[start..raw_end].iter().any(u8::is_ascii_digit);
    if !guarded {
        return None;
    }
    let end = anchor_prefix_end(text, start, raw_end, anchors, false, memo)?;
    if end < raw_end {
        return checked_auth_span(text, (start, end));
    }
    if is_auth_value_tail_boundary(text, end, false, anchors, memo) {
        return checked_auth_span(text, (start, end));
    }
    let end = legacy_quoted_fail_closed_end(text, end, false, anchors, memo);
    checked_auth_span(text, (start, end))
}

/// One left-to-right walk collecting the value spans `span_at` accepts, in
/// order: shared by the `auth_headers` and `bare_bearer` scanners so both
/// enforce the same cursor rules: a rejected candidate is non-consuming (the
/// scan resumes one byte later, never swallowing a later credential), and an
/// accepted span resumes at its end (no pass rescans a span it already
/// reported).
fn value_spans(
    text: &str,
    mut span_at: impl FnMut(usize) -> Option<(usize, usize)>,
) -> Vec<(usize, usize)> {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0usize;
    while pos < text.len() {
        let Some((start, end)) = span_at(pos) else {
            pos += 1;
            continue;
        };
        spans.push((start, end));
        pos = end;
    }
    spans
}

/// Mask `Authorization` header credentials and standalone
/// `Bearer`/`Token`/`Basic` credentials. One pass; only the value is
/// replaced, so `Authorization: Bearer <jwt>` becomes
/// `Authorization: Bearer ***` (which is also why this rule must run
/// BEFORE `jwt_tokens`).
fn mask_auth_headers_edits(text: &str, anchors: PreservedAnchors) -> Vec<(usize, usize)> {
    let mut memo = AnchorScanMemo::default();
    except_correlation_tokens(
        text,
        value_spans(text, |pos| {
            auth_header_value(text, pos, anchors, &mut memo)
                .or_else(|| bare_scheme_value(text, pos, anchors, &mut memo))
        }),
    )
}

/// An RFC 6750 §2.1 `b64token` byte other than its trailing `=` padding:
/// `ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/"`.
fn is_b64token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
}

/// Whether the byte at `pos` opens a literal escaped whitespace spelling:
/// `\n`, `\r`, or `\t`, the way a flattened repr or JSON dump carries a line
/// break or a tab. Only `\n`, `\r`, and `\t` count (never a general `\`), so
/// arbitrary backslash escapes and non-`n`/`r`/`t` path segments do not become
/// delimiters.
fn is_escaped_whitespace_at(bytes: &[u8], pos: usize) -> bool {
    bytes.get(pos) == Some(&b'\\') && matches!(bytes.get(pos + 1), Some(b'n' | b'r' | b't'))
}

/// The clean right boundary a `bare_bearer` token run must end at: end of
/// text, Python whitespace, a structural closer, one of the punctuation
/// delimiters that terminate a credential in prose (`!`, `?`, `#`, `&`, `|`),
/// or a literal escaped whitespace spelling. A plain quote is already in the
/// closer set; a singly escaped `\"`/`\'` is not, so the scanner consults
/// [`quote_frame_at`] first and the closing-quote guards judge that case. A
/// direct `:` is judged separately by [`is_bare_bearer_colon_terminator`],
/// because it also opens key and header frames that must keep their name.
///
/// `end` is a char boundary by construction: the caller's byte walk only ever
/// steps over ASCII `b64token` bytes, so it stops on an ASCII byte, on the
/// lead byte of a multi-byte char, or at end of text.
fn is_bare_bearer_right_boundary(text: &str, end: usize) -> bool {
    if is_escaped_whitespace_at(text.as_bytes(), end) {
        return true;
    }
    match text[end..].chars().next() {
        None => true,
        Some(c) => {
            is_python_space(c)
                || matches!(
                    c,
                    ',' | ';' | '\'' | '"' | ')' | ']' | '}' | '>' | '!' | '?' | '#' | '&' | '|'
                )
        }
    }
}

/// Whether a direct `:` at `end` closes the phrase: end of text, Python
/// whitespace, or a literal escaped whitespace spelling follows it. A colon
/// surrounded by token material (`Bearer host:8080`, `Bearer
/// https://example.com`, `Bearer user:pass`, `Bearer key:"val"`) belongs to
/// the value and stays rejected.
fn is_bare_bearer_colon_terminator(text: &str, end: usize) -> bool {
    let after = end + 1;
    let terminates = match text[after..].chars().next() {
        None => true,
        Some(c) => is_python_space(c),
    };
    terminates || is_escaped_whitespace_at(text.as_bytes(), after)
}

/// The shortest token the `bare_bearer` STRONG shape accepts: below it the
/// rule would mask ordinary words.
const BARE_BEARER_MIN_STRONG_BYTES: usize = 6;

/// The shortest token the `bare_bearer` HYPHENATED shape accepts. Longer
/// than the strong floor because `a-b`-shaped prose ("co-signer",
/// "non-transferable") is common, so the hyphen only earns its keep on
/// longer hyphenated identifiers.
const BARE_BEARER_MIN_HYPHENATED_BYTES: usize = 8;

/// Whether the token carries both cases past its first byte: a capitalised
/// opening letter is ordinary prose ("Bearer Non-transferable"), while a
/// case switch inside the token is the base64/identifier tell.
fn has_internal_mixed_case(token: &[u8]) -> bool {
    let tail = &token[1..];
    tail.iter().any(u8::is_ascii_lowercase) && tail.iter().any(u8::is_ascii_uppercase)
}

/// Whether a `bare_bearer` token candidate is credential-shaped: it must
/// carry an ASCII letter and clear one of the two shape guards. See the
/// module docs for the exact grammar and the prose tradeoffs each guard
/// makes.
fn is_bare_bearer_token(token: &[u8], upper_b_scheme: bool) -> bool {
    if !token.iter().any(u8::is_ascii_alphabetic) {
        return false;
    }
    let strong = token.len() >= BARE_BEARER_MIN_STRONG_BYTES
        && (token.iter().any(u8::is_ascii_digit)
            || token
                .iter()
                .any(|b| matches!(b, b'_' | b'.' | b'+' | b'/' | b'=' | b'~'))
            || has_internal_mixed_case(token));
    let hyphenated = upper_b_scheme
        && token.len() >= BARE_BEARER_MIN_HYPHENATED_BYTES
        && token
            .windows(3)
            .any(|w| w[1] == b'-' && w[0].is_ascii_alphanumeric() && w[2].is_ascii_alphanumeric());
    strong || hyphenated
}

/// Whether `key` equals or ends with one of `names` (ASCII case-insensitively)
/// at a `boundary`-clean left edge. One suffix test serves both bare-Bearer
/// anchor guards: their tables differ, but a name that is the tail of a longer
/// one is only an anchor when the boundary rule of the lane that owns the name
/// admits it.
fn ends_with_reserved_name(key: &[u8], names: &[&str], boundary: HeaderBoundary) -> bool {
    names.iter().any(|name| {
        let n = name.len();
        key.len() >= n
            && key[key.len() - n..].eq_ignore_ascii_case(name.as_bytes())
            && boundary.admits(key, key.len() - n)
    })
}

/// Whether `key` equals or ends with one of the module's canonical
/// `=`-anchored credential key names (ASCII case-insensitively) at the left
/// boundary the lane that scrubs the value keeps: the OAuth and query
/// parameter names under the word-byte rule, and the auth and API-key header
/// names under the shared header-name rule (so `Bearer x-api-key=!secret` and
/// `Bearer api_key= secret` keep their anchor for `api_key_headers`).
/// Overwriting such an anchor with `***` would stop those passes from
/// scrubbing the value behind it. `EXTENDED_PARAM_NAMES` is omitted because
/// query-only `[?&]` and byte-0 anchors cannot occur after `Bearer ` and short
/// names like `key` would spare padded tokens.
fn is_bare_bearer_reserved_eq_key(key: &[u8]) -> bool {
    ends_with_reserved_name(key, &OAUTH_KEY_NAMES, HeaderBoundary::WordByte)
        || ends_with_reserved_name(key, &PARAM_NAMES, HeaderBoundary::WordByte)
        || ends_with_reserved_name(key, &AUTH_HEADER_NAMES, HeaderBoundary::HeaderName)
        || ends_with_reserved_name(key, &API_KEY_HEADER_NAMES, HeaderBoundary::HeaderName)
}

/// Whether `key` is the name of a `key:` frame the bare-Bearer token must not
/// overwrite. Only the colon-anchored header and OAuth tables are here, each
/// behind the left boundary the lane that scans it keeps: `authorization` and
/// the OAuth key names under the word-byte rule (so `x-proxy-authorization:` is
/// spared while `x-proxy_authorization:` is not), and the auth, cookie, and
/// API-key header names under the shared header-name rule. The query-parameter
/// table is deliberately absent: its two- and three-letter names would spare a
/// real base64 token ending in `/pw` or `-key`.
fn is_bare_bearer_reserved_colon_key(key: &[u8]) -> bool {
    ends_with_reserved_name(key, &["authorization"], HeaderBoundary::WordByte)
        || ends_with_reserved_name(key, &OAUTH_KEY_NAMES, HeaderBoundary::WordByte)
        || ends_with_reserved_name(key, &AUTH_HEADER_NAMES, HeaderBoundary::HeaderName)
        || ends_with_reserved_name(key, &COOKIE_HEADER_NAMES, HeaderBoundary::HeaderName)
        || ends_with_reserved_name(key, &API_KEY_HEADER_NAMES, HeaderBoundary::HeaderName)
}

/// Whether the text just past a closing quote ends the value cleanly: end of
/// text, Python whitespace, or a non-quote structural closer. Inside a frame
/// that matches the quote the scheme opened, a punctuation delimiter, a
/// literal escaped whitespace spelling, and the enclosing outer quote
/// (`'"Bearer token"'`, `"\"Bearer token\""`) are clean ends too. The frame
/// gate is what keeps an unframed challenge parameter (`WWW-Authenticate:
/// Bearer realm="#1"`) intact.
fn is_bare_bearer_post_quote_boundary(
    text: &str,
    after_quote: usize,
    close_quote: QuoteFrame,
    frame_matches: bool,
) -> bool {
    let Some(c) = text[after_quote..].chars().next() else {
        return true;
    };
    if is_python_space(c) || matches!(c, ',' | ';' | ')' | ']' | '}' | '>') {
        return true;
    }
    if !frame_matches {
        return false;
    }
    if matches!(c, '!' | '?' | '#' | '&' | '|')
        || is_escaped_whitespace_at(text.as_bytes(), after_quote)
    {
        return true;
    }
    match close_quote {
        QuoteFrame::Escaped(_) => matches!(c, '"' | '\''),
        QuoteFrame::Plain(b'"') => c == '\'',
        QuoteFrame::Plain(_) => c == '"',
    }
}

/// The shape a `bare_bearer` family token must clear. Both shapes reuse every
/// boundary, guard, and frame rule; only the value's own shape predicate (and
/// the strict shape's nested-scheme guard) differ.
#[derive(Clone, Copy)]
enum BareBearerShape {
    /// `bare_bearer`: the strong or hyphenated guard, which keeps prose and
    /// single words out.
    Token,
    /// `bare_bearer_strict`: any uniform class of at least
    /// [`BARE_BEARER_MIN_STRONG_BYTES`] carrying one alphanumeric byte, which
    /// catches uniform credentials (`1234567890`, `SECRETTOKENVALUE`) while
    /// sparing a punctuation-only run (`Bearer ------`).
    Strict,
}

impl BareBearerShape {
    /// Whether `token` is credential-shaped for this lane. A strict token also
    /// needs the run to be the credential, not a second scheme: `Bearer Bearer
    /// <token>` masks the inner token, never the outer one.
    fn admits(self, token: &[u8], bytes: &[u8], end: usize, upper_b_scheme: bool) -> bool {
        match self {
            Self::Token => is_bare_bearer_token(token, upper_b_scheme),
            Self::Strict => {
                token.len() >= BARE_BEARER_MIN_STRONG_BYTES
                    && token.iter().any(u8::is_ascii_alphanumeric)
                    && !is_nested_bare_bearer_scheme(token, bytes, end)
            }
        }
    }
}

/// Whether a run that ended at `end` is a second `Bearer` scheme introducing
/// its own credential (`Bearer Bearer <token|***>`), which the strict lane must
/// let the inner scan mask rather than masking the scheme word.
fn is_nested_bare_bearer_scheme(token: &[u8], bytes: &[u8], end: usize) -> bool {
    if !token.eq_ignore_ascii_case(b"Bearer") {
        return false;
    }
    let after = skip_hspace(bytes, end);
    after > end
        && (bytes.get(after).is_some_and(|b| is_b64token_byte(*b))
            || bytes[after..].starts_with(b"***"))
}

/// The `bare_bearer` value span at `pos`, or `None`: a token-shaped bare
/// `Bearer <token>` run (the exact matching contract is in the module docs).
fn bare_bearer_value(text: &str, pos: usize) -> Option<(usize, usize)> {
    bare_bearer_shaped_value(text, pos, BareBearerShape::Token)
}

fn bare_bearer_strict_value(text: &str, pos: usize) -> Option<(usize, usize)> {
    bare_bearer_shaped_value(text, pos, BareBearerShape::Strict)
}

fn bare_bearer_shaped_value(
    text: &str,
    pos: usize,
    shape: BareBearerShape,
) -> Option<(usize, usize)> {
    const SCHEME: &[u8] = b"Bearer";
    let bytes = text.as_bytes();
    if pos > 0 && is_ascii_word_byte(bytes[pos - 1]) {
        return None;
    }
    let scheme_end = starts_with_re_ci(text, pos, SCHEME)?;
    if !matches!(bytes.get(scheme_end), Some(b' ' | b'\t')) {
        return None;
    }
    let start = skip_hspace(bytes, scheme_end);
    if is_pem_private_key_header_at(bytes, start) {
        return None;
    }
    let mut end = start;
    let mut mid_token_pem_end: Option<usize> = None;
    while bytes.get(end).is_some_and(|b| is_b64token_byte(*b)) {
        if mid_token_pem_end.is_none()
            && bytes[end] == b'-'
            && end > start
            && !is_ascii_word_byte(bytes[end - 1])
            && bytes[end - 1] != b'-'
            && is_pem_private_key_header_at(bytes, end)
        {
            mid_token_pem_end = Some(end - 1);
        }
        end += 1;
    }
    if end == start {
        return None;
    }
    let pad_start = end;
    while bytes.get(end) == Some(&b'=') {
        end += 1;
    }
    let pad_len = end - pad_start;
    // Padding ends the unpadded b64token walk before a PEM separator. Recognize
    // that separator here as well, then validate the clamped credential below.
    if mid_token_pem_end.is_none()
        && matches!(bytes.get(end), Some(b'.' | b'~' | b'+' | b'/'))
        && is_pem_private_key_header_at(bytes, end + 1)
    {
        mid_token_pem_end = Some(end);
    }
    // The right boundary: a quote starting here is a candidate frame, checked
    // by the guards below; a direct `:` is a phrase terminator only when it
    // really closes the phrase and the run is not itself a `key:` anchor;
    // anything else must be a clean end (EOF, Python whitespace, a structural
    // closer, a punctuation delimiter, or a literal escaped whitespace
    // spelling).
    let quote_at_end = quote_frame_at(bytes, end);
    let colon_ends_phrase = bytes.get(end) == Some(&b':')
        && is_bare_bearer_colon_terminator(text, end)
        && (pad_len > 0 || !is_bare_bearer_reserved_colon_key(&bytes[start..pad_start]));
    if mid_token_pem_end.is_none()
        && quote_at_end.is_none()
        && !colon_ends_phrase
        && !is_bare_bearer_right_boundary(text, end)
    {
        return None;
    }
    // Guard 1: a spaced or quoted `=`/`:` after the run is a key/header frame
    // (`Bearer key = value`, `{"Bearer access_token": "secret"}`), so the run
    // is an assignment anchor and must keep it. A direct delimiter at `end` is
    // the boundary rule's call, never this guard's.
    let after_hspace = skip_hspace(bytes, end);
    let after_opt_quote = skip_hspace(bytes, skip_quote_frame(bytes, after_hspace));
    if after_opt_quote > end && matches!(bytes.get(after_opt_quote), Some(b'=' | b':')) {
        return None;
    }
    // Guard 2: a reserved `=`-anchored credential key stays an anchor, so the
    // plaintext `LOG_RULES_DEFAULT` scrubs is still scrubbed once this lane is
    // added. Every `=` after the first is value content to the default
    // grammars, so a longer padding run must preserve the anchor too.
    // `&` is excluded because the value grammars stop at the query separator,
    // so no value follows it.
    if pad_len > 0
        && is_bare_bearer_reserved_eq_key(&bytes[start..pad_start])
        && text[after_hspace..]
            .chars()
            .next()
            .is_some_and(|c| !is_python_space(c) && c != '&')
    {
        return None;
    }
    match quote_at_end {
        // Guard 3: a closing quote must end at a clean boundary; a matching
        // opening frame also accepts its enclosing outer quote.
        Some((close_quote, quote_len)) => {
            if pad_len > 0 || matches!(close_quote, QuoteFrame::Escaped(_)) {
                let after_quote = end + quote_len;
                let frame_matches =
                    quote_frame_before(bytes, pos, 0).map(|(frame, _)| frame) == Some(close_quote);
                if !is_bare_bearer_post_quote_boundary(
                    text,
                    after_quote,
                    close_quote,
                    frame_matches,
                ) {
                    return None;
                }
                // An unframed value whose leading space is content
                // (`WWW-Authenticate: Bearer realm=" admin"`) is a KV pair:
                // a real quoted token has no reason to open with a space.
                if pad_len > 0
                    && !frame_matches
                    && matches!(bytes.get(after_quote), Some(b' ' | b'\t'))
                {
                    let rhs = skip_hspace(bytes, after_quote);
                    if bytes.get(rhs).is_some_and(|b| {
                        !matches!(b, b'\r' | b'\n' | b',' | b';' | b')' | b']' | b'}' | b'>')
                    }) {
                        return None;
                    }
                }
            }
        }
        // Guard 4: a spaced quote after the `=` is a spaced assignment
        // (`Bearer realm= "admin"`), not a quoted token.
        None => {
            if pad_len == 1
                && matches!(bytes.get(end), Some(b' ' | b'\t'))
                && quote_frame_at(bytes, after_hspace).is_some()
            {
                return None;
            }
        }
    }
    let token_end = mid_token_pem_end.unwrap_or(end);
    shape
        .admits(
            &bytes[start..token_end],
            bytes,
            token_end,
            bytes[pos] == b'B',
        )
        .then_some((start, token_end))
}

fn mask_bare_bearer_edits(text: &str) -> Vec<(usize, usize)> {
    except_correlation_tokens(text, value_spans(text, |pos| bare_bearer_value(text, pos)))
}

fn mask_bare_bearer_strict_edits(text: &str) -> Vec<(usize, usize)> {
    except_correlation_tokens(
        text,
        value_spans(text, |pos| bare_bearer_strict_value(text, pos)),
    )
}

/// The closed HTTP authentication scheme table the `auth_headers_extended`
/// and `auth_headers_strict` lanes recognize, in canonical display casing,
/// matched ASCII case-insensitively and stored in longest-first scanner order.
/// Its nineteen entries combine the fourteen IANA HTTP Authentication Scheme
/// registry entries (RFC 9110 §16.4.1) and five non-IANA de facto schemes seen
/// in telemetry (`AWS4-HMAC-SHA256`, `ApiKey`, `Token`, `NTLM`, `Hawk`).
/// The default `auth_headers` lane recognizes only `Bearer`, `Token`, and
/// `Basic`. There is deliberately no per-scheme parser table: the value
/// grammar is structural for every entry (RFC 9110 §11.4).
///
/// Published, not private: it is the single source of the scheme table every
/// surface spells (the Python `AUTH_HEADER_SCHEMES` tuple and the TypeScript
/// `AUTH_HEADER_SCHEMES` constant are checked against this one at runtime),
/// and `&[&str]` rather than a fixed-size array so extending the table is not
/// a breaking Rust change.
pub const AUTH_HEADER_SCHEMES: &[&str] = &[
    "AWS4-HMAC-SHA256",
    "SCRAM-SHA-256",
    "PrivateToken",
    "SCRAM-SHA-1",
    "Concealed",
    "Negotiate",
    "Bearer",
    "Digest",
    "ApiKey",
    "Mutual",
    "OAuth",
    "Basic",
    "Token",
    "vapid",
    "DPoP",
    "GNAP",
    "HOBA",
    "NTLM",
    "Hawk",
];

/// The shortest scheme-less opaque token this lane masks. Below it the branch
/// would mask log-frame words; above it a run that also carries a credential
/// tell (see [`is_opaque_auth_credential`]) is token-shaped.
const OPAQUE_AUTH_MIN_BYTES: usize = 16;

/// The value frame a header's value sits in: opened by a plain quote, an
/// escaped quote, the quote that wraps the whole header before its name, or
/// nothing at all.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthValueFrame {
    /// Value opened by a literal `"` or `'` after the separator.
    Quoted(u8),
    /// Value opened by an escaped `\"` or `\'` after the separator (the
    /// repr-escaped JSON spelling).
    EscapedQuoted(u8),
    /// Value opened by a double-escaped `\\"` or `\\'` after the separator
    /// (a credential inside a repr-escaped JSON string).
    DoubleEscapedQuoted(u8),
    /// Whole header wrapped in `'` or `"` (`curl -H 'Authorization: ...'`).
    WrapperQuoted(u8),
    /// Bare header value, bounded by its line or record (`query_field` is true
    /// behind `=`, where an unquoted `&` starts the next flattened field).
    Bare { query_field: bool },
}

/// The quote a value frame is opened by, or `None` for [`AuthValueFrame::Bare`]
/// (which has no closer).
fn auth_frame_quote(frame: AuthValueFrame) -> Option<u8> {
    match frame {
        AuthValueFrame::Quoted(quote)
        | AuthValueFrame::EscapedQuoted(quote)
        | AuthValueFrame::DoubleEscapedQuoted(quote)
        | AuthValueFrame::WrapperQuoted(quote) => Some(quote),
        AuthValueFrame::Bare { .. } => None,
    }
}

/// The byte length of a frame's closer marker: three for a double-escaped
/// `\\"`/`\\'`, two for an escaped `\"`/`\'`, one for a plain `"`/`'`.
fn auth_frame_closer_len(frame: AuthValueFrame) -> usize {
    match frame {
        AuthValueFrame::DoubleEscapedQuoted(_) => 3,
        AuthValueFrame::EscapedQuoted(_) => 2,
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::WrapperQuoted(_)
        | AuthValueFrame::Bare { .. } => 1,
    }
}

/// Outcome of scanning forward from `start` for a quoted frame's closer on the
/// current line.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthQuoteCloser {
    /// Found the frame's closing quote (or `\"`/`\'` for escaped frames) at
    /// this byte offset.
    Closed(usize),
    /// Reached `\r`, `\n`, or EOF at this byte offset without closing.
    UnclosedAtEol(usize),
    /// Encountered an unescaped matching quote inside an `EscapedQuoted` frame
    /// at this byte offset (malformed; fails closed to EOL only when masking).
    MalformedAt(usize),
}

/// How a quote at the end of an even backslash run is interpreted inside a
/// plain-quote outer container or a nested escaped frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlainQuoteDecision {
    /// The quote closes the container or frame.
    Close,
    /// The quote may be a safe closer only if no later plain quote appears.
    DeferSafe,
    /// The quote is credential content.
    Content,
}

/// Whether `pos` opens a plain nonempty logfmt `name=value` field that is not
/// a reserved anchor spelling. Reserved anchors are never treated as generic
/// logfmt boundaries, even when their owning lane is inactive or rejects an
/// incomplete tail, so a rejected anchor is masked by its outer lane instead
/// of leaking to a generic field boundary.
fn is_non_anchor_logfmt_field_at(text: &str, pos: usize) -> bool {
    classify_anchor_at(text, pos).is_none() && is_strict_nonempty_eq_field_at(text, pos)
}

/// Whether `key_pos` opens a quoted sibling key whose value closes cleanly.
fn is_complete_following_quoted_key_at_quote_frame(
    text: &str,
    key_pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    let Some((frame, len)) = quote_frame_at(bytes, key_pos) else {
        return false;
    };
    if following_key_plain_only && !matches!(frame, QuoteFrame::Plain(_)) {
        return false;
    }
    if memo.in_following_key_lookahead {
        return following_quoted_key_value_start(bytes, key_pos + len).is_some();
    }
    is_complete_following_quoted_key(text, key_pos + len, query_field, Some(memo))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EvenQuoteSuffixMode {
    Standard,
    EscapedContainer,
    OAuth,
}

/// Classify the suffix of a quote that follows an even backslash run.
///
/// The decision separates a true outer container closer from a quote that is
/// inner credential content and from one that is safe only if no later plain
/// quote closes the container.
fn classify_even_quote_suffix(
    text: &str,
    quote_pos: usize,
    quote: u8,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> PlainQuoteDecision {
    classify_even_quote_suffix_impl(
        text,
        quote_pos,
        quote,
        query_field,
        false,
        EvenQuoteSuffixMode::Standard,
        memo,
    )
}

/// [`classify_even_quote_suffix`] for an escaped-quote frame that can nest a
/// JSON string inside an outer JSON string, where a bracket run may close the
/// inner element before an enclosing quote of the same spelling.
fn classify_escaped_even_quote_suffix(
    text: &str,
    quote_pos: usize,
    quote: u8,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> PlainQuoteDecision {
    classify_even_quote_suffix_impl(
        text,
        quote_pos,
        quote,
        query_field,
        false,
        EvenQuoteSuffixMode::EscapedContainer,
        memo,
    )
}

/// Whether `at` is an enclosing quote followed by a structural tail, so it
/// closes a completed inner container rather than opening another string.
fn is_json_enclosing_quote_tail(bytes: &[u8], at: usize, quote: u8) -> bool {
    bytes.get(at) == Some(&quote)
        && matches!(
            bytes.get(at + 1),
            None | Some(b'\r' | b'\n' | b'}' | b']' | b')' | b',' | b' ' | b'\t')
        )
}

/// Whether `at` is any quote followed by a structural tail, for a validated
/// complete JSON element (either quote spelling is a clean continuation).
fn is_json_any_quote_tail(bytes: &[u8], at: usize) -> bool {
    is_json_enclosing_quote_tail(bytes, at, b'"') || is_json_enclosing_quote_tail(bytes, at, b'\'')
}

/// Whether `at` begins a clean continuation after a complete JSON element:
/// end of text/line, a closing bracket run at a clean tail, a comma sibling,
/// or the enclosing repr quote that itself closes at a structural boundary.
fn is_json_element_boundary(text: &str, at: usize) -> bool {
    let bytes = text.as_bytes();
    let nxt = skip_hspace(bytes, at);
    match bytes.get(nxt) {
        None | Some(b'\r' | b'\n' | b',') => true,
        Some(b']' | b'}' | b')') => {
            let mut k = nxt;
            while matches!(bytes.get(k), Some(b']' | b'}' | b')')) {
                k += 1;
            }
            let after = skip_hspace(bytes, k);
            match bytes.get(after) {
                None | Some(b'\r' | b'\n' | b',') => true,
                Some(b'"' | b'\'') => is_json_any_quote_tail(bytes, after),
                _ => false,
            }
        }
        Some(b'"' | b'\'') => is_json_any_quote_tail(bytes, nxt),
        _ => false,
    }
}

/// The byte after one JSON or Python-repr string escape at `pos` (the byte
/// after the backslash), or `None` when the escape is malformed. Double-quote
/// strings use RFC 8259 escapes plus repr's escaped single quote; single-quote
/// representation strings also admit Python's hex, long-Unicode, and octal escapes.
fn json_escape_end(bytes: &[u8], pos: usize, quote: u8, limit: usize) -> Option<usize> {
    let &b = bytes.get(pos)?;
    if pos >= limit {
        return None;
    }
    let simple = match quote {
        b'"' => matches!(
            b,
            b'"' | b'\'' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
        ),
        b'\'' => matches!(
            b,
            b'"' | b'\'' | b'\\' | b'/' | b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v'
        ),
        _ => return None,
    };
    if simple {
        return Some(pos + 1);
    }
    if quote == b'\'' && matches!(b, b'0'..=b'7') {
        let mut end = pos + 1;
        while end < limit && end < pos + 3 && matches!(bytes[end], b'0'..=b'7') {
            end += 1;
        }
        return Some(end);
    }
    let digits = match (quote, b) {
        (_, b'u') => 4,
        (b'\'', b'x') => 2,
        (b'\'', b'U') => 8,
        _ => return None,
    };
    let end = pos + 1 + digits;
    (end <= limit && bytes[pos + 1..end].iter().all(u8::is_ascii_hexdigit)).then_some(end)
}

/// Whether every byte in a closed JSON/repr string's content is valid. Raw
/// control bytes are forbidden; backslash escapes are checked rather than
/// treated as opaque pairs.
fn json_string_content_is_valid(bytes: &[u8], start: usize, end: usize, quote: u8) -> bool {
    let mut i = start;
    while i < end {
        let b = bytes[i];
        if b < 0x20 {
            return false;
        }
        if b != b'\\' {
            i += 1;
            continue;
        }
        let Some(next) = json_escape_end(bytes, i + 1, quote, end) else {
            return false;
        };
        i = next;
    }
    true
}

/// The end offset of a JSON string element opened by the quote frame at `pos`,
/// or `None` when it is escaped-when-plain-is-required, malformed, or unclosed
/// on the line.
fn json_quoted_element_end(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let (quote_frame, len) = quote_frame_at(bytes, pos)?;
    if following_key_plain_only && !matches!(quote_frame, QuoteFrame::Plain(_)) {
        return None;
    }
    let (frame, quote) = match quote_frame {
        QuoteFrame::Plain(quote) => (AuthValueFrame::Quoted(quote), quote),
        QuoteFrame::Escaped(quote) => (AuthValueFrame::EscapedQuoted(quote), quote),
    };
    let previous = memo.in_following_key_lookahead;
    memo.in_following_key_lookahead = true;
    let content_start = pos + len;
    let closer = memo.find(text, content_start, frame, query_field);
    memo.in_following_key_lookahead = previous;
    let closer = closer?;
    json_string_content_is_valid(bytes, content_start, closer, quote)
        .then_some(closer + auth_frame_closer_len(frame))
}

/// The end offset of an RFC 8259 JSON number at `pos`, or `None` when `pos`
/// does not open one.
fn json_number_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    match bytes.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            i += 1;
            while matches!(bytes.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
        }
        _ => return None,
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !matches!(bytes.get(i), Some(b'0'..=b'9')) {
            return None;
        }
        while matches!(bytes.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        let mut j = i + 1;
        if matches!(bytes.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        if !matches!(bytes.get(j), Some(b'0'..=b'9')) {
            return None;
        }
        while matches!(bytes.get(j), Some(b'0'..=b'9')) {
            j += 1;
        }
        i = j;
    }
    Some(i)
}

/// The end offset of one complete strict JSON value starting at `pos`, or
/// `None` when it is malformed. Containers use an explicit stack rather than
/// recursion so untrusted nested input cannot exhaust the call stack; scalar
/// values reuse the existing string and number scanners. The caller validates
/// the following tail.
fn strict_json_value_end(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> Option<usize> {
    const VALUE: u8 = 0;
    const VALUE_OR_CLOSE: u8 = 1;
    const KEY_OR_CLOSE: u8 = 2;
    const KEY: u8 = 3;
    const COMMA_OR_CLOSE: u8 = 5;

    let bytes = text.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut i = skip_hspace(bytes, pos);
    let mut state = VALUE;
    loop {
        match state {
            VALUE => {
                i = skip_hspace(bytes, i);
                match bytes.get(i) {
                    Some(b'{') => {
                        stack.push(b'{');
                        i += 1;
                        state = KEY_OR_CLOSE;
                    }
                    Some(b'[') => {
                        stack.push(b'[');
                        i += 1;
                        state = VALUE_OR_CLOSE;
                    }
                    Some(b'"' | b'\'' | b'\\') => {
                        let plain_only = following_key_plain_only && stack.is_empty();
                        let end = json_quoted_element_end(text, i, query_field, plain_only, memo)?;
                        i = end;
                        if stack.is_empty() {
                            return Some(i);
                        }
                        state = COMMA_OR_CLOSE;
                    }
                    _ => {
                        let mut end = None;
                        for literal in [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()]
                        {
                            if bytes.get(i..).is_some_and(|tail| tail.starts_with(literal)) {
                                end = Some(i + literal.len());
                                break;
                            }
                        }
                        let end = end.or_else(|| json_number_end(bytes, i))?;
                        i = end;
                        if stack.is_empty() {
                            return Some(i);
                        }
                        state = COMMA_OR_CLOSE;
                    }
                }
            }
            VALUE_OR_CLOSE => {
                i = skip_hspace(bytes, i);
                if bytes.get(i) == Some(&b']') {
                    stack.pop();
                    i += 1;
                    if stack.is_empty() {
                        return Some(i);
                    }
                    state = COMMA_OR_CLOSE;
                } else {
                    state = VALUE;
                }
            }
            KEY_OR_CLOSE => {
                i = skip_hspace(bytes, i);
                if bytes.get(i) == Some(&b'}') {
                    stack.pop();
                    i += 1;
                    if stack.is_empty() {
                        return Some(i);
                    }
                    state = COMMA_OR_CLOSE;
                } else {
                    state = KEY;
                }
            }
            KEY => {
                i = skip_hspace(bytes, i);
                let (frame, len) = quote_frame_at(bytes, i)?;
                let plain_only = following_key_plain_only && stack.len() == 1;
                if plain_only && !matches!(frame, QuoteFrame::Plain(_)) {
                    return None;
                }
                let mut found = false;
                following_quoted_key_value_starts(bytes, i + len, |value_start| {
                    i = value_start;
                    found = true;
                    true
                });
                if !found {
                    return None;
                }
                state = VALUE;
            }
            COMMA_OR_CLOSE => {
                i = skip_hspace(bytes, i);
                match (stack.last().copied(), bytes.get(i)) {
                    (Some(b'['), Some(b',')) => {
                        i += 1;
                        state = VALUE;
                    }
                    (Some(b'['), Some(b']')) | (Some(b'{'), Some(b'}')) => {
                        stack.pop();
                        i += 1;
                        if stack.is_empty() {
                            return Some(i);
                        }
                    }
                    (Some(b'{'), Some(b',')) => {
                        i += 1;
                        state = KEY;
                    }
                    _ => return None,
                }
            }
            _ => unreachable!("strict JSON scanner state"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuotedKeyMemberMode {
    PlainOnly,
    Representation,
}

/// The end offset of one strict sibling item at `pos`: either a quoted
/// key/value member or one standalone JSON value.
fn strict_json_sibling_item_end(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    quoted_key_members: QuotedKeyMemberMode,
    memo: &mut QuoteCloserMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let i = skip_hspace(bytes, pos);
    if let Some((frame, len)) = quote_frame_at(bytes, i) {
        let allowed = match quoted_key_members {
            QuotedKeyMemberMode::PlainOnly => matches!(frame, QuoteFrame::Plain(_)),
            QuotedKeyMemberMode::Representation => {
                !following_key_plain_only || matches!(frame, QuoteFrame::Plain(_))
            }
        };
        if allowed {
            let mut found = None;
            following_quoted_key_value_starts(bytes, i + len, |value_start| {
                if let Some(end) =
                    strict_json_value_end(text, value_start, query_field, false, memo)
                {
                    found = Some(end);
                    true
                } else {
                    false
                }
            });
            if found.is_some() {
                return found;
            }
        }
    }
    strict_json_value_end(text, i, query_field, following_key_plain_only, memo)
}

/// Whether `pos` opens one complete strict JSON sibling item followed by a
/// clean sibling delimiter. List-continuation callers use this to decide
/// whether a comma terminates the current header value; the following record
/// tail belongs to later fields and is not part of this decision.
fn is_strict_json_sibling_prefix(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let Some(end) = strict_json_sibling_item_end(
        text,
        pos,
        query_field,
        following_key_plain_only,
        QuotedKeyMemberMode::Representation,
        memo,
    ) else {
        return false;
    };
    let bytes = text.as_bytes();
    let i = skip_hspace(bytes, end);
    if i >= bytes.len() || matches!(bytes[i], b'\r' | b'\n' | b',') {
        return true;
    }
    match bytes[i] {
        b')' | b']' | b'}' | b'>' => {
            let mut k = i;
            while matches!(bytes.get(k), Some(b')' | b']' | b'}' | b'>')) {
                k += 1;
            }
            let after = skip_hspace(bytes, k);
            after >= bytes.len()
                || matches!(bytes[after], b'\r' | b'\n' | b',')
                || (matches!(bytes[after], b'"' | b'\'') && is_json_any_quote_tail(bytes, after))
        }
        b'"' | b'\'' => is_json_any_quote_tail(bytes, i),
        _ => false,
    }
}

/// Whether `pos` opens a clean run of unquoted logfmt fields followed by a
/// real record/container boundary. Quoted field values remain ambiguous and
/// are rejected just as they are by the OAuth deferred-suffix scanners.
fn is_clean_unquoted_logfmt_tail(
    text: &str,
    pos: usize,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    if !is_non_anchor_logfmt_field_at(text, pos) {
        return false;
    }
    let bytes = text.as_bytes();
    let mut i = pos;
    let mut tail_only = false;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\r' | b'\n' => return true,
            b'&' => {
                let next = skip_hspace(bytes, i + 1);
                if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                    return true;
                }
                if is_non_anchor_logfmt_field_at(text, next) {
                    i = next;
                    tail_only = false;
                    continue;
                }
                let mut tail_memo = AnchorScanMemo::default();
                return is_strict_structural_quoted_tail_boundary(
                    text,
                    i,
                    query_field,
                    PreservedAnchors::default(),
                    &mut tail_memo,
                );
            }
            b')' | b']' | b'}' | b'>' => {
                let mut tail_memo = AnchorScanMemo::default();
                return is_strict_structural_quoted_tail_boundary(
                    text,
                    i,
                    query_field,
                    PreservedAnchors::default(),
                    &mut tail_memo,
                );
            }
            b'"' | b'\'' => {
                return matches!(bytes.get(i + 1), None | Some(b'\r' | b'\n'))
                    || is_json_outer_quote_closer(text, i, memo);
            }
            b'\\' => return false,
            b',' | b';' => {
                if tail_only {
                    return false;
                }
                let next = skip_hspace(bytes, i + 1);
                if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                    return true;
                }
                if !is_non_anchor_logfmt_field_at(text, next) {
                    return false;
                }
                i = next;
            }
            _ => {
                let Some(c) = text[i..].chars().next() else {
                    return false;
                };
                if is_python_space(c) {
                    let mut next = i + c.len_utf8();
                    while let Some(c) = text.get(next..).and_then(|tail| tail.chars().next()) {
                        if matches!(c, '\r' | '\n') {
                            return true;
                        }
                        if !is_python_space(c) {
                            break;
                        }
                        next += c.len_utf8();
                    }
                    if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                        return true;
                    }
                    tail_only = !is_non_anchor_logfmt_field_at(text, next);
                    i = next;
                } else {
                    if tail_only {
                        return false;
                    }
                    i += c.len_utf8();
                }
            }
        }
    }
    true
}

/// Whether `pos` opens a complete remaining strict JSON sibling sequence and
/// clean record/container tail. Each item is parsed iteratively; a comma or
/// enclosing quote is consumed as structure, never as proof that the remaining
/// bytes are safe.
fn is_strict_json_sibling_sequence(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    quoted_key_members: QuotedKeyMemberMode,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut at = pos;
    loop {
        let Some(end) = strict_json_sibling_item_end(
            text,
            at,
            query_field,
            following_key_plain_only,
            quoted_key_members,
            memo,
        ) else {
            return false;
        };
        let mut end = end;
        loop {
            let i = skip_hspace(bytes, end);
            if i >= n || matches!(bytes[i], b'\r' | b'\n') {
                return true;
            }
            match bytes[i] {
                b',' => {
                    let nxt = skip_hspace(bytes, i + 1);
                    if nxt >= n || matches!(bytes[nxt], b'\r' | b'\n') {
                        return true;
                    }
                    if is_non_anchor_logfmt_field_at(text, nxt) {
                        return is_clean_unquoted_logfmt_tail(text, nxt, query_field, memo);
                    }
                    at = nxt;
                    break;
                }
                b'&' => {
                    let next = skip_hspace(bytes, i + 1);
                    if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                        return true;
                    }
                    if is_non_anchor_logfmt_field_at(text, next) {
                        return is_clean_unquoted_logfmt_tail(text, next, query_field, memo);
                    }
                    let mut tail_memo = AnchorScanMemo::default();
                    return is_strict_structural_quoted_tail_boundary(
                        text,
                        i,
                        query_field,
                        PreservedAnchors::default(),
                        &mut tail_memo,
                    );
                }
                b';' => {
                    let nxt = skip_hspace(bytes, i + 1);
                    return nxt >= n
                        || matches!(bytes[nxt], b'\r' | b'\n')
                        || is_clean_unquoted_logfmt_tail(text, nxt, query_field, memo);
                }
                b')' | b']' | b'}' | b'>' => {
                    let mut k = i;
                    while matches!(bytes.get(k), Some(b')' | b']' | b'}' | b'>')) {
                        k += 1;
                    }
                    let after = skip_hspace(bytes, k);
                    if after >= n || matches!(bytes[after], b'\r' | b'\n') {
                        return true;
                    }
                    match bytes[after] {
                        b',' | b';' => {
                            end = after;
                            continue;
                        }
                        b'"' | b'\'' => {
                            end = after + 1;
                            continue;
                        }
                        b'&' => {
                            end = after;
                            continue;
                        }
                        b'\\' => {
                            let mut tail_memo = AnchorScanMemo::default();
                            return is_strict_structural_quoted_tail_boundary(
                                text,
                                after,
                                query_field,
                                PreservedAnchors::default(),
                                &mut tail_memo,
                            );
                        }
                        _ => {
                            return is_clean_unquoted_logfmt_tail(text, after, query_field, memo);
                        }
                    }
                }
                b'"' | b'\'' => {
                    end = i + 1;
                    continue;
                }
                _ => {
                    if i > end && is_non_anchor_logfmt_field_at(text, i) {
                        return is_clean_unquoted_logfmt_tail(text, i, query_field, memo);
                    }
                    let mut tail_memo = AnchorScanMemo::default();
                    return is_strict_structural_quoted_tail_boundary(
                        text,
                        i,
                        query_field,
                        PreservedAnchors::default(),
                        &mut tail_memo,
                    );
                }
            }
        }
    }
}

/// Whether a complete non-array JSON value starts at `pos` and ends at a
/// clean [`is_json_element_boundary`]. Objects carrying a quoted key delegate
/// their tail check to [`is_complete_following_quoted_key_at_quote_frame`].
fn is_json_value_at_with(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    match bytes.get(pos) {
        Some(&b'{') => {
            let nxt = skip_hspace(bytes, pos + 1);
            if bytes.get(nxt) == Some(&b'}') {
                return is_json_element_boundary(text, nxt + 1);
            }
            is_complete_following_quoted_key_at_quote_frame(
                text,
                nxt,
                query_field,
                following_key_plain_only,
                memo,
            )
        }
        Some(&b'"' | &b'\'' | &b'\\') => {
            json_quoted_element_end(text, pos, query_field, following_key_plain_only, memo)
                .is_some_and(|end| is_json_element_boundary(text, end))
        }
        _ => {
            for literal in [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()] {
                if bytes[pos..].starts_with(literal) {
                    return is_json_element_boundary(text, pos + literal.len());
                }
            }
            json_number_end(bytes, pos).is_some_and(|end| is_json_element_boundary(text, end))
        }
    }
}

/// Whether `pos` (the first non-horizontal-space byte after a `,`) opens any
/// valid JSON sibling: a quoted object key, a quoted string element, an
/// object, a boolean/`null`, an RFC 8259 number, or an array nesting any of
/// those (iteratively, so untrusted `[` runs cannot recurse).
fn is_following_json_sibling(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    is_following_json_sibling_with(
        text,
        pos,
        query_field,
        following_key_plain_only,
        memo,
        false,
    )
}

fn is_following_json_sibling_with(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
    strict_tail: bool,
) -> bool {
    if strict_tail {
        return is_strict_json_sibling_sequence(
            text,
            pos,
            query_field,
            following_key_plain_only,
            QuotedKeyMemberMode::Representation,
            memo,
        );
    }
    let bytes = text.as_bytes();
    if is_complete_following_quoted_key_at_quote_frame(
        text,
        pos,
        query_field,
        following_key_plain_only,
        memo,
    ) {
        return true;
    }
    if bytes.get(pos) == Some(&b'[') {
        let mut i = pos;
        while bytes.get(i) == Some(&b'[') {
            i = skip_hspace(bytes, i + 1);
        }
        if bytes.get(i) == Some(&b']') {
            let mut k = i;
            while bytes.get(k) == Some(&b']') {
                k += 1;
            }
            return is_json_element_boundary(text, k);
        }
        return is_json_value_at_with(text, i, query_field, following_key_plain_only, memo);
    }
    is_json_value_at_with(text, pos, query_field, following_key_plain_only, memo)
}

/// Variant for a double-escaped OAuth value, whose real outer JSON sibling
/// keys are plain quotes; escaped sibling-shaped text remains credential content.
fn classify_even_quote_suffix_with_following_key(
    text: &str,
    quote_pos: usize,
    quote: u8,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> PlainQuoteDecision {
    classify_even_quote_suffix_impl(
        text,
        quote_pos,
        quote,
        query_field,
        following_key_plain_only,
        EvenQuoteSuffixMode::OAuth,
        memo,
    )
}

/// Validate a complete scalar/object sequence for an OAuth quote suffix.
/// Other sibling shapes keep the legacy classifier; bare quoted key/value
/// members remain credential content rather than proving a clean boundary.
fn is_oauth_json_sibling(
    text: &str,
    pos: usize,
    query_field: bool,
    following_key_plain_only: bool,
    memo: &mut QuoteCloserMemo,
) -> bool {
    let bytes = text.as_bytes();
    let structural = matches!(bytes.get(pos), Some(b'{'))
        || (following_key_plain_only
            && matches!(bytes.get(pos), Some(b'[' | b'"' | b'\'' | b'\\')))
        || [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()]
            .iter()
            .any(|literal| {
                bytes
                    .get(pos..)
                    .is_some_and(|tail| tail.starts_with(literal))
            })
        || json_number_end(bytes, pos).is_some();
    if !structural {
        return is_following_json_sibling(text, pos, query_field, following_key_plain_only, memo);
    }
    is_strict_json_sibling_sequence(
        text,
        pos,
        query_field,
        false,
        QuotedKeyMemberMode::PlainOnly,
        memo,
    )
}

fn classify_even_quote_suffix_impl(
    text: &str,
    quote_pos: usize,
    quote: u8,
    query_field: bool,
    following_key_plain_only: bool,
    mode: EvenQuoteSuffixMode,
    memo: &mut QuoteCloserMemo,
) -> PlainQuoteDecision {
    let allow_same_enclosing_quote = mode == EvenQuoteSuffixMode::EscapedContainer;
    let strict_structural_tail = mode == EvenQuoteSuffixMode::OAuth;
    let bytes = text.as_bytes();
    let after = quote_pos + 1;
    let Some(&b) = bytes.get(after) else {
        return PlainQuoteDecision::Close;
    };
    if matches!(b, b'\r' | b'\n') {
        return PlainQuoteDecision::Close;
    }
    match b {
        b',' => {
            let nxt = skip_hspace(bytes, after + 1);
            let sibling = if memo.object_value_tail_only {
                is_complete_following_quoted_key_at_quote_frame(
                    text,
                    nxt,
                    query_field,
                    following_key_plain_only,
                    memo,
                )
            } else if strict_structural_tail {
                is_oauth_json_sibling(text, nxt, query_field, following_key_plain_only, memo)
            } else {
                is_following_json_sibling(text, nxt, query_field, following_key_plain_only, memo)
            };
            if sibling {
                return PlainQuoteDecision::Close;
            }
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, nxt)
            {
                PlainQuoteDecision::DeferSafe
            } else {
                PlainQuoteDecision::Content
            }
        }
        b'}' | b']' | b')' => {
            let mut k = after;
            while matches!(bytes.get(k), Some(b'}' | b']' | b')')) {
                k += 1;
            }
            let nxt = skip_hspace(bytes, k);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n')) {
                return PlainQuoteDecision::Close;
            }
            let other_quote = if quote == b'"' { b'\'' } else { b'"' };
            if is_json_enclosing_quote_tail(bytes, nxt, other_quote)
                || (allow_same_enclosing_quote
                    && matches!(b, b'}' | b']')
                    && is_json_enclosing_quote_tail(bytes, nxt, quote))
            {
                return PlainQuoteDecision::Close;
            }
            if bytes.get(nxt) == Some(&b',') {
                let nxt2 = skip_hspace(bytes, nxt + 1);
                let sibling = if strict_structural_tail {
                    is_oauth_json_sibling(text, nxt2, query_field, following_key_plain_only, memo)
                } else {
                    is_following_json_sibling(
                        text,
                        nxt2,
                        query_field,
                        following_key_plain_only,
                        memo,
                    )
                };
                if sibling {
                    return PlainQuoteDecision::Close;
                }
            }
            if is_non_anchor_logfmt_field_at(text, nxt) {
                PlainQuoteDecision::DeferSafe
            } else {
                PlainQuoteDecision::Content
            }
        }
        b'>' | b';' => {
            let nxt = skip_hspace(bytes, after + 1);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, nxt)
            {
                PlainQuoteDecision::DeferSafe
            } else {
                PlainQuoteDecision::Content
            }
        }
        b'&' => {
            // In a query field the `&` ends the value, but the quote before
            // it may be a repr-escaped inner quote rather than the container
            // closer. Defer until a later plain quote proves it was content;
            // at EOL/EOF an undecided quote still closes the container.
            if query_field
                || matches!(bytes.get(after + 1), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, after + 1)
            {
                PlainQuoteDecision::DeferSafe
            } else {
                PlainQuoteDecision::Content
            }
        }
        b' ' | b'\t' => {
            let nxt = skip_hspace(bytes, after);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, nxt)
            {
                PlainQuoteDecision::DeferSafe
            } else {
                PlainQuoteDecision::Content
            }
        }
        _ => PlainQuoteDecision::Content,
    }
}

/// Whether the plain quote at `quote_pos` closes an outer JSON string whose
/// remaining tail is a closing bracket run or a complete sibling key.
fn is_json_outer_quote_closer(text: &str, quote_pos: usize, memo: &mut QuoteCloserMemo) -> bool {
    let bytes = text.as_bytes();
    let Some(&quote) = bytes.get(quote_pos) else {
        return false;
    };
    if !matches!(quote, b'"' | b'\'') {
        return false;
    }
    let after = quote_pos + 1;
    match bytes.get(after) {
        Some(b',') => {
            let nxt = skip_hspace(bytes, after + 1);
            is_following_json_sibling(text, nxt, false, false, memo)
        }
        Some(b'}' | b']' | b')') => {
            let mut k = after;
            while matches!(bytes.get(k), Some(b'}' | b']' | b')')) {
                k += 1;
            }
            let nxt = skip_hspace(bytes, k);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n')) {
                return true;
            }
            let other_quote = if quote == b'"' { b'\'' } else { b'"' };
            if is_json_enclosing_quote_tail(bytes, nxt, other_quote) {
                return true;
            }
            if bytes.get(nxt) == Some(&b',') {
                let nxt2 = skip_hspace(bytes, nxt + 1);
                if is_following_json_sibling(text, nxt2, false, false, memo) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// Whether the quote at `quote_pos` closes an enclosing JSON/repr outer
/// string around a value frame. Escaped and double-escaped frames delegate
/// directly; a plain `Quoted(inner)` frame only delegates when the other quote
/// kind closes the wrapper, so a same-quote desynchronization still fails
/// closed while genuine cross-quote nesting survives.
fn is_frame_json_outer_quote_closer(
    text: &str,
    quote_pos: usize,
    frame: AuthValueFrame,
    memo: &mut QuoteCloserMemo,
) -> bool {
    match frame {
        AuthValueFrame::EscapedQuoted(_) | AuthValueFrame::DoubleEscapedQuoted(_) => {
            is_json_outer_quote_closer(text, quote_pos, memo)
        }
        AuthValueFrame::Quoted(inner) => {
            matches!(text.as_bytes().get(quote_pos), Some(&outer) if outer != inner)
                && is_json_outer_quote_closer(text, quote_pos, memo)
        }
        AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::Bare { .. } => false,
    }
}

/// Single forward pass for a plain-quote header container: returns the true
/// outer quote closer without backtracking, carrying only a deferred safe
/// closer candidate. Backslash escapes and ``\uXXXX`` spellings stay content;
/// a plain unescaped matching quote always closes, superseding any deferred
/// candidate. An even backslash run before a quote is classified by
/// [`classify_even_quote_suffix`], which keeps repr-escaped JSON inner quotes
/// inside the container while closing at a real outer JSON quote or safe
/// trailing boundary.
fn scan_header_container_closer(
    text: &str,
    start: usize,
    quote: u8,
    query_field: bool,
    quote_closer_memo: &mut QuoteCloserMemo,
) -> AuthQuoteCloser {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut i = start;
    let mut deferred_safe: Option<usize> = None;
    while i < limit {
        let b = bytes[i];
        if matches!(b, b'\r' | b'\n') {
            return deferred_safe
                .map_or(AuthQuoteCloser::UnclosedAtEol(i), AuthQuoteCloser::Closed);
        }
        if b == quote {
            return AuthQuoteCloser::Closed(i);
        }
        if b == b'\\' {
            let run_start = i;
            while i < limit && bytes[i] == b'\\' {
                i += 1;
            }
            let slashes = i - run_start;
            if i >= limit || bytes[i] != quote {
                continue;
            }
            let quote_pos = i;
            if slashes % 2 == 1 {
                i = quote_pos + 1;
                continue;
            }
            match classify_even_quote_suffix(text, quote_pos, quote, query_field, quote_closer_memo)
            {
                PlainQuoteDecision::Close => {
                    return AuthQuoteCloser::Closed(quote_pos);
                }
                PlainQuoteDecision::DeferSafe => {
                    deferred_safe = Some(quote_pos);
                    i = quote_pos + 1;
                    continue;
                }
                PlainQuoteDecision::Content => {
                    i = quote_pos + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    deferred_safe.map_or(
        AuthQuoteCloser::UnclosedAtEol(limit),
        AuthQuoteCloser::Closed,
    )
}

/// Scan forward from `start` for a quoted frame's closer without performing an
/// eager line-end scan on malformed escaped quotes.
///
/// Plain and wrapper frames use [`scan_header_container_closer`]. Nested
/// escaped frames count maximal backslash runs and interpret the run by
/// modular depth: `1 mod 4` is an escaped frame closer, `3 mod 4` an inner
/// escaped quote, and `2 mod 8` / `6 mod 8` the double-escaped closer and
/// inner quote. Noncanonical even runs consult the suffix classifier so a real
/// outer JSON quote still closes cleanly; a plain quote is malformed in a
/// nested frame and is returned as [`AuthQuoteCloser::MalformedAt`].
fn scan_auth_quote_closer(
    text: &str,
    start: usize,
    frame: AuthValueFrame,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> AuthQuoteCloser {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let Some(quote) = auth_frame_quote(frame) else {
        return AuthQuoteCloser::UnclosedAtEol(limit);
    };
    match frame {
        AuthValueFrame::Quoted(_) | AuthValueFrame::WrapperQuoted(_) => {
            scan_header_container_closer(text, start, quote, query_field, memo)
        }
        AuthValueFrame::DoubleEscapedQuoted(_) => {
            let mut i = start;
            while i < limit {
                if matches!(bytes[i], b'\r' | b'\n') {
                    return AuthQuoteCloser::UnclosedAtEol(i);
                }
                if bytes[i] == quote {
                    return AuthQuoteCloser::MalformedAt(i);
                }
                if bytes[i] != b'\\' {
                    i += 1;
                    continue;
                }
                let run_start = i;
                while i < limit && bytes[i] == b'\\' {
                    i += 1;
                }
                let slashes = i - run_start;
                if i >= limit || bytes[i] != quote {
                    continue;
                }
                let quote_pos = i;
                let rem = slashes % 8;
                if rem == 2 {
                    return AuthQuoteCloser::Closed(quote_pos - 2);
                }
                if rem == 6 {
                    i = quote_pos + 1;
                    continue;
                }
                if slashes.is_multiple_of(2)
                    && classify_even_quote_suffix(text, quote_pos, quote, query_field, memo)
                        == PlainQuoteDecision::Close
                {
                    return AuthQuoteCloser::MalformedAt(quote_pos);
                }
                i = quote_pos + 1;
            }
            AuthQuoteCloser::UnclosedAtEol(limit)
        }
        AuthValueFrame::EscapedQuoted(_) => {
            let mut i = start;
            while i < limit {
                if matches!(bytes[i], b'\r' | b'\n') {
                    return AuthQuoteCloser::UnclosedAtEol(i);
                }
                if bytes[i] == quote {
                    return AuthQuoteCloser::MalformedAt(i);
                }
                if bytes[i] != b'\\' {
                    i += 1;
                    continue;
                }
                let run_start = i;
                while i < limit && bytes[i] == b'\\' {
                    i += 1;
                }
                let slashes = i - run_start;
                if i >= limit || bytes[i] != quote {
                    continue;
                }
                let quote_pos = i;
                match slashes % 4 {
                    1 => {
                        if slashes == 1
                            || classify_escaped_even_quote_suffix(
                                text,
                                quote_pos,
                                quote,
                                query_field,
                                memo,
                            ) != PlainQuoteDecision::Content
                        {
                            return AuthQuoteCloser::Closed(quote_pos - 1);
                        }
                        i = quote_pos + 1;
                    }
                    3 => {
                        i = quote_pos + 1;
                    }
                    _ => {
                        if classify_even_quote_suffix(text, quote_pos, quote, query_field, memo)
                            == PlainQuoteDecision::Close
                        {
                            return AuthQuoteCloser::MalformedAt(quote_pos);
                        }
                        i = quote_pos + 1;
                    }
                }
            }
            AuthQuoteCloser::UnclosedAtEol(limit)
        }
        AuthValueFrame::Bare { .. } => AuthQuoteCloser::UnclosedAtEol(limit),
    }
}

/// Closer byte offset for a quoted frame when it closes cleanly on the current
/// line, or `None` when unclosed or malformed (returning immediately on a
/// malformed unescaped quote without scanning to EOL).
fn find_auth_quote_closer(
    text: &str,
    start: usize,
    frame: AuthValueFrame,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> Option<usize> {
    match scan_auth_quote_closer(text, start, frame, query_field, memo) {
        AuthQuoteCloser::Closed(pos) => Some(pos),
        AuthQuoteCloser::UnclosedAtEol(_) | AuthQuoteCloser::MalformedAt(_) => None,
    }
}

/// Cached forward search for the next plain (zero-backslash) quote on a line,
/// used to decide whether a deferred even-run quote is inner content.
#[derive(Clone, Copy, Default)]
struct NextPlainQuoteMemo {
    valid: bool,
    scan_from: usize,
    scanned_end: usize,
    found: Option<usize>,
}

/// One cached forward closer scan for a quote-frame kind, valid for query
/// positions in `scan_from..scanned_to` under the same `query_field` and memo
/// scan context.
#[derive(Clone, Copy, Default)]
struct QuoteCloserSlot {
    valid: bool,
    query_field: bool,
    context: u8,
    scan_from: usize,
    scanned_to: usize,
    closer: Option<usize>,
}

/// Monotonic per-line watermark memo for [`find_auth_quote_closer`] across the
/// four quote-frame shapes (`Plain('"')`, `Plain('\'')`, `Escaped('"')`,
/// `Escaped('\'')`).
///
/// Each slot caches one forward scan of that frame kind on the current line.
/// Callers query positions immediately after an opening quote preceded by `:`
/// or horizontal whitespace (never a backslash), so any query inside
/// `scan_from..scanned_to` shares the exact same outcome without rescanning
/// and every byte of the line is scanned at most once per frame kind.
#[derive(Default)]
struct QuoteCloserMemo {
    slots: [QuoteCloserSlot; 4],
    /// Per-quote cache for the next plain quote before EOL.
    next_plain_quote: [NextPlainQuoteMemo; 2],
    /// True while validating the value of a following sibling key, so the
    /// nested scan treats comma-plus-key suffixes as key presence rather than
    /// recursing into another full key-value validation.
    in_following_key_lookahead: bool,
    /// True while validating one object member's value, so a comma suffix must
    /// open the next quoted key rather than an arbitrary JSON sibling.
    object_value_tail_only: bool,
}

impl QuoteCloserMemo {
    fn scan_context(&self) -> u8 {
        u8::from(self.in_following_key_lookahead) | (u8::from(self.object_value_tail_only) << 1)
    }

    fn next_plain_quote_before_eol(&mut self, text: &str, from: usize, quote: u8) -> Option<usize> {
        let slot = usize::from(quote == b'\'');
        let cached = self.next_plain_quote[slot];
        if cached.valid && from >= cached.scan_from && from <= cached.scanned_end {
            return cached.found;
        }
        let bytes = text.as_bytes();
        let mut i = from;
        let mut found = None;
        let mut scanned_end = bytes.len();
        while i < bytes.len() {
            let b = bytes[i];
            if matches!(b, b'\r' | b'\n') {
                scanned_end = i;
                break;
            }
            if b == quote && (i == 0 || bytes[i - 1] != b'\\') {
                found = Some(i);
                scanned_end = i;
                break;
            }
            i += 1;
        }
        if found.is_none() {
            scanned_end = i;
        }
        self.next_plain_quote[slot] = NextPlainQuoteMemo {
            valid: true,
            scan_from: from,
            scanned_end,
            found,
        };
        found
    }

    fn slot_index(frame: AuthValueFrame) -> Option<usize> {
        match frame {
            AuthValueFrame::Quoted(b'"') | AuthValueFrame::WrapperQuoted(b'"') => Some(0),
            AuthValueFrame::Quoted(b'\'') | AuthValueFrame::WrapperQuoted(b'\'') => Some(1),
            AuthValueFrame::EscapedQuoted(b'"') => Some(2),
            AuthValueFrame::EscapedQuoted(b'\'') => Some(3),
            AuthValueFrame::Quoted(_)
            | AuthValueFrame::EscapedQuoted(_)
            | AuthValueFrame::DoubleEscapedQuoted(_)
            | AuthValueFrame::WrapperQuoted(_)
            | AuthValueFrame::Bare { .. } => None,
        }
    }

    fn find(
        &mut self,
        text: &str,
        start: usize,
        frame: AuthValueFrame,
        query_field: bool,
    ) -> Option<usize> {
        let Some(slot) = Self::slot_index(frame) else {
            return find_auth_quote_closer(text, start, frame, query_field, self);
        };
        let cached = self.slots[slot];
        let context = self.scan_context();
        if cached.valid
            && cached.query_field == query_field
            && cached.context == context
            && start >= cached.scan_from
            && start < cached.scanned_to
        {
            return cached.closer;
        }
        let (stop, closer) = match scan_auth_quote_closer(text, start, frame, query_field, self) {
            AuthQuoteCloser::Closed(pos) => (pos, Some(pos)),
            AuthQuoteCloser::UnclosedAtEol(eol) => (eol, None),
            AuthQuoteCloser::MalformedAt(pos) => (pos, None),
        };
        self.slots[slot] = QuoteCloserSlot {
            valid: true,
            query_field,
            context,
            scan_from: start,
            scanned_to: stop,
            closer,
        };
        closer
    }
}

/// One persistent bracket-stack entry encoded in a single byte: the empty
/// sentinel, a bracket opener with its clean state, or a quote barrier.
#[derive(Clone, Copy, PartialEq, Eq)]
struct BracketEntry(u8);

impl BracketEntry {
    const EMPTY: Self = Self(0);
    const CLEAN: u8 = 0;
    const AFTER_CLOSED_ITEM: u8 = 1;
    const DIRTY: u8 = 2;

    fn opener(kind: u8, state: u8) -> Self {
        Self(1 + kind * 3 + state)
    }

    fn quote(quote: u8, escaped: bool) -> Self {
        let base = match (quote, escaped) {
            (b'"', false) => 13,
            (b'\'', false) => 14,
            (b'"', true) => 15,
            _ => 16,
        };
        Self(base)
    }

    fn opener_parts(self) -> Option<(u8, u8)> {
        if (1..=12).contains(&self.0) {
            let index = self.0 - 1;
            Some((index / 3, index % 3))
        } else {
            None
        }
    }
}

fn bracket_opener_kind(b: u8) -> u8 {
    match b {
        b'(' => 0,
        b'[' => 1,
        b'{' => 2,
        _ => 3,
    }
}

fn bracket_closer_kind(b: u8) -> Option<u8> {
    match b {
        b')' => Some(0),
        b']' => Some(1),
        b'}' => Some(2),
        b'>' => Some(3),
        _ => None,
    }
}

/// One persistent parent-pointer node in the bracket stack. Snapshots never
/// mutate existing nodes, so a saved top index stays valid for every later
/// query regardless of lookup order.
#[derive(Clone, Copy)]
struct BracketNode {
    parent: usize,
    entry: BracketEntry,
}

/// Lazy persistent-snapshot bracket index for one line of text. `tops[i]` is
/// the stack top immediately before byte `i`; `nodes` is append-only with
/// `nodes[0]` the empty sentinel. Construction happens once per lane scan and
/// only when an initial leading bracket closer needs it, so ordinary paths
/// allocate nothing. Every consumed byte pushes at most one node, bounding
/// `nodes.len() <= text.len() + 1` and `tops.len() == text.len()`.
#[derive(Default)]
struct LineBracketTracker {
    tops: Vec<usize>,
    nodes: Vec<BracketNode>,
}

impl LineBracketTracker {
    fn push_node(&mut self, parent: usize, entry: BracketEntry) -> usize {
        let index = self.nodes.len();
        self.nodes.push(BracketNode { parent, entry });
        index
    }

    fn dirty_top(&mut self, cur_top: &mut usize) {
        let node = self.nodes[*cur_top];
        if let Some((kind, state)) = node.entry.opener_parts()
            && state != BracketEntry::DIRTY
        {
            *cur_top = self.push_node(node.parent, BracketEntry::opener(kind, BracketEntry::DIRTY));
        }
    }

    fn mark_after_closed_item(&mut self, cur_top: &mut usize) {
        let node = self.nodes[*cur_top];
        let Some((kind, state)) = node.entry.opener_parts() else {
            return;
        };
        let next_state = match state {
            BracketEntry::CLEAN => BracketEntry::AFTER_CLOSED_ITEM,
            BracketEntry::AFTER_CLOSED_ITEM => BracketEntry::DIRTY,
            _ => return,
        };
        *cur_top = self.push_node(node.parent, BracketEntry::opener(kind, next_state));
    }

    fn rearm_clean(&mut self, cur_top: &mut usize) {
        let node = self.nodes[*cur_top];
        if let Some((kind, state)) = node.entry.opener_parts()
            && kind != 3
            && state == BracketEntry::AFTER_CLOSED_ITEM
        {
            *cur_top = self.push_node(node.parent, BracketEntry::opener(kind, BracketEntry::CLEAN));
        } else {
            self.dirty_top(cur_top);
        }
    }

    fn build(&mut self, text: &str) {
        let bytes = text.as_bytes();
        self.tops = Vec::with_capacity(bytes.len());
        self.nodes = Vec::new();
        self.nodes.push(BracketNode {
            parent: 0,
            entry: BracketEntry::EMPTY,
        });
        let mut cur_top = 0usize;
        let mut outer_quote: Option<(u8, bool, usize)> = None;
        let mut inner_escaped_quote: Option<(u8, usize)> = None;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if matches!(b, b'\r' | b'\n') {
                self.tops.push(cur_top);
                cur_top = 0;
                outer_quote = None;
                inner_escaped_quote = None;
                i += 1;
                continue;
            }
            if let Some((oq, escaped, o_node)) = outer_quote {
                if !escaped {
                    if b == b'\\' {
                        if bytes.get(i + 1) == Some(&b'\\') {
                            self.tops.push(cur_top);
                            self.tops.push(cur_top);
                            self.dirty_top(&mut cur_top);
                            i += 2;
                            continue;
                        }
                        if bytes.get(i + 1) == Some(&oq) {
                            let apostrophe =
                                oq == b'\'' && i > 0 && bytes[i - 1].is_ascii_alphanumeric();
                            if let Some((iq, i_node)) = inner_escaped_quote
                                && iq == oq
                            {
                                self.tops.push(cur_top);
                                self.tops.push(cur_top);
                                cur_top = self.nodes[i_node].parent;
                                inner_escaped_quote = None;
                                self.mark_after_closed_item(&mut cur_top);
                                i += 2;
                                continue;
                            }
                            if inner_escaped_quote.is_none() && !apostrophe {
                                self.tops.push(cur_top);
                                self.tops.push(cur_top);
                                let q_node = self.push_node(cur_top, BracketEntry::quote(oq, true));
                                cur_top = q_node;
                                inner_escaped_quote = Some((oq, q_node));
                                i += 2;
                                continue;
                            }
                            self.tops.push(cur_top);
                            self.tops.push(cur_top);
                            self.dirty_top(&mut cur_top);
                            i += 2;
                            continue;
                        }
                    } else if b == oq {
                        self.tops.push(cur_top);
                        cur_top = self.nodes[o_node].parent;
                        outer_quote = None;
                        inner_escaped_quote = None;
                        self.mark_after_closed_item(&mut cur_top);
                        i += 1;
                        continue;
                    }
                } else if b == b'\\' {
                    if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 2) == Some(&oq) {
                        self.tops.push(cur_top);
                        self.tops.push(cur_top);
                        self.tops.push(cur_top);
                        self.dirty_top(&mut cur_top);
                        i += 3;
                        continue;
                    }
                    if bytes.get(i + 1) == Some(&oq) {
                        self.tops.push(cur_top);
                        self.tops.push(cur_top);
                        cur_top = self.nodes[o_node].parent;
                        outer_quote = None;
                        inner_escaped_quote = None;
                        self.mark_after_closed_item(&mut cur_top);
                        i += 2;
                        continue;
                    }
                }
            } else if b == b'\\' {
                if let Some(&q) = bytes.get(i + 1)
                    && matches!(q, b'"' | b'\'')
                {
                    let apostrophe = q == b'\'' && i > 0 && bytes[i - 1].is_ascii_alphanumeric();
                    self.tops.push(cur_top);
                    self.tops.push(cur_top);
                    if apostrophe {
                        self.dirty_top(&mut cur_top);
                    } else {
                        let q_node = self.push_node(cur_top, BracketEntry::quote(q, true));
                        cur_top = q_node;
                        outer_quote = Some((q, true, q_node));
                    }
                    i += 2;
                    continue;
                }
            } else if matches!(b, b'"' | b'\'') {
                let apostrophe = b == b'\'' && i > 0 && bytes[i - 1].is_ascii_alphanumeric();
                self.tops.push(cur_top);
                if apostrophe {
                    self.dirty_top(&mut cur_top);
                } else {
                    let q_node = self.push_node(cur_top, BracketEntry::quote(b, false));
                    cur_top = q_node;
                    outer_quote = Some((b, false, q_node));
                }
                i += 1;
                continue;
            }
            if matches!(b, b'(' | b'[' | b'{' | b'<') {
                let valid = i == 0
                    || matches!(
                        bytes[i - 1],
                        b'\r'
                            | b'\n'
                            | b' '
                            | b'\t'
                            | b'='
                            | b':'
                            | b','
                            | b';'
                            | b'('
                            | b'['
                            | b'{'
                            | b'<'
                            | b'"'
                            | b'\''
                    );
                self.tops.push(cur_top);
                if valid {
                    let kind = bracket_opener_kind(b);
                    cur_top =
                        self.push_node(cur_top, BracketEntry::opener(kind, BracketEntry::CLEAN));
                } else {
                    self.dirty_top(&mut cur_top);
                }
                i += 1;
                continue;
            }
            if let Some(kind) = bracket_closer_kind(b) {
                self.tops.push(cur_top);
                let node = self.nodes[cur_top];
                if let Some((open_kind, _)) = node.entry.opener_parts()
                    && open_kind == kind
                {
                    cur_top = node.parent;
                    self.mark_after_closed_item(&mut cur_top);
                } else {
                    self.dirty_top(&mut cur_top);
                }
                i += 1;
                continue;
            }
            if b == b',' {
                self.tops.push(cur_top);
                self.rearm_clean(&mut cur_top);
                i += 1;
                continue;
            }
            if matches!(b, b' ' | b'\t') {
                self.tops.push(cur_top);
                i += 1;
                continue;
            }
            self.tops.push(cur_top);
            self.dirty_top(&mut cur_top);
            i += 1;
        }
    }

    fn snapshot_at(&mut self, text: &str, frame_start: usize) -> usize {
        if self.tops.is_empty() && !text.is_empty() {
            self.build(text);
        }
        self.tops.get(frame_start).copied().unwrap_or(0)
    }

    fn match_closer(&self, node: &mut usize, closer: u8) -> bool {
        let Some(kind) = bracket_closer_kind(closer) else {
            return false;
        };
        let Some(cur) = self.nodes.get(*node) else {
            return false;
        };
        if let Some((open_kind, state)) = cur.entry.opener_parts()
            && open_kind == kind
            && state == BracketEntry::CLEAN
        {
            *node = cur.parent;
            true
        } else {
            false
        }
    }
}

/// Where a strict frame-run scan sits inside an auth value: at the initial
/// value boundary, or in the tail after a resolved (`***` or correlation)
/// prefix. Only the initial role applies the context-aware punctuation rules.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StrictValueRole {
    Initial,
    AfterResolvedPrefix,
}

/// Context carried into the frame-run walk for context-aware initial values.
#[derive(Clone, Copy)]
struct StrictFrameContext {
    frame_start: usize,
    role: StrictValueRole,
    comma_blocks_eq: bool,
}

/// One provably stateless unquoted OAuth owner span, reusable while a later
/// probe starts inside it under the exact same anchor context.
#[derive(Clone, Copy, Default)]
struct UnquotedOAuthSpanMemo {
    start: usize,
    raw_end: usize,
    context_key: u8,
    delegable: bool,
}

/// Stack-allocated anchor scan memo hoisted once per lane scan. It carries the
/// per-line quote-closer watermark, two interval slots (one per query-field
/// context) restricted to stateless unquoted OAuth spans, an exact
/// last-candidate cache keyed by anchor
/// context, a cold-path exact-position verdict map for multi-anchor chains,
/// and a nested legacy empty-header-chain map. The `BTreeMap`s allocate only
/// for multi-hop chains and nested legacy chains, so ordinary single-anchor
/// inputs allocate nothing.
#[derive(Default)]
pub(crate) struct AnchorScanMemo {
    quote_closer: QuoteCloserMemo,
    brackets: LineBracketTracker,
    unquoted_oauth_spans: [UnquotedOAuthSpanMemo; 2],
    last_anchor: Option<(usize, u8, bool)>,
    /// Cached chain verdicts keyed by `(anchor_start, context_key)`.
    anchor_verdicts: BTreeMap<(usize, u8), bool>,
    /// While probing one partial owner's own value span, treat any canonical
    /// anchor as a stopping boundary so the iterative multi-anchor chain owns
    /// the verdict instead of the probe scanning past it fail-closed.
    anchor_probe_stop: bool,
    /// Cached nested legacy empty-header-chain verdicts keyed by chain start.
    legacy_empty_chain: BTreeMap<usize, bool>,
}

/// Whether a quoted value frame closes immediately at `pos`: at EOF, a real
/// newline, a plain quote for `Quoted`/`WrapperQuoted`, a single-backslash
/// escaped quote for `EscapedQuoted`, or a double-escaped quote for
/// `DoubleEscapedQuoted`. Used by the opaque branch to check in O(1) that its
/// token fills the entire frame without scanning ahead on rejected candidates.
fn auth_frame_closes_at(bytes: &[u8], pos: usize, frame: AuthValueFrame) -> bool {
    if pos >= bytes.len() || matches!(bytes[pos], b'\r' | b'\n') {
        return true;
    }
    match frame {
        AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => bytes[pos] == quote,
        AuthValueFrame::EscapedQuoted(quote) => {
            bytes[pos] == b'\\' && bytes.get(pos + 1) == Some(&quote)
        }
        AuthValueFrame::DoubleEscapedQuoted(quote) => {
            bytes[pos] == b'\\'
                && bytes.get(pos + 1) == Some(&b'\\')
                && bytes.get(pos + 2) == Some(&quote)
        }
        AuthValueFrame::Bare { .. } => false,
    }
}

/// The single-token value class: everything except Python whitespace, the
/// structural punctuation that ends a header value, quotes, backslashes, and
/// the closing brackets of a rendered frame. `:` is admitted so
/// `ApiKey acct:secret123` masks whole.
fn is_auth_ext_token_byte(c: char) -> bool {
    !(is_python_space(c) || matches!(c, ',' | ';' | '"' | '\'' | '\\' | ')' | ']' | '}' | '>'))
}

/// The stop class of an `#auth-param` token value. `;` and `/` are NOT stops:
/// `SignedHeaders=host;range` and
/// `Credential=AKIA.../20130524/us-east-1/s3/aws4_request` must stay whole.
fn is_auth_param_value_stop(c: char) -> bool {
    is_python_space(c) || matches!(c, ',' | '=' | '"' | '\'' | '\\' | ')' | ']' | '}' | '>')
}

/// Classification of a bare value start after a known auth scheme.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthParamStart {
    /// Does not open an `#auth-param` list; handle as a single bare token.
    NotParam,
    /// Opens a well-formed `#auth-param` (`name = value`).
    Valid,
    /// Opens a malformed `#auth-param` (empty or invalid value after `=`,
    /// such as `username=, response=...` or Unicode whitespace after `=`),
    /// which must fail closed from the given byte offset.
    Malformed(usize),
}

/// The fail-closed end of a bare header value from `from`: stops at the next
/// real `\r`/`\n`, an unescaped literal `\r`/`\n` header separator, or EOF.
/// When `stop_at_amp` is true (a bare `=`-delimited flattened query field),
/// an unquoted `&` also ends the field while `&` inside a quoted `#auth-param`
/// stays inside the value.
fn auth_bare_fail_closed_end(text: &str, from: usize, stop_at_amp: bool) -> usize {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut i = from;
    let mut memo = QuoteCloserMemo::default();
    while i < limit {
        if let Some((frame, open_len)) = auth_param_quote_frame(bytes, i)
            && (stop_at_amp || matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_)))
        {
            match scan_auth_quote_closer(text, i + open_len, frame, stop_at_amp, &mut memo) {
                AuthQuoteCloser::Closed(closer) => {
                    i = closer + auth_frame_closer_len(frame);
                    continue;
                }
                AuthQuoteCloser::MalformedAt(pos)
                    if matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_))
                        && is_json_outer_quote_closer(text, pos, &mut memo) =>
                {
                    return pos;
                }
                AuthQuoteCloser::MalformedAt(pos) => {
                    return memchr2_iter(b'\r', b'\n', &bytes[pos..])
                        .next()
                        .map_or(limit, |offset| pos + offset);
                }
                AuthQuoteCloser::UnclosedAtEol(eol) => return eol,
            }
        }
        match bytes[i] {
            b'\r' | b'\n' => return i,
            b'&' if stop_at_amp => return i,
            b'\\' => match bytes.get(i + 1) {
                Some(b'n' | b'r') => return i,
                Some(b'\\') => i += 2,
                _ => i += 1,
            },
            _ => i += 1,
        }
    }
    limit
}

/// Whether the byte at `i` cleanly follows a closed quoted `#auth-param`
/// value: EOF, Python whitespace, a list/record separator, a structural
/// closer, an outer quote, or a literal `\n`/`\r`/`\"`/`\'` escape. Anything
/// else glued directly to the closing quote (such as `id="unclosed,mac="SECRET`,
/// where the next parameter's opening quote was mistaken for a closer) marks
/// quote desynchronization and fails closed to the bare record end.
fn is_auth_param_quoted_tail_boundary(text: &str, i: usize) -> bool {
    match text[i..].chars().next() {
        None => true,
        Some(c) if is_python_space(c) => true,
        Some(',' | ';' | '&' | ')' | ']' | '}' | '>' | '"' | '\'') => true,
        Some('\\') => matches!(text.as_bytes().get(i + 1), Some(b'n' | b'r' | b'"' | b'\'')),
        Some(_) => false,
    }
}

/// Classify whether a bare value starting at `i` opens a structural
/// `#auth-param` (`token [ \t]* = [ \t]* ( token / quoted-string )`), a
/// malformed `#auth-param` whose value is missing or invalid, or a single
/// token. Uses the exact same quote-frame and `is_auth_param_value_stop`
/// classification as [`auth_param_list_end`] so the detector and parser never
/// disagree, while keeping `token68` padding shapes such as `Basic abc==` and
/// `Basic dXNlcjpwYXNz=)` in the single-token branch.
fn classify_auth_param_start(text: &str, mut i: usize) -> AuthParamStart {
    let bytes = text.as_bytes();
    if !bytes.get(i).is_some_and(u8::is_ascii_alphanumeric) {
        return AuthParamStart::NotParam;
    }
    i += 1;
    while bytes
        .get(i)
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        i += 1;
    }
    i = skip_hspace(bytes, i);
    if bytes.get(i) != Some(&b'=') {
        return AuthParamStart::NotParam;
    }
    i = skip_hspace(bytes, i + 1);
    if auth_param_quote_frame(bytes, i).is_some() {
        return AuthParamStart::Valid;
    }
    let Some(c) = text[i..].chars().next() else {
        return AuthParamStart::NotParam;
    };
    if !is_auth_param_value_stop(c) && c != ';' {
        return AuthParamStart::Valid;
    }
    // `=` followed by another `=`, a closing frame delimiter, `;`, or a real
    // line break is a single `token68` ending in padding (e.g. `Basic abc==`
    // or `Basic dXNlcjpwYXNz=)`), not a malformed parameter list.
    if matches!(c, '=' | ';' | ')' | ']' | '}' | '>' | '\r' | '\n') {
        return AuthParamStart::NotParam;
    }
    AuthParamStart::Malformed(i)
}

/// The value frame a `#auth-param` value opens with at `i`, and the byte
/// length of that opening marker: a literal quote (`Quoted`), an escaped
/// quote (`EscapedQuoted`), or a double-escaped quote
/// (`DoubleEscapedQuoted`), or `None` for an unquoted token value. Shared by
/// [`classify_auth_param_start`] and [`auth_param_list_end`] so the detector
/// and the parser agree on the shape.
fn auth_param_quote_frame(bytes: &[u8], i: usize) -> Option<(AuthValueFrame, usize)> {
    match bytes.get(i) {
        Some(&quote @ (b'"' | b'\'')) => Some((AuthValueFrame::Quoted(quote), 1)),
        Some(b'\\') => {
            if let Some(&b'\\') = bytes.get(i + 1)
                && let Some(&quote @ (b'"' | b'\'')) = bytes.get(i + 2)
            {
                return Some((AuthValueFrame::DoubleEscapedQuoted(quote), 3));
            }
            match bytes.get(i + 1) {
                Some(&quote @ (b'"' | b'\'')) => Some((AuthValueFrame::EscapedQuoted(quote), 2)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The end of the comma-separated `#auth-param` list starting at `from`, plus
/// whether the list carried a comma, a quoted parameter value, or a fail-closed
/// malformed/colliding parameter value.
///
/// Quoted parameter values honour escapes; an unclosed quote, a quote-desynced
/// tail (`id="unclosed,mac="SECRET`), a malformed, empty, or non-parameter
/// element introduced after `,`, or an unquoted value colliding with `=` fails
/// closed to the bare line/record boundary instead of leaving trailing
/// elements exposed. Trailing log fields that are not comma-introduced
/// (`status=200` after a space or `; next=ok`) are not part of the list, so
/// the mask stops before them. When `separators` is supplied (the allowlist
/// cold path), each top-level comma transition this parser crosses is recorded
/// directly; [`mask_header_lane_edits`] trims any trailing entry whose next
/// offset extends past the final clamped span end. Each element is inspected a
/// bounded number of times and the walk only moves forward, so the scan stays
/// linear.
fn auth_param_list_end_detailed(
    text: &str,
    from: usize,
    stop_at_amp: bool,
    memo: &mut QuoteCloserMemo,
    mut separators: Option<&mut Vec<(usize, usize)>>,
) -> (usize, bool) {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut i = from;
    let mut last_value_end = from;
    let mut after_comma = false;
    let mut saw_comma_or_quote = false;
    loop {
        if !bytes.get(i).is_some_and(u8::is_ascii_alphanumeric) {
            return (
                if after_comma {
                    auth_bare_fail_closed_end(text, i, stop_at_amp)
                } else {
                    last_value_end
                },
                saw_comma_or_quote,
            );
        }
        i += 1;
        while i < limit
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'-'))
        {
            i += 1;
        }
        i = skip_hspace(bytes, i);
        if i >= limit || bytes[i] != b'=' {
            return (
                if after_comma {
                    auth_bare_fail_closed_end(text, i, stop_at_amp)
                } else {
                    last_value_end
                },
                saw_comma_or_quote,
            );
        }
        i = skip_hspace(bytes, i + 1);
        if i >= limit {
            return (
                if after_comma {
                    auth_bare_fail_closed_end(text, i, stop_at_amp)
                } else {
                    last_value_end
                },
                saw_comma_or_quote,
            );
        }
        // The parameter value: a literal or escaped quoted string, or one
        // token. The escaped shape must be consumed here, because the
        // structural detector accepts it: stopping on its backslash would
        // mask the parameter name and leave the value.
        match auth_param_quote_frame(bytes, i) {
            Some((frame, open_len)) => {
                saw_comma_or_quote = true;
                match scan_auth_quote_closer(text, i + open_len, frame, stop_at_amp, memo) {
                    AuthQuoteCloser::Closed(closer) => {
                        i = closer + auth_frame_closer_len(frame);
                        if !is_auth_param_quoted_tail_boundary(text, i) {
                            return (auth_bare_fail_closed_end(text, i, stop_at_amp), true);
                        }
                    }
                    AuthQuoteCloser::MalformedAt(pos)
                        if matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_))
                            && is_json_outer_quote_closer(text, pos, memo) =>
                    {
                        return (pos, true);
                    }
                    AuthQuoteCloser::MalformedAt(pos) => {
                        let eol = memchr2_iter(b'\r', b'\n', &bytes[pos..])
                            .next()
                            .map_or(limit, |offset| pos + offset);
                        return (eol, true);
                    }
                    AuthQuoteCloser::UnclosedAtEol(eol) => {
                        return (eol, true); // unclosed value: fail closed at the line end
                    }
                }
            }
            None => {
                let value_start = i;
                while let Some(c) = text[i..].chars().next() {
                    if is_auth_param_value_stop(c) || (stop_at_amp && c == '&') {
                        break;
                    }
                    i += c.len_utf8();
                }
                if i == value_start || bytes.get(i) == Some(&b'=') {
                    return (auth_bare_fail_closed_end(text, i, stop_at_amp), true);
                }
            }
        }
        last_value_end = i;
        let after = skip_hspace(bytes, i);
        if after < limit && bytes[after] == b',' {
            i = skip_hspace(bytes, after + 1);
            if i < limit && !matches!(bytes[i], b'\r' | b'\n') {
                after_comma = true;
                saw_comma_or_quote = true;
                if let Some(seps) = separators.as_deref_mut() {
                    seps.push((after, i));
                }
                continue;
            }
        }
        break;
    }
    (last_value_end, saw_comma_or_quote)
}

/// The end of the comma-separated `#auth-param` list starting at `from`.
fn auth_param_list_end(
    text: &str,
    from: usize,
    stop_at_amp: bool,
    memo: &mut QuoteCloserMemo,
) -> usize {
    auth_param_list_end_detailed(text, from, stop_at_amp, memo, None).0
}

/// Whether a scheme-less token is credential-shaped: it must carry an ASCII
/// letter and at least one credential tell. The four tells spare ordinary
/// prose and 2-word PascalCase enum names such as `PermissionDenied` and
/// `InvalidSignature` (dropping the leading byte leaves only one uppercase
/// letter in their tail).
fn is_opaque_auth_credential(token: &[u8]) -> bool {
    if !token.iter().any(u8::is_ascii_alphabetic) {
        return false;
    }
    let digit = token.iter().any(u8::is_ascii_digit);
    let punctuation = token
        .iter()
        .any(|b| matches!(b, b'_' | b'.' | b'+' | b'/' | b'=' | b'~'));
    let tail = &token[1..];
    let mixed_case = tail.iter().filter(|b| b.is_ascii_uppercase()).count() >= 2
        && tail.iter().filter(|b| b.is_ascii_lowercase()).count() >= 2;
    let hyphenated = token
        .windows(3)
        .any(|w| w[1] == b'-' && w[0].is_ascii_alphanumeric() && w[2].is_ascii_alphanumeric());
    digit || punctuation || mixed_case || hyphenated
}

/// The byte end of an ASCII case-insensitive prefix match at `at`, or `None`.
/// The extended auth-header lane's scheme and header tables are ASCII CI (its
/// spec's own spelling), so an exotic Unicode fold (`ſ` for `s`, `K` for `k`)
/// is not a scheme or header letter here, unlike the older lanes'
/// `starts_with_re_ci` tables.
fn starts_with_ascii_ci(text: &str, at: usize, needle: &[u8]) -> Option<usize> {
    let bytes = text.as_bytes();
    let end = at.checked_add(needle.len())?;
    (end <= bytes.len() && bytes[at..end].eq_ignore_ascii_case(needle)).then_some(end)
}

/// The credential span of one `Authorization`/`Proxy-Authorization` value at
/// `value_start`, or `None`. The structural grammar (RFC 9110 §11.4):
///
/// * a closed-table scheme followed by `[ \t]+`: the whole remainder of
///   a quoted frame masks, while a bare value is either a comma-separated
///   `#auth-param` list or one single token;
/// * otherwise one scheme-less `token68` run at a clean boundary (the whole
///   value inside a quoted frame) that clears [`OPAQUE_AUTH_MIN_BYTES`] plus a
///   credential tell.
///
/// A span that would re-mask the already-masked `***` is refused, so the pass
/// is a one-round value fixed point. This lane never walks a comma list, so it
/// ignores `separators` and every span stays atomic.
#[expect(
    clippy::too_many_arguments,
    reason = "shared delimiter-lane callback threads the value frame, anchors, and scan memo"
)]
fn auth_extended_value(
    text: &str,
    value_start: usize,
    frame_start: usize,
    frame: AuthValueFrame,
    query_field: bool,
    _separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    // The closed-table scheme plus horizontal whitespace is the cheapest
    // accept signal, so it is tested before any frame scan happens.
    if let Some(scheme_end) = leading_known_scheme_end(text, value_start) {
        return known_scheme_credential(
            text,
            scheme_end,
            value_start,
            frame_start,
            frame,
            query_field,
            KnownSchemeBareMode::SingleToken(anchors),
            memo,
        );
    }
    // The opaque branch judges the token run and its credential tells, then
    // checks the right frame boundary in O(1), so a rejected candidate costs
    // only its own bytes and never scans the rest of the line.
    let token = opaque_auth_token(bytes, value_start)?;
    let end = token.1;
    let (token, whole_value) = match frame {
        AuthValueFrame::Bare { .. } => {
            let clamped_end =
                anchor_prefix_end(text, token.0, token.1, anchors, query_field, memo)?;
            if clamped_end < token.1 {
                let clamped = &bytes[token.0..clamped_end];
                if clamped.len() < OPAQUE_AUTH_MIN_BYTES || !is_opaque_auth_credential(clamped) {
                    return None;
                }
                ((token.0, clamped_end), true)
            } else {
                let whole = text[end..]
                    .chars()
                    .next()
                    .is_none_or(|c| !is_auth_ext_token_byte(c));
                (token, whole)
            }
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::WrapperQuoted(_) => {
            let whole = auth_frame_closes_at(bytes, skip_hspace(bytes, end), frame);
            (token, whole)
        }
    };
    if !whole_value {
        return None;
    }
    checked_auth_span(text, token)
}

/// The byte end of a closed-table auth scheme at `value_start` followed by
/// horizontal whitespace, or `None`.
fn leading_known_scheme_end(text: &str, value_start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    AUTH_HEADER_SCHEMES.iter().find_map(|scheme| {
        let end = starts_with_ascii_ci(text, value_start, scheme.as_bytes())?;
        matches!(bytes.get(end), Some(b' ' | b'\t')).then_some(end)
    })
}

/// Whether a byte is one of the structural stops, including quote and escape
/// frames, that can separate a bare-token prefix from a nested known-scheme word.
fn is_auth_token_stop_punct(b: u8) -> bool {
    matches!(
        b,
        b',' | b';' | b'"' | b'\'' | b'\\' | b')' | b']' | b'}' | b'>'
    )
}

/// Start of a punctuated nested known-scheme word ending at `region_end` when
/// horizontal whitespace follows it, or `None`. The scheme word must start
/// after `region_start` so a space-separated leading scheme word (owned by
/// the single-token grammar or the strict nested-scheme loop) is not treated
/// as a punctuated suffix, and the region never crosses an unquoted `&`
/// query boundary.
fn punctuated_nested_scheme_start(
    text: &str,
    region_start: usize,
    region_end: usize,
    query_field: bool,
) -> Option<usize> {
    let bytes = text.as_bytes();
    if !matches!(bytes.get(region_end), Some(b' ' | b'\t')) {
        return None;
    }
    if query_field && bytes[region_start..region_end].contains(&b'&') {
        return None;
    }
    auth_header_scheme_suffix_start(text, region_start, region_end)
        .filter(|&scheme_start| scheme_start > region_start)
}

/// How a bare non-parameter credential after a known scheme is resolved:
/// `SingleToken` (`auth_headers_extended`) stops at the end of one token,
/// while `Strict` (`auth_headers_strict`) resolves the RFC 9110
/// single-credential boundary through [`strict_known_scheme_bare_value`], so
/// trailing log prose survives while nested schemes, unclosed or
/// quote-desynchronized values, and closer-led values fail closed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KnownSchemeBareMode {
    SingleToken(PreservedAnchors),
    Strict(PreservedAnchors),
}

/// The known-scheme arm shared by `auth_headers_extended` and
/// `auth_headers_strict`: the scheme is already matched and followed by
/// horizontal whitespace at `scheme_end`. A bare value is the comma-separated
/// `#auth-param` list or a bare non-parameter credential resolved according to
/// `bare_mode`; a quoted frame masks whole up to its closer. A header with no
/// value before the line/record end is not a mask, so a rejected candidate
/// costs O(1) here rather than a scan of the line.
#[expect(
    clippy::too_many_arguments,
    reason = "known-scheme resolver threads the scheme, value frame, anchors, and scan memo"
)]
fn known_scheme_credential(
    text: &str,
    scheme_end: usize,
    value_start: usize,
    frame_start: usize,
    frame: AuthValueFrame,
    delimiter_query_field: bool,
    bare_mode: KnownSchemeBareMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let start = skip_hspace(bytes, scheme_end);
    if start >= bytes.len()
        || matches!(bytes[start], b'\r' | b'\n')
        || is_pem_private_key_header_at(bytes, start)
    {
        return None;
    }
    match frame {
        AuthValueFrame::Bare { query_field } => {
            if let KnownSchemeBareMode::Strict(anchors) = bare_mode
                && let Some(candidate) = classify_anchor_at(text, start)
            {
                if is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
                    return None;
                }
                let end = strict_known_scheme_bare_fail_closed_end(
                    text,
                    start,
                    query_field,
                    anchors,
                    memo,
                );
                return checked_auth_span(text, (start, end));
            }
            if let KnownSchemeBareMode::SingleToken(anchors) = bare_mode
                && let Some(candidate) = classify_anchor_at(text, start)
                && is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
            {
                return None;
            }
            match classify_auth_param_start(text, start) {
                // Detector and parser share the same value-stop and quote-frame
                // classification: a valid start always parses at least its first
                // parameter and fails closed on any mid-list malformed parameter,
                // while a malformed first parameter fails closed to the bare
                // line/record end rather than masking only `name=` and exposing
                // the remaining credential material.
                AuthParamStart::Valid => checked_auth_span(
                    text,
                    (
                        start,
                        auth_param_list_end(text, start, query_field, &mut memo.quote_closer),
                    ),
                ),
                AuthParamStart::Malformed(pos) => checked_auth_span(
                    text,
                    (start, auth_bare_fail_closed_end(text, pos, query_field)),
                ),
                AuthParamStart::NotParam => match bare_mode {
                    KnownSchemeBareMode::SingleToken(anchors) => {
                        single_token_known_scheme_bare_value(
                            text,
                            start,
                            query_field,
                            anchors,
                            memo,
                        )
                    }
                    KnownSchemeBareMode::Strict(anchors) => strict_known_scheme_bare_value(
                        text,
                        start,
                        frame_start,
                        query_field,
                        anchors,
                        memo,
                    ),
                },
            }
        }
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::WrapperQuoted(_) => {
            let outcome = scan_auth_quote_closer(
                text,
                start,
                frame,
                delimiter_query_field,
                &mut memo.quote_closer,
            );
            if let KnownSchemeBareMode::Strict(anchors) = bare_mode
                && let Some(span) = strict_value_derived_glued_tail_span(
                    text,
                    value_start,
                    frame,
                    outcome,
                    frame_start,
                    delimiter_query_field,
                    anchors,
                    memo,
                )
            {
                return Some(span);
            }
            let frame_end = match frame {
                AuthValueFrame::Quoted(_) | AuthValueFrame::WrapperQuoted(_) => match outcome {
                    AuthQuoteCloser::Closed(pos)
                    | AuthQuoteCloser::UnclosedAtEol(pos)
                    | AuthQuoteCloser::MalformedAt(pos) => pos,
                },
                _ => match outcome {
                    AuthQuoteCloser::Closed(pos) | AuthQuoteCloser::UnclosedAtEol(pos) => pos,
                    AuthQuoteCloser::MalformedAt(pos) => memchr2_iter(b'\r', b'\n', &bytes[pos..])
                        .next()
                        .map_or(bytes.len(), |offset| pos + offset),
                },
            };
            if start >= frame_end {
                return None;
            }
            checked_auth_span(text, (start, frame_end))
        }
    }
}

/// The `auth_headers_extended` bare non-parameter credential at `start`: one
/// token, plus a punctuated nested known scheme that would otherwise leak the
/// credential behind the single-token stop. A punctuated nested scheme fails
/// closed through the shared strict tail scanner; every other candidate keeps
/// the original single-token span.
fn single_token_known_scheme_bare_value(
    text: &str,
    start: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if let Some(resolved) =
        known_scheme_quoted_frame_credential(text, start, start, query_field, anchors, memo)
    {
        return resolved;
    }
    let token_end = if let Some((_, end)) = value_end(text, start, is_auth_ext_token_byte) {
        let clamped_end = anchor_prefix_end(text, start, end, anchors, query_field, memo)?;
        if clamped_end < end {
            return checked_auth_span(text, (start, clamped_end));
        }
        if let Some(scheme_start) = punctuated_nested_scheme_start(text, start, end, query_field) {
            let fail_end = strict_known_scheme_bare_fail_closed_end(
                text,
                scheme_start,
                query_field,
                anchors,
                memo,
            );
            return checked_auth_span(text, (start, fail_end));
        }
        end
    } else {
        start
    };
    if query_field && bytes[start..token_end].contains(&b'&') {
        return checked_auth_span(text, (start, token_end));
    }
    if matches!(bytes.get(token_end), Some(&b) if is_auth_token_stop_punct(b))
        && let Some(fail_end) = stop_punct_nested_scheme_fail_closed_end(
            text,
            start,
            token_end,
            query_field,
            anchors,
            memo,
        )
    {
        return checked_auth_span(text, (start, fail_end));
    }
    checked_auth_span(text, (start, token_end))
}

/// Resolve a punctuated nested known scheme sitting behind a stop-punctuation
/// run at `cursor`: return the fail-closed end of the nested credential when a
/// known-scheme word follows the run and horizontal whitespace, or `None` to
/// keep the original single-token span.
fn stop_punct_nested_scheme_fail_closed_end(
    text: &str,
    start: usize,
    cursor: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = cursor;
    while matches!(bytes.get(at), Some(&b) if is_auth_token_stop_punct(b)) {
        while matches!(bytes.get(at), Some(&b) if is_auth_token_stop_punct(b)) {
            at += 1;
        }
        let (_, token_end) = value_end(text, at, is_auth_ext_token_byte)?;
        if query_field && bytes[at..token_end].contains(&b'&') {
            return None;
        }
        if anchor_prefix_end(text, at, token_end, anchors, query_field, memo)
            .is_none_or(|clamped| clamped < token_end)
        {
            return None;
        }
        if let Some(scheme_start) =
            punctuated_nested_scheme_start(text, start, token_end, query_field)
        {
            return Some(strict_known_scheme_bare_fail_closed_end(
                text,
                scheme_start,
                query_field,
                anchors,
                memo,
            ));
        }
        if !matches!(bytes.get(token_end), Some(&b) if is_auth_token_stop_punct(b)) {
            return None;
        }
        at = token_end;
    }
    None
}

/// Resolve a quote, escaped-quote, or double-escaped-quote credential frame at
/// `cur` through the shared strict quoted grammar. Returns `None` when `cur`
/// does not open one of those frames, and `Some(resolved)` otherwise so an
/// empty outer quote frame (which resolves to `None`) is not retried as a bare
/// token.
fn known_scheme_quoted_frame_credential(
    text: &str,
    start: usize,
    cur: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<Option<(usize, usize)>> {
    let (frame, open_len) = auth_param_quote_frame(text.as_bytes(), cur)?;
    Some(strict_known_scheme_quoted(
        text,
        start,
        cur + open_len,
        frame,
        query_field,
        anchors,
        memo,
    ))
}

/// The bare non-parameter credential after a known scheme, resolved at the
/// RFC 9110 single-credential boundary so trailing log prose survives.
///
/// A nested known scheme (`Bearer Token <value>`) is unwrapped with one
/// monotonic cursor, so the whole credential from `start` masks as one value.
/// A punctuated nested scheme suffix (`/Token <value>`, `abc,Token <value>`)
/// fails closed through the shared strict tail scanner instead of letting the
/// token boundary leave the nested credential visible.
/// The walk stops at end of line, a following header or PEM anchor, an
/// `#auth-param` list (which then owns the span), or a byte that closes an
/// enclosing frame or flattened field. The credential itself is one ordinary
/// token, one quoted string closed at a clean tail boundary, or a closer-led
/// run that fails closed to the record end. An exact `***` or correlation
/// token is the already-redacted form and stays (see [`checked_auth_span`] and
/// [`except_correlation_tokens`]), as does the prose after a resolved
/// credential. The cursor only moves forward and each byte is inspected a
/// bounded number of times, so the scan is O(N).
fn strict_known_scheme_bare_value(
    text: &str,
    start: usize,
    frame_start: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let initial_cur = skip_python_non_eol_space(text, start);
    let mut cur = initial_cur;
    if cur >= bytes.len() || matches!(bytes[cur], b'\r' | b'\n') {
        return None;
    }
    if let Some(candidate) = classify_anchor_at(text, cur) {
        if is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
            return None;
        }
        let end = strict_known_scheme_bare_fail_closed_end(text, cur, query_field, anchors, memo);
        return checked_auth_span(text, (start, end));
    }
    if legacy_auth_header_anchor_value_start(text, cur, true).is_some() {
        let end = strict_known_scheme_bare_fail_closed_end(text, cur, query_field, anchors, memo);
        return checked_auth_span(text, (start, end));
    }
    if is_anchor_at(text, cur, anchors, query_field, memo) {
        return None;
    }
    // Unwrap nested known schemes. Every step advances `cur` past its own
    // scheme word and separator, and the anchor, frame, and `#auth-param`
    // tests run at most `MAX_STRICT_ANCHOR_LEN` bytes and one token ahead, so
    // the walk inspects each byte only a bounded number of times.
    while let Some(scheme_end) = AUTH_HEADER_SCHEMES
        .iter()
        .find_map(|scheme| starts_with_ascii_ci(text, cur, scheme.as_bytes()))
    {
        if !matches!(bytes.get(scheme_end), Some(b' ' | b'\t')) {
            break;
        }
        let next = skip_python_non_eol_space(text, skip_hspace(bytes, scheme_end));
        if next < bytes.len() && !matches!(bytes[next], b'\r' | b'\n') {
            if let Some(candidate) = classify_anchor_at(text, next) {
                if !is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
                    let end = strict_known_scheme_bare_fail_closed_end(
                        text,
                        next,
                        query_field,
                        anchors,
                        memo,
                    );
                    return checked_auth_span(text, (start, end));
                }
            } else if legacy_auth_header_anchor_value_start(text, next, true).is_some() {
                let end = strict_known_scheme_bare_fail_closed_end(
                    text,
                    next,
                    query_field,
                    anchors,
                    memo,
                );
                return checked_auth_span(text, (start, end));
            }
        }
        if next >= bytes.len()
            || matches!(bytes[next], b'\r' | b'\n')
            || is_anchor_at(text, next, anchors, query_field, memo)
            || is_anchor_separator_at(text, next, anchors, query_field, memo)
            || is_empty_outer_frame_at(text, next, query_field, anchors, memo)
            || matches!(
                bytes.get(next),
                Some(b'\\')
                    if matches!(bytes.get(next + 1), None | Some(b'n' | b'r'))
                        || (bytes.get(next + 1) == Some(&b't')
                            && is_anchor_at(text, next + 2, anchors, query_field, memo))
            )
        {
            // The inner scheme word is the credential: the ordinary
            // single-token arm below masks it and the anchor or empty frame
            // that follows survives untouched.
            break;
        }
        match classify_auth_param_start(text, next) {
            AuthParamStart::Valid => {
                return checked_auth_span(
                    text,
                    (
                        start,
                        auth_param_list_end(text, next, query_field, &mut memo.quote_closer),
                    ),
                );
            }
            AuthParamStart::Malformed(pos) => {
                return checked_auth_span(
                    text,
                    (start, auth_bare_fail_closed_end(text, pos, query_field)),
                );
            }
            AuthParamStart::NotParam => cur = next,
        }
    }
    if let Some(resolved) =
        known_scheme_quoted_frame_credential(text, start, cur, query_field, anchors, memo)
    {
        return resolved;
    }
    if bytes.get(cur) == Some(&b'\\') {
        return match bytes.get(cur + 1) {
            None | Some(b'n' | b'r') => None,
            Some(_) => checked_auth_span(
                text,
                (
                    start,
                    strict_known_scheme_bare_fail_closed_end(text, cur, query_field, anchors, memo),
                ),
            ),
        };
    }
    if matches!(bytes.get(cur), Some(b'&' | b')' | b']' | b'}' | b'>')) {
        let context = (cur == initial_cur).then_some(StrictFrameContext {
            frame_start,
            role: StrictValueRole::Initial,
            comma_blocks_eq: false,
        });
        let content =
            strict_outer_frame_content_start(text, cur, query_field, anchors, memo, context)?;
        if let Some((frame, open_len)) = auth_param_quote_frame(bytes, content) {
            return strict_known_scheme_quoted(
                text,
                start,
                content + open_len,
                frame,
                query_field,
                anchors,
                memo,
            );
        }
        let end =
            strict_known_scheme_bare_fail_closed_end(text, content, query_field, anchors, memo);
        return checked_auth_span(text, (start, end));
    }
    if bytes[cur..].starts_with(b"***") && is_anchor_at(text, cur + 3, anchors, query_field, memo) {
        return checked_auth_span(text, (start, cur + 3));
    }
    let mut end = cur;
    let mut legacy_name_start: Option<usize> = None;
    let mut legacy_name_separator: Option<usize> = None;
    while let Some(c) = text[end..].chars().next() {
        if !is_auth_ext_token_byte(c)
            || c == '&'
            || is_anchor_separator_at(text, end, anchors, query_field, memo)
        {
            break;
        }
        let next_index = end + c.len_utf8();
        let is_separator = if c.is_ascii() {
            !is_ascii_word_byte(c as u8) && !matches!(c, '-' | '"' | '\'' | '\\')
        } else {
            true
        };
        if is_separator
            && is_reserved_anchor_shape_at(text, next_index)
            && !is_following_header_anchor_boundary_at(text, next_index, anchors, query_field, memo)
        {
            let fail_end =
                strict_known_scheme_bare_fail_closed_end(text, end, query_field, anchors, memo);
            return checked_auth_span(text, (start, fail_end));
        }
        if c == '-'
            && let Some(name_start) = legacy_name_start
            && name_start < end
            && legacy_header_scheme_frame_end(
                text,
                end + 1,
                &["authorization"],
                b":",
                Some(HeaderBoundary::WordByte),
            )
            .is_some()
        {
            if anchors.auth_legacy {
                if name_start == cur + 3 && bytes[cur..].starts_with(b"***") {
                    return checked_auth_span(text, (start, cur + 3));
                }
                let anchor_start = legacy_name_separator.unwrap_or(name_start);
                if anchor_start == cur {
                    return None;
                }
                return checked_auth_span(text, (start, anchor_start));
            }
            let fail_end =
                strict_known_scheme_bare_fail_closed_end(text, end, query_field, anchors, memo);
            return checked_auth_span(text, (start, fail_end));
        }
        if c.is_ascii_alphanumeric() {
            if legacy_name_start.is_none() {
                legacy_name_start = Some(end);
            }
        } else if !matches!(c, '_' | '.' | '-') {
            legacy_name_start = None;
            legacy_name_separator = Some(end);
        }
        end += c.len_utf8();
    }
    if end == cur {
        if cur == initial_cur && matches!(bytes.get(cur), Some(b',' | b';')) {
            let semicolon_query_guard = bytes.get(cur) == Some(&b';')
                && !query_field
                && bytes.get(cur + 1) == Some(&b'&')
                && is_strict_field_or_delegable_anchor_at(
                    text,
                    cur + 2,
                    anchors,
                    query_field,
                    memo,
                );
            if !semicolon_query_guard {
                let context = Some(StrictFrameContext {
                    frame_start,
                    role: StrictValueRole::Initial,
                    comma_blocks_eq: false,
                });
                let content = strict_outer_frame_content_start(
                    text,
                    cur,
                    query_field,
                    anchors,
                    memo,
                    context,
                )?;
                if let Some((frame, open_len)) = auth_param_quote_frame(bytes, content) {
                    return strict_known_scheme_quoted(
                        text,
                        start,
                        content + open_len,
                        frame,
                        query_field,
                        anchors,
                        memo,
                    );
                }
                let end = strict_known_scheme_bare_fail_closed_end(
                    text,
                    content,
                    query_field,
                    anchors,
                    memo,
                );
                return checked_auth_span(text, (start, end));
            }
        }
        // `,` and `;` cannot open an RFC 9110 token, so a punctuation-led
        // remainder is malformed and fails closed to its strict terminator
        // (a following record tail or owned anchor still ends it there).
        return checked_auth_span(
            text,
            (
                start,
                strict_known_scheme_bare_fail_closed_end(text, cur, query_field, anchors, memo),
            ),
        );
    }
    if let Some(scheme_start) = punctuated_nested_scheme_start(text, cur, end, query_field) {
        let fail_end = strict_known_scheme_bare_fail_closed_end(
            text,
            scheme_start,
            query_field,
            anchors,
            memo,
        );
        return checked_auth_span(text, (start, fail_end));
    }
    let spaced = skip_python_non_eol_space(text, end);
    if spaced > end
        && is_reserved_anchor_shape_at(text, spaced)
        && !is_following_header_anchor_boundary_at(text, spaced, anchors, query_field, memo)
    {
        let fail_end =
            strict_known_scheme_bare_fail_closed_end(text, end, query_field, anchors, memo);
        return checked_auth_span(text, (start, fail_end));
    }
    let final_end = if is_auth_value_tail_boundary(text, end, query_field, anchors, memo) {
        end
    } else {
        strict_known_scheme_bare_fail_closed_end(text, end, query_field, anchors, memo)
    };
    checked_auth_span(text, (start, final_end))
}

/// Whether `i` is an ASCII non-word, non-`-` separator (other than quotes and
/// backslashes, which have their own framing rules) or a non-ASCII scalar
/// immediately before an anchor enabled in `anchors`. Non-ASCII scalars use
/// the same left-boundary rule as [`header_left_boundary_ok`].
fn is_anchor_separator_at(
    text: &str,
    i: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let Some(&b) = bytes.get(i) else {
        return false;
    };
    if b < 0x80 {
        return !is_ascii_word_byte(b)
            && !matches!(b, b'-' | b'"' | b'\'' | b'\\')
            && is_anchor_at(text, i + 1, anchors, query_field, memo);
    }
    let Some(c) = text.get(i..).and_then(|tail| tail.chars().next()) else {
        return false;
    };
    is_anchor_at(text, i + c.len_utf8(), anchors, query_field, memo)
}

/// The fail-closed end of a malformed bare auth value from `scan_from`,
/// shared by the strict and legacy single-token grammars. Advances with
/// [`strict_value_end_scan`], continuing across glued quotes, non-query `&`
/// separators without a following anchor, or structural runs that do not
/// cleanly close an outer frame, while stopping at clean outer closers, query
/// `&` separators, record tails, fields, and recognized anchors. Each step
/// moves strictly forward, so the scan is O(N).
fn auth_fail_closed_end(
    text: &str,
    scan_from: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    let bytes = text.as_bytes();
    let mut end = strict_value_end_scan(
        text,
        scan_from,
        StrictCommaMode::RecordTail,
        query_field,
        None,
        anchors,
        memo,
        None,
    );
    while let Some(&byte) = bytes.get(end) {
        if byte == b'&' {
            if query_field
                || is_strict_record_tail(text, end + 1)
                || is_strict_field_or_delegable_anchor_at(text, end + 1, anchors, query_field, memo)
            {
                break;
            }
            end = strict_value_end_scan(
                text,
                end + 1,
                StrictCommaMode::RecordTail,
                query_field,
                None,
                anchors,
                memo,
                None,
            );
            continue;
        }
        if matches!(byte, b'"' | b'\'') {
            if is_strict_outer_quote_closer(text, end + 1, query_field, memo, anchors) {
                break;
            }
            end = strict_value_end_scan(
                text,
                end + 1,
                StrictCommaMode::RecordTail,
                query_field,
                None,
                anchors,
                memo,
                None,
            );
            continue;
        }
        if matches!(byte, b')' | b']' | b'}' | b'>')
            && let Some(content) =
                strict_frame_run_glued_content_start(text, end, query_field, anchors, memo)
        {
            end = strict_value_end_scan(
                text,
                content,
                StrictCommaMode::RecordTail,
                query_field,
                None,
                anchors,
                memo,
                None,
            );
            continue;
        }
        break;
    }
    end
}

/// The strict known-scheme wrapper over the shared fail-closed tail scanner.
fn strict_known_scheme_bare_fail_closed_end(
    text: &str,
    scan_from: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> usize {
    auth_fail_closed_end(text, scan_from, query_field, anchors, memo)
}

/// End of the clean tail after a resolved token when the tail is ordinary
/// prose or a content-free structural run. A structural opener must be
/// validated by the shared outer-frame classifier rather than accepted as an
/// empty frame; the returned endpoint lets a caller watermark the whole
/// scanned suffix.
fn clean_auth_structural_tail_end(
    text: &str,
    start: usize,
    next: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    if matches!(
        text.as_bytes().get(next),
        Some(b',' | b';' | b':' | b'&' | b')' | b']' | b'}' | b'>' | b'"' | b'\'' | b'\\')
    ) {
        return match frame_run_scan(text, start, true, query_field, anchors, memo, None) {
            FrameRunStop::Content(_) => None,
            FrameRunStop::Clean(end) => Some(end.max(next)),
        };
    }
    Some(next)
}

/// Whether `,`/`;` at `i` is a clean record tail. Ordinary following prose
/// remains outside a single-token credential, but a structural run must be
/// content-free: `token, )` is clean while `token, )secret` is not.
fn clean_auth_record_tail_end(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    if !is_strict_record_tail(text, i + 1) {
        return None;
    }
    let next = skip_python_non_eol_space(text, i + 1);
    if auth_param_quote_frame(text.as_bytes(), next).is_some()
        && is_strict_json_sibling_prefix(text, next, query_field, false, &mut memo.quote_closer)
    {
        return Some(next);
    }
    clean_auth_structural_tail_end(text, i, next, query_field, anchors, memo)
}

fn is_clean_auth_record_tail(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    clean_auth_record_tail_end(text, i, query_field, anchors, memo).is_some()
}

/// End of the clean whitespace tail after a resolved token. Complete closed
/// quotes join the walk iteratively; an unclosed quote or an empty quote with
/// glued content is not a clean tail.
fn clean_auth_whitespace_tail_end(
    text: &str,
    mut i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    loop {
        let next = skip_python_non_eol_space(text, i);
        if let Some((frame, open_len)) = auth_param_quote_frame(text.as_bytes(), next)
            && let Some(closer) = find_auth_quote_closer(
                text,
                next + open_len,
                frame,
                query_field,
                &mut memo.quote_closer,
            )
        {
            let after_quote = closer + auth_frame_closer_len(frame);
            let empty = text[next + open_len..closer].chars().all(is_python_space);
            let glued_content = text[after_quote..].chars().next().is_some_and(|c| {
                !is_python_space(c)
                    && !matches!(
                        c,
                        ',' | ';' | ':' | '&' | ')' | ']' | '}' | '>' | '"' | '\'' | '\\'
                    )
            });
            if !(empty && glued_content) {
                i = after_quote;
                continue;
            }
        }
        return clean_auth_structural_tail_end(text, i, next, query_field, anchors, memo);
    }
}

fn is_clean_auth_whitespace_tail(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    clean_auth_whitespace_tail_end(text, i, query_field, anchors, memo).is_some()
}

/// Whether the stop byte at `i` after an ordinary bare auth token is a clean
/// single-token boundary rather than a glued malformed tail.
fn is_auth_value_tail_boundary(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    match bytes.get(i) {
        None => true,
        Some(b'&') => {
            query_field
                || is_clean_auth_record_tail(text, i, query_field, anchors, memo)
                || is_strict_field_or_delegable_anchor_at(text, i + 1, anchors, query_field, memo)
        }
        Some(b',' | b';') => {
            is_clean_auth_record_tail(text, i, query_field, anchors, memo)
                || is_following_header_anchor_boundary_at(text, i + 1, anchors, query_field, memo)
        }
        Some(b')' | b']' | b'}' | b'>') => {
            strict_frame_run_glued_content_start(text, i, query_field, anchors, memo).is_none()
        }
        Some(b'"' | b'\'') => is_strict_outer_quote_closer(text, i + 1, query_field, memo, anchors),
        Some(b'\\') => match bytes.get(i + 1) {
            None | Some(b'\r' | b'\n' | b'n' | b'r') => true,
            Some(b't') => is_anchor_at(text, i + 2, anchors, query_field, memo),
            Some(b'"' | b'\'') => {
                is_strict_outer_quote_closer(text, i + 2, query_field, memo, anchors)
            }
            Some(_) => false,
        },
        // The token scan only stops at EOF, `&`, anchor-introducing
        // separators, the punctuation above, or Python whitespace.
        Some(_) => {
            !text[i..].chars().next().is_some_and(is_python_space)
                || is_clean_auth_whitespace_tail(text, i, query_field, anchors, memo)
        }
    }
}

/// The span of a quoted credential whose content starts at `value`, masked
/// from `start`: a quote closed at a clean tail boundary ends the credential
/// there, so trailing log prose survives; an empty outer quote frame is not a
/// credential; an unclosed or quote-desynchronized frame fails closed to the
/// record end.
fn strict_known_scheme_quoted(
    text: &str,
    start: usize,
    value: usize,
    frame: AuthValueFrame,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    if is_strict_known_scheme_quote_empty(text, value, frame, query_field, anchors, memo) {
        return None;
    }
    let outcome = scan_auth_quote_closer(text, value, frame, query_field, &mut memo.quote_closer);
    let closed_end = match outcome {
        AuthQuoteCloser::Closed(closer) => Some(closer + auth_frame_closer_len(frame)),
        AuthQuoteCloser::MalformedAt(pos)
            if is_frame_json_outer_quote_closer(text, pos, frame, &mut memo.quote_closer) =>
        {
            return checked_auth_span(text, (start, pos));
        }
        _ => None,
    };
    if let Some(closer_end) = closed_end
        && (is_strict_known_scheme_quoted_tail_boundary(
            text,
            closer_end,
            query_field,
            anchors,
            memo,
        ) || is_frame_json_outer_quote_closer(text, closer_end, frame, &mut memo.quote_closer))
    {
        return checked_auth_span(text, (start, closer_end));
    }
    // A malformed frame can contain the quote or closer that made it
    // malformed. Glued content after a structural run is credential content,
    // not a clean outer-frame boundary. Each scan starts after the previous
    // one's terminator, keeping this O(N).
    // A closed but desynchronized value owns everything through that closer;
    // start with its malformed tail rather than stopping at an earlier frame
    // delimiter and leaving the closer's glued content visible.
    let bytes = text.as_bytes();
    let scan_from = match closed_end {
        Some(end) => end,
        None => strict_outer_frame_content_start(text, value, query_field, anchors, memo, None)
            .unwrap_or(value),
    };
    let stop_at_query_amp = closed_end.is_some() && query_field;
    let mut end = strict_value_end_scan(
        text,
        scan_from,
        StrictCommaMode::RecordTail,
        stop_at_query_amp,
        None,
        anchors,
        memo,
        None,
    );
    while let Some(&byte) = bytes.get(end) {
        if byte == b'&' {
            if stop_at_query_amp || is_anchor_at(text, end + 1, anchors, stop_at_query_amp, memo) {
                break;
            }
            end = strict_value_end_scan(
                text,
                end + 1,
                StrictCommaMode::RecordTail,
                stop_at_query_amp,
                None,
                anchors,
                memo,
                None,
            );
            continue;
        }
        if matches!(byte, b'"' | b'\'') {
            end = strict_value_end_scan(
                text,
                end + 1,
                StrictCommaMode::RecordTail,
                stop_at_query_amp,
                None,
                anchors,
                memo,
                None,
            );
            continue;
        }
        if matches!(byte, b')' | b']' | b'}' | b'>')
            && let Some(content) =
                strict_frame_run_glued_content_start(text, end, stop_at_query_amp, anchors, memo)
        {
            end = strict_value_end_scan(
                text,
                content,
                StrictCommaMode::RecordTail,
                stop_at_query_amp,
                None,
                anchors,
                memo,
                None,
            );
            continue;
        }
        break;
    }
    checked_auth_span(text, (start, end))
}

/// Whether a closed quote ends a bare known-scheme credential. Unlike an
/// `#auth-param` or wrapped header value, this value has no outer quote frame,
/// so another literal or escaped quote directly after the closer is
/// desynchronization rather than a clean tail boundary. A `,` or `;` is a
/// boundary only before a record tail or recognized anchor or non-anchor
/// logfmt field; `&` is a boundary in query fields or before a record tail,
/// non-anchor logfmt field, or delegable anchor; other structural closers are
/// boundaries only when no credential content is glued to their run.
fn is_strict_known_scheme_quoted_tail_boundary(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    match bytes.get(i) {
        None => true,
        Some(b',' | b';') => {
            is_clean_auth_record_tail(text, i, query_field, anchors, memo)
                || is_anchor_at(text, i + 1, anchors, query_field, memo)
        }
        Some(b'&') => {
            query_field
                || is_clean_auth_record_tail(text, i, query_field, anchors, memo)
                || is_strict_field_or_delegable_anchor_at(text, i + 1, anchors, query_field, memo)
        }
        Some(b')' | b']' | b'}' | b'>') => {
            strict_frame_run_glued_content_start(text, i, query_field, anchors, memo).is_none()
        }
        Some(b'"' | b'\'') => false,
        Some(b'\\') => match bytes.get(i + 1) {
            None | Some(b'\r' | b'\n' | b'n' | b'r') => true,
            Some(b't') => is_anchor_at(text, i + 2, anchors, query_field, memo),
            Some(_) => false,
        },
        Some(_) => {
            (text[i..].chars().next().is_some_and(is_python_space)
                && is_clean_auth_whitespace_tail(text, i, query_field, anchors, memo))
                || is_anchor_at(text, i, anchors, query_field, memo)
                || is_anchor_separator_at(text, i, anchors, query_field, memo)
        }
    }
}

/// If `key_start` opens a quoted field name followed by `:`, return the offset
/// of the value after the colon.
fn following_quoted_key_value_start(bytes: &[u8], key_start: usize) -> Option<usize> {
    let mut found = None;
    following_quoted_key_value_starts(bytes, key_start, |value| {
        found = Some(value);
        true
    });
    found
}

/// Try each plausible quoted-key closer after `key_start` (the offset after the
/// opening quote), calling `accept` with the value offset after its colon and
/// continuing when it declines. Noncanonical even backslash runs are checked
/// this way because a quote inside a repr-escaped JSON string is doubled to a
/// run a raw JSON delimiter would also admit; validation of the value picks the
/// real key closer without another full parse or allocation.
fn following_quoted_key_value_starts(
    bytes: &[u8],
    key_start: usize,
    mut accept: impl FnMut(usize) -> bool,
) -> bool {
    // `key_start` sits after the opening quote. Scan the key's own closing
    // frame instead of applying the bare logfmt-name grammar to JSON key
    // content, which may be empty or contain arbitrary punctuation.
    let Some((frame, _)) = quote_frame_before(bytes, key_start, 0) else {
        return false;
    };
    let quote = match frame {
        QuoteFrame::Plain(quote) | QuoteFrame::Escaped(quote) => quote,
    };
    let mut i = key_start;
    while i < bytes.len() {
        if bytes[i] < 0x20 {
            return false;
        }
        if bytes[i] == quote {
            let colon = skip_hspace(bytes, i + 1);
            return match frame {
                QuoteFrame::Plain(_) if bytes.get(colon) == Some(&b':') => {
                    accept(skip_hspace(bytes, colon + 1))
                }
                _ => false,
            };
        }
        if bytes[i] != b'\\' {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < bytes.len() && bytes[i] == b'\\' {
            i += 1;
        }
        if i >= bytes.len() {
            return false;
        }
        if bytes[i] != quote {
            if (i - run_start) % 2 == 1 {
                let Some(end) = json_escape_end(bytes, i, quote, bytes.len()) else {
                    return false;
                };
                i = end;
            }
            continue;
        }
        let slashes = i - run_start;
        let closes = match frame {
            QuoteFrame::Plain(_) => slashes.is_multiple_of(2),
            QuoteFrame::Escaped(_) => slashes % 4 == 1,
        };
        if closes {
            let colon = skip_hspace(bytes, i + 1);
            if bytes.get(colon) == Some(&b':') && accept(skip_hspace(bytes, colon + 1)) {
                return true;
            }
            if slashes == 1 && matches!(frame, QuoteFrame::Escaped(_)) {
                return false;
            }
        }
        i += 1;
    }
    false
}

/// Whether the value at `value` is unquoted or a complete closed quote at a
/// clean tail boundary (or before another compact quoted key `,"k":`).
fn is_complete_following_key_value_at(
    text: &str,
    value: usize,
    query_field: bool,
    memo: Option<&mut QuoteCloserMemo>,
) -> bool {
    let bytes = text.as_bytes();
    let Some((value_frame, open_len)) = quote_frame_at(bytes, value) else {
        return true;
    };
    let frame = match value_frame {
        QuoteFrame::Plain(quote) => AuthValueFrame::Quoted(quote),
        QuoteFrame::Escaped(quote) => AuthValueFrame::EscapedQuoted(quote),
    };
    let closer = if let Some(m) = memo {
        let previous = m.in_following_key_lookahead;
        let previous_tail = m.object_value_tail_only;
        m.in_following_key_lookahead = true;
        m.object_value_tail_only = true;
        let closer = m.find(text, value + open_len, frame, query_field);
        m.in_following_key_lookahead = previous;
        m.object_value_tail_only = previous_tail;
        closer
    } else {
        let mut local = QuoteCloserMemo {
            in_following_key_lookahead: true,
            object_value_tail_only: true,
            ..QuoteCloserMemo::default()
        };
        find_auth_quote_closer(text, value + open_len, frame, query_field, &mut local)
    };
    let Some(closer) = closer else {
        return false;
    };
    let closer_end = closer + auth_frame_closer_len(frame);
    let mut tail_memo = AnchorScanMemo::default();
    is_strict_known_scheme_quoted_tail_boundary(
        text,
        closer_end,
        query_field,
        PreservedAnchors::default(),
        &mut tail_memo,
    ) || (bytes.get(closer_end) == Some(&b',')
        && quote_frame_at(bytes, closer_end + 1).is_some_and(|(_, len)| {
            following_quoted_key_value_start(bytes, closer_end + 1 + len).is_some()
        }))
}

/// Whether a closed quote ends a structurally complete tail for sibling and
/// handoff validation. Unlike [`is_strict_known_scheme_quoted_tail_boundary`],
/// non-EOL whitespace is only skipped ahead of an actual record end, a
/// structural closer, or a genuine logfmt boundary, so diagnostic prose after
/// a known-scheme credential remains governed by that separate grammar while a
/// malformed quoted-key tail cannot masquerade as a complete sibling.
fn is_strict_structural_quoted_tail_boundary(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let mut at = i;
    while let Some(c) = text.get(at..).and_then(|tail| tail.chars().next()) {
        if matches!(c, '\r' | '\n') {
            return true;
        }
        if is_python_space(c) {
            at += c.len_utf8();
            continue;
        }
        break;
    }
    match bytes.get(at) {
        None => true,
        Some(b',' | b';') => {
            let nxt = skip_hspace(bytes, at + 1);
            if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n')) {
                return true;
            }
            is_non_anchor_logfmt_field_at(text, nxt)
        }
        Some(b'&') => {
            query_field
                || matches!(bytes.get(at + 1), None | Some(b'\r' | b'\n'))
                || is_non_anchor_logfmt_field_at(text, at + 1)
                || is_strict_field_or_delegable_anchor_at(text, at + 1, anchors, query_field, memo)
        }
        Some(b')' | b']' | b'}' | b'>') => {
            strict_frame_run_glued_content_start(text, at, query_field, anchors, memo).is_none()
        }
        Some(b'"' | b'\'') => false,
        Some(b'\\') => match bytes.get(at + 1) {
            None | Some(b'\r' | b'\n' | b'n' | b'r') => true,
            Some(b't') => is_anchor_at(text, at + 2, anchors, query_field, memo),
            _ => false,
        },
        Some(_) => {
            is_anchor_at(text, at, anchors, query_field, memo)
                || is_anchor_separator_at(text, at, anchors, query_field, memo)
        }
    }
}

/// Classify the comma/semicolon tail after a partial owner's accepted value
/// or outer quote. OWS-only tails must resolve to an actual record end, a
/// genuine non-anchor logfmt boundary, a complete JSON sibling, or an anchor
/// that continues the iterative handoff chain.
fn handoff_punctuation_tail(
    text: &str,
    pos: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> TailDecision {
    let bytes = text.as_bytes();
    let nxt = skip_hspace(bytes, pos + 1);
    if nxt == pos + 1 {
        return if is_strict_record_tail(text, nxt)
            || is_following_json_sibling_with(
                text,
                nxt,
                query_field,
                false,
                &mut memo.quote_closer,
                true,
            ) {
            TailDecision::Accept
        } else {
            TailDecision::Continue(nxt)
        };
    }
    if matches!(bytes.get(nxt), None | Some(b'\r' | b'\n')) {
        return TailDecision::Accept;
    }
    if bytes.get(pos) == Some(&b',')
        && bytes.get(nxt) == Some(&b'\\')
        && matches!(bytes.get(nxt + 1), None | Some(b'\r' | b'\n' | b'n' | b'r'))
    {
        return TailDecision::Accept;
    }
    if is_following_json_sibling_with(text, nxt, query_field, false, &mut memo.quote_closer, true) {
        return TailDecision::Accept;
    }
    if classify_anchor_at(text, nxt).is_some() {
        return TailDecision::Continue(nxt);
    }
    TailDecision::Continue(nxt)
}

/// Whether `key_start` opens a quoted key whose value is either unquoted or a
/// complete closed quote at a clean tail boundary (or before another compact
/// quoted key `,"k":`). Used by quote framing and handoff tail validation;
/// its tail check deliberately validates structural quote closure rather than
/// inheriting the caller's active-owner anchor policy.
fn is_complete_following_quoted_key(
    text: &str,
    key_start: usize,
    query_field: bool,
    memo: Option<&mut QuoteCloserMemo>,
) -> bool {
    let mut memo = memo;
    following_quoted_key_value_starts(text.as_bytes(), key_start, |value| {
        is_complete_following_key_value_at(text, value, query_field, memo.as_deref_mut())
    })
}

/// Whether a quote immediately before `after_quote` cleanly closes an outer
/// frame (such as an embedded JSON or repr string) rather than gluing more
/// credential material to the token.
fn is_strict_outer_quote_closer(
    text: &str,
    after_quote: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
    anchors: PreservedAnchors,
) -> bool {
    let bytes = text.as_bytes();
    is_strict_known_scheme_quoted_tail_boundary(text, after_quote, query_field, anchors, memo)
        || (matches!(bytes.get(after_quote), Some(b',' | b';'))
            && is_following_json_sibling_with(
                text,
                after_quote + 1,
                query_field,
                false,
                &mut memo.quote_closer,
                true,
            ))
}

enum FrameRunStop {
    Content(usize),
    Clean(usize),
}

struct FrameRunScanState {
    bracket_node: Option<usize>,
    amp_count: usize,
    all_closers_matched: bool,
    saw_matched_closer: bool,
    saw_comma: bool,
}

impl Default for FrameRunScanState {
    fn default() -> Self {
        Self {
            bracket_node: None,
            amp_count: 0,
            all_closers_matched: true,
            saw_matched_closer: false,
            saw_comma: false,
        }
    }
}

/// Walk a structural frame-punctuation run starting at `i` and return the
/// first byte that carries credential content, or the clean boundary endpoint
/// where the tail terminates in a record/field/anchor/frame boundary. Both the
/// glued mid-value check ([`strict_frame_run_glued_content_start`], whitespace
/// terminates) and the leading outer-frame check
/// ([`strict_outer_frame_content_start`], whitespace is crossed and quote
/// frames are validated) share this walk so their punctuation set, escape
/// handling, and anchor/field checks cannot drift apart.
fn frame_run_scan(
    text: &str,
    i: usize,
    cross_whitespace: bool,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
) -> FrameRunStop {
    let mut state = FrameRunScanState::default();
    frame_run_scan_with_state(
        text,
        i,
        cross_whitespace,
        query_field,
        anchors,
        memo,
        context,
        &mut state,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "frame walk threads its scan context, anchor memo, and persistent scan state"
)]
fn frame_run_scan_with_state(
    text: &str,
    mut i: usize,
    cross_whitespace: bool,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
    state: &mut FrameRunScanState,
) -> FrameRunStop {
    let bytes = text.as_bytes();
    let initial = context.filter(|ctx| ctx.role == StrictValueRole::Initial);
    let mut after_comma = false;
    let mut separated = false;
    let mut ows_after_last = false;
    loop {
        let &b = match bytes.get(i) {
            Some(b) => b,
            None => return FrameRunStop::Clean(i),
        };
        if matches!(b, b'\r' | b'\n') {
            return FrameRunStop::Clean(i);
        }
        if !b.is_ascii() {
            let Some(c) = text[i..].chars().next() else {
                return FrameRunStop::Clean(i);
            };
            if is_python_space(c) {
                if !cross_whitespace {
                    return FrameRunStop::Clean(i);
                }
                i = skip_python_non_eol_space(text, i + c.len_utf8());
                separated = true;
                if initial.is_some() {
                    ows_after_last = true;
                }
                continue;
            }
            if is_anchor_separator_at(text, i, anchors, query_field, memo) {
                return FrameRunStop::Clean(i);
            }
            if cross_whitespace {
                if is_anchor_at(text, i + c.len_utf8(), anchors, query_field, memo) {
                    return FrameRunStop::Clean(i);
                }
                if let Some(ctx) = initial {
                    if is_strict_field_or_delegable_anchor_at(text, i, anchors, query_field, memo) {
                        if ows_after_last
                            && state.all_closers_matched
                            && state.amp_count <= 1
                            && !(ctx.comma_blocks_eq
                                && state.saw_comma
                                && !state.saw_matched_closer)
                        {
                            return FrameRunStop::Clean(i);
                        }
                        return FrameRunStop::Content(i);
                    }
                    return FrameRunStop::Content(i);
                }
                if separated
                    && is_strict_field_or_delegable_anchor_at(text, i, anchors, query_field, memo)
                {
                    return FrameRunStop::Clean(i);
                }
                return FrameRunStop::Content(i);
            }
            return FrameRunStop::Content(i);
        }
        if matches!(b, b' ' | b'\t' | 0x0b | 0x0c | 0x1c..=0x1f) {
            if !cross_whitespace {
                return FrameRunStop::Clean(i);
            }
            i = skip_python_non_eol_space(text, i + 1);
            separated = true;
            if initial.is_some() {
                ows_after_last = true;
            }
            continue;
        }
        if matches!(b, b',' | b';' | b':' | b'&' | b')' | b']' | b'}' | b'>') {
            if b == b'&' && query_field {
                return FrameRunStop::Clean(i);
            }
            if let Some(ctx) = initial {
                match b {
                    b'&' => {
                        state.amp_count += 1;
                        ows_after_last = false;
                    }
                    b',' => {
                        after_comma = true;
                        state.saw_comma = true;
                        ows_after_last = false;
                    }
                    b';' | b':' => {
                        ows_after_last = false;
                    }
                    b')' | b']' | b'}' | b'>' => {
                        let node = match state.bracket_node {
                            Some(node) => node,
                            None => memo.brackets.snapshot_at(text, ctx.frame_start),
                        };
                        let mut next = node;
                        let matched = memo.brackets.match_closer(&mut next, b);
                        state.bracket_node = Some(next);
                        if matched {
                            state.saw_matched_closer = true;
                        } else {
                            state.all_closers_matched = false;
                        }
                        ows_after_last = false;
                    }
                    _ => {}
                }
            } else {
                if b == b',' {
                    after_comma = true;
                }
                if b == b'&' {
                    separated = true;
                }
            }
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            if cross_whitespace {
                let frame = match b {
                    b'"' => AuthValueFrame::Quoted(b'"'),
                    _ => AuthValueFrame::Quoted(b'\''),
                };
                let value = i + 1;
                if is_strict_known_scheme_quote_empty(
                    text,
                    value,
                    frame,
                    query_field,
                    anchors,
                    memo,
                ) || (after_comma
                    && is_complete_following_quoted_key(
                        text,
                        value,
                        query_field,
                        Some(&mut memo.quote_closer),
                    ))
                {
                    return FrameRunStop::Clean(i);
                }
                return FrameRunStop::Content(i);
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            if cross_whitespace && let Some((frame, open_len)) = auth_param_quote_frame(bytes, i) {
                let value = i + open_len;
                if is_strict_known_scheme_quote_empty(
                    text,
                    value,
                    frame,
                    query_field,
                    anchors,
                    memo,
                ) || (after_comma
                    && is_complete_following_quoted_key(
                        text,
                        value,
                        query_field,
                        Some(&mut memo.quote_closer),
                    ))
                {
                    return FrameRunStop::Clean(i);
                }
                return FrameRunStop::Content(i);
            }
            match bytes.get(i + 1) {
                None | Some(b'n' | b'r') => return FrameRunStop::Clean(i),
                Some(b't') if is_anchor_at(text, i + 2, anchors, query_field, memo) => {
                    return FrameRunStop::Clean(i);
                }
                _ => {}
            }
        }
        if is_anchor_separator_at(text, i, anchors, query_field, memo) {
            return FrameRunStop::Clean(i);
        }
        if !cross_whitespace {
            let Some(c) = text[i..].chars().next() else {
                return FrameRunStop::Clean(i);
            };
            if !is_python_space(c)
                && !is_strict_field_or_delegable_anchor_at(text, i, anchors, query_field, memo)
            {
                return FrameRunStop::Content(i);
            }
            return FrameRunStop::Clean(i);
        }
        if is_anchor_at(text, i, anchors, query_field, memo) {
            return FrameRunStop::Clean(i);
        }
        if let Some(ctx) = initial {
            if is_strict_field_or_delegable_anchor_at(text, i, anchors, query_field, memo) {
                if ows_after_last
                    && state.all_closers_matched
                    && state.amp_count <= 1
                    && !(ctx.comma_blocks_eq && state.saw_comma && !state.saw_matched_closer)
                {
                    return FrameRunStop::Clean(i);
                }
                return FrameRunStop::Content(i);
            }
            return FrameRunStop::Content(i);
        }
        if separated && is_strict_field_or_delegable_anchor_at(text, i, anchors, query_field, memo)
        {
            return FrameRunStop::Clean(i);
        }
        return FrameRunStop::Content(i);
    }
}

fn frame_run_content_start(
    text: &str,
    i: usize,
    cross_whitespace: bool,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
) -> Option<usize> {
    match frame_run_scan(
        text,
        i,
        cross_whitespace,
        query_field,
        anchors,
        memo,
        context,
    ) {
        FrameRunStop::Content(content) => Some(content),
        FrameRunStop::Clean(_) => None,
    }
}

/// The non-whitespace credential content glued directly to a run of frame
/// punctuation. A following field, query separator (when `query_field`
/// holds), or header anchor is a clean boundary for its own lane, not
/// credential content for the malformed value.
fn strict_frame_run_glued_content_start(
    text: &str,
    i: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    frame_run_content_start(text, i, false, query_field, anchors, memo, None)
}

/// The first credential-content byte in the tail of a leading outer frame, or
/// `None` when the tail terminates cleanly at a record/field/anchor boundary or
/// a content-free quote frame. Crosses non-EOL Python whitespace so spaced
/// closer/punctuation runs cannot hide glued credential content.
fn strict_outer_frame_content_start(
    text: &str,
    pos: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
) -> Option<usize> {
    frame_run_content_start(text, pos, true, query_field, anchors, memo, context)
}

/// Whether a quoted credential is empty. Escaped frames recognize their
/// two-byte closer where a plain frame recognizes its quote; an unescaped
/// matching quote is desynchronization, not an empty frame. An immediate
/// closer is empty only at a clean tail boundary, never when secret material
/// is glued directly to it. A closed nonempty value is an outer frame only
/// when its supposed closer opens a following quoted key with a complete value.
/// An unclosed value is
/// empty only at a content-free record tail or outer delimiter; punctuation
/// and field-like text can be quoted credential content.
fn is_strict_known_scheme_quote_empty(
    text: &str,
    value: usize,
    frame: AuthValueFrame,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let Some(quote) = auth_frame_quote(frame) else {
        return false;
    };
    let bytes = text.as_bytes();
    let escaped = matches!(frame, AuthValueFrame::EscapedQuoted(_));
    let double_escaped = matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_));
    let desynced = (escaped || double_escaped) && bytes.get(value) == Some(&quote);
    let nested_empty =
        (escaped && bytes.get(value) == Some(&b'\\') && bytes.get(value + 1) == Some(&quote))
            || (double_escaped
                && bytes.get(value) == Some(&b'\\')
                && bytes.get(value + 1) == Some(&b'\\')
                && bytes.get(value + 2) == Some(&quote));
    if nested_empty || (!escaped && !double_escaped && bytes.get(value) == Some(&quote)) {
        let end = value + auth_frame_closer_len(frame);
        return is_strict_known_scheme_quoted_tail_boundary(text, end, query_field, anchors, memo)
            || is_frame_json_outer_quote_closer(text, end, frame, &mut memo.quote_closer);
    }
    if desynced {
        return false;
    }
    let closer = find_auth_quote_closer(text, value, frame, query_field, &mut memo.quote_closer);
    if let Some(closer) = closer {
        // The quote can open a following key in an outer flattened record only
        // when everything before it is record punctuation or whitespace.
        // Credential content before the same shape is a desynchronized value.
        let content_free = text[value..closer].chars().all(|c| {
            is_python_space(c) || matches!(c, ',' | ';' | ':' | '&' | ')' | ']' | '}' | '>')
        });
        let closer_end = closer + auth_frame_closer_len(frame);
        return content_free
            && is_complete_following_quoted_key(
                text,
                closer_end,
                query_field,
                Some(&mut memo.quote_closer),
            );
    }
    if strict_frame_run_glued_content_start(text, value, query_field, anchors, memo).is_some() {
        return false;
    }
    let end = skip_python_non_eol_space(text, value);
    if matches!(bytes.get(end), None | Some(b'\r' | b'\n')) {
        return true;
    }
    if matches!(
        bytes.get(value),
        Some(b',' | b';' | b':' | b'&' | b')' | b']' | b'}' | b'>')
    ) {
        return strict_outer_frame_content_start(text, value, query_field, anchors, memo, None)
            .is_none();
    }
    false
}

/// Whether the value byte at `pos` closes an enclosing frame or flattened
/// field instead of opening credential content: an empty quoted string, a
/// structural closer or `&` with nothing credential-shaped behind it, or a
/// `&` that opens the next field. The nested known-scheme walk breaks on it so
/// the inner scheme word masks as the ordinary single token, and the
/// closer-led arm of [`strict_known_scheme_bare_value`] has nothing before it
/// to mask when it holds.
fn is_empty_outer_frame_at(
    text: &str,
    pos: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    match bytes.get(pos) {
        Some(&quote @ (b'"' | b'\'')) => is_strict_known_scheme_quote_empty(
            text,
            pos + 1,
            AuthValueFrame::Quoted(quote),
            query_field,
            anchors,
            memo,
        ),
        Some(b'\\') => match bytes.get(pos + 1) {
            Some(b'\\') => match bytes.get(pos + 2) {
                Some(&quote @ (b'"' | b'\'')) => is_strict_known_scheme_quote_empty(
                    text,
                    pos + 3,
                    AuthValueFrame::DoubleEscapedQuoted(quote),
                    query_field,
                    anchors,
                    memo,
                ),
                _ => false,
            },
            Some(&quote @ (b'"' | b'\'')) => is_strict_known_scheme_quote_empty(
                text,
                pos + 2,
                AuthValueFrame::EscapedQuoted(quote),
                query_field,
                anchors,
                memo,
            ),
            _ => false,
        },
        Some(b'&') => {
            query_field
                || strict_outer_frame_content_start(text, pos, query_field, anchors, memo, None)
                    .is_none()
        }
        Some(b')' | b']' | b'}' | b'>') => {
            strict_outer_frame_content_start(text, pos, query_field, anchors, memo, None).is_none()
        }
        _ => false,
    }
}

/// Whether `b` is an RFC 9110 `tchar`. The unknown-scheme scan further
/// excludes `'` and `&`, which frame an enclosing Python/repr string or a
/// flattened query field.
fn is_auth_tchar_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// The scheme end and credential start of a bare value that opens with an
/// unknown RFC 9110 scheme, or `None` when it does not.
///
/// The scheme is one or more `tchar` bytes except `'` and `&`, followed by SP
/// or HTAB. Excluding `'` keeps an enclosing Python/repr quote intact
/// (`Error('failed Authorization: opaque_tok' status=200)`), and excluding `&`
/// keeps a flattened query or empty-closer boundary (`Authorization: &
/// status=200`, `Authorization=foo&bar token=secret`). An already-redacted
/// `***` or correlation token and a recognized header/key or PEM anchor never
/// enter this mode, and a non-word scheme byte glued to a recognized header or
/// PEM anchor ends it so `opaque_tok|-----BEGIN RSA PRIVATE KEY-----` keeps its
/// header for its own lane.
fn unknown_auth_scheme_credential_start(
    text: &str,
    value_start: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if strict_preserved_prefix_end(text, value_start, anchors, query_field, memo).is_some()
        || is_anchor_at(text, value_start, anchors, query_field, memo)
    {
        return None;
    }
    let mut scheme_end = value_start;
    while let Some(&b) = bytes.get(scheme_end) {
        if !is_auth_tchar_byte(b) || b == b'\'' || b == b'&' {
            break;
        }
        if !is_ascii_word_byte(b)
            && b != b'-'
            && is_anchor_at(text, scheme_end + 1, anchors, query_field, memo)
        {
            return None;
        }
        scheme_end += 1;
    }
    if scheme_end == value_start || !matches!(bytes.get(scheme_end), Some(b' ' | b'\t')) {
        return None;
    }
    Some((scheme_end, skip_hspace(bytes, scheme_end)))
}

/// Drop a span that is empty or that would re-mask the already-masked `***`,
/// which is what makes the lane a one-round value fixed point.
fn checked_auth_span(text: &str, span: (usize, usize)) -> Option<(usize, usize)> {
    (span.0 < span.1 && &text.as_bytes()[span.0..span.1] != b"***").then_some(span)
}

/// The scheme-less `token68` run at `value_start`, or `None` when it is absent,
/// shorter than [`OPAQUE_AUTH_MIN_BYTES`], or carries no credential tell. This
/// is the cheap half of the opaque branch: it never looks past the run.
fn opaque_auth_token(bytes: &[u8], value_start: usize) -> Option<(usize, usize)> {
    let mut i = value_start;
    while i < bytes.len() && is_b64token_byte(bytes[i]) {
        i += 1;
    }
    if i == value_start {
        return None;
    }
    while i < bytes.len() && bytes[i] == b'=' {
        i += 1;
    }
    let token = &bytes[value_start..i];
    if token.len() < OPAQUE_AUTH_MIN_BYTES || !is_opaque_auth_credential(token) {
        return None;
    }
    Some((value_start, i))
}

/// The end of a bare `=`-delimited auth value before its query separator.
/// `&` inside a quoted auth-param is credential content, not a field boundary;
/// an unclosed quote keeps the parser's fail-closed end rather than exposing
/// the remainder of that quote.
fn auth_bare_query_value_end(text: &str, start: usize, end: usize) -> usize {
    let bytes = text.as_bytes();
    let mut i = start;
    let mut memo = QuoteCloserMemo::default();
    while i < end {
        if bytes[i] == b'&' {
            return i;
        }
        if let Some((frame, open_len)) = auth_param_quote_frame(bytes, i) {
            match scan_auth_quote_closer(text, i + open_len, frame, true, &mut memo) {
                AuthQuoteCloser::Closed(closer) => {
                    i = (closer + auth_frame_closer_len(frame)).min(end);
                }
                AuthQuoteCloser::MalformedAt(pos)
                    if matches!(frame, AuthValueFrame::DoubleEscapedQuoted(_))
                        && is_json_outer_quote_closer(text, pos, &mut memo) =>
                {
                    return pos.min(end);
                }
                AuthQuoteCloser::MalformedAt(_) | AuthQuoteCloser::UnclosedAtEol(_) => {
                    return end;
                }
            }
        } else {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }
    }
    end
}

/// Mask `Authorization`, `Proxy-Authorization`, and `proxy_authorization`
/// credentials under the closed [`AUTH_HEADER_SCHEMES`] table and the
/// structural value grammar (see [`auth_extended_value`]), preserving every
/// anchor enabled in `anchors` and every valid PEM private-key header.
fn mask_auth_headers_extended_edits(text: &str, anchors: PreservedAnchors) -> Vec<(usize, usize)> {
    mask_header_lane_edits(
        text,
        &AUTH_HEADER_NAMES,
        |text, value_start, frame_start, frame, query_field, separators, memo| {
            auth_extended_value(
                text,
                value_start,
                frame_start,
                frame,
                query_field,
                separators,
                anchors,
                memo,
            )
        },
        None,
        None,
        None,
    )
}

/// The header frame one delimiter opens: the value frame, the index of its
/// first value byte, and whether the quote immediately after the delimiter
/// closed an outer wrapper quote (leaving the header value empty, as in
/// `{"msg": "Authorization: "}`). Shared by every delimiter-driven header lane,
/// so the extended, strict, and api-key grammars cannot disagree about which
/// frame a header value sits in.
fn auth_value_frame_at(
    text: &str,
    name_start: usize,
    delimiter: usize,
    key_had_closing_quote: bool,
) -> (AuthValueFrame, usize, bool) {
    let bytes = text.as_bytes();
    let after = skip_hspace(bytes, delimiter + 1);
    let wrapper = wrapper_quote_frame(bytes, name_start, key_had_closing_quote);
    match quote_frame_at(bytes, after) {
        Some((qf, _)) if wrapper == Some(qf) => {
            // The quote immediately after the delimiter closes the wrapper
            // frame that opened before the header name (for example,
            // `{"msg": "Authorization: "}`), so the header's value is empty.
            let frame = match qf {
                QuoteFrame::Plain(quote) => AuthValueFrame::WrapperQuoted(quote),
                QuoteFrame::Escaped(quote) => AuthValueFrame::EscapedQuoted(quote),
            };
            (frame, after, true)
        }
        Some((QuoteFrame::Escaped(quote), _)) if matches!(wrapper, Some(QuoteFrame::Plain(w)) if w == quote) =>
        {
            // A plain-quoted wrapper is an enclosing JSON string; an escaped
            // quote right after the separator is credential content, not a
            // new frame. Let the wrapper container scanner own the value.
            (AuthValueFrame::WrapperQuoted(quote), after, false)
        }
        Some((QuoteFrame::Plain(quote), len)) => {
            (AuthValueFrame::Quoted(quote), after + len, false)
        }
        Some((QuoteFrame::Escaped(quote), len)) => {
            (AuthValueFrame::EscapedQuoted(quote), after + len, false)
        }
        None => {
            let frame = match wrapper {
                Some(QuoteFrame::Plain(quote)) => AuthValueFrame::WrapperQuoted(quote),
                Some(QuoteFrame::Escaped(quote)) => AuthValueFrame::EscapedQuoted(quote),
                None => AuthValueFrame::Bare {
                    query_field: bytes[delimiter] == b'=',
                },
            };
            (frame, after, false)
        }
    }
}

/// One delimiter-driven header lane: `names` frames the headers, `value_at`
/// resolves the credential span of one value frame, and a `=`-delimited bare
/// value stops before the next flattened field's unquoted `&`. When supplied,
/// `bare_lists` records splittable bare-frame list spans and the exact
/// separators their walk crossed for the allowlist exemption path; quoted
/// frames stay atomic. When `strict_frames` is supplied, every validated frame
/// records the header-owned region the legacy `auth_headers` complement must
/// skip, monotonically and non-overlapping; `strict_candidate_frames` records
/// only the frames that produced a strict credential candidate, so companion
/// fallback spans never appear inside a rejected strict frame. The delimiter
/// walk is one monotonic cursor over `:` and `=`, a rejected candidate stops
/// at its own frame or terminator boundary without scanning past it, and
/// every accepted span advances `cursor` past the consumed value, so each
/// candidate inspects only its own bytes; the per-lane anchor-handoff memo
/// adds a `BTreeMap` log factor (O(N log N), never quadratic) only on
/// multi-anchor chains and nested legacy empty-header chains, and ordinary
/// single-anchor paths allocate nothing for the memo.
fn mask_header_lane_edits(
    text: &str,
    names: &[&str],
    value_at: impl Fn(
        &str,
        usize,
        usize,
        AuthValueFrame,
        bool,
        Option<&mut Vec<(usize, usize)>>,
        &mut AnchorScanMemo,
    ) -> Option<(usize, usize)>,
    mut bare_lists: Option<&mut BareListSpans>,
    mut strict_frames: Option<&mut Vec<(usize, usize)>>,
    mut strict_candidate_frames: Option<&mut Vec<(usize, usize)>>,
) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut memo = AnchorScanMemo::default();
    let mut cursor = 0usize;
    for delimiter in memchr2_iter(b':', b'=', bytes) {
        if delimiter < cursor {
            continue;
        }
        let before = skip_hspace_back(bytes, delimiter, cursor);
        let name_end = skip_quote_frame_back(bytes, before, cursor);
        let key_had_closing_quote = name_end != before;
        let Some(name_start) = match_name(names, bytes, name_end, cursor) else {
            continue;
        };
        if !header_left_boundary_ok(bytes, name_start) {
            continue;
        }
        let frame_start = if key_had_closing_quote {
            skip_quote_frame_back(bytes, name_start, cursor)
        } else {
            name_start
        };
        let (frame, value_start, empty_wrapper_closer) =
            auth_value_frame_at(text, name_start, delimiter, key_had_closing_quote);
        let query_field = bytes[delimiter] == b'=';
        let sep_start = bare_lists
            .as_ref()
            .map_or(0, |lists| lists.separators.len());
        let separators = if matches!(frame, AuthValueFrame::Bare { .. }) {
            bare_lists.as_deref_mut().map(|lists| &mut lists.separators)
        } else {
            None
        };
        let accepted = value_at(
            text,
            value_start,
            frame_start,
            frame,
            query_field,
            separators,
            &mut memo,
        )
        .and_then(|(start, end)| {
            // A `=`-delimited bare credential is one field of a flattened
            // `key=value` dump, where an unquoted `&` opens the next field
            // (while `&` inside a quoted `#auth-param` stays inside the
            // value); the `:` frame runs to the end of the line. Every header
            // lane runs through this cut so extended, strict, and api-key bare
            // `=` spans enforce the same query boundary.
            let end = match frame {
                AuthValueFrame::Bare { query_field: true } => {
                    auth_bare_query_value_end(text, start, end)
                }
                AuthValueFrame::Bare { query_field: false }
                | AuthValueFrame::Quoted(_)
                | AuthValueFrame::EscapedQuoted(_)
                | AuthValueFrame::DoubleEscapedQuoted(_)
                | AuthValueFrame::WrapperQuoted(_) => end,
            };
            (end > start).then_some((start, end))
        });
        let Some((start, end)) = accepted else {
            if let Some(lists) = bare_lists.as_deref_mut() {
                lists.separators.truncate(sep_start);
            }
            if !empty_wrapper_closer && let Some(frames) = strict_frames.as_deref_mut() {
                let frame_end = leading_known_scheme_end(text, value_start).unwrap_or(value_start);
                record_strict_frame(frames, text, name_start, frame_end);
            }
            continue;
        };
        if let Some(frames) = strict_frames.as_deref_mut() {
            record_strict_frame(frames, text, name_start, end);
        }
        if let Some(frames) = strict_candidate_frames.as_deref_mut() {
            record_strict_frame(frames, text, name_start, end);
        }
        if matches!(frame, AuthValueFrame::Bare { .. })
            && let Some(lists) = bare_lists.as_deref_mut()
        {
            while lists.separators.len() > sep_start
                && lists.separators.last().is_some_and(|&(_, next)| next > end)
            {
                lists.separators.pop();
            }
            let sep_end = lists.separators.len();
            if sep_end > sep_start {
                lists.spans.push(SplittableListSpan {
                    start,
                    end,
                    sep_start,
                    sep_end,
                    query_field,
                });
            }
        }
        edits.push((start, end));
        cursor = end;
    }
    except_correlation_tokens(text, edits)
}

/// Mask every `Authorization`/`Proxy-Authorization`/`proxy_authorization`
/// value the closed scheme table does not vouch for. A scheme in
/// [`AUTH_HEADER_SCHEMES`] keeps its scheme prefix and resolves the credential
/// at the RFC 9110 single-credential boundary, so trailing log prose survives
/// while nested schemes and malformed quoted or closer-led values fail closed;
/// an unknown or absent scheme masks whole to `***` (including unknown-scheme
/// `#auth-param` lists such as `Signature` or `CustomScheme`) and keeps only a
/// later logfmt field or a recognized header/PEM anchor that follows the
/// credential. See [`strict_auth_value`] and [`strict_opaque_value`] for the
/// value grammar.
fn mask_auth_headers_strict_edits(text: &str, anchors: PreservedAnchors) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(text, None, None, None, anchors)
}

/// Record one strict-owned header frame monotonically, asserting the sorted
/// non-overlapping invariant the complement's monotonic cursor relies on.
fn record_strict_frame(frames: &mut Vec<(usize, usize)>, text: &str, start: usize, end: usize) {
    debug_assert!(start <= end && end <= text.len());
    debug_assert!(frames.last().is_none_or(|&(_, prev_end)| prev_end <= start));
    frames.push((start, end));
}

fn mask_auth_headers_strict_edits_with(
    text: &str,
    bare_lists: Option<&mut BareListSpans>,
    strict_frames: Option<&mut Vec<(usize, usize)>>,
    strict_candidate_frames: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    let anchors = anchors.without_legacy();
    mask_header_lane_edits(
        text,
        &AUTH_HEADER_NAMES,
        |text, value_start, frame_start, frame, query_field, separators, memo| {
            strict_auth_value(
                text,
                value_start,
                frame_start,
                frame,
                query_field,
                separators,
                anchors,
                memo,
            )
        },
        bare_lists,
        strict_frames,
        strict_candidate_frames,
    )
}

/// The strict auth-header edits and the splittable bare-list spans whose walk
/// crossed at least one separator, for nested allowlist checks.
fn mask_auth_headers_strict_edits_with_bare_lists(
    text: &str,
    bare_lists: &mut BareListSpans,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(text, Some(bare_lists), None, None, anchors)
}

/// The strict auth-header edits plus the strict-owned header frames the
/// legacy `auth_headers` complement must skip.
fn mask_auth_headers_strict_edits_with_frames(
    text: &str,
    strict_frames: &mut Vec<(usize, usize)>,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(text, None, Some(strict_frames), None, anchors)
}

/// The strict auth-header edits, every strict-owned header frame, and only the
/// strict candidate frames a companion fallback may cover.
fn mask_auth_headers_strict_edits_with_frames_and_candidates(
    text: &str,
    strict_frames: &mut Vec<(usize, usize)>,
    strict_candidate_frames: &mut Vec<(usize, usize)>,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(
        text,
        None,
        Some(strict_frames),
        Some(strict_candidate_frames),
        anchors,
    )
}

/// The strict auth-header edits, allowlist bare-list spans, strict-owned
/// frames, and candidate frames used to reconcile companion fallbacks.
fn mask_auth_headers_strict_edits_with_bare_lists_frames_and_candidates(
    text: &str,
    bare_lists: &mut BareListSpans,
    strict_frames: &mut Vec<(usize, usize)>,
    strict_candidate_frames: &mut Vec<(usize, usize)>,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    mask_auth_headers_strict_edits_with(
        text,
        Some(bare_lists),
        Some(strict_frames),
        Some(strict_candidate_frames),
        anchors,
    )
}

/// The credential span of a strict auth-header value: a known scheme delegates
/// to [`known_scheme_credential`] in [`KnownSchemeBareMode::Strict`], a bare
/// unknown scheme resolves its credential against the `#auth-param` grammar so
/// a secret parameter or list element masks while a later field survives, and
/// everything else delegates to [`strict_opaque_value`].
///
/// Known schemes, top-level `#auth-param` lists, and frame-led bare values
/// ignore `separators` so they stay atomic under prefix allowlists.
#[expect(
    clippy::too_many_arguments,
    reason = "strict auth scanner threads the value frame, separators, anchors, and scan memo"
)]
fn strict_auth_value(
    text: &str,
    value_start: usize,
    frame_start: usize,
    frame: AuthValueFrame,
    delimiter_query_field: bool,
    separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    if let Some(scheme_end) = leading_known_scheme_end(text, value_start) {
        return known_scheme_credential(
            text,
            scheme_end,
            value_start,
            frame_start,
            frame,
            delimiter_query_field,
            KnownSchemeBareMode::Strict(anchors),
            memo,
        );
    }
    if let AuthValueFrame::Bare { query_field } = frame
        && !is_reserved_anchor_shape_at(text, value_start)
        && let Some((scheme_end, credential_start)) =
            unknown_auth_scheme_credential_start(text, value_start, anchors, query_field, memo)
    {
        if matches!(bytes.get(credential_start), None | Some(b'\r' | b'\n')) {
            return checked_auth_span(text, (value_start, credential_start));
        }
        if let Some(candidate) = classify_anchor_at(text, credential_start) {
            if is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
                return checked_auth_span(text, (value_start, scheme_end));
            }
            let end = strict_known_scheme_bare_fail_closed_end(
                text,
                credential_start,
                query_field,
                anchors,
                memo,
            );
            return checked_auth_span(text, (value_start, end));
        }
        if legacy_auth_header_anchor_value_start(text, credential_start, true).is_some() {
            let end = strict_known_scheme_bare_fail_closed_end(
                text,
                credential_start,
                query_field,
                anchors,
                memo,
            );
            return checked_auth_span(text, (value_start, end));
        }
        let anchor = is_anchor_at(text, credential_start, anchors, query_field, memo);
        // A `=` glued to the `name` and followed by a spaced value is the shape
        // a padded `token68` takes before log prose (`YWJjZGVm== value`), so it
        // fails closed rather than being read as a field or `#auth-param`.
        let padding = is_glued_eq_padding_before_hspace(text, credential_start);
        if !(padding && !anchor) {
            match classify_auth_param_start(text, credential_start) {
                AuthParamStart::Malformed(pos) => {
                    return checked_auth_span(
                        text,
                        (
                            value_start,
                            auth_bare_fail_closed_end(text, pos, query_field),
                        ),
                    );
                }
                AuthParamStart::Valid => {
                    let (end, saw_comma_or_quote) = auth_param_list_end_detailed(
                        text,
                        credential_start,
                        query_field,
                        &mut memo.quote_closer,
                        None,
                    );
                    // A parameter list, or any non-anchor parameter, is the
                    // unknown scheme's own credential. A lone anchored
                    // parameter (`Authorization=Bearer secret`) is the next
                    // lane's field, so the opaque walk stops before it.
                    if saw_comma_or_quote || !anchor {
                        // The parameter parser stops before trailing whitespace.
                        // Resume the strict walk so a non-field suffix masks in
                        // this same round while a real field still survives.
                        let end = strict_value_end_scan(
                            text,
                            end,
                            StrictCommaMode::UnknownSchemeOwsList,
                            query_field,
                            None,
                            anchors,
                            memo,
                            None,
                        );
                        return checked_auth_span(text, (value_start, end));
                    }
                    return strict_opaque_value(
                        text,
                        value_start,
                        frame_start,
                        frame,
                        delimiter_query_field,
                        separators,
                        anchors,
                        memo,
                    );
                }
                AuthParamStart::NotParam => {}
            }
        }
        if anchor {
            return checked_auth_span(text, (value_start, scheme_end));
        }
        let end = strict_bare_content_end_with_mode(
            text,
            credential_start,
            query_field,
            StrictCommaMode::UnknownSchemeOwsList,
            separators.filter(|_| !is_frame_led_bare_value(bytes, credential_start)),
            anchors,
            memo,
            frame_start,
            StrictValueRole::Initial,
        );
        return checked_auth_span(text, (value_start, end));
    }
    strict_opaque_value(
        text,
        value_start,
        frame_start,
        frame,
        delimiter_query_field,
        separators,
        anchors,
        memo,
    )
}

/// The opener byte length of a value-derived quoted frame (`Quoted`,
/// `EscapedQuoted`, or `DoubleEscapedQuoted` opened by a quote immediately
/// before `value_start`), or `None` for `WrapperQuoted`, wrapper-derived
/// `EscapedQuoted` (no opening quote precedes `value_start`), and bare frames.
fn value_derived_frame_open_len(
    bytes: &[u8],
    value_start: usize,
    frame: AuthValueFrame,
) -> Option<usize> {
    let open_len = match frame {
        AuthValueFrame::Quoted(_) => 1,
        AuthValueFrame::EscapedQuoted(_) => 2,
        AuthValueFrame::DoubleEscapedQuoted(_) => 3,
        AuthValueFrame::WrapperQuoted(_) | AuthValueFrame::Bare { .. } => return None,
    };
    if value_start < open_len {
        return None;
    }
    let opener = &bytes[value_start - open_len..value_start];
    let matches_opener = match frame {
        AuthValueFrame::Quoted(quote) => opener == [quote],
        AuthValueFrame::EscapedQuoted(quote) => opener == [b'\\', quote],
        AuthValueFrame::DoubleEscapedQuoted(quote) => opener == [b'\\', b'\\', quote],
        _ => false,
    };
    matches_opener.then_some(open_len)
}

/// Fail closed over a value-derived quoted frame's unbound glued tail.
///
/// A closed quoted frame whose opener matches the frame's own quote kind is
/// credential content only when its closer opens a clean outer boundary; any
/// non-canonical suffix glued past the closer masks from the opening quote
/// through the `CommaOwsList` bare tail. Wrapper-derived frames (whose opener
/// belongs to an enclosing header/repr wrapper) return `None`.
#[expect(
    clippy::too_many_arguments,
    reason = "glued-tail resolver threads the frame closer, frame start, anchors, and scan memo"
)]
fn strict_value_derived_glued_tail_span(
    text: &str,
    frame_content_start: usize,
    frame: AuthValueFrame,
    outcome: AuthQuoteCloser,
    frame_start: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let AuthQuoteCloser::Closed(closer) = outcome else {
        return None;
    };
    let bytes = text.as_bytes();
    let open_len = value_derived_frame_open_len(bytes, frame_content_start, frame)?;
    let closer_end = closer + auth_frame_closer_len(frame);
    let clean_tail = is_strict_outer_quote_closer(text, closer_end, query_field, memo, anchors)
        || is_frame_json_outer_quote_closer(text, closer_end, frame, &mut memo.quote_closer);
    if clean_tail {
        return None;
    }
    let frame_start_offset = frame_content_start - open_len;
    let mut tail_end = strict_bare_content_end_with_mode(
        text,
        closer_end,
        query_field,
        StrictCommaMode::CommaOwsList,
        None,
        anchors,
        memo,
        frame_start,
        StrictValueRole::AfterResolvedPrefix,
    );
    if tail_end == closer_end && closer_end < bytes.len() {
        let next = closer_end + text[closer_end..].chars().next().map_or(1, char::len_utf8);
        tail_end = strict_value_end_scan(
            text,
            next,
            StrictCommaMode::CommaOwsList,
            query_field,
            None,
            anchors,
            memo,
            None,
        );
    }
    // A suffix that renders no visible ink is not credential material, so
    // leave it outside the frame rather than owning it.
    if !fold_impl::has_visible_ink(&text[closer_end..tail_end]) {
        return None;
    }
    checked_auth_span(text, (frame_start_offset, tail_end))
}

/// The strict value span of a header value no scheme vouches for.
///
/// A quoted frame masks whole up to its closer and fails closed to the
/// line/record end when the closer never arrives. A bare value walks the
/// RFC 9110 comma-OWS list under [`StrictCommaMode::CommaOwsList`], masking
/// from its first byte to the earliest record boundary, recognized anchor, or
/// comma-OWS-introduced nonempty `name=value` field (which stays outside the
/// credential for the logfmt lane). Both arms skip an empty or
/// whitespace-only value, and both leave an already-masked `***` and a
/// `scrub_secrets` correlation token verbatim (the latter through
/// [`except_correlation_tokens`]), so the lane is a value fixed point.
#[expect(
    clippy::too_many_arguments,
    reason = "strict opaque scanner threads the value frame, separators, anchors, and scan memo"
)]
fn strict_opaque_value(
    text: &str,
    value_start: usize,
    frame_start: usize,
    frame: AuthValueFrame,
    delimiter_query_field: bool,
    separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    match frame {
        AuthValueFrame::Bare { query_field } => strict_comma_ows_list_value(
            text,
            value_start,
            frame_start,
            query_field,
            separators,
            anchors,
            memo,
        ),
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::WrapperQuoted(_) => {
            if is_pem_private_key_header_at(text.as_bytes(), value_start) {
                return None;
            }
            if matches!(frame, AuthValueFrame::WrapperQuoted(_))
                && is_anchor_at(text, value_start, anchors, delimiter_query_field, memo)
            {
                return None;
            }
            let bytes = text.as_bytes();
            let outcome = scan_auth_quote_closer(
                text,
                value_start,
                frame,
                delimiter_query_field,
                &mut memo.quote_closer,
            );
            if let Some(span) = strict_value_derived_glued_tail_span(
                text,
                value_start,
                frame,
                outcome,
                frame_start,
                delimiter_query_field,
                anchors,
                memo,
            ) {
                return Some(span);
            }
            let end = match outcome {
                AuthQuoteCloser::Closed(pos) | AuthQuoteCloser::UnclosedAtEol(pos) => pos,
                AuthQuoteCloser::MalformedAt(pos) => memchr2_iter(b'\r', b'\n', &bytes[pos..])
                    .next()
                    .map_or(bytes.len(), |offset| pos + offset),
            };
            if text[value_start..end].chars().all(is_python_space) {
                return None;
            }
            checked_auth_span(text, (value_start, end))
        }
    }
}

/// How a bare value classifies a `,` it reaches.
///
/// `RecordTail` is the strict lanes' original rule: a comma ends the value
/// only when followed by a record tail or recognized anchor (otherwise it is
/// value content). `CommaOwsList` is the scheme-less fail-closed value's rule
/// (the `api_key_headers` lane and a bare value no scheme vouches for): a
/// comma followed by RFC 9110 OWS separates two values of one header and
/// continues the credential into the next list element, except before a
/// nonempty `name=value` field (left outside for the logfmt lane), a closer or
/// quote terminator, or a recognized anchor. `UnknownSchemeOwsList`
/// additionally treats a following `#auth-param` list separator as belonging to
/// the unknown scheme's credential, so `CustomScheme k1, token=secret` masks
/// whole while a later logfmt field still survives. Quoted, escaped-quoted, and
/// wrapper-quoted frames keep the strict walk in every mode, because their
/// closer, not a comma, is the value boundary.
#[derive(Clone, Copy)]
enum StrictCommaMode {
    RecordTail,
    CommaOwsList,
    /// The legacy `auth_headers` list walk, which also stops before an empty
    /// nested legacy header instead of manufacturing a fallback span.
    LegacyCommaOwsList,
    UnknownSchemeOwsList,
}

/// Mask the six `*api-key`/`api_key` header values. The names are separate
/// from `AUTH_HEADER_NAMES` because they are not `Authorization` spellings:
/// they carry a bare credential with no scheme at all, so every value uses
/// [`strict_opaque_value`]'s scheme-less grammar with comma-OWS list
/// continuation in bare frames.
fn mask_api_key_headers_edits(text: &str, anchors: PreservedAnchors) -> Vec<(usize, usize)> {
    let anchors = anchors.without_legacy();
    mask_header_lane_edits(
        text,
        &API_KEY_HEADER_NAMES,
        |text, value_start, frame_start, frame, query_field, separators, memo| {
            strict_opaque_value(
                text,
                value_start,
                frame_start,
                frame,
                query_field,
                separators,
                anchors,
                memo,
            )
        },
        None,
        None,
        None,
    )
}

/// The API-key edits and the splittable bare-list spans whose walk crossed at
/// least one separator, for nested allowlist checks.
fn mask_api_key_headers_edits_with_bare_lists(
    text: &str,
    bare_lists: &mut BareListSpans,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    let anchors = anchors.without_legacy();
    mask_header_lane_edits(
        text,
        &API_KEY_HEADER_NAMES,
        |text, value_start, frame_start, frame, query_field, separators, memo| {
            strict_opaque_value(
                text,
                value_start,
                frame_start,
                frame,
                query_field,
                separators,
                anchors,
                memo,
            )
        },
        Some(bare_lists),
        None,
        None,
    )
}

fn mask_api_key_headers(text: &str, anchors: PreservedAnchors) -> Cow<'_, str> {
    splice_edits(text, &mask_api_key_headers_edits(text, anchors), "***")
}

/// The masked and exempt elements of prefix-exempt list spans.
struct ListExemptSplit {
    masked: Vec<(usize, usize)>,
    exempt: Vec<(usize, usize)>,
}

/// The non-exempt elements inside prefix-exempt list spans. The normal lane
/// keeps each whole-list span; whole-list exact exemptions stay atomic, while a
/// prefix exemption splits a bare comma-OWS list along the exact separators the
/// lane's own walk crossed, so a leading exempt element cannot hide a later
/// credential and the splitter can never diverge from the walk. Exempt
/// elements are also reported so a nested lane span inside one cannot mask an
/// element the enclosing rule's allowlist preserved.
///
fn split_list_exempt_elements(
    text: &str,
    lists: &BareListSpans,
    allow: &mut dyn FnMut(usize, usize) -> AllowMatch,
    anchors: PreservedAnchors,
) -> ListExemptSplit {
    let mut split = ListExemptSplit {
        masked: Vec::new(),
        exempt: Vec::new(),
    };
    let mut memo = AnchorScanMemo::default();
    for list in &lists.spans {
        debug_assert!(
            list.start <= list.end
                && list.end <= text.len()
                && list.sep_start < list.sep_end
                && list.sep_end <= lists.separators.len()
        );
        if allow(list.start, list.end) != AllowMatch::Prefix {
            continue;
        }
        let mut element_start = list.start;
        for &(comma, next) in &lists.separators[list.sep_start..list.sep_end] {
            debug_assert!(element_start <= comma && comma < next && next <= list.end);
            if let Some(element) = checked_list_element_span(
                text,
                (element_start, comma),
                anchors,
                list.query_field,
                &mut memo,
            ) {
                if allow(element.0, element.1).is_allowed() {
                    split.exempt.push(element);
                } else {
                    split.masked.push(element);
                }
            }
            element_start = next;
        }
        if let Some(element) = checked_list_element_span(
            text,
            (element_start, list.end),
            anchors,
            list.query_field,
            &mut memo,
        ) {
            if allow(element.0, element.1).is_allowed() {
                split.exempt.push(element);
            } else {
                split.masked.push(element);
            }
        }
    }
    split
}

/// Merge exempt element spans into disjoint, ascending intervals so a lane-span
/// containment check costs one binary search.
pub(crate) fn merge_exempt_regions(mut regions: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    regions.retain(|&(start, end)| start < end);
    regions.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(regions.len());
    for (start, end) in regions {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

pub(crate) fn is_inside_exempt_region(span: (usize, usize), regions: &[(usize, usize)]) -> bool {
    let position = regions.partition_point(|&(start, _)| start <= span.0);
    position > 0 && span.1 <= regions[position - 1].1
}

/// A nested list element unless it is empty or already preserved. Pre-comma
/// OWS after `***` or a correlation token stays outside any new edit.
fn checked_list_element_span(
    text: &str,
    span: (usize, usize),
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    if strict_preserved_prefix_end(text, span.0, anchors, query_field, memo)
        .is_some_and(|end| skip_hspace(text.as_bytes(), end) == span.1)
    {
        None
    } else {
        checked_comma_ows_list_span(text, span)
    }
}

/// The six header names `api_key_headers` frames, longest first (matched ASCII
/// case-insensitively) so `x-goog-api-key` is not claimed by `api-key`. The
/// `-` and `_` spellings are the HTTP header and flattened-dump spellings of
/// the same credential; the `header_left_boundary_ok` rule is
/// what keeps `my_api_key: val` from being a frame.
const API_KEY_HEADER_NAMES: [&str; 6] = [
    "x-goog-api-key",
    "x_goog_api_key",
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
];

/// The end of an already-redacted value prefix at `start`: an exact `***` or
/// a `scrub_secrets` correlation token that closes at a value boundary, so it
/// is the redacted form and stays visible.
fn strict_preserved_prefix_end(
    text: &str,
    start: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes[start..].starts_with(b"***")
        && (is_strict_value_boundary(text, start + 3)
            || is_anchor_at(text, start + 3, anchors, query_field, memo))
    {
        Some(start + 3)
    } else if let Some(token_end) = secret_impl::secret_correlation_token_end_at(text, start)
        && is_strict_value_boundary(text, token_end)
    {
        Some(token_end)
    } else {
        None
    }
}

/// Whether `slice` holds no credential at all, only list separators and
/// whitespace, so masking it would fabricate a `***` and change a comma-only
/// value on the first round.
fn is_comma_ows_empty_span(slice: &str) -> bool {
    slice.chars().all(|c| c == ',' || is_python_space(c))
}

/// Drop a comma-OWS list span that only covers list separators and whitespace
/// before applying [`checked_auth_span`]'s own fixed-point rule.
fn checked_comma_ows_list_span(text: &str, span: (usize, usize)) -> Option<(usize, usize)> {
    if is_comma_ows_empty_span(&text[span.0..span.1]) {
        None
    } else {
        checked_auth_span(text, span)
    }
}

/// Whether a bare value opens with a quote or leading structural punctuation
/// (`&`, `;`, or a closer). Those values stay one credential even when their
/// fail-closed tail crosses a comma.
fn is_frame_led_bare_value(bytes: &[u8], start: usize) -> bool {
    auth_param_quote_frame(bytes, start).is_some()
        || matches!(
            bytes.get(start),
            Some(b'&' | b';' | b')' | b']' | b'}' | b'>')
        )
}

/// The bare strict value span of a header value no scheme vouches for: a
/// leading `***` or `scrub_secrets` correlation token at a clean value boundary
/// is the already-redacted form and stays visible. A whitespace-only suffix or
/// outer frame closer stays unchanged; otherwise the clean boundary stays and
/// the remaining value masks to its earliest terminator (including credentials
/// that open with a quote or a closer followed by value content).
///
/// The value walks the RFC 9110 comma-OWS list of
/// [`StrictCommaMode::CommaOwsList`], so a preserved prefix traverses the rest
/// of the list and trailing elements mask while the prefix and any later
/// redacted element survive as one-round fixed points. Every step moves `start`
/// forward, so the traversal stays O(N).
///
/// When `separators` is supplied, every non-frame-led list separator crossed by
/// the returned value walk is recorded so the allowlist cold path can split the
/// list along those exact boundaries.
fn strict_comma_ows_list_value(
    text: &str,
    value_start: usize,
    frame_start: usize,
    query_field: bool,
    separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut start = strict_preserved_prefix_end(text, value_start, anchors, query_field, memo)
        .unwrap_or(value_start);
    if start > value_start {
        loop {
            let after_ws = skip_hspace(bytes, start);
            if bytes.get(after_ws) != Some(&b',') {
                break;
            }
            let next_elem = comma_ows_list_continuation(
                text,
                after_ws,
                StrictCommaMode::CommaOwsList,
                anchors,
                query_field,
                false,
                memo,
                None,
            )?;
            if bytes.get(next_elem) == Some(&b',') {
                // An empty RFC 9110 list element: advance to its comma so the
                // next element is classified on the next iteration.
                start = next_elem;
                continue;
            }
            if let Some(next_end) =
                strict_preserved_prefix_end(text, next_elem, anchors, query_field, memo)
            {
                start = next_end;
                continue;
            }
            let end = strict_value_end_scan(
                text,
                next_elem,
                StrictCommaMode::CommaOwsList,
                query_field,
                separators.filter(|_| !is_frame_led_bare_value(bytes, next_elem)),
                anchors,
                memo,
                None,
            );
            return checked_comma_ows_list_span(text, (next_elem, end));
        }
    }
    let end = if start > value_start {
        // After a preserved `***` or correlation token, a non-whitespace
        // closer/terminator ends the header cleanly; horizontal whitespace
        // that does not open a field or header anchor still checks for a
        // trailing quoted or closer-led credential suffix.
        match bytes.get(start) {
            Some(b' ' | b'\t')
                if !is_strict_field_start(text, start, anchors, query_field, memo) =>
            {
                let tail_start = skip_hspace(bytes, start);
                strict_bare_content_end_with_mode(
                    text,
                    tail_start,
                    query_field,
                    StrictCommaMode::CommaOwsList,
                    separators.filter(|_| !is_frame_led_bare_value(bytes, tail_start)),
                    anchors,
                    memo,
                    frame_start,
                    StrictValueRole::AfterResolvedPrefix,
                )
            }
            _ => {
                let after_sep = start + text[start..].chars().next().map_or(1, char::len_utf8);
                strict_value_end_scan(
                    text,
                    start,
                    StrictCommaMode::CommaOwsList,
                    query_field,
                    separators.filter(|_| {
                        !is_frame_led_bare_value(bytes, start)
                            && !is_frame_led_bare_value(bytes, after_sep)
                    }),
                    anchors,
                    memo,
                    None,
                )
            }
        }
    } else {
        strict_bare_content_end_with_mode(
            text,
            start,
            query_field,
            StrictCommaMode::CommaOwsList,
            separators.filter(|_| !is_frame_led_bare_value(bytes, start)),
            anchors,
            memo,
            frame_start,
            StrictValueRole::Initial,
        )
    };
    if is_comma_ows_empty_span(&text[start..end]) {
        return None;
    }
    if start > value_start && start < end {
        // Keep the clean boundary between an already-redacted prefix and the
        // mask for the remaining value. Consuming it would glue the two
        // together, so the next whole-chain round could no longer recognize
        // (and would destroy) a preserved correlation token.
        start += text[start..].chars().next().map_or(1, char::len_utf8);
    }
    checked_comma_ows_list_span(text, (start, end))
}

/// The exclusive end of bare strict value content starting at `start`:
/// distinguishes an outer frame closer (`(Authorization: )`,
/// `{"msg": "failed Authorization: Bearer "}`, `Authorization=&next=1`) from a
/// credential that opens with a quote or closer (`Authorization: Bearer "eyJ..."`,
/// `Authorization: Bearer 'ab12'`, `x-api-key: )sk-live-1`,
/// `Authorization: Bearer )abcdef123456`). The value walk then classifies its
/// commas by `comma_mode`. Only a non-frame-led value forwards `separators`, so
/// quote- or closer-led values stay atomic.
#[expect(
    clippy::too_many_arguments,
    reason = "bare-content scanner threads comma mode, separators, anchors, frame start, and role"
)]
fn strict_bare_content_end_with_mode(
    text: &str,
    start: usize,
    query_field: bool,
    comma_mode: StrictCommaMode,
    separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    frame_start: usize,
    role: StrictValueRole,
) -> usize {
    let bytes = text.as_bytes();
    let context = StrictFrameContext {
        frame_start,
        role,
        comma_blocks_eq: matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList),
    };
    if let Some((frame, open_len)) = auth_param_quote_frame(bytes, start) {
        if is_strict_known_scheme_quote_empty(
            text,
            start + open_len,
            frame,
            query_field,
            anchors,
            memo,
        ) {
            return start;
        }
        // A closed quote owns everything through its closer: whether the
        // closer sits at a clean tail boundary or has credential content
        // glued to it, the value resumes after the closer. That masks a
        // desynchronized tail (`CustomScheme "a"secret`) instead of
        // leaking it, while an enclosing JSON or repr quote still ends the
        // scan, and a following field still survives. An unclosed quote
        // resumes at the first credential byte after any punctuation-only
        // prefix and fails closed to the record end.
        let scan_from = match find_auth_quote_closer(
            text,
            start + open_len,
            frame,
            query_field,
            &mut memo.quote_closer,
        ) {
            Some(closer) => closer + auth_frame_closer_len(frame),
            None => strict_outer_frame_content_start(
                text,
                start + open_len,
                query_field,
                anchors,
                memo,
                None,
            )
            .unwrap_or(start + open_len),
        };
        return strict_value_end_scan(
            text,
            scan_from,
            comma_mode,
            query_field,
            None,
            anchors,
            memo,
            None,
        );
    }
    match bytes.get(start) {
        None | Some(b'\r' | b'\n') => start,
        Some(b'&') => {
            if query_field {
                return start;
            }
            match strict_frame_tail_scan_start(
                text,
                start,
                query_field,
                anchors,
                memo,
                Some(context),
            ) {
                StrictFrameTailScan::CleanFromStart(_) => start,
                StrictFrameTailScan::Content(scan_from)
                | StrictFrameTailScan::CleanAfterQuote {
                    resume: scan_from, ..
                } => strict_value_end_scan(
                    text,
                    scan_from,
                    comma_mode,
                    query_field,
                    None,
                    anchors,
                    memo,
                    None,
                ),
            }
        }
        Some(b')' | b']' | b'}' | b'>') => {
            match strict_frame_tail_scan_start(
                text,
                start,
                query_field,
                anchors,
                memo,
                Some(context),
            ) {
                StrictFrameTailScan::CleanFromStart(_) => start,
                StrictFrameTailScan::Content(scan_from)
                | StrictFrameTailScan::CleanAfterQuote {
                    resume: scan_from, ..
                } => strict_value_end_scan(
                    text,
                    scan_from,
                    comma_mode,
                    query_field,
                    None,
                    anchors,
                    memo,
                    None,
                ),
            }
        }
        Some(b';') if role == StrictValueRole::Initial => {
            let immediate_query_field = !query_field
                && bytes.get(start + 1) == Some(&b'&')
                && is_strict_field_or_delegable_anchor_at(
                    text,
                    start + 2,
                    anchors,
                    query_field,
                    memo,
                );
            if immediate_query_field {
                return strict_value_end_scan(
                    text,
                    start,
                    comma_mode,
                    query_field,
                    separators,
                    anchors,
                    memo,
                    Some(frame_start),
                );
            }
            match strict_frame_tail_scan_start(
                text,
                start,
                query_field,
                anchors,
                memo,
                Some(context),
            ) {
                StrictFrameTailScan::CleanFromStart(_) => start,
                StrictFrameTailScan::Content(scan_from)
                | StrictFrameTailScan::CleanAfterQuote {
                    resume: scan_from, ..
                } => strict_value_end_scan(
                    text,
                    scan_from,
                    comma_mode,
                    query_field,
                    None,
                    anchors,
                    memo,
                    None,
                ),
            }
        }
        Some(_) => strict_value_end_scan(
            text,
            start,
            comma_mode,
            query_field,
            separators,
            anchors,
            memo,
            (role == StrictValueRole::Initial).then_some(frame_start),
        ),
    }
}

/// Resume a fail-closed value scan at `content`, advancing past a closed quote
/// frame's closer so the closing quote is masked with its credential while an
/// unclosed frame resumes after its opening marker.
fn advance_frame_content_start(
    text: &str,
    content: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> usize {
    let bytes = text.as_bytes();
    let Some((frame, open_len)) = auth_param_quote_frame(bytes, content) else {
        return content;
    };
    match find_auth_quote_closer(
        text,
        content + open_len,
        frame,
        query_field,
        &mut memo.quote_closer,
    ) {
        Some(closer) => closer + auth_frame_closer_len(frame),
        None => content + open_len,
    }
}

enum StrictFrameTailScan {
    Content(usize),
    CleanFromStart(usize),
    CleanAfterQuote { resume: usize, end: usize },
}

/// Resume after a malformed outer-frame run, crossing any quote frames and
/// structural tails that follow them before the general value walk continues.
/// Clean tails carry their endpoint so a caller consumes the scanned suffix
/// once instead of rewalking it from the next separator.
fn strict_frame_tail_scan_start(
    text: &str,
    start: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    context: Option<StrictFrameContext>,
) -> StrictFrameTailScan {
    let mut state = FrameRunScanState::default();
    let mut scan = match frame_run_scan_with_state(
        text,
        start,
        true,
        query_field,
        anchors,
        memo,
        context,
        &mut state,
    ) {
        FrameRunStop::Clean(end) => return StrictFrameTailScan::CleanFromStart(end),
        FrameRunStop::Content(scan) => scan,
    };
    loop {
        let after_quote = advance_frame_content_start(text, scan, query_field, memo);
        if after_quote == scan {
            return StrictFrameTailScan::Content(scan);
        }
        match frame_run_scan_with_state(
            text,
            after_quote,
            true,
            query_field,
            anchors,
            memo,
            context,
            &mut state,
        ) {
            FrameRunStop::Clean(end) => {
                return StrictFrameTailScan::CleanAfterQuote {
                    resume: after_quote,
                    end,
                };
            }
            FrameRunStop::Content(next) => scan = next,
        }
    }
}

impl StrictFrameTailScan {
    fn continuation(self) -> Option<usize> {
        match self {
            StrictFrameTailScan::Content(scan)
            | StrictFrameTailScan::CleanAfterQuote { resume: scan, .. } => Some(scan),
            StrictFrameTailScan::CleanFromStart(_) => None,
        }
    }

    /// Apply one frame-tail result in the general value walk. `CleanFromStart`
    /// records the clean endpoint and returns `None` so the caller's normal
    /// fallback advances one step; subsequent separators inside the clean
    /// range skip rescanning. `Content` and `CleanAfterQuote` return the next
    /// cursor for the outer loop, with the latter preserving the historical
    /// post-quote resume point so structural boundaries keep their geometry.
    fn consume(self, i: usize, clean_tail_until: &mut usize) -> Option<usize> {
        match self {
            StrictFrameTailScan::Content(scan) => Some(scan),
            StrictFrameTailScan::CleanAfterQuote { resume, end } => {
                *clean_tail_until = (*clean_tail_until).max(end);
                Some(resume)
            }
            StrictFrameTailScan::CleanFromStart(end) => {
                *clean_tail_until = (*clean_tail_until).max(end).max(i + 1);
                None
            }
        }
    }
}

/// Skip consecutive Python whitespace other than `\r`/`\n` starting at `i`.
fn skip_python_non_eol_space(text: &str, mut i: usize) -> usize {
    while let Some(c) = text[i..].chars().next() {
        if c == '\r' || c == '\n' || !is_python_space(c) {
            break;
        }
        i += c.len_utf8();
    }
    i
}

/// The exclusive end of a bare strict header value from `start`: the earliest
/// of (1) a real or literal `\r`/`\n` separator or end of text, (2) `&`,
/// (3) an unquoted structural closer (`)`, `]`, `}`, `>`, `"`, `'`), (4) a
/// following `name =` field, (5) a recognized header/key anchor or PEM
/// `-----BEGIN ` block header after any non-word/non-`-` separator or
/// whitespace, or (6) a trailing `,`/`;` at a record boundary.
///
/// The set is what an unknown or absent scheme can promise: a flattened
/// `key=value` dump's next field survives, a JSON/Python-repr frame around the
/// value survives, a quoted auth-param never has its closing quote swallowed,
/// and a following header or PEM anchor survives across any realistic
/// separator so its owning pass can redact it. Everything else is value
/// content, so the mask fails closed to the end of the record. One forward
/// walk over the value, so the scan is O(N) and a rejected candidate never
/// re-reads another's bytes.
///
/// `comma_mode` changes comma handling and, for `UnknownSchemeOwsList`, the
/// treatment of structural terminators: `RecordTail` ends the value at record
/// punctuation, while the list modes follow an RFC 9110 list separator into the
/// next element. The unknown-scheme mode hands a following `#auth-param`
/// element to the parameter-list parser and continues across a quote, `&`, or
/// closer with glued credential content, but still stops at a clean outer
/// boundary. When `separators` is supplied (the allowlist cold path), every
/// crossed list separator `(comma_pos, next_elem_start)` is recorded in order.
/// Each comma is classified once and the cursor only moves forward.
#[expect(
    clippy::too_many_arguments,
    reason = "value walk threads comma mode, separators, anchors, memo, and initial frame start"
)]
fn strict_value_end_scan(
    text: &str,
    start: usize,
    comma_mode: StrictCommaMode,
    query_field: bool,
    mut separators: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
    initial_frame_start: Option<usize>,
) -> usize {
    let preserve_legacy_empty_headers = matches!(comma_mode, StrictCommaMode::LegacyCommaOwsList);
    let bytes = text.as_bytes();
    // While probing one partial owner's own value span, a canonical anchor at
    // the value start is a stopping boundary rather than declined reserved
    // content: the iterative multi-anchor chain owns its verdict, and the
    // probe must not fail closed across the remaining headers.
    let start_reserved = !memo.anchor_probe_stop && is_reserved_anchor_shape_at(text, start);
    if !memo.anchor_probe_stop && is_anchor_at(text, start, anchors, query_field, memo) {
        return start;
    }
    // A reserved anchor at the value start that its owner declines is
    // credential content for the outer lane: fail closed across its own
    // `name=value` tail instead of stopping at a generic logfmt field.
    let mut fail_closed_anchor_start = start_reserved;
    if bytes[start..].starts_with(b"***")
        && is_anchor_at(text, start + 3, anchors, query_field, memo)
    {
        return start + 3;
    }
    let limit = bytes.len();
    let mut i = start;
    let mut open_quote: Option<u8> = None;
    let mut clean_tail_until = 0usize;
    while i < limit {
        if preserve_legacy_empty_headers && legacy_empty_known_scheme_header_at(text, i, memo) {
            break;
        }
        if fail_closed_anchor_start && matches!(bytes[i], b')' | b']' | b'}' | b'>') {
            match handoff_tail_transition(text, i, query_field, memo) {
                TailDecision::Accept => break,
                TailDecision::Reject => {
                    i += 1;
                    continue;
                }
                TailDecision::Continue(next) => {
                    i = next;
                    continue;
                }
            }
        }
        match bytes[i] {
            b'\r' | b'\n' => break,
            b'&' => {
                if query_field
                    || is_clean_auth_record_tail(text, i, query_field, anchors, memo)
                    || is_strict_field_or_delegable_anchor_at(
                        text,
                        i + 1,
                        anchors,
                        query_field,
                        memo,
                    )
                {
                    break;
                }
                if is_reserved_anchor_shape_at(text, i + 1) {
                    fail_closed_anchor_start = true;
                }
                if i >= clean_tail_until {
                    if let Some(next) =
                        strict_frame_tail_scan_start(text, i, query_field, anchors, memo, None)
                            .consume(i, &mut clean_tail_until)
                    {
                        i = next;
                        continue;
                    }
                    if matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList)
                        && let Some(content) = strict_frame_run_glued_content_start(
                            text,
                            i,
                            query_field,
                            anchors,
                            memo,
                        )
                    {
                        i = content;
                        continue;
                    }
                }
                i += 1;
                continue;
            }
            b')' | b']' | b'}' | b'>' => {
                if let Some(content) =
                    strict_frame_run_glued_content_start(text, i, query_field, anchors, memo)
                {
                    i = content;
                    continue;
                }
                break;
            }
            quote @ (b'"' | b'\'') => {
                match comma_mode {
                    StrictCommaMode::CommaOwsList | StrictCommaMode::LegacyCommaOwsList => {
                        if open_quote == Some(quote) {
                            open_quote = None;
                            i += 1;
                            if is_anchor_at(text, i, anchors, query_field, memo) {
                                break;
                            }
                            if is_reserved_anchor_shape_at(text, i) {
                                fail_closed_anchor_start = true;
                            }
                            continue;
                        }
                        if !is_strict_outer_quote_closer(text, i + 1, query_field, memo, anchors) {
                            if open_quote.is_none() {
                                open_quote = Some(quote);
                            }
                            i += 1;
                            if is_anchor_at(text, i, anchors, query_field, memo) {
                                break;
                            }
                            if is_reserved_anchor_shape_at(text, i) {
                                fail_closed_anchor_start = true;
                            }
                            continue;
                        }
                    }
                    StrictCommaMode::UnknownSchemeOwsList => {
                        if !is_strict_outer_quote_closer(text, i + 1, query_field, memo, anchors) {
                            i += 1;
                            if is_anchor_at(text, i, anchors, query_field, memo) {
                                break;
                            }
                            if is_reserved_anchor_shape_at(text, i) {
                                fail_closed_anchor_start = true;
                            }
                            continue;
                        }
                    }
                    StrictCommaMode::RecordTail => {}
                }
                break;
            }
            b',' => match comma_mode {
                StrictCommaMode::RecordTail => {
                    if is_clean_auth_record_tail(text, i, query_field, anchors, memo)
                        || is_anchor_at(text, i + 1, anchors, query_field, memo)
                    {
                        break;
                    }
                    if is_reserved_anchor_shape_at(text, i + 1) {
                        fail_closed_anchor_start = true;
                    }
                    if i >= clean_tail_until
                        && let Some(next) =
                            strict_frame_tail_scan_start(text, i, query_field, anchors, memo, None)
                                .consume(i, &mut clean_tail_until)
                    {
                        i = next;
                        continue;
                    }
                }
                StrictCommaMode::CommaOwsList
                | StrictCommaMode::LegacyCommaOwsList
                | StrictCommaMode::UnknownSchemeOwsList => {
                    match comma_ows_list_continuation(
                        text,
                        i,
                        comma_mode,
                        anchors,
                        query_field,
                        fail_closed_anchor_start,
                        memo,
                        if i == start {
                            initial_frame_start
                        } else {
                            None
                        },
                    ) {
                        Some(next) => {
                            // Reset per-element quote tracking across list
                            // separators so allowlist-exempted and masked
                            // elements always enter the next element with
                            // identical state.
                            open_quote = None;
                            if is_reserved_anchor_shape_at(text, next) {
                                fail_closed_anchor_start = true;
                            }
                            if let Some(seps) = separators.as_deref_mut() {
                                seps.push((i, next));
                            }
                            match comma_mode {
                                StrictCommaMode::UnknownSchemeOwsList => {
                                    if !is_glued_eq_padding_before_hspace(text, next) {
                                        // A comma-introduced `#auth-param` belongs to
                                        // the unknown scheme's credential, so the
                                        // parameter-list parser owns the rest of the
                                        // list: masking its end keeps a later logfmt
                                        // field while a secret parameter never leaks.
                                        match classify_auth_param_start(text, next) {
                                            AuthParamStart::Valid => {
                                                // Resume at the parsed end: a non-field
                                                // suffix is credential material too.
                                                i = auth_param_list_end_detailed(
                                                    text,
                                                    next,
                                                    query_field,
                                                    &mut memo.quote_closer,
                                                    separators.as_deref_mut(),
                                                )
                                                .0;
                                                continue;
                                            }
                                            AuthParamStart::Malformed(pos) => {
                                                return auth_bare_fail_closed_end(
                                                    text,
                                                    pos,
                                                    query_field,
                                                );
                                            }
                                            AuthParamStart::NotParam => {}
                                        }
                                    }
                                }
                                StrictCommaMode::RecordTail
                                | StrictCommaMode::CommaOwsList
                                | StrictCommaMode::LegacyCommaOwsList => {}
                            }
                            i = next;
                            continue;
                        }
                        // Not a list separator: the comma is record punctuation,
                        // so the span ends here without rewinding the OWS before
                        // it, which keeps the original span geometry.
                        None => break,
                    }
                }
            },
            b';' => {
                let next = skip_hspace(bytes, i + 1);
                let had_ows = next > i + 1;
                if matches!(bytes.get(next), None | Some(b'\r' | b'\n'))
                    || is_anchor_at(text, next, anchors, query_field, memo)
                    || (had_ows
                        && is_strict_field_or_delegable_anchor_at(
                            text,
                            next,
                            anchors,
                            query_field,
                            memo,
                        ))
                {
                    break;
                }
                if is_reserved_anchor_shape_at(text, next) {
                    fail_closed_anchor_start = true;
                }
                if i >= clean_tail_until {
                    if let Some(clean_end) =
                        clean_auth_record_tail_end(text, i, query_field, anchors, memo)
                    {
                        clean_tail_until = clean_tail_until.max(clean_end);
                    } else if let Some(next) =
                        strict_frame_tail_scan_start(text, i, query_field, anchors, memo, None)
                            .consume(i, &mut clean_tail_until)
                    {
                        i = next;
                        continue;
                    }
                }
            }
            b' ' | b'\t' => {
                let name_start = skip_hspace(bytes, i);
                if auth_header_scheme_suffix_start(text, start, i).is_some()
                    && !is_anchor_at(text, name_start, anchors, query_field, memo)
                {
                    match classify_auth_param_start(text, name_start) {
                        AuthParamStart::Valid => {
                            i = auth_param_list_end_detailed(
                                text,
                                name_start,
                                query_field,
                                &mut memo.quote_closer,
                                separators.as_deref_mut(),
                            )
                            .0;
                            continue;
                        }
                        AuthParamStart::Malformed(_) => {
                            i = name_start;
                            continue;
                        }
                        AuthParamStart::NotParam => {}
                    }
                }
                if !fail_closed_anchor_start {
                    if is_strict_field_start(text, i, anchors, query_field, memo) {
                        break;
                    }
                    if is_reserved_anchor_shape_at(text, name_start) {
                        fail_closed_anchor_start = true;
                    }
                }
                if i >= clean_tail_until && !matches!(bytes.get(name_start), Some(b',' | b';')) {
                    if let Some(clean_end) =
                        clean_auth_whitespace_tail_end(text, i, query_field, anchors, memo)
                    {
                        clean_tail_until = clean_tail_until.max(clean_end);
                    } else if let Some(next) =
                        strict_frame_tail_scan_start(text, i, query_field, anchors, memo, None)
                            .consume(i, &mut clean_tail_until)
                    {
                        i = next;
                        continue;
                    }
                }
                i = name_start;
                continue;
            }
            b'\\' => match bytes.get(i + 1) {
                // (1) A literal `\n`/`\r` separator ends the record.
                Some(b'n' | b'r') => break,
                // A literal `\t` before a recognized header/PEM anchor also
                // ends the value so the following header survives.
                Some(b't') if is_anchor_at(text, i + 2, anchors, query_field, memo) => break,
                // An escaped byte is value content, never a closer.
                Some(&next) if next != b'\r' && next != b'\n' => {
                    i += 1 + text[i + 1..].chars().next().map_or(1, char::len_utf8);
                    if is_anchor_at(text, i, anchors, query_field, memo) {
                        break;
                    }
                    if is_reserved_anchor_shape_at(text, i) {
                        fail_closed_anchor_start = true;
                    }
                    continue;
                }
                _ => break,
            },
            // Other ASCII Python whitespace (VT, FF, FS..US) jumps the whole
            // non-EOL run in one step so repeated whitespace stays O(N) while
            // still stopping before a recognized header or PEM anchor.
            b'\x0b' | b'\x0c' | 0x1c..=0x1f => {
                let next = skip_python_non_eol_space(text, i + 1);
                if is_anchor_at(text, next, anchors, query_field, memo) {
                    break;
                }
                if is_reserved_anchor_shape_at(text, next) {
                    fail_closed_anchor_start = true;
                }
                i = next;
                continue;
            }
            // Any other ASCII non-word, non-`-` separator (`|`, `=`, `(`, `[`,
            // `{`, `<`, `/`, `:`, ...) is a valid header left boundary
            // (`header_left_boundary_ok`), so stop before it whenever a
            // recognized header or PEM anchor immediately follows.
            b if b < 0x80 && !is_ascii_word_byte(b) && b != b'-' => {
                if b == b':'
                    && i >= clean_tail_until
                    && let Some(next) =
                        strict_frame_tail_scan_start(text, i, query_field, anchors, memo, None)
                            .consume(i, &mut clean_tail_until)
                {
                    i = next;
                    continue;
                }
                if is_anchor_at(text, i + 1, anchors, query_field, memo) {
                    break;
                }
                if is_reserved_anchor_shape_at(text, i + 1) {
                    fail_closed_anchor_start = true;
                }
            }
            b if b >= 0x80 => {
                if let Some(c) = text[i..].chars().next() {
                    // Every non-ASCII scalar is a header left boundary, not
                    // only the Unicode whitespace that ends this value class.
                    let next = i + c.len_utf8();
                    if is_anchor_at(text, next, anchors, query_field, memo) {
                        if memo.anchor_probe_stop {
                            i = next;
                        }
                        break;
                    }
                    if is_reserved_anchor_shape_at(text, next) {
                        fail_closed_anchor_start = true;
                    }
                    if is_python_space(c) {
                        let next = skip_python_non_eol_space(text, next);
                        if is_anchor_at(text, next, anchors, query_field, memo) {
                            break;
                        }
                        if is_reserved_anchor_shape_at(text, next) {
                            fail_closed_anchor_start = true;
                        }
                        i = next;
                        continue;
                    }
                }
            }
            _ => {}
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    i
}

/// The first byte of the list element after the comma at `comma_pos` when
/// that comma continues the value under `comma_mode`, or `None` when the comma
/// is record punctuation.
///
/// A compact comma (no OWS after it) keeps the strict walk's fail-closed
/// rule except before a record tail, an active anchor, or a complete
/// plain-quote JSON sibling. A comma
/// followed by OWS is a list separator unless the next element is a terminator
/// or a construct the walk must leave to its owning rule: a closer or quote, a
/// backslash-escaped terminator, a non-word separator glued to a header/PEM
/// anchor, or a header/PEM anchor itself. `CommaOwsList` additionally leaves a
/// nonempty `name=value` field to the logfmt lane, while
/// `UnknownSchemeOwsList` treats that same shape as the unknown scheme's own
/// `#auth-param`. Either way the scan reports the first element byte and never
/// rewinds, so the walk stays linear.
#[expect(
    clippy::too_many_arguments,
    reason = "comma-list continuation threads mode, anchors, sibling tail, memo, and frame start"
)]
fn comma_ows_list_continuation(
    text: &str,
    comma_pos: usize,
    comma_mode: StrictCommaMode,
    anchors: PreservedAnchors,
    query_field: bool,
    full_sibling_tail: bool,
    memo: &mut AnchorScanMemo,
    initial_frame_start: Option<usize>,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let next = skip_hspace(bytes, comma_pos + 1);
    let initial_ctx = initial_frame_start.map(|frame_start| StrictFrameContext {
        frame_start,
        role: StrictValueRole::Initial,
        comma_blocks_eq: matches!(comma_mode, StrictCommaMode::UnknownSchemeOwsList),
    });
    let clean_record_tail = if bytes.get(next) == Some(&b'&') {
        if let Some(ctx) = initial_ctx {
            matches!(
                strict_frame_tail_scan_start(
                    text,
                    comma_pos,
                    query_field,
                    anchors,
                    memo,
                    Some(ctx)
                ),
                StrictFrameTailScan::CleanFromStart(_)
                    | StrictFrameTailScan::CleanAfterQuote { .. }
            )
        } else {
            is_clean_auth_record_tail(text, comma_pos, query_field, anchors, memo)
        }
    } else {
        is_strict_record_tail(text, next)
    };
    if clean_record_tail || is_anchor_at(text, next, anchors, query_field, memo) {
        return None;
    }
    if let Some(ctx) = initial_ctx
        && bytes.get(next) == Some(&b'&')
    {
        return strict_frame_tail_scan_start(
            text,
            comma_pos,
            query_field,
            anchors,
            memo,
            Some(ctx),
        )
        .continuation();
    }
    if next == comma_pos + 1 {
        // Compact comma (zero SP/HTAB after `,`): preserve a complete JSON
        // sibling, otherwise keep the original fail-closed walk.
        let complete_sibling = if full_sibling_tail {
            is_following_json_sibling_with(
                text,
                next,
                query_field,
                true,
                &mut memo.quote_closer,
                true,
            )
        } else {
            is_strict_json_sibling_prefix(text, next, query_field, true, &mut memo.quote_closer)
        };
        if complete_sibling {
            return None;
        }
        return Some(next);
    }
    let complete_quoted_sibling = |memo: &mut QuoteCloserMemo| {
        if full_sibling_tail {
            is_following_json_sibling_with(text, next, query_field, false, memo, true)
        } else {
            is_strict_json_sibling_prefix(text, next, query_field, false, memo)
        }
    };
    match bytes.get(next) {
        None => None,
        Some(b'"' | b'\'') => {
            if complete_quoted_sibling(&mut memo.quote_closer) {
                None
            } else if let Some(ctx) = initial_ctx {
                strict_frame_tail_scan_start(text, comma_pos, query_field, anchors, memo, Some(ctx))
                    .continuation()
            } else {
                Some(next)
            }
        }
        Some(b';' | b')' | b']' | b'}' | b'>') => {
            if let Some(ctx) = initial_ctx {
                strict_frame_tail_scan_start(text, comma_pos, query_field, anchors, memo, Some(ctx))
                    .continuation()
            } else if is_clean_auth_record_tail(text, comma_pos, query_field, anchors, memo) {
                None
            } else {
                strict_frame_tail_scan_start(text, comma_pos, query_field, anchors, memo, None)
                    .continuation()
            }
        }
        Some(b'\\') => match bytes.get(next + 1) {
            None | Some(b'n' | b'r' | b'\r' | b'\n') => None,
            Some(b'"' | b'\'') => {
                if complete_quoted_sibling(&mut memo.quote_closer) {
                    None
                } else if let Some(ctx) = initial_ctx {
                    strict_frame_tail_scan_start(
                        text,
                        comma_pos,
                        query_field,
                        anchors,
                        memo,
                        Some(ctx),
                    )
                    .continuation()
                } else if strict_outer_frame_content_start(
                    text,
                    comma_pos,
                    query_field,
                    anchors,
                    memo,
                    None,
                )
                .is_none()
                {
                    None
                } else {
                    strict_frame_tail_scan_start(text, comma_pos, query_field, anchors, memo, None)
                        .continuation()
                }
            }
            Some(b't') if is_anchor_at(text, next + 2, anchors, query_field, memo) => None,
            _ => Some(next),
        },
        Some(&b)
            if b < 0x80
                && !is_ascii_word_byte(b)
                && b != b'-'
                && b != b','
                && is_anchor_at(text, next + 1, anchors, query_field, memo) =>
        {
            None
        }
        Some(_) => match comma_mode {
            StrictCommaMode::CommaOwsList | StrictCommaMode::LegacyCommaOwsList
                if is_non_anchor_logfmt_field_at(text, next) =>
            {
                if full_sibling_tail {
                    Some(next)
                } else {
                    None
                }
            }
            StrictCommaMode::RecordTail
            | StrictCommaMode::CommaOwsList
            | StrictCommaMode::LegacyCommaOwsList
            | StrictCommaMode::UnknownSchemeOwsList => Some(next),
        },
    }
}

/// Whether `pos` opens a nonempty logfmt `name=value` field, rather than an
/// empty or `=`/`==`-padding-shaped token that only looks like one.
///
/// The value has to be attached for a glued field (`foo=`, `YWJjZGVm=`, and
/// `k2==` are credential material and not boundaries), while a spaced field
/// (`status = 200`) skips the horizontal whitespace after `=` and still needs
/// a nonempty value, so `status = ` is credential material too.
fn is_strict_nonempty_eq_field_at(text: &str, pos: usize) -> bool {
    let bytes = text.as_bytes();
    let Some((name, after)) = strict_field_name_and_after(bytes, pos) else {
        return false;
    };
    if bytes.get(after) != Some(&b'=') {
        return false;
    }
    let val_start = if after > pos + name.len() {
        skip_hspace(bytes, after + 1)
    } else {
        after + 1
    };
    match text[val_start..].chars().next() {
        None => false,
        Some('\\') => !matches!(
            bytes.get(val_start + 1),
            None | Some(b'n' | b'r' | b'\r' | b'\n')
        ),
        Some(c) => {
            !is_python_space(c) && !matches!(c, '=' | ',' | ';' | '&' | ')' | ']' | '}' | '>')
        }
    }
}

/// Whether `at` closes a preserved value (`***` or a correlation token): end
/// of text, Python whitespace, `&`, or a structural closer.
fn is_strict_value_boundary(text: &str, at: usize) -> bool {
    match text[at..].chars().next() {
        None => true,
        Some(c) => is_python_space(c) || matches!(c, '&' | ',' | ';' | ')' | ']' | '}' | '>'),
    }
}

/// Whether a `,`/`;` at `at` is trailing record punctuation rather than value
/// content: it must be followed by end of text, Python whitespace, or `&`.
fn is_strict_record_tail(text: &str, at: usize) -> bool {
    match text[at..].chars().next() {
        None => true,
        Some(c) => is_python_space(c) || c == '&',
    }
}

/// Longest header/key name across [`AUTH_HEADER_NAMES`], [`COOKIE_HEADER_NAMES`],
/// [`API_KEY_HEADER_NAMES`], and [`OAUTH_KEY_NAMES`] (`proxy-authorization` /
/// `proxy_authorization`, 19 bytes). Bounding anchor-name scans here keeps
/// [`is_anchor_at`] O(1) on arbitrary separator-dense words.
const MAX_STRICT_ANCHOR_LEN: usize = 19;

fn strict_field_name_and_after(bytes: &[u8], name_start: usize) -> Option<(&[u8], usize)> {
    let mut j = name_start;
    match bytes.get(j) {
        Some(b) if b.is_ascii_alphanumeric() => j += 1,
        _ => return None,
    }
    while bytes
        .get(j)
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        j += 1;
    }
    Some((&bytes[name_start..j], skip_hspace(bytes, j)))
}

/// Whether `pos` opens a `name=` token whose glued `=` is `token68` padding
/// followed by spaced log prose rather than a field separator: the `=` must sit
/// directly after the name, then SP or HTAB, then a non-horizontal-whitespace
/// byte that is neither a `,` nor an opening quote frame.
///
/// This is the shape a padded credential takes when it runs into the next log
/// field (`YWJjZGVm== value`), which must fail closed instead of being read as
/// a `#auth-param` or a following field. A genuine glued field (`status=200`),
/// a spaced field (`status = 200`), and a token68 padding run with nothing
/// after it are not padding.
fn is_glued_eq_padding_before_hspace(text: &str, pos: usize) -> bool {
    let bytes = text.as_bytes();
    let Some((name, after)) = strict_field_name_and_after(bytes, pos) else {
        return false;
    };
    if after != pos + name.len() || bytes.get(after) != Some(&b'=') {
        return false;
    }
    if !matches!(bytes.get(after + 1), Some(b' ' | b'\t')) {
        return false;
    }
    let value_start = skip_hspace(bytes, after + 1);
    match bytes.get(value_start) {
        None | Some(b',' | b'"' | b'\'') => false,
        Some(b'\\') => !matches!(bytes.get(value_start + 1), Some(b'"' | b'\'')),
        Some(_) => !matches!(text[value_start..].chars().next(), Some(c) if is_python_space(c)),
    }
}

/// Whether `pos` opens a syntactically valid PEM private-key header
/// (`-----BEGIN PRIVATE KEY-----` or
/// `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----`) owned by `secret_tokens` /
/// `pem_key_truncated`. Non-private-key or malformed `-----BEGIN ` prefixes
/// return `false` so outer auth/API-key lanes fail closed instead of
/// delegating to a lane that will decline the payload.
fn is_pem_private_key_header_at(bytes: &[u8], pos: usize) -> bool {
    pem_private_key_header_end(bytes, pos).is_some()
}

/// One past a syntactically valid PEM private-key header at `pos`, or `None`.
/// The single bounds check shared by the anchor predicate and the anchor span
/// scanner.
fn pem_private_key_header_end(bytes: &[u8], pos: usize) -> Option<usize> {
    const PEM_BEGIN_HEAD: &[u8] = b"-----BEGIN ";
    let tail = bytes.get(pos..)?;
    if !tail.starts_with(PEM_BEGIN_HEAD) {
        return None;
    }
    crate::pii_impl::pem_marker_end(bytes, pos + PEM_BEGIN_HEAD.len()).map(|(_, end)| end)
}

/// The quote that wraps a whole cookie header before its name, unless the
/// name already carries its own key quote.
fn cookie_outer_wrapper_frame(bytes: &[u8], name_start: usize) -> Option<QuoteFrame> {
    let (frame, len) = quote_frame_before(bytes, name_start, 0)?;
    (name_start == len || !is_ascii_word_byte(bytes[name_start - len - 1])).then_some(frame)
}

/// Resolve the cookie value frame immediately after `colon`, shared by the
/// masking scanner, anchor classification, and partial-anchor delegation so
/// all three agree on wrapper, quote, and bare frames.
fn cookie_value_frame_after_colon(
    bytes: &[u8],
    after_colon: usize,
    wrapper: Option<QuoteFrame>,
) -> (CookieValueFrame, usize) {
    match quote_frame_at(bytes, after_colon) {
        Some((QuoteFrame::Escaped(quote), _)) if matches!(wrapper, Some(QuoteFrame::Plain(w)) if w == quote) => {
            (CookieValueFrame::WrapperQuoted(quote), after_colon)
        }
        Some((QuoteFrame::Plain(quote), len)) => {
            (CookieValueFrame::Quoted(quote), after_colon + len)
        }
        Some((QuoteFrame::Escaped(quote), len)) => {
            (CookieValueFrame::EscapedQuoted(quote), after_colon + len)
        }
        None => {
            let frame = match wrapper {
                Some(QuoteFrame::Plain(quote)) => CookieValueFrame::WrapperQuoted(quote),
                Some(QuoteFrame::Escaped(quote)) => CookieValueFrame::EscapedQuoted(quote),
                None => CookieValueFrame::Bare,
            };
            (frame, after_colon)
        }
    }
}

/// The byte length of an escaped or double-escaped inner opener spelling
/// matching a plain wrapper quote immediately at `at` (`\"` is 2, `\\"` is
/// 3), or 0 when `at` opens an ordinary value.
fn cookie_wrapper_inner_quote_len(bytes: &[u8], at: usize, wrapper_quote: u8) -> usize {
    if bytes.get(at) != Some(&b'\\') {
        return 0;
    }
    if bytes.get(at + 1) == Some(&wrapper_quote) {
        return 2;
    }
    if bytes.get(at + 1) == Some(&b'\\') && bytes.get(at + 2) == Some(&wrapper_quote) {
        return 3;
    }
    0
}

/// The index of the `=` closing a non-empty RFC 6265 `<cookie-name>=` prefix
/// at `value_start`, or `None` when the value does not open with a valid
/// cookie name-value pair. Shared by `mask_cookie_headers_edits` and
/// `is_cookie_header_anchor_at`.
fn cookie_name_eq_at(bytes: &[u8], value_start: usize) -> Option<usize> {
    let mut eq = value_start;
    while eq < bytes.len() && is_cookie_name_byte(bytes[eq]) {
        eq += 1;
    }
    (eq > value_start && bytes.get(eq) == Some(&b'=')).then_some(eq)
}

/// Whether the `:` at `colon` introduces a `Cookie`/`Set-Cookie` value that
/// `cookie_headers` accepts (or has already redacted to `***` at a real
/// `cookie_value_end` terminator so round 2 stays a 1-round fixed point).
fn is_cookie_header_value_start_valid(text: &str, name_start: usize, colon: usize) -> bool {
    let bytes = text.as_bytes();
    let after_colon = skip_hspace(bytes, colon + 1);
    let wrapper = cookie_outer_wrapper_frame(bytes, name_start);
    let (cookie_frame, value_start) = cookie_value_frame_after_colon(bytes, after_colon, wrapper);
    let (quote_frame, guard_start) = match cookie_frame {
        CookieValueFrame::Quoted(q) => (Some(QuoteFrame::Plain(q)), value_start),
        CookieValueFrame::EscapedQuoted(q) => (Some(QuoteFrame::Escaped(q)), value_start),
        CookieValueFrame::WrapperQuoted(q) => (
            None,
            value_start + cookie_wrapper_inner_quote_len(bytes, value_start, q),
        ),
        CookieValueFrame::Bare => (None, value_start),
    };
    if cookie_name_eq_at(bytes, guard_start).is_some() {
        return true;
    }
    if bytes[guard_start..].starts_with(b"***") {
        let end = guard_start + 3;
        return match quote_frame {
            Some(QuoteFrame::Plain(q)) => bytes.get(end) == Some(&q),
            Some(QuoteFrame::Escaped(q)) => {
                bytes.get(end) == Some(&b'\\') && bytes.get(end + 1) == Some(&q)
            }
            None => {
                matches!(bytes.get(end), None | Some(b'\r' | b'\n'))
                    || (bytes.get(end) == Some(&b'\\')
                        && matches!(bytes.get(end + 1), Some(b'n' | b'r' | b'"' | b'\'')))
                    || (matches!(bytes.get(end), Some(b'"' | b'\''))
                        && is_strict_value_boundary(text, end + 1))
            }
        };
    }
    false
}

/// Resolve the OAuth value frame and content start immediately after `delim`
/// (`:` or `=`). Shared by `mask_oauth_tokens_edits` and active-owner anchor
/// delegation so the strict anchor predicate and the OAuth lane cannot drift
/// on opening quotes.
fn oauth_value_frame_after(bytes: &[u8], delim: usize) -> (OAuthValueFrame, usize) {
    let value = skip_hspace(bytes, delim + 1);
    if bytes.get(value) == Some(&b'\\')
        && bytes.get(value + 1) == Some(&b'\\')
        && bytes.get(value + 2) == Some(&b'\\')
        && let Some(&quote @ (b'"' | b'\'')) = bytes.get(value + 3)
    {
        return (OAuthValueFrame::EscapedWrapperQuoted(quote), value + 4);
    }
    if bytes.get(value) == Some(&b'\\')
        && bytes.get(value + 1) == Some(&b'\\')
        && let Some(&quote @ (b'"' | b'\'')) = bytes.get(value + 2)
    {
        return (OAuthValueFrame::DoubleEscapedQuoted(quote), value);
    }
    match quote_frame_at(bytes, value) {
        Some((QuoteFrame::Plain(quote), len)) => (OAuthValueFrame::Quoted(quote), value + len),
        Some((QuoteFrame::Escaped(quote), len)) => {
            (OAuthValueFrame::EscapedQuoted(quote), value + len)
        }
        None => (OAuthValueFrame::Unquoted, value),
    }
}

/// The reserved anchor family one candidate name belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnchorFamily {
    Pem,
    Cookie,
    OAuth,
    ApiKey,
    AuthStrict,
}

/// A reserved anchor spelling recognized at a byte offset regardless of active
/// owners or tail completeness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AnchorCandidate {
    family: AnchorFamily,
    start: usize,
    /// Byte offset of `:` or `=`, or `None` for a PEM header.
    delimiter: Option<usize>,
}

/// Recognize any reserved anchor at `pos` regardless of active owners or tail
/// completeness. Bounded by `MAX_STRICT_ANCHOR_LEN`.
fn classify_anchor_at(text: &str, pos: usize) -> Option<AnchorCandidate> {
    let bytes = text.as_bytes();
    if pos >= bytes.len() {
        return None;
    }
    if is_pem_private_key_header_at(bytes, pos) {
        return Some(AnchorCandidate {
            family: AnchorFamily::Pem,
            start: pos,
            delimiter: None,
        });
    }
    let mut j = pos;
    match bytes.get(j) {
        Some(b) if b.is_ascii_alphanumeric() => j += 1,
        _ => return None,
    }
    let cap = (pos + MAX_STRICT_ANCHOR_LEN + 1).min(bytes.len());
    while j < cap && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.' | b'-')) {
        j += 1;
    }
    if j - pos > MAX_STRICT_ANCHOR_LEN {
        return None;
    }
    let name = &bytes[pos..j];
    let after = skip_hspace(bytes, j);
    let (family, delimiter) = match bytes.get(after) {
        Some(b':') => (
            if is_auth_header_name(name) {
                AnchorFamily::AuthStrict
            } else if is_api_key_header_name(name) {
                AnchorFamily::ApiKey
            } else if is_cookie_header_name(name)
                && is_cookie_header_value_start_valid(text, pos, after)
            {
                AnchorFamily::Cookie
            } else if is_oauth_key_name(name) {
                AnchorFamily::OAuth
            } else {
                return None;
            },
            after,
        ),
        Some(b'=') => (
            if is_auth_header_name(name) {
                AnchorFamily::AuthStrict
            } else if is_api_key_header_name(name) {
                AnchorFamily::ApiKey
            } else if is_oauth_key_name(name) {
                AnchorFamily::OAuth
            } else {
                return None;
            },
            after,
        ),
        _ => return None,
    };
    Some(AnchorCandidate {
        family,
        start: pos,
        delimiter: Some(delimiter),
    })
}

/// Whether `pos` opens a recognized anchor spelling for fail-closed shadowing:
/// any canonical reserved family plus the legacy hyphen/Unicode auth frames.
/// Strict and API-key lanes never delegate legacy frames, so they treat them
/// as reserved content instead of plain tokens.
fn is_reserved_anchor_shape_at(text: &str, pos: usize) -> bool {
    classify_anchor_at(text, pos).is_some()
        || legacy_auth_header_anchor_value_start(text, pos, true).is_some()
}

/// One stateless unquoted OAuth span recorded while a chain resolves.
#[derive(Clone, Copy)]
struct HopSpan {
    start: usize,
    raw_end: usize,
}

enum PartialStep {
    Verdict {
        delegable: bool,
        record: Option<HopSpan>,
    },
    Continue {
        hop: Option<HopSpan>,
        next_pos: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TailDecision {
    Accept,
    Reject,
    Continue(usize),
}

/// End of one non-anchor logfmt field's unquoted value, leaving its delimiter
/// for the handoff tail walk. Quoted values and escapes are not consumed here:
/// the ordinary tail classifier must prove those boundaries instead of letting
/// one valid field prefix hide an arbitrary quoted suffix.
fn non_anchor_logfmt_unquoted_value_end(text: &str, pos: usize) -> Option<usize> {
    if !is_non_anchor_logfmt_field_at(text, pos) {
        return None;
    }
    let bytes = text.as_bytes();
    let (name, after_name) = strict_field_name_and_after(bytes, pos)?;
    let value_start = if after_name > pos + name.len() {
        skip_hspace(bytes, after_name + 1)
    } else {
        after_name + 1
    };
    let mut end = value_start;
    while let Some(c) = text[end..].chars().next() {
        if is_python_space(c)
            || matches!(
                c,
                ',' | ';' | '&' | ')' | ']' | '}' | '>' | '"' | '\'' | '\\'
            )
        {
            break;
        }
        end += c.len_utf8();
    }
    Some(end)
}

/// Classify an outer quote during handoff validation without recursively
/// delegating the next anchor. Anchor-led suffixes join the iterative chain;
/// anchor-free suffixes use the structural predicate with every owner disabled.
fn handoff_outer_quote_transition(
    text: &str,
    after_quote: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> TailDecision {
    if classify_anchor_at(text, after_quote).is_some() {
        return TailDecision::Continue(after_quote);
    }
    if let Some(c) = text[after_quote..].chars().next() {
        let next = after_quote + c.len_utf8();
        let separator = if c.is_ascii() {
            !is_ascii_word_byte(c as u8) && !matches!(c as u8, b'-' | b'"' | b'\'' | b'\\')
        } else {
            true
        };
        if separator && classify_anchor_at(text, next).is_some() && (c != '&' || !query_field) {
            return TailDecision::Continue(next);
        }
    }
    if matches!(text.as_bytes().get(after_quote), Some(b',' | b';')) {
        let next = skip_hspace(text.as_bytes(), after_quote + 1);
        if is_non_anchor_logfmt_field_at(text, next) {
            return TailDecision::Continue(next);
        }
        return handoff_punctuation_tail(text, after_quote, query_field, memo);
    }
    if text[after_quote..]
        .chars()
        .next()
        .is_some_and(is_python_space)
        || is_non_anchor_logfmt_field_at(text, after_quote)
        || matches!(
            text.as_bytes().get(after_quote),
            Some(b')' | b']' | b'}' | b'>' | b'&')
        )
    {
        return TailDecision::Continue(after_quote);
    }
    let mut scratch = AnchorScanMemo::default();
    if is_strict_outer_quote_closer(
        text,
        after_quote,
        query_field,
        &mut scratch,
        PreservedAnchors::default(),
    ) {
        TailDecision::Accept
    } else {
        TailDecision::Reject
    }
}

/// Validate the tail after a partial owner's accepted value span. Every step
/// either accepts a safe record/logfmt/outer-closer boundary, rejects an
/// uncovered suffix, or continues an iterative chain at a following anchor.
fn handoff_tail_transition(
    text: &str,
    mut after: usize,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> TailDecision {
    let bytes = text.as_bytes();
    loop {
        if classify_anchor_at(text, after).is_some() {
            return TailDecision::Continue(after);
        }
        // Consume each clean unquoted logfmt field before judging its tail.
        // Accepting only the field's `name=value` prefix would leave a later
        // quoted or prose suffix unexamined; advancing iteratively preserves
        // clean multi-field tails and lets a following anchor join the chain
        // without recursive field-by-field delegation.
        if is_non_anchor_logfmt_field_at(text, after) {
            let Some(end) = non_anchor_logfmt_unquoted_value_end(text, after) else {
                return TailDecision::Reject;
            };
            after = end;
            continue;
        }
        let Some(&b) = bytes.get(after) else {
            return TailDecision::Accept;
        };
        match b {
            b'\r' | b'\n' => return TailDecision::Accept,
            b')' | b']' | b'}' | b'>' => {
                let mut k = after;
                while matches!(bytes.get(k), Some(b')' | b']' | b'}' | b'>')) {
                    k += 1;
                }
                let nxt = skip_hspace(bytes, k);
                match bytes.get(nxt) {
                    None | Some(b'\r' | b'\n') => return TailDecision::Accept,
                    Some(b'"' | b'\'') => {
                        match handoff_outer_quote_transition(text, nxt + 1, query_field, memo) {
                            TailDecision::Accept => return TailDecision::Accept,
                            TailDecision::Reject => return TailDecision::Reject,
                            TailDecision::Continue(next) => {
                                after = next;
                                continue;
                            }
                        }
                    }
                    Some(b',') => {
                        let n2 = skip_hspace(bytes, nxt + 1);
                        if is_complete_following_quoted_key(
                            text,
                            n2,
                            query_field,
                            Some(&mut memo.quote_closer),
                        ) {
                            return TailDecision::Accept;
                        }
                        if is_non_anchor_logfmt_field_at(text, n2) {
                            after = n2;
                            continue;
                        }
                        if classify_anchor_at(text, n2).is_some() {
                            return TailDecision::Continue(n2);
                        }
                        if let Some(&b) = bytes.get(n2)
                            && b < 0x80
                            && !is_ascii_word_byte(b)
                            && !matches!(b, b'-' | b'"' | b'\'' | b'\\')
                            && classify_anchor_at(text, n2 + 1).is_some()
                        {
                            return TailDecision::Continue(n2 + 1);
                        }
                        return TailDecision::Reject;
                    }
                    _ => {
                        if is_non_anchor_logfmt_field_at(text, nxt) {
                            after = nxt;
                            continue;
                        }
                        if classify_anchor_at(text, nxt).is_some() {
                            return TailDecision::Continue(nxt);
                        }
                        if is_strict_record_tail(text, nxt) {
                            return TailDecision::Accept;
                        }
                        return TailDecision::Reject;
                    }
                }
            }
            b'"' | b'\'' => {
                match handoff_outer_quote_transition(text, after + 1, query_field, memo) {
                    TailDecision::Accept => return TailDecision::Accept,
                    TailDecision::Reject => return TailDecision::Reject,
                    TailDecision::Continue(next) => {
                        after = next;
                        continue;
                    }
                }
            }
            b'\\' => match bytes.get(after + 1) {
                None | Some(b'\r' | b'\n' | b'n' | b'r') => return TailDecision::Accept,
                Some(b'"' | b'\'') => {
                    match handoff_outer_quote_transition(text, after + 2, query_field, memo) {
                        TailDecision::Accept => return TailDecision::Accept,
                        TailDecision::Reject => return TailDecision::Reject,
                        TailDecision::Continue(next) => {
                            after = next;
                            continue;
                        }
                    }
                }
                Some(b't') => {
                    return if classify_anchor_at(text, after + 2).is_some() {
                        TailDecision::Continue(after + 2)
                    } else {
                        TailDecision::Reject
                    };
                }
                _ => return TailDecision::Reject,
            },
            b'&' => {
                if query_field || is_strict_record_tail(text, after + 1) {
                    return TailDecision::Accept;
                }
                if is_non_anchor_logfmt_field_at(text, after + 1) {
                    after += 1;
                    continue;
                }
                return if classify_anchor_at(text, after + 1).is_some() {
                    TailDecision::Continue(after + 1)
                } else {
                    TailDecision::Reject
                };
            }
            b',' | b';' => {
                let next = skip_hspace(bytes, after + 1);
                if is_non_anchor_logfmt_field_at(text, next) {
                    after = next;
                    continue;
                }
                match handoff_punctuation_tail(text, after, query_field, memo) {
                    TailDecision::Accept => return TailDecision::Accept,
                    TailDecision::Reject => return TailDecision::Reject,
                    TailDecision::Continue(next) => {
                        after = next;
                        continue;
                    }
                }
            }
            b' ' | b'\t' => {
                let next = skip_hspace(bytes, after);
                if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                    return TailDecision::Accept;
                }
                after = next;
                continue;
            }
            _ if text[after..].chars().next().is_some_and(is_python_space) => {
                let next = skip_python_non_eol_space(text, after);
                if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                    return TailDecision::Accept;
                }
                after = next;
                continue;
            }
            b if b < 0x80 && !is_ascii_word_byte(b) && b != b'-' => {
                return if classify_anchor_at(text, after + 1).is_some() {
                    TailDecision::Continue(after + 1)
                } else {
                    TailDecision::Reject
                };
            }
            _ => return TailDecision::Reject,
        }
    }
}

fn evaluate_partial_anchor(
    text: &str,
    candidate: AnchorCandidate,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> PartialStep {
    let bytes = text.as_bytes();
    let Some(delim) = candidate.delimiter else {
        return PartialStep::Verdict {
            delegable: false,
            record: None,
        };
    };
    match candidate.family {
        AnchorFamily::Cookie => {
            if !anchors.cookie {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            let after = skip_hspace(bytes, delim + 1);
            let wrapper = cookie_outer_wrapper_frame(bytes, candidate.start);
            let (frame, value_start) = cookie_value_frame_after_colon(bytes, after, wrapper);
            let guard_start = match frame {
                CookieValueFrame::WrapperQuoted(q) => {
                    value_start + cookie_wrapper_inner_quote_len(bytes, value_start, q)
                }
                _ => value_start,
            };
            let scan_start = cookie_name_eq_at(bytes, guard_start)
                .map(|eq| eq + 1)
                .or_else(|| {
                    bytes[guard_start..]
                        .starts_with(b"***")
                        .then_some(guard_start + 3)
                })
                .unwrap_or(guard_start);
            let val_end = cookie_value_end(text, scan_start, frame, memo);
            let final_end = match frame {
                // A bare frame can still end at a quote inside its cookie
                // pair. Prove the suffix instead of assuming total ownership.
                CookieValueFrame::Bare => Some(val_end),
                CookieValueFrame::EscapedQuoted(quote) => {
                    if val_end + 2 <= bytes.len()
                        && bytes[val_end] == b'\\'
                        && bytes[val_end + 1] == quote
                    {
                        Some(val_end + 2)
                    } else if matches!(bytes.get(val_end), None | Some(b'\r' | b'\n')) {
                        Some(val_end)
                    } else {
                        None
                    }
                }
                CookieValueFrame::Quoted(quote) | CookieValueFrame::WrapperQuoted(quote) => {
                    if bytes.get(val_end) == Some(&quote) {
                        Some(val_end + 1)
                    } else if matches!(bytes.get(val_end), None | Some(b'\r' | b'\n')) {
                        Some(val_end)
                    } else {
                        None
                    }
                }
            };
            let Some(final_end) = final_end else {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            };
            match handoff_tail_transition(text, final_end, query_field, memo) {
                TailDecision::Accept => PartialStep::Verdict {
                    delegable: true,
                    record: None,
                },
                TailDecision::Reject => PartialStep::Verdict {
                    delegable: false,
                    record: None,
                },
                TailDecision::Continue(next_pos) => PartialStep::Continue {
                    hop: None,
                    next_pos,
                },
            }
        }
        AnchorFamily::OAuth => {
            if !anchors.oauth {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            let (frame, val_start) = oauth_value_frame_after(bytes, delim);
            let context_key = anchors.cache_key(query_field);
            if matches!(frame, OAuthValueFrame::Unquoted) {
                let entry = memo.unquoted_oauth_spans[usize::from(query_field)];
                if entry.context_key == context_key
                    && val_start >= entry.start
                    && val_start < entry.raw_end
                {
                    return PartialStep::Verdict {
                        delegable: entry.delegable,
                        record: None,
                    };
                }
            }
            let before_name = skip_hspace_back(bytes, candidate.start, 0);
            let frame_enclosed = match frame {
                OAuthValueFrame::DoubleEscapedQuoted(quote) => {
                    matches!(
                        quote_frame_before(bytes, val_start, 0),
                        Some((QuoteFrame::Plain(q), _)) if q == quote
                    ) || matches!(
                        quote_frame_before(bytes, before_name, 0),
                        Some((QuoteFrame::Plain(q), _)) if q == quote
                    )
                }
                OAuthValueFrame::EscapedQuoted(quote) => {
                    matches!(
                        quote_frame_before(bytes, before_name, 0),
                        Some((QuoteFrame::Escaped(q), _)) if q == quote
                    )
                }
                OAuthValueFrame::Unquoted
                | OAuthValueFrame::Quoted(_)
                | OAuthValueFrame::EscapedWrapperQuoted(_) => false,
            };
            let Some((_, val_end, escaped_candidate_closed)) = oauth_value_span(
                text,
                val_start,
                frame,
                query_field,
                frame_enclosed,
                OAuthChainMode::Handoff,
                memo,
            ) else {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            };
            let record = |_final_end: usize| {
                matches!(frame, OAuthValueFrame::Unquoted).then_some(HopSpan {
                    start: val_start,
                    raw_end: val_end,
                })
            };
            if escaped_candidate_closed {
                return PartialStep::Verdict {
                    delegable: false,
                    record: record(val_end),
                };
            }
            let final_end = match frame {
                OAuthValueFrame::Unquoted => val_end,
                OAuthValueFrame::Quoted(quote) => {
                    if bytes.get(val_end) == Some(&quote) {
                        val_end + 1
                    } else if matches!(bytes.get(val_end), None | Some(b'\r' | b'\n')) {
                        val_end
                    } else {
                        return PartialStep::Verdict {
                            delegable: false,
                            record: record(val_end),
                        };
                    }
                }
                OAuthValueFrame::EscapedQuoted(quote) => {
                    if val_end + 2 <= bytes.len()
                        && bytes[val_end] == b'\\'
                        && bytes[val_end + 1] == quote
                    {
                        val_end + 2
                    } else if matches!(bytes.get(val_end), None | Some(b'\r' | b'\n')) {
                        val_end
                    } else {
                        return PartialStep::Verdict {
                            delegable: false,
                            record: record(val_end),
                        };
                    }
                }
                OAuthValueFrame::DoubleEscapedQuoted(_)
                | OAuthValueFrame::EscapedWrapperQuoted(_) => val_end,
            };
            let hop = record(final_end);
            match handoff_tail_transition(text, final_end, query_field, memo) {
                TailDecision::Accept => PartialStep::Verdict {
                    delegable: true,
                    record: hop,
                },
                TailDecision::Reject => PartialStep::Verdict {
                    delegable: false,
                    record: hop,
                },
                TailDecision::Continue(next_pos) => PartialStep::Continue { hop, next_pos },
            }
        }
        AnchorFamily::AuthStrict | AnchorFamily::ApiKey => {
            let is_api_key = matches!(candidate.family, AnchorFamily::ApiKey);
            let owned = if is_api_key {
                anchors.api_key
            } else {
                anchors.auth_strict
            };
            if !owned {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            let inner_query_field = bytes.get(delim) == Some(&b'=');
            let (frame, val_start, empty_wrapper_closer) =
                auth_value_frame_at(text, candidate.start, delim, false);
            if empty_wrapper_closer {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            // A nested anchor at the value start (or after a leading known
            // scheme in a bare value, or a PEM block) hands off iteratively:
            // the owner lane preserves a delegable anchor and fails closed on
            // a declined one.
            let scheme_cred_start = if is_api_key {
                val_start
            } else {
                leading_known_scheme_end(text, val_start)
                    .map_or(val_start, |scheme_end| skip_hspace(bytes, scheme_end))
            };
            let cred_probe = if !is_api_key && matches!(frame, AuthValueFrame::Bare { .. }) {
                scheme_cred_start
            } else {
                val_start
            };
            if classify_anchor_at(text, cred_probe).is_some() {
                return PartialStep::Continue {
                    hop: None,
                    next_pos: cred_probe,
                };
            }
            // An already-redacted `***` value emits no owner span (the owner
            // refuses to re-mask it), but the anchor still owns a fixed-point
            // value: accept it with the same tail validation.
            if scheme_cred_start < bytes.len()
                && bytes[scheme_cred_start..].starts_with(b"***")
                && let Some(final_end) = redacted_auth_value_final_end(
                    text,
                    scheme_cred_start,
                    frame,
                    anchors,
                    inner_query_field,
                    memo,
                )
            {
                return match handoff_tail_transition(text, final_end, query_field, memo) {
                    TailDecision::Accept => PartialStep::Verdict {
                        delegable: true,
                        record: None,
                    },
                    TailDecision::Reject => PartialStep::Verdict {
                        delegable: false,
                        record: None,
                    },
                    TailDecision::Continue(next_pos) => PartialStep::Continue {
                        hop: None,
                        next_pos,
                    },
                };
            }
            // An empty value frame carries no credential to cover; its tail
            // still has to be a safe boundary or a following anchor, but an
            // absent credential must not make back-to-back empty headers fail
            // closed across the rest of the record.
            let empty_final_end = match frame {
                AuthValueFrame::Bare { .. }
                    if val_start >= bytes.len() || matches!(bytes[val_start], b'\r' | b'\n') =>
                {
                    Some(val_start)
                }
                AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote)
                    if bytes.get(val_start) == Some(&quote) =>
                {
                    Some(val_start + 1)
                }
                AuthValueFrame::EscapedQuoted(quote)
                    if bytes.get(val_start) == Some(&b'\\')
                        && bytes.get(val_start + 1) == Some(&quote) =>
                {
                    Some(val_start + 2)
                }
                AuthValueFrame::DoubleEscapedQuoted(quote)
                    if bytes.get(val_start) == Some(&b'\\')
                        && bytes.get(val_start + 1) == Some(&b'\\')
                        && bytes.get(val_start + 2) == Some(&quote) =>
                {
                    Some(val_start + 3)
                }
                _ => None,
            };
            if let Some(empty_end) = empty_final_end {
                return match handoff_tail_transition(text, empty_end, query_field, memo) {
                    TailDecision::Accept => PartialStep::Verdict {
                        delegable: true,
                        record: None,
                    },
                    TailDecision::Reject | TailDecision::Continue(_) => PartialStep::Verdict {
                        delegable: false,
                        record: None,
                    },
                };
            }
            // Run the owning lane's value scanner with every anchor disabled so
            // the proof stays non-recursive; the tail transition below defers
            // any following anchor back to the iterative chain. The nested
            // scan gets its own last-anchor cache so default-policy verdicts
            // never masquerade as real-policy ones.
            let mut owner_memo = AnchorScanMemo {
                anchor_probe_stop: true,
                ..AnchorScanMemo::default()
            };
            std::mem::swap(&mut owner_memo.quote_closer, &mut memo.quote_closer);
            std::mem::swap(&mut owner_memo.brackets, &mut memo.brackets);
            let disabled = PreservedAnchors::default();
            let frame_start = candidate.start;
            let span = if is_api_key {
                strict_opaque_value(
                    text,
                    val_start,
                    frame_start,
                    frame,
                    inner_query_field,
                    None,
                    disabled,
                    &mut owner_memo,
                )
            } else {
                strict_auth_value(
                    text,
                    val_start,
                    frame_start,
                    frame,
                    inner_query_field,
                    None,
                    disabled,
                    &mut owner_memo,
                )
            };
            std::mem::swap(&mut owner_memo.quote_closer, &mut memo.quote_closer);
            std::mem::swap(&mut owner_memo.brackets, &mut memo.brackets);
            let Some((start, mut end)) = span else {
                if matches!(frame, AuthValueFrame::Bare { .. })
                    && matches!(
                        bytes.get(scheme_cred_start),
                        Some(b')' | b']' | b'}' | b'>')
                    )
                {
                    return match handoff_tail_transition(text, scheme_cred_start, query_field, memo)
                    {
                        TailDecision::Accept => PartialStep::Verdict {
                            delegable: true,
                            record: None,
                        },
                        TailDecision::Reject => PartialStep::Verdict {
                            delegable: false,
                            record: None,
                        },
                        TailDecision::Continue(next_pos) => PartialStep::Continue {
                            hop: None,
                            next_pos,
                        },
                    };
                }
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            };
            if matches!(frame, AuthValueFrame::Bare { query_field: true }) {
                end = auth_bare_query_value_end(text, start, end);
            }
            if end <= start {
                return PartialStep::Verdict {
                    delegable: false,
                    record: None,
                };
            }
            let final_end = match frame {
                AuthValueFrame::Bare { .. } => end,
                AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => {
                    if bytes.get(end) == Some(&quote) {
                        end + 1
                    } else {
                        end
                    }
                }
                AuthValueFrame::EscapedQuoted(quote) => {
                    if bytes.get(end) == Some(&b'\\') && bytes.get(end + 1) == Some(&quote) {
                        end + 2
                    } else {
                        end
                    }
                }
                AuthValueFrame::DoubleEscapedQuoted(quote) => {
                    if bytes.get(end) == Some(&b'\\')
                        && bytes.get(end + 1) == Some(&b'\\')
                        && bytes.get(end + 2) == Some(&quote)
                    {
                        end + 3
                    } else {
                        end
                    }
                }
            };
            match handoff_tail_transition(text, final_end, query_field, memo) {
                TailDecision::Accept => PartialStep::Verdict {
                    delegable: true,
                    record: None,
                },
                TailDecision::Reject => PartialStep::Verdict {
                    delegable: false,
                    record: None,
                },
                TailDecision::Continue(next_pos) => PartialStep::Continue {
                    hop: None,
                    next_pos,
                },
            }
        }
        AnchorFamily::Pem => PartialStep::Verdict {
            delegable: false,
            record: None,
        },
    }
}

/// True only when `candidate` is owned by an active rule in `anchors` and its
/// owning lane covers the complete credential suffix through a safe suffix or
/// clean iterative multi-hop chain. Exact-position verdicts bound multi-hop
/// chain expansion, and the interval slot is restricted to the stateless
/// unquoted OAuth frame, so every byte is expanded at most once.
fn is_delegable_anchor_at(
    text: &str,
    mut candidate: AnchorCandidate,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    if !anchors.any() {
        return matches!(candidate.family, AnchorFamily::Pem);
    }
    let start_pos = candidate.start;
    let context_key = anchors.cache_key(query_field);
    if let Some((pos, key, delegable)) = memo.last_anchor
        && pos == start_pos
        && key == context_key
    {
        return delegable;
    }
    if let Some(&delegable) = memo.anchor_verdicts.get(&(start_pos, context_key)) {
        memo.last_anchor = Some((start_pos, context_key, delegable));
        return delegable;
    }
    let mut hop_index = 0usize;
    let mut hop0: Option<HopSpan> = None;
    let mut hop1: Option<HopSpan> = None;
    let mut extra_hops: Vec<HopSpan> = Vec::new();
    let mut chain_positions: Vec<usize> = Vec::new();
    let verdict;
    'chain: loop {
        if candidate.start != start_pos
            && let Some(&cached) = memo.anchor_verdicts.get(&(candidate.start, context_key))
        {
            verdict = cached;
            break 'chain;
        }
        match candidate.family {
            AnchorFamily::Pem => {
                verdict = true;
                break 'chain;
            }
            AnchorFamily::Cookie
            | AnchorFamily::OAuth
            | AnchorFamily::AuthStrict
            | AnchorFamily::ApiKey => {
                match evaluate_partial_anchor(text, candidate, anchors, query_field, memo) {
                    PartialStep::Verdict {
                        delegable, record, ..
                    } => {
                        if let Some(hop) = record {
                            if hop_index == 0 {
                                hop0 = Some(hop);
                            } else if hop_index == 1 {
                                hop1 = Some(hop);
                            } else {
                                extra_hops.push(hop);
                            }
                        }
                        verdict = delegable;
                        break 'chain;
                    }
                    PartialStep::Continue { hop, next_pos } => {
                        if let Some(hop) = hop {
                            if hop_index == 0 {
                                hop0 = Some(hop);
                            } else if hop_index == 1 {
                                hop1 = Some(hop);
                            } else {
                                extra_hops.push(hop);
                            }
                        }
                        let Some(next_candidate) = classify_anchor_at(text, next_pos) else {
                            verdict = false;
                            break 'chain;
                        };
                        if hop_index == 0 {
                            chain_positions.push(start_pos);
                        }
                        chain_positions.push(next_pos);
                        hop_index += 1;
                        candidate = next_candidate;
                    }
                }
            }
        }
    }
    if hop_index > 0 {
        for pos in chain_positions {
            memo.anchor_verdicts.insert((pos, context_key), verdict);
        }
    }
    for hop in hop0.into_iter().chain(hop1).chain(extra_hops) {
        memo.unquoted_oauth_spans[usize::from(query_field)] = UnquotedOAuthSpanMemo {
            start: hop.start,
            raw_end: hop.raw_end,
            context_key,
            delegable: verdict,
        };
    }
    memo.last_anchor = Some((start_pos, context_key, verdict));
    verdict
}

/// Whether a canonical header anchor at `pos` owns a non-empty credential
/// span, ignoring prose after it. A known-scheme credential may stop before a
/// following header even when that header's own trailing log prose is not a
/// handoff-safe suffix, because the outer credential has already ended and
/// the following header lane owns its value.
fn is_following_header_anchor_boundary_at(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    if is_anchor_at(text, pos, anchors, query_field, memo) {
        return true;
    }
    let Some(candidate) = classify_anchor_at(text, pos) else {
        return false;
    };
    let is_api_key = match candidate.family {
        AnchorFamily::AuthStrict if anchors.auth_strict => false,
        AnchorFamily::ApiKey if anchors.api_key => true,
        _ => return false,
    };
    let Some(delim) = candidate.delimiter else {
        return false;
    };
    let (frame, val_start, empty_wrapper_closer) =
        auth_value_frame_at(text, candidate.start, delim, false);
    if empty_wrapper_closer {
        return false;
    }
    let inner_query_field = text.as_bytes().get(delim) == Some(&b'=');
    let disabled = PreservedAnchors::default();
    let mut owner_memo = AnchorScanMemo {
        anchor_probe_stop: true,
        ..AnchorScanMemo::default()
    };
    std::mem::swap(&mut owner_memo.quote_closer, &mut memo.quote_closer);
    std::mem::swap(&mut owner_memo.brackets, &mut memo.brackets);
    let cred_start = if is_api_key || !matches!(frame, AuthValueFrame::Bare { .. }) {
        val_start
    } else {
        leading_known_scheme_end(text, val_start).map_or(val_start, |scheme_end| {
            skip_hspace(text.as_bytes(), scheme_end)
        })
    };
    if text.as_bytes()[cred_start..].starts_with(b"***") {
        let after = cred_start + 3;
        let closed = match frame {
            AuthValueFrame::Bare { query_field } => strict_preserved_prefix_end(
                text,
                cred_start,
                disabled,
                query_field,
                &mut owner_memo,
            )
            .is_some(),
            AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => {
                text.as_bytes().get(after) == Some(&quote)
            }
            AuthValueFrame::EscapedQuoted(quote) => {
                text.as_bytes().get(after) == Some(&b'\\')
                    && text.as_bytes().get(after + 1) == Some(&quote)
            }
            AuthValueFrame::DoubleEscapedQuoted(quote) => {
                text.as_bytes().get(after) == Some(&b'\\')
                    && text.as_bytes().get(after + 1) == Some(&b'\\')
                    && text.as_bytes().get(after + 2) == Some(&quote)
            }
        };
        if closed {
            std::mem::swap(&mut owner_memo.quote_closer, &mut memo.quote_closer);
            std::mem::swap(&mut owner_memo.brackets, &mut memo.brackets);
            return true;
        }
    }
    let frame_start = candidate.start;
    let span = if is_api_key {
        strict_opaque_value(
            text,
            val_start,
            frame_start,
            frame,
            inner_query_field,
            None,
            disabled,
            &mut owner_memo,
        )
    } else {
        strict_auth_value(
            text,
            val_start,
            frame_start,
            frame,
            inner_query_field,
            None,
            disabled,
            &mut owner_memo,
        )
    };
    std::mem::swap(&mut owner_memo.quote_closer, &mut memo.quote_closer);
    std::mem::swap(&mut owner_memo.brackets, &mut memo.brackets);
    let Some((start, mut end)) = span else {
        return false;
    };
    if matches!(frame, AuthValueFrame::Bare { query_field: true }) {
        end = auth_bare_query_value_end(text, start, end);
    }
    end > start
}

/// Whether `pos` opens an owner-valid header/key anchor or PEM private-key
/// block header enabled by `anchors`, so a bare value stops before the
/// preceding separator instead of overwriting the anchor and re-exposing its
/// credential while still failing closed on payloads the owning lane would
/// decline. PEM private-key headers are always preserved.
fn is_anchor_at(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    is_anchor_at_with_boundary(text, pos, anchors, query_field, memo, true)
}

fn is_anchor_at_with_boundary(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
    check_legacy_boundary: bool,
) -> bool {
    if memo.anchor_probe_stop {
        return classify_anchor_at(text, pos).is_some();
    }
    if let Some(candidate) = classify_anchor_at(text, pos)
        && is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
    {
        return true;
    }
    anchors.auth_legacy
        && legacy_auth_header_anchor_value_start(text, pos, check_legacy_boundary).is_some()
}

/// Whether `pos` opens either an active delegable anchor or a plain non-anchor
/// nonempty logfmt field. A reserved anchor rejected by its owner shadows the
/// generic logfmt boundary so the outer lane masks it fail-closed.
fn is_strict_field_or_delegable_anchor_at(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    if memo.anchor_probe_stop && classify_anchor_at(text, pos).is_some() {
        return true;
    }
    if let Some(candidate) = classify_anchor_at(text, pos) {
        if is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
            return true;
        }
        if anchors.auth_legacy && legacy_auth_header_anchor_value_start(text, pos, true).is_some() {
            return true;
        }
        return false;
    }
    if anchors.auth_legacy && legacy_auth_header_anchor_value_start(text, pos, true).is_some() {
        return true;
    }
    is_strict_nonempty_eq_field_at(text, pos)
}

/// The value-frame start (scheme offset) of a hyphen-prefixed legacy
/// `*Authorization:` anchor whose `-` sits at `hyphen_pos`, or `None`.
pub(crate) fn legacy_hyphen_suffix_frame_end(text: &str, hyphen_pos: usize) -> Option<usize> {
    legacy_header_scheme_frame_end(
        text,
        hyphen_pos + 1,
        &["authorization"],
        b":",
        Some(HeaderBoundary::WordByte),
    )
}

/// The value-frame start (scheme offset) of an owner-valid legacy `auth_headers`
/// anchor at `pos`, or `None`: `Authorization:` behind its historical word-byte
/// boundary, `proxy_authorization:` behind the shared header-name boundary, any
/// shared auth name behind `=`, or a hyphen-prefixed `*Authorization:` suffix
/// such as `X-Authorization:` (each with CPython-IGNORECASE name matching, one
/// of [`AUTH_SCHEMES`], horizontal whitespace, and a non-empty value).
///
/// Pass `check_boundary: false` only when the caller has already validated the
/// anchor's left boundary (for example, on the original text before a
/// fold-deleted separator).
fn legacy_auth_header_anchor_value_start(
    text: &str,
    pos: usize,
    check_boundary: bool,
) -> Option<usize> {
    if let Some(header) = legacy_auth_header_frame(text, pos, check_boundary)
        && let Some(frame) = legacy_header_scheme_frame(text, header)
    {
        return Some(frame.value_frame_start);
    }
    let bytes = text.as_bytes();
    let end = (pos + MAX_STRICT_ANCHOR_LEN + 1).min(bytes.len());
    let mut j = pos;
    while j < end {
        let b = bytes[j];
        if b == b'-'
            && j > pos
            && let Some(val_start) = legacy_hyphen_suffix_frame_end(text, j)
        {
            return Some(val_start);
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
            return None;
        }
        j += 1;
    }
    None
}

/// One preserved anchor family bitmask bit.
pub(crate) const ANCHOR_FAMILY_COOKIE: u8 = 1 << 0;
pub(crate) const ANCHOR_FAMILY_OAUTH: u8 = 1 << 1;
pub(crate) const ANCHOR_FAMILY_API_KEY: u8 = 1 << 2;
pub(crate) const ANCHOR_FAMILY_AUTH_STRICT: u8 = 1 << 3;
pub(crate) const ANCHOR_FAMILY_AUTH_LEGACY: u8 = 1 << 4;
pub(crate) const ANCHOR_FAMILY_PEM: u8 = 1 << 5;

/// One owner-valid anchor frame: its protected byte range plus the bitmask of
/// anchor families that contributed to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnchorFrame {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) families: u8,
}

fn anchor_family_mask_at(text: &str, pos: usize) -> u8 {
    if pem_private_key_header_end(text.as_bytes(), pos).is_some() {
        return ANCHOR_FAMILY_PEM;
    }
    match classify_anchor_at(text, pos) {
        Some(candidate) => match candidate.family {
            AnchorFamily::Pem => ANCHOR_FAMILY_PEM,
            AnchorFamily::Cookie => ANCHOR_FAMILY_COOKIE,
            AnchorFamily::OAuth => ANCHOR_FAMILY_OAUTH,
            AnchorFamily::ApiKey => ANCHOR_FAMILY_API_KEY,
            AnchorFamily::AuthStrict => ANCHOR_FAMILY_AUTH_STRICT,
        },
        None => ANCHOR_FAMILY_AUTH_LEGACY,
    }
}

/// The byte index where the value frame after an anchor at `pos` begins, or
/// `None` when `pos` does not spell a canonical header frame (a PEM header's
/// own marker end is its value boundary). Mirrors [`is_anchor_at`]'s canonical
/// name and delimiter grammar, so the two cannot disagree about where an
/// anchor ends.
fn anchor_frame_value_start(text: &str, pos: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if let Some(end) = pem_private_key_header_end(bytes, pos) {
        return Some(end);
    }
    let mut j = pos;
    bytes.get(j).filter(|b| b.is_ascii_alphanumeric())?;
    j += 1;
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.' | b'-'))
    {
        j += 1;
    }
    if j - pos > MAX_STRICT_ANCHOR_LEN {
        return None;
    }
    let after = skip_hspace(bytes, j);
    if !matches!(bytes.get(after), Some(b':' | b'=')) {
        return None;
    }
    let name = &bytes[pos..j];
    if is_oauth_key_name(name) {
        Some(oauth_value_frame_after(bytes, after).1)
    } else {
        Some(auth_value_frame_at(text, pos, after, false).1)
    }
}

/// The start of the anchor `pos` protects when `pos` is already known to open
/// an owner-valid anchor: the separator immediately before the anchor name when
/// one introduces it, mirroring [`is_anchor_separator_at`].
fn anchor_protect_start_known_anchor(text: &str, pos: usize) -> usize {
    let Some((prev, c)) = text[..pos].char_indices().next_back() else {
        return 0;
    };
    let is_sep = !c.is_ascii()
        || (!is_ascii_word_byte(c as u8) && !matches!(c as u8, b'-' | b'"' | b'\'' | b'\\'));
    if is_sep { prev } else { pos }
}

/// The value-frame start of a preserved anchor frame at `pos`, or `None` when
/// `pos` is not an owner-valid anchor frame under `anchors` and `include_pem`.
/// Its left boundary is the caller's responsibility:
/// [`preserved_anchor_spans_split`] requires a folded boundary, while
/// folded-scan preparation pairs it with the original source boundary before a
/// fold-deleted separator.
pub(crate) fn preserved_anchor_frame_end_with_memo(
    text: &str,
    pos: usize,
    anchors: PreservedAnchors,
    include_pem: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    if !include_pem && pem_private_key_header_end(text.as_bytes(), pos).is_some() {
        return None;
    }
    if is_anchor_at_with_boundary(text, pos, anchors, false, memo, false) {
        anchor_frame_value_start(text, pos).or_else(|| {
            anchors
                .auth_legacy
                .then(|| legacy_auth_header_anchor_value_start(text, pos, false))
                .flatten()
        })
    } else {
        None
    }
}

/// Whether a folded anchor frame projected onto the raw input may still
/// protect its span from a raw-lane candidate: every canonical reserved anchor
/// in the frame must be delegable in the raw text. Fold-only frames whose name
/// is not recognizable in the raw text stay protected.
pub(crate) fn preserved_anchor_raw_frame_valid(
    text: &str,
    frame: AnchorFrame,
    anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> bool {
    let bytes = text.as_bytes();
    let is_name_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    let mut i = frame.start;
    while i < frame.end {
        let run_start = i == frame.start || !is_name_byte(bytes[i.saturating_sub(1)]);
        if run_start && header_left_boundary_ok(bytes, i) {
            if anchors.auth_legacy && legacy_auth_header_anchor_value_start(text, i, true).is_some()
            {
                // Legacy auth frames are always preserved for non-strict lanes.
            } else if let Some(candidate) = classify_anchor_at(text, i) {
                let query_field = candidate
                    .delimiter
                    .is_some_and(|at| bytes.get(at) == Some(&b'='));
                if !is_delegable_anchor_at(text, candidate, anchors, query_field, memo) {
                    return false;
                }
            }
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    true
}

pub(crate) enum PreparedFoldedAnchors {
    Empty,
    Shared(Vec<AnchorFrame>),
    Split {
        raw: Vec<AnchorFrame>,
        folded: Vec<AnchorFrame>,
    },
}

fn push_anchor_frame(frames: &mut Vec<AnchorFrame>, start: usize, end: usize, families: u8) {
    frames.push(AnchorFrame {
        start,
        end,
        families,
    });
}

/// Collect owner-valid anchor frames for the raw and folded lanes in ONE linear
/// pass over `text`, sharing one buffer unless `raw_include_pem !=
/// folded_include_pem` and a valid PEM private-key header is actually
/// encountered.
pub(crate) fn preserved_anchor_spans_split(
    text: &str,
    anchors: PreservedAnchors,
    raw_include_pem: bool,
    folded_include_pem: bool,
) -> PreparedFoldedAnchors {
    debug_assert!(!folded_include_pem || raw_include_pem);
    let include_any_pem = raw_include_pem || folded_include_pem;
    if !include_any_pem && !anchors.any() {
        return PreparedFoldedAnchors::Empty;
    }
    let split_pem = raw_include_pem != folded_include_pem;
    let is_name_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    let bytes = text.as_bytes();
    let mut shared: Vec<AnchorFrame> = Vec::new();
    let mut folded_only: Option<Vec<AnchorFrame>> = None;
    let mut memo = AnchorScanMemo::default();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_name_byte(bytes[i]) {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        let run_start = i == 0 || !is_name_byte(bytes[i - 1]);
        if run_start
            && header_left_boundary_ok(bytes, i)
            && let Some(end) =
                preserved_anchor_frame_end_with_memo(text, i, anchors, include_any_pem, &mut memo)
        {
            let start = anchor_protect_start_known_anchor(text, i);
            let families = anchor_family_mask_at(text, i);
            let is_pem = families == ANCHOR_FAMILY_PEM;
            if is_pem && split_pem {
                if folded_only.is_none() {
                    folded_only = Some(shared.clone());
                }
                push_anchor_frame(&mut shared, start, end, families);
            } else {
                push_anchor_frame(&mut shared, start, end, families);
                if let Some(folded) = &mut folded_only {
                    push_anchor_frame(folded, start, end, families);
                }
            }
            i = end.max(i + 1);
            continue;
        }
        let check_long_legacy = anchors.auth_legacy
            && run_start
            && bytes[i].is_ascii_alphanumeric()
            && header_left_boundary_ok(bytes, i);
        let mut j = i;
        let mut matched_long_legacy = false;
        while j < bytes.len() && is_name_byte(bytes[j]) {
            if check_long_legacy
                && bytes[j] == b'-'
                && j > i
                && let Some(end) = legacy_hyphen_suffix_frame_end(text, j)
            {
                let start = anchor_protect_start_known_anchor(text, i);
                push_anchor_frame(&mut shared, start, end, ANCHOR_FAMILY_AUTH_LEGACY);
                if let Some(folded) = &mut folded_only {
                    push_anchor_frame(folded, start, end, ANCHOR_FAMILY_AUTH_LEGACY);
                }
                i = end.max(i + 1);
                matched_long_legacy = true;
                break;
            }
            j += 1;
        }
        if !matched_long_legacy {
            i = j;
        }
    }
    if shared.is_empty() && folded_only.as_ref().is_none_or(Vec::is_empty) {
        PreparedFoldedAnchors::Empty
    } else if let Some(folded) = folded_only {
        PreparedFoldedAnchors::Split {
            raw: shared,
            folded,
        }
    } else {
        PreparedFoldedAnchors::Shared(shared)
    }
}

/// Clamp a bare candidate value `(start, end)` so it never overwrites a valid
/// PEM private-key header or any anchor enabled in `anchors`.
///
/// Returns `None` when `start` opens such an anchor, when an already-redacted
/// `***` prefix sits immediately before one (preventing `***Cookie:` from
/// clamping at the third `*` into `**` and growing once to `****Cookie:`), or
/// when an anchor-introducing separator sits at `start`.
fn anchor_prefix_end(
    text: &str,
    start: usize,
    end: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    if is_anchor_at(text, start, anchors, query_field, memo) {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes[start..end].starts_with(b"***")
        && is_anchor_at(text, start + 3, anchors, query_field, memo)
    {
        return None;
    }
    let mut i = start;
    let mut legacy_name_start = None;
    let mut legacy_name_separator = None;
    while i < end {
        let c = text[i..end].chars().next().map_or(1, char::len_utf8);
        if anchors.auth_legacy {
            // The legacy grammar accepts an arbitrarily long hyphen-prefixed
            // `*Authorization:` name. Recognize its bounded suffix while this
            // forward walk already crosses the prefix instead of scanning
            // ahead at every byte (which would make long values quadratic).
            if bytes[i] == b'-'
                && let Some(name_start) = legacy_name_start
                && name_start < i
                && legacy_header_scheme_frame_end(
                    text,
                    i + 1,
                    &["authorization"],
                    b":",
                    Some(HeaderBoundary::WordByte),
                )
                .is_some()
            {
                if name_start == start + 3 && bytes[start..end].starts_with(b"***") {
                    return None;
                }
                let anchor_start = legacy_name_separator.unwrap_or(name_start);
                return (anchor_start > start).then_some(anchor_start);
            }
            if bytes[i].is_ascii_alphanumeric() {
                if legacy_name_start.is_none() {
                    legacy_name_start = Some(i);
                }
            } else if !matches!(bytes[i], b'_' | b'.' | b'-') {
                legacy_name_start = None;
                legacy_name_separator = Some(i);
            }
        }
        if is_anchor_separator_at(text, i, anchors, query_field, memo) {
            return (i > start).then_some(i);
        }
        i += c;
    }
    Some(end)
}

fn is_auth_header_name(name: &[u8]) -> bool {
    AUTH_HEADER_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

fn is_api_key_header_name(name: &[u8]) -> bool {
    API_KEY_HEADER_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

/// Whether the horizontal-whitespace run at `i` opens a following boundary
/// that a bare strict value must stop before:
///
/// * an owner-valid header/key anchor or PEM private-key block header
///   (`is_anchor_at`), or
/// * a nonempty `name = value` field (`is_strict_nonempty_eq_field_at`).
fn is_strict_field_start(
    text: &str,
    i: usize,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    let name_start = skip_hspace(text.as_bytes(), i);
    is_strict_field_or_delegable_anchor_at(text, name_start, anchors, query_field, memo)
}

fn is_cookie_header_name(name: &[u8]) -> bool {
    COOKIE_HEADER_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

fn is_oauth_key_name(name: &[u8]) -> bool {
    OAUTH_KEY_NAMES
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

/// Merge start-ordered lane span streams for [`RuleSet::spans`]: each output
/// position is the lane head with the smallest `(start asc, end desc, lane
/// asc)` key, so the result is start-ordered, longest-first at a shared
/// start, and deterministic on a tie. Exact duplicate spans across lanes are
/// emitted once (a single lane is one scanner's own non-overlapping output).
/// Overlapping spans stay separate: a consumer resolving overlaps unions them,
/// and an adjacency such as `https://` beside `'` is two distinct redactions.
///
/// Each lane is start-ordered; the linear scan for the smallest head is
/// O(active lanes) per emitted span and the lane count is bounded by the
/// twenty log rules, so the merge is linear in the buffered spans. A
/// selection that leaves at most one non-empty lane returns that lane's own
/// buffer (an empty buffer for none), so the common single-rule builtin path
/// pays no merge copy.
fn merge_lane_spans(mut lanes: Vec<Vec<(usize, usize)>>) -> Vec<(usize, usize)> {
    for lane in &lanes {
        debug_assert!(
            lane.iter().all(|&(start, end)| start <= end)
                && lane.windows(2).all(|pair| pair[0].0 <= pair[1].0),
            "lane spans must be valid and start-ordered"
        );
    }
    lanes.retain(|lane| !lane.is_empty());
    if lanes.len() <= 1 {
        return lanes.pop().unwrap_or_default();
    }
    let total: usize = lanes.iter().map(Vec::len).sum();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(total);
    let mut cursors = vec![0usize; lanes.len()];
    loop {
        let mut next: Option<(usize, (usize, usize))> = None;
        for (lane, spans) in lanes.iter().enumerate() {
            let Some(&span) = spans.get(cursors[lane]) else {
                continue;
            };
            let better = next.is_none_or(|(_, (start, end))| {
                span.0 < start || (span.0 == start && span.1 > end)
            });
            if better {
                next = Some((lane, span));
            }
        }
        let Some((lane, span)) = next else { break };
        cursors[lane] += 1;
        if merged.last() != Some(&span) {
            merged.push(span);
        }
    }
    merged
}

/// Merge start-sorted, non-overlapping span lists in O(total spans), unioning
/// strictly overlapping spans (`span.0 < last.1`) while keeping adjacent spans
/// (`span.0 == last.1`) distinct. A k-way merge (k is the number of selected
/// scanners, at most [`AUTH_LANE_CAPACITY`]) so a lane combination never folds
/// pairwise.
fn merge_overlapping_spans(lists: &[&[(usize, usize)]]) -> Vec<(usize, usize)> {
    for list in lists {
        debug_assert!(
            list.iter().all(|&(s, e)| s <= e) && list.windows(2).all(|w| w[0].1 <= w[1].0),
            "spans must be valid, start-sorted, and non-overlapping"
        );
    }
    let total: usize = lists.iter().map(|list| list.len()).sum();
    if total == 0 {
        return Vec::new();
    }
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(total);
    let mut cursors = vec![0usize; lists.len()];
    loop {
        let mut next: Option<(usize, (usize, usize))> = None;
        for (index, list) in lists.iter().enumerate() {
            if let Some(&span) = list.get(cursors[index])
                && next.is_none_or(|best| span.0 < best.1.0)
            {
                next = Some((index, span));
            }
        }
        let Some((index, span)) = next else { break };
        cursors[index] += 1;
        if let Some(last) = merged.last_mut()
            && span.0 < last.1
        {
            last.1 = last.1.max(span.1);
            continue;
        }
        merged.push(span);
    }
    merged
}

/// The span lists one auth-lane scan contributes, plus the strict lane's
/// splittable bare lists on the allowlist cold path.
struct AuthLaneScan {
    lists: [Vec<(usize, usize)>; AUTH_LANE_CAPACITY],
    count: usize,
    /// Strict-owned frames with a strict credential candidate, retained for
    /// post-filter companion ownership decisions.
    strict_candidate_frames: Vec<(usize, usize)>,
    /// The leading lists eligible for strict subsumption in a strict-owned
    /// stage. Bare-Bearer and independent non-auth lanes are not companion
    /// candidates.
    companion_list_count: usize,
    strict_bare_lists: Option<BareListSpans>,
    /// Index in `lists` of the strict header lane's own spans, when selected.
    strict_list: Option<usize>,
}

/// Collect every span list the selected auth lanes contribute. Shared by
/// [`mask_auth_lanes`] and [`RuleSet::spans_with_allowlist`] so the chain and
/// the span path cannot drift on strict subsumption or lane dispatch.
/// `collect_strict_bare_lists` is supplied only on the allowlist cold path,
/// where the strict lane records its splittable bare-list spans. Strict frame
/// bookkeeping is allocated there whenever a legacy or extended companion is
/// selected, so each fallback can be reconciled after filtering.
fn scan_auth_lanes(
    text: &str,
    auth: AuthLanes,
    extra_anchors: PreservedAnchors,
    strict_companion: bool,
    collect_strict_bare_lists: bool,
) -> AuthLaneScan {
    let anchors = auth.anchors | extra_anchors;
    let mut lists: [Vec<(usize, usize)>; AUTH_LANE_CAPACITY] = std::array::from_fn(|_| Vec::new());
    let mut count = 0usize;
    let mut strict_bare_lists = None;
    let mut strict_list = None;
    let mut strict_candidate_frames = Vec::new();
    match auth.headers {
        AuthHeaderLane::None => {}
        AuthHeaderLane::Basic => {
            if strict_companion {
                // A same-stage strict builtin owns the strict header frames;
                // this legacy lane scans only outside them and keeps fallback
                // spans inside each frame for the redactor to retain only when
                // the strict candidate itself is exempt or filtered out.
                let mut strict_frames = Vec::new();
                let _ = mask_auth_headers_strict_edits_with_frames_and_candidates(
                    text,
                    &mut strict_frames,
                    &mut strict_candidate_frames,
                    anchors,
                );
                lists[count] =
                    mask_auth_headers_strict_complement_edits(text, &strict_frames, anchors);
                count += 1;
                let fallback = restrict_spans_to_frames(
                    mask_auth_headers_edits(text, anchors.without_strict()),
                    &strict_candidate_frames,
                );
                if !fallback.is_empty() {
                    lists[count] = fallback;
                    count += 1;
                }
            } else {
                lists[count] = mask_auth_headers_edits(text, anchors);
                count += 1;
            }
        }
        AuthHeaderLane::Extended { with_auth_headers } => {
            if strict_companion {
                let mut strict_frames = Vec::new();
                let _ = mask_auth_headers_strict_edits_with_frames_and_candidates(
                    text,
                    &mut strict_frames,
                    &mut strict_candidate_frames,
                    anchors,
                );
                if with_auth_headers {
                    lists[count] =
                        mask_auth_headers_strict_complement_edits(text, &strict_frames, anchors);
                    count += 1;
                }
                let fallback = restrict_spans_to_frames(
                    mask_auth_headers_extended_edits(text, anchors.without_strict()),
                    &strict_candidate_frames,
                );
                if !fallback.is_empty() {
                    lists[count] = fallback;
                    count += 1;
                }
            } else {
                if with_auth_headers {
                    lists[count] = mask_auth_headers_edits(text, anchors);
                    count += 1;
                }
                lists[count] = mask_auth_headers_extended_edits(text, anchors);
                count += 1;
            }
        }
        AuthHeaderLane::Strict {
            with_legacy_complement,
        } => {
            if collect_strict_bare_lists {
                let mut bare_lists = BareListSpans::default();
                let with_extended_companion = auth.anchors.auth_extended;
                let spans = if with_legacy_complement || with_extended_companion {
                    let mut strict_frames = Vec::new();
                    let spans =
                        mask_auth_headers_strict_edits_with_bare_lists_frames_and_candidates(
                            text,
                            &mut bare_lists,
                            &mut strict_frames,
                            &mut strict_candidate_frames,
                            anchors,
                        );
                    if with_legacy_complement {
                        lists[count] = mask_auth_headers_strict_complement_edits(
                            text,
                            &strict_frames,
                            anchors,
                        );
                        count += 1;
                        let fallback = restrict_spans_to_frames(
                            mask_auth_headers_edits(text, anchors.without_strict()),
                            &strict_candidate_frames,
                        );
                        if !fallback.is_empty() {
                            lists[count] = fallback;
                            count += 1;
                        }
                    }
                    if with_extended_companion {
                        let fallback = restrict_spans_to_frames(
                            mask_auth_headers_extended_edits(text, anchors.without_strict()),
                            &strict_candidate_frames,
                        );
                        if !fallback.is_empty() {
                            lists[count] = fallback;
                            count += 1;
                        }
                    }
                    spans
                } else {
                    mask_auth_headers_strict_edits_with_bare_lists(text, &mut bare_lists, anchors)
                };
                strict_list = Some(count);
                lists[count] = spans;
                count += 1;
                strict_bare_lists = Some(bare_lists);
            } else if with_legacy_complement {
                let mut strict_frames = Vec::new();
                strict_list = Some(count);
                lists[count] =
                    mask_auth_headers_strict_edits_with_frames(text, &mut strict_frames, anchors);
                count += 1;
                lists[count] =
                    mask_auth_headers_strict_complement_edits(text, &strict_frames, anchors);
                count += 1;
            } else {
                strict_list = Some(count);
                lists[count] = mask_auth_headers_strict_edits(text, anchors);
                count += 1;
            }
        }
    }
    let internal_strict_companion = match auth.headers {
        AuthHeaderLane::Strict {
            with_legacy_complement,
        } => with_legacy_complement || auth.anchors.auth_extended,
        _ => false,
    };
    let companion_list_count = if strict_companion
        && matches!(
            auth.headers,
            AuthHeaderLane::Basic | AuthHeaderLane::Extended { .. }
        ) {
        count
    } else if collect_strict_bare_lists && internal_strict_companion {
        // The strict lane follows its legacy/extended complements and
        // fallbacks; it is not itself a companion candidate.
        strict_list.unwrap_or(count)
    } else {
        0
    };
    if auth.bare_bearer {
        lists[count] = mask_bare_bearer_edits(text);
        count += 1;
    }
    if auth.bare_bearer_strict {
        lists[count] = mask_bare_bearer_strict_edits(text);
        count += 1;
    }
    AuthLaneScan {
        lists,
        count,
        strict_candidate_frames,
        companion_list_count,
        strict_bare_lists,
        strict_list,
    }
}

/// Intersect sorted spans with the strict-owned header frames, keeping only
/// the byte ranges inside a frame. This lets a companion lane fall back to its
/// own scanner when a strict candidate is exempt without letting its wider
/// legacy spelling escape the strict frame and swallow an outer closer.
fn restrict_spans_to_frames(
    spans: Vec<(usize, usize)>,
    frames: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut frame_idx = 0usize;
    for (start, end) in spans {
        while frame_idx < frames.len() && frames[frame_idx].1 <= start {
            frame_idx += 1;
        }
        let mut i = frame_idx;
        while i < frames.len() && frames[i].0 < end {
            let clipped = (start.max(frames[i].0), end.min(frames[i].1));
            if clipped.0 < clipped.1 && out.last() != Some(&clipped) {
                out.push(clipped);
            }
            if frames[i].1 >= end {
                break;
            }
            i += 1;
        }
    }
    out
}

/// Scan outside strict-owned header frames for the legacy `auth_headers`
/// grammar: standalone `Bearer`/`Token`/`Basic`, hyphen-prefixed
/// `*Authorization:` (`X-Authorization:`), and Unicode-folded header names.
/// One linear pass over `text` with both `pos` and `frame_idx` strictly
/// monotonic.
fn mask_auth_headers_strict_complement_edits(
    text: &str,
    strict_frames: &[(usize, usize)],
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    debug_assert!(anchors.auth_legacy);
    let mut memo = AnchorScanMemo::default();
    let mut spans = Vec::new();
    let mut frame_idx = 0usize;
    let mut pos = 0usize;
    while pos < text.len() {
        while frame_idx < strict_frames.len() && strict_frames[frame_idx].1 <= pos {
            frame_idx += 1;
        }
        if let Some(&(start, end)) = strict_frames.get(frame_idx)
            && pos >= start
        {
            pos = end;
            continue;
        }
        if let Some((start, mut end)) = auth_header_value(text, pos, anchors, &mut memo)
            .or_else(|| bare_scheme_value(text, pos, anchors, &mut memo))
        {
            if let Some(&(frame_start, _)) = strict_frames.get(frame_idx)
                && end > frame_start
            {
                if start >= frame_start {
                    pos += 1;
                    continue;
                }
                end = frame_start;
            }
            if let Some((start, end)) = checked_auth_span(text, (start, end)) {
                spans.push((start, end));
                pos = end.max(pos + 1);
            } else {
                pos += 1;
            }
        } else {
            pos += 1;
        }
    }
    except_correlation_tokens(text, spans)
}

/// The combined auth-header slot: the resolved lanes collect their value spans
/// through [`scan_auth_lanes`] and the union is spliced once. On
/// overlapping matches the union keeps the widest selected span, and a framed
/// header value never hides a following bare-Bearer credential. At most
/// [`AUTH_LANE_CAPACITY`] span lists exist, and a no-fire pass allocates
/// nothing: each scanner reports an empty `Vec` without a heap allocation, and
/// an empty merge returns immediately without allocating.
fn mask_auth_lanes(text: &str, auth: AuthLanes) -> Cow<'_, str> {
    let scan = scan_auth_lanes(text, auth, PreservedAnchors::default(), false, false);
    let mut refs: [&[(usize, usize)]; AUTH_LANE_CAPACITY] = [&[]; AUTH_LANE_CAPACITY];
    let mut non_empty = 0usize;
    for list in scan.lists.iter().take(scan.count) {
        if !list.is_empty() {
            refs[non_empty] = list;
            non_empty += 1;
        }
    }
    match non_empty {
        0 => Cow::Borrowed(text),
        // One scanner's spans are already ordered and non-overlapping, so a
        // single lane needs no merge pass (and no second buffer).
        1 => splice_edits(text, refs[0], "***"),
        _ => splice_edits(text, &merge_overlapping_spans(&refs[..non_empty]), "***"),
    }
}

/// The HTTP cookie header names, longest first (matched ASCII
/// case-insensitively).
const COOKIE_HEADER_NAMES: [&str; 2] = ["set-cookie", "cookie"];

/// RFC 6265 leading `<cookie-name>` token alphabet (`[A-Za-z0-9_.\-$~+]`).
/// Stops immediately on the first non-token byte so prose misses never scan
/// to end of line and `Cookie: ***` stays a strict 1-round fixed point.
fn is_cookie_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'$' | b'~' | b'+')
}

/// Whether `pos` is preceded by an odd run of `\` bytes.
///
/// Called only on delimiter-anchored header candidates whose non-`\` header-name
/// bytes strictly separate distinct `pos` values, so the backward `\` runs
/// are pairwise disjoint and total backward steps stay <= `bytes.len()`.
fn has_odd_preceding_backslashes(bytes: &[u8], pos: usize) -> bool {
    has_odd_preceding_backslashes_since(bytes, pos, 0)
}

/// Left boundary for a header name in the cookie, `auth_headers`
/// (`HeaderBoundary::HeaderName`), extended/strict auth, and API-key lanes:
/// rejects ASCII word bytes and `-` (blocking `my-cookie:`, `X-Cookie:`,
/// `X-Authorization:`, `accept_cookie:`, and preventing a failed
/// `Set-Cookie:` from re-matching `Cookie:`), while recognizing repr/JSON-escaped
/// line breaks and tabs (`\n`, `\r`, `\t` with odd backslash parity) as header
/// boundaries in flattened HTTP dumps.
pub(crate) fn header_left_boundary_ok(bytes: &[u8], name_start: usize) -> bool {
    if name_start == 0 {
        return true;
    }
    let prev = bytes[name_start - 1];
    if !(is_ascii_word_byte(prev) || prev == b'-') {
        return true;
    }
    matches!(prev, b'n' | b'r' | b't') && has_odd_preceding_backslashes(bytes, name_start - 1)
}

#[derive(Clone, Copy)]
enum CookieValueFrame {
    /// Value opened by a literal `"` or `'` after `:`.
    Quoted(u8),
    /// Value opened by an escaped `\"` or `\'` after `:`.
    EscapedQuoted(u8),
    /// Whole header wrapped in `'` or `"` (e.g. `curl -H 'Cookie: ...'` or
    /// `Error('Cookie: ...')`).
    WrapperQuoted(u8),
    /// Bare HTTP header value running to EOL, an escaped newline, or an
    /// enclosing JSON/Python-repr closing quote followed (with optional
    /// horizontal spaces/tabs) by `,`, `}`, `]`, or a real newline.
    Bare,
}

/// Scan the remainder of a cookie header value starting right after the
/// leading `<cookie-name>=` token. One unified pass parameterized by `frame`:
/// never crosses real `\r`/`\n`, preserves subsequent headers after escaped
/// newlines (`\n`, `\r`, `\r\n`) in non-quoted frames, preserves enclosing
/// JSON/Python-repr records in bare frames (stopping before an unescaped
/// quote followed, with optional spaces/tabs, by `,`, `}`, `]`, a complete
/// `)` closer tail, or a real newline, while consuming backslash escapes as
/// value content so `\"` inside
/// JSON strings does not terminate early), and fails closed to EOL/EOF when
/// unclosed or without a structural closer.
fn cookie_value_end(
    text: &str,
    start: usize,
    frame: CookieValueFrame,
    memo: &mut AnchorScanMemo,
) -> usize {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    match frame {
        CookieValueFrame::Quoted(quote) | CookieValueFrame::WrapperQuoted(quote) => {
            match scan_header_container_closer(text, start, quote, false, &mut memo.quote_closer) {
                AuthQuoteCloser::Closed(pos)
                | AuthQuoteCloser::UnclosedAtEol(pos)
                | AuthQuoteCloser::MalformedAt(pos) => pos,
            }
        }
        CookieValueFrame::Bare => {
            let mut i = start;
            let mut deferred_safe: Option<usize> = None;
            let mut open_quote: Option<u8> = None;
            while i < limit {
                let b = bytes[i];
                if b == b'\r' || b == b'\n' {
                    return deferred_safe.unwrap_or(i);
                }
                if b == b'\\' {
                    let run_start = i;
                    while i < limit && bytes[i] == b'\\' {
                        i += 1;
                    }
                    let slashes = i - run_start;
                    if i >= limit {
                        return deferred_safe.unwrap_or(limit);
                    }
                    let next = bytes[i];
                    if matches!(next, b'n' | b'r') {
                        if slashes % 2 == 1 {
                            return deferred_safe.unwrap_or(i - 1);
                        }
                        continue;
                    }
                    if matches!(next, b'"' | b'\'') {
                        if slashes % 2 == 1 {
                            i += 1;
                            continue;
                        }
                        match classify_even_quote_suffix(
                            text,
                            i,
                            next,
                            false,
                            &mut memo.quote_closer,
                        ) {
                            PlainQuoteDecision::Close => return i,
                            PlainQuoteDecision::DeferSafe => {
                                deferred_safe = Some(i);
                                i += 1;
                                continue;
                            }
                            PlainQuoteDecision::Content => {
                                i += 1;
                                continue;
                            }
                        }
                    }
                    if slashes % 2 == 1 {
                        let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                    continue;
                }
                if matches!(b, b'"' | b'\'') {
                    let k = skip_hspace(bytes, i + 1);
                    if matches!(bytes.get(k), Some(b',' | b'}' | b']' | b'\r' | b'\n')) {
                        return i;
                    }
                    if bytes.get(k) == Some(&b')') {
                        let mut scratch = AnchorScanMemo::default();
                        if is_strict_outer_quote_closer(
                            text,
                            k,
                            false,
                            &mut scratch,
                            PreservedAnchors::default(),
                        ) {
                            return i;
                        }
                    }
                    if open_quote == Some(b) {
                        open_quote = None;
                    } else if open_quote.is_none() {
                        if bytes.get(k).is_none() {
                            // An unmatched quote at EOF is the enclosing
                            // container's closer, not cookie value content.
                            return i;
                        }
                        open_quote = Some(b);
                    }
                    i = k;
                    continue;
                }
                i += text[i..].chars().next().map_or(1, char::len_utf8);
            }
            deferred_safe.unwrap_or(i)
        }
        CookieValueFrame::EscapedQuoted(quote) => {
            let mut i = start;
            while i < limit {
                let b = bytes[i];
                if b == b'\r' || b == b'\n' {
                    break;
                }
                if b == b'\\' {
                    let run_start = i;
                    while i < limit && bytes[i] == b'\\' {
                        i += 1;
                    }
                    let slashes = i - run_start;
                    if i >= limit {
                        break;
                    }
                    let next = bytes[i];
                    if next == quote {
                        if slashes == 1 {
                            return run_start;
                        }
                        if slashes >= 5
                            && slashes % 4 == 1
                            && classify_even_quote_suffix(
                                text,
                                i,
                                quote,
                                false,
                                &mut memo.quote_closer,
                            ) != PlainQuoteDecision::Content
                        {
                            return i - 1;
                        }
                        i += 1;
                        continue;
                    }
                    if matches!(next, b'n' | b'r') {
                        if slashes % 2 == 1 {
                            return i - 1;
                        }
                        continue;
                    }
                    if slashes % 2 == 1 {
                        let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                    continue;
                }
                i += text[i..].chars().next().map_or(1, char::len_utf8);
            }
            i
        }
    }
}

/// Mask HTTP `Cookie` and `Set-Cookie` header values whole while preserving
/// the header frame verbatim. Strictly O(N) linear via `memchr_iter(b':')`
/// with monotonic `cursor`: failed candidates stop at the first non-token byte
/// (never crossing `:`), accepted matches advance `cursor` past the entire
/// value, and non-overlapping backslash runs keep total backward steps in
/// `has_odd_preceding_backslashes` bounded by `text.len()`.
fn mask_cookie_headers_edits(text: &str) -> Vec<(usize, usize)> {
    mask_cookie_headers_edits_into(text, None)
}

/// `mask_cookie_headers_edits`, additionally recording the spans whose resolved
/// value frame is a quoted or wrapper-quoted container in `containers`.
fn mask_cookie_headers_edits_into(
    text: &str,
    mut containers: Option<&mut Vec<(usize, usize)>>,
) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut memo = AnchorScanMemo::default();
    let mut cursor = 0usize;
    for colon in memchr_iter(b':', bytes) {
        if colon < cursor {
            continue;
        }
        let before_colon = skip_hspace_back(bytes, colon, cursor);
        let name_end = skip_quote_frame_back(bytes, before_colon, cursor);
        let key_had_closing_quote = name_end != before_colon;
        let Some(name_start) = match_name(&COOKIE_HEADER_NAMES, bytes, name_end, cursor) else {
            continue;
        };
        if !header_left_boundary_ok(bytes, name_start) {
            continue;
        }
        let after_colon = skip_hspace(bytes, colon + 1);
        let wrapper = if key_had_closing_quote {
            None
        } else {
            cookie_outer_wrapper_frame(bytes, name_start)
        };
        let (frame, value_start) = cookie_value_frame_after_colon(bytes, after_colon, wrapper);
        // RFC 6265 leading `<cookie-name>=` false-positive guard. A plain
        // wrapper around an escaped or double-escaped inner opener steps past
        // that opener so the whole wrapper interior masks to `***`.
        let guard_start = match frame {
            CookieValueFrame::WrapperQuoted(quote) => {
                value_start + cookie_wrapper_inner_quote_len(bytes, value_start, quote)
            }
            CookieValueFrame::Quoted(_)
            | CookieValueFrame::EscapedQuoted(_)
            | CookieValueFrame::Bare => value_start,
        };
        let Some(eq) = cookie_name_eq_at(bytes, guard_start) else {
            continue;
        };
        let value_end = cookie_value_end(text, eq + 1, frame, &mut memo);
        edits.push((value_start, value_end));
        if !matches!(frame, CookieValueFrame::Bare)
            && let Some(containers) = containers.as_deref_mut()
        {
            containers.push((value_start, value_end));
        }
        cursor = value_end;
    }
    let edits = except_correlation_tokens(text, edits);
    if let Some(containers) = containers {
        containers.retain(|&(start, end)| {
            !crate::secret_impl::is_secret_correlation_token(&text[start..end])
        });
    }
    edits
}

fn mask_cookie_headers(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_cookie_headers_edits(text), "***")
}

/// The OAuth/OIDC credential-parameter names, longest first: RFC 6749's
/// `access_token`/`refresh_token`, OpenID Connect's `id_token`, RFC 6749
/// §2.3.1's `client_secret`, RFC 7523 §2.2's `client_assertion`, and the
/// camelCase spellings that JSON APIs (and JSON-shaped log lines) use.
const OAUTH_KEY_NAMES: [&str; 10] = [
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
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum OAuthChainMode {
    /// Direct masking may continue through its own OAuth anchors only.
    Standalone,
    /// Partial-owner evaluation may continue through any canonical anchor;
    /// the iterative tail proof applies each owner's active policy next.
    Handoff,
    /// Direct escaped-frame masking may continue only through anchors whose
    /// owning lane is active in this selection or its compiled companions.
    ActiveOwners(PreservedAnchors),
}

#[derive(Clone, Copy)]
enum OAuthValueFrame {
    Unquoted,
    Quoted(u8),
    EscapedQuoted(u8),
    DoubleEscapedQuoted(u8),
    EscapedWrapperQuoted(u8),
}

/// Whether the escaped quote immediately before `after` unambiguously
/// closes an escaped-JSON value rather than belonging to its credential
/// content. A following structural closer is ambiguous: it may be credential
/// content, so the caller resolves it against a later escaped quote.
fn escaped_quote_is_closing(text: &str, after: usize) -> bool {
    text[after..]
        .chars()
        .next()
        .is_none_or(|c| is_python_space(c) || matches!(c, ',' | ';' | '&' | '"' | '\''))
}

/// The canonical anchor after a quote and a handoff separator, when one is
/// present. Partial-owner evaluation uses this to close the current value
/// before the iterative tail walk proves the next owner; standalone masking
/// admits only another OAuth anchor, while direct escaped masking admits only
/// anchors whose active owner proves complete coverage through a safe tail.
fn oauth_anchor_chain_start(
    text: &str,
    after_quote: usize,
    mode: OAuthChainMode,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut next = after_quote;
    match bytes.get(next)? {
        b' ' | b'\t' => next = skip_python_non_eol_space(text, next),
        b',' | b';' | b'&' => next = skip_hspace(bytes, next + 1),
        b')' | b']' | b'}' => {
            while matches!(bytes.get(next), Some(b')' | b']' | b'}')) {
                next += 1;
            }
            next = skip_hspace(bytes, next);
        }
        b'|' | b'/' => next += 1,
        _ => return None,
    }
    let candidate = classify_anchor_at(text, next)?;
    let accepted = match mode {
        OAuthChainMode::Standalone => candidate.family == AnchorFamily::OAuth,
        OAuthChainMode::Handoff => true,
        OAuthChainMode::ActiveOwners(anchors) => {
            active_owner_covers_anchor(text, candidate, anchors, query_field, memo)
        }
    };
    accepted.then_some(next)
}

/// Whether an active owner proves complete coverage for `candidate`
/// through a safe tail: canonical active owners delegate to the iterative
/// partial-owner proof, while legacy/extended auth lanes must actually cover
/// the credential value and leave a safe tail.
fn active_owner_covers_anchor(
    text: &str,
    candidate: AnchorCandidate,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    match candidate.family {
        AnchorFamily::Pem => false,
        AnchorFamily::Cookie | AnchorFamily::OAuth | AnchorFamily::ApiKey => {
            is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
        }
        AnchorFamily::AuthStrict => {
            if anchors.auth_strict {
                is_delegable_anchor_at(text, candidate, anchors, query_field, memo)
            } else if anchors.auth_extended || anchors.auth_legacy {
                if let Some(end) =
                    legacy_extended_auth_anchor_final_end(text, candidate, anchors, true, memo)
                    && auth_tail_covers(text, end, query_field, anchors, true, memo)
                {
                    return true;
                }
                legacy_extended_auth_anchor_final_end(text, candidate, anchors, false, memo)
                    .is_some_and(|end| {
                        auth_tail_covers(text, end, query_field, anchors, false, memo)
                    })
            } else {
                false
            }
        }
    }
}

/// The final byte end of an already-redacted `***` credential value at
/// `cred_start`, including its frame closer padding.
fn redacted_auth_value_final_end(
    text: &str,
    cred_start: usize,
    frame: AuthValueFrame,
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let after = cred_start + 3;
    let end = match frame {
        AuthValueFrame::Bare { .. } => {
            strict_preserved_prefix_end(text, cred_start, anchors, query_field, memo)
                .or_else(|| {
                    is_anchor_separator_at(text, after, anchors, query_field, memo).then_some(after)
                })
                .or_else(|| {
                    matches!(bytes.get(after), Some(b'"' | b'\'' | b'\\')).then_some(after)
                })?
        }
        AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => {
            (bytes.get(after) == Some(&quote)).then_some(after)?
        }
        AuthValueFrame::EscapedQuoted(quote) => (bytes.get(after) == Some(&b'\\')
            && bytes.get(after + 1) == Some(&quote))
        .then_some(after)?,
        AuthValueFrame::DoubleEscapedQuoted(quote) => (bytes.get(after) == Some(&b'\\')
            && bytes.get(after + 1) == Some(&b'\\')
            && bytes.get(after + 2) == Some(&quote))
        .then_some(after)?,
    };
    Some(
        end + match frame {
            AuthValueFrame::Bare { .. } => 0,
            AuthValueFrame::Quoted(_) | AuthValueFrame::WrapperQuoted(_) => 1,
            AuthValueFrame::EscapedQuoted(_) => 2,
            AuthValueFrame::DoubleEscapedQuoted(_) => 3,
        },
    )
}

/// The final byte end of a credential that an active legacy or extended auth
/// lane completely covers for `candidate`, or `None` when neither lane owns
/// its value. The lane's value scanner runs with every anchor disabled so the
/// proof stays non-recursive, mirroring `evaluate_partial_anchor`. When
/// `use_redacted_fast_path` is true, an exact redacted value uses its
/// fixed-point proof first; the caller retries with it false if the remaining
/// tail rejects, preserving the ordinary grammar for marker-prefixed tokens
/// and dirty list tails.
fn legacy_extended_auth_anchor_final_end(
    text: &str,
    candidate: AnchorCandidate,
    anchors: PreservedAnchors,
    use_redacted_fast_path: bool,
    memo: &mut AnchorScanMemo,
) -> Option<usize> {
    let delim = candidate.delimiter?;
    let bytes = text.as_bytes();
    let before = skip_hspace_back(bytes, delim, 0);
    let name_end = skip_quote_frame_back(bytes, before, 0);
    let key_had_closing_quote = name_end != before;
    let (frame, value_start, empty_wrapper_closer) =
        auth_value_frame_at(text, candidate.start, delim, key_had_closing_quote);
    if empty_wrapper_closer {
        return None;
    }
    let inner_query_field = bytes[delim] == b'=';
    let disabled = PreservedAnchors::default();
    let mut owner_memo = AnchorScanMemo {
        anchor_probe_stop: true,
        ..AnchorScanMemo::default()
    };
    std::mem::swap(&mut owner_memo.quote_closer, &mut memo.quote_closer);
    let cred_start = leading_known_scheme_end(text, value_start)
        .map_or(value_start, |scheme_end| skip_hspace(bytes, scheme_end));
    if use_redacted_fast_path
        && bytes
            .get(cred_start..)
            .is_some_and(|rest| rest.starts_with(b"***"))
    {
        // An exact redacted value has no owner span. Use its fixed-point
        // proof directly instead of walking a nested empty-header chain that
        // the ordinary legacy scanner would reject again at every hop. Token
        // material after the stars still belongs to the ordinary grammar.
        if let Some(end) = redacted_auth_value_final_end(
            text,
            cred_start,
            frame,
            anchors,
            inner_query_field,
            &mut owner_memo,
        ) {
            std::mem::swap(&mut owner_memo.quote_closer, &mut memo.quote_closer);
            return Some(end);
        }
    }
    let mut value_span: Option<(usize, usize)> = None;
    if anchors.auth_legacy
        && let Some((start, end)) =
            auth_header_value(text, candidate.start, disabled, &mut owner_memo)
    {
        let end = match frame {
            AuthValueFrame::Bare { query_field: true } => {
                auth_bare_query_value_end(text, start, end)
            }
            _ => end,
        };
        if end > start {
            value_span = Some((start, end));
        }
    }
    if value_span.is_none()
        && anchors.auth_extended
        && let Some((start, end)) = auth_extended_value(
            text,
            value_start,
            if key_had_closing_quote {
                skip_quote_frame_back(bytes, candidate.start, 0)
            } else {
                candidate.start
            },
            frame,
            inner_query_field,
            None,
            disabled,
            &mut owner_memo,
        )
    {
        let end = match frame {
            AuthValueFrame::Bare { query_field: true } => {
                auth_bare_query_value_end(text, start, end)
            }
            _ => end,
        };
        if end > start {
            value_span = Some((start, end));
        }
    }
    std::mem::swap(&mut owner_memo.quote_closer, &mut memo.quote_closer);
    if let Some((_, end)) = value_span {
        return Some(match frame {
            AuthValueFrame::Bare { .. } => end,
            AuthValueFrame::Quoted(quote) | AuthValueFrame::WrapperQuoted(quote) => {
                if bytes.get(end) == Some(&quote) {
                    end + 1
                } else {
                    end
                }
            }
            AuthValueFrame::EscapedQuoted(quote) => {
                if bytes.get(end) == Some(&b'\\') && bytes.get(end + 1) == Some(&quote) {
                    end + 2
                } else {
                    end
                }
            }
            AuthValueFrame::DoubleEscapedQuoted(quote) => {
                if bytes.get(end) == Some(&b'\\')
                    && bytes.get(end + 1) == Some(&b'\\')
                    && bytes.get(end + 2) == Some(&quote)
                {
                    end + 3
                } else {
                    end
                }
            }
        });
    }
    None
}

/// Whether the tail starting at `from` is safe, or continues into an anchor an
/// active owner completely covers.
fn auth_tail_covers(
    text: &str,
    mut from: usize,
    query_field: bool,
    anchors: PreservedAnchors,
    use_redacted_fast_path: bool,
    memo: &mut AnchorScanMemo,
) -> bool {
    loop {
        match handoff_tail_transition(text, from, query_field, memo) {
            TailDecision::Accept => return true,
            TailDecision::Reject => return false,
            TailDecision::Continue(next) => {
                let Some(candidate) = classify_anchor_at(text, next) else {
                    return false;
                };
                if candidate.family == AnchorFamily::AuthStrict && !anchors.auth_strict {
                    if !(anchors.auth_extended || anchors.auth_legacy) {
                        return false;
                    }
                    let Some(end) = legacy_extended_auth_anchor_final_end(
                        text,
                        candidate,
                        anchors,
                        use_redacted_fast_path,
                        memo,
                    ) else {
                        return false;
                    };
                    from = end;
                    continue;
                }
                return is_delegable_anchor_at(text, candidate, anchors, query_field, memo);
            }
        }
    }
}

/// The OAuth token value span at `i`: the value runs to the first delimiter,
/// or `None` when the span consumes no byte (an empty value is not a mask).
/// A backslash escape is credential content, so `\u005a`, `\/` and `\\`
/// never truncate the mask. Normal quoted values consume quote-bearing
/// escapes too, and unquoted values stop before them. In an escaped-JSON
/// value, a quote-bearing escape followed by credential content is content;
/// one followed by the end or a delimiter ends the span BEFORE its backslash.
/// A quote followed by a structural closer is a saved closing candidate: a
/// later quote-bearing escape proves the earlier one was content, while a
/// delimiter or the end confirms the latest candidate as the closing frame.
/// Maximal backslash runs distinguish escaped quotes from literal backslashes,
/// so a value ending in an escaped backslash (`"secret\\"`) still closes at
/// the quote that follows it. The tuple's third element records an escaped
/// candidate closer consumed into a dirty suffix, which a partial-owner
/// handoff must reject rather than treating the whole suffix as a clean value.
fn oauth_value_span(
    text: &str,
    i: usize,
    frame: OAuthValueFrame,
    query_field: bool,
    frame_enclosed: bool,
    chain_mode: OAuthChainMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize, bool)> {
    match frame {
        OAuthValueFrame::Unquoted => {
            oauth_value_span_unquoted(text, i, query_field, chain_mode, memo)
                .map(|(start, end)| (start, end, false))
        }
        OAuthValueFrame::Quoted(quote) => {
            oauth_value_span_quoted(text, i, quote, query_field, &mut memo.quote_closer)
                .map(|(start, end)| (start, end, false))
        }
        OAuthValueFrame::EscapedQuoted(quote) => oauth_value_span_escaped(
            text,
            i,
            quote,
            query_field,
            frame_enclosed,
            chain_mode,
            memo,
        ),
        OAuthValueFrame::DoubleEscapedQuoted(quote) => oauth_value_span_double_escaped(
            text,
            i,
            quote,
            frame_enclosed,
            query_field,
            chain_mode,
            memo,
        )
        .map(|(start, end)| (start, end, false)),
        OAuthValueFrame::EscapedWrapperQuoted(quote) => {
            oauth_value_span_escaped_wrapper(text, i, quote, &mut memo.quote_closer)
                .map(|(start, end)| (start, end, false))
        }
    }
}

/// Classify an outer escaped quote immediately after an OAuth subframe quote.
/// The outer run is `1 mod 4`; deeper runs are credential content instead.
fn escaped_wrapper_outer_quote_decision(
    text: &str,
    subframe_quote_pos: usize,
    quote: u8,
    memo: &mut QuoteCloserMemo,
) -> Option<PlainQuoteDecision> {
    let bytes = text.as_bytes();
    let run_start = subframe_quote_pos + 1;
    if bytes.get(run_start) != Some(&b'\\') {
        return None;
    }
    let mut outer_quote = run_start;
    while bytes.get(outer_quote) == Some(&b'\\') {
        outer_quote += 1;
    }
    if bytes.get(outer_quote) != Some(&quote) || (outer_quote - run_start) % 4 != 1 {
        return None;
    }
    Some(classify_even_quote_suffix(
        text,
        outer_quote,
        quote,
        false,
        memo,
    ))
}

/// The interior span of an OAuth quoted subframe inside an escaped outer
/// container (`3 mod 8` delimiters, preserving the delimiter backslashes and
/// outer `1 mod 4` closer).
fn oauth_value_span_escaped_wrapper(
    text: &str,
    start: usize,
    quote: u8,
    memo: &mut QuoteCloserMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut end = start;
    let mut deferred_safe: Option<usize> = None;
    let mut escaped_quote_content = false;
    while end < limit {
        let b = bytes[end];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if deferred_safe.is_some() && matches!(b, b' ' | b'\t' | b',' | b';' | b'&') {
            let next = if matches!(b, b' ' | b'\t') {
                skip_hspace(bytes, end)
            } else {
                skip_hspace(bytes, end + 1)
            };
            if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                return deferred_safe.map(|end| (start, end));
            }
            if is_non_anchor_logfmt_field_at(text, next) {
                end = next;
                continue;
            }
            deferred_safe = None;
            escaped_quote_content = true;
            continue;
        }
        if b == b'\\' {
            let run_start = end;
            while end < limit && bytes[end] == b'\\' {
                end += 1;
            }
            let slashes = end - run_start;
            if end >= limit {
                end = if slashes % 2 == 1 { limit - 1 } else { limit };
                break;
            }
            let next = bytes[end];
            if next == quote {
                if slashes % 4 == 1
                    && bytes.get(end + 1) == Some(&quote)
                    && (matches!(bytes.get(end + 2), None | Some(b'\r' | b'\n'))
                        || is_json_outer_quote_closer(text, end + 1, memo))
                {
                    let final_end = deferred_safe.unwrap_or(end - 1);
                    return (final_end > start).then_some((start, final_end));
                }
                let rem = slashes % 8;
                if rem == 3 {
                    let decision = escaped_wrapper_outer_quote_decision(text, end, quote, memo)
                        .unwrap_or_else(|| {
                            classify_even_quote_suffix(text, end, quote, false, memo)
                        });
                    match decision {
                        PlainQuoteDecision::Close => {
                            return (end - 3 > start).then_some((start, end - 3));
                        }
                        PlainQuoteDecision::DeferSafe => {
                            deferred_safe = Some(end - 3);
                            escaped_quote_content = false;
                        }
                        PlainQuoteDecision::Content => {
                            deferred_safe = None;
                            escaped_quote_content = true;
                        }
                    }
                    end += 1;
                    continue;
                }
                if slashes % 4 == 1 {
                    let decision = classify_even_quote_suffix(text, end, quote, false, memo);
                    if decision != PlainQuoteDecision::Content {
                        if let Some(end) = deferred_safe {
                            return (end > start).then_some((start, end));
                        }
                        end = run_start;
                        break;
                    }
                }
                deferred_safe = None;
                escaped_quote_content = true;
                end += 1;
                continue;
            }
            if slashes % 2 == 1 {
                let c = text[end..].chars().next().unwrap();
                end += c.len_utf8();
                continue;
            }
            continue;
        }
        if b == quote {
            deferred_safe = None;
            break;
        }
        let c = text[end..].chars().next().unwrap();
        if !escaped_quote_content && !is_oauth_value_byte(c) {
            break;
        }
        end += c.len_utf8();
    }
    let final_end = deferred_safe.unwrap_or(end);
    (final_end > start).then_some((start, final_end))
}

fn oauth_value_span_unquoted(
    text: &str,
    start: usize,
    query_field: bool,
    chain_mode: OAuthChainMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut end = start;
    let mut deferred_safe: Option<usize> = None;
    while end < limit {
        let b = bytes[end];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if b == b'\\' {
            let run_start = end;
            while end < limit && bytes[end] == b'\\' {
                end += 1;
            }
            let slashes = end - run_start;
            if end >= limit {
                end = if slashes % 2 == 1 { limit - 1 } else { limit };
                break;
            }
            let next = bytes[end];
            if matches!(next, b'"' | b'\'') {
                if slashes % 2 == 1 {
                    end -= 1;
                    break;
                }
                match classify_even_quote_suffix(
                    text,
                    end,
                    next,
                    query_field,
                    &mut memo.quote_closer,
                ) {
                    PlainQuoteDecision::Close => {
                        deferred_safe = None;
                        break;
                    }
                    PlainQuoteDecision::DeferSafe => {
                        let quote_pos = end;
                        end += 1;
                        if memo
                            .quote_closer
                            .next_plain_quote_before_eol(text, end, next)
                            .is_some()
                        {
                            // A later plain quote proves this even-run quote is
                            // inner content; mask it and leave the safe suffix.
                            deferred_safe = Some(end);
                            break;
                        }
                        deferred_safe = Some(quote_pos);
                        continue;
                    }
                    PlainQuoteDecision::Content => {
                        end += 1;
                        continue;
                    }
                }
            }
            if slashes % 2 == 1 {
                let c = text[end..].chars().next().unwrap();
                if matches!(c, '\r' | '\n') {
                    end -= 1;
                    break;
                }
                end += c.len_utf8();
            }
            continue;
        }
        if oauth_anchor_chain_start(text, end, chain_mode, query_field, memo).is_some() {
            break;
        }
        let c = text[end..].chars().next().unwrap();
        if !is_oauth_value_byte(c) {
            break;
        }
        end += c.len_utf8();
    }
    let final_end = deferred_safe.unwrap_or(end);
    (final_end > start).then_some((start, final_end))
}

fn oauth_value_span_quoted(
    text: &str,
    start: usize,
    quote: u8,
    query_field: bool,
    memo: &mut QuoteCloserMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut end = start;
    let mut deferred_safe: Option<usize> = None;
    let mut escaped_quote_content = false;
    while end < limit {
        let b = bytes[end];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if b == b'\\' {
            let run_start = end;
            while end < limit && bytes[end] == b'\\' {
                end += 1;
            }
            let slashes = end - run_start;
            if end >= limit {
                end = if slashes % 2 == 1 { limit - 1 } else { limit };
                break;
            }
            let next = bytes[end];
            if next == quote {
                if slashes % 2 == 1 {
                    escaped_quote_content = true;
                    end += 1;
                    continue;
                }
                if bytes.get(end + 1) == Some(&quote)
                    && matches!(bytes.get(end + 2), None | Some(b'\r' | b'\n'))
                {
                    deferred_safe = None;
                    break;
                }
                match classify_even_quote_suffix(text, end, quote, query_field, memo) {
                    PlainQuoteDecision::Close => {
                        deferred_safe = None;
                        break;
                    }
                    PlainQuoteDecision::DeferSafe => {
                        deferred_safe = Some(end);
                        escaped_quote_content = false;
                        end += 1;
                        continue;
                    }
                    PlainQuoteDecision::Content => {
                        escaped_quote_content = true;
                        end += 1;
                        continue;
                    }
                }
            }
            if slashes % 2 == 1 {
                let c = text[end..].chars().next().unwrap();
                if matches!(c, '\r' | '\n') {
                    end += 1;
                    continue;
                }
                end += c.len_utf8();
            }
            continue;
        }
        if b == quote {
            deferred_safe = None;
            break;
        }
        let c = text[end..].chars().next().unwrap();
        if !escaped_quote_content && !is_oauth_value_byte(c) {
            break;
        }
        end += c.len_utf8();
    }
    let final_end = deferred_safe.unwrap_or(end);
    (final_end > start).then_some((start, final_end))
}

fn oauth_value_span_escaped(
    text: &str,
    start: usize,
    quote: u8,
    query_field: bool,
    enclosed: bool,
    chain_mode: OAuthChainMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize, bool)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut end = start;
    let mut structural_close: Option<usize> = None;
    let mut escaped_quote_content = false;
    let mut fail_closed = false;
    let mut candidate_closed = false;
    while end < limit {
        let b = bytes[end];
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if fail_closed {
            if b == b'\\' {
                let run_start = end;
                while end < limit && bytes[end] == b'\\' {
                    end += 1;
                }
                if end < limit
                    && bytes[end] == quote
                    && (end - run_start) % 4 == 1
                    && bytes.get(end + 1) == Some(&quote)
                    && (matches!(bytes.get(end + 2), None | Some(b'\r' | b'\n'))
                        || is_json_outer_quote_closer(text, end + 1, &mut memo.quote_closer))
                {
                    end -= 1;
                    break;
                }
                continue;
            }
            if b == quote
                && (matches!(bytes.get(end + 1), None | Some(b'\r' | b'\n'))
                    || is_json_outer_quote_closer(text, end, &mut memo.quote_closer))
            {
                break;
            }
            end += text[end..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if structural_close.is_some() && matches!(b, b' ' | b'\t' | b',' | b';' | b'&') {
            let next = if matches!(b, b' ' | b'\t') {
                skip_hspace(bytes, end)
            } else {
                skip_hspace(bytes, end + 1)
            };
            if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                return structural_close.map(|end| (start, end, false));
            }
            if is_non_anchor_logfmt_field_at(text, next) {
                debug_assert!(next > end);
                end = next;
                continue;
            }
            structural_close = None;
            candidate_closed = true;
            fail_closed = true;
            continue;
        }
        if structural_close.is_some() && matches!(b, b'}' | b']' | b')') {
            let quote_pos = structural_close.unwrap() + 1;
            if end > quote_pos + 1 {
                // A deferred logfmt suffix reached a structural closer that
                // belongs to the suffix, not to the earlier escaped quote.
                // Advance strictly forward from `end` and accept the deferred
                // closer only at a clean boundary; otherwise fail closed.
                let mut next = end;
                while matches!(bytes.get(next), Some(b'}' | b']' | b')')) {
                    next += 1;
                }
                let next = skip_hspace(bytes, next);
                let clean = match bytes.get(next) {
                    None | Some(b'\r' | b'\n') => true,
                    Some(&q) if q == quote => {
                        classify_even_quote_suffix_with_following_key(
                            text,
                            next,
                            quote,
                            query_field,
                            !enclosed,
                            &mut memo.quote_closer,
                        ) == PlainQuoteDecision::Close
                    }
                    Some(b',') => {
                        let following = skip_hspace(bytes, next + 1);
                        is_complete_following_quoted_key_at_quote_frame(
                            text,
                            following,
                            query_field,
                            !enclosed,
                            &mut memo.quote_closer,
                        ) || is_non_anchor_logfmt_field_at(text, following)
                    }
                    Some(_) => is_non_anchor_logfmt_field_at(text, next),
                };
                if clean {
                    return structural_close.map(|end| (start, end, false));
                }
                structural_close = None;
                candidate_closed = true;
                fail_closed = true;
                continue;
            }
            let mut next = quote_pos + 1;
            while matches!(bytes.get(next), Some(b'}' | b']' | b')')) {
                next += 1;
            }
            next = skip_hspace(bytes, next);
            if bytes.get(next) == Some(&quote) {
                debug_assert!(next > end);
                end = next;
                continue;
            }
            let decision = classify_even_quote_suffix_with_following_key(
                text,
                quote_pos,
                quote,
                query_field,
                !enclosed,
                &mut memo.quote_closer,
            );
            match decision {
                PlainQuoteDecision::Close => {
                    return structural_close.map(|end| (start, end, false));
                }
                PlainQuoteDecision::DeferSafe => {
                    debug_assert!(next > end);
                    end = next;
                    continue;
                }
                PlainQuoteDecision::Content => {
                    structural_close = None;
                    candidate_closed = true;
                    fail_closed = true;
                    continue;
                }
            }
        }
        if structural_close.is_some() && matches!(b, b'"' | b'\'') {
            let decision = classify_even_quote_suffix_with_following_key(
                text,
                end,
                b,
                query_field,
                !enclosed,
                &mut memo.quote_closer,
            );
            if decision == PlainQuoteDecision::Close {
                return structural_close.map(|end| (start, end, false));
            }
            if decision == PlainQuoteDecision::Content {
                structural_close = None;
                candidate_closed = true;
                fail_closed = true;
            }
            end += 1;
            continue;
        }
        if structural_close.is_some() && b == b'\\' {
            structural_close = None;
            candidate_closed = true;
            fail_closed = true;
            continue;
        }
        if b == b'\\' {
            let run_start = end;
            while end < limit && bytes[end] == b'\\' {
                end += 1;
            }
            let slashes = end - run_start;
            if end >= limit {
                end = if slashes % 2 == 1 { limit - 1 } else { limit };
                break;
            }
            let next = bytes[end];
            if next == quote {
                let rem = slashes % 4;
                if oauth_anchor_chain_start(text, end + 1, chain_mode, query_field, memo).is_some()
                {
                    structural_close = None;
                    end -= 1;
                    break;
                }
                if rem == 1 && slashes == 1 {
                    structural_close = None;
                    if escaped_quote_is_closing(text, end + 1) {
                        if end - 1 <= start {
                            return None;
                        }
                        let mut decision = classify_even_quote_suffix_with_following_key(
                            text,
                            end,
                            quote,
                            query_field,
                            !enclosed,
                            &mut memo.quote_closer,
                        );
                        if enclosed
                            && decision == PlainQuoteDecision::Content
                            && matches!(bytes.get(end + 1), Some(b' ' | b'\t'))
                        {
                            let next = skip_hspace(bytes, end + 1);
                            if is_complete_following_quoted_key_at_quote_frame(
                                text,
                                next,
                                query_field,
                                false,
                                &mut memo.quote_closer,
                            ) {
                                decision = PlainQuoteDecision::Close;
                            }
                        }
                        if matches!(bytes.get(end + 1), Some(b'"' | b'\'')) {
                            decision = classify_even_quote_suffix_with_following_key(
                                text,
                                end + 1,
                                bytes[end + 1],
                                query_field,
                                !enclosed,
                                &mut memo.quote_closer,
                            );
                            if decision == PlainQuoteDecision::Content {
                                candidate_closed = true;
                                fail_closed = true;
                                end += 1;
                                continue;
                            }
                        }
                        match decision {
                            PlainQuoteDecision::Close => {
                                end -= 1;
                                break;
                            }
                            PlainQuoteDecision::DeferSafe => {
                                structural_close = Some(end - 1);
                                escaped_quote_content = false;
                            }
                            PlainQuoteDecision::Content => {
                                candidate_closed = true;
                                escaped_quote_content = true;
                            }
                        }
                        end += 1;
                        continue;
                    }
                    if matches!(bytes.get(end + 1), Some(b'}' | b']' | b')')) {
                        structural_close = Some(end - 1);
                        escaped_quote_content = false;
                    } else {
                        candidate_closed = true;
                        escaped_quote_content = true;
                    }
                    end += 1;
                    continue;
                }
                if rem == 1 {
                    let decision = classify_even_quote_suffix(
                        text,
                        end,
                        quote,
                        query_field,
                        &mut memo.quote_closer,
                    );
                    if decision != PlainQuoteDecision::Content {
                        structural_close = None;
                        end -= 1;
                        break;
                    }
                    candidate_closed = true;
                    if matches!(bytes.get(end + 1), Some(b'}' | b']' | b')')) {
                        structural_close = Some(end - 1);
                        escaped_quote_content = false;
                    } else {
                        structural_close = None;
                        escaped_quote_content = true;
                    }
                    end += 1;
                    continue;
                }
                if rem == 3 {
                    let decision = classify_even_quote_suffix(
                        text,
                        end,
                        quote,
                        query_field,
                        &mut memo.quote_closer,
                    );
                    if decision == PlainQuoteDecision::Close {
                        structural_close = None;
                        end -= 1;
                        break;
                    }
                    structural_close =
                        (decision == PlainQuoteDecision::DeferSafe).then_some(end - 1);
                    escaped_quote_content = decision == PlainQuoteDecision::Content;
                    end += 1;
                    continue;
                }
                structural_close = None;
                let decision = classify_even_quote_suffix(
                    text,
                    end,
                    quote,
                    query_field,
                    &mut memo.quote_closer,
                );
                if decision == PlainQuoteDecision::Close {
                    break;
                }
                escaped_quote_content = decision == PlainQuoteDecision::Content;
                end += 1;
                continue;
            }
            if slashes % 2 == 1 {
                let c = text[end..].chars().next().unwrap();
                end += c.len_utf8();
                continue;
            }
            continue;
        }
        if b == quote {
            if escaped_quote_content
                && !matches!(bytes.get(end + 1), None | Some(b'\r' | b'\n'))
                && !is_json_outer_quote_closer(text, end, &mut memo.quote_closer)
            {
                // A prior escaped quote was credential content, so this plain
                // quote is malformed sibling/content text, not a proven outer
                // closer. Consume it into the fail-closed walk.
                candidate_closed = true;
                fail_closed = true;
                end += 1;
                continue;
            }
            break;
        }
        let c = text[end..].chars().next().unwrap();
        if !escaped_quote_content && !is_oauth_value_byte(c) {
            break;
        }
        end += c.len_utf8();
    }
    let final_end = if fail_closed {
        end
    } else {
        structural_close.unwrap_or(end)
    };
    (final_end > start).then_some((start, final_end, candidate_closed))
}

/// Whole span of a double-escaped OAuth value. An enclosed value continues to
/// its plain outer quote. An unframed canonical closer may defer to a safe
/// logfmt suffix, which is validated in the same forward pass; ambiguous prose,
/// quotes, or escapes fail closed without rescanning the suffix.
fn oauth_value_span_double_escaped(
    text: &str,
    start: usize,
    quote: u8,
    enclosed: bool,
    query_field: bool,
    chain_mode: OAuthChainMode,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let limit = bytes.len();
    let mut cur = start + 3;
    let mut deferred_safe: Option<usize> = None;
    let mut fail_closed = false;
    while cur < limit {
        let b = bytes[cur];
        if matches!(b, b'\r' | b'\n') {
            let end = if fail_closed {
                cur
            } else {
                deferred_safe.unwrap_or(cur)
            };
            return (end > start).then_some((start, end));
        }
        if fail_closed {
            cur += text[cur..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if !enclosed && deferred_safe.is_some() && matches!(b, b' ' | b'\t' | b',' | b';' | b'&') {
            let next = if matches!(b, b' ' | b'\t') {
                skip_hspace(bytes, cur)
            } else {
                skip_hspace(bytes, cur + 1)
            };
            if matches!(bytes.get(next), None | Some(b'\r' | b'\n')) {
                return deferred_safe.map(|end| (start, end));
            }
            if is_non_anchor_logfmt_field_at(text, next) {
                cur = next;
                continue;
            }
            deferred_safe = None;
            fail_closed = true;
            continue;
        }
        if !enclosed && deferred_safe.is_some() && matches!(b, b'"' | b'\'') {
            // A plain quote that closes the enclosing JSON object proves the
            // deferred canonical closer was the frame end, so keep the clean
            // suffix and stop before the outer quote. Any other quote leaves
            // the suffix ambiguous and fails closed through the line.
            if b == quote
                && classify_even_quote_suffix_with_following_key(
                    text,
                    cur,
                    quote,
                    false,
                    true,
                    &mut memo.quote_closer,
                ) == PlainQuoteDecision::Close
            {
                return deferred_safe.map(|end| (start, end));
            }
            deferred_safe = None;
            fail_closed = true;
            continue;
        }
        if !enclosed && deferred_safe.is_some() && b == b'\\' {
            deferred_safe = None;
            fail_closed = true;
            continue;
        }
        if b == b'\\' {
            let run_start = cur;
            while cur < limit && bytes[cur] == b'\\' {
                cur += 1;
            }
            let slashes = cur - run_start;
            if cur >= limit {
                return Some((start, limit));
            }
            let next = bytes[cur];
            if next == quote {
                let rem = slashes % 8;
                if oauth_anchor_chain_start(text, cur + 1, chain_mode, query_field, memo).is_some()
                {
                    let end = if rem == 2 { cur + 1 } else { cur };
                    return (end > start).then_some((start, end));
                }
                if rem == 6 {
                    cur += 1;
                    continue;
                }
                if enclosed {
                    if rem != 2
                        && slashes.is_multiple_of(2)
                        && classify_even_quote_suffix_with_following_key(
                            text,
                            cur,
                            quote,
                            false,
                            true,
                            &mut memo.quote_closer,
                        ) == PlainQuoteDecision::Close
                    {
                        return Some((start, cur));
                    }
                    cur += 1;
                    continue;
                }
                let decision = classify_even_quote_suffix_with_following_key(
                    text,
                    cur,
                    quote,
                    false,
                    true,
                    &mut memo.quote_closer,
                );
                if rem == 2 {
                    match decision {
                        PlainQuoteDecision::Close => return Some((start, cur + 1)),
                        PlainQuoteDecision::DeferSafe => deferred_safe = Some(cur + 1),
                        PlainQuoteDecision::Content => {}
                    }
                    cur += 1;
                    continue;
                }
                if slashes.is_multiple_of(2) && decision == PlainQuoteDecision::Close {
                    return Some((start, cur));
                }
                cur += 1;
                continue;
            }
            continue;
        }
        if b == quote {
            if enclosed
                || oauth_anchor_chain_start(text, cur + 1, chain_mode, query_field, memo).is_some()
                || classify_even_quote_suffix_with_following_key(
                    text,
                    cur,
                    quote,
                    false,
                    true,
                    &mut memo.quote_closer,
                ) == PlainQuoteDecision::Close
            {
                return (cur > start).then_some((start, cur));
            }
            fail_closed = true;
            cur += 1;
            continue;
        }
        cur += text[cur..].chars().next().map_or(1, char::len_utf8);
    }
    let end = if fail_closed {
        limit
    } else {
        deferred_safe.unwrap_or(limit)
    };
    (end > start).then_some((start, end))
}

/// Mask the OAuth credential parameters: the ten documented key spellings,
/// case-insensitively, behind a `=` (query or bare) or `:` (bare, JSON,
/// repr, or escaped) delimiter. The key and delimiter are preserved; the
/// value becomes `***`.
fn mask_oauth_tokens_edits(text: &str, anchors: PreservedAnchors) -> Vec<(usize, usize)> {
    mask_oauth_tokens_edits_into(text, None, anchors)
}

/// `mask_oauth_tokens_edits`, additionally recording the spans whose resolved
/// value frame is quoted, escaped-quoted, doubled-escaped, or wrapper-quoted
/// in `containers`.
fn mask_oauth_tokens_edits_into(
    text: &str,
    mut containers: Option<&mut Vec<(usize, usize)>>,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut memo = AnchorScanMemo::default();
    let mut cursor = 0usize;
    for delim in memchr2_iter(b'=', b':', bytes) {
        if delim < cursor {
            continue;
        }
        let mut name_end = skip_hspace_back(bytes, delim, cursor);
        name_end = skip_quote_frame_back(bytes, name_end, cursor);
        name_end = skip_hspace_back(bytes, name_end, cursor);
        let Some(name_start) = OAUTH_KEY_NAMES.iter().find_map(|name| {
            let start = ends_with_re_ci(text, name_end, name.as_bytes())?;
            (start >= cursor).then_some(start)
        }) else {
            continue;
        };
        if !HeaderBoundary::WordByte.admits(bytes, name_start) {
            continue;
        }
        let (frame, i) = oauth_value_frame_after(bytes, delim);
        let query_field = bytes[delim] == b'=';
        let before_name = skip_hspace_back(bytes, name_start, cursor);
        // A direct JSON value has its outer quote immediately before the
        // opener; an embedded parameter inherits the quote before its name.
        let frame_enclosed = match frame {
            OAuthValueFrame::DoubleEscapedQuoted(quote) => {
                matches!(
                    quote_frame_before(bytes, i, cursor),
                    Some((QuoteFrame::Plain(q), _)) if q == quote
                ) || matches!(
                    quote_frame_before(bytes, before_name, cursor),
                    Some((QuoteFrame::Plain(q), _)) if q == quote
                )
            }
            OAuthValueFrame::EscapedQuoted(quote) => {
                matches!(
                    quote_frame_before(bytes, before_name, cursor),
                    Some((QuoteFrame::Escaped(q), _)) if q == quote
                )
            }
            OAuthValueFrame::Unquoted
            | OAuthValueFrame::Quoted(_)
            | OAuthValueFrame::EscapedWrapperQuoted(_) => false,
        };

        let chain_mode = if matches!(frame, OAuthValueFrame::EscapedQuoted(_)) {
            OAuthChainMode::ActiveOwners(anchors)
        } else {
            OAuthChainMode::Standalone
        };
        let Some((value_start, end, _)) = oauth_value_span(
            text,
            i,
            frame,
            query_field,
            frame_enclosed,
            chain_mode,
            &mut memo,
        ) else {
            continue;
        };
        edits.push((value_start, end));
        if !matches!(frame, OAuthValueFrame::Unquoted)
            && let Some(containers) = containers.as_deref_mut()
        {
            containers.push((value_start, end));
        }
        cursor = end;
    }
    let edits = except_correlation_tokens(text, edits);
    if let Some(containers) = containers {
        containers.retain(|&(start, end)| {
            !crate::secret_impl::is_secret_correlation_token(&text[start..end])
        });
    }
    edits
}

fn mask_oauth_tokens(text: &str, anchors: PreservedAnchors) -> Cow<'_, str> {
    splice_edits(text, &mask_oauth_tokens_edits(text, anchors), "***")
}

/// `[ \t]*` backwards: the index of the last non-horizontal-whitespace
/// byte at or before `at`, bounded by `floor`.
fn skip_hspace_back(bytes: &[u8], at: usize, floor: usize) -> usize {
    let mut i = at;
    while i > floor && matches!(bytes[i - 1], b' ' | b'\t') {
        i -= 1;
    }
    i
}

/// The base64url alphabet a JWS segment is spelled in.
fn is_jwt_seg_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

/// Wordness of a JWS segment byte (`[A-Za-z0-9_]`; the only non-word class
/// byte is `-`, which is what the trailing-boundary rule turns on).
fn is_jwt_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether `\b` holds at `end` inside the third JWS segment.
fn jwt_end_boundary(text: &str, end: usize) -> bool {
    let bytes = text.as_bytes();
    let prev = is_jwt_word(bytes[end - 1]);
    if end == bytes.len() {
        return prev;
    }
    prev != text[end..].chars().next().is_some_and(is_python_word)
}

/// The JWS match at `start` (which is known to hold `eyJ`): `Ok(end)` on a
/// match, `Err(resume)` with the first position a later candidate can
/// still start at. A failed candidate's run walk is charged once because
/// `resume` is its end, which keeps a `eyJ`-flood linear.
fn jwt_match_at(text: &str, start: usize) -> Result<usize, usize> {
    let bytes = text.as_bytes();
    let mut i = start + 3;
    let seg1 = i;
    while i < bytes.len() && is_jwt_seg_byte(bytes[i]) {
        i += 1;
    }
    if i - seg1 < 10 || bytes.get(i) != Some(&b'.') {
        return Err(i);
    }
    let dot1 = i;
    let seg2 = dot1 + 1;
    if !bytes[seg2..].starts_with(b"eyJ") {
        return Err(dot1);
    }
    let mut j = seg2 + 3;
    let seg2_start = j;
    while j < bytes.len() && is_jwt_seg_byte(bytes[j]) {
        j += 1;
    }
    if j - seg2_start < 10 || bytes.get(j) != Some(&b'.') {
        return Err(j);
    }
    let seg3 = j + 1;
    let mut k = seg3;
    while k < bytes.len() && is_jwt_seg_byte(bytes[k]) {
        k += 1;
    }
    if k - seg3 < 10 {
        return Err(k);
    }
    // The third segment is greedy, then the trailing `\b` backtracks: the
    // longest end that holds is the run end (when the following char is a
    // non-word), else the last word-class flip inside the run (a `-`
    // boundary). Both are O(1) after the one forward walk.
    if jwt_end_boundary(text, k) {
        return Ok(k);
    }
    let mut flip = None;
    for e in seg3 + 1..k {
        if is_jwt_word(bytes[e - 1]) != is_jwt_word(bytes[e]) {
            flip = Some(e);
        }
    }
    match flip {
        Some(e) if e >= seg3 + 10 => Ok(e),
        _ => Err(k),
    }
}

/// Mask bare JWS compact tokens (`\beyJ…\.eyJ…\.…\b`). The strict segment
/// grammar is what keeps three-label hostnames (`a.eyJb.c.example`) from
/// matching: the first two segments start with the base64url spelling of
/// `{"`; the signature segment uses the same alphabet without that head.
fn mask_jwt_tokens_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    let mut skip_until = 0usize;
    for start in memmem::find_iter(bytes, b"eyJ") {
        if start < cursor || start < skip_until {
            continue;
        }
        if start > 0
            && text[..start]
                .chars()
                .next_back()
                .is_some_and(is_python_word)
        {
            continue;
        }
        match jwt_match_at(text, start) {
            Ok(end) => {
                edits.push((start, end));
                cursor = end;
            }
            Err(resume) => skip_until = skip_until.max(resume),
        }
    }
    edits
}

fn mask_jwt_tokens(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_jwt_tokens_edits(text), "***")
}

/// The presigned-URL signature parameter names, longest first (the shared
/// `signature`/`sig` spelling is a suffix of the vendor-prefixed ones).
/// Selection takes the longest name whose own left anchor holds: a glued
/// vendor prefix can still carry a valid signature suffix after its `-`.
const PRESIGNED_SIG_NAMES: [&str; 5] = [
    "x-amz-security-token",
    "x-goog-signature",
    "x-amz-signature",
    "signature",
    "sig",
];

/// The leading byte of a presigned-signature value: URL-safe base64/base62,
/// percent-encoding (`%`), and standard base64's `+` and `/`. `=` is excluded
/// on byte 0 so comparisons such as `if sig==1:` and `signature==None` stay
/// untouched, `*` is excluded so `***` remains idempotent, and `~` stays
/// outside the value class so correlation tokens cannot be partially eaten.
fn is_signature_value_start_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'%' | b'-' | b'+' | b'/')
}

/// The continuation byte of a presigned-signature value: the start alphabet
/// plus standard base64 padding (`=`). Structural delimiters (`&`, `#`, `"`,
/// `'`, `,`, `;`, whitespace, `>`, and non-ASCII bytes) end the value.
fn is_signature_value_byte(b: u8) -> bool {
    is_signature_value_start_byte(b) || b == b'='
}

/// Whether a preserved correlation token ends before a structural delimiter
/// rather than glued credential material. The broader token alphabet's `.`
/// and `~` are not boundaries even though the signature value class stops
/// before them.
fn is_presigned_token_right_boundary(bytes: &[u8], end: usize) -> bool {
    !bytes
        .get(end)
        .copied()
        .is_some_and(|b| is_signature_value_byte(b) || matches!(b, b'.' | b'~'))
}

/// Mask presigned-URL signature parameters (`X-Amz-Signature`,
/// `X-Amz-Security-Token`, `X-Goog-Signature`, `signature`, `sig`),
/// case-insensitively, behind a `=` at an anchor (`?`, `&`, `;`, start of
/// text, or any non-identifier char).
fn mask_presigned_url_sigs_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for eq in memchr_iter(b'=', bytes) {
        if eq < cursor {
            continue;
        }
        let Some(_) = PRESIGNED_SIG_NAMES.iter().find_map(|name| {
            let start = ends_with_re_ci(text, eq, name.as_bytes())?;
            (start >= cursor && (start == 0 || !is_ascii_word_byte(bytes[start - 1])))
                .then_some(start)
        }) else {
            continue;
        };
        let start = eq + 1;
        // A composed correlation token is already the redacted form, and this
        // lane's signature class stops at the token's `~` and would corrupt it
        // to `***~<digest>`. Probe the whole token first and resume past it,
        // but only at a structural right boundary. A glued suffix is ordinary
        // signature payload, so it still falls through to the class.
        if let Some(token_end) = secret_impl::secret_correlation_token_end_at(text, start)
            && is_presigned_token_right_boundary(bytes, token_end)
        {
            cursor = token_end;
            continue;
        }
        if start >= bytes.len() || !is_signature_value_start_byte(bytes[start]) {
            continue;
        }
        let mut end = start + 1;
        while end < bytes.len() && is_signature_value_byte(bytes[end]) {
            end += 1;
        }
        edits.push((start, end));
        cursor = end;
    }
    edits
}

fn mask_presigned_url_sigs(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_presigned_url_sigs_edits(text), "***")
}

/// The shared credential parameter names, lowercased. Matching is
/// CASE-INSENSITIVE (libpq parameter names are case-insensitive, and
/// psql, ORMs and operator-typed DSNs echo back whatever casing was
/// written, so exact lowercase matching would miss mixed-case keys). Suffix
/// overlap: `password` is a trailing substring of `sslpassword` — the
/// scanner resolves a candidate `=` by the longest name first, which is
/// the live chain's leftmost-match preference (the longer name's match
/// starts earlier; the shorter suffix can never fire when the longer
/// one's anchor fails, the char between them being a word char by
/// construction). No name is a PREFIX of another and they diverge by the
/// 6th char at the latest (`pwd` diverges at the 2nd, `passphrase` at
/// the 5th, `password` vs `passwd` at the 6th), so at most one name can
/// match at any one position and the order among equals is free.
///
/// Case folding is ASCII-only (`eq_ignore_ascii_case`), matching the
/// reference oracle's `(?a:...)`-scoped name alternations: Unicode case
/// folds such as `ſ` (U+017F), `İ` (U+0130), `ı` (U+0131), and `K`
/// (U+212A) do not match credential parameter names.
const PARAM_NAMES: [&str; 6] = [
    "aws_secret_access_key",
    "sslpassword",
    "passphrase",
    "password",
    "passwd",
    "pwd",
];

/// The EXTENDED credential-key set for the `uri_query_creds_extended`
/// rule: the six shared names plus the ops-standard query-parameter
/// names (the module docs carry the sources and the judicious cuts).
/// Longest first, the same discipline `PARAM_NAMES` keeps — the set's
/// suffix overlaps (`key` inside `api_key`/`access_key`/`private_key`/
/// `account_key`/`secret_key`/`shared_key`, `token` inside
/// `sas_token`/`access_token`/`refresh_token`/`oauth_token`/`auth_token`/
/// `bearer_token`/`session_token`/`aws_session_token`, `password` inside
/// `sslpassword`, and `secret_access_key`/`access_key` inside
/// `aws_secret_access_key`)
/// resolve to the longest name at each `=`, whose anchor check then
/// decides; a shorter suffix's anchor position would sit on a name char
/// (a word byte) and fail either anchor's check anyway. The reference
/// regex's alternation is spelled in this same longest-first order (it
/// backtracks either way, but the order keeps each documented prefix
/// pair's longer name tried first — `pwd` before its prefix `pw`,
/// `secret_access_key`/`secret_key` before their prefix `secret`,
/// `auth_token` before its prefix `auth`, `signing_secret` before its
/// prefix `sig` — the detect-secrets `pw`/`pwd` spelling the set's
/// oldest pair). No OTHER name is a prefix of another.
const EXTENDED_PARAM_NAMES: [&str; 33] = [
    "aws_secret_access_key",
    "aws_session_token",
    "secret_access_key",
    "client_assertion",
    "signing_secret",
    "webhook_secret",
    "client_secret",
    "session_token",
    "refresh_token",
    "access_token",
    "bearer_token",
    "oauth_token",
    "private_key",
    "account_key",
    "sslpassword",
    "passphrase",
    "access_key",
    "secret_key",
    "shared_key",
    "auth_token",
    "sas_token",
    "password",
    "api_key",
    "passkey",
    "apikey",
    "secret",
    "passwd",
    "token",
    "auth",
    "key",
    "sig",
    "pwd",
    "pw",
];

/// Is `c` in the lookbehind class `[A-Za-z0-9_]` — explicitly ASCII (the
/// live chain spells the class; a Unicode letter such as `é` is NOT in
/// it, so `épassword=x` masks, where the `\b`-style Unicode word check
/// the userinfo rule needs would disagree).
fn is_conninfo_word_byte(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Which name list and anchor the URI-query arm matches: `None` (the arm not
/// selected), `Shared` (`uri_query_creds`, the six shared credential names at
/// a `?`/`&` anchor), `Extended` (`uri_query_creds_extended`, the ops-standard
/// superset at the same anchor), or `BareExtended` (`uri_query_creds_bare`,
/// the extended set ALSO at byte 0, the un-anchored leading parameter of a
/// query-shaped log field such as `key=...`). The modes are ordered by width
/// and the widest selected one wins for the whole pass, so enabling a wider
/// lane can never re-expose what a narrower one scrubs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueryNames {
    None,
    Shared,
    Extended,
    BareExtended,
}

/// The longest name in `names` that ends exactly at `name_end`
/// (case-insensitively, the IGNORECASE grammar) and starts at or after
/// `cursor` (a name may not reach back into a consumed value). `names`
/// is longest-first, so the first hit IS the longest match.
fn match_name(names: &[&str], bytes: &[u8], name_end: usize, cursor: usize) -> Option<usize> {
    for name in names {
        if name_end >= name.len() {
            let start = name_end - name.len();
            if start >= cursor && bytes[start..name_end].eq_ignore_ascii_case(name.as_bytes()) {
                return Some(start);
            }
        }
    }
    None
}

/// Mask the values of the shared and extended credential connection parameters:
/// one pass over the live chain's combined, case-insensitive anchor grammar — `query` selects
/// the URI query `[?&]` anchor
/// (the `uri_query_creds` rule, the SHARED six names; the
/// `uri_query_creds_extended` rule, the EXTENDED key set), `lookbehind`
/// the libpq keyword anchor (the `libpq_conninfo_creds` rule); the
/// default chain selects everything, which is the combined leftmost-first
/// pass, never two sequential substitutions (a value's `***` splice must
/// not become a new anchor for the other arm in the same round).
///
/// Name and delimiter are kept verbatim — the masked form still names
/// which setting carried the credential — and the value is replaced with
/// `***`. `[ \t]*` may surround the `=` (PostgreSQL's own conninfo
/// grammar tolerates `password = 'x'`; horizontal whitespace only, so an
/// arm never crosses a line). The value is a libpq single-quoted string
/// (`\'`/`\\` escapes and SQL's `''` doubling), a double-quoted string
/// (same escapes with `"`/`""`), or an unquoted token running to
/// whitespace or `&` —
/// deliberately NOT stopping at `@` (a password may legally contain an
/// unencoded `@`, so stopping there would leave the tail riding after the
/// `***`). An empty value is
/// not a mask (the unquoted alternative needs at least one char; quoted
/// values may be empty).
///
/// The quoted walk mirrors the grammar's `'(?:[^'\\]|\\.|'')*'` parse
/// exactly, including its backtracking: the grammar's ONLY choice point is
/// the doubled quote (take it as an escape, or stop and close), so a run of
/// quotes is consumed pairwise and, when the text then ends with no closing
/// quote, the last pair taken is revoked — its first quote closes the value.
/// Greedy-with-backtracking is therefore a single forward walk with one
/// saved position, never a rescan.
///
/// Anchoring is `=`-driven, not delimiter-driven: every match contains
/// exactly one `name=`, so the scan iterates `=` positions (memchr) and
/// reads the parameter name off the chars before it — this covers every
/// selected anchor grammar in one left-to-right pass, the live regex's
/// own scan order. A candidate fires when (a) the chars before the `=`
/// equal one of that anchor's names case-insensitively (longest first,
/// the leftmost-start preference the suffix overlaps
/// `password`/`sslpassword` — and, extended, `key`/`api_key`/
/// `access_key`, `token`/`sas_token` — need), (b) the anchor
/// immediately before the name is selected: `?`/`&` under the query
/// anchor, a non-`[A-Za-z0-9_]` char (or start of text) under the
/// lookbehind anchor, and (c) a value follows. When both anchors are
/// selected the query anchor is tried first per `=` (the leftmost-start
/// order the combined regex's alternation spells), the lookbehind only
/// if it does not fire; a failed longest match is never retried on a
/// shorter suffix name, whose anchor position would sit on a word char
/// inside the longer name and fail either anchor's check anyway.
/// Matches never overlap:
/// the cursor jumps past each consumed value, and a later name's anchor
/// cannot reach back into a consumed value (a value ends only at
/// whitespace, `&`, or a closing quote — every one of which is a valid,
/// non-word anchor position for a FOLLOWING name, never a straddling
/// one). Linear in the input, the contract every pass here owes the
/// scrub API: each `=` costs O(longest name) plus its own value walk.
fn mask_conninfo_creds_edits(
    text: &str,
    query: QueryNames,
    lookbehind: bool,
) -> Vec<(usize, usize)> {
    debug_assert!(query != QueryNames::None || lookbehind);
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for eq in memchr_iter(b'=', bytes) {
        if eq < cursor {
            continue; // inside a previous value (values may hold =)
        }
        // (a) The parameter name ending before the `=`, longest first (the
        // `eq >= name.len()` guard: the text can open with `pwd=` before
        // any longer name could fit), per anchor: the query anchor's
        // list (the extended set when the extended rule selected it, a
        // superset of the shared six), then the lookbehind's (always
        // the shared six — libpq has no ops-param extension). `[ \t]*`
        // before the `=` is skipped first (libpq's `password = 'x'`).
        let name_end = skip_hspace_back(bytes, eq, cursor);
        let mut name_start = None;
        if query != QueryNames::None {
            let names: &[&str] = match query {
                QueryNames::Extended | QueryNames::BareExtended => &EXTENDED_PARAM_NAMES,
                QueryNames::Shared | QueryNames::None => &PARAM_NAMES,
            };
            name_start = match_name(names, bytes, name_end, cursor);
            if let Some(start) = name_start {
                let anchored = (query == QueryNames::BareExtended && start == 0)
                    || (start > 0 && matches!(&bytes[start - 1], b'?' | b'&'));
                if !anchored {
                    name_start = None;
                }
            }
        }
        if name_start.is_none() && lookbehind {
            name_start = match_name(&PARAM_NAMES, bytes, name_end, cursor);
            if let Some(start) = name_start {
                let anchored = if start == 0 {
                    true // no preceding char: the lookbehind succeeds
                } else {
                    let mut prev = start - 1;
                    while !text.is_char_boundary(prev) {
                        prev -= 1;
                    }
                    !text[prev..]
                        .chars()
                        .next()
                        .is_some_and(is_conninfo_word_byte)
                };
                if !anchored {
                    name_start = None;
                }
            }
        }
        let Some(_) = name_start else {
            continue;
        };
        // (c) The value, after the `[ \t]*` that may follow the `=`.
        let value_start = skip_hspace(bytes, eq + 1);
        let end = match conninfo_credential_value(text, value_start) {
            CredentialValue::Absent => continue,
            CredentialValue::Mask(end) => {
                edits.push((value_start, end));
                end
            }
            CredentialValue::Preserve(end) => end,
        };
        cursor = end;
    }
    edits
}

/// One conninfo/query credential value's outcome.
enum CredentialValue {
    /// Replace `[value_start, end)` with `***` and resume at `end`.
    Mask(usize),
    /// The value is already the redacted form (a composed correlation token):
    /// keep it and resume at `end`.
    Preserve(usize),
    /// No value follows the `=`, so there is nothing to mask.
    Absent,
}

/// Resolve the credential value at `value_start`: the libpq quoted legs
/// (whose whole interior may be a preserved correlation token), or the
/// unquoted token to whitespace/`&`.
///
/// The unquoted class is unchanged for real plaintext, so `key=x;token=y`
/// still masks whole. The two composed forms are the exception, because the
/// class would swallow the punctuation a repr or a comma-delimited record puts
/// after them and re-emit a different value on the next round: an already
/// masked `***` keeps its canonical suffix through an equal edit (which also
/// keeps `?password=***`'s fresh-object contract), and a correlation token is
/// preserved whole.
fn conninfo_credential_value(text: &str, value_start: usize) -> CredentialValue {
    let bytes = text.as_bytes();
    let quoted_end = match bytes.get(value_start) {
        Some(b'\'' | b'"') => quoted_value_end(bytes, value_start),
        _ => None,
    };
    if let Some(end) = quoted_end {
        let mut tail_end = end;
        while let Some(c) = text[tail_end..].chars().next() {
            if is_python_space(c) || c == '&' {
                break;
            }
            tail_end += c.len_utf8();
        }
        if tail_end > end && !is_canonical_value_suffix(&bytes[end..tail_end]) {
            return CredentialValue::Mask(tail_end);
        }
        if end >= value_start + 2
            && secret_impl::is_secret_correlation_token(&text[value_start + 1..end - 1])
        {
            return CredentialValue::Preserve(end);
        }
        return CredentialValue::Mask(end);
    }
    let mut end = value_start;
    while let Some(c) = text[end..].chars().next() {
        if is_python_space(c) || c == '&' {
            break;
        }
        end += c.len_utf8();
    }
    if end == value_start {
        return CredentialValue::Absent;
    }
    let run = &text[value_start..end];
    if let Some(rest) = run.strip_prefix("***") {
        return if is_canonical_value_suffix(rest.as_bytes()) {
            CredentialValue::Mask(value_start + 3)
        } else {
            CredentialValue::Mask(end)
        };
    }
    if let Some(token_end) = secret_impl::secret_correlation_token_end_at(text, value_start)
        && token_end <= end
        && is_canonical_value_suffix(&bytes[token_end..end])
    {
        return CredentialValue::Preserve(end);
    }
    CredentialValue::Mask(end)
}

fn mask_conninfo_creds(text: &str, query: QueryNames, lookbehind: bool) -> Cow<'_, str> {
    splice_edits(
        text,
        &mask_conninfo_creds_edits(text, query, lookbehind),
        "***",
    )
}

/// The end of a quoted value opening at `open` (the quote byte), or
/// `None` when no closing quote can be parsed. Mirrors the grammar's
/// `'(?:[^'\\]|\\.|'')*'` parse (and its `"` twin) exactly: the doubled
/// quote is the grammar's only choice point, so quotes are consumed in
/// pairs and, when the value runs out without a closing quote, the last
/// pair taken is revoked and its first quote closes the value.
fn quoted_value_end(bytes: &[u8], open: usize) -> Option<usize> {
    let quote = bytes[open];
    let mut i = open + 1;
    let mut last_pair = None;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            // An unpairable escape (`\` before a real newline, `\.`'s own
            // refusal) ends the alternative; fall through to the revoke.
            if i + 1 < bytes.len() && bytes[i + 1] != b'\n' {
                i += 2;
                continue;
            }
            break;
        }
        if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                last_pair = Some(i);
                i += 2;
                continue;
            }
            return Some(i + 1);
        }
        i += 1;
    }
    last_pair.map(|pair| pair + 1)
}

/// Splice one pass's sorted, non-overlapping byte spans, replacing each
/// with `replacement`: the single splice every rule pass performs, so each
/// pass's scanner only has to report the spans it redacts.
fn splice_edits<'a>(text: &'a str, edits: &[(usize, usize)], replacement: &str) -> Cow<'a, str> {
    if edits.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for &(start, end) in edits {
        debug_assert!(
            start >= cursor && start <= end && end <= text.len(),
            "edits must be in-bounds, valid, sorted, and non-overlapping"
        );
        out.push_str(&text[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    Cow::Owned(out)
}

/// Run one pass over the chain's current text, keeping the owned result.
fn run_pass(owned: &mut Option<String>, text: &str, pass: fn(&str) -> Cow<'_, str>) {
    let src: &str = owned.as_deref().unwrap_or(text);
    if let Cow::Owned(out) = pass(src) {
        *owned = Some(out);
    }
}

/// The most whole-chain rounds one [`scrub_log_text`] call may run. Each
/// round is one complete chain over the current text, so a firing input is
/// bounded to this many chains' worth of work; the deepest documented
/// cross-rule interaction needs two value-changing rounds
/// (`x://u:p&pwd='a'/b&x@h`, pinned in the tests below), and the fast-path
/// lane needs one.
const MAX_SCRUB_ROUNDS: usize = 32;

/// The fail-closed output when [`MAX_SCRUB_ROUNDS`] is exhausted while the
/// value is still changing: an unstable, partly redacted string never
/// leaves the call, and `***` is itself a fixed point under every rule.
const FAIL_CLOSED_SCRUB: &str = "***";

/// Scrub `text` under `rules` to its bounded fixed point: one call returns
/// the stable value, so callers never reapply the scrub and never see an
/// intermediate redaction.
///
/// One round is `scrub_log_text_once`, the canonical chain (no pass
/// rescans another's output). A round's replacements can arm a later
/// round's anchor (a param mask deleting the `/` that capped a userinfo
/// password run is the documented case), so the whole chain repeats until a
/// round leaves the value unchanged, capped at `MAX_SCRUB_ROUNDS` rounds.
/// A value still changing at the cap fails closed to `***`.
///
/// Identity-return contract: the original object comes back exactly when no
/// rule fired in any round. A firing round keeps the result owned even when
/// its replacement is value-equal, so a `***` fixed point returns a fresh,
/// equal string.
pub fn scrub_log_text(text: &str, rules: RuleSet) -> Cow<'_, str> {
    // `URI_USERINFO` and `URI_USERINFO_FULL` alone (or together, since the
    // widest mode subsumes the password-only mode) are proven one-round value
    // fixed points: the password mask re-matches its own `***` password to
    // itself, and the full-userinfo mask re-matches the `***` userinfo it
    // splices (its `scheme_start`/authority scan removes no `://` anchor and
    // arms no new one, and the `***` carries no `@`, `:`, or escaped `DETAIL:`
    // marker to change the scan's verdict). The fast path is intentionally
    // limited to those two modes; `URI_USERINFO_PASSWORDLESS` and every other
    // single rule stay on the bounded loop (for example, a conninfo mask can
    // delete a `/` that capped a userinfo password run, arming it next round).
    const URI_USERINFO_BOTH: RuleSet =
        RuleSet(RuleSet::URI_USERINFO.0 | RuleSet::URI_USERINFO_FULL.0);
    if matches!(
        rules,
        RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL | URI_USERINFO_BOTH
    ) {
        return scrub_log_text_once(text, rules);
    }
    scrub_log_text_bounded(text, rules, MAX_SCRUB_ROUNDS)
}

/// Scrub `text` under an input cap and a fail-closed overflow policy.
///
/// The additive, fallible sibling of [`scrub_log_text`] for callers that
/// bound the text they accept: `max_input_chars` caps Unicode scalar values
/// and `limit_policy` decides what a text past the cap answers. `None` for
/// `max_input_chars` is exactly [`scrub_log_text`], the unbounded default.
///
/// The cap is enforced before the rule chain runs, so a selection that would
/// have matched nothing (`rules=[]`, the identity lane) still refuses an
/// oversized text rather than echoing it back. Past the cap under
/// [`LimitPolicy::Redact`] the answer is the policy's own replacement, owned
/// and never borrowed from the argument: no rule examined that text, so the
/// identity-return contract cannot claim it.
pub fn scrub_log_text_with_limit<'a>(
    text: &'a str,
    rules: RuleSet,
    max_input_chars: Option<usize>,
    limit_policy: &LimitPolicy,
) -> Result<Cow<'a, str>, RedactorError> {
    limit_impl::scrub_with_limit(text, max_input_chars, limit_policy, |text| {
        scrub_log_text(text, rules)
    })
}

/// Run whole-chain rounds until the value stops changing, at most
/// `round_limit` of them, and fail closed to [`FAIL_CLOSED_SCRUB`] if the
/// value is still changing when the budget runs out. The limit is a
/// parameter — [`scrub_log_text`] passes [`MAX_SCRUB_ROUNDS`] — so the
/// fail-closed path is directly testable without a pathological fixture.
fn scrub_log_text_bounded<'a>(text: &'a str, rules: RuleSet, round_limit: usize) -> Cow<'a, str> {
    let mut current: Cow<'a, str> = Cow::Borrowed(text);
    for _ in 0..round_limit {
        match scrub_log_text_once(current.as_ref(), rules) {
            // The round left the text alone: the current value is the fixed
            // point, borrowed on round one and owned after a firing round.
            Cow::Borrowed(_) => return current,
            Cow::Owned(next) => {
                // Compare by value, never by `Cow` variant: an equal `***`
                // replacement is a fixed point, and a same-length edit is not.
                if next == current.as_ref() {
                    return Cow::Owned(next);
                }
                current = Cow::Owned(next);
            }
        }
    }
    Cow::Owned(FAIL_CLOSED_SCRUB.to_owned())
}

/// One whole-chain round, in canonical order (caller selection order is
/// irrelevant): the userinfo mask (`uri_userinfo_full`'s widest mode when
/// selected, since it subsumes `uri_userinfo` and `uri_userinfo_passwordless`,
/// or the fused `uri_userinfo` + `uri_userinfo_passwordless` union when both
/// are selected), the DETAIL rule's two passes, then the protocol rules
/// (the auth-header family, where `auth_headers_strict` subsumes
/// `auth_headers_extended` and pairs with `auth_headers`' legacy complement
/// outside strict-owned frames while `bare_bearer` and `bare_bearer_strict`
/// stay independent overlap-union lanes, before `cookie_headers`,
/// `api_key_headers`, `oauth_tokens`, and `jwt_tokens`, so an
/// `Authorization: Bearer <jwt>` keeps its header and scheme and masks whole,
/// `Cookie: sid=1; x-api-key=secret` masks whole before `api_key_headers`
/// runs, and `oauth_tokens` runs before the conninfo/signature passes whose
/// anchors it would otherwise compete with),
/// the signature rule, the combined conninfo pass, and LAST the unified
/// secret-token pass (the `secret_impl` high-precision grammars plus, when
/// selected, the fused truncated-PEM lane in one scan over the union). Each
/// pass runs over the current text and no pass rescans another's output. A
/// pass that fires moves the chain onto its owned output; a pass that does
/// not fire returns the borrow, and the chain stays where it was. The result
/// is borrowed (the identity lane) exactly when no rule fired in this round.
///
/// One round is not a value fixed point: a round's replacements can arm a
/// later round's anchor, which is why the public [`scrub_log_text`] runs
/// bounded rounds over this function.
fn scrub_log_text_once(text: &str, rules: RuleSet) -> Cow<'_, str> {
    let FusedLanes {
        userinfo,
        pg_detail_lines,
        auth,
        cookie_headers,
        api_key_headers,
        oauth_tokens,
        jwt_tokens,
        presigned_url_sigs,
        query,
        libpq_conninfo_creds,
        secret_rules,
    } = rules.fused_lanes();
    let mut owned: Option<String> = None;
    // One userinfo pass, widest mode winning: the full mask subsumes both
    // sibling modes, so selecting it cannot mask the same authority twice and
    // the modes cannot disagree about which text is userinfo. Without it, the
    // password and passwordless scanners share one fused pass when both are
    // selected (independent scans, overlap union, one splice).
    match userinfo {
        UserinfoLane::Full { .. } => run_pass(&mut owned, text, mask_uri_userinfo_full),
        UserinfoLane::PasswordAndPasswordless => {
            run_pass(&mut owned, text, mask_uri_userinfo_with_passwordless);
        }
        UserinfoLane::PasswordOnly => run_pass(&mut owned, text, mask_uri_userinfo),
        UserinfoLane::PasswordlessOnly => {
            run_pass(&mut owned, text, mask_uri_userinfo_passwordless);
        }
        UserinfoLane::None => {}
    }
    if pg_detail_lines {
        run_pass(&mut owned, text, drop_detail_lines);
        run_pass(&mut owned, text, drop_detail_escaped);
    }
    // One auth-header pass: the resolved header lane (strict subsuming
    // extended, with the legacy complement when paired with `auth_headers`)
    // and the independent bare-Bearer lanes union their value spans before the
    // single splice.
    if auth.any() {
        let src: &str = owned.as_deref().unwrap_or(text);
        if let Cow::Owned(out) = mask_auth_lanes(src, auth) {
            owned = Some(out);
        }
    }
    if cookie_headers {
        run_pass(&mut owned, text, mask_cookie_headers);
    }
    // `api_key_headers` is its own pass at this slot, never an auth-family
    // lane: a cookie value masks whole first, and a `Cookie: sid=1;
    // x-api-key=secret` line therefore never gets rescanned inside the family
    // union.
    if api_key_headers {
        let src: &str = owned.as_deref().unwrap_or(text);
        let api_key_anchors = auth.anchors;
        if let Cow::Owned(out) = mask_api_key_headers(src, api_key_anchors) {
            owned = Some(out);
        }
    }
    if oauth_tokens {
        let src: &str = owned.as_deref().unwrap_or(text);
        if let Cow::Owned(out) = mask_oauth_tokens(src, auth.anchors) {
            owned = Some(out);
        }
    }
    if jwt_tokens {
        run_pass(&mut owned, text, mask_jwt_tokens);
    }
    if presigned_url_sigs {
        run_pass(&mut owned, text, mask_presigned_url_sigs);
    }
    if query != QueryNames::None || libpq_conninfo_creds {
        let src: &str = owned.as_deref().unwrap_or(text);
        if let Cow::Owned(out) = mask_conninfo_creds(src, query, libpq_conninfo_creds) {
            owned = Some(out);
        }
    }
    if secret_rules != crate::secret_impl::SecretRules::EMPTY {
        // ONE scan over the union, so a `secret_tokens` + `pem_key_truncated`
        // selection cannot re-walk the text twice.
        let src: &str = owned.as_deref().unwrap_or(text);
        if let Cow::Owned(out) = crate::secret_impl::mask_secret_tokens(src, secret_rules) {
            owned = Some(out);
        }
    }
    owned.map_or(Cow::Borrowed(text), Cow::Owned)
}

/// One log rule by identity: the per-rule view of [`RuleSet`]. The chain
/// folds a selection of these into one ordered pass sequence, and a
/// `CompiledRedactor` `builtin` rule names one of them to get the byte
/// spans it would redact. [`ALL`](Self::ALL) is index-aligned with
/// [`LOG_RULES_ALL_NAMES`], so a name parse and the error message's
/// accepted set cannot drift.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogRule {
    UriUserinfo,
    PgDetailLines,
    AuthHeaders,
    CookieHeaders,
    OauthTokens,
    JwtTokens,
    PresignedUrlSigs,
    UriQueryCreds,
    UriQueryCredsExtended,
    LibpqConninfoCreds,
    SecretTokens,
    PemKeyTruncated,
    UriUserinfoFull,
    BareBearer,
    UriQueryCredsBare,
    AuthHeadersExtended,
    UriUserinfoPasswordless,
    AuthHeadersStrict,
    BareBearerStrict,
    ApiKeyHeaders,
}

impl LogRule {
    /// Every rule, in name order: the index-aligned twin of
    /// [`LOG_RULES_ALL_NAMES`], so a name parse cannot drift from the
    /// published tuple. Exposed as `&[LogRule]` rather than a fixed-size array
    /// so extending the rule set is not a breaking Rust change.
    pub const ALL: &[LogRule] = &[
        LogRule::UriUserinfo,
        LogRule::PgDetailLines,
        LogRule::AuthHeaders,
        LogRule::CookieHeaders,
        LogRule::OauthTokens,
        LogRule::JwtTokens,
        LogRule::PresignedUrlSigs,
        LogRule::UriQueryCreds,
        LogRule::UriQueryCredsExtended,
        LogRule::LibpqConninfoCreds,
        LogRule::SecretTokens,
        LogRule::PemKeyTruncated,
        LogRule::UriUserinfoFull,
        LogRule::BareBearer,
        LogRule::UriQueryCredsBare,
        LogRule::AuthHeadersExtended,
        LogRule::UriUserinfoPasswordless,
        LogRule::AuthHeadersStrict,
        LogRule::BareBearerStrict,
        LogRule::ApiKeyHeaders,
    ];

    /// The rule one of [`LOG_RULES_ALL_NAMES`] names.
    pub fn from_name(name: &str) -> Option<Self> {
        LOG_RULES_ALL_NAMES
            .iter()
            .position(|known| *known == name)
            .map(|index| Self::ALL[index])
    }

    /// The input byte spans this rule alone redacts, ordered by start. One
    /// rule's selection is one [`RuleSet`], so the single-rule and preset
    /// span paths share the fused scanner in `RuleSet::spans`.
    /// `pg_detail_lines` still reports both of its segmenters' deletions
    /// against the input; the fused merge keeps them start-ordered and drops
    /// exact duplicates, and a caller resolving overlaps unions what remains.
    pub fn spans(self, text: &str) -> Vec<(usize, usize)> {
        RuleSet::from_rule(self).spans(text)
    }
}

/// [`crate::secret_impl::scan_secrets`]'s spans as plain byte ranges.
fn secret_spans(text: &str, rules: crate::secret_impl::SecretRules) -> Vec<(usize, usize)> {
    crate::secret_impl::scan_secrets(text, rules)
        .into_iter()
        .map(|span| (span.start, span.end))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrub(text: &str, rules: RuleSet) -> String {
        scrub_log_text(text, rules).into_owned()
    }

    fn all_anchors() -> PreservedAnchors {
        PreservedAnchors {
            cookie: true,
            oauth: true,
            api_key: true,
            auth_strict: true,
            auth_extended: true,
            auth_legacy: false,
        }
    }

    fn assert_fixed_point(text: &str, rules: RuleSet, want: &str) {
        assert_eq!(scrub(text, rules), want, "{rules:?} on {text:?}");
        assert_eq!(
            scrub(want, rules),
            want,
            "two-call fixed point failed for {rules:?} on {text:?}"
        );
        assert_eq!(
            scrub_log_text_once(want, rules).as_ref(),
            want,
            "one-round fixed point failed for {rules:?} on {text:?}"
        );
    }

    fn assert_unchanged(text: &str, rules: RuleSet) {
        assert_eq!(scrub(text, rules), text, "{rules:?} on {text:?}");
        let once = scrub_log_text_once(text, rules);
        assert_eq!(once.as_ref(), text, "{rules:?} on {text:?}");
        assert!(
            matches!(once, Cow::Borrowed(_)),
            "{rules:?} on {text:?} must stay borrowed"
        );
    }

    #[test]
    fn active_owner_anchor_handoffs_are_coverage_complete() {
        for (text, want) in [
            (
                "x-api-key: access_token=secret123",
                "x-api-key: access_token=***",
            ),
            ("x-api-key: access_token=prefix secret123", "x-api-key: ***"),
            ("x-api-key: refresh_token=tok1 tok2", "x-api-key: ***"),
            (
                "x-api-key: access_token: prefix secret123",
                "x-api-key: ***",
            ),
            ("x-api-key: access_token=\"tok1 secret2\"", "x-api-key: ***"),
            ("x-api-key: access_token=\"tok1\" secret2", "x-api-key: ***"),
            (
                "x-api-key: access_token=\\\"tok1\\\" secret2",
                "x-api-key: ***",
            ),
            ("x-api-key: access_token=tok1, k2", "x-api-key: ***"),
            ("x-api-key: access_token=tok1,k2", "x-api-key: ***"),
            ("x-api-key: access_token=tok1;secret2", "x-api-key: ***"),
            ("x-api-key: access_token=tok1\"secret2", "x-api-key: ***"),
            ("x-api-key: access_token=, secret123", "x-api-key: ***"),
            (
                "x-api-key: k1, access_token=prefix secret123",
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1 access_token=prefix secret123",
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1|access_token=prefix secret123",
                "x-api-key: ***",
            ),
            (
                "x-api-key: access_token=t1 refresh_token=t2 secret3",
                "x-api-key: ***",
            ),
            (
                "x-api-key: access_token=t1 refresh_token=t2 request failed",
                "x-api-key: ***",
            ),
            (
                "x-api-key: access_token=t1;refresh_token=t2 secret3",
                "x-api-key: ***",
            ),
            ("x-api-key: access_token=tok&secret2", "x-api-key: ***"),
            (
                "x-api-key: access_token=tok&status=200",
                "x-api-key: access_token=***&status=200",
            ),
            (
                "x-api-key: access_token=tok&refresh_token=tok2",
                "x-api-key: access_token=***&refresh_token=***",
            ),
            (
                "x_api_key=access_token=tok&next=1",
                "x_api_key=access_token=***&next=1",
            ),
            (
                "x-api-key: access_token=\"secret123\"",
                "x-api-key: access_token=\"***\"",
            ),
            (
                "x-api-key: access_token=secret123 status=200",
                "x-api-key: access_token=*** status=200",
            ),
            (
                "x-api-key: access_token=secret123, status=200",
                "x-api-key: access_token=***, status=200",
            ),
            (
                "x-api-key: access_token=t1 refresh_token=t2",
                "x-api-key: access_token=*** refresh_token=***",
            ),
            (
                "x-api-key: access_token=t1 Cookie: sid=secret2",
                "x-api-key: access_token=*** Cookie: ***",
            ),
            (
                "{\"msg\": \"x-api-key: access_token=secret123\", \"next\": \"safe\"}",
                "{\"msg\": \"x-api-key: access_token=***\", \"next\": \"safe\"}",
            ),
            (
                "Authorization: opaque_tok&next=1",
                "Authorization: ***&next=1",
            ),
            ("Authorization: CustomScheme abc&", "Authorization: ***&"),
            (
                "Authorization: access_token=prefix secret123",
                "Authorization: ***",
            ),
            (
                "Authorization: access_token: prefix secret123",
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer access_token=prefix secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer access_token=prefix",
                "Authorization: Bearer access_token=***",
            ),
            (
                "Authorization: CustomScheme access_token=prefix secret123",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme access_token=secret",
                "Authorization: *** access_token=***",
            ),
            (
                "Authorization: opaque_tok|access_token=tok1 tok2",
                "Authorization: ***",
            ),
            (
                "Authorization: opaque_tok|access_token=tok",
                "Authorization: ***|access_token=***",
            ),
            ("x-api-key: Cookie: \"sid=tok1\" secret2", "x-api-key: ***"),
            (
                "Authorization: Cookie: \"sid=tok1\" secret2",
                "Authorization: ***",
            ),
            ("x-api-key: Cookie: \"sid=tok1\", k2", "x-api-key: ***"),
            (
                "Authorization: Cookie: \\\"sid=tok1\\\" secret2",
                "Authorization: ***",
            ),
            (
                "x-api-key: Cookie: \"sid=a\" access_token=b c",
                "x-api-key: ***",
            ),
            (
                "x-api-key: Cookie: \"sid=tok1\"",
                "x-api-key: Cookie: \"***\"",
            ),
            (
                "Authorization: Cookie: \"sid=tok1\" status=200",
                "Authorization: Cookie: \"***\" status=200",
            ),
            (
                "x-api-key: Cookie: \"sid=a\" access_token=b",
                "x-api-key: Cookie: \"***\" access_token=***",
            ),
            ("x-api-key: Cookie: sid=secret123", "x-api-key: Cookie: ***"),
            (
                "x-api-key: Authorization: Custom secret123",
                "x-api-key: Authorization: ***",
            ),
            (
                "Authorization: x-api-key: secret123",
                "Authorization: x-api-key: ***",
            ),
            (
                "Authorization: Cookie: sid=secret123",
                "Authorization: Cookie: ***",
            ),
        ] {
            assert_fixed_point(text, RuleSet::ALL, want);
            assert!(!scrub(text, RuleSet::ALL).contains("secret"));
        }
    }

    #[test]
    fn active_owner_gating_follows_the_rule_matrix() {
        let cases: &[(&[&str], &str, &str)] = &[
            (
                &["api_key_headers"],
                "x-api-key: Authorization: Custom secret123",
                "x-api-key: ***",
            ),
            (
                &[
                    "api_key_headers",
                    "oauth_tokens",
                    "auth_headers",
                    "auth_headers_extended",
                ],
                "x-api-key: Authorization: Bearer secret123",
                "x-api-key: ***",
            ),
            (
                &["api_key_headers", "cookie_headers"],
                "x-api-key: Cookie: sid=secret123",
                "x-api-key: Cookie: ***",
            ),
            (
                &["api_key_headers", "auth_headers_strict"],
                "x-api-key: Authorization: Bearer secret123",
                "x-api-key: Authorization: Bearer ***",
            ),
            (
                &["auth_headers_strict"],
                "x-api-key: Cookie: sid=secret123",
                "x-api-key: Cookie: sid=secret123",
            ),
            (
                &["auth_headers_strict"],
                "Authorization: Cookie: sid=secret123",
                "Authorization: ***",
            ),
            (
                &["auth_headers_strict"],
                "Authorization: Authorization: Bearer tok",
                "Authorization: Authorization: Bearer ***",
            ),
            (
                &["auth_headers_strict", "cookie_headers"],
                "Authorization: Cookie: sid=secret123",
                "Authorization: Cookie: ***",
            ),
        ];
        for &(names, text, want) in cases {
            let rules = names.iter().fold(RuleSet::EMPTY, |acc, &name| {
                acc | RuleSet::from_name(name).expect("known rule name")
            });
            assert_fixed_point(text, rules, want);
        }
        assert_fixed_point(
            "x-api-key: k1, x-api-key: k2",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***, x-api-key: ***",
        );
        assert_fixed_point(
            "x-api-key: access_token=secret123",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        );
        // Every API-key, OAuth, and Authorization spelling gates the same way
        // under standalone and paired rule selections.
        for name in API_KEY_HEADER_NAMES {
            assert_fixed_point(
                &format!("{name}: secret123"),
                RuleSet::API_KEY_HEADERS,
                &format!("{name}: ***"),
            );
            assert_fixed_point(
                &format!("Authorization: {name}: secret123"),
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            );
            assert_fixed_point(
                &format!("Authorization: {name}: secret123"),
                RuleSet::AUTH_HEADERS_STRICT | RuleSet::API_KEY_HEADERS,
                &format!("Authorization: {name}: ***"),
            );
        }
        for name in OAUTH_KEY_NAMES {
            assert_fixed_point(
                &format!("Authorization: {name}=secret"),
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            );
            assert_fixed_point(
                &format!("Authorization: {name}=secret"),
                RuleSet::AUTH_HEADERS_STRICT | RuleSet::OAUTH_TOKENS,
                &format!("Authorization: {name}=***"),
            );
        }
        for name in AUTH_HEADER_NAMES {
            assert_fixed_point(
                &format!("{name}: secret123"),
                RuleSet::AUTH_HEADERS_STRICT,
                &format!("{name}: ***"),
            );
            assert_fixed_point(
                &format!("x-api-key: {name}: secret123"),
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            );
            assert_fixed_point(
                &format!("x-api-key: {name}: secret123"),
                RuleSet::API_KEY_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
                &format!("x-api-key: {name}: ***"),
            );
        }
    }

    #[test]
    fn non_strict_default_preserves_prose_after_complete_anchors() {
        for (text, want) in [
            (
                "Authorization: Bearer access_token=tok db connection dropped",
                "Authorization: Bearer *** db connection dropped",
            ),
            (
                "Authorization: Bearer x-api-key:tok request failed",
                "Authorization: Bearer *** request failed",
            ),
            (
                "Authorization: Bearer access_token=tok",
                "Authorization: Bearer access_token=***",
            ),
            (
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
        ] {
            assert_fixed_point(text, RuleSet::DEFAULT, want);
        }
    }

    #[test]
    fn anchor_scan_memo_subsumes_interval_and_failed_chain_floods() {
        let flood = format!("x-api-key: {}{} secret", "access_token=a|".repeat(64), "");
        assert_eq!(
            scrub(&flood, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
            "x-api-key: ***"
        );
        let nested = format!("x-api-key: {}{}", "access_token=".repeat(64), "tok");
        assert_eq!(
            scrub(&nested, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
            "x-api-key: access_token=***"
        );
        let chain = format!("x-api-key: {}{} secret", "access_token=t;".repeat(64), "");
        assert_eq!(
            scrub(&chain, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
            "x-api-key: ***"
        );
        let cookie_chain = format!("x-api-key: {}{}secret", "Cookie: \"sid=a\" ".repeat(32), "");
        assert_eq!(
            scrub(
                &cookie_chain,
                RuleSet::API_KEY_HEADERS | RuleSet::COOKIE_HEADERS
            ),
            "x-api-key: ***"
        );
        let structural_chain = format!(
            "x-api-key: {}{} secret",
            "access_token=\"a\"}".repeat(400),
            ""
        );
        assert_eq!(
            scrub(
                &structural_chain,
                RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS
            ),
            "x-api-key: ***"
        );
        let quote_chain = format!("x-api-key: {}secret", "access_token=a\"&".repeat(400));
        assert_eq!(
            scrub(
                &quote_chain,
                RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS
            ),
            "x-api-key: ***"
        );
        let mut memo = AnchorScanMemo::default();
        let anchors = PreservedAnchors {
            oauth: true,
            ..PreservedAnchors::default()
        };
        let text = "x-api-key: access_token=a|access_token=b| secret";
        let second_pos = text[12..].find("access_token").expect("second anchor") + 12;
        let first = classify_anchor_at(text, 11).expect("oauth anchor");
        assert!(!is_delegable_anchor_at(
            text, first, anchors, false, &mut memo
        ));
        let second = classify_anchor_at(text, second_pos).expect("second oauth anchor");
        assert!(!is_delegable_anchor_at(
            text, second, anchors, false, &mut memo
        ));
        assert_eq!(memo.last_anchor.map(|entry| entry.0), Some(second_pos));
    }

    #[test]
    fn two_hop_failures_memoize_the_second_anchor() {
        let text = "access_token=t;refresh_token=u secret";
        let second_pos = text.find("refresh_token").expect("second anchor");
        let first = classify_anchor_at(text, 0).expect("first OAuth anchor");
        let anchors = PreservedAnchors {
            oauth: true,
            ..PreservedAnchors::default()
        };
        let mut memo = AnchorScanMemo::default();

        assert!(!is_delegable_anchor_at(
            text, first, anchors, false, &mut memo
        ));
        assert_eq!(
            memo.anchor_verdicts
                .get(&(second_pos, anchors.cache_key(false))),
            Some(&false),
            "a failing two-hop chain must cache its second anchor"
        );
    }

    #[test]
    fn ordinary_quoted_legacy_auth_value_does_not_populate_empty_chain_memo() {
        // Scope: asserts the legacy nested-empty-header walk memo stays empty
        // for ordinary single-anchor values. Zero heap allocation is proved
        // separately through the public entry point by
        // tests/redaction_alloc_scaling.rs.
        for text in [
            r#"Authorization: Bearer "secret""#,
            "Authorization: Bearer 'secret'",
            r#"Authorization: Bearer \"secret\""#,
            "Authorization: Bearer Token secret",
            r#"Authorization: Bearer "Token secret""#,
        ] {
            let value_start = text.find("Bearer ").expect("scheme") + "Bearer ".len();
            let mut memo = AnchorScanMemo::default();
            let span = legacy_auth_value_span(
                text,
                value_start,
                false,
                false,
                PreservedAnchors::default(),
                &mut memo,
            );
            assert!(span.is_some(), "expected legacy span for {text:?}");
            assert!(
                memo.legacy_empty_chain.is_empty(),
                "ordinary single-anchor value {text:?} must not populate legacy_empty_chain"
            );
        }
    }

    #[test]
    fn nested_empty_bearer_header_chain_populates_the_walk_memo() {
        let text = "'Authorization: Bearer 'Authorization: Bearer ";
        let value_start = text.find("Bearer ").expect("scheme") + "Bearer ".len();
        let mut memo = AnchorScanMemo::default();

        assert!(legacy_quoted_content_is_empty_header_chain(
            text,
            value_start,
            &mut memo
        ));
        assert!(
            !memo.legacy_empty_chain.is_empty(),
            "a traversed nested empty-header chain must populate the walk memo"
        );
    }

    #[test]
    fn the_input_limit_sibling_bounds_the_identity_lane_and_answers_owned() {
        let text = "a://u:pw@h";
        let policy = LimitPolicy::Redact("***".to_owned());
        // Unbounded is the existing function, bit for bit.
        assert_eq!(
            scrub_log_text_with_limit(text, RuleSet::DEFAULT, None, &LimitPolicy::Throw)
                .expect("unbounded"),
            scrub_log_text(text, RuleSet::DEFAULT)
        );
        // The cap is enforced before the chain, so the identity lane (an empty
        // selection) refuses rather than echoing the text back.
        let error = scrub_log_text_with_limit(text, RuleSet::EMPTY, Some(4), &LimitPolicy::Throw)
            .expect_err("over the cap");
        assert_eq!(
            error.kind(),
            crate::redactor_error::RedactorErrorKind::InputLimitExceeded
        );
        assert_eq!(
            scrub_log_text_with_limit(text, RuleSet::EMPTY, Some(text.chars().count()), &policy)
                .expect("fits the cap")
                .into_owned(),
            text
        );
        let answer = scrub_log_text_with_limit(text, RuleSet::EMPTY, Some(4), &policy)
            .expect("the policy answers");
        assert!(
            matches!(answer, Cow::Owned(_)),
            "an unread input is never borrowed"
        );
        assert_eq!(answer, "***");
    }

    #[test]
    fn the_token_query_family_masks_under_the_extended_set() {
        // The evidenced `_token` family: `access_token=` is the canonical
        // CWE-598 leak shape, `refresh_token=`/`oauth_token=`/`auth_token=`
        // its OAuth and session siblings, and `session_token=`,
        // `aws_session_token=`, `bearer_token=` the cloud spellings.
        assert_eq!(
            scrub(
                "https://idp.example.com/sso?client_id=abc&access_token=supersecret123",
                RuleSet::ALL
            ),
            "https://idp.example.com/sso?client_id=abc&access_token=***"
        );
        assert_eq!(
            scrub(
                "https://x/?refresh_token=rt99&oauth_token=ot77",
                RuleSet::ALL
            ),
            "https://x/?refresh_token=***&oauth_token=***"
        );
        assert_eq!(
            scrub("https://x/?auth_token=at55", RuleSet::ALL),
            "https://x/?auth_token=***"
        );
        assert_eq!(
            scrub(
                "https://x/?session_token=st1&aws_session_token=st2",
                RuleSet::ALL
            ),
            "https://x/?session_token=***&aws_session_token=***"
        );
    }

    #[test]
    fn log_presets_name_the_union_of_their_rule_bits() {
        assert_eq!(RuleSet::from_preset("default"), Some(RuleSet::DEFAULT));
        assert_eq!(RuleSet::from_preset("all"), Some(RuleSet::ALL));
        // A preset is a selection, never a rule name, so the two spellings
        // cannot silently shadow each other.
        for preset in ["default", "all"] {
            assert_eq!(RuleSet::from_name(preset), None, "{preset}");
        }
        for alias in ["none", "structured", "rules", ""] {
            assert_eq!(RuleSet::from_preset(alias), None, "{alias}");
        }
        let union = |rules: &[LogRule]| {
            rules
                .iter()
                .fold(RuleSet::EMPTY, |set, rule| set | RuleSet::from_rule(*rule))
        };
        assert_eq!(union(&LogRule::ALL[..11]), RuleSet::DEFAULT);
        assert_eq!(union(LogRule::ALL), RuleSet::ALL);
    }

    #[test]
    fn lane_spans_merge_start_end_lane_order_and_drop_exact_duplicates() {
        assert_eq!(
            merge_lane_spans(vec![
                vec![(0, 3), (4, 6)],
                vec![(0, 5), (4, 6)],
                vec![(1, 2)]
            ]),
            vec![(0, 5), (0, 3), (1, 2), (4, 6)]
        );
        assert_eq!(
            merge_lane_spans(Vec::<Vec<(usize, usize)>>::new()),
            Vec::<(usize, usize)>::new()
        );
        // A single non-empty lane is returned from its own buffer.
        let single = vec![(1, 3), (5, 8)];
        let expected = single.clone();
        assert_eq!(merge_lane_spans(vec![Vec::new(), single]), expected);
    }

    #[test]
    fn preset_spans_fuse_each_lane_once_and_contain_the_single_rule_spans() {
        // A text every family fires somewhere in.
        let text = "postgres://u:pw@h/db\nDETAIL: row\n\
                    Authorization: Bearer abcdef123456\n\
                    Proxy-Authorization: Basic dXNlcjpwYXNz\n\
                    Cookie: sid=abc; theme=dark\n\
                    access_token=abc\n\
                    eyJabcdefghij.eyJabcdefghij.abcdefghij\n\
                    ?X-Amz-Signature=abcdef&password=p1\n\
                    host=h password=p2 AKIAABCDEFGHIJKLMNOP\n\
                    -----BEGIN PRIVATE KEY-----\nabc\n\
                    https://token@host key=abc";
        let spans = RuleSet::ALL.spans(text);
        assert!(!spans.is_empty());
        assert!(spans.windows(2).all(|pair| pair[0].0 <= pair[1].0));
        assert!(
            spans.windows(2).all(|pair| pair[0] != pair[1]),
            "exact duplicates are reported once: {spans:?}"
        );
        assert!(
            spans
                .iter()
                .all(|&(start, end)| start <= end && end <= text.len())
        );
        // The fused lanes are the same scanners the single rules run, so every
        // single-rule span survives inside (or as) a preset span. The widest
        // userinfo mode and the combined conninfo pass can only widen.
        for &rule in LogRule::ALL {
            for (start, end) in RuleSet::from_rule(rule).spans(text) {
                assert!(
                    spans.iter().any(|&(outer_start, outer_end)| {
                        outer_start <= start && end <= outer_end
                    }),
                    "{rule:?}: ({start}, {end}) not covered by {spans:?}"
                );
            }
        }
        // Adjacent lanes stay distinct: the userinfo mask ends where the
        // escaped-newline DETAIL deletion starts, so one splice emits two
        // replacement runs.
        let divergent = "https://u:p@h\\nDETAIL:secret";
        assert_eq!(
            RuleSet::ALL.spans(divergent),
            vec![(8, 13), (13, 28)],
            "the single-stage report keeps adjacent spans separate"
        );
        // Both auth grammars report the same value span on this header, and
        // the merge emits it once.
        let shared = "Proxy-Authorization: Basic dXNlcjpwYXNz";
        let auth = RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED;
        assert_eq!(
            RuleSet::from_rule(LogRule::AuthHeaders).spans(shared),
            RuleSet::from_rule(LogRule::AuthHeadersExtended).spans(shared)
        );
        assert_eq!(auth.spans(shared), vec![(27, 39)]);
    }

    #[test]
    fn log_default_and_all_preset_spans_match_scrub_log_text_and_per_family_lanes() {
        fn splice_unioned(text: &str, spans: &[(usize, usize)]) -> String {
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for &(start, end) in spans {
                if let Some(last) = merged.last_mut()
                    && start < last.1
                {
                    last.1 = last.1.max(end);
                } else {
                    merged.push((start, end));
                }
            }
            let mut out = String::with_capacity(text.len());
            let mut emitted = 0;
            for (start, end) in merged {
                out.push_str(&text[emitted..start]);
                out.push_str("***");
                emitted = end;
            }
            out.push_str(&text[emitted..]);
            out
        }

        // Representative multi-family fixtures (excluding DETAIL deletion,
        // whose replacement is empty in `scrub_log_text`), plus nested-anchor
        // interactions between auth, userinfo, query, and secret lanes.
        let fixtures = [
            "postgres://u:pw@h/db?api_key=s1&password=p1",
            "Authorization: Bearer abcdef123456 Cookie: sid=abc; theme=dark",
            "Proxy-Authorization: Basic dXNlcjpwYXNz access_token=tok1",
            "eyJabcdefghij.eyJabcdefghij.abcdefghij ?X-Amz-Signature=abcdef",
            "host=h password=p2 AKIAABCDEFGHIJKLMNOP",
            "Bearer status-secret https://token@host key=bare-secret",
            "Authorization: SCRAM-SHA-256 secret123 -----BEGIN PRIVATE KEY-----\nabc",
            "Authorization: Bearer https://'@h",
            "https://u:p@h/path?token=t1&secret=s2",
        ];

        let presets: [(&str, RuleSet, &[&str]); 2] = [
            ("log:default", RuleSet::DEFAULT, &LOG_RULES_DEFAULT_NAMES),
            ("log:all", RuleSet::ALL, LOG_RULES_ALL_NAMES),
        ];

        for (label, rules, names) in presets {
            let active_rules: Vec<LogRule> = names
                .iter()
                .map(|name| LogRule::from_name(name).expect("exported name parses"))
                .collect();
            for text in fixtures {
                let spans = rules.spans(text);
                // Splicing the preset's unioned spans with `***` matches
                // `scrub_log_text` on every non-DETAIL, single-round fixture.
                assert_eq!(
                    splice_unioned(text, &spans),
                    scrub_log_text(text, rules).as_ref(),
                    "{label} vs scrub_log_text on {text:?}"
                );
                // Every individual rule in the preset's exported tuple is
                // covered by the preset's fused spans. Strict and API-key
                // lanes are active-owner gated: standalone they fail closed
                // over foreign anchors that the preset delegates to the
                // owning lanes, so their standalone span is intentionally
                // wider than the preset's own span.
                for &rule in &active_rules {
                    if matches!(rule, LogRule::AuthHeadersStrict | LogRule::ApiKeyHeaders) {
                        continue;
                    }
                    for (start, end) in RuleSet::from_rule(rule).spans(text) {
                        assert!(
                            spans.iter().any(|&(os, oe)| os <= start && end <= oe),
                            "{label} missing {rule:?} span ({start}, {end}) on {text:?}: {spans:?}"
                        );
                    }
                }
            }
        }
        // Opt-in lanes fire under `log:all` and stay untouched under `log:default`.
        let opt_in = "key=bare-secret Bearer status-secret https://token@host";
        assert!(RuleSet::DEFAULT.spans(opt_in).is_empty());
        assert_eq!(RuleSet::ALL.spans(opt_in).len(), 3);
    }

    #[test]
    fn every_log_rule_reports_the_spans_the_chain_splices() {
        assert_eq!(LogRule::ALL.len(), LOG_RULES_ALL_NAMES.len());
        for (index, name) in LOG_RULES_ALL_NAMES.iter().enumerate() {
            assert_eq!(
                LogRule::from_name(name),
                Some(LogRule::ALL[index]),
                "{name}"
            );
        }
        assert_eq!(LogRule::from_name("not_a_rule"), None);
        // One text every rule fires somewhere in.
        let text = "postgres://u:pw@h/db\nDETAIL: row\n\
                    Authorization: Bearer abcdef123456\n\
                    Proxy-Authorization: Basic dXNlcjpwYXNz\n\
                    x-api-key: sk-live-abcdef123456\n\
                    Cookie: sid=abc; theme=dark\n\
                    access_token=abc\n\
                    eyJabcdefghij.eyJabcdefghij.abcdefghij\n\
                    ?X-Amz-Signature=abcdef&password=p1\n\
                    host=h password=p2 AKIAABCDEFGHIJKLMNOP\n\
                    -----BEGIN PRIVATE KEY-----\nabc\n\
                    https://token@host key=abc";
        for &rule in LogRule::ALL {
            let set = RuleSet::from_rule(rule);
            let fired = scrub_log_text(text, set) != text;
            let spans = rule.spans(text);
            assert!(fired, "{rule:?} should fire on the fixture");
            assert!(
                fired == !spans.is_empty(),
                "{rule:?}: spans disagree with the chain"
            );
            assert!(
                spans.windows(2).all(|pair| pair[0].0 <= pair[1].0),
                "{rule:?}: ordered"
            );
        }
    }

    #[test]
    fn word_demote_table_is_sorted_disjoint_and_populated() {
        assert!(WORD_DEMOTE_RANGES.len() == 302);
        for pair in WORD_DEMOTE_RANGES.windows(2) {
            assert!(pair[0].1 < pair[1].0, "overlapping or unsorted ranges");
        }
    }

    #[test]
    fn word_classification_spot_checks() {
        // Demoted (Other_Alphabetic, non-letter/non-number): the seam the
        // table exists for.
        for c in ['\u{0345}', '\u{093e}', '\u{24b6}', '\u{1f170}'] {
            assert!(
                word_demoted(c as u32),
                "U+{:04X} should be demoted",
                c as u32
            );
            assert!(!is_python_word(c));
        }
        // Word under both: letters, digits, `_`, CJK numerals (Numeric_Type
        // letters), Nl, No.
        for c in ['a', 'Z', '5', '_', 'é', '五', '\u{2167}', '\u{00b2}'] {
            assert!(
                is_python_word(c),
                "U+{:04X} should be a word char",
                c as u32
            );
        }
        // Non-word under both: punctuation, whitespace, controls.
        for c in ['-', '.', '+', ' ', '\t', '@', '\u{1c}'] {
            assert!(!is_python_word(c));
        }
    }

    #[test]
    fn space_classification_spot_checks() {
        // The file separators: Python \s yes, Rust is_whitespace no.
        for c in ['\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}'] {
            assert!(is_python_space(c) && !c.is_whitespace());
        }
        // Shared: the ASCII set, NBSP, U+2028/2029.
        for c in [' ', '\t', '\n', '\r', '\u{a0}', '\u{2028}', '\u{2029}'] {
            assert!(is_python_space(c));
        }
        // Neither: ZWSP, word chars.
        for c in ['\u{200b}', 'a', '@'] {
            assert!(!is_python_space(c));
        }
    }

    #[test]
    fn space_table_exhaustive_definition_holds() {
        // Definition self-check over 0..0x110000, not UCD coverage: it is
        // tautological against the definition by construction — its job is
        // only to fail if a future edit touches the definition without
        // updating the seam docs. UCD coverage lives in the split-out pins:
        // the Python-side exhaustive re-vs-isspace pin and the
        // file-separator spot checks (both directions of the seam).
        for cp in 0..=0x10FFFFu32 {
            let Some(c) = char::from_u32(cp) else {
                continue;
            };
            assert_eq!(
                is_python_space(c),
                c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'),
                "U+{cp:04X}"
            );
        }
    }

    #[test]
    fn detail_lines_drop_content_keep_newline() {
        assert_eq!(
            scrub("duplicate key\nDETAIL:  Key (id)=(9) exists.", RuleSet::ALL),
            "duplicate key\n"
        );
        assert_eq!(
            scrub("duplicate key\r\nDETAIL: v\r\nHINT: x", RuleSet::ALL),
            "duplicate key\r\n\nHINT: x"
        );
        assert_eq!(scrub("\t DETAIL: v\nnext", RuleSet::ALL), "\nnext");
        assert_eq!(scrub("DETAIL: x\ny", RuleSet::ALL), "\ny");
        assert_eq!(scrub("x\nDETAIL: tail", RuleSet::ALL), "x\n");
        assert_eq!(
            scrub("detail: v\nDETAILX: w", RuleSet::ALL),
            "detail: v\nDETAILX: w"
        );
    }

    #[test]
    fn detail_escaped_pinned_edges() {
        assert_eq!(
            scrub(
                "PostgresError('msg\\nDETAIL:  Key (id)=(9) exists.')",
                RuleSet::ALL
            ),
            "PostgresError('msg')"
        );
        assert_eq!(
            scrub("PostgresError('msg\\r\\nDETAIL: secret')", RuleSet::ALL),
            "PostgresError('msg')"
        );
        assert_eq!(
            scrub("E('a\\nDETAIL: one\\nDETAIL: two')", RuleSet::ALL),
            "E('a')"
        );
        assert_eq!(
            scrub("E('a\\nDETAIL: Key (x)=('val') exists.')", RuleSet::ALL),
            "E('a')"
        );
        // The fail-closed leg: a delimiter miss scrubs THROUGH END OF LINE —
        // both unterminated cases (no closing quote; real-newline termination
        // without a quote) are subsumed by the bare `$` lookahead leg.
        assert_eq!(scrub("E('a\\nDETAIL: leaks", RuleSet::ALL), "E('a");
        assert_eq!(
            scrub("E('a\\nDETAIL: leaks\nnext", RuleSet::ALL),
            "E('a\nnext"
        );
        // A quote not at end of line is not a terminator either — the run
        // continues past it and the fail-closed leg takes the line end.
        assert_eq!(scrub("E('a\\nDETAIL: v')  tail", RuleSet::ALL), "E('a");
        // The `)`/`]` closer RUN a nested repr ends with (`')` plain,
        // `')])` inside an ExceptionGroup's list, one more `])` per
        // nesting level); a `]` before the quote is payload, consumed.
        assert_eq!(scrub("E('m\\nDETAIL: v')])", RuleSet::ALL), "E('m')])");
        assert_eq!(scrub("E('m\\nDETAIL: v]')", RuleSet::ALL), "E('m')");
        assert_eq!(scrub("E('m\\nDETAIL: v)]')", RuleSet::ALL), "E('m')");
        assert_eq!(scrub("E('m\\nDETAIL: v')])')", RuleSet::ALL), "E('m')");
        // Trailing gutter text inside the payload does not terminate it,
        // and with no quote-closer at EOL the fail-closed leg takes the
        // line end.
        assert_eq!(scrub("E('m\\nDETAIL: v|x", RuleSet::ALL), "E('m");
        // Real tab prefix consumed; literal `\t` is not a prefix.
        assert_eq!(scrub("E('a\\n\tDETAIL: v')", RuleSet::ALL), "E('a')");
        assert_eq!(
            scrub("E('a\\n\\tDETAIL: v')", RuleSet::ALL),
            "E('a\\n\\tDETAIL: v')"
        );
        // Trailing-whitespace and real-newline terminations.
        assert_eq!(
            scrub("E('a\\nDETAIL: v')  \nnext", RuleSet::ALL),
            "E('a')  \nnext"
        );
        assert_eq!(
            scrub("E('a\\nDETAIL: v')\nnext", RuleSet::ALL),
            "E('a')\nnext"
        );
    }

    #[test]
    fn detail_lines_absorb_the_exception_group_gutters() {
        // The `(?:[ \t]*[|+][ \t]*)*` gutter group — one `| `/`+ `
        // layer per ExceptionGroup nesting level.
        assert_eq!(scrub("    +   | DETAIL: row-848", RuleSet::ALL), "");
        assert_eq!(scrub("  | DETAIL: v\nnext", RuleSet::ALL), "\nnext");
        assert_eq!(scrub("+\t+ DETAIL: v", RuleSet::ALL), "");
        assert_eq!(scrub("||DETAIL: v", RuleSet::ALL), "");
        assert_eq!(scrub("\t | \t + DETAIL: v", RuleSet::ALL), "");
        // A header line that is not a DETAIL line is untouched; an interior
        // gutter with no whitespace before it is not a prefix.
        assert_eq!(
            scrub("  | ExceptionGroup: x\n", RuleSet::ALL),
            "  | ExceptionGroup: x\n"
        );
        assert_eq!(scrub("DETAIL: a|b", RuleSet::ALL), "");
        assert_eq!(scrub("x | DETAIL: v", RuleSet::ALL), "x | DETAIL: v");
    }

    #[test]
    fn the_escaped_pass_absorbs_the_exception_group_gutters() {
        // The repr()-flattened twin of the gutter rule: a grouped
        // exception's DETAIL run sits behind the same `| `/`+ ` layers,
        // so the escaped pass must skip them too or the whole run (and
        // the secret it quotes) survives.
        assert_eq!(
            scrub("E('a\\n| | DETAIL: row-848')", RuleSet::ALL),
            "E('a')"
        );
        assert_eq!(scrub("E('a\\n+ DETAIL: v')", RuleSet::ALL), "E('a')");
        assert_eq!(
            scrub(
                "E('a\\n    +   | DETAIL: Key (k)=(v) exists.')",
                RuleSet::ALL
            ),
            "E('a')"
        );
        // The CRLF spelling consumes the `\r` with the separator, the
        // gutter run after it.
        assert_eq!(scrub("E('a\\r\\n  | DETAIL: v')", RuleSet::ALL), "E('a')");
        // A gutter run with no `DETAIL:` behind it is prose, untouched.
        assert_eq!(
            scrub("E('a\\n  | not-a-detail')", RuleSet::ALL),
            "E('a\\n  | not-a-detail')"
        );
    }

    #[test]
    fn userinfo_full_masks_the_whole_userinfo_segment() {
        // The widest mode: every userinfo shape masks whole, `@host` kept.
        for (text, want) in [
            // Passwordless: the token `uri_userinfo` leaves alone.
            ("https://token@host", "https://***@host"),
            ("postgres://user:pass@host", "postgres://***@host"),
            ("https://user:@host", "https://***@host"),
            ("https://:pass@host", "https://***@host"),
            // The last `@` in the authority ends the userinfo (RFC 3986
            // §3.2.1), so an unencoded `@` inside a password masks whole.
            ("https://user@contoso.com:p@ss@host", "https://***@host"),
            (
                "postgresql://worker:hunter2@db/prod",
                "postgresql://***@db/prod",
            ),
            (
                "http://u:p@192.168.1.1:8080/x",
                "http://***@192.168.1.1:8080/x",
            ),
            // The scheme grammar and the `\b` before it are `uri_userinfo`'s.
            ("-st://u:pw@h", "-st://***@h"),
            ("DB+sql-x.9://u:pw@h", "DB+sql-x.9://***@h"),
        ] {
            let masked = scrub(text, RuleSet::URI_USERINFO_FULL);
            assert_eq!(masked, want, "{text:?}");
            assert_eq!(
                scrub(&masked, RuleSet::URI_USERINFO_FULL),
                masked,
                "{text:?} is a fixed point"
            );
        }
    }

    #[test]
    fn userinfo_full_leaves_authorities_without_userinfo_bytes_alone() {
        // Empty and colon-only userinfo carry no credential bytes; a text
        // with no `@` in its authority is a host (or `host:port`), never
        // userinfo; `@` in a path, query, or fragment is not authority text.
        for text in [
            "https://@host",
            "https://:@host",
            "https://example.com",
            "https://example.com:8080/api",
            "mailto:a@b",
            "https://host/path/alice@example.com",
            "https://host?email=alice@example.com",
            "https://host#section@2",
            "a://u/v:pw@h",
            "http://a?b:c@d",
            "http://a#b:c@d",
            "a://u:pw host",
            "a://u:p/q@h",
            "1st://u:pw@h",
            "0https://u:pw@h",
            "_https://u:pw@h",
            "plain text",
        ] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::URI_USERINFO_FULL),
                    Cow::Borrowed(_)
                ),
                "{text:?}"
            );
        }
    }

    #[test]
    fn userinfo_full_fails_closed_on_authority_inline_escaped_detail() {
        // The marker is never an independent match anchor: it truncates the
        // mask only after a real candidate, and the mask then runs THROUGH
        // it (fail-closed: text after an `@` may be a password tail).
        for (text, want) in [
            (
                "postgres://user:secret\\nDETAIL:connection refused",
                "postgres://***\\nDETAIL:connection refused",
            ),
            ("https://u:p@ss\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
            ("https://token@h\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
            ("https://:pass\\r\\nDETAIL:x", "https://***\\r\\nDETAIL:x"),
            (
                "https://u:p\\n    +   | DETAIL:x",
                "https://***\\n    +   | DETAIL:x",
            ),
        ] {
            let masked = scrub(text, RuleSet::URI_USERINFO_FULL);
            assert_eq!(masked, want, "{text:?}");
            assert_eq!(
                scrub(&masked, RuleSet::URI_USERINFO_FULL),
                masked,
                "{text:?}"
            );
        }
        // No candidate before the marker: a host, an empty userinfo, and an
        // empty username plus password are not credentials, so the marker
        // cannot create a mask out of them.
        for text in [
            "https://example.com\\nDETAIL:x",
            "https://@host\\nDETAIL:x",
            "https://:\\nDETAIL:x",
            "https://::\\nDETAIL:x",
            "https://:@host\\nDETAIL:x",
            "https://example.com:8080/api\\nDETAIL:x",
        ] {
            assert_eq!(scrub(text, RuleSet::URI_USERINFO_FULL), text, "{text:?}");
        }
    }

    #[test]
    fn userinfo_full_and_userinfo_fuse_into_one_widest_mode_pass() {
        let text = "https://token@h postgres://u:pw@db/x";
        let widest = scrub(text, RuleSet::URI_USERINFO_FULL);
        assert_eq!(widest, "https://***@h postgres://***@db/x");
        assert_eq!(
            scrub(text, RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL),
            widest,
            "the password-only rule does not narrow the widest mode"
        );
        assert_eq!(
            LogRule::UriUserinfoFull.spans(text),
            vec![(8, 13), (27, 31)],
            "the per-rule spans agree with the chain"
        );
        // Order-independent, and byte-identical to the file's own output.
        for rules in [
            RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO,
            RuleSet::URI_USERINFO_FULL | RuleSet::ALL,
        ] {
            assert_eq!(scrub(text, rules), widest);
        }
    }

    #[test]
    fn userinfo_full_pinned_edges() {
        assert_eq!(
            scrub(
                "redact https://user:hunter2@db/app now",
                RuleSet::URI_USERINFO_FULL
            ),
            "redact https://***@db/app now"
        );
        assert_eq!(
            scrub("a://u:p@h://u2:p2@h2", RuleSet::URI_USERINFO_FULL),
            "a://***@h://***@h2"
        );
        assert_eq!(
            scrub("a://u:abc://u2:p2@h2", RuleSet::URI_USERINFO_FULL),
            "a://u:abc://***@h2"
        );
        // A nested `scheme://userinfo@host` inside the first authority is
        // its own scheme: the full mode masks its userinfo too, where the
        // password-only mode needs a `:` before the terminator.
        assert_eq!(
            scrub("a://u:p://q@h", RuleSet::URI_USERINFO_FULL),
            "a://u:p://***@h"
        );
        assert_eq!(
            scrub("\u{093e}https://u:pw@h", RuleSet::URI_USERINFO_FULL),
            "\u{093e}https://***@h"
        );
        // The `@` flood stays linear and converges in one round.
        let flood = format!("postgresql://{}@host/db", "@".repeat(4_000));
        assert_eq!(
            scrub(&flood, RuleSet::URI_USERINFO_FULL),
            "postgresql://***@host/db"
        );
    }

    #[test]
    fn userinfo_pinned_edges() {
        assert_eq!(
            scrub("postgresql://worker:hunter2@db/prod", RuleSet::URI_USERINFO),
            "postgresql://worker:***@db/prod"
        );
        assert_eq!(
            scrub("postgresql://:SECRET@host/db", RuleSet::URI_USERINFO),
            "postgresql://:***@host/db"
        );
        assert_eq!(scrub("a://u:p@ss@h", RuleSet::URI_USERINFO), "a://u:***@h");
        assert_eq!(
            scrub("postgresql://user:p@ss@host/db", RuleSet::URI_USERINFO),
            "postgresql://user:***@host/db"
        );
        assert_eq!(
            scrub("postgresql://user:@hunter2@host/db", RuleSet::URI_USERINFO),
            "postgresql://user:***@host/db"
        );
        assert_eq!(
            scrub("postgresql://user:@@host/db", RuleSet::URI_USERINFO),
            "postgresql://user:***@host/db"
        );
        assert_eq!(
            scrub("postgresql://:@SECRET@host/db", RuleSet::URI_USERINFO),
            "postgresql://:***@host/db"
        );
        // Authority terminators (`/`, `?`, `#`, whitespace) keep path/query/
        // fragment `@` outside userinfo.
        assert_eq!(
            scrub(
                "postgresql://user:pass@host/path/alice@example.com",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user:***@host/path/alice@example.com"
        );
        assert_eq!(
            scrub(
                "postgresql://user:pass@host?email=alice@example.com",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user:***@host?email=alice@example.com"
        );
        assert_eq!(
            scrub(
                "postgresql://user:pass@host#section@2",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user:***@host#section@2"
        );
        assert_eq!(
            scrub("a://u:p@h://u2:p2@h2", RuleSet::URI_USERINFO),
            "a://u:***@h://u2:***@h2"
        );
        assert_eq!(
            scrub("a://u:abc://u2:p2@h2", RuleSet::URI_USERINFO),
            "a://u:abc://u2:***@h2"
        );
        assert_eq!(scrub("a://u:p:q@h", RuleSet::URI_USERINFO), "a://u:***@h");
        assert_eq!(
            scrub("postgresql://user:p@ss:word@host", RuleSet::URI_USERINFO),
            "postgresql://user:***@host"
        );
        // Email-shaped usernames (`@` inside the username before `:`).
        assert_eq!(
            scrub(
                "postgresql://user@contoso.com:pass@host/db",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user@contoso.com:***@host/db"
        );
        assert_eq!(
            scrub(
                "postgresql://user@tenant:p@ss@host/db",
                RuleSet::URI_USERINFO
            ),
            "postgresql://user@tenant:***@host/db"
        );
        assert_eq!(
            scrub("-st://u:pw@h", RuleSet::URI_USERINFO),
            "-st://u:***@h"
        );
        // No matches: empty password, digit-led run, word char before,
        // email-shaped user without password (`user@host:port`), or authority
        // terminator (`/`, `?`, `#`) before `:` or `@`.
        for text in [
            "postgresql://user:@host/db",
            "https://user@example.com:443",
            "1st://u:pw@h",
            "0https://u:pw@h",
            "éhttps://u:pw@h",
            "_https://u:pw@h",
            "a://u/v:pw@h",
            "http://a?b:c@d",
            "http://a#b:c@d",
            "a://u\u{a0}v:pw@h",
            "a://u\x1cv:pw@h",
            "a://u:pw host",
            "a://u:p://q@h",
            "a://u:p/q@h",
            "a://u:p?q@h",
            "a://u:p#q@h",
        ] {
            assert_eq!(scrub(text, RuleSet::URI_USERINFO), text, "{text:?}");
        }
        // The demote seam: a mark before the scheme IS a boundary.
        assert_eq!(
            scrub("\u{093e}https://u:pw@h", RuleSet::URI_USERINFO),
            "\u{093e}https://u:***@h"
        );
        // Uppercase/IP/port shape: host grammar is untouched by the mask.
        assert_eq!(
            scrub("http://u:p@192.168.1.1:8080/x", RuleSet::URI_USERINFO),
            "http://u:***@192.168.1.1:8080/x"
        );
        // Adversarial `@` flood stays linear and converges in one round.
        let flood = format!("postgresql://u:{}host/db", "@".repeat(4_000));
        let masked = scrub(&flood, RuleSet::URI_USERINFO);
        assert_eq!(masked, "postgresql://u:***@host/db");
        assert_eq!(scrub(&masked, RuleSet::URI_USERINFO), masked);
    }

    /// Log-line shapes a bare origin leaves untouched under the password and
    /// widest userinfo modes: with no `:` before a log delimiter, or with a
    /// hard terminator at the frame boundary, there is no userinfo candidate.
    const AUTHORITY_DELIMITER_UNCHANGED: &[&str] = &[
        "url=https://example.test&email=ada@example.test",
        "url=https://example.test;email=ada@example.test",
        "url=https://example.test,email=ada@example.test",
        "https://example.test&email=ada@example.test",
        "url=https://example.test&ts=10:00:00&email=ada@example.test",
        "url=https://example.test;ts=10:00:00;email=ada@example.test",
        "{\"url\":\"https://example.test\",\"email\":\"ada@example.test\"}",
        "{\"url\":\"https://example.test:8080\",\"email\":\"ada@example.test\"}",
        "{'url':'https://example.test','email':'ada@example.test'}",
        "https://[::1]:8080\\nDETAIL:x",
        "https://token&x@host",
        "a://user&name:pass@host",
        "a://user;name:pass@host",
        "a://user,name:pass@host",
        "a://u'x:y@h",
        "a://u(x:y@h",
        "a://u)x:y@h",
        "pg://u&x:hunter2\\nDETAIL:y@h",
    ];

    /// The delimiter matrix's selected-mode outcomes: password sub-delimiters
    /// and unencoded `@` mask whole, the full and passwordless tokens mask
    /// before a log field, and the passwordless lane spares a passworded IPv6
    /// authority.
    const AUTHORITY_DELIMITER_OUTCOMES: &[(RuleSet, &str, &str)] = &[
        (
            RuleSet::URI_USERINFO,
            "postgres://user:p&ss;w=d@host",
            "postgres://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "postgres://user:p@ss&word@host",
            "postgres://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "postgresql://user@contoso.com:p&ss@host",
            "postgresql://user@contoso.com:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "postgres://user:p'q,r(s)t@host",
            "postgres://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "http://u:p@[::1]:8080/x",
            "http://u:***@[::1]:8080/x",
        ),
        (
            RuleSet::URI_USERINFO,
            "{\"dsn\":\"postgres://u:pw@db\",\"email\":\"ada@example.test\"}",
            "{\"dsn\":\"postgres://u:***@db\",\"email\":\"ada@example.test\"}",
        ),
        (
            RuleSet::URI_USERINFO,
            "<https://u:pw@h> <mailto:ada@example.test>",
            "<https://u:***@h> <mailto:ada@example.test>",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "postgres://user:p&ss;w=d@host",
            "postgres://***@host",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "postgres://user:p@ss&word@host",
            "postgres://***@host",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://token@host&email=ada@example.test",
            "https://***@host&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "http://u:p@[::1]:8080/x",
            "http://***@[::1]:8080/x",
        ),
        (
            RuleSet::URI_USERINFO_PASSWORDLESS,
            "https://token@host&email=ada@example.test",
            "https://***@host&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_PASSWORDLESS,
            "http://u:p@[::1]:8080/x",
            "http://u:p@[::1]:8080/x",
        ),
        // Earlier `@` before an unencoded Tier 1 framing character: the scan
        // stops at `[`, so only the prefix before the earlier `@` masks.
        (
            RuleSet::URI_USERINFO,
            "postgres://svc:Xk9@m2[Qz@db.internal/prod",
            "postgres://svc:***@m2[Qz@db.internal/prod",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "postgres://svc:Xk9@m2[Qz@db.internal/prod",
            "postgres://***@m2[Qz@db.internal/prod",
        ),
        (
            RuleSet::DEFAULT,
            "postgres://svc:Xk9@m2[Qz@db.internal/prod",
            "postgres://svc:***@m2[Qz@db.internal/prod",
        ),
        // Pre-colon log delimiter preempts an escaped `DETAIL:` boundary;
        // post-colon log delimiter stays inside the password and does not.
        (
            RuleSet::URI_USERINFO,
            "pg://u&x:hunter2\\nDETAIL:y@h",
            "pg://u&x:hunter2\\nDETAIL:y@h",
        ),
        (
            RuleSet::DEFAULT,
            "pg://u&x:hunter2\\nDETAIL:y@h",
            "pg://u&x:hunter2",
        ),
        (
            RuleSet::ALL,
            "pg://u&x:hunter2\\nDETAIL:y@h",
            "pg://u&x:hunter2",
        ),
        (
            RuleSet::URI_USERINFO,
            "pg://u:hunter2&x\\nDETAIL:y@h",
            "pg://u:***\\nDETAIL:y@h",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "pg://u:hunter2&x\\nDETAIL:y@h",
            "pg://***\\nDETAIL:y@h",
        ),
        (
            RuleSet::DEFAULT,
            "pg://u:hunter2&x\\nDETAIL:y@h",
            "pg://u:***",
        ),
        (RuleSet::ALL, "pg://u:hunter2&x\\nDETAIL:y@h", "pg://***"),
    ];

    /// The shapes a bare ported origin can carry and still stop at the glued
    /// `key=` log field: the host forms the canonical-port boundary accepts
    /// (dotted name, IPv4, single label, underscore), every post-port
    /// delimiter, a timestamped middle field, an empty value, a doubled `=`,
    /// and a key body carrying every accepted key character.
    const AUTHORITY_PORT_BOUNDARY_UNCHANGED: &[&str] = &[
        "url=https://example.test:8080&email=ada@example.test",
        "url=https://example.test:8080;email=ada@example.test",
        "url=https://example.test:8080,email=ada@example.test",
        "url=https://127.0.0.1:8080&email=ada@example.test",
        "url=https://localhost:8080;email=ada@example.test",
        "url=https://pg_primary:5432,email=ada@example.test",
        "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
        "url=https://example.test:8080&a=&email=ada@example.test",
        "url=https://example.test:8080&op==1&email=ada@example.test",
        "url=https://example.test:8080&_x=1&email=ada@example.test",
        "url=https://example.test:8080&a.b-c_d=1&email=ada@example.test",
    ];

    /// Port spellings the boundary reads as a canonical port.
    const AUTHORITY_PORT_BOUNDARY_PORTS: &[&str] = &["1", "80", "443", "5432", "65535"];

    /// Port spellings that are password bytes, not a canonical port: zero,
    /// leading zeros, out-of-range values, and a too-long digit run. They keep
    /// the fail-closed whole mask.
    const PASSWORD_SHAPED_PORTS: &[&str] = &["0", "00", "007", "08080", "65536", "99999", "100000"];

    /// Near-miss and disclosed-ambiguity outcomes: invalid hosts and tails,
    /// ported passworded DSNs, and passwords carrying `@` keep their whole
    /// mask; the two ambiguities keep their specified per-mode outcomes; and
    /// percent-encoding the delimiter restores the credential reading.
    const AUTHORITY_PORT_BOUNDARY_NEAR_MISS_OUTCOMES: &[(RuleSet, &str, &str)] = &[
        (
            RuleSet::URI_USERINFO,
            "url=https://:8080&email=ada@example.test",
            "url=https://:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://user@:8080&email=ada@example.test",
            "url=https://user@:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://.:8080&email=ada@example.test",
            "url=https://.:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://-:8080&email=ada@example.test",
            "url=https://-:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://user+tag:8080&email=ada@example.test",
            "url=https://user+tag:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://a$b:8080&email=ada@example.test",
            "url=https://a$b:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://example.test:8080&=ada@example.test",
            "url=https://example.test:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://example.test:8080&1=2@host",
            "url=https://example.test:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "url=https://example.test:8080&ada@example.test",
            "url=https://example.test:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO,
            "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test",
            "dsn=postgres://user:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test",
            "dsn=postgres://***@example.test",
        ),
        // A password carrying `@` keeps the whole mask: the authority's first
        // colon is followed by `p`, so the canonical-port rule never arms.
        (
            RuleSet::URI_USERINFO,
            "https://u:p@ss:8080&k=v@host",
            "https://u:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "https://user:p@S3CRET:8080&k=v@host",
            "https://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO,
            "https://user:8080@host",
            "https://user:***@host",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://user:8080@host",
            "https://***@host",
        ),
        // Disclosed ambiguity: a port-shaped password before a `key=` field
        // reads as a bare origin, so every userinfo mode leaves it alone.
        (
            RuleSet::URI_USERINFO,
            "https://user:8080&email=ada@example.test",
            "https://user:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://user:8080&email=ada@example.test",
            "https://user:8080&email=ada@example.test",
        ),
        // Percent-encoding the delimiter restores the mask in both ambiguities.
        (
            RuleSet::URI_USERINFO,
            "https://user:8080%26email=ada@example.test",
            "https://user:***@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://user@contoso.com:8080%26email=ada@example.test",
            "https://***@example.test",
        ),
    ];

    /// A ported passwordless authority: the password-only lane spares it, the
    /// wider lanes mask the token and keep `@host:port` plus the log field.
    const AUTHORITY_PORTED_USERINFO_OUTCOMES: &[(RuleSet, &str, &str)] = &[
        (
            RuleSet::URI_USERINFO,
            "https://token@host:8080&email=ada@example.test",
            "https://token@host:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://token@host:8080&email=ada@example.test",
            "https://***@host:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_PASSWORDLESS,
            "https://token@host:8080&email=ada@example.test",
            "https://***@host:8080&email=ada@example.test",
        ),
        (
            RuleSet::DEFAULT,
            "https://token@host:8080&email=ada@example.test",
            "https://token@host:8080&email=ada@example.test",
        ),
        (
            RuleSet::ALL,
            "https://token@host:8080&email=ada@example.test",
            "https://***@host:8080&email=ada@example.test",
        ),
        // The boundary leaves a `key=` field to the conninfo lane, so the
        // presets still mask a credential-shaped value after the port.
        (
            RuleSet::DEFAULT,
            "https://example.test:8080&key=1@h",
            "https://example.test:8080&key=***",
        ),
        (
            RuleSet::ALL,
            "https://example.test:8080&key=1@h",
            "https://example.test:8080&key=***",
        ),
        // Disclosed ambiguity: an email-shaped username before a port is
        // lexically a passwordless token, so the wider lanes mask it.
        (
            RuleSet::URI_USERINFO,
            "https://user@contoso.com:8080&email=ada@example.test",
            "https://user@contoso.com:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://user@contoso.com:8080&email=ada@example.test",
            "https://***@contoso.com:8080&email=ada@example.test",
        ),
        (
            RuleSet::URI_USERINFO_PASSWORDLESS,
            "https://user@contoso.com:8080&email=ada@example.test",
            "https://***@contoso.com:8080&email=ada@example.test",
        ),
        // The last `@` before the first colon ends the userinfo, so a
        // multi-`@` username masks whole up to that earlier `@`.
        (
            RuleSet::URI_USERINFO_FULL,
            "https://a@b@host:8080&email=ada@example.test",
            "https://***@host:8080&email=ada@example.test",
        ),
        // Escaped `DETAIL:` retains precedence over the widened authority.
        (
            RuleSet::URI_USERINFO,
            "https://token@host:8080&email=ada@example.test\\nDETAIL:x",
            "https://token@host:***\\nDETAIL:x",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "https://token@host:8080&email=ada@example.test\\nDETAIL:x",
            "https://***\\nDETAIL:x",
        ),
    ];

    /// The retained fail-closed shapes: a compact single-quoted repr of a
    /// ported URL masks to the last `@`. Its `'` is a log delimiter only before
    /// the first `:`, and the post-port delimiter set is strictly `&`, `;`, and
    /// `,`, so the boundary does not arm and the tail masks whole.
    const AUTHORITY_DELIMITER_FAIL_CLOSED: &[(RuleSet, &str, &str)] = &[
        (
            RuleSet::URI_USERINFO,
            "{'url':'https://example.test:8080','email':'ada@example.test'}",
            "{'url':'https://example.test:***@example.test'}",
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            "{'url':'https://example.test:8080','email':'ada@example.test'}",
            "{'url':'https://***@example.test'}",
        ),
    ];

    /// Passwords carrying an RFC 3986-illegal unencoded framing character
    /// before any `@`: the authority ends at that character, so the credential
    /// stays unmasked unless the character is percent-encoded (JSON escaping
    /// like `\"` does not percent-encode `"` for the URI scanner). Includes
    /// one unpaired row per Tier 1 framing character (`[ ] { } < > "`) so
    /// every member of the framing set is individually exercised.
    const FRAMING_CHARACTER_PASSWORD_TEXTS: &[&str] = &[
        "postgres://user:p[a]ss@host",
        "postgres://user:p{a}ss@host",
        "postgres://user:p\"q@host",
        "postgres://user:p<q>ss@host",
        "postgres://user:p[qss@host",
        "postgres://user:p]qss@host",
        "postgres://user:p{qss@host",
        "postgres://user:p}qss@host",
        "postgres://user:p<qss@host",
        "postgres://user:p>qss@host",
        "postgres://user:p\"qss@host",
        "{\"dsn\":\"postgres://svc:Xk9\\\"m2@db.internal/prod\"}",
    ];

    #[test]
    fn authority_log_delimiters_end_a_bare_origin_before_a_log_field() {
        // A bare URL followed by a query, semicolon, or comma field no longer
        // swallows that field's `@`, so the contact-email pass receives the
        // whole address. The `[` of an IPv6 host and the `"`/`}` of a JSON
        // frame or a portless repr stop at the frame boundary, so those shapes
        // are untouched too.
        for &text in AUTHORITY_DELIMITER_UNCHANGED {
            for rules in [RuleSet::URI_USERINFO, RuleSet::URI_USERINFO_FULL] {
                assert_eq!(scrub(text, rules), text, "{text:?} {rules:?}");
            }
        }
    }

    #[test]
    fn authority_delimiters_hold_each_selected_modes_outcome() {
        // The password scan stops only at a hard terminator, so every RFC 3986
        // sub-delimiter, an unencoded `@`, and a framed or bracketed tail
        // redact whole with no partial password or email local part left
        // behind; the full and passwordless lanes mask their token and spare
        // what belongs to a sibling mode.
        for &(rules, text, want) in AUTHORITY_DELIMITER_OUTCOMES {
            assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
        }
    }

    #[test]
    fn authority_grammar_fails_toward_masking_a_colon_bearing_tail() {
        // Retained disclosure: a compact single-quoted repr of a ported URL has
        // no hard terminator before the field, and its `'` is a log delimiter
        // only before the first `:`; after the canonical port the delimiter set
        // is strictly `&`, `;`, and `,`, so the boundary never arms and the
        // mask runs to the last `@` instead of leaving a partial password. The
        // double-quoted JSON frame and the portless repr in
        // `AUTHORITY_DELIMITER_UNCHANGED` carry a hard terminator or a
        // pre-colon delimiter before the field and stop cleanly.
        for &(rules, text, want) in AUTHORITY_DELIMITER_FAIL_CLOSED {
            assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
        }
    }

    #[test]
    fn authority_port_boundary_stops_a_bare_origin_at_a_glued_log_field() {
        // A canonical port followed immediately by `&`, `;`, or `,` and a
        // `key=` field is a glued log field, not a password, so every userinfo
        // mode and the presets leave the field's `@` for the contact-email pass.
        for &text in AUTHORITY_PORT_BOUNDARY_UNCHANGED {
            for rules in [
                RuleSet::URI_USERINFO,
                RuleSet::URI_USERINFO_FULL,
                RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL,
                RuleSet::DEFAULT,
                RuleSet::ALL,
            ] {
                assert_eq!(scrub(text, rules), text, "{text:?} {rules:?}");
            }
        }
    }

    #[test]
    fn authority_port_boundary_accepts_only_canonical_ports() {
        for &port in AUTHORITY_PORT_BOUNDARY_PORTS {
            let text = format!("url=https://example.test:{port}&email=ada@example.test");
            for rules in [
                RuleSet::URI_USERINFO,
                RuleSet::URI_USERINFO_FULL,
                RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::DEFAULT,
                RuleSet::ALL,
            ] {
                assert_eq!(scrub(&text, rules), text, "{text:?} {rules:?}");
            }
        }
        // Zero, leading zeros, out-of-range values, and a too-long run are
        // password bytes, so the authority keeps the fail-closed whole mask.
        for &port in PASSWORD_SHAPED_PORTS {
            let text = format!("url=https://example.test:{port}&email=ada@example.test");
            assert_eq!(
                scrub(&text, RuleSet::URI_USERINFO),
                "url=https://example.test:***@example.test",
                "{text:?}"
            );
            assert_eq!(
                scrub(&text, RuleSet::URI_USERINFO_FULL),
                "url=https://***@example.test",
                "{text:?}"
            );
            assert_eq!(
                scrub(&text, RuleSet::DEFAULT),
                "url=https://example.test:***@example.test",
                "{text:?}"
            );
            assert_eq!(
                scrub(&text, RuleSet::ALL),
                "url=https://***@example.test",
                "{text:?}"
            );
        }
    }

    #[test]
    fn authority_port_boundary_preserves_near_miss_and_ambiguity_outcomes() {
        // Invalid hosts and tails, a ported passworded DSN, and a password
        // carrying `@` keep the whole mask. The two disclosed ambiguities have
        // their own per-mode outcomes, and percent-encoding restores masking.
        for &(rules, text, want) in AUTHORITY_PORT_BOUNDARY_NEAR_MISS_OUTCOMES {
            assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
        }
    }

    #[test]
    fn authority_port_boundary_masks_a_ported_passwordless_token() {
        // The password-only lane spares a passwordless authority, and the
        // wider lanes must not let the field's later `@` skip the token: the
        // boundary records the `@` before the port as the userinfo end.
        for &(rules, text, want) in AUTHORITY_PORTED_USERINFO_OUTCOMES {
            assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
        }
        // The same across `;` and `,`, which the wider lanes must also keep out
        // of the token.
        for field in ['&', ';', ','] {
            let text = format!("https://token@host:8080{field}email=ada@example.test");
            let want = format!("https://***@host:8080{field}email=ada@example.test");
            for rules in [
                RuleSet::URI_USERINFO_FULL,
                RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
                RuleSet::ALL,
            ] {
                assert_eq!(scrub(&text, rules), want, "{text:?} {rules:?}");
            }
        }
    }

    #[test]
    fn an_unencoded_framing_character_in_a_password_needs_percent_encoding() {
        // The Tier 1 framing characters are RFC 3986-illegal inside userinfo,
        // so the fail-safe boundary keeps an IPv6 host from reading as
        // userinfo at the cost of leaving such a password unmasked. Encoding
        // the character restores the mask.
        for &text in FRAMING_CHARACTER_PASSWORD_TEXTS {
            for rules in [
                RuleSet::URI_USERINFO,
                RuleSet::URI_USERINFO_FULL,
                RuleSet::DEFAULT,
            ] {
                assert_eq!(scrub(text, rules), text, "{text:?} {rules:?}");
            }
        }
        assert_eq!(
            scrub("postgres://user:p%5Ba%5Dss@host", RuleSet::URI_USERINFO),
            "postgres://user:***@host"
        );
    }

    #[test]
    fn userinfo_modes_reach_stable_public_values_over_the_delimiter_matrix() {
        // Every individual userinfo mode (`URI_USERINFO`, `URI_USERINFO_FULL`,
        // `URI_USERINFO_PASSWORDLESS`) and any widest-mode combination carrying
        // `URI_USERINFO_FULL` settles in a single round over the delimiter
        // matrix (`public == once`, and one more round is a value fixed point).
        // Only the fused password-plus-passwordless selection without
        // `URI_USERINFO_FULL` needs a second bounded round on the escaped
        // `DETAIL:` case, where round 1's password mask exposes the leading
        // token for round 2's passwordless scan.
        let fused_password_and_passwordless =
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS;
        let mut texts: Vec<String> = AUTHORITY_DELIMITER_UNCHANGED
            .iter()
            .map(|text| (*text).to_owned())
            .collect();
        texts.extend(
            AUTHORITY_DELIMITER_OUTCOMES
                .iter()
                .map(|&(_, text, _)| text.to_owned()),
        );
        texts.extend(
            AUTHORITY_DELIMITER_FAIL_CLOSED
                .iter()
                .map(|&(_, text, _)| text.to_owned()),
        );
        texts.extend(
            FRAMING_CHARACTER_PASSWORD_TEXTS
                .iter()
                .map(|t| (*t).to_owned()),
        );
        texts.extend(
            AUTHORITY_PORT_BOUNDARY_UNCHANGED
                .iter()
                .map(|t| (*t).to_owned()),
        );
        texts.extend(
            AUTHORITY_PORT_BOUNDARY_NEAR_MISS_OUTCOMES
                .iter()
                .map(|&(_, text, _)| text.to_owned()),
        );
        texts.extend(
            AUTHORITY_PORTED_USERINFO_OUTCOMES
                .iter()
                .map(|&(_, text, _)| text.to_owned()),
        );
        for &port in AUTHORITY_PORT_BOUNDARY_PORTS
            .iter()
            .chain(PASSWORD_SHAPED_PORTS)
        {
            texts.push(format!(
                "url=https://example.test:{port}&email=ada@example.test"
            ));
        }
        for rules in [
            RuleSet::URI_USERINFO,
            RuleSet::URI_USERINFO_FULL,
            RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO_PASSWORDLESS,
        ] {
            for text in &texts {
                let public = scrub_log_text(text, rules);
                assert_eq!(
                    scrub_log_text(public.as_ref(), rules),
                    public,
                    "{text:?} {rules:?}"
                );
                if rules != fused_password_and_passwordless {
                    let once = scrub_log_text_once(text, rules);
                    assert_eq!(public, once, "{text:?} {rules:?}");
                    assert_eq!(
                        scrub_log_text_once(once.as_ref(), rules),
                        once,
                        "{text:?} {rules:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn query_creds_pinned_edges() {
        assert_eq!(
            scrub("?password=x&passphrase=y&passwd=z&pwd=w", RuleSet::ALL),
            "?password=***&passphrase=***&passwd=***&pwd=***"
        );
        // The value class does not stop at `@` (a password may legally contain
        // an unencoded `@`), names are CASE-INSENSITIVE, and `sslpassword` is
        // part of the shared name set.
        assert_eq!(
            scrub("?password=a b?pwd=c@d&passwd=e", RuleSet::ALL),
            "?password=*** b?pwd=***&passwd=***"
        );
        assert_eq!(scrub("?password=a@b", RuleSet::ALL), "?password=***");
        assert_eq!(
            scrub("?password=a@b@c&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("?Password=x&PASSWORD=y&passwords=z", RuleSet::ALL),
            "?Password=***&PASSWORD=***&passwords=z"
        );
        assert_eq!(
            scrub("postgresql://h/db?sslpassword=p", RuleSet::ALL),
            "postgresql://h/db?sslpassword=***"
        );
        // `key=` is NOT one of the six shared names: the base rule (and
        // the libpq anchor) leave it alone. The FULL chain runs the
        // extended key set (`uri_query_creds_extended`, the deliberate
        // widening — see the module docs), where it masks.
        assert_eq!(
            scrub("?SSLPassword=s&key=k", RuleSet::URI_QUERY_CREDS),
            "?SSLPassword=***&key=k"
        );
        assert_eq!(
            scrub("?SSLPassword=s&key=k", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?SSLPassword=***&key=***"
        );
        assert_eq!(scrub("?password=a=b?c", RuleSet::ALL), "?password=***");
        assert_eq!(scrub("a?password=1?pwd=2", RuleSet::ALL), "a?password=***");
        assert_eq!(
            scrub("?password=a\x1cb", RuleSet::ALL),
            "?password=***\x1cb"
        );
        // The libpq conninfo keyword anchor (the named rule's
        // grammar): no `?`/`&` needed, a non-`[A-Za-z0-9_]` char (or text
        // start) before the name, single-quoted values carrying spaces,
        // `cpwd=` not mistaken for `pwd=` (a longer-word tail is not an
        // anchor).
        assert_eq!(
            scrub("host=h password=p", RuleSet::ALL),
            "host=h password=***"
        );
        assert_eq!(
            scrub("host=db PASSWORD='hun ter2'", RuleSet::ALL),
            "host=db PASSWORD=***"
        );
        assert_eq!(
            scrub("host='db host' password='p w' user=u", RuleSet::ALL),
            "host='db host' password=*** user=u"
        );
        assert_eq!(scrub("cpwd=x pwd=y", RuleSet::ALL), "cpwd=x pwd=***");
        assert_eq!(scrub("apassword=x", RuleSet::ALL), "apassword=x");
        assert_eq!(scrub("_password=x", RuleSet::ALL), "_password=x");
        // The lookbehind class is explicitly ASCII: a Unicode letter before
        // the name does NOT block the anchor.
        assert_eq!(scrub("épassword=x", RuleSet::ALL), "épassword=***");
        // Quoted values: escaped quotes and backslashes consumed whole, an
        // unterminated quote falls back to the unquoted token (which keeps
        // the leading quote in the mask), a real newline inside the quotes
        // rides along.
        assert_eq!(
            scrub("?password='a b'&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("?password='a\\'b'&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("?password='a\\\\'&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("?password='unterminated", RuleSet::ALL),
            "?password=***"
        );
        assert_eq!(
            scrub("?password='unterminated &password=x", RuleSet::ALL),
            "?password=*** &password=***"
        );
        assert_eq!(
            scrub("?password='multi\nline real-nl'&x=1", RuleSet::ALL),
            "?password=***&x=1"
        );
        assert_eq!(
            scrub("password='a\\'\\'' x", RuleSet::ALL),
            "password=*** x"
        );
        // Anchor-grammar selection: the keyword rule alone reaches
        // lookbehind-anchored names — and a `?` before a name is itself a
        // non-word char, so the lookbehind grammar masks that shape too;
        // the `[?&]` rule alone masks only its anchor grammar.
        assert_eq!(
            scrub(
                "host=h password=p ?password=q",
                RuleSet::LIBPQ_CONNINFO_CREDS
            ),
            "host=h password=*** ?password=***"
        );
        assert_eq!(
            scrub("host=h password=p ?password=q", RuleSet::URI_QUERY_CREDS),
            "host=h password=p ?password=***"
        );
        for text in ["?password=&x=1", "?pwd="] {
            assert_eq!(scrub(text, RuleSet::ALL), text, "{text:?}");
        }
    }

    #[test]
    fn param_names_are_prefix_free() {
        for (i, a) in PARAM_NAMES.iter().enumerate() {
            for (j, b) in PARAM_NAMES.iter().enumerate() {
                if i != j {
                    assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
                }
            }
        }
    }

    #[test]
    fn extended_param_names_is_a_superset_of_shared_param_names() {
        for name in PARAM_NAMES {
            assert!(
                EXTENDED_PARAM_NAMES.contains(&name),
                "PARAM_NAMES entry {name:?} missing from EXTENDED_PARAM_NAMES"
            );
        }
    }

    #[test]
    fn extended_param_names_are_longest_first_with_documented_prefix_pairs() {
        // The scanner's first-hit-is-longest contract needs the sorted
        // order. Prefix-freedom holds for every pair but the documented
        // ones — the detect-secrets spelling `pw` inside `pwd`, `secret`
        // inside `secret_access_key`/`secret_key`, `auth` inside
        // `auth_token`, and `sig` inside `signing_secret`. The scanner
        // never confuses a prefix with its longer name (a name matches
        // only its own full text ending at the `=`), and the reference
        // regex resolves each pair because its alternation is spelled
        // longest-first too — the longer name is always tried before its
        // prefix. Both pins travel with the table.
        const PREFIX_PAIRS: [(&str, &str); 5] = [
            ("pw", "pwd"),
            ("secret", "secret_access_key"),
            ("secret", "secret_key"),
            ("auth", "auth_token"),
            ("sig", "signing_secret"),
        ];
        for (i, a) in EXTENDED_PARAM_NAMES.iter().enumerate() {
            for (j, b) in EXTENDED_PARAM_NAMES.iter().enumerate() {
                if i != j && !PREFIX_PAIRS.contains(&(*a, *b)) && !PREFIX_PAIRS.contains(&(*b, *a))
                {
                    assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
                }
            }
            for (j, b) in EXTENDED_PARAM_NAMES.iter().enumerate() {
                if i < j {
                    assert!(
                        b.len() <= a.len(),
                        "{:?} (pos {i}) is shorter than {:?} (pos {j}): the table must stay longest-first",
                        a,
                        b
                    );
                }
            }
        }
    }

    #[test]
    fn extended_rule_covers_the_ops_standard_names() {
        // Per-name vectors, one per key the adoption verdict flagged and
        // its set carries (the shared six ride along as a superset).
        for name in [
            "sig",
            "api_key",
            "apikey",
            "key",
            "access_key",
            "sas_token",
            "token",
            "secret",
            "passkey",
            "auth",
            "pw",
            "password",
            "passphrase",
            "passwd",
            "pwd",
            "sslpassword",
            // The evidenced cloud, webhook, OAuth, and signing credential
            // names (the closed-set widening).
            "aws_secret_access_key",
            "aws_session_token",
            "secret_access_key",
            "client_assertion",
            "signing_secret",
            "webhook_secret",
            "client_secret",
            "session_token",
            "bearer_token",
            "private_key",
            "account_key",
            "secret_key",
            "shared_key",
            "auth_token",
        ] {
            assert_eq!(
                scrub(&format!("?{name}=v&x=1"), RuleSet::URI_QUERY_CREDS_EXTENDED),
                format!("?{name}=***&x=1"),
                "{name}"
            );
            // Case-insensitive, the shared grammar's own rule.
            let upper = name.to_ascii_uppercase();
            assert_eq!(
                scrub(&format!("?{upper}=v"), RuleSet::URI_QUERY_CREDS_EXTENDED),
                format!("?{upper}=***"),
                "{name} uppercase"
            );
        }
    }

    #[test]
    fn extended_rule_respects_the_anchor_and_value_boundaries() {
        // The anchor: only `?`/`&` immediately before the name fires; a
        // longer name's tail does not (the longest-first resolution puts
        // the anchor check on the right char).
        assert_eq!(
            scrub("foo?key=v&next=1", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "foo?key=***&next=1"
        );
        assert_eq!(
            scrub("&&key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "&&key=***"
        );
        assert_eq!(
            scrub("??key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "??key=***"
        );
        // A word char between the anchor and the name blocks the mask.
        assert_eq!(
            scrub("?xkey=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?xkey=v"
        );
        assert_eq!(scrub("xkey=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "xkey=v");
        // Suffix discipline: the anchor sits before the WHOLE name.
        assert_eq!(
            scrub("?api_key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?api_key=***"
        );
        assert_eq!(
            scrub("?access_key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?access_key=***"
        );
        assert_eq!(
            scrub("?sas_token=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?sas_token=***"
        );
        // The documented prefix pairs: `pw` inside `pwd`, `secret`
        // inside `secret_access_key`/`secret_key`, `auth` inside
        // `auth_token`, and `sig` inside `signing_secret`. Each name
        // matches only its own full text at the `=`, so each masks as
        // itself, while a word-char tail (`pwx=`) or head (`xpw=`) is a
        // near miss, never a mask.
        assert_eq!(scrub("?pw=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "?pw=***");
        assert_eq!(
            scrub("?pwd=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?pwd=***"
        );
        assert_eq!(scrub("?pwx=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "?pwx=v");
        assert_eq!(scrub("xpw=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "xpw=v");
        assert_eq!(
            scrub("?secret=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?secret=***"
        );
        assert_eq!(
            scrub("?secret_key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?secret_key=***"
        );
        assert_eq!(
            scrub("?auth=v&auth_token=w", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?auth=***&auth_token=***"
        );
        // The multi-step suffix chain `aws_secret_access_key` ->
        // `secret_access_key` -> `access_key` -> `key` resolves to the
        // longest name, whose anchor sits before the whole name.
        assert_eq!(
            scrub(
                "?aws_secret_access_key=v",
                RuleSet::URI_QUERY_CREDS_EXTENDED
            ),
            "?aws_secret_access_key=***"
        );
        assert_eq!(
            scrub(
                "?xaws_secret_access_key=v",
                RuleSet::URI_QUERY_CREDS_EXTENDED
            ),
            "?xaws_secret_access_key=v"
        );
        // POSTURE CHANGE (the closed-set widening): `oauth_token=` was
        // the documented non-masking seam; the evidenced `_token` family
        // joined the set and every member masks now.
        assert_eq!(
            scrub("?oauth_token=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?oauth_token=***"
        );
        assert_eq!(
            scrub("?auth_token=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?auth_token=***"
        );
        // The value grammar is the shared one: to whitespace or `&`, the
        // libpq quoted legs included, and a value may run to end of text.
        assert_eq!(
            scrub("?key=a b?key=c", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?key=*** b?key=***"
        );
        assert_eq!(
            scrub("?key=a=b", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?key=***"
        );
        assert_eq!(scrub("?sig=", RuleSet::URI_QUERY_CREDS_EXTENDED), "?sig=");
        assert_eq!(scrub("?sig", RuleSet::URI_QUERY_CREDS_EXTENDED), "?sig");
        assert_eq!(
            scrub("?key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?key=***"
        );
        // End-of-text values (the `#` fragment case is the caller's URL
        // splitting, the grammar sees only the query string).
        assert_eq!(
            scrub("https://h/p?sig=abc", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "https://h/p?sig=***"
        );
        // Quoted values, the libpq legs.
        assert_eq!(
            scrub("?key='a b'&x=1", RuleSet::URI_QUERY_CREDS_EXTENDED),
            "?key=***&x=1"
        );
        // The extended set is a SUPERSET lane: the shared six keep their
        // exact vectors under the extended rule too, and the lookbehind
        // grammar still answers to `libpq_conninfo_creds` only.
        assert_eq!(
            scrub(
                "host=h api_key=k password=p",
                RuleSet::URI_QUERY_CREDS_EXTENDED
            ),
            "host=h api_key=k password=p"
        );
        assert_eq!(
            scrub("host=h api_key=k password=p", RuleSet::LIBPQ_CONNINFO_CREDS),
            "host=h api_key=k password=***"
        );
        // The lookbehind grammar's name set stays the SHARED six: the
        // ops-standard names are URI-query keys (`key=k` at text start is
        // a libpq keyword shape no source names), so only the query
        // anchor extends.
        assert_eq!(
            scrub(
                "key=k password=p",
                RuleSet::LIBPQ_CONNINFO_CREDS | RuleSet::URI_QUERY_CREDS_EXTENDED
            ),
            "key=k password=***"
        );
    }

    #[test]
    fn the_six_shared_names_keep_their_vectors_under_every_lane() {
        // The byte-identity discipline, spelled: the base rule's and the
        // libpq rule's pinned vectors do not move when the extended rule
        // exists alongside them.
        for text in [
            "?password=x&passphrase=y&passwd=z&pwd=w",
            "?password=a b?pwd=c@d&passwd=e",
            "?password=a@b@c&x=1",
            "host=db PASSWORD='hun ter2'",
            "postgresql://h/db?sslpassword=p",
            "?aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY&x=1",
        ] {
            let base = scrub(
                text,
                RuleSet::URI_QUERY_CREDS | RuleSet::LIBPQ_CONNINFO_CREDS,
            );
            let extended = scrub(
                text,
                RuleSet::URI_QUERY_CREDS_EXTENDED | RuleSet::LIBPQ_CONNINFO_CREDS,
            );
            assert_eq!(base, extended, "{text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), base, "{text:?}");
        }
    }

    #[test]
    fn canonical_order_runs_userinfo_before_detail_with_escaped_detail_boundary() {
        // `uri_userinfo` runs before `pg_detail_lines` so DETAIL deletion cannot
        // eat the `@` anchor and leak the password, while the unconditional
        // fail-closed escaped-DETAIL boundary (shared with `pg_detail_lines`)
        // stops the mask before any accepted escaped `DETAIL:` marker —
        // plain, CRLF, double-`\r`, ExceptionGroup-guttered, or no-`@` — so
        // `pg_detail_lines` still drops the DETAIL payload in full.
        for (text, want_default, want_userinfo_only) in [
            (
                "pg://u:p\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:x@h')",
            ),
            (
                "pg://u:p\\r\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\r\\nDETAIL:x@h')",
            ),
            (
                "pg://u:p\\n||+DETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\n||+DETAIL:x@h')",
            ),
            (
                "pg://u:hunter2\\n    +   | DETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\n    +   | DETAIL:x@h')",
            ),
            (
                "pg://u:hunter2\\n\t| DETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\n\t| DETAIL:x@h')",
            ),
            (
                "pg://u:hunter2\\nDETAIL:no-at')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:no-at')",
            ),
            (
                "pg://u:foo\\r\\r\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\r\\nDETAIL:x@h')",
            ),
            (
                "pg://u:foo\\r\\nbar\\r\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\r\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@h\\nDETAIL:email=a@b,ssn=123')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:email=a@b,ssn=123')",
            ),
            (
                "pg://u:p@ss\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:  Key (email)=(a@b)')",
            ),
            (
                "pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
                "pg://u:***@db:5432/app')",
                "pg://u:***@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
            ),
            (
                "pg://u:\\nDETAIL:x@h')",
                "pg://u:')",
                "pg://u:\\nDETAIL:x@h')",
            ),
            (
                "pg://u:\\n    +   | DETAIL:x@h')",
                "pg://u:')",
                "pg://u:\\n    +   | DETAIL:x@h')",
            ),
            // Deliberately fail-closed when pathless `host:port` is glued
            // directly to an escaped `DETAIL:` marker; a path `/` ends the
            // authority before `\nDETAIL:` and preserves host and port.
            (
                "https://example.com:8080\\nDETAIL:connection refused')",
                "https://example.com:***')",
                "https://example.com:***\\nDETAIL:connection refused')",
            ),
            (
                "https://example.com:8080/api\\nDETAIL:connection refused')",
                "https://example.com:8080/api')",
                "https://example.com:8080/api\\nDETAIL:connection refused')",
            ),
            // Authority terminators (`/`, `?`, `#`, whitespace) end the
            // authority scan before `\nDETAIL:`: masking still requires a
            // genuine `@` before the terminator, while text without `@` ends
            // cleanly at the terminator.
            (
                "pg://u:pw@db?x=1\\nDETAIL:x@h')",
                "pg://u:***@db?x=1')",
                "pg://u:***@db?x=1\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@db#f\\nDETAIL:x@h')",
                "pg://u:***@db#f')",
                "pg://u:***@db#f\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@h \\nDETAIL:x@h')",
                "pg://u:***@h ')",
                "pg://u:***@h \\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw/app\\nDETAIL:x@h')",
                "pg://u:pw/app')",
                "pg://u:pw/app\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw?x=1\\nDETAIL:x@h')",
                "pg://u:pw?x=1')",
                "pg://u:pw?x=1\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw#f\\nDETAIL:x@h')",
                "pg://u:pw#f')",
                "pg://u:pw#f\\nDETAIL:x@h')",
            ),
            (
                "pg://u:s3cret \\nDETAIL:x@h')",
                "pg://u:s3cret ')",
                "pg://u:s3cret \\nDETAIL:x@h')",
            ),
        ] {
            // The default chain, not `LOG_RULES_ALL`: the opt-in
            // full-userinfo lane is a different (wider) userinfo mode with
            // its own pinned tests below.
            let full = scrub(text, RuleSet::DEFAULT);
            assert_eq!(full, want_default, "DEFAULT: {text:?}");
            assert_eq!(
                scrub(&full, RuleSet::DEFAULT),
                full,
                "DEFAULT idempotent: {text:?}"
            );

            let pair = scrub(text, RuleSet::URI_USERINFO | RuleSet::PG_DETAIL_LINES);
            assert_eq!(
                pair, want_default,
                "URI_USERINFO | PG_DETAIL_LINES: {text:?}"
            );
            assert_eq!(
                scrub(&pair, RuleSet::URI_USERINFO | RuleSet::PG_DETAIL_LINES),
                pair,
                "pair idempotent: {text:?}"
            );

            let uinfo = scrub(text, RuleSet::URI_USERINFO);
            assert_eq!(uinfo, want_userinfo_only, "URI_USERINFO: {text:?}");
            assert_eq!(
                scrub(&uinfo, RuleSet::URI_USERINFO),
                uinfo,
                "URI_USERINFO idempotent: {text:?}"
            );
        }
        // `pg_detail_lines` alone still drops the DETAIL run without touching userinfo.
        assert_eq!(
            scrub("pg://u:p\\nDETAIL:x@h')", RuleSet::PG_DETAIL_LINES),
            "pg://u:p')"
        );
    }

    #[test]
    fn identity_is_borrowed_exactly_when_nothing_fires() {
        assert!(matches!(
            scrub_log_text("plain text", RuleSet::ALL),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            scrub_log_text("plain", RuleSet::EMPTY),
            Cow::Borrowed(_)
        ));
        for rules in [
            RuleSet::PG_DETAIL_LINES,
            RuleSet::URI_USERINFO,
            RuleSet::COOKIE_HEADERS,
            RuleSet::URI_QUERY_CREDS,
            RuleSet::URI_QUERY_CREDS_EXTENDED,
            RuleSet::LIBPQ_CONNINFO_CREDS,
        ] {
            assert!(matches!(
                scrub_log_text("plain text", rules),
                Cow::Borrowed(_)
            ));
        }
        // The *** fixed points fire (and allocate) even though the spliced
        // output equals the input.
        assert_eq!(
            scrub_log_text("a://u:***@h", RuleSet::DEFAULT),
            "a://u:***@h"
        );
        assert!(matches!(
            scrub_log_text("a://u:***@h", RuleSet::DEFAULT),
            Cow::Owned(_)
        ));
        // The exact fast path must preserve the same fired-is-owned rule;
        // it bypasses the outer loop that enforces ownership elsewhere.
        assert!(matches!(
            scrub_log_text("a://u:***@h", RuleSet::URI_USERINFO),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("a://***@h", RuleSet::URI_USERINFO_FULL),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("plain text", RuleSet::URI_USERINFO_FULL),
            Cow::Borrowed(_)
        ));
        let both_userinfo = RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL;
        assert!(matches!(
            scrub_log_text("a://***@h", both_userinfo),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_log_text("plain text", both_userinfo),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn one_call_returns_the_bounded_fixed_point() {
        for text in [
            "a\nDETAIL: v\npg://u:pw@h/db?password=x",
            "E('x\\nDETAIL: K=(v)')",
            "pg://u:p\\nDETAIL:x@h')",
            "a://u:***@h",
            "?password=***",
        ] {
            let once = scrub(text, RuleSet::ALL);
            assert_eq!(scrub(&once, RuleSet::ALL), once, "{text:?}");
        }
    }

    #[test]
    fn a_param_mask_can_unblock_a_userinfo_match_on_a_later_round() {
        // Cross-rule multi-pass convergence: the first pass's conninfo value
        // eats the `/` capping the userinfo password run, so a later pass's
        // password span reaches the `@` and the userinfo rule fires; the next
        // pass re-matches the already-`***` password to itself, the fixed
        // point. The public call absorbs every pass, so its first result is
        // already stable.
        let text = "x://u:p&pwd=a/b&x@h";
        assert_eq!(
            scrub_log_text_once(text, RuleSet::DEFAULT),
            "x://u:p&pwd=***&x@h"
        );
        let out = scrub_log_text(text, RuleSet::DEFAULT);
        assert_eq!(out, "x://u:***@h");
        assert!(matches!(out, Cow::Owned(_)), "a firing call stays owned");
        assert_eq!(scrub_log_text(out.as_ref(), RuleSet::DEFAULT), out);
    }

    #[test]
    fn one_call_absorbs_two_value_changing_rounds() {
        // The quoted conninfo value masks its non-canonical glued tail in one
        // round, which deletes the `/` that capped the userinfo password run;
        // the userinfo rule fires on the next round. Two value-changing
        // rounds, pinned so a future one-round "optimization" cannot silently
        // ship a partially redacted value.
        let text = "x://u:p&pwd='a'/b&x@h";
        assert_eq!(
            scrub_log_text_once(text, RuleSet::DEFAULT),
            "x://u:p&pwd=***&x@h"
        );
        let second = scrub_log_text_once("x://u:p&pwd=***&x@h", RuleSet::DEFAULT);
        assert_eq!(second, "x://u:***@h");
        let out = scrub_log_text(text, RuleSet::DEFAULT);
        assert_eq!(out, second);
        assert_eq!(scrub_log_text(out.as_ref(), RuleSet::DEFAULT), out);
    }

    #[test]
    fn only_userinfo_takes_the_one_round_fast_path() {
        // The conninfo value masks its glued quote suffix in one round, so the
        // public call converges in one call; the fast path still stays
        // limited to the two proven one-round userinfo modes below.
        let text = "?pwd='a b'c&x=1";
        assert_eq!(
            scrub_log_text_once(text, RuleSet::URI_QUERY_CREDS),
            "?pwd=***&x=1"
        );
        assert_eq!(scrub(text, RuleSet::URI_QUERY_CREDS), "?pwd=***&x=1");
        // Both userinfo modes (and their combination) are one-round fixed
        // points: one round IS the public value, so the fast path cannot hide
        // a second-round change.
        let both = RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL;
        for (rules, text) in [
            (RuleSet::URI_USERINFO, "pg://u:p\\nDETAIL:x@h'"),
            (
                RuleSet::URI_USERINFO_FULL,
                "https://token@h postgres://u:p@db",
            ),
            (RuleSet::URI_USERINFO_FULL, "https://u:p@ss\\nDETAIL:x"),
            (both, "https://token@h postgres://u:p@db"),
            (both, "https://u:p@ss\\nDETAIL:x"),
        ] {
            let once = scrub_log_text_once(text, rules);
            assert_eq!(scrub_log_text(text, rules), once, "{text:?}");
        }
    }

    #[test]
    fn the_fail_closed_value_is_a_fixed_point_under_every_lane() {
        for rules in [RuleSet::ALL, RuleSet::DEFAULT]
            .into_iter()
            .chain(LogRule::ALL.iter().copied().map(RuleSet::from_rule))
        {
            assert_eq!(scrub_log_text(FAIL_CLOSED_SCRUB, rules), FAIL_CLOSED_SCRUB);
        }
    }

    #[test]
    fn cap_exhaustion_fails_closed() {
        // Two rounds of the two-value-changing-round input leave it still
        // changing, so the bounded helper returns the fail-closed value
        // rather than the unstable partial redaction.
        let text = "x://u:p&pwd='a'/b&x@h";
        let capped = scrub_log_text_bounded(text, RuleSet::DEFAULT, 2);
        assert!(matches!(capped, Cow::Owned(_)));
        assert_eq!(capped, FAIL_CLOSED_SCRUB);
        // Two changes followed by a confirming third round: two rounds
        // exhaust while still changing, while three return the fixed point.
        assert_eq!(
            scrub_log_text_bounded(text, RuleSet::DEFAULT, 3),
            "x://u:***@h"
        );
        assert_eq!(
            scrub_log_text_bounded(text, RuleSet::DEFAULT, 4),
            "x://u:***@h"
        );
        // The production budget absorbs the same input to its true fixed
        // point, so the fallback is a cap artifact, not a policy on input.
        assert_eq!(
            scrub_log_text_bounded(text, RuleSet::DEFAULT, MAX_SCRUB_ROUNDS),
            "x://u:***@h"
        );
    }

    #[test]
    fn empty_input_is_identity() {
        assert!(matches!(scrub_log_text("", RuleSet::ALL), Cow::Borrowed(_)));
    }

    #[test]
    fn the_rule_presets_select_the_documented_sets() {
        // The default is exactly the eleven high-precision bits; ALL adds the
        // nine opt-in lanes and nothing else.
        let default_bits = RuleSet::URI_USERINFO.0
            | RuleSet::PG_DETAIL_LINES.0
            | RuleSet::AUTH_HEADERS.0
            | RuleSet::COOKIE_HEADERS.0
            | RuleSet::OAUTH_TOKENS.0
            | RuleSet::JWT_TOKENS.0
            | RuleSet::PRESIGNED_URL_SIGS.0
            | RuleSet::URI_QUERY_CREDS.0
            | RuleSet::URI_QUERY_CREDS_EXTENDED.0
            | RuleSet::LIBPQ_CONNINFO_CREDS.0
            | RuleSet::SECRET_TOKENS.0;
        assert_eq!(RuleSet::DEFAULT.0, default_bits);
        assert_eq!(
            RuleSet::ALL.0,
            default_bits
                | RuleSet::PEM_KEY_TRUNCATED.0
                | RuleSet::URI_USERINFO_FULL.0
                | RuleSet::BARE_BEARER.0
                | RuleSet::URI_QUERY_CREDS_BARE.0
                | RuleSet::AUTH_HEADERS_EXTENDED.0
                | RuleSet::URI_USERINFO_PASSWORDLESS.0
                | RuleSet::AUTH_HEADERS_STRICT.0
                | RuleSet::BARE_BEARER_STRICT.0
                | RuleSet::API_KEY_HEADERS.0
        );
        assert_eq!(LOG_RULES_DEFAULT_NAMES.len(), 11);
        assert_eq!(LOG_RULES_ALL_NAMES.len(), 20);
        assert_eq!(LOG_RULES_ALL_NAMES[..11], LOG_RULES_DEFAULT_NAMES);
        assert_eq!(
            LOG_RULES_ALL_NAMES[11..],
            [
                "pem_key_truncated",
                "uri_userinfo_full",
                "bare_bearer",
                "uri_query_creds_bare",
                "auth_headers_extended",
                "uri_userinfo_passwordless",
                "auth_headers_strict",
                "bare_bearer_strict",
                "api_key_headers",
            ],
            "the opt-in lanes are appended last"
        );
        for &name in LOG_RULES_ALL_NAMES {
            assert_eq!(
                RuleSet::from_name(name),
                LogRule::from_name(name).map(RuleSet::from_rule)
            );
        }
        assert_eq!(RuleSet::from_name("not_a_rule"), None);
    }

    #[test]
    fn the_all_preset_composes_optin_lanes_with_the_default_chain() {
        // One assembled payload through the real entry point: a passwordless
        // authority, an escaped DETAIL run, a framed Authorization header, a
        // bare short Bearer token, a JWT, query credentials, and a vendor
        // secret. The default chain spares the opt-in shapes.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK";
        let text = format!(
            "provision failed: postgres://worker@db.internal:5432/prod\n\
             JobError('duplicate key\\nDETAIL:  Key (email)=(a@b) exists.')\n\
             Authorization: Bearer framed-token-1234567890\n\
             Bearer status-secret and token {jwt}\n\
             GET https://api.internal/v1?access_token=t1&password=hunter2\n\
             AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        );
        assert_eq!(
            scrub(&text, RuleSet::ALL),
            "provision failed: postgres://***@db.internal:5432/prod\n\
             JobError('duplicate key')\n\
             Authorization: Bearer ***\n\
             Bearer *** and token ***\n\
             GET https://api.internal/v1?access_token=***&password=***\n\
             AWS_SECRET_ACCESS_KEY=***"
        );
        assert_eq!(
            scrub(&text, RuleSet::DEFAULT),
            "provision failed: postgres://worker@db.internal:5432/prod\n\
             JobError('duplicate key')\n\
             Authorization: Bearer ***\n\
             Bearer status-secret and token ***\n\
             GET https://api.internal/v1?access_token=***&password=***\n\
             AWS_SECRET_ACCESS_KEY=***"
        );
    }

    #[test]
    fn cookie_headers_mask_entire_values_and_ignore_prose() {
        for (text, want) in [
            ("Cookie: sid=abc; theme=dark", "Cookie: ***"),
            (
                "Set-Cookie: sid=\"abc\"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly",
                "Set-Cookie: ***",
            ),
            ("cookie: __Host-sid=xyz; a=1", "cookie: ***"),
            ("SET-COOKIE: empty=; sid=secret", "SET-COOKIE: ***"),
            ("\"Cookie\": \"sid=abc; b=2\"", "\"Cookie\": \"***\""),
            ("\"set-cookie\": \"sid=abc\"", "\"set-cookie\": \"***\""),
            ("'Cookie': 'sid=abc; b=2'", "'Cookie': '***'"),
            (r#"\"Cookie\": \"sid=abc; b=2\""#, r#"\"Cookie\": \"***\""#),
            (
                r#"\'Set-Cookie\': \'sid=abc; Path=/\'"#,
                r#"\'Set-Cookie\': \'***\'"#,
            ),
            (
                "curl -H 'Cookie: sid=\"abc\"; b=2' https://example.com",
                "curl -H 'Cookie: ***' https://example.com",
            ),
            ("Error('Cookie: sid=abc')", "Error('Cookie: ***')"),
            (
                "Cookie: a=1; b=2\r\nNext-Header: ok",
                "Cookie: ***\r\nNext-Header: ok",
            ),
            (
                r"'Host: a\r\nCookie: sid=abc\r\nUA: b'",
                r"'Host: a\r\nCookie: ***\r\nUA: b'",
            ),
            // JSON and Python-repr structured records preserve the enclosing
            // closing quote and sibling fields (including optional spaces/tabs
            // before `,`/`}`/`]` or pretty-printed newlines), while escaped
            // quotes inside JSON strings stay consumed as part of the cookie value.
            (
                r#"{"msg":"request had cookie: sid=abc","level":"INFO","request_id":"r1"}"#,
                r#"{"msg":"request had cookie: ***","level":"INFO","request_id":"r1"}"#,
            ),
            (
                r#"{"ts":"2026-06-01T00:00:00Z","msg":"inbound headers: Cookie: sid=abc; theme=dark","level":"INFO","request_id":"r1"}"#,
                r#"{"ts":"2026-06-01T00:00:00Z","msg":"inbound headers: Cookie: ***","level":"INFO","request_id":"r1"}"#,
            ),
            (
                r#"{"msg":"Cookie: sid=\"abc\"; theme=dark","level":"INFO"}"#,
                r#"{"msg":"Cookie: ***","level":"INFO"}"#,
            ),
            (
                r#"{"msg":"hdr Cookie: sid=\"abc\"; theme=dark","level":"INFO"}"#,
                r#"{"msg":"hdr Cookie: ***","level":"INFO"}"#,
            ),
            (
                r#"{"msg":"hdr Cookie: sid=abc\\","level":"INFO"}"#,
                r#"{"msg":"hdr Cookie: ***","level":"INFO"}"#,
            ),
            (r#"{"msg":"Cookie: sid=abc"}"#, r#"{"msg":"Cookie: ***"}"#),
            (
                r#"{"msg":"req Cookie: sid=abc"}"#,
                r#"{"msg":"req Cookie: ***"}"#,
            ),
            (
                r#"{"msg": "hdr Cookie: sid=abc" }"#,
                r#"{"msg": "hdr Cookie: ***" }"#,
            ),
            (
                r#"{"msg": "hdr Cookie: sid=abc"  ,"level":"INFO"}"#,
                r#"{"msg": "hdr Cookie: ***"  ,"level":"INFO"}"#,
            ),
            (
                "{\n  \"msg\": \"hdr Cookie: sid=abc\"\n}",
                "{\n  \"msg\": \"hdr Cookie: ***\"\n}",
            ),
            (
                "{\r\n  \"msg\": \"hdr Cookie: sid=abc\"  \r\n}",
                "{\r\n  \"msg\": \"hdr Cookie: ***\"  \r\n}",
            ),
            (
                r#"["Cookie: sid=abc", "other"]"#,
                r#"["Cookie: ***", "other"]"#,
            ),
            (
                r#"["req Cookie: sid=abc", "other"]"#,
                r#"["req Cookie: ***", "other"]"#,
            ),
            (r#"["req Cookie: sid=abc"]"#, r#"["req Cookie: ***"]"#),
            (
                "{'msg': 'Cookie: sid=abc', 'level': 'INFO'}",
                "{'msg': 'Cookie: ***', 'level': 'INFO'}",
            ),
            (
                "{'msg': 'req Cookie: sid=abc', 'level': 'INFO'}",
                "{'msg': 'req Cookie: ***', 'level': 'INFO'}",
            ),
            (
                r#"{"msg": "curl -H \"Cookie: sid=abc\" https://api.example.com/v1", "status": 401}"#,
                r#"{"msg": "curl -H \"Cookie: ***\" https://api.example.com/v1", "status": 401}"#,
            ),
            (
                r#"{"msg": "curl -H \'Cookie: sid=abc\' https://api.example.com/v1"}"#,
                r#"{"msg": "curl -H \'Cookie: ***\' https://api.example.com/v1"}"#,
            ),
            (
                r#"\\"Cookie: sid=abc" trailing"#,
                r#"\\"Cookie: ***" trailing"#,
            ),
            (
                r#"{\"msg\":\"Cookie: sid=abc\",\"level\":\"INFO\"}"#,
                r#"{\"msg\":\"Cookie: ***\",\"level\":\"INFO\"}"#,
            ),
            // Raw HTTP headers, bare headers inside double-escaped strings,
            // mid-field space-separated logfmt, and genuinely unterminated bare
            // headers fail closed to EOL/EOF.
            ("Cookie: sid=\"abc\"; theme=dark", "Cookie: ***"),
            ("Cookie: sid=abc; raw=\"unterminated", "Cookie: ***"),
            (r"Cookie: sid=abc\rNext: ok", r"Cookie: ***\rNext: ok"),
            (
                r#"{\"msg\":\"hdr Cookie: sid=abc\",\"level\":\"INFO\"}"#,
                r#"{\"msg\":\"hdr Cookie: ***"#,
            ),
            (
                r#"level=info msg="hdr Cookie: sid=abc" request_id=r1"#,
                r#"level=info msg="hdr Cookie: ***"#,
            ),
        ] {
            let masked = scrub(text, RuleSet::COOKIE_HEADERS);
            assert_eq!(masked, want, "{text:?}");
            // Strict 1-round fixed point and identity borrow on masked output.
            assert!(
                matches!(
                    scrub_log_text(&masked, RuleSet::COOKIE_HEADERS),
                    Cow::Borrowed(_)
                ),
                "expected identity borrow after masking {text:?} -> {masked:?}"
            );
        }
        // Benign prose, non-cookie header names, and already-masked headers stay untouched.
        for text in [
            "cookie: chocolate chip",
            "No cookie: retrying",
            "baked a cookie: delicious",
            "{\"cookie\": \"enabled\"}",
            "accept_cookie: sid=abc",
            "my-cookie: sid=abc",
            "X-Cookie: sid=abc",
            "X-Set-Cookie: sid=abc",
            "Cookie2: sid=abc",
            "Cookie: ***",
            "Set-Cookie: ***",
            "Cookie:\nsid=abc",
        ] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::COOKIE_HEADERS),
                    Cow::Borrowed(_)
                ),
                "expected identity borrow for {text:?}"
            );
            assert!(
                LogRule::CookieHeaders.spans(text).is_empty(),
                "expected no spans for {text:?}"
            );
        }
    }

    #[test]
    fn aws_secret_access_key_masks_in_shared_query_and_conninfo_lanes() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        for (text, rules, want) in [
            (
                format!("AWS_SECRET_ACCESS_KEY={secret}"),
                RuleSet::LIBPQ_CONNINFO_CREDS,
                "AWS_SECRET_ACCESS_KEY=***",
            ),
            (
                format!("export AWS_SECRET_ACCESS_KEY={secret}+a="),
                RuleSet::DEFAULT,
                "export AWS_SECRET_ACCESS_KEY=***",
            ),
            (
                format!("aws_secret_access_key = \"{secret}\""),
                RuleSet::LIBPQ_CONNINFO_CREDS,
                "aws_secret_access_key = ***",
            ),
            (
                format!("?aws_secret_access_key={secret}&ok=1"),
                RuleSet::URI_QUERY_CREDS,
                "?aws_secret_access_key=***&ok=1",
            ),
        ] {
            assert_eq!(scrub(&text, rules), want, "{text:?}");
        }
        for untouched in [
            "xaws_secret_access_key=secret",
            r#"{"aws_secret_access_key": "secret123"}"#,
            "aws_secret_access_key: secret123",
        ] {
            for rules in [
                RuleSet::URI_QUERY_CREDS,
                RuleSet::LIBPQ_CONNINFO_CREDS,
                RuleSet::DEFAULT,
            ] {
                assert!(
                    matches!(scrub_log_text(untouched, rules), Cow::Borrowed(_)),
                    "expected identity borrow for {untouched:?} under {rules:?}"
                );
            }
        }
    }

    #[test]
    fn auth_headers_preserve_the_frame_and_mask_the_value() {
        for (text, want) in [
            ("Authorization: Bearer abc.def", "Authorization: Bearer ***"),
            ("Authorization: Token abc", "Authorization: Token ***"),
            (
                "Authorization: Basic dXNlcjpwYXNz",
                "Authorization: Basic ***",
            ),
            ("aUTHORIZATION: bEaReR abc", "aUTHORIZATION: bEaReR ***"),
            ("sent bearer a123456789012345 ok", "sent bearer *** ok"),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), want, "{text:?}");
        }
        // The quoted and escaped frames keep their own punctuation.
        for (text, want) in [
            (
                "\"Authorization\": \"Bearer abc\"",
                "\"Authorization\": \"Bearer ***\"",
            ),
            (
                "'Authorization': 'Bearer abc'",
                "'Authorization': 'Bearer ***'",
            ),
            (
                "\\\"Authorization\\\": \\\"Bearer abc\\\"",
                "\\\"Authorization\\\": \\\"Bearer ***\\\"",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), want, "{text:?}");
        }
        // A bare value that fails the guards is prose, not a credential, and
        // the separator may not cross a newline.
        for text in [
            "Basic information follows",
            "Token rotation is due",
            "Authorization: Bearer\nabc",
            "Bearer",
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), text, "{text:?}");
        }
    }

    #[test]
    fn bare_auth_schemes_require_length_and_digit_guards() {
        for text in [
            "bearer bond custodian",
            "bearer of bad news",
            "token revocation service",
            "token rate-limiting-algorithm",
            "basic authentication reviewer",
            "Bearer abcdefghijklmnop",
            "Token abcdefghijklmnop",
            "Basic abcdefghijklmnop",
            "Bearer a12345678901234",
            "Token a12345678901234",
            "Basic a12345678901234",
            "Bearer ***",
            "Token ***",
            "Basic ***",
        ] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::AUTH_HEADERS),
                    Cow::Borrowed(_)
                ),
                "expected identity borrow for {text:?}"
            );
            assert!(
                LogRule::AuthHeaders.spans(text).is_empty(),
                "expected no spans for {text:?}"
            );
        }
        for (text, want) in [
            ("Bearer a123456789012345", "Bearer ***"),
            ("Token ghp_0123456789abcdef", "Token ***"),
            ("Basic dXNlcjpwYXNzMTIzNDU2", "Basic ***"),
            ("basic\tdXNlcjpwYXNzMTIzNDU2", "basic\t***"),
            ("Bearer Basic dXNlcjpwYXNzMTIzNDU2", "Bearer Basic ***"),
            (
                "Bearer Authorization: Bearer short",
                "Bearer Authorization: Bearer ***",
            ),
            ("Authorization: Bearer short", "Authorization: Bearer ***"),
            (
                "Authorization: Token abcdefghijklmnop",
                "Authorization: Token ***",
            ),
            ("Authorization: Basic short", "Authorization: Basic ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_masks_the_strong_and_hyphenated_shapes() {
        for (text, want) in [
            // The strong shape (len >= 6, any scheme case): an ASCII digit.
            ("Bearer ab1234", "Bearer ***"),
            ("bearer ab1234", "bearer ***"),
            ("BEARER ab1234", "BEARER ***"),
            // ... a non-hyphen token punctuation byte.
            ("Bearer abc.def", "Bearer ***"),
            ("Bearer abc_def", "Bearer ***"),
            ("Bearer abc+def", "Bearer ***"),
            ("Bearer abc/def", "Bearer ***"),
            ("Bearer abcde=", "Bearer ***"),
            ("Bearer abc~de", "Bearer ***"),
            // ... or internal mixed case.
            ("Bearer abCdef", "Bearer ***"),
            // The hyphenated shape (len >= 8, uppercase-B scheme).
            ("Bearer status-secret", "Bearer ***"),
            ("BEARER api-token", "BEARER ***"),
            // Only the token span masks; the frame and a structural closer stay.
            ("curl -H 'Bearer status-secret'", "curl -H 'Bearer ***'"),
            ("(Bearer ab1234)", "(Bearer ***)"),
            ("Bearer ab1234, next", "Bearer ***, next"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(text, RuleSet::BARE_BEARER),
                want,
                "{text:?} is a one-round value"
            );
        }
    }

    #[test]
    fn bare_bearer_leaves_prose_and_malformed_candidates_alone() {
        for text in [
            // Lowercase hyphenated prose: the hyphenated shape needs the
            // uppercase-B scheme, so financial prose keeps its words.
            "bearer non-transferable",
            "bearer co-signer",
            "bearer status-secret",
            // A plain single word carries no shape tell.
            "Bearer secretword",
            "bearer secretword",
            // Below the strong floor, and below the hyphenated floor when the
            // hyphen is the only tell.
            "Bearer ab12",
            "Bearer ab-cd",
            "Bearer ab-cdef",
            // Digits and punctuation with no ASCII letter.
            "Bearer 123456",
            "Bearer 12-34-56-78",
            "Bearer ...",
            // Only `Bearer` opens this rule.
            "Token ab1234",
            "Basic ab1234",
            // Horizontal whitespace only: a newline is not a separator.
            "Bearer\nab1234",
            // A reserved `key:` anchor whose name must survive for the
            // downstream rules.
            "Bearer Authorization: Bearer short",
            "Bearer access_token: secret123",
            "Bearer Set-Cookie: sid=secret123",
            "Bearer accessToken: secret123",
            // No valid token run at all (the `***` fixed point included).
            "Bearer ***",
            "Bearer ",
            "Bearer",
            // Hyphens that no alphanumeric pair flanks.
            "Bearer -abcdefg",
            "Bearer abcdefg-",
            "Bearer ab--cdefg",
            // The left anchor blocks a mid-word scheme.
            "fooBearer ab1234",
            "abBearer ab1234",
            "_Bearer ab1234",
        ] {
            assert!(
                matches!(scrub_log_text(text, RuleSet::BARE_BEARER), Cow::Borrowed(_)),
                "expected identity borrow for {text:?}"
            );
            assert!(
                LogRule::BareBearer.spans(text).is_empty(),
                "expected no spans for {text:?}"
            );
        }
    }

    #[test]
    fn bare_bearer_masks_punctuation_and_escaped_whitespace_delimited_tokens() {
        // Every delimiter this lane admits after the run: the value masks
        // whole, the delimiter stays, and neither shape keeps any of the
        // secret. The first three rows are the reported shapes and the fourth
        // is the query-string one, whose `?auth=` value the query pass then
        // masks once the surviving `Bearer` keyword stops hiding it.
        for (text, want) in [
            (
                "upstream said Bearer abc123secret: token expired",
                "upstream said Bearer ***: token expired",
            ),
            ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
            ("Bearer abc123secret#", "Bearer ***#"),
            (
                "callback url=https://api.test/cb?auth=Bearer abc123secret&",
                "callback url=https://api.test/cb?auth=Bearer ***&",
            ),
            ("Bearer abc123secret?", "Bearer ***?"),
            ("Bearer abc123secret|", "Bearer ***|"),
            ("Bearer abc123secret!", "Bearer ***!"),
            ("Bearer abc123secret&next=1", "Bearer ***&next=1"),
            // A direct `:` ends the phrase before end of text, whitespace, or
            // a literal escaped whitespace spelling.
            ("Bearer abc123secret:", "Bearer ***:"),
            ("Bearer abc123secret: ", "Bearer ***: "),
            ("Bearer abc123secret:\t", "Bearer ***:\t"),
            ("Bearer abc123secret:\n", "Bearer ***:\n"),
            ("Bearer abc123secret:\\n", "Bearer ***:\\n"),
            ("Bearer abc123secret\\n", "Bearer ***\\n"),
            ("Bearer abc123secret\\r", "Bearer ***\\r"),
            ("Bearer abc123secret\\t", "Bearer ***\\t"),
            // A padded run is never a key anchor, so its colon needs no
            // reserved-name check.
            ("Bearer YWJjMTIz==:", "Bearer ***:"),
            ("Bearer YWJjMTIz==: expired", "Bearer ***: expired"),
            ("Bearer YWJjMTIz==!", "Bearer ***!"),
            ("Bearer abc123secret!!", "Bearer ***!!"),
            // Framed quotes carry the same delimiters: a plain closer needs no
            // guard, an escaped one is admitted inside its matching frame.
            ("\"Bearer abc123secret\"!", "\"Bearer ***\"!"),
            ("\"Bearer abc123secret\"&k=v", "\"Bearer ***\"&k=v"),
            ("'Bearer abc123secret'#frag", "'Bearer ***'#frag"),
            ("\\\"Bearer abc123secret\\\"\\n", "\\\"Bearer ***\\\"\\n"),
            (
                "{\"msg\": \"retry with Bearer abc123secret!\"}",
                "{\"msg\": \"retry with Bearer ***!\"}",
            ),
        ] {
            for shape in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                let out = scrub(text, shape);
                assert_eq!(out, want, "{text:?} under {shape:?}");
                assert!(
                    !out.contains("abc123secret") && !out.contains("YWJjMTIz"),
                    "{text:?} leaked under {shape:?}: {out:?}"
                );
                assert_eq!(
                    scrub(&out, shape),
                    out,
                    "{text:?} is a one-round fixed point"
                );
                assert_eq!(
                    scrub_log_text_once(text, shape),
                    want,
                    "{text:?} is a one-round value"
                );
            }
            let all_out = scrub(text, RuleSet::ALL);
            assert!(
                !all_out.contains("abc123secret") && !all_out.contains("YWJjMTIz"),
                "{text:?} leaked under RuleSet::ALL: {all_out:?}"
            );
        }
    }

    #[test]
    fn bare_bearer_reported_shapes_mask_exactly_under_all_rules() {
        for (text, want) in [
            (
                "upstream said Bearer abc123secret: token expired",
                "upstream said Bearer ***: token expired",
            ),
            ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
            ("Bearer abc123secret#", "Bearer ***#"),
            (
                "callback url=https://api.test/cb?auth=Bearer abc123secret&",
                "callback url=https://api.test/cb?auth=*** ***&",
            ),
        ] {
            let out = scrub(text, RuleSet::ALL);
            assert_eq!(out, want, "{text:?}");
            assert!(!out.contains("abc123secret"), "{text:?} leaked: {out:?}");
        }
    }

    #[test]
    fn bare_bearer_punctuation_keeps_urls_key_frames_and_challenges_whole() {
        // The widened boundary must not turn token material, a reserved
        // `key:` anchor, or an unframed challenge parameter into a credential.
        for text in [
            // A colon inside token material is value content.
            "Bearer host123:8080",
            "Bearer https123://example.com",
            "Bearer user123:pass",
            "Bearer key123:\"val\"",
            "Bearer abc123secret:expired",
            "{\"msg\":\"Bearer abc123secret:\"}",
            // Reserved `key:` anchors keep their names instead of being
            // overwritten as token values.
            "Bearer Authorization: secret",
            "Bearer proxy_authorization: secret",
            "Bearer x-proxy-authorization: secret",
            "Bearer my-proxy-authorization: secret",
            "Bearer Set-Cookie: sid=secret",
            "Bearer x-api-key: secret",
            "Bearer access_token: secret",
            // Bytes this lane still rejects: an email, percent-encoding, a
            // pre-masked value, function/indexing/template syntax, a
            // backtick, and a general backslash.
            "Bearer abc123secret@example.com",
            "Bearer abc123secret%20bar",
            "Bearer ab1234***",
            "Bearer abc123secret(x)",
            "Bearer abc123secret[0]",
            "Bearer abc123secret{obj}",
            "Bearer abc123secret<tag>",
            "Bearer abc123secret$var",
            "Bearer abc123secret^caret",
            "Bearer realm=`cmd`",
            "Bearer abc123secret\\q",
            // An unframed challenge parameter keeps its quote and delimiters.
            "Bearer realm=\"!admin\"",
            "Bearer realm=\"#1\"",
            "Bearer realm=\"&all\"",
            "Bearer realm=\"\\nval\"",
            // New post-quote delimiters still require a matching opening frame.
            "Bearer abc123secret\\\"!",
            "\\\"Bearer abc123secret\\'\\n",
        ] {
            for shape in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                assert_eq!(scrub(text, shape), text, "{text:?} under {shape:?}");
                assert!(
                    LogRule::BareBearer.spans(text).is_empty(),
                    "expected no spans for {text:?}"
                );
            }
        }
        // An underscore blocks the word-byte rule, so these names are not
        // anchors: the run is a credential and the colon closes its phrase.
        for (text, want) in [
            ("Bearer x-proxy_authorization: secret", "Bearer ***: secret"),
            ("Bearer my_authorization: secret", "Bearer ***: secret"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_punctuation_stays_monotonic_and_preserves_correlation_tokens() {
        // Admitting `!`/`?`/`#`/`|` must not regress the header names whose
        // `=`-anchored values `api_key_headers` and `auth_headers` scrub.
        for (text, want) in [
            ("Bearer x-api-key=!secret", "Bearer x-api-key=***"),
            ("Bearer api_key= secret", "Bearer api_key= ***"),
            ("Bearer authorization= secret", "Bearer authorization= ***"),
            ("Bearer password=!secret", "Bearer password=***"),
            ("Bearer x_goog_api_key=!secret", "Bearer x_goog_api_key=***"),
        ] {
            let out = scrub(text, RuleSet::ALL);
            assert_eq!(out, want, "{text:?}");
            assert!(!out.contains("secret"), "{text:?} leaked: {out:?}");
        }
        // Sweep every reserved header and OAuth name so none of them can be
        // overwritten by either bare lane and all of them scrub their value
        // under `RuleSet::ALL`.
        let mut reserved_cases = Vec::new();
        for name in AUTH_HEADER_NAMES.iter().chain(API_KEY_HEADER_NAMES.iter()) {
            reserved_cases.push(format!("Bearer {name}=!SECRETVALUE"));
            reserved_cases.push(format!("Bearer {name}= SECRETVALUE"));
            reserved_cases.push(format!("Bearer {name}: SECRETVALUE"));
        }
        for name in COOKIE_HEADER_NAMES {
            reserved_cases.push(format!("Bearer {name}: sid=SECRETVALUE"));
        }
        for name in OAUTH_KEY_NAMES {
            reserved_cases.push(format!("Bearer {name}: SECRETVALUE"));
        }
        for text in &reserved_cases {
            for bare in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                assert_eq!(scrub(text, bare), *text, "{text:?} under {bare:?}");
            }
            let out = scrub(text, RuleSet::ALL);
            assert!(!out.contains("SECRETVALUE"), "{text:?} leaked: {out:?}");
        }
        // A composed correlation token is already the redacted form, so the
        // bare lanes leave it while the wider `auth_headers` arm in
        // `LOG_RULES_ALL` masks the whole value.
        for token in ["AKIA~d46f248e6407!", "AKIA~d46f248e6407&"] {
            let text = format!("Bearer {token}");
            for shape in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                assert_eq!(scrub(&text, shape), text, "{text:?} under {shape:?}");
            }
            assert_eq!(scrub(&text, RuleSet::ALL), "Bearer ***", "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_preserves_assignment_anchors_and_escaped_frames() {
        // The four guards, one row per documented decision: the bare lane may
        // never overwrite an assignment anchor or a header frame, and it must
        // accept the singly escaped quote frames it used to miss. Every row
        // also pins that one round already reaches its final value.
        for (text, want) in [
            // Guard 1: a spaced or quoted `=`/`:` keeps the key/header name.
            ("Bearer access_token = val", "Bearer access_token = val"),
            ("Bearer access_token : val", "Bearer access_token : val"),
            (
                "{\"Bearer access_token\": \"secret123\"}",
                "{\"Bearer access_token\": \"secret123\"}",
            ),
            (
                "{\"Bearer access_token \": \"secret123\"}",
                "{\"Bearer access_token \": \"secret123\"}",
            ),
            (
                "{\"Bearer Set-Cookie\": \"sid=secret123\"}",
                "{\"Bearer Set-Cookie\": \"sid=secret123\"}",
            ),
            (
                "\\\"Bearer access_token\\\": \\\"secret123\\\"",
                "\\\"Bearer access_token\\\": \\\"secret123\\\"",
            ),
            // Guard 2: a reserved `=`-anchored credential key keeps its anchor.
            (
                "Bearer password=\"my-real-db-password\"",
                "Bearer password=\"my-real-db-password\"",
            ),
            ("Bearer password=\")secret\"", "Bearer password=\")secret\""),
            ("Bearer password=)secret", "Bearer password=)secret"),
            ("Bearer password==>secret", "Bearer password==>secret"),
            (
                "Bearer access_token==>secret",
                "Bearer access_token==>secret",
            ),
            ("Bearer password= mysecret", "Bearer password= mysecret"),
            ("Bearer access_token= ***", "Bearer access_token= ***"),
            (
                "\"Bearer password=\" my secret\"",
                "\"Bearer password=\" my secret\"",
            ),
            // Suffix-anchored reserved keys keep their anchor just as the
            // OAuth and conninfo passes anchor them.
            (
                "Bearer db.access_token= SECRETVALUE",
                "Bearer db.access_token= SECRETVALUE",
            ),
            (
                "Bearer svc/password= SECRETVALUE",
                "Bearer svc/password= SECRETVALUE",
            ),
            (
                "Bearer prod-client_secret= SECRETVALUE",
                "Bearer prod-client_secret= SECRETVALUE",
            ),
            (
                "Bearer x~id_token= SECRETVALUE",
                "Bearer x~id_token= SECRETVALUE",
            ),
            ("Bearer a+pwd= SECRETVALUE", "Bearer a+pwd= SECRETVALUE"),
            (
                "Bearer .password= SECRETVALUE",
                "Bearer .password= SECRETVALUE",
            ),
            // Uppercase and mixed-case reserved keys preserve their anchor too.
            (
                "Bearer PASSWORD= SECRETVALUE",
                "Bearer PASSWORD= SECRETVALUE",
            ),
            (
                "Bearer Access_Token= SECRETVALUE",
                "Bearer Access_Token= SECRETVALUE",
            ),
            (
                "Bearer CLIENTSECRET= SECRETVALUE",
                "Bearer CLIENTSECRET= SECRETVALUE",
            ),
            (
                "Bearer db.ACCESS_TOKEN= SECRETVALUE",
                "Bearer db.ACCESS_TOKEN= SECRETVALUE",
            ),
            // ASCII-word-preceded names are not anchored credential keys, and
            // `&` ends the value before any secret can follow.
            (
                "Bearer myaccess_token= SECRETVALUE",
                "Bearer *** SECRETVALUE",
            ),
            ("Bearer notpassword= SECRETVALUE", "Bearer *** SECRETVALUE"),
            ("Bearer db_password= SECRETVALUE", "Bearer *** SECRETVALUE"),
            ("Bearer password= &x=1", "Bearer *** &x=1"),
            ("Bearer db.access_token= &x=1", "Bearer *** &x=1"),
            // ... while a non-reserved padded token still masks.
            ("Bearer dG9rZW4= next", "Bearer *** next"),
            ("Bearer dG9rZW4= rejected", "Bearer *** rejected"),
            ("Bearer dG9rZW4==>secret", "Bearer ***>secret"),
            // Guard 3: a closing quote must end at a clean boundary; a
            // matching opening frame also accepts its enclosing outer quote.
            (
                "WWW-Authenticate: Bearer realm=\"admin\", error=\"invalid_token\"",
                "WWW-Authenticate: Bearer realm=\"admin\", error=\"invalid_token\"",
            ),
            ("Bearer realm=\" admin\"", "Bearer realm=\" admin\""),
            ("Bearer realm=\"\"", "Bearer realm=\"\""),
            ("Bearer dG9rZW4=\" next", "Bearer dG9rZW4=\" next"),
            ("\"Bearer dG9rZW4=\" next", "\"Bearer ***\" next"),
            (
                "curl -H 'Bearer dG9rZW4=' https://x",
                "curl -H 'Bearer ***' https://x",
            ),
            (
                "{\"msg\": \"failed Bearer dG9rZW4=\"}",
                "{\"msg\": \"failed Bearer ***\"}",
            ),
            (
                "{\"msg\": \"failed Bearer dG9rZW4=\" , \"k\": 1}",
                "{\"msg\": \"failed Bearer ***\" , \"k\": 1}",
            ),
            // The escaped repr/JSON frames the boundary set used to miss.
            ("\\\"Bearer dG9rZW4=\\\"", "\\\"Bearer ***\\\""),
            ("\\'Bearer dG9rZW4=\\'", "\\'Bearer ***\\'"),
            ("\\\"Bearer ab1234\\\"", "\\\"Bearer ***\\\""),
            // Even backslash parity before an opening quote is a plain quote:
            // it pairs with a plain closer and does not pair with an escaped
            // closer before an outer quote or content.
            (r#"\\"Bearer dG9rZW4=" next"#, r#"\\"Bearer ***" next"#),
            (r#"\\"Bearer dG9rZW4=\"""#, r#"\\"Bearer dG9rZW4=\"""#),
            (
                r#"\\"Bearer dG9rZW4=\" next"#,
                r#"\\"Bearer dG9rZW4=\" next"#,
            ),
            // ... and an enclosing outer quote after a matching frame.
            ("'\"Bearer dG9rZW4=\"'", "'\"Bearer ***\"'"),
            ("\"\\\"Bearer dG9rZW4=\\\"\"", "\"\\\"Bearer ***\\\"\""),
            // Guard 4: a spaced quote after the `=` is a spaced assignment.
            ("Bearer abc.def= \"val\"", "Bearer abc.def= \"val\""),
            ("Bearer abc.def= \\\"val\\\"", "Bearer abc.def= \\\"val\\\""),
            // The shape guard still fires on a padded token whose padding is
            // token content.
            ("Bearer abcde=", "Bearer ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(text, RuleSet::BARE_BEARER),
                want,
                "{text:?} is a one-round value"
            );
        }
    }

    #[test]
    fn bare_bearer_stays_monotonic_over_the_default_chain() {
        // Each row is text `LOG_RULES_DEFAULT` already scrubs: enabling the
        // opt-in lane (or `RuleSet::ALL`) must never re-expose that secret.
        for (text, want) in [
            (
                "Bearer access_token=\"my-real-oauth-secret-value\"",
                "Bearer access_token=\"***\"",
            ),
            (
                "Bearer password=\"my-real-db-password\"",
                "Bearer password=***",
            ),
            (
                "Bearer access_token = \"secret123\"",
                "Bearer access_token = \"***\"",
            ),
            (
                "{\"Bearer access_token\": \"secret123\"}",
                "{\"Bearer access_token\": \"***\"}",
            ),
            ("Bearer password= mysecret", "Bearer password= ***"),
            ("Bearer password=)secret", "Bearer password=***"),
            ("Bearer password==>secret", "Bearer password=***"),
            ("Bearer access_token==>secret", "Bearer access_token=***"),
            (
                "WWW-Authenticate: Bearer realm=\"admin\", error=\"invalid_token\"",
                "WWW-Authenticate: Bearer realm=\"admin\", error=\"invalid_token\"",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::DEFAULT), want, "{text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want, "{text:?}");
        }
        // Every reserved key, every separator spelling, and every value framing
        // the conninfo/OAuth grammars accept: the planted secret never survives
        // `RuleSet::ALL`, whose bare lane must leave the anchor intact.
        // Digit-free: `auth_headers`' standalone guard must not mask the whole
        // value and make this guard's verification vacuous.
        const SECRET: &str = "SECRETVALUE";
        for key in OAUTH_KEY_NAMES.iter().chain(PARAM_NAMES.iter()) {
            for variant in [
                (*key).to_string(),
                key.to_ascii_uppercase(),
                format!("db.{key}"),
                format!("svc/{key}"),
                format!("prod-{key}"),
                format!("x~{key}"),
                format!("a+{key}"),
            ] {
                for shape in [
                    format!("Bearer {variant}={SECRET}"),
                    format!("Bearer {variant}= {SECRET}"),
                    format!("Bearer {variant}=\t{SECRET}"),
                    format!("Bearer {variant} = {SECRET}"),
                    format!("Bearer {variant}=\"{SECRET}\""),
                    format!("Bearer {variant}= \"{SECRET}\""),
                    format!("Bearer {variant}==>{SECRET}"),
                ] {
                    let default_out = scrub(shape.as_str(), RuleSet::DEFAULT);
                    assert!(
                        !default_out.contains(SECRET),
                        "default chain should scrub {shape:?} -> {default_out:?}"
                    );
                    let all_out = scrub(shape.as_str(), RuleSet::ALL);
                    assert!(!all_out.contains(SECRET), "{shape:?} -> {all_out:?}");
                }
            }
        }
    }

    #[test]
    fn a_rejected_bare_bearer_candidate_never_consumes_a_later_credential() {
        for (text, want) in [
            (
                "Bearer Authorization: Bearer ab1234",
                "Bearer Authorization: Bearer ***",
            ),
            ("Bearer short Bearer ab1234", "Bearer short Bearer ***"),
            ("Bearer a:b Bearer ab1234", "Bearer a:b Bearer ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_combines_with_auth_headers_before_jwt_tokens() {
        // One pass, both rules: the header's own verdict masks the short
        // value it always masked, and the arm masks the token it would not.
        let text = "Authorization: Bearer short Bearer ab1234";
        assert_eq!(
            scrub(text, RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER),
            "Authorization: Bearer *** Bearer ***"
        );
        assert_eq!(
            LogRule::AuthHeaders.spans(text),
            vec![(22, 27)],
            "the header arm keeps its pinned span"
        );
        // The pass runs before `jwt_tokens`: a padded JWT masks whole under
        // `bare_bearer`, while `jwt_tokens` alone would stop before its `=`.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK";
        let padded = format!("Bearer {jwt}=");
        assert_eq!(scrub(&padded, RuleSet::JWT_TOKENS), "Bearer ***=");
        assert_eq!(
            scrub(&padded, RuleSet::BARE_BEARER | RuleSet::JWT_TOKENS),
            "Bearer ***"
        );
        // The combined output stays an `auth_headers` fixed point, and the
        // standalone rule's spans agree with its own chain lane.
        for text in [
            "Authorization: Bearer short Bearer ab1234",
            "Bearer a:b Bearer status-secret",
            "Bearer ab1234 Authorization: Bearer abc.def",
            "Authorization: Bearer Bearer ab1234",
            "Authorization: Token Bearer status-secret",
            "Authorization: Basic Bearer ab1234",
            "Bearer ab1234)abcdefghijklmnop",
        ] {
            let combined = scrub(text, RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER);
            assert_eq!(
                scrub(&combined, RuleSet::AUTH_HEADERS),
                combined,
                "{text:?}: the combined output is an `auth_headers` fixed point"
            );
            assert_eq!(
                splice_edits(text, &LogRule::BareBearer.spans(text), "***"),
                scrub(text, RuleSet::BARE_BEARER),
                "{text:?}: `LogRule::BareBearer` agrees with its own lane"
            );
        }
        // Doubled-scheme headers and wide overlaps: both grammars scan the
        // input independently and union overlapping spans, so a framed header
        // value never hides a following bare-Bearer credential while shared
        // matches keep `auth_headers`' wider span; under `RuleSet::ALL`,
        // `auth_headers_strict` resolves punctuated nested schemes atomically
        // while space-separated inner schemes keep their separate mask spans.
        for (text, want_combined, want_all) in [
            (
                "Authorization: Bearer Bearer ab1234",
                "Authorization: Bearer *** ***",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Token Bearer status-secret",
                "Authorization: Token *** ***",
                "Authorization: Token ***",
            ),
            (
                "Authorization: Basic Bearer ab1234",
                "Authorization: Basic *** ***",
                "Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer (Bearer ab1234)",
                "Authorization: Bearer ***)",
                "Authorization: Bearer ***)",
            ),
            ("Bearer ab1234)abcdefghijklmnop", "Bearer ***", "Bearer ***"),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER),
                want_combined,
                "{text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "{text:?}");
        }
        // A reserved `key:` anchor keeps key/header names intact so downstream
        // `cookie_headers` and `oauth_tokens` mask their secrets under
        // `RuleSet::ALL`.
        for (text, want) in [
            ("Bearer access_token: secret123", "Bearer access_token: ***"),
            ("Bearer Set-Cookie: sid=secret123", "Bearer Set-Cookie: ***"),
            ("Bearer accessToken: secret123", "Bearer accessToken: ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), want, "{text:?}");
        }
        // `merge_overlapping_spans` unions strict overlaps and keeps adjacent
        // spans distinct, over any number of sorted span lists.
        assert_eq!(
            merge_overlapping_spans(&[&[(0, 5), (10, 15)], &[(5, 10)]]),
            vec![(0, 5), (5, 10), (10, 15)]
        );
        assert_eq!(
            merge_overlapping_spans(&[&[(0, 8)], &[(4, 12)]]),
            vec![(0, 12)]
        );
        assert_eq!(
            merge_overlapping_spans(&[&[(2, 10)], &[(2, 6), (12, 16)]]),
            vec![(2, 10), (12, 16)]
        );
        assert_eq!(
            merge_overlapping_spans(&[&[(0, 4)], &[(2, 6)], &[(10, 12), (12, 14)]]),
            vec![(0, 6), (10, 12), (12, 14)]
        );
    }

    #[test]
    fn bare_bearer_is_opt_in() {
        let text = "Bearer status-secret";
        assert!(matches!(
            scrub_log_text(text, RuleSet::DEFAULT),
            Cow::Borrowed(_)
        ));
        assert_eq!(scrub(text, RuleSet::ALL), "Bearer ***");
        assert_eq!(scrub(text, RuleSet::BARE_BEARER), "Bearer ***");
        assert!(!RuleSet::DEFAULT.bare_bearer());
        assert!(RuleSet::ALL.bare_bearer());
    }

    #[test]
    fn oauth_token_parameters_mask_under_every_key_and_delimiter() {
        for key in [
            "access_token",
            "refresh_token",
            "id_token",
            "accessToken",
            "refreshToken",
            "idToken",
            "client_secret",
            "client_assertion",
            "clientSecret",
            "clientAssertion",
        ] {
            for (text, want) in [
                (format!("?{key}=tok1&x=1"), format!("?{key}=***&x=1")),
                (format!("&{key}=tok1"), format!("&{key}=***")),
                (format!("{key}=tok1"), format!("{key}=***")),
                (format!("{key}: tok1"), format!("{key}: ***")),
                (
                    format!("\"{key}\": \"tok1\""),
                    format!("\"{key}\": \"***\""),
                ),
            ] {
                assert_eq!(scrub(&text, RuleSet::OAUTH_TOKENS), want, "{text:?}");
            }
        }
        // Case-insensitive keys, a mid-word prefix is not an anchor, and
        // an empty value is not a mask.
        assert_eq!(
            scrub("?ACCESS_TOKEN=t1", RuleSet::OAUTH_TOKENS),
            "?ACCESS_TOKEN=***"
        );
        for text in [
            "?xaccess_token=v",
            "?xclient_secret=v",
            "xclientAssertion=v",
            "?access_token=",
            "access_token",
        ] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::OAUTH_TOKENS),
                    Cow::Borrowed(_)
                ),
                "expected identity borrow for {text:?}"
            );
        }
    }

    #[test]
    fn oauth_token_values_consume_backslash_escapes() {
        for (text, want) in [
            // A JSON escape at the value's head no longer stops the scan.
            (
                r#""access_token": "\u005asecret123""#,
                r#""access_token": "***""#,
            ),
            (
                r#""access_token": "abc\/def\u002fghi""#,
                r#""access_token": "***""#,
            ),
            // An escaped backslash is content, so a value ending in one still
            // closes at the quote that follows it.
            (r#""access_token": "secret\\""#, r#""access_token": "***""#),
            // The escaped-JSON closing quote ends the value BEFORE its
            // backslash, so the framing survives.
            (
                r#"\"access_token\": \"secret\""#,
                r#"\"access_token\": \"***\""#,
            ),
            (
                r#"\'refresh_token\': \'abc\/def\'"#,
                r#"\'refresh_token\': \'***\'"#,
            ),
            // A doubly escaped quote inside an escaped-JSON value is
            // content, including at the value's head; a closing escape
            // followed by a structural closer still ends the value.
            (
                r#"\"client_secret\": \"se\\\"cret\""#,
                r#"\"client_secret\": \"***\""#,
            ),
            (
                r#"\"client_secret\": \"\\\"secret\""#,
                r#"\"client_secret\": \"***\""#,
            ),
            (
                r#"\'client_secret\': \'se\\\'cret\'"#,
                r#"\'client_secret\': \'***\'"#,
            ),
            (
                r#"\"access_token\": \"secret\\\"}"#,
                r#"\"access_token\": \"***\"}"#,
            ),
            // A structural char after an inner quote is credential content,
            // not necessarily the object's closer. The later escaped quote
            // resolves the saved closing candidate without a second scan.
            (
                r#"\"client_secret\": \"se\\\"}cret\"}"#,
                r#"\"client_secret\": \"***\"}"#,
            ),
            (
                r#"\"client_secret\": \"\\\"]secret\"}"#,
                r#"\"client_secret\": \"***\"}"#,
            ),
            // Unquoted values consume escapes too, and still stop at an
            // unescaped query separator.
            (
                r"access_token=abc\/def\u002fghi&expires_in=3600",
                "access_token=***&expires_in=3600",
            ),
            (
                r"client_secret=\u005aabc\\&scope=read",
                "client_secret=***&scope=read",
            ),
            (
                r#""client_assertion": "\u005aabc\\\\""#,
                r#""client_assertion": "***""#,
            ),
            // A quote-bearing escape inside a normal quoted value is
            // content, not an escaped-JSON closing frame.
            (
                r#""client_secret": "se\"cret""#,
                r#""client_secret": "***""#,
            ),
            (r#"'access_token': 'se\'cret'"#, r#"'access_token': '***'"#),
            (
                r#""client_secret": "\"secret""#,
                r#""client_secret": "***""#,
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::OAUTH_TOKENS), want, "{text:?}");
        }
    }

    #[test]
    fn jwt_tokens_mask_the_compact_shape_only() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK";
        assert_eq!(
            scrub(&format!("token {jwt} end"), RuleSet::JWT_TOKENS),
            "token *** end"
        );
        // Three-label hostnames and short/two-segment shapes never match.
        for text in [
            "a.eyJhbGciOiJIUzI1NiJ9.c.example",
            "eyJa.b.c",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        ] {
            assert_eq!(scrub(text, RuleSet::JWT_TOKENS), text, "{text:?}");
        }
        // A word char glued to the head kills the leading `\b`.
        assert_eq!(
            scrub(&format!("x{jwt}"), RuleSet::JWT_TOKENS),
            format!("x{jwt}")
        );
        // A dash-led tail ends the match before the dash's boundary, and a
        // long near-miss flood terminates (no rescan of the walked run).
        let flood = format!("eyJ{}", "a".repeat(50_000));
        assert_eq!(scrub(&flood, RuleSet::JWT_TOKENS), flood);
    }

    #[test]
    fn presigned_signature_parameters_mask_their_values() {
        for name in [
            "X-Amz-Signature",
            "X-Amz-Security-Token",
            "X-Goog-Signature",
            "signature",
            "sig",
        ] {
            for (text, want) in [
                (format!("?{name}=abc123&x=1"), format!("?{name}=***&x=1")),
                (format!("&{name}=abc123"), format!("&{name}=***")),
                (format!("{name}=abc123"), format!("{name}=***")),
            ] {
                assert_eq!(scrub(&text, RuleSet::PRESIGNED_URL_SIGS), want, "{text:?}");
            }
        }
        assert_eq!(
            scrub("?sig=a%2Bb_c-d", RuleSet::PRESIGNED_URL_SIGS),
            "?sig=***"
        );
        // A suffix name is not an anchor target and a plain key/value is
        // not a signature.
        for text in ["?signaturex=abc", "?xsig=abc", "ok=1&user=abc"] {
            assert_eq!(scrub(text, RuleSet::PRESIGNED_URL_SIGS), text, "{text:?}");
        }
        // Raw base64 credentials (+, /, and interior/trailing =) mask whole
        // without crossing structural delimiters or non-ASCII bytes.
        for (text, want) in [
            (
                "?X-Amz-Security-Token=QUJD+REVG/R0hJ==&next=1",
                "?X-Amz-Security-Token=***&next=1",
            ),
            (
                "?X-Amz-Security-Token=/path/to/cred==&next=1",
                "?X-Amz-Security-Token=***&next=1",
            ),
            ("?X-Goog-Signature=+leading/plus=", "?X-Goog-Signature=***"),
            ("?X-Goog-Signature=QUJD+REVG/R0hJ", "?X-Goog-Signature=***"),
            (
                r#"{"url": "https://s3/k?X-Amz-Security-Token=QUJD+REVG/R0hJ=="}"#,
                r#"{"url": "https://s3/k?X-Amz-Security-Token=***"}"#,
            ),
            (
                "https://s3/k?X-Amz-Security-Token=QUJD+REVG/R0hJ==#fragment",
                "https://s3/k?X-Amz-Security-Token=***#fragment",
            ),
            ("Signature=abc\u{017f}", "Signature=***\u{017f}"),
        ] {
            assert_eq!(scrub(text, RuleSet::PRESIGNED_URL_SIGS), want, "{text:?}");
            assert_eq!(scrub(text, RuleSet::DEFAULT), want, "{text:?}");
        }
        // A leading `=` or `*` is rejected on byte 0 so comparisons and
        // already-masked values stay untouched with zero allocation.
        for text in ["if sig==1:", "signature==None"] {
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::PRESIGNED_URL_SIGS),
                    Cow::Borrowed(s) if s == text
                ),
                "{text:?}"
            );
            assert!(
                matches!(
                    scrub_log_text(text, RuleSet::DEFAULT),
                    Cow::Borrowed(s) if s == text
                ),
                "{text:?}"
            );
        }
        assert!(matches!(
            scrub_log_text("?sig=***", RuleSet::PRESIGNED_URL_SIGS),
            Cow::Borrowed("?sig=***")
        ));
        assert_eq!(scrub("?sig=***", RuleSet::DEFAULT), "?sig=***");
    }

    #[test]
    fn the_conninfo_pass_accepts_spaces_and_every_quote_leg() {
        // `[ \t]*` around the `=`, and the libpq quoted, SQL-doubled,
        // double-quoted and unquoted value legs.
        for (text, want) in [
            ("host=db pwd = 'my''pass'", "host=db pwd = ***"),
            ("password = \"secret\"", "password = ***"),
            ("password = spaced", "password = ***"),
            ("host=db pwd='a\\'b'", "host=db pwd=***"),
            ("password =  'a b'", "password =  ***"),
            ("host=db pwd = ''", "host=db pwd = ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::LIBPQ_CONNINFO_CREDS), want, "{text:?}");
        }
    }

    #[test]
    fn the_log_secret_pass_uses_the_high_precision_set_and_the_opt_in_lane() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let ghp = concat!("ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij");
        // The default secret lane masks the prefixed token and leaves the
        // bare-40-hex SHA alone.
        assert_eq!(
            scrub(&format!("{sha} {ghp}"), RuleSet::SECRET_TOKENS),
            format!("{sha} ***")
        );
        // The truncated-PEM lane redacts an unterminated block through EOF,
        // and joins the secret lane in one scan.
        let open = "key -----BEGIN RSA PRIVATE KEY-----\nMIIB";
        assert_eq!(
            scrub(open, RuleSet::SECRET_TOKENS),
            open,
            "the lane is opt-in"
        );
        assert_eq!(
            scrub(open, RuleSet::PEM_KEY_TRUNCATED | RuleSet::SECRET_TOKENS),
            "key ***"
        );
        // The opt-in bare-hex lane is not part of the log chain's set.
        assert_eq!(scrub(sha, RuleSet::ALL), sha);
    }

    #[test]
    fn bare_query_credentials_mask_at_byte_zero_and_nowhere_else() {
        // The extended key set at a byte-0 anchor: an index-0 parameter of a
        // query-shaped log field masks, and the `?`/`&` anchors keep working.
        for (text, want) in [
            ("key=x", "key=***"),
            ("token=x&auth=y", "token=***&auth=***"),
            ("AUTH=x", "AUTH=***"),
            ("?key=x", "?key=***"),
            ("a=1&key=x", "a=1&key=***"),
            // The extended value grammar still applies: `[ \t]*` around the
            // `=`, quoted and unquoted legs, and `;` is value content, never a
            // parameter separator.
            ("key = 'a b'", "key = ***"),
            ("key=x;token=y", "key=***"),
            // An HTML-escaped separator is not a `&` anchor: `&amp;token` is
            // value tail, so only the byte-0 name masks.
            ("key=x&amp;token=y", "key=***&amp;token=y"),
        ] {
            assert_eq!(scrub(text, RuleSet::URI_QUERY_CREDS_BARE), want, "{text:?}");
        }
        // Byte 0, `?`, and `&` are the only anchors: never after whitespace or
        // a newline, no percent-decoding, no `&amp;` or `;` splitting, and an
        // empty value is not a mask.
        for text in [" key=x", "\nkey=x", "x=1 key=x", "%6bey=x", "key="] {
            assert_eq!(scrub(text, RuleSet::URI_QUERY_CREDS_BARE), text, "{text:?}");
        }
        // The narrow lanes stay byte-pinned and the bare lane is opt-in; the
        // widest selected query mode wins the whole pass, so selecting the bare
        // lane never re-exposes a name a narrower lane scrubs.
        assert_eq!(scrub("key=x", RuleSet::URI_QUERY_CREDS_EXTENDED), "key=x");
        assert_eq!(scrub("key=x", RuleSet::DEFAULT), "key=x");
        assert_eq!(scrub("key=x", RuleSet::ALL), "key=***");
        assert_eq!(
            scrub(
                "key=x",
                RuleSet::URI_QUERY_CREDS | RuleSet::URI_QUERY_CREDS_BARE
            ),
            "key=***"
        );
    }

    #[test]
    fn passwordless_userinfo_distinguishes_tokens_from_passworded_authorities() {
        for (text, want) in [
            ("https://token@host", "https://***@host"),
            (
                "postgres://worker@db.internal:5432/prod",
                "postgres://***@db.internal:5432/prod",
            ),
            ("https://token@h/path?x=1", "https://***@h/path?x=1"),
        ] {
            assert_eq!(
                scrub(text, RuleSet::URI_USERINFO_PASSWORDLESS),
                want,
                "{text:?}"
            );
        }
        // Every `user:password@host` shape keeps its colon before the
        // userinfo-ending `@`, so the password rule owns it and this lane adds nothing; an empty
        // authority has no userinfo byte at all.
        for text in [
            "https://user:pass@host",
            "https://u:p@ss@host",
            "https://user@contoso.com:pass@host",
            "https://:@host",
            "https://@host",
            "https://example.com:8080/api",
        ] {
            assert_eq!(
                scrub(text, RuleSet::URI_USERINFO_PASSWORDLESS),
                text,
                "{text:?}"
            );
        }
        // Opt-in, and fused with the password rule into one chain stage when
        // both are selected.
        assert_eq!(
            scrub("https://token@host", RuleSet::DEFAULT),
            "https://token@host"
        );
        assert_eq!(
            scrub("https://token@host", RuleSet::ALL),
            "https://***@host"
        );
        assert_eq!(
            scrub(
                "https://token@h postgres://u:pw@h",
                RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS
            ),
            "https://***@h postgres://u:***@h"
        );
        // Every non-empty selection of the three userinfo modes settles in
        // one round, including the fused and widest-mode combinations.
        let password = RuleSet::URI_USERINFO;
        let full = RuleSet::URI_USERINFO_FULL;
        let passwordless = RuleSet::URI_USERINFO_PASSWORDLESS;
        for rules in [
            password,
            full,
            passwordless,
            password | full,
            password | passwordless,
            full | passwordless,
            password | full | passwordless,
        ] {
            for text in [
                "https://token@h postgres://u:pw@db",
                "https://u:p@ss@h https://user@contoso.com:pass@h",
                "https://token@h\\nDETAIL:x@h",
                "https://user:pass\\nDETAIL:x@h",
                "https://@h https://:@h https://example.com:8080/api",
            ] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(scrub_log_text_once(&once, rules), once, "{text:?}");
            }
        }
    }

    #[test]
    fn auth_headers_extended_parses_the_structural_value_grammar() {
        // The closed scheme table, both header names, and the structural
        // `#auth-param` / single-token / opaque value arms.
        for (text, want) in [
            (
                "Authorization: Bearer abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                "Proxy-Authorization: Basic dXNlcjpwYXNz",
                "Proxy-Authorization: Basic ***",
            ),
            (
                "Authorization: SCRAM-SHA-256 abcdef123456",
                "Authorization: SCRAM-SHA-256 ***",
            ),
            (
                "Authorization: vapid abcdef123456",
                "Authorization: vapid ***",
            ),
            // `Hawk` is a known scheme: the RFC 9110 single-token or
            // `#auth-param` grammar applies and the scheme prefix survives.
            (
                "Authorization: Hawk mac=SECRETMARKER123",
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: haWk mac=SECRETMARKER123",
                "Authorization: haWk ***",
            ),
            (
                r#"Authorization: Hawk id="abc",mac="SECRETMARKER123""#,
                "Authorization: Hawk ***",
            ),
            (
                r#"Authorization=Hawk id="a&b",mac="SECRET"&next=1"#,
                "Authorization=Hawk ***&next=1",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIA/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range, Signature=abc",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: Digest username=\"Mufasa\", realm=\"x\", response=\"abc\"",
                "Authorization: Digest ***",
            ),
            // The flattened-log spelling: escaped quotes in a BARE parameter
            // list. The structural detector accepts the escaped opening quote,
            // so the parser must consume that value or the parameter's content
            // would survive. The same holds for a later escaped parameter
            // after an unquoted one, for an inner escaped quote, and for an
            // unclosed value (which fails closed at the line end).
            (
                r#"Authorization: Digest username=\"Mufasa\", realm=\"x\""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest algo=MD5, username=\"bob\""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest username=\"a\\\"b\", realm=\"x\""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest username=\"bob"#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest username=\"abcdef", realm=\"x\""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest username=\"bob\" status=200"#,
                "Authorization: Digest *** status=200",
            ),
            // A token68 run (`abc==`) or padding before a closing frame
            // delimiter (`dXNlcjpwYXNz=)`) stays in the single-token branch.
            ("Authorization: Basic abc==", "Authorization: Basic ***"),
            (
                "Authorization: Basic dXNlcjpwYXNz=)",
                "Authorization: Basic ***)",
            ),
            // Malformed or empty `#auth-param` values (first-list, mid-list,
            // Unicode whitespace after `=`, or unquoted `=` collision) fail
            // closed to the bare line/record boundary without over-consuming
            // valid comma-less trailing fields.
            (
                "Authorization: Digest realm=\"x\", username=, response=\"deadbeef\"",
                "Authorization: Digest ***",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIA1234567890/aws4_request, SignedHeaders=, Signature=fe5f1024",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: Digest username=, response=\"deadbeef\"",
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Digest realm=\u{00a0}secret123456",
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Digest realm=\"x\", response=\"abc\" status=401",
                "Authorization: Digest *** status=401",
            ),
            (
                "Authorization: Digest realm=\"x\", response=\"abc\"; next=ok",
                "Authorization: Digest ***; next=ok",
            ),
            // `:` is admitted in a bare token so an account-scoped key masks.
            (
                "Authorization: ApiKey acct:secret123",
                "Authorization: ApiKey ***",
            ),
            // The opaque scheme-less branch needs the whole quoted value.
            ("Authorization: abcdefghijklmnop1234", "Authorization: ***"),
            (
                "Authorization: Bearer abcdef123456 status=200",
                "Authorization: Bearer *** status=200",
            ),
            // All four value frames.
            (
                "\"Authorization\": \"Bearer abcdef123456\"",
                "\"Authorization\": \"Bearer ***\"",
            ),
            (
                "'Authorization': 'Bearer abcdef123456'",
                "'Authorization': 'Bearer ***'",
            ),
            (
                "\\\"Authorization\\\": \\\"Bearer abcdef123456\\\"",
                "\\\"Authorization\\\": \\\"Bearer ***\\\"",
            ),
            (
                "curl -H 'Authorization: Bearer abcdef'",
                "curl -H 'Authorization: Bearer ***'",
            ),
            // Escaped wrapper quotes classify as `EscapedQuoted` (preserving
            // trailing record content), while even backslash runs stay plain
            // `WrapperQuoted`.
            (
                r#"{"msg": "curl -H \"Authorization: Bearer abcdef\" https://api.example.com/v1", "status": 401}"#,
                r#"{"msg": "curl -H \"Authorization: Bearer ***\" https://api.example.com/v1", "status": 401}"#,
            ),
            (
                r#"{"msg": "curl -H \'Authorization: Bearer abcdef\' https://api.example.com/v1"}"#,
                r#"{"msg": "curl -H \'Authorization: Bearer ***\' https://api.example.com/v1"}"#,
            ),
            (
                r#"\\"Authorization: Bearer abcdef" trailing"#,
                r#"\\"Authorization: Bearer ***" trailing"#,
            ),
            // The one-round fixed point: an already-masked value is left alone.
            ("Authorization: Bearer ***", "Authorization: Bearer ***"),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_EXTENDED),
                want,
                "{text:?}"
            );
        }
        // Spared: prose, 2-word PascalCase enums, a hyphen-prefixed header
        // name, a challenge header whose parameters are not a credential, and
        // a rejected opaque token in a malformed escaped frame.
        for text in [
            "Authorization: unable to authenticate",
            "Authorization: InvalidSignature",
            "Authorization: PermissionDenied",
            "X-Authorization: Bearer abcdef123456",
            "WWW-Authenticate: Bearer realm=\"admin\"",
            "Authorization: Bearer",
            r#"body="{\"Authorization\": \"tok1234567890123 ""#,
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_EXTENDED),
                text,
                "{text:?}"
            );
        }
        // Opt-in; the standalone `auth_headers` lane keeps its narrower span.
        assert_eq!(
            scrub("Authorization: Bearer abcdef123456", RuleSet::DEFAULT),
            "Authorization: Bearer ***"
        );
        assert_eq!(
            scrub("Authorization: abcdefghijklmnop1234", RuleSet::AUTH_HEADERS),
            "Authorization: abcdefghijklmnop1234"
        );
        assert_eq!(
            scrub("Authorization: abcdefghijklmnop1234", RuleSet::ALL),
            "Authorization: ***"
        );
        // The three lanes merge by overlap union in one chain stage, and the
        // extended grammar's quoted value masks whole.
        assert_eq!(
            scrub(
                "Authorization: Bearer Bearer ab1234",
                RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER
            ),
            "Authorization: Bearer *** ***"
        );
        assert_eq!(
            scrub(
                "\"Authorization\": \"Bearer Bearer ab1234\"",
                RuleSet::AUTH_HEADERS | RuleSet::BARE_BEARER | RuleSet::AUTH_HEADERS_EXTENDED
            ),
            "\"Authorization\": \"Bearer ***\""
        );
    }

    #[test]
    fn the_minted_gateway_tokens_compose_and_survive_the_log_secret_lane() {
        // The composition contract for the guarded `w-`/`wa-` bands: a
        // `scrub_secrets` match becomes `<head>~<12 lowercase hex>`, and that
        // already-redacted form passes the log secret lane verbatim, while a
        // value lane keeps it rather than masking it again.
        for head in ["w-", "wa-"] {
            let raw = format!("{head}{}", "aA1z".repeat(8));
            let token =
                crate::secret_impl::scrub_secrets(&raw, crate::secret_impl::SecretRules::ALL, "")
                    .into_owned();
            assert!(
                token.starts_with(head) && token.len() == head.len() + 1 + 12,
                "{token}"
            );
            assert!(crate::secret_impl::is_secret_correlation_token(&token));
            // The log lane masks the raw value and leaves the composed form.
            assert_eq!(scrub(&raw, RuleSet::SECRET_TOKENS), "***");
            assert_eq!(scrub(&token, RuleSet::SECRET_TOKENS), token);
            assert_eq!(scrub(&token, RuleSet::ALL), token);
            // A value lane preserves it too: the composing caller keeps its
            // correlation id across both chains.
            let composed = format!("password={token}");
            assert_eq!(scrub(&composed, RuleSet::ALL), composed);
        }
    }

    #[test]
    fn a_mask_that_is_already_a_composed_token_is_preserved_by_every_value_lane() {
        // The composition contract: a value that is exactly one
        // `scrub_secrets` token is already redacted, so no value-masking rule
        // overwrites it.
        for text in [
            "Authorization: Bearer AKIA~d46f248e6407",
            "Authorization: AKIA~d46f248e6407",
            "Bearer AKIA~d46f248e6407",
            "access_token=AKIA~d46f248e6407",
            "?sig=AKIA~d46f248e6407&next=1",
            "password=AKIA~d46f248e6407",
            "password='AKIA~d46f248e6407'",
            "https://AKIA~d46f248e6407@h",
            "Cookie: _gitlab_session=~0123456789ab",
            "authorization=Bearer AKIA~d46f248e6407&next=1",
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), text);
        }
        // The composite and glued shapes are never exempt.
        assert_eq!(
            scrub("https://u:AKIA~d46f248e6407@h", RuleSet::URI_USERINFO_FULL),
            "https://***@h"
        );
        assert_eq!(
            scrub("https://u:AKIA~d46f248e6407@h", RuleSet::URI_USERINFO),
            "https://u:AKIA~d46f248e6407@h"
        );
        assert_eq!(
            scrub("access_token=AKIA~d46f248e6407x", RuleSet::OAUTH_TOKENS),
            "access_token=***"
        );
        assert_eq!(
            scrub("Cookie: sid=AKIA~d46f248e6407", RuleSet::COOKIE_HEADERS),
            "Cookie: ***"
        );
    }

    #[test]
    fn a_masked_conninfo_value_keeps_only_its_canonical_suffix() {
        for text in [
            "access_token=***, next=1",
            "?pwd=***,&x=1",
            "?pwd=***;&x=1",
            "[password=***]",
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), text);
        }
        for (text, expected) in [
            ("dict(password='secret')", "dict(password=***)"),
            (
                "dict(password='secret'), next=1",
                "dict(password=***), next=1",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), expected);
        }

        for text in ["?pwd=***,next=1", "?pwd=***),secret", "?pwd=***,\"next=1\""] {
            assert_eq!(scrub(text, RuleSet::ALL), "?pwd=***");
        }
        // A real unmasked value keeps the unchanged class, so the `;`-joined
        // field is still value content.
        assert_eq!(
            scrub("key=x;token=y", RuleSet::URI_QUERY_CREDS_BARE),
            "key=***"
        );
    }

    #[test]
    fn the_auth_header_family_admits_the_proxy_spellings_behind_either_delimiter() {
        for (text, expected) in [
            (
                "proxy_authorization: Bearer abc",
                "proxy_authorization: Bearer ***",
            ),
            (
                "proxy_authorization=Bearer abc",
                "proxy_authorization=Bearer ***",
            ),
            (
                "Proxy-Authorization=Bearer abc",
                "Proxy-Authorization=Bearer ***",
            ),
            ("Authorization=Bearer abc", "Authorization=Bearer ***"),
            ("X-Authorization: Bearer abc", "X-Authorization: Bearer ***"),
            (
                r"\nAuthorization: Bearer abc",
                r"\nAuthorization: Bearer ***",
            ),
            (
                r"\rAuthorization: Bearer abc",
                r"\rAuthorization: Bearer ***",
            ),
            (
                r"\tAuthorization: Bearer abc",
                r"\tAuthorization: Bearer ***",
            ),
            ("Authorization: Bearer abc&def", "Authorization: Bearer ***"),
            (
                "authorization=Bearer abc&next=1",
                "authorization=Bearer ***&next=1",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), expected, "{text:?}");
        }
        for text in [
            "my_proxy_authorization: Bearer abc",
            "my_authorization=Bearer abc",
            "my_authorization: Bearer abc",
            r"\\nAuthorization: Bearer abc",
            "X-Authorization=Bearer abc",
            "x-proxy_authorization: Bearer abc",
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS), text, "{text:?}");
        }
    }

    #[test]
    fn the_published_scheme_table_is_longest_first_and_ascii() {
        // The table is the single source every surface mirrors, so its own
        // invariants are the surface checks' premise: ASCII, unique, and
        // longest-first (the order `find_map` needs to prefer the longest
        // scheme at a shared prefix).
        assert!(AUTH_HEADER_SCHEMES.iter().all(|scheme| scheme.is_ascii()));
        let lengths: Vec<usize> = AUTH_HEADER_SCHEMES.iter().map(|s| s.len()).collect();
        assert!(
            lengths.windows(2).all(|pair| pair[0] >= pair[1]),
            "longest first: {lengths:?}"
        );
        let mut unique: Vec<String> = AUTH_HEADER_SCHEMES
            .iter()
            .map(|scheme| scheme.to_ascii_lowercase())
            .collect();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), AUTH_HEADER_SCHEMES.len());
        for scheme in ["Bearer", "Basic", "Digest", "NTLM", "Hawk", "vapid"] {
            assert!(
                AUTH_HEADER_SCHEMES.contains(&scheme),
                "{scheme} is a scheme the lanes must keep"
            );
        }
    }

    #[test]
    fn auth_headers_strict_fails_closed_on_values_no_scheme_vouches_for() {
        for (text, want) in [
            ("Authorization: opaque_tok", "Authorization: ***"),
            ("Authorization=opaque_tok", "Authorization=***"),
            (
                "Authorization=opaque_tok&next=1",
                "Authorization=***&next=1",
            ),
            (
                r#"{"authorization": "short_tok"}"#,
                r#"{"authorization": "***"}"#,
            ),
            (
                r#"\"authorization\": \"short_tok\""#,
                r#"\"authorization\": \"***\""#,
            ),
            (
                "Authorization: CustomScheme secret-value",
                "Authorization: ***",
            ),
            // No exemption for an unknown `<word> ***`: an opaque scheme
            // word is credential material too.
            ("Authorization: my_secret_token ***", "Authorization: ***"),
            ("authorization: granted", "authorization: ***"),
            (
                "Proxy-Authorization: opaque_tok",
                "Proxy-Authorization: ***",
            ),
            ("proxy_authorization=opaque_tok", "proxy_authorization=***"),
            // A bare value stops at the next flattened field rather than at
            // the end of the line.
            (
                "Authorization: opaque_tok status = 200",
                "Authorization: ***",
            ),
            ("Authorization: opaque_tok status=200", "Authorization: ***"),
            ("Authorization: opaque_tok status=500", "Authorization: ***"),
            (
                r#"{"msg": "failed Authorization: opaque_tok", "level": "INFO"}"#,
                r#"{"msg": "failed Authorization: ***", "level": "INFO"}"#,
            ),
            (
                "Authorization: opaque_tok, next=1",
                "Authorization: ***, next=1",
            ),
            ("Authorization: opaque_tok)", "Authorization: ***)"),
            // Unknown-scheme RFC 9110 `#auth-param` lists (quoted, comma-chained,
            // or malformed/quote-desynced) fail closed whole to `***`, while
            // bare-`=` fields still respect `&` outside quotes.
            (
                r#"Authorization: Signature keyId="k",signature="SECRETMARKER123""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme id="abc",mac="SECRETMARKER123""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme token="SECRETMARKER123""#,
                "Authorization: ***",
            ),
            (
                "Authorization: Signature keyId=k, signature=SECRETMARKER123",
                "Authorization: ***",
            ),
            (
                r#"Authorization: Signature id="abc",mac="SECRET" status=500"#,
                "Authorization: *** status=500",
            ),
            (
                r#"Authorization: CustomScheme id="unclosed,mac="SECRET"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization=Signature id="a&b",mac="SECRET"&next=1"#,
                "Authorization=***&next=1",
            ),
            (
                "Authorization: Signature id=, mac=SECRETMARKER123",
                "Authorization: ***",
            ),
            // A padded `token68` is credential material on either lane, so an
            // empty or `=`-padding-shaped `name` never terminates a value.
            (
                "Authorization: CustomScheme dXNlcjpwYXNz==",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme dXNlcjpwYXNz=",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme abc== (invalid)",
                "Authorization: ***)",
            ),
            ("Authorization: ) abc==", "Authorization: ***"),
            (
                "Authorization: ) abc== status=200",
                "Authorization: *** status=200",
            ),
            ("Authorization: &abc==", "Authorization: ***"),
            (
                "Authorization: Bearer \"unclosed abc==",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer \"unclosed abc== status=200",
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer abcdef123456)abc==",
                "Authorization: Bearer ***",
            ),
            ("Authorization: *** abc==", "Authorization: *** ***"),
            (
                r#"Authorization: *** abc== msg="ok""#,
                r#"Authorization: *** *** msg="ok""#,
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "one round: {text:?}"
            );
        }
    }

    #[test]
    fn auth_headers_strict_unknown_scheme_lists_mask_whole_and_keep_trailing_logfmt() {
        // An unknown scheme introduces one credential, so a comma-chained
        // parameter list belongs to it and masks whole, while a logfmt field
        // that follows the credential survives. A comma-only value has no
        // credential and stays untouched.
        for (text, want) in [
            ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
            (
                "Authorization: CustomScheme k1, token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, status=200",
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1, msg="ok""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme k1,msg="ok""#,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=secret abc==",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, token=secret abc==",
                "Authorization: ***",
            ),
            (
                "Authorization=CustomScheme k1, token=secret abc==&next=1",
                "Authorization=***&next=1",
            ),
            (
                r#"Authorization: CustomScheme token="secret" abc=="#,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=secret status=200",
                "Authorization: *** status=200",
            ),
            (
                "Authorization: CustomScheme k1, status=200 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k1, k2 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k1, k2=v2 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k2=v2, k3=v3 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k1, k2=v2, secret request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, secret request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, k2=v2, abc== request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, abc== request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, abc= request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, access_token=secret",
                "Authorization: ***",
            ),
            ("Authorization: opaque_tok, k2", "Authorization: ***"),
            (
                "Authorization: ***, , k2 request_id=abc",
                "Authorization: ***, , *** request_id=abc",
            ),
            // Unusual but valid `tchar` scheme words are schemes too.
            ("Authorization: Custom! abcdef", "Authorization: ***"),
            ("Authorization: 123 abcdef", "Authorization: ***"),
            ("Authorization: + abcdef", "Authorization: ***"),
            ("Authorization: ~ abcdef", "Authorization: ***"),
            ("Authorization: ,,", "Authorization: ,,"),
            (
                "Authorization: opaque_tok, next=1",
                "Authorization: ***, next=1",
            ),
            (
                "Authorization: Bearer k1, k2",
                "Authorization: Bearer ***, k2",
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "one round: {text:?}"
            );
            // The masked value is a one-round fixed point: the next round
            // re-matches the same shape but emits no edit.
            let fixed = scrub_log_text_once(want, RuleSet::AUTH_HEADERS_STRICT);
            assert!(matches!(fixed, Cow::Borrowed(_)), "fixed point: {want:?}");
            assert_eq!(fixed, want);
        }
    }

    /// The enclosing builtin's exemption predicate for one rule: an exact match
    /// wins over a prefix, exactly as the compiled allowlist resolves them.
    fn allowlist<'a>(
        text: &'a str,
        exact: &'a [&'a str],
        prefixes: &'a [&'a str],
    ) -> impl FnMut(usize, usize) -> AllowMatch + 'a {
        move |start, end| {
            let subject = &text[start..end];
            if exact.contains(&subject) {
                AllowMatch::Exact
            } else if prefixes.iter().any(|prefix| subject.starts_with(prefix)) {
                AllowMatch::Prefix
            } else {
                AllowMatch::None
            }
        }
    }

    #[test]
    fn bare_list_spans_record_the_separator_their_walk_crossed() {
        // A span is recorded as a splittable list only when its walk actually
        // crossed a list separator, so a `#auth-param` list, a frame-led or
        // quoted value, a known scheme's credential, and a single opaque token
        // stay atomic and an exemption can never take one credential apart.
        for (text, want) in [
            (
                "Authorization: CustomScheme public-a, secret-b",
                Some((15, 46, vec![(36, 38)])),
            ),
            (
                "Authorization: CustomScheme k1, token=secret",
                Some((15, 44, vec![(30, 32)])),
            ),
            ("Authorization: CustomScheme \"a\", b", None),
            (
                "Authorization: public-a, secret-b",
                Some((15, 33, vec![(23, 25)])),
            ),
            // A single opaque token, a quote-led value, a `#auth-param` list,
            // and a known scheme's credential record no separators.
            ("Authorization: opaque_tok", None),
            ("Authorization: CustomScheme \"public-a, secret-b\"", None),
            ("Authorization: CustomScheme public-a=1, secret-b=2", None),
            ("Authorization: Bearer k1, k2", None),
        ] {
            let mut bare = BareListSpans::default();
            mask_auth_headers_strict_edits_with_bare_lists(text, &mut bare, all_anchors());
            let resolved: Vec<_> = bare
                .spans
                .iter()
                .map(|span| {
                    (
                        span.start,
                        span.end,
                        bare.separators[span.sep_start..span.sep_end].to_vec(),
                    )
                })
                .collect();
            assert_eq!(resolved, want.into_iter().collect::<Vec<_>>(), "{text:?}");
        }
        // The API-key lane resolves the same list shapes scheme-lessly, and a
        // single token or quoted frame records no splittable list at all.
        for (text, want) in [
            ("x-api-key: k1, k2", Some((11, 17, vec![(13, 15)]))),
            ("x-api-key: k1", None),
            ("x-api-key: \"k1, k2\"", None),
        ] {
            let mut bare = BareListSpans::default();
            mask_api_key_headers_edits_with_bare_lists(text, &mut bare, all_anchors());
            let resolved: Vec<_> = bare
                .spans
                .iter()
                .map(|span| {
                    (
                        span.start,
                        span.end,
                        bare.separators[span.sep_start..span.sep_end].to_vec(),
                    )
                })
                .collect();
            assert_eq!(resolved, want.into_iter().collect::<Vec<_>>(), "{text:?}");
        }
    }

    #[test]
    fn prefix_exempt_lists_split_their_non_exempt_elements() {
        // The splitter walks the exact separators the lane's own walk crossed,
        // so escaped commas stay inside an element, quoted `#auth-param`
        // values stay intact, and commas crossed inside glued quotes still
        // split instead of hiding a later credential.
        for (text, prefixes, want) in [
            (
                "Authorization: CustomScheme public-a, secret-b",
                &["CustomScheme public-"][..],
                &[(38usize, 46usize)][..],
            ),
            (
                "Authorization: CustomScheme public-a, token=secret",
                &["CustomScheme public-"][..],
                &[(38usize, 50usize)][..],
            ),
            (
                "Authorization: public-a, secret-b",
                &["public-"][..],
                &[(25usize, 33usize)][..],
            ),
            (
                "Authorization: CustomScheme public-\"a,b\"x, secret",
                &["CustomScheme public-"][..],
                &[(38usize, 41usize), (43usize, 49usize)][..],
            ),
            (
                "x-api-key: public-a\\,private-b, secret-c",
                &["public-"][..],
                &[(32usize, 40usize)][..],
            ),
            (
                "x-api-key: public-a, *** , private-secret request_id=abc",
                &["public-"][..],
                &[(27usize, 41usize)][..],
            ),
            // An unclosed escaped quote has no known end, so it never
            // suppresses a later separator.
            (
                "x-api-key: public-a\\\", secret-c",
                &["public-"][..],
                &[(23usize, 31usize)][..],
            ),
            // A comma inside a quoted `#auth-param` value is not crossed as a
            // list separator, while a following parameter comma is.
            (
                "Authorization: CustomScheme public-a,token=\"a,b\",other=secret",
                &["CustomScheme public-"][..],
                &[(37usize, 48usize), (49usize, 61usize)][..],
            ),
        ] {
            let mut bare = BareListSpans::default();
            let edits = if text.starts_with("x-api-key") {
                mask_api_key_headers_edits_with_bare_lists(text, &mut bare, all_anchors())
            } else {
                mask_auth_headers_strict_edits_with_bare_lists(text, &mut bare, all_anchors())
            };
            assert!(!edits.is_empty(), "{text:?}");
            let mut allow = allowlist(text, &[], prefixes);
            assert_eq!(
                split_list_exempt_elements(text, &bare, &mut allow, all_anchors()).masked,
                want,
                "{text:?}"
            );
        }
    }

    #[test]
    fn auth_headers_strict_param_list_fails_closed_on_malformed_comma_tail() {
        // Any non-parameter element after a comma inside an unknown-scheme
        // `#auth-param` list fails closed to the bare line/record boundary so
        // later list elements or secrets never survive.
        for (text, want_strict, want_all) in [
            (
                "Authorization: CustomScheme id=1, \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: Signature keyId=\"abc\", \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=\"abc\", ) ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "authorization=CustomScheme id=1, \"ZK9SECRETZK9\"",
                "authorization=***",
                "authorization=***",
            ),
            (
                r#"Authorization: CustomScheme id=1, \"ZK9SECRETZK9\""#,
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme id=1, \\" ZK9SECRETZK9""#,
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, &ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1,) ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1,\" ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1,; ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, \u{00a0}ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, , \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, k2, \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, [a, \"ZK9SECRETZK9\"]",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, k2; ZK9SECRETZK9",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=x, k2, \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, id=1, k2, \"ZK9SECRETZK9\"",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                r"Authorization: CustomScheme id=1, \nZK9SECRETZK9",
                r"Authorization: ***\nZK9SECRETZK9",
                r"Authorization: ***\nZK9SECRETZK9",
            ),
            (
                "authorization=CustomScheme id=1, &next=1",
                "authorization=***&next=1",
                "authorization=***&next=1",
            ),
            (
                "Authorization: CustomScheme id=1, Cookie: sid=1",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, |Cookie: sid=1",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme id=1, -----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***\nMIIB",
                "Authorization: ***\nMIIB",
            ),
            (
                r"Authorization: CustomScheme id=1, \nNext: val",
                r"Authorization: ***\nNext: val",
                r"Authorization: ***\nNext: val",
            ),
            (
                "Authorization: CustomScheme k2=v2, secret request_id=abc",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, abc== request_id=abc",
                "Authorization: ***",
                "Authorization: ***",
            ),
        ] {
            for (rules, want) in [
                (RuleSet::AUTH_HEADERS_STRICT, want_strict),
                (RuleSet::ALL, want_all),
            ] {
                assert_eq!(
                    scrub_log_text_once(text, rules),
                    want,
                    "one round ({rules:?}): {text:?}"
                );
                assert_eq!(
                    scrub_log_text_once(want, rules),
                    want,
                    "second round ({rules:?}): {want:?}"
                );
            }
        }
    }

    #[test]
    fn auth_headers_strict_unknown_scheme_detection_keeps_enclosing_frames_and_anchors() {
        // The unknown-scheme scan excludes the quote and `&` bytes that frame
        // an enclosing Python/repr string or a flattened query field, never
        // consumes an inline header or PEM anchor, and leaves a recognized
        // anchor for its own lane.
        for (text, want) in [
            (
                "Error('failed Authorization: opaque_tok' status=200)",
                "Error('failed Authorization: ***' status=200)",
            ),
            ("Authorization: & status=200", "Authorization: & status=200"),
            (
                "Authorization=foo&bar token=secret",
                "Authorization=***&bar token=secret",
            ),
            (
                "Authorization: opaque_tok|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
            ),
            (
                "Authorization: opaque_tok Authorization=Bearer secret",
                "Authorization: *** Authorization=Bearer ***",
            ),
            (
                "Authorization: opaque_tok x-api-key=k1 k2",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme access_token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: opaque_tok Cookie: sid=1",
                "Authorization: ***",
            ),
            // Preserved prefixes are the already-redacted form, not schemes.
            (
                "Authorization: *** status=200",
                "Authorization: *** status=200",
            ),
            (
                "Authorization: github~abc1234def56 status=200",
                "Authorization: github~abc1234def56 status=200",
            ),
            // A rejected reserved anchor after a preserved prefix fails
            // closed as credential content.
            ("Authorization: *** x-api-key=", "Authorization: *** ***"),
            ("Authorization: opaque_tok x-api-key=", "Authorization: ***"),
            ("Authorization: *** abc=", "Authorization: *** ***"),
            // A desynchronized quote owns its glued tail, while an outer JSON
            // or repr quote still frames the record.
            (
                "Authorization: CustomScheme \"secret\"",
                "Authorization: ***",
            ),
            ("Authorization: CustomScheme )secret", "Authorization: ***"),
            (
                "Authorization: CustomScheme \"a\"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \"\"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \") \"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \"\"\"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \"token=secret",
                "Authorization: ***",
            ),
            ("Authorization: CustomScheme \"abc==", "Authorization: ***"),
            (
                "Authorization: CustomScheme \"a\"\"secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=a)secret",
                "Authorization: ***",
            ),
            ("Authorization: CustomScheme abc&", "Authorization: ***&"),
            (
                "Authorization: CustomScheme token=\"a\"&secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme \"a\"|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
            ),
            (
                r#"{"msg": "failed Authorization: CustomScheme 'a'secret", "level": "INFO"}"#,
                r#"{"msg": "failed Authorization: ***", "level": "INFO"}"#,
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "one round: {text:?}"
            );
            // The masked value is a one-round fixed point: the next round
            // re-matches the same shape but emits no edit.
            let fixed = scrub_log_text_once(want, RuleSet::AUTH_HEADERS_STRICT);
            assert!(matches!(fixed, Cow::Borrowed(_)), "fixed point: {want:?}");
            assert_eq!(fixed, want);
        }
    }

    #[test]
    fn auth_headers_strict_keeps_the_known_scheme_and_the_already_masked_forms() {
        // Known schemes keep their scheme prefix and `#auth-param` / quoted
        // spans, while a bare non-parameter credential resolves one RFC 9110
        // credential so nested schemes fail closed and trailing prose
        // survives.
        for (text, want) in [
            (
                "Authorization: Bearer abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Digest username=\"Mufasa\", realm=\"x\"",
                "Authorization: Digest ***",
            ),
            ("Authorization: Bearer ***", "Authorization: Bearer ***"),
            (
                "Authorization: Bearer Bearer 1234567890",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Bearer 1234567890 status=500",
                "Authorization: Bearer *** status=500",
            ),
            (
                "Authorization: Bearer abc status=500",
                "Authorization: Bearer *** status=500",
            ),
            // `Hawk` is in the closed table, so it keeps its scheme prefix and
            // masks only the credential like every other known scheme.
            (
                "Authorization: Hawk mac=SECRETMARKER123",
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: hAwK mac=SECRETMARKER123",
                "Authorization: hAwK ***",
            ),
            (
                r#"Authorization: Hawk id="abc",mac="SECRETMARKER123""#,
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: Hawk id=abc, mac=SECRETMARKER123",
                "Authorization: Hawk ***",
            ),
            (
                r#"Authorization: Hawk id="unclosed,mac="SECRET"#,
                "Authorization: Hawk ***",
            ),
            (
                r#"Authorization=Hawk id="a&b",mac="SECRET"&next=1"#,
                "Authorization=Hawk ***&next=1",
            ),
            ("Authorization: Hawk status=500", "Authorization: Hawk ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS_STRICT), want, "{text:?}");
        }
        // A `scrub_secrets` correlation token and already-masked forms are
        // one-round borrowed fixed points without re-emitting no-op `***` edits.
        for text in [
            "Authorization: github~abc1234def56",
            "Authorization: github~abc1234def56  ",
            "Authorization: Bearer github~abc1234def56",
            "Authorization: Bearer github~abc1234def56 trailing",
            "Authorization: Bearer ***",
            "Authorization: Bearer *** ***",
            "Authorization: Bearer *** secretmaterial",
            r#"Authorization: Bearer *** "secret""#,
            "Authorization: *** ***",
            "Authorization: \u{a0}",
            "\"Authorization\": \"\u{1c}\"",
            "Authorization: ***",
            "Authorization:   ",
            "Authorization:",
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS_STRICT), text, "{text:?}");
            assert!(
                matches!(
                    scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{text:?} must stay borrowed in one round"
            );
        }
        assert_eq!(
            scrub(
                "Authorization: github~abc1234def56 trailing",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: github~abc1234def56 ***"
        );
    }

    #[test]
    fn strict_known_scheme_values_stop_at_the_single_credential_boundary() {
        // A known scheme introduces one RFC 9110 credential, so trailing log
        // prose after the credential survives while a nested scheme, an
        // unclosed or quote-desynchronized quote, and a closer-led value fail
        // closed. Each resolved value is a one-round fixed point.
        for (text, want_strict, want_all) in [
            (
                "Authorization: Bearer super-secret-jwt db connection dropped",
                "Authorization: Bearer *** db connection dropped",
                "Authorization: Bearer *** db connection dropped",
            ),
            (
                "authorization=Bearer super-secret-jwt db prose&next=1",
                "authorization=Bearer *** db prose&next=1",
                "authorization=Bearer *** db prose&next=1",
            ),
            (
                "Proxy-Authorization: Digest dXNlcjpwYXNz api_\u{212a}ey=hunter2",
                "Proxy-Authorization: Digest *** api_\u{212a}ey=hunter2",
                "Proxy-Authorization: Digest *** api_\u{212a}ey=hunter2",
            ),
            (
                r#"Authorization: Hawk id="abc", mac="secret" db connection dropped"#,
                "Authorization: Hawk *** db connection dropped",
                "Authorization: Hawk *** db connection dropped",
            ),
            (
                "Authorization: Digest response=deadbeef db connection dropped",
                "Authorization: Digest *** db connection dropped",
                "Authorization: Digest *** db connection dropped",
            ),
            (
                r#"Authorization: Bearer "secret" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer ":secret" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer Token ":secret" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer "; " db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer \"secret\" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer " " db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            (
                r#"Authorization: Bearer \" \" db prose"#,
                "Authorization: Bearer *** db prose",
                "Authorization: Bearer *** db prose",
            ),
            // A nested scheme fails closed, and the header or PEM anchor that
            // ends the walk survives for its own rule.
            (
                "Authorization: Bearer Token Authorization: Bearer abcdef",
                "Authorization: Bearer *** Authorization: Bearer ***",
                "Authorization: Bearer *** Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer *** Cookie: ***",
            ),
            (
                "Authorization: Bearer Token Bearer: abcdef",
                "Authorization: Bearer *** abcdef",
                "Authorization: Bearer *** abcdef",
            ),
            (
                r#"Authorization: Bearer Token """#,
                r#"Authorization: Bearer *** """#,
                r#"Authorization: Bearer *** """#,
            ),
            (
                r#"Authorization: Bearer Token \"\" db prose"#,
                r#"Authorization: Bearer *** \"\" db prose"#,
                r#"Authorization: Bearer *** \"\" db prose"#,
            ),
            (
                "Authorization: Bearer Token )",
                "Authorization: Bearer *** )",
                "Authorization: Bearer *** )",
            ),
            (
                "Authorization: Bearer Token\nNext: ok",
                "Authorization: Bearer ***\nNext: ok",
                "Authorization: Bearer ***\nNext: ok",
            ),
            (
                r"Authorization: Bearer Token \nNext: ok",
                r"Authorization: Bearer *** \nNext: ok",
                r"Authorization: Bearer *** \nNext: ok",
            ),
            (
                r"Authorization: Bearer Token \rNext: ok",
                r"Authorization: Bearer *** \rNext: ok",
                r"Authorization: Bearer *** \rNext: ok",
            ),
            (
                r"Authorization: Bearer Token \",
                r"Authorization: Bearer *** \",
                r"Authorization: Bearer *** \",
            ),
            (
                "Authorization: Bearer Token",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
            // Clean record tails, recognized anchors, outer closers, and
            // embedded JSON/query boundaries survive without over-masking.
            (
                "Authorization: Bearer abcdef123456, mac=secret",
                "Authorization: Bearer ***, mac=secret",
                "Authorization: Bearer ***, mac=secret",
            ),
            (
                "Authorization: Bearer abcdef123456,Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***,Cookie: ***",
            ),
            (
                "(Authorization: Bearer abcdef123456)",
                "(Authorization: Bearer ***)",
                "(Authorization: Bearer ***)",
            ),
            (
                "(Authorization: Bearer abcdef123456) db prose",
                "(Authorization: Bearer ***) db prose",
                "(Authorization: Bearer ***) db prose",
            ),
            (
                "Authorization=Bearer abcdef123456&next=1",
                "Authorization=Bearer ***&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                r#"Authorization=Bearer "secret"&tenant=acme"#,
                "Authorization=Bearer ***&tenant=acme",
                "Authorization=Bearer ***&tenant=acme",
            ),
            (
                "Authorization: Bearer Token |Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer *** |Cookie: ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\tCookie: sid=secret",
                "Authorization: Bearer ***",
                r"Authorization: Bearer ***\tCookie: ***",
            ),
            (
                r#"Authorization: Bearer "abc"\tCookie: sid=secret"#,
                "Authorization: Bearer ***",
                r"Authorization: Bearer ***\tCookie: ***",
            ),
            (
                r#"{"msg": "failed Authorization: Bearer abcdef123456"}"#,
                r#"{"msg": "failed Authorization: Bearer ***"}"#,
                r#"{"msg": "failed Authorization: Bearer ***"}"#,
            ),
            (
                r#"{"msg":"failed Authorization: Bearer abcdef123456","level":"INFO","code":500}"#,
                r#"{"msg":"failed Authorization: Bearer ***","level":"INFO","code":500}"#,
                r#"{"msg":"failed Authorization: Bearer ***","level":"INFO","code":500}"#,
            ),
            (
                r#"{\"msg\": \"failed Authorization: Bearer abcdef123456\", \"next\": 1}"#,
                r#"{\"msg\": \"failed Authorization: Bearer ***\", \"next\": 1}"#,
                r#"{\"msg\": \"failed Authorization: Bearer ***\", \"next\": 1}"#,
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "one round: {text:?}"
            );
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all: {text:?}");
            assert!(
                matches!(
                    scrub_log_text_once(want_strict, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{want_strict:?} must stay borrowed in one round"
            );
        }
        // A structural closer or anchor-introducing separator before a
        // flattened record separator or an owned header anchor is an outer
        // boundary, not glued credential content.
        for (text, want_strict, want_with_cookie) in [
            (
                r#"Authorization: Bearer "secret")\nNext: ok"#,
                r#"Authorization: Bearer ***)\nNext: ok"#,
                r#"Authorization: Bearer ***)\nNext: ok"#,
            ),
            (
                r#"Authorization: Bearer "secret")\tAuthorization: Bearer abcdef"#,
                r#"Authorization: Bearer ***)\tAuthorization: Bearer ***"#,
                r#"Authorization: Bearer ***)\tAuthorization: Bearer ***"#,
            ),
            (
                r#"Authorization: Bearer "secret")|Authorization: Bearer abcdef"#,
                r#"Authorization: Bearer ***)|Authorization: Bearer ***"#,
                r#"Authorization: Bearer ***)|Authorization: Bearer ***"#,
            ),
            (
                r#"Authorization: Bearer "secret"|Cookie: sid=secret"#,
                "Authorization: Bearer ***",
                "Authorization: Bearer ***|Cookie: ***",
            ),
            (
                r#"Authorization: Bearer "secret"&Cookie: sid=secret"#,
                "Authorization: Bearer ***",
                "Authorization: Bearer ***&Cookie: ***",
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "one round: {text:?}"
            );
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "strict: {text:?}"
            );
            assert!(
                matches!(
                    scrub_log_text_once(want_strict, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{want_strict:?} must stay borrowed in one round"
            );
            assert_eq!(
                scrub(
                    text,
                    RuleSet(RuleSet::AUTH_HEADERS_STRICT.0 | RuleSet::COOKIE_HEADERS.0)
                ),
                want_with_cookie,
                "strict+cookie: {text:?}"
            );
        }
        // The fail-closed shapes: an unclosed quote, a closer-led value,
        // a nested scheme, and an already-masked token glued to more
        // material all mask the whole credential.
        for (text, want) in [
            (
                r#"Authorization: Bearer "unclosed secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer " status=secret"#,
                "Authorization: Bearer *** status=secret",
            ),
            (
                r#"Authorization: Bearer " secret status=500"#,
                "Authorization: Bearer *** status=500",
            ),
            (
                r#"Authorization: Bearer "})secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "&secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer Token "})secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \""secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret"glued status=500"#,
                "Authorization: Bearer *** status=500",
            ),
            (
                r#"Authorization: Bearer "secret"next": 1"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ", "next": "secretmaterial"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ", "next": "safe"secretmaterial"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \", \"next\": \"secretmaterial"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"secret"glued"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret'glued"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ""secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"\"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer """secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "public""secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"public\"\"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret")secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ") "secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer Token ") "secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \") \"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret",secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"secret\")secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer Token ""secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer Token \"\"secret"#,
                "Authorization: Bearer ***",
            ),
            ("Authorization: Bearer )secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer ]secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer }secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer >secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer &secret", "Authorization: Bearer ***"),
            (
                "Authorization: Bearer Bearer 1234567890",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token expired",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token status=500",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer github~abc1234def56secret",
                "Authorization: Bearer ***",
            ),
            // A `,`/`;`-led value cannot open an RFC 9110 token, so it is
            // malformed credential material and fails closed too.
            (
                "Authorization: Bearer ,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ;hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token ,hunter2secret",
                "Authorization: Bearer ***",
            ),
            // Glued compact `,`/`;`, closer, quote, and backslash tails on an
            // ordinary bare token or closed quote fail closed while still
            // respecting query `&` and clean outer JSON/repr closers.
            (
                "Authorization: Bearer abcdef123456,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token abcdef123456,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456,mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456;mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Hawk abcdef123456,hunter2secret",
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: Bearer abcdef123456)hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456]hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456}hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456>hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer abcdef123456"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer abcdef123456\"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret",mac=secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret";mac=secret"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***,mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***)hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ***"secret"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer github~abc1234def56,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization=Bearer abcdef123456,hunter2secret&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                "Authorization=Bearer abcdef123456)hunter2secret&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                r#"{"msg": "failed Authorization: Bearer abcdef123456,hunter2secret"}"#,
                r#"{"msg": "failed Authorization: Bearer ***"}"#,
            ),
            (
                r#"Authorization: Bearer "secret"&foo"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer tok&tenant=acme",
                "Authorization: Bearer ***&tenant=acme",
            ),
            (
                "Authorization: Bearer ***&db=1",
                "Authorization: Bearer ***&db=1",
            ),
            (
                "Authorization: Bearer github~0123456789ab&db=1",
                "Authorization: Bearer github~0123456789ab&db=1",
            ),
            (
                "Authorization: Bearer )secret&tenant=acme",
                "Authorization: Bearer ***&tenant=acme",
            ),
            (
                r#"Authorization: Bearer "unclosed&tenant=acme"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization=Bearer "unclosed&tenant=acme"#,
                "Authorization=Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\tsecretmaterial",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "abc"\tsecretmaterial"#,
                "Authorization: Bearer ***",
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "one round: {text:?}"
            );
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want, "all: {text:?}");
            assert!(
                matches!(
                    scrub_log_text_once(want, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{want:?} must stay borrowed in one round"
            );
        }
        // A closed known-scheme credential ends before a non-query `&` and
        // its non-anchor logfmt sibling under both the strict lane and all rules.
        for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
            assert_eq!(
                scrub(r#"Authorization: Bearer "secret"&tenant=acme"#, rules),
                "Authorization: Bearer ***&tenant=acme",
                "{rules:?}"
            );
        }
        // The exact `***` and a correlation token are already the redacted
        // form, and the prose or clean record tail after them is not part of
        // the credential, so the lane borrows the input in one round.
        for text in [
            "Authorization: Bearer *** db prose",
            "Authorization: Bearer ***, next=1",
            "(Authorization: Bearer ***)",
            "Authorization=Bearer ***&next=1",
            "Authorization=Bearer ***&tenant=acme",
            "Authorization=Bearer github~0123456789ab&db=1",
            "Authorization: Bearer github~abc1234def56 db prose",
            "Authorization: Bearer github~abc1234def56, next=1",
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS_STRICT), text, "{text:?}");
            assert!(
                matches!(
                    scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{text:?} must stay borrowed in one round"
            );
        }
        // An unowned foreign anchor after an already-masked credential fails
        // closed across the record under the strict lane.
        for text in [
            "Authorization: Bearer ***,Cookie: sid=secret",
            "Authorization: Bearer ***|Cookie: sid=secret",
            "Authorization: Bearer ***&Cookie: sid=secret",
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                "Authorization: Bearer ***",
                "{text:?}"
            );
        }
        // Disclosed residuals: material after a resolved credential is prose
        // to this lane, so it stays visible rather than over-masking, and the
        // strict lane keeps its own boundary on the already-masked forms.
        for (text, want_strict, want_all) in [
            (
                "Authorization: Bearer secret1 secret2",
                "Authorization: Bearer *** secret2",
                "Authorization: Bearer *** secret2",
            ),
            (
                "Authorization: Bearer *** secretmaterial",
                "Authorization: Bearer *** secretmaterial",
                "Authorization: Bearer *** secretmaterial",
            ),
            (
                r#"Authorization: Bearer *** "secret""#,
                r#"Authorization: Bearer *** "secret""#,
                r#"Authorization: Bearer *** "secret""#,
            ),
            (
                "Authorization: Bearer Token ,Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer *** ,Cookie: ***",
            ),
            (
                "Authorization: Bearer *** Bearer 1234567890",
                "Authorization: Bearer *** Bearer 1234567890",
                "Authorization: Bearer *** Bearer ***",
            ),
            (
                "Authorization: Bearer CustomScheme secret-value",
                "Authorization: Bearer *** secret-value",
                "Authorization: Bearer *** secret-value",
            ),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all: {text:?}");
        }
        // The asymmetry controls: an unknown top-level scheme and an api-key
        // value keep the strict bare scanner, which masks the whole value and
        // preserves only a leading correlation token or an already-masked
        // query-delimited value.
        assert_eq!(
            scrub(
                "Authorization: CustomScheme secret-value",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: ***"
        );
        assert_eq!(
            scrub(
                "Authorization: opaque_tok&next=1",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: ***&next=1"
        );
        assert_eq!(
            scrub(
                "Authorization: github~abc1234def56 trailing",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: github~abc1234def56 ***"
        );
        assert_eq!(
            scrub(
                "x-api-key: github~abc1234def56 trailing",
                RuleSet::API_KEY_HEADERS
            ),
            "x-api-key: github~abc1234def56 ***"
        );
        assert!(matches!(
            scrub_log_text_once("x-api-key: ***&db=1", RuleSet::API_KEY_HEADERS),
            Cow::Borrowed("x-api-key: ***&db=1")
        ));
        // A quoted header frame still owns its whole value, including prose.
        assert_eq!(
            scrub(
                r#"{"Authorization": "Bearer *** secret"}"#,
                RuleSet::AUTH_HEADERS_STRICT
            ),
            r#"{"Authorization": "Bearer ***"}"#
        );
        for empty in [
            r#"Authorization: Bearer "" db prose"#,
            r#"Authorization: Bearer \"\" db prose"#,
        ] {
            assert_eq!(scrub(empty, RuleSet::AUTH_HEADERS_STRICT), empty);
        }
    }

    #[test]
    fn bare_bearer_strict_masks_uniform_credentials_and_spares_punctuation() {
        for (text, want) in [
            ("Bearer 1234567890", "Bearer ***"),
            ("Bearer SECRETTOKENVALUE", "Bearer ***"),
            ("Bearer abcdefghijklmnop", "Bearer ***"),
            // The strict shape is the length floor plus one alphanumeric, so
            // a punctuation-only run stays visible.
            ("Bearer ------", "Bearer ------"),
            ("Bearer ......", "Bearer ......"),
            ("Bearer terser", "Bearer ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER_STRICT), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_strict_masks_the_inner_token_of_a_nested_scheme() {
        // A second `Bearer` is a scheme introducing its own credential, so the
        // inner token masks and the outer scheme word stays.
        for (text, want) in [
            ("Bearer Bearer 1234567890", "Bearer Bearer ***"),
            ("Bearer bEaReR 1234567890", "Bearer bEaReR ***"),
            ("Bearer Bearer ***", "Bearer Bearer ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER_STRICT), want, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_strict_keeps_the_auth_headers_guards_and_prose() {
        for text in [
            // `auth_headers`' guards are reused verbatim: an assignment anchor,
            // a reserved `=`-anchored key, and an auth-param list stay put.
            "Bearer access_token= secret1234",
            "Bearer realm= \"admin\"",
            "WWW-Authenticate: Bearer realm=\"admin\"",
            "Bearer access_token: secret",
            "Bearer Set-Cookie: sid=secret",
            // The two-byte word after the scheme is below the strict floor.
            "bearer of bad news",
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER_STRICT), text, "{text:?}");
        }
    }

    #[test]
    fn bare_bearer_strict_is_opt_in_and_preserves_basic_non_pem_behavior() {
        // `log:bare_bearer` alone keeps its non-PEM contract: the strict
        // shape is a separate named rule, never a parameter of it.
        for text in [
            "Bearer 1234567890",
            "Bearer SECRETTOKENVALUE",
            "Bearer ------",
        ] {
            assert_eq!(scrub(text, RuleSet::BARE_BEARER), text, "{text:?}");
            assert_eq!(
                scrub_log_text_once(text, RuleSet::BARE_BEARER),
                text,
                "{text:?}"
            );
        }
        assert!(RuleSet::DEFAULT.spans("Bearer SECRETTOKENVALUE").is_empty());
        assert_eq!(scrub("Bearer SECRETTOKENVALUE", RuleSet::ALL), "Bearer ***");
    }

    #[test]
    fn api_key_headers_masks_the_six_spellings_and_their_frames() {
        for (text, want) in [
            ("x-api-key: sk-example-token-value", "x-api-key: ***"),
            (
                "x-goog-api-key: AIzaSyExampleTokenValue",
                "x-goog-api-key: ***",
            ),
            ("api-key: short_tok", "api-key: ***"),
            ("X-API-KEY: short_tok", "X-API-KEY: ***"),
            ("x_api_key=val&next=1", "x_api_key=***&next=1"),
            ("x_goog_api_key=val", "x_goog_api_key=***"),
            (
                r#"{"x-goog-api-key": "example-token-value"}"#,
                r#"{"x-goog-api-key": "***"}"#,
            ),
            (
                "curl -H 'x-api-key: abc123' https://x",
                "curl -H 'x-api-key: ***' https://x",
            ),
            // The already-masked value and the correlation token are fixed
            // points.
            ("x-api-key: ***", "x-api-key: ***"),
            (
                "x-api-key: github~abc1234def56",
                "x-api-key: github~abc1234def56",
            ),
            // A padded `token68` is credential material, not a boundary.
            ("x-api-key: prefix abc==", "x-api-key: ***"),
            ("x-api-key: prefix dXNlcjpwYXNz=", "x-api-key: ***"),
            (
                "x-api-key: prefix abc== status=200",
                "x-api-key: *** status=200",
            ),
            (
                "x-api-key: prefix abc== status = 200",
                "x-api-key: *** status = 200",
            ),
            ("x-api-key: *** abc==", "x-api-key: *** ***"),
            (
                r#"x-api-key: *** abc== msg="ok""#,
                r#"x-api-key: *** *** msg="ok""#,
            ),
        ] {
            assert_eq!(
                scrub_log_text_once(text, RuleSet::API_KEY_HEADERS),
                want,
                "one round: {text:?}"
            );
        }
    }

    #[test]
    fn api_key_headers_ignores_a_name_that_is_the_tail_of_a_longer_one() {
        for text in [
            "my_api_key: val",
            "some-api-key: val",
            "not_an_api_key=val",
            "x-api-keys: val",
        ] {
            assert_eq!(scrub(text, RuleSet::API_KEY_HEADERS), text, "{text:?}");
        }
    }

    #[test]
    fn api_key_headers_runs_after_cookie_headers_in_its_own_pass() {
        // The cookie value masks whole first, so the api-key text inside it is
        // never rescanned; the two lanes stay independent.
        let both = RuleSet::COOKIE_HEADERS | RuleSet::API_KEY_HEADERS;
        assert_eq!(
            scrub("Cookie: sid=1; x-api-key=secret", both),
            "Cookie: ***"
        );
        assert_eq!(
            scrub("Cookie: sid=1; x-api-key=secret", RuleSet::API_KEY_HEADERS),
            "Cookie: sid=1; x-api-key=***"
        );
        // An independent lane in the span path too, so a `CompiledRedactor`
        // allowlist can exempt one header without exempting the other.
        let text = "x-api-key: abc123\nCookie: sid=1";
        assert_eq!(
            RuleSet::from_rule(LogRule::ApiKeyHeaders).spans(text),
            vec![(11, 17)]
        );
        assert!(
            RuleSet::COOKIE_HEADERS
                .spans(text)
                .iter()
                .all(|&(start, _)| start >= 18)
        );
    }

    #[test]
    fn api_key_headers_mask_rfc_9110_comma_ows_lists() {
        // The lane's whole comma-OWS contract: every element of a multi-value
        // list masks, while trailing logfmt fields, header and PEM anchors,
        // query fields, outer closers, and already-redacted prefixes survive.
        // A row whose expected output equals its input is a preserved value:
        // the lane must leave it untouched and borrowed.
        for (text, want) in [
            // Compact commas and the comma-OWS control spellings.
            ("x-api-key: k1,k2", "x-api-key: ***"),
            ("x-api-key: k1, k2", "x-api-key: ***"),
            (r"x-api-key: k1, \tk2", "x-api-key: ***"),
            ("x-api-key: k1,\tk2", "x-api-key: ***"),
            ("x-api-key: k1, k2, k3", "x-api-key: ***"),
            (
                "x-api-key: k1, k2 request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            (
                "x-api-key=k1, k2 request_id=abc",
                "x-api-key=*** request_id=abc",
            ),
            ("x-api-key=k1, k2&next=1", "x-api-key=***&next=1"),
            ("X-API-KEY: k1, k2", "X-API-KEY: ***"),
            ("x-api-key missing, retrying", "x-api-key missing, retrying"),
            // Compact commas, empty elements, and pre-comma OWS.
            ("x-api-key: k1,,request_id=abc", "x-api-key: ***"),
            ("x-api-key: k1,,k2=1", "x-api-key: ***"),
            ("x-api-key: id=1,sig=secret", "x-api-key: ***"),
            ("x-api-key: k1, ,request_id=abc", "x-api-key: ***"),
            (
                "x-api-key: k1,, request_id=abc",
                "x-api-key: ***, request_id=abc",
            ),
            (
                "x-api-key: k1, , request_id=abc",
                "x-api-key: ***, request_id=abc",
            ),
            ("x-api-key: k1, , k2", "x-api-key: ***"),
            ("x-api-key: k1,, k2", "x-api-key: ***"),
            ("x-api-key: k1 , k2", "x-api-key: ***"),
            (
                "x-api-key: k1 , request_id=abc",
                "x-api-key: ***, request_id=abc",
            ),
            ("x-api-key: k1 , ", "x-api-key: ***, "),
            ("x-api-key: k1,, ", "x-api-key: ***, "),
            ("x-api-key: k1, , ", "x-api-key: ***, "),
            // No credential at all, so no fabricated `***`.
            ("x-api-key: ,", "x-api-key: ,"),
            ("x-api-key: ,,", "x-api-key: ,,"),
            ("x-api-key: , , ", "x-api-key: , , "),
            ("x-api-key: ,, ", "x-api-key: ,, "),
            ("x-api-key: , request_id=abc", "x-api-key: , request_id=abc"),
            (
                "x-api-key: , , request_id=abc",
                "x-api-key: , , request_id=abc",
            ),
            // OWS-local semicolons, closers, quotes, and escapes.
            ("x-api-key: k1,;b", "x-api-key: ***"),
            ("x-api-key: k1,;", "x-api-key: ***;"),
            ("x-api-key: k1, ;next=1", "x-api-key: ***, ;next=1"),
            ("x-api-key: k1,)", "x-api-key: ***)"),
            ("x-api-key: k1, )", "x-api-key: ***, )"),
            ("(x-api-key: k1, k2)", "(x-api-key: ***)"),
            ("x-api-key: \"k1\", k2", "x-api-key: \"***\", k2"),
            ("x-api-key: k1, \"k2\"", "x-api-key: ***, \"k2\""),
            ("x-api-key: k1, \"k2\", k3", "x-api-key: ***, \"k2\", k3"),
            ("x-api-key: k1, (k2), k3", "x-api-key: ***), k3"),
            // Mid-value quotes open and close within a bare element (resetting
            // across list separators) while stopping at trailing fields and
            // owner-valid anchors.
            ("x-api-key: msg=\"ok\"", "x-api-key: ***"),
            ("x-api-key: k1 \"a, b\"", "x-api-key: ***\""),
            (
                "x-api-key: msg=\"ok\" request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            (
                "x-api-key: k1 \"a, b\" request_id=abc",
                "x-api-key: ***\" request_id=abc",
            ),
            ("x-api-key: k1 \"a\"Cookie: sid=1", "x-api-key: ***"),
            ("x-api-key: k1 \"a\" Cookie: sid=1", "x-api-key: ***"),
            (r#"x-api-key: k1,\"k2\""#, "x-api-key: ***"),
            (r#"x-api-key: k1, \"k2\""#, r#"x-api-key: ***, \"k2\""#),
            (r#"x-api-key: k1, \""#, r#"x-api-key: ***, \""#),
            (r"x-api-key: k1, \'k2\'", r"x-api-key: ***, \'k2\'"),
            ("x-api-key: k1, \\", "x-api-key: ***, \\"),
            (r"x-api-key: k1, \nk2", r"x-api-key: ***, \nk2"),
            (r"x-api-key: k1,\nk2", r"x-api-key: ***\nk2"),
            (r"x-api-key: k1, \tCookie: sid=1", "x-api-key: ***"),
            ("x-api-key: k1, Authorization: Bearer tok", "x-api-key: ***"),
            ("x-api-key: k1, Cookie: sid=1", "x-api-key: ***"),
            ("x-api-key: k1, |Cookie: sid=1", "x-api-key: ***"),
            (
                "x-api-key: k1, x-api-key: k2",
                "x-api-key: ***, x-api-key: ***",
            ),
            (
                "x-api-key: k1, -----BEGIN PRIVATE KEY-----",
                "x-api-key: ***, -----BEGIN PRIVATE KEY-----",
            ),
            ("x-api-key: k1,\u{a0}k2", "x-api-key: ***,\u{a0}k2"),
            // Padding-aware fields and preserved chains.
            (
                "x-api-key: YWJjZGVm==, Z2hpamts== request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            ("x-api-key: k1, YWJjZGVm=", "x-api-key: ***"),
            ("x-api-key: k1, YWJjZGVm==", "x-api-key: ***"),
            (
                "x-api-key: k1, YWJjZGVm= request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            ("x-api-key: k1, YWJjZGVm= retrying", "x-api-key: ***"),
            (r"x-api-key: k1, YWJjZGVm=\nk2", r"x-api-key: ***\nk2"),
            ("x-api-key: k1, foo=", "x-api-key: ***"),
            ("x-api-key: k1, k2==", "x-api-key: ***"),
            ("x-api-key: k1, foo= bar", "x-api-key: ***"),
            ("x-api-key: k1, empty= next=1", "x-api-key: *** next=1"),
            (
                "x-api-key: k1, request_id=abc",
                "x-api-key: ***, request_id=abc",
            ),
            (
                "x-api-key: k1, status = 200",
                "x-api-key: ***, status = 200",
            ),
            ("x-api-key: k1, msg=\"ok\"", "x-api-key: ***, msg=\"ok\""),
            (
                r#"x-api-key: k1, msg=\"ok\""#,
                r#"x-api-key: ***, msg=\"ok\""#,
            ),
            ("x-api-key: k1, status = ", "x-api-key: ***"),
            ("x-api-key: k1, k2=pad", "x-api-key: ***, k2=pad"),
            ("x-api-key: ***, k2", "x-api-key: ***, ***"),
            ("x-api-key: ***, ***, k2", "x-api-key: ***, ***, ***"),
            ("x-api-key: ***, k2, k3", "x-api-key: ***, ***"),
            (
                "x-api-key: ***, , request_id=abc",
                "x-api-key: ***, , request_id=abc",
            ),
            (
                "x-api-key: ***, , github~0123456789ab",
                "x-api-key: ***, , github~0123456789ab",
            ),
            (
                "x-api-key: ***, , , github~0123456789ab",
                "x-api-key: ***, , , github~0123456789ab",
            ),
            ("x-api-key: ***, , k2", "x-api-key: ***, , ***"),
            ("x-api-key: ***, , ***", "x-api-key: ***, , ***"),
            ("x-api-key: ***, ,request_id=abc", "x-api-key: ***, ,***"),
            (
                "x-api-key: *** , request_id=abc",
                "x-api-key: *** , request_id=abc",
            ),
            ("x-api-key: *** , ", "x-api-key: *** , "),
            (
                "x-api-key: github~abc1234def56, ***, k2",
                "x-api-key: github~abc1234def56, ***, ***",
            ),
            (
                "x-api-key: github~abc1234def56, github~fedcba987654",
                "x-api-key: github~abc1234def56, github~fedcba987654",
            ),
            ("x-api-key: k1, github~fedcba987654", "x-api-key: ***"),
            ("x-api-key: openai~0123456789ab, k2", "x-api-key: ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::API_KEY_HEADERS), want, "{text:?}");
            // The preserved value is the input itself; a masked value is the
            // output that must no longer change on the next round.
            let fixed = want;
            let once = scrub_log_text_once(fixed, RuleSet::API_KEY_HEADERS);
            assert!(matches!(once, Cow::Borrowed(_)), "fixed point: {fixed:?}");
            assert_eq!(once, fixed);
        }
    }

    #[test]
    fn api_key_headers_masks_every_spelling_within_the_comma_ows_geometry() {
        for name in API_KEY_HEADER_NAMES {
            let text = format!("{name}: k1, k2 request_id=abc");
            let want = format!("{name}: *** request_id=abc");
            assert_eq!(scrub(&text, RuleSet::API_KEY_HEADERS), want, "{name}");
            assert_eq!(
                scrub(&format!("{name}=k1, k2&next=1"), RuleSet::API_KEY_HEADERS),
                format!("{name}=***&next=1"),
                "{name}"
            );
        }
    }

    #[test]
    fn api_key_headers_comma_ows_edits_name_their_exact_spans() {
        // The edit geometry, not just the spliced value: a comma classified as
        // record punctuation keeps the original span, pre-comma OWS included,
        // and an OWS list separator never splits the mask.
        for (text, want) in [
            ("x-api-key: k1, k2", vec![(11, 17)]),
            ("x-api-key: k1, k2 request_id=abc", vec![(11, 17)]),
            ("x-api-key: k1,, request_id=abc", vec![(11, 14)]),
            ("x-api-key: k1, , request_id=abc", vec![(11, 15)]),
            ("x-api-key: k1 , request_id=abc", vec![(11, 14)]),
            ("x-api-key: k1, )", vec![(11, 13)]),
            ("x-api-key: k1, Authorization: Bearer tok", vec![(11, 40)]),
            ("x-api-key: k1, |Cookie: sid=1", vec![(11, 29)]),
            ("x-api-key: ***, , k2", vec![(18, 20)]),
            ("x-api-key: k1, x-api-key: k2", vec![(11, 13), (26, 28)]),
        ] {
            assert_eq!(RuleSet::API_KEY_HEADERS.spans(text), want, "{text:?}");
        }
    }

    #[test]
    fn api_key_headers_comma_ows_stays_opt_in_and_leaves_the_strict_lane_alone() {
        for spelling in ["k1, k2", "k1, k2 request_id=abc", "***, k2 request_id=abc"] {
            let text = format!("x-api-key: {spelling}");
            assert_eq!(scrub(&text, RuleSet::DEFAULT), text, "{text:?}");
            assert!(matches!(
                scrub_log_text_once(&text, RuleSet::DEFAULT),
                Cow::Borrowed(_)
            ));
            assert_ne!(scrub(&text, RuleSet::ALL), text, "{text:?}");
        }
        assert_eq!(
            scrub("x-api-key: k1, k2 request_id=abc", RuleSet::ALL),
            "x-api-key: *** request_id=abc"
        );
        // `auth_headers_strict` keeps the known-scheme single-credential
        // boundary byte for byte, masks an unknown scheme's whole credential
        // list, and leaves a comma-only value alone because there is no
        // credential to redact.
        for (text, want) in [
            (
                "Authorization: Bearer k1, k2",
                "Authorization: Bearer ***, k2",
            ),
            ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
            ("Authorization: ,,", "Authorization: ,,"),
        ] {
            assert_eq!(scrub(text, RuleSet::AUTH_HEADERS_STRICT), want, "{text:?}");
        }
    }

    #[test]
    fn strict_bare_values_mask_leading_quoted_and_closer_led_credentials_and_preserve_empty_frames()
    {
        for (text, want) in [
            (
                r#"Authorization: Bearer "eyJabc.eyJdef.sig""#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Digest "abcdef123456""#,
                "Authorization: Digest ***",
            ),
            ("Authorization: Bearer 'ab12'", "Authorization: Bearer ***"),
            (
                r#"Authorization: Bearer "unclosed_secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret" status=500"#,
                "Authorization: Bearer *** status=500",
            ),
            (
                r#"Authorization: Bearer " SECRETMARK42""#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ' SECRETMARK42'",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer " SECRETMARK42" status=500"#,
                "Authorization: Bearer *** status=500",
            ),
            (
                "Authorization: Bearer ) SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer )abcdef123456",
                "Authorization: Bearer ***",
            ),
            ("Authorization: Bearer ]secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer }secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer >secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer &secret", "Authorization: Bearer ***"),
            ("Authorization: )sk-live-1", "Authorization: ***"),
            ("Authorization: *** )secret", "Authorization: *** ***"),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(want, RuleSet::AUTH_HEADERS_STRICT),
                want,
                "fixed point strict: {want:?}"
            );
            assert_eq!(
                scrub_log_text_once(want, RuleSet::ALL),
                want,
                "fixed point all: {want:?}"
            );
        }
        for (text, want) in [
            ("x-api-key: )sk-live-1", "x-api-key: ***"),
            ("x-api-key: ) SECRETMARK42", "x-api-key: ***"),
        ] {
            assert_eq!(scrub(text, RuleSet::API_KEY_HEADERS), want, "{text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(want, RuleSet::API_KEY_HEADERS),
                want,
                "fixed point api_key: {want:?}"
            );
            assert_eq!(
                scrub_log_text_once(want, RuleSet::ALL),
                want,
                "fixed point all: {want:?}"
            );
        }
        for empty in [
            "Authorization: ",
            "(Authorization: )",
            "(Authorization: ) status=200",
            "[Authorization: ]",
            "{Authorization: }",
            "<Authorization: >",
            r#"{"msg": "Authorization: "}"#,
            r#"{"msg": "Authorization: " }"#,
            r#"{"msg": "Authorization: Bearer "}"#,
            r#"{"msg": "failed Authorization: Bearer "}"#,
            r#"{"msg": "Authorization: ", "next": 1}"#,
            r#"{"msg": "failed Authorization: Bearer ", "next": 1}"#,
            r#"{\"msg\": \"failed Authorization: Bearer \", \"next\": 1}"#,
            "Authorization=&next=1",
            "Authorization=Bearer &next=1",
            r#"Authorization: Bearer ", "next": 1"#,
            r#"Authorization: Bearer ", "next": "safe""#,
            r#"Authorization: Bearer \", \"next\": \"safe\""#,
            r#"Authorization: Bearer """#,
            "Authorization: ***",
            "Authorization: Bearer ***",
            "Authorization: github~abc1234def56",
        ] {
            assert_eq!(
                scrub(empty, RuleSet::AUTH_HEADERS_STRICT),
                empty,
                "{empty:?}"
            );
            assert!(
                matches!(
                    scrub_log_text_once(empty, RuleSet::AUTH_HEADERS_STRICT),
                    Cow::Borrowed(_)
                ),
                "{empty:?} must stay borrowed"
            );
        }
        assert_eq!(
            scrub(
                "(Authorization: ) Cookie: sid=1",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "(Authorization: ***"
        );
        assert_eq!(
            scrub("(Authorization: ) Cookie: sid=1", RuleSet::ALL),
            "(Authorization: ) Cookie: ***"
        );
        for empty_api in [
            "(x-api-key: )",
            "(x-api-key: ) status=200",
            "x_api_key=&next=1",
        ] {
            assert_eq!(
                scrub(empty_api, RuleSet::API_KEY_HEADERS),
                empty_api,
                "{empty_api:?}"
            );
        }
    }

    #[test]
    fn closer_and_quote_led_strict_frames_fail_closed_without_breaking_empty_outer_frames() {
        for (text, rules, want) in [
            (
                "Authorization: Bearer }]abcdef123456",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer }]abcdef123456",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Basic }]dXNlcjpwYXNz",
                RuleSet::ALL,
                "Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer ),secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) }abcdef123456",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer }"secret"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ", }secret"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token )]secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: CustomScheme )]secret",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            ("x-api-key: )]sk-live-1", RuleSet::ALL, "x-api-key: ***"),
            (
                "x-api-key: )]sk-live-1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: &]secret",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer ) , secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) ; secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) ) secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) } abcdef123456",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \", }secret"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \\", }secret"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: CustomScheme \"\"secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme \\"\\"secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme \""secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer '',secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer &]secret",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: k1 )]sk-live-1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"x-api-key: """"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"x-api-key: """ secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"x-api-key: \\" secret1234567890"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"x-api-key: ""secret, k3"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: ""secret, k3"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"x-api-key: ""secret, next=1"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***, next=1",
            ),
            (
                r#"x-api-key: *** ",secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: *** ***",
            ),
            (
                r#"Authorization: Bearer ), "secret""#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ), "next": "unclosed"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "next": 1"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )] trailing",
                RuleSet::ALL,
                "[(Authorization: Bearer ), (x-api-key: ***",
            ),
            (
                "Authorization: Bearer , )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456, )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "token", )SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: , )SECRETMARK42",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "x-api-key: , )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1, )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer ,&SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer , &SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: ,&SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1,&SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: Bearer , \"SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"x-api-key: , \"SECRETMARK42"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer : ]SECRETMARK42",
                RuleSet::DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer : ]SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "" )SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: "" )SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                r#"x-api-key: "" )SECRETMARK42"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer abcdef123456 )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "token" )SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer , ) )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: , ) )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: Bearer "",SECRETMARK42"#,
                RuleSet::DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: , & )SECRETMARK42",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "x-api-key: , & )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer ; ) )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: ; ) )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer : ) )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: : ) )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer abcdef123456 ) )SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer :&&SECRETMARK42",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "safe" "SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "" "SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"x-api-key: ) "" "SECRETMARK42"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                r#"Authorization: Bearer ) "safe" ""SECRETMARK42"#,
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                r#"x-api-key: ) "safe" ""SECRETMARK42"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
        ] {
            let once = scrub_log_text_once(text, rules);
            assert_eq!(once, want, "one round: rules={rules:?} text={text:?}");
            let got = scrub(text, rules);
            assert_eq!(got, want, "rules={rules:?} text={text:?}");
            assert_eq!(
                scrub_log_text_once(&got, rules),
                got,
                "fixed point: {got:?}"
            );
        }

        for (text, rules, prefix, secret) in [
            (
                r#"Authorization: Bearer ) "secret""#,
                RuleSet::ALL,
                "Authorization: Bearer ",
                "secret",
            ),
            (
                r#"x-api-key: ""secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ",
                "secret",
            ),
            (
                r#"x-api-key: ""secret"#,
                RuleSet::ALL,
                "x-api-key: ",
                "secret",
            ),
            (
                r#"Authorization: ""secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ",
                "secret",
            ),
            (
                r#"Authorization: ""secret"#,
                RuleSet::ALL,
                "Authorization: ",
                "secret",
            ),
            (
                r#"x-api-key: *** ""secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: *** ",
                "secret",
            ),
            (
                r#"Authorization: *** ""secret"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: *** ",
                "secret",
            ),
            (
                r#"Authorization: Bearer ) " secret""#,
                RuleSet::ALL,
                "Authorization: Bearer ",
                "secret",
            ),
            (
                "x-api-key: ''secret",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ",
                "secret",
            ),
            (
                "Authorization: ''secret",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ",
                "secret",
            ),
            (
                r#"x-api-key: \"\"secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ",
                "secret",
            ),
            (
                r#"x-api-key: """secret"#,
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ",
                "secret",
            ),
        ] {
            let once = scrub_log_text_once(text, rules);
            assert!(once.starts_with(prefix), "one-round prefix lost: {once:?}");
            assert!(
                !once.contains(secret),
                "one-round credential leak under {rules:?}: {text:?} -> {once:?}"
            );
            assert_eq!(
                scrub_log_text_once(&once, rules),
                once,
                "one-round fixed point: {once:?}"
            );
            let got = scrub(text, rules);
            assert!(got.starts_with(prefix), "prefix lost: {got:?}");
            assert!(
                !got.contains(secret),
                "credential leaked under {rules:?}: {text:?} -> {got:?}"
            );
            assert!(got.contains("***"), "missing mask: {text:?} -> {got:?}");
            assert_eq!(
                scrub_log_text_once(&got, rules),
                got,
                "fixed point: {got:?}"
            );
        }

        for (text, want) in [
            ("(Authorization: Bearer )", "(Authorization: Bearer )"),
            ("((Authorization: Bearer ))", "((Authorization: Bearer ))"),
            (
                r#"{"msg": "Authorization: Bearer "}"#,
                r#"{"msg": "Authorization: Bearer "}"#,
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                "(Authorization: ) Cookie: ***",
            ),
            (r#"{"x-api-key": ""}"#, r#"{"x-api-key": ""}"#),
            (
                r#"{"Authorization": "", "next": "safe"}"#,
                r#"{"Authorization": "", "next": "safe"}"#,
            ),
            (
                r#"Authorization: Bearer ), "next": 1"#,
                r#"Authorization: Bearer ), "next": 1"#,
            ),
            (
                r#"Authorization: Bearer ), "next": "safe""#,
                r#"Authorization: Bearer ), "next": "safe""#,
            ),
            (
                r#"Authorization: Bearer ), "next": "safe", "other": 1"#,
                r#"Authorization: Bearer ), "next": "safe", "other": 1"#,
            ),
            (
                r#"Authorization: Bearer ", "next": "safe", "other": 1"#,
                r#"Authorization: Bearer ", "next": "safe", "other": 1"#,
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )]",
                "[(Authorization: Bearer ), (x-api-key: )]",
            ),
            (
                "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
                "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
            ),
            (
                r#"{"k": "v", "msg": "(Authorization: Bearer )", "next": "safe"}"#,
                r#"{"k": "v", "msg": "(Authorization: Bearer )", "next": "safe"}"#,
            ),
            ("Authorization: Bearer , )", "Authorization: Bearer , )"),
            ("x-api-key: , request_id=abc", "x-api-key: , request_id=abc"),
            ("x-api-key: , , ", "x-api-key: , , "),
            (r#"x-api-key: , "k2""#, r#"x-api-key: , "k2""#),
            ("x-api-key: k1, )", "x-api-key: ***, )"),
            ("x-api-key: k1,&status=200", "x-api-key: ***,&status=200"),
            (
                "Authorization=Bearer abcdef123456,&status=200",
                "Authorization=Bearer ***,&status=200",
            ),
            (r#"x-api-key: , \"k2\""#, r#"x-api-key: , \"k2\""#),
            (
                r#"Authorization: Bearer "" )"#,
                r#"Authorization: Bearer "" )"#,
            ),
            (r#"x-api-key: "" )"#, r#"x-api-key: "" )"#),
            (
                "Authorization: Bearer abcdef123456 )",
                "Authorization: Bearer *** )",
            ),
        ] {
            assert_eq!(scrub(text, RuleSet::ALL), want, "control: {text:?}");
        }

        for flock in [
            format!("Authorization: Bearer {}", ") ".repeat(2_000)),
            format!("x-api-key: {}", ")]".repeat(2_000)),
        ] {
            let rules = if flock.starts_with("x-api-key:") {
                RuleSet::API_KEY_HEADERS
            } else {
                RuleSet::ALL
            };
            assert_eq!(scrub(&flock, rules), flock);
        }
        let closer_quote_flock = format!("Authorization: Bearer {}", "}, \"".repeat(500));
        let once = scrub(&closer_quote_flock, RuleSet::ALL);
        assert_eq!(scrub_log_text_once(&once, RuleSet::ALL), once);

        let empty_chain = format!(
            "[{}(Authorization: Bearer )]",
            "(Authorization: Bearer ), ".repeat(2_000)
        );
        assert_eq!(scrub_log_text_once(&empty_chain, RuleSet::ALL), empty_chain);
        assert_eq!(scrub(&empty_chain, RuleSet::ALL), empty_chain);
    }

    #[test]
    fn adjacent_empty_bearer_frames_do_not_create_fallback_spans() {
        for text in [
            "'Authorization: Bearer 'Authorization: Bearer ",
            "'Authorization: Bearer 'Bearer Authorization: Bearer ",
            "'Authorization: Bearer 'Authorization: Bearer '",
            "'Authorization: Bearer 'Authorization: Bearer 'Authorization: Bearer ",
        ] {
            assert!(RuleSet::ALL.spans(text).is_empty(), "all spans: {text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), text, "all scrub: {text:?}");
        }
        let legacy_auth = RuleSet::from_rule(LogRule::AuthHeaders);
        for text in [
            "'Authorization: Bearer 'Authorization: Bearer ",
            "'Authorization: Bearer 'Bearer Authorization: Bearer ",
            "'Authorization: Bearer 'Authorization: Bearer '",
            "'Authorization: Bearer 'Authorization: Bearer 'Authorization: Bearer ",
            "Authorization: Bearer ,Authorization: Bearer ",
            "Authorization: Bearer ***Authorization: Bearer ",
        ] {
            assert!(
                mask_auth_headers_edits(text, all_anchors()).is_empty(),
                "legacy edits: {text:?}"
            );
            assert!(
                legacy_auth.spans(text).is_empty(),
                "standalone auth_headers spans: {text:?}"
            );
            assert_eq!(
                scrub_log_text_once(text, legacy_auth).as_ref(),
                text,
                "standalone auth_headers one-round fixed point: {text:?}"
            );
            assert_eq!(
                scrub(text, legacy_auth),
                text,
                "standalone auth_headers fixed point: {text:?}"
            );
        }
    }

    #[test]
    fn strict_clean_frame_tail_stops_before_following_query_field() {
        for (text, rules, want) in [
            (
                "x-api-key: Cookie:\"sid=SECRETMARK42\"&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "x-api-key: :&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "x-api-key: :\"sid\"&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "x-api-key: ;&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "Authorization: Bearer :&next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***&next=1",
            ),
        ] {
            assert_eq!(scrub_log_text_once(text, rules).as_ref(), want, "{text:?}");
            assert_eq!(scrub(text, rules), want, "{text:?}");
            assert_eq!(scrub_log_text_once(want, rules).as_ref(), want, "{text:?}");
        }
    }

    #[test]
    fn strict_colon_glued_ampersands_and_multi_amp_prefixes_fail_closed() {
        for (text, rules, want) in [
            (
                "Authorization: &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: &next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &status=200",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: &mac=TOPSECRET123&next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***&next=1",
            ),
            (
                "Authorization: &mac=TOPSECRET123 status=200",
                RuleSet::ALL,
                "Authorization: *** status=200",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                RuleSet::DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer \u{a0}&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: CustomScheme &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme , \"safe\" mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme , \"safe\" mac=TOPSECRET123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &;mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: )&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ,&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: , &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: ; &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: && status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer ,&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: opaque_tok&next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***&next=1",
            ),
            (
                "x-api-key: &mac=TOPSECRET123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: &mac=TOPSECRET123",
                RuleSet::ALL,
                "x-api-key: ***",
            ),
            (
                "x-api-key: , &mac=TOPSECRET123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1,&status=200",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***,&status=200",
            ),
            (
                "Authorization: Bearer Token &next=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer *** &next=1",
            ),
            (
                "Authorization: Bearer Token &mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: Bearer *** &mac=TOPSECRET123",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        for (text, rules) in [
            ("Authorization: & status=200", RuleSet::AUTH_HEADERS_STRICT),
            ("Authorization: & next=1", RuleSet::ALL),
            (
                "Authorization: \"\"& status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                "Authorization: *** &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            ("authorization=&next=1", RuleSet::ALL),
            ("authorization=&mac=TOPSECRET123", RuleSet::ALL),
            ("authorization=&verbose", RuleSet::ALL),
            ("Authorization=\"\"&next=1", RuleSet::ALL),
        ] {
            assert_unchanged(text, rules);
        }
    }

    #[test]
    fn strict_semicolon_query_field_residual_is_characterized() {
        for (text, rules, want) in [
            (
                "x-api-key: ;&next=1",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&next=1",
            ),
            (
                "Authorization: ;&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***&mac=TOPSECRET123",
            ),
            (
                "x-api-key: ;&mac=TOPSECRET123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***&mac=TOPSECRET123",
            ),
            (
                "Authorization: Bearer ;&mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***&mac=TOPSECRET123",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn strict_container_brackets_separate_structural_closers_from_orphans() {
        for (text, rules, want) in [
            (
                "Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Proxy-Authorization: ***",
            ),
            (
                "Proxy-Authorization: ] status=200",
                RuleSet::ALL,
                "Proxy-Authorization: ***",
            ),
            (
                "Proxy-Authorization: ] mac=TOPSECRET123 status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Proxy-Authorization: *** status=200",
            ),
            (
                "Authorization: ) mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "x-api-key: ] mac=TOPSECRET123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "x-api-key: ] status=200",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: CustomScheme ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: , ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ; ] mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer ; ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "[2026-12-18] Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "[2026-12-18] Proxy-Authorization: ***",
            ),
            (
                "error=\"expected [\" Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "error=\"expected [\" Proxy-Authorization: ***",
            ),
            (
                "{\"note\": \"[\"} Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "{\"note\": \"[\"} Authorization: ***",
            ),
            (
                "{\"msg\": \"error=\\\"expected [\\\" Proxy-Authorization: ] mac=TOPSECRET123\"}",
                RuleSet::AUTH_HEADERS_STRICT,
                "{\"msg\": \"error=\\\"expected [\\\" Proxy-Authorization: ***\"}",
            ),
            (
                "path=/api/v1/[bad Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "path=/api/v1/[bad Proxy-Authorization: ***",
            ),
            (
                "if a < b then Authorization: > mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "if a < b then Authorization: ***",
            ),
            (
                "if a < b, Proxy-Authorization: > mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "if a < b, Proxy-Authorization: ***",
            ),
            (
                "note=(unclosed prose, Authorization: ) mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "note=(unclosed prose, Authorization: ***",
            ),
            (
                "log=[warn; Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "log=[warn; Proxy-Authorization: ***",
            ),
            (
                "log=[(ok); Proxy-Authorization: ] mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "log=[(ok); Proxy-Authorization: ***",
            ),
            (
                "(Authorization: )) status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "(Authorization: ***",
            ),
            (
                "(Authorization: )) mac=TOPSECRET123",
                RuleSet::ALL,
                "(Authorization: ***",
            ),
            (
                "(Authorization: ) \"safe\" ) mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "(Authorization: ***",
            ),
            (
                "Authorization: ) \"safe\" mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: && \"safe\" mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Error(failed Authorization: ) status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Error(failed Authorization: ***",
            ),
            (
                "[(Authorization: ), \"safe\" ] status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "[(Authorization: ***] status=200",
            ),
            (
                "[(Authorization: Bearer secret), (x-api-key: )] status=200",
                RuleSet::ALL,
                "[(Authorization: Bearer ***), (x-api-key: )] status=200",
            ),
            (
                "Authorization: Bearer Token ] status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer *** ] status=200",
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                RuleSet::AUTH_HEADERS_STRICT,
                "(Authorization: ***",
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                RuleSet::ALL,
                "(Authorization: ) Cookie: ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        for (text, rules) in [
            ("(Authorization: ) status=200", RuleSet::AUTH_HEADERS_STRICT),
            (
                "[Proxy-Authorization: ] status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            ("[Proxy-Authorization: ] mac=TOPSECRET123", RuleSet::ALL),
            ("{Authorization: } status=200", RuleSet::AUTH_HEADERS_STRICT),
            ("<Authorization: > status=200", RuleSet::AUTH_HEADERS_STRICT),
            (
                "headers={Authorization: } status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            ("((x-api-key: )) status=200", RuleSet::API_KEY_HEADERS),
            (
                "[(Authorization: )] status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                "can't (Authorization: ) status=200",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                "{\"msg\": \"(Authorization: ) status=200\"}",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
                RuleSet::ALL,
            ),
            ("(Authorization: ))", RuleSet::AUTH_HEADERS_STRICT),
            ("Proxy-Authorization: ]", RuleSet::AUTH_HEADERS_STRICT),
            (
                "Error(failed Authorization: )",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
        ] {
            assert_unchanged(text, rules);
        }
    }

    #[test]
    fn strict_known_scheme_leading_comma_and_empty_semicolon_routes() {
        for scheme in AUTH_HEADER_SCHEMES {
            let text = format!("Authorization: {scheme} , TOPSECRET123");
            let want = format!("Authorization: {scheme} ***");
            assert_fixed_point(&text, RuleSet::AUTH_HEADERS_STRICT, &want);
            assert_fixed_point(&text, RuleSet::ALL, &want);
        }
        for (text, rules, want) in [
            (
                "Authorization: Bearer , TOPSECRET123 status=200",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer , TOPSECRET123 status=200",
                RuleSet::ALL,
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer , TOPSECRET123",
                RuleSet::DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer \u{a0}, TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: Authorization: Bearer , sk_live_S3CRETMARK",
                RuleSet::ALL,
                "x-api-key: Authorization: Bearer ***",
            ),
            (
                "x-api-key: Authorization: Bearer abc, sk_live_S3CRETMARK",
                RuleSet::ALL,
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer Token , TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***, TOPSECRET123",
            ),
            (
                "Authorization: ; &mac=TOPSECRET123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ; ] mac=TOPSECRET123",
                RuleSet::ALL,
                "Authorization: ***",
            ),
            (
                "x-api-key: ; ) )SECRETMARK42",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        for (text, rules) in [
            ("Authorization: Bearer ,", RuleSet::AUTH_HEADERS_STRICT),
            ("Authorization: Bearer , )", RuleSet::ALL),
            (
                "Authorization: Bearer , next=1",
                RuleSet::AUTH_HEADERS_STRICT,
            ),
            ("Authorization: ; status=200", RuleSet::AUTH_HEADERS_STRICT),
            ("x-api-key: , \"k2\"", RuleSet::API_KEY_HEADERS),
            ("Authorization: ;;", RuleSet::AUTH_HEADERS_STRICT),
            ("Authorization: ;;", RuleSet::ALL),
            ("x-api-key: ;;", RuleSet::API_KEY_HEADERS),
            ("x-api-key: ;;", RuleSet::ALL),
            ("Authorization: ;, status=200", RuleSet::ALL),
        ] {
            assert_unchanged(text, rules);
        }
    }

    #[test]
    fn legacy_auth_headers_malformed_closer_and_quote_tails_fail_closed() {
        for (text, want) in [
            (
                "Authorization: Bearer }]abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Basic }]dXNlcjpwYXNz",
                "Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer ),secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ) }abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "secret""#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer }"secret"#,
                "Authorization: Bearer ***",
            ),
            (r#"Authorization: ""secret"#, "Authorization: ***"),
            (
                r#"Authorization: Bearer ", }secret"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token )]secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"authorization=""raw-secret&status=200"#,
                "authorization=***&status=200",
            ),
            (
                r#"proxy_authorization: ""raw-secret"#,
                "proxy_authorization: ***",
            ),
            (
                r#"Proxy-Authorization=Bearer "raw-secret"&status=200"#,
                "Proxy-Authorization=Bearer ***&status=200",
            ),
            (
                r#"Authorization=Bearer token="raw-secret"&status=200"#,
                "Authorization=Bearer ***&status=200",
            ),
            (
                r#"Authorization: Bearer ''raw-secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \"raw-secret\""#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer \\"raw-secret\\""#,
                "Authorization: Bearer ***",
            ),
            (r#"Bearer abcdef1234567890"raw-secret"#, "Bearer ***"),
            ("Bearer abcdef1234567890,raw-secret", "Bearer ***"),
            (
                "Bearer abcdef1234567890 db connection dropped",
                "Bearer *** db connection dropped",
            ),
            (
                "Authorization: Bearer abcdef123456,raw-secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456;raw-secret",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer abcdef123456"raw-secret"#,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456, status=200",
                "Authorization: Bearer ***, status=200",
            ),
            (
                "Authorization: Bearer abcdef123456; status=200",
                "Authorization: Bearer ***; status=200",
            ),
            (
                r#"Authorization: Bearer token="raw-secret""#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "secret""#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer super-secret-jwt db connection dropped",
                "Authorization: Bearer *** db connection dropped",
            ),
            (
                "Authorization: Bearer , )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456, )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "token", )SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456, db prose",
                "Authorization: Bearer ***, db prose",
            ),
            (
                "Authorization: Bearer ,&SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer , &SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer , \"SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer : ]SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "" )SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (r#"Authorization: "" )SECRETMARK42"#, "Authorization: ***"),
            (
                "Authorization: Bearer abcdef123456 )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "token" )SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer , ) )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer "",SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ; ) )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer : ) )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456 ) )SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "safe" "SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "" "SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            (
                r#"Authorization: Bearer ) "safe" ""SECRETMARK42"#,
                "Authorization: Bearer ***",
            ),
            ("Authorization: Bearer , )", "Authorization: Bearer , )"),
            (
                r#"Authorization: Bearer "" )"#,
                r#"Authorization: Bearer "" )"#,
            ),
            (
                "Authorization: Bearer abcdef123456 )",
                "Authorization: Bearer *** )",
            ),
            (
                r#"Authorization: Bearer "" db prose"#,
                r#"Authorization: Bearer "" db prose"#,
            ),
            (r#"Authorization: """#, r#"Authorization: """#),
        ] {
            let once = scrub_log_text_once(text, RuleSet::DEFAULT);
            assert_eq!(once, want, "one round: {text:?}");
            assert_eq!(scrub(text, RuleSet::DEFAULT), want, "{text:?}");
            assert_eq!(
                scrub_log_text_once(&once, RuleSet::DEFAULT),
                once,
                "fixed point: {once:?}"
            );
        }
    }

    #[test]
    fn strict_bare_values_preserve_following_header_and_pem_anchors_across_separators() {
        // MAX_STRICT_ANCHOR_LEN must stay at least the longest anchor name.
        let longest = AUTH_HEADER_NAMES
            .iter()
            .chain(COOKIE_HEADER_NAMES.iter())
            .chain(API_KEY_HEADER_NAMES.iter())
            .chain(OAUTH_KEY_NAMES.iter())
            .map(|name| name.len())
            .max()
            .unwrap_or(0);
        assert_eq!(MAX_STRICT_ANCHOR_LEN, longest);

        for (text, want_strict, want_all) in [
            (
                "Authorization: opaque_tok;Set-Cookie: session=gHp4xQ2mN8;Path=/",
                "Authorization: ***",
                "Authorization: ***;Set-Cookie: ***",
            ),
            (
                "Authorization: opaque_tok,Cookie: sid=secret123",
                "Authorization: ***",
                "Authorization: ***,Cookie: ***",
            ),
            (
                "Authorization: opaque_tok|Cookie: sid=secret123",
                "Authorization: ***",
                "Authorization: ***|Cookie: ***",
            ),
            (
                "Authorization: opaque_tok=Cookie: sid=secret123",
                "Authorization: ***",
                "Authorization: ***=Cookie: ***",
            ),
            (
                "Authorization: opaque_tok\u{00a0}Cookie: sid=secret123",
                "Authorization: ***",
                "Authorization: ***\u{00a0}Cookie: ***",
            ),
            (
                "Authorization=opaque_tok;Set-Cookie: session=secret123",
                "Authorization=***",
                "Authorization=***;Set-Cookie: ***",
            ),
            (
                r#"{"msg":"hdr Authorization: opaque_tok;Set-Cookie: session=gHp4xQ2mN8;Path=/"}"#,
                r#"{"msg":"hdr Authorization: ***"}"#,
                r#"{"msg":"hdr Authorization: ***;Set-Cookie: ***"}"#,
            ),
            (
                "Authorization: opaque_tok Cookie: sid=abc123",
                "Authorization: ***",
                "Authorization: *** Cookie: ***",
            ),
            (
                "Authorization: opaque_tok -----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: *** -----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: *** ***",
            ),
            (
                "Authorization: opaque_tok -----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----",
                "Authorization: *** -----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN\n-----END PRIVATE KEY-----",
                "Authorization: *** ***",
            ),
            (
                "Authorization: opaque_tok;-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***;-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***;***",
            ),
            (
                "Authorization: opaque_tok;x-api-key: sk-live-1",
                "Authorization: ***",
                "Authorization: ***;x-api-key: ***",
            ),
        ] {
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS_STRICT),
                want_strict,
                "strict: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all: {text:?}");
        }
        // Non-anchor comma/semicolon content inside an opaque value still masks whole.
        assert_eq!(
            scrub("authorization=a,b;c", RuleSet::AUTH_HEADERS_STRICT),
            "authorization=***"
        );
        assert_eq!(
            scrub(
                "Authorization: opaque_tok;v=2",
                RuleSet::AUTH_HEADERS_STRICT
            ),
            "Authorization: ***"
        );
    }

    #[test]
    fn oauth_tokens_recognize_escaped_line_breaks_and_tabs_as_left_boundaries() {
        for (text, want_default, want_all) in [
            (
                r"Request(headers='Cookie: sid=1\naccess_token: SECRETMARK42')",
                r"Request(headers='Cookie: ***')",
                r"Request(headers='Cookie: ***')",
            ),
            (
                r"Request(headers='Cookie: sid=1\raccess_token: SECRETMARK42')",
                r"Request(headers='Cookie: ***')",
                r"Request(headers='Cookie: ***')",
            ),
            (
                r"Request(headers='ok\taccess_token: SECRETMARK42')",
                r"Request(headers='ok\taccess_token: ***')",
                r"Request(headers='ok\taccess_token: ***')",
            ),
            (
                r"Authorization: opaque_tok\taccess_token: SECRETMARK42",
                r"Authorization: opaque_tok\taccess_token: ***",
                r"Authorization: ***\taccess_token: ***",
            ),
            (
                "Bearer prod-client_secret= SECRETMARK42",
                "Bearer prod-client_secret= ***",
                "Bearer prod-client_secret= ***",
            ),
        ] {
            assert_eq!(
                scrub(text, RuleSet::DEFAULT),
                want_default,
                "default: {text:?}"
            );
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all: {text:?}");
        }
        for negative in [
            "my_access_token: ok",
            r"Request(headers='ok\\naccess_token: ok')",
            r"Request(headers='ok\\raccess_token: ok')",
            r"Request(headers='ok\\taccess_token: ok')",
        ] {
            assert_eq!(
                scrub(negative, RuleSet::OAUTH_TOKENS),
                negative,
                "{negative:?}"
            );
            assert_eq!(scrub(negative, RuleSet::DEFAULT), negative, "{negative:?}");
            assert_eq!(scrub(negative, RuleSet::ALL), negative, "{negative:?}");
        }
    }

    #[test]
    fn the_new_optin_lanes_are_value_fixed_points() {
        for rules in [
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::BARE_BEARER_STRICT,
            RuleSet::API_KEY_HEADERS,
            RuleSet::ALL,
        ] {
            for text in [
                "Authorization: opaque_tok",
                "Authorization: my_secret_token ***",
                "Authorization: Bearer abcdef123456",
                "Bearer Bearer 1234567890",
                "Bearer SECRETTOKENVALUE",
                "x-api-key: sk-live-123456",
                r#"{"x-goog-api-key": "example-token-value"}"#,
                "Cookie: sid=1; x-api-key=secret",
            ] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(
                    scrub_log_text_once(&once, rules),
                    once,
                    "{rules:?} {text:?}"
                );
            }
        }
    }

    #[test]
    fn strict_lanes_preserve_anchors_at_value_start() {
        assert!(classify_anchor_at("abc", 3).is_none());
        assert!(classify_anchor_at("abc", 10).is_none());

        let pem = "-----BEGIN RSA PRIVATE KEY-----\n\
                   MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n\
                   -----END RSA PRIVATE KEY-----";
        let auth_pem = format!("Authorization: {pem}");
        let auth_bearer_pem = format!("Authorization: Bearer {pem}");
        let bare_bearer_pem = format!("Bearer {pem}");
        let api_key_pem = format!("x-api-key: {pem}");
        let quoted_auth_pem = format!("Authorization: \"{pem}\"");
        let quoted_api_key_pem = format!("x-api-key: \"{pem}\"");

        let cases: &[(&str, RuleSet, &str, &str, &str)] = &[
            (
                "Authorization: Cookie: sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: Cookie: ***",
                "Authorization: Cookie: ***",
            ),
            (
                "x-api-key: Cookie: sid=secret123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
                "x-api-key: Cookie: ***",
                "x-api-key: Cookie: ***",
            ),
            (
                "Authorization: Cookie : sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: Cookie : ***",
                "Authorization: Cookie : ***",
            ),
            (
                "Authorization: x-api-key : secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: x-api-key : ***",
                "Authorization: x-api-key : secret123",
            ),
            (
                "Authorization: access_token = secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: access_token = ***",
                "Authorization: access_token = ***",
            ),
            (
                "Authorization: access_token=\"secret123\"",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: access_token=\"***\"",
                "Authorization: access_token=\"***\"",
            ),
            (
                r#"Authorization: access_token=\"secret123\""#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                r#"Authorization: access_token=\"***\""#,
                r#"Authorization: access_token=\"***\""#,
            ),
            (
                "Authorization: Authorization : Bearer secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Authorization : Bearer ***",
                "Authorization: Authorization : Bearer ***",
                "Authorization: Authorization : Bearer ***",
            ),
            (
                auth_pem.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                auth_pem.as_str(),
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                auth_bearer_pem.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                auth_bearer_pem.as_str(),
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
            (
                bare_bearer_pem.as_str(),
                RuleSet::BARE_BEARER_STRICT,
                bare_bearer_pem.as_str(),
                "Bearer ***",
                "Bearer ***",
            ),
            (
                api_key_pem.as_str(),
                RuleSet::API_KEY_HEADERS,
                api_key_pem.as_str(),
                "x-api-key: ***",
                "x-api-key: ***",
            ),
            (
                quoted_auth_pem.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                quoted_auth_pem.as_str(),
                "Authorization: \"***\"",
                "Authorization: \"***\"",
            ),
            (
                quoted_api_key_pem.as_str(),
                RuleSet::API_KEY_HEADERS,
                quoted_api_key_pem.as_str(),
                "x-api-key: \"***\"",
                "x-api-key: \"***\"",
            ),
            (
                "Authorization: Bearer tok\"Cookie: sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
                "Authorization: Bearer ***\"Cookie: ***",
                "Authorization: Bearer ***\"Cookie: ***",
            ),
            (
                "Authorization: CustomScheme \"a\"Cookie: sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***Cookie: ***",
                "Authorization: CustomScheme \"a\"Cookie: ***",
            ),
            (
                "Authorization: CustomScheme tok\"Cookie: sid=secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***\"Cookie: ***",
                "Authorization: CustomScheme tok\"Cookie: ***",
            ),
        ];

        for &(text, lane, want_lane, want_all, want_default) in cases {
            assert_eq!(scrub(text, lane), want_lane, "lane={lane:?} text={text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all text={text:?}");
            assert_eq!(
                scrub(text, RuleSet::DEFAULT),
                want_default,
                "default text={text:?}"
            );
            for rules in [lane, RuleSet::ALL, RuleSet::DEFAULT] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(
                    scrub_log_text_once(&once, rules),
                    once,
                    "1-round fixed point failed for {rules:?} on {text:?}"
                );
                let out = scrub(text, rules);
                assert_eq!(scrub(&out, rules), out, "fixed point failed for {rules:?}");
            }
        }
        assert_eq!(
            scrub(auth_bearer_pem.as_str(), RuleSet::BARE_BEARER_STRICT),
            auth_bearer_pem
        );
        let pkcs8_pem = "-----BEGIN PRIVATE KEY-----\n\
                         MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n\
                         -----END PRIVATE KEY-----";
        let pgp_pem = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\
                       lQOYBF6xK7sBCADZ2r4\n\
                       -----END PGP PRIVATE KEY BLOCK-----";
        let auth_pkcs8 = format!("Authorization: {pkcs8_pem}");
        let auth_pgp = format!("Authorization: {pgp_pem}");

        let extra_valid_cases: &[(&str, RuleSet, &str, &str, &str)] = &[
            (
                "Authorization: Cookie: \"sid=secret123\"",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: Cookie: \"***\"",
                "Authorization: Cookie: \"***\"",
            ),
            (
                r#"Authorization: Cookie: \"sid=secret123\""#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                r#"Authorization: Cookie: \"***\""#,
                r#"Authorization: Cookie: \"***\""#,
            ),
            (
                r#"{"msg": "req Authorization: Cookie: sid=secret123"}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{"msg": "req Authorization: ***"}"#,
                r#"{"msg": "req Authorization: Cookie: ***"}"#,
                r#"{"msg": "req Authorization: Cookie: ***"}"#,
            ),
            (
                "Authorization: Bearer tok'Cookie: sid=secret123'",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***'",
                "Authorization: Bearer ***'Cookie: ***'",
                "Authorization: Bearer ***'Cookie: ***'",
            ),
            (
                "Error('Authorization: Cookie: sid=secret123')",
                RuleSet::AUTH_HEADERS_STRICT,
                "Error('Authorization: ***')",
                "Error('Authorization: Cookie: ***')",
                "Error('Authorization: Cookie: ***')",
            ),
            (
                auth_pkcs8.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                auth_pkcs8.as_str(),
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                auth_pgp.as_str(),
                RuleSet::AUTH_HEADERS_STRICT,
                auth_pgp.as_str(),
                "Authorization: ***",
                "Authorization: ***",
            ),
        ];

        for &(text, lane, want_lane, want_all, want_default) in extra_valid_cases {
            assert_eq!(scrub(text, lane), want_lane, "lane={lane:?} text={text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all text={text:?}");
            assert_eq!(
                scrub(text, RuleSet::DEFAULT),
                want_default,
                "default text={text:?}"
            );
            for rules in [lane, RuleSet::ALL, RuleSet::DEFAULT] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(
                    scrub_log_text_once(&once, rules),
                    once,
                    "1-round fixed point failed for {rules:?} on {text:?}"
                );
            }
        }
    }

    #[test]
    fn strict_lanes_fail_closed_on_owner_declined_anchors() {
        let cases: &[(&str, RuleSet, &str, &str, &str)] = &[
            (
                "Authorization: Cookie: plainsecretvalue",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: plainsecretvalue",
            ),
            (
                "Authorization: Set-Cookie: plainsecretvalue",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Set-Cookie: plainsecretvalue",
            ),
            (
                "Authorization: Cookie: \"plainsecretvalue\"",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: \"plainsecretvalue\"",
            ),
            (
                "Authorization: Cookie: =secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: =secret123",
            ),
            (
                "Authorization: Cookie: *** secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: *** secret123",
            ),
            (
                "x-api-key: Cookie: plainsecretvalue",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
                "x-api-key: ***",
                "x-api-key: Cookie: plainsecretvalue",
            ),
            (
                "Authorization: tok Cookie: plainsecretvalue",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: tok Cookie: plainsecretvalue",
            ),
            (
                "Authorization: -----BEGIN secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: -----BEGIN secret123",
            ),
            (
                "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***\nsecret",
                "Authorization: ***\nsecret",
                "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
            ),
            (
                "x-api-key: \"-----BEGIN secret123\"",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: \"***\"",
                "x-api-key: \"***\"",
                "x-api-key: \"-----BEGIN secret123\"",
            ),
            (
                "x-api-key: \"-----BEGIN secret123",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: \"***",
                "x-api-key: \"***",
                "x-api-key: \"-----BEGIN secret123",
            ),
            (
                "Authorization: Bearer -----BEGIN secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer *** secret123",
                "Authorization: Bearer *** secret123",
                "Authorization: Bearer *** secret123",
            ),
            (
                "Bearer -----BEGIN secret123",
                RuleSet::BARE_BEARER_STRICT,
                "Bearer *** secret123",
                "Bearer *** secret123",
                "Bearer -----BEGIN secret123",
            ),
            (
                "Authorization: access_token=, secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: access_token=, secret123",
            ),
            (
                "Authorization: access_token=\"\" secret123",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: access_token=\"\" secret123",
            ),
            (
                r#"Authorization: access_token=\"\" secret123"#,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                r#"Authorization: access_token=\"\" secret123"#,
            ),
            (
                "Authorization: opaque_tok access_token=",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: opaque_tok access_token=",
            ),
            (
                "x-api-key: opaque_tok access_token=",
                RuleSet::API_KEY_HEADERS,
                "x-api-key: ***",
                "x-api-key: ***",
                "x-api-key: opaque_tok access_token=",
            ),
            (
                "Authorization: Bearer tok\"Cookie: plainsecretvalue",
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
        ];

        for &(text, lane, want_lane, want_all, want_default) in cases {
            assert_eq!(scrub(text, lane), want_lane, "lane={lane:?} text={text:?}");
            assert_eq!(scrub(text, RuleSet::ALL), want_all, "all text={text:?}");
            assert_eq!(
                scrub(text, RuleSet::DEFAULT),
                want_default,
                "default text={text:?}"
            );
            for rules in [lane, RuleSet::ALL, RuleSet::DEFAULT] {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(
                    scrub_log_text_once(&once, rules),
                    once,
                    "1-round fixed point failed for {rules:?} on {text:?}"
                );
            }
        }
    }

    #[test]
    fn strict_auth_subsumption_preserves_active_owner_anchors() {
        let owners = RuleSet::API_KEY_HEADERS | RuleSet::COOKIE_HEADERS | RuleSet::OAUTH_TOKENS;
        let combos = [
            RuleSet::ALL,
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT | owners,
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::AUTH_HEADERS_STRICT | owners,
        ];
        for rules in combos {
            for scheme in ["Bearer", "Token", "Basic", "DPoP"] {
                for (anchor, secret, want_tail) in [
                    ("x-api-key: ", "secret123", "x-api-key: ***"),
                    ("Cookie: ", "sid=secret123", "Cookie: ***"),
                ] {
                    let text = format!("Authorization: {scheme} {anchor}{secret}");
                    let want = format!("Authorization: {scheme} {want_tail}");
                    let out = scrub(&text, rules);
                    assert_fixed_point(&text, rules, &want);
                    assert!(
                        !out.contains(secret),
                        "{rules:?} leaked {secret} in {text:?}"
                    );
                }
            }
            for scheme in AUTH_HEADER_SCHEMES {
                for (anchor, secret, want_tail) in [
                    ("x-api-key: ", "secret123", "x-api-key: ***"),
                    ("Cookie: ", "sid=secret123", "Cookie: ***"),
                ] {
                    let text = format!("Authorization: {scheme} {anchor}{secret}");
                    let want = format!("Authorization: {scheme} {want_tail}");
                    assert_fixed_point(&text, rules, &want);
                }
            }
            for name in AUTH_HEADER_NAMES {
                assert_fixed_point(
                    &format!("{name}: Bearer x-api-key: secret123"),
                    rules,
                    &format!("{name}: Bearer x-api-key: ***"),
                );
                assert_fixed_point(
                    &format!("{name}=Bearer x-api-key: secret123&next=1"),
                    rules,
                    &format!("{name}=Bearer x-api-key: ***&next=1"),
                );
            }
            for (text, want) in [
                (
                    "Authorization: x-api-key : secret123",
                    "Authorization: x-api-key : ***",
                ),
                (
                    "Authorization: access_token = secret123",
                    "Authorization: access_token = ***",
                ),
                (
                    "Authorization: proxy_authorization : secret123",
                    "Authorization: proxy_authorization : ***",
                ),
                (
                    "Authorization: Authorization: opaque_tok",
                    "Authorization: Authorization: ***",
                ),
                (
                    "Authorization: Bearer Authorization: opaque_tok",
                    "Authorization: Bearer Authorization: ***",
                ),
            ] {
                assert_fixed_point(text, rules, want);
            }
            for name in API_KEY_HEADER_NAMES {
                assert_fixed_point(
                    &format!("Authorization: {name}: secret123"),
                    rules,
                    &format!("Authorization: {name}: ***"),
                );
                assert_fixed_point(
                    &format!("Authorization: {name}=secret123"),
                    rules,
                    &format!("Authorization: {name}=***"),
                );
                assert_fixed_point(
                    &format!("Authorization: Bearer {name}: secret123"),
                    rules,
                    &format!("Authorization: Bearer {name}: ***"),
                );
            }
            for name in OAUTH_KEY_NAMES {
                assert_fixed_point(
                    &format!("Authorization: {name}: secret123"),
                    rules,
                    &format!("Authorization: {name}: ***"),
                );
                assert_fixed_point(
                    &format!("Authorization: {name}=secret123"),
                    rules,
                    &format!("Authorization: {name}=***"),
                );
                assert_fixed_point(
                    &format!("Authorization: Bearer {name}: secret123"),
                    rules,
                    &format!("Authorization: Bearer {name}: ***"),
                );
            }
        }
        for (text, want) in [
            ("Authorization: Cookie: sid=secret123", "Authorization: ***"),
            (
                "Authorization: Bearer x-api-key: secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: access_token = secret123",
                "Authorization: ***",
            ),
        ] {
            let strict_alone = scrub(text, RuleSet::AUTH_HEADERS_STRICT);
            assert_eq!(strict_alone, want, "strict alone fails closed");
            assert_eq!(
                scrub(text, RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT),
                strict_alone
            );
        }
    }

    #[test]
    fn standalone_auth_lanes_keep_masking_anchor_shaped_values() {
        for text in [
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: Bearer access_token:secret123",
            "Authorization: Bearer access_token=secret123",
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer Authorization=opaque_tok",
        ] {
            assert_fixed_point(text, RuleSet::AUTH_HEADERS, "Authorization: Bearer ***");
            assert_fixed_point(
                text,
                RuleSet::AUTH_HEADERS_EXTENDED,
                "Authorization: Bearer ***",
            );
        }
        for text in [
            "Authorization: DPoP Cookie:sid=secret123",
            "Authorization: DPoP access_token:secret123",
            "Authorization: DPoP x-api-key:secret123",
        ] {
            assert_fixed_point(
                text,
                RuleSet::AUTH_HEADERS_EXTENDED,
                "Authorization: DPoP ***",
            );
        }
        for text in [
            "Bearer Cookie:sid=secret123",
            "Bearer access_token:secret123",
            "Bearer access_token=secret123",
        ] {
            assert_fixed_point(text, RuleSet::AUTH_HEADERS, "Bearer ***");
        }
        for (rules, text, want) in [
            (
                RuleSet::AUTH_HEADERS | RuleSet::COOKIE_HEADERS,
                "Authorization: Bearer Cookie:sid=secret123",
                "Authorization: Bearer Cookie:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
                "Authorization: Bearer access_token:secret123",
                "Authorization: Bearer access_token:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
                "Authorization: Bearer access_token=secret123",
                "Authorization: Bearer access_token=***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::API_KEY_HEADERS,
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer x-api-key:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::API_KEY_HEADERS,
                "Authorization: Bearer x-api-key=secret123",
                "Authorization: Bearer x-api-key=***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::COOKIE_HEADERS,
                "Authorization: Bearer Cookie:sid=secret123",
                "Authorization: Bearer Cookie:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::OAUTH_TOKENS,
                "Authorization: Bearer access_token:secret123",
                "Authorization: Bearer access_token:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::API_KEY_HEADERS,
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer x-api-key:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::COOKIE_HEADERS,
                "Authorization: DPoP Cookie:sid=secret123",
                "Authorization: DPoP Cookie:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::OAUTH_TOKENS,
                "Authorization: DPoP access_token:secret123",
                "Authorization: DPoP access_token:***",
            ),
            (
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::API_KEY_HEADERS,
                "Authorization: DPoP x-api-key:secret123",
                "Authorization: DPoP x-api-key:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::COOKIE_HEADERS,
                "Bearer Cookie:sid=secret123",
                "Bearer Cookie:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
                "Bearer access_token:secret123",
                "Bearer access_token:***",
            ),
            (
                RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
                "Bearer access_token=secret123",
                "Bearer access_token=***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn default_chain_preserves_cookie_oauth_and_mid_value_pem_anchors() {
        for (text, want) in [
            (
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
            (
                "Authorization: Bearer Set-Cookie: sid=secret123",
                "Authorization: Bearer Set-Cookie: ***",
            ),
            (
                "Authorization: Bearer access_token : secret123",
                "Authorization: Bearer access_token : ***",
            ),
            (
                "Authorization: Bearer access_token = secret123",
                "Authorization: Bearer access_token = ***",
            ),
            (
                "Authorization: \"Bearer Cookie: sid=secret123\"",
                "Authorization: \"Bearer Cookie: ***\"",
            ),
            (
                "Authorization: Bearer tok|Cookie: sid=secret123",
                "Authorization: Bearer ***|Cookie: ***",
            ),
            (
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer x-api-key=secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Authorization=opaque_tok",
                "Authorization: Bearer ***",
            ),
        ] {
            let out = scrub(text, RuleSet::DEFAULT);
            assert_eq!(out, want, "{text:?}");
            assert_eq!(scrub(&out, RuleSet::DEFAULT), want, "2-call fixed point");
            assert_eq!(
                scrub_log_text_once(&out, RuleSet::DEFAULT).as_ref(),
                want,
                "1-round fixed point"
            );
        }
        let pem = "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
        let once = scrub_log_text_once(pem, RuleSet::DEFAULT).into_owned();
        assert_eq!(once, "Authorization: Bearer ***/***");
        let out = scrub(pem, RuleSet::DEFAULT);
        assert!(!out.contains("BODY"));
        assert_eq!(scrub(&out, RuleSet::DEFAULT), out);
        assert_eq!(scrub_log_text_once(&out, RuleSet::DEFAULT).as_ref(), out);
    }

    #[test]
    fn mid_value_anchor_and_star_run_semantics_stay_fixed_points() {
        for (text, rules, want) in [
            (
                "Authorization: Bearer tok1234567890|x-api-key: secret123",
                RuleSet::ALL,
                "Authorization: Bearer ***|x-api-key: ***",
            ),
            (
                "Authorization: Bearer Token tok1234567890|x-api-key: secret123",
                RuleSet::ALL,
                "Authorization: Bearer ***|x-api-key: ***",
            ),
            (
                "Authorization: Bearer x-api-key=secret123, secret456",
                RuleSet::ALL,
                "Authorization: Bearer x-api-key=***",
            ),
            (
                "Authorization: CustomScheme Bearer x-api-key=secret123, secret456",
                RuleSet::ALL,
                "Authorization: *** x-api-key=***",
            ),
            (
                "Authorization: client_assertion = secret123",
                RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::OAUTH_TOKENS,
                "Authorization: client_assertion = ***",
            ),
            (
                "Authorization: proxy_authorization : secret123",
                RuleSet::ALL,
                "Authorization: proxy_authorization : ***",
            ),
            (
                "Authorization: Bearer ***Cookie: sid=secret123",
                RuleSet::ALL,
                "Authorization: Bearer ***Cookie: ***",
            ),
            (
                "Authorization: Bearer ***Cookie: sid=secret123",
                RuleSet::DEFAULT,
                "Authorization: Bearer ***Cookie: ***",
            ),
            ("**Cookie: sid=secret123", RuleSet::ALL, "**Cookie: ***"),
            ("****Cookie: sid=secret123", RuleSet::ALL, "****Cookie: ***"),
            ("***x-api-key: secret123", RuleSet::ALL, "***x-api-key: ***"),
        ] {
            assert_fixed_point(text, rules, want);
            assert!(!want.contains("secret123") && !want.contains("secret456"));
            assert!(!want.contains("*****"), "star run grew in {want:?}");
        }
        for rules in [
            RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
            RuleSet::BARE_BEARER_STRICT | RuleSet::SECRET_TOKENS,
            RuleSet::ALL,
        ] {
            assert_fixed_point(
                "Bearer abcdef123456/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
                rules,
                "Bearer ***/***",
            );
        }
        assert_fixed_point(
            "Bearer abc/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
            RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
            "Bearer abc/***",
        );
    }

    #[test]
    fn legacy_complement_covers_hyphen_unicode_and_outer_closers() {
        for (text, want) in [
            ("X-Authorization: Bearer abc", "X-Authorization: Bearer ***"),
            (
                "X-Authorization: Bearer x-api-key: secret123",
                "X-Authorization: Bearer x-api-key: ***",
            ),
            ("Authorİzation: Bearer abc", "Authorİzation: Bearer ***"),
            ("Authorızation: Bearer abc", "Authorızation: Bearer ***"),
            (
                "proxy_authorızation: Bearer abc",
                "proxy_authorızation: Bearer ***",
            ),
            (
                "Proxy-Authorization: Bearer x-api-key: secret123",
                "Proxy-Authorization: Bearer x-api-key: ***",
            ),
            (
                "X-Authorization: Bearer abc|Authorization: Bearer opaque_tok",
                "X-Authorization: Bearer ***|Authorization: Bearer ***",
            ),
            (
                "Bearer abcdefghijklmnop1|Authorization: Bearer opaque_tok",
                "Bearer ***|Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer *** Bearer 1234567890",
                "Authorization: Bearer *** Bearer ***",
            ),
            (
                "Authorization: Bearer *** Token a123456789012345",
                "Authorization: Bearer *** Token ***",
            ),
            ("bearer foo-bearer ab1234", "bearer *** ***"),
            (
                "(Authorization: Bearer abcdef123456)",
                "(Authorization: Bearer ***)",
            ),
            (
                "(Authorization: Bearer abcdef1234567890)",
                "(Authorization: Bearer ***)",
            ),
        ] {
            assert_fixed_point(text, RuleSet::ALL, want);
        }
    }

    #[test]
    fn mid_value_pem_headers_are_preserved_across_auth_and_bare_bearer_lanes() {
        let pem = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
        let header = format!("Authorization: Bearer tok1234567890/{pem}");
        for rules in [RuleSet::AUTH_HEADERS, RuleSet::AUTH_HEADERS_EXTENDED] {
            let out = scrub(&header, rules);
            assert_eq!(out, format!("Authorization: Bearer ***/{pem}"));
            assert_eq!(scrub(&out, rules), out);
            assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
        }
        for rules in [
            RuleSet::AUTH_HEADERS | RuleSet::SECRET_TOKENS,
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::SECRET_TOKENS,
        ] {
            let out = scrub(&header, rules);
            assert!(
                !out.contains("BODY"),
                "{rules:?} leaked PEM body in {out:?}"
            );
            assert!(
                !out.contains("tok1234567890"),
                "{rules:?} leaked the prefix token in {out:?}"
            );
            assert_eq!(scrub(&out, rules), out);
            assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
        }
        for prefix in ["abcdef123456", "abcdef123456=="] {
            let bare = format!("Bearer {prefix}/{pem}");
            for rules in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
                let out = scrub(&bare, rules);
                assert_eq!(out, format!("Bearer ***/{pem}"));
                assert_eq!(scrub(&out, rules), out);
                assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
            }
            for rules in [
                RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
                RuleSet::BARE_BEARER_STRICT | RuleSet::SECRET_TOKENS,
            ] {
                let out = scrub(&bare, rules);
                assert!(
                    !out.contains("BODY"),
                    "{rules:?} leaked PEM body in {out:?}"
                );
                assert!(
                    !out.contains(prefix),
                    "{rules:?} leaked the prefix token in {out:?}"
                );
                assert_eq!(scrub(&out, rules), out);
                assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
            }
        }
        let no_owner = format!("Authorization: Bearer tok/{pem}");
        assert_eq!(
            scrub(&no_owner, RuleSet::AUTH_HEADERS_EXTENDED),
            format!("Authorization: Bearer ***/{pem}")
        );
    }

    #[test]
    fn legacy_complement_preserves_strict_frame_after_unicode_boundary() {
        for (text, want) in [
            (
                "Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
                "Bearer ***éAuthorization: Bearer ***",
            ),
            (
                "X-Authorization: Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
                "X-Authorization: Bearer ***éAuthorization: Bearer ***",
            ),
            (
                "Bearer abc1éAuthorization: Bearer opaque_tok",
                "Bearer ***éAuthorization: Bearer ***",
            ),
        ] {
            assert_fixed_point(text, RuleSet::ALL, want);
        }
    }

    #[test]
    fn strict_scheme_less_value_preserves_owner_anchor_after_unicode_boundary() {
        assert_fixed_point(
            "Authorization: opaqueéCookie: sid=secret123",
            RuleSet::ALL,
            "Authorization: ***éCookie: ***",
        );
    }

    #[test]
    fn active_legacy_auth_headers_preserve_owner_valid_nested_legacy_anchors() {
        for (text, legacy_want) in [
            (
                "Authorization: Bearer X-Authorization: Basic secret123",
                "Authorization: Bearer X-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer Author\u{0130}zation: Basic secret123",
                "Authorization: Bearer Author\u{0130}zation: Basic ***",
            ),
            (
                "Authorization: Bearer Author\u{0131}zation: Basic secret123",
                "Authorization: Bearer Author\u{0131}zation: Basic ***",
            ),
            (
                "Authorization: Bearer X-Custom-Authorization: Basic secret123",
                "Authorization: Bearer X-Custom-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer X-Very-Long-Custom-Prefix-Authorization: Basic secret123",
                "Authorization: Bearer X-Very-Long-Custom-Prefix-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer tok|X-Authorization: Basic secret123",
                "Authorization: Bearer ***|X-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer tok|Author\u{0130}zation: Basic secret123",
                "Authorization: Bearer ***|Author\u{0130}zation: Basic ***",
            ),
        ] {
            for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS] {
                assert_fixed_point(text, rules, legacy_want);
                assert!(!scrub(text, rules).contains("secret123"));
            }
            // Strict and API-key lanes never delegate to the legacy lane;
            // they fail closed across legacy anchor shapes.
            assert_fixed_point(text, RuleSet::ALL, "Authorization: Bearer ***");
            assert_fixed_point(
                text,
                RuleSet::AUTH_HEADERS_STRICT,
                "Authorization: Bearer ***",
            );
        }
        // Canonical nested Authorization is owned by strict itself and keeps
        // its scheme frame.
        for rules in [RuleSet::DEFAULT, RuleSet::ALL, RuleSet::AUTH_HEADERS] {
            assert_fixed_point(
                "Authorization: Bearer Authorization: Basic secret123",
                rules,
                "Authorization: Bearer Authorization: Basic ***",
            );
        }

        // API-key headers never delegate to legacy auth anchors.
        for rules in [RuleSet::ALL, RuleSet::API_KEY_HEADERS] {
            assert_fixed_point(
                "x-api-key: X-Authorization: Basic secret123",
                rules,
                "x-api-key: ***",
            );
            assert_fixed_point(
                "x-api-key: X-Authorization: opaque_tok",
                rules,
                "x-api-key: ***",
            );
        }

        // Fail-closed negative pins: without a legacy scheme, nested legacy
        // headers must not be treated as anchors and leak an opaque token.
        for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS] {
            assert_fixed_point(
                "Authorization: Bearer Authorization=opaque_tok",
                rules,
                "Authorization: Bearer ***",
            );
            assert_fixed_point(
                "Authorization: Bearer X-Authorization:opaque_tok",
                rules,
                "Authorization: Bearer ***",
            );
        }
        assert_fixed_point(
            "Authorization: Bearer Authorization=opaque_tok",
            RuleSet::ALL,
            "Authorization: Bearer Authorization=***",
        );
        assert_fixed_point(
            "Authorization: Bearer X-Authorization:opaque_tok",
            RuleSet::ALL,
            "Authorization: Bearer ***",
        );
        assert_fixed_point(
            "Authorization: X-Authorization: opaque_tok",
            RuleSet::ALL,
            "Authorization: ***",
        );

        // Without `auth_headers` active, strict fails closed across a legacy
        // anchor shape instead of leaving its trailing scheme visible.
        assert_fixed_point(
            "Authorization: Bearer X-Authorization: Basic secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
        );

        // Word-glued legacy frames fail their left-boundary check and must not
        // act as anchors that truncate a preceding strict or API-key walk.
        assert_fixed_point(
            "Authorization: Bearer \\cAuthor\u{0131}zation=Basic Basic secret123",
            RuleSet::ALL,
            "Authorization: Bearer ***",
        );
        assert_fixed_point(
            "x-api-key: x\\cauthorization\": Token Bearer secret123",
            RuleSet::AUTH_HEADERS | RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        );
        assert_fixed_point(
            "x-api-key: x\\cauthorization\": Token Bearer secret123",
            RuleSet::ALL,
            "x-api-key: ***",
        );
    }

    #[test]
    fn empty_wrapper_quoted_auth_header_does_not_suppress_legacy_complement() {
        for (text, want) in [
            (
                "\"Authorization: \"Basic secret123",
                "\"Authorization: \"Basic ***",
            ),
            (
                "\"Proxy-Authorization: \"Basic secret123",
                "\"Proxy-Authorization: \"Basic ***",
            ),
            (
                "\"proxy_authorization: \"Basic secret123",
                "\"proxy_authorization: \"Basic ***",
            ),
            (
                "\"Authorization= \"Basic secret123",
                "\"Authorization= \"Basic ***",
            ),
            (
                "\\\"Authorization: \\\"Basic secret123",
                "\\\"Authorization: \\\"Basic ***",
            ),
            (
                "'Authorization: 'Basic secret123",
                "'Authorization: 'Basic ***",
            ),
        ] {
            for rules in [
                RuleSet::ALL,
                RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
            ] {
                let out = scrub(text, rules);
                assert!(!out.contains("secret123"), "{rules:?} on {text:?}: {out:?}");
                assert_fixed_point(text, rules, want);
            }
        }

        // Under `RuleSet::ALL`, the non-empty quoted API-key value with a
        // glued suffix fails closed whole.
        let nested_api_key = "x-api-key: \"Authorization: \"Basic secret123";
        assert_fixed_point(nested_api_key, RuleSet::ALL, "x-api-key: ***");
        assert_fixed_point(
            nested_api_key,
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
            "x-api-key: \"Authorization: \"Basic ***",
        );

        // Empty wrapper-quoted header strings with no credential after the
        // closing quote remain unchanged.
        for unchanged in [
            r#"{"msg": "Authorization: "}"#,
            r#"{"msg": "Authorization: "} Basic secret123"#,
        ] {
            for rules in [
                RuleSet::ALL,
                RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
            ] {
                assert_fixed_point(unchanged, rules, unchanged);
            }
        }
    }

    #[test]
    fn nested_embedded_oauth_quoted_values_preserve_subframe_and_sibling() {
        for (text, want) in [
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"raw-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"raw-secret\\\"\\\\\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\\\\\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\\\\\"b\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\\\\\\\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"failed access_token=\\\"raw-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"failed access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\", \\\"sibling\\\": \\\"safe\\\", \\\"c\\\": \\\"top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\"b\\\" top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"top-secret\\\" status=200\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\" status=200\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\"&secret2=\\\"top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\", status=200, c=\\\"top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\" status=200 top-secret\\\"\", \"next\": \"safe\"}"}"#,
                r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
            ),
        ] {
            for rules in [RuleSet::OAUTH_TOKENS, RuleSet::ALL] {
                assert_fixed_point(text, rules, want);
            }
        }
    }

    #[test]
    fn repr_escaped_containers_and_nested_escape_depths_mask_across_all_lanes() {
        for (text, rules, want) in [
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret\\""}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme \\"\\\\", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"a\\"b\\" secret2", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme (token=\\"a\\") secret2", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme {token=\\"a\\"} secret2", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"a\\"&secret2=\\"val\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: Digest ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"a\\\\\\"b\\", c=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"[{"hdr": "Authorization: foo\\"}, {"next": "safe"}]"#,
                RuleSet::ALL,
                r#"[{"hdr": "Authorization: ***"}, {"next": "safe"}]"#,
            ),
            (
                r#"{"hdr": "Authorization: foo\\", "next": "safe"}"#,
                RuleSet::ALL,
                r#"{"hdr": "Authorization: ***", "next": "safe"}"#,
            ),
            (
                r#"{"hdr": "access_token=raw-secret\\", "next": "safe"}"#,
                RuleSet::OAUTH_TOKENS,
                r#"{"hdr": "access_token=***", "next": "safe"}"#,
            ),
            (
                r#"{'payload': '{"hdr": "access_token=raw-secret\\\\", "next": "safe"}'}"#,
                RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"hdr": "access_token=***", "next": "safe"}'}"#,
            ),
            (
                r#"{"hdr":"Authorization: foo\\","next":"safe"}"#,
                RuleSet::ALL,
                r#"{"hdr":"Authorization: ***","next":"safe"}"#,
            ),
            (
                r#"{"Authorization": "foo\\", "next": "safe"}"#,
                RuleSet::ALL,
                r#"{"Authorization": "***", "next": "safe"}"#,
            ),
            (
                r#"{"Authorization": "foo\\"}"#,
                RuleSet::ALL,
                r#"{"Authorization": "***"}"#,
            ),
            (
                r#"{"p": "{\"hdr\": \"Authorization: foo\\\\\", \"next\": \"safe\"}"}"#,
                RuleSet::ALL,
                r#"{"p": "{\"hdr\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
            ),
            (
                r#""Authorization: foo\\" status=200"#,
                RuleSet::ALL,
                r#""Authorization: ***" status=200"#,
            ),
            (
                r#"{"msg":"hdr Cookie: sid=abc\\","level":"INFO"}"#,
                RuleSet::ALL,
                r#"{"msg":"hdr Cookie: ***","level":"INFO"}"#,
            ),
            (
                r#""access_token": "secret\\"""#,
                RuleSet::ALL,
                r#""access_token": "***"""#,
            ),
            (
                r#""client_assertion": "\u005aabc\\\\"""#,
                RuleSet::ALL,
                r#""client_assertion": "***"""#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: CustomScheme token=\\"raw-secret", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: CustomScheme token=\\"a\\\\", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: Digest ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "failed Authorization: Bearer \\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "failed Authorization: Bearer ***", "next": "safe"}'}"#,
            ),
            (
                r#"Authorization=CustomScheme token=\\"a&b\\"&next=1"#,
                RuleSet::ALL,
                r#"Authorization=***&next=1"#,
            ),
            (
                r#"Authorization: Digest username=\\"abcdef", realm=\\"x\\""#,
                RuleSet::ALL,
                r#"Authorization: Digest ***"#,
            ),
            (
                r#"{'payload': '{"hdr": "x-api-key: token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "x-api-key: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"x-api-key": "\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"x-api-key": "***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"; HttpOnly; auth=\\"secret2\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "hdr Cookie: sid=\\"a\\", b=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"msg": "hdr Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{\"Cookie\": \"sid=\\\"raw-secret\\\"\"}"#,
                RuleSet::ALL,
                r#"{\"Cookie\": \"***\"}"#,
            ),
            (
                r#"{'payload': '{"hdr": "access_token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "access_token=***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"access_token": "\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"access_token": "***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::ALL,
                r#"{'payload': '{"hdr": "Authorization: Digest ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret\\""}'}"#,
                RuleSet::AUTH_HEADERS_STRICT,
                r#"{'payload': '{"hdr": "Authorization: ***"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::AUTH_HEADERS_EXTENDED,
                r#"{'payload': '{"hdr": "Authorization: Digest ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "x-api-key: token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{'payload': '{"hdr": "x-api-key: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"x-api-key": "\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{'payload': '{"x-api-key": "***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"; HttpOnly; auth=\\"secret2\\"", "next": "safe"}'}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "hdr Cookie: sid=\\"a\\", b=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{'payload': '{"msg": "hdr Cookie: ***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"hdr": "access_token=\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"hdr": "access_token=***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"access_token": "\\"raw-secret\\"", "next": "safe"}'}"#,
                RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"access_token": "***", "next": "safe"}'}"#,
            ),
            (
                r#"{\"Cookie\": \"sid=\\\"raw-secret\\\"\"}"#,
                RuleSet::COOKIE_HEADERS,
                r#"{\"Cookie\": \"***\"}"#,
            ),
            (
                r#"{'payload': '{"msg": "x-api-key: client_assertion:\\"SECRETMARK42\\" status=200", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"msg": "x-api-key: client_assertion:*** status=200", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "x-api-key: client_assertion:\\\\\\"SECRETMARK42\\\\\\" status=200", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
                r#"{'payload': '{"msg": "x-api-key: client_assertion:*** status=200", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "x-api-key=client_assertion:\\"SECRETMARK42\\"&next=1", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{'payload': '{"msg": "x-api-key=***", "next": "safe"}'}"#,
            ),
            (
                r#"{'payload': '{"msg": "x-api-key=client_assertion:\\\\\\"SECRETMARK42\\\\\\"&next=1", "next": "safe"}'}"#,
                RuleSet::API_KEY_HEADERS,
                r#"{'payload': '{"msg": "x-api-key=***", "next": "safe"}'}"#,
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }

    #[test]
    fn quote_closer_memo_does_not_reuse_later_scan_for_earlier_start() {
        let sample = r#"xxabc"zzzzzzzzzzzzzzzz"yy"#;
        let frame = AuthValueFrame::Quoted(b'"');
        let mut memo = QuoteCloserMemo::default();
        assert_eq!(memo.find(sample, 10, frame, false), Some(22));
        let fresh = QuoteCloserMemo::default().find(sample, 2, frame, false);
        assert_eq!(fresh, Some(5));
        assert_eq!(memo.find(sample, 2, frame, false), fresh);
    }
}
