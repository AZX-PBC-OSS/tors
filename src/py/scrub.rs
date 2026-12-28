use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;
use pyo3::{Py, PyAny};

use crate::py::_borrow::{
    detached_try_transform_surrogate_safe, parse_rule_selection, quoted_names,
};
use crate::py::_limit::{
    check_scrub_limit_pre_borrow, extract_max_input_chars_index, parse_limit_policy,
    resolve_max_input_chars, value_error,
};
use crate::scrub_impl::{self, RuleSet};

/// The `rules=` parameter's accepted spellings, the same closed-set-of-strings
/// convention as `scrub_secrets`' (anything else is a `ValueError` naming the
/// accepted set). `None` and `"default"` both select the high-precision
/// `LOG_RULES_DEFAULT`; `"all"` adds the nine opt-in lanes
/// (`pem_key_truncated`, `uri_userinfo_full`, `bare_bearer`,
/// `bare_bearer_strict`, `uri_query_creds_bare`, `auth_headers_extended`,
/// `auth_headers_strict`, `api_key_headers`, and
/// `uri_userinfo_passwordless`); a sequence selects exactly the
/// rule names it lists. Duplicates dedupe and caller order is irrelevant, so
/// the parse folds the names straight into the rule bits.
fn parse_log_rules(rules: Option<&Bound<'_, PyAny>>) -> PyResult<RuleSet> {
    parse_rule_selection(
        "scrub_log_text",
        rules,
        RuleSet::DEFAULT,
        RuleSet::ALL,
        |other| {
            PyValueError::new_err(format!(
                "unknown log rule preset {other:?}; expected 'default', 'all', \
                 or a sequence of rule names"
            ))
        },
        fold_log_rules,
    )
}

/// Fold a sequence of rule names into the bit set, the unknown name a
/// `ValueError` naming the accepted set (spelled from the canonical
/// `LOG_RULES_ALL_NAMES`, so the message can never drift from the rule set).
fn fold_log_rules(names: &[String]) -> PyResult<RuleSet> {
    let mut set = RuleSet::EMPTY;
    for name in names {
        let Some(rule) = RuleSet::from_name(name) else {
            let accepted = quoted_names(scrub_impl::LOG_RULES_ALL_NAMES);
            return Err(PyValueError::new_err(format!(
                "rules must be one of ({accepted}), not {name:?}"
            )));
        };
        set |= rule;
    }
    Ok(set)
}

/// `tors.scrub_log_text`: the exception-text scrub grammar as the
/// input-linear scans with memoized anchor handoffs and splice under one
/// `py.detach`: drop PostgreSQL DETAIL
/// lines (real-newline, ExceptionGroup gutters included, and
/// repr()-flattened, fail-closed), mask `scheme://user:password@host`
/// userinfo passwords (or, under the opt-in `uri_userinfo_full`, the whole
/// userinfo segment, or, under the opt-in `uri_userinfo_passwordless`, the
/// token of a passwordless `scheme://token@host` authority; the password and
/// passwordless scanners run fused when both are selected), mask
/// `Authorization` credentials and guarded
/// standalone `Bearer`/`Token`/`Basic` credentials (combined with the
/// opt-in `bare_bearer` and `bare_bearer_strict` rules, which
/// mask token-shaped bare `Bearer <token>` spans the conservative
/// bare-scheme guard spares: the value run ends at whitespace, a structural
/// closer, a prose punctuation delimiter (`!`, `?`, `#`, `&`, `|`), a literal
/// escaped whitespace spelling, or a direct `:` that closes the phrase
/// (end of text, whitespace, or escaped whitespace follows it) unless the run
/// is itself a reserved `key:` anchor, while reserved assignment and header
/// anchors keep their names instead of being overwritten by this lane, and with
/// the opt-in `auth_headers_extended` and
/// `auth_headers_strict` rules, which mask
/// `Authorization`/`Proxy-Authorization` and the flattened
/// dump's `proxy_authorization` under the known `AUTH_HEADER_SCHEMES` table
/// (nineteen entries: the fourteen IANA schemes plus the non-IANA `Token`,
/// `ApiKey`, `NTLM`, `AWS4-HMAC-SHA256`, and `Hawk`) and the structural
/// RFC 9110 value grammar. The non-strict unknown-scheme arm keeps eligible
/// unknown schemes, including RFC 9110 `tchar` punctuation such as `_ . + ~`,
/// and masks only their proved credential with credential-only atomic spans,
/// keeps known-table schemes in every non-strict lane, and fails an ambiguous
/// opaque-shaped candidate of at least sixteen bytes (including
/// opaque-punctuation shapes the opaque arm claims) closed across the whole
/// value with one atomic span, preserving clean trailing diagnostics, wrapper
/// quotes, query cuts, and exact markers or correlation tokens; short plain
/// lowercase single words stay unmasked unless quoted or listed. The strict
/// rule ends a known-scheme credential at the RFC 9110 single-credential
/// boundary so trailing log prose survives
/// while failing closed on nested known schemes, malformed quotes, closer-led
/// values, glued non-boundary tails, and any value no scheme vouches for
/// (quoted and mixed strict header lists such as `Authorization: "KEY_ONE",
/// "KEY_TWO"`, `Authorization: k1, "k2"`, and
/// `Authorization: CustomScheme k1, "value"` mask atomically to
/// `Authorization: ***`; unknown-scheme bare comma-OWS lists and a following
/// non-anchor field included, so `Authorization: opaque_tok status=500` and
/// `Authorization: CustomScheme k1, k2` both become `Authorization: ***`,
/// while `Authorization: ,,` stays unchanged, trailing logfmt fields survive,
/// `abc=` and `abc==` stay credential material, and a `'` or `&` never joins
/// an unknown scheme name; a valid PEM private-key header
/// `-----BEGIN PRIVATE KEY-----` or `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----`
/// is preserved unconditionally. URL query parameters are bounded across all
/// three auth header names when immediately preceded by `?` or `&` with an
/// `=` delimiter. For recognized schemes and scheme-collapsed correlation
/// tokens the bare value stops at ASCII or Python Unicode whitespace, a
/// literal `\t`, `&`, and a record `,`/`;` boundary while compact `,`/`;`
/// stay value content. Unknown schemes and opaque or punctuation-led values
/// fail closed through a closed quote, a structural closer, `&`, a logfmt
/// field, or end of record, so
/// `GET https://x/v1?authorization=tok_secret rejected` becomes
/// `GET https://x/v1?authorization=***`. Under
/// `auth_headers_strict` and `LOG_RULES_ALL`, a bare unquoted-key frame holding
/// a scheme-collapsed `scrub_secrets` correlation
/// token whose head is in `AUTH_HEADER_SCHEMES`
/// (`Authorization: Bearer~<12 lowercase hex>`) keeps clean trailing
/// diagnostics, while quoted, escaped-quoted, double-escaped-quoted,
/// wrapper-quoted, and quoted-key frames stay excluded. Trailing text is a
/// lexical boundary, not a certification that the remainder is benign; glued
/// material, a nested known scheme, a following emitted correlation token, a
/// trailing `***` prefix, and an inactive reserved anchor fail closed.
/// Known-scheme single-token credentials across the auth-header lanes and bare
/// scheme-collapsed correlation tokens under `auth_headers_strict` /
/// `LOG_RULES_ALL` preserve a narrow whitespace-flanked `::` diagnostic tail
/// whose status is a three-digit HTTP status `100..=599` followed by an
/// existing clean boundary (`Authorization: Bearer
/// super_secret_token_987654321 :: 401` -> `Authorization: Bearer *** ::
/// 401`). Under `auth_headers_strict` and `LOG_RULES_ALL` only, scheme-less
/// and unknown-scheme values still mask whole (`Authorization: opaque_tok :: 401` -> `Authorization: ***`);
/// `auth_headers` and `auth_headers_extended` leave `opaque_tok :: 401`
/// unchanged, while `auth_headers_extended` masks a credential-shaped
/// scheme-less token (`opaque_tok_with_digit_123456 :: 401` -> `*** :: 401`).
/// `auth_headers`, `auth_headers_strict`, and `LOG_RULES_ALL` fail
/// closed on every other colon form each lane recognizes, with all colon and
/// container-bracket protections intact, while `auth_headers_extended` keeps
/// its existing single-token trailing-prose behavior for those other forms.
/// Frame punctuation is read syntactically: an
/// initial colon-glued or repeated `&` run masks (`Authorization:
/// &mac=TOPSECRET123` -> `Authorization: ***`), while `=`-delimited query
/// fields and spaced `& <field>` stay unchanged (`authorization=&next=1`,
/// `Authorization: & status=200`). Container brackets are matched
/// structurally on the line, so clean matched frames stay intact while orphan
/// or excess leading closers fail closed (`Proxy-Authorization: ]
/// mac=TOPSECRET123` -> `Proxy-Authorization: ***`; `(Authorization: ))
/// status=200` -> `(Authorization: ***`); only a comma re-arms an opener of
/// kind `(`, `[`, or `{` that just closed an item. Known-scheme leading
/// commas mask across all schemes (`Authorization: Bearer , TOPSECRET123` ->
/// `Authorization: Bearer ***`), and an empty initial semicolon no longer
/// fabricates a mask (`Authorization: ;;` stays unchanged). `api_key_headers`
/// shares the same punctuation, container, and empty-quote grammar:
/// `x-api-key: ;;` stays unchanged while its pinned `x-api-key: ;&next=1` still
/// masks to `x-api-key: ***&next=1`. A glued `; &<field>=<value>` or orphan
/// `; ] <field>` tail fails closed (a spaced `; & <field>` stays prose). An
/// immediately empty wrapper quote whose close glues credential content masks
/// through the bare grammar (`{"msg": "Authorization: ""Zq9SecretMarker"}` ->
/// `{"msg": "Authorization: ***"}`), closer-led empty-quote tails fail
/// closed (`Authorization: ) "" status=200` -> `Authorization: ***`), and
/// `Authorization: Bearer "" db prose` stays unchanged. The `;&<k>=<v>`
/// shape (`Authorization: ;&mac=TOPSECRET123` -> `Authorization:
/// ***&mac=TOPSECRET123`) and a resolved-prefix `&<k>=<v>` shape
/// (`Authorization: Bearer Token &mac=TOPSECRET123` -> `Authorization:
/// Bearer *** &mac=TOPSECRET123`) are explicit syntactic boundaries. Every
/// other value-start and mid-value anchor,
/// including post-quote and post-escape anchors, is preserved only when its
/// owning lane is active and the anchor satisfies that owner's
/// complete-coverage grammar: `Cookie:`/`Set-Cookie:` with an RFC 6265
/// `<cookie-name>=` pair for `cookie_headers`, an OAuth parameter key with a
/// non-empty value for `oauth_tokens`, an API-key header for
/// `api_key_headers`, and a nested auth header for `auth_headers_strict`.
/// Partial owners (`oauth_tokens` and quoted/escaped-quoted `cookie_headers`)
/// require a complete value at a safe boundary (EOF or EOL, an outer closer,
/// a trailing non-anchor logfmt field, or a clean iterative anchor chain);
/// multi-word, quoted, list, glued, non-query `&`, and dirty-chain tails fail
/// closed at the outer lane. Reserved anchors rejected by their owning lane
/// shadow generic logfmt field preservation. Payloads that fail the owning
/// lane's grammar such as `Authorization: Cookie: plainsecretvalue`,
/// `Authorization: -----BEGIN secret123`, and
/// `Authorization: access_token=, secret123` fail closed to `***`, and
/// running `auth_headers_strict` or `api_key_headers` without its owning
/// companion lane fails closed over foreign anchors
/// (`Authorization: Cookie: sid=secret123` and
/// `Authorization: access_token=prefix secret123` become
/// `Authorization: ***`, `Authorization: Bearer x-api-key: secret123` becomes
/// `Authorization: Bearer ***`, and `x-api-key: Cookie: sid=secret123` becomes
/// `x-api-key: ***`); strict and API-key lanes gate nested
/// `Authorization`/`Proxy-Authorization`/`proxy_authorization` strictly on
/// `auth_headers_strict` being active, never on the legacy `auth_headers`
/// lane, and never delegate legacy hyphen-prefixed or Unicode-folded auth
/// headers. When `auth_headers_strict` is selected it completely subsumes
/// `auth_headers_extended`, and paired with `auth_headers` it runs that lane
/// only as a legacy complement outside strict-owned header frames, preserving
/// hyphen-prefixed `*Authorization:` suffixes, CPython `re.IGNORECASE`
/// Unicode-folded header names, standalone `Bearer`/`Token`/`Basic`
/// credentials, and outer structural closers such as `)` under
/// `LOG_RULES_ALL`, while `bare_bearer` and `bare_bearer_strict` remain
/// independent lanes and both apply when selected; when an owning lane is
/// active in the selected rules or in another builtin compiled into the same
/// `CompiledRedactor`, non-strict auth scanners preserve that owner's valid
/// anchors so it masks the following credential. Anchor handoff validation is
/// iterative and memoized per lane scan (two interval slots, one per
/// query-field context, restricted to
/// stateless unquoted OAuth spans, an exact last-candidate cache keyed by
/// anchor context, cold-path `BTreeMap`s for multi-anchor chains, multi-step
/// handoff chains, and nested legacy empty-header chains, two verified bare
/// fail-closed record-suffix ranges, a shared two-slot
/// verified prose-tail bank recording clean endpoints and negative-rejection
/// ranges, and conninfo's line-scoped sibling-sequence verdict memo), deferred
/// `api_key` owner/fallback
/// suppression's sort/partition path, and conninfo's line container views
/// (escape arities `0..=8`, at most 9 `O(N)` builds per line with total `O(N)`
/// work and retained memory, plus `O(log K)` active-container lookup; arity
/// above 8 fails closed), keeping non-memo scans linear with no heap allocation for the memo
/// on ordinary single-anchor paths; punctuation,
/// container-bracket, and empty-quote handling is linear in the input, with
/// container-frame work on an active line bounded by the furthest queried
/// offset on that line, while cold multi-anchor handoff chains and deferred
/// `api_key` owner/fallback suppression remain O(N log N), conninfo's
/// line-scoped sibling-sequence memo adds its `BTreeMap` log factor, strictly
/// linear time is not claimed when inline memo span/range/map storage spills
/// to sorted storage (including the cookie wrapper line index, which spills
/// `plain_spans` to a sorted `Vec` and `encoded` to a `BTreeMap`, with
/// logarithmic lookups past inline capacity), or when more than four
/// concurrent strict-tail keys share one probe bank, and line container views
/// cover escape arities `0..=8` in bounded `O(N)` work
/// and retained memory plus `O(log K)` active lookup; the
/// `bare_bearer` and `bare_bearer_strict` reserved key guards stay
/// unconditional rather than active-owner gated, a documented deferred
/// boundary. Valid mid-value PEM
/// private-key headers are preserved unconditionally across the auth and
/// bare-Bearer lanes because the header text is never credential material; a
/// pre-existing `***` immediately before a preserved anchor keeps its exact
/// width in one round, and standalone `auth_headers`/`auth_headers_extended`
/// with no companion owning lane keep their existing non-PEM behavior),
/// `Cookie`/`Set-Cookie`
/// header values (comma-joined quoted cookie lists mask whole, a quoted-key
/// record boundary keeps its sibling, newlines end the mask cleanly, and a
/// non-continuation suffix such as `, status=500` is fail-closed), the opt-in
/// `api_key_headers` values in their own pass
/// (bare and quoted list elements across RFC 9110 comma-OWS separators and
/// compact quoted/mixed lists, so `x-api-key: "KEY_ONE", "KEY_TWO"` and
/// `x-api-key: k1, "k2"` become `x-api-key: ***`; trailing non-anchor logfmt
/// fields, active-owner anchors with complete coverage, following query fields, outer
/// closers, preserved `***`/correlation-token prefixes, and closer-led lists
/// such as `x-api-key: k1, (k2), k3` stay readable; inactive or
/// owner-declined reserved anchors fail closed to `***`, including the
/// standalone `x-api-key: Cookie: sid=secret123` and
/// `x-api-key: access_token=prefix secret123` shapes), and URL query
/// parameters are bounded as URI-query fields across all six names when
/// immediately preceded by `?` or `&` with `=` (the value stops at ASCII or
/// Python Unicode whitespace, literal `\t`, `&`, and record `,`/`;`
/// boundaries while compact `,`/`;` stay value content; `GET
/// https://x/v1?api_key=tok_secret rejected` -> `GET
/// https://x/v1?api_key=*** rejected`). Leading literal `\t`/`\n`/`\r`
/// whitespace stays outside the owner/auth mask (`?api_key=\t***`,
/// `?authorization=\tBearer ***`), while standalone conninfo and
/// `LOG_RULES_DEFAULT` mask the whole token (`?api_key=***`). With
/// `api_key_headers` owning
/// `[?&]api_key=` in the conninfo pass when active (standalone, composed, or
/// under `LOG_RULES_ALL`) and advancing past the exact owned extent so JSON and
/// shell wrappers stay valid and compact JSON siblings still mask, while
/// `?api_key=***` stays borrowed (`out is s`) with zero `CompiledRedactor`
/// spans and `LOG_RULES_DEFAULT`, standalone `uri_query_creds_extended`, or
/// standalone `uri_query_creds_bare` keep their existing owned one-span
/// behavior (the shared-six `uri_query_creds` selection does not match
/// `api_key`). The query walks and active-owner cursor advance are linear with
/// bounded stack state. Clean no-edit fixed points allocate nothing on a
/// rule-free `Cow::Borrowed` path: standalone `auth_headers_strict`,
/// `api_key_headers`, clean `?api_key=***`, these walks, active-owner
/// `[?&]api_key=` cursor advances, and unbracketed conninfo scans; companion strict+legacy scans keep strict frames inline through
/// eight frames and spill linearly above that, while plain bracketed conninfo
/// lines allocate linearly through the line-scoped bracket index and
/// multi-opener/nested lines additionally retain bounded line container views
/// for arities `0..=8` (at most 9 `O(N)` builds per line; deeper escapes fail
/// closed) with `O(log K)` active-container lookups. OAuth token parameters, bare JWTs and presigned-URL
/// signatures (quote-aware frames across the auth-header, API-key, cookie,
/// and OAuth lanes scan maximal backslash runs by escape depth: `1 mod 4` and
/// `2 mod 8` closer runs preserve repr-escaped JSON outer quotes and sibling
/// fields, `3 mod 4` and `6 mod 8` are inner escaped quotes, double-escaped
/// OAuth values mask whole from their opening `\\"`, and quoted OAuth
/// subframes in escaped outer JSON preserve `3 mod 8` delimiter quotes and the
/// outer `1 mod 4` closer; literal `\uXXXX` escapes
/// are never decoded, a trailing escaped backslash before safe logfmt keeps
/// that field, and ambiguous unframed shell text after `\\"` fails closed
/// through end of line; basic `auth_headers` keeps its single-token grammar
/// and does not parse `#auth-param` values, but quoted values and malformed
/// closer/quote-led tails fail closed while genuine empty frames and ordinary
/// trailing prose stay intact), mask credential parameters in both spellings (URI query
/// string and libpq/env `=`-delimited keyword/value conninfo,
/// case-insensitively, `[ \t]*` allowed around the `=`, quoted and unquoted
/// values), and mask secret-token material (the `secret_impl` high-precision
/// grammars), byte-identical to the bounded fixed point of the reference
/// grammar (pinned by `tests/test_scrub_log_text_parity.py`). The conninfo
/// pass answers to four names: `uri_query_creds` selects the `[?&]` anchor
/// over the six shared credential names, `uri_query_creds_extended` the SAME
/// anchor over the extended ops-standard key set (`sig`, `api_key`,
/// `sas_token`, ...; the shared six included, a superset lane),
/// `uri_query_creds_bare` that extended set with byte 0 admitted as an
/// anchor, and `libpq_conninfo_creds` the libpq keyword lookbehind over the
/// shared six; any combination runs the pass ONCE. When `api_key_headers` is
/// active, `[?&]api_key=` is delegated to that lane and the pass advances its
/// cursor past the exact owned value extent instead of re-masking it.
///
/// `rules=None` and `"default"` BOTH run `LOG_RULES_DEFAULT`, the eleven
/// high-precision rules in canonical order; `"all"` and `LOG_RULES_ALL` add
/// the nine opt-in lanes (`pem_key_truncated`, `uri_userinfo_full`,
/// `bare_bearer`, `uri_query_creds_bare`, `auth_headers_extended`,
/// `uri_userinfo_passwordless`, `auth_headers_strict`, `bare_bearer_strict`,
/// and `api_key_headers`); a sequence selects exactly the rule names it
/// lists; `rules=[]` is
/// the identity; duplicates dedupe and caller order is irrelevant (rule
/// interaction is why order is a contract, not a choice). Owner-anchor
/// preservation follows the selected rules and, inside a `CompiledRedactor`,
/// every builtin compiled into that redactor: the owning lanes are
/// `cookie_headers`, `oauth_tokens`, `api_key_headers`, and
/// `auth_headers_strict`, plus unconditional valid-PEM header protection.
/// Because `LOG_RULES_DEFAULT` includes `auth_headers`, `cookie_headers`,
/// `oauth_tokens`, and `secret_tokens`, a default call turns
/// `Authorization: Bearer Cookie: sid=secret123` into
/// `Authorization: Bearer Cookie: ***` and
/// `Authorization: Bearer access_token : secret123` into
/// `Authorization: Bearer access_token : ***`, while
/// `Authorization: Bearer x-api-key:secret123` and
/// `Authorization: Bearer x-api-key=secret123` remain
/// `Authorization: Bearer ***` because `api_key_headers` is opt-in.
/// Separately composed same-stage or multi-stage builtins in a
/// `CompiledRedactor` preserve each other's valid anchors just like
/// `LOG_RULES_ALL`, while standalone compiled
/// `log:auth_headers`/`log:auth_headers_extended` keep the standalone
/// non-regression. Strict and API-key lanes never delegate legacy auth
/// headers and gate nested `Authorization` strictly on `auth_headers_strict`.
/// Each lane scan keeps one stack-allocated per-lane memo with two interval
/// slots (one per query-field context) restricted to stateless unquoted OAuth
/// spans, an exact last-candidate
/// cache keyed by anchor context, cold-path `BTreeMap`s for multi-anchor
/// chain verdicts, multi-step handoff chains, and nested legacy empty-header
/// chains, two verified bare fail-closed record-suffix ranges, a shared
/// two-slot verified prose-tail bank recording clean
/// endpoints and negative-rejection ranges, and conninfo's line-scoped
/// sibling-sequence verdict memo, keeping non-memo scans
/// linear with no heap allocation on ordinary single-anchor paths; punctuation,
/// container-bracket, and empty-quote handling is linear in the input, with
/// container-frame work on an active line bounded by the furthest queried
/// offset on that line, while cold multi-anchor handoff chains and deferred
/// `api_key` owner/fallback suppression remain O(N log N), conninfo's
/// line-scoped sibling-sequence memo adds its `BTreeMap` log factor, strictly
/// linear time is not claimed when inline memo span/range/map storage spills
/// to sorted storage (including the cookie wrapper line index, which spills
/// `plain_spans` to a sorted `Vec` and `encoded` to a `BTreeMap`, with
/// logarithmic lookups past inline capacity), or when more than four
/// concurrent strict-tail keys share one probe bank, and line container views
/// cover escape arities `0..=8` in bounded `O(N)` work
/// and retained memory plus `O(log K)` active lookup. In a
/// colon-framed value `&` ends the
/// value only before a complete active handoff, a non-anchor logfmt field, or
/// an empty record tail; in an `=`-delimited query field a clean `&` ends
/// the field, with a tail rejected by the active strict guard failing closed
/// across the separator.
///
/// Serialized multi-value header arrays (a quoted header key followed by `:`
/// and `[`) are masked per string element in place across all eleven HTTP
/// credential header names and the five lanes: `cookie_headers`
/// (`set-cookie`/`cookie`; cookie-shaped elements mask, non-cookie prose is
/// rescanned), `api_key_headers`, and the colon-only `authorization`,
/// `proxy-authorization`, and `proxy_authorization` names in `auth_headers`,
/// `auth_headers_extended`, and `auth_headers_strict`. Compact/pretty JSON,
/// Python `repr`, depth-1 JSON-in-JSON, `repr(json.dumps(...))`, mixed
/// `json.dumps(repr(json.dumps(...)))`, and depth-2
/// forms round-trip with JSON/Python scalars and preserved elements (`"***"`,
/// empty/whitespace strings, correlation tokens, valid PEM private-key
/// headers) verbatim and other bare unquoted tokens failing closed to `***`.
/// Every emitted mask span is its own edit, and a prose element or bare-led
/// comma list can emit more than one span: in a `CompiledRedactor`,
/// `allow_exact`/`allow_prefixes` judge each emitted candidate span
/// (credential-only for known-scheme auth lanes and unambiguous unknown-scheme
/// non-strict candidates, whole-value for ambiguous or strict unknown-scheme
/// candidates, element content for whole-element lanes), literal/template/token
/// replacements apply per emitted
/// span, and `max_spans` charges one edit per emitted span. Explicit out-of-scope
/// deferrals:
/// `oauth_tokens` arrays (`{"access_token": ["t1", "t2"]}`), Go
/// `fmt.Printf` unquoted bracket syntax (`map[Set-Cookie:[...]]`) and bare
/// unquoted `[` values (`x-api-key: [k1]`), Python tuple serialization
/// (`{'x-api-key': ('k1', 'k2')}`), closer-led comma lists, the pre-existing
/// scalar Basic `auth_headers` no-op span on `Authorization: Bearer ***`
/// (including nested scalar headers reached via prose reentry), and arbitrary
/// self-matching custom-replacement idempotence and caller replacement
/// JSON-escaping.
///
/// One-call contract: the chain repeats over its own output until the value
/// stops changing (capped at the core's round budget; a value still
/// changing at the cap fails closed to `"***"`), so the returned value is
/// fully redacted and stable and callers never reapply the scrub.
///
/// Identity-return contract: `tors.scrub_log_text(s, rules) is s` exactly
/// when `s` is surrogate-free and no rule fires in any round, including the
/// `***` fixed points,
/// where a rule fires and splices to an equal value: those return a fresh,
/// equal string. A value that is exactly one `scrub_secrets` correlation
/// token (`<head>~<digest>`) is already the redacted form, so every
/// value-masking rule leaves it verbatim (the identity lane); a value holding
/// a token AND other material is still masked. A scheme-less or API-key header
/// value keeps a leading redacted token and its clean boundary while masking
/// the remaining value; a known-scheme credential ends at its own RFC 9110
/// single-credential boundary, so a correlation token there is the whole
/// credential and whatever follows it is trailing log prose.
///
/// Lone surrogates (legal in a Python `str`, unencodable as UTF-8) are
/// neutralized 1:1 to `U+FFFD` at the argument boundary, so the scrub is total
/// over every Python `str`: the rules still run over the replacement as the
/// printable character it is, and the output is always valid UTF-8 (a
/// surrogate-bearing input never returns the original object, even when no
/// rule fires).
///
/// GIL model: `detached_transform_surrogate_safe`'s shape. The argument
/// borrow and the O(rules) name walk (each entry the standard str-in borrow
/// class) run under the GIL; the whole bounded multi-round pass runs under
/// one `py.detach`; the residue is the single output string's marshalling, or
/// nothing at all on the identity lane.
///
/// `max_input_chars` caps the Unicode scalar values one call accepts and
/// `on_limit_exceeded` picks the answer past it: `"throw"` (the default)
/// raises `ValueError` with `.kind == "input_limit_exceeded"`, while
/// `"redact"` returns `overflow_replacement` (default `"***"`) without
/// reading the text at all. The cap is checked from the `str`'s own length
/// before the UTF-8 borrow, so an oversized text is never copied, and it is
/// enforced for `rules=[]` too.
#[pyfunction(signature = (text, rules = None, *, max_input_chars = None, on_limit_exceeded = "throw", overflow_replacement = None))]
pub fn scrub_log_text(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    rules: Option<Bound<'_, PyAny>>,
    max_input_chars: Option<Bound<'_, PyAny>>,
    on_limit_exceeded: &str,
    overflow_replacement: Option<&str>,
) -> PyResult<Py<PyAny>> {
    let max_input_chars = extract_max_input_chars_index(py, max_input_chars)?;
    let rules = parse_log_rules(rules.as_ref())?;
    let max_input_chars = resolve_max_input_chars(py, max_input_chars.as_ref())?;
    let limit_policy = parse_limit_policy(py, on_limit_exceeded, overflow_replacement)?;
    if let Some(answer) = check_scrub_limit_pre_borrow(py, &text, max_input_chars, &limit_policy)? {
        return Ok(answer);
    }
    detached_try_transform_surrogate_safe(
        py,
        text,
        move |s, _| scrub_impl::scrub_log_text_with_limit(s, rules, max_input_chars, &limit_policy),
        |err| value_error(py, err),
    )
}
