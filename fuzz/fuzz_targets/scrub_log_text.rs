//! `scrub_log_text` never panics, is a ONE-CALL FIXED POINT on the full
//! chain and on every single-rule lane (a second public call returns the
//! same value: the call itself runs the bounded whole-chain rounds, so a
//! cross-rule interaction that arms a later round's anchor is absorbed
//! inside it), the borrowed (identity) lane never lies,
//! and the redaction-completeness invariant holds: a payload legal for the
//! password/value classes, planted in the userinfo, query-param, and
//! DETAIL-line shapes, never survives the scrub — asserted by absence from
//! the output, the Rust twin of the battery's hypothesis
//! invariants, over raw fuzzer strings. The DETAIL shape has both
//! spellings of the segmenter: the real-newline line template and the
//! repr-flattened escaped-run template (`\nDETAIL:...`), the two passes
//! the one rule name routes to. The punctuation-delimited bare-Bearer
//! shapes ride the same invariant across `bare_bearer`,
//! `bare_bearer_strict`, and `RuleSet::ALL`, alongside the monotonicity
//! pins that keep reserved header anchors (`x-api-key=!...`,
//! `x-proxy-authorization: ...`) from being overwritten by either bare lane.
//! The opt-in lanes are asserted the same way on their own as well as in
//! the chain: each rule must clear its own shapes without a sibling rule's
//! help. The api-key lane also asserts its list boundary: every RFC 9110
//! comma-OWS element masks, and the logfmt field behind the list stays.
//! The strict auth-header lane asserts the same across unknown-scheme values
//! (padded `token68`, unquoted parameters, comma-OWS lists, direct-comma
//! `#auth-param` transitions, quote- and closer-led values) and the padded
//! `token68` siblings on both `Authorization` and `x-api-key`.
//! Strict-combined selections preserve the owner anchors they delegate to
//! (`x-api-key:`, `Cookie:`) across the framed header names and known schemes,
//! the default chain preserves its Cookie and OAuth anchors, and mid-value PEM
//! private-key bodies never survive the default, full, or bare-Bearer secret
//! token lanes; every planted shape is also a one-call fixed point.
//! The structured generator shared with the `redactor` target adds the full
//! anchor-family x owner-mask x delimiter x separator x tail matrix, nested
//! `Authorization` ownership subsets, query `&` non-credential siblings, and
//! `json.dumps`/`repr()` containers with backslash runs, plus the
//! bracket-prefix x role x ampersand-count x empty-quote x seam x wrapper
//! matrix (with the documented semicolon-ampersand residual characterized
//! separately), plus quoted/mixed strict header lists, comma-joined quoted
//! cookies, and serialized multi-value header arrays across their lanes and
//! JSON/repr serializer shapes, checking secret absence, frame and sibling
//! preservation, fixed points, UTF-8 span boundaries, and `CompiledRedactor`
//! agreement. It also generates URI-query header boundaries across the six
//! api-key and three auth header names with `?`/`&` anchors, quoted and
//! masked values, query siblings, and wrapper shapes, plus scheme-collapsed
//! correlation tokens across header names, delimiters, casing, clean status
//! diagnostics, and fail-closed tails.

#![no_main]

#[path = "anchor_handoff.rs"]
mod anchor_handoff;

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use tors::pii_impl::{PiiRules, scrub_pii_report_with_limit, scrub_pii_with_limit};
use tors::redactor_impl::LimitPolicy;
use tors::scrub_impl::{LOG_RULES_ALL_NAMES, RuleSet, scrub_log_text, scrub_log_text_with_limit};
use tors::secret_impl::{SecretRules, scrub_secrets_report_with_limit, scrub_secrets_with_limit};

/// Assert a scrubbed shape is a one-call fixed point under `rules`: a second
/// public call returns the exact same value.
fn assert_one_call_fixed_point(rules: RuleSet, shape: &str, out: &str) {
    let refire = scrub_log_text(out, rules);
    assert_eq!(
        refire.as_ref(),
        out,
        "the scrubbed shape is not a one-call fixed point: rules={rules:?} shape={shape:?} out={out:?} refire={refire:?}"
    );
}

/// Assert `secret` never survives `rules` in any of the planted `shapes`, and
/// that each scrubbed shape is a one-call fixed point under the same rules
/// (the public contract the raw-input lane asserts holds for planted shapes
/// too, so a delimiter interaction that arms a second round fails here).
fn assert_secret_absent(secret: &str, rules: RuleSet, shapes: &[String]) {
    for shape in shapes {
        let out = scrub_log_text(shape, rules);
        assert!(
            !out.contains(secret),
            "credential value survived the scrub: rules={rules:?} secret={secret:?} shape={shape:?} out={out:?}"
        );
        assert_one_call_fixed_point(rules, shape, out.as_ref());
    }
}

/// Assert `secret` never survives `rules` in any planted anchor delegation,
/// that each shape's owner anchor text stays in the output so the owning lane
/// can redact the trailing value, and that every output is a one-call fixed
/// point.
fn assert_secret_absent_with_anchor(secret: &str, rules: RuleSet, shapes: &[(String, &str)]) {
    for (shape, anchor) in shapes {
        let out = scrub_log_text(shape, rules);
        assert!(
            !out.contains(secret),
            "credential value survived the scrub: rules={rules:?} secret={secret:?} shape={shape:?} out={out:?}"
        );
        assert!(
            out.contains(anchor),
            "owner anchor was overwritten: rules={rules:?} anchor={anchor:?} shape={shape:?} out={out:?}"
        );
        assert_one_call_fixed_point(rules, shape, out.as_ref());
    }
}

/// Assert the `request_id=abc` logfmt field behind a credential list is still in
/// the output: the list scan stops at the whitespace-delimited field instead of
/// consuming the rest of the record.
fn assert_trailing_field_kept(rules: RuleSet, shapes: &[String]) {
    for shape in shapes {
        let out = scrub_log_text(shape, rules);
        assert!(
            out.contains("request_id=abc"),
            "the list scrub consumed the trailing logfmt field: rules={rules:?} shape={shape:?} out={out:?}"
        );
    }
}

fuzz_target!(|s: &str| {
    // The input-independent cells run once per fuzzing process; generated
    // cases still run on every iteration.
    static FIXED_MATRIX: std::sync::Once = std::sync::Once::new();
    FIXED_MATRIX.call_once(anchor_handoff::check_fixed_matrix);
    if let Ok(case) = anchor_handoff::AnchorCase::arbitrary(&mut Unstructured::new(s.as_bytes())) {
        anchor_handoff::check_anchor_case(&case);
    }
    if let Ok(case) =
        anchor_handoff::SerializerCase::arbitrary(&mut Unstructured::new(s.as_bytes()))
    {
        anchor_handoff::check_serializer_case(&case);
    }
    if let Ok(case) =
        anchor_handoff::BracketMatrixCase::arbitrary(&mut Unstructured::new(s.as_bytes()))
    {
        anchor_handoff::check_bracket_matrix_case(&case);
    }
    if let Ok(case) =
        anchor_handoff::QuotedListCase::arbitrary(&mut Unstructured::new(s.as_bytes()))
    {
        anchor_handoff::check_quoted_list_case(&case);
    }
    if let Ok(case) =
        anchor_handoff::CookieQuotedCase::arbitrary(&mut Unstructured::new(s.as_bytes()))
    {
        anchor_handoff::check_cookie_quoted_case(&case);
    }
    if let Ok(case) =
        anchor_handoff::SerializedArrayCase::arbitrary(&mut Unstructured::new(s.as_bytes()))
    {
        anchor_handoff::check_serialized_array_case(&case);
    }
    if let Ok(case) = anchor_handoff::UriQueryCase::arbitrary(&mut Unstructured::new(s.as_bytes()))
    {
        anchor_handoff::check_uri_query_case(&case);
    }
    if let Ok(case) =
        anchor_handoff::SchemeCorrelationCase::arbitrary(&mut Unstructured::new(s.as_bytes()))
    {
        anchor_handoff::check_scheme_correlation_case(&case);
    }

    // Input limits, over the raw fuzzer string: the cap counts scalars, is
    // inclusive, and is enforced before any rule runs (an empty selection is the
    // identity lane), while the redact policy answers owned and never the
    // argument. Cheap by construction: the empty selections leave the at-cap
    // scans as the identity.
    let scalars = s.chars().count();
    let empty_pii = PiiRules {
        email: false,
        phone: false,
        keys: false,
        key_families: tors::pii_impl::KEY_FAMILY_MASK_ALL,
        structured: tors::pii_impl::StructuredRules::NONE,
    };
    assert!(
        scrub_log_text_with_limit(s, RuleSet::EMPTY, Some(scalars), &LimitPolicy::Throw).is_ok(),
        "a text exactly at its own scalar count fits: s={s:?}"
    );
    assert!(
        scrub_pii_with_limit(s, empty_pii, "", Some(scalars), &LimitPolicy::Throw).is_ok(),
        "a text exactly at its own scalar count fits: s={s:?}"
    );
    assert!(
        scrub_secrets_with_limit(
            s,
            SecretRules::EMPTY,
            "",
            Some(scalars),
            &LimitPolicy::Throw
        )
        .is_ok(),
        "a text exactly at its own scalar count fits: s={s:?}"
    );
    if scalars > 0 {
        let under = scalars - 1;
        for (name, refused) in [
            (
                "log",
                scrub_log_text_with_limit(s, RuleSet::EMPTY, Some(under), &LimitPolicy::Throw),
            ),
            (
                "pii",
                scrub_pii_with_limit(s, empty_pii, "", Some(under), &LimitPolicy::Throw),
            ),
            (
                "secrets",
                scrub_secrets_with_limit(
                    s,
                    SecretRules::EMPTY,
                    "",
                    Some(under),
                    &LimitPolicy::Throw,
                ),
            ),
        ] {
            let error = refused.err().unwrap_or_else(|| {
                panic!("one scalar over the cap must be refused: {name} s={s:?}")
            });
            assert_eq!(
                error.kind(),
                tors::redactor_impl::RedactorErrorKind::InputLimitExceeded,
                "{name} s={s:?}"
            );
        }
        // The redact policy never hands back the argument it did not read.
        let answer = scrub_log_text_with_limit(
            s,
            RuleSet::EMPTY,
            Some(under),
            &LimitPolicy::Redact("***".to_owned()),
        )
        .expect("the policy answers");
        assert!(
            matches!(answer, std::borrow::Cow::Owned(_)),
            "an oversized input is never borrowed: s={s:?}"
        );
        assert_eq!(answer, "***");
        // A report always refuses, whatever the scrub's policy would answer.
        assert!(
            scrub_pii_report_with_limit(s, empty_pii, "", Some(under)).is_err(),
            "a report refuses an oversized text: s={s:?}"
        );
        assert!(
            scrub_secrets_report_with_limit(s, SecretRules::EMPTY, "", Some(under)).is_err(),
            "a report refuses an oversized text: s={s:?}"
        );
    }

    // One-call fixed point — the public contract on raw inputs, on the full
    // chain and on every single-rule lane. Cross-rule interactions are real
    // (a param replacement can delete a `/` and arm a userinfo match; the
    // conninfo grammar's quoted alternative can leave a tail the unquoted
    // one consumes), but the call runs the bounded rounds internally, so a
    // second call must be value-equal — never merely eventually convergent.
    let once = scrub_log_text(s, RuleSet::ALL);
    let twice = scrub_log_text(once.as_ref(), RuleSet::ALL);
    assert_eq!(
        twice.as_ref(),
        once.as_ref(),
        "the full chain is not a one-call fixed point: s={s:?} once={once:?} twice={twice:?}"
    );
    for &name in LOG_RULES_ALL_NAMES {
        let rule = RuleSet::from_name(name).expect("a published log rule name");
        let once = scrub_log_text(s, rule);
        let twice = scrub_log_text(once.as_ref(), rule);
        assert_eq!(
            twice.as_ref(),
            once.as_ref(),
            "single-rule lane is not a one-call fixed point: rule={rule:?} s={s:?} once={once:?} twice={twice:?}"
        );
    }

    // The identity lane never lies: a borrowed return is byte-identical.
    if let std::borrow::Cow::Borrowed(clean) = scrub_log_text(s, RuleSet::ALL) {
        assert_eq!(clean, s, "identity path borrowed a changed value");
    }

    // Redaction completeness, model-free: an alphanumeric credential value
    // planted in each template shape must be GONE from the output. The
    // exact masked SHAPE is not asserted here on purpose: the chain is an
    // ordered multi-rule pipeline (DETAIL deletions eat later passes'
    // anchors; a masked value's tail can arm a later occurrence), so an
    // exact-shape twin is a second full implementation of the chain — the
    // thing that breaks as the fuzzer explores. The exact masked shapes are
    // pinned by the shared contract corpus (tests/contracts/redaction) and
    // the independent scrub suites; THIS lane asserts what needs no model: a
    // plain credential value never survives, under every template spelling,
    // whatever the passes do to the surrounding text.
    let secret = format!(
        "{}{}",
        "s3cret",
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .take(24)
            .collect::<String>()
    );
    // (alnum-only secret: no rule's own grammar can interact with it —
    // every rule's value/token class accepts it whole, so a surviving
    // secret is unambiguously a miss, and no pass can eat an anchor that
    // is not there.)
    assert_secret_absent(
        &secret,
        RuleSet::ALL,
        &[
            format!("a://u:{secret}@h"),
            format!("?password={secret}&x=1"),
            format!("?passphrase={secret}&x=1"),
            format!("?passwd={secret}&x=1"),
            format!("?pwd={secret}&x=1"),
            format!("?sslpassword={secret}&x=1"),
            // The extended key set's shapes (the default chain runs the
            // widest key set): an alnum value behind an ops-standard key
            // never survives either.
            format!("?sig={secret}&x=1"),
            format!("?api_key={secret}&x=1"),
            format!("?apikey={secret}&x=1"),
            format!("?key={secret}&x=1"),
            format!("?access_key={secret}&x=1"),
            format!("?sas_token={secret}&x=1"),
            format!("?token={secret}&x=1"),
            format!("?secret={secret}&x=1"),
            format!("?passkey={secret}&x=1"),
            format!("?auth={secret}&x=1"),
            // The evidenced cloud, webhook, OAuth, and signing names (the
            // closed-set widening): the multi-step suffix chain's longest
            // name and a prefix-pair member included, plus the rest of the
            // 14 added names so every widened key is fuzz-covered.
            format!("?aws_secret_access_key={secret}&x=1"),
            format!("?client_secret={secret}&x=1"),
            format!("?client_assertion={secret}&x=1"),
            format!("?auth_token={secret}&x=1"),
            format!("?session_token={secret}&x=1"),
            format!("?aws_session_token={secret}&x=1"),
            format!("?secret_access_key={secret}&x=1"),
            format!("?signing_secret={secret}&x=1"),
            format!("?webhook_secret={secret}&x=1"),
            format!("?bearer_token={secret}&x=1"),
            format!("?private_key={secret}&x=1"),
            format!("?account_key={secret}&x=1"),
            format!("?secret_key={secret}&x=1"),
            format!("?shared_key={secret}&x=1"),
            format!("x\nDETAIL:{secret}\ny"),
            format!("x\n| | DETAIL:{secret}\ny"),
            format!("E('x\\nDETAIL:{secret}')"),
            format!("E('x\\n+ DETAIL:{secret}')"),
            // Combined userinfo + escaped-DETAIL shapes: neither a password nor a
            // DETAIL payload may survive under plain, CRLF, double-\r, guttered,
            // or no-`@` spellings.
            format!("pg://u:{secret}\\nDETAIL:x@h')"),
            format!("pg://u:{secret}\\r\\nDETAIL:x@h')"),
            format!("pg://u:{secret}\\n    +   | DETAIL:x@h')"),
            format!("pg://u:{secret}\\n\t| DETAIL:x@h')"),
            format!("pg://u:{secret}\\nDETAIL:no-at')"),
            format!("pg://u:{secret}\\r\\r\\nDETAIL:x@h')"),
            format!("pg://u:p@h\\nDETAIL:{secret}')"),
            format!("pg://u:p\\n    +   | DETAIL:{secret}')"),
            // The protocol rules' shapes: the value classes all accept an
            // alnum-only secret whole, so a survivor is unambiguously a miss.
            format!("Authorization: Bearer {secret}"),
            format!("Authorization: Basic {secret}"),
            format!("Cookie: sid={secret}; theme=dark"),
            format!(
                "Set-Cookie: sid={secret}; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly"
            ),
            format!(r#"{{"Cookie": "sid={secret}; b=2"}}"#),
            format!(r#"{{"msg":"request had cookie: sid={secret}; theme=dark","level":"INFO"}}"#),
            format!("'Set-Cookie': 'sid={secret}'"),
            format!(r#"\"Cookie\": \"sid={secret}\""#),
            format!("curl -H 'Cookie: sid={secret}; b=2' https://example.com"),
            format!("AWS_SECRET_ACCESS_KEY={secret}/a+b="),
            format!("access_token={secret}&x=1"),
            format!("refreshToken: {secret}"),
            // Backslash escapes are credential content in every OAuth frame,
            // not a truncation point that can leave the planted suffix behind:
            // the four framings (unquoted, quoted, escaped-JSON, repr) over the
            // escape spellings the value grammar must consume (\uXXXX, \/, \\,
            // a trailing \\ before the closing quote) and the RFC 6749/7523
            // names in their snake_case and camelCase JSON spellings.
            format!(r#""access_token": "\u005a{secret}""#),
            format!(r#""access_token": "abc\/def\u002f{secret}""#),
            format!(r#""access_token": "{secret}\\""#),
            format!(r#""client_secret": "abc\\{secret}""#),
            format!(r#"\"client_secret\": \"\u005a{secret}\""#),
            format!(r#"\"client_secret\": \"abc\\def{secret}\""#),
            format!(r"\'refresh_token\': \'abc\/def{secret}\'"),
            format!(r"refresh_token=abc\\def{secret}&expires_in=3600"),
            format!(r#""clientSecret": "{secret}""#),
            format!(r#"\"clientAssertion\": \"\u005a{secret}\""#),
            format!(r#""client_assertion": "abc\/def{secret}""#),
            format!(r"client_assertion=abc\/def{secret}&expires_in=3600"),
            format!("sig={secret}"),
            format!("eyJaaaaaaaaaa.eyJbbbbbbbbbb.{secret}{secret}"),
            format!("-----BEGIN RSA PRIVATE KEY-----\n{secret}"),
            // The libpq conninfo value grammar's quoted and spaced legs.
            format!("password = '{secret}'"),
            format!("password=\"{secret}\""),
            format!("pwd = '{secret}''tail'"),
            // The opt-in lanes' shapes in the full chain: passwordless and
            // multi-`@` userinfo, the escaped-DETAIL truncation, and the Bearer
            // strong/hyphenated shapes including a rejected candidate that must
            // not consume the valid token behind it.
            format!("a://{secret}@h"),
            format!("a://u@contoso.com:{secret}@h"),
            format!("pg://{secret}@h\\nDETAIL:x@h')"),
            format!("Bearer {secret}"),
            format!("Bearer a.b{secret}"),
            format!("Bearer status-{secret}"),
            format!("Bearer Authorization: Bearer {secret}"),
            format!("Bearer short Bearer {secret}"),
            format!("Bearer db.access_token= {secret}"),
            format!("Bearer svc/password= {secret}"),
            format!("Bearer PASSWORD= {secret}"),
            // The extended auth grammar's arms: a bare token68 value, a
            // parameter list, and a scheme-less opaque run, under both
            // header names and a quoted value frame.
            format!("Authorization: Bearer {secret}"),
            format!("Proxy-Authorization: Basic {secret}"),
            format!("Authorization: Digest username=\"{secret}\", realm=\"x\""),
            // The flattened-log spelling of the same list: escaped quotes in a
            // BARE value frame, the shape a JSON-embedded header renders as.
            format!("Authorization: Digest username=\\\"{secret}\\\", realm=\\\"x\\\""),
            format!("Authorization: Digest algo=MD5, username=\\\"{secret}\\\""),
            format!("Authorization: Digest username=\\\"abcdef\", realm=\\\"{secret}\\\""),
            format!(
                "Authorization: AWS4-HMAC-SHA256 Credential={secret}/20130524/us-east-1/s3/aws4_request, Signature=abc"
            ),
            // The opaque arm has a 16-byte floor; the prefix keeps even an
            // empty fuzz input's planted token eligible for redaction.
            format!("Authorization: 0123456789{secret}"),
            format!("\"Authorization\": \"Bearer {secret}\""),
            // The bare query anchor at byte 0 and its passwordless userinfo
            // sibling ride the same planted secret into the chain.
            format!("key={secret}"),
            format!("https://{secret}@h/p"),
            // Leading-quoted, closer-led, and separator-chained strict shapes.
            format!("Authorization: Bearer \"{secret}\""),
            format!("Authorization: Digest \"{secret}\""),
            format!("Authorization: Bearer '{secret}'"),
            format!("Authorization: Bearer ){secret}"),
            format!("Authorization: ){secret}"),
            format!("x-api-key: ){secret}"),
            format!("Authorization: opaque_tok;Set-Cookie: session={secret};Path=/"),
            format!("Authorization: opaque_tok,Cookie: session={secret}"),
            format!("Authorization: opaque_tok|Cookie: session={secret}"),
            format!("Authorization: opaque_tok\u{00a0}Cookie: session={secret}"),
        ],
    );

    // The opt-in lanes standalone: each one must clear its own shapes
    // without a sibling rule's help, so a lane that only works by riding the
    // chain cannot pass.
    assert_secret_absent(
        &secret,
        RuleSet::URI_USERINFO,
        &[
            // A password keeps every RFC 3986 sub-delimiter and an unencoded
            // `@`, so a delimited or `@`-bearing tail never rides after `***`.
            // A canonical port followed by `&`/`;`/`,` and a `key=` field is a
            // glued log field, so the password stays whole-masked when the
            // port sits inside a password that carries `@` or a non-`key=` tail.
            format!("postgresql://user@contoso.com:{secret}&tail@h"),
            format!("postgresql://u:{secret}@ss&tail@h"),
            format!("postgres://u:{secret};w=d@h"),
            format!("https://u:{secret},w=d@h"),
            format!("https://u:p@{secret}:8080&k=v@host"),
            format!("dsn=postgres://user:{secret}@db.internal:5432&email=ada@example.test"),
            format!("postgres://svc:7&{secret}@db/p"),
            format!("postgres://admin:8080;{secret}@db/p"),
        ],
    );
    assert_secret_absent(
        &secret,
        RuleSet::URI_USERINFO_FULL,
        &[
            format!("a://{secret}@h"),
            format!("a://u:{secret}@h"),
            format!("a://u@contoso.com:{secret}@h"),
            format!("https://{secret}@host&email=ada@example.test"),
            format!("https://{secret}@host:8080&email=ada@example.test"),
            format!("https://{secret}@host:8080;email=ada@example.test"),
            format!("https://{secret}@host:8080,email=ada@example.test"),
            format!("https://u:p@{secret}:8080&k=v@host"),
            format!("dsn=postgres://user:{secret}@db.internal:5432&email=ada@example.test"),
            format!("postgres://svc:7&{secret}@db/p"),
            format!("postgres://admin:8080;{secret}@db/p"),
            format!("pg://u:{secret}\\nDETAIL:x@h')"),
            format!("pg://{secret}@h\\nDETAIL:x@h')"),
            format!("a://u:{secret}\\n    +   | DETAIL:x@h')"),
        ],
    );
    assert_secret_absent(
        &secret,
        RuleSet::BARE_BEARER,
        &[
            format!("Bearer {secret}"),
            format!("BEARER {secret}"),
            format!("curl -H 'Bearer a.b{secret}'"),
            format!("Bearer status-{secret}"),
            format!("Bearer Authorization: Bearer {secret}"),
            format!("Bearer short Bearer {secret}"),
        ],
    );
    assert_secret_absent(
        &secret,
        RuleSet::URI_QUERY_CREDS_BARE,
        &[
            format!("key={secret}"),
            format!("token={secret}&auth=y"),
            format!("?pw={secret}"),
            format!("a=1&secret={secret}"),
        ],
    );
    assert_secret_absent(
        &secret,
        RuleSet::AUTH_HEADERS_EXTENDED,
        &[
            format!("Authorization: Bearer {secret}"),
            format!("Proxy-Authorization: Basic {secret}"),
            format!("Authorization: SCRAM-SHA-256 {secret}"),
            format!("Authorization: Hawk {secret}"),
            format!("Authorization: Hawk id=\"abc\", mac=\"{secret}\""),
            format!("Authorization: AWS4-HMAC-SHA256 Credential={secret}"),
            format!("Authorization: Digest username=\\\"abcdef\", realm=\\\"{secret}\\\""),
            format!("Authorization: 0123456789{secret}"),
            format!("\"Authorization\": \"Bearer {secret}\""),
        ],
    );
    assert_secret_absent(
        &secret,
        RuleSet::URI_USERINFO_PASSWORDLESS,
        &[
            format!("a://{secret}@h"),
            format!("postgres://{secret}@db:5432/p"),
            format!("a://{secret}@h\nDETAIL:x@h"),
            format!("https://{secret}@host:8080&email=ada@example.test"),
            format!("https://{secret}@host:8080;email=ada@example.test"),
            format!("https://{secret}@host:8080,email=ada@example.test"),
        ],
    );
    // The strict auth-header lane must never let an opaque value survive:
    // an unknown scheme word and a scheme-less value both mask whole, so a
    // planted alnum secret cannot ride after `***`.
    // The Hawk scheme rides the same known table, while a nested known scheme,
    // an unclosed quote, and a closer-led value fail the whole value closed.
    assert_secret_absent(
        &secret,
        RuleSet::AUTH_HEADERS_STRICT,
        &[
            format!("Authorization: {secret}"),
            format!("Authorization=opaque_{secret}&x=1"),
            format!("Authorization: UnknownScheme {secret}"),
            format!("Proxy-Authorization: opaque_{secret}"),
            format!("proxy_authorization: opaque_{secret}"),
            format!("\"authorization\": \"{secret}\""),
            format!("Authorization: Bearer {secret}"),
            format!("Authorization: Bearer \"{secret}\""),
            format!("Authorization: Digest \"{secret}\""),
            format!("Authorization: Bearer '{secret}'"),
            format!("Authorization: Bearer ){secret}"),
            format!("Authorization: ){secret}"),
            format!("Authorization: Hawk {secret}"),
            format!("Authorization: Hawk id=\"{secret}\""),
            format!("Authorization: Hawk id=\"abc\", mac=\"{secret}\""),
            format!("Authorization: Hawk mac={secret}"),
            format!("Proxy-Authorization: Hawk id=\"abc\", mac={secret}"),
            format!("Authorization: Bearer Token {secret}"),
            format!("Authorization: Bearer Bearer {secret}"),
            format!("Authorization: Bearer Token \"{secret}\""),
            format!("Authorization: Bearer \":{secret}\""),
            format!("Authorization: Bearer Token \":{secret}\""),
            format!("Authorization: Bearer \" {secret} status=500"),
            format!("Authorization: Bearer \"}}){secret}"),
            format!("Authorization: Bearer Token \"}}){secret}"),
            format!("Authorization: Bearer \"&{secret}"),
            format!("Authorization: Bearer \"\"{secret}"),
            format!("Authorization: Bearer \"\"\"{secret}"),
            format!("Authorization: Bearer \"public\"\"{secret}"),
            format!("Authorization: Bearer \"public\"){secret}"),
            format!("Authorization: Bearer \", \"next\": \"{secret}"),
            format!("Authorization: Bearer \") \"{secret}"),
            format!("Authorization: Bearer \\\"\\\"{secret}"),
            format!("Authorization: Bearer Token \"\"{secret}"),
            format!("Authorization: Bearer Token ){secret}"),
            format!("Authorization: Bearer Token ,{secret}"),
            format!("Authorization: Bearer abcdef123456,{secret}"),
            format!("Authorization: Bearer Token abcdef123456,{secret}"),
            format!("Authorization: Bearer abcdef123456,mac={secret}"),
            format!("Authorization: Bearer abcdef123456;mac={secret}"),
            format!("Authorization: Hawk abcdef123456,{secret}"),
            format!("Authorization: Bearer abcdef123456){secret}"),
            format!("Authorization: Bearer abcdef123456]{secret}"),
            format!("Authorization: Bearer abcdef123456\"{secret}"),
            format!("Authorization: Bearer abcdef123456\\{secret}"),
            format!("Authorization: Bearer \"public\",mac={secret}"),
            format!("Authorization: Bearer \"public\";mac={secret}"),
            format!("Authorization: Bearer ***,{secret}"),
            format!("Authorization=Bearer abcdef123456,{secret}&next=1"),
            format!("Authorization=Bearer abcdef123456){secret}&next=1"),
        ],
    );
    // The strict bare-Bearer lane's uniform-shape predicate: a lowercase
    // alnum run of any length clears it, and a nested scheme must not eat the
    // inner token's position.
    assert_secret_absent(
        &secret,
        RuleSet::BARE_BEARER_STRICT,
        &[
            format!("Bearer {secret}"),
            format!("BEARER {secret}"),
            format!("Bearer Bearer {secret}"),
            format!("Bearer bEaReR {secret}"),
            format!("curl -H 'Bearer {secret}'"),
        ],
    );

    // The punctuation-delimiter widening: a credential run terminated by the
    // new delimiters (`!`, `?`, `#`, `&`, `|`, a phrase-closing `:` before end
    // of text, whitespace, or a literal escaped whitespace spelling, and the
    // literal `\n`/`\r`/`\t` spellings) masks whole in both bare lanes, framed
    // or unframed, padded or not, and never survives `RuleSet::ALL` either
    // (the query pass re-masks the surviving `Bearer` keyword in the query
    // shape).
    let punctuation_shapes = [
        format!("Bearer {secret}!"),
        format!("retry with Bearer {secret}?"),
        format!("Bearer {secret}#"),
        format!("Bearer {secret}|"),
        format!("Bearer {secret}&next=1"),
        format!("upstream said Bearer {secret}: token expired"),
        format!("Bearer {secret}:"),
        format!("Bearer {secret}:\t"),
        format!("Bearer {secret}:\n"),
        format!("Bearer {secret}\\n"),
        format!("Bearer {secret}\\r"),
        format!("Bearer {secret}\\t"),
        format!("Bearer {secret}!!"),
        format!("\"Bearer {secret}\"!"),
        format!("\"Bearer {secret}\"&k=v"),
        format!("'Bearer {secret}'#frag"),
        format!("\\\"Bearer {secret}\\\"\\n"),
        format!("{{\"msg\": \"retry with Bearer {secret}!\"}}"),
        format!("?auth=Bearer {secret}&"),
    ];
    assert_secret_absent(&secret, RuleSet::BARE_BEARER, &punctuation_shapes);
    assert_secret_absent(&secret, RuleSet::BARE_BEARER_STRICT, &punctuation_shapes);
    assert_secret_absent(&secret, RuleSet::ALL, &punctuation_shapes);
    // The fixed padded shapes plant their own value so the absence assertion
    // cannot pass merely because the fuzz-derived secret is not present.
    let padded_secret = "YWJjMTIz";
    let padded_shapes = [
        format!("Bearer {padded_secret}==:"),
        format!("Bearer {padded_secret}==!"),
    ];
    assert_secret_absent(padded_secret, RuleSet::BARE_BEARER, &padded_shapes);
    assert_secret_absent(padded_secret, RuleSet::BARE_BEARER_STRICT, &padded_shapes);
    assert_secret_absent(padded_secret, RuleSet::ALL, &padded_shapes);

    // The boundaries the widening deliberately leaves alone: token material
    // behind a colon, a colon before a closing quote, a rejected byte, and
    // an unframed challenge parameter (Guard 3 gates the new delimiters on
    // a matching opening frame). Both bare lanes must leave these shapes
    // verbatim: a planted secret survives them by design, so the
    // assertion is preservation, not absence.
    let punctuation_rejections = [
        format!("Bearer host{secret}:8080"),
        format!("Bearer user{secret}:pass"),
        format!("Bearer abc{secret}:expired"),
        format!("{{\"msg\":\"Bearer {secret}:\"}}"),
        format!("Bearer abc{secret}@example.com"),
        format!("Bearer realm=\"!admin{secret}\""),
        format!("Bearer realm=\"#1{secret}\""),
        format!("Bearer realm=\"&all{secret}\""),
        format!("Bearer realm=\"\\nval{secret}\""),
    ];
    for shape in &punctuation_rejections {
        for rule_set in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
            assert_eq!(
                scrub_log_text(shape, rule_set).as_ref(),
                shape.as_str(),
                "a deliberate widening boundary was masked: rules={rule_set:?} shape={shape:?}"
            );
        }
    }

    // Monotonicity on the reserved header anchors: the widening may never
    // overwrite a reserved `key:`/`key=` anchor (both bare lanes leave the
    // shape verbatim), and under `RuleSet::ALL` an anchor with an owning
    // downstream lane keeps no plaintext credential. The hyphenated proxy
    // anchor follows the historical `authorization` suffix boundary and has
    // no owning value lane, so only its anchor is asserted here.
    let reserved_eq_anchors = [
        format!("Bearer x-api-key=!{secret}"),
        format!("Bearer api_key= {secret}"),
        format!("Bearer password=!{secret}"),
    ];
    for anchor in &reserved_eq_anchors {
        for rule_set in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
            assert_eq!(
                scrub_log_text(anchor, rule_set).as_ref(),
                anchor.as_str(),
                "a reserved header anchor was overwritten: rules={rule_set:?} anchor={anchor:?}"
            );
        }
    }
    assert_secret_absent(&secret, RuleSet::ALL, &reserved_eq_anchors);
    let proxy_anchor = format!("Bearer x-proxy-authorization: {secret}");
    for rule_set in [
        RuleSet::BARE_BEARER,
        RuleSet::BARE_BEARER_STRICT,
        RuleSet::ALL,
    ] {
        assert!(
            scrub_log_text(&proxy_anchor, rule_set).contains("x-proxy-authorization: "),
            "the hyphenated proxy anchor was overwritten: rules={rule_set:?} anchor={proxy_anchor:?}"
        );
    }
    // The api-key header lane: every one of the six spellings, behind `:` or
    // `=`, in a bare, quoted, and escaped frame.
    assert_secret_absent(
        &secret,
        RuleSet::API_KEY_HEADERS,
        &[
            format!("x-api-key: {secret}"),
            format!("x_api_key={secret}&next=1"),
            format!("x-goog-api-key: {secret}"),
            format!("x_goog_api_key={secret}"),
            format!("api-key: {secret}"),
            format!("api_key={secret}"),
            format!("\"x-goog-api-key\": \"{secret}\""),
            format!("curl -H 'x-api-key: {secret}' https://x"),
            format!("x-api-key: ){secret}"),
        ],
    );

    // The same lane across RFC 9110 comma-OWS list separators: every element of
    // the list is credential material, including one behind a compact comma, an
    // empty element, an already-redacted prefix, and a padding-shaped one.
    let api_key_list_shapes = [
        format!("x-api-key: {secret}, {secret}"),
        format!("x-api-key: k1, {secret}, {secret}, {secret}"),
        format!("x-api-key: k1,, {secret}"),
        format!("x-api-key: ***, , {secret}"),
        format!("x-api-key: github~0123456789ab, {secret}"),
        format!("x-api-key: k1, YWJjZGVm==, {secret}"),
        format!("x_api_key={secret}, {secret}&next=1"),
        format!("x-goog-api-key: k1, {secret}"),
    ];
    assert_secret_absent(&secret, RuleSet::API_KEY_HEADERS, &api_key_list_shapes);
    assert_secret_absent(&secret, RuleSet::ALL, &api_key_list_shapes);

    // The list stops at the whitespace-delimited logfmt field behind it, so the
    // rest of the record is not masked along with the credential.
    let api_key_list_with_field = [
        format!("x-api-key: k1, {secret} request_id=abc"),
        format!("x-api-key: {secret}, {secret}, {secret} request_id=abc"),
        format!("x-api-key: k1,, {secret} request_id=abc"),
        format!("x-api-key: ***, , {secret} request_id=abc"),
        format!("x-api-key: k1, YWJjZGVm==, {secret} request_id=abc"),
        format!("x_api_key={secret}, {secret}&next=1 request_id=abc"),
    ];
    assert_secret_absent(&secret, RuleSet::API_KEY_HEADERS, &api_key_list_with_field);
    assert_secret_absent(&secret, RuleSet::ALL, &api_key_list_with_field);
    assert_trailing_field_kept(RuleSet::API_KEY_HEADERS, &api_key_list_with_field);
    assert_trailing_field_kept(RuleSet::ALL, &api_key_list_with_field);

    // The strict auth-header lane's unknown-scheme shapes: a bare scheme word
    // followed by a padded `token68`, a single unquoted parameter, a comma-OWS
    // list, a direct-comma `#auth-param` transition, and quote- or closer-led
    // values. Every one masks its credential, and an already-redacted `***`
    // prefix stays in place.
    let strict_unknown_scheme_shapes = [
        format!("Authorization: CustomScheme {secret}=="),
        format!("Authorization: CustomScheme dXNlcjpwYXNz{secret}=="),
        format!("Authorization: CustomScheme dXNlcjpwYXNz{secret}="),
        format!("Authorization: CustomScheme token={secret}"),
        format!("Authorization: CustomScheme k1, {secret}"),
        format!("Authorization: CustomScheme k1, token={secret}"),
        format!("Authorization: CustomScheme k1, k2=v2, {secret}"),
        format!("Authorization: CustomScheme k1, k2=v2, {secret} request_id=abc"),
        format!("Authorization: CustomScheme k2=v2, {secret} request_id=abc"),
        format!("Authorization: CustomScheme k1, k2=v2, {secret}== request_id=abc"),
        format!("Authorization: CustomScheme k2=v2, {secret}== request_id=abc"),
        format!("Authorization: CustomScheme k2=v2, {secret}= request_id=abc"),
        format!("Authorization: CustomScheme id=1, k2, \"{secret}\""),
        format!("Authorization: CustomScheme id=1, [a, \"{secret}\"]"),
        format!("Authorization: CustomScheme id=1, k2; {secret}"),
        format!("Authorization: CustomScheme k1, {secret}, {secret}"),
        format!("Authorization: CustomScheme \"{secret}\""),
        format!("Authorization: CustomScheme ){secret}"),
        format!("Authorization: CustomScheme \"a\"{secret}"),
        format!("Proxy-Authorization: CustomScheme {secret}=="),
    ];
    assert_secret_absent(
        &secret,
        RuleSet::AUTH_HEADERS_STRICT,
        &strict_unknown_scheme_shapes,
    );
    assert_secret_absent(&secret, RuleSet::ALL, &strict_unknown_scheme_shapes);
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        assert_secret_absent(&secret, rules, &strict_unknown_scheme_shapes);
    }

    // The class-wide padded `token68` siblings: an empty or padding-shaped
    // glued `name=` no longer terminates a preceding value, so the credential
    // masks whole in every `Authorization` frame the lane touches.
    let padded_token68_shapes = [
        format!("Authorization: {secret}=="),
        format!("Authorization: Bearer {secret}=="),
        format!("Authorization: Bearer \"unclosed {secret}=="),
        format!("Authorization: Bearer abcdef123456){secret}=="),
        format!("Authorization: ) {secret}=="),
        format!("Authorization: &{secret}=="),
        format!("Authorization: *** {secret}=="),
    ];
    assert_secret_absent(
        &secret,
        RuleSet::AUTH_HEADERS_STRICT,
        &padded_token68_shapes,
    );
    assert_secret_absent(&secret, RuleSet::ALL, &padded_token68_shapes);

    // The `x-api-key` lane's padded siblings ride the same predicate.
    let api_key_padded_token68_shapes = [
        format!("x-api-key: {secret}=="),
        format!("x-api-key: prefix {secret}=="),
        format!("x-api-key: prefix {secret}="),
        format!("x-api-key: *** {secret}=="),
        format!("x-api-key: k1, {secret}=="),
        format!("x_api_key={secret}=="),
    ];
    assert_secret_absent(
        &secret,
        RuleSet::API_KEY_HEADERS,
        &api_key_padded_token68_shapes,
    );
    assert_secret_absent(&secret, RuleSet::ALL, &api_key_padded_token68_shapes);

    // Every unknown-scheme shape stops at the whitespace-delimited logfmt
    // field behind it, so masking the credential never consumes the rest of
    // the record.
    let strict_auth_shapes_with_field = [
        format!("Authorization: CustomScheme {secret} request_id=abc"),
        format!("Authorization: CustomScheme {secret}== request_id=abc"),
        format!("Authorization: CustomScheme token={secret} request_id=abc"),
        format!("Authorization: CustomScheme k1, {secret} request_id=abc"),
        format!("Authorization: CustomScheme k1, k2, {secret} request_id=abc"),
        format!("Authorization: CustomScheme k1, k2={secret} request_id=abc"),
        format!("Authorization: CustomScheme k2=v2, k3={secret} request_id=abc"),
        format!("Authorization: CustomScheme \"{secret}\" request_id=abc"),
        format!("Authorization: CustomScheme ){secret} request_id=abc"),
        format!("Authorization: CustomScheme \"a\"{secret} request_id=abc"),
    ];
    assert_secret_absent(
        &secret,
        RuleSet::AUTH_HEADERS_STRICT,
        &strict_auth_shapes_with_field,
    );
    assert_secret_absent(&secret, RuleSet::ALL, &strict_auth_shapes_with_field);
    assert_trailing_field_kept(RuleSet::AUTH_HEADERS_STRICT, &strict_auth_shapes_with_field);
    assert_trailing_field_kept(RuleSet::ALL, &strict_auth_shapes_with_field);
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        assert_secret_absent(&secret, rules, &strict_auth_shapes_with_field);
        assert_trailing_field_kept(rules, &strict_auth_shapes_with_field);
    }

    // The preserved leading-`***` shapes stay outside the non-strict
    // unknown-scheme grammar by design: pin their unchanged output and fixed
    // point in non-strict lanes, while strict lanes still mask the credential.
    let preserved_prefix_shapes = [
        format!("Authorization: *** {secret}=="),
        format!("Authorization: ***, , {secret} request_id=abc"),
    ];
    assert_secret_absent(
        &secret,
        RuleSet::AUTH_HEADERS_STRICT,
        &preserved_prefix_shapes,
    );
    assert_secret_absent(&secret, RuleSet::ALL, &preserved_prefix_shapes);
    assert_trailing_field_kept(RuleSet::AUTH_HEADERS_STRICT, &preserved_prefix_shapes[1..]);
    assert_trailing_field_kept(RuleSet::ALL, &preserved_prefix_shapes[1..]);
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for shape in &preserved_prefix_shapes {
            let out = scrub_log_text(shape, rules);
            assert_eq!(
                out.as_ref(),
                shape.as_str(),
                "a preserved-prefix shape changed in a non-strict lane: rules={rules:?} shape={shape:?} out={out:?}"
            );
            assert_one_call_fixed_point(rules, shape, out.as_ref());
        }
    }

    let api_key_padded_with_field = [
        format!("x-api-key: k1, {secret}== request_id=abc"),
        format!("x-api-key: *** {secret}== request_id=abc"),
    ];
    assert_secret_absent(
        &secret,
        RuleSet::API_KEY_HEADERS,
        &api_key_padded_with_field,
    );
    assert_secret_absent(&secret, RuleSet::ALL, &api_key_padded_with_field);
    assert_trailing_field_kept(RuleSet::API_KEY_HEADERS, &api_key_padded_with_field);
    assert_trailing_field_kept(RuleSet::ALL, &api_key_padded_with_field);

    // Strict-combined anchor delegation: framed auth values keep the owner
    // anchors so the owning lanes redact the trailing secret, under the full
    // chain and combined strict-plus-owner selections.
    let owners = RuleSet::API_KEY_HEADERS | RuleSet::COOKIE_HEADERS | RuleSet::OAUTH_TOKENS;
    let strict_owner_combos = [
        RuleSet::ALL,
        RuleSet::AUTH_HEADERS_STRICT | owners,
        RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT | owners,
        RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::AUTH_HEADERS_STRICT | owners,
    ];
    let mut strict_delegation_shapes = Vec::new();
    for header in ["Authorization", "Proxy-Authorization"] {
        for scheme in ["Bearer", "Token", "Basic", "DPoP"] {
            strict_delegation_shapes.push((
                format!("{header}: {scheme} x-api-key: {secret}"),
                "x-api-key:",
            ));
            strict_delegation_shapes.push((
                format!("{header}: {scheme} Cookie: sid={secret}"),
                "Cookie:",
            ));
        }
    }
    for rules in strict_owner_combos {
        assert_secret_absent_with_anchor(&secret, rules, &strict_delegation_shapes);
    }

    // The default chain closes its Cookie and OAuth anchor leaks while keeping
    // the other credential masks whole, and preserves mid-value PEM private-key
    // headers so the secret-token lane redacts the body.
    assert_secret_absent_with_anchor(
        &secret,
        RuleSet::DEFAULT,
        &[
            (
                format!("Authorization: Bearer Cookie: sid={secret}"),
                "Cookie:",
            ),
            (
                format!("Authorization: Bearer Set-Cookie: sid={secret}"),
                "Set-Cookie:",
            ),
            (
                format!("Authorization: Bearer access_token : {secret}"),
                "access_token :",
            ),
            (
                format!("Authorization: Bearer access_token = {secret}"),
                "access_token =",
            ),
        ],
    );
    assert_secret_absent(
        &secret,
        RuleSet::DEFAULT,
        &[
            format!("Authorization: Bearer x-api-key:{secret}"),
            format!("Authorization: Bearer x-api-key={secret}"),
            format!("Authorization: Bearer Authorization={secret}"),
        ],
    );

    // Mid-value PEM private-key bodies never survive the default and full
    // chains, or the bare-Bearer lanes paired with secret tokens.
    let pem_body = format!("pem{secret}");
    let mid_value_pem =
        format!("-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----");
    assert_secret_absent(
        &pem_body,
        RuleSet::DEFAULT,
        &[format!("Authorization: Bearer tok/{mid_value_pem}")],
    );
    assert_secret_absent(
        &pem_body,
        RuleSet::ALL,
        &[
            format!("Authorization: Bearer tok/{mid_value_pem}"),
            format!("Authorization: tok1234567890/{mid_value_pem}"),
        ],
    );
    for rules in [
        RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
        RuleSet::BARE_BEARER_STRICT | RuleSet::SECRET_TOKENS,
    ] {
        assert_secret_absent(
            &pem_body,
            rules,
            &[format!("Bearer abcdef123456/{mid_value_pem}")],
        );
    }

    // A nested scheme at a flattened record boundary still masks its inner
    // credential and preserves the separator and following record.
    assert_eq!(
        scrub_log_text(
            r"Authorization: Bearer Token \nNext: ok",
            RuleSet::AUTH_HEADERS_STRICT
        )
        .as_ref(),
        r"Authorization: Bearer *** \nNext: ok"
    );
    // Fixed convergence regression cases (input-independent):
    // both convergence corners the scrub chain must absorb in ONE call: a
    // param mask that deletes the `/` capping the userinfo password run
    // (two value-changing rounds; the widest mode then masks the whole
    // authority), and the quoted conninfo alternative whose tail the
    // unquoted alternative then consumes (three).
    assert_eq!(
        scrub_log_text("x://u:p&pwd=a/b&x@h", RuleSet::ALL).as_ref(),
        "x://***@h"
    );
    assert_eq!(
        scrub_log_text("x://u:p&pwd='a'/b&x@h", RuleSet::ALL).as_ref(),
        "x://***@h"
    );
    // Multi-`@` userinfo: the last `@` before the authority terminator ends
    // the userinfo, so the widest mode masks the whole span, while a `@` in
    // the query or fragment stays outside the authority.
    assert_eq!(
        scrub_log_text("postgresql://user@contoso.com:pass@host/db", RuleSet::ALL).as_ref(),
        "postgresql://***@host/db"
    );
    // A passwordless authority masks under the widest mode and stays
    // untouched under `uri_userinfo` alone (which needs a `:` password
    // before the authority terminator).
    assert_eq!(
        scrub_log_text("https://user@example.com:443", RuleSet::ALL).as_ref(),
        "https://***@example.com:443"
    );
    assert_eq!(
        scrub_log_text("https://user@example.com:443", RuleSet::URI_USERINFO).as_ref(),
        "https://user@example.com:443"
    );
    assert_eq!(
        scrub_log_text("http://a?b:c@d", RuleSet::ALL).as_ref(),
        "http://a?b:c@d"
    );
    assert_eq!(
        scrub_log_text("http://a#b:c@d", RuleSet::ALL).as_ref(),
        "http://a#b:c@d"
    );
    // \b demote-mark: an Other_Alphabetic mark before the scheme IS a
    // boundary, so the mask fires (a naive is_alphanumeric check would skip).
    assert_eq!(
        scrub_log_text("\u{093e}https://u:pw@h", RuleSet::ALL).as_ref(),
        "\u{093e}https://***@h"
    );
    // \x1c..\x1f are Python-\s: they stop the username/password/value
    // classes exactly where the chain stops.
    assert_eq!(
        scrub_log_text("a://u\x1cv:pw@h", RuleSet::ALL).as_ref(),
        "a://u\x1cv:pw@h"
    );
    assert_eq!(
        scrub_log_text("?password=a\x1cb", RuleSet::ALL).as_ref(),
        "?password=***\x1cb"
    );
    // \r\n escaped DETAIL run twin.
    assert_eq!(
        scrub_log_text("E('x\\r\\nDETAIL:secret')", RuleSet::ALL).as_ref(),
        "E('x')"
    );
    // Escaped-DETAIL boundary & canonical order: the userinfo pass runs
    // before `pg_detail_lines` (`uri_userinfo_full`'s widest mode under
    // `RuleSet::ALL`), and stops unconditionally at the earliest
    // authority-inline escaped `DETAIL:` marker (sharing `pg_detail_lines`'
    // full gutter grammar) so neither the userinfo nor the DETAIL tail leaks.
    assert_eq!(
        scrub_log_text("pg://u:p\\nDETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:p\\nDETAIL:x@h')", RuleSet::URI_USERINFO).as_ref(),
        "pg://u:***\\nDETAIL:x@h')"
    );
    assert_eq!(
        scrub_log_text("pg://u:hunter2\\n    +   | DETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:hunter2\\n\t| DETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:hunter2\\nDETAIL:no-at')", RuleSet::ALL).as_ref(),
        "pg://***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:foo\\r\\r\\nDETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:pw@h\\nDETAIL:email=a@b,ssn=123')", RuleSet::ALL).as_ref(),
        "pg://***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:p@ss\\nDETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')", RuleSet::ALL).as_ref(),
        "pg://***')"
    );
    assert_eq!(
        scrub_log_text(
            "pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
            RuleSet::ALL
        )
        .as_ref(),
        "pg://***@db:5432/app')"
    );
    // A `host:port` authority before an escaped marker is a userinfo
    // candidate in the widest mode (its span holds non-colon bytes), so it
    // fails closed whole, while a `/`-terminated authority stops the scan
    // before the marker and stays untouched.
    assert_eq!(
        scrub_log_text(
            "https://example.com:8080\\nDETAIL:connection refused')",
            RuleSet::ALL
        )
        .as_ref(),
        "https://***')"
    );
    assert_eq!(
        scrub_log_text(
            "https://example.com:8080/api\\nDETAIL:connection refused')",
            RuleSet::ALL
        )
        .as_ref(),
        "https://example.com:8080/api')"
    );
    // Empty user is a real shape (masked); the widest mode masks the whole
    // `user:` userinfo, while `uri_userinfo` alone leaves an empty password
    // alone.
    assert_eq!(
        scrub_log_text("postgresql://:SECRET@host/db", RuleSet::ALL).as_ref(),
        "postgresql://***@host/db"
    );
    assert_eq!(
        scrub_log_text("postgresql://user:@host/db", RuleSet::ALL).as_ref(),
        "postgresql://***@host/db"
    );
    assert_eq!(
        scrub_log_text("postgresql://user:@host/db", RuleSet::URI_USERINFO).as_ref(),
        "postgresql://user:@host/db"
    );
    assert_eq!(
        scrub_log_text("?password=&x=1", RuleSet::ALL).as_ref(),
        "?password=&x=1"
    );
    // The extended key set: name preserved, value masked; the base rule
    // alone still leaves the extended keys alone (the superset lane only
    // adds names), and the anchor/delimiter discipline holds under the
    // fuzzer's own shapes too.
    assert_eq!(
        scrub_log_text("?api_key=v&next=1", RuleSet::ALL).as_ref(),
        "?api_key=***&next=1"
    );
    assert_eq!(
        scrub_log_text("?api_key=v&next=1", RuleSet::URI_QUERY_CREDS).as_ref(),
        "?api_key=v&next=1"
    );
    assert_eq!(scrub_log_text("?xkey=v", RuleSet::ALL).as_ref(), "?xkey=v");
    assert_eq!(scrub_log_text("?key=", RuleSet::ALL).as_ref(), "?key=");
    // Uppercase scheme alphabet carries the fuzzer's shapes too: the
    // IGNORECASE name/scheme classes are the grammar's own case rule, and
    // the widest userinfo mode masks the whole authority.
    assert_eq!(
        scrub_log_text("HTTP://U:PW@H", RuleSet::ALL).as_ref(),
        "HTTP://***@H"
    );
    // The opt-in lanes' headline shapes and prose boundaries.
    assert_eq!(
        scrub_log_text("https://token@host", RuleSet::URI_USERINFO_FULL).as_ref(),
        "https://***@host"
    );
    assert_eq!(
        scrub_log_text("Bearer status-secret", RuleSet::BARE_BEARER).as_ref(),
        "Bearer ***"
    );
    assert_eq!(
        scrub_log_text("bearer status-secret", RuleSet::BARE_BEARER).as_ref(),
        "bearer status-secret"
    );
    assert_eq!(
        scrub_log_text("Bearer Authorization: Bearer ab1234", RuleSet::BARE_BEARER).as_ref(),
        "Bearer Authorization: Bearer ***"
    );
    assert_eq!(
        scrub_log_text("Bearer db.access_token= SECRETVALUE", RuleSet::ALL).as_ref(),
        "Bearer db.access_token= ***"
    );
    assert_eq!(
        scrub_log_text("Bearer svc/password= SECRETVALUE", RuleSet::ALL).as_ref(),
        "Bearer svc/password= ***"
    );
    assert_eq!(
        scrub_log_text("Bearer PASSWORD= SECRETVALUE", RuleSet::ALL).as_ref(),
        "Bearer PASSWORD= ***"
    );
    // Cookie headers and promoted AWS_SECRET_ACCESS_KEY= pinned cases.
    assert_eq!(
        scrub_log_text("Cookie: sid=abc; theme=dark", RuleSet::ALL).as_ref(),
        "Cookie: ***"
    );
    assert_eq!(
        scrub_log_text(
            "Set-Cookie: sid=\"abc\"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly",
            RuleSet::ALL
        )
        .as_ref(),
        "Set-Cookie: ***"
    );
    assert_eq!(
        scrub_log_text("cookie: chocolate chip", RuleSet::ALL).as_ref(),
        "cookie: chocolate chip"
    );
    assert_eq!(
        scrub_log_text(
            r#"{"msg":"request had cookie: sid=abc","level":"INFO","request_id":"r1"}"#,
            RuleSet::ALL
        )
        .as_ref(),
        r#"{"msg":"request had cookie: ***","level":"INFO","request_id":"r1"}"#
    );
    assert_eq!(
        scrub_log_text(
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            RuleSet::ALL
        )
        .as_ref(),
        "AWS_SECRET_ACCESS_KEY=***"
    );
});
