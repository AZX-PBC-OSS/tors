use super::*;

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
