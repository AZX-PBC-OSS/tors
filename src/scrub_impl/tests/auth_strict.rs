use super::*;

#[test]
fn auth_headers_extended_parses_the_structural_value_grammar() {
    // The known scheme table, both header names, and the structural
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
        (
            r#"body="{\"Authorization\": \"tok1234567890123 ""#,
            r#"body="{\"Authorization\": \"***"#,
        ),
    ] {
        assert_eq!(
            scrub(text, RuleSet::AUTH_HEADERS_EXTENDED),
            want,
            "{text:?}"
        );
    }
    // Spared: prose, 2-word PascalCase enums, a hyphen-prefixed header
    // name, and a challenge header whose parameters are not a credential.
    for text in [
        "Authorization: unable to authenticate",
        "Authorization: InvalidSignature",
        "Authorization: PermissionDenied",
        "X-Authorization: Bearer abcdef123456",
        "WWW-Authenticate: Bearer realm=\"admin\"",
        "Authorization: Bearer",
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
        // `Hawk` is in the known table, so it keeps its scheme prefix and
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
fn scheme_collapsed_correlation_and_http_status_diagnostics_keep_clean_tails() {
    const TOKEN: &str = "Bearer~2cfeea2142b1";
    let literal = "Authorization: Bearer super_secret_token_987654321 :: 401";
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::AUTH_HEADERS_STRICT,
        RuleSet::ALL,
    ] {
        assert_eq!(
            scrub(literal, rules),
            "Authorization: Bearer *** :: 401",
            "{rules:?}"
        );
    }
    assert_unchanged("Authorization: Bearer *** :: 401", RuleSet::ALL);

    let strict_and_all = [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL];
    for rules in strict_and_all {
        for tail in [
            " :: 401",
            " :: 401 Unauthorized",
            " :: 401, retrying",
            " :: 401; retrying",
            " :: 401 (Unauthorized)",
            " :: 401 \"Unauthorized\"",
            " :: 401 :: 502",
            " rejected",
            " status=401",
            " (401)",
            ", retrying",
            "; retrying",
            " :: status=401",
            "\trejected",
        ] {
            assert_unchanged(&format!("Authorization: {TOKEN}{tail}"), rules);
        }
        assert_unchanged(&format!("Authorization: {TOKEN}&next=1"), rules);
    }
    for rules in strict_and_all {
        for (text, want) in [
            (
                format!("Authorization: {TOKEN}&hunter2secret"),
                format!("Authorization: {TOKEN}&***"),
            ),
            (
                format!("Authorization: {TOKEN},hunter2secret"),
                format!("Authorization: {TOKEN},***"),
            ),
            (
                format!("Authorization: {TOKEN};hunter2secret"),
                format!("Authorization: {TOKEN};***"),
            ),
            (
                format!("Authorization: {TOKEN})hunter2secret"),
                format!("Authorization: {TOKEN})***"),
            ),
        ] {
            assert_fixed_point(&text, rules, &want);
        }
    }
    assert_unchanged(
        &format!("?authorization={TOKEN}&hunter2secret"),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_unchanged(
        &format!("?authorization={TOKEN}&hunter2secret"),
        RuleSet::ALL,
    );

    for rules in strict_and_all {
        for text in [
            format!("Authorization: {TOKEN}::401"),
            format!("Authorization: {TOKEN}secret"),
            format!("Authorization: {TOKEN}github~0123456789ab&hunter2secret"),
            format!("Authorization: {TOKEN}\\trejected"),
        ] {
            assert_fixed_point(&text, rules, "Authorization: ***");
        }
        for tail in [
            " ::401",
            " : 401",
            " ::: 401",
            " :: 099",
            " :: 999",
            " :: 401SECRET",
            " :: 4010",
            " :: SECRETMARK42",
            " :: \"SECRETMARK42\"",
            " : ) )SECRETMARK42",
            " :&&SECRETMARK42",
            " :: 401 : ) )SECRETMARK42",
            " :: 401)SECRETMARK42",
            " :: 401\"SECRETMARK42",
            " Bearer secret_token_123456",
            " github~0123456789ab&hunter2secret",
            " ***secret",
        ] {
            let want = format!("Authorization: {TOKEN} ***");
            assert_fixed_point(&format!("Authorization: {TOKEN}{tail}"), rules, &want);
        }
        for tail in [
            " :: 401SECRET",
            " :: 999",
            " :: SECRETMARK42",
            " Bearer secret_token_123456",
            " ***secret",
            " :: 401 : ) )SECRETMARK42",
        ] {
            let text = format!("?authorization={TOKEN}{tail}");
            let want = format!("?authorization={TOKEN} ***");
            assert_fixed_point(&text, rules, &want);
        }
        assert_fixed_point(
            "Authorization: AKIA~0123456789ab aws_secret",
            rules,
            "Authorization: AKIA~0123456789ab ***",
        );
        assert_fixed_point(
            "Authorization: github~0123456789ab trailing",
            rules,
            "Authorization: github~0123456789ab ***",
        );
        assert_fixed_point(
            "?authorization=AKIA~0123456789ab aws_secret",
            rules,
            "?authorization=AKIA~0123456789ab ***",
        );
        assert_fixed_point(
            "?authorization=github~0123456789ab trailing",
            rules,
            "?authorization=github~0123456789ab ***",
        );
        assert_fixed_point(
            "?authorization=AKIA~0123456789ab, hunter2secret",
            rules,
            "?authorization=AKIA~0123456789ab, ***",
        );
        assert_fixed_point(
            "?authorization=AKIA~0123456789ab; hunter2secret",
            rules,
            "?authorization=AKIA~0123456789ab;***",
        );
        assert_fixed_point(
            "Authorization: Basic~0123456789ab :: 401",
            rules,
            "Authorization: ***",
        );
        assert_fixed_point(
            "Authorization: Token~0123456789ab :: 401",
            rules,
            "Authorization: ***",
        );
        assert_unchanged("Authorization: bearer~2cfeea2142b1 :: 401", rules);
        assert_unchanged("Authorization: BEARER~2cfeea2142b1 :: 401", rules);
        assert_unchanged(&format!("Proxy-Authorization: {TOKEN} :: 401"), rules);
        assert_unchanged(&format!("proxy_authorization={TOKEN} :: 401"), rules);
        assert_unchanged(
            &format!("{{'msg': 'failed Authorization: {TOKEN} :: 401', 'ok': 1}}"),
            rules,
        );
        assert_fixed_point(
            &format!("{{\"Authorization\": \"{TOKEN} :: 401\"}}"),
            rules,
            "{\"Authorization\": \"***\"}",
        );
        assert_fixed_point(
            &format!("curl -H 'Authorization: {TOKEN} :: 401' https://x"),
            rules,
            "curl -H 'Authorization: ***' https://x",
        );
    }
    assert_fixed_point(
        &format!("Authorization: {TOKEN} Cookie: sid=secret123"),
        RuleSet::AUTH_HEADERS_STRICT,
        &format!("Authorization: {TOKEN} ***"),
    );
    assert_fixed_point(
        &format!("Authorization: {TOKEN} Cookie: sid=secret123"),
        RuleSet::ALL,
        &format!("Authorization: {TOKEN} Cookie: ***"),
    );
    for (text, rules, want) in [
        (
            "Authorization: Bearer : ) )SECRETMARK42",
            RuleSet::ALL,
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer :&&SECRETMARK42",
            RuleSet::ALL,
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer : ]SECRETMARK42",
            RuleSet::ALL,
            "Authorization: Bearer ***",
        ),
        (
            "x-api-key: : ) )SECRETMARK42",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        ),
        (
            "Authorization: Bearer tok : SECRETMARK42",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer tok :: SECRETMARK42",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer access_token : secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
        ),
    ] {
        assert_fixed_point(text, rules, want);
    }
}

#[test]
fn scheme_collapsed_correlation_frames_stay_out_of_strict_candidates() {
    let clean = "Authorization: Bearer~2cfeea2142b1 :: 401";
    let token_end = "Authorization: ".len() + "Bearer~2cfeea2142b1".len();
    let mut strict_frames = StrictFrameBuf::new();
    let mut candidates = Vec::new();
    let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
        clean,
        &mut strict_frames,
        &mut candidates,
        all_anchors(),
    );
    assert!(edits.is_empty());
    assert_eq!(strict_frames.as_slice(), &[(0, token_end)]);
    assert!(candidates.is_empty());

    let guarded = "Authorization: Bearer~2cfeea2142b1 Bearer secret_token_123456";
    let mut strict_frames = StrictFrameBuf::new();
    let mut candidates = Vec::new();
    let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
        guarded,
        &mut strict_frames,
        &mut candidates,
        all_anchors(),
    );
    assert_eq!(edits.len(), 1);
    assert_eq!(strict_frames.as_slice().len(), 1);
    assert_eq!(candidates.len(), 1);
    assert_eq!(strict_frames.as_slice(), candidates.as_slice());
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
        ("x-api-key: \"k1\", k2", "x-api-key: ***"),
        ("x-api-key: k1, \"k2\"", "x-api-key: ***"),
        ("x-api-key: k1, \"k2\", k3", "x-api-key: ***"),
        ("x-api-key: \"KEY_ONE\", \"KEY_TWO\"", "x-api-key: ***"),
        ("x-api-key: \"KEY_ONE\", KEY_TWO", "x-api-key: ***"),
        (
            "x-api-key: \"KEY_ONE\", status=500",
            "x-api-key: \"***\", status=500",
        ),
        (
            "x-api-key: \"KEY_ONE\", \"KEY_TWO\" status=500",
            "x-api-key: *** status=500",
        ),
        (
            "x-api-key: \"KEY_ONE\", \"KEY_TWO\", status=500",
            "x-api-key: ***, status=500",
        ),
        ("x-api-key: 'KEY_ONE', 'KEY_TWO'", "x-api-key: ***"),
        (
            "x-api-key: \"KEY_\\\"ONE\\\"\", \"KEY_TWO\"",
            "x-api-key: ***",
        ),
        ("x-api-key: k1, \" secret\"", "x-api-key: ***"),
        ("x-api-key: k1, \" status=SECRET", "x-api-key: ***"),
        ("x-api-key=k1, \"&status=500\"", "x-api-key=***"),
        ("x-api-key=k1, \"&SECRET", "x-api-key=***"),
        ("x-api-key: k1, \"&status=500\"", "x-api-key: ***"),
        ("x-api-key: k1, \", status=500\"", "x-api-key: ***"),
        ("x-api-key: k1, \"}\", \"SECRET\"", "x-api-key: ***"),
        (r#"x-api-key: k1, "\nSECRET""#, "x-api-key: ***"),
        ("x-api-key=\"KEY_ONE\", \"&SECRET\"", "x-api-key=***"),
        ("x-api-key: Cookie: bad, \"k2\"", "x-api-key: ***"),
        ("x-api-key: \"***\", \"KEY_TWO\"", "x-api-key: \"***\", ***"),
        (
            "x-api-key: ***, \"***\", \"k2\"",
            "x-api-key: ***, \"***\", ***",
        ),
        ("x-api-key: , , \"k2\"", "x-api-key: ***"),
        ("x-api-key: ***, , \"k2\"", "x-api-key: ***, , ***"),
        ("x-api-key: \"***\", , \"k2\"", "x-api-key: \"***\", , ***"),
        (
            "x-api-key: \"***\", , \"***\"",
            "x-api-key: \"***\", , \"***\"",
        ),
        (
            "x-api-key: \"github~abc1234def56\", \"k2\"",
            "x-api-key: \"github~abc1234def56\", ***",
        ),
        (
            "{\"hdr\": \"x-api-key: 'a', 'sibling': 'safe', 'c': 'raw-secret'\", \"user\": \"ada\"}",
            "{\"hdr\": \"x-api-key: ***\", \"user\": \"ada\"}",
        ),
        (
            "{\"detail\": \"failed x-api-key: \\\"KEY_ONE\\\", \\\"KEY_TWO\\\"\", \"user\": \"ada\"}",
            "{\"detail\": \"failed x-api-key: ***\", \"user\": \"ada\"}",
        ),
        (
            "curl -H 'x-api-key: \"KEY_ONE\", \"KEY_TWO\"' https://x",
            "curl -H 'x-api-key: ***' https://x",
        ),
        (
            "curl -H 'x-api-key: \"KEY_ONE\"extra' https://x",
            "curl -H 'x-api-key: ***' https://x",
        ),
        (
            r#"curl -H 'x-api-key: "k1"x\\'SECRET"#,
            r#"curl -H 'x-api-key: ***"#,
        ),
        ("x-api-key: k1, (k2), k3", "x-api-key: ***), k3"),
        // Mid-value quotes open and close within a bare element (resetting
        // across list separators) while stopping at trailing fields and
        // owner-valid anchors.
        ("x-api-key: msg=\"ok\"", "x-api-key: ***"),
        ("x-api-key: k1 \"a, b\"", "x-api-key: ***"),
        (
            "x-api-key: msg=\"ok\" request_id=abc",
            "x-api-key: *** request_id=abc",
        ),
        (
            "x-api-key: k1 \"a, b\" request_id=abc",
            "x-api-key: *** request_id=abc",
        ),
        ("x-api-key: k1 \"a\"Cookie: sid=1", "x-api-key: ***"),
        ("x-api-key: k1 \"a\" Cookie: sid=1", "x-api-key: ***"),
        (r#"x-api-key: k1,\"k2\""#, "x-api-key: ***"),
        (r#"x-api-key: k1, \"k2\""#, "x-api-key: ***"),
        (r#"x-api-key: k1, \""#, r#"x-api-key: ***, \""#),
        (r#"r'x-api-key: k1, \"k2\"'"#, "r'x-api-key: ***'"),
        (r#"r'x-api-key: k1, \"secret'"#, "r'x-api-key: ***'"),
        (r#"r'x-api-key: k1, \"'"#, r#"r'x-api-key: ***, \"'"#),
        (r"x-api-key: k1, \'k2\'", "x-api-key: ***"),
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
    for text in [r#"x-api-key: "***", "***""#, r#"x-api-key: ***, "***""#] {
        assert!(
            matches!(
                scrub_log_text_once(text, RuleSet::API_KEY_HEADERS),
                Cow::Borrowed(_)
            ),
            "preserved quoted list must stay borrowed: {text:?}"
        );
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
        for (delimiter, want) in [(": ", format!("{name}: ***")), ("=", format!("{name}=***"))] {
            let quoted = format!("{name}{delimiter}\"KEY_ONE\", \"KEY_TWO\"");
            let out = scrub(&quoted, RuleSet::API_KEY_HEADERS);
            assert_eq!(out, want, "{quoted:?}");
            assert_eq!(
                scrub(&out, RuleSet::API_KEY_HEADERS),
                out,
                "fixed point: {quoted:?}"
            );
        }
    }
}

#[test]
fn quoted_lists_preserve_json_in_json_sibling_boundaries() {
    let expected = r#""{\"detail\": \"failed x-api-key: ***\", \"user\": \"ada\"}""#;
    for text in [
        r#""{\"detail\": \"failed x-api-key: \\\"A\\\", \\\"B\\\"\", \"user\": \"ada\"}""#,
        r#""{\"detail\": \"failed x-api-key: \\\"A\\\", \\\"'\\\"\", \"user\": \"ada\"}""#,
        r#""{\"detail\": \"failed x-api-key: \\\"A\\\", \\\"='\\\"\", \"user\": \"ada\"}""#,
        r#""{\"detail\": \"failed x-api-key: \\\"A\\\", \\\"]0=\\\"\", \"user\": \"ada\"}""#,
    ] {
        assert_eq!(
            scrub_log_text_once(text, RuleSet::API_KEY_HEADERS),
            expected
        );
        assert_eq!(scrub(text, RuleSet::API_KEY_HEADERS), expected);
        assert_eq!(scrub(expected, RuleSet::API_KEY_HEADERS), expected);
        assert!(RuleSet::API_KEY_HEADERS.spans(expected).is_empty());
    }
}

#[test]
fn api_key_header_masks_enclosing_json_closer_after_glued_tail() {
    let text = r#"{"hdr": "x-api-key: \"raw-secret\"><\")", "next": "safe"}"#;
    let expected = r#"{"hdr": "x-api-key: ***", "next": "safe"}"#;
    assert_eq!(
        scrub_log_text_once(text, RuleSet::API_KEY_HEADERS),
        expected
    );
    // Same shape without the trailing `)`: the bare scan already reached
    // the enclosing JSON quote without the resume-tail clamp.
    let control = r#"{"hdr": "x-api-key: \"raw-secret\"><\"", "next": "safe"}"#;
    assert_eq!(
        scrub_log_text_once(control, RuleSet::API_KEY_HEADERS),
        expected
    );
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
fn strict_bare_values_mask_leading_quoted_and_closer_led_credentials_and_preserve_empty_frames() {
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
        (r#"x-api-key: , "k2""#, r#"x-api-key: ***"#),
        ("x-api-key: k1, )", "x-api-key: ***, )"),
        ("x-api-key: k1,&status=200", "x-api-key: ***,&status=200"),
        (
            "Authorization=Bearer abcdef123456,&status=200",
            "Authorization=Bearer ***,&status=200",
        ),
        (r#"x-api-key: , \"k2\""#, r#"x-api-key: ***"#),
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
            "Authorization: ; TOPSECRET123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            "authorization=; TOPSECRET123",
            RuleSet::AUTH_HEADERS_STRICT,
            "authorization=***",
        ),
        (
            "authorization=; TOPSECRET123",
            RuleSet::ALL,
            "authorization=***",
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
            "Authorization: ; TOPSECRET123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            "Authorization: ; TOPSECRET123",
            RuleSet::ALL,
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
    assert_fixed_point(
        "Authorization: abc ; ; ;",
        RuleSet::AUTH_HEADERS_STRICT,
        "Authorization: ***;",
    );
    assert_fixed_point(
        "x-api-key: , \"k2\"",
        RuleSet::API_KEY_HEADERS,
        "x-api-key: ***",
    );
    for (text, rules) in [
        ("Authorization: Bearer ,", RuleSet::AUTH_HEADERS_STRICT),
        ("Authorization: Bearer , )", RuleSet::ALL),
        (
            "Authorization: Bearer , next=1",
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        ("Authorization: ; status=200", RuleSet::AUTH_HEADERS_STRICT),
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
fn strict_empty_wrapper_quotes_and_empty_quote_tails_fail_closed() {
    for (text, rules, want) in [
        (
            r#"{"msg": "Authorization: ""Zq9SecretMarker"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: ""Zq9SecretMarker"}"#,
            RuleSet::ALL,
            r#"{"msg": "Authorization: ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: ""Zq9SecretMarker", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***", "next": "safe"}"#,
        ),
        (
            r#"curl -H "Authorization: ""Zq9SecretMarker""#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"curl -H "Authorization: ***""#,
        ),
        (
            "curl -H 'Authorization: ''Zq9SecretMarker'",
            RuleSet::AUTH_HEADERS_STRICT,
            "curl -H 'Authorization: ***'",
        ),
        (
            r#"{"msg": "x-api-key: ""Zq9SecretMarker"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"msg": "x-api-key: ***"}"#,
        ),
        (
            r#"{"msg": "x-api-key: ""Zq9SecretMarker"}"#,
            RuleSet::ALL,
            r#"{"msg": "x-api-key: ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: ""&mac=TOPSECRET123"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer ""Zq9SecretMarker"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: Bearer ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer ""Zq9SecretMarker"}"#,
            RuleSet::ALL,
            r#"{"msg": "Authorization: Bearer ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer ""Zq9SecretMarker"}"#,
            RuleSet::DEFAULT,
            r#"{"msg": "Authorization: Bearer ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer ""&mac=TOPSECRET123"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: Bearer ***"}"#,
        ),
        (
            r#"Authorization: ""&mac=TOPSECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            r#"x-api-key: ""&mac=TOPSECRET123"#,
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        ),
        (
            r#"Authorization: Bearer ""&mac=TOPSECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: ) "" TOPSECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            r#"x-api-key: ) "" TOPSECRET123"#,
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        ),
        (
            r#"Authorization: Bearer ) "" TOPSECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: ) "" status=200"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            r#"Authorization: ) "" mac=TOPSECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            r#"x-api-key: ) "" status=200"#,
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        ),
        (
            r#"x-api-key: ) "" mac=TOPSECRET123"#,
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        ),
        (
            r#"Authorization: *** "" TOPSECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: *** ***",
        ),
        (
            r#"x-api-key: *** "" TOPSECRET123"#,
            RuleSet::API_KEY_HEADERS,
            "x-api-key: *** ***",
        ),
        (
            r#"Authorization: CustomScheme "" TOPSECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme """#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme "" status=200"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: *** status=200",
        ),
        (
            r#"Authorization: CustomScheme "" mac=TOPSECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: *** mac=TOPSECRET123",
        ),
    ] {
        assert_fixed_point(text, rules, want);
        assert_eq!(
            scrub_log_text_once(text, rules).as_ref(),
            want,
            "one-round output: {rules:?} on {text:?}"
        );
    }
    for (text, rules, want) in [
        (
            r#""Authorization: "Authorization: Bearer SECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#""Authorization: "Authorization: Bearer ***"#,
        ),
        (
            r#""Authorization: "Authorization: Bearer SECRET123"#,
            RuleSet::ALL,
            r#""Authorization: "Authorization: Bearer ***"#,
        ),
        (
            "\"Authorization: \"Authorization: Bearer SECRET123\nnext=1",
            RuleSet::AUTH_HEADERS_STRICT,
            "\"Authorization: \"Authorization: Bearer ***\nnext=1",
        ),
        (
            "\"Authorization: \"Authorization: Bearer SECRET123\nnext=1",
            RuleSet::ALL,
            "\"Authorization: \"Authorization: Bearer ***\nnext=1",
        ),
    ] {
        assert_fixed_point(text, rules, want);
        assert_eq!(
            scrub_log_text_once(text, rules).as_ref(),
            want,
            "one-round output: {rules:?} on {text:?}"
        );
        assert_unchanged(want, rules);
    }
    for (text, rules) in [
        (
            r#"{"msg": "Authorization: "}"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            r#"{"msg": "Authorization: ", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            r#"{"msg": "Authorization: ""}"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            r#"{"msg": "Authorization: Bearer "}"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            r#"(Authorization: ) "" status=200"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (r#"Authorization: ) """#, RuleSet::AUTH_HEADERS_STRICT),
        (
            r#"Authorization: *** "" status=200"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            r#"Authorization: "" TOPSECRET123"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            r#"Authorization: Bearer "" db prose"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            r#"Authorization: ""& status=200"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
    ] {
        assert_unchanged(text, rules);
    }
}

#[test]
fn strict_undoubled_empty_wrapper_preserves_enclosing_quotes_and_siblings() {
    for (text, rules, want) in [
        (
            r#"{"msg": "Authorization: "Zq9SecretMarker", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***", "next": "safe"}"#,
        ),
        (
            r#"{"msg": "Authorization: "Zq9SecretMarker", "next": "safe"}"#,
            RuleSet::ALL,
            r#"{"msg": "Authorization: ***", "next": "safe"}"#,
        ),
        (
            r#"{"msg": "Authorization: "Zq9SecretMarker"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: "Zq9SecretMarker"}"#,
            RuleSet::ALL,
            r#"{"msg": "Authorization: ***"}"#,
        ),
        (
            r#"curl -H "Authorization: "TOPSECRET123" --next"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"curl -H "Authorization: ***" --next"#,
        ),
        (
            "curl -H 'Authorization: 'TOPSECRET123' --next",
            RuleSet::AUTH_HEADERS_STRICT,
            "curl -H 'Authorization: ***' --next",
        ),
        (
            r#"{"msg": "x-api-key: "Zq9SecretMarker", "next": "safe"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"msg": "x-api-key: ***", "next": "safe"}"#,
        ),
        (
            r#"{"msg": "x-api-key: "Zq9SecretMarker", "next": "safe"}"#,
            RuleSet::ALL,
            r#"{"msg": "x-api-key: ***", "next": "safe"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer "Zq9SecretMarker", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: Bearer ***", "next": "safe"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer "Zq9SecretMarker", "next": "safe"}"#,
            RuleSet::ALL,
            r#"{"msg": "Authorization: Bearer ***", "next": "safe"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer "Zq9SecretMarker"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: Bearer ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: "CustomScheme Zq9SecretMarker", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***", "next": "safe"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"Authorization: \"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"x-api-key: \"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"outer": "{\"msg\": \"x-api-key: ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"Authorization: Bearer \"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"outer": "{\"msg\": \"Authorization: Bearer ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"Authorization: \"\"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"x-api-key: \"\"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"outer": "{\"msg\": \"x-api-key: ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"Authorization: Bearer \"\"Zq9SecretMarker\", \"next\": \"safe\"}"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"outer": "{\"msg\": \"Authorization: Bearer ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer "Zq9SecretMarker tail"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: Bearer ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer "Zq9SecretMarker tail", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: Bearer ***", "next": "safe"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"Authorization: Bearer \"Zq9SecretMarker tail\", \"next\": \"safe\"}"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"outer": "{\"msg\": \"Authorization: Bearer ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"msg": "Authorization: "CustomScheme &mac=TOPSECRET123", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***", "next": "safe"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"Authorization: \"CustomScheme &mac=TOPSECRET123\", \"next\": \"safe\"}"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"msg": "Authorization: "CustomScheme ] mac=TOPSECRET123", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***", "next": "safe"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"Authorization: \"CustomScheme ] mac=TOPSECRET123\", \"next\": \"safe\"}"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"msg": "Authorization: "CustomScheme ; &mac=TOPSECRET123", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***", "next": "safe"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"Authorization: \"CustomScheme ; &mac=TOPSECRET123\", \"next\": \"safe\"}"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"msg": "Authorization: "CustomScheme "" TOPSECRET123", "next": "safe"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***", "next": "safe"}"#,
        ),
        (
            r#"{"outer": "{\"msg\": \"Authorization: \"CustomScheme \"\" TOPSECRET123\", \"next\": \"safe\"}"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"outer": "{\"msg\": \"Authorization: ***\", \"next\": \"safe\"}"}"#,
        ),
    ] {
        assert_fixed_point(text, rules, want);
        assert_eq!(
            scrub_log_text_once(text, rules).as_ref(),
            want,
            "one-round output: {rules:?} on {text:?}"
        );
        assert_unchanged(want, rules);
    }
}

#[test]
fn nested_escaped_empty_quote_bare_tail_fails_closed() {
    let empty_quote = "\\".repeat(6) + "\"";
    for (prefix, masked) in [("Bearer ) ", "Bearer ***"), ("CustomScheme ", "***")] {
        let text = [
            r#"{'payload': '{"hdr": "(Authorization: "#,
            prefix,
            &empty_quote,
            &empty_quote,
            r#" TOPSECRET123", "next": "safe"}'}"#,
        ]
        .concat();
        let expected = [
            r#"{'payload': '{"hdr": "(Authorization: "#,
            masked,
            r#"", "next": "safe"}'}"#,
        ]
        .concat();

        assert_fixed_point(&text, RuleSet::AUTH_HEADERS_STRICT, &expected);
        assert_eq!(
            scrub_log_text_once(&text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
            expected
        );
    }
}

#[test]
fn serialized_empty_quote_known_scheme_prose_fails_closed() {
    let raw = r#"{"hdr": "(Authorization: Bearer \\\"\\\" db prose", "next": "safe"}"#;
    let raw_expected = r#"{"hdr": "(Authorization: Bearer ***", "next": "safe"}"#;
    assert_fixed_point(raw, RuleSet::AUTH_HEADERS_STRICT, raw_expected);
    assert_eq!(
        scrub_log_text_once(raw, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
        raw_expected
    );

    let empty_quote = "\\".repeat(6) + "\"";
    let nested = [
        r#"{'payload': '{"hdr": "(Authorization: Bearer "#,
        &empty_quote,
        &empty_quote,
        r#" db prose", "next": "safe"}'}"#,
    ]
    .concat();
    let nested_expected = r#"{'payload': '{"hdr": "(Authorization: Bearer ***", "next": "safe"}'}"#;
    assert_fixed_point(&nested, RuleSet::AUTH_HEADERS_STRICT, nested_expected);
    assert_eq!(
        scrub_log_text_once(&nested, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
        nested_expected
    );
}

#[test]
fn serialized_empty_quote_known_scheme_glued_tail_fails_closed() {
    let empty_quote = "\\".repeat(6) + "\"";
    let text = [
        r#"{'payload': '{"hdr": "(Authorization: Bearer "#,
        &empty_quote,
        &empty_quote,
        r#"TOPSECRET123", "next": "safe"}'}"#,
    ]
    .concat();
    let expected = r#"{'payload': '{"hdr": "(Authorization: Bearer ***", "next": "safe"}'}"#;

    assert_fixed_point(&text, RuleSet::AUTH_HEADERS_STRICT, expected);
    assert_eq!(
        scrub_log_text_once(&text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
        expected
    );

    let empty_quote = "\\".repeat(7) + "\"";
    let nested_json = [
        r#"{"payload": "{\"hdr\": \"(Authorization: Bearer "#,
        &empty_quote,
        &empty_quote,
        r#"TOPSECRET123\", \"next\": \"safe\"}"}"#,
    ]
    .concat();
    let nested_expected =
        r#"{"payload": "{\"hdr\": \"(Authorization: Bearer ***\", \"next\": \"safe\"}"}"#;
    assert_fixed_point(&nested_json, RuleSet::AUTH_HEADERS_STRICT, nested_expected);
    assert_eq!(
        scrub_log_text_once(&nested_json, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
        nested_expected
    );
}

#[test]
fn unwrapped_deep_backslash_quote_credential_fails_closed() {
    for slash_count in [3usize, 4, 6, 7] {
        let empty_quote = "\\".repeat(slash_count) + "\"";
        let text = format!("Authorization: Bearer {empty_quote}{empty_quote} TOPSECRET123");
        assert_fixed_point(
            &text,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
        );
        assert_eq!(
            scrub_log_text_once(&text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
            "Authorization: Bearer ***"
        );
    }

    let empty_quote = "\\".repeat(3) + "\"";
    let text = format!(
        "Authorization: Bearer {empty_quote}{empty_quote} TOPSECRET123\", \"next\": \"safe\""
    );
    let expected = "Authorization: Bearer ***\", \"next\": \"safe\"";
    assert_fixed_point(&text, RuleSet::AUTH_HEADERS_STRICT, expected);
    assert_eq!(
        scrub_log_text_once(&text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
        expected
    );
}

#[test]
fn strict_empty_wrapper_known_scheme_tail_masks_in_standalone_lane() {
    for (text, want) in [
        (
            r#""Authorization: "Basic secret123"#,
            r#""Authorization: "Basic ***"#,
        ),
        (
            "'Authorization: 'Basic secret123",
            "'Authorization: 'Basic ***",
        ),
        (
            r#"\"Authorization: \"Basic secret123"#,
            r#"\"Authorization: \"Basic ***"#,
        ),
    ] {
        assert_fixed_point(text, RuleSet::AUTH_HEADERS_STRICT, want);
        assert_eq!(
            scrub_log_text_once(text, RuleSet::AUTH_HEADERS_STRICT).as_ref(),
            want,
            "one-round output: {text:?}"
        );
    }
}

#[test]
fn strict_empty_wrapper_delegates_only_to_fully_covered_active_anchors() {
    for (text, rules, want) in [
        (
            r#"{"msg": "Authorization: "Cookie: sid=secret123"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "Authorization: ***"}"#,
        ),
        (
            "{'msg': 'Authorization: 'Cookie: sid=secret123'}",
            RuleSet::AUTH_HEADERS_STRICT,
            "{'msg': 'Authorization: ***'}",
        ),
        (
            r#"{\"msg\": \"Authorization: \"Cookie: sid=secret123\"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{\"msg\": \"Authorization: ***\"}"#,
        ),
        (
            r#"{"msg": "x-api-key: "Cookie: sid=secret123"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"msg": "x-api-key: ***"}"#,
        ),
    ] {
        assert_fixed_point(text, rules, want);
    }
    assert_fixed_point(
        r#"{"msg": "Authorization: "Cookie: sid=secret123"}"#,
        RuleSet::ALL,
        r#"{"msg": "Authorization: "Cookie: ***"}"#,
    );
    for (text, want) in [
        (
            r#"{"msg": "Authorization: "access_token=secret123,TOPSECRET456"}"#,
            r#"{"msg": "Authorization: ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: Bearer "access_token=secret123,TOPSECRET456"}"#,
            r#"{"msg": "Authorization: Bearer ***"}"#,
        ),
        (
            r#"{"msg": "Authorization: "Authorization: "access_token=secret123,TOPSECRET456"}"#,
            r#"{"msg": "Authorization: ***"}"#,
        ),
    ] {
        assert_fixed_point(text, RuleSet::ALL, want);
    }
}

#[test]
fn strict_standalone_closer_pair_pins_mask_without_all_preset() {
    for (text, rules, want) in [
        (
            "Authorization: Digest &&Zq9SecretMarker",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Digest ***",
        ),
        (
            "Authorization: Hawk &:Zq9SecretMarker",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Hawk ***",
        ),
        (
            "Authorization: AWS4-HMAC-SHA256 &;Zq9SecretMarker",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: AWS4-HMAC-SHA256 ***",
        ),
        (
            "Authorization: Digest ))Zq9SecretMarker",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Digest ***",
        ),
        (
            "Authorization: CustomScheme &&Zq9SecretMarker",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            "Authorization: &&Zq9SecretMarker",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            "x-api-key: &&Zq9SecretMarker",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        ),
        (
            "x-api-key: ))Zq9SecretMarker",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        ),
    ] {
        assert_fixed_point(text, rules, want);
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
