use super::*;

/// A `kv` rule's key-matching options, set on an existing spec.
fn kv_key_options(
    keys: &[&str],
    split_camel_case: bool,
    separator_equivalence: bool,
    case_fold: KeyCaseFold,
) -> RuleSpec {
    rule(
        "kv",
        RuleSpecKind::Kv {
            keys: keys.iter().map(|k| (*k).to_owned()).collect(),
            key_match: KeyMatch::Segment,
            separators: "._-".to_owned(),
            anchors: Vec::new(),
            allow_spaces: false,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case,
            separator_equivalence,
            case_fold,
            preserve_key: true,
        },
    )
}

// --- the kv key lookup --------------------------------------------------

/// A `kv` rule over an arbitrary key list: any start position and only
/// the `unquoted` grammar, so the assertions see pure key resolution.
fn kv_lookup_spec(keys: Vec<String>, key_match: KeyMatch, case_insensitive: bool) -> RuleSpec {
    rule(
        "kv",
        RuleSpecKind::Kv {
            keys,
            key_match,
            separators: "-".to_owned(),
            anchors: Vec::new(),
            allow_spaces: false,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    )
}

/// A key list large enough to make a per-delimiter scan over all keys
/// visible: generated names, overlapping suffixes, mixed ASCII casing,
/// and non-ASCII keys.
fn large_kv_keys() -> Vec<String> {
    let mut keys: Vec<String> = (0..100).map(|i| format!("secret_{i:03}")).collect();
    keys.extend([
        "key".to_owned(),
        "api_key".to_owned(),
        "aws_secret_access_key".to_owned(),
        "Api_Key".to_owned(),
        "clé".to_owned(),
        "mot_de_passe".to_owned(),
    ]);
    keys
}

#[test]
fn kv_key_lookup_resolves_overlapping_suffix_keys_longest_first() {
    let redactor = compile(vec![kv_lookup_spec(
        vec![
            "key".to_owned(),
            "api_key".to_owned(),
            "aws_secret_access_key".to_owned(),
        ],
        KeyMatch::Exact,
        true,
    )]);
    // The longest byte-matching key owns the delimiter even though its
    // shorter suffixes match the same bytes.
    assert_eq!(
        scrub(&redactor, "aws_secret_access_key=x"),
        "aws_secret_access_key=***"
    );
    assert_eq!(scrub(&redactor, "api_key=x"), "api_key=***");
    assert_eq!(scrub(&redactor, "key=x"), "key=***");
    // An exact boundary rejects a key that only shares the tail.
    assert_eq!(scrub(&redactor, "skey=x"), "skey=x");
}

#[test]
fn kv_key_lookup_falls_through_when_a_longer_key_fails_its_boundary() {
    // `x-key` byte-matches at the delimiter but starts inside a word;
    // the shorter suffix `key` begins right after the separator and
    // takes the match. `Drop` replaces the whole pair from the winning
    // key's start, so which key won is visible in the output.
    let mut spec = kv_lookup_spec(
        vec!["x-key".to_owned(), "key".to_owned()],
        KeyMatch::Segment,
        true,
    );
    spec.replace = Some(Replace::Drop);
    let redactor = compile(vec![spec]);
    assert_eq!(scrub(&redactor, "ax-key=1"), "ax-");
    // When the longer key's boundary holds, it pre-empts the suffix.
    assert_eq!(scrub(&redactor, "a-x-key=1"), "a-");
}

#[test]
fn kv_key_lookup_substring_prefers_the_longest_matching_suffix() {
    let mut spec = kv_lookup_spec(
        vec!["x-key".to_owned(), "key".to_owned()],
        KeyMatch::Substring,
        true,
    );
    spec.replace = Some(Replace::Drop);
    let redactor = compile(vec![spec]);

    // Both keys match with no boundary to reject the longer one. Drop
    // exposes the winning start: `key` alone would leave `ax-` behind.
    assert_eq!(scrub(&redactor, "ax-key=1"), "a");
}

#[test]
fn kv_key_lookup_matches_both_case_modes() {
    let insensitive = compile(vec![kv_lookup_spec(
        vec!["Api_Key".to_owned(), "clé".to_owned()],
        KeyMatch::Exact,
        true,
    )]);
    assert_eq!(scrub(&insensitive, "API_KEY=x"), "API_KEY=***");
    // Non-ASCII letters have no ASCII case fold: É is not é.
    assert_eq!(scrub(&insensitive, "CLÉ=x"), "CLÉ=x");
    assert_eq!(scrub(&insensitive, "clé=x"), "clé=***");

    let sensitive = compile(vec![kv_lookup_spec(
        vec!["Api_Key".to_owned()],
        KeyMatch::Exact,
        false,
    )]);
    assert_eq!(scrub(&sensitive, "api_key=x"), "api_key=x");
    assert_eq!(scrub(&sensitive, "Api_Key=x"), "Api_Key=***");
}

#[test]
fn kv_key_lookup_scales_to_large_custom_key_lists() {
    let redactor = compile(vec![kv_lookup_spec(large_kv_keys(), KeyMatch::Exact, true)]);
    assert_eq!(
        scrub(&redactor, "?aws_secret_access_key=x&secret_042=y&ok=1"),
        "?aws_secret_access_key=***&secret_042=***&ok=1"
    );
    assert_eq!(scrub(&redactor, "?none=missing"), "?none=missing");
    // No match at all: the input is returned by reference, untouched.
    let untouched = redactor.scrub("?nothing=here").expect("scan runs");
    assert!(matches!(untouched, Cow::Borrowed(_)));
}

#[test]
fn kv_key_lookup_is_not_bounded_by_the_standalone_key_cap() {
    // A `kv` rule's keys are charged against the redactor's own spec
    // budget, never against `MAX_KEY_MATCHER_KEYS`: a rule may register
    // more keys than one standalone matcher could.
    let keys: Vec<String> = (0..MAX_KEY_MATCHER_KEYS + 1)
        .map(|i| format!("key_{i}"))
        .collect();
    let last = keys.last().expect("a key").clone();
    let redactor = compile(vec![kv_lookup_spec(keys, KeyMatch::Exact, true)]);
    assert_eq!(
        scrub(&redactor, &format!("?{last}=x")),
        format!("?{last}=***")
    );
}

#[test]
fn kv_key_lookup_keeps_the_legacy_literal_separator_boundary() {
    // With the ASCII fold and no separator equivalence, the boundary test
    // reads the `separators` bytes exactly as written, so a separator
    // letter's other case is an ordinary key byte rather than a boundary.
    let mut literal = kv_lookup_spec(vec!["key".to_owned()], KeyMatch::Segment, true);
    if let RuleSpecKind::Kv { separators, .. } = &mut literal.kind {
        *separators = "s".to_owned();
    }
    let literal = compile(vec![literal]);
    assert_eq!(scrub(&literal, "xskey=1"), "xskey=***");
    assert_eq!(scrub(&literal, "xSkey=1"), "xSkey=1");

    // Equivalence is what asks for the shared, folded separator mask.
    let mut equivalent = kv_lookup_spec(vec!["key".to_owned()], KeyMatch::Segment, true);
    if let RuleSpecKind::Kv {
        separators,
        separator_equivalence,
        ..
    } = &mut equivalent.kind
    {
        *separators = "s".to_owned();
        *separator_equivalence = true;
    }
    let equivalent = compile(vec![equivalent]);
    assert_eq!(scrub(&equivalent, "xskey=1"), "xskey=***");
    assert_eq!(scrub(&equivalent, "xSkey=1"), "xSkey=***");
}

#[test]
fn kv_exact_key_match_honours_separator_equivalence() {
    // `exact` key matching accepts any configured separator spelling of
    // the whole key token, so one registration covers the dash and the
    // underscore a caller's metadata actually carries.
    let mut spec = kv_lookup_spec(
        vec![
            "set-cookie".to_owned(),
            "x-csrf-token".to_owned(),
            "cookie".to_owned(),
        ],
        KeyMatch::Exact,
        true,
    );
    if let RuleSpecKind::Kv {
        separators,
        separator_equivalence,
        ..
    } = &mut spec.kind
    {
        *separators = "._-".to_owned();
        *separator_equivalence = true;
    }
    let redactor = compile(vec![spec]);
    assert_eq!(
        scrub(
            &redactor,
            "set-cookie=1&set_cookie=2&x_csrf_token=3&cookie=4"
        ),
        "set-cookie=***&set_cookie=***&x_csrf_token=***&cookie=***"
    );
    // The key token is still the whole key: a registration glued into a
    // longer token stays untouched, whatever the separator spelling.
    assert_eq!(
        scrub(
            &redactor,
            "cookie_banner=5&cookie_consent=6&mycookie=7&x-set-cookie=8"
        ),
        "cookie_banner=5&cookie_consent=6&mycookie=7&x-set-cookie=8"
    );
}

#[test]
fn kv_exact_key_match_folds_unicode_before_separator_equivalence() {
    let mut spec = kv_lookup_spec(vec!["a_b".to_owned()], KeyMatch::Exact, true);
    if let RuleSpecKind::Kv {
        separators,
        separator_equivalence,
        case_fold,
        ..
    } = &mut spec.kind
    {
        *separators = "k_".to_owned();
        *separator_equivalence = true;
        *case_fold = KeyCaseFold::Unicode;
    }
    let redactor = compile(vec![spec]);
    // The Kelvin sign folds to the configured `k` separator before the
    // suffix trie canonicalizes it, including its raw-byte width change.
    assert_eq!(
        scrub(&redactor, "aKb=1&akb=2&aKb=3&a_b=4&a-b=5"),
        "aKb=***&akb=***&aKb=***&a_b=***&a-b=5"
    );
}

#[test]
fn kv_exact_key_match_and_separator_equivalence_keep_each_anchors_geometry() {
    // An `exact` key match resolves the whole key token, so the anchor
    // judges the matched key's own start and a separator spelling never
    // moves it.
    let make = |anchors: Vec<Anchor>| {
        let mut spec = kv_lookup_spec(
            vec!["set-cookie".to_owned(), "x-csrf-token".to_owned()],
            KeyMatch::Exact,
            true,
        );
        if let RuleSpecKind::Kv {
            separators,
            separator_equivalence,
            anchors: spec_anchors,
            allow_spaces,
            quote_modes,
            ..
        } = &mut spec.kind
        {
            *separators = "._-".to_owned();
            *separator_equivalence = true;
            *spec_anchors = anchors;
            *allow_spaces = true;
            *quote_modes = vec![QuoteMode::Single, QuoteMode::Double, QuoteMode::Unquoted];
        }
        compile(vec![spec])
    };

    let query = make(vec![Anchor::Query]);
    assert_eq!(scrub(&query, "?set_cookie=1"), "?set_cookie=***");
    assert_eq!(scrub(&query, "&x_csrf_token=2"), "&x_csrf_token=***");
    // The key resolves, but the byte before it is not a query anchor.
    assert_eq!(scrub(&query, "x/set_cookie=3"), "x/set_cookie=3");

    let conninfo = make(vec![Anchor::Conninfo]);
    assert_eq!(scrub(&conninfo, "set_cookie=1"), "set_cookie=***");
    assert_eq!(
        scrub(&conninfo, "host=db x_csrf_token=2"),
        "host=db x_csrf_token=***"
    );
    assert_eq!(scrub(&conninfo, "?set_cookie=3"), "?set_cookie=3");

    let header = make(vec![Anchor::Header]);
    assert_eq!(scrub(&header, "set_cookie=1"), "set_cookie=***");
    assert_eq!(
        scrub(&header, "Host: a\nSet_Cookie: 2"),
        "Host: a\nSet_Cookie: ***"
    );
    assert_eq!(scrub(&header, "?set_cookie=3"), "?set_cookie=3");

    let json = make(vec![Anchor::Json]);
    assert_eq!(
        scrub(&json, "{\"set_cookie\": \"4\"}"),
        "{\"set_cookie\": \"***\"}"
    );
    assert_eq!(
        scrub(&json, "{'x_csrf_token': '5'}"),
        "{'x_csrf_token': '***'}"
    );
    assert_eq!(scrub(&json, "set_cookie=6"), "set_cookie=6");
}

#[test]
fn kv_key_lookup_skips_a_delimiter_with_no_key_room_before_it() {
    // `key_end` can land exactly on `consumed`: a leading `=`/`:`, a
    // leading quote the key adjustment strips, or leading spaces under
    // `allow_spaces`. Nothing can match in an empty key region, and the
    // empty region must not be read backwards into the text before it.
    let redactor = compile(vec![kv_lookup_spec(
        vec!["password".to_owned()],
        KeyMatch::Exact,
        true,
    )]);
    assert_eq!(scrub(&redactor, "=x"), "=x");
    assert_eq!(scrub(&redactor, ":x"), ":x");
    assert_eq!(scrub(&redactor, "\"=x"), "\"=x");
    // A real pair right after the empty one still resolves.
    assert_eq!(scrub(&redactor, "=password=x"), "=password=***");

    let mut spaced = kv_lookup_spec(vec!["password".to_owned()], KeyMatch::Exact, true);
    if let RuleSpecKind::Kv { allow_spaces, .. } = &mut spaced.kind {
        *allow_spaces = true;
    }
    let spaced = compile(vec![spaced]);
    assert_eq!(scrub(&spaced, "  =x"), "  =x");
    assert_eq!(scrub(&spaced, "password = x"), "password = ***");
}

#[test]
fn kv_anchors_evaluate_at_enclosing_key_token_start() {
    let make = |key_match: KeyMatch, separators: &str, anchors: Vec<Anchor>, preserve_key: bool| {
        compile(vec![rule(
            "k",
            RuleSpecKind::Kv {
                keys: vec!["key".to_owned()],
                key_match,
                separators: separators.to_owned(),
                anchors,
                allow_spaces: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                quote_modes: vec![
                    QuoteMode::Single,
                    QuoteMode::Double,
                    QuoteMode::JsonEscaped,
                    QuoteMode::Unquoted,
                ],
                case_insensitive: true,
                preserve_key,
            },
        )])
    };

    for key_match in [KeyMatch::Segment, KeyMatch::Substring] {
        let unanchored = make(key_match, "._-", Vec::new(), true);

        let query = make(key_match, "._-", vec![Anchor::Query], true);
        for (input, expected) in [
            ("?api_key=1", "?api_key=***"),
            ("&x-api-key=1", "&x-api-key=***"),
            ("api_key=1", "api_key=***"),
            ("?key=1", "?key=***"),
        ] {
            assert_eq!(
                scrub(&query, input),
                expected,
                "{key_match:?} query {input}"
            );
            assert_eq!(scrub(&query, input), scrub(&unanchored, input));
        }
        for rejected in ["foo api_key=1", "!api_key=1"] {
            assert_eq!(
                scrub(&query, rejected),
                rejected,
                "{key_match:?} query reject {rejected}"
            );
        }

        let conninfo = make(key_match, "._-", vec![Anchor::Conninfo], true);
        for (input, expected) in [
            ("api_key=1", "api_key=***"),
            ("host=db api_key=1", "host=db api_key=***"),
            ("a=b;api_key=1", "a=b;api_key=***"),
        ] {
            assert_eq!(
                scrub(&conninfo, input),
                expected,
                "{key_match:?} conninfo {input}"
            );
            assert_eq!(scrub(&conninfo, input), scrub(&unanchored, input));
        }
        assert_eq!(scrub(&conninfo, "?api_key=1"), "?api_key=1");

        let json = make(key_match, "._-", vec![Anchor::Json], true);
        for (input, expected) in [
            (r#"{"api_key": "1"}"#, r#"{"api_key": "***"}"#),
            ("{'api_key': '1'}", "{'api_key': '***'}"),
            (r#"\"api_key\": \"1\""#, r#"\"api_key\": \"***\""#),
            (r#"{"key": "1"}"#, r#"{"key": "***"}"#),
        ] {
            assert_eq!(scrub(&json, input), expected, "{key_match:?} json {input}");
            assert_eq!(scrub(&json, input), scrub(&unanchored, input));
        }
        for rejected in ["?api_key=1", r#"api_key": "1""#, r#""not api_key": "1""#] {
            assert_eq!(
                scrub(&json, rejected),
                rejected,
                "{key_match:?} json reject {rejected}"
            );
        }

        let header = make(key_match, "._-", vec![Anchor::Header], true);
        for (input, expected) in [
            ("x-api-key: 1", "x-api-key: ***"),
            ("Host: a\nx-api-key: 1", "Host: a\nx-api-key: ***"),
            ("  x-api-key: 1", "  x-api-key: ***"),
        ] {
            assert_eq!(
                scrub(&header, input),
                expected,
                "{key_match:?} header {input}"
            );
            assert_eq!(scrub(&header, input), scrub(&unanchored, input));
        }
        for rejected in ["?x-api-key=1", r#""x-api-key": "1""#] {
            assert_eq!(
                scrub(&header, rejected),
                rejected,
                "{key_match:?} header reject {rejected}"
            );
        }

        // Replacement geometry keeps Candidate.start at the matched key suffix.
        let drop_key = make(key_match, "._-", vec![Anchor::Query], false);
        let drop_unanchored = make(key_match, "._-", Vec::new(), false);
        assert_eq!(scrub(&drop_key, "?api_key=1"), "?api_***");
        assert_eq!(
            scrub(&drop_key, "?api_key=1"),
            scrub(&drop_unanchored, "?api_key=1")
        );
        assert_eq!(
            drop_key.find_spans("?api_key=1", true).expect("scan runs"),
            drop_unanchored
                .find_spans("?api_key=1", true)
                .expect("scan runs")
        );
    }

    // Non-separator prefix matches substring but not segment.
    let sub_query = make(KeyMatch::Substring, "._-", vec![Anchor::Query], true);
    let seg_query = make(KeyMatch::Segment, "._-", vec![Anchor::Query], true);
    assert_eq!(scrub(&sub_query, "?mykey=1"), "?mykey=***");
    assert_eq!(scrub(&seg_query, "?mykey=1"), "?mykey=1");

    // Exact matching remains unchanged: whole token only.
    let exact_query = make(KeyMatch::Exact, "._-", vec![Anchor::Query], true);
    let exact_json = make(KeyMatch::Exact, "._-", vec![Anchor::Json], true);
    assert_eq!(scrub(&exact_query, "?key=1"), "?key=***");
    assert_eq!(scrub(&exact_query, "?api_key=1"), "?api_key=1");
    assert_eq!(scrub(&exact_json, r#"{"key": "1"}"#), r#"{"key": "***"}"#);
    assert_eq!(
        scrub(&exact_json, r#"{"api_key": "1"}"#),
        r#"{"api_key": "1"}"#
    );

    // A custom `segment` separator joins the key path the anchor judges,
    // but `Exact` still sees only its own token.
    let seg_slash_query = make(KeyMatch::Segment, "/", vec![Anchor::Query], true);
    let seg_slash_json = make(KeyMatch::Segment, "/", vec![Anchor::Json], true);
    let seg_slash_header = make(KeyMatch::Segment, "/", vec![Anchor::Header], true);
    let seg_slash_unanchored = make(KeyMatch::Segment, "/", Vec::new(), true);
    for (redactor, input, expected) in [
        (&seg_slash_query, "?foo/key=1", "?foo/key=***"),
        (
            &seg_slash_json,
            r#"{"foo/key": "1"}"#,
            r#"{"foo/key": "***"}"#,
        ),
        (&seg_slash_header, "x/api/key: 1", "x/api/key: ***"),
    ] {
        assert_eq!(scrub(redactor, input), expected, "segment / {input}");
        assert_eq!(scrub(redactor, input), scrub(&seg_slash_unanchored, input));
    }
    assert_eq!(scrub(&seg_slash_query, "bar foo/key=1"), "bar foo/key=1");
    assert_eq!(
        scrub(&seg_slash_query, "https://host/api/key=1"),
        "https://host/api/key=1"
    );
    let exact_slash = make(KeyMatch::Exact, "/", vec![Anchor::Query], true);
    assert_eq!(scrub(&exact_slash, "?foo/key=1"), "?foo/key=1");

    // The token walk is ASCII, so a non-ASCII prefix is outside the
    // anchor contract (`Boundary::excludes` documents the same scope):
    // the anchored rule leaves it alone, the unanchored one masks it.
    let json_anchored = make(KeyMatch::Segment, "._-", vec![Anchor::Json], true);
    let json_unanchored = make(KeyMatch::Segment, "._-", Vec::new(), true);
    assert_eq!(
        scrub(&json_anchored, r#"{"clé_api_key": "1"}"#),
        r#"{"clé_api_key": "1"}"#
    );
    assert_eq!(
        scrub(&json_unanchored, r#"{"clé_api_key": "1"}"#),
        r#"{"clé_api_key": "***"}"#
    );
}

#[test]
fn kv_substring_matches_prefix_middle_and_suffix_stems() {
    let make =
        |keys: Vec<&str>, anchors: Vec<Anchor>, case_insensitive: bool, preserve_key: bool| {
            compile(vec![rule(
                "kv",
                RuleSpecKind::Kv {
                    keys: keys.into_iter().map(str::to_owned).collect(),
                    key_match: KeyMatch::Substring,
                    separators: "._-".to_owned(),
                    anchors,
                    allow_spaces: true,
                    split_camel_case: false,
                    separator_equivalence: false,
                    case_fold: KeyCaseFold::Ascii,
                    quote_modes: vec![
                        QuoteMode::Single,
                        QuoteMode::Double,
                        QuoteMode::JsonEscaped,
                        QuoteMode::Unquoted,
                    ],
                    case_insensitive,
                    preserve_key,
                },
            )])
        };

    let conninfo = make(
        vec!["auth", "password", "key"],
        vec![Anchor::Conninfo, Anchor::Query],
        true,
        true,
    );
    for (input, expected) in [
        ("auth_foo=SuperSecretPw", "auth_foo=***"),
        ("password_hash=SuperSecretPw", "password_hash=***"),
        ("my_auth_bar=SuperSecretPw", "my_auth_bar=***"),
        ("?keyspace=SuperSecretPw&ok=1", "?keyspace=***&ok=1"),
        (
            "host=db PASSWORD_HASH='s3 cr3t'",
            "host=db PASSWORD_HASH='***'",
        ),
        ("user_auth=SuperSecretPw", "user_auth=***"),
    ] {
        assert_eq!(scrub(&conninfo, input), expected, "{input}");
    }
    // A sensitive word in an earlier token must not taint a later unrelated key.
    assert_eq!(
        scrub(&conninfo, "auth foo=SuperSecretPw"),
        "auth foo=SuperSecretPw"
    );
    assert_eq!(
        scrub(&conninfo, "password other_field=SuperSecretPw"),
        "password other_field=SuperSecretPw"
    );

    let json = make(vec!["key", "auth"], vec![Anchor::Json], true, true);
    assert_eq!(
        scrub(&json, r#"{"keyspace": "SuperSecretPw"}"#),
        r#"{"keyspace": "***"}"#
    );
    assert_eq!(
        scrub(&json, r#"{"my_auth_id": "SuperSecretPw"}"#),
        r#"{"my_auth_id": "***"}"#
    );
    assert_eq!(
        scrub(&json, r#"\"keyspace\": \"SuperSecretPw\""#),
        r#"\"keyspace\": \"***\""#
    );
    assert_eq!(
        scrub(&json, r#"{"not keyspace": "SuperSecretPw"}"#),
        r#"{"not keyspace": "SuperSecretPw"}"#
    );

    let header = make(vec!["auth"], vec![Anchor::Header], true, true);
    assert_eq!(
        scrub(&header, "X-Auth-User: SuperSecretPw"),
        "X-Auth-User: ***"
    );
    assert_eq!(
        scrub(&header, "Host: a\nAuth-Meta: SuperSecretPw"),
        "Host: a\nAuth-Meta: ***"
    );

    // Replacement geometry with preserve_key=false and Drop starts at the
    // earliest-longest matched substring inside the enclosing key token.
    let drop_key = make(vec!["key", "api_key"], vec![Anchor::Query], true, false);
    assert_eq!(scrub(&drop_key, "?keyspace=1"), "?***");
    assert_eq!(scrub(&drop_key, "?my_keyspace=1"), "?my_***");
    assert_eq!(scrub(&drop_key, "?my_api_key_v2=1"), "?my_***");

    let mut drop_spec = kv_lookup_spec(
        vec!["abc".to_owned(), "abcd".to_owned()],
        KeyMatch::Substring,
        true,
    );
    drop_spec.replace = Some(Replace::Drop);
    let drop_redactor = compile(vec![drop_spec]);
    assert_eq!(scrub(&drop_redactor, "xabcdy=1"), "x");
    assert_eq!(scrub(&drop_redactor, "xabcy=1"), "x");

    // Case sensitivity is honoured.
    let sensitive = make(vec!["Auth"], vec![Anchor::Conninfo], false, true);
    assert_eq!(scrub(&sensitive, "auth_foo=1"), "auth_foo=1");
    assert_eq!(scrub(&sensitive, "Auth_foo=1"), "Auth_foo=***");

    // Non-ASCII configured keys match at any offset inside their token,
    // while ASCII-only rules keep ASCII-scoped anchors.
    let unicode = make(vec!["clé"], vec![Anchor::Json, Anchor::Query], true, true);
    assert_eq!(
        scrub(&unicode, r#"{"clé_hash": "1"}"#),
        r#"{"clé_hash": "***"}"#
    );
    assert_eq!(scrub(&unicode, "?my_clé_hash=1"), "?my_clé_hash=***");
    assert_eq!(scrub(&unicode, "?CLÉ_hash=1"), "?CLÉ_hash=1");
    assert_eq!(
        scrub(&json, r#"{"clé_keyspace": "1"}"#),
        r#"{"clé_keyspace": "1"}"#
    );

    // Allowlists and validators target the inner value on prefix/mid matches.
    let mut filtered = rule(
        "kv",
        RuleSpecKind::Kv {
            keys: vec!["password".to_owned()],
            key_match: KeyMatch::Substring,
            separators: "._-".to_owned(),
            anchors: vec![Anchor::Query],
            allow_spaces: false,
            quote_modes: vec![QuoteMode::Double, QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    filtered.allow_exact = vec!["public1".to_owned()];
    filtered.validator = Some(Validator::HasDigit);
    let filtered = compile(vec![filtered]);
    assert_eq!(
        scrub(
            &filtered,
            "?password_hash=public1&password_salt=nodigits&password_v2=secret9"
        ),
        "?password_hash=public1&password_salt=nodigits&password_v2=***"
    );

    // Adversarial long key + delimiter flood stays strictly linear.
    let long_key = format!(
        "?{}password{}={}",
        "a".repeat(20_000),
        "b".repeat(20_000),
        "secret"
    );
    let expected = format!("?{}password{}=***", "a".repeat(20_000), "b".repeat(20_000));
    assert_eq!(scrub(&conninfo, &long_key), expected);
}

#[test]
fn kv_key_matching_options_are_the_key_matchers_own() {
    // The default fold is ASCII, so a Unicode case equivalent is simply a
    // different key...
    let ascii = compile(vec![kv_rule("password", &["password"])]);
    assert_eq!(scrub(&ascii, "password=secret"), "password=***");
    assert_eq!(scrub(&ascii, "PASSWORD=secret"), "PASSWORD=***");
    assert_eq!(scrub(&ascii, "paſsword=secret"), "paſsword=secret");

    // ...while `case_fold: Unicode` asks the shared engine for the same
    // simple folding `CompiledKeyMatcher` applies.
    let unicode = compile(vec![kv_key_options(
        &["password"],
        false,
        false,
        KeyCaseFold::Unicode,
    )]);
    assert_eq!(scrub(&unicode, "paſsword=secret"), "paſsword=***");
    assert_eq!(scrub(&unicode, "PASSWORD=secret"), "PASSWORD=***");
    assert_eq!(scrub(&unicode, "passwörd=secret"), "passwörd=secret");

    // The two segmentations compose exactly as they do on the standalone
    // matcher: a camelCase suffix and every separator spelling resolve to
    // one registered key.
    let composed = compile(vec![kv_key_options(
        &["api_key"],
        true,
        true,
        KeyCaseFold::Ascii,
    )]);
    for text in [
        "userApiKey=1",
        "x-api-key=1",
        "x.api.key=1",
        "x_api_key=1",
        "x-apiKey=1",
    ] {
        assert_eq!(scrub(&composed, text), text.replace("=1", "=***"), "{text}");
    }
    assert_eq!(scrub(&composed, "xapikey=1"), "xapikey=1");
    // A camelCase boundary may also start the key, which is what lets a
    // `segment` rule see `ApiKey` inside `userApiKey`.
    assert_eq!(scrub(&composed, "user_xApiKey=1"), "user_xApiKey=***");
}
