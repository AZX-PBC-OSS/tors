use super::*;

// --- allowlists ---------------------------------------------------------

#[test]
fn an_allowlist_is_sorted_deduplicated_and_prefix_free() {
    // The stored lists are the scan's whole representation: sorted exact
    // entries, and prefixes with every longer spelling of an earlier one
    // dropped, so one binary search answers a candidate.
    let case_insensitive = AllowList::new(
        &["Beta".to_owned(), "alpha".to_owned(), "alpha".to_owned()],
        &[
            "ab".to_owned(),
            "abc".to_owned(),
            "abcd".to_owned(),
            "b".to_owned(),
            "ba".to_owned(),
        ],
        true,
    );
    assert_eq!(
        case_insensitive
            .exact
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>(),
        ["alpha", "beta"]
    );
    assert_eq!(
        case_insensitive
            .prefixes
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>(),
        ["ab", "b"]
    );
    // Folding reaches every spelling, and only the folded span decides.
    for (subject, exempt) in [
        ("ALPHA", true),
        ("beta", true),
        ("alph", false),
        ("AB", true),
        ("AbCdE", true),
        ("abc", true),
        ("bcd", true),
        ("ba", true),
        ("c", false),
        ("", false),
    ] {
        assert_eq!(case_insensitive.allows(subject), exempt, "{subject:?}");
    }

    // The same entries compared exactly: `ALPHA` is a different value.
    let sensitive = AllowList::new(&["Beta".to_owned()], &["ab".to_owned()], false);
    assert!(sensitive.allows("Beta"));
    assert!(!sensitive.allows("beta"));
    assert!(sensitive.allows("abc"));
    assert!(!sensitive.allows("AB"));

    // Exact matches win over prefix matches when both apply.
    assert_eq!(case_insensitive.match_kind("beta"), AllowMatch::Exact);
    assert_eq!(case_insensitive.match_kind("BETA"), AllowMatch::Exact);
    assert_eq!(case_insensitive.match_kind("bcd"), AllowMatch::Prefix);
    assert_eq!(case_insensitive.match_kind("c"), AllowMatch::None);
    let overlap = AllowList::new(
        &["public-a, private-b".to_owned()],
        &["public-".to_owned()],
        false,
    );
    assert_eq!(overlap.match_kind("public-a, private-b"), AllowMatch::Exact);
    assert_eq!(overlap.match_kind("public-a"), AllowMatch::Prefix);
    assert_eq!(overlap.match_kind("private-b"), AllowMatch::None);

    assert!(AllowList::new(&[], &[], false).is_empty());
}

#[test]
fn every_rule_kind_applies_an_allowlist_to_its_own_matches() {
    // One exemption per kind, each read on that kind's own candidate: the
    // whole match for `builtin`, `prefix`, `segment`, and `context`, and
    // the captured value for `kv`.
    let mut builtin = rule(
        "bearer",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Log(LogRule::BareBearer),
        },
    );
    builtin.allow_prefixes = vec!["trusted-token-".to_owned()];
    let mut token = prefix("sk", &["sk-"], 4);
    token.allow_exact = vec!["sk-public".to_owned()];
    let mut segment = rule(
        "code",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "id-".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                run(Charset::Token, 4, None),
            ],
            case_insensitive: false,
            left: Boundary::Word,
            right: Boundary::Word,
        },
    );
    segment.allow_exact = vec!["id-public".to_owned()];
    let mut context = rule(
        "ctx",
        RuleSpecKind::Context {
            phrases: vec!["k".to_owned()],
            value_segments: vec![run(Charset::NonWsDelim, 1, None)],
            sep_chars: ":".to_owned(),
            max_sep_bytes: 1,
            case_insensitive: false,
            left: Boundary::Word,
            right: Boundary::Word,
            target: RedactTarget::Value,
        },
    );
    context.allow_prefixes = vec!["k:k".to_owned()];
    let mut secret = rule(
        "kv",
        RuleSpecKind::Kv {
            keys: vec!["password".to_owned()],
            key_match: KeyMatch::Exact,
            separators: "._-".to_owned(),
            anchors: Vec::new(),
            allow_spaces: false,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    secret.allow_exact = vec!["hunter2".to_owned()];
    let redactor = compile(vec![builtin, token, segment, context, secret]);

    let bearer = "Bearer trusted-token-1234567890";
    assert_eq!(scrub(&redactor, bearer), bearer);
    assert_eq!(
        scrub(&redactor, "Bearer other-token-1234567890"),
        "Bearer ***"
    );
    assert_eq!(scrub(&redactor, "sk-public sk-private"), "sk-public ***");
    assert_eq!(scrub(&redactor, "id-public id-secret"), "id-public ***");
    // An exempt outer context candidate skips only that candidate so a
    // nested candidate still redacts, while a non-exempt outer match
    // redacts normally.
    assert_eq!(scrub(&redactor, "k:k:x"), "k:k:***");
    assert_eq!(scrub(&redactor, "k:k k:secret"), "k:k k:***");
    assert_eq!(
        scrub(&redactor, "password=hunter2&password=other"),
        "password=hunter2&password=***"
    );
}

#[test]
fn an_allowlist_folds_ascii_case_only() {
    let mut token = prefix("sk", &["sk-"], 4);
    token.allow_prefixes = vec!["SK-PUB".to_owned()];
    token.allow_case_insensitive = true;
    let folded = compile(vec![token]);
    assert_eq!(scrub(&folded, "sk-public"), "sk-public");
    assert_eq!(scrub(&folded, "sk-private"), "***");

    // A non-ASCII case pair is a different value: ASCII folding is a
    // byte-level map, never a Unicode one.
    let mut accented = rule(
        "kv",
        RuleSpecKind::Kv {
            keys: vec!["password".to_owned()],
            key_match: KeyMatch::Exact,
            separators: "._-".to_owned(),
            anchors: Vec::new(),
            allow_spaces: false,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    accented.allow_exact = vec!["VÉ".to_owned()];
    accented.allow_case_insensitive = true;
    let accented = compile(vec![accented]);
    assert_eq!(scrub(&accented, "password=VÉ"), "password=VÉ");
    assert_eq!(scrub(&accented, "password=vé"), "password=***");
}

// --- the security ordering ---------------------------------------------

#[test]
fn an_allowlisted_high_priority_candidate_cannot_hide_a_secret() {
    let mut high = prefix("outer", &["aa-"], 4);
    high.priority = 10;
    high.allow_prefixes = vec!["aa-AAAA".to_owned()];
    high.replace = Some(Replace::Literal("[outer]".to_owned()));
    let mut low = prefix("inner", &["secret"], 5);
    low.priority = 0;
    low.kind = match low.kind {
        RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            right,
            escape_carveouts,
            ..
        } => RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            left: Boundary::Word,
            right,
            escape_carveouts,
        },
        other => other,
    };
    let redactor = compile(vec![high, low]);
    assert_eq!(scrub(&redactor, "aa-AAAA-secret12345"), "aa-AAAA-***");
}

#[test]
fn a_validator_rejected_high_priority_candidate_cannot_hide_a_secret() {
    let mut high = prefix("outer", &["abcdefgh-"], 4);
    high.priority = 10;
    high.validator = Some(Validator::Luhn);
    high.replace = Some(Replace::Literal("[outer]".to_owned()));
    let mut low = prefix("inner", &["secret"], 3);
    low.priority = 0;
    low.kind = match low.kind {
        RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            right,
            escape_carveouts,
            ..
        } => RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            left: Boundary::Word,
            right,
            escape_carveouts,
        },
        other => other,
    };
    let redactor = compile(vec![high, low]);
    assert_eq!(scrub(&redactor, "abcdefgh-secret123"), "abcdefgh-***");
}

#[test]
fn a_rejected_high_priority_candidate_neither_merges_nor_suppresses() {
    let mut outer = rule("outer", literal_segments(&["abcd1fghij"]));
    outer.priority = 10;
    outer.validator = Some(Validator::Luhn);
    outer.replace = Some(Replace::Literal("<A>".to_owned()));
    // The outer candidate fails its own validator, so it is not a
    // candidate at resolution time: the inner span fires alone and the
    // union never includes the rejected bytes.
    let inner = rule("inner", literal_segments(&["fghijklmno"]));
    let rejected = compile(vec![outer, inner]);
    assert_eq!(scrub(&rejected, "abcd1fghijklmno!"), "abcd1***!");
    // The same pair with a validator that passes merges into [0..15).
    let mut outer = rule("outer", literal_segments(&["abcd1fghij"]));
    outer.priority = 10;
    outer.validator = Some(Validator::HasDigit);
    outer.replace = Some(Replace::Literal("<A>".to_owned()));
    let accepted = compile(vec![
        outer,
        rule("inner", literal_segments(&["fghijklmno"])),
    ]);
    assert_eq!(scrub(&accepted, "abcd1fghijklmno!"), "<A>!");
}

#[test]
fn a_segment_rejected_by_its_validator_does_not_spend_its_span() {
    // The same-rule face of the rule-mapping contract: a segment match
    // the validator refuses is not the number, so an overlapping match
    // starting inside it must still be enumerated. Consuming the
    // rejected span here would leave the input unchanged — the silent
    // under-redaction this test pins against.
    let mut card = rule(
        "card",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Run {
                    charset: Charset::Digits,
                    min: 1,
                    max: None,
                    maximal: true,
                    capture: true,
                },
                Seg::Literal {
                    value: "x".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
            ],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    card.validator = Some(Validator::Luhn);
    let redactor = compile(vec![card]);
    // The 16-digit match is Luhn-invalid; the 15-digit match one byte
    // in passes, so a span survives and the output is not the input.
    assert!(!Validator::Luhn.validate("1378282246310005"));
    assert!(Validator::Luhn.validate("378282246310005"));
    let spans = redactor
        .find_spans("1378282246310005x", false)
        .expect("scan runs");
    let geometry: Vec<(usize, usize)> = spans.iter().map(|span| (span.start, span.end)).collect();
    assert_eq!(geometry, vec![(1, 17)]);
    assert_ne!(scrub(&redactor, "1378282246310005x"), "1378282246310005x");
    // Valid suffix matches wholly contained in the first survivor are
    // redundant, so the unresolved report still contains one span rather
    // than the whole suffix family.
    let spans = redactor
        .find_spans("378282246310005x", false)
        .expect("scan runs");
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].start, 0);
}

#[test]
fn an_allowlisted_segment_region_exempts_what_is_nested_in_it() {
    // The allowlist is a REGION declaration, not a per-candidate
    // verdict: `/v1/...` is an API path the operator exempted, so a
    // shorter match inside that path is not re-examined (the Warden
    // staged-path rule's contract). The validator lane above is the
    // opposite case and resumes.
    let mut exempt = rule(
        "fs_path",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "/".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                Seg::Delimited {
                    delim: b'/',
                    charset: Charset::PathSeg,
                    min_parts: 1,
                    max_parts: None,
                    min_part_len: 1,
                    max_part_len: None,
                    trailing_delim: false,
                    capture: false,
                },
            ],
            case_insensitive: false,
            left: Boundary::Exclude(custom(":/")),
            right: Boundary::None,
        },
    );
    exempt.allow_prefixes = vec!["/v1/".to_owned()];
    let redactor = compile(vec![exempt]);
    assert_eq!(scrub(&redactor, "host/v1/file.py"), "host/v1/file.py");
    assert_eq!(scrub(&redactor, "host/var/file.py"), "host***");
    // The folded lane applies the exemption to the ORIGINAL text and
    // still spends the region instead of redacting a nested path.
    assert_eq!(
        redactor
            .scrub_folded(
                "host/v1/sub/ｆile.py",
                fold_impl::Mode::AsciiPrintable,
                false,
                None,
            )
            .expect("folded scan runs"),
        "host/v1/sub/ｆile.py"
    );
    assert_eq!(
        redactor
            .scrub_folded(
                "host/var/ｆile.py",
                fold_impl::Mode::AsciiPrintable,
                false,
                None,
            )
            .expect("folded scan runs"),
        "host***"
    );
    // The exemption is per lane: a folded `Skip` never suppresses a match
    // the raw lane found, so a fold that fuses an exempt path with a live
    // one cannot exempt the live one. Dropping the line break must
    // redact `/var/secret`, not exempt both paths through one region.
    assert_eq!(
        redactor
            .scrub_folded(
                "/v1/ok\n/var/secret",
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                false,
                None,
            )
            .expect("folded scan runs"),
        "/v1/ok\n***"
    );
    // The unresolved report keeps the raw lane's live match even though
    // the folded lane exempts the fused region.
    let spans = redactor
        .find_spans_folded(
            "/v1/ok\n/var/secret",
            fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
            false,
            None,
            false,
        )
        .expect("folded scan runs");
    assert_eq!(geometry(&spans), vec![(7, 18)]);
    assert_eq!(spans[0].rule, "fs_path");
    #[cfg(feature = "fold")]
    assert_eq!(
        redactor
            .scrub_folded(
                "/v1/ok\n/var/secret",
                fold_impl::Mode::NfkcRenderless,
                false,
                None,
            )
            .expect("folded scan runs"),
        "/v1/ok\n***"
    );
    // The same narrowing where the fold reunites a path the raw text
    // splits: the raw `/v1` fragment is redacted rather than exempted by
    // the folded region that starts with it.
    assert_eq!(
        redactor
            .scrub_folded(
                "host/v1/ｆile.py",
                fold_impl::Mode::AsciiPrintable,
                false,
                None,
            )
            .expect("folded scan runs"),
        "host***/ｆile.py"
    );
}

#[test]
fn a_kv_match_rejected_by_its_validator_does_not_spend_its_value() {
    // The `kv` face of the rule-mapping contract. An unquoted value
    // runs past `:`/`=`, so a rejected pair CONTAINS the delimiters of
    // the pairs nested inside it; spending its value would leave the
    // valid card number in the output, unreported.
    let redactor = compile(vec![luhn_kv_card(vec![QuoteMode::Unquoted], Vec::new())]);
    let text = "password=x:password=378282246310005";
    assert!(!Validator::Luhn.validate("x:password=378282246310005"));
    assert!(Validator::Luhn.validate("378282246310005"));
    let spans = redactor.find_spans(text, false).expect("scan runs");
    let geometry: Vec<(usize, usize)> = spans.iter().map(|span| (span.start, span.end)).collect();
    assert_eq!(geometry, vec![(11, 35)]);
    assert_eq!(scrub(&redactor, text), "password=x:password=***");
    assert!(redactor.contains(text).expect("no input cap"));

    // A quoted rejected value nests the same way: the unquoted pair
    // inside it is a candidate of the same rule and survives.
    let quoted = compile(vec![luhn_kv_card(
        vec![QuoteMode::Single, QuoteMode::Unquoted],
        Vec::new(),
    )]);
    let text = "password='1=password=378282246310005'";
    assert_eq!(scrub(&quoted, text), "password='1=password=***'");
}

#[test]
fn an_allowlisted_kv_pair_still_spends_its_value() {
    // The other side of the same decision: an exempt pair is the
    // operator declaring the region safe, so what is nested in it is
    // not re-examined — the `fs_path` lane's contract, in the `kv` arm.
    // The allowlist reads the unquoted value, so the exempt prefix is the
    // value's own `x:` rather than the full `password=x:` pair.
    let redactor = compile(vec![luhn_kv_card(
        vec![QuoteMode::Unquoted],
        vec!["x:".to_owned()],
    )]);
    let text = "password=x:password=378282246310005";
    assert_eq!(scrub(&redactor, text), text);
}

#[test]
fn a_full_span_kv_allowlist_does_not_exempt_the_unquoted_value() {
    // `allow_prefixes` targets the credential, not the `key=value` frame:
    // the old full-span entry does not exempt this pair, so a value
    // that merely starts with the key's own text is still redacted.
    let mut full_span = kv_rule("password", &["password"]);
    full_span.allow_prefixes = vec!["password=vault:".to_owned()];
    let redactor = compile(vec![full_span]);
    assert_eq!(scrub(&redactor, "password=vault:secret"), "password=***");

    let mut value_prefix = kv_rule("password", &["password"]);
    value_prefix.allow_prefixes = vec!["vault:".to_owned()];
    let redactor = compile(vec![value_prefix]);
    assert_eq!(
        scrub(&redactor, "password=vault:secret"),
        "password=vault:secret"
    );
}

fn every_quote_mode() -> Vec<QuoteMode> {
    vec![
        QuoteMode::Single,
        QuoteMode::Double,
        QuoteMode::JsonEscaped,
        QuoteMode::LibpqSingle,
        QuoteMode::Unquoted,
    ]
}

#[test]
fn kv_preserves_quote_framing_across_every_quote_mode() {
    let redactor = compile(vec![quoted_kv(every_quote_mode())]);
    assert_eq!(
        scrub(&redactor, r#"{"password": "secret"}"#),
        r#"{"password": "***"}"#
    );
    assert_eq!(
        scrub(&redactor, "{'password': 'secret'}"),
        "{'password': '***'}"
    );
    assert_eq!(
        scrub(&redactor, r#"\"password\": \"secret\""#),
        r#"\"password\": \"***\""#
    );
    assert_eq!(
        scrub(&redactor, r#"\'password\': \'secret\'"#),
        r#"\'password\': \'***\'"#
    );
    // `single` closes on the first half of a libpq doubled quote;
    // `libpq_single` consumes the whole value, and the longest wins.
    assert_eq!(scrub(&redactor, "pwd = 'my''pass'"), "pwd = '***'");
    assert_eq!(scrub(&redactor, "?token=abc"), "?token=***");

    // The reported span is the whole pair (closing quote included);
    // only the capture is inner.
    let spans = redactor
        .find_spans(r#"{"password": "secret"}"#, true)
        .expect("scan runs");
    assert_eq!(spans.len(), 1);
    assert_eq!((spans[0].start, spans[0].end), (2, 21));
}

#[test]
fn kv_leaves_empty_quoted_values_untouched() {
    let redactor = compile(vec![quoted_kv(every_quote_mode())]);
    for text in [
        r#"{"password": ""}"#,
        "{'password': ''}",
        r#"\"password\": \"\""#,
        r#"\'password\': \'\'"#,
        "pwd = ''",
        "?token=",
    ] {
        let out = redactor.scrub(text).expect("scan runs");
        assert!(matches!(out, Cow::Borrowed(_)), "{text:?} -> {out:?}");
        assert_eq!(out, text);
        assert!(!redactor.contains(text).expect("no input cap"));
        assert!(redactor.find_spans(text, false).expect("runs").is_empty());
    }
}

#[test]
fn kv_replacements_target_the_unquoted_value() {
    // preserve_key=False still replaces the whole `key=value` span,
    // which starts at the key (the key's opening quote is framing) and
    // ends past the value's closing quote.
    let mut whole = quoted_kv(vec![QuoteMode::Double]);
    if let RuleSpecKind::Kv { preserve_key, .. } = &mut whole.kind {
        *preserve_key = false;
    }
    let redactor = compile(vec![whole]);
    assert_eq!(scrub(&redactor, r#"{"password": "secret"}"#), "{\"***}");

    // mask_capture preserves the frame, quotes included.
    let mut masked = quoted_kv(vec![QuoteMode::Double]);
    masked.replace = Some(Replace::MaskCapture("###".to_owned()));
    let redactor = compile(vec![masked]);
    assert_eq!(
        scrub(&redactor, r#"{"password": "secret"}"#),
        "{\"password\": \"###\"}"
    );

    // A token digests the unquoted value, not the quotes around it.
    let mut token = quoted_kv(vec![QuoteMode::Double]);
    token.replace = Some(Replace::Token(None));
    let redactor = compile(vec![token]);
    let digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, "secret");
    assert_eq!(
        scrub(&redactor, r#"{"password": "secret"}"#),
        format!(r#"{{"password": "~{digest}"}}"#)
    );

    // A template replaces the value only, and a drop removes the pair.
    let mut templated = quoted_kv(vec![QuoteMode::Double]);
    templated.replace = Some(Replace::Template("[{rule}]".to_owned()));
    let redactor = compile(vec![templated]);
    assert_eq!(
        scrub(&redactor, r#"{"password": "secret"}"#),
        r#"{"password": "[secret]"}"#
    );

    let mut dropped = quoted_kv(vec![QuoteMode::Double]);
    dropped.replace = Some(Replace::Drop);
    let redactor = compile(vec![dropped]);
    assert_eq!(scrub(&redactor, r#"{"password": "secret"}"#), "{\"}");

    // A partial overlap that grows past the pair's own bounds falls back
    // to masking the whole union: the capture frame no longer describes
    // the secret once the union includes the tail.
    let mut overlapping = quoted_kv(vec![QuoteMode::Double]);
    overlapping.priority = 10;
    overlapping.replace = Some(Replace::MaskCapture("###".to_owned()));
    let mut tail = rule("tail", literal_segments(&["\"tail"]));
    tail.priority = 0;
    let redactor = compile(vec![overlapping, tail]);
    assert_eq!(scrub(&redactor, "password=\"secret\"tail"), "###");
}

#[test]
fn kv_validators_read_the_unquoted_value() {
    let mut luhn = quoted_kv(vec![QuoteMode::Double, QuoteMode::Single]);
    luhn.validator = Some(Validator::Luhn);
    let redactor = compile(vec![luhn]);
    assert_eq!(
        scrub(&redactor, r#"{"password": "378282246310005"}"#),
        r#"{"password": "***"}"#
    );
    let invalid = r#"{"password": "378282246310006"}"#;
    assert_eq!(scrub(&redactor, invalid), invalid);

    let mut digits = quoted_kv(vec![QuoteMode::Double]);
    digits.validator = Some(Validator::HasDigit);
    let redactor = compile(vec![digits]);
    assert_eq!(
        scrub(&redactor, r#"{"password": "abc123"}"#),
        r#"{"password": "***"}"#
    );
    assert_eq!(
        scrub(&redactor, r#"{"password": "abc"}"#),
        r#"{"password": "abc"}"#
    );

    let mut geo = quoted_kv(vec![QuoteMode::Double]);
    geo.validator = Some(Validator::GeoCoordinates);
    let redactor = compile(vec![geo]);
    assert_eq!(
        scrub(&redactor, r#"{"loc": "37.7749, -122.4194"}"#),
        r#"{"loc": "***"}"#
    );
    let near_miss = r#"{"loc": "95.1234, 10.1234"}"#;
    assert_eq!(scrub(&redactor, near_miss), near_miss);
}

#[test]
fn kv_allowlists_read_the_unquoted_value() {
    let mut exact = quoted_kv(vec![QuoteMode::Double]);
    exact.allow_exact = vec!["dummy".to_owned()];
    let redactor = compile(vec![exact]);
    assert_eq!(
        scrub(&redactor, r#"{"password": "dummy"}"#),
        r#"{"password": "dummy"}"#
    );
    assert_eq!(
        scrub(&redactor, r#"{"password": "dummy2"}"#),
        r#"{"password": "***"}"#
    );

    // A quoted spelling of the exempt value is not the exempt value.
    let mut quoted_exact = quoted_kv(vec![QuoteMode::Double]);
    quoted_exact.allow_exact = vec!["\"dummy\"".to_owned()];
    let redactor = compile(vec![quoted_exact]);
    assert_eq!(
        scrub(&redactor, r#"{"password": "dummy"}"#),
        r#"{"password": "***"}"#
    );

    // An exempt pair spends its whole span, so the nested `password=`
    // inside the exempt value is never re-examined (the unquoted mode is
    // enabled, so it would otherwise be its own candidate).
    let mut prefix = quoted_kv(vec![QuoteMode::Double, QuoteMode::Unquoted]);
    prefix.allow_prefixes = vec!["dummy".to_owned()];
    let redactor = compile(vec![prefix]);
    let nested = r#"{"password": "dummy:password=378282246310005"}"#;
    assert_eq!(scrub(&redactor, nested), nested);
}

#[test]
#[cfg(feature = "fold")]
fn folded_kv_quoted_capture_maps_back_to_the_original_quotes() {
    let redactor = compile(vec![quoted_kv(vec![QuoteMode::Single])]);
    let text = "password='sec\u{200b}ret'";
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scan runs"),
        "password='***'"
    );
}

#[test]
#[cfg(feature = "fold")]
fn folded_kv_match_rejected_by_its_validator_does_not_spend_its_value() {
    let redactor = compile(vec![luhn_kv_card(vec![QuoteMode::Unquoted], Vec::new())]);
    // The nested delimiter is a fullwidth `=` that only NFKC folds to
    // one, so the direct scan cannot see the nested pair at all.
    let text = "password=x:password＝378282246310005";
    assert_eq!(scrub(&redactor, text), text);
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::NfkcInvisible, true, None)
            .expect("folded scan runs"),
        "password=x:password＝***"
    );
    // The rejected outer candidate does not spend the folded value and
    // hide the valid nested candidate from the unresolved report.
    let spans = redactor
        .find_spans_folded(text, fold_impl::Mode::NfkcInvisible, true, None, false)
        .expect("folded scan runs");
    assert_eq!(geometry(&spans), vec![(11, 35)]);
    assert_eq!(spans[0].rule, "card");
}

#[test]
fn partial_overlaps_merge_into_a_fail_closed_union() {
    let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
    outer.priority = 10;
    outer.replace = Some(Replace::Literal("<A>".to_owned()));
    let mut inner = rule("inner", literal_segments(&["fghijklmno"]));
    inner.priority = 0;
    inner.replace = Some(Replace::Literal("<B>".to_owned()));
    let redactor = compile(vec![outer, inner]);
    assert_eq!(scrub(&redactor, "abcdefghijklmno!"), "<A>!");
    let report = redactor.scrub_report("abcdefghijklmno!").expect("runs");
    assert_eq!(report.counts, vec![("outer".to_owned(), 1)]);
    assert_eq!(report.spans.len(), 1);
    assert_eq!((report.spans[0].start, report.spans[0].end), (0, 15));
}

#[test]
fn an_expanded_mask_capture_masks_the_whole_union() {
    let mut outer = rule(
        "outer",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "abcdef".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                Seg::Run {
                    charset: Charset::Alpha,
                    min: 4,
                    max: Some(4),
                    maximal: false,
                    capture: true,
                },
            ],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    outer.priority = 10;
    outer.replace = Some(Replace::MaskCapture("<mask>".to_owned()));
    let mut inner = rule("inner", literal_segments(&["ghijklmno"]));
    inner.priority = 0;
    let redactor = compile(vec![outer, inner]);
    // fallback: the union grew past `outer`'s own bounds
    assert_eq!(scrub(&redactor, "abcdefghijklmno!"), "<mask>!");
    // unexpanded: the capture frame survives
    assert_eq!(scrub(&redactor, "abcdefghij!"), "abcdef<mask>!");
}
