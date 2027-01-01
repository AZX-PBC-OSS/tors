//! Folded-redactor unit tests: folded detection and splicing, the folded
//! fire predicate and containment, folded validator and allowlist behaviour,
//! and multi-stage fold semantics. The scan-level folded tests live in the
//! sibling `folded_tests` module at the `redactor_impl` root, wired under
//! `#[cfg(test)]` with its NFKC cases gated by the `fold` feature.

use super::*;

// --- folded detection ---------------------------------------------------

#[test]
fn scrub_folded_detects_through_invisibles_and_splices_the_original() {
    // Cennan's two PAT skeleton shapes: `w-`/`wa-` + 32, and
    // `cn-` + 12 + `.` + 43.
    let mut short = prefix("cennan_pat", &["wa-", "w-"], 32);
    if let RuleSpecKind::Prefix { tail_charset, .. } = &mut short.kind {
        *tail_charset = Charset::TokenDot;
    }
    let mut minted = prefix("cennan_minted", &["cn-"], 56);
    if let RuleSpecKind::Prefix { tail_charset, .. } = &mut minted.kind {
        *tail_charset = Charset::TokenDot;
    }
    let redactor = compile(vec![short, minted]);
    let text = format!("w-\u{200b}{}", "a".repeat(32));
    let folded = redactor
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("runs");
    assert_eq!(folded, "***");
    let text = format!("cn-123456\u{2014}789012.{}", "b".repeat(43));
    let folded = redactor
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("runs");
    assert_eq!(folded, "***");
}

#[test]
fn scrub_folded_preserves_trailing_text_when_later_stage_folds_as_identity() {
    // Stage 0 redacts the only non-ASCII/invisible scalar in the text into
    // pure ASCII, so stage 1's fold is an identity (`origins == None`).
    // Stage 1 matching that replacement must not swallow trailing text to EOF.
    let mut stage0 = prefix("stage0", &["sk-"], 4);
    stage0.replace = Some(Replace::Literal("<STAGE0>".to_owned()));
    let mut stage1 = rule("stage1", literal_segments(&["<STAGE0>"]));
    stage1.stage = 1;
    stage1.replace = Some(Replace::Literal("<STAGE1>".to_owned()));
    let redactor = compile(vec![stage0, stage1]);

    let text = "lead sk-ab\u{200b}c12345 trailing text";
    for mode in [
        fold_impl::Mode::AsciiPrintable,
        fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
    ] {
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("runs");
        assert_eq!(out, "lead <STAGE1> trailing text", "{mode:?}");
    }
}

#[test]
#[cfg(feature = "fold")]
fn scrub_folded_unfolds_nfkc_candidates_onto_the_original() {
    // Fullwidth `ｓｋ－` is `sk-` only after NFKC; the ORIGINAL fullwidth
    // span is what gets redacted.
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let text = "ｓｋ\u{ff0d}abc12345";
    let folded = redactor
        .scrub_folded(
            text,
            fold_impl::Mode::NfkcInvisible,
            true,
            Some(text.chars().count() * 18),
        )
        .expect("runs");
    assert_eq!(folded, "***");
    // An NFKC mapping that turns a non-secret into a secret still gets
    // the original span, and a plain function call is untouched.
    assert_eq!(
        redactor
            .scrub_folded("nothing here", fold_impl::Mode::NfkcInvisible, true, None)
            .expect("runs"),
        "nothing here"
    );
}

// --- folded fire predicate ----------------------------------------------

#[test]
fn contains_folded_matches_scrub_folded_across_modes_and_stages() {
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::Drop);
    // Stage 0 never matches, so stage 1 must reach the SAME single fold.
    let mut later = prefix("later", &["ak-"], 4);
    later.stage = 1;
    later.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk, later]);

    let cases = [
        ("sk-abc12345", fold_impl::Mode::AsciiPrintable),
        ("sk-\u{200b}abc12345", fold_impl::Mode::AsciiPrintable),
        (
            "sk-\u{200b}abc12345",
            fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
        ),
        ("ak-\u{200b}abc12345", fold_impl::Mode::AsciiPrintable),
        (
            "ak-abc12345",
            fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
        ),
        ("nothing \u{200b}here", fold_impl::Mode::AsciiPrintable),
        ("sk-ab", fold_impl::Mode::AsciiPrintable),
        ("", fold_impl::Mode::AsciiPrintable),
    ];
    for (text, mode) in cases {
        assert_eq!(
            redactor
                .contains_folded(text, mode, false, None)
                .expect("runs"),
            dropping(&redactor, text, mode),
            "contains_folded disagrees with scrub_folded on {text:?} in {mode:?}"
        );
    }
    // The identity-fold lane answers exactly `contains`.
    for text in ["sk-abc12345", "ak-abc12345", "nothing here", "sk-ab"] {
        assert_eq!(
            redactor
                .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("runs"),
            redactor.contains(text).expect("no input cap"),
            "the identity fold did not delegate to contains for {text:?}"
        );
    }
}

#[test]
fn contains_folded_answers_the_fire_predicate_not_a_text_difference() {
    // The replacement reproduces the match, so `scrub_folded` returns the
    // input unchanged while the rule demonstrably fires.
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::Literal("sk-abc12345".to_owned()));
    let redactor = compile(vec![sk]);
    let text = "sk-abc12345";
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs"),
        text
    );
    assert!(
        redactor
            .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs")
    );
    assert!(redactor.contains(text).expect("no input cap"));
}

#[test]
#[cfg(feature = "fold")]
fn contains_folded_validates_the_folded_capture() {
    // Superscript digits fold to ASCII under NFKC. The validator reads
    // the folded capture, so the Luhn-valid run fires and the ORIGINAL
    // superscript span is what gets redacted.
    let mut card = rule(
        "card",
        RuleSpecKind::Segment {
            segments: vec![run(Charset::Digits, 16, Some(16))],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    card.validator = Some(Validator::Luhn);
    card.replace = Some(Replace::Drop);
    let redactor = compile(vec![card]);
    let superscript = format!("\u{2074}{}", "\u{b9}".repeat(15));
    assert_eq!(
        redactor
            .scrub_folded(&superscript, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        ""
    );
    assert!(
        redactor
            .contains_folded(&superscript, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );
    let spans = redactor
        .find_spans_folded(
            &superscript,
            fold_impl::Mode::NfkcInvisible,
            false,
            None,
            true,
        )
        .expect("runs");
    assert_eq!(geometry(&spans), vec![(0, superscript.chars().count())]);

    // The folded-invalid control: the same 16-digit shape with a wrong
    // check digit. The rule matches, the validator rejects the folded
    // bytes, so nothing fires.
    let invalid = format!("\u{2074}{}\u{b2}", "\u{b9}".repeat(14));
    assert_eq!(
        redactor
            .scrub_folded(&invalid, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        invalid
    );
    assert!(
        !redactor
            .contains_folded(&invalid, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );

    // Mode isolation: the table modes keep superscripts as non-ASCII
    // scalars, so the digit run never forms.
    for mode in [
        fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
        fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable),
        fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
    ] {
        assert!(
            !redactor
                .contains_folded(&superscript, mode, false, None)
                .expect("runs"),
            "{mode:?}"
        );
    }
}

/// The valid bytes with an invisible injected in the middle, so the raw
/// lane never matches and the folded lane does.
#[cfg(feature = "fold")]
fn split_by(value: &str, invisible: char) -> String {
    let mid = value.len() / 2;
    let mid = (0..=mid)
        .rev()
        .find(|index| value.is_char_boundary(*index))
        .expect("a char boundary");
    format!("{}{invisible}{}", &value[..mid], &value[mid..])
}

/// A Luhn card behind one prefix, capturing the tail.
#[cfg(feature = "fold")]
fn masked_card_prefix() -> RuleSpec {
    let mut card = rule(
        "card",
        RuleSpecKind::Prefix {
            prefixes: vec!["ACM-".to_owned()],
            min_tail: 16,
            max_tail: None,
            maximal: true,
            tail_charset: Charset::Digits,
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    card.validator = Some(Validator::Luhn);
    card.replace = Some(Replace::MaskCapture("***".to_owned()));
    card
}

#[cfg(feature = "fold")]
fn assert_folded_only_match(redactor: &CompiledRedactor, text: &str) {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    assert_eq!(scrub(redactor, text), text, "the raw lane must not match");
    assert!(
        dropping(redactor, text, mode),
        "the folded lane must fire on {text:?}"
    );
    assert!(
        redactor
            .contains_folded(text, mode, false, None)
            .expect("runs"),
        "contains_folded must fire on {text:?}"
    );
    let whole = (0, text.chars().count());
    let resolved = redactor
        .find_spans_folded(text, mode, false, None, true)
        .expect("runs");
    assert_eq!(geometry(&resolved), vec![whole], "resolved report");
    let unresolved = redactor
        .find_spans_folded(text, mode, false, None, false)
        .expect("runs");
    assert_eq!(geometry(&unresolved), vec![whole], "unresolved report");
}

#[test]
#[cfg(feature = "fold")]
fn folded_lane_validators_match_a_card_split_by_invisibles() {
    let redactor = compile(vec![masked_card_prefix()]);
    // A card split by three internal zero-width spaces, one with an
    // adjacent deletion gap right after the prefix, and another split
    // in three places.
    for text in [
        "ACM-4012\u{200b}8888\u{200b}8888\u{200b}1881",
        "ACM-\u{200b}4012888888881881",
        "ACM-4111\u{200b}8888\u{200b}8888\u{200b}1881",
    ] {
        assert_folded_only_match(&redactor, text);
    }
    // `mask_capture` keeps the frame and masks the whole original tail,
    // including a deletion gap adjacent to the frame.
    for text in [
        "ACM-4012\u{200b}8888\u{200b}8888\u{200b}1881",
        "ACM-\u{200b}4012888888881881",
    ] {
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                .expect("runs"),
            "ACM-***",
            "{text:?}"
        );
    }
}

/// One Luhn rule of each custom kind whose capture is `value`, paired
/// with the text that hides the first half from the raw lane.
#[cfg(feature = "fold")]
fn luhn_rule_for_kind(kind: &str, value: &str) -> (RuleSpec, String) {
    let split = split_by(value, '\u{200b}');
    match kind {
        "prefix" => {
            let mut rule = rule(
                "card",
                RuleSpecKind::Prefix {
                    prefixes: vec!["ACM-".to_owned()],
                    min_tail: 16,
                    max_tail: None,
                    maximal: true,
                    tail_charset: Charset::Digits,
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                    escape_carveouts: false,
                },
            );
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            (rule, format!("ACM-{split}"))
        }
        "segment" => {
            let mut rule = rule(
                "card",
                RuleSpecKind::Segment {
                    segments: vec![run(Charset::Digits, 16, Some(16))],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            );
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            (rule, split)
        }
        "context" => {
            let mut rule = context("card", &["card"], vec![run(Charset::Digits, 16, Some(16))]);
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            (rule, format!("card:{split}"))
        }
        "delimited" => {
            let mut rule = rule(
                "card",
                RuleSpecKind::Segment {
                    segments: vec![delimited(
                        b'-',
                        Charset::Digits,
                        4,
                        Some(4),
                        4,
                        Some(4),
                        false,
                    )],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            );
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            // Four hyphen-separated groups of four digits, with the
            // invisible inside the last group.
            let (head, tail) = value[12..].split_at(2);
            let invisible = '\u{200b}';
            (
                rule,
                format!(
                    "{}-{}-{}-{head}{invisible}{tail}",
                    &value[0..4],
                    &value[4..8],
                    &value[8..12]
                ),
            )
        }
        _ => {
            let mut rule = rule(
                "card",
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
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            (rule, format!("password={split}"))
        }
    }
}

#[test]
#[cfg(feature = "fold")]
fn folded_lane_validators_read_the_folded_capture_for_every_rule_kind() {
    for kind in ["prefix", "segment", "delimited", "context", "kv"] {
        let (rule, text) = luhn_rule_for_kind(kind, "4111888888881881");
        let redactor = compile(vec![rule]);
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        assert_eq!(scrub(&redactor, &text), text, "{kind}: the raw lane");
        assert!(dropping(&redactor, &text, mode), "{kind}: the folded lane");
        assert!(
            redactor
                .contains_folded(&text, mode, false, None)
                .expect("runs"),
            "{kind}: contains_folded"
        );
        let whole = (0, text.chars().count());
        let spans = redactor
            .find_spans_folded(&text, mode, false, None, true)
            .expect("runs");
        assert_eq!(geometry(&spans), vec![whole], "{kind}: resolved report");

        let (rejecting_rule, rejected_text) = luhn_rule_for_kind(kind, "4111888888881882");
        let rejected = compile(vec![rejecting_rule]);
        assert_eq!(
            rejected
                .scrub_folded(&rejected_text, mode, false, None)
                .expect("runs"),
            rejected_text,
            "{kind}: a folded-invalid capture must not fire"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn folded_lane_validators_read_the_folded_capture_for_every_validator() {
    for (validator, valid, invalid) in [
        (Validator::Luhn, "4111888888881881", "4111888888881882"),
        (
            Validator::IbanMod97,
            "GB82WEST12345698765432",
            "GB82WEST12345698765433",
        ),
        (Validator::Ipv4, "192.168.0.1", "256.0.0.1"),
        (Validator::UsSsn, "123-45-6789", "666-45-6789"),
        (Validator::UsAbaRouting, "021000021", "021000022"),
        (Validator::UsNpiLuhn, "1234567893", "1234567890"),
        (Validator::HasDigit, "ab1d", "abxd"),
        (
            Validator::GeoCoordinates,
            "37.7749,-122.4194",
            "95.1234,10.1234",
        ),
        (Validator::CalendarDate, "02/29/2024", "02/29/2023"),
    ] {
        assert!(
            validator.validate(valid),
            "{validator:?} rejects its sample"
        );
        assert!(
            !validator.validate(invalid),
            "{validator:?} accepts its rejected sample"
        );

        let mut hull = rule("v", literal_segments(&[valid]));
        hull.validator = Some(validator);
        hull.replace = Some(Replace::Drop);
        let redactor = compile(vec![hull]);
        let text = split_by(valid, '\u{200b}');
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        assert_eq!(scrub(&redactor, &text), text, "{validator:?}: raw lane");
        assert!(
            dropping(&redactor, &text, mode),
            "{validator:?}: folded lane"
        );
        assert!(
            redactor
                .contains_folded(&text, mode, false, None)
                .expect("runs"),
            "{validator:?}: contains_folded"
        );

        let mut rejected_hull = rule("v", literal_segments(&[invalid]));
        rejected_hull.validator = Some(validator);
        rejected_hull.replace = Some(Replace::Drop);
        let rejected = compile(vec![rejected_hull]);
        let text = split_by(invalid, '\u{200b}');
        assert_eq!(
            rejected
                .scrub_folded(&text, mode, false, None)
                .expect("runs"),
            text,
            "{validator:?}: a folded-invalid capture must not fire"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn a_folded_lane_validator_fires_exactly_when_the_mode_removes_the_split() {
    let valid = "4111888888881881";
    let mut hull = rule("v", literal_segments(&[valid]));
    hull.validator = Some(Validator::Luhn);
    hull.replace = Some(Replace::Drop);
    let redactor = compile(vec![hull]);
    // U+2063 is Default Ignorable but outside the minimal set, so the
    // seven modes disagree on whether the literal appears.
    let text = split_by(valid, '\u{2063}');
    for mode in fold_modes() {
        let folded = fold_impl::fold_with_offsets(&text, mode, false, None, false)
            .expect("folds")
            .text
            .into_owned();
        let fires = folded.contains(valid);
        assert_eq!(
            dropping(&redactor, &text, mode),
            fires,
            "{mode:?} must fire exactly when its fold removes U+2063"
        );
        assert_eq!(
            redactor
                .contains_folded(&text, mode, false, None)
                .expect("runs"),
            fires,
            "{mode:?} predicate"
        );
    }
    // The mode-isolation pin on the two ends of that split.
    assert!(!dropping(
        &redactor,
        &text,
        fold_impl::Mode::Strip(fold_impl::StripMode::Minimal)
    ));
    assert!(dropping(
        &redactor,
        &text,
        fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable)
    ));
}

#[test]
fn folded_lanes_do_not_share_validator_memoization() {
    // The raw and folded lanes hold different bytes at the same offsets.
    // One scan answering both would replay the folded verdict for the raw
    // capture and report a raw span that no rule validated.
    let mut sk = rule(
        "sk",
        RuleSpecKind::Prefix {
            prefixes: vec!["sk-".to_owned()],
            min_tail: 1,
            max_tail: Some(5),
            maximal: true,
            tail_charset: Charset::NonWsDelim,
            case_insensitive: false,
            left: Boundary::Token,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    sk.validator = Some(Validator::HasDigit);
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);
    // Raw tail bytes 3..8 are `a\u{200b}a` (no digit); the folded tail is
    // `aa111` (a digit). Only the folded survivor is reported.
    let text = "sk-a\u{200b}a111";
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Minimal);
    let spans = redactor
        .find_spans_folded(text, mode, false, None, false)
        .expect("runs");
    assert_eq!(geometry(&spans), vec![(0, text.chars().count())]);
}

#[test]
#[cfg(feature = "fold")]
fn nfkc_folded_lanes_do_not_share_validator_memoization() {
    let mut sk = rule(
        "sk",
        RuleSpecKind::Prefix {
            prefixes: vec!["ACM-".to_owned()],
            min_tail: 1,
            max_tail: Some(16),
            maximal: true,
            tail_charset: Charset::NonWsDelim,
            case_insensitive: false,
            left: Boundary::Token,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    sk.validator = Some(Validator::HasDigit);
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);
    // The raw capture is four fullwidth digits and `abcd` (no ASCII
    // digit); the folded capture holds `1234`. Only the folded span is
    // reported, and it covers the whole original tail.
    let text = "ACM-\u{ff11}\u{ff12}\u{ff13}\u{ff14}abcdefghijkl";
    let spans = redactor
        .find_spans_folded(text, fold_impl::Mode::NfkcInvisible, false, None, false)
        .expect("runs");
    assert_eq!(geometry(&spans), vec![(0, text.chars().count())]);
}

#[test]
#[cfg(feature = "fold")]
fn an_allowlisted_region_outranks_a_nested_valid_card() {
    // The allowlist runs on the mapped original text and before the
    // validator, so an exempt outer value spends its region and the
    // valid card nested inside it is never reported.
    let mut card = luhn_kv_card(vec![QuoteMode::Unquoted], vec!["vault:".to_owned()]);
    card.replace = Some(Replace::MaskCapture("***".to_owned()));
    let exempt = compile(vec![card]);
    // A zero-width space hides the key from the raw lane and a fullwidth
    // `=` hides the nested pair from it too, so only the folded lane sees
    // either pair.
    let text = "pass\u{200b}word=vault:password\u{ff1d}378282246310005";
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    assert!(!exempt.contains(text).expect("runs"));
    assert_eq!(
        exempt.scrub_folded(text, mode, false, None).expect("runs"),
        text
    );
    assert!(
        !exempt
            .contains_folded(text, mode, false, None)
            .expect("runs")
    );
    assert!(
        exempt
            .find_spans_folded(text, mode, false, None, false)
            .expect("runs")
            .is_empty()
    );

    // Removing the allowlist reveals the nested card.
    let mut revealed = luhn_kv_card(vec![QuoteMode::Unquoted], Vec::new());
    revealed.replace = Some(Replace::MaskCapture("***".to_owned()));
    let revealed = compile(vec![revealed]);
    assert!(
        revealed
            .contains_folded(text, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        revealed
            .scrub_folded(text, mode, false, None)
            .expect("runs"),
        "pass\u{200b}word=vault:password\u{ff1d}***"
    );
}

#[test]
#[cfg(feature = "fold")]
fn a_folded_allowlist_lookalike_is_not_exempted() {
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.allow_exact = vec!["sk-abc12345".to_owned()];
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);
    // The folded text spells the exempt value; the original span does not,
    // so the exemption must not apply (fail closed).
    let text = "ｓｋ－abc12345";
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        ""
    );
    assert!(
        redactor
            .contains_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );

    // An allowance for the actual original span still survives the fold.
    let mut exempt = prefix("sk", &["sk-"], 4);
    exempt.allow_exact = vec![text.to_owned()];
    exempt.replace = Some(Replace::Drop);
    let exempt = compile(vec![exempt]);
    assert_eq!(
        exempt
            .scrub_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        text
    );
    assert!(
        !exempt
            .contains_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );
}

#[test]
#[cfg(feature = "fold")]
fn a_builtin_folded_allowlist_judges_original_text_and_rejects_lookalikes() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let mut pii = rule(
        "pii",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("pii:default").expect("known preset"),
        },
    );
    pii.allow_exact = vec!["a@b.co".to_owned()];
    let redactor = compile(vec![pii]);

    // Folded lookalike spells the exempt ASCII email after dropping the
    // zero-width space, but the original span does not match the allowlist.
    let lookalike = "mail a\u{200b}@b.co";
    assert!(
        redactor
            .contains_folded(lookalike, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(lookalike, mode, false, None)
            .expect("runs"),
        "mail ***"
    );

    // Original-spelling exemption still holds under a mutated fold when an
    // earlier invisible shifts folded byte offsets.
    let shifted_exempt = "note\u{200b}: a@b.co";
    assert!(
        !redactor
            .contains_folded(shifted_exempt, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(shifted_exempt, mode, false, None)
            .expect("runs"),
        shifted_exempt
    );

    // Exempt original spelling stays intact while a folded lookalike in
    // the same mutated input is redacted.
    let mixed = "note\u{200b}: a@b.co and c\u{200b}@d.co";
    assert!(
        redactor
            .contains_folded(mixed, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(mixed, mode, false, None)
            .expect("runs"),
        "note\u{200b}: a@b.co and ***"
    );

    // Allowlisting the exact original lookalike spelling exempts it across
    // both contains_folded and scrub_folded.
    let mut exempt_lookalike = rule(
        "pii",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("pii:default").expect("known preset"),
        },
    );
    exempt_lookalike.allow_exact = vec!["a\u{200b}@b.co".to_owned()];
    let exempt_lookalike = compile(vec![exempt_lookalike]);
    assert!(
        !exempt_lookalike
            .contains_folded(lookalike, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        exempt_lookalike
            .scrub_folded(lookalike, mode, false, None)
            .expect("runs"),
        lookalike
    );
}

#[test]
#[cfg(feature = "fold")]
fn a_folded_rejection_never_hides_a_raw_survivor() {
    // The raw lane accepts the 16 ASCII digits; the folded lane sees the
    // trailing fullwidth digit as a 17th digit, so Luhn rejects there.
    // The union must still redact the raw span.
    let redactor = compile(vec![masked_card_prefix()]);
    let text = "ACM-4111888888881881\u{ff11}";
    assert!(redactor.contains(text).expect("runs"));
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        "ACM-***\u{ff11}"
    );
    assert!(
        redactor
            .contains_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );
}

#[test]
#[cfg(feature = "fold")]
fn a_stage_splice_is_refolded_for_a_later_validator() {
    // Stage 0 writes an invisible-split card; stage 1 refolds that output
    // and validates the rejoined capture. A cached or unrefolded scan
    // would leave the card in clear.
    let mut seed = rule("seed", literal_segments(&["key"]));
    seed.replace = Some(Replace::Literal("ACM-\u{200b}4111888888881881".to_owned()));
    let mut card = masked_card_prefix();
    card.stage = 1;
    let redactor = compile(vec![seed, card]);
    assert_eq!(
        redactor
            .scrub_folded("key", fold_impl::Mode::NfkcDefaultIgnorable, false, None)
            .expect("runs"),
        "ACM-***"
    );
}

#[test]
fn folded_lane_containment_uses_mapped_original_coordinates() {
    let modes: &[fold_impl::Mode] = &[
        fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
        #[cfg(feature = "fold")]
        fold_impl::Mode::NfkcDefaultIgnorable,
    ];

    let digit_x = rule(
        "digit_x",
        RuleSpecKind::Segment {
            segments: vec![
                run(Charset::Digits, 1, None),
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
    let redactor = compile(vec![digit_x]);
    let text = "4111\u{200b}1111x";

    for &mode in modes {
        // The folded lane yields one outer span covering the whole input;
        // later starting offsets inside that folded match share the same
        // mapped end and must be suppressed instead of inflating into 9
        // spans. The raw lane independently matches the trailing ASCII run.
        let unresolved = redactor
            .find_spans_folded(text, mode, false, None, false)
            .expect("runs");
        assert_eq!(
            geometry(&unresolved),
            vec![(0, 10), (5, 10)],
            "unresolved geometry for {mode:?}"
        );
        assert_eq!(
            redactor
                .scrub_folded(text, mode, false, None)
                .expect("runs"),
            "***",
            "scrub_folded union for {mode:?}"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn an_allowlist_free_mutated_fold_is_not_the_identity() {
    // No allowlist means the fire predicate folds without offsets. A
    // mutated fold still owns the second lane, and the validator reads
    // the folded capture.
    let redactor = compile(vec![masked_card_prefix()]);
    let text = "ACM-4111\u{200b}888888881881";
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
            .expect("runs"),
        "ACM-***"
    );
    assert!(
        redactor
            .contains_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
            .expect("runs")
    );
}

#[test]
fn contains_folded_enforces_the_fold_arguments() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let tight = redactor
        .contains_folded(
            "sk-abc12345",
            fold_impl::Mode::AsciiPrintable,
            false,
            Some(4),
        )
        .expect_err("max_chars refuses");
    assert!(tight.message().contains("max_chars"), "{}", tight.message());
    let fullstop = redactor
        .contains_folded("x", fold_impl::Mode::AsciiPrintable, true, None)
        .expect_err("fold_fullstop refuses");
    assert!(
        fullstop.message().contains("fold_fullstop"),
        "{}",
        fullstop.message()
    );
}

#[test]
#[cfg(feature = "fold")]
fn contains_folded_nfkc_renderless_reveals_renderless_and_turkish_evasions() {
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);
    for text in [
        "sk-\u{3164}abc12345",
        "sk-ab\u{130}cdef",
        "sk-ab\u{131}cdef",
    ] {
        for mode in [
            fold_impl::Mode::NfkcInvisible,
            fold_impl::Mode::NfkcRenderless,
        ] {
            assert_eq!(
                redactor
                    .contains_folded(text, mode, true, None)
                    .expect("runs"),
                dropping(&redactor, text, mode),
                "contains_folded disagrees with scrub_folded on {text:?} in {mode:?}"
            );
        }
        assert!(
            !redactor
                .contains_folded(text, fold_impl::Mode::NfkcInvisible, true, None)
                .expect("runs"),
            "nfkc_invisible must not see through {text:?}"
        );
        assert!(
            redactor
                .contains_folded(text, fold_impl::Mode::NfkcRenderless, true, None)
                .expect("runs"),
            "nfkc_renderless must see through {text:?}"
        );
    }
    // Fullwidth `ｓｋ－` is `sk-` only after NFKC.
    let fullwidth = "ｓｋ\u{ff0d}abc12345";
    assert!(
        redactor
            .contains_folded(fullwidth, fold_impl::Mode::NfkcInvisible, true, None)
            .expect("runs")
    );
}

#[test]
fn folded_scan_is_monotonic_over_raw_scan_across_boundary_dropping_modes() {
    let jwt_redactor = compile(vec![rule(
        "jwt_tokens",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Log(LogRule::JwtTokens),
        },
    )]);
    let aws_redactor = compile(vec![rule(
        "aws_access_key",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Secret(SecretRules::AWS_ACCESS_KEY),
        },
    )]);
    let gh_redactor = compile(vec![rule(
        "github_token",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Secret(SecretRules::GITHUB_TOKEN),
        },
    )]);
    let mut luhn_card = rule(
        "card",
        RuleSpecKind::Segment {
            segments: vec![run(Charset::Digits, 16, Some(16))],
            case_insensitive: false,
            left: Boundary::Word,
            right: Boundary::Word,
        },
    );
    luhn_card.validator = Some(Validator::Luhn);
    let luhn_redactor = compile(vec![luhn_card]);

    let jwt = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.{}", "A".repeat(43));
    let gh = format!("ghp_{}", "a".repeat(36));

    let cases: Vec<(&CompiledRedactor, String, &str)> = vec![
        (&jwt_redactor, format!("x\t{jwt}"), "x\t***"),
        (
            &aws_redactor,
            "label\nAKIAIOSFODNN7EXAMPLE".to_owned(),
            "label\n***",
        ),
        (&gh_redactor, format!("foo\u{00a0}{gh}"), "foo\u{00a0}***"),
        (&jwt_redactor, format!("user\r\n{jwt}"), "user\r\n***"),
        (&jwt_redactor, format!("x\u{200b}{jwt}"), "x\u{200b}***"),
        (&jwt_redactor, format!("™{jwt}"), "™***"),
        (&luhn_redactor, "\t4111111111111111".to_owned(), "\t***"),
    ];

    for (redactor, text, expected_raw) in &cases {
        assert!(
            redactor.contains(text).expect("no input cap"),
            "raw contains failed on {text:?}"
        );
        assert_eq!(scrub(redactor, text), *expected_raw);
        for mode in fold_modes() {
            assert!(
                redactor
                    .contains_folded(text, mode, false, None)
                    .expect("runs"),
                "contains_folded missed raw match on {text:?} in {mode:?}"
            );
            let scrubbed = redactor
                .scrub_folded(text, mode, false, None)
                .expect("runs");
            assert_ne!(
                scrubbed,
                text.as_str(),
                "scrub_folded left secret intact on {text:?} in {mode:?}"
            );
        }
    }
}

#[test]
fn a_fold_revealed_match_never_hides_a_raw_one() {
    // One string, two secrets from the same rule: the dropped tab starts
    // the first `sk-` run inside a longer token in the folded lane (so
    // that lane misses it), and the dropped zero-width space is what the
    // second one needs the fold for (so the raw lane misses that one).
    // Neither lane sees both, so stopping after the folded lane found
    // something would leak the first secret.
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let text = "x\tsk-abc12345 sk-\u{200b}def67890";
    assert_eq!(scrub(&redactor, text), "x\t*** sk-\u{200b}def67890");
    for mode in fold_modes() {
        assert_eq!(
            redactor
                .scrub_folded(text, mode, false, None)
                .expect("runs"),
            "x\t*** ***",
            "a lane's own hit hid the other lane's match in {mode:?}"
        );
    }
    // Each lane also needs its own containment cursor in the unresolved
    // report: the folded lane's later hit must not contain away the raw
    // lane's earlier one.
    let spans = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
        .expect("folded scan runs");
    assert_eq!(geometry(&spans), vec![(2, 13), (14, 26)]);
    // The same union where the fold is what reveals the second secret: the
    // renderless mode drops the tab that split it, and the raw lane keeps
    // the first secret that the same drop glued to `x`.
    assert_eq!(
        redactor
            .scrub_folded(
                "x\tsk-abc12345 sk-\tabc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                false,
                None
            )
            .expect("runs"),
        "x\t*** ***"
    );
}

#[test]
fn a_fold_dropped_separator_stays_inside_the_replaced_capture() {
    // Both lanes match the same frame, but the folded capture starts at
    // the dropped zero-width space and the raw capture after it. `beats`
    // breaks exact `(span, rule)` ties by capture length desc, so the
    // wider capture wins fail-closed instead of leaking `\u{200b}`.
    let tie = rule(
        "token_value",
        RuleSpecKind::Context {
            phrases: vec!["token".to_owned()],
            value_segments: vec![run(Charset::Token, 1, None)],
            sep_chars: " \u{200b}".to_owned(),
            max_sep_bytes: 4,
            case_insensitive: true,
            left: Boundary::Word,
            right: Boundary::Word,
            target: RedactTarget::Value,
        },
    );
    let redactor = compile(vec![tie]);
    let text = "token \u{200b}secret1234";
    assert_eq!(scrub(&redactor, text), "token \u{200b}***");
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs"),
        "token ***"
    );
}

#[cfg(feature = "fold")]
#[test]
fn wider_raw_capture_wins_when_nfkc_folds_a_leading_value_scalar_into_a_separator() {
    // Under NFKC, a leading value character that folds into a separator
    // narrows the folded lane's capture while both lanes match the exact
    // same outer `(start, end, rule)`. `beats` picks the wider capture
    // fail-closed, so `scrub_folded` never leaks bytes that `scrub` hid.
    let context_rule = rule(
        "password_ctx",
        RuleSpecKind::Context {
            phrases: vec!["password".to_owned()],
            value_segments: vec![run(Charset::NonWsDelim, 1, None)],
            sep_chars: " :=".to_owned(),
            max_sep_bytes: 4,
            case_insensitive: true,
            left: Boundary::Word,
            right: Boundary::Word,
            target: RedactTarget::Value,
        },
    );
    let ctx_redactor = compile(vec![context_rule]);
    let fullwidth = "password: \u{ff1d}secret123";
    assert_eq!(scrub(&ctx_redactor, fullwidth), "password: ***");
    assert_eq!(
        ctx_redactor
            .scrub_folded(fullwidth, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        "password: ***"
    );

    let kv_rule = rule(
        "password_kv",
        RuleSpecKind::Kv {
            keys: vec!["password".to_owned()],
            key_match: KeyMatch::Exact,
            separators: "=".to_owned(),
            anchors: Vec::new(),
            allow_spaces: true,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    let kv_redactor = compile(vec![kv_rule]);
    let nbsp = "password=\u{00a0}secret123";
    assert_eq!(scrub(&kv_redactor, nbsp), "password=***");
    assert_eq!(
        kv_redactor
            .scrub_folded(nbsp, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        "password=***"
    );
}

#[test]
fn one_span_is_charged_once_and_a_second_distinct_span_refuses() {
    // The trailing invisible scalar makes the fold non-identity; the raw
    // lane's and the folded lane's spans overlap into ONE resolved span
    // (the folded one grows over the dropped scalar), so `max_spans=1` fits.
    let redactor = CompiledRedactor::compile(vec![prefix("sk", &["sk-"], 4)], None, Some(1))
        .expect("specs compile");
    assert_eq!(
        redactor
            .scrub_folded(
                "sk-abc12345\u{200b}",
                fold_impl::Mode::AsciiPrintable,
                false,
                None
            )
            .expect("one span fits the budget"),
        "***"
    );
    // A raw-only secret and a fold-only one are two spans: the budget
    // refuses rather than silently dropping the one the union exposed.
    let error = redactor
        .scrub_folded(
            "sk-abc12345 sk-\u{200b}def67890",
            fold_impl::Mode::AsciiPrintable,
            false,
            None,
        )
        .expect_err("two spans exceed the budget");
    assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
}
