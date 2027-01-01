use super::*;

// --- replacements -------------------------------------------------------

#[test]
fn token_digests_are_pinned_for_every_salt_spelling() {
    let rule_for = |name: &str| {
        rule(
            name,
            RuleSpecKind::Prefix {
                prefixes: vec!["secret".to_owned()],
                min_tail: 6,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::Token,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        )
    };
    let with = |salt: Option<&str>| {
        let mut spec = rule_for("token");
        spec.replace = Some(Replace::Token(Some("tok".to_owned())));
        CompiledRedactor::compile(vec![spec], salt.map(str::to_owned), None).expect("compiles")
    };
    assert_eq!(scrub(&with(None), "secret1234567890"), "tok~a53aa2d1d971");
    assert_eq!(
        scrub(&with(Some("")), "secret1234567890"),
        "tok~23f4d99f562b"
    );
    assert_eq!(
        scrub(&with(Some("custom")), "secret1234567890"),
        "tok~571dab0e0062"
    );
    let mut bare = rule_for("token");
    bare.replace = Some(Replace::Token(None));
    let bare = CompiledRedactor::compile(vec![bare], None, None).expect("compiles");
    assert_eq!(scrub(&bare, "secret1234567890"), "~a53aa2d1d971");
}

#[test]
fn template_replaces_label_and_rule() {
    let mut spec = prefix("sk", &["sk-"], 4);
    spec.label = Some("api key".to_owned());
    spec.replace = Some(Replace::Template("[{label}/{rule}]".to_owned()));
    let redactor = compile(vec![spec]);
    assert_eq!(scrub(&redactor, "sk-abc12345"), "[api key/sk]");
}

#[test]
fn mask_capture_preserves_the_frame_on_every_kind() {
    // prefix: the tail is captured.
    let mut prefix_rule = prefix("sk", &["sk-"], 4);
    prefix_rule.replace = Some(Replace::MaskCapture("***".to_owned()));
    let redactor = compile(vec![prefix_rule]);
    assert_eq!(scrub(&redactor, "sk-abc12345"), "sk-***");

    // context: the value is captured, the phrase survives.
    let mut bearer = context("bearer", &["bearer"], vec![run(Charset::Token, 6, None)]);
    bearer.replace = Some(Replace::MaskCapture("***".to_owned()));
    let redactor = compile(vec![bearer]);
    assert_eq!(scrub(&redactor, "Bearer secret1234567890"), "Bearer ***");

    // kv: the value is captured, key and delimiter survive.
    let mut password = kv_rule("password", &["password"]);
    password.replace = Some(Replace::MaskCapture("***".to_owned()));
    let redactor = compile(vec![password]);
    assert_eq!(scrub(&redactor, "?password=hunter2"), "?password=***");

    // segment: the marked segment is captured.
    let mut marked = rule(
        "card",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "card:".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                Seg::Run {
                    charset: Charset::Digits,
                    min: 4,
                    max: Some(4),
                    maximal: false,
                    capture: true,
                },
            ],
            case_insensitive: false,
            left: Boundary::Word,
            right: Boundary::Word,
        },
    );
    marked.replace = Some(Replace::MaskCapture("#".to_owned()));
    let redactor = compile(vec![marked]);
    // The capture sub-span is replaced by the mask once; the frame is
    // preserved verbatim.
    assert_eq!(scrub(&redactor, "card:1234"), "card:#");
}

#[test]
fn a_validator_checks_the_captured_sub_span() {
    // The frame ("id:XXXX") is not a Luhn number; the captured value is.
    let mut spec = rule(
        "card",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "id:".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                Seg::Run {
                    charset: Charset::Digits,
                    min: 16,
                    max: Some(16),
                    maximal: false,
                    capture: true,
                },
            ],
            case_insensitive: false,
            left: Boundary::Word,
            right: Boundary::Word,
        },
    );
    spec.validator = Some(Validator::Luhn);
    spec.replace = Some(Replace::Literal("***".to_owned()));
    let redactor = compile(vec![spec]);
    assert_eq!(scrub(&redactor, "id:4111111111111111"), "***");
    assert_eq!(
        scrub(&redactor, "id:4111111111111112"),
        "id:4111111111111112"
    );
}

#[test]
fn escape_carveouts_admit_a_marker_behind_an_escape() {
    let mut plain = prefix("sk", &["sk-"], 4);
    plain.kind = match plain.kind {
        RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            left,
            right,
            ..
        } => RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            left,
            right,
            escape_carveouts: false,
        },
        other => other,
    };
    assert_eq!(
        scrub(&compile(vec![plain]), "x%2Fsk-abc12345"),
        "x%2Fsk-abc12345"
    );
    let mut carved = prefix("sk", &["sk-"], 4);
    carved.kind = match carved.kind {
        RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            left,
            right,
            ..
        } => RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            left,
            right,
            escape_carveouts: true,
        },
        other => other,
    };
    assert_eq!(scrub(&compile(vec![carved]), "x%2Fsk-abc12345"), "x%2F***");
}

#[test]
fn a_capped_maximal_run_still_stops_at_its_cap() {
    let rule = rule(
        "run",
        RuleSpecKind::Segment {
            segments: vec![Seg::Run {
                charset: Charset::Digits,
                min: 1,
                max: Some(2),
                maximal: true,
                capture: false,
            }],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    let redactor = compile(vec![rule]);
    // The memo resolves the whole digit run (5 bytes) once; the cap
    // still bounds each match to two digits. Those capped matches
    // partially overlap, so fail-closed resolution emits their one union
    // rather than spending the first match and hiding the later tails.
    assert_eq!(scrub(&redactor, "12345"), "***");
}

#[test]
fn a_long_interior_run_stays_a_non_match() {
    // The shape a per-start re-walk would make quadratic: every `a`
    // start reaches the same long run and fails the same literal.
    // tests/test_redactor_adversarial.py's flood cell pins that shape's output, not
    // its cost: this module must stay off the wall clock (wasm builds
    // have no ambient source for it) and the redactor's Python cells
    // assert no timing, so benches/redactor.rs owns the cost side.
    let rule = rule(
        "field",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "a".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                Seg::Run {
                    charset: Charset::Token,
                    min: 1,
                    max: None,
                    maximal: true,
                    capture: false,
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
    let redactor = compile(vec![rule]);
    let text = format!("{}{}", "a".repeat(200_000), "b".repeat(200_000));
    assert_eq!(redactor.scrub(&text).expect("runs"), text);
}

#[test]
fn repeat_without_a_separator_concatenates_fixed_width_items() {
    let rule = rule(
        "groups",
        RuleSpecKind::Segment {
            segments: vec![Seg::Repeat {
                item: Box::new(Seg::Run {
                    charset: Charset::Digits,
                    min: 2,
                    max: Some(2),
                    maximal: false,
                    capture: false,
                }),
                min: 3,
                max: 3,
                sep: None,
                capture: false,
            }],
            case_insensitive: false,
            left: Boundary::Word,
            right: Boundary::Word,
        },
    );
    let redactor = compile(vec![rule]);
    assert_eq!(scrub(&redactor, "123456"), "***");
    assert_eq!(scrub(&redactor, "12345"), "12345");
}

#[test]
fn kv_drop_replaces_the_whole_pair_not_just_the_value() {
    // `preserve_key` is a literal/template/token rule: a Drop removes
    // the pair, never leaving `password=` behind.
    let mut spec = kv_rule("password", &["password"]);
    spec.replace = Some(Replace::Drop);
    let redactor = compile(vec![spec]);
    assert_eq!(scrub(&redactor, "?password=hunter2&x=1"), "?&x=1");
}
