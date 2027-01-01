use super::*;

// --- fail-closed specs --------------------------------------------------

#[test]
fn invalid_specs_fail_closed() {
    let mut masked_builtin = rule(
        "builtin",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Log(LogRule::UriUserinfo),
        },
    );
    masked_builtin.replace = Some(Replace::MaskCapture("***".to_owned()));
    assert!(refuses(vec![masked_builtin]).contains("mask_capture"));

    let mut validated_builtin = rule(
        "builtin",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Log(LogRule::JwtTokens),
        },
    );
    validated_builtin.validator = Some(Validator::HasDigit);
    assert!(refuses(vec![validated_builtin]).contains("validator"));

    let two_captures = rule(
        "two",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "a".to_owned(),
                    case_insensitive: false,
                    capture: true,
                },
                Seg::Literal {
                    value: "b".to_owned(),
                    case_insensitive: false,
                    capture: true,
                },
            ],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    assert!(refuses(vec![two_captures]).contains("capture"));

    let mut newline_sep = context("ctx", &["x"], vec![run(Charset::Token, 1, None)]);
    if let RuleSpecKind::Context { sep_chars, .. } = &mut newline_sep.kind {
        *sep_chars = " \n".to_owned();
    }
    assert!(refuses(vec![newline_sep]).contains("sep_chars"));

    let mut bad_template = prefix("sk", &["sk-"], 4);
    bad_template.replace = Some(Replace::Template("{nope}".to_owned()));
    assert!(refuses(vec![bad_template]).contains("placeholder"));

    let empty_prefix = rule(
        "empty",
        RuleSpecKind::Prefix {
            prefixes: vec![String::new()],
            min_tail: 1,
            max_tail: None,
            maximal: true,
            tail_charset: Charset::Token,
            case_insensitive: false,
            left: Boundary::Token,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    assert!(refuses(vec![empty_prefix]).contains("non-empty"));

    let mut too_many = Vec::new();
    for index in 0..=MAX_RULES {
        too_many.push(prefix(&format!("r{index}"), &["sk-"], 4));
    }
    assert!(refuses(too_many).contains("too many rules"));

    let mut unbounded = Vec::new();
    for index in 0..40 {
        let mut spec = prefix(&format!("r{index}"), &["sk-"], 4);
        spec.replace = Some(Replace::Literal("x".repeat(2048)));
        unbounded.push(spec);
    }
    assert!(refuses(unbounded).contains("budget"));

    let mut nested = Seg::Literal {
        value: "a".to_owned(),
        case_insensitive: false,
        capture: false,
    };
    for _ in 0..MAX_SEGMENTS {
        nested = Seg::Repeat {
            item: Box::new(nested),
            min: 1,
            max: 1,
            sep: None,
            capture: false,
        };
    }
    let nested = rule(
        "nested",
        RuleSpecKind::Segment {
            segments: vec![nested],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    assert!(refuses(vec![nested]).contains("including nested repeat items"));
}

#[test]
fn validators_are_the_closed_set_and_compute_their_checksums() {
    assert_eq!(Validator::NAMES.len(), 9);
    for name in Validator::NAMES {
        assert!(Validator::from_name(name).is_some(), "{name}");
    }
    assert!(Validator::from_name("regex").is_none());
    assert!(Validator::UsAbaRouting.validate("021000021"));
    assert!(!Validator::UsAbaRouting.validate("021000022"));
    assert!(Validator::UsNpiLuhn.validate("1234567893"));
    assert!(!Validator::UsNpiLuhn.validate("1234567890"));
    assert!(Validator::GeoCoordinates.validate("37.7749, -122.4194"));
    assert!(!Validator::GeoCoordinates.validate("95.1234, 10.1234"));
    assert!(Validator::CalendarDate.validate("02/29/2024"));
    assert!(!Validator::CalendarDate.validate("02/29/2023"));
    assert!(Validator::CalendarDate.validate("13/01/2024"));
    assert!(Validator::HasDigit.validate("abc1"));
    assert!(!Validator::HasDigit.validate("abc"));
    assert!(Validator::Luhn.validate("4111-1111-1111-1111"));
}

/// The pre-refactor NPI validator, kept as the parity oracle for the
/// allocation-free stack implementation.
fn reference_npi_luhn(candidate: &str) -> bool {
    if candidate.len() != 10 || candidate.bytes().any(|b| !b.is_ascii_digit()) {
        return false;
    }
    let mut prefixed = String::with_capacity(15);
    prefixed.push_str("80840");
    prefixed.push_str(candidate);
    pii_impl::luhn(&prefixed)
}

/// The pre-refactor calendar-date validator, kept as the parity oracle for
/// the allocation-free split iteration.
fn reference_calendar_date(candidate: &str) -> bool {
    if candidate.len() > 14 {
        return false;
    }
    let parts: Vec<&str> = candidate.split(['/', '-']).map(str::trim).collect();
    if parts.len() != 3 {
        return false;
    }
    let mut nums = [0u32; 3];
    for (slot, part) in nums.iter_mut().zip(&parts) {
        if part.is_empty() || part.len() > 4 || part.bytes().any(|b| !b.is_ascii_digit()) {
            return false;
        }
        let Ok(value) = part.parse::<u32>() else {
            return false;
        };
        *slot = value;
    }
    let [a, b, year] = nums;
    valid_ymd(year, b, a) || valid_ymd(year, a, b)
}

#[test]
fn npi_validator_matches_reference_across_lengths_and_non_digits() {
    let mut cases: Vec<String> = vec![
        String::new(),
        "1".to_owned(),
        "123456789".to_owned(),
        "12345678930".to_owned(),
        "1234567893".to_owned(),
        "1234567890".to_owned(),
        "123-45-6789".to_owned(),
        " 123456789".to_owned(),
        "123456789 ".to_owned(),
        "123456789a".to_owned(),
        "12345678\u{e9}9".to_owned(),
        "123456789\u{e9}".to_owned(),
        "\u{660}234567893".to_owned(),
    ];
    for length in 0..=12usize {
        cases.push("0".repeat(length));
        cases.push("9".repeat(length));
        cases.push(format!("{}3", "0".repeat(length)));
    }
    for seed in 0..2_000u64 {
        let digits = seed.wrapping_mul(2_654_435_761) % 10_000_000_000;
        cases.push(format!("{digits:010}"));
    }
    for candidate in &cases {
        assert_eq!(
            Validator::UsNpiLuhn.validate(candidate),
            reference_npi_luhn(candidate),
            "NPI parity for {candidate:?}"
        );
    }
}

#[test]
fn calendar_date_matches_reference_across_delimiters_whitespace_and_leap_years() {
    let cases = [
        "",
        "12",
        "1234",
        "1/2",
        "1/2/3",
        "12/31/2024",
        "31/12/2024",
        "12-31-2024",
        "31-12-2024",
        "2024-12-31",
        "2024/12/31",
        "2/29/2024",
        "2/29/2023",
        "29/2/2024",
        "29/2/1900",
        "29/2/2000",
        "02/29/2024",
        "02/29/2023",
        "13/01/2024",
        "31/04/2024",
        "30/04/2024",
        "00/01/2024",
        "01/00/2024",
        "01/01/0000",
        " 12 / 31 / 2024 ",
        "\t12/31/2024\n",
        "\u{a0}2/29/2024",
        "2/29/\u{2003}2024",
        "12/31/2024 ",
        " 12/31/2024",
        "12/31/2024/",
        "/12/31/2024",
        "1/2/3/4",
        "12/31",
        "12/31/20245",
        "12/31/202",
        "12.31.2024",
        "12,31,2024",
        "12_31_2024",
        "12/31/????",
        "12/31/\u{662}\u{660}\u{662}\u{664}",
        "12/31/202\u{e9}",
        "\u{e9}2/29/2024",
        "12/31/2024\u{e9}",
        "1/2/0001",
        "0001/01/01",
        "01/01/0001",
        "12/31/2024   ",
        "   12/31/2024",
        "  12/31/2024  ",
        "   12/31/2024  ",
    ];
    for candidate in cases {
        assert_eq!(
            Validator::CalendarDate.validate(candidate),
            reference_calendar_date(candidate),
            "calendar parity for {candidate:?}"
        );
    }
    let alphabet = ['0', '1', '2', '9', '/', '-', ' ', '\t', '\u{e9}'];
    let mut inputs = vec![String::new()];
    for _ in 0..4 {
        let mut next = Vec::new();
        for prefix in &inputs {
            for ch in alphabet {
                let mut candidate = prefix.clone();
                candidate.push(ch);
                next.push(candidate);
            }
        }
        inputs = next;
    }
    for candidate in &inputs {
        assert_eq!(
            Validator::CalendarDate.validate(candidate),
            reference_calendar_date(candidate),
            "short calendar parity for {candidate:?}"
        );
    }
}

#[test]
fn the_suffix_sweep_agrees_with_direct_validation_on_every_suffix() {
    // The sweep is what keeps a nested capture family linear, so it has
    // to answer exactly what `validate` would for every suffix of every
    // run — not just the ones a test happens to pick.
    let runs = [
        "",
        "a",
        "1",
        "sk-sk-sk-1",
        "4111111111111111",
        "4111-1111-1111-1111",
        "37.7749, -122.4194",
        "0,0",
        "abc,def",
        "12/31/2024",
        "021000021",
        "\u{FFFD}12",
    ];
    for validator in [Validator::HasDigit, Validator::GeoCoordinates] {
        for run in runs {
            if validator == Validator::GeoCoordinates && run.contains(',') {
                // A comma-bearing capture is answered one candidate at
                // a time — the pass cannot answer its suffixes — and
                // compile refuses the unbounded nestable combination,
                // so a comma-bearing family never reaches the sweep.
                assert!(!validator.sweeps(run), "{run:?}");
                continue;
            }
            assert!(validator.sweeps(run), "{run:?}");
            let mut verdicts = vec![false; run.len()];
            fill_suffix_verdicts(validator, run.as_bytes(), &mut verdicts);
            // Suffix starts are scalar boundaries; a byte inside a
            // multi-byte scalar is not a capture start at all.
            let mut start = 0;
            while start < run.len() {
                assert_eq!(
                    verdicts[start],
                    validator.validate(&run[start..]),
                    "{validator:?} suffix {start} of {run:?}"
                );
                start += run[start..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
}

#[test]
fn the_bounded_validators_refuse_a_long_candidate_without_walking_it() {
    // Both checks are reachable as a rule's validator over an
    // unbounded tail, so each has to answer a long candidate in O(1)
    // rather than scanning it first.
    let long_digits = "0".repeat(200_000);
    assert!(!Validator::UsAbaRouting.validate(&long_digits));
    assert!(!Validator::UsAbaRouting.validate(&format!("{long_digits}1")));
    assert!(!Validator::CalendarDate.validate(&long_digits));
    let long_date = format!("12/31/202{}", "4".repeat(100_000));
    assert!(!Validator::CalendarDate.validate(&long_date));
    // The checks still pass their own shapes.
    assert!(Validator::UsAbaRouting.validate("021000021"));
    assert!(Validator::CalendarDate.validate("12/31/2024"));
}

#[test]
fn a_geo_validator_refuses_a_capture_it_cannot_sweep() {
    // The geo verdict scans a comma-separated pair, so it is not
    // composable across one capture's suffixes: a nestable capture that
    // may be both unbounded and comma-bearing is refused, and every
    // shape that stays linear is accepted.
    let comma = Charset::from_chars("0123456789,").expect("custom charset");
    let comma_prefix = |max_tail: Option<usize>| {
        let mut spec = prefix("geo", &["a-"], 1);
        spec.validator = Some(Validator::GeoCoordinates);
        if let RuleSpecKind::Prefix {
            tail_charset,
            max_tail: bound,
            ..
        } = &mut spec.kind
        {
            *tail_charset = comma.clone();
            *bound = max_tail;
        }
        spec
    };
    assert!(refuses(vec![comma_prefix(None)]).contains("set max_tail"));
    // A bounded tail is a constant per candidate.
    compile(vec![comma_prefix(Some(24))]);

    // A comma-free (named) charset is answered by one suffix pass.
    let mut named = prefix("geo", &["a-"], 1);
    named.validator = Some(Validator::GeoCoordinates);
    compile(vec![named]);

    // A context value that may be long and carry a comma is refused;
    // bounding the runs keeps it.
    let comma_value = |max: Option<usize>| {
        let mut ctx = context(
            "geo",
            &["geo"],
            vec![Seg::Run {
                charset: comma.clone(),
                min: 1,
                max,
                maximal: true,
                capture: false,
            }],
        );
        ctx.validator = Some(Validator::GeoCoordinates);
        ctx
    };
    assert!(refuses(vec![comma_value(None)]).contains("give every run a max"));
    compile(vec![comma_value(Some(24))]);
    // A marked segment does not narrow a context rule's capture: the
    // validator still sees the whole value, so bounding only that
    // segment leaves the same unbounded comma-bearing capture.
    let mut captured = comma_value(None);
    if let RuleSpecKind::Context { value_segments, .. } = &mut captured.kind {
        if let Seg::Run { capture, max, .. } = &mut value_segments[0] {
            *capture = true;
            *max = Some(24);
        }
        value_segments.push(Seg::Run {
            charset: comma.clone(),
            min: 1,
            max: None,
            maximal: true,
            capture: false,
        });
    }
    assert!(refuses(vec![captured]).contains("give every run a max"));

    // A segment rule's capture is the last capture-marked segment (or
    // the whole match), and its candidates are no longer disjoint: a
    // validator-rejected match resumes one scalar in so it cannot hide
    // an overlapping match. That makes an unbounded comma-bearing
    // capture quadratic, so it is refused exactly like the two shapes
    // above; bounding the runs keeps the shape accepted.
    let comma_segment = |max: Option<usize>| {
        let mut segment = rule(
            "geo",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Run {
                        charset: Charset::Digits,
                        min: 1,
                        max,
                        maximal: true,
                        capture: false,
                    },
                    Seg::Literal {
                        value: ", ".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Run {
                        charset: Charset::Digits,
                        min: 1,
                        max,
                        maximal: true,
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        segment.validator = Some(Validator::GeoCoordinates);
        segment
    };
    assert!(refuses(vec![comma_segment(None)]).contains("give every run a max"));
    // The same rule with a bounded run is a constant per candidate.
    compile(vec![comma_segment(Some(24))]);
    // A capture-marked segment bounds what the validator reads: only the
    // marked run needs the bound, and an unbounded comma-free sibling is
    // still answered by one suffix pass.
    let mut marked = comma_segment(None);
    if let RuleSpecKind::Segment { segments, .. } = &mut marked.kind {
        segments[0] = Seg::Run {
            charset: Charset::Digits,
            min: 1,
            max: Some(24),
            maximal: true,
            capture: true,
        };
    }
    compile(vec![marked]);
}

#[test]
fn the_linear_order_ascending_and_stable_at_every_size_and_key_range() {
    // Every ordering the engine does goes through this one pass: a stable
    // ascending order, duplicates included, for the small inputs that take
    // the comparison path, the inputs just past it, and key ranges whose
    // wide digits are all zero (the radix passes must stop early there).
    let mut cases: Vec<Vec<usize>> = Vec::new();
    for len in [0, 1, 2, 3, 127, 128, 129, 256, 1_000] {
        cases.push((0..len).map(|index| index * 37 % 5).collect());
        cases.push((0..len).map(|index| index * 37 % 1_000).collect());
        cases.push((0..len).map(|index| index * 1_000_003).collect());
        cases.push((0..len).map(|index| usize::MAX - index).collect());
        cases.push(vec![7usize; len]);
    }
    for keys in cases {
        let order = order_by_key(&keys);
        let mut want: Vec<usize> = (0..keys.len()).collect();
        want.sort_by_key(|&index| keys[index]);
        assert_eq!(
            order,
            want,
            "keys of length {} in {:?}",
            keys.len(),
            &keys[..keys.len().min(8)]
        );
    }
    assert_eq!(order_by_key(&[]), Vec::<usize>::new());
    assert_eq!(order_by_key(&[5]), vec![0]);
}

#[test]
fn the_linear_order_skips_comparison_and_radix_work_it_cannot_need() {
    fn radix_passes(keys: &[usize]) -> usize {
        ORDER_RADIX_PASSES.with(|passes| {
            passes.set(0);
            let order = order_by_key(keys);
            let mut want: Vec<usize> = (0..keys.len()).collect();
            want.sort_by_key(|&index| keys[index]);
            assert_eq!(order, want);
            passes.get()
        })
    }

    assert_eq!(radix_passes(&vec![usize::MAX; ORDER_SORT_MAX_KEYS]), 0);
    assert_eq!(radix_passes(&vec![0; ORDER_SORT_MAX_KEYS + 1]), 0);
    assert_eq!(radix_passes(&vec![1; ORDER_SORT_MAX_KEYS + 1]), 1);
    let mut two_digits = vec![1; ORDER_SORT_MAX_KEYS + 1];
    two_digits[0] = 1 << ORDER_RADIX_BITS;
    assert_eq!(radix_passes(&two_digits), 2);
}

#[test]
fn staged_reporting_maps_spans_back_through_drops_and_growth() {
    // `OriginMap::splice` now walks its pieces with a forward cursor,
    // so a zero-length replacement (a drop) and a growing replacement
    // are the two shapes that have to keep the mapping exact.
    let mut dropped = prefix("marker", &["REDACT"], 1);
    dropped.replace = Some(Replace::Drop);
    dropped.kind = literal_segments(&["REDACT"]);
    let late = rule(
        "tail",
        RuleSpecKind::Segment {
            segments: vec![Seg::Literal {
                value: "zz".to_owned(),
                case_insensitive: false,
                capture: false,
            }],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    let mut late = late;
    late.stage = 1;
    let redactor = compile(vec![dropped, late]);
    let text = "x REDACT y zz";
    assert_eq!(scrub(&redactor, text), "x  y ***");
    let (_, spans) = redactor.raw_pipeline::<true>(text).expect("scan runs");
    // The stage-1 span is reported in INPUT coordinates (after the
    // stage-0 drop shifted it left).
    assert_eq!(
        spans
            .iter()
            .map(|span| (span.start, span.end, span.rule))
            .collect::<Vec<_>>(),
        vec![(2, 8, 0), (11, 13, 1)]
    );
}

#[test]
fn the_cursor_splice_matches_a_per_position_reference() {
    // `OriginMap::splice` replaced a per-position binary search with a
    // forward cursor. This walks several splices (a drop, growth,
    // shrinkage, and a no-op) and compares every position the cursor
    // version can answer with the reference mapping it replaced.
    fn reference(pieces: &[Piece], len: usize, pos: usize) -> usize {
        if pos >= len {
            return pieces.last().map_or(pos, |piece| piece.orig_end);
        }
        let index = pieces.partition_point(|piece| piece.cur_end <= pos);
        let piece = &pieces[index];
        if piece.verbatim {
            piece.orig_start + (pos - piece.cur_start)
        } else {
            // This reference answers map_pos: a start anywhere in a
            // replacement belongs to that replacement's source start.
            // map_end_pos deliberately differs inside the piece.
            piece.orig_start
        }
    }
    fn check(map: &OriginMap, len: usize) {
        // The pieces tile the current text exactly.
        let mut at = 0usize;
        for piece in &map.pieces {
            assert_eq!(piece.cur_start, at);
            assert!(piece.cur_end >= piece.cur_start);
            at = piece.cur_end;
        }
        assert_eq!(at, len);
        assert_eq!(map.len, len);
        let mut cursor = 0usize;
        for pos in 0..=len {
            assert_eq!(
                map.map_pos(&mut cursor, pos),
                reference(&map.pieces, len, pos),
                "pos {pos}"
            );
        }
    }
    let text = "abcdefghijklmnopqrstuvwxyz0123456789";
    let map = OriginMap::identity(text.len());
    check(&map, text.len());

    // [2, 5) drops (zero-length replacement), [10, 12) grows to 9.
    let spans = vec![
        Resolved {
            start: 2,
            end: 5,
            winner: Candidate {
                start: 2,
                end: 5,
                cap: None,
                rule: 0,
                strict_auth: false,
                auth_companion: false,
                api_key_owner: false,
                api_key_query_fallback: false,
                anchor_aware: false,
                quoted_container: false,
                lane: Lane::Raw,
                synthetic_obligation: false,
            },
            capture_covers_cluster: true,
        },
        Resolved {
            start: 10,
            end: 12,
            winner: Candidate {
                start: 10,
                end: 12,
                cap: None,
                rule: 1,
                strict_auth: false,
                auth_companion: false,
                api_key_owner: false,
                api_key_query_fallback: false,
                anchor_aware: false,
                quoted_container: false,
                lane: Lane::Raw,
                synthetic_obligation: false,
            },
            capture_covers_cluster: true,
        },
    ];
    let (mapped, next) = map.splice(&spans, &[0, 9]);
    assert_eq!(
        mapped
            .iter()
            .map(|span| (span.start, span.end))
            .collect::<Vec<_>>(),
        vec![(2, 5), (10, 12)]
    );
    check(&next, map.len - 3 - 2 + 9);
    // [0, 1) shrinks to 1 byte (unchanged length), [4, 6) drops.
    let spans = vec![
        Resolved {
            start: 0,
            end: 1,
            winner: Candidate {
                start: 0,
                end: 1,
                cap: None,
                rule: 0,
                strict_auth: false,
                auth_companion: false,
                api_key_owner: false,
                api_key_query_fallback: false,
                anchor_aware: false,
                quoted_container: false,
                lane: Lane::Raw,
                synthetic_obligation: false,
            },
            capture_covers_cluster: true,
        },
        Resolved {
            start: 4,
            end: 6,
            winner: Candidate {
                start: 4,
                end: 6,
                cap: None,
                rule: 0,
                strict_auth: false,
                auth_companion: false,
                api_key_owner: false,
                api_key_query_fallback: false,
                anchor_aware: false,
                quoted_container: false,
                lane: Lane::Raw,
                synthetic_obligation: false,
            },
            capture_covers_cluster: true,
        },
    ];
    let len = next.len;
    let (mapped, after) = next.splice(&spans, &[1, 0]);
    assert_eq!(mapped[0].start, 0);
    assert_eq!(mapped[1].start, reference(&next.pieces, len, 4));
    check(&after, len - 2);
}

#[test]
fn a_nested_validator_family_reports_every_surviving_start() {
    // Every `sk-` in the run shares the tail, so the family is the
    // sweep's shape: the leftmost candidate is the winner and the union
    // starts at the first marker, even when only an inner tail has the
    // digit the validator asks for.
    let mut spec = prefix("sk", &["sk-"], 1);
    spec.validator = Some(Validator::HasDigit);
    let redactor = compile(vec![spec]);
    assert_eq!(scrub(&redactor, "sk-sk-sk-1"), "***");
    // Without a digit anywhere, no candidate survives.
    assert_eq!(scrub(&redactor, "sk-sk-sk-"), "sk-sk-sk-");
    // A valid inner tail is enough: the union still starts leftmost.
    assert_eq!(scrub(&redactor, "sk-sk-9"), "***");
}

#[cfg(feature = "fold")]
pub(super) fn builtin_spec(name: &str, spec: &str) -> RuleSpec {
    rule(
        name,
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse(spec).expect("known builtin"),
        },
    )
}

#[test]
#[cfg(feature = "fold")]
fn compiled_redactor_preserves_nested_legacy_auth_anchors_raw_and_folded() {
    for preset in ["log:default", "log:all", "log:auth_headers"] {
        let redactor = compile(vec![builtin_spec("auth", preset)]);
        for (text, legacy_want) in [
            (
                "Authorization: Bearer X-Authorization: Basic secret123",
                "Authorization: Bearer X-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer Author\u{0130}zation: Basic secret123",
                "Authorization: Bearer Author\u{0130}zation: Basic ***",
            ),
        ] {
            let want = if preset == "log:all" {
                "Authorization: Bearer ***"
            } else {
                legacy_want
            };
            assert_eq!(scrub(&redactor, text), want, "{preset} raw: {text:?}");
            let folded = redactor
                .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, true, None)
                .expect("folded scan runs");
            assert_eq!(folded, want, "{preset} folded: {text:?}");
            assert!(!folded.contains("secret123"));
        }
        let text = "Authorization: Bearer Authorization: Basic secret123";
        let want = "Authorization: Bearer Authorization: Basic ***";
        assert_eq!(scrub(&redactor, text), want, "{preset} raw canonical");
        let folded = redactor
            .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, true, None)
            .expect("folded scan runs");
        assert_eq!(folded, want, "{preset} folded canonical");
        assert!(!folded.contains("secret123"));
        // Deleted-separator folded cases keep the legacy header and mask its secret,
        // matching the raw scan's treatment of the outer `Bearer\n` line.
        let nl_x = "Authorization: Bearer\nX-Authorization: Basic secret123";
        let want_nl_x = if preset == "log:all" {
            "Authorization: ***\nX-Authorization: Basic ***"
        } else {
            "Authorization: Bearer\nX-Authorization: Basic ***"
        };
        assert_eq!(scrub(&redactor, nl_x), want_nl_x, "{preset} raw nl_x");
        let out_x = redactor
            .scrub_folded(nl_x, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scan runs");
        assert_eq!(
            out_x, want_nl_x,
            "{preset} ascii_printable deleted newline before X-Authorization"
        );
        let nl_uni = "Authorization: Bearer\nAuthor\u{0130}zation: Basic secret123";
        let want_nl_uni = if preset == "log:all" {
            "Authorization: ***\nAuthor\u{0130}zation: Basic ***"
        } else {
            "Authorization: Bearer\nAuthor\u{0130}zation: Basic ***"
        };
        assert_eq!(scrub(&redactor, nl_uni), want_nl_uni, "{preset} raw nl_uni");
        let out_uni = redactor
            .scrub_folded(
                nl_uni,
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                false,
                None,
            )
            .expect("folded scan runs");
        assert_eq!(
            out_uni, want_nl_uni,
            "{preset} renderless deleted newline before Unicode Authorization"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn compiled_unknown_scheme_headers_restore_folded_newline_boundaries() {
    for preset in ["log:default", "log:all", "log:auth_headers"] {
        let redactor = compile(vec![builtin_spec("auth", preset)]);
        let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
        for (text, want) in [
            (
                "Authorization: Bearer abc\nX-Authorization: SSWS tok123",
                "Authorization: Bearer ***\nX-Authorization: SSWS ***",
            ),
            (
                "Authorization: Bearer abc\nX-Authorization: CustomSchemeSignature token=secret",
                "Authorization: Bearer ***\nX-Authorization: ***",
            ),
        ] {
            assert_eq!(scrub(&redactor, text), want, "{preset} raw");
            let folded = redactor
                .scrub_folded(text, mode, false, None)
                .expect("folded scan runs");
            assert_eq!(folded, want, "{preset} folded");
            assert!(!folded.contains("tok123"), "{preset}");
            assert!(!folded.contains("CustomSchemeSignature"), "{preset}");
            assert!(!folded.contains("token=secret"), "{preset}");
            assert_eq!(
                redactor
                    .scrub_folded(&folded, mode, false, None)
                    .expect("fixed-point folded scan runs"),
                folded,
                "{preset} folded fixed point"
            );
        }
        let nested = "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret";
        let nested_want = if preset == "log:all" {
            "Authorization: Bearer ***"
        } else {
            "Authorization: Bearer X-Authorization: ***"
        };
        assert_eq!(scrub(&redactor, nested), nested_want, "{preset} nested raw");
        let nested_folded = redactor
            .scrub_folded(nested, mode, false, None)
            .expect("nested folded scan runs");
        assert_eq!(nested_folded, nested_want, "{preset} nested folded");
        assert_eq!(
            redactor
                .scrub_folded(&nested_folded, mode, false, None)
                .expect("nested fixed-point scan runs"),
            nested_folded,
            "{preset} nested folded fixed point"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn folded_legacy_anchor_reconciliation_survives_api_key_companion() {
    let redactor = compile(vec![
        builtin_spec("auth", "log:auth_headers"),
        builtin_spec("keys", "log:api_key_headers"),
    ]);
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let text = "Authorization: Bearer X-Authori\u{200b}zation: Basic secret123\n\
                x-api-key: X-Authori\u{200b}zation: Basic secret456";
    let want = "Authorization: Bearer X-Authori\u{200b}zation: Basic ***\n\
                x-api-key: ***";
    let out = redactor
        .scrub_folded(text, mode, true, None)
        .expect("folded scan runs");
    assert_eq!(out, want);
    assert!(!out.contains("secret123"));
    assert!(!out.contains("secret456"));
    assert_eq!(
        redactor
            .scrub_folded(&out, mode, true, None)
            .expect("fixed-point scan runs"),
        want
    );
    let spans = redactor
        .find_spans_folded(text, mode, true, None, false)
        .expect("folded spans run");
    let mut rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    rules.sort_unstable();
    rules.dedup();
    assert_eq!(rules, vec!["auth", "keys"]);
}

#[test]
#[cfg(feature = "fold")]
fn folded_cross_rule_non_auth_anchors_survive_reconciliation() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    type BuiltinStage = (&'static str, &'static str, u8);
    let cases: &[(Vec<BuiltinStage>, &str, &str)] = &[
        (
            vec![
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 0),
            ],
            "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123",
            "Cookie: *** x-api-\u{200b}key: ***",
        ),
        (
            vec![("all", "log:all", 0)],
            "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123",
            "Cookie: *** x-api-\u{200b}key: ***",
        ),
        (
            vec![
                ("cookie", "log:cookie_headers", 0),
                ("oauth", "log:oauth_tokens", 0),
            ],
            "Cookie: a=1 access_\u{200b}token: secret123",
            "Cookie: *** access_\u{200b}token: ***",
        ),
        (
            vec![("all", "log:all", 0)],
            "Cookie: a=1 access_\u{200b}token: secret123",
            "Cookie: *** access_\u{200b}token: ***",
        ),
        (
            vec![
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 1),
            ],
            "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123",
            "Cookie: *** x-api-\u{200b}key: ***",
        ),
        (
            vec![
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 1),
            ],
            "Cookie: a=1 Coo\u{200b}kie: sid=secret",
            "Cookie: ***",
        ),
        (
            vec![("all", "log:all", 0)],
            "Cookie: a=1 Coo\u{200b}kie: sid=secret1 x-api-\u{200b}key: secret2",
            "Cookie: *** x-api-\u{200b}key: ***",
        ),
    ];
    for (specs, text, want) in cases {
        let rules = specs
            .iter()
            .map(|&(name, spec, stage)| {
                let mut spec = builtin_spec(name, spec);
                spec.stage = stage;
                spec
            })
            .collect();
        let redactor = compile(rules);
        let out = redactor
            .scrub_folded(text, mode, true, None)
            .expect("folded scrub runs");
        assert_eq!(out, *want, "{specs:?}");
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, true, None)
                .expect("fixed-point scrub runs"),
            *want,
            "{specs:?} fixed point"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn folded_anchor_coverage_uses_only_anchor_aware_candidates() {
    let redactor = compile(vec![
        builtin_spec("first", "log:jwt_tokens"),
        builtin_spec("second", "log:jwt_tokens"),
        builtin_spec("auth", "log:auth_headers_strict"),
    ]);
    let candidate = |start, end, rule, anchor_aware, lane| Candidate {
        start,
        end,
        cap: None,
        rule,
        strict_auth: false,
        auth_companion: false,
        api_key_owner: false,
        api_key_query_fallback: false,
        anchor_aware,
        quoted_container: false,
        lane,
        synthetic_obligation: false,
    };
    let mut candidates = vec![
        candidate(20, 100, 0, false, Lane::Raw),
        candidate(0, 100, 1, false, Lane::Raw),
        candidate(20, 30, 2, true, Lane::Folded),
    ];
    let cache = FoldedCache {
        anchors: Some(PreparedFoldedAnchors::Shared(vec![AnchorFrame {
            start: 10,
            end: 20,
            families: ANCHOR_FAMILY_AUTH_STRICT,
        }])),
        ..FoldedCache::default()
    };

    redactor.reconcile_folded_anchors(&mut candidates, &cache);

    // The non-aware (20, 100) candidate must not prove coverage for the
    // crossing candidate. The only aware candidate ends at 30, so the
    // crossing candidate must retain its fail-closed (0, 100) geometry.
    assert_eq!((candidates[1].start, candidates[1].end), (0, 100));
}

#[test]
#[cfg(feature = "fold")]
fn folded_later_anchor_owner_allowlist_does_not_uncover_value() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let mut owner = builtin_spec("keys", "log:api_key_headers");
    owner.stage = 1;
    owner.allow_exact = vec!["sk-SECRET123".to_owned()];
    let redactor = compile(vec![builtin_spec("cookie", "log:cookie_headers"), owner]);
    let text = "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123";
    let raw = redactor.scrub(text).expect("raw scrub runs");
    assert_eq!(raw, "Cookie: ***");

    let out = redactor
        .scrub_folded(text, mode, true, None)
        .expect("folded scrub runs");

    assert_eq!(out, raw);
    assert!(!out.contains("sk-SECRET123"));
    assert_eq!(
        redactor
            .scrub_folded(&out, mode, true, None)
            .expect("fixed-point scrub runs"),
        raw
    );
}

#[test]
#[cfg(feature = "fold")]
fn folded_wrapper_quoted_containers_match_raw_scrub_and_spans() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let redactor = compile(vec![builtin_rule("all", "log:all")]);
    let double_escaped = format!(
        "'{{\"hdr\": \"Cookie: {}\"a=1 x-api-\\u200bkey: sk-SECRET123{}\"\"}}'",
        "\\".repeat(4),
        "\\".repeat(4),
    );
    let cases = [
        "{\"hdr\": \"Cookie: a=1 x-api-\u{200b}key: sk-SECRET123\"}",
        "{\"hdr\": \"Cookie: \\\"a=1 x-api-\u{200b}key: sk-SECRET123\\\"\"}",
        double_escaped.as_str(),
        "{\"hdr\": \"Authorization: \\\"Bearer secr\u{200b}et123\\\"\"}",
        "{\"hdr\": \"Cookie: \\\"sid=secr\u{200b}et123\\\"\"}",
    ];
    for text in cases {
        let raw = redactor.scrub(text).expect("raw scrub runs");
        let folded = redactor
            .scrub_folded(text, mode, true, None)
            .expect("folded scrub runs");
        assert_eq!(folded, raw, "{text}");
        assert_eq!(
            redactor
                .scrub_folded(&folded, mode, true, None)
                .expect("fixed-point scrub runs"),
            raw,
            "{text} fixed point"
        );
        assert_eq!(
            redactor
                .find_spans_folded(text, mode, true, None, true)
                .expect("folded spans run"),
            redactor.find_spans(text, true).expect("raw spans run"),
            "{text} resolved spans"
        );
        assert_eq!(
            redactor
                .find_spans_folded(text, mode, true, None, false)
                .expect("folded unresolved spans run"),
            redactor
                .find_spans(text, false)
                .expect("raw unresolved spans run"),
            "{text} unresolved spans"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn matched_labels_folded_applies_strict_subsumption_across_raw_and_folded_lanes() {
    let redactor = compile(vec![
        builtin_spec("strict", "log:auth_headers_strict"),
        builtin_spec("companion", "log:auth_headers"),
    ]);
    // Long token ensures the raw `auth_headers` bare-scheme arm matches
    // `Bearer abcdef1234567890` in the raw lane while `auth_headers_strict`
    // only matches in the folded lane once `\u{200b}` is dropped.
    let text = "Authori\u{200b}zation: Bearer abcdef1234567890";
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let out = redactor
        .scrub_folded(text, mode, true, None)
        .expect("folded scrub runs");
    assert_eq!(out, "Authori\u{200b}zation: Bearer ***");
    let spans = redactor
        .find_spans_folded(text, mode, true, None, false)
        .expect("folded spans run");
    let span_labels: Vec<&str> = spans.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(span_labels, vec!["strict"]);
    assert_eq!(
        redactor
            .matched_labels_folded(text, mode, true, None)
            .expect("folded labels run"),
        span_labels
    );
    assert!(
        redactor
            .contains_folded(text, mode, true, None)
            .expect("folded contains runs")
    );
}

#[test]
#[cfg(feature = "fold")]
fn detection_fold_skips_offset_tables_for_non_projecting_builtins() {
    let text = "hello\u{200b}world";
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    for spec in ["secret:all", "pii:default", "log:jwt_tokens"] {
        let redactor = compile(vec![builtin_spec("r", spec)]);
        let fold = redactor
            .detection_fold(text, mode, true, None, &[])
            .expect("detection fold runs")
            .expect("mutated fold");
        assert!(
            fold.origins.is_none(),
            "{spec} should not allocate an offset table in detection_fold"
        );
    }
    for spec in [
        "log:bare_bearer",
        "log:auth_headers_extended",
        "log:auth_headers_strict",
        "log:all",
    ] {
        let redactor = compile(vec![builtin_spec("r", spec)]);
        let fold = redactor
            .detection_fold(text, mode, true, None, &[])
            .expect("detection fold runs")
            .expect("mutated fold");
        assert!(
            fold.origins.is_some(),
            "{spec} requires an offset table in detection_fold"
        );
    }
    let mut allowlisted = builtin_spec("jwt", "log:jwt_tokens");
    allowlisted.allow_exact = vec!["dummy".to_owned()];
    let redactor = compile(vec![allowlisted]);
    let fold = redactor
        .detection_fold(text, mode, true, None, &[])
        .expect("detection fold runs")
        .expect("mutated fold");
    assert!(
        fold.origins.is_some(),
        "allowlisted builtin requires an offset table in detection_fold"
    );
}

#[test]
#[cfg(feature = "fold")]
fn map_sorted_folded_spans_matches_folded_mapper_byte_for_byte() {
    let cases: &[(&str, fold_impl::Mode, bool)] = &[
        // Deletions at start, middle, and EOF.
        (
            "\u{200b}ab\u{200b}\u{200b}cd\u{200b}",
            fold_impl::Mode::NfkcDefaultIgnorable,
            true,
        ),
        // NFKC 1-to-many expansions (repeated origins) mixed with deletions.
        (
            "ﬁ\u{200b}ﬀ™x-api-key:①②",
            fold_impl::Mode::NfkcDefaultIgnorable,
            true,
        ),
        // Astral 4-byte UTF-8 scalars with deletions and ascii_printable drops.
        ("🔐ab🔐🔐cd🔐", fold_impl::Mode::AsciiPrintable, false),
        // Mixed NFKC ligature + astral + trailing deletion at EOF.
        (
            "😀ﬃ\u{200c}Cookie: sid=1\u{200b}",
            fold_impl::Mode::NfkcInvisible,
            true,
        ),
    ];
    for &(original, mode, fullstop) in cases {
        let folded = fold_impl::fold_with_offsets_masked(original, mode, fullstop, None, true, &[])
            .expect("fold succeeds");
        let folded_text = folded.text.as_ref();
        let origins = folded.origins.as_deref().expect("origins requested");
        let mapper = FoldedMapper::new(original, folded_text, origins);
        let boundaries: Vec<usize> = folded_text
            .char_indices()
            .map(|(b, _)| b)
            .chain(std::iter::once(folded_text.len()))
            .collect();
        // Test adjacent single-char spans (including across NFKC repeats
        // and deletion gaps), multi-char spans, and EOF-touching spans.
        let adjacent: Vec<(usize, usize)> = boundaries.windows(2).map(|w| (w[0], w[1])).collect();
        let mut got = adjacent.clone();
        map_sorted_folded_spans(original, folded_text, origins, &mut got);
        let expected: Vec<(usize, usize)> = adjacent
            .iter()
            .map(|&(s, e)| mapper.map_span(s, e))
            .collect();
        assert_eq!(got, expected, "adjacent spans mismatch for {original:?}");

        // Also test non-adjacent spans including zero-width at start and EOF.
        let mut mixed = vec![
            (0, 0),
            (0, folded_text.len()),
            (folded_text.len(), folded_text.len()),
        ];
        let expected_mixed: Vec<(usize, usize)> =
            mixed.iter().map(|&(s, e)| mapper.map_span(s, e)).collect();
        // `map_sorted_folded_spans` accepts sorted start- and
        // end-monotonic spans, including touching or overlapping ones;
        // test each individually, pairwise non-overlapping, and overlapping.
        for (span, want) in mixed.drain(..).zip(expected_mixed) {
            let mut single = vec![span];
            map_sorted_folded_spans(original, folded_text, origins, &mut single);
            assert_eq!(single[0], want, "single span {span:?} for {original:?}");
        }
        if boundaries.len() >= 4 {
            let pairs = vec![
                (boundaries[0], boundaries[1]),
                (boundaries[2], boundaries[boundaries.len() - 1]),
            ];
            let expected_pairs: Vec<(usize, usize)> =
                pairs.iter().map(|&(s, e)| mapper.map_span(s, e)).collect();
            let mut got_pairs = pairs;
            map_sorted_folded_spans(original, folded_text, origins, &mut got_pairs);
            assert_eq!(got_pairs, expected_pairs, "pair spans for {original:?}");
            let overlapping = vec![
                (boundaries[0], boundaries[2]),
                (boundaries[1], boundaries[3]),
            ];
            let expected_overlapping: Vec<(usize, usize)> = overlapping
                .iter()
                .map(|&(s, e)| mapper.map_span(s, e))
                .collect();
            let mut got_overlapping = overlapping;
            map_sorted_folded_spans(original, folded_text, origins, &mut got_overlapping);
            assert_eq!(
                got_overlapping, expected_overlapping,
                "overlapping spans for {original:?}"
            );
        }
    }
}

#[test]
#[cfg(feature = "fold")]
fn renderless_fold_restores_deleted_newline_before_legacy_auth_headers() {
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
    let default_redactor = compile(vec![builtin_spec("auth", "log:default")]);
    for (text, want) in [
        (
            "Authorization: Bearer abc\nAuthorization: Basic secret123",
            "Authorization: Bearer ***\nAuthorization: Basic ***",
        ),
        (
            "Authorization: Bearer abc\nAuthorization=Basic secret123",
            "Authorization: Bearer ***\nAuthorization=Basic ***",
        ),
        (
            "Authorization: Bearer abc\nproxy_authorization: Basic secret123",
            "Authorization: Bearer ***\nproxy_authorization: Basic ***",
        ),
    ] {
        let out = default_redactor
            .scrub_folded(text, mode, false, None)
            .expect("renderless scrub runs");
        assert_eq!(out, want, "{text:?}");
        assert!(!out.contains("secret123"), "{out:?}");
        assert_eq!(
            default_redactor
                .scrub_folded(&out, mode, false, None)
                .expect("fixed point runs"),
            out
        );
    }

    let all_redactor = compile(vec![builtin_spec("auth", "log:all")]);
    let unicode_text = "Authorization: Bearer abc\nAuthor\u{0131}zation: Basic secret123";
    let unicode_want = "Authorization: Bearer ***\nAuthor\u{0131}zation: Basic ***";
    let out = all_redactor
        .scrub_folded(unicode_text, mode, false, None)
        .expect("renderless unicode scrub runs");
    assert_eq!(out, unicode_want);
    assert!(!out.contains("secret123"));
    assert_eq!(
        all_redactor
            .scrub_folded(&out, mode, false, None)
            .expect("fixed point runs"),
        out
    );
}

#[test]
#[cfg(feature = "fold")]
fn folded_scans_preserve_long_hyphen_prefixed_legacy_auth_anchors() {
    for preset in ["log:default", "log:all"] {
        let redactor = compile(vec![builtin_spec("auth", preset)]);
        for (text, legacy_want) in [
            (
                "Authorization: Bearer X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic secret123",
                "Authorization: Bearer X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic ***",
            ),
            (
                "Authorization: Bearer tok|X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic secret123",
                "Authorization: Bearer ***|X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic ***",
            ),
        ] {
            let want = if preset == "log:all" {
                "Authorization: Bearer ***"
            } else {
                legacy_want
            };
            let out = redactor
                .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                .expect("folded scrub runs");
            assert_eq!(out, want, "{preset} on {text:?}");
            assert!(!out.contains("secret123"));
            assert_eq!(
                redactor
                    .scrub_folded(&out, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                    .expect("fixed point runs"),
                out
            );
        }

        let nl_text =
            "Authorization: Bearer abc\nX-Very-Long-Custom-Prefix-Authorization: Basic secret123";
        let nl_want =
            "Authorization: Bearer ***\nX-Very-Long-Custom-Prefix-Authorization: Basic ***";
        let renderless = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
        let out = redactor
            .scrub_folded(nl_text, renderless, false, None)
            .expect("renderless long hyphen scrub runs");
        assert_eq!(out, nl_want, "{preset} renderless");
        assert!(!out.contains("secret123"));
        assert_eq!(
            redactor
                .scrub_folded(&out, renderless, false, None)
                .expect("fixed point runs"),
            out
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn staged_folded_splice_resets_cache_and_projects_later_stage_spans() {
    let mut stage0 = builtin_spec("auth", "log:auth_headers");
    stage0.stage = 0;
    let mut stage1 = builtin_spec("cookie", "log:cookie_headers");
    stage1.stage = 1;
    let redactor = compile(vec![stage0, stage1]);

    let text = "Authorization: Bearer abcdef1234567890 Co\u{200b}okie: sid=secret123";
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let want = "Authorization: Bearer *** Co\u{200b}okie: ***";

    let out = redactor
        .scrub_folded(text, mode, false, None)
        .expect("staged folded scrub runs");
    assert_eq!(out, want);
    assert!(!out.contains("abcdef1234567890"));
    assert!(!out.contains("secret123"));

    let spans = redactor
        .find_spans_folded(text, mode, false, None, true)
        .expect("staged folded spans run");
    assert_eq!(
        spans
            .iter()
            .map(|span| (
                span.start,
                span.end,
                span.rule.as_str(),
                span.label.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![(22, 38, "auth", "auth"), (48, 61, "cookie", "cookie")]
    );
    assert_eq!(
        redactor
            .matched_labels_folded(text, mode, false, None)
            .expect("folded labels run"),
        vec!["auth", "cookie"]
    );
}
