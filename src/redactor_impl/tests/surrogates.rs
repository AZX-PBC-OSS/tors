use super::*;

// --- neutralized lone surrogates (the FFI's printability mask) ----------

#[test]
fn masked_fold_reveals_a_secret_split_by_a_neutralized_surrogate() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    // The surrogate sat at character 3; without its mask the printable
    // U+FFFD breaks the tail charset just as the surrogate itself would.
    let text = "sk-\u{fffd}abc12345";
    assert_eq!(
        redactor
            .scrub_folded(text, RENDERLESS, false, None)
            .expect("runs"),
        text
    );
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &[3])
            .expect("runs"),
        "***"
    );
    assert!(
        redactor
            .contains_folded_masked(text, RENDERLESS, false, None, &[3])
            .expect("runs")
    );
    assert!(
        !redactor
            .contains_folded(text, RENDERLESS, false, None)
            .expect("runs")
    );
    // Under table-only `RENDERLESS`, a literal U+FFFD in the same position
    // is printable and stays a breaker: the mask, not the replacement
    // scalar, is the signal (`nfkc_renderless` drops literal U+FFFD too).
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &[])
            .expect("runs"),
        text
    );
}

#[test]
fn masked_fold_carries_the_mask_through_a_stage_splice() {
    // Stage 0 redacts the prefix, shifting the surviving surrogate into a
    // later stage's fold. The mask must follow it: a stage-1 freeze over
    // the spliced text that treated U+FFFD as printable would miss this.
    let mut first = prefix("zz", &["zz-"], 4);
    first.replace = Some(Replace::Drop);
    let mut second = prefix("ak", &["ak-"], 4);
    second.stage = 1;
    let redactor = compile(vec![first, second]);
    let text = "zz-0000 ak-\u{fffd}abc12345";
    let mask = [11];
    // Without the mask the stage-1 scan sees a printable U+FFFD and the
    // secret stays hidden; stage 0's Drop still applies.
    assert_eq!(
        redactor
            .scrub_folded(text, RENDERLESS, false, None)
            .expect("runs"),
        " ak-\u{fffd}abc12345"
    );
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &mask)
            .expect("runs"),
        " ***"
    );
    assert!(
        redactor
            .contains_folded_masked(text, RENDERLESS, false, None, &mask)
            .expect("runs")
    );
}

#[test]
fn masked_fold_carries_the_mask_past_a_growing_replacement() {
    // The stage-0 replacement is a token, longer than the match it
    // replaced, so the carried index must track the output length rather
    // than the input's: the stage-1 rule behind it still sees the
    // surrogate as non-printable.
    let mut first = prefix("zz", &["zz-"], 4);
    first.replace = Some(Replace::Token(None));
    let mut second = prefix("ak", &["ak-"], 4);
    second.stage = 1;
    let redactor = compile(vec![first, second]);
    let text = "zz-0000 ak-\u{fffd}abc12345";
    let masked = redactor
        .scrub_folded_masked(text, RENDERLESS, false, None, &[11])
        .expect("runs");
    assert!(masked.ends_with(" ***"), "{masked:?}");
    assert!(!masked.contains('\u{fffd}'), "{masked:?}");
    // Without the mask the stage-1 rule cannot span the replacement.
    let unmasked = redactor
        .scrub_folded(text, RENDERLESS, false, None)
        .expect("runs");
    assert!(unmasked.ends_with(" ak-\u{fffd}abc12345"), "{unmasked:?}");
}

#[test]
fn masked_fold_leaves_the_ascii_printable_lane_unchanged() {
    // `ascii_printable` drops every non-ASCII scalar, so the surrogate's
    // replacement is gone before the mask could matter: both spellings
    // agree on the fold and the fire predicate.
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let text = "sk-\u{fffd}abc12345";
    let mode = fold_impl::Mode::AsciiPrintable;
    assert_eq!(
        redactor
            .scrub_folded_masked(text, mode, false, None, &[3])
            .expect("runs"),
        redactor
            .scrub_folded(text, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .contains_folded_masked(text, mode, false, None, &[3])
            .expect("runs"),
        redactor
            .contains_folded(text, mode, false, None)
            .expect("runs")
    );
}

#[cfg(feature = "fold")]
#[test]
fn nfkc_renderless_drops_literal_replacement_char_without_touching_unrelated_text() {
    let redactor = compile(vec![prefix("aws", &["AKIA"], 12)]);
    let split = "AKIA\u{fffd}IOSFODNN7EXAMPLE";
    assert!(
        redactor
            .contains_folded(split, fold_impl::Mode::NfkcRenderless, true, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(split, fold_impl::Mode::NfkcRenderless, true, None)
            .expect("runs"),
        "***"
    );
    let mixed = "caf\u{fffd} AKIA\u{fffd}IOSFODNN7EXAMPLE";
    assert_eq!(
        redactor
            .scrub_folded(mixed, fold_impl::Mode::NfkcRenderless, true, None)
            .expect("runs"),
        "caf\u{fffd} ***"
    );
    // Unrelated text containing U+FFFD is untouched (borrowed identity).
    let harmless = "caf\u{fffd}";
    let out = redactor
        .scrub_folded(harmless, fold_impl::Mode::NfkcRenderless, true, None)
        .expect("runs");
    assert_eq!(out, harmless);
    assert!(matches!(out, Cow::Borrowed(_)));
}

/// `text` with every reported codepoint range deleted.
fn delete_spans(text: &str, spans: &[SpanInfo]) -> String {
    text.chars()
        .enumerate()
        .filter(|(index, _)| {
            !spans
                .iter()
                .any(|span| span.start <= *index && *index < span.end)
        })
        .map(|(_, ch)| ch)
        .collect()
}

#[test]
fn folded_span_reports_map_back_to_the_input_geometry_in_every_mode() {
    // `Drop` so "the rule fired" and "the text changed" coincide.
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);

    // Each mode with a scalar only it removes, so the fold is what
    // reveals the secret. The `ascii_printable` case keeps the tab in the
    // report because that lane still matches the raw text; every other
    // case exists only in the folded lane, mapped back over the scalar
    // the fold dropped. The NFKC rows add fullwidth `ｓｋ－abc12345`, which
    // is `sk-abc12345` only after NFKC, and whose three-byte scalars make
    // any byte-for-codepoint confusion visible.
    #[cfg(feature = "fold")]
    const NFKC: &[(&str, fold_impl::Mode, (usize, usize))] = &[
        (
            "ｓｋ\u{ff0d}abc12345",
            fold_impl::Mode::NfkcInvisible,
            (0, 11),
        ),
        (
            "ｓｋ\u{ff0d}abc12345",
            fold_impl::Mode::NfkcDefaultIgnorable,
            (0, 11),
        ),
        (
            "ｓｋ\u{ff0d}abc12345",
            fold_impl::Mode::NfkcRenderless,
            (0, 11),
        ),
    ];
    #[cfg(not(feature = "fold"))]
    const NFKC: &[(&str, fold_impl::Mode, (usize, usize))] = &[];
    let cases: Vec<(&str, fold_impl::Mode, (usize, usize))> = [
        &[
            ("x\tsk-abc12345", fold_impl::Mode::AsciiPrintable, (2, 13)),
            (
                "sk-\u{200b}abc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
                (0, 12),
            ),
            (
                "sk-\u{200b}abc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable),
                (0, 12),
            ),
            (
                "sk-\u{00ad}abc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                (0, 12),
            ),
        ][..],
        NFKC,
    ]
    .concat();

    for (text, mode, expected) in cases {
        for resolve_overlaps in [true, false] {
            let spans = redactor
                .find_spans_folded(text, mode, false, None, resolve_overlaps)
                .expect("scan runs");
            assert_eq!(
                geometry(&spans),
                vec![expected],
                "{text:?} in {mode:?} (resolve_overlaps={resolve_overlaps})"
            );
            assert_eq!(spans[0].rule, "sk");
            // The report IS the redaction: dropping the reported range
            // reproduces `scrub_folded` byte for byte.
            assert_eq!(
                delete_spans(text, &spans),
                redactor
                    .scrub_folded(text, mode, false, None)
                    .expect("scan runs")
            );
        }
        assert!(
            redactor
                .contains_folded(text, mode, false, None)
                .expect("scan runs"),
            "{text:?} in {mode:?} must fire"
        );
    }
}

#[test]
fn unresolved_folded_spans_keep_overlapping_candidates_and_drop_lane_ties() {
    // Two rules over the same 15-scalar run, plus a trailing dropped
    // scalar so both lanes scan. `outer` and `inner` overlap by five
    // scalars.
    let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
    outer.priority = 10;
    let mut inner = rule("inner", literal_segments(&["fghijklmno"]));
    inner.priority = 0;
    let redactor = compile(vec![outer, inner]);
    let text = "abcdefghijklmno\u{200b}!";

    // Resolved: one fail-closed union, reported once.
    let resolved = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
        .expect("scan runs");
    assert_eq!(geometry(&resolved), vec![(0, 16)]);

    // Unresolved: every lane's surviving candidate, in input coordinates.
    // `(0, 10)` is reported ONCE even though both lanes project it, while
    // the two `inner` spellings both survive: the folded lane's end covers
    // the scalar its fold dropped (to the next kept scalar) and the raw
    // lane's stops at the match, so neither is a duplicate and neither
    // contains the other away.
    let unresolved = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
        .expect("scan runs");
    assert_eq!(geometry(&unresolved), vec![(0, 10), (5, 16), (5, 15)]);
    let rules: Vec<&str> = unresolved.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["outer", "inner", "inner"]);
}

#[test]
fn unresolved_folded_spans_deduplicate_exact_lane_ties() {
    // The dropped scalar sits after the match, so both lanes project the
    // same `(start, end, rule)`: the unresolved report must list the
    // redaction once, exactly as the resolved one does.
    // A budget of one also proves the tie is deduplicated BEFORE the
    // span is charged, rather than merely hidden from the final vector.
    let redactor = CompiledRedactor::compile(vec![prefix("sk", &["sk-"], 4)], None, Some(1))
        .expect("specs compile");
    let text = "sk-abc12345 \u{200b}";
    for resolve_overlaps in [true, false] {
        assert_eq!(
            geometry(
                &redactor
                    .find_spans_folded(
                        text,
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        None,
                        resolve_overlaps
                    )
                    .expect("scan runs")
            ),
            vec![(0, 11)],
            "resolve_overlaps={resolve_overlaps}"
        );
    }
}

#[test]
fn folded_span_reports_delegate_to_the_raw_report_on_an_identity_fold() {
    // Printable ASCII folds to itself, so the folded report must agree
    // with the direct one instead of inventing a second lane.
    let redactor = compile(vec![
        prefix("sk", &["sk-"], 4),
        rule("inner", literal_segments(&["fghijklmno"])),
    ]);
    for text in ["x sk-abc12345", "abcdefghijklmno!", "nothing here", ""] {
        for resolve_overlaps in [true, false] {
            assert_eq!(
                redactor
                    .find_spans_folded(
                        text,
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        None,
                        resolve_overlaps
                    )
                    .expect("scan runs"),
                redactor
                    .find_spans(text, resolve_overlaps)
                    .expect("scan runs"),
                "{text:?} (resolve_overlaps={resolve_overlaps})"
            );
        }
    }
}

#[test]
fn folded_spans_follow_a_frame_preserving_match_back_to_its_whole_span() {
    // `context` and `kv` replace only their capture, so the reported span
    // must still be the whole frame in INPUT coordinates: a map built from
    // the rendered capture would end the span inside the value (or, for a
    // longer replacement, past the input).
    let ctx = compile(vec![context(
        "pw",
        &["password"],
        vec![run(Charset::Token, 1, None)],
    )]);
    let text = "password \u{200b}secret1234!";
    for resolve_overlaps in [true, false] {
        assert_eq!(
            geometry(
                &ctx.find_spans_folded(
                    text,
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                    resolve_overlaps
                )
                .expect("scan runs")
            ),
            vec![(0, 20)],
            "resolve_overlaps={resolve_overlaps}"
        );
    }
    assert_eq!(
        ctx.scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("scan runs"),
        "password ***!"
    );

    let kv = compile(vec![quoted_kv(vec![QuoteMode::Single])]);
    let text = "password='sec\u{200b}ret'";
    assert_eq!(
        geometry(
            &kv.find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect("scan runs")
        ),
        vec![(0, 18)]
    );
    assert_eq!(
        kv.scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("scan runs"),
        "password='***'"
    );

    // `mask_capture` replaces only its captured tail, so the report still
    // covers the `sk-` frame around the replaced window.
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::MaskCapture("***".to_owned()));
    let masked = compile(vec![sk]);
    let text = "sk-\u{200b}abc12345";
    assert_eq!(
        geometry(
            &masked
                .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect("scan runs")
        ),
        vec![(0, 12)]
    );
    assert_eq!(
        masked
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("scan runs"),
        "sk-***"
    );
}

#[test]
fn folded_spans_stay_exact_when_a_growing_frame_preserving_splice_precedes_a_masked_surrogate() {
    // Both bookkeeping walks run over the same input: the provenance map
    // tracks each stage splice in BYTES, and the carried mask tracks the
    // neutralized surrogate in SCALARS. The stage-0 replacement is longer
    // than the value it replaces, so the surrogate's index moves, and the
    // frame (`password=`) around the replaced window survives.
    let mut password = kv_rule("password", &["password"]);
    password.replace = Some(Replace::Literal("XXXXXXXXXXXXXXXX".to_owned()));
    let mut ak = prefix("ak", &["ak-"], 4);
    ak.stage = 1;
    let redactor = compile(vec![password, ak]);
    let text = "password=zzz ak-\u{fffd}abc12345";
    let mask = [16];

    for resolve_overlaps in [true, false] {
        assert_eq!(
            geometry(
                &redactor
                    .find_spans_folded_masked(
                        text,
                        RENDERLESS,
                        false,
                        None,
                        resolve_overlaps,
                        &mask
                    )
                    .expect("scan runs")
            ),
            vec![(0, 12), (13, 25)],
            "resolve_overlaps={resolve_overlaps}"
        );
    }
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &mask)
            .expect("scan runs"),
        "password=XXXXXXXXXXXXXXXX ***"
    );
    // Without the mask the surrogate renders as a printable `U+FFFD`, so
    // the stage-1 rule cannot span it and only the pair is reported.
    assert_eq!(
        geometry(
            &redactor
                .find_spans_folded(text, RENDERLESS, false, None, true)
                .expect("scan runs")
        ),
        vec![(0, 12)]
    );
}

#[test]
fn masked_fold_spans_follow_a_shrinking_stage_splice() {
    // The stage-0 `Drop` shrinks the text and shifts the surviving
    // surrogate, so both the stage-1 rule and its report depend on the
    // carried mask following the splice.
    let mut zz = prefix("zz", &["zz-"], 4);
    zz.replace = Some(Replace::Drop);
    let mut ak = prefix("ak", &["ak-"], 4);
    ak.stage = 1;
    let redactor = compile(vec![zz, ak]);
    let text = "zz-0000 ak-\u{fffd}abc12345";
    let mask = [11];

    let spans = redactor
        .find_spans_folded_masked(text, RENDERLESS, false, None, true, &mask)
        .expect("scan runs");
    assert_eq!(geometry(&spans), vec![(0, 7), (8, 20)]);
    let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["zz", "ak"]);
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &mask)
            .expect("scan runs"),
        " ***"
    );
    // The mask is what reveals the stage-1 match, so the unmasked report
    // stops at the pair the stage-0 rule redacted.
    assert_eq!(
        geometry(
            &redactor
                .find_spans_folded(text, RENDERLESS, false, None, true)
                .expect("scan runs")
        ),
        vec![(0, 7)]
    );
}

#[test]
fn multi_stage_folded_reports_agree_with_the_fire_predicate() {
    // Stage 0's shorter replacement moves the stage-1 secret, so neither
    // the report nor the predicate can be answered from the input alone.
    let mut zz = prefix("zz", &["zz-"], 4);
    zz.replace = Some(Replace::Literal("<zz>".to_owned()));
    let mut ak = prefix("ak", &["ak-"], 4);
    ak.stage = 1;
    let redactor = compile(vec![zz, ak]);
    let mode = fold_impl::Mode::AsciiPrintable;

    let found = "zz-0000 ak-abc12345";
    let spans = redactor
        .find_spans_folded(found, mode, false, None, true)
        .expect("scan runs");
    assert_eq!(geometry(&spans), vec![(0, 7), (8, 19)]);
    let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["zz", "ak"]);
    assert_eq!(
        redactor
            .scrub_folded(found, mode, false, None)
            .expect("scan runs"),
        "<zz> ***"
    );
    assert!(
        redactor
            .contains_folded(found, mode, false, None)
            .expect("scan runs")
    );

    // Text the stage-1 rule cannot reach answers an empty report and no
    // fire, so the agreement above is not vacuous.
    for quiet in ["ak-ab", "nothing here", ""] {
        assert!(
            redactor
                .find_spans_folded(quiet, mode, false, None, true)
                .expect("scan runs")
                .is_empty(),
            "{quiet:?}"
        );
        assert!(
            !redactor
                .contains_folded(quiet, mode, false, None)
                .expect("scan runs"),
            "{quiet:?}"
        );
    }
}

#[test]
fn folded_span_reports_survive_a_later_match_across_a_replacement_boundary() {
    // Stage 0 is visible only after dropping the zero-width scalar. Its
    // growing replacement is then part of a larger stage-1 match, so the
    // second report must compose the fold map with the splice map rather
    // than returning stage-text coordinates.
    let mut first = rule("first", literal_segments(&["secret"]));
    first.replace = Some(Replace::Literal("<redacted>".to_owned()));
    let mut second = rule("second", literal_segments(&["<redacted> after"]));
    second.stage = 1;
    second.replace = Some(Replace::Drop);
    let redactor = compile(vec![first, second]);
    let text = "before se\u{200b}cret after tail";
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Minimal);

    assert!(
        redactor
            .find_spans(text, true)
            .expect("raw scan runs")
            .is_empty()
    );
    let spans = redactor
        .find_spans_folded(text, mode, false, None, true)
        .expect("folded scan runs");
    assert_eq!(geometry(&spans), vec![(7, 14), (7, 20)]);
    let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["first", "second"]);
    assert_eq!(
        redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scan runs"),
        "before  tail"
    );
}

#[test]
fn folded_span_reports_compose_a_later_fold_across_a_dropped_span() {
    // Stage 0 drops the middle of what stage 1 matches only after its own
    // zero-width scalar folds away. The later report must map through both
    // transformations and cover the source bytes that no longer occupy any
    // width in the stage-1 text.
    let mut first = rule("first", literal_segments(&["secret"]));
    first.replace = Some(Replace::Drop);
    let mut second = rule("second", literal_segments(&["before  after"]));
    second.stage = 1;
    second.replace = Some(Replace::Drop);
    let redactor = compile(vec![first, second]);
    let text = "before secret\u{200b} after";
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Minimal);

    let spans = redactor
        .find_spans_folded(text, mode, false, None, true)
        .expect("folded scan runs");
    // The stage-0 folded candidate also owns the zero-width scalar at its
    // end boundary, so its source span ends at 14 rather than 13.
    assert_eq!(geometry(&spans), vec![(0, text.chars().count()), (7, 14)]);
    let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["second", "first"]);
    assert_eq!(
        redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scan runs"),
        ""
    );
}

#[test]
fn folded_span_reports_enforce_the_fold_arguments_on_an_empty_redactor() {
    // A rule-free redactor is still a fold: `max_chars` and the
    // `fold_fullstop` argument must fire exactly as on a compiled one,
    // and the argument refusal wins over every limit.
    let empty = compile(Vec::new());
    for resolve_overlaps in [true, false] {
        let tight = empty
            .find_spans_folded(
                "abc",
                fold_impl::Mode::AsciiPrintable,
                false,
                Some(1),
                resolve_overlaps,
            )
            .expect_err("max_chars refuses");
        assert_eq!(tight.kind(), RedactorErrorKind::CharLimitExceeded);
        let fullstop = empty
            .find_spans_folded(
                "abc",
                fold_impl::Mode::AsciiPrintable,
                true,
                Some(1),
                resolve_overlaps,
            )
            .expect_err("fold_fullstop refuses");
        assert_eq!(fullstop.kind(), RedactorErrorKind::Refused);
    }
    // No limit at all, and no rule to fire: an empty report.
    assert!(
        empty
            .find_spans_folded("abc", fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("scan runs")
            .is_empty()
    );
}

#[test]
fn a_growing_stage_splice_past_max_chars_refuses_the_resolved_report() {
    // The stage-0 replacement is longer than the input, so the next
    // populated stage's fold runs past `max_chars`. The unresolved report
    // folds the input ONCE and replays no splice, so its budget still fits.
    let mut zz = prefix("zz", &["zz-"], 4);
    zz.replace = Some(Replace::Literal("XXXXXXXXXXXXXXXX".to_owned()));
    let mut later = prefix("yy", &["yy-"], 4);
    later.stage = 1;
    let redactor = compile(vec![zz, later]);
    let over = redactor
        .find_spans_folded(
            "zz-abcd",
            fold_impl::Mode::AsciiPrintable,
            false,
            Some(14),
            true,
        )
        .expect_err("the spliced buffer is past max_chars");
    assert_eq!(over.kind(), RedactorErrorKind::CharLimitExceeded);
    assert_eq!(
        geometry(
            &redactor
                .find_spans_folded(
                    "zz-abcd",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    Some(14),
                    false
                )
                .expect("one fold fits")
        ),
        vec![(0, 7)]
    );
}

#[test]
fn the_span_budget_charges_resolved_unions_once_and_aborts_unresolved_floods() {
    let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
    outer.priority = 10;
    let mut inner = rule("inner", literal_segments(&["fghijklmno"]));
    inner.priority = 0;
    let redactor =
        CompiledRedactor::compile(vec![outer, inner], None, Some(1)).expect("specs compile");
    let text = "abcdefghijklmno\u{200b}!";
    // One resolved union fits the budget of one.
    assert_eq!(
        geometry(
            &redactor
                .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect("one span fits")
        ),
        vec![(0, 16)]
    );
    // The unresolved flood is past it before the second rule is done.
    let over = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
        .expect_err("three spans exceed the budget");
    assert_eq!(over.kind(), RedactorErrorKind::SpanLimitExceeded);
}

/// Naive unmemoized reference for `Seg::Delimited::match_end`, used to
/// prove the memoized chain caches agree at every position in both scan
/// directions and across every parameter combination.
#[expect(
    clippy::too_many_arguments,
    reason = "test oracle mirroring Seg::Delimited fields verbatim"
)]
fn reference_delimited_end(
    text: &str,
    pos: usize,
    delim: u8,
    charset: &CompiledCharset,
    min_parts: usize,
    max_parts: Option<usize>,
    min_part_len: usize,
    max_part_len: Option<usize>,
    trailing_delim: bool,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let part_len = |at: usize| -> usize {
        let at = at.min(bytes.len());
        let available = run_end(text, bytes, at, charset) - at;
        let len = match max_part_len {
            Some(limit) => available.min(limit),
            None => available,
        };
        // A part never starts before the position it is measured from, even
        // where a non-ASCII delimiter byte landed off a char boundary.
        floor_char_boundary(text, at + len).max(at) - at
    };
    let mut at = pos;
    let mut parts = 0usize;
    loop {
        let len = part_len(at);
        if len < min_part_len {
            break;
        }
        parts += 1;
        at += len;
        if bytes.get(at) != Some(&delim) {
            break;
        }
        if max_parts.is_some_and(|limit| parts >= limit) {
            if trailing_delim && text.is_char_boundary(at + 1) {
                at += 1;
            }
            break;
        }
        if part_len(at + 1) >= min_part_len {
            at += 1;
        } else {
            if trailing_delim && text.is_char_boundary(at + 1) {
                at += 1;
            }
            break;
        }
    }
    if parts < min_parts { None } else { Some(at) }
}

#[test]
fn delimited_memo_agrees_with_reference_across_configurations_and_directions() {
    let configs: Vec<(u8, Charset, Vec<&str>)> = vec![
        (
            b'/',
            Charset::PathSeg,
            vec![
                "/a/a/a/a/a",
                "a/bb/ccc/dddd/e/",
                "aa/bbb/cc//dd/",
                "///a/b//c///",
                "a/a/a/a/",
                "single",
            ],
        ),
        (
            b'-',
            Charset::Token,
            vec!["-------", "--a--b---c--", "a-bb-ccc-dddd-", "-a-b-c-d-e-"],
        ),
        (
            b'/',
            Charset::NonWsDelim,
            vec!["é/éé/ééé/é", "/é/a/éé/b/", "a/b/c d/e/f"],
        ),
        (
            b'-',
            Charset::NonWsDelim,
            vec!["é-éé-é-éé--é---", "aé--aé--aé--", "éa-é-éé-a-"],
        ),
    ];

    for (delim, charset, texts) in configs {
        let charset = compiled_charset(&charset);
        let charsets = [charset];
        for text in texts {
            let bytes = text.as_bytes();
            let positions: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
            for min_parts in [1, 2, 3] {
                for max_parts in [None, Some(1), Some(2), Some(3), Some(5)] {
                    if max_parts.is_some_and(|m| m < min_parts) {
                        continue;
                    }
                    for min_part_len in [1, 2, 3] {
                        for max_part_len in [None, Some(1), Some(2), Some(3)] {
                            if max_part_len.is_some_and(|m| m < min_part_len) {
                                continue;
                            }
                            for trailing_delim in [false, true] {
                                let seg = CompiledSeg::Delimited {
                                    delim,
                                    charset,
                                    min_parts,
                                    max_parts,
                                    min_part_len,
                                    max_part_len,
                                    trailing_delim,
                                    capture: false,
                                };
                                // Forward sweep (the order a Segment or
                                // Context rule scans in) and backward sweep
                                // (the non-monotonic order an overlapping
                                // Context value walks), each with the sparse
                                // memo and with a zero budget that forces the
                                // dense table on its first productive walk —
                                // so both shapes are held to the same oracle.
                                for force_dense in [false, true] {
                                    let mut fwd = if force_dense {
                                        RunMemo::with_budgets(&charsets, text, 0, 0)
                                    } else {
                                        RunMemo::new(&charsets, text)
                                    };
                                    for &pos in &positions {
                                        let actual = seg.match_end(bytes, pos, &mut fwd);
                                        let expected = reference_delimited_end(
                                            text,
                                            pos,
                                            delim,
                                            &charset,
                                            min_parts,
                                            max_parts,
                                            min_part_len,
                                            max_part_len,
                                            trailing_delim,
                                        );
                                        assert_eq!(
                                            actual, expected,
                                            "forward mismatch on {text:?}@{pos} delim={} charset={charset:?} \
                                             parts={min_parts}..={max_parts:?} len={min_part_len}..={max_part_len:?} \
                                             trailing={trailing_delim} dense={force_dense}",
                                            delim as char
                                        );
                                    }
                                    let mut bwd = if force_dense {
                                        RunMemo::with_budgets(&charsets, text, 0, 0)
                                    } else {
                                        RunMemo::new(&charsets, text)
                                    };
                                    for &pos in positions.iter().rev() {
                                        let actual = seg.match_end(bytes, pos, &mut bwd);
                                        let expected = reference_delimited_end(
                                            text,
                                            pos,
                                            delim,
                                            &charset,
                                            min_parts,
                                            max_parts,
                                            min_part_len,
                                            max_part_len,
                                            trailing_delim,
                                        );
                                        assert_eq!(
                                            actual, expected,
                                            "backward mismatch on {text:?}@{pos} delim={} charset={charset:?} dense={force_dense}",
                                            delim as char
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn delimited_segment_and_context_rules_preserve_spans_and_overlaps_on_long_runs() {
    let fs_path = compile(vec![rule(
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
            left: Boundary::Exclude(Charset::from_chars(" :/0123456789").unwrap()),
            right: Boundary::None,
        },
    )]);
    let long_path = "/a".repeat(8_000);
    assert_eq!(scrub(&fs_path, &long_path), "***");
    let resolved = fs_path.find_spans(&long_path, true).expect("scan runs");
    assert_eq!(resolved.len(), 1);
    assert_eq!((resolved[0].start, resolved[0].end), (0, long_path.len()));
    // With `max_parts: Some(2)`, shifted starts extend past the prior match
    // and survive unresolved reporting before merging on overlap resolution.
    let capped = compile(vec![rule(
        "fs_path_capped",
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
                    max_parts: Some(2),
                    min_part_len: 1,
                    max_part_len: None,
                    trailing_delim: false,
                    capture: false,
                },
            ],
            case_insensitive: false,
            left: Boundary::Exclude(Charset::from_chars(" :/0123456789").unwrap()),
            right: Boundary::None,
        },
    )]);
    let raw = capped.find_spans("/a/b/c/d", false).expect("scan runs");
    let bounds: Vec<(usize, usize)> = raw.iter().map(|s| (s.start, s.end)).collect();
    assert_eq!(bounds, vec![(0, 4), (2, 6), (4, 8)]);
    assert_eq!(scrub(&capped, "/a/b/c/d"), "***");

    let ctx = compile(vec![rule(
        "ctx",
        RuleSpecKind::Context {
            phrases: vec!["a".to_owned()],
            value_segments: vec![Seg::Delimited {
                delim: b'/',
                charset: Charset::PathSeg,
                min_parts: 1,
                max_parts: None,
                min_part_len: 1,
                max_part_len: None,
                trailing_delim: false,
                capture: false,
            }],
            sep_chars: "/".to_owned(),
            max_sep_bytes: 1,
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
            target: RedactTarget::Value,
        },
    )]);
    let long_ctx = "a/".repeat(16_000);
    assert_eq!(scrub(&ctx, &long_ctx), "a/***/");
    let ctx_resolved = ctx.find_spans(&long_ctx, true).expect("scan runs");
    assert_eq!(ctx_resolved.len(), 1);
    assert_eq!(
        (ctx_resolved[0].start, ctx_resolved[0].end),
        (0, long_ctx.len() - 1)
    );

    // Overlapping-delimiter case: delim inside charset with max_part_len set.
    let overlap = compile(vec![rule(
        "dashes",
        RuleSpecKind::Segment {
            segments: vec![Seg::Delimited {
                delim: b'-',
                charset: Charset::Token,
                min_parts: 2,
                max_parts: None,
                min_part_len: 1,
                max_part_len: Some(2),
                trailing_delim: false,
                capture: false,
            }],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    )]);
    let dashes = "-".repeat(12_000);
    assert_eq!(scrub(&overlap, &dashes), "***");
}

fn compiled_charset(charset: &Charset) -> CompiledCharset {
    CompiledCharset::compile(charset, "test charset").expect("test charset is valid")
}

fn compiled_seg(seg: &Seg) -> CompiledSeg {
    let mut remaining = MAX_SEGMENTS;
    let mut spec_bytes = 0usize;
    compile_seg(
        seg.clone(),
        "segments[0]",
        false,
        &mut remaining,
        &mut spec_bytes,
    )
    .expect("test segment is valid")
}

fn compiled_delimited(
    delim: u8,
    charset: &Charset,
    min_parts: usize,
    max_parts: Option<usize>,
    min_part_len: usize,
    max_part_len: Option<usize>,
    trailing_delim: bool,
) -> CompiledSeg {
    compiled_seg(&delimited(
        delim,
        charset.clone(),
        min_parts,
        max_parts,
        min_part_len,
        max_part_len,
        trailing_delim,
    ))
}

/// [`reference_delimited_end`] for a `Delimited` segment: the unmemoized
/// oracle every memoized answer is compared against.
fn delimited_oracle(seg: &CompiledSeg, text: &str, pos: usize) -> Option<usize> {
    let CompiledSeg::Delimited {
        delim,
        charset,
        min_parts,
        max_parts,
        min_part_len,
        max_part_len,
        trailing_delim,
        ..
    } = seg
    else {
        panic!("expected a delimited segment");
    };
    reference_delimited_end(
        text,
        pos,
        *delim,
        charset,
        *min_parts,
        *max_parts,
        *min_part_len,
        *max_part_len,
        *trailing_delim,
    )
}

fn delimited_charset(seg: &CompiledSeg) -> CompiledCharset {
    match seg {
        CompiledSeg::Delimited { charset, .. } => *charset,
        _ => panic!("expected a delimited segment"),
    }
}

/// The probe orders one scan can produce over a text: ascending,
/// descending, oscillation back onto the previous position (a `Repeat`
/// walking a run and a delimited value), and repeated end-of-text probes.
fn probe_orders(len: usize) -> Vec<(&'static str, Vec<usize>)> {
    let mut oscillating = Vec::with_capacity(2 * (len + 1));
    let mut eof = Vec::with_capacity(2 * (len + 1));
    for pos in 0..=len {
        oscillating.push(pos);
        oscillating.push(pos.saturating_sub(1));
        eof.push(len);
        eof.push(pos);
    }
    vec![
        ("forward", (0..=len).collect()),
        ("backward", (0..=len).rev().collect()),
        ("oscillating", oscillating),
        ("eof", eof),
    ]
}

/// Geometries whose every probe order stays below the 4096-byte floor: a
/// short document must answer from the sparse slots alone and never pay a
/// dense table.
fn short_delimited_cases() -> Vec<(&'static str, CompiledSeg)> {
    vec![
        (
            "a/b/c/d/e/f/g",
            compiled_delimited(b'/', &Charset::PathSeg, 1, None, 1, None, false),
        ),
        (
            "ab-cd-ef-gh-ij",
            compiled_delimited(b'-', &Charset::Token, 1, Some(2), 1, Some(2), true),
        ),
        (
            "12.34.56.78",
            compiled_delimited(b'.', &Charset::Digits, 2, None, 1, Some(2), true),
        ),
        (
            "x--y--z--w",
            compiled_delimited(b'-', &Charset::Token, 1, None, 1, Some(2), false),
        ),
    ]
}

#[test]
fn index_buf_packs_and_widens_the_same_indices() {
    // The packed backing is what a dense memo uses below `u32::MAX` bytes;
    // the wide one takes over above it. Both spell the same table, and the
    // absent-index sentinel survives the packing.
    for compact in [true, false] {
        let mut table = IndexBuf::new(3, NO_INDEX, compact);
        assert_eq!(table.get(0), NO_INDEX);
        assert_eq!(table.get(3), NO_INDEX, "an out-of-range read is absent");
        table.set(1, 42);
        table.push(7);
        assert_eq!(table.len(), 4);
        assert_eq!(table.get(1), 42);
        assert_eq!(table.get(3), 7);
    }
}

#[test]
fn short_delimited_memos_stay_exact_across_candidate_orders() {
    for (text, seg) in short_delimited_cases() {
        let charsets = [delimited_charset(&seg)];
        for (order, probes) in probe_orders(text.len()) {
            let mut memo = RunMemo::new(&charsets, text);
            for &pos in &probes {
                assert_eq!(
                    seg.match_end(text.as_bytes(), pos, &mut memo),
                    delimited_oracle(&seg, text, pos),
                    "{order} probe at {pos} of {text:?}"
                );
            }
        }
    }
}

#[test]
fn zero_budget_memos_stay_exact_across_adversarial_candidate_orders() {
    for (text, seg) in short_delimited_cases() {
        let charsets = [delimited_charset(&seg)];
        for (order, probes) in probe_orders(text.len()) {
            let mut memo = RunMemo::with_budgets(&charsets, text, 0, 0);
            for &pos in &probes {
                assert_eq!(
                    seg.match_end(text.as_bytes(), pos, &mut memo),
                    delimited_oracle(&seg, text, pos),
                    "{order} probe at {pos} of {text:?}"
                );
            }
        }
    }
}

#[test]
fn dense_delimited_memos_stay_exact_and_complete_on_long_runs() {
    // Both dense shapes on hostile long runs. The overlapping one is one
    // constant-stride chain (`-` is in `token`, so every part runs to the
    // cap); the disjoint one is one chain over the whole text. The
    // differential pair compares the default-budget memo against an
    // unbounded sparse memo at sampled positions; the every-position sweep
    // then proves the dense table answers the whole run without a
    // per-position sparse walk.
    let cases = [
        // Dense run table (~4N) plus the overlap suffix count table (~4N).
        (
            "overlap",
            "-".repeat(100_000),
            compiled_delimited(b'-', &Charset::Token, 2, None, 1, Some(4), false),
            7usize,
        ),
        // Dense run table (~4N), disjoint nodes (~4N), ends (~4N), and
        // one chain_last entry per two input bytes (~2N).
        (
            "disjoint",
            "a/".repeat(50_000),
            compiled_delimited(b'/', &Charset::PathSeg, 2, None, 1, None, false),
            13usize,
        ),
    ];
    for (label, text, seg, minimum_alloc_factor) in cases {
        let bytes = text.as_bytes();
        let charsets = [delimited_charset(&seg)];
        let positions: Vec<usize> = (0..=text.len()).step_by(997).collect();
        let mut sparse = RunMemo::with_budgets(&charsets, &text, usize::MAX, usize::MAX);
        let expected: Vec<Option<usize>> = positions
            .iter()
            .map(|&pos| seg.match_end(bytes, pos, &mut sparse))
            .collect();

        let mut memo = RunMemo::new(&charsets, &text);
        #[cfg(feature = "python")]
        let ((), dense_build) = crate::counting_alloc::measure_allocations(|| {
            for (&pos, &want) in positions.iter().zip(&expected) {
                assert_eq!(
                    seg.match_end(bytes, pos, &mut memo),
                    want,
                    "forward probe at {pos}"
                );
            }
        });
        #[cfg(not(feature = "python"))]
        let _ = minimum_alloc_factor;
        #[cfg(not(feature = "python"))]
        for (&pos, &want) in positions.iter().zip(&expected) {
            assert_eq!(
                seg.match_end(bytes, pos, &mut memo),
                want,
                "forward probe at {pos}"
            );
        }
        #[cfg(feature = "python")]
        assert!(
            dense_build.bytes >= minimum_alloc_factor * text.len(),
            "{label}: dense build allocated only {} bytes for {} input bytes; \
             expected at least {minimum_alloc_factor} bytes per input byte: {dense_build:?}",
            dense_build.bytes,
            text.len()
        );
        let (_, slot) = memo
            .delimited
            .first()
            .expect("the budget-crossing probe must create a delimited slot");
        match slot {
            DelimitedSlot::Overlap(dense) => assert!(
                dense.count.capacity() <= text.len() + 1,
                "{label}: overlap suffix over-allocated {} for {} bytes",
                dense.count.capacity(),
                text.len()
            ),
            DelimitedSlot::Disjoint(dense) => {
                assert!(
                    dense.node.capacity() <= text.len() + 1,
                    "{label}: disjoint node table over-allocated {} for {} bytes",
                    dense.node.capacity(),
                    text.len()
                );
                assert!(
                    dense.ends.capacity() <= text.len(),
                    "{label}: disjoint ends table over-allocated {} for {} bytes",
                    dense.ends.capacity(),
                    text.len()
                );
                assert!(
                    dense.chain_last.capacity() <= text.len() + 1,
                    "{label}: disjoint chain_last table over-allocated {} for {} bytes",
                    dense.chain_last.capacity(),
                    text.len()
                );
            }
            DelimitedSlot::Sparse { .. } => {
                panic!("{label}: the budget-crossing probe must promote the delimited slot")
            }
        }
        let dense_run = memo.runs.slots[0]
            .dense()
            .expect("the budget-crossing probe must promote the run table");
        assert!(
            dense_run.capacity() <= text.len() + 1,
            "{label}: dense run table over-allocated {} for {} bytes",
            dense_run.capacity(),
            text.len()
        );
        #[cfg(feature = "python")]
        let ((), dense_reuse) = crate::counting_alloc::measure_allocations(|| {
            for (&pos, &want) in positions.iter().zip(&expected).rev() {
                assert_eq!(
                    seg.match_end(bytes, pos, &mut memo),
                    want,
                    "backward probe at {pos}"
                );
            }
        });
        #[cfg(not(feature = "python"))]
        for (&pos, &want) in positions.iter().zip(&expected).rev() {
            assert_eq!(
                seg.match_end(bytes, pos, &mut memo),
                want,
                "backward probe at {pos}"
            );
        }
        #[cfg(feature = "python")]
        assert_eq!(
            dense_reuse.calls, 0,
            "the dense delimited table was rebuilt on later probes: {dense_reuse:?}"
        );
        for pos in 0..=text.len() {
            if let Some(end) = seg.match_end(bytes, pos, &mut memo) {
                assert!(end > pos && end <= text.len(), "bad end at {pos}");
            }
        }
    }
}

#[test]
fn a_tiny_delimited_budget_still_answers_the_trailing_delimiter() {
    let text = "a/a";
    let seg = compiled_delimited(b'/', &Charset::PathSeg, 1, None, 1, None, false);
    let charsets = [compiled_charset(&Charset::PathSeg)];
    let mut memo = RunMemo::with_budgets(&charsets, text, usize::MAX, 1);

    assert_eq!(seg.match_end(text.as_bytes(), 0, &mut memo), Some(3));
}

#[test]
fn dense_delimited_tables_match_the_oracle_on_every_short_text() {
    // Exhaustive over a three-symbol alphabet: every adjacency of valid,
    // too-short and capped parts, every delimiter/part-byte overlap, and
    // every `min_parts`/`max_parts`/`trailing_delim` slice that a curated
    // text can miss. `-` is in `token` (so the delimiter is a part byte) and
    // `/` is not, so both dense shapes are covered by one alphabet.
    let mut texts: Vec<String> = vec![String::new()];
    let mut frontier: Vec<String> = vec![String::new()];
    for _ in 0..5 {
        let mut next = Vec::new();
        for prefix in &frontier {
            for symbol in ['a', '/', '-'] {
                let mut text = prefix.clone();
                text.push(symbol);
                next.push(text);
            }
        }
        texts.extend(next.iter().cloned());
        frontier = next;
    }
    // Every geometry over the one part charset that keeps one delimiter as a
    // part byte and the other outside it, minus the combinations compile
    // refuses.
    let mut geometries = Vec::new();
    for delim in *b"/-" {
        for min_parts in [1usize, 2] {
            for max_parts in [None, Some(1), Some(2)] {
                for min_part_len in [1usize, 2] {
                    for max_part_len in [None, Some(1), Some(2)] {
                        if max_part_len.is_some_and(|cap| cap < min_part_len)
                            || max_parts.is_some_and(|cap| cap < min_parts)
                        {
                            continue;
                        }
                        for trailing_delim in [false, true] {
                            geometries.push(compiled_delimited(
                                delim,
                                &Charset::Token,
                                min_parts,
                                max_parts,
                                min_part_len,
                                max_part_len,
                                trailing_delim,
                            ));
                        }
                    }
                }
            }
        }
    }
    let charsets = [compiled_charset(&Charset::Token)];
    for text in &texts {
        let bytes = text.as_bytes();
        for seg in &geometries {
            let mut memo = RunMemo::with_budgets(&charsets, text, 0, 0);
            for pos in 0..=text.len() {
                assert_eq!(
                    seg.match_end(bytes, pos, &mut memo),
                    delimited_oracle(seg, text, pos),
                    "{text:?}@{pos} with {seg:?}"
                );
            }
            if let Some((_, DelimitedSlot::Disjoint(dense))) = memo.delimited.first() {
                assert!(
                    dense.ends.capacity() <= text.len(),
                    "geometric growth over-allocates {text:?} with {seg:?}"
                );
                assert!(
                    dense.node.capacity() <= text.len() + 1,
                    "node table over-allocates {text:?} with {seg:?}"
                );
                assert!(
                    dense.chain_last.capacity() <= text.len() + 1,
                    "chain_last table over-allocates {text:?} with {seg:?}"
                );
            }
            if let Some((_, DelimitedSlot::Overlap(dense))) = memo.delimited.first() {
                assert!(
                    dense.count.capacity() <= text.len() + 1,
                    "count table over-allocates {text:?} with {seg:?}"
                );
            }
        }
    }
}

#[test]
fn run_memo_dense_table_answers_every_position_like_the_reference() {
    let custom = Charset::from_chars("ab-").expect("ASCII custom class");
    let texts = [
        "a-b_c 12\t\u{e9}-\u{e9},ab",
        "x1/y2.z3 .. a",
        "\u{e9}\u{e9} -- aa  ",
        "",
        "----",
    ];
    for text in texts {
        let bytes = text.as_bytes();
        let positions: Vec<usize> = text
            .char_indices()
            .map(|(index, _)| index)
            .chain([text.len()])
            .collect();
        for charset in [
            Charset::Token,
            Charset::Digits,
            Charset::NonWsDelim,
            custom.clone(),
        ] {
            let charset = compiled_charset(&charset);
            let charsets = [charset];
            for budget in [usize::MAX, 0] {
                let mut memo = RunMemo::with_budgets(&charsets, text, budget, usize::MAX);
                for &pos in &positions {
                    assert_eq!(
                        memo.end(&charset, pos),
                        run_end(text, bytes, pos, &charset),
                        "forward run end at {pos} of {text:?}"
                    );
                }
                for &pos in positions.iter().rev() {
                    assert_eq!(
                        memo.end(&charset, pos),
                        run_end(text, bytes, pos, &charset),
                        "backward run end at {pos} of {text:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn an_empty_retreat_answers_isolated_runs_exactly() {
    let text = "a!bcdef";
    let alpha = compiled_charset(&Charset::Alpha);
    let charsets = [alpha];
    let mut memo = RunMemo::with_budgets(&charsets, text, usize::MAX, usize::MAX);
    assert_eq!(memo.end(&alpha, 2), text.len());

    // The disconnected empty run before the cached one has no answer worth
    // caching, and a later query inside the original run still gets its
    // full extent.
    assert_eq!(memo.end(&alpha, 1), 1);
    assert_eq!(memo.end(&alpha, 4), text.len());
}

#[test]
fn non_ascii_delimiter_bytes_keep_the_reference_walk() {
    // `Seg::validate` permits a non-ASCII `u8` delimiter even though every
    // binding surface rejects one, so the memo must not build a table whose
    // continuation and stride reasoning assumes an ASCII delimiter byte.
    let texts = [
        "a\u{e9}b/c/d",
        "\u{e9}\u{e9}/\u{e9}x",
        "aa/\u{e9}\u{e9}/bb",
        "\u{e9}-\u{e9}-\u{e9}",
    ];
    for text in texts {
        let bytes = text.as_bytes();
        for delim in [0xC3u8, 0xA9, 0x80] {
            for charset in [Charset::Token, Charset::PathSeg] {
                let charset = compiled_charset(&charset);
                let charsets = [charset];
                for max_part_len in [None, Some(2)] {
                    let seg = CompiledSeg::Delimited {
                        delim,
                        charset,
                        min_parts: 1,
                        max_parts: None,
                        min_part_len: 1,
                        max_part_len,
                        trailing_delim: true,
                        capture: false,
                    };
                    for (order, probes) in probe_orders(text.len()) {
                        let mut memo = RunMemo::with_budgets(&charsets, text, 0, 0);
                        for &pos in &probes {
                            assert_eq!(
                                seg.match_end(bytes, pos, &mut memo),
                                delimited_oracle(&seg, text, pos),
                                "{order} probe at {pos} of {text:?} delim={delim:#04x} \
                                 charset={charset:?} max_part_len={max_part_len:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn non_ascii_delimiter_bytes_do_not_slice_unicode_runs_inside_scalars() {
    for max_parts in [None, Some(1)] {
        let redactor = compile(vec![rule(
            "unicode_delimited",
            RuleSpecKind::Segment {
                segments: vec![delimited(
                    0xE2,
                    Charset::NonWsDelim,
                    1,
                    max_parts,
                    1,
                    Some(1),
                    true,
                )],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )]);

        assert_eq!(scrub(&redactor, "a€b"), "***€***");
    }
}

#[test]
fn non_ascii_delimiter_before_whitespace_preserves_char_boundaries() {
    for max_parts in [None, Some(1)] {
        let redactor = compile(vec![rule(
            "unicode_whitespace_delimited",
            RuleSpecKind::Segment {
                segments: vec![delimited(
                    0xC2,
                    Charset::NonWsDelim,
                    1,
                    max_parts,
                    1,
                    Some(1),
                    true,
                )],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )]);

        assert_eq!(scrub(&redactor, "a b"), "*** ***");
    }
}

#[test]
fn composite_segment_walks_stay_exact_across_probe_orders_and_budgets() {
    // The two shapes that bounce between a run slot and a delimited slot:
    // a `Repeat` re-asks its item's run at every separator, and a segment
    // sequence asks a run and a delimited chain at the same start. The
    // unbounded sparse memo is the reference here — the oracle tests above
    // pin the sparse walk for each geometry, so this pins the dense tables
    // to it for the composite shapes that have no closed-form oracle.
    let text = "12/34/56 78-90-12 34/56 xyz-abcd-ab-abcde 56/78/90".repeat(4);
    let bytes = text.as_bytes();
    let segments = vec![
        compiled_seg(&run(Charset::Digits, 1, Some(2))),
        compiled_delimited(b'/', &Charset::Digits, 1, Some(2), 1, None, false),
    ];
    let repeated = compiled_seg(&Seg::Repeat {
        item: Box::new(Seg::Run {
            charset: Charset::Alpha,
            min: 1,
            max: Some(3),
            maximal: true,
            capture: false,
        }),
        min: 1,
        max: 4,
        sep: Some("-".to_owned()),
        capture: false,
    });
    let charsets: Vec<CompiledCharset> = [
        Charset::Digits,
        Charset::Alpha,
        Charset::PathSeg,
        Charset::Token,
    ]
    .iter()
    .map(compiled_charset)
    .collect();
    let mut probes: Vec<usize> = Vec::new();
    for (_, order) in probe_orders(text.len()) {
        probes.extend(order);
    }
    // A `context` rule asks its value segments at `phrase_end + separator`,
    // so a longer separator followed by a shorter one walks the value start
    // backwards over positions it already visited.
    for trigger in 0..text.len() {
        for separator in [6usize, 1, 5, 2, 4, 3] {
            probes.push((trigger + separator).min(text.len()));
        }
    }
    let mut sparse = RunMemo::with_budgets(&charsets, &text, usize::MAX, usize::MAX);
    let expected = probes
        .iter()
        .map(|&pos| match_segments(&segments, bytes, pos, &mut sparse))
        .collect::<Vec<_>>();
    let repeated_expected: Vec<Option<usize>> = probes
        .iter()
        .map(|&pos| repeated.match_end(bytes, pos, &mut sparse))
        .collect();

    for budget in [0, text.len(), usize::MAX] {
        let mut memo = RunMemo::with_budgets(&charsets, &text, budget, budget);
        for (&pos, want) in probes.iter().zip(&expected) {
            assert_eq!(
                match_segments(&segments, bytes, pos, &mut memo),
                *want,
                "segment walk at {pos} with budget {budget}"
            );
        }
        for (&pos, want) in probes.iter().zip(&repeated_expected) {
            assert_eq!(
                repeated.match_end(bytes, pos, &mut memo),
                *want,
                "repeat walk at {pos} with budget {budget}"
            );
        }
    }
}

fn assert_charset_refused(spec: RuleSpec, name: &str, field: &str, bad: &str) {
    let err = CompiledRedactor::compile(vec![spec], None, None)
        .err()
        .expect("an invalid custom charset must be refused");
    assert_eq!(err.kind(), RedactorErrorKind::Refused, "{bad:?}: {err:?}");
    assert!(
        err.message().contains(name),
        "refusal {err:?} for {bad:?} does not name rule {name:?}"
    );
    assert!(
        err.message().contains(field),
        "refusal {err:?} for {bad:?} does not name field {field:?}"
    );
}

#[test]
fn directly_constructed_invalid_custom_charsets_fail_closed() {
    for bad in [String::new(), "é".to_owned(), "oké".to_owned()] {
        let custom = || Charset::Custom(bad.clone());
        let run_seg = |charset: Charset| Seg::Run {
            charset,
            min: 1,
            max: None,
            maximal: true,
            capture: false,
        };
        let delimited_seg = |charset: Charset| Seg::Delimited {
            delim: b'.',
            charset,
            min_parts: 1,
            max_parts: None,
            min_part_len: 1,
            max_part_len: None,
            trailing_delim: false,
            capture: false,
        };
        let prefix =
            |tail_charset: Charset, left: Boundary, right: Boundary| RuleSpecKind::Prefix {
                prefixes: vec!["sk-".to_owned()],
                min_tail: 1,
                max_tail: None,
                maximal: true,
                tail_charset,
                case_insensitive: false,
                left,
                right,
                escape_carveouts: false,
            };
        let segment = |segments: Vec<Seg>, left: Boundary, right: Boundary| RuleSpecKind::Segment {
            segments,
            case_insensitive: false,
            left,
            right,
        };
        let context =
            |value_segments: Vec<Seg>, left: Boundary, right: Boundary| RuleSpecKind::Context {
                phrases: vec!["key".to_owned()],
                value_segments,
                sep_chars: ":".to_owned(),
                max_sep_bytes: 1,
                case_insensitive: false,
                left,
                right,
                target: RedactTarget::Value,
            };
        let literals = |left: Boundary, right: Boundary| RuleSpecKind::Literals {
            literals: vec!["secret".to_owned()],
            case_insensitive: false,
            left,
            right,
        };

        assert_charset_refused(
            rule(
                "bad_prefix_tail",
                prefix(custom(), Boundary::None, Boundary::None),
            ),
            "bad_prefix_tail",
            "tail_charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_prefix_left",
                prefix(Charset::Token, Boundary::Exclude(custom()), Boundary::None),
            ),
            "bad_prefix_left",
            "left exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_prefix_right",
                prefix(Charset::Token, Boundary::None, Boundary::Exclude(custom())),
            ),
            "bad_prefix_right",
            "right exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_run",
                segment(vec![run_seg(custom())], Boundary::None, Boundary::None),
            ),
            "bad_segment_run",
            "segments[0].charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_delimited",
                segment(
                    vec![delimited_seg(custom())],
                    Boundary::None,
                    Boundary::None,
                ),
            ),
            "bad_segment_delimited",
            "segments[0].charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_repeat",
                segment(
                    vec![Seg::Repeat {
                        item: Box::new(run_seg(custom())),
                        min: 1,
                        max: 2,
                        sep: None,
                        capture: false,
                    }],
                    Boundary::None,
                    Boundary::None,
                ),
            ),
            "bad_segment_repeat",
            "segments[0].item.charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_left",
                segment(
                    vec![run_seg(Charset::Token)],
                    Boundary::Exclude(custom()),
                    Boundary::None,
                ),
            ),
            "bad_segment_left",
            "left exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_right",
                segment(
                    vec![run_seg(Charset::Token)],
                    Boundary::None,
                    Boundary::Exclude(custom()),
                ),
            ),
            "bad_segment_right",
            "right exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_context_value",
                context(vec![run_seg(custom())], Boundary::None, Boundary::None),
            ),
            "bad_context_value",
            "value_segments[0].charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_context_repeat",
                context(
                    vec![Seg::Repeat {
                        item: Box::new(run_seg(custom())),
                        min: 1,
                        max: 2,
                        sep: None,
                        capture: false,
                    }],
                    Boundary::None,
                    Boundary::None,
                ),
            ),
            "bad_context_repeat",
            "value_segments[0].item.charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_context_left",
                context(
                    vec![run_seg(Charset::Token)],
                    Boundary::Exclude(custom()),
                    Boundary::None,
                ),
            ),
            "bad_context_left",
            "left exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_context_right",
                context(
                    vec![run_seg(Charset::Token)],
                    Boundary::None,
                    Boundary::Exclude(custom()),
                ),
            ),
            "bad_context_right",
            "right exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_literals_left",
                literals(Boundary::Exclude(custom()), Boundary::None),
            ),
            "bad_literals_left",
            "left exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_literals_right",
                literals(Boundary::None, Boundary::Exclude(custom())),
            ),
            "bad_literals_right",
            "right exclude charset",
            &bad,
        );
    }
}

#[test]
fn valid_custom_and_named_charsets_preserve_matches_across_scan_apis() {
    let all_ascii: String = (0u8..128).map(char::from).collect();
    assert!(Charset::from_chars(&all_ascii).is_some());
    // Rule name, default label, default `***` replacement, and the `sk-`
    // prefix are charged beside the repeated charset, so this fills the
    // budget as closely as a whole three-byte spelling allows.
    let repeated = "ab-".repeat((MAX_SPEC_BYTES - 12) / 3);
    struct Case {
        label: &'static str,
        charset: Charset,
        text: &'static str,
        expected: &'static str,
        spans: Vec<(usize, usize)>,
    }
    let cases = [
        Case {
            label: "named",
            charset: Charset::Token,
            text: "x sk-ab.cd",
            expected: "x ***.cd",
            spans: vec![(2, 7)],
        },
        Case {
            label: "small_custom",
            charset: Charset::from_chars("ab-").expect("ascii custom"),
            text: "x sk-ab.cd",
            expected: "x ***.cd",
            spans: vec![(2, 7)],
        },
        Case {
            label: "repeated_custom",
            charset: Charset::Custom(repeated),
            text: "x sk-ab.cd",
            expected: "x ***.cd",
            spans: vec![(2, 7)],
        },
        Case {
            label: "full_ascii_custom",
            charset: Charset::Custom(all_ascii.clone()),
            text: "x sk-ab.cd",
            expected: "x ***d",
            spans: vec![(2, 9)],
        },
    ];
    for Case {
        label,
        charset: tail_charset,
        text,
        expected,
        spans: expected_spans,
    } in cases
    {
        let redactor = compile(vec![rule(
            "tag",
            RuleSpecKind::Prefix {
                prefixes: vec!["sk-".to_owned()],
                min_tail: 2,
                max_tail: Some(4),
                maximal: true,
                tail_charset,
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                escape_carveouts: false,
            },
        )]);
        assert_eq!(scrub(&redactor, text), expected, "{label} scrub");
        let spans = redactor.find_spans(text, true).expect("spans resolve");
        assert_eq!(geometry(&spans), expected_spans, "{label} spans");
        let report = redactor.scrub_report(text).expect("report runs");
        assert_eq!(report.text, expected, "{label} report text");
        assert_eq!(
            report.counts,
            vec![("tag".to_owned(), 1)],
            "{label} report counts"
        );
        assert_eq!(
            geometry(&report.spans),
            expected_spans,
            "{label} report spans"
        );
        let folded = redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scrub runs");
        assert_eq!(folded.as_ref(), expected, "{label} folded scrub");
        let folded_spans = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("folded spans resolve");
        assert_eq!(
            geometry(&folded_spans),
            expected_spans,
            "{label} folded spans"
        );
    }

    let controls = compile(vec![rule(
        "controls",
        RuleSpecKind::Prefix {
            prefixes: vec!["sk-".to_owned()],
            min_tail: 1,
            max_tail: None,
            maximal: true,
            tail_charset: Charset::Custom(all_ascii),
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
            escape_carveouts: false,
        },
    )]);
    assert_eq!(scrub(&controls, "sk-\u{1}\u{7f}"), "***");
    assert_eq!(scrub(&controls, "sk-a\u{e9}b"), "***\u{e9}b");
}

#[test]
fn custom_charset_charges_the_spec_budget_before_bitmap_deduplication() {
    // One-byte rule name + its default label + the default literal `***`.
    let overhead = 1 + 1 + 3;
    let at_budget = "a".repeat(MAX_SPEC_BYTES - overhead);
    let redactor = compile(vec![rule(
        "b",
        RuleSpecKind::Segment {
            segments: vec![Seg::Run {
                charset: Charset::Custom(at_budget),
                min: 1,
                max: None,
                maximal: true,
                capture: false,
            }],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    )]);
    assert_eq!(scrub(&redactor, "aaa"), "***");

    let over_budget = "a".repeat(MAX_SPEC_BYTES - overhead + 1);
    let err = CompiledRedactor::compile(
        vec![rule(
            "b",
            RuleSpecKind::Segment {
                segments: vec![Seg::Run {
                    charset: Charset::Custom(over_budget),
                    min: 1,
                    max: None,
                    maximal: true,
                    capture: false,
                }],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )],
        None,
        None,
    )
    .err()
    .expect("one byte past the spec budget must be refused");
    assert_eq!(err.kind(), RedactorErrorKind::Refused);
    assert!(err.message().contains("budget"), "{}", err.message());
}
