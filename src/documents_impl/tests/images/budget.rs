//! Input ceilings, option validation, the unique-source budget/cache state
//! machine, diagnostics, text normalization, and result formatting.

use super::super::retained_allocation::measure_retained;
use super::fixtures::*;
use super::*;

#[test]
fn max_bytes_rejects_before_input_scanning() {
    let bytes = b"plain text with no authoritative format marker";
    let options = DocumentImagesOptions::default().with_max_bytes(bytes.len() - 1);
    let mut reader = CountingReader::new(bytes.to_vec());
    let len = reader.len();
    let err = document_images_reader(&mut reader, len, None, None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("ceiling"), "{err}");
    assert_eq!(
        reader.bytes_read(),
        0,
        "an explicit max_bytes refusal must not read the input"
    );

    let err = document_images(bytes, None, None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("ceiling"), "{err}");
}

#[test]
fn max_bytes_admits_the_exact_input_length_on_bytes_and_reader() {
    let html = b"<!DOCTYPE html><html></html>";
    for (label, result) in [
        (
            "bytes",
            document_images(
                html,
                None,
                Some("html"),
                &DocumentImagesOptions::default().with_max_bytes(html.len()),
            ),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(html),
                html.len() as u64,
                None,
                Some("html"),
                &DocumentImagesOptions::default().with_max_bytes(html.len()),
            ),
        ),
    ] {
        match result {
            Ok(result) => {
                assert_eq!(result.format, "html", "{label}");
                assert!(result.images.is_empty(), "{label}");
            }
            Err(err) => panic!("{label} rejected an exact-fit input: {err:?}"),
        }
    }

    let too_small = DocumentImagesOptions::default().with_max_bytes(html.len() - 1);
    for (label, result) in [
        (
            "bytes",
            document_images(html, None, Some("html"), &too_small),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(html),
                html.len() as u64,
                None,
                Some("html"),
                &too_small,
            ),
        ),
    ] {
        let err = result.unwrap_err();
        assert!(matches!(err, DocumentError::Convert(_)));
        assert!(err.to_string().contains("ceiling"), "{label}: {err}");
    }
}

#[test]
fn zero_limits_are_rejected_at_the_core_entry_points() {
    let html = b"<!DOCTYPE html><html></html>";
    for (name, options) in [
        (
            "max_bytes",
            DocumentImagesOptions::default().with_max_bytes(0),
        ),
        (
            "max_images",
            DocumentImagesOptions::default().with_max_images(0),
        ),
        (
            "max_image_bytes",
            DocumentImagesOptions::default().with_max_image_bytes(0),
        ),
        (
            "max_total_bytes",
            DocumentImagesOptions::default().with_max_total_bytes(0),
        ),
    ] {
        let err = document_images(html, None, Some("html"), &options).unwrap_err();
        assert!(matches!(err, DocumentError::Convert(_)));
        assert_eq!(err.to_string(), format!("{name} must be positive"));
        let mut reader = std::io::Cursor::new(html);
        let err =
            document_images_reader(&mut reader, html.len() as u64, None, Some("html"), &options)
                .unwrap_err();
        assert_eq!(err.to_string(), format!("{name} must be positive"));
        assert!(matches!(
            document_images(
                b"",
                None,
                Some("pdf"),
                &DocumentImagesOptions::default().with_max_images(0),
            ),
            Err(DocumentError::Convert(_))
        ));
    }
}

#[test]
fn max_images_counts_only_admitted_placements_and_flags_the_next() {
    let mut collector = ImagesCollector::new(make_limits(true, 2, 1024, 1024 * 1024));
    for index in 0..2 {
        assert_eq!(
            collector
                .admit_placement(
                    &format!("k{index}"),
                    placement(&format!("loc{index}")),
                    html_origin("image/png"),
                    bounded_source(vec![b'a'; 4]),
                )
                .unwrap(),
            PlacementOutcome::Emitted
        );
    }
    assert!(!collector.is_stopped());
    assert_eq!(
        collector
            .admit_placement(
                "k2",
                placement("loc2"),
                html_origin("image/png"),
                bounded_source(vec![b'a'; 4]),
            )
            .unwrap(),
        PlacementOutcome::Stopped
    );
    assert!(collector.is_stopped());
    let result = collector.finish("docx");
    assert_eq!(result.images.len(), 2);
    assert!(result.entries_truncated);
    assert!(!result.bytes_truncated);

    // Oversize and malformed placements never consume an output slot.
    let mut collector = ImagesCollector::new(make_limits(true, 1, 4, 1024));
    assert_eq!(
        collector
            .admit_placement(
                "over",
                placement("a"),
                html_origin("image/png"),
                bounded_source(vec![b'x'; 5]),
            )
            .unwrap(),
        PlacementOutcome::SkippedOversize
    );
    assert_eq!(
        collector
            .admit_placement("bad", placement("b"), html_origin("image/png"), |_| {
                Ok(SourceRead::Malformed {
                    inspected: 2,
                    diagnostic: "broken".into(),
                })
            },)
            .unwrap(),
        PlacementOutcome::Unreadable
    );
    assert_eq!(
        collector
            .admit_placement(
                "good",
                placement("c"),
                html_origin("image/png"),
                bounded_source(vec![b'g'; 4]),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    assert!(!collector.is_stopped());
    // A later oversize placement after the cap still does not cut the
    // placement budget; only a second admissible placement would.
    assert_eq!(
        collector
            .admit_placement("stored", placement("d"), ooxml_origin(None), |_| Ok(
                SourceRead::StoredOversize
            ),)
            .unwrap(),
        PlacementOutcome::SkippedOversize
    );
    let result = collector.finish("docx");
    assert_eq!(result.images.len(), 1);
    assert_eq!(result.skipped_oversized, 2);
    assert_eq!(result.unreadable_parts, vec!["b: broken".to_string()]);
    assert!(!result.entries_truncated);
}

#[test]
fn max_image_bytes_skips_oversize_and_extracts_a_smaller_sibling() {
    let mut collector = ImagesCollector::new(make_limits(true, 10, 4, 10));
    assert_eq!(
        collector
            .admit_placement(
                "big",
                placement("big"),
                html_origin("image/png"),
                bounded_source(vec![b'b'; 5]),
            )
            .unwrap(),
        PlacementOutcome::SkippedOversize
    );
    assert_eq!(
        collector
            .admit_placement(
                "small",
                placement("small"),
                html_origin("image/png"),
                bounded_source(vec![b's'; 2]),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    let result = collector.finish("html");
    assert_eq!(result.images.len(), 1);
    assert_eq!(result.images[0].location.as_deref(), Some("small"));
    assert_eq!(result.images[0].size_bytes, 2);
    assert_eq!(result.skipped_oversized, 1);
    assert!(!result.entries_truncated);
    assert!(!result.bytes_truncated);
}

#[test]
fn max_total_bytes_charges_inspected_overflow_and_stops_at_the_total_bound() {
    // Per-image cap strictly tighter than the remaining total: two 5-byte
    // attempts each charge read_cap + 1 = 5, exhausting the 10-byte total.
    let mut collector = ImagesCollector::new(make_limits(true, 10, 4, 10));
    for key in ["a", "b"] {
        assert_eq!(
            collector
                .admit_placement(
                    key,
                    placement(key),
                    html_origin("image/png"),
                    bounded_source(vec![b'x'; 5]),
                )
                .unwrap(),
            PlacementOutcome::SkippedOversize
        );
    }
    assert_eq!(
        collector
            .admit_placement(
                "c",
                placement("c"),
                html_origin("image/png"),
                bounded_source(vec![b'x'; 1]),
            )
            .unwrap(),
        PlacementOutcome::Stopped
    );
    let result = collector.finish("html");
    assert!(result.images.is_empty());
    assert_eq!(result.skipped_oversized, 2);
    assert!(result.bytes_truncated);
    assert!(result.entries_truncated);

    // Equal-cap tie (max_image_bytes == remaining total) is total-budget
    // exhaustion, never a per-image skip.
    let mut tie = ImagesCollector::new(make_limits(true, 10, 4, 4));
    assert_eq!(
        tie.admit_placement(
            "tie",
            placement("tie"),
            html_origin("image/png"),
            bounded_source(vec![b'x'; 5]),
        )
        .unwrap(),
        PlacementOutcome::Stopped
    );
    let result = tie.finish("html");
    assert_eq!(result.skipped_oversized, 0);
    assert!(result.bytes_truncated && result.entries_truncated);
    assert!(result.images.is_empty());

    // Exact fit at both caps is admitted.
    let mut exact = ImagesCollector::new(make_limits(true, 10, 4, 4));
    assert_eq!(
        exact
            .admit_placement(
                "exact",
                placement("exact"),
                html_origin("image/png"),
                bounded_source(vec![b'x'; 4]),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    let result = exact.finish("html");
    assert_eq!(result.images.len(), 1);
    assert!(!result.bytes_truncated);

    // Total exhaustion stops later smaller siblings deterministically.
    let mut prefix = ImagesCollector::new(make_limits(true, 10, 6, 6));
    assert_eq!(
        prefix
            .admit_placement(
                "first",
                placement("first"),
                html_origin("image/png"),
                bounded_source(vec![b'x'; 4]),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    assert_eq!(
        prefix
            .admit_placement(
                "second",
                placement("second"),
                html_origin("image/png"),
                bounded_source(vec![b'x'; 4]),
            )
            .unwrap(),
        PlacementOutcome::Stopped
    );
    assert_eq!(
        prefix
            .admit_placement(
                "small",
                placement("small"),
                html_origin("image/png"),
                bounded_source(vec![b'x'; 1]),
            )
            .unwrap(),
        PlacementOutcome::Stopped
    );
    let result = prefix.finish("html");
    assert_eq!(result.images.len(), 1);
    assert_eq!(result.images[0].location.as_deref(), Some("first"));
    assert!(result.bytes_truncated && result.entries_truncated);
}

#[test]
fn stored_oversize_shortcut_charges_zero_bytes() {
    let mut collector = ImagesCollector::new(make_limits(true, 10, 4, 4));
    assert_eq!(collector.limits().max_image_bytes, 4);
    assert_eq!(
        collector
            .admit_placement("stored", placement("stored"), ooxml_origin(None), |_| Ok(
                SourceRead::StoredOversize
            ),)
            .unwrap(),
        PlacementOutcome::SkippedOversize
    );
    // If the shortcut had charged anything, this exact-fit sibling could not
    // be admitted under the 4-byte total budget.
    assert_eq!(
        collector
            .admit_placement(
                "fit",
                placement("fit"),
                html_origin("image/png"),
                bounded_source(vec![b'x'; 4]),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    let result = collector.finish("docx");
    assert_eq!(result.images.len(), 1);
    assert_eq!(result.skipped_oversized, 1);
    assert!(!result.bytes_truncated);
}

#[test]
fn cached_sources_charge_zero_bytes_and_share_one_arc_payload() {
    let mut collector = ImagesCollector::new(make_limits(true, 10, 128, 128));
    for index in 0..3 {
        assert_eq!(
            collector
                .admit_placement(
                    "same",
                    placement(&format!("loc{index}")),
                    html_origin("image/png"),
                    bounded_source(png(3, 4)),
                )
                .unwrap(),
            PlacementOutcome::Emitted
        );
    }
    let result = collector.finish("docx");
    assert_eq!(result.images.len(), 3);
    assert_eq!(
        result
            .images
            .iter()
            .map(|img| img.size_bytes)
            .sum::<usize>(),
        3 * png(3, 4).len()
    );
    assert!(result.images[0].size_bytes > 8);
    assert!(!result.bytes_truncated);
    assert!(!result.entries_truncated);
    let first = result.images[0].data.as_ref().expect("include_bytes true");
    for (index, image) in result.images.iter().enumerate() {
        assert_eq!(image.index, index);
        let data = image.data.as_ref().expect("include_bytes true");
        assert!(Arc::ptr_eq(first, data));
        assert_eq!(image.sha256, result.images[0].sha256);
        assert_eq!(
            image.location.as_deref(),
            Some(format!("loc{index}").as_str())
        );
    }
    assert_eq!(
        result.images[0].sha256,
        const_hex::encode(Sha256::digest(png(3, 4)))
    );

    // Cached oversized and unreadable hits also charge zero bytes and
    // rediagnose per placement without re-running the fetch.
    let mut cached = ImagesCollector::new(make_limits(true, 10, 4, 7));
    assert_eq!(
        cached
            .admit_placement(
                "over",
                placement("o1"),
                html_origin("image/png"),
                bounded_source(vec![b'x'; 5]),
            )
            .unwrap(),
        PlacementOutcome::SkippedOversize
    );
    // The oversize attempt charged 5 of the 7-byte total; reusing the source
    // must not charge again. The malformed source then charges one byte, and
    // its cache hit must also charge zero so a 1-byte unique sibling still fits.
    assert_eq!(
        cached
            .admit_placement(
                "over",
                placement("o2"),
                html_origin("image/png"),
                |_| panic!("cache hit must not fetch"),
            )
            .unwrap(),
        PlacementOutcome::SkippedOversize
    );
    assert_eq!(
        cached
            .admit_placement("bad", placement("b1"), html_origin("image/png"), |_| {
                Ok(SourceRead::Malformed {
                    inspected: 1,
                    diagnostic: "unreadable source".into(),
                })
            },)
            .unwrap(),
        PlacementOutcome::Unreadable
    );
    assert_eq!(
        cached
            .admit_placement(
                "bad",
                placement("b2"),
                html_origin("image/png"),
                |_| panic!("cache hit must not fetch"),
            )
            .unwrap(),
        PlacementOutcome::Unreadable
    );
    assert_eq!(
        cached
            .admit_placement(
                "small",
                placement("s"),
                html_origin("image/png"),
                bounded_source(vec![b's'; 1]),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    let result = cached.finish("html");
    assert_eq!(result.images.len(), 1);
    assert_eq!(result.skipped_oversized, 2);
    assert_eq!(
        result.unreadable_parts,
        vec![
            "b1: unreadable source".to_string(),
            "b2: unreadable source".to_string()
        ]
    );
    assert!(!result.bytes_truncated);
}

#[test]
fn html_source_cache_keys_stay_bounded_for_payload_sized_urls() {
    assert!(
        std::mem::size_of::<SourceKey>() <= 32,
        "cache keys must stay fixed-size rather than retain full source identities"
    );
    let huge_url = format!("data:image/png,{}", "A".repeat(1024 * 1024));
    let mut collector = ImagesCollector::new(make_limits(true, 4, 4, 4));
    let ((), retained) = measure_retained(|| {
        assert_eq!(
            collector
                .admit_placement(
                    SourceKey::html_url(&huge_url),
                    placement("first"),
                    html_origin("image/png"),
                    bounded_source(vec![b'x'; 4]),
                )
                .unwrap(),
            PlacementOutcome::Emitted
        );
        assert_eq!(
            collector
                .admit_placement(
                    SourceKey::html_url(&huge_url),
                    placement("repeat"),
                    html_origin("image/png"),
                    |_| panic!("cache hit must not fetch"),
                )
                .unwrap(),
            PlacementOutcome::Emitted
        );
    });
    assert!(
        retained.live_bytes < 64 * 1024,
        "caching a {}-byte data URL retained {} live bytes",
        huge_url.len(),
        retained.live_bytes
    );
    let result = collector.finish("html");
    assert_eq!(result.images.len(), 2);
    assert!(Arc::ptr_eq(
        result.images[0].data.as_ref().expect("data"),
        result.images[1].data.as_ref().expect("data")
    ));
    assert!(!result.bytes_truncated);
}

#[test]
fn unreadable_parts_cap_at_one_hundred_and_stop_on_the_101st() {
    let mut collector = ImagesCollector::new(make_limits(true, 10_000, 1024, 1024 * 1024));
    for index in 0..100 {
        assert_eq!(
            collector
                .admit_placement(
                    &format!("bad{index}"),
                    placement("bad"),
                    html_origin("image/png"),
                    move |_| {
                        Ok(SourceRead::Malformed {
                            inspected: 0,
                            diagnostic: format!("bad {index}"),
                        })
                    },
                )
                .unwrap(),
            PlacementOutcome::Unreadable
        );
    }
    assert!(!collector.is_stopped());
    assert_eq!(
        collector
            .admit_placement("bad100", placement("bad"), html_origin("image/png"), |_| {
                Ok(SourceRead::Malformed {
                    inspected: 0,
                    diagnostic: "bad 100".into(),
                })
            },)
            .unwrap(),
        PlacementOutcome::Stopped
    );
    assert!(collector.is_stopped());
    assert_eq!(
        collector
            .admit_placement(
                "good",
                placement("good"),
                html_origin("image/png"),
                bounded_source(vec![b'g'; 1]),
            )
            .unwrap(),
        PlacementOutcome::Stopped
    );
    let result = collector.finish("html");
    assert_eq!(result.unreadable_parts.len(), 100);
    assert_eq!(result.unreadable_parts[99], "bad: bad 99");
    assert!(result.entries_truncated);
    assert!(!result.bytes_truncated);
    assert!(result.images.is_empty());
}

#[test]
fn human_text_fields_normalize_and_cap_at_32768_scalars() {
    let mut collector = ImagesCollector::new(make_limits(true, 10, 1024, 1024 * 1024));
    let mut slot0 = placement("loc");
    slot0.section_label = Some("\u{007F}A\t B \n".into());
    slot0.heading = Some("  Head\u{0000}ing\t\n".into());
    slot0.alt_text = Some(" \t  ".into());
    slot0.caption = Some("\n \u{0001}".into());
    assert_eq!(
        collector
            .admit_placement(
                "png",
                slot0,
                html_origin("image/png"),
                bounded_source(png(1, 1)),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    let result = collector.finish("html");
    let image = &result.images[0];
    assert_eq!(image.section_label.as_deref(), Some("A B"));
    assert_eq!(image.heading.as_deref(), Some("Head ing"));
    assert_eq!(image.alt_text.as_deref(), Some(""));
    assert_eq!(image.caption, None);
    assert!(!result.text_truncated);

    // Exact 32,768 scalar boundary is admitted untouched; 32,769 is cut and
    // flags text_truncated.
    let exact = "😀".repeat(DEFAULT_STRUCTURE_FIELD_CHARS);
    let over = "😀".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let mut boundary = ImagesCollector::new(make_limits(true, 10, 1024, 1024 * 1024));
    let mut exact_placement = placement("exact");
    exact_placement.heading = Some(exact);
    assert_eq!(
        boundary
            .admit_placement(
                "one",
                exact_placement,
                html_origin("image/png"),
                bounded_source(png(1, 1)),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    let result = boundary.finish("html");
    assert_eq!(
        result.images[0].heading.as_deref().unwrap().chars().count(),
        DEFAULT_STRUCTURE_FIELD_CHARS
    );
    assert!(!result.text_truncated);

    let mut boundary = ImagesCollector::new(make_limits(true, 10, 1024, 1024 * 1024));
    let mut over_placement = placement("over");
    over_placement.alt_text = Some(over);
    assert_eq!(
        boundary
            .admit_placement(
                "one",
                over_placement,
                html_origin("image/png"),
                bounded_source(png(1, 1)),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    let result = boundary.finish("html");
    assert_eq!(
        result.images[0]
            .alt_text
            .as_deref()
            .unwrap()
            .chars()
            .count(),
        DEFAULT_STRUCTURE_FIELD_CHARS
    );
    assert!(result.text_truncated);

    // A collapsed space plus the next character needs two scalars of
    // lookahead: the field is still cut when whitespace starts at the cap.
    let mut whitespace_boundary = ImagesCollector::new(make_limits(true, 10, 1024, 1024 * 1024));
    let mut whitespace_placement = placement("whitespace");
    whitespace_placement.heading = Some(format!(
        "{} next",
        "h".repeat(DEFAULT_STRUCTURE_FIELD_CHARS)
    ));
    assert_eq!(
        whitespace_boundary
            .admit_placement(
                "one",
                whitespace_placement,
                html_origin("image/png"),
                bounded_source(png(1, 1)),
            )
            .unwrap(),
        PlacementOutcome::Emitted
    );
    let result = whitespace_boundary.finish("html");
    assert_eq!(
        result.images[0].heading.as_deref().unwrap().chars().count(),
        DEFAULT_STRUCTURE_FIELD_CHARS
    );
    assert!(result.text_truncated);

    // Oversized diagnostics are capped and set text_truncated too.
    let mut diagnostic_collector = ImagesCollector::new(make_limits(true, 10, 1024, 1024 * 1024));
    let huge_diagnostic = "d".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    assert_eq!(
        diagnostic_collector
            .admit_placement(
                "bad",
                placement("bad"),
                html_origin("image/png"),
                move |_| {
                    Ok(SourceRead::Malformed {
                        inspected: 0,
                        diagnostic: huge_diagnostic,
                    })
                },
            )
            .unwrap(),
        PlacementOutcome::Unreadable
    );
    let result = diagnostic_collector.finish("html");
    assert_eq!(
        result.unreadable_parts[0].chars().count(),
        DEFAULT_STRUCTURE_FIELD_CHARS
    );
    assert!(result.text_truncated);

    // Hostile provenance cannot crowd the actual failure reason out of the
    // bounded diagnostic.
    let mut context_collector = ImagesCollector::new(make_limits(true, 10, 1024, 1024 * 1024));
    assert_eq!(
        context_collector
            .admit_placement(
                "bad-context",
                placement(&"l".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 100)),
                html_origin("image/png"),
                |_| {
                    Ok(SourceRead::Malformed {
                        inspected: 0,
                        diagnostic: "broken".into(),
                    })
                },
            )
            .unwrap(),
        PlacementOutcome::Unreadable
    );
    let result = context_collector.finish("html");
    assert_eq!(
        result.unreadable_parts[0].chars().count(),
        DEFAULT_STRUCTURE_FIELD_CHARS
    );
    assert!(result.unreadable_parts[0].ends_with(": broken"));
    assert!(result.text_truncated);
}

#[test]
fn include_bytes_modes_have_full_metadata_and_flag_parity() {
    fn run(include_bytes: bool) -> DocumentImagesResult {
        let mut collector = ImagesCollector::new(make_limits(include_bytes, 3, 100, 250));
        let png_bytes = png(1, 1);
        // Admitted source, cached repeat, stored oversize, malformed sibling,
        // per-image oversize sibling, and a fourth admissible placement that
        // the placement cap stops.
        let mut first = placement("first");
        first.source_path = Some("word/media/image1.png".into());
        first.heading = Some("Heading".into());
        first.alt_text = Some("Alt".into());
        collector
            .admit_placement(
                "img",
                first,
                ooxml_origin(Some("image/png")),
                bounded_source(png_bytes.clone()),
            )
            .unwrap();
        let mut second = placement("second");
        second.caption = Some("Caption".into());
        collector
            .admit_placement(
                "img",
                second,
                ooxml_origin(Some("image/png")),
                bounded_source(png_bytes.clone()),
            )
            .unwrap();
        collector
            .admit_placement("stored", placement("stored"), ooxml_origin(None), |_| {
                Ok(SourceRead::StoredOversize)
            })
            .unwrap();
        collector
            .admit_placement(
                "bad",
                placement("bad"),
                ooxml_origin(Some("image/png")),
                |_| {
                    Ok(SourceRead::Malformed {
                        inspected: 1,
                        diagnostic: "malformed part".into(),
                    })
                },
            )
            .unwrap();
        collector
            .admit_placement(
                "oversize",
                placement("oversize"),
                ooxml_origin(Some("image/png")),
                bounded_source(vec![b'x'; 101]),
            )
            .unwrap();
        collector
            .admit_placement(
                "third",
                placement("third"),
                ooxml_origin(Some("image/png")),
                bounded_source(png(2, 2)),
            )
            .unwrap();
        collector
            .admit_placement(
                "fourth",
                placement("fourth"),
                ooxml_origin(Some("image/png")),
                bounded_source(b"tiny".to_vec()),
            )
            .unwrap();
        collector.finish("docx")
    }

    let with_bytes = run(true);
    let without_bytes = run(false);
    assert_eq!(with_bytes.format, without_bytes.format);
    assert_eq!(with_bytes.images.len(), without_bytes.images.len());
    assert_eq!(
        with_bytes.entries_truncated,
        without_bytes.entries_truncated
    );
    assert_eq!(with_bytes.bytes_truncated, without_bytes.bytes_truncated);
    assert_eq!(with_bytes.text_truncated, without_bytes.text_truncated);
    assert_eq!(
        with_bytes.skipped_oversized,
        without_bytes.skipped_oversized
    );
    assert_eq!(with_bytes.unreadable_parts, without_bytes.unreadable_parts);
    assert_eq!(with_bytes.images.len(), 3);
    assert!(with_bytes.entries_truncated);
    assert_eq!(with_bytes.skipped_oversized, 2);
    assert_eq!(
        with_bytes.unreadable_parts,
        vec!["bad: malformed part".to_string()]
    );
    for (with, without) in with_bytes.images.iter().zip(&without_bytes.images) {
        assert_eq!(with.index, without.index);
        assert_eq!(with.media_type, without.media_type);
        assert_eq!(with.format, without.format);
        assert_eq!(with.width_px, without.width_px);
        assert_eq!(with.height_px, without.height_px);
        assert_eq!(with.dpi, without.dpi);
        assert_eq!(with.size_bytes, without.size_bytes);
        assert_eq!(with.sha256, without.sha256);
        assert_eq!(with.source_path, without.source_path);
        assert_eq!(with.location, without.location);
        assert_eq!(with.section, without.section);
        assert_eq!(with.section_label, without.section_label);
        assert_eq!(with.heading, without.heading);
        assert_eq!(with.alt_text, without.alt_text);
        assert_eq!(with.caption, without.caption);
        assert!(with.data.is_some());
        assert!(without.data.is_none());
        assert_eq!(with.size_bytes, with.data.as_ref().unwrap().len());
    }
    assert_eq!(
        with_bytes.images[0].data.as_ref().unwrap().as_ref(),
        png(1, 1).as_slice()
    );
}

#[test]
fn manual_debug_is_bounded_never_dumps_bytes_and_previews_three_entries() {
    let large_payload = vec![b'S'; 4_096];
    let image = DocumentImage {
        index: 0,
        media_type: "image/png".into(),
        format: Some("png"),
        width_px: Some(1),
        height_px: Some(1),
        dpi: None,
        size_bytes: large_payload.len(),
        sha256: "a".repeat(64),
        source_path: Some("word/media/image1.png".into()),
        location: Some("word/document.xml#rId1".into()),
        section: 0,
        section_label: None,
        heading: Some("H".repeat(5_000)),
        alt_text: Some("A".repeat(5_000)),
        caption: Some("C".repeat(5_000)),
        data: Some(Arc::from(large_payload.clone())),
    };
    let debug = format!("{image:?}");
    assert!(debug.contains("<4096 bytes>"), "{debug}");
    assert!(
        !debug.contains(&"S".repeat(64)),
        "raw bytes leaked into Debug"
    );
    assert!(
        !debug.contains(&"H".repeat(500)),
        "string preview was not bounded"
    );
    assert!(debug.contains("..."), "cut preview should show an ellipsis");
    assert!(
        debug.len() < 2_000,
        "Debug output was not bounded: {}",
        debug.len()
    );

    let no_bytes = DocumentImage {
        data: None,
        ..image.clone()
    };
    assert!(format!("{no_bytes:?}").contains("data: None"));

    let images: Vec<DocumentImage> = (0..5)
        .map(|index| DocumentImage {
            index,
            location: Some(format!("loc{index}")),
            data: None,
            ..image.clone()
        })
        .collect();
    let result = DocumentImagesResult {
        format: "docx",
        images,
        entries_truncated: false,
        bytes_truncated: false,
        text_truncated: false,
        skipped_oversized: 0,
        unreadable_parts: (0..5).map(|index| format!("part{index}")).collect(),
    };
    let debug = format!("{result:?}");
    assert_eq!(debug.matches("DocumentImage {").count(), 3, "{debug}");
    assert!(debug.contains("... +2 more"), "{debug}");
    assert!(debug.contains("DocumentImagesResult"), "{debug}");
    assert!(!debug.contains("part3"), "{debug}");
    assert!(!debug.contains("part4"), "{debug}");
    assert!(!debug.contains(&"S".repeat(64)));
    assert!(
        debug.len() < 4_000,
        "result Debug was not bounded: {}",
        debug.len()
    );
}
