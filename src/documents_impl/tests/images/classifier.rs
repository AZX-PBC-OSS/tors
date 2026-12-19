//! Header-only image classification, format recognition, dimensions, DPI,
//! and truncation/fallback behaviour.

use super::fixtures::*;
use super::*;

#[test]
fn options_defaults_builders_and_constants_pin_the_contract() {
    let default = DocumentImagesOptions::default();
    assert!(default.include_bytes);
    assert_eq!(default.max_bytes, None);
    assert_eq!(default.max_images, None);
    assert_eq!(default.max_image_bytes, None);
    assert_eq!(default.max_total_bytes, None);
    let built = default
        .with_include_bytes(false)
        .with_max_bytes(7)
        .with_max_images(8)
        .with_max_image_bytes(9)
        .with_max_total_bytes(10);
    assert!(!built.include_bytes);
    assert_eq!(built.max_bytes, Some(7));
    assert_eq!(built.max_images, Some(8));
    assert_eq!(built.max_image_bytes, Some(9));
    assert_eq!(built.max_total_bytes, Some(10));
    assert_eq!(DEFAULT_MAX_DOCUMENT_IMAGES, 256);
    assert_eq!(MAX_DOCUMENT_IMAGES, 10_000);
    assert_eq!(DEFAULT_MAX_DOCUMENT_IMAGE_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_DOCUMENT_IMAGE_BYTES, 128 * 1024 * 1024);
    assert_eq!(DEFAULT_MAX_DOCUMENT_IMAGES_TOTAL_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_DOCUMENT_IMAGES_TOTAL_BYTES, 512 * 1024 * 1024);

    let clamped = ImageLimits::from_options(
        &DocumentImagesOptions::default()
            .with_max_images(usize::MAX)
            .with_max_image_bytes(usize::MAX)
            .with_max_total_bytes(usize::MAX),
    )
    .unwrap();
    assert_eq!(clamped.max_images, MAX_DOCUMENT_IMAGES);
    assert_eq!(clamped.max_image_bytes, MAX_DOCUMENT_IMAGE_BYTES);
    assert_eq!(clamped.max_total_bytes, MAX_DOCUMENT_IMAGES_TOTAL_BYTES);
    let defaults = ImageLimits::from_options(&DocumentImagesOptions::default()).unwrap();
    assert_eq!(defaults.max_images, DEFAULT_MAX_DOCUMENT_IMAGES);
    assert_eq!(defaults.max_image_bytes, DEFAULT_MAX_DOCUMENT_IMAGE_BYTES);
    assert_eq!(
        defaults.max_total_bytes,
        DEFAULT_MAX_DOCUMENT_IMAGES_TOTAL_BYTES
    );
    assert!(defaults.include_bytes);
}

#[test]
fn golden_raster_and_vector_formats_probe_canonical_metadata() {
    let cases: Vec<GoldenCase> = vec![
        (png(123, 321), "image/png", "png", Some((123, 321))),
        (jpeg(123, 321), "image/jpeg", "jpeg", Some((123, 321))),
        (gif(b"GIF87a", 64, 32), "image/gif", "gif", Some((64, 32))),
        (gif(b"GIF89a", 33, 44), "image/gif", "gif", Some((33, 44))),
        (webp_vp8(55, 66), "image/webp", "webp", Some((55, 66))),
        (webp_vp8l(77, 88), "image/webp", "webp", Some((77, 88))),
        (webp_vp8x(99, 111), "image/webp", "webp", Some((99, 111))),
        (bmp(120, 80, 0, 40), "image/bmp", "bmp", Some((120, 80))),
        (
            tiff(320, 240, false),
            "image/tiff",
            "tiff",
            Some((320, 240)),
        ),
        (tiff(640, 480, true), "image/tiff", "tiff", Some((640, 480))),
        (
            ico(&[(16, 16), (64, 32), (32, 32)]),
            "image/vnd.microsoft.icon",
            "ico",
            Some((64, 32)),
        ),
        (
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec(),
            "image/svg+xml",
            "svg",
            None,
        ),
        (emf(), "image/emf", "emf", None),
        (wmf_aldus(), "image/wmf", "wmf", None),
        (wmf_standard(1, 18), "image/wmf", "wmf", None),
        (wmf_standard(2, 18), "image/wmf", "wmf", None),
    ];
    for (bytes, media_type, format, dims) in cases {
        let classification = classify_image(&bytes, html_origin(media_type));
        assert_eq!(classification.media_type, media_type);
        assert_eq!(classification.format, Some(format));
        assert_eq!(classification.width_px, dims.map(|(w, _)| w));
        assert_eq!(classification.height_px, dims.map(|(_, h)| h));
        assert_eq!(classification.dpi, None);
        assert_eq!(classification.size_bytes, bytes.len());
        assert_eq!(
            classification.sha256,
            const_hex::encode(Sha256::digest(&bytes))
        );
        assert!(
            classification.diagnostics.is_empty(),
            "{media_type}: {:?}",
            classification.diagnostics
        );
    }
}

#[test]
fn truncation_at_every_offset_degrades_without_panicking() {
    let fixtures: Vec<(Vec<u8>, &str)> = vec![
        (png(123, 321), "image/png"),
        (jpeg(123, 321), "image/jpeg"),
        (gif(b"GIF89a", 33, 44), "image/gif"),
        (webp_vp8(55, 66), "image/webp"),
        (webp_vp8l(77, 88), "image/webp"),
        (webp_vp8x(99, 111), "image/webp"),
        (bmp(120, 80, 0, 40), "image/bmp"),
        (tiff(320, 240, false), "image/tiff"),
        (tiff(320, 240, true), "image/tiff"),
        (ico(&[(16, 16), (64, 32)]), "image/vnd.microsoft.icon"),
        (b"<svg/>".to_vec(), "image/svg+xml"),
        (b"<?xml version=\"1.0\"?>\n<svg/>".to_vec(), "image/svg+xml"),
        (b"\xEF\xBB\xBF<svg/>".to_vec(), "image/svg+xml"),
        (emf(), "image/emf"),
        (wmf_standard(1, 18), "image/wmf"),
    ];
    for (full, media_type) in fixtures {
        for len in 0..=full.len() {
            let classification = classify_image(&full[..len], html_origin(media_type));
            assert!(!classification.media_type.is_empty());
            assert_eq!(classification.size_bytes, len);
            assert_eq!(
                classification.sha256,
                const_hex::encode(Sha256::digest(&full[..len]))
            );
            if classification.format.is_none() {
                assert_eq!(classification.width_px, None);
                assert_eq!(classification.height_px, None);
                assert_eq!(classification.dpi, None);
            }
        }
        let complete = classify_image(&full, html_origin(media_type));
        assert!(complete.format.is_some(), "{media_type} at full length");
    }
}

#[test]
fn svg_variants_and_metafile_prefix_guards() {
    for svg in [
        b"<svg/>".as_slice(),
        b"<svg width=\"1\">".as_slice(),
        b"  \t\r\n<svg >".as_slice(),
        b"<?xml version=\"1.0\"?>\n<svg/>".as_slice(),
        b"\xEF\xBB\xBF<?xml version=\"1.0\"?><!-- c --><svg/>".as_slice(),
        b"<!-- lead --><!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"x\"><svg>".as_slice(),
        b"<?xml version=\"1.0\"?><!DOCTYPE svg [<!ENTITY x \"y\">]><!-- c --><svg>".as_slice(),
    ] {
        let classification = classify_image(svg, html_origin("image/svg+xml"));
        assert_eq!(classification.format, Some("svg"), "{svg:?}");
        assert_eq!(classification.media_type, "image/svg+xml");
        assert_eq!(classification.width_px, None);
        assert_eq!(classification.height_px, None);
        assert_eq!(classification.dpi, None);
    }
    for not_svg in [
        b"<svgx/>".as_slice(),
        b"<svg".as_slice(),
        b"<?xml version=\"1.0\" unfinished<svg/>".as_slice(),
        b"<!-- unterminated<svg/>".as_slice(),
        b"<!DOCTYPE svg".as_slice(),
        b"<!DOCTYPE html><svg/>".as_slice(),
        b"<div><svg/></div>".as_slice(),
    ] {
        let classification = classify_image(not_svg, html_origin("image/svg+xml"));
        assert_eq!(classification.format, None, "{not_svg:?}");
        assert_eq!(classification.media_type, "image/svg+xml");
    }
    // A 1 KiB whitespace lead cannot push <svg into the sniff window.
    let mut padded = vec![b' '; 1_024];
    padded.extend_from_slice(b"<svg/>");
    assert_eq!(
        classify_image(&padded, html_origin("image/svg+xml")).format,
        None
    );

    let short_emf = &emf()[..43];
    assert_eq!(
        classify_image(short_emf, html_origin("image/emf")).format,
        None
    );
    let mut wrong_emf = emf();
    wrong_emf[40..44].copy_from_slice(b" XMF");
    assert_eq!(
        classify_image(&wrong_emf, html_origin("image/emf")).format,
        None
    );
    let mut wrong_type = emf();
    wrong_type[0..4].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(
        classify_image(&wrong_type, html_origin("image/emf")).format,
        None
    );

    assert_eq!(
        classify_image(&wmf_standard(1, 17), html_origin("image/wmf")).format,
        None
    );
    assert_eq!(
        classify_image(&wmf_standard(2, 17), html_origin("image/wmf")).format,
        None
    );
    assert_eq!(
        classify_image(&wmf_standard(3, 18), html_origin("image/wmf")).format,
        None,
        "only the two WMF header versions are accepted"
    );
}

#[test]
fn bmp_signed_height_and_vp8_scale_bit_guards_hold() {
    let bottom_up = classify_image(&bmp(120, 80, 0, 40), html_origin("image/bmp"));
    assert_dimensions(&bottom_up, 120, 80);

    let top_down = classify_image(&bmp(120, -80, 0, 40), html_origin("image/bmp"));
    assert_dimensions(&top_down, 120, 80);
    let top_down_bitfields = classify_image(&bmp(120, -80, 3, 40), html_origin("image/bmp"));
    assert_dimensions(&top_down_bitfields, 120, 80);

    for malformed in [
        bmp(120, -80, 1, 40),
        bmp(120, i32::MIN, 0, 40),
        bmp(0, 80, 0, 40),
        bmp(-1, 80, 0, 40),
        bmp(120, 0, 0, 40),
        bmp(120, 80, 0, 12),
    ] {
        let classification = classify_image(&malformed, html_origin("image/bmp"));
        assert_eq!(classification.format, Some("bmp"));
        assert_eq!(classification.width_px, None);
        assert_eq!(classification.height_px, None);
        assert!(!classification.diagnostics.is_empty());
    }

    // VP8 raw width 0xC140 has scale bits 11 over dimension 320; height
    // 0x80F0 has scale bits 10 over dimension 240.
    let lossy = classify_image(
        &webp_vp8(0xC000 | 320, 0x8000 | 240),
        html_origin("image/webp"),
    );
    assert_eq!(lossy.width_px, Some(320));
    assert_eq!(lossy.height_px, Some(240));
    let zero_after_mask = classify_image(&webp_vp8(0x4000, 0x8000 | 10), html_origin("image/webp"));
    assert_eq!(zero_after_mask.width_px, None);
    assert_eq!(zero_after_mask.height_px, None);

    let mut short_chunk = webp_vp8(55, 66);
    short_chunk[16..20].copy_from_slice(&1u32.to_le_bytes());
    let short_chunk = classify_image(&short_chunk, html_origin("image/webp"));
    assert_eq!(short_chunk.format, Some("webp"));
    assert_eq!(short_chunk.width_px, None);
    assert_eq!(short_chunk.height_px, None);
    assert!(!short_chunk.diagnostics.is_empty());

    let mut large_valid = webp_vp8(55, 66);
    large_valid[16..20].copy_from_slice(&(2u32 * 1024 * 1024).to_le_bytes());
    large_valid.resize(2 * 1024 * 1024 + 20, 0);
    let riff_len = (large_valid.len() - 8) as u32;
    large_valid[4..8].copy_from_slice(&riff_len.to_le_bytes());
    let large_valid = classify_image(&large_valid, html_origin("image/webp"));
    assert_dimensions(&large_valid, 55, 66);

    let mut invalid_frame = webp_vp8(55, 66);
    invalid_frame[23..26].copy_from_slice(&[0, 0, 0]);
    let invalid_frame = classify_image(&invalid_frame, html_origin("image/webp"));
    assert_eq!(invalid_frame.format, Some("webp"));
    assert_eq!(invalid_frame.width_px, None);
    assert_eq!(invalid_frame.height_px, None);
    assert!(!invalid_frame.diagnostics.is_empty());

    let mut interframe = webp_vp8(55, 66);
    interframe[20] |= 1;
    let interframe = classify_image(&interframe, html_origin("image/webp"));
    assert_eq!(interframe.format, Some("webp"));
    assert_eq!(interframe.width_px, None);
    assert_eq!(interframe.height_px, None);
    assert!(!interframe.diagnostics.is_empty());
}

#[test]
fn ico_truncated_directory_degrades_to_unknown_dimensions() {
    let complete = ico(&[(16, 16), (64, 32)]);
    let full = classify_image(&complete, html_origin("image/vnd.microsoft.icon"));
    assert_dimensions(&full, 64, 32);

    for truncated_len in [22, 23, 37] {
        let truncated = classify_image(
            &complete[..truncated_len],
            html_origin("image/vnd.microsoft.icon"),
        );
        assert_eq!(truncated.format, Some("ico"));
        assert_eq!(truncated.width_px, None);
        assert_eq!(truncated.height_px, None);
        assert_eq!(truncated.dpi, None);
        assert!(!truncated.diagnostics.is_empty());
    }
}

#[test]
fn png_phys_and_jpeg_jfif_dpi_walkers_are_exact_and_bounded() {
    let png_96 = classify_image(
        &png_with_phys(10, 20, 3780, 3780, 1),
        html_origin("image/png"),
    );
    assert_eq!(png_96.width_px, Some(10));
    assert_eq!(png_96.height_px, Some(20));
    assert_eq!(png_96.dpi, Some(96));
    assert!(png_96.diagnostics.is_empty());

    let png_300 = classify_image(
        &png_with_phys(10, 20, 11811, 11811, 1),
        html_origin("image/png"),
    );
    assert_eq!(png_300.dpi, Some(300));

    for (x, y, unit) in [
        (3780, 3780, 0),
        (3780, 3781, 1),
        (0, 0, 1),
        (1, 1, 1),
        (3780, 3780, 2),
    ] {
        let classification =
            classify_image(&png_with_phys(10, 20, x, y, unit), html_origin("image/png"));
        assert_eq!(classification.dpi, None, "{x}/{y} unit {unit}");
        assert_eq!(classification.width_px, Some(10));
    }

    let absent = classify_image(&png(10, 20), html_origin("image/png"));
    assert_eq!(absent.dpi, None);

    for ancillary in [b"zTXt", b"iCCP"] {
        let classification = classify_image(
            &png_with_chunk_before_phys(10, 20, ancillary, b"not valid compressed data"),
            html_origin("image/png"),
        );
        assert_eq!(classification.dpi, Some(96), "{ancillary:?}");
        assert_eq!(classification.width_px, Some(10));
    }

    let jpeg_300 = classify_image(
        &jpeg_with_jfif(1, 300, 300, 12, 34),
        html_origin("image/jpeg"),
    );
    assert_eq!(jpeg_300.dpi, Some(300));
    assert_eq!(jpeg_300.width_px, Some(12));
    assert_eq!(jpeg_300.height_px, Some(34));
    let jpeg_cm = classify_image(
        &jpeg_with_jfif(2, 118, 118, 12, 34),
        html_origin("image/jpeg"),
    );
    assert_eq!(jpeg_cm.dpi, Some(300));
    for (units, x, y) in [(0, 300, 300), (1, 300, 299), (1, 0, 0), (3, 300, 300)] {
        let classification = classify_image(
            &jpeg_with_jfif(units, x, y, 12, 34),
            html_origin("image/jpeg"),
        );
        assert_eq!(classification.dpi, None, "units {units} {x}/{y}");
        assert_eq!(classification.width_px, Some(12));
    }
    let missing_jfif = classify_image(&jpeg(12, 34), html_origin("image/jpeg"));
    assert_eq!(missing_jfif.dpi, None);

    let mut later_jfif = vec![0xFF, 0xD8];
    later_jfif.extend(jpeg_segment(0xE0, b"not jfif"));
    later_jfif.extend(jpeg_segment(0xE0, &jfif_payload(1, 300, 300)));
    later_jfif.extend(jpeg_segment(0xC0, &jpeg_sof_payload(12, 34)));
    later_jfif.extend_from_slice(&[0xFF, 0xD9]);
    let found_later = classify_image(&later_jfif, html_origin("image/jpeg"));
    assert_eq!(found_later.dpi, Some(300));
    assert_eq!(found_later.width_px, Some(12));
}

#[test]
fn header_only_probe_handles_huge_canvases_corrupt_entropy_and_the_scan_cap() {
    let huge = classify_image(&png(100_000, 100_000), html_origin("image/png"));
    assert_eq!(huge.width_px, Some(100_000));
    assert_eq!(huge.height_px, Some(100_000));
    assert!(huge.diagnostics.is_empty());

    let corrupt_png = classify_image(&png(7, 9), html_origin("image/png"));
    assert_eq!(
        (corrupt_png.width_px, corrupt_png.height_px),
        (Some(7), Some(9))
    );
    assert!(corrupt_png.diagnostics.is_empty());

    // 20 APP1 segments push the SOF header past the 1 MiB scan cap.
    let mut long_header = vec![0xFF, 0xD8];
    let filler = vec![0x5A; 60_000];
    for _ in 0..20 {
        long_header.extend(jpeg_segment(0xE1, &filler));
    }
    long_header.extend(jpeg_segment(0xC0, &jpeg_sof_payload(12, 34)));
    long_header.extend_from_slice(&[0xFF, 0xD9]);
    assert!(long_header.len() > IMAGE_HEADER_SCAN_CAP);
    let capped = classify_image(&long_header, html_origin("image/jpeg"));
    assert_eq!(capped.format, Some("jpeg"));
    assert_eq!(capped.media_type, "image/jpeg");
    assert_eq!(capped.width_px, None);
    assert_eq!(capped.height_px, None);
    assert_eq!(capped.dpi, None);
    assert_eq!(capped.size_bytes, long_header.len());
    assert_eq!(
        capped.sha256,
        const_hex::encode(Sha256::digest(&long_header))
    );
    assert!(
        capped.diagnostics.iter().any(|diag| diag.contains("1 MiB")),
        "{:?}",
        capped.diagnostics
    );

    // The budget collector retains exact bytes and hashes under the cap.
    let mut collector =
        ImagesCollector::new(make_limits(true, 8, 8 * 1024 * 1024, 64 * 1024 * 1024));
    let outcome = collector
        .admit_placement(
            "word/media/capped.jpeg",
            ImagePlacement {
                source_path: Some("word/media/capped.jpeg".into()),
                ..ImagePlacement::default()
            },
            ooxml_origin(Some("image/jpeg")),
            bounded_source(long_header.clone()),
        )
        .unwrap();
    assert_eq!(outcome, PlacementOutcome::Emitted);
    let result = collector.finish("docx");
    assert_eq!(result.images.len(), 1);
    let image = &result.images[0];
    assert_eq!(image.size_bytes, long_header.len());
    assert_eq!(
        image.sha256,
        const_hex::encode(Sha256::digest(&long_header))
    );
    assert_eq!(
        image.data.as_deref(),
        Some(long_header.as_slice()),
        "exact bytes retained even when the header scan caps"
    );
    assert_eq!(image.width_px, None);
    assert_eq!(image.dpi, None);
    assert_eq!(result.unreadable_parts.len(), 1);
    assert!(
        result.unreadable_parts[0].contains("word/media/capped.jpeg"),
        "the degraded header diagnostic does not identify its placement: {:?}",
        result.unreadable_parts
    );
}

#[test]
fn unrecognized_and_non_image_fallbacks_follow_origin_rules() {
    let arbitrary: &[u8] = b"not an image at all";
    let declared = classify_image(arbitrary, html_origin("image/avif"));
    assert_eq!(declared.media_type, "image/avif");
    assert_eq!(declared.format, None);
    assert_eq!(declared.width_px, None);
    assert_eq!(declared.height_px, None);
    assert_eq!(declared.dpi, None);
    assert!(declared.diagnostics.is_empty());

    for partial_signature in [
        b"\x89PNG".as_slice(),
        b"\x89PNG\r\n\x1a".as_slice(),
        b"\x89PNGxxxx".as_slice(),
        b"GIF8".as_slice(),
        b"GIF8xx".as_slice(),
    ] {
        let classification = classify_image(partial_signature, html_origin("image/png"));
        assert_eq!(classification.format, None, "{partial_signature:?}");
        assert_eq!(classification.media_type, "image/png");
        assert_eq!(classification.width_px, None);
    }

    let lying_html = classify_image(&png(3, 4), html_origin("image/jpeg"));
    assert_eq!(lying_html.media_type, "image/png");
    assert_eq!(lying_html.format, Some("png"));
    assert_eq!(
        (lying_html.width_px, lying_html.height_px),
        (Some(3), Some(4))
    );
    assert!(!lying_html.diagnostics.is_empty());

    let empty_html = classify_image(b"", html_origin("image/png"));
    assert_eq!(empty_html.media_type, "image/png");
    assert_eq!(empty_html.format, None);
    assert_eq!(
        (empty_html.width_px, empty_html.height_px, empty_html.dpi),
        (None, None, None)
    );
    assert_eq!(empty_html.size_bytes, 0);
    assert_eq!(empty_html.sha256, EMPTY_SHA256);
    assert!(empty_html.diagnostics.is_empty());

    let retained = classify_image(arbitrary, ooxml_origin(Some("image/vnd.ms-photo")));
    assert_eq!(retained.media_type, "image/vnd.ms-photo");
    assert_eq!(retained.format, None);
    assert!(retained.diagnostics.is_empty());

    for (declared_type, brand) in [
        ("image/avif", b"avif".as_slice()),
        ("image/heic", b"heic".as_slice()),
    ] {
        let mut bytes = vec![0u8; 24];
        bytes[4..8].copy_from_slice(b"ftyp");
        bytes[8..12].copy_from_slice(brand);
        let classification = classify_image(&bytes, ooxml_origin(Some(declared_type)));
        assert_eq!(classification.media_type, declared_type);
        assert_eq!(classification.format, None);
        assert_eq!(classification.width_px, None);
        assert!(classification.diagnostics.is_empty());
    }
    let jxl = classify_image(b"\xFF\x0A", ooxml_origin(Some("image/jxl")));
    assert_eq!(jxl.media_type, "image/jxl");
    assert_eq!(jxl.format, None);
    assert!(jxl.diagnostics.is_empty());

    for truncated_len in [8, 11] {
        let mut truncated = vec![0u8; truncated_len];
        truncated[4..8].copy_from_slice(b"ftyp");
        let classification = classify_image(&truncated, ooxml_origin(Some("image/avif")));
        assert_eq!(classification.media_type, "image/avif");
        assert_eq!(classification.format, None);
        assert!(
            classification.diagnostics.is_empty(),
            "a brand-less ftyp prefix cannot establish a non-image container"
        );
    }

    let mut mp4 = vec![0u8; 24];
    mp4[4..8].copy_from_slice(b"ftyp");
    mp4[8..12].copy_from_slice(b"mp42");
    let mut wave = vec![0u8; 16];
    wave[0..4].copy_from_slice(b"RIFF");
    wave[8..12].copy_from_slice(b"WAVE");
    for (label, bytes) in [
        ("mp4", mp4),
        ("wave", wave),
        ("pdf", b"%PDF-1.7".to_vec()),
        ("elf", b"\x7FELF\x02\x01".to_vec()),
        ("zip", vec![0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0]),
    ] {
        let classification = classify_image(&bytes, ooxml_origin(Some("image/png")));
        assert_eq!(
            classification.media_type, "application/octet-stream",
            "{label}"
        );
        assert_eq!(classification.format, None, "{label}");
        assert!(!classification.diagnostics.is_empty(), "{label}");
    }

    for origin in [
        ooxml_origin(None),
        ooxml_origin(Some("application/octet-stream")),
        ooxml_origin(Some("image/")),
    ] {
        let classification = classify_image(arbitrary, origin);
        assert_eq!(classification.media_type, "application/octet-stream");
        assert_eq!(classification.format, None);
        assert!(!classification.diagnostics.is_empty());
    }

    let lying_ooxml = classify_image(&png(5, 6), ooxml_origin(Some("image/jpeg")));
    assert_eq!(lying_ooxml.media_type, "image/png");
    assert_eq!(lying_ooxml.format, Some("png"));
    assert_eq!(
        (lying_ooxml.width_px, lying_ooxml.height_px),
        (Some(5), Some(6))
    );
    assert!(!lying_ooxml.diagnostics.is_empty());
}

#[test]
fn recognized_mime_aliases_produce_no_mismatch_diagnostic_while_lies_still_do() {
    let cases: Vec<(Vec<u8>, &str, &str, &str)> = vec![
        (emf(), "image/x-emf", "image/emf", "emf"),
        (emf(), "IMAGE/X-EMF; charset=binary", "image/emf", "emf"),
        (wmf_aldus(), "image/x-wmf", "image/wmf", "wmf"),
        (jpeg(12, 14), "image/jpg", "image/jpeg", "jpeg"),
        (jpeg(12, 14), "image/pjpeg", "image/jpeg", "jpeg"),
        (
            ico(&[(16, 16)]),
            "image/x-icon",
            "image/vnd.microsoft.icon",
            "ico",
        ),
        (
            ico(&[(16, 16)]),
            "image/ico",
            "image/vnd.microsoft.icon",
            "ico",
        ),
        (bmp(10, 10, 0, 40), "image/x-ms-bmp", "image/bmp", "bmp"),
        (bmp(10, 10, 0, 40), "image/x-bmp", "image/bmp", "bmp"),
        (png(8, 9), "image/x-png", "image/png", "png"),
        (tiff(20, 10, false), "image/x-tiff", "image/tiff", "tiff"),
        (tiff(20, 10, true), "image/tif", "image/tiff", "tiff"),
    ];
    for (bytes, alias, canonical, tag) in cases {
        for (origin_name, origin) in [
            ("html", html_origin(alias)),
            ("ooxml", ooxml_origin(Some(alias))),
        ] {
            let classified = classify_image(&bytes, origin);
            assert_eq!(classified.media_type, canonical, "{origin_name} {alias}");
            assert_eq!(classified.format, Some(tag), "{origin_name} {alias}");
            assert!(
                classified.diagnostics.is_empty(),
                "{origin_name} alias {alias} produced false mismatch diagnostic: {:?}",
                classified.diagnostics
            );
        }
    }

    // A lying alias (e.g. PNG bytes declared as image/x-emf) still emits a
    // mismatch diagnostic and reports the magic-sniffed canonical type.
    for (origin_name, origin) in [
        ("html", html_origin("image/x-emf")),
        ("ooxml", ooxml_origin(Some("image/x-emf"))),
    ] {
        let lying = classify_image(&png(3, 4), origin);
        assert_eq!(lying.media_type, "image/png", "{origin_name}");
        assert_eq!(lying.format, Some("png"), "{origin_name}");
        assert_eq!(lying.diagnostics.len(), 1, "{origin_name}");
        assert!(
            lying.diagnostics[0].contains("did not match"),
            "{origin_name}: {:?}",
            lying.diagnostics
        );
    }

    // Unrecognized bytes retain the validated lowercase declared essence.
    let empty_alias = classify_image(b"", html_origin("image/x-icon"));
    assert_eq!(empty_alias.media_type, "image/x-icon");
    assert_eq!(empty_alias.format, None);
    assert!(empty_alias.diagnostics.is_empty());

    // End-to-end HTML data URL with image/jpg alias produces zero diagnostics.
    let jpg_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, jpeg(16, 12));
    let html = format!(r#"<!DOCTYPE html><img src="data:image/jpg;base64,{jpg_b64}">"#);
    let result = document_images(
        html.as_bytes(),
        Some("alias.html"),
        None,
        &DocumentImagesOptions::default(),
    )
    .expect("aliased HTML data URL");
    assert_eq!(result.images.len(), 1);
    assert_eq!(result.images[0].media_type, "image/jpeg");
    assert_eq!(result.images[0].format, Some("jpeg"));
    assert!(result.unreadable_parts.is_empty());
}
