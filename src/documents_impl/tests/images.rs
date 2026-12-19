//! Behavioural coverage for the `document_images` core seam: header-only
//! format/dimension/DPI classification, the unique-source budget/cache state
//! machine, and the fail-closed format routing table.

use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::super::images::*;
use super::*;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

type GoldenCase = (Vec<u8>, &'static str, &'static str, Option<(u32, u32)>);
type RefusalCase<'a> = (&'a str, Vec<u8>, Option<&'a str>, Option<&'a str>, &'a str);

fn html_origin(media_type: &str) -> ImageOrigin<'_> {
    ImageOrigin::Html {
        declared_media_type: media_type,
    }
}

fn ooxml_origin(media_type: Option<&str>) -> ImageOrigin<'_> {
    ImageOrigin::Ooxml {
        declared_media_type: media_type,
    }
}

fn png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 12);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

fn png_ihdr(width: u32, height: u32) -> Vec<u8> {
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    ihdr
}

fn png(width: u32, height: u32) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(png_chunk(b"IHDR", &png_ihdr(width, height)));
    out.extend(png_chunk(b"IDAT", b"corrupt entropy"));
    out.extend(png_chunk(b"IEND", b""));
    out
}

fn png_with_phys(width: u32, height: u32, x_ppu: u32, y_ppu: u32, unit: u8) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(png_chunk(b"IHDR", &png_ihdr(width, height)));
    let mut phys = Vec::with_capacity(9);
    phys.extend_from_slice(&x_ppu.to_be_bytes());
    phys.extend_from_slice(&y_ppu.to_be_bytes());
    phys.push(unit);
    out.extend(png_chunk(b"pHYs", &phys));
    out.extend(png_chunk(b"IDAT", b"corrupt entropy"));
    out
}

fn png_with_chunk_before_phys(
    width: u32,
    height: u32,
    chunk_type: &[u8; 4],
    chunk_data: &[u8],
) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(png_chunk(b"IHDR", &png_ihdr(width, height)));
    out.extend(png_chunk(chunk_type, chunk_data));
    let mut phys = Vec::with_capacity(9);
    phys.extend_from_slice(&3780u32.to_be_bytes());
    phys.extend_from_slice(&3780u32.to_be_bytes());
    phys.push(1);
    out.extend(png_chunk(b"pHYs", &phys));
    out
}

fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, marker];
    out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn jpeg_sof_payload(width: u16, height: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(8);
    payload.extend_from_slice(&height.to_be_bytes());
    payload.extend_from_slice(&width.to_be_bytes());
    payload.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    payload
}

fn jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    out.extend(jpeg_segment(0xC0, &jpeg_sof_payload(width, height)));
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

fn jfif_payload(units: u8, x_density: u16, y_density: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"JFIF\0");
    payload.extend_from_slice(&[1, 1]);
    payload.push(units);
    payload.extend_from_slice(&x_density.to_be_bytes());
    payload.extend_from_slice(&y_density.to_be_bytes());
    payload.extend_from_slice(&[0, 0]);
    payload
}

fn jpeg_with_jfif(units: u8, x_density: u16, y_density: u16, width: u16, height: u16) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    out.extend(jpeg_segment(
        0xE0,
        &jfif_payload(units, x_density, y_density),
    ));
    out.extend(jpeg_segment(0xC0, &jpeg_sof_payload(width, height)));
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

fn gif(version: &[u8; 6], width: u16, height: u16) -> Vec<u8> {
    let mut out = version.to_vec();
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

fn webp_vp8(raw_width: u16, raw_height: u16) -> Vec<u8> {
    let mut out = vec![0u8; 30];
    out[0..4].copy_from_slice(b"RIFF");
    out[8..12].copy_from_slice(b"WEBP");
    out[12..16].copy_from_slice(b"VP8 ");
    out[20..23].copy_from_slice(&[0x10, 0x00, 0x00]);
    out[23..26].copy_from_slice(&[0x9D, 0x01, 0x2A]);
    out[26..28].copy_from_slice(&raw_width.to_le_bytes());
    out[28..30].copy_from_slice(&raw_height.to_le_bytes());
    out
}

fn webp_vp8l(width: u32, height: u32) -> Vec<u8> {
    let mut out = vec![0u8; 25];
    out[0..4].copy_from_slice(b"RIFF");
    out[8..12].copy_from_slice(b"WEBP");
    out[12..16].copy_from_slice(b"VP8L");
    out[20] = 0x2F;
    let dims = ((height - 1) << 14) | (width - 1);
    out[21..25].copy_from_slice(&dims.to_le_bytes());
    out
}

fn webp_vp8x(width: u32, height: u32) -> Vec<u8> {
    let mut out = vec![0u8; 30];
    out[0..4].copy_from_slice(b"RIFF");
    out[8..12].copy_from_slice(b"WEBP");
    out[12..16].copy_from_slice(b"VP8X");
    let width = width - 1;
    let height = height - 1;
    out[24..27].copy_from_slice(&width.to_le_bytes()[..3]);
    out[27..30].copy_from_slice(&height.to_le_bytes()[..3]);
    out
}

fn bmp(width: i32, height: i32, compression: u32, dib_size: u32) -> Vec<u8> {
    let mut out = vec![0u8; 14 + 40];
    out[0..2].copy_from_slice(b"BM");
    out[14..18].copy_from_slice(&dib_size.to_le_bytes());
    out[18..22].copy_from_slice(&width.to_le_bytes());
    out[22..26].copy_from_slice(&height.to_le_bytes());
    out[26..28].copy_from_slice(&1u16.to_le_bytes());
    out[28..30].copy_from_slice(&24u16.to_le_bytes());
    out[30..34].copy_from_slice(&compression.to_le_bytes());
    out
}

fn tiff(width: u32, height: u32, big_endian: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if big_endian {
        out.extend_from_slice(b"MM\x00\x2A");
        out.extend_from_slice(&8u32.to_be_bytes());
        out.extend_from_slice(&2u16.to_be_bytes());
        for (tag, value) in [(0x100u16, width), (0x101u16, height)] {
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&1u32.to_be_bytes());
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.extend_from_slice(&0u32.to_be_bytes());
    } else {
        out.extend_from_slice(b"II\x2A\x00");
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        for (tag, value) in [(0x100u16, width), (0x101u16, height)] {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out
}

fn ico(entries: &[(u8, u8)]) -> Vec<u8> {
    let mut out = vec![0u8; 6];
    out[2..4].copy_from_slice(&1u16.to_le_bytes());
    out[4..6].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    for &(width, height) in entries {
        let mut entry = [0u8; 16];
        entry[0] = width;
        entry[1] = height;
        out.extend_from_slice(&entry);
    }
    out
}

fn emf() -> Vec<u8> {
    let mut out = vec![0u8; 44];
    out[0..4].copy_from_slice(&1u32.to_le_bytes());
    out[40..44].copy_from_slice(b" EMF");
    out
}

fn wmf_aldus() -> Vec<u8> {
    let mut out = vec![0xD7, 0xCD, 0xC6, 0x9A];
    out.resize(22, 0);
    out
}

fn wmf_standard(version_byte: u8, len: usize) -> Vec<u8> {
    let mut out = vec![version_byte, 0x00, 0x09, 0x00];
    out.resize(len, 0);
    out
}

fn assert_dimensions(classification: &ImageClassification, width: u32, height: u32) {
    assert_eq!(classification.width_px, Some(width));
    assert_eq!(classification.height_px, Some(height));
    assert_eq!(classification.dpi, None);
    assert!(classification.diagnostics.is_empty());
}

fn make_limits(
    include_bytes: bool,
    max_images: usize,
    max_image_bytes: usize,
    max_total_bytes: usize,
) -> ImageLimits {
    ImageLimits {
        include_bytes,
        max_images,
        max_image_bytes,
        max_total_bytes,
    }
}

fn placement(location: &str) -> ImagePlacement {
    ImagePlacement {
        location: Some(location.to_string()),
        ..ImagePlacement::default()
    }
}

fn bounded_source(bytes: Vec<u8>) -> impl FnOnce(usize) -> Result<SourceRead, DocumentError> {
    move |read_cap| {
        if bytes.len() > read_cap {
            Ok(SourceRead::OverCap {
                inspected: read_cap.saturating_add(1),
            })
        } else {
            Ok(SourceRead::Complete(bytes))
        }
    }
}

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
fn unsupported_format_routing_is_exhaustive_and_fail_closed() {
    let options = DocumentImagesOptions::default();
    let pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n";
    let xlsb = zip_of(&[("xl/workbook.bin", b"binary workbook")]);
    let xlsx = zip_of(&[("xl/workbook.xml", b"<workbook/>")]);
    let odt = zip_of(&[("mimetype", b"application/vnd.oasis.opendocument.text")]);
    let word_ole = ole_with_stream("WordDocument");
    let workbook_ole = ole_with_stream("Workbook");
    let ppt_ole = ole_with_stream("PowerPoint Document");
    let encrypted_cfb = cfb_container(vec![("EncryptedPackage", CfbNode::Stream(vec![9u8; 4096]))]);

    let cases: Vec<RefusalCase<'_>> = vec![
        ("pdf bytes", pdf.to_vec(), None, None, "page_images"),
        (
            "pdf explicit",
            b"junk".to_vec(),
            None,
            Some("pdf"),
            "page_images",
        ),
        ("xlsb archive", xlsb.clone(), None, None, "xlsb"),
        (
            "xlsb archive name",
            xlsb.clone(),
            Some("book.xlsx"),
            None,
            "xlsb",
        ),
        (
            "xlsb format on xlsx",
            xlsx.clone(),
            None,
            Some("xlsb"),
            "xlsb",
        ),
        (
            "xlsb name",
            zip_of(&[("unrelated.xml", b"<unrelated/>")]),
            Some("book.xlsb"),
            None,
            "xlsb",
        ),
        (
            "xls name",
            b"not an OLE container".to_vec(),
            Some("book.xls"),
            None,
            "legacy OLE2",
        ),
        ("odt", odt, None, None, "odt"),
        ("ods explicit", b"junk".to_vec(), None, Some("ods"), "ods"),
        ("odp explicit", b"junk".to_vec(), None, Some("odp"), "odp"),
        ("doc OLE", word_ole.clone(), None, None, "doc"),
        (
            "docx OLE",
            word_ole.clone(),
            Some("document.docx"),
            None,
            "OLE",
        ),
        ("xls OLE", workbook_ole.clone(), None, None, "xls"),
        ("ppt OLE", ppt_ole, None, None, "ppt"),
        ("encrypted CFB", encrypted_cfb.clone(), None, None, "OLE"),
        (
            "encrypted docx",
            encrypted_cfb.clone(),
            Some("document.docx"),
            None,
            "OLE",
        ),
        (
            "encrypted CFB with HTML suffix",
            encrypted_cfb.clone(),
            Some("page.html"),
            None,
            "OLE",
        ),
        ("msg", b"junk".to_vec(), None, Some("msg"), "msg"),
        ("rtf", b"{\\rtf1\\ansi".to_vec(), None, None, "rtf"),
        (
            "epub",
            zip_of(&[("mimetype", b"application/epub+zip")]),
            None,
            None,
            "epub",
        ),
        ("csv", b"a,b\n1,2\n".to_vec(), None, None, "csv"),
        ("tsv", b"a\tb\n1\t2\n".to_vec(), None, Some("tsv"), "csv"),
        ("vtt", b"WEBVTT\n".to_vec(), None, Some("vtt"), "vtt"),
        (
            "srt",
            b"1\n00:00:01,000 --> 00:00:02,000\nhi\n".to_vec(),
            None,
            Some("srt"),
            "srt",
        ),
        (
            "unknown format",
            b"junk".to_vec(),
            None,
            Some("bogus"),
            "unknown format",
        ),
        (
            "unknown format on OLE",
            word_ole.clone(),
            None,
            Some("bogus"),
            "unknown format",
        ),
        (
            "unknown bytes",
            b"hello".to_vec(),
            None,
            None,
            "unrecognized",
        ),
    ];
    for (label, bytes, name_hint, format, needle) in cases {
        match document_images(&bytes, name_hint, format, &options) {
            Err(DocumentError::Convert(message)) => {
                assert!(
                    message.to_lowercase().contains(&needle.to_lowercase()),
                    "{label}: {message:?} missing {needle:?}"
                );
            }
            other => panic!("{label}: expected Convert, got {other:?}"),
        }
        let mut reader = std::io::Cursor::new(bytes.clone());
        match document_images_reader(&mut reader, bytes.len() as u64, name_hint, format, &options) {
            Err(DocumentError::Convert(message)) => {
                assert!(
                    message.to_lowercase().contains(&needle.to_lowercase()),
                    "reader {label}: {message:?} missing {needle:?}"
                );
            }
            other => panic!("reader {label}: expected Convert, got {other:?}"),
        }
    }

    // Explicit format rows refuse from the name alone, before bytes arrive.
    for (format, needle) in [
        ("pdf", "page_images"),
        ("xlsb", "xlsb"),
        ("odt", "odt"),
        ("doc", "doc"),
        ("msg", "msg"),
        ("rtf", "rtf"),
        ("epub", "epub"),
        ("csv", "csv"),
        ("tsv", "csv"),
        ("vtt", "vtt"),
        ("srt", "srt"),
    ] {
        let err = probe_images_capability_with_container(b"", None, Some(format), None)
            .unwrap_err()
            .to_string();
        assert!(
            err.to_lowercase().contains(needle),
            "probe {format}: {err:?} missing {needle:?}"
        );
    }
    let err = probe_images_capability_with_container(b"", None, Some("bogus"), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown format"), "{err}");

    // Unresolvable content defers to the core's authoritative resolve.
    assert_eq!(
        probe_images_capability_with_container(b"", None, None, None).unwrap(),
        None
    );
    // The OLE container decision needs only the magic bytes.
    assert!(matches!(
        probe_images_capability_with_container(&workbook_ole[..8], Some("book.xlsx"), None, None),
        Err(DocumentError::Convert(_))
    ));
    assert!(matches!(
        probe_images_capability_with_container(&encrypted_cfb[..8], None, None, None),
        Err(DocumentError::Convert(_))
    ));
    let err = probe_images_capability_with_container(&encrypted_cfb, Some("page.html"), None, None)
        .unwrap_err();
    assert!(err.to_string().contains("OLE"), "{err}");
    for format in [None, Some("xlsx")] {
        for container in [None, Some(Kind::Excel)] {
            let err =
                probe_images_capability_with_container(&xlsb, Some("book.xlsx"), format, container)
                    .unwrap_err();
            assert!(err.to_string().contains("xlsb"), "{err}");
        }
    }

    // The exhaustive routing table itself.
    for kind in [
        Kind::Pdf,
        Kind::Doc,
        Kind::Ppt,
        Kind::Rtf,
        Kind::Odt,
        Kind::Ods,
        Kind::Odp,
        Kind::Epub,
        Kind::Csv,
        Kind::Msg,
        Kind::Vtt,
        Kind::Srt,
    ] {
        assert!(matches!(
            images_engine(kind, b"junk"),
            Err(DocumentError::Convert(_))
        ));
    }
    assert_eq!(
        images_engine(Kind::Docx, b"junk").ok(),
        Some(ImagesLane::Docx)
    );
    assert_eq!(
        images_engine(Kind::Pptx, b"junk").ok(),
        Some(ImagesLane::Pptx)
    );
    assert_eq!(
        images_engine(Kind::Excel, b"junk").ok(),
        Some(ImagesLane::Xlsx)
    );
    assert_eq!(
        images_engine(Kind::Html, b"junk").ok(),
        Some(ImagesLane::Html)
    );
    assert!(matches!(
        images_engine(Kind::Docx, &word_ole),
        Err(DocumentError::Convert(_))
    ));
    assert!(matches!(
        images_engine(Kind::Excel, &xlsb),
        Err(DocumentError::Convert(_))
    ));
}

#[test]
fn legacy_excel_format_names_refuse_before_container_probing() {
    let options = DocumentImagesOptions::default();
    for bytes in [b"".as_slice(), b"not an OLE container".as_slice()] {
        for (name_hint, format, needle) in [
            (None, Some("xls"), "legacy OLE2"),
            (None, Some(" .xls"), "legacy OLE2"),
            (Some("book.xls "), None, "legacy OLE2"),
            (None, Some("xlsb"), "xlsb"),
            (None, Some(" .xlsb"), "xlsb"),
            (Some("book.xlsb "), None, "xlsb"),
        ] {
            for (label, result) in [
                ("bytes", document_images(bytes, name_hint, format, &options)),
                (
                    "reader",
                    document_images_reader(
                        &mut std::io::Cursor::new(bytes),
                        bytes.len() as u64,
                        name_hint,
                        format,
                        &options,
                    ),
                ),
            ] {
                let err = result.unwrap_err();
                assert!(matches!(err, DocumentError::Convert(_)));
                assert!(
                    err.to_string().contains(needle),
                    "{label}: name={name_hint:?}, format={format:?}: {err}"
                );
            }
            let err =
                probe_images_capability_with_container(bytes, name_hint, format, None).unwrap_err();
            assert!(matches!(err, DocumentError::Convert(_)));
            assert!(err.to_string().contains(needle), "{err}");
        }
    }
}

#[test]
fn xlsx_content_and_explicit_format_outrank_excel_name_hints() {
    let xlsx = zip_of(&[("xl/workbook.xml", b"<workbook/>")]);
    let options = DocumentImagesOptions::default();
    for name_hint in ["book.xls", "book.xlsb"] {
        for format in [None, Some("xlsx")] {
            for (label, result) in [
                (
                    "bytes",
                    document_images(&xlsx, Some(name_hint), format, &options),
                ),
                (
                    "reader",
                    document_images_reader(
                        &mut std::io::Cursor::new(&xlsx),
                        xlsx.len() as u64,
                        Some(name_hint),
                        format,
                        &options,
                    ),
                ),
            ] {
                let err = result.unwrap_err();
                assert!(
                    err.to_string().contains("not yet implemented"),
                    "{label}: the {name_hint} suffix overrode the XLSX lane: {err}"
                );
            }
            for container in [None, Some(Kind::Excel)] {
                assert_eq!(
                    probe_images_capability_with_container(
                        &xlsx,
                        Some(name_hint),
                        format,
                        container,
                    )
                    .unwrap(),
                    Some(Kind::Excel),
                    "the {name_hint} suffix overrode format={format:?}, container={container:?}"
                );
            }
        }
    }
}

#[test]
fn reader_honors_explicit_refusals_before_inspecting_zip_directories() {
    let mut malformed_zip = zip_of(&[("word/document.xml", b"<document/>")]);
    let eocd = malformed_zip.len() - 22;
    malformed_zip[eocd + 16..eocd + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    let options = DocumentImagesOptions::default();
    let mut reader = std::io::Cursor::new(malformed_zip.clone());
    let err = document_images_reader(
        &mut reader,
        malformed_zip.len() as u64,
        None,
        Some("pdf"),
        &options,
    )
    .unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("page_images"), "{err}");
}

#[test]
fn supported_formats_probe_as_capable_and_entry_points_fail_closed_at_the_planned_seam() {
    let options = DocumentImagesOptions::default();
    let html = b"<!DOCTYPE html><html><body><img src=\"data:image/png;base64,\"></body></html>";
    assert_eq!(
        probe_images_capability_with_container(html, Some("page.html"), None, None).unwrap(),
        Some(Kind::Html)
    );
    let docx = write_docx_bytes();
    assert_eq!(
        probe_images_capability_with_container(&docx, Some("doc.docx"), None, None).unwrap(),
        Some(Kind::Docx)
    );
    for format in [
        "docm", "dotx", "dotm", "pptm", "ppsx", "ppsm", "potx", "potm", "xlsm", "xltx", "xltm",
    ] {
        let expected = if format.starts_with("do") {
            Kind::Docx
        } else if format.starts_with("p") {
            Kind::Pptx
        } else {
            Kind::Excel
        };
        assert_eq!(
            probe_images_capability_with_container(b"", None, Some(format), None).unwrap(),
            Some(expected),
            "{format}"
        );
    }

    let err = document_images(html, None, Some("html"), &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("html") && err.to_string().contains("not yet implemented"));
    let mut reader = std::io::Cursor::new(html);
    let err = document_images_reader(
        &mut reader,
        html.len() as u64,
        Some("page.html"),
        None,
        &options,
    )
    .unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("html"));

    let mut reader = std::io::Cursor::new(html);
    let err = document_images_reader(
        &mut reader,
        html.len() as u64,
        None,
        Some("html"),
        &options.clone().with_max_bytes(4),
    )
    .unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("ceiling"), "{err}");
}

#[test]
fn outer_xlsx_container_outranks_an_embedded_xlsb_footer_in_the_prefix() {
    let embedded = zip_of(&[("xl/workbook.bin", b"binary workbook")]);
    let outer = zip_of(&[
        ("embeddings/book.xlsb", embedded.as_slice()),
        ("xl/workbook.xml", b"<workbook/>"),
        ("padding.bin", vec![0; 70_000].as_slice()),
    ]);
    assert!(outer.len() > SNIFF_PREFIX_BYTES);
    let options = DocumentImagesOptions::default();

    let err = document_images(&outer, Some("outer.xlsx"), Some("xlsx"), &options).unwrap_err();
    assert!(
        err.to_string().contains("not yet implemented"),
        "the embedded workbook misrouted the outer XLSX bytes: {err}"
    );
    let err = document_images_reader(
        &mut std::io::Cursor::new(&outer),
        outer.len() as u64,
        Some("outer.xlsx"),
        Some("xlsx"),
        &options,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("not yet implemented"),
        "the embedded workbook misrouted the outer XLSX: {err}"
    );
    for format in [None, Some("xlsx")] {
        for container in [None, Some(Kind::Excel)] {
            assert_eq!(
                probe_images_capability_with_container(
                    &outer[..SNIFF_PREFIX_BYTES],
                    Some("outer.xlsx"),
                    format,
                    container,
                )
                .unwrap(),
                None,
                "a bounded Excel prefix must defer its outer variant: format={format:?}, \
                 container={container:?}"
            );
        }
    }

    // The prefix can also end exactly at the embedded archive's EOCD. That
    // alignment must not make the inner workbook look like the outer file.
    let padding_len = SNIFF_PREFIX_BYTES
        - (30 + "padding.bin".len())
        - (30 + "embeddings/book.xlsb".len())
        - embedded.len();
    let aligned_outer = zip_of(&[
        ("padding.bin", vec![0; padding_len].as_slice()),
        ("embeddings/book.xlsb", embedded.as_slice()),
        ("xl/workbook.xml", b"<workbook/>"),
    ]);
    let aligned_prefix = &aligned_outer[..SNIFF_PREFIX_BYTES];
    assert_eq!(
        &aligned_prefix[SNIFF_PREFIX_BYTES - 22..SNIFF_PREFIX_BYTES - 18],
        &ZIP_EOCD_SIG
    );
    for (label, result) in [
        (
            "bytes",
            document_images(&aligned_outer, Some("outer.xlsx"), Some("xlsx"), &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&aligned_outer),
                aligned_outer.len() as u64,
                Some("outer.xlsx"),
                Some("xlsx"),
                &options,
            ),
        ),
    ] {
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("not yet implemented"),
            "{label}: an embedded terminal footer misrouted the outer XLSX: {err}"
        );
    }
    for format in [None, Some("xlsx")] {
        for container in [None, Some(Kind::Excel)] {
            assert_eq!(
                probe_images_capability_with_container(
                    aligned_prefix,
                    Some("outer.xlsx"),
                    format,
                    container,
                )
                .unwrap(),
                None,
                "an aligned embedded footer must defer the outer Excel variant: \
                 format={format:?}, container={container:?}"
            );
        }
    }

    for (format, needle) in [(Some("xls"), "legacy OLE2"), (Some("xlsb"), "xlsb")] {
        let err = probe_images_capability_with_container(
            aligned_prefix,
            Some("outer.xlsx"),
            format,
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(needle),
            "explicit {format:?} did not refuse before probe deferral: {err}"
        );
    }

    // A genuine XLSB at the same size takes the deferred probe path, but both
    // authoritative entry points still inspect its outer directory and refuse.
    let mut cap_sized_xlsb = embedded;
    let comment_len = SNIFF_PREFIX_BYTES - cap_sized_xlsb.len();
    let eocd = cap_sized_xlsb.len() - 22;
    cap_sized_xlsb.resize(SNIFF_PREFIX_BYTES, 0);
    cap_sized_xlsb[eocd + 20..eocd + 22].copy_from_slice(&(comment_len as u16).to_le_bytes());
    for format in [None, Some("xlsx")] {
        assert_eq!(
            probe_images_capability_with_container(
                &cap_sized_xlsb,
                Some("book.xlsx"),
                format,
                None,
            )
            .unwrap(),
            None
        );
    }
    for result in [
        document_images(&cap_sized_xlsb, Some("book.xlsx"), None, &options),
        document_images_reader(
            &mut std::io::Cursor::new(&cap_sized_xlsb),
            cap_sized_xlsb.len() as u64,
            Some("book.xlsx"),
            None,
            &options,
        ),
    ] {
        assert!(result.unwrap_err().to_string().contains("xlsb"));
    }
}

#[test]
fn bounded_excel_prefixes_defer_capability_when_xlsb_cannot_be_excluded() {
    let xlsb = zip_of(&[
        ("xl/workbook.bin", b"binary workbook"),
        ("padding.bin", vec![0; 70_000].as_slice()),
    ]);
    assert!(xlsb.len() > SNIFF_PREFIX_BYTES);
    let prefix = &xlsb[..SNIFF_PREFIX_BYTES];

    for format in [None, Some("xlsx")] {
        for container in [None, Some(Kind::Excel)] {
            assert_eq!(
                probe_images_capability_with_container(
                    prefix,
                    Some("book.xlsx"),
                    format,
                    container,
                )
                .unwrap(),
                None,
                "a bounded Excel prefix claimed XLSX capability without the outer workbook \
                 directory: format={format:?}, container={container:?}"
            );
        }
    }

    let mut large_ole = ole_with_stream("Workbook");
    large_ole.resize(SNIFF_PREFIX_BYTES + 1, 0);
    for format in [None, Some("xlsx")] {
        let err =
            probe_images_capability_with_container(&large_ole, Some("book.xlsx"), format, None)
                .unwrap_err();
        assert!(
            err.to_string().contains("OLE"),
            "Excel prefix deferral hid the OLE refusal: format={format:?}: {err}"
        );
    }

    for result in [
        document_images(
            &xlsb,
            Some("book.xlsx"),
            None,
            &DocumentImagesOptions::default(),
        ),
        document_images_reader(
            &mut std::io::Cursor::new(&xlsb),
            xlsb.len() as u64,
            Some("book.xlsx"),
            None,
            &DocumentImagesOptions::default(),
        ),
    ] {
        assert!(result.unwrap_err().to_string().contains("xlsb"));
    }
}

#[test]
fn reader_outer_container_outranks_embedded_package_sniffing() {
    let embedded_docx = write_docx_bytes();
    let embedded_odt = zip_of(&[(
        "mimetype",
        b"application/vnd.oasis.opendocument.text".as_slice(),
    )]);
    let outer_docx = zip_of(&[
        ("embeddings/book.odt", embedded_odt.as_slice()),
        (
            "[Content_Types].xml",
            b"<Types><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
        ),
        ("word/document.xml", b"<w:document xmlns:w=\"urn:w\"/>"),
        ("padding.bin", vec![0; 70_000].as_slice()),
    ]);
    let outer_odt = zip_of(&[
        ("embeddings/document.docx", embedded_docx.as_slice()),
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.text".as_slice(),
        ),
        ("padding.bin", vec![0; 70_000].as_slice()),
    ]);
    let options = DocumentImagesOptions::default();

    for (bytes, name_hint, expected) in [
        (&outer_docx, "outer.docx", "docx image extraction"),
        (&outer_odt, "outer.odt", "cannot serve odt"),
    ] {
        assert!(bytes.len() > SNIFF_PREFIX_BYTES);
        let err = document_images_reader(
            &mut std::io::Cursor::new(bytes),
            bytes.len() as u64,
            Some(name_hint),
            None,
            &options,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(expected),
            "{name_hint}: the embedded package outranked the outer directory: {err}"
        );

        let whole = document_images(bytes, Some(name_hint), None, &options).unwrap_err();
        assert!(
            whole.to_string().contains(expected),
            "{name_hint}: whole-input routing disagreed: {whole}"
        );
    }

    // An outer ZIP whose own directory names no document must not borrow the
    // kind of a complete embedded package that happens to end at the prefix.
    let embedded_docx = write_docx_bytes();
    let padding_len = SNIFF_PREFIX_BYTES
        - (30 + "padding.bin".len())
        - (30 + "embeddings/document.docx".len())
        - embedded_docx.len();
    let outer_unknown = zip_of(&[
        ("padding.bin", vec![0; padding_len].as_slice()),
        ("embeddings/document.docx", embedded_docx.as_slice()),
        ("unknown.bin", b"not a document"),
    ]);
    assert!(outer_unknown.len() > SNIFF_PREFIX_BYTES);
    let prefix = &outer_unknown[..SNIFF_PREFIX_BYTES];
    assert_eq!(
        &prefix[SNIFF_PREFIX_BYTES - 22..SNIFF_PREFIX_BYTES - 18],
        &ZIP_EOCD_SIG
    );
    let whole = document_images(&outer_unknown, None, None, &options).unwrap_err();
    assert!(
        whole.to_string().contains("unrecognized"),
        "the unknown outer ZIP fixture unexpectedly resolved: {whole}"
    );
    let reader_message = document_images_reader(
        &mut std::io::Cursor::new(&outer_unknown),
        outer_unknown.len() as u64,
        None,
        None,
        &options,
    )
    .unwrap_err()
    .to_string();
    let capability = probe_images_capability_with_container(prefix, None, None, None).unwrap();
    assert_eq!(
        (reader_message.contains("unrecognized"), capability),
        (true, None),
        "the embedded DOCX became the unknown outer ZIP's kind: {reader_message}"
    );
}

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
            Ok(_) => {}
            Err(DocumentError::Convert(message)) if message.contains("not yet implemented") => {}
            other => panic!("{label} rejected an exact-fit input: {other:?}"),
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
        collector.admit_stored_oversize("stored", placement("d")),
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
        collector.admit_stored_oversize("stored", placement("stored")),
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
        collector.admit_stored_oversize("stored", placement("stored"));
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
