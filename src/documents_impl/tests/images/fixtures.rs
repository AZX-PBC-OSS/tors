//! Shared deterministic image builders and document-images seam helpers.

use super::*;

pub(super) const EMPTY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub(super) type GoldenCase = (Vec<u8>, &'static str, &'static str, Option<(u32, u32)>);
pub(super) type RefusalCase<'a> = (&'a str, Vec<u8>, Option<&'a str>, Option<&'a str>, &'a str);

pub(super) fn html_origin(media_type: &str) -> ImageOrigin<'_> {
    ImageOrigin::Html {
        declared_media_type: media_type,
    }
}

pub(super) fn ooxml_origin(media_type: Option<&str>) -> ImageOrigin<'_> {
    ImageOrigin::Ooxml {
        declared_media_type: media_type,
    }
}

pub(super) fn png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 12);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

pub(super) fn png_ihdr(width: u32, height: u32) -> Vec<u8> {
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    ihdr
}

pub(in crate::documents_impl::tests) fn png(width: u32, height: u32) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(png_chunk(b"IHDR", &png_ihdr(width, height)));
    out.extend(png_chunk(b"IDAT", b"corrupt entropy"));
    out.extend(png_chunk(b"IEND", b""));
    out
}

pub(super) fn png_with_phys(width: u32, height: u32, x_ppu: u32, y_ppu: u32, unit: u8) -> Vec<u8> {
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

pub(super) fn png_with_chunk_before_phys(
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

pub(super) fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, marker];
    out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub(super) fn jpeg_sof_payload(width: u16, height: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(8);
    payload.extend_from_slice(&height.to_be_bytes());
    payload.extend_from_slice(&width.to_be_bytes());
    payload.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    payload
}

pub(in crate::documents_impl::tests) fn jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    out.extend(jpeg_segment(0xC0, &jpeg_sof_payload(width, height)));
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

pub(super) fn jfif_payload(units: u8, x_density: u16, y_density: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"JFIF\0");
    payload.extend_from_slice(&[1, 1]);
    payload.push(units);
    payload.extend_from_slice(&x_density.to_be_bytes());
    payload.extend_from_slice(&y_density.to_be_bytes());
    payload.extend_from_slice(&[0, 0]);
    payload
}

pub(super) fn jpeg_with_jfif(
    units: u8,
    x_density: u16,
    y_density: u16,
    width: u16,
    height: u16,
) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    out.extend(jpeg_segment(
        0xE0,
        &jfif_payload(units, x_density, y_density),
    ));
    out.extend(jpeg_segment(0xC0, &jpeg_sof_payload(width, height)));
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

pub(super) fn gif(version: &[u8; 6], width: u16, height: u16) -> Vec<u8> {
    let mut out = version.to_vec();
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

pub(super) fn webp_vp8(raw_width: u16, raw_height: u16) -> Vec<u8> {
    let mut out = vec![0u8; 30];
    out[0..4].copy_from_slice(b"RIFF");
    out[4..8].copy_from_slice(&22u32.to_le_bytes());
    out[8..12].copy_from_slice(b"WEBP");
    out[12..16].copy_from_slice(b"VP8 ");
    out[16..20].copy_from_slice(&10u32.to_le_bytes());
    out[20..23].copy_from_slice(&[0x10, 0x00, 0x00]);
    out[23..26].copy_from_slice(&[0x9D, 0x01, 0x2A]);
    out[26..28].copy_from_slice(&raw_width.to_le_bytes());
    out[28..30].copy_from_slice(&raw_height.to_le_bytes());
    out
}

pub(super) fn webp_vp8l(width: u32, height: u32) -> Vec<u8> {
    let mut out = vec![0u8; 25];
    out[0..4].copy_from_slice(b"RIFF");
    out[8..12].copy_from_slice(b"WEBP");
    out[12..16].copy_from_slice(b"VP8L");
    out[20] = 0x2F;
    let dims = ((height - 1) << 14) | (width - 1);
    out[21..25].copy_from_slice(&dims.to_le_bytes());
    out
}

pub(super) fn webp_vp8x(width: u32, height: u32) -> Vec<u8> {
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

pub(super) fn bmp(width: i32, height: i32, compression: u32, dib_size: u32) -> Vec<u8> {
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

pub(super) fn tiff(width: u32, height: u32, big_endian: bool) -> Vec<u8> {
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

pub(super) fn ico(entries: &[(u8, u8)]) -> Vec<u8> {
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

pub(super) fn emf() -> Vec<u8> {
    let mut out = vec![0u8; 44];
    out[0..4].copy_from_slice(&1u32.to_le_bytes());
    out[40..44].copy_from_slice(b" EMF");
    out
}

pub(super) fn wmf_aldus() -> Vec<u8> {
    let mut out = vec![0xD7, 0xCD, 0xC6, 0x9A];
    out.resize(22, 0);
    out
}

pub(super) fn wmf_standard(version_byte: u8, len: usize) -> Vec<u8> {
    let mut out = vec![version_byte, 0x00, 0x09, 0x00];
    out.resize(len, 0);
    out
}

pub(super) fn assert_dimensions(classification: &ImageClassification, width: u32, height: u32) {
    assert_eq!(classification.width_px, Some(width));
    assert_eq!(classification.height_px, Some(height));
    assert_eq!(classification.dpi, None);
    assert!(classification.diagnostics.is_empty());
}

pub(super) fn make_limits(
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

pub(super) fn placement(location: &str) -> ImagePlacement {
    ImagePlacement {
        location: Some(location.to_string()),
        ..ImagePlacement::default()
    }
}

pub(super) fn bounded_source(
    bytes: Vec<u8>,
) -> impl FnOnce(usize) -> Result<SourceRead, DocumentError> {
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

pub(super) fn package_owned(entries: &[(String, u16, Vec<u8>)]) -> Vec<u8> {
    let refs: Vec<Entry<'_>> = entries
        .iter()
        .map(|(name, method, body)| Entry::honest(name, body.as_slice(), *method))
        .collect();
    assemble(&refs)
}

pub(super) fn rels_xml_modes(rels: &[(&str, &str, &str, &str)]) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for (id, rel_type, target, mode) in rels {
        let mode_attr = if mode.is_empty() {
            String::new()
        } else {
            format!(" TargetMode=\"{mode}\"")
        };
        xml.push_str(&format!(
            "<Relationship Id=\"{id}\" Type=\"{rel_type}\" Target=\"{target}\"{mode_attr}/>"
        ));
    }
    xml.push_str("</Relationships>");
    xml
}

pub(super) fn rels_xml(rels: &[(&str, &str, &str)]) -> String {
    let with_modes: Vec<(&str, &str, &str, &str)> = rels
        .iter()
        .map(|&(id, rel_type, target)| (id, rel_type, target, ""))
        .collect();
    rels_xml_modes(&with_modes)
}

pub(super) const XLSX_CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Default Extension=\"png\" ContentType=\"image/png\"/>\
<Default Extension=\"jpeg\" ContentType=\"image/jpeg\"/>\
</Types>";

pub(super) const XLSX_ROOT_RELS: &[u8] = b"<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>\
</Relationships>";

pub(super) fn minimal_xlsx_entries() -> Vec<(String, u16, Vec<u8>)> {
    let workbook = "<?xml version=\"1.0\"?>\
<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheets/></workbook>";
    vec![
        (
            "[Content_Types].xml".to_string(),
            0,
            XLSX_CONTENT_TYPES.to_vec(),
        ),
        ("_rels/.rels".to_string(), 0, XLSX_ROOT_RELS.to_vec()),
        (
            "xl/workbook.xml".to_string(),
            0,
            workbook.as_bytes().to_vec(),
        ),
    ]
}

pub(super) fn minimal_xlsx_package() -> Vec<u8> {
    package_owned(&minimal_xlsx_entries())
}

/// Assert `include_bytes=True` and `include_bytes=False` results agree on
/// every field, flag, counter, and diagnostic, differing only in `data`.
pub(in crate::documents_impl::tests) fn assert_include_bytes_parity(
    with: &DocumentImagesResult,
    without: &DocumentImagesResult,
) {
    assert_eq!(with.format, without.format);
    assert_eq!(with.entries_truncated, without.entries_truncated);
    assert_eq!(with.bytes_truncated, without.bytes_truncated);
    assert_eq!(with.text_truncated, without.text_truncated);
    assert_eq!(with.skipped_oversized, without.skipped_oversized);
    assert_eq!(with.unreadable_parts, without.unreadable_parts);
    assert_eq!(with.images.len(), without.images.len());
    for (with, without) in with.images.iter().zip(&without.images) {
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
    }
}
