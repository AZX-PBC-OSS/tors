//! Shared invariant and budget checks for the two `document_images` fuzz
//! targets. Both targets drive the public Rust entry point with the same tight
//! caps and assert the same result contract, so the checks live here once.

use std::collections::HashSet;

use sha2::{Digest, Sha256};
use tors::documents_impl::{
    DEFAULT_STRUCTURE_FIELD_CHARS, DocumentImagesOptions, DocumentImagesResult, document_images,
};

/// Tight fuzz-run caps: small enough that a short pass explores many inputs
/// without letting a single mutant stall on a large archive or data URL.
pub const MAX_IMAGES: usize = 32;
pub const MAX_IMAGE_BYTES: usize = 64 * 1024;
pub const MAX_TOTAL_BYTES: usize = 128 * 1024;
pub const MAX_INPUT_BYTES: usize = 64 * 1024;

/// Mirrors the library's bounded diagnostic list ceiling. The constant is
/// crate-private, so the harness pins the documented value independently.
const MAX_UNREADABLE_PARTS: usize = 100;

/// Drive one explicit format across both include modes and determinism runs,
/// checking the result contract and the `include_bytes` parity contract.
pub fn check_format(data: &[u8], format: &str, is_html: bool) {
    let options = DocumentImagesOptions::default()
        .with_max_images(MAX_IMAGES)
        .with_max_image_bytes(MAX_IMAGE_BYTES)
        .with_max_total_bytes(MAX_TOTAL_BYTES);
    let metadata_options = options.clone().with_include_bytes(false);

    let with_bytes = document_images(data, None, Some(format), &options);
    let repeated = document_images(data, None, Some(format), &options);
    let metadata_only = document_images(data, None, Some(format), &metadata_options);

    match (with_bytes, repeated, metadata_only) {
        (Ok(with_bytes), Ok(repeated), Ok(metadata_only)) => {
            assert_eq!(
                with_bytes, repeated,
                "{format}: document_images was not deterministic"
            );
            check_result(&with_bytes, format, true, is_html);
            check_result(&metadata_only, format, false, is_html);
            assert_metadata_parity(&with_bytes, &metadata_only);
        }
        (Err(first), Err(second), Err(third)) => {
            let first = first.to_string();
            assert_eq!(
                first,
                second.to_string(),
                "{format}: error was not deterministic"
            );
            assert_eq!(
                first,
                third.to_string(),
                "{format}: include_bytes=false changed the error"
            );
        }
        (with_bytes, repeated, metadata_only) => {
            panic!(
                "{format}: outcomes disagreed across include modes or repeats: \
                 with_bytes={with_bytes:?} repeated={repeated:?} metadata_only={metadata_only:?}"
            );
        }
    }
}

fn check_result(
    result: &DocumentImagesResult,
    expected_format: &str,
    include_bytes: bool,
    is_html: bool,
) {
    let label = if include_bytes {
        "with_bytes"
    } else {
        "metadata"
    };
    assert_eq!(
        result.format, expected_format,
        "{label}: result format drifted from the explicit {expected_format:?} request"
    );
    assert!(
        result.images.len() <= MAX_IMAGES,
        "{label}: emitted {} placements past the {MAX_IMAGES} cap",
        result.images.len()
    );
    assert!(
        result.unreadable_parts.len() <= MAX_UNREADABLE_PARTS,
        "{label}: emitted {} diagnostics past the {MAX_UNREADABLE_PARTS} cap",
        result.unreadable_parts.len()
    );
    if result.bytes_truncated {
        assert!(
            result.entries_truncated,
            "{label}: total-budget exhaustion must also set entries_truncated"
        );
    }
    for part in &result.unreadable_parts {
        assert!(
            part.chars().count() <= DEFAULT_STRUCTURE_FIELD_CHARS,
            "{label}: diagnostic exceeded the {DEFAULT_STRUCTURE_FIELD_CHARS}-scalar cap"
        );
    }

    let mut unique_sources = HashSet::new();
    let mut unique_bytes = 0usize;
    for (position, image) in result.images.iter().enumerate() {
        assert_eq!(
            image.index, position,
            "{label}: image index was not sequential at position {position}"
        );
        assert!(
            image.size_bytes <= MAX_IMAGE_BYTES,
            "{label}: image {} exceeded the per-image cap: {} bytes",
            image.index,
            image.size_bytes
        );
        assert_eq!(
            image.sha256.len(),
            64,
            "{label}: image {} sha256 must be 64 hex chars",
            image.index
        );
        assert!(
            image
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "{label}: image {} sha256 is not lowercase hex",
            image.index
        );
        for (field, value) in [
            ("alt_text", image.alt_text.as_deref()),
            ("caption", image.caption.as_deref()),
            ("heading", image.heading.as_deref()),
            ("section_label", image.section_label.as_deref()),
        ] {
            if let Some(text) = value {
                assert!(
                    text.chars().count() <= DEFAULT_STRUCTURE_FIELD_CHARS,
                    "{label}: {field} exceeded the {DEFAULT_STRUCTURE_FIELD_CHARS}-scalar cap"
                );
            }
        }
        if is_html {
            assert!(
                image.media_type.starts_with("image/"),
                "{label}: HTML placement {} emitted non-image media type {:?}",
                image.index,
                image.media_type
            );
            assert_eq!(
                image.source_path, None,
                "{label}: HTML placement {} must not carry a source path",
                image.index
            );
        } else {
            assert!(
                image.source_path.is_some(),
                "{label}: OOXML placement {} must carry its source path",
                image.index
            );
        }
        match &image.data {
            Some(data) => {
                assert!(
                    include_bytes,
                    "{label}: include_bytes=false still returned image bytes"
                );
                assert_eq!(
                    image.size_bytes,
                    data.len(),
                    "{label}: image {} size_bytes disagreed with data.len()",
                    image.index
                );
                let expected = const_hex::encode(Sha256::digest(data));
                assert_eq!(
                    image.sha256, expected,
                    "{label}: image {} sha256 disagreed with the independent digest",
                    image.index
                );
                if unique_sources.insert((data.as_ptr() as usize, data.len())) {
                    unique_bytes = unique_bytes.saturating_add(data.len());
                }
            }
            None => assert!(
                !include_bytes,
                "{label}: include_bytes=true dropped image {} bytes",
                image.index
            ),
        }
    }
    if include_bytes {
        assert!(
            unique_bytes <= MAX_TOTAL_BYTES,
            "{label}: retained unique payload bytes {unique_bytes} exceeded the \
             {MAX_TOTAL_BYTES}-byte total budget"
        );
    }
}

/// Every metadata field, flag, counter, and diagnostic must agree between the
/// two include modes; only `data` may differ (`Some` vs `None`).
fn assert_metadata_parity(with_bytes: &DocumentImagesResult, metadata_only: &DocumentImagesResult) {
    assert_eq!(with_bytes.format, metadata_only.format);
    assert_eq!(
        with_bytes.entries_truncated,
        metadata_only.entries_truncated
    );
    assert_eq!(with_bytes.bytes_truncated, metadata_only.bytes_truncated);
    assert_eq!(with_bytes.text_truncated, metadata_only.text_truncated);
    assert_eq!(
        with_bytes.skipped_oversized,
        metadata_only.skipped_oversized
    );
    assert_eq!(with_bytes.unreadable_parts, metadata_only.unreadable_parts);
    assert_eq!(
        with_bytes.images.len(),
        metadata_only.images.len(),
        "include modes emitted a different number of placements"
    );
    for (with_image, metadata_image) in with_bytes.images.iter().zip(&metadata_only.images) {
        assert_eq!(with_image.index, metadata_image.index);
        assert_eq!(with_image.media_type, metadata_image.media_type);
        assert_eq!(with_image.format, metadata_image.format);
        assert_eq!(with_image.width_px, metadata_image.width_px);
        assert_eq!(with_image.height_px, metadata_image.height_px);
        assert_eq!(with_image.dpi, metadata_image.dpi);
        assert_eq!(with_image.size_bytes, metadata_image.size_bytes);
        assert_eq!(with_image.sha256, metadata_image.sha256);
        assert_eq!(with_image.source_path, metadata_image.source_path);
        assert_eq!(with_image.location, metadata_image.location);
        assert_eq!(with_image.section, metadata_image.section);
        assert_eq!(with_image.section_label, metadata_image.section_label);
        assert_eq!(with_image.heading, metadata_image.heading);
        assert_eq!(with_image.alt_text, metadata_image.alt_text);
        assert_eq!(with_image.caption, metadata_image.caption);
        assert!(with_image.data.is_some());
        assert!(metadata_image.data.is_none());
    }
}
