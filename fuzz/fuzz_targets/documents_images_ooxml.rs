//! `document_images` over explicit OOXML formats never panics, stays
//! deterministic, obeys the tight placement/per-source/total caps, keeps
//! sequential indices, matches an independent sha256 oracle, and preserves
//! metadata/flag/counter parity between `include_bytes=true` and `false`.
//!
//! Every call names `docx`, `xlsx`, or `pptx` explicitly: never `format=None`,
//! so hostile bytes cannot reach content sniffing or the upstream `pdf_oxide`
//! parser. The tracked seed corpus under
//! `fuzz/seeds/documents_images_ooxml/` carries deterministic minimal DOCX,
//! PPTX, and XLSX archives covering all seven raster plus three vector image
//! formats, plus a truncated/unknown-header archive.

#![no_main]

mod documents_images_common;

use std::sync::OnceLock;

use documents_images_common::{MAX_INPUT_BYTES, check_format};
use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{DocumentImagesOptions, DocumentImagesResult, document_images};

const OOXML_FORMATS: [&str; 3] = ["docx", "xlsx", "pptx"];

const DOCX_SEED: &[u8] = include_bytes!("../seeds/documents_images_ooxml/docx_all_formats.zip");
const PPTX_SEED: &[u8] = include_bytes!("../seeds/documents_images_ooxml/pptx_all_formats.zip");
const XLSX_SEED: &[u8] = include_bytes!("../seeds/documents_images_ooxml/xlsx_all_formats.zip");
const TRUNCATED_SEED: &[u8] =
    include_bytes!("../seeds/documents_images_ooxml/docx_truncated_headers.zip");

const SEED_IMAGE_FORMATS: [&str; 10] = [
    "bmp", "emf", "gif", "ico", "jpeg", "png", "svg", "tiff", "webp", "wmf",
];

fn parse_seed(bytes: &[u8], format: &str) -> DocumentImagesResult {
    document_images(bytes, None, Some(format), &DocumentImagesOptions::default())
        .unwrap_or_else(|err| panic!("committed {format} seed must parse: {err}"))
}

fn verify_committed_seeds() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        for (format, seed) in [
            ("docx", DOCX_SEED),
            ("pptx", PPTX_SEED),
            ("xlsx", XLSX_SEED),
        ] {
            let result = parse_seed(seed, format);
            assert_eq!(
                result.images.len(),
                SEED_IMAGE_FORMATS.len(),
                "{format} seed must carry all ten image formats"
            );
            let mut formats: Vec<&str> = result
                .images
                .iter()
                .map(|image| {
                    image
                        .format
                        .unwrap_or_else(|| panic!("{format} seed image lost its format tag"))
                })
                .collect();
            formats.sort_unstable();
            assert_eq!(
                formats, SEED_IMAGE_FORMATS,
                "{format} seed format coverage drifted"
            );
            check_format(seed, format, false);
        }

        let truncated = parse_seed(TRUNCATED_SEED, "docx");
        assert_eq!(
            truncated.images.len(),
            12,
            "truncated-header seed must keep all twelve placements"
        );
        assert!(
            !truncated.unreadable_parts.is_empty(),
            "truncated-header seed must exercise classifier diagnostics"
        );
        check_format(TRUNCATED_SEED, "docx", false);
    });
}

fuzz_target!(init: verify_committed_seeds(), |data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    for format in OOXML_FORMATS {
        check_format(data, format, false);
    }
});
