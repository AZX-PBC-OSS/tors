//! `document_images` over explicit HTML never panics, stays deterministic,
//! obeys the tight placement/per-source/total caps, keeps sequential indices,
//! matches an independent sha256 oracle, and preserves metadata/flag/counter
//! parity between `include_bytes=true` and `false`.
//!
//! The call always names `html` explicitly, so hostile bytes never reach
//! content sniffing or the upstream `pdf_oxide` parser. Every emitted HTML
//! placement must carry an `image/*` media type with no source path. The
//! tracked seeds under `fuzz/seeds/documents_images_html/` cover quoted
//! attributes, element forms, vendored WPT `data:` URL semantics, and
//! truncated/unknown image headers.

#![no_main]

mod documents_images_common;

use std::sync::OnceLock;

use documents_images_common::{MAX_INPUT_BYTES, check_format};
use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{DocumentImagesOptions, DocumentImagesResult, document_images};

const QUOTED_ATTRIBUTES_SEED: &[u8] =
    include_bytes!("../seeds/documents_images_html/quoted_attributes.html");
const WPT_DATA_URLS_SEED: &[u8] =
    include_bytes!("../seeds/documents_images_html/wpt_data_urls.html");
const HEADER_TRUNCATION_SEED: &[u8] =
    include_bytes!("../seeds/documents_images_html/header_truncation.html");

const FORMAT: &str = "html";

fn parse_seed(bytes: &[u8]) -> DocumentImagesResult {
    document_images(bytes, None, Some(FORMAT), &DocumentImagesOptions::default())
        .expect("committed HTML seed must parse")
}

fn verify_committed_seeds() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let quoted = parse_seed(QUOTED_ATTRIBUTES_SEED);
        assert_eq!(
            quoted.images.len(),
            8,
            "quoted-attributes seed must extract its eight image placements"
        );
        assert_eq!(
            quoted
                .images
                .first()
                .and_then(|image| image.heading.as_deref()),
            Some("Quoted Attributes"),
            "quoted-attributes seed must carry its first heading provenance"
        );
        check_format(QUOTED_ATTRIBUTES_SEED, FORMAT, true);

        let wpt = parse_seed(WPT_DATA_URLS_SEED);
        assert!(
            wpt.images.len() >= 12,
            "WPT data-URL seed must exercise admitted payloads, got {}",
            wpt.images.len()
        );
        assert!(
            !wpt.unreadable_parts.is_empty(),
            "WPT data-URL seed must exercise missing-comma/malformed diagnostics"
        );
        check_format(WPT_DATA_URLS_SEED, FORMAT, true);

        let truncated = parse_seed(HEADER_TRUNCATION_SEED);
        assert_eq!(
            truncated.images.len(),
            15,
            "header-truncation seed must keep all fifteen placements"
        );
        assert!(
            !truncated.unreadable_parts.is_empty(),
            "header-truncation seed must exercise classifier diagnostics"
        );
        check_format(HEADER_TRUNCATION_SEED, FORMAT, true);
    });
}

fuzz_target!(init: verify_committed_seeds(), |data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    check_format(data, FORMAT, true);
});
