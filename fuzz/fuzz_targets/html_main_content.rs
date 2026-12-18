//! `html_extract(..., main_content=True)` never panics on arbitrary HTML, is
//! deterministic, keeps `.title` byte-identical to `html_title` on the same
//! bytes regardless of `exclude_tags`, and fails closed on every preflight
//! ceiling.
//!
//! The tracked seeds under `fuzz/seeds/html_main_content/` are ordinary HTML
//! pages replayed verbatim, covering article chrome, pre-legible exclusions,
//! malformed/raw-text/template/foreign markup, CJK prose, short refusals, and
//! a preflight refusal shape.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    ConvertOptions, DocumentError, HtmlExtractOptions, HtmlExtracted, html_extract_with_options,
    html_title,
};

const MAX_INPUT_BYTES: usize = 16 * 1024;

/// The documented preflight ceilings, mirrored here as the fuzz harness's
/// independent oracle (the library keeps them crate-private).
const MAX_MAIN_CONTENT_ELEMENTS: usize = 200_000;
const MAX_MAIN_CONTENT_DEPTH: usize = 256;
const MAX_MAIN_CONTENT_HEADINGS: usize = 256;
const MAX_MAIN_CONTENT_METAS: usize = 256;
const MAX_MAIN_CONTENT_HEADING_CHARS: usize = 4_096;
const MAX_MAIN_CONTENT_PREFIX_DEPTH: usize = 32;
const MAX_MAIN_CONTENT_PREFIX_AMPLIFICATION_BYTES: u64 = 64 * 1024 * 1024;

const EXCLUDE_SETS: [&[&str]; 8] = [
    &[],
    &["h1"],
    &["h2", "aside"],
    &["nav", "footer", "table"],
    &["body"],
    &["head", "title", "script", "style", "noscript"],
    &["template", "svg", "math"],
    &["article", "p"],
];

fn content_hash(data: &[u8]) -> u8 {
    data.iter()
        .fold(0u8, |hash, &byte| hash.wrapping_mul(31).wrapping_add(byte))
}

fn extract_main(
    data: &[u8],
    max_title_chars: Option<usize>,
    exclude_tags: &[String],
) -> Result<HtmlExtracted, DocumentError> {
    html_extract_with_options(
        data.to_vec(),
        max_title_chars,
        HtmlExtractOptions::new(
            ConvertOptions {
                exclude_tags: Some(exclude_tags),
                ..Default::default()
            },
            true,
        ),
    )
}

/// One deterministic refusal case per preflight ceiling, run once per fuzzer
/// process: every constructed violating input must fail closed with the
/// preflight conversion error, never panic or reach `legible`.
fn verify_preflight_refusals() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let bytes_per_newline = (MAX_MAIN_CONTENT_PREFIX_DEPTH * 2) as u64;
        let over_newlines =
            (MAX_MAIN_CONTENT_PREFIX_AMPLIFICATION_BYTES / bytes_per_newline + 1) as usize;
        let cases: [(&str, String); 7] = [
            (
                "element ceiling",
                "<p>".repeat(MAX_MAIN_CONTENT_ELEMENTS + 1),
            ),
            ("depth ceiling", "<div>".repeat(MAX_MAIN_CONTENT_DEPTH + 1)),
            (
                "heading count ceiling",
                "<h1>x</h1>".repeat(MAX_MAIN_CONTENT_HEADINGS + 1),
            ),
            (
                "meta count ceiling",
                "<meta>".repeat(MAX_MAIN_CONTENT_METAS + 1),
            ),
            (
                "heading character ceiling",
                format!(
                    "<h1>{}</h1>",
                    "x".repeat(MAX_MAIN_CONTENT_HEADING_CHARS + 1)
                ),
            ),
            (
                "Markdown prefix depth ceiling",
                "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH + 1),
            ),
            (
                "prefix amplification ceiling",
                format!(
                    "{}{}",
                    "<blockquote>".repeat(MAX_MAIN_CONTENT_PREFIX_DEPTH),
                    "\n".repeat(over_newlines)
                ),
            ),
        ];
        for (label, html) in cases {
            let err = extract_main(html.as_bytes(), None, &[]).expect_err(label);
            assert!(
                matches!(err, DocumentError::Convert(_)),
                "{label} must fail as a conversion error, got {err:?}"
            );
            assert!(
                err.to_string().contains("preflight refused"),
                "{label} failed outside the preflight gate: {err}"
            );
        }
    });
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    verify_preflight_refusals();

    let hash = content_hash(data);
    let max_title_chars = match (hash >> 3) % 4 {
        0 => None,
        1 => Some(1),
        2 => Some(16),
        _ => Some(256),
    };
    let exclude_tags: Vec<String> = EXCLUDE_SETS[usize::from(hash % 8)]
        .iter()
        .map(|tag| (*tag).to_string())
        .collect();

    let first = extract_main(data, max_title_chars, &exclude_tags);
    let repeated = extract_main(data, max_title_chars, &exclude_tags);
    let raw_title = html_title(data, max_title_chars);
    match (first, repeated) {
        (Ok(first), Ok(repeated)) => {
            assert_eq!(first.title, repeated.title, "title nondeterministic");
            assert_eq!(
                first.markdown, repeated.markdown,
                "markdown nondeterministic"
            );
            assert_eq!(
                first.title, raw_title,
                "main-content title disagreed with html_title"
            );
        }
        (Err(first), Err(repeated)) => {
            assert_eq!(
                first.to_string(),
                repeated.to_string(),
                "error outcome nondeterministic"
            );
        }
        (first, repeated) => {
            panic!("main-content outcome nondeterministic: {first:?} vs {repeated:?}")
        }
    }
});
