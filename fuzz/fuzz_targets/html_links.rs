//! `html_links` never panics on arbitrary HTML, is deterministic, and its
//! documented bounds and fail-closed URL invariants hold:
//!
//! - the retained entries stay within the effective `max_links` ceiling
//!   (`min(max_links, MAX_STRUCTURE_ENTRIES)`), with every tag `"a"` or
//!   `"area"`;
//! - metadata fields (`href`, `rel`, `title`, `base_url`, and every
//!   `resolved_href`) stay within the shared scalar cap, and the cumulative
//!   emitted link text fits the shared text budget;
//! - every `resolved_href` parses cleanly through an independent `url::Url`
//!   oracle and its scheme is one of `http`, `https`, `mailto`, or `tel`;
//! - a truncated raw `href` never yields `Some(resolved_href)`; a truncated
//!   first `<base href>` is unusable and falls back to the caller base rather
//!   than a later `<base>`.
//!
//! The tracked seeds under `fuzz/seeds/html_links/` are ordinary HTML pages
//! replayed verbatim, so a short pass reaches nested anchors, areas, late
//! bases, disallowed schemes, foreign/template contexts, and entity decoding
//! immediately.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    DEFAULT_STRUCTURE_FIELD_CHARS, HtmlLinksOptions, HtmlLinksResult, MAX_STRUCTURE_ENTRIES,
    MAX_STRUCTURE_TEXT_BYTES, html_links,
};
use url::Url;

const MAX_INPUT_BYTES: usize = 64 * 1024;

/// The valid caller fallback base URLs the harness cycles through. Invalid
/// caller bases are refused by `HtmlLinksOptions::new` before any scan and are
/// pinned by the library's own unit tests.
const BASES: [Option<&str>; 4] = [
    None,
    Some("https://example.com/dir/page.html"),
    Some("http://host.test:8080/a/b/"),
    Some("https://user:pass@example.com/root/"),
];

const ALLOWED_SCHEMES: [&str; 4] = ["http", "https", "mailto", "tel"];

/// The caller-requested entry ceiling derived from the input's option byte.
/// The exported cap is exercised past the hard limit too, so the harness pins
/// that values above `MAX_STRUCTURE_ENTRIES` are accepted and still clamped.
fn requested_max_links(selector: u8) -> Option<usize> {
    match selector % 5 {
        0 => None,
        1 => Some(1),
        2 => Some(3),
        3 => Some(32),
        _ => Some(MAX_STRUCTURE_ENTRIES + 1_000),
    }
}

fn assert_result_invariants(result: &HtmlLinksResult, effective_max_links: usize) {
    assert!(
        result.links.len() <= effective_max_links,
        "html_links emitted {} entries past the effective cap {effective_max_links}",
        result.links.len()
    );
    let mut text_bytes = 0usize;
    if let Some(base_url) = &result.base_url {
        assert!(
            base_url.chars().count() <= DEFAULT_STRUCTURE_FIELD_CHARS,
            "base_url exceeded the metadata scalar cap: {} scalars",
            base_url.chars().count()
        );
    }
    for link in &result.links {
        assert!(
            link.tag == "a" || link.tag == "area",
            "unexpected link tag {:?}",
            link.tag
        );
        for (label, value) in [
            ("href", Some(link.href.as_str())),
            ("rel", link.rel.as_deref()),
            ("title", link.title.as_deref()),
            ("resolved_href", link.resolved_href.as_deref()),
        ] {
            if let Some(value) = value {
                assert!(
                    value.chars().count() <= DEFAULT_STRUCTURE_FIELD_CHARS,
                    "{label} exceeded the metadata scalar cap: {} scalars",
                    value.chars().count()
                );
            }
        }
        text_bytes = text_bytes
            .saturating_add(link.text.len())
            .saturating_add(link.href.len())
            .saturating_add(link.rel.as_deref().map_or(0, str::len))
            .saturating_add(link.title.as_deref().map_or(0, str::len))
            .saturating_add(link.resolved_href.as_deref().map_or(0, str::len));
        if let Some(resolved) = &link.resolved_href {
            let parsed = Url::parse(resolved)
                .unwrap_or_else(|err| panic!("resolved_href {resolved:?} is not a URL: {err}"));
            assert!(
                ALLOWED_SCHEMES.contains(&parsed.scheme()),
                "resolved_href {resolved:?} has a disallowed scheme {:?}",
                parsed.scheme()
            );
        }
    }
    assert!(
        text_bytes <= MAX_STRUCTURE_TEXT_BYTES,
        "emitted link text exceeded the cumulative text budget: {text_bytes} bytes"
    );
}

/// Fail-closed truncation cases that run once per fuzzer process: a full
/// longer-than-cap `href` (whose prefix still looks like an absolute `https`
/// URL) and a longer-than-cap first `<base href>` (with a later `<base>` that
/// must be ignored) must never resolve.
fn verify_truncation_invariants() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let pad = "a".repeat(DEFAULT_STRUCTURE_FIELD_CHARS);
        let long_href = format!("https://example.com/{pad}");
        assert!(long_href.chars().count() > DEFAULT_STRUCTURE_FIELD_CHARS);
        let page = format!("<a href=\"{long_href}\">link</a>");
        let result = html_links(page.as_bytes(), &HtmlLinksOptions::default())
            .expect("html_links scans a truncated href page");
        assert_eq!(result.links.len(), 1);
        let link = &result.links[0];
        assert_eq!(link.href.chars().count(), DEFAULT_STRUCTURE_FIELD_CHARS);
        assert!(result.text_truncated, "a cut href must flag text_truncated");
        assert_eq!(
            link.resolved_href, None,
            "a truncated raw href resolved to a URL"
        );

        let long_base = format!("https://example.com/{pad}");
        let page = format!(
            "<base href=\"{long_base}\"><base href=\"https://later.example/\">\
             <a href=\"/x\">x</a>"
        );
        let caller_base = "https://caller.example/dir/page";
        let options = HtmlLinksOptions::new(Some(caller_base)).expect("the caller base is valid");
        let result =
            html_links(page.as_bytes(), &options).expect("html_links scans a truncated base page");
        assert!(result.text_truncated, "a cut base must flag text_truncated");
        assert_eq!(
            result.base_url.as_deref(),
            Some(caller_base),
            "a truncated first <base href> must fall back to the caller base, never a later base"
        );
        assert_eq!(result.links.len(), 1);
        assert_eq!(
            result.links[0].resolved_href.as_deref(),
            Some("https://caller.example/x")
        );

        let over_depth = "<div>".repeat(4_097);
        let err = html_links(over_depth.as_bytes(), &HtmlLinksOptions::default())
            .expect_err("open element stack past the 4096-frame ceiling must refuse");
        assert!(
            err.to_string().contains("open element stack"),
            "unexpected depth refusal message: {err}"
        );
    });
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    verify_truncation_invariants();

    let selector = data.last().copied().unwrap_or(0);
    let requested = requested_max_links(selector);
    let effective_max_links = requested
        .unwrap_or(MAX_STRUCTURE_ENTRIES)
        .min(MAX_STRUCTURE_ENTRIES);
    let base = BASES[usize::from(selector / 5) % BASES.len()];
    let mut options = HtmlLinksOptions::new(base).expect("harness bases are valid");
    if let Some(max_links) = requested {
        options = options.with_max_links(max_links);
    }

    let first = html_links(data, &options);
    let repeated = html_links(data, &options);
    match (first, repeated) {
        (Ok(first), Ok(repeated)) => {
            assert_eq!(first, repeated, "html_links must be deterministic");
            assert_result_invariants(&first, effective_max_links);
        }
        (Err(first_err), Err(second_err)) => {
            assert_eq!(
                first_err.to_string(),
                second_err.to_string(),
                "html_links error must be deterministic"
            );
            assert!(
                first_err.to_string().contains("open element stack"),
                "unexpected html_links refusal without max_bytes: {first_err}"
            );
        }
        (first, repeated) => {
            panic!("html_links disagreed across identical runs: {first:?} vs {repeated:?}")
        }
    }
});
