//! The HTML `document_images` lane: inline `data:image/*` extraction over the
//! shared zero-DOM streaming stack, element scope and locators, provenance,
//! encoding and feed-window boundaries, vendored WPT decoding semantics, and
//! the shared budget/cache state machine.

use std::fmt::Write as _;
use std::sync::Arc;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::images::fixtures::{assert_include_bytes_parity, jpeg, png};
use super::*;
use crate::documents_impl::html::MAX_HTML_OPEN_FRAMES;

const WPT_BASE64: &str = include_str!("../../../tests/fixtures/wpt/data-urls/base64.json");
const WPT_DATA_URLS: &str = include_str!("../../../tests/fixtures/wpt/data-urls/data-urls.json");
const WPT_MIME_TYPES: &str = include_str!("../../../tests/fixtures/wpt/data-urls/mime-types.json");
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn extract_html(html: &str) -> DocumentImagesResult {
    document_images(
        html.as_bytes(),
        None,
        Some("html"),
        &DocumentImagesOptions::default(),
    )
    .expect("HTML document_images succeeds")
}

fn extract_bytes(bytes: &[u8], options: &DocumentImagesOptions) -> DocumentImagesResult {
    document_images(bytes, None, Some("html"), options).expect("HTML document_images succeeds")
}

fn percent_url(media_type: &str, bytes: &[u8]) -> String {
    let mut url = format!("data:{media_type},");
    for &byte in bytes {
        write!(url, "%{byte:02X}").expect("writing to a String cannot fail");
    }
    url
}

fn html_attr_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '"' => escaped.push_str("&quot;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn body_text(img: &DocumentImage) -> &[u8] {
    img.data
        .as_deref()
        .expect("include_bytes=true carries data")
}

#[test]
fn extracts_img_input_image_and_svg_image_with_stable_locators() {
    let payload = percent_url("image/png", b"PAYLOAD");
    let wrong = percent_url("image/png", b"WRONG");
    let html = format!(
        r#"<!DOCTYPE html><html><body>
        <img src="https://example.com/a.png">
        <img src="relative.png">
        <img>
        <img src="data:text/plain;base64,SGk=">
        <img src="{payload}">
        <input type="text" src="{payload}">
        <input type="image" src="https://example.com/b.png">
        <input TYPE="ImAgE" src="{payload}" alt="  Go &amp; Run  ">
        <svg xmlns="http://www.w3.org/2000/svg">
          <image href="https://example.com/c.png"/>
          <image xlink:href="{payload}"/>
          <image href="{payload}" xlink:href="{wrong}" alt="ignored"/>
          <image/>
        </svg>
        </body></html>"#
    );
    let result = extract_html(&html);
    assert_eq!(result.format, "html");
    assert_eq!(result.unreadable_parts, Vec::<String>::new());
    assert_eq!(
        result
            .images
            .iter()
            .map(|img| img.location.as_deref().expect("HTML locator"))
            .collect::<Vec<_>>(),
        vec!["img[4]", "input[1]", "svg-image[1]", "svg-image[2]"]
    );
    for img in &result.images {
        assert_eq!(img.source_path, None);
        assert_eq!(img.section, 0);
        assert_eq!(img.section_label, None);
        assert_eq!(img.heading, None);
        assert_eq!(img.caption, None);
        assert_eq!(img.media_type, "image/png");
        assert_eq!(img.format, None);
        assert_eq!(body_text(img), b"PAYLOAD");
        assert_eq!(img.size_bytes, b"PAYLOAD".len());
    }
    assert_eq!(result.images[0].alt_text, None);
    assert_eq!(result.images[1].alt_text.as_deref(), Some("Go & Run"));
    assert_eq!(result.images[2].alt_text, None);
    assert_eq!(result.images[3].alt_text, None);
    assert_eq!(result.images[3].sha256, result.images[0].sha256);
}

#[test]
fn attributes_quote_variants_decode_once_and_duplicates_first_wins() {
    let payload = percent_url("image/png", b"X");
    let other = percent_url("image/png", b"OTHER");
    let html = format!(
        "<IMG SRC='{payload}'>\
         <img src={payload} alt=\"\">\
         <img src=\"{payload}\" alt=\"   \">\
         <img SRC=\"{payload}\" src=\"{other}\" \
              alt=\"A&amp;amp;B &#1; \x7f café\u{a0}end \">"
    );
    let result = extract_html(&html);
    assert_eq!(result.images.len(), 4);
    assert_eq!(result.images[0].alt_text, None);
    assert_eq!(result.images[1].alt_text.as_deref(), Some(""));
    assert_eq!(result.images[2].alt_text.as_deref(), Some(""));
    assert_eq!(
        result.images[3].alt_text.as_deref(),
        Some("A&amp;B café end")
    );
    for img in &result.images {
        assert_eq!(body_text(img), b"X");
    }
}

#[test]
fn headings_are_nearest_preceding_non_empty_html_headings() {
    let payload = percent_url("image/png", b"H");
    let html = format!(
        "<h1>First &amp; <em>Heading</em></h1>\
         <img src=\"{payload}\" alt=\"h1\">\
         <h2>   </h2>\
         <img src=\"{payload}\" alt=\"after empty\">\
         <h3>Second</h3>\
         <img src=\"{payload}\" alt=\"second\">\
         <template><h4>Template</h4><img src=\"{payload}\"></template>\
         <img src=\"{payload}\" alt=\"after template\">\
         <svg><title>SVG title</title><image href=\"{payload}\"/></svg>\
         <img src=\"{payload}\" alt=\"after svg\">"
    );
    let result = extract_html(&html);
    let rows: Vec<(&str, Option<&str>, usize, Option<&str>)> = result
        .images
        .iter()
        .map(|img| {
            (
                img.location.as_deref().expect("locator"),
                img.heading.as_deref(),
                img.section,
                img.alt_text.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("img[0]", Some("First & Heading"), 1, Some("h1")),
            ("img[1]", Some("First & Heading"), 1, Some("after empty")),
            ("img[2]", Some("Second"), 2, Some("second")),
            ("img[3]", Some("Second"), 2, Some("after template")),
            ("svg-image[0]", Some("Second"), 2, None),
            ("img[4]", Some("Second"), 2, Some("after svg")),
        ]
    );

    let inside = extract_html(&format!(
        "<h1>Inside <img src=\"{payload}\" alt=\"in\"></h1>\
         <img src=\"{payload}\" alt=\"out\">"
    ));
    assert_eq!(inside.images.len(), 2);
    for img in &inside.images {
        assert_eq!(img.heading.as_deref(), Some("Inside"));
        assert_eq!(img.section, 1);
    }
    assert_eq!(inside.images[0].alt_text.as_deref(), Some("in"));
    assert_eq!(inside.images[1].alt_text.as_deref(), Some("out"));

    let empty_inside = extract_html(&format!(
        "<h1>Real</h1><h2> <img src=\"{payload}\" alt=\"inside empty\"></h2>\
         <h1> <img src=\"{payload}\" alt=\"no heading\"></h1>"
    ));
    assert_eq!(empty_inside.images[0].heading.as_deref(), Some("Real"));
    assert_eq!(empty_inside.images[0].section, 1);
    assert_eq!(
        empty_inside.images[0].alt_text.as_deref(),
        Some("inside empty")
    );
    // The second image is inside a new heading that is still empty, so the
    // nearest preceding non-empty heading is still Real.
    assert_eq!(empty_inside.images[1].heading.as_deref(), Some("Real"));
    assert_eq!(empty_inside.images[1].section, 1);

    let no_heading = extract_html(&format!("<h1> <img src=\"{payload}\" alt=\"none\"></h1>"));
    assert_eq!(no_heading.images[0].heading, None);
    assert_eq!(no_heading.images[0].section, 0);
}

#[test]
fn inert_contexts_and_non_svg_foreign_content_are_skipped() {
    let payload = percent_url("image/png", b"INERT");
    let img = format!("<img src=\"{payload}\">");
    let html = format!(
        "<!DOCTYPE html><html><body>\
         <!-- {img} -->\
         <!bogus {img}>\
         <script>{img}</script>\
         <style>{img}</style>\
         <noscript>{img}</noscript>\
         <noframes>{img}</noframes>\
         <noembed>{img}</noembed>\
         <iframe>{img}</iframe>\
         <xmp>{img}</xmp>\
         <title>{img}</title>\
         <textarea>{img}</textarea>\
         <template>{img}<svg><image href=\"{payload}\"/></svg></template>\
         <math><image href=\"{payload}\"></image></math>\
         <svg><foreignObject>{img}</foreignObject></svg>\
         <img src=\"{payload}\" alt=\"after inert\">\
         <plaintext>{img}"
    );
    let result = extract_html(&html);
    assert_eq!(
        result
            .images
            .iter()
            .map(|img| (
                img.location.as_deref().expect("locator"),
                img.alt_text.as_deref()
            ))
            .collect::<Vec<_>>(),
        vec![("img[0]", None), ("img[1]", Some("after inert")),],
        "only the foreignObject HTML img and the img before plaintext extract"
    );
}

#[test]
fn svg_image_extraction_follows_foreign_namespace_integration_points() {
    let payload = percent_url("image/png", b"SVG");
    let html = format!(
        "<math><svg><image href=\"{payload}\"/></svg></math>\
         <math><mtext><svg><image href=\"{payload}\"/></svg></mtext></math>\
         <svg><desc><image href=\"{payload}\"/></desc></svg>\
         <svg><foreignObject><svg><image href=\"{payload}\"/></svg></foreignObject></svg>\
         <math><annotation-xml encoding=\"text/html\"><svg><image href=\"{payload}\"/></svg></annotation-xml></math>"
    );
    let result = extract_html(&html);
    assert_eq!(result.images.len(), 3);
    assert_eq!(
        result
            .images
            .iter()
            .map(|img| img.location.as_deref().expect("SVG locator"))
            .collect::<Vec<_>>(),
        vec!["svg-image[0]", "svg-image[1]", "svg-image[2]"]
    );
    for img in &result.images {
        assert_eq!(body_text(img), b"SVG");
    }
}

#[test]
fn explicitly_excluded_bearing_forms_never_extract() {
    let payload = percent_url("image/png", b"PAYLOAD");
    let html = format!(
        "<object data=\"{payload}\"></object>\
         <div style=\"background:url({payload})\"></div>\
         <style>body {{ background: url({payload}); }}</style>\
         <img srcset=\"{payload}\">\
         <picture><source srcset=\"{payload}\"><img srcset=\"{payload}\"></picture>\
         <video poster=\"{payload}\"></video>\
         <embed src=\"{payload}\">\
         <link rel=\"icon\" href=\"{payload}\">\
         <img src=\"{payload}\" alt=\"kept\">"
    );
    let result = extract_html(&html);
    assert_eq!(result.images.len(), 1);
    assert_eq!(result.images[0].alt_text.as_deref(), Some("kept"));
    assert_eq!(body_text(&result.images[0]), b"PAYLOAD");
    assert_eq!(result.unreadable_parts, Vec::<String>::new());
}

fn utf16_bytes(doc: &str, little_endian: bool) -> Vec<u8> {
    let mut out = if little_endian {
        vec![0xFF, 0xFE]
    } else {
        vec![0xFE, 0xFF]
    };
    for unit in doc.encode_utf16() {
        let bytes = if little_endian {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        };
        out.extend_from_slice(&bytes);
    }
    out
}

#[test]
fn boms_meta_charsets_and_cp1252_labels_decode_before_extraction() {
    let payload = percent_url("image/png", b"ENCODED");
    let doc =
        format!("<!DOCTYPE html><html><body><img src=\"{payload}\" alt=\"café\"></body></html>");
    for (label, bytes) in [
        (
            "utf8-bom",
            [b"\xEF\xBB\xBF".as_slice(), doc.as_bytes()].concat(),
        ),
        ("utf16le-bom", utf16_bytes(&doc, true)),
        ("utf16be-bom", utf16_bytes(&doc, false)),
    ] {
        let result = document_images(
            &bytes,
            None,
            Some("html"),
            &DocumentImagesOptions::default(),
        )
        .unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.images.len(), 1, "{label}");
        assert_eq!(
            result.images[0].alt_text.as_deref(),
            Some("café"),
            "{label}"
        );
        assert_eq!(body_text(&result.images[0]), b"ENCODED", "{label}");
    }

    for charset in ["windows-1252", "iso-8859-1"] {
        let prefix = format!(
            "<!DOCTYPE html><html><head><meta charset=\"{charset}\"></head>\
             <body><img src=\"{payload}\" alt=\"caf"
        );
        let suffix = "\"></body></html>";
        let mut bytes = prefix.into_bytes();
        bytes.push(0xE9);
        bytes.extend_from_slice(suffix.as_bytes());
        let result = document_images(
            &bytes,
            None,
            Some("html"),
            &DocumentImagesOptions::default(),
        )
        .unwrap_or_else(|err| panic!("{charset}: {err}"));
        assert_eq!(result.images.len(), 1, "{charset}");
        assert_eq!(
            result.images[0].alt_text.as_deref(),
            Some("café"),
            "{charset}"
        );
        assert_eq!(body_text(&result.images[0]), b"ENCODED");
    }
}

#[test]
fn feed_window_boundaries_preserve_multibyte_entities_percent_base64_and_header_comma() {
    struct BoundaryCase {
        label: &'static str,
        html: String,
        target: &'static str,
        expected_alt: Option<&'static str>,
        expected_data: Vec<u8>,
    }
    let payload = percent_url("image/png", b"PAYLOAD");
    let document = |body: String| format!("<!DOCTYPE html><html><body>{body}</body></html>");
    let cases = [
        BoundaryCase {
            label: "multibyte-utf8",
            html: document(format!("<img src=\"{payload}\" alt=\"é\">")),
            target: "é",
            expected_alt: Some("é"),
            expected_data: b"PAYLOAD".to_vec(),
        },
        BoundaryCase {
            label: "entity",
            html: document(format!("<img src=\"{payload}\" alt=\"A&amp;B\">")),
            target: "&amp;",
            expected_alt: Some("A&B"),
            expected_data: b"PAYLOAD".to_vec(),
        },
        BoundaryCase {
            label: "percent",
            html: document(format!(
                "<img src=\"{}\">",
                percent_url("image/png", b"ABC")
            )),
            target: "%41%42%43",
            expected_alt: None,
            expected_data: b"ABC".to_vec(),
        },
        BoundaryCase {
            label: "base64-quad",
            html: document("<img src=\"data:image/png;base64,aGVsbG8=\">".to_string()),
            target: "aGVsbG8=",
            expected_alt: None,
            expected_data: b"hello".to_vec(),
        },
        BoundaryCase {
            label: "header-comma",
            html: document(format!(
                "<img src=\"{}\">",
                percent_url("image/png", b"QRS")
            )),
            target: ",%51%52%53",
            expected_alt: None,
            expected_data: b"QRS".to_vec(),
        },
    ];
    for case in cases {
        let start = case
            .html
            .find(case.target)
            .expect("boundary target is present");
        for shift in -3_isize..=3 {
            let pad = FEED_CHUNK as isize - start as isize + shift;
            if pad < 0 {
                continue;
            }
            let padded = format!("{}{}", " ".repeat(pad as usize), case.html);
            let result = extract_html(&padded);
            assert_eq!(result.images.len(), 1, "{} shift={shift}", case.label);
            assert_eq!(
                result.images[0].alt_text.as_deref(),
                case.expected_alt,
                "{} shift={shift}",
                case.label
            );
            assert_eq!(
                body_text(&result.images[0]),
                case.expected_data.as_slice(),
                "{} shift={shift}",
                case.label
            );
        }
    }
}

#[test]
fn wpt_base64_cases_match_payload_decoding() {
    let cases: Vec<(String, Option<Vec<u8>>)> =
        serde_json::from_str(WPT_BASE64).expect("vendored WPT base64.json parses");
    assert_eq!(cases.len(), 80);
    for (input, expected) in cases {
        let html = format!(
            "<img src=\"data:image/png;base64,{}\">",
            html_attr_escape(&input)
        );
        let result = extract_html(&html);
        match expected {
            Some(bytes) => {
                assert_eq!(result.images.len(), 1, "input={input:?}");
                let img = &result.images[0];
                assert_eq!(body_text(img), bytes.as_slice(), "input={input:?}");
                assert_eq!(img.size_bytes, bytes.len(), "input={input:?}");
                assert_eq!(
                    img.sha256,
                    const_hex::encode(Sha256::digest(&bytes)),
                    "input={input:?}"
                );
                assert_eq!(img.media_type, "image/png", "input={input:?}");
                assert_eq!(img.format, None, "input={input:?}");
                assert_eq!(result.unreadable_parts, Vec::<String>::new());
            }
            None => {
                assert!(result.images.is_empty(), "input={input:?}");
                assert_eq!(result.unreadable_parts.len(), 1, "input={input:?}");
                assert!(
                    result.unreadable_parts[0].contains("base64"),
                    "input={input:?}: {:?}",
                    result.unreadable_parts
                );
                assert!(
                    !result.unreadable_parts[0].contains("data:image/png"),
                    "diagnostic echoed the raw URL: {:?}",
                    result.unreadable_parts
                );
            }
        }
    }
}

#[test]
fn wpt_data_url_cases_match_image_admission_and_exact_bytes() {
    let rows: Vec<Vec<Value>> =
        serde_json::from_str(WPT_DATA_URLS).expect("vendored WPT data-urls.json parses");
    assert_eq!(rows.len(), 72);
    for row in rows {
        let input = row[0].as_str().expect("input string");
        let expected_mime = row.get(1).and_then(Value::as_str);
        let expected_body: Option<Vec<u8>> = row.get(2).map(|body| {
            body.as_array()
                .expect("body byte array")
                .iter()
                .map(|byte| u8::try_from(byte.as_u64().expect("byte number")).expect("byte range"))
                .collect()
        });
        let html = format!("<img src=\"{}\">", html_attr_escape(input));
        let result = extract_html(&html);
        let image_essence = expected_mime
            .and_then(|mime| mime.split(';').next())
            .filter(|essence| essence.starts_with("image/"))
            .map(str::to_ascii_lowercase);
        match image_essence {
            Some(essence) => {
                let bytes = expected_body.expect("image row carries a body");
                assert_eq!(result.images.len(), 1, "input={input:?}");
                let img = &result.images[0];
                assert_eq!(body_text(img), bytes.as_slice(), "input={input:?}");
                assert_eq!(img.size_bytes, bytes.len(), "input={input:?}");
                assert_eq!(img.media_type, essence, "input={input:?}");
                assert_eq!(result.unreadable_parts, Vec::<String>::new());
            }
            None => {
                assert!(result.images.is_empty(), "input={input:?}");
                assert!(
                    result.unreadable_parts.is_empty(),
                    "input={input:?}: {:?}",
                    result.unreadable_parts
                );
            }
        }
    }
}

#[test]
fn wpt_mime_type_cases_never_promote_a_data_url_to_image() {
    let rows: Vec<Value> =
        serde_json::from_str(WPT_MIME_TYPES).expect("vendored WPT mime-types.json parses");
    let mut checked = 0usize;
    for row in rows {
        let Some(object) = row.as_object() else {
            continue;
        };
        let input = object["input"].as_str().expect("input string");
        let html = format!("<img src=\"data:{},X\">", html_attr_escape(input));
        let result = extract_html(&html);
        assert!(
            result.images.is_empty(),
            "WPT MIME case {input:?} promoted to an image"
        );
        assert!(
            result.unreadable_parts.is_empty(),
            "WPT MIME case {input:?} recorded {:?}",
            result.unreadable_parts
        );
        checked += 1;
    }
    assert_eq!(checked, 77, "expected the full WPT MIME matrix");
}

#[test]
fn data_url_edge_semantics_empty_body_fragments_percent_and_missing_comma() {
    let empty_base64 = extract_html("<img src=\"data:image/png;base64,\">");
    assert_eq!(empty_base64.images.len(), 1);
    let img = &empty_base64.images[0];
    assert_eq!(img.media_type, "image/png");
    assert_eq!(img.format, None);
    assert_eq!(img.width_px, None);
    assert_eq!(img.height_px, None);
    assert_eq!(img.dpi, None);
    assert_eq!(img.size_bytes, 0);
    assert_eq!(img.sha256, EMPTY_SHA256);
    assert_eq!(body_text(img), b"");
    assert_eq!(empty_base64.unreadable_parts, Vec::<String>::new());

    let empty_plain = extract_html("<img src=\"data:image/png,\">");
    assert_eq!(empty_plain.images.len(), 1);
    assert_eq!(empty_plain.images[0].size_bytes, 0);
    assert_eq!(empty_plain.images[0].sha256, EMPTY_SHA256);

    for (src, expected) in [
        ("data:image/png;base64,aGVsbG8=#frag", b"hello".as_slice()),
        ("data:image/png;base64,aGVsbG8%3D", b"hello".as_slice()),
        ("data:image/png;base64;base64,aGVsbG8=", b"hello".as_slice()),
        ("data:image/png,%41%42", b"AB".as_slice()),
        ("data:image/png,abc#frag", b"abc".as_slice()),
    ] {
        let result = extract_html(&format!("<img src=\"{src}\">"));
        assert_eq!(result.images.len(), 1, "{src}");
        assert_eq!(body_text(&result.images[0]), expected, "{src}");
        assert_eq!(result.unreadable_parts, Vec::<String>::new(), "{src}");
    }

    for src in [
        "data:;base64,aGVsbG8=",
        "data:,aGVsbG8=",
        "data:application/octet-stream;base64,aGVsbG8=",
        "data:text/plain;base64,aGVsbG8=",
        "data:text/plain;base64",
        "data:image/;base64",
    ] {
        let result = extract_html(&format!("<img src=\"{src}\">"));
        assert!(result.images.is_empty(), "{src}");
        assert_eq!(result.unreadable_parts, Vec::<String>::new(), "{src}");
    }

    for src in ["data:image/png;base64,ab-c", "data:image/png;base64,ab_c"] {
        let result = extract_html(&format!("<img src=\"{src}\">"));
        assert!(result.images.is_empty(), "{src}");
        assert_eq!(
            result.unreadable_parts,
            ["img[0]: inline image payload is not valid base64"],
            "{src}"
        );
    }

    for src in ["data:image/png;base64", "data:image/png;base64#frag"] {
        let result = extract_html(&format!("<img src=\"{src}\">"));
        assert!(result.images.is_empty(), "{src}");
        assert_eq!(result.unreadable_parts.len(), 1, "{src}");
        let diagnostic = &result.unreadable_parts[0];
        assert!(diagnostic.contains("missing the comma"), "{diagnostic}");
        assert!(!diagnostic.contains(src), "raw URL echoed: {diagnostic}");
        assert!(
            !diagnostic.contains("data:image"),
            "raw URL echoed: {diagnostic}"
        );
    }

    // Match URL processing's trailing C0 trim without trimming a control
    // that is retained before a fragment.
    let invalid_after_trim = extract_html("<img src=\"data:image/\u{0b}\">");
    assert!(invalid_after_trim.images.is_empty());
    assert!(invalid_after_trim.unreadable_parts.is_empty());
    let retained_before_fragment = extract_html("<img src=\"data:image/\u{0b}#frag\">");
    assert_eq!(
        retained_before_fragment.unreadable_parts,
        [
            "img[0]: inline image URL is missing the comma separating its media type from its payload"
        ]
    );
}

#[test]
fn non_image_data_urls_skip_decoding_and_budget_charges() {
    let result = extract_bytes(
        b"<img src=\"data:text/plain;base64,QUJD\">\
          <img src=\"data:;base64,!!!!\">\
          <img src=\"data:application/octet-stream;base64,!!!!\">\
          <img src=\"data:image/png,A\">",
        &DocumentImagesOptions::default()
            .with_max_image_bytes(1)
            .with_max_total_bytes(1),
    );
    assert_eq!(result.images.len(), 1);
    assert_eq!(result.images[0].location.as_deref(), Some("img[3]"));
    assert_eq!(body_text(&result.images[0]), b"A");
    assert!(result.unreadable_parts.is_empty());
    assert_eq!(result.skipped_oversized, 0);
    assert!(!result.entries_truncated);
    assert!(!result.bytes_truncated);
}

#[test]
fn magic_bytes_correct_declared_subtype_with_mismatch_diagnostic() {
    let jpeg_bytes = jpeg(4, 5);
    let mismatch = extract_html(&format!(
        "<img src=\"{}\" alt=\"pic\">",
        percent_url("image/png", &jpeg_bytes)
    ));
    assert_eq!(mismatch.images.len(), 1);
    let img = &mismatch.images[0];
    assert_eq!(img.media_type, "image/jpeg");
    assert_eq!(img.format, Some("jpeg"));
    assert_eq!(img.width_px, Some(4));
    assert_eq!(img.height_px, Some(5));
    assert_eq!(body_text(img), jpeg_bytes.as_slice());
    assert_eq!(mismatch.unreadable_parts.len(), 1);
    assert!(
        mismatch.unreadable_parts[0].contains("did not match the declared media type"),
        "{:?}",
        mismatch.unreadable_parts
    );

    let matching = extract_html(&format!(
        "<img src=\"{}\">",
        percent_url("image/jpeg", &jpeg_bytes)
    ));
    assert_eq!(matching.images[0].media_type, "image/jpeg");
    assert_eq!(matching.unreadable_parts, Vec::<String>::new());

    let repeated_url = percent_url("image/png", &jpeg_bytes);
    let repeated = extract_html(&format!(
        "<img src=\"{repeated_url}\"><img src=\"{repeated_url}\">"
    ));
    assert_eq!(repeated.images.len(), 2);
    assert_eq!(repeated.unreadable_parts.len(), 2);
    assert!(repeated.unreadable_parts[0].starts_with("img[0]:"));
    assert!(repeated.unreadable_parts[1].starts_with("img[1]:"));

    let unknown_declared = extract_html(&format!(
        "<img src=\"{}\">",
        percent_url("image/avif", b"not recognized")
    ));
    assert_eq!(unknown_declared.images[0].media_type, "image/avif");
    assert_eq!(unknown_declared.images[0].format, None);
    assert_eq!(unknown_declared.unreadable_parts, Vec::<String>::new());
}

#[test]
fn png_dimensions_and_heading_alt_text_normalization_flow_through() {
    let png_bytes = png(4, 5);
    let result = extract_html(&format!(
        "<h1>  Title\x01 with\u{7f}controls  </h1>\
         <img src=\"{}\" alt=\"  spaced&#1;alt\">",
        percent_url("image/png", &png_bytes)
    ));
    assert_eq!(result.images.len(), 1);
    let img = &result.images[0];
    assert_eq!(img.media_type, "image/png");
    assert_eq!(img.format, Some("png"));
    assert_eq!(img.width_px, Some(4));
    assert_eq!(img.height_px, Some(5));
    assert_eq!(img.heading.as_deref(), Some("Title with controls"));
    assert_eq!(img.section, 1);
    assert_eq!(img.alt_text.as_deref(), Some("spaced alt"));
    assert_eq!(body_text(img), png_bytes.as_slice());
}

#[test]
fn oversized_attempts_preserve_budgets_and_small_siblings_extract() {
    let big = format!("data:image/png,{}", "x".repeat(16 * 1024));
    let small = "data:image/png,abc";
    let options = DocumentImagesOptions::default()
        .with_max_image_bytes(4)
        .with_max_total_bytes(100);
    let result = extract_bytes(
        format!("<img src=\"{big}\"><img src=\"{small}\">").as_bytes(),
        &options,
    );
    assert_eq!(result.images.len(), 1);
    assert_eq!(body_text(&result.images[0]), b"abc");
    assert_eq!(result.images[0].location.as_deref(), Some("img[1]"));
    assert_eq!(result.skipped_oversized, 1);
    assert!(!result.entries_truncated);
    assert!(!result.bytes_truncated);
    assert_eq!(result.unreadable_parts, Vec::<String>::new());

    let boundary = |cap: usize, body_len: usize| {
        let url = format!("data:image/png,{}", "y".repeat(body_len));
        let html = format!("<img src=\"{url}\">");
        extract_bytes(
            html.as_bytes(),
            &DocumentImagesOptions::default()
                .with_max_image_bytes(cap)
                .with_max_total_bytes(1024),
        )
    };
    assert_eq!(boundary(4, 4).images.len(), 1);
    let over = boundary(4, 5);
    assert!(over.images.is_empty());
    assert_eq!(over.skipped_oversized, 1);
    assert!(!over.entries_truncated);
}

#[test]
fn total_budget_tie_and_exhaustion_are_deterministic() {
    let tie = extract_bytes(
        b"<img src=\"data:image/png,ABCDEFGHIJK\">",
        &DocumentImagesOptions::default()
            .with_max_image_bytes(10)
            .with_max_total_bytes(10),
    );
    assert!(tie.images.is_empty());
    assert!(tie.entries_truncated);
    assert!(tie.bytes_truncated);
    assert_eq!(tie.skipped_oversized, 0);

    let exhausted = extract_bytes(
        b"<img src=\"data:image/png,abcde\"><img src=\"data:image/png,A\">",
        &DocumentImagesOptions::default()
            .with_max_image_bytes(100)
            .with_max_total_bytes(5),
    );
    assert_eq!(exhausted.images.len(), 1);
    assert_eq!(body_text(&exhausted.images[0]), b"abcde");
    assert!(exhausted.entries_truncated);
    assert!(exhausted.bytes_truncated);
}

#[test]
fn base64_budgets_use_decoded_bytes_at_fit_overflow_and_malformation() {
    let exact = extract_bytes(
        b"<img src=\"data:image/png;base64,QUJDRA==\">",
        &DocumentImagesOptions::default()
            .with_max_image_bytes(4)
            .with_max_total_bytes(4),
    );
    assert_eq!(exact.images.len(), 1);
    assert_eq!(body_text(&exact.images[0]), b"ABCD");
    assert!(!exact.entries_truncated);
    assert!(!exact.bytes_truncated);

    let overflow = extract_bytes(
        b"<img src=\"data:image/png;base64,QUJDRkU=\">",
        &DocumentImagesOptions::default()
            .with_max_image_bytes(4)
            .with_max_total_bytes(10),
    );
    assert!(overflow.images.is_empty());
    assert_eq!(overflow.skipped_oversized, 1);
    assert!(!overflow.entries_truncated);
    assert!(!overflow.bytes_truncated);

    // The malformed source produces three bytes before its invalid suffix.
    // Charging those bytes leaves only one byte for the two-byte sibling, so
    // the total budget stops extraction instead of admitting that sibling.
    let malformed = extract_bytes(
        b"<img src=\"data:image/png;base64,QUJD!!!!\">\
          <img src=\"data:image/png,de\">",
        &DocumentImagesOptions::default()
            .with_max_image_bytes(100)
            .with_max_total_bytes(4),
    );
    assert!(malformed.images.is_empty());
    assert_eq!(malformed.unreadable_parts.len(), 1);
    assert!(malformed.entries_truncated);
    assert!(malformed.bytes_truncated);
}

#[test]
fn source_cache_shares_payloads_and_charges_zero_on_hits() {
    let shared = "data:image/png,abc";
    let options = DocumentImagesOptions::default()
        .with_max_image_bytes(16)
        .with_max_total_bytes(3);
    let result = extract_bytes(
        format!("<img src=\"{shared}\"><img src=\"{shared}\">").as_bytes(),
        &options,
    );
    assert_eq!(result.images.len(), 2);
    assert_eq!(result.images[0].location.as_deref(), Some("img[0]"));
    assert_eq!(result.images[1].location.as_deref(), Some("img[1]"));
    assert_eq!(result.images[0].sha256, result.images[1].sha256);
    assert_eq!(result.images[0].size_bytes, 3);
    assert!(
        Arc::ptr_eq(
            result.images[0].data.as_ref().expect("data"),
            result.images[1].data.as_ref().expect("data")
        ),
        "duplicate src placements must share one decoded Arc<[u8]>"
    );

    let distinct = extract_bytes(
        b"<img src=\"data:image/png,AB\"><img src=\"data:image/png,%41%42\">",
        &DocumentImagesOptions::default()
            .with_max_image_bytes(16)
            .with_max_total_bytes(16),
    );
    assert_eq!(distinct.images.len(), 2);
    assert_eq!(body_text(&distinct.images[0]), b"AB");
    assert_eq!(body_text(&distinct.images[1]), b"AB");
    assert!(
        !Arc::ptr_eq(
            distinct.images[0].data.as_ref().expect("data"),
            distinct.images[1].data.as_ref().expect("data")
        ),
        "the cache key is the exact decoded src string, not the decoded bytes"
    );
}

#[test]
fn long_data_urls_share_by_exact_url_and_charge_the_total_budget_once() {
    let payload = vec![b'p'; 32 * 1024];
    let shared = percent_url("image/png", &payload);
    let options = DocumentImagesOptions::default()
        .with_max_image_bytes(payload.len())
        .with_max_total_bytes(payload.len());
    let result = extract_bytes(
        format!("<img src=\"{shared}\"><img src=\"{shared}\">").as_bytes(),
        &options,
    );
    assert_eq!(result.images.len(), 2);
    assert_eq!(result.images[0].location.as_deref(), Some("img[0]"));
    assert_eq!(result.images[1].location.as_deref(), Some("img[1]"));
    assert_eq!(body_text(&result.images[0]), payload.as_slice());
    assert_eq!(body_text(&result.images[1]), payload.as_slice());
    assert!(
        Arc::ptr_eq(
            result.images[0].data.as_ref().expect("data"),
            result.images[1].data.as_ref().expect("data")
        ),
        "identical long data URLs must share one admitted source"
    );
    assert!(!result.bytes_truncated);
    assert!(!result.entries_truncated);
    assert_eq!(result.unreadable_parts, Vec::<String>::new());

    let distinct = format!("{shared}#frag");
    let distinct_result = extract_bytes(
        format!("<img src=\"{shared}\"><img src=\"{distinct}\">").as_bytes(),
        &DocumentImagesOptions::default()
            .with_max_image_bytes(payload.len())
            .with_max_total_bytes(payload.len() * 2),
    );
    assert_eq!(distinct_result.images.len(), 2);
    assert_eq!(body_text(&distinct_result.images[0]), payload.as_slice());
    assert_eq!(body_text(&distinct_result.images[1]), payload.as_slice());
    assert!(
        !Arc::ptr_eq(
            distinct_result.images[0].data.as_ref().expect("data"),
            distinct_result.images[1].data.as_ref().expect("data")
        ),
        "distinct long data URLs must remain distinct cache entries"
    );

    let missing_comma = format!("data:image/png;base64#{}", "f".repeat(32 * 1024));
    let repeated_malformed = extract_bytes(
        format!("<img src=\"{missing_comma}\"><img src=\"{missing_comma}\">").as_bytes(),
        &DocumentImagesOptions::default(),
    );
    assert!(repeated_malformed.images.is_empty());
    assert_eq!(repeated_malformed.unreadable_parts.len(), 2);
    assert!(repeated_malformed.unreadable_parts[0].starts_with("img[0]:"));
    assert!(repeated_malformed.unreadable_parts[1].starts_with("img[1]:"));
    assert!(
        repeated_malformed
            .unreadable_parts
            .iter()
            .all(|diagnostic| diagnostic.contains("missing the comma")),
        "{:?}",
        repeated_malformed.unreadable_parts
    );
}

#[test]
fn cached_oversized_and_unreadable_outcomes_charge_zero_and_keep_counters() {
    let oversized_url = "data:image/png,abc";
    let small = "data:image/png,A";
    let result = extract_bytes(
        format!("<img src=\"{oversized_url}\"><img src=\"{oversized_url}\"><img src=\"{small}\">")
            .as_bytes(),
        &DocumentImagesOptions::default()
            .with_max_image_bytes(2)
            .with_max_total_bytes(4),
    );
    assert_eq!(result.images.len(), 1);
    assert_eq!(body_text(&result.images[0]), b"A");
    assert_eq!(result.images[0].location.as_deref(), Some("img[2]"));
    assert_eq!(result.skipped_oversized, 2);

    let bad = "data:image/png;base64,!!!!";
    let repeated = extract_bytes(
        format!("<img src=\"{bad}\"><img src=\"{bad}\">").as_bytes(),
        &DocumentImagesOptions::default().with_max_total_bytes(10),
    );
    assert!(repeated.images.is_empty());
    assert_eq!(repeated.unreadable_parts.len(), 2);
    assert_eq!(
        repeated
            .unreadable_parts
            .iter()
            .map(|diag| diag.split(':').next().expect("location prefix"))
            .collect::<Vec<_>>(),
        vec!["img[0]", "img[1]"]
    );
}

#[test]
fn include_bytes_true_and_false_are_fully_parity_checked() {
    let png_bytes = png(2, 3);
    let jpeg_bytes = jpeg(2, 3);
    let html = format!(
        "<h1>Title</h1>\
         <img src=\"{}\" alt=\"pic\">\
         <img src=\"data:image/png,{}\">\
         <img src=\"data:image/png;base64,!!!!\">\
         <img src=\"{}\">\
         <svg><image xlink:href=\"{}\"/></svg>\
         <img src=\"https://example.com/ext.png\">",
        percent_url("image/png", &png_bytes),
        "x".repeat(300),
        percent_url("image/png", &jpeg_bytes),
        percent_url("image/jpeg", &jpeg_bytes),
    );
    let with = document_images(
        html.as_bytes(),
        None,
        Some("html"),
        &DocumentImagesOptions::default()
            .with_max_image_bytes(256)
            .with_max_total_bytes(4096),
    )
    .expect("with bytes");
    let without = document_images(
        html.as_bytes(),
        None,
        Some("html"),
        &DocumentImagesOptions::default()
            .with_include_bytes(false)
            .with_max_image_bytes(256)
            .with_max_total_bytes(4096),
    )
    .expect("without bytes");
    assert_include_bytes_parity(&with, &without);
    assert_eq!(with.images.len(), 3);
    assert_eq!(with.skipped_oversized, 1);
    assert_eq!(with.unreadable_parts.len(), 2);
}

#[test]
fn diagnostics_and_text_fields_stop_at_their_shared_ceilings() {
    let mut bad_html = String::new();
    for _ in 0..101 {
        bad_html.push_str("<img src=\"data:image/png;base64,!!!!\">");
    }
    let diagnostics = extract_html(&bad_html);
    assert!(diagnostics.images.is_empty());
    assert_eq!(diagnostics.unreadable_parts.len(), 100);
    assert!(diagnostics.entries_truncated);
    assert!(!diagnostics.bytes_truncated);

    let exact_alt = "a".repeat(DEFAULT_STRUCTURE_FIELD_CHARS);
    let exact = extract_html(&format!(
        "<img src=\"data:image/png,A\" alt=\"{exact_alt}\">"
    ));
    assert_eq!(
        exact.images[0].alt_text.as_deref().map(str::len),
        Some(DEFAULT_STRUCTURE_FIELD_CHARS)
    );
    assert!(!exact.text_truncated);

    let over_alt = "a".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let over = extract_html(&format!(
        "<img src=\"data:image/png,A\" alt=\"{over_alt}\">"
    ));
    assert_eq!(
        over.images[0].alt_text.as_deref().map(str::len),
        Some(DEFAULT_STRUCTURE_FIELD_CHARS)
    );
    assert!(over.text_truncated);

    let over_heading = "h".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let deferred = extract_html(&format!(
        "<h1>{over_heading}<img src=\"data:image/png,A\"></h1>\
         <img src=\"data:image/png,B\">"
    ));
    assert_eq!(deferred.images.len(), 2);
    for img in &deferred.images {
        assert_eq!(
            img.heading.as_deref().map(str::len),
            Some(DEFAULT_STRUCTURE_FIELD_CHARS)
        );
    }
    assert!(deferred.text_truncated);
}

#[test]
fn max_images_counts_only_admitted_placements() {
    let options = DocumentImagesOptions::default()
        .with_max_images(1)
        .with_max_image_bytes(4)
        .with_max_total_bytes(100);
    let result = extract_bytes(
        b"<img src=\"data:image/png,ABCDEFG\"><img src=\"data:image/png,abc\"><img src=\"data:image/png,def\">",
        &options,
    );
    assert_eq!(result.images.len(), 1);
    assert_eq!(body_text(&result.images[0]), b"abc");
    assert!(result.entries_truncated);
    assert!(!result.bytes_truncated);
    assert_eq!(result.skipped_oversized, 1);
}

#[test]
fn html_htm_and_xhtml_route_through_all_entry_points() {
    let payload = percent_url("image/png", b"ROUTE");
    let html = format!("<!DOCTYPE html><html><body><img src=\"{payload}\"></body></html>");
    for format in ["html", "htm", "xhtml"] {
        let result = document_images(
            html.as_bytes(),
            None,
            Some(format),
            &DocumentImagesOptions::default(),
        )
        .unwrap_or_else(|err| panic!("format={format}: {err}"));
        assert_eq!(result.format, "html");
        assert_eq!(result.images.len(), 1);

        let mut reader = std::io::Cursor::new(html.as_bytes());
        let result = document_images_reader(
            &mut reader,
            html.len() as u64,
            Some("page.html"),
            Some(format),
            &DocumentImagesOptions::default(),
        )
        .unwrap_or_else(|err| panic!("reader format={format}: {err}"));
        assert_eq!(result.format, "html");
        assert_eq!(result.images.len(), 1);
    }
    for name_hint in ["page.html", "page.htm", "page.xhtml"] {
        let result = document_images(
            html.as_bytes(),
            Some(name_hint),
            None,
            &DocumentImagesOptions::default(),
        )
        .unwrap_or_else(|err| panic!("name_hint={name_hint}: {err}"));
        assert_eq!(result.format, "html");
        assert_eq!(result.images.len(), 1);
    }
    let sniffed = document_images(
        html.as_bytes(),
        None,
        None,
        &DocumentImagesOptions::default(),
    )
    .expect("content sniffing recognizes the HTML document");
    assert_eq!(sniffed.format, "html");
    assert_eq!(sniffed.images.len(), 1);
    let mut reader = std::io::Cursor::new(html.as_bytes());
    let sniffed = document_images_reader(
        &mut reader,
        html.len() as u64,
        None,
        None,
        &DocumentImagesOptions::default(),
    )
    .expect("content sniffing recognizes the HTML reader");
    assert_eq!(sniffed.format, "html");
    assert_eq!(sniffed.images.len(), 1);
}

#[test]
fn reader_honors_explicit_and_default_32_mib_html_ceilings() {
    let html = b"<!DOCTYPE html><html><body><img src=\"data:image/png,A\"></body></html>";
    let exact = DocumentImagesOptions::default().with_max_bytes(html.len());
    let result = document_images_reader(
        &mut std::io::Cursor::new(html.as_slice()),
        html.len() as u64,
        Some("page.html"),
        None,
        &exact,
    )
    .expect("exact max_bytes fits");
    assert_eq!(result.format, "html");
    assert_eq!(result.images.len(), 1);

    let too_small = DocumentImagesOptions::default().with_max_bytes(html.len() - 1);
    let err = document_images_reader(
        &mut std::io::Cursor::new(html.as_slice()),
        html.len() as u64,
        Some("page.html"),
        None,
        &too_small,
    )
    .unwrap_err();
    assert!(err.to_string().contains("ceiling"), "{err}");

    let prefix = vec![b' '; SNIFF_PREFIX_BYTES];
    let over_default = (32 * 1024 * 1024) as u64 + 1;
    let err = document_images_reader(
        &mut std::io::Cursor::new(prefix),
        over_default,
        Some("page.html"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("ceiling"), "{err}");
}

#[test]
fn html_images_rejects_pathological_open_frame_nesting() {
    let exact = "<template>".repeat(MAX_HTML_OPEN_FRAMES);
    let result = document_images(
        exact.as_bytes(),
        Some("exact.html"),
        None,
        &DocumentImagesOptions::default(),
    )
    .expect("exactly the open-frame ceiling succeeds");
    assert_eq!(result.format, "html");

    let over = "<template>".repeat(MAX_HTML_OPEN_FRAMES + 1);
    let err = document_images(
        over.as_bytes(),
        Some("nested.html"),
        None,
        &DocumentImagesOptions::default(),
    )
    .expect_err("one frame past the ceiling must fail closed, not grow the open-frame stack");
    assert!(matches!(err, DocumentError::Convert(_)), "{err}");
    assert!(err.to_string().contains("ceiling"), "{err}");

    let foreign = format!("<svg>{}</svg>", "<g>".repeat(MAX_HTML_OPEN_FRAMES));
    let err = document_images(
        foreign.as_bytes(),
        Some("foreign.html"),
        None,
        &DocumentImagesOptions::default(),
    )
    .expect_err("foreign nesting past the ceiling must fail closed");
    assert!(matches!(err, DocumentError::Convert(_)), "{err}");
    assert!(err.to_string().contains("ceiling"), "{err}");
}
