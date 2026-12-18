//! The error surface: `Display`, `Error::source`, and the capability-refusal
//! wording the payload crate raises.

use super::*;

/// `DocumentError::Io` carries the underlying read failure as its
/// `Error::source()` (a Rust caller's anyhow/downcast chain sees the
/// real I/O error); the refusal variants are the failure themselves,
/// with nothing underneath.
#[test]
fn io_error_forwards_the_underlying_io_error_as_source() {
    use std::error::Error as _;

    let io_err = DocumentError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "not-there.docx",
    ));
    let source = io_err
        .source()
        .expect("DocumentError::Io must expose the wrapped std::io::Error as source()");
    assert!(
        matches!(source.downcast_ref::<std::io::Error>(), Some(err) if err.kind() == std::io::ErrorKind::NotFound),
        "source() must forward the wrapped std::io::Error"
    );

    let refusal = DocumentError::Pages("empty selection".into());
    assert!(
        refusal.source().is_none(),
        "a selection refusal is the leaf error, with no underlying source"
    );

    let ceiling = DocumentError::PageLimitExceeded { count: 2, limit: 1 };
    assert!(
        ceiling.source().is_none(),
        "the caller ceiling is the leaf error, with no underlying source"
    );
}

#[test]
fn the_error_types_display_the_strings_the_payload_raises() {
    // Display + std::error::Error make the cores `?`-able into
    // Box<dyn Error>/anyhow; the strings are pinned byte-equal to the
    // binding layer's, so a Rust caller reads exactly what the Python
    // side raises (the payload's mapping arms carry these same
    // literals).
    let err = DocumentError::UnsupportedBackend {
        format: "html",
        backend: "oxide",
    };
    assert_eq!(
        err.to_string(),
        "backend \"oxide\" cannot read format \"html\": use backend='auto'"
    );
    let err = DocumentError::NeedsOcr {
        pages: vec![2, 5, 1],
        page_count: 9,
    };
    assert_eq!(
        err.to_string(),
        "pages 2, 5, 1 of 9 need OCR (indices are 0-based, like pages=): \
             route this document to an OCR stage"
    );
    // the `?`-into-Box<dyn Error> seam itself: both error types
    let boxed: Box<dyn std::error::Error> = DocumentError::Convert("nope".into()).into();
    assert_eq!(boxed.to_string(), "nope");
    let boxed: Box<dyn std::error::Error> =
        pdf_impl::PagesError::Pages("out of range".into()).into();
    assert_eq!(boxed.to_string(), "out of range");
    // the caller ceiling formats the one byte-pinned message on both enums,
    // so the direct PDF lane and the format-aware probes cannot drift apart.
    let ceiling = DocumentError::PageLimitExceeded { count: 2, limit: 1 };
    assert_eq!(
        ceiling.to_string(),
        "PDF extraction count 2 exceeds the max_pages ceiling of 1"
    );
    assert_eq!(
        pdf_impl::PagesError::PageLimitExceeded { count: 2, limit: 1 }.to_string(),
        ceiling.to_string()
    );
}

#[test]
fn the_anydoc_capability_refusal_names_the_lack_and_the_alternative() {
    // The PDF-family payload calls' shared doctrine, pinned byte-equal
    // (UnsupportedBackend's message shape (backend and value, the
    // lack, the fix) with the capability named per call and the
    // anydoc PDF surface pointed at): the binding layer raises this
    // exact text, under the GIL, for every PDF-only function, so the
    // string is the contract and lives with the routing table.
    let err = anydoc_capability_refusal(
        "the per-page text probe (the OCR-routing signal)",
        Kind::Pdf.name(),
    );
    assert_eq!(
        err.to_string(),
        "backend \"anydoc\" cannot serve the per-page text probe (the OCR-routing signal): \
             anydoc's PDF surface is whole-document conversion only — to_markdown/to_text \
             with backend=\"anydoc\" (NeedsOcrError is that lane's scanned-page signal); \
             use backend='auto' or 'oxide' here"
    );
    // the other three capabilities ride the same doctrine text
    for capability in [
        "the page tree (a count its reader never returns on success)",
        "per-page classification (its only per-page knowledge is the binary needs-OCR refusal)",
        "the /Annots link walk (it has no annotation surface)",
    ] {
        let text = anydoc_capability_refusal(capability, Kind::Pdf.name()).to_string();
        assert!(
            text.contains(capability),
            "must name the capability: {text:?}"
        );
        assert!(
            text.contains("to_markdown/to_text with backend=\"anydoc\""),
            "must point at the anydoc PDF surface: {text:?}"
        );
    }
    // the office-family refusal (the geometry surface's second
    // message, the spec's own string): same shape, the format named,
    // the lack restated — byte-pinned per format.
    for format in ["docx", "pptx", "xlsx", "doc", "xls", "ppt"] {
        let err = anydoc_capability_refusal("page geometry", format);
        assert_eq!(
            err.to_string(),
            format!(
                "backend \"anydoc\" cannot serve page geometry for {format}: anydoc has \
                     no geometry surface; use backend='auto' or 'oxide' here"
            )
        );
    }
    // and the geometry probe's own PDF capability rides the historical
    // message unchanged (the format parameter selects the doctrine
    // text, never a second PDF wording)
    let geometry_pdf = anydoc_capability_refusal(PDF_GEOMETRY_CAPABILITY, "pdf").to_string();
    assert!(geometry_pdf.contains("cannot serve the declared page-box geometry"));
    assert!(geometry_pdf.contains("to_markdown/to_text with backend=\"anydoc\""));
}
