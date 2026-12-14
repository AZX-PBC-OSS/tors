//! Content resolution: the marker sniffer, the extension fallback, the HTML
//! document marker, the CSV delimiter heuristic, and the containers a prefix
//! alone cannot name.

use super::*;

#[test]
fn html_sniffing_takes_the_markers_and_rejects_lookalikes() {
    assert_eq!(sniff(POLLUTED_HTML.as_bytes()), Some("html"));
    // case-insensitive and whitespace-tolerant: the docstring's
    // claims, each pinned: uppercase element, uppercase doctype, a
    // BOM plus blank lines before the marker, mixed case
    assert_eq!(sniff(b"\n  <HTML lang=\"en\">"), Some("html"));
    assert_eq!(
        sniff(b"<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\">"),
        Some("html")
    );
    assert_eq!(
        sniff(b"\xef\xbb\xbf\n\n<html><body></body></html>"),
        Some("html")
    );
    assert_eq!(sniff(b"<HtMl lang='en'><body></body></html>"), Some("html"));
    // text that merely mentions markup is not HTML
    assert_eq!(sniff(b"we discuss <html> tags in chapter 3"), None);
}

#[test]
fn signature_less_csv_resolves_from_content_alone() {
    // The no-extension routing doctrine: consistent delimitation across
    // lines is the only witness a signature-less format has.
    assert_eq!(sniff(b"unit,status\nT-101,healthy\n"), Some("csv"));
    assert_eq!(sniff(b"unit;status\nT-101;healthy\n"), Some("csv"));
    assert_eq!(sniff(b"unit\tstatus\nT-101\thealthy\n"), Some("csv"));
    // two lines minimum: one line of comma-separated words is prose
    assert_eq!(sniff(b"one, line only"), None);
    // and the counts must agree and be non-zero on every line: prose
    // whose comma counts vary is not a table. (Prose whose counts never
    // vary is the documented false positive (the accepted price of
    // content-only resolution) and is deliberately not asserted
    // against: the contract is the delimiter agreement, not prose
    // immunity.)
    assert_eq!(sniff(b"one, line\nand another here\n"), None);
    assert_eq!(sniff(b"one, line\ntwo commas, here, too\n"), None);
    // non-UTF-8 is not CSV text
    assert_eq!(sniff(b"\xff\xfe,\x00\n\x01,\x02\n"), None);
}

#[test]
fn json_lines_is_not_csv_no_matter_how_the_commas_agree() {
    // The one structured format whose delimiter counts agree across
    // lines (every record serializes the same keys): the witness
    // alone would claim it, and anydoc's csv parser would mangle the
    // records. The record-open guard ({ or [) declines it; the fix is
    // the caller's: json-lines is deliberately not a documents
    // format (name it and parse it as what it is).
    assert_eq!(sniff(b"{\"a\":1,\"b\":2}\n{\"a\":3,\"b\":4}\n"), None);
    assert_eq!(sniff(b"[{\"a\":1},{\"a\":2}]\n[{\"a\":3}]\n"), None);
    // ...and the escape hatch stands: a real csv named as one converts
    let named = to_markdown(
        b"{\"a\":1,\"b\":2}\n".to_vec(),
        None,
        Some("csv"),
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(named.format, "csv");
}

#[test]
fn unknown_format_names_and_undetectable_files_fail_loudly() {
    const MYSTERY: &[u8] = b"just some bytes, no markers at all";
    // and the errors name their input: the bogus format string, the
    // name, so the caller can tell which one to fix; the data= shape
    // (no name at all) names its fix instead
    let Err(DocumentError::UnknownFormat(what)) = to_markdown(
        MYSTERY.to_vec(),
        Some("mystery.bin"),
        Some("bogus"),
        Backend::Auto,
        None,
    ) else {
        panic!("an unknown format name must be UnknownFormat");
    };
    assert!(
        what.contains("bogus"),
        "must name the format string: {what:?}"
    );
    let Err(DocumentError::UnknownFormat(what)) = to_markdown(
        MYSTERY.to_vec(),
        Some("mystery.bin"),
        None,
        Backend::Auto,
        None,
    ) else {
        panic!("an undetectable file must be UnknownFormat");
    };
    assert!(what.contains("mystery.bin"), "must name the file: {what:?}");
    let Err(DocumentError::UnknownFormat(what)) =
        to_markdown(MYSTERY.to_vec(), None, None, Backend::Auto, None)
    else {
        panic!("nameless undetectable bytes must be UnknownFormat");
    };
    assert!(
        what.contains("format="),
        "the no-name error must name its fix: {what:?}"
    );
}

#[test]
fn xhtml_prologues_resolve_as_html() {
    // The XML declaration precedes the doctype, so a prefix-anchored
    // marker check has to skip exactly one to see XHTML content at all
    // (anydoc's Format vocabulary knows neither the name nor the
    // bytes: this lane owns both).
    const WITH_DOCTYPE: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\
<html xmlns=\"http://www.w3.org/1999/xhtml\"><body><h1>Prologue Heading</h1></body></html>";
    const BARE_MARKER: &str =
        "<?xml version=\"1.0\"?>\n<html><body><p>marker only</p></body></html>";
    assert_eq!(sniff(WITH_DOCTYPE.as_bytes()), Some("html"));
    assert_eq!(sniff(BARE_MARKER.as_bytes()), Some("html"));
    // every tolerance at once: BOM, blank lines, declaration, doctype
    let bommed = format!("\u{feff}\n  {WITH_DOCTYPE}");
    assert_eq!(sniff(bommed.as_bytes()), Some("html"));
    // the name spells it too, and only the real extension: "xhtm" is
    // not a thing
    for name in ["xhtml", "XHTML", ".xhtml"] {
        assert_eq!(Kind::from_name(name), Some(Kind::Html), "name {name:?}");
    }
    assert_eq!(Kind::from_name("xhtm"), None);
    // end-to-end on the no-extension doctrine: content markers alone
    // convert the extensionless file, and the .xhtml extension carries
    // one too
    let converted = to_markdown(
        WITH_DOCTYPE.as_bytes().to_vec(),
        Some("xhtmlless"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(converted.format, "html");
    assert!(converted.output.contains("# Prologue Heading"));
    let converted = to_markdown(
        WITH_DOCTYPE.as_bytes().to_vec(),
        Some("page.xhtml"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(converted.format, "html");
    assert!(converted.output.contains("# Prologue Heading"));
}

/// The reference the HTML marker's prefix scan must agree with: lossy
/// decoding turns every invalid sequence into U+FFFD (not whitespace), and
/// `trim_start` is the definition of leading whitespace. Leading whitespace
/// is always valid UTF-8, so the consumed prefix has the same byte length in
/// the decoded string as in the input.
fn trim_start_lossy(bytes: &[u8]) -> &[u8] {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_start();
    &bytes[text.len() - trimmed.len()..]
}

#[test]
fn html_document_marker_skip_matches_trim_start_on_every_leading_shape() {
    // The prefix scan decides whether an extensionless file is HTML, so its
    // notion of "leading whitespace" has to BE `char::is_whitespace`, not a
    // byte approximation of it: `0x0B` is whitespace to `char` but not to
    // `u8::is_ascii_whitespace`, and every non-ASCII whitespace codepoint
    // must be recognised from its own bytes alone.
    let cases: &[&[u8]] = &[
        b"",
        b" ",
        b"\t\n\x0c\r ",
        // vertical tab: ASCII, but not `u8::is_ascii_whitespace`
        b"\x0b",
        b"\x0b \x0b<html>",
        // the rest of `char::is_whitespace`
        "\u{0085}<html>".as_bytes(),
        "\u{00a0}<html>".as_bytes(),
        "\u{1680}<html>".as_bytes(),
        "\u{2000}<html>".as_bytes(),
        "\u{200a}<html>".as_bytes(),
        "\u{2028}<html>".as_bytes(),
        "\u{2029}<html>".as_bytes(),
        "\u{202f}<html>".as_bytes(),
        "\u{205f}<html>".as_bytes(),
        "\u{3000}<html>".as_bytes(),
        "\u{3000}\u{00a0}\t<html>".as_bytes(),
        // U+FEFF is a zero-width no-break space, not White_Space
        "\u{feff}<html>".as_bytes(),
        // a four-byte codepoint is not whitespace and must survive the window
        "😀<html>".as_bytes(),
        // invalid, truncated, overlong, and surrogate leads stop the scan
        b"\xff<html>",
        b"\x80<html>",
        b"\xc2",
        b"\xe3\x80",
        b"\xf0\x9f\x98",
        b"\xc0\x80<html>",
        b"\xe0\x80\x80<html>",
        b"\xed\xa0\x80<html>",
        // whitespace up to an invalid byte, then stop
        b"\xc2\xa0\xff",
        b"x<html>",
    ];
    for bytes in cases {
        assert_eq!(
            skip_leading_utf8_whitespace(bytes),
            trim_start_lossy(bytes),
            "leading-whitespace skip disagreed on {bytes:?}"
        );
    }
    // The whole U+2000..=U+200A family, each ahead of the marker.
    for code in 0x2000u32..=0x200a {
        let space = char::from_u32(code).expect("U+2000..=U+200A are scalar values");
        let leading = format!("{space}<html>");
        assert_eq!(
            skip_leading_utf8_whitespace(leading.as_bytes()),
            trim_start_lossy(leading.as_bytes()),
            "U+{code:04X}"
        );
    }
}

#[test]
fn one_xml_declaration_is_skipped_but_the_marker_stays_strict() {
    // The skip is one optional declaration, not "any leading XML":
    // every XML vocabulary opens with a declaration-then-tag, and the
    // full-document markers must not claim the tag ones.
    for not_html in [
        "<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"/>",
        "<?xml version=\"1.0\"?><book xmlns=\"http://docbook.org/ns/docbook\"/>",
        // a second declaration is not skipped: malformed by any spec
        "<?xml?><?xml?><html><body></body></html>",
        // an unterminated declaration is malformed markup, not a marker
        "<?xml version=\"1.0\"<html>",
    ] {
        assert_eq!(sniff(not_html.as_bytes()), None, "sniffed {not_html:?}");
    }
}

#[test]
fn html_fragments_need_a_name_or_an_extension() {
    // The fragment doctrine (see looks_like_html): markers are
    // full-document only, because a leading `<tag` would claim every
    // XML vocabulary. An extensionless fragment is UnknownFormat; the
    // escape hatches (format="html" and the .html-family extension)
    // both convert it.
    const FRAGMENT: &str = "<div><p>fragment body</p></div>";
    assert_eq!(sniff(FRAGMENT.as_bytes()), None);
    let err = convert_err("fragment", FRAGMENT.as_bytes());
    assert!(
        matches!(err, DocumentError::UnknownFormat(_)),
        "got {err:?}"
    );
    let converted = to_markdown(
        FRAGMENT.as_bytes().to_vec(),
        Some("fragment.html"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(converted.format, "html");
    assert!(converted.output.contains("fragment body"));
    let explicit = to_markdown(
        FRAGMENT.as_bytes().to_vec(),
        None,
        Some("html"),
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(explicit.format, "html");
    assert!(explicit.output.contains("fragment body"));
}

#[test]
fn degenerate_extensionless_files_fail_loudly_not_weirdly() {
    // Zero bytes, whitespace only, BOM only: no marker, no extension:
    // a clean UnknownFormat (the error, never a panic or a hang, and
    // each degenerate byte set runs its own full conversion).
    for (label, bytes) in [
        ("empty", b"".as_slice()),
        ("whitespace-only", b"  \n\t \n".as_slice()),
        ("bom-only", b"\xef\xbb\xbf".as_slice()),
    ] {
        let err = convert_err("degenerate", bytes);
        match err {
            DocumentError::UnknownFormat(what) => assert!(
                what.contains("degenerate"),
                "must name the input, got {what:?} ({label})"
            ),
            other => panic!("{label}: degenerate file surfaced {other:?}"),
        }
    }
}

#[test]
fn empty_files_with_extensions_pin_each_engine_honestly() {
    // Empty-by-extension reaches the named engine, and each engine's
    // own empty-input surface is the pinned behavior: anydoc's csv
    // parser yields an empty document (empty output: a zero-record
    // table is a valid empty file, not an error), the HTML engine
    // converts "" to "", and pdf_oxide names its header failure.
    let converted = to_markdown(Vec::new(), Some("empty.csv"), None, Backend::Auto, None).unwrap();
    assert_eq!((converted.format, converted.output.as_str()), ("csv", ""));
    let converted = to_markdown(Vec::new(), Some("empty.html"), None, Backend::Auto, None).unwrap();
    assert_eq!((converted.format, converted.output.as_str()), ("html", ""));
    let err = convert_err("empty.pdf", b"");
    match err {
        DocumentError::Convert(what) => assert!(
            what.contains("%PDF-"),
            "the empty-PDF error should name the missing header, got {what:?}"
        ),
        other => panic!("empty .pdf surfaced {other:?}"),
    }
}

#[test]
fn a_utf8_bom_never_leaks_into_html_output() {
    // The BOM is an encoding signature, not content: before the strip
    // it rode into the markdown as an invisible U+FEFF (measured on a
    // BOM-prefixed page: the output opened with one). Stripped at the
    // engine door, also for a BOM-only file whose whole output is "".
    let bommed = [b"\xef\xbb\xbf".as_slice(), POLLUTED_HTML.as_bytes()].concat();
    let converted = to_markdown(
        bommed.clone(),
        Some("bommed.html"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert!(
        !converted.output.contains('\u{feff}'),
        "the BOM leaked into: {:?}",
        converted.output
    );
    assert!(converted.output.contains("# Real Heading"));
    let converted = to_markdown(
        b"\xef\xbb\xbf".to_vec(),
        Some("bom-only.html"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!((converted.format, converted.output.as_str()), ("html", ""));
}

#[test]
fn csv_heuristic_edges_are_pinned() {
    // BOM rides the first field (not a delimiter); lines() strips the
    // \r of a \r\n ending so CRLF counts stay clean; quoted commas that
    // agree route to the csv kind (anydoc's quote-aware parser does the
    // real reading: routing, not parsing, is the heuristic's job)
    // while differing counts are prose-shaped and rejected.
    assert_eq!(
        sniff(b"\xef\xbb\xbfunit,status\nT-101,healthy\n"),
        Some("csv")
    );
    assert_eq!(sniff(b"unit,status\r\nT-101,healthy\r\n"), Some("csv"));
    assert_eq!(sniff(b"\"x,y\",z\n\"1,2\",3\n"), Some("csv"));
    assert_eq!(sniff(b"name,note\n\"a,b\",c\n"), None);
    // single-column text carries 0 delimiters on every line: not a
    // table without format=
    assert_eq!(sniff(b"unit\nT-101\n"), None);
    // a lone \r is not a line ending for lines(): classic-Mac files
    // are not heuristically CSV
    assert_eq!(sniff(b"unit,status\rT-101,healthy\r"), None);
    // UTF-16 text fails the UTF-8 gate, but the format= escape hatch
    // reaches anydoc's BOM-aware csv decoder (probed through the wheel
    // before being pinned here)
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(
        "unit,status\nT-101,ok\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    assert_eq!(sniff(&utf16), None);
    let converted = to_markdown(utf16.clone(), None, Some("csv"), Backend::Auto, None).unwrap();
    assert_eq!(converted.format, "csv");
    assert!(converted.output.contains("T-101"));
}

#[test]
fn the_extension_fallback_shares_the_name_vocabulary() {
    // One vocabulary table: the extension resolves through the same
    // from_name the explicit format= name uses, so the name-only
    // spellings work from the file name too. A one-line .tsv (the
    // content heuristic demands two lines) and an .xhtml fragment (no
    // full-document marker) both convert by extension, where a second
    // spelling table would have dropped them on the floor.
    let converted = to_markdown(
        b"unit\tstatus".to_vec(),
        Some("one-line.tsv"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(converted.format, "csv");
    assert!(converted.output.contains("unit"));
    let converted = to_markdown(
        b"<div><p>xhtml fragment</p></div>".to_vec(),
        Some("fragment.xhtml"),
        None,
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(converted.format, "html");
    assert!(converted.output.contains("xhtml fragment"));
}

#[test]
fn the_name_hint_extension_fallback_handles_the_edge_spellings() {
    // Probed (all four through the wheel before being
    // pinned here): the extension is the text after the last dot of
    // the whole hint, which handles the hidden file (`.html`'s last
    // dot is its first), the uppercase spelling (case-insensitive
    // vocabulary), and declines the pseudo-extensions: a dot inside a
    // directory component (`dir.d/file`: "d/file" names nothing) and
    // a real-but-unknown one (`archive.tar.gz`: "gz" names nothing),
    // where resolution falls to the content markers, never a bogus
    // claim.
    let fragment = b"<div><p>fragment body</p></div>".to_vec();
    for hint in [".html", "FILE.HTML"] {
        let converted =
            to_markdown(fragment.clone(), Some(hint), None, Backend::Auto, None).unwrap();
        assert_eq!(converted.format, "html", "hint {hint:?}");
        assert!(converted.output.contains("fragment body"));
    }
    // the pseudo-extension shapes: no marker in the bytes -> the
    // honest UnknownFormat naming the input; an HTML marker -> the
    // marker decides (the extension never overclaims)
    const PLAIN: &[u8] = b"just text, no markers at all";
    for hint in ["dir.d/file", "archive.tar.gz"] {
        let err = convert_err(hint, PLAIN);
        assert!(
            matches!(err, DocumentError::UnknownFormat(ref what) if what.contains(hint)),
            "hint {hint:?} surfaced {err:?}"
        );
        let converted = to_markdown(
            b"<html><body><p>marker wins</p></body></html>".to_vec(),
            Some(hint),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(converted.format, "html", "hint {hint:?}");
    }
}

#[test]
fn adversarial_containers_sniff_and_fail_honestly() {
    // A truncated header is still a PDF header: sniff says pdf (the
    // marker is honest about what the bytes open with), and the
    // conversion then fails on the real reason downstream (pdf_oxide's
    // parse), not on a misdetected format.
    assert_eq!(sniff(b"%PDF-1.7"), Some("pdf"));
    let err = convert_err("truncated.pdf", b"%PDF-1.7");
    assert!(matches!(err, DocumentError::Convert(_)), "got {err:?}");
    // a zip that is no document at all: no marker says anything...
    let plain = zip_of(&[("readme.txt", b"hello\n"), ("data/file.bin", b"\x00\x01")]);
    assert_eq!(sniff(&plain), None);
    // ...and named .docx it fails naming the missing part, not a lie
    match convert_err("plain.docx", &plain) {
        DocumentError::Convert(what) => assert!(
            what.contains("word/document.xml"),
            "should name the missing part, got {what:?}"
        ),
        other => panic!("plain zip named .docx surfaced {other:?}"),
    }
    // an OLE container that is no office document (the .msg shape:
    // streams no office spec mandates) names nothing either
    let msg_shaped = ole_with_stream("PropertiesOfStorage");
    assert_eq!(sniff(&msg_shaped), None);
    let err = convert_err("message", &msg_shaped);
    assert!(
        matches!(err, DocumentError::UnknownFormat(_)),
        "got {err:?}"
    );
}

#[test]
fn an_ole_workbook_sniffs_as_its_container_true_name() {
    // sniff reports the same name a conversion would (resolved_name's
    // container-aware Excel case): a Workbook stream inside an OLE
    // container is legacy xls, a ZIP-based one is the xlsx family:
    // sniff and to_markdown cannot disagree about what the bytes are.
    let workbook = ole_with_stream("Workbook");
    assert_eq!(sniff(&workbook), Some("xls"));
    let zip_workbook = zip_of(&[("xl/workbook.xml", b"<workbook/>")]);
    assert_eq!(sniff(&zip_workbook), Some("xlsx"));
    // resolution works even when the parse of junk BIFF bytes cannot:
    // named .xlsx, the OLE container still picks the Excel kind, and
    // the failure is anydoc's honest "not a readable workbook": never
    // a misdetected format (the mislabeled-extension doctrine).
    let err = convert_err("workbook.xlsx", &workbook);
    assert!(matches!(err, DocumentError::Convert(_)), "got {err:?}");
}

// --- the seekable sniffer ---------------------------------------------------

/// The reader lane's answer for the bytes a `path=` open holds must equal the
/// byte-slice answer for the same bytes: one content doctrine, two entries.
#[test]
fn sniff_reader_agrees_with_sniff_on_every_container() {
    let cases: [(&str, Vec<u8>); 11] = [
        ("pdf", one_page_pdf("Torque")),
        ("html", POLLUTED_HTML.as_bytes().to_vec()),
        ("csv", b"unit,status\nT-101,healthy\n".to_vec()),
        ("docx", write_docx_bytes()),
        ("xlsx", zip_of(&[("xl/workbook.xml", b"<workbook/>")])),
        ("doc", LEGACY_DOC.to_vec()),
        ("xls", LEGACY_XLS.to_vec()),
        ("ppt", LEGACY_PPT.to_vec()),
        ("msg", message_with_plain_body("body")),
        ("plain zip", zip_of(&[("readme.txt", b"hello\n")])),
        ("garbage", b"not a document at all".to_vec()),
    ];
    for (label, bytes) in cases {
        let len = bytes.len() as u64;
        let expected = sniff(&bytes);
        let mut reader = std::io::Cursor::new(bytes);
        assert_eq!(sniff_reader(&mut reader, len).unwrap(), expected, "{label}");
    }
    // An empty input answers nothing, exactly as the byte slice does.
    let mut empty = std::io::Cursor::new(Vec::new());
    assert_eq!(sniff_reader(&mut empty, 0).unwrap(), None);
}

#[test]
fn sniffers_apply_the_same_local_header_name_check() {
    // The central directory says `mimetype`; the local header says `Mimetype`.
    // Both sniffers must reject the smuggled metadata part identically rather
    // than letting the seekable lane classify bytes the in-memory lane refused.
    let mut package = zip_of(&[(
        "mimetype",
        b"application/vnd.oasis.opendocument.text".as_slice(),
    )]);
    package[30] = b'M';
    let expected = sniff(&package);
    assert_eq!(expected, None);
    let len = package.len() as u64;
    let mut reader = std::io::Cursor::new(package);
    assert_eq!(sniff_reader(&mut reader, len).unwrap(), expected);
}

/// A container whose package metadata sits past the 64 KiB sniff prefix and
/// whose classification cannot be satisfied by `CONVENTIONAL_PATHS` presence:
/// the prefix alone names nothing, and only reading the late `[Content_Types].xml`
/// and `_rels/.rels` classifies the package.
#[test]
fn a_package_whose_metadata_lies_past_the_prefix_still_resolves() {
    let filler = incompressible_bytes(SNIFF_PREFIX_BYTES + 8192);
    let content_types = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/custom/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/></Types>";
    let rels = b"<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"custom/workbook.xml\"/></Relationships>";
    let package = zip_of(&[
        ("media/blob.bin", &filler),
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("custom/workbook.xml", b"<workbook/>"),
    ]);
    let ct_offset = package
        .windows(b"[Content_Types].xml".len())
        .position(|w| w == b"[Content_Types].xml")
        .expect("package contains [Content_Types].xml");
    assert!(
        ct_offset > SNIFF_PREFIX_BYTES,
        "metadata must sit strictly past SNIFF_PREFIX_BYTES (offset {ct_offset})"
    );
    assert_eq!(sniff(&package), Some("xlsx"));
    let len = package.len() as u64;
    let mut reader = std::io::Cursor::new(package);
    assert_eq!(sniff_reader(&mut reader, len).unwrap(), Some("xlsx"));
}

/// A directory larger than the 1 MiB tail window: the pass re-reads the
/// bounded region its end-of-directory record names.
#[test]
fn a_package_whose_directory_lies_past_the_tail_window_still_resolves() {
    let content_types = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
    let names: Vec<String> = (0..25_000)
        .map(|index| format!("f{index:05}.txt"))
        .collect();
    let mut parts: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types),
        ("word/document.xml", b"<w:document/>"),
    ];
    parts.extend(names.iter().map(|name| (name.as_str(), b"".as_slice())));
    let package = zip_of(&parts);
    assert_eq!(sniff(&package), Some("docx"));
    let len = package.len() as u64;
    let mut reader = std::io::Cursor::new(package);
    assert_eq!(sniff_reader(&mut reader, len).unwrap(), Some("docx"));
}

/// The reader lane reads a bounded fraction of a large package: the tail
/// window plus the small metadata parts, never the payload.
#[test]
fn sniff_reader_reads_a_bounded_fraction_of_a_large_package() {
    let payload = vec![0u8; 8 * 1024 * 1024];
    let content_types = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
    let package = zip_of(&[
        ("word/document.xml", b"<w:document/>"),
        ("[Content_Types].xml", content_types),
        ("word/media/blob.bin", &payload),
    ]);
    let mut reader = CountingReader::new(package);
    let len = reader.len();
    assert_eq!(sniff_reader(&mut reader, len).unwrap(), Some("docx"));
    assert!(
        reader.bytes_read() < 2 * 1024 * 1024,
        "read {} of {len} bytes",
        reader.bytes_read()
    );
}

#[test]
fn sniff_reader_preserves_csv_prefix_truncation_semantics() {
    let mut bytes = b"unit,status\nT-101,".to_vec();
    let euro = "€".as_bytes();
    bytes.resize(SNIFF_PREFIX_BYTES - 2, b'x');
    bytes.extend(&euro[..2]);
    bytes.push(euro[2]);
    bytes.push(b'\n');
    assert_eq!(sniff(&bytes), Some("csv"));
    let len = bytes.len() as u64;
    let mut reader = std::io::Cursor::new(bytes);
    assert_eq!(sniff_reader(&mut reader, len).unwrap(), Some("csv"));
}

#[test]
fn malformed_deflated_metadata_is_unknown_not_an_io_error_or_panic() {
    let bytes = invalid_deflated_metadata();
    assert_eq!(sniff(&bytes), None);
    let len = bytes.len() as u64;
    let mut reader = std::io::Cursor::new(bytes);
    assert_eq!(sniff_reader(&mut reader, len).unwrap(), None);
}

#[test]
fn sniff_reader_surfaces_an_ole_directory_io_failure() {
    let mut reader = FailingSeekReader::new(LEGACY_DOC.to_vec(), 1);
    let len = reader.len();
    let error = sniff_reader(&mut reader, len).expect_err("the OLE directory read failed");
    assert_eq!(error.to_string(), "injected seek failure");
}

#[test]
fn sniff_reader_preserves_an_inflate_input_io_error() {
    struct ReadFailure {
        inner: std::io::Cursor<Vec<u8>>,
        fail_at: u64,
    }

    impl std::io::Read for ReadFailure {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.inner.position() == self.fail_at {
                return Err(std::io::Error::other("injected inflate read failure"));
            }
            self.inner.read(buf)
        }
    }

    impl std::io::Seek for ReadFailure {
        fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(position)
        }
    }

    let bytes = zip_container(&[("[Content_Types].xml", 8, b"<Types/>", None)]);
    let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as u64;
    let extra_len = u16::from_le_bytes([bytes[28], bytes[29]]) as u64;
    let fail_at = 30 + name_len + extra_len;
    let len = bytes.len() as u64;
    let mut reader = ReadFailure {
        inner: std::io::Cursor::new(bytes),
        fail_at,
    };
    let error = sniff_reader(&mut reader, len).expect_err("the compressed input read failed");
    assert_eq!(error.to_string(), "injected inflate read failure");
}

#[test]
fn sniff_reader_surfaces_a_metadata_part_io_failure() {
    let mut reader = FailingSeekReader::new(write_docx_bytes(), 2);
    let len = reader.len();
    let error = sniff_reader(&mut reader, len).expect_err("the metadata part read failed");
    assert_eq!(error.to_string(), "injected seek failure");
}

#[test]
fn sniff_reader_surfaces_a_directory_io_failure() {
    struct DirectorySeekFailure {
        inner: std::io::Cursor<Vec<u8>>,
        seeks: usize,
    }

    impl std::io::Read for DirectorySeekFailure {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl std::io::Seek for DirectorySeekFailure {
        fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
            self.seeks += 1;
            if self.seeks > 1 {
                return Err(std::io::Error::other("directory seek failed"));
            }
            self.inner.seek(position)
        }
    }

    let bytes = write_docx_bytes();
    let len = bytes.len() as u64;
    let mut reader = DirectorySeekFailure {
        inner: std::io::Cursor::new(bytes),
        seeks: 0,
    };
    let error = sniff_reader(&mut reader, len).expect_err("the directory read failed");
    assert_eq!(error.to_string(), "directory seek failed");
}

#[test]
fn sniff_reader_matches_sniff_behind_a_tail_decoy_eocd() {
    let (package, _cd_start) = zip_with_tail_decoy_eocd(true);
    assert_eq!(sniff(&package), Some("docx"));
    let len = package.len() as u64;
    let mut reader = std::io::Cursor::new(package);
    assert_eq!(sniff_reader(&mut reader, len).unwrap(), Some("docx"));
}

#[test]
fn sniff_reader_matches_sniff_behind_an_eocd_comment_decoy() {
    // Both a >1 MiB central directory and a >17 MiB package with a forged
    // 22-byte EOCD inside the real EOCD's comment must agree across lanes.
    let cases = [
        (
            "over-tail-cd comment decoy (cd_offset=0, total=100)",
            zip_with_eocd_comment_decoy(0, 4_500, false, 100, 100, 0),
        ),
        (
            "over-17MiB comment decoy (cd_offset=0, total=100)",
            zip_with_eocd_comment_decoy(18 * 1024 * 1024, 0, false, 100, 100, 0),
        ),
        (
            "over-17MiB comment decoy (cd_offset=0, total=0, on_disk=1)",
            zip_with_eocd_comment_decoy(18 * 1024 * 1024, 0, false, 1, 0, 0),
        ),
    ];
    for (label, package) in cases {
        assert_eq!(sniff(&package), Some("docx"), "{label}: data lane");
        let len = package.len() as u64;
        let mut reader = std::io::Cursor::new(package);
        assert_eq!(
            sniff_reader(&mut reader, len).unwrap(),
            Some("docx"),
            "{label}: path lane"
        );
    }
}

#[test]
fn sniff_and_sniff_reader_agree_behind_an_over_cap_zip64_decoy() {
    // A real docx whose central directory sits inside the 1 MiB tail window,
    // followed by a forged ZIP64 EOCD declaring more than
    // `SNIFF_MAX_ZIP_ENTRIES` entries. Both lanes must skip the over-cap
    // decoy and agree on `Some("docx")`.
    let payload = vec![0u8; 4_600_100];
    let package = zip_of(&[
        ("media/blob.bin", payload.as_slice()),
        ("word/document.xml", b"<w:document/>"),
    ]);

    // Control: without the decoy both lanes name the package.
    assert_eq!(sniff(&package), Some("docx"), "control, data lane");
    let control_len = package.len() as u64;
    assert_eq!(
        sniff_reader(&mut std::io::Cursor::new(package.clone()), control_len).unwrap(),
        Some("docx"),
        "control, path lane"
    );

    let count = crate::zip_audit::SNIFF_MAX_ZIP_ENTRIES + 1;
    let mut decoyed = package;
    let record_pos = decoyed.len() as u64;
    assert!(record_pos >= count * 46);
    decoyed.extend_from_slice(&ZIP64_EOCD_SIG);
    decoyed.extend_from_slice(&44u64.to_le_bytes());
    decoyed.extend_from_slice(&45u16.to_le_bytes());
    decoyed.extend_from_slice(&45u16.to_le_bytes());
    decoyed.extend_from_slice(&0u32.to_le_bytes());
    decoyed.extend_from_slice(&0u32.to_le_bytes());
    decoyed.extend_from_slice(&count.to_le_bytes());
    decoyed.extend_from_slice(&count.to_le_bytes());
    decoyed.extend_from_slice(&0u64.to_le_bytes());
    decoyed.extend_from_slice(&0u64.to_le_bytes());
    decoyed.extend_from_slice(&ZIP64_LOCATOR_SIG);
    decoyed.extend_from_slice(&0u32.to_le_bytes());
    decoyed.extend_from_slice(&record_pos.to_le_bytes());
    decoyed.extend_from_slice(&1u32.to_le_bytes());
    decoyed.extend_from_slice(&ZIP_EOCD_SIG);
    decoyed.extend_from_slice(&0u16.to_le_bytes());
    decoyed.extend_from_slice(&0u16.to_le_bytes());
    decoyed.extend_from_slice(&u16::MAX.to_le_bytes());
    decoyed.extend_from_slice(&u16::MAX.to_le_bytes());
    decoyed.extend_from_slice(&u32::MAX.to_le_bytes());
    decoyed.extend_from_slice(&u32::MAX.to_le_bytes());
    decoyed.extend_from_slice(&0u16.to_le_bytes());

    let decoyed_len = decoyed.len() as u64;
    let data_answer = sniff(&decoyed);
    let path_answer = sniff_reader(&mut std::io::Cursor::new(decoyed), decoyed_len).unwrap();
    assert_eq!(data_answer, Some("docx"));
    assert_eq!(path_answer, Some("docx"));
}

#[test]
fn sniff_reader_seek_directory_region_cap_boundary_is_exact() {
    let at_cap = zip_with_exact_region_len(crate::zip_audit::SEEK_DIRECTORY_REGION_CAP, false);
    let at_len = at_cap.len() as u64;
    assert_eq!(sniff(&at_cap), Some("docx"));
    assert_eq!(
        sniff_reader(&mut std::io::Cursor::new(at_cap), at_len).unwrap(),
        Some("docx")
    );
    let over_cap =
        zip_with_exact_region_len(crate::zip_audit::SEEK_DIRECTORY_REGION_CAP + 1, false);
    let over_len = over_cap.len() as u64;
    // The in-memory lane walks the whole buffer without the 17 MiB seek cap,
    // while the seekable reader stops at `SEEK_DIRECTORY_REGION_CAP`.
    assert_eq!(sniff(&over_cap), Some("docx"));
    assert_eq!(
        sniff_reader(&mut std::io::Cursor::new(over_cap), over_len).unwrap(),
        None
    );
}

#[test]
fn sniff_reader_surfaces_short_reads_on_prefix_zip_and_ole() {
    // Prefix short read.
    let mut short_prefix = std::io::Cursor::new(b"%PDF-1.7".to_vec());
    let err = sniff_reader(&mut short_prefix, 1024).expect_err("short prefix must error");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    // ZIP tail short read (file shrank after fstat).
    let docx = write_docx_bytes();
    let inflated = docx.len() as u64 + 4096;
    let err = sniff_reader(&mut std::io::Cursor::new(docx), inflated)
        .expect_err("short ZIP tail must error");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    // ZIP metadata part short read (file shrank after prefix + tail reads).
    struct ShrinkAfter {
        inner: std::io::Cursor<Vec<u8>>,
        reads_left: usize,
    }
    impl std::io::Read for ShrinkAfter {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.reads_left == 0 {
                return Ok(0);
            }
            self.reads_left -= 1;
            self.inner.read(buf)
        }
    }
    impl std::io::Seek for ShrinkAfter {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }
    let deflated_docx = zip_container(&[
        (
            "[Content_Types].xml",
            8,
            b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
            None,
        ),
        ("word/document.xml", 8, b"<w:document/>", None),
    ]);
    let docx_len = deflated_docx.len() as u64;
    for reads_left in [2usize, 3] {
        let mut shrunk = ShrinkAfter {
            inner: std::io::Cursor::new(deflated_docx.clone()),
            reads_left,
        };
        let err = sniff_reader(&mut shrunk, docx_len)
            .expect_err("shrink during ZIP metadata part read must error");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    // OLE container shrank below opened length after prefix read (> 64 KiB).
    let mut big_ole = LEGACY_DOC.to_vec();
    if big_ole.len() <= SNIFF_PREFIX_BYTES {
        big_ole.resize(SNIFF_PREFIX_BYTES + 4096, 0);
    }
    let inflated_ole = big_ole.len() as u64 + 4096;
    let err = sniff_reader(&mut std::io::Cursor::new(big_ole), inflated_ole)
        .expect_err("shrunk OLE file must error");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    // Underlying reader returning UnexpectedEof mid-CFB open must stay Io.
    struct OleUnexpectedEof {
        inner: std::io::Cursor<Vec<u8>>,
        reads: usize,
    }
    impl std::io::Read for OleUnexpectedEof {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            // First read fills the prefix; subsequent CFB read fails.
            if self.reads > 1 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "injected cfb eof",
                ));
            }
            self.inner.read(buf)
        }
    }
    impl std::io::Seek for OleUnexpectedEof {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }
    let mut eof_ole = OleUnexpectedEof {
        inner: std::io::Cursor::new(LEGACY_DOC.to_vec()),
        reads: 0,
    };
    let len = LEGACY_DOC.len() as u64;
    let err = sniff_reader(&mut eof_ole, len).expect_err("environmental CFB EOF must error");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    assert_eq!(err.to_string(), "injected cfb eof");
}

#[test]
fn truncated_stored_zip_part_is_unreadable_in_both_lanes() {
    let content_types = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/custom/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/></Types>";
    let mut package = zip_of(&[("[Content_Types].xml", content_types)]);
    let cd = package
        .windows(4)
        .position(|window| window == ZIP_CENTRAL_SIG)
        .expect("central record");
    let inflated_len = (package.len() as u32) + 512;
    package[cd + 20..cd + 24].copy_from_slice(&inflated_len.to_le_bytes());
    package[cd + 24..cd + 28].copy_from_slice(&inflated_len.to_le_bytes());
    // A truncated stored [Content_Types].xml must be treated as unreadable, not
    // parsed as though its declared span had been read.
    assert_eq!(sniff(&package), None);
    let len = package.len() as u64;
    assert_eq!(
        sniff_reader(&mut std::io::Cursor::new(package), len).unwrap(),
        None
    );
}
