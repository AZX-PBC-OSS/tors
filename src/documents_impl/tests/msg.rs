//! The Outlook `.msg` lane: sniffing, conversion on every body path, geometry,
//! the read ceilings, and the forced-backend and parameter refusals.

use super::*;

// --- the .msg lane: sniffing, conversion, geometry, refusals ---------

use crate::msg_impl::fixtures::{
    MS_OXRTFCP_EXAMPLE_1, MsgBuilder, mela_stream, sever_stream_chain,
};

pub(super) fn message_with_plain_body(text: &str) -> Vec<u8> {
    MsgBuilder::new()
        .string(0x0037, "Quarterly & <numbers>")
        .string(0x0C1A, "Alice & Bob")
        .string(0x5D01, "alice@example.com")
        .string(0x0E04, "Bob <bob@example.com>")
        .string(0x0E03, "Carol")
        .time(0x0039, 134_411_343_950_000_000)
        .string(0x1000, text)
        .build()
}

#[test]
fn a_message_sniffs_and_converts_end_to_end() {
    let bytes = message_with_plain_body("Hello, world.");
    assert_eq!(sniff(&bytes), Some("msg"));
    assert_eq!(Kind::from_name("msg"), Some(Kind::Msg));
    assert_eq!(Kind::from_name("MSG"), Some(Kind::Msg));

    let markdown = to_markdown(bytes.clone(), None, None, Backend::Auto, None).unwrap();
    assert_eq!(markdown.format, "msg");
    assert!(
        markdown.output.contains("# Quarterly & <numbers>"),
        "{}",
        markdown.output
    );
    assert!(
        markdown
            .output
            .contains("**From:** Alice & Bob <alice@example.com>"),
        "{}",
        markdown.output
    );
    assert!(markdown.output.contains("**To:** Bob <bob@example.com>"));
    assert!(markdown.output.contains("**Cc:** Carol"));
    assert!(markdown.output.contains("**Date:** 2026-12-07T16:26:35Z"));
    assert!(markdown.output.contains("\n---\n"), "{}", markdown.output);
    assert!(markdown.output.contains("Hello, world."));

    let text = to_text(bytes, Some("message.msg"), None, Backend::Auto, None).unwrap();
    assert_eq!(text.format, "msg");
    assert!(text.output.contains("Quarterly & <numbers>"));
    assert!(text.output.contains("Alice & Bob"));
    assert!(text.output.contains("alice@example.com"));
    assert!(text.output.contains("bob@example.com"));
    assert!(text.output.contains("Hello, world."));
}

#[test]
fn the_message_header_keeps_literals_while_only_the_body_takes_anydoc_unescaping() {
    // The header's `&amp;` and `\` are the message's own text and must
    // survive `to_text`; an anydoc body is entity-escaped and must be
    // unescaped there. One call proves both header/body text policies.
    let rtf = b"{\\rtf1\\ansi Tom & Jerry\\par Line one\\line Line two}";
    let bytes = MsgBuilder::new()
        .string(0x0037, r"Q&amp;A \ path \*literal\*")
        .binary(0x1009, &mela_stream(rtf))
        .build();
    let markdown = to_markdown(bytes.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(
        markdown.output.contains(r"Q&amp;A \ path \*literal\*"),
        "{}",
        markdown.output
    );
    let text = to_text(bytes, None, None, Backend::Auto, None).unwrap();
    assert!(
        text.output.contains(r"Q&amp;A \ path \*literal\*"),
        "{}",
        text.output
    );
    assert!(text.output.contains("Tom & Jerry"), "{}", text.output);
    assert!(
        text.output.contains("Line one\nLine two"),
        "{}",
        text.output
    );
}

#[test]
fn message_bodies_convert_on_all_three_paths() {
    // HTML
    let html = MsgBuilder::new()
        .binary(0x1013, b"<h1>HTML heading</h1><p>from html</p>")
        .build();
    let markdown = to_markdown(html.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(markdown.output.contains("HTML heading"));
    assert!(markdown.output.contains("from html"));
    let text = to_text(html, None, None, Backend::Auto, None).unwrap();
    assert!(text.output.contains("HTML heading"));

    // Compressed RTF, through the published LZFu vector.
    let rtf = MsgBuilder::new()
        .binary(0x1009, MS_OXRTFCP_EXAMPLE_1)
        .build();
    let markdown = to_markdown(rtf.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(
        markdown.output.contains("hello world"),
        "{}",
        markdown.output
    );
    let text = to_text(rtf, None, None, Backend::Auto, None).unwrap();
    assert!(text.output.contains("hello world"), "{}", text.output);

    // Plain text.
    let plain = MsgBuilder::new().string(0x1000, "from plain").build();
    let markdown = to_markdown(plain.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(markdown.output.contains("from plain"));
    let text = to_text(plain, None, None, Backend::Auto, None).unwrap();
    assert!(text.output.contains("from plain"));
}

#[test]
fn html_msg_bodies_with_legacy_meta_charset_decode_once_without_mojibake() {
    let cp1252_html = "<html><head>\
            <meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1252\">\
            </head><body><p>café naïve</p></body></html>";
    let (cp1252_bytes, _, had_unmapped) = encoding_rs::WINDOWS_1252.encode(cp1252_html);
    assert!(!had_unmapped);
    let cp1252_msg = MsgBuilder::new()
        .integer(0x3FDE, 1252)
        .binary(0x1013, &cp1252_bytes)
        .build();

    let markdown = to_markdown(cp1252_msg.clone(), None, None, Backend::Auto, None).unwrap();
    assert_eq!(markdown.output.trim(), "café naïve");
    let text = to_text(cp1252_msg.clone(), None, None, Backend::Auto, None).unwrap();
    assert_eq!(text.output.trim(), "café naïve");
    let report = document_structure(
        cp1252_msg,
        None,
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Msg(message) = report.payload else {
        panic!("expected MsgStructure");
    };
    assert_eq!(message.body_html.as_deref(), Some(cp1252_html));

    let sjis_html = "<html><head><meta charset=\"shift_jis\"></head>\
            <body><p>日本語テスト</p></body></html>";
    let (sjis_bytes, _, had_unmapped) = encoding_rs::SHIFT_JIS.encode(sjis_html);
    assert!(!had_unmapped);
    let sjis_msg = MsgBuilder::new()
        .integer(0x3FDE, 932)
        .binary(0x1013, &sjis_bytes)
        .build();

    let markdown = to_markdown(sjis_msg.clone(), None, None, Backend::Auto, None).unwrap();
    assert_eq!(markdown.output.trim(), "日本語テスト");
    let text = to_text(sjis_msg.clone(), None, None, Backend::Auto, None).unwrap();
    assert_eq!(text.output.trim(), "日本語テスト");
    let report = document_structure(
        sjis_msg,
        None,
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Msg(message) = report.payload else {
        panic!("expected MsgStructure");
    };
    assert_eq!(message.body_html.as_deref(), Some(sjis_html));
}

#[test]
fn string_typed_html_bodies_render_like_the_binary_spelling() {
    // MS-OXMSG allows PR_HTML as PtypBinary, PtypString (UTF-16LE), or
    // PtypString8; each spelling reaches the HTML engine as decoded text.
    let utf16 = MsgBuilder::new()
        .string(0x1013, "<p>café 日本語 &amp; more</p>")
        .build();
    let markdown = to_markdown(utf16.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(
        markdown.output.contains("café 日本語 & more"),
        "{}",
        markdown.output
    );
    let text = to_text(utf16.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(
        text.output.contains("café 日本語 & more"),
        "{}",
        text.output
    );
    let report = document_structure(
        utf16,
        None,
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Msg(message) = report.payload else {
        panic!("expected MsgStructure");
    };
    assert_eq!(message.body_format, "html");
    assert_eq!(
        message.body_html.as_deref(),
        Some("<p>café 日本語 &amp; more</p>")
    );

    let (string8_bytes, _, had_unmapped) = encoding_rs::WINDOWS_1252.encode("<p>café naïve</p>");
    assert!(!had_unmapped);
    let string8 = MsgBuilder::new()
        .integer(0x3FDE, 1252)
        .string8(0x1013, &string8_bytes)
        .build();
    let markdown = to_markdown(string8.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(
        markdown.output.contains("café naïve"),
        "{}",
        markdown.output
    );
    let text = to_text(string8.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(text.output.contains("café naïve"), "{}", text.output);
    let report = document_structure(
        string8,
        None,
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Msg(message) = report.payload else {
        panic!("expected MsgStructure");
    };
    assert_eq!(message.body_html.as_deref(), Some("<p>café naïve</p>"));
}

#[test]
fn cp1252_and_shift_jis_bodies_convert_end_to_end() {
    let cp1252 = MsgBuilder::new()
        .integer(0x3FFD, 1252)
        .string8(0x1000, b"caf\xe9")
        .build();
    let markdown = to_markdown(cp1252.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(markdown.output.contains("café"), "{}", markdown.output);
    let text = to_text(cp1252, None, None, Backend::Auto, None).unwrap();
    assert!(text.output.contains("café"));

    let shift_jis = MsgBuilder::new()
        .integer(0x3FFD, 932)
        .string8(0x1000, b"\x93\xfa\x96\x7b")
        .build();
    let markdown = to_markdown(shift_jis.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(markdown.output.contains("日本"), "{}", markdown.output);
    let text = to_text(shift_jis, None, None, Backend::Auto, None).unwrap();
    assert!(text.output.contains("日本"));
}

#[test]
fn a_message_never_misclassifies_an_office_ole_container() {
    for name in [
        "WordDocument",
        "Workbook",
        "PowerPoint Document",
        "EncryptedPackage",
    ] {
        let ole = ole_with_stream(name);
        assert_ne!(sniff(&ole), Some("msg"), "{name}");
        assert!(!crate::msg_impl::is_msg_ole(&ole), "{name}");
    }
}

#[test]
fn ole_directory_guard_refuses_amplified_fat_on_sniff_and_anydoc_conversion() {
    let assert_neutral_ole_guard = |result: Result<Converted, DocumentError>, label: &str| {
        let Err(DocumentError::Convert(msg)) = result else {
            panic!("{label}: expected DocumentError::Convert, got {result:?}");
        };
        assert!(
            msg.starts_with("OLE pre-open guard: "),
            "{label}: expected neutral OLE pre-open guard prefix, got {msg:?}"
        );
        assert!(
            !msg.contains("anydoc:") && !msg.contains("Outlook .msg") && !msg.contains("MAPI"),
            "{label}: guard message must not blame anydoc or .msg/MAPI, got {msg:?}"
        );
    };

    let mut crafted = LEGACY_DOC.to_vec();
    // Patch num_fat_sectors (CFB header bytes 44..48) past the file's
    // sector count so the pre-open OLE directory guard rejects it.
    crafted[44..48].copy_from_slice(&10_000u32.to_le_bytes());

    assert_eq!(sniff(&crafted), None);
    assert_neutral_ole_guard(
        to_markdown(crafted.clone(), None, Some("doc"), Backend::Auto, None),
        "amplified FAT explicit format=doc",
    );
    assert_neutral_ole_guard(
        to_markdown(
            crafted.clone(),
            Some("crafted.doc"),
            None,
            Backend::Auto,
            None,
        ),
        "amplified FAT extension fallback",
    );
    assert_neutral_ole_guard(
        to_text(crafted, Some("crafted.doc"), None, Backend::Auto, None),
        "amplified FAT to_text extension fallback",
    );

    let valid_doc = LEGACY_DOC;
    for prefix_len in [600usize, 900usize] {
        let truncated = valid_doc[..prefix_len].to_vec();
        assert_eq!(sniff(&truncated), None);
        assert_neutral_ole_guard(
            to_markdown(truncated.clone(), None, Some("doc"), Backend::Auto, None),
            &format!("truncated {prefix_len}-byte .doc explicit format=doc"),
        );
        assert_neutral_ole_guard(
            to_markdown(
                truncated.clone(),
                Some("truncated.doc"),
                None,
                Backend::Auto,
                None,
            ),
            &format!("truncated {prefix_len}-byte .doc extension fallback"),
        );
        assert_neutral_ole_guard(
            to_text(truncated, Some("truncated.doc"), None, Backend::Auto, None),
            &format!("truncated {prefix_len}-byte .doc to_text extension fallback"),
        );
    }

    let mut bad_version = valid_doc.to_vec();
    // Patch CFB major version (header bytes 26..28) to unsupported version 5.
    bad_version[26..28].copy_from_slice(&5u16.to_le_bytes());
    assert_eq!(sniff(&bad_version), None);
    assert_neutral_ole_guard(
        to_markdown(bad_version.clone(), None, Some("doc"), Backend::Auto, None),
        "unsupported CFB major version explicit format=doc",
    );
    assert_neutral_ole_guard(
        to_markdown(
            bad_version,
            Some("bad-version.doc"),
            None,
            Backend::Auto,
            None,
        ),
        "unsupported CFB major version extension fallback",
    );
}

#[test]
fn a_message_geometry_is_single_flow_none_and_content_sniffs_meter() {
    let bytes = message_with_plain_body("body");
    let options = ConvertOptions::default();
    assert_eq!(
        page_geometry(bytes.clone(), None, None, Backend::Auto, &options).unwrap(),
        vec![None]
    );
    // The explicit name is the binding's zero-read door: it resolves
    // without the bytes at all.
    assert!(is_no_geometry_format("msg"));
    assert_eq!(
        page_geometry(Vec::new(), None, Some("msg"), Backend::Auto, &options).unwrap(),
        vec![None]
    );
    // The other single-flow surfaces answer their one entry too.
    let layout = page_layout(bytes.clone(), None, None, Backend::Auto, None, &options).unwrap();
    assert_eq!(layout.len(), 1);
    assert!(layout[0].geometry.is_none());
    assert!(
        layout[0].spans.is_empty() && layout[0].lines.is_empty() && layout[0].images.is_empty()
    );
    let tables = page_tables(bytes.clone(), None, None, Backend::Auto, None, &options).unwrap();
    assert_eq!(tables.len(), 1);
    assert!(tables[0].tables.is_empty());
    let images = page_images(
        bytes.clone(),
        None,
        None,
        Backend::Auto,
        None,
        &options,
        pdf_impl::ImageDecode::None,
        None,
    )
    .unwrap();
    assert_eq!(images.len(), 1);
    assert!(images[0].images.is_empty());
    let chars = page_text_chars(bytes.clone(), None, None, Backend::Auto, None, &options).unwrap();
    assert_eq!(chars.len(), 1);
    assert!(chars[0].chars.is_empty());

    // A content-resolved .msg (no explicit format=) is metered at the
    // 32 MiB default on the geometry surface: it shares the OLE header
    // with the office containers, so the "no engine runs" row is not a
    // licence to read it at the 512 MiB backstop.
    const BACKSTOP: usize = 512 * 1024 * 1024;
    assert_eq!(
        provisional_geometry_read_ceiling(&bytes, None, None, Backend::Auto, BACKSTOP),
        DEFAULT_ANYDOC_INPUT_LIMIT
    );
    assert_eq!(
        provisional_read_ceiling(&bytes, None, None, Backend::Auto, BACKSTOP),
        DEFAULT_ANYDOC_INPUT_LIMIT
    );
}

#[test]
fn a_message_refuses_forced_backends_and_pdf_lane_parameters() {
    let bytes = b"anything".to_vec();
    for backend in [Backend::Oxide, Backend::Anydoc] {
        let err = to_markdown(bytes.clone(), None, Some("msg"), backend, None).unwrap_err();
        assert!(
            matches!(err, DocumentError::UnsupportedBackend { format: "msg", .. }),
            "{backend:?}: {err:?}"
        );
    }
    assert!(matches!(
        to_markdown(
            bytes.clone(),
            None,
            Some("msg"),
            Backend::Auto,
            Some(vec![0])
        ),
        Err(DocumentError::Pages(_))
    ));
    let password = ConvertOptions {
        password: Some("secret"),
        ..Default::default()
    };
    let err = to_markdown_with(
        bytes.clone(),
        None,
        Some("msg"),
        Backend::Auto,
        None,
        password,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("password= applies to PDF"),
        "{err}"
    );
    let tags = vec!["nav".to_string()];
    let excluded = ConvertOptions {
        exclude_tags: Some(&tags),
        ..Default::default()
    };
    let err =
        to_markdown_with(bytes, None, Some("msg"), Backend::Auto, None, excluded).unwrap_err();
    assert!(
        err.to_string().contains("exclude_tags= applies to HTML"),
        "{err}"
    );
}

#[test]
fn an_over_ceiling_message_is_refused_before_parsing() {
    let oversized = vec![0u8; DEFAULT_ANYDOC_INPUT_LIMIT + 1];
    let err = to_markdown(oversized, None, Some("msg"), Backend::Auto, None).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("msg engine lane's input ceiling"), "{text}");
    assert!(text.contains("32.0 MiB"), "{text}");
}

#[test]
fn a_message_structure_reports_its_metadata_through_every_entry_point() {
    let bytes = message_with_plain_body("body");
    assert_eq!(
        probe_structure_capability(&bytes, None, Some("msg"), Backend::Auto).unwrap(),
        Some(Kind::Msg)
    );
    assert_eq!(
        probe_structure_capability(&bytes, None, None, Backend::Auto).unwrap(),
        Some(Kind::Msg),
        "the content marker resolves the \".msg\" row"
    );
    let report = document_structure(
        bytes.clone(),
        None,
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    assert_eq!(report.format, "msg");
    let StructurePayload::Msg(message) = report.payload else {
        panic!("the msg row serves MsgStructure");
    };
    assert_eq!(message.subject.as_deref(), Some("Quarterly & <numbers>"));
    assert_eq!(message.body_format, "plain");
    assert_eq!(message.body_text.as_deref(), Some("body"));
    // The explicit name and the path-hint spelling reach the same row.
    for (format, hint) in [(Some("msg"), None), (None, Some("message.msg"))] {
        let report = document_structure(
            bytes.clone(),
            hint,
            format,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        assert!(matches!(report.payload, StructurePayload::Msg(_)));
    }
    assert!(matches!(
        structure_engine(Kind::Msg, Backend::Auto, b""),
        Ok(StructureLane::Msg)
    ));
}

#[test]
fn a_message_structure_refuses_a_forced_backend_like_conversion() {
    for backend in [Backend::Oxide, Backend::Anydoc] {
        let mine = structure_engine(Kind::Msg, backend, b"").unwrap_err();
        assert_eq!(
            mine.to_string(),
            engine_for(Kind::Msg, backend).unwrap_err().to_string()
        );
        let err = document_structure(
            message_with_plain_body("body"),
            None,
            Some("msg"),
            backend,
            &StructureOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, DocumentError::UnsupportedBackend { .. }),
            "{err:?}"
        );
    }
}

#[test]
fn the_message_structure_lane_meters_and_refuses_xlsx_only_cell_cap() {
    let bytes = message_with_plain_body("body");
    let limit = bytes.len() - 1;
    let err = document_structure(
        bytes.clone(),
        None,
        Some("msg"),
        Backend::Auto,
        &StructureOptions::default().with_max_bytes(limit),
    )
    .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("input ceiling"), "{text}");
    assert!(
        text.contains(&format!("msg engine lane's input ceiling is {limit} bytes")),
        "{text}"
    );

    // `max_cell_chars` serves xlsx and ods; on msg it refuses before engine work.
    let err = document_structure(
        bytes,
        None,
        Some("msg"),
        Backend::Auto,
        &StructureOptions::default().with_max_cell_chars(10),
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "max_cell_chars serves xlsx and ods only: the resolved format is msg"
    );
}

#[test]
fn a_message_conversion_never_reads_an_attachment_payload() {
    let marker = b"ATTACHMENT-PAYLOAD-MARKER";
    let mut payload = marker.to_vec();
    payload.resize(8192, 0xAB);
    let mut attachment = MsgBuilder::object();
    attachment.binary(0x3701, &payload);
    let mut bytes = MsgBuilder::new()
        .string(0x1000, "body text")
        .attachment(0, attachment)
        .build();
    assert!(sever_stream_chain(&mut bytes, marker));
    let markdown = to_markdown(bytes.clone(), None, None, Backend::Auto, None).unwrap();
    assert!(markdown.output.contains("body text"));
    let text = to_text(bytes, None, None, Backend::Auto, None).unwrap();
    assert!(text.output.contains("body text"));
    assert!(!text.output.contains("ATTACHMENT-PAYLOAD-MARKER"));
}
