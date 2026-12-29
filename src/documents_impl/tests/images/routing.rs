//! Fail-closed format routing, capability probing, and container precedence.

use super::fixtures::*;
use super::*;

#[test]
fn unsupported_format_routing_is_exhaustive_and_fail_closed() {
    let options = DocumentImagesOptions::default();
    let pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n";
    let xlsb = zip_of(&[("xl/workbook.bin", b"binary workbook")]);
    let xlsx = zip_of(&[("xl/workbook.xml", b"<workbook/>")]);
    let odt = zip_of(&[("mimetype", b"application/vnd.oasis.opendocument.text")]);
    let word_ole = ole_with_stream("WordDocument");
    let workbook_ole = ole_with_stream("Workbook");
    let ppt_ole = ole_with_stream("PowerPoint Document");
    let encrypted_cfb = cfb_container(vec![("EncryptedPackage", CfbNode::Stream(vec![9u8; 4096]))]);

    let cases: Vec<RefusalCase<'_>> = vec![
        ("pdf bytes", pdf.to_vec(), None, None, "page_images"),
        (
            "pdf explicit",
            b"junk".to_vec(),
            None,
            Some("pdf"),
            "page_images",
        ),
        ("xlsb archive", xlsb.clone(), None, None, "xlsb"),
        (
            "xlsb archive name",
            xlsb.clone(),
            Some("book.xlsx"),
            None,
            "xlsb",
        ),
        (
            "xlsb format on xlsx",
            xlsx.clone(),
            None,
            Some("xlsb"),
            "xlsb",
        ),
        (
            "xlsb name",
            zip_of(&[("unrelated.xml", b"<unrelated/>")]),
            Some("book.xlsb"),
            None,
            "xlsb",
        ),
        (
            "xls name",
            b"not an OLE container".to_vec(),
            Some("book.xls"),
            None,
            "legacy OLE2",
        ),
        ("odt", odt, None, None, "odt"),
        ("ods explicit", b"junk".to_vec(), None, Some("ods"), "ods"),
        ("odp explicit", b"junk".to_vec(), None, Some("odp"), "odp"),
        ("doc OLE", word_ole.clone(), None, None, "doc"),
        (
            "docx OLE",
            word_ole.clone(),
            Some("document.docx"),
            None,
            "OLE",
        ),
        ("xls OLE", workbook_ole.clone(), None, None, "xls"),
        ("ppt OLE", ppt_ole, None, None, "ppt"),
        ("encrypted CFB", encrypted_cfb.clone(), None, None, "OLE"),
        (
            "encrypted docx",
            encrypted_cfb.clone(),
            Some("document.docx"),
            None,
            "OLE",
        ),
        (
            "encrypted CFB with HTML suffix",
            encrypted_cfb.clone(),
            Some("page.html"),
            None,
            "OLE",
        ),
        ("msg", b"junk".to_vec(), None, Some("msg"), "msg"),
        ("rtf", b"{\\rtf1\\ansi".to_vec(), None, None, "rtf"),
        (
            "epub",
            zip_of(&[("mimetype", b"application/epub+zip")]),
            None,
            None,
            "epub",
        ),
        ("csv", b"a,b\n1,2\n".to_vec(), None, None, "csv"),
        ("tsv", b"a\tb\n1\t2\n".to_vec(), None, Some("tsv"), "csv"),
        ("vtt", b"WEBVTT\n".to_vec(), None, Some("vtt"), "vtt"),
        (
            "srt",
            b"1\n00:00:01,000 --> 00:00:02,000\nhi\n".to_vec(),
            None,
            Some("srt"),
            "srt",
        ),
        (
            "unknown format",
            b"junk".to_vec(),
            None,
            Some("bogus"),
            "unknown format",
        ),
        (
            "unknown format on OLE",
            word_ole.clone(),
            None,
            Some("bogus"),
            "unknown format",
        ),
        (
            "unknown bytes",
            b"hello".to_vec(),
            None,
            None,
            "unrecognized",
        ),
    ];
    for (label, bytes, name_hint, format, needle) in cases {
        match document_images(&bytes, name_hint, format, &options) {
            Err(DocumentError::Convert(message)) => {
                assert!(
                    message.to_lowercase().contains(&needle.to_lowercase()),
                    "{label}: {message:?} missing {needle:?}"
                );
            }
            other => panic!("{label}: expected Convert, got {other:?}"),
        }
        let mut reader = std::io::Cursor::new(bytes.clone());
        match document_images_reader(&mut reader, bytes.len() as u64, name_hint, format, &options) {
            Err(DocumentError::Convert(message)) => {
                assert!(
                    message.to_lowercase().contains(&needle.to_lowercase()),
                    "reader {label}: {message:?} missing {needle:?}"
                );
            }
            other => panic!("reader {label}: expected Convert, got {other:?}"),
        }
    }

    // Explicit format rows refuse from the name alone, before bytes arrive.
    for (format, needle) in [
        ("pdf", "page_images"),
        ("xlsb", "xlsb"),
        ("odt", "odt"),
        ("doc", "doc"),
        ("msg", "msg"),
        ("rtf", "rtf"),
        ("epub", "epub"),
        ("csv", "csv"),
        ("tsv", "csv"),
        ("vtt", "vtt"),
        ("srt", "srt"),
    ] {
        let err = probe_images_capability_with_container(b"", None, Some(format), None)
            .unwrap_err()
            .to_string();
        assert!(
            err.to_lowercase().contains(needle),
            "probe {format}: {err:?} missing {needle:?}"
        );
    }
    let err = probe_images_capability_with_container(b"", None, Some("bogus"), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unknown format"), "{err}");

    // Unresolvable content defers to the core's authoritative resolve.
    assert_eq!(
        probe_images_capability_with_container(b"", None, None, None).unwrap(),
        None
    );
    // The OLE container decision needs only the magic bytes.
    assert!(matches!(
        probe_images_capability_with_container(&workbook_ole[..8], Some("book.xlsx"), None, None),
        Err(DocumentError::Convert(_))
    ));
    assert!(matches!(
        probe_images_capability_with_container(&encrypted_cfb[..8], None, None, None),
        Err(DocumentError::Convert(_))
    ));
    let err = probe_images_capability_with_container(&encrypted_cfb, Some("page.html"), None, None)
        .unwrap_err();
    assert!(err.to_string().contains("OLE"), "{err}");
    for format in [None, Some("xlsx")] {
        for container in [None, Some(Kind::Excel)] {
            let err =
                probe_images_capability_with_container(&xlsb, Some("book.xlsx"), format, container)
                    .unwrap_err();
            assert!(err.to_string().contains("xlsb"), "{err}");
        }
    }

    // The exhaustive routing table itself.
    for kind in [
        Kind::Pdf,
        Kind::Doc,
        Kind::Ppt,
        Kind::Rtf,
        Kind::Odt,
        Kind::Ods,
        Kind::Odp,
        Kind::Epub,
        Kind::Csv,
        Kind::Msg,
        Kind::Vtt,
        Kind::Srt,
    ] {
        assert!(matches!(
            images_engine(kind, b"junk"),
            Err(DocumentError::Convert(_))
        ));
    }
    assert_eq!(
        images_engine(Kind::Docx, b"junk").ok(),
        Some(ImagesLane::Docx)
    );
    assert_eq!(
        images_engine(Kind::Pptx, b"junk").ok(),
        Some(ImagesLane::Pptx)
    );
    assert_eq!(
        images_engine(Kind::Excel, b"junk").ok(),
        Some(ImagesLane::Xlsx)
    );
    assert_eq!(
        images_engine(Kind::Html, b"junk").ok(),
        Some(ImagesLane::Html)
    );
    assert!(matches!(
        images_engine(Kind::Docx, &word_ole),
        Err(DocumentError::Convert(_))
    ));
    assert!(matches!(
        images_engine(Kind::Excel, &xlsb),
        Err(DocumentError::Convert(_))
    ));
}

#[test]
fn legacy_excel_format_names_refuse_before_container_probing() {
    let options = DocumentImagesOptions::default();
    for bytes in [b"".as_slice(), b"not an OLE container".as_slice()] {
        for (name_hint, format, needle) in [
            (None, Some("xls"), "legacy OLE2"),
            (None, Some(" .xls"), "legacy OLE2"),
            (Some("book.xls "), None, "legacy OLE2"),
            (None, Some("xlsb"), "xlsb"),
            (None, Some(" .xlsb"), "xlsb"),
            (Some("book.xlsb "), None, "xlsb"),
        ] {
            for (label, result) in [
                ("bytes", document_images(bytes, name_hint, format, &options)),
                (
                    "reader",
                    document_images_reader(
                        &mut std::io::Cursor::new(bytes),
                        bytes.len() as u64,
                        name_hint,
                        format,
                        &options,
                    ),
                ),
            ] {
                let err = result.unwrap_err();
                assert!(matches!(err, DocumentError::Convert(_)));
                assert!(
                    err.to_string().contains(needle),
                    "{label}: name={name_hint:?}, format={format:?}: {err}"
                );
            }
            let err =
                probe_images_capability_with_container(bytes, name_hint, format, None).unwrap_err();
            assert!(matches!(err, DocumentError::Convert(_)));
            assert!(err.to_string().contains(needle), "{err}");
        }
    }
}

#[test]
fn xlsx_content_and_explicit_format_outrank_excel_name_hints() {
    let xlsx = minimal_xlsx_package();
    let options = DocumentImagesOptions::default();
    for name_hint in ["book.xls", "book.xlsb"] {
        for format in [None, Some("xlsx")] {
            for (label, result) in [
                (
                    "bytes",
                    document_images(&xlsx, Some(name_hint), format, &options),
                ),
                (
                    "reader",
                    document_images_reader(
                        &mut std::io::Cursor::new(&xlsx),
                        xlsx.len() as u64,
                        Some(name_hint),
                        format,
                        &options,
                    ),
                ),
            ] {
                let result = result.unwrap_or_else(|err| {
                    panic!("{label}: the {name_hint} suffix overrode the XLSX lane: {err}")
                });
                assert_eq!(result.format, "xlsx");
                assert!(result.images.is_empty());
            }
            for container in [None, Some(Kind::Excel)] {
                assert_eq!(
                    probe_images_capability_with_container(
                        &xlsx,
                        Some(name_hint),
                        format,
                        container,
                    )
                    .unwrap(),
                    Some(Kind::Excel),
                    "the {name_hint} suffix overrode format={format:?}, container={container:?}"
                );
            }
        }
    }
}

#[test]
fn reader_honors_explicit_refusals_before_inspecting_zip_directories() {
    let mut malformed_zip = zip_of(&[("word/document.xml", b"<document/>")]);
    let eocd = malformed_zip.len() - 22;
    malformed_zip[eocd + 16..eocd + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    let options = DocumentImagesOptions::default();
    let mut reader = std::io::Cursor::new(malformed_zip.clone());
    let err = document_images_reader(
        &mut reader,
        malformed_zip.len() as u64,
        None,
        Some("pdf"),
        &options,
    )
    .unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("page_images"), "{err}");
}

#[test]
fn supported_formats_probe_as_capable_and_html_entry_points_extract_inline_images() {
    let options = DocumentImagesOptions::default();
    let html = b"<!DOCTYPE html><html><body><img src=\"data:image/png;base64,\"></body></html>";
    assert_eq!(
        probe_images_capability_with_container(html, Some("page.html"), None, None).unwrap(),
        Some(Kind::Html)
    );
    let docx = write_docx_bytes();
    assert_eq!(
        probe_images_capability_with_container(&docx, Some("doc.docx"), None, None).unwrap(),
        Some(Kind::Docx)
    );
    for format in [
        "docm", "dotx", "dotm", "pptm", "ppsx", "ppsm", "potx", "potm", "xlsm", "xltx", "xltm",
    ] {
        let expected = if format.starts_with("do") {
            Kind::Docx
        } else if format.starts_with("p") {
            Kind::Pptx
        } else {
            Kind::Excel
        };
        assert_eq!(
            probe_images_capability_with_container(b"", None, Some(format), None).unwrap(),
            Some(expected),
            "{format}"
        );
    }

    for (label, result) in [
        ("bytes", document_images(html, None, Some("html"), &options)),
        ("reader", {
            let mut reader = std::io::Cursor::new(html);
            document_images_reader(
                &mut reader,
                html.len() as u64,
                Some("page.html"),
                None,
                &options,
            )
        }),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.format, "html");
        assert_eq!(result.images.len(), 1);
        assert_eq!(result.images[0].location.as_deref(), Some("img[0]"));
        assert_eq!(result.images[0].media_type, "image/png");
        assert_eq!(result.images[0].size_bytes, 0);
    }

    let mut reader = std::io::Cursor::new(html);
    let err = document_images_reader(
        &mut reader,
        html.len() as u64,
        None,
        Some("html"),
        &options.clone().with_max_bytes(4),
    )
    .unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("ceiling"), "{err}");
}

#[test]
fn outer_xlsx_container_outranks_an_embedded_xlsb_footer_in_the_prefix() {
    let embedded = zip_of(&[("xl/workbook.bin", b"binary workbook")]);
    let mut outer_entries = minimal_xlsx_entries();
    outer_entries.push(("embeddings/book.xlsb".into(), 0, embedded.clone()));
    outer_entries.push(("padding.bin".into(), 0, vec![0; 70_000]));
    let outer = package_owned(&outer_entries);
    assert!(outer.len() > SNIFF_PREFIX_BYTES);
    let options = DocumentImagesOptions::default();

    let result = document_images(&outer, Some("outer.xlsx"), Some("xlsx"), &options)
        .unwrap_or_else(|err| {
            panic!("the embedded workbook misrouted the outer XLSX bytes: {err}")
        });
    assert_eq!(result.format, "xlsx");
    assert!(result.images.is_empty());
    let result = document_images_reader(
        &mut std::io::Cursor::new(&outer),
        outer.len() as u64,
        Some("outer.xlsx"),
        Some("xlsx"),
        &options,
    )
    .unwrap_or_else(|err| panic!("the embedded workbook misrouted the outer XLSX: {err}"));
    assert_eq!(result.format, "xlsx");
    assert!(result.images.is_empty());
    for format in [None, Some("xlsx")] {
        for container in [None, Some(Kind::Excel)] {
            assert_eq!(
                probe_images_capability_with_container(
                    &outer[..SNIFF_PREFIX_BYTES],
                    Some("outer.xlsx"),
                    format,
                    container,
                )
                .unwrap(),
                None,
                "a bounded Excel prefix must defer its outer variant: format={format:?}, \
                 container={container:?}"
            );
        }
    }

    // The prefix can also end exactly at the embedded archive's EOCD. That
    // alignment must not make the inner workbook look like the outer file.
    let mut prefix_entries = minimal_xlsx_entries();
    let workbook_entry = prefix_entries.pop().expect("minimal xlsx workbook entry");
    let fixed_len: usize = prefix_entries
        .iter()
        .map(|(name, _, body)| 30 + name.len() + body.len())
        .sum();
    let padding_len = SNIFF_PREFIX_BYTES
        - fixed_len
        - (30 + "padding.bin".len())
        - (30 + "embeddings/book.xlsb".len())
        - embedded.len();
    prefix_entries.push(("padding.bin".into(), 0, vec![0; padding_len]));
    prefix_entries.push(("embeddings/book.xlsb".into(), 0, embedded.clone()));
    prefix_entries.push(workbook_entry);
    let aligned_outer = package_owned(&prefix_entries);
    let aligned_prefix = &aligned_outer[..SNIFF_PREFIX_BYTES];
    assert_eq!(
        &aligned_prefix[SNIFF_PREFIX_BYTES - 22..SNIFF_PREFIX_BYTES - 18],
        &ZIP_EOCD_SIG
    );
    for (label, result) in [
        (
            "bytes",
            document_images(&aligned_outer, Some("outer.xlsx"), Some("xlsx"), &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&aligned_outer),
                aligned_outer.len() as u64,
                Some("outer.xlsx"),
                Some("xlsx"),
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| {
            panic!("{label}: an embedded terminal footer misrouted the outer XLSX: {err}")
        });
        assert_eq!(result.format, "xlsx");
        assert!(result.images.is_empty());
    }
    for format in [None, Some("xlsx")] {
        for container in [None, Some(Kind::Excel)] {
            assert_eq!(
                probe_images_capability_with_container(
                    aligned_prefix,
                    Some("outer.xlsx"),
                    format,
                    container,
                )
                .unwrap(),
                None,
                "an aligned embedded footer must defer the outer Excel variant: \
                 format={format:?}, container={container:?}"
            );
        }
    }

    for (format, needle) in [(Some("xls"), "legacy OLE2"), (Some("xlsb"), "xlsb")] {
        let err = probe_images_capability_with_container(
            aligned_prefix,
            Some("outer.xlsx"),
            format,
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(needle),
            "explicit {format:?} did not refuse before probe deferral: {err}"
        );
    }

    // A genuine XLSB at the same size takes the deferred probe path, but both
    // authoritative entry points still inspect its outer directory and refuse.
    let mut cap_sized_xlsb = embedded;
    let comment_len = SNIFF_PREFIX_BYTES - cap_sized_xlsb.len();
    let eocd = cap_sized_xlsb.len() - 22;
    cap_sized_xlsb.resize(SNIFF_PREFIX_BYTES, 0);
    cap_sized_xlsb[eocd + 20..eocd + 22].copy_from_slice(&(comment_len as u16).to_le_bytes());
    for format in [None, Some("xlsx")] {
        assert_eq!(
            probe_images_capability_with_container(
                &cap_sized_xlsb,
                Some("book.xlsx"),
                format,
                None,
            )
            .unwrap(),
            None
        );
    }
    for result in [
        document_images(&cap_sized_xlsb, Some("book.xlsx"), None, &options),
        document_images_reader(
            &mut std::io::Cursor::new(&cap_sized_xlsb),
            cap_sized_xlsb.len() as u64,
            Some("book.xlsx"),
            None,
            &options,
        ),
    ] {
        assert!(result.unwrap_err().to_string().contains("xlsb"));
    }
}

#[test]
fn bounded_excel_prefixes_defer_capability_when_xlsb_cannot_be_excluded() {
    let xlsb = zip_of(&[
        ("xl/workbook.bin", b"binary workbook"),
        ("padding.bin", vec![0; 70_000].as_slice()),
    ]);
    assert!(xlsb.len() > SNIFF_PREFIX_BYTES);
    let prefix = &xlsb[..SNIFF_PREFIX_BYTES];

    for format in [None, Some("xlsx")] {
        for container in [None, Some(Kind::Excel)] {
            assert_eq!(
                probe_images_capability_with_container(
                    prefix,
                    Some("book.xlsx"),
                    format,
                    container,
                )
                .unwrap(),
                None,
                "a bounded Excel prefix claimed XLSX capability without the outer workbook \
                 directory: format={format:?}, container={container:?}"
            );
        }
    }

    let mut large_ole = ole_with_stream("Workbook");
    large_ole.resize(SNIFF_PREFIX_BYTES + 1, 0);
    for format in [None, Some("xlsx")] {
        let err =
            probe_images_capability_with_container(&large_ole, Some("book.xlsx"), format, None)
                .unwrap_err();
        assert!(
            err.to_string().contains("OLE"),
            "Excel prefix deferral hid the OLE refusal: format={format:?}: {err}"
        );
    }

    for result in [
        document_images(
            &xlsb,
            Some("book.xlsx"),
            None,
            &DocumentImagesOptions::default(),
        ),
        document_images_reader(
            &mut std::io::Cursor::new(&xlsb),
            xlsb.len() as u64,
            Some("book.xlsx"),
            None,
            &DocumentImagesOptions::default(),
        ),
    ] {
        assert!(result.unwrap_err().to_string().contains("xlsb"));
    }
}

#[test]
fn reader_outer_container_outranks_embedded_package_sniffing() {
    let embedded_docx = write_docx_bytes();
    let embedded_odt = zip_of(&[(
        "mimetype",
        b"application/vnd.oasis.opendocument.text".as_slice(),
    )]);
    let outer_docx = zip_of(&[
        ("embeddings/book.odt", embedded_odt.as_slice()),
        (
            "[Content_Types].xml",
            b"<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
        ),
        (
            "_rels/.rels",
            b"<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>",
        ),
        (
            "word/document.xml",
            b"<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body/></w:document>",
        ),
        ("padding.bin", vec![0; 70_000].as_slice()),
    ]);
    let outer_odt = zip_of(&[
        ("embeddings/document.docx", embedded_docx.as_slice()),
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.text".as_slice(),
        ),
        ("padding.bin", vec![0; 70_000].as_slice()),
    ]);
    let options = DocumentImagesOptions::default();

    assert!(outer_docx.len() > SNIFF_PREFIX_BYTES);
    let reader_result = document_images_reader(
        &mut std::io::Cursor::new(&outer_docx),
        outer_docx.len() as u64,
        Some("outer.docx"),
        None,
        &options,
    )
    .unwrap_or_else(|err| panic!("the embedded ODT must not outrank the outer docx: {err}"));
    assert_eq!(reader_result.format, "docx");
    assert!(reader_result.images.is_empty());
    let whole_result = document_images(&outer_docx, Some("outer.docx"), None, &options)
        .unwrap_or_else(|err| panic!("whole-input docx routing disagreed: {err}"));
    assert_eq!(whole_result.format, "docx");
    assert!(whole_result.images.is_empty());

    assert!(outer_odt.len() > SNIFF_PREFIX_BYTES);
    let err = document_images_reader(
        &mut std::io::Cursor::new(&outer_odt),
        outer_odt.len() as u64,
        Some("outer.odt"),
        None,
        &options,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("cannot serve odt"),
        "outer.odt: the embedded DOCX outranked the outer ODT: {err}"
    );
    let whole = document_images(&outer_odt, Some("outer.odt"), None, &options).unwrap_err();
    assert!(
        whole.to_string().contains("cannot serve odt"),
        "outer.odt: whole-input routing disagreed: {whole}"
    );

    // An outer ZIP whose own directory names no document must not borrow the
    // kind of a complete embedded package that happens to end at the prefix.
    let embedded_docx = write_docx_bytes();
    let padding_len = SNIFF_PREFIX_BYTES
        - (30 + "padding.bin".len())
        - (30 + "embeddings/document.docx".len())
        - embedded_docx.len();
    let outer_unknown = zip_of(&[
        ("padding.bin", vec![0; padding_len].as_slice()),
        ("embeddings/document.docx", embedded_docx.as_slice()),
        ("unknown.bin", b"not a document"),
    ]);
    assert!(outer_unknown.len() > SNIFF_PREFIX_BYTES);
    let prefix = &outer_unknown[..SNIFF_PREFIX_BYTES];
    assert_eq!(
        &prefix[SNIFF_PREFIX_BYTES - 22..SNIFF_PREFIX_BYTES - 18],
        &ZIP_EOCD_SIG
    );
    let whole = document_images(&outer_unknown, None, None, &options).unwrap_err();
    assert!(
        whole.to_string().contains("unrecognized"),
        "the unknown outer ZIP fixture unexpectedly resolved: {whole}"
    );
    let reader_message = document_images_reader(
        &mut std::io::Cursor::new(&outer_unknown),
        outer_unknown.len() as u64,
        None,
        None,
        &options,
    )
    .unwrap_err()
    .to_string();
    let capability = probe_images_capability_with_container(prefix, None, None, None).unwrap();
    assert_eq!(
        (reader_message.contains("unrecognized"), capability),
        (true, None),
        "the embedded DOCX became the unknown outer ZIP's kind: {reader_message}"
    );
}

#[test]
fn reader_falls_back_to_the_outer_directory_for_an_unrecognized_zip_named_as_ooxml() {
    let outer = zip_of(&[
        (
            "[Content_Types].xml",
            b"<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/></Types>".as_slice(),
        ),
        ("unrelated.xml", b"<unrelated/>".as_slice()),
    ]);
    let options = DocumentImagesOptions::default();
    let whole_err = document_images(&outer, Some("book.xlsx"), None, &options)
        .expect_err("the package has no root relationships")
        .to_string();
    let probed_err = document_images_reader_probed(
        &mut std::io::Cursor::new(&outer),
        outer.len() as u64,
        Some("book.xlsx"),
        &options,
    )
    .expect_err("the package has no root relationships")
    .to_string();
    let direct_err = document_images_reader(
        &mut std::io::Cursor::new(&outer),
        outer.len() as u64,
        Some("book.xlsx"),
        None,
        &options,
    )
    .expect_err("the package has no root relationships")
    .to_string();
    assert_eq!(probed_err, whole_err);
    assert_eq!(direct_err, whole_err);
    assert!(whole_err.contains("_rels/.rels"), "{whole_err}");
}

fn minimal_docx_entries() -> Vec<(String, u16, Vec<u8>)> {
    vec![
        (
            "[Content_Types].xml".to_string(),
            0,
            b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>".to_vec(),
        ),
        (
            "_rels/.rels".to_string(),
            0,
            b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>".to_vec(),
        ),
        (
            "word/document.xml".to_string(),
            0,
            b"<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p/></w:body></w:document>".to_vec(),
        ),
    ]
}

#[test]
fn probed_reader_reuses_directory_when_name_hint_selects_ooxml_lane() {
    // Generic content types and a non-conventional main part larger than the
    // sniffer's fallback part cap leave the kind unresolved. The name hint
    // still selects DOCX, whose extractor accepts the same package.
    let main_xml = format!(
        "<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>{}</w:t></w:r></w:p></w:body></w:document>",
        "x".repeat(300 * 1024)
    );
    let main_bytes = main_xml.into_bytes();
    let main_len = main_bytes.len();
    let docx = package_owned(&[
        (
            "[Content_Types].xml".to_string(),
            0,
            b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/></Types>".to_vec(),
        ),
        (
            "_rels/.rels".to_string(),
            0,
            b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"custom/main.xml\"/></Relationships>".to_vec(),
        ),
        ("custom/main.xml".to_string(), 0, main_bytes),
    ]);
    let mut reader = CountingReader::new(docx.clone());
    let len = reader.len();
    let result = document_images_reader_probed(
        &mut reader,
        len,
        Some("custom-name.docx"),
        &DocumentImagesOptions::default(),
    )
    .expect("the name-hinted DOCX lane extracts the non-conventional main part");
    assert_eq!(result.format, "docx");
    assert!(result.images.is_empty());
    // Resolving the kind also probes the oversized stored main part through
    // the sniffer's 256 KiB + 1 overflow read; only another directory walk is
    // forbidden here.
    assert!(
        reader.bytes_read()
            <= SNIFF_PREFIX_BYTES + docx.len() + main_len + 256 * 1024 + 1 + 64 * 1024,
        "an unresolved sniff must not cause a second directory walk (read {} bytes from a {}-byte package)",
        reader.bytes_read(),
        docx.len()
    );
}

#[test]
fn probed_reader_reuses_prefix_and_parsed_kind_while_preserving_precedence() {
    let options = DocumentImagesOptions::default();

    // 1. Large HTML (> 64 KiB): prefix is read once and reused for extraction,
    // so total bytes read equal the file length (never len + 64 KiB).
    let padding = "x".repeat(SNIFF_PREFIX_BYTES + 1024);
    let html = format!("<!DOCTYPE html><html><body><p>{padding}</p></body></html>").into_bytes();
    let mut html_reader = CountingReader::new(html.clone());
    let html_len = html_reader.len();
    let html_result =
        document_images_reader_probed(&mut html_reader, html_len, Some("page.html"), &options)
            .expect("large HTML extraction");
    assert_eq!(html_result.format, "html");
    assert_eq!(
        html_reader.bytes_read(),
        html.len(),
        "sniffed HTML path must not re-read the 64 KiB prefix"
    );

    // 2. Small DOCX (<= 64 KiB): entire file fits in the single prefix read,
    // so zero follow-up disk reads are needed.
    let small_docx = package_owned(&minimal_docx_entries());
    assert!(small_docx.len() <= SNIFF_PREFIX_BYTES);
    let mut small_reader = CountingReader::new(small_docx.clone());
    let small_len = small_reader.len();
    let small_result =
        document_images_reader_probed(&mut small_reader, small_len, Some("small.docx"), &options)
            .expect("small DOCX extraction");
    assert_eq!(small_result.format, "docx");
    assert_eq!(
        small_reader.bytes_read(),
        small_docx.len(),
        "small DOCX fits in the single prefix read"
    );

    // 3. Large late-ZIP DOCX (> 64 KiB): the prefix, kind, XLSB-workbook flag,
    // and parsed central directory are reused, so extraction reads the tail
    // window once rather than walking the directory again, matches the direct
    // reader exactly, and never scans the unreferenced filler blob.
    let embedded_png = png(2, 3);
    let large_docx_document = r#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body><w:p><w:r><w:drawing><wp:inline><wp:docPr id="1" name="Picture"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="0" name="p"/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rIdImg"/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p></w:body></w:document>"#;
    let large_entries: Vec<(String, u16, Vec<u8>)> = vec![
        (
            "word/media/unreferenced.bin".to_string(),
            0,
            vec![0u8; 4 * 1024 * 1024],
        ),
        (
            "[Content_Types].xml".to_string(),
            0,
            b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Default Extension=\"png\" ContentType=\"image/png\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>".to_vec(),
        ),
        (
            "_rels/.rels".to_string(),
            0,
            b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>".to_vec(),
        ),
        (
            "word/_rels/document.xml.rels".to_string(),
            0,
            rels_xml(&[(
                "rIdImg",
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
                "media/image1.png",
            )])
            .into_bytes(),
        ),
        (
            "word/document.xml".to_string(),
            0,
            large_docx_document.as_bytes().to_vec(),
        ),
        (
            "word/media/image1.png".to_string(),
            0,
            embedded_png.clone(),
        ),
    ];
    let large_docx = package_owned(&large_entries);
    assert!(large_docx.len() > 4 * 1024 * 1024);
    let mut probed_reader = CountingReader::new(large_docx.clone());
    let large_len = probed_reader.len();
    let probed_result =
        document_images_reader_probed(&mut probed_reader, large_len, Some("large.docx"), &options)
            .expect("large late-ZIP DOCX extraction");
    let mut direct_reader = CountingReader::new(large_docx.clone());
    let direct_result = document_images_reader(
        &mut direct_reader,
        large_len,
        Some("large.docx"),
        None,
        &options,
    )
    .expect("direct late-ZIP DOCX extraction");
    assert_eq!(probed_result, direct_result);
    assert_eq!(probed_result.format, "docx");
    assert_eq!(probed_result.images.len(), 1);
    let image = &probed_result.images[0];
    assert_eq!(image.source_path.as_deref(), Some("word/media/image1.png"));
    assert_eq!(image.location.as_deref(), Some("word/document.xml#rIdImg"));
    assert_eq!(image.data.as_deref(), Some(embedded_png.as_slice()));
    assert_eq!(
        probed_reader.bytes_read(),
        direct_reader.bytes_read(),
        "probed path lane must match the direct reader without repeating prefix reads"
    );
    assert!(
        probed_reader.bytes_read() <= SNIFF_PREFIX_BYTES + SEEK_TAIL_WINDOW_BYTES + 64 * 1024,
        "late-ZIP DOCX must read the central-directory tail window once (read {} bytes, tail window {SEEK_TAIL_WINDOW_BYTES})",
        probed_reader.bytes_read()
    );

    // 4. Path-first PDF refusal precedes explicit max_bytes while reading only
    // the bounded prefix.
    let mut large_pdf = b"%PDF-1.7\n".to_vec();
    large_pdf.resize(SNIFF_PREFIX_BYTES + 16 * 1024, b' ');
    let mut pdf_reader = CountingReader::new(large_pdf);
    let pdf_len = pdf_reader.len();
    let pdf_err = document_images_reader_probed(
        &mut pdf_reader,
        pdf_len,
        Some("large.pdf"),
        &DocumentImagesOptions::default().with_max_bytes(1024),
    )
    .unwrap_err();
    assert!(
        pdf_err.to_string().contains("page_images"),
        "PDF capability refusal must precede max_bytes on the probed path lane: {pdf_err}"
    );
    assert_eq!(pdf_reader.bytes_read(), SNIFF_PREFIX_BYTES);

    // 5. Explicit max_bytes still binds supported documents and unrecognized
    // inputs on the probed path lane.
    let mut capped_reader = CountingReader::new(small_docx.clone());
    let capped_len = capped_reader.len();
    let capped_err = document_images_reader_probed(
        &mut capped_reader,
        capped_len,
        Some("small.docx"),
        &DocumentImagesOptions::default().with_max_bytes(small_docx.len() - 1),
    )
    .unwrap_err();
    assert!(
        capped_err.to_string().contains("ceiling"),
        "explicit max_bytes must refuse an over-budget DOCX: {capped_err}"
    );
}

#[test]
fn probed_reader_keeps_fail_closed_refusal_for_a_skipped_over_cap_candidate() {
    let count = SNIFF_MAX_ZIP_ENTRIES + 1;
    let record_at = usize::try_from(count * 46).expect("fixture offset fits usize");
    let mut entries = minimal_docx_entries();
    entries.push(("pad.bin".to_string(), 0, Vec::new()));
    let base = package_owned(&entries);
    let pad_len = record_at
        .checked_sub(base.len())
        .expect("fixture offset covers the base package");
    entries.last_mut().expect("pad entry").2 = vec![0u8; pad_len];
    let mut bytes = package_owned(&entries);
    assert_eq!(bytes.len(), record_at);

    bytes.extend_from_slice(&ZIP64_EOCD_SIG);
    bytes.extend_from_slice(&44u64.to_le_bytes());
    bytes.extend_from_slice(&45u16.to_le_bytes());
    bytes.extend_from_slice(&45u16.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&ZIP64_LOCATOR_SIG);
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&(record_at as u64).to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&ZIP_EOCD_SIG);
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&u16::MAX.to_le_bytes());
    bytes.extend_from_slice(&u16::MAX.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());

    let options = DocumentImagesOptions::default();
    let mut probed_reader = CountingReader::new(bytes.clone());
    let len = probed_reader.len();
    let probed_err =
        document_images_reader_probed(&mut probed_reader, len, Some("over-cap.docx"), &options)
            .expect_err("an over-cap trailing candidate must stay refused on the probed lane");
    let mut direct_reader = CountingReader::new(bytes.clone());
    let direct_err = document_images_reader(
        &mut direct_reader,
        len,
        Some("over-cap.docx"),
        None,
        &options,
    )
    .expect_err("an over-cap trailing candidate must stay refused on the direct lane");
    let mut explicit_reader = CountingReader::new(bytes);
    let explicit_err = document_images_reader(
        &mut explicit_reader,
        len,
        Some("over-cap.docx"),
        Some("docx"),
        &options,
    )
    .expect_err("an over-cap trailing candidate must stay refused on the explicit lane");

    for (label, err) in [
        ("probed", probed_err),
        ("direct", direct_err),
        ("explicit", explicit_err),
    ] {
        let message = err.to_string();
        assert!(
            message.contains("docx container's zip directory exceeded a bounded read cap"),
            "{label}: {message}"
        );
    }
}

#[test]
fn probed_reader_walks_late_zip_directory_once_for_pptx_and_xlsx_lanes() {
    let options = DocumentImagesOptions::default();
    let mut xlsx_entries = minimal_xlsx_entries();
    xlsx_entries.push((
        "xl/media/unreferenced.bin".to_string(),
        0,
        vec![0u8; 4 * 1024 * 1024],
    ));
    let xlsx = package_owned(&xlsx_entries);

    let pptx_content_types = b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/></Types>";
    let pptx_root_rels = b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"ppt/presentation.xml\"/></Relationships>";
    let presentation = b"<?xml version=\"1.0\"?><p:presentation xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\"><p:sldIdLst/></p:presentation>";
    let pptx = package_owned(&[
        (
            "ppt/media/unreferenced.bin".to_string(),
            0,
            vec![0u8; 4 * 1024 * 1024],
        ),
        (
            "[Content_Types].xml".to_string(),
            0,
            pptx_content_types.to_vec(),
        ),
        ("_rels/.rels".to_string(), 0, pptx_root_rels.to_vec()),
        ("ppt/presentation.xml".to_string(), 0, presentation.to_vec()),
    ]);

    for (format, bytes, hint) in [("pptx", pptx, "large.pptx"), ("xlsx", xlsx, "large.xlsx")] {
        let mut reader = CountingReader::new(bytes.clone());
        let len = reader.len();
        let result = document_images_reader_probed(&mut reader, len, Some(hint), &options)
            .unwrap_or_else(|err| panic!("{format}: {err}"));
        assert_eq!(result.format, format);
        assert!(result.images.is_empty());
        assert_eq!(result.unreadable_parts, Vec::<String>::new());
        assert!(
            reader.bytes_read() <= SNIFF_PREFIX_BYTES + SEEK_TAIL_WINDOW_BYTES + 64 * 1024,
            "{format}: late-ZIP extraction must read the directory tail window once (read {} bytes)",
            reader.bytes_read()
        );
    }
}

#[test]
fn reader_preserves_zip_failure_precedence_over_name_hint_capability() {
    let mut bytes = ZIP_LOCAL_HEADER_SIG.to_vec();
    bytes.extend_from_slice(&ZIP_EOCD_SIG);
    let options = DocumentImagesOptions::default();

    let probed_err = document_images_reader_probed(
        &mut std::io::Cursor::new(&bytes),
        bytes.len() as u64,
        Some("broken.pdf"),
        &options,
    )
    .expect_err("an unresolvable ZIP directory must refuse");
    let direct_err = document_images_reader(
        &mut std::io::Cursor::new(&bytes),
        bytes.len() as u64,
        Some("broken.pdf"),
        None,
        &options,
    )
    .expect_err("the direct reader must refuse the same ZIP directory");

    assert_eq!(probed_err.to_string(), direct_err.to_string());
    assert!(
        probed_err
            .to_string()
            .contains("zip central directory did not resolve"),
        "the filename's PDF capability refusal masked the ZIP failure: {probed_err}"
    );
}

#[test]
fn probed_reader_enforces_explicit_max_bytes_before_zip_directory_inspection() {
    let entries: Vec<(String, u16, Vec<u8>)> = vec![
        (
            "[Content_Types].xml".to_string(),
            0,
            b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>".to_vec(),
        ),
        (
            "_rels/.rels".to_string(),
            0,
            b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>".to_vec(),
        ),
        (
            "word/document.xml".to_string(),
            0,
            b"<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p/></w:body></w:document>".to_vec(),
        ),
        ("word/media/pad.bin".to_string(), 0, vec![b'x'; 100_000]),
    ];
    let docx = package_owned(&entries);
    let len = docx.len() as u64;
    let mut reader = CountingReader::new(docx);
    let options = DocumentImagesOptions::default().with_max_bytes(1);
    let err = document_images_reader_probed(&mut reader, len, Some("large.docx"), &options)
        .expect_err("an input larger than max_bytes must refuse");
    assert!(err.to_string().contains("ceiling"), "{err}");
    assert!(
        reader.bytes_read() <= SNIFF_PREFIX_BYTES,
        "explicit max_bytes=1 still read {} bytes from a {len}-byte input before refusing",
        reader.bytes_read()
    );
}
