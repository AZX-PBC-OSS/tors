//! Fail-closed macro detection: the OOXML evidence rules (positive central-
//! directory names, the package metadata parts, and the refusals), the OLE2
//! rules (root storages, the Word FIB, the BIFF globals walk, the PowerPoint
//! persist chain), and the bounded-read proofs over the seekable reader.

use super::*;

const DOCX_CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
const DOCX_MACRO_CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.ms-word.document.macroEnabled.main+xml\"/></Types>";
const XLSX_MACRO_CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.ms-excel.sheet.macroEnabled.main+xml\"/></Types>";
const PPTX_MACRO_CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml\"/></Types>";

/// A readable package with the given extra parts after the standard pair.
fn docx_with(extra: &[(&str, &[u8])]) -> Vec<u8> {
    let mut parts: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", DOCX_CONTENT_TYPES),
        ("word/document.xml", b"<w:document/>"),
    ];
    parts.extend_from_slice(extra);
    zip_of(&parts)
}

/// A content-type part declaring one override per pair.
fn content_types_with(overrides: &[(&str, &str)]) -> Vec<u8> {
    let mut xml = String::from(
        "<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>",
    );
    for (part, content_type) in overrides {
        xml.push_str(&format!(
            "<Override PartName=\"{part}\" ContentType=\"{content_type}\"/>"
        ));
    }
    xml.push_str("</Types>");
    xml.into_bytes()
}

/// A relationship part declaring one relationship per type.
fn rels_with(types: &[&str]) -> Vec<u8> {
    let mut xml = String::from(
        "<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for (index, rel_type) in types.iter().enumerate() {
        xml.push_str(&format!(
            "<Relationship Id=\"rId{index}\" Type=\"{rel_type}\" Target=\"part{index}.bin\"/>"
        ));
    }
    xml.push_str("</Relationships>");
    xml.into_bytes()
}

/// The refusal text of a container the lane must not answer.
fn refusal(bytes: &[u8]) -> String {
    has_macros(bytes)
        .expect_err("the container should have been refused")
        .to_string()
}

// --- OOXML: positive central-directory evidence -----------------------------

#[test]
fn a_package_without_a_macro_part_answers_false() {
    assert!(!has_macros(&docx_with(&[])).unwrap());
    // A part that only shares a suffix with the project stream is not
    // evidence either.
    assert!(
        !has_macros(&docx_with(&[(
            "word/document.xml.rels",
            b"<Relationships/>"
        )]))
        .unwrap()
    );
}

#[test]
fn a_vba_project_part_answers_true_whatever_its_case_or_directory() {
    for part in [
        "word/vbaProject.bin",
        "xl/vbaproject.BIN",
        "ppt/VBAProject.Bin",
        "custom/vbaProject.bin",
        "vbaproject.bin",
    ] {
        let package = docx_with(&[(part, b"project")]);
        assert!(has_macros(&package).unwrap(), "{part} names a VBA project");
    }
    // A Windows-spelled path names the same part.
    assert!(has_macros(&docx_with(&[("word\\vbaProject.bin", b"project")])).unwrap());
}

#[test]
fn only_the_word_vba_data_part_is_macro_evidence() {
    // [MS-OFFMACRO2] 2.1.1.3: the vbaData part is Word's; the Excel and
    // PowerPoint spellings of the same path name no macro project.
    assert!(has_macros(&docx_with(&[("word/vbaData.xml", b"<root/>")])).unwrap());
    assert!(!has_macros(&docx_with(&[("xl/vbaData.xml", b"<root/>")])).unwrap());
    assert!(!has_macros(&docx_with(&[("ppt/vbaData.xml", b"<root/>")])).unwrap());
    // A signature without a project names no macro code.
    assert!(!has_macros(&docx_with(&[("word/vbaProjectSignature.bin", b"sig")])).unwrap());
}

#[test]
fn xlm_macro_sheets_are_macro_evidence() {
    for part in ["xl/macrosheets/sheet1.xml", "xl/intlmacrosheets/sheet1.xml"] {
        assert!(has_macros(&docx_with(&[(part, b"<macrosheet/>")])).unwrap());
    }
}

#[test]
fn a_macro_content_type_is_macro_evidence() {
    let package = zip_of(&[
        (
            "[Content_Types].xml",
            &content_types_with(&[(
                "/word/vbaProject.bin",
                "application/vnd.ms-office.vbaProject",
            )]),
        ),
        ("word/document.xml", b"<w:document/>"),
    ]);
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_macro_default_content_type_is_macro_evidence() {
    let xml = b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"bin\" ContentType=\"application/vnd.ms-office.vbaProject\"/></Types>";
    let package = zip_of(&[("[Content_Types].xml", xml)]);
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_macro_content_type_spelled_with_entities_still_matches() {
    // Character references are ordinary text: a producer that escapes its
    // markup still names the same content type.
    let xml = b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/word/vbaProject.bin\" ContentType=\"application/vnd.ms-office.vba&#80;roject\"/></Types>";
    let package = zip_of(&[("[Content_Types].xml", xml)]);
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_macro_relationship_type_is_macro_evidence() {
    for rel_type in [
        "http://schemas.microsoft.com/office/2006/relationships/vbaProject",
        "http://schemas.microsoft.com/office/2006/relationships/wordVbaData",
        "http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet",
        "http://schemas.microsoft.com/office/2006/relationships/xlIntlMacrosheet",
    ] {
        let package = docx_with(&[("_rels/.rels", &rels_with(&[rel_type]))]);
        assert!(
            has_macros(&package).unwrap(),
            "{rel_type} names a macro part"
        );
    }
    let unrelated = docx_with(&[(
        "_rels/.rels",
        &rels_with(&["http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"]),
    )]);
    assert!(!has_macros(&unrelated).unwrap());
}

#[test]
fn main_part_relationships_declare_macros_for_renamed_parts() {
    let macro_rel = "http://schemas.microsoft.com/office/2006/relationships/vbaProject";
    for rels_path in [
        "word/_rels/document.xml.rels",
        "xl/_rels/workbook.xml.rels",
        "ppt/_rels/presentation.xml.rels",
        "WORD\\_RELS\\DOCUMENT.XML.RELS",
    ] {
        let package = docx_with(&[
            ("word/renamedProject.bin", b"opaque"),
            (rels_path, &rels_with(&[macro_rel])),
        ]);
        assert!(
            has_macros(&package).unwrap(),
            "{rels_path} should declare macro evidence"
        );
    }

    // Malformed XML in a main-part relationship file fails closed.
    let damaged = docx_with(&[(
        "word/_rels/document.xml.rels",
        b"<Relationships><Relationship",
    )]);
    assert!(refusal(&damaged).contains("did not parse"));
}

// --- ODF (ZIP) --------------------------------------------------------------

const ODF_CLEAN_MANIFEST: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" manifest:version=\"1.2\">\
<manifest:file-entry manifest:full-path=\"/\" manifest:media-type=\"application/vnd.oasis.opendocument.text\"/>\
<manifest:file-entry manifest:full-path=\"content.xml\" manifest:media-type=\"text/xml\"/>\
<manifest:file-entry manifest:full-path=\"Pictures/diagram.eps\" manifest:media-type=\"application/postscript\"/>\
</manifest:manifest>";

#[test]
fn odf_macro_parts_and_manifest_declarations_answer_true() {
    // Central-directory Basic/ and Scripts/ entries in an ODT package.
    for entry in [
        "Basic/Standard/Module1.xml",
        "basic\\standard\\module1.xml",
        "Scripts/python/run.py",
    ] {
        let odt = zip_of(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("META-INF/manifest.xml", ODF_CLEAN_MANIFEST),
            ("content.xml", b"<office:document-content/>"),
            (entry, b"<script:module/>"),
        ]);
        assert!(has_macros(&odt).unwrap(), "{entry} should answer true");
        let len = odt.len() as u64;
        assert!(has_macros_reader(&mut std::io::Cursor::new(odt), len).unwrap());
    }

    // Minimal ODF container without META-INF/manifest.xml, identified by mimetype.
    let minimal_odt = zip_of(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", b"<office:document-content/>"),
        ("Basic/Standard/Module1.xml", b"<script:module/>"),
    ]);
    assert!(has_macros(&minimal_odt).unwrap());

    // Macro declared only inside META-INF/manifest.xml (by full-path or media-type).
    for manifest in [
        b"<?xml version=\"1.0\"?><manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"><manifest:file-entry manifest:full-path=\"Basic/Standard/Module1.xml\" manifest:media-type=\"text/xml\"/></manifest:manifest>".as_slice(),
        b"<?xml version=\"1.0\"?><manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"><manifest:file-entry manifest:full-path=\"Scripts/js/run.js\" manifest:media-type=\"text/plain\"/></manifest:manifest>".as_slice(),
        b"<?xml version=\"1.0\"?><manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"><manifest:file-entry manifest:full-path=\"custom/code.bin\" manifest:media-type=\"application/vnd.sun.star.basic\"/></manifest:manifest>".as_slice(),
        b"<?xml version=\"1.0\"?><manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"><manifest:file-entry manifest:full-path=\"custom/code.txt\" manifest:media-type=\"application/x-starbasic\"/></manifest:manifest>".as_slice(),
        b"<?xml version=\"1.0\"?><manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"><manifest:file-entry manifest:full-path=\"custom/run.js\" manifest:media-type=\"text/javascript\"/></manifest:manifest>".as_slice(),
    ] {
        let odt = zip_of(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("META-INF/manifest.xml", manifest),
            ("content.xml", b"<office:document-content/>"),
        ]);
        assert!(has_macros(&odt).unwrap());
    }

    // Positive ODF central-directory evidence short-circuits over corrupt manifest.xml.
    let positive_over_corrupt = zip_of(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("META-INF/manifest.xml", b"<manifest:manifest><broken"),
        ("Basic/Standard/Module1.xml", b"<script:module/>"),
    ]);
    assert!(has_macros(&positive_over_corrupt).unwrap());
}

#[test]
fn clean_odf_and_generic_zips_with_scripts_folder_answer_false() {
    let clean_odt = zip_of(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("META-INF/manifest.xml", ODF_CLEAN_MANIFEST),
        ("content.xml", b"<office:document-content/>"),
    ]);
    assert!(!has_macros(&clean_odt).unwrap());

    // Generic non-ODF ZIP (e.g. a Python wheel or repo archive) carrying
    // Scripts/ and Basic/ entries has neither META-INF/manifest.xml nor an ODF
    // mimetype and must answer false.
    let generic_zip = zip_of(&[
        ("README.md", b"# Archive"),
        ("Scripts/tool.py", b"print('ok')"),
        ("Basic/notes.txt", b"plain notes"),
    ]);
    assert!(!has_macros(&generic_zip).unwrap());

    // An EPUB with an unrelated mimetype and a Scripts/ asset is not ODF.
    let epub = zip_of(&[
        ("mimetype", b"application/epub+zip"),
        ("META-INF/container.xml", b"<container/>"),
        ("Scripts/helper.js", b"console.log(1);"),
    ]);
    assert!(!has_macros(&epub).unwrap());
}

#[test]
fn corrupt_or_unreadable_odf_manifest_fails_closed() {
    let malformed = zip_of(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("META-INF/manifest.xml", b"<manifest:manifest><unclosed"),
    ]);
    assert!(refusal(&malformed).contains("did not parse"));

    let with_dtd = zip_of(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        (
            "META-INF/manifest.xml",
            b"<?xml version=\"1.0\"?><!DOCTYPE manifest><manifest:manifest/>",
        ),
    ]);
    assert!(refusal(&with_dtd).contains("document type definition"));

    let encrypted_manifest = zip_of_with_flags(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text", 0),
        ("META-INF/manifest.xml", ODF_CLEAN_MANIFEST, 1),
    ]);
    assert!(refusal(&encrypted_manifest).contains("is encrypted"));
}

#[test]
fn generic_zip_clean_and_corrupt_boundaries() {
    let plain_zip = zip_of(&[("hello.txt", b"hello world")]);
    assert!(!has_macros(&plain_zip).unwrap());

    let mut truncated_zip = plain_zip.clone();
    truncated_zip.truncate(truncated_zip.len() - 22);
    assert!(refusal(&truncated_zip).contains("end-of-directory"));
}

#[test]
fn a_package_with_many_per_part_relationships_answers_false() {
    // A deck or a workbook carries one relationship part per slide or sheet.
    // Those are not package metadata, so their count cannot make this lane
    // refuse a legitimate file.
    let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
    for index in 0..100 {
        parts.push((
            format!("ppt/slides/_rels/slide{index}.xml.rels"),
            rels_with(&[
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout",
            ]),
        ));
    }
    let mut refs: Vec<(&str, &[u8])> = vec![("[Content_Types].xml", DOCX_CONTENT_TYPES)];
    refs.extend(
        parts
            .iter()
            .map(|(name, body)| (name.as_str(), body.as_slice())),
    );
    assert!(!has_macros(&zip_of(&refs)).unwrap());
}

#[test]
fn a_container_with_too_many_package_metadata_entries_is_refused() {
    // Duplicate content-type entries past the scan's reach: the package may be
    // shaped to hide its evidence, so the answer is a refusal, decided from
    // the central directory without inflating every duplicate first.
    let duplicates: Vec<(&str, &[u8])> = (0..80)
        .map(|_| ("[Content_Types].xml", DOCX_CONTENT_TYPES))
        .collect();
    let package = zip_of(&duplicates);
    let message = refusal(&package);
    assert!(message.contains("package metadata parts"), "{message}");
}

#[test]
fn duplicate_metadata_parts_exceeding_cumulative_byte_budget_are_refused() {
    // Three deflated [Content_Types].xml entries of ~1.6 MiB each: every
    // individual part sits under the 2 MiB per-part cap and 3 sits well under
    // the 64-part count limit, yet their cumulative inflated size exceeds the
    // 4 MiB cumulative metadata budget and must fail closed.
    let mut xml = String::from(
        "<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">",
    );
    let unit = "<Extra a=\"1\" b=\"2\"/>";
    let repeats = (1_600_000 / unit.len()) + 1;
    xml.reserve(repeats * unit.len() + 16);
    for _ in 0..repeats {
        xml.push_str(unit);
    }
    xml.push_str("</Types>");
    let xml_bytes = xml.as_bytes();
    assert!(xml_bytes.len() < 2 * 1024 * 1024);
    assert!(xml_bytes.len() * 3 > 4 * 1024 * 1024);

    let package = zip_container(&[
        ("[Content_Types].xml", 8, xml_bytes, None),
        ("[Content_Types].xml", 8, xml_bytes, None),
        ("[Content_Types].xml", 8, xml_bytes, None),
    ]);
    let message = refusal(&package);
    assert!(message.contains("cumulative bound"), "{message}");
}

#[test]
fn a_prefixed_zip_package_is_inspected_for_macros() {
    let prefix = vec![b'P'; 512];

    // A prefixed macro-bearing package must answer true on both lanes.
    let macro_pkg = docx_with(&[("word/vbaProject.bin", b"project")]);
    let prefixed_macro = [prefix.as_slice(), &macro_pkg].concat();
    assert!(has_macros(&prefixed_macro).unwrap());
    let len = prefixed_macro.len() as u64;
    assert!(has_macros_reader(&mut std::io::Cursor::new(prefixed_macro), len).unwrap());

    // A prefixed package whose evidence lives in [Content_Types].xml exercises
    // local-header rebasing across the prefix.
    let ct_macro = zip_of(&[
        (
            "[Content_Types].xml",
            &content_types_with(&[(
                "/word/vbaProject.bin",
                "application/vnd.ms-office.vbaProject",
            )]),
        ),
        ("word/document.xml", b"<w:document/>"),
    ]);
    let prefixed_ct_macro = [prefix.as_slice(), &ct_macro].concat();
    assert!(has_macros(&prefixed_ct_macro).unwrap());

    // A prefixed clean package must still answer false on both lanes.
    let clean_pkg = docx_with(&[]);
    let prefixed_clean = [prefix.as_slice(), &clean_pkg].concat();
    assert!(!has_macros(&prefixed_clean).unwrap());
    let len = prefixed_clean.len() as u64;
    assert!(!has_macros_reader(&mut std::io::Cursor::new(prefixed_clean), len).unwrap());

    // A prefixed package with damaged metadata fails closed.
    let damaged = zip_of(&[("[Content_Types].xml", b"<Types><Override")]);
    let prefixed_damaged = [prefix.as_slice(), &damaged].concat();
    assert!(has_macros(&prefixed_damaged).is_err());

    // Plain non-ZIP bytes that happen to contain a stray EOCD signature with
    // no valid central directory still answer false.
    let mut stray = vec![b'x'; 64];
    stray.extend_from_slice(&ZIP_EOCD_SIG);
    stray.extend_from_slice(&[0u8; 4]);
    assert!(!has_macros(&stray).unwrap());
}

#[test]
fn macro_enabled_document_content_types_alone_are_not_evidence() {
    // An empty .docm/.xlsm/.pptm: the package may carry macros, this one
    // does not.
    for content_types in [
        DOCX_MACRO_CONTENT_TYPES,
        XLSX_MACRO_CONTENT_TYPES,
        PPTX_MACRO_CONTENT_TYPES,
    ] {
        let package = zip_of(&[("[Content_Types].xml", content_types)]);
        assert!(!has_macros(&package).unwrap());
    }
}

// --- OOXML: refusals --------------------------------------------------------

#[test]
fn a_document_type_declaration_is_refused_not_skipped() {
    let xml = b"<?xml version=\"1.0\"?><!DOCTYPE Types [<!ENTITY vba \"application/vnd.ms-office.vbaProject\">]><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/a\" ContentType=\"&vba;\"/></Types>";
    let package = zip_of(&[("[Content_Types].xml", xml)]);
    assert!(refusal(&package).contains("document type definition"));
}

#[test]
fn an_entity_only_a_dtd_could_resolve_is_refused() {
    // In element text the reference reaches the scan as a general entity
    // reference, which only a DTD could resolve.
    let xml = b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">&vbaProject;</Types>";
    let package = zip_of(&[("[Content_Types].xml", xml)]);
    assert!(refusal(&package).contains("only a DTD could resolve"));
    // In an attribute value the same reference fails to unescape, which is
    // the same refusal by another route.
    let attribute = b"<?xml version=\"1.0\"?><Types><Override PartName=\"/a\" ContentType=\"&vbaProject;\"/></Types>";
    let package = zip_of(&[("[Content_Types].xml", attribute)]);
    assert!(has_macros(&package).is_err());
}

#[test]
fn an_invalid_character_reference_is_refused() {
    for reference in ["&#;", "&#xZZ;", "&#x110000;", "&#xFFFE;", "&#xFFFF;"] {
        let xml = format!("<Types>{reference}</Types>");
        let package = zip_of(&[("[Content_Types].xml", xml.as_bytes())]);
        let message = refusal(&package);
        assert!(
            message.contains("invalid character reference"),
            "{reference} should report an invalid character reference, not a DTD entity: {message}"
        );
        assert!(
            !message.contains("only a DTD could resolve"),
            "{reference} was misreported as a DTD entity: {message}"
        );
    }
}

#[test]
fn a_malformed_content_types_part_is_refused() {
    let package = zip_of(&[("[Content_Types].xml", b"<Types><Override></Types>")]);
    assert!(refusal(&package).contains("did not parse"));
}

#[test]
fn an_unclosed_content_types_element_is_refused() {
    let package = zip_of(&[(
        "[Content_Types].xml",
        b"<Types><Override PartName=\"/word/document.xml\" ContentType=\"application/xml\">",
    )]);
    assert!(has_macros(&package).is_err());
}

#[test]
fn a_content_types_part_must_have_one_document_root() {
    for xml in [
        b"".as_slice(),
        b"<Types/><Types/>",
        b"<Types/>not-xml",
        b"<![CDATA[not-xml]]><Types/>",
    ] {
        let package = zip_of(&[("[Content_Types].xml", xml)]);
        assert!(
            has_macros(&package).is_err(),
            "{}",
            String::from_utf8_lossy(xml)
        );
    }
}

#[test]
fn malformed_deflated_metadata_is_a_value_refusal() {
    match has_macros(&invalid_deflated_metadata()) {
        Err(DocumentError::Convert(_)) => {}
        other => panic!("malformed deflate surfaced as {other:?}"),
    }
}

#[test]
fn an_encrypted_metadata_part_is_refused() {
    let package = zip_of_with_flags(&[(
        "[Content_Types].xml",
        DOCX_CONTENT_TYPES,
        1, // bit 0: the part is encrypted
    )]);
    assert!(refusal(&package).contains("is encrypted"));
}

#[test]
fn a_truncated_package_is_refused() {
    let mut package = docx_with(&[]);
    package.truncate(package.len() - 22); // drop the end-of-directory record
    assert!(refusal(&package).contains("end-of-directory"));
}

#[test]
fn a_package_shorter_than_its_directory_is_refused() {
    // A part whose local header names more bytes than the container holds.
    let mut package = docx_with(&[]);
    let len = package.len();
    package.truncate(len / 2);
    assert!(has_macros(&package).is_err());
}

#[test]
fn non_office_bytes_answer_false() {
    assert!(!has_macros(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n").unwrap());
    assert!(!has_macros(b"<!DOCTYPE html><html></html>").unwrap());
    assert!(!has_macros(b"").unwrap());
}

// --- OOXML: positive evidence short-circuits -------------------------------

#[test]
fn positive_evidence_wins_over_a_damaged_metadata_part() {
    let package = zip_of(&[
        ("[Content_Types].xml", b"<Types><Override"),
        ("word/vbaProject.bin", b"project"),
    ]);
    assert!(has_macros(&package).unwrap());
}

#[test]
fn positive_evidence_wins_over_an_encrypted_metadata_part() {
    let package = zip_of_with_flags(&[
        ("[Content_Types].xml", DOCX_CONTENT_TYPES, 1),
        ("word/vbaProject.bin", b"project", 0),
    ]);
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_duplicate_content_types_entry_cannot_hide_macro_evidence() {
    // Two entries with one name: a reader that keeps the first sees a clean
    // package, one that keeps the last sees the macro part. The walk reads
    // every entry and unions the evidence.
    let macro_types = content_types_with(&[(
        "/word/vbaProject.bin",
        "application/vnd.ms-office.vbaProject",
    )]);
    for order in [
        [DOCX_CONTENT_TYPES.to_vec(), macro_types.clone()],
        [macro_types.clone(), DOCX_CONTENT_TYPES.to_vec()],
    ] {
        let package = zip_of(&[
            ("[Content_Types].xml", &order[0]),
            ("[Content_Types].xml", &order[1]),
        ]);
        assert!(has_macros(&package).unwrap());
    }
}

#[test]
fn a_duplicate_metadata_entry_that_cannot_be_inspected_is_refused() {
    let package = zip_of(&[
        ("[Content_Types].xml", DOCX_CONTENT_TYPES),
        (
            "[Content_Types].xml",
            b"<?xml version=\"1.0\"?><!DOCTYPE Types><Types/>",
        ),
    ]);
    assert!(refusal(&package).contains("document type definition"));
}

// --- OLE2: root evidence ----------------------------------------------------

#[test]
fn a_root_macro_storage_answers_true() {
    for storage in ["Macros", "_VBA_PROJECT_CUR", "_VBA_PROJECT", "macros"] {
        let package = cfb_container(vec![(
            storage,
            CfbNode::Storage(vec![(
                "VBA",
                CfbNode::Storage(vec![("dir", CfbNode::Stream(vec![0u8; 16]))]),
            )]),
        )]);
        assert!(has_macros(&package).unwrap(), "{storage} names a project");
    }
}

#[test]
fn a_corroborated_project_shape_answers_true() {
    for tree in [
        vec![
            ("PROJECT", CfbNode::Stream(vec![0u8; 32])),
            (
                "VBA",
                CfbNode::Storage(vec![
                    ("_VBA_PROJECT", CfbNode::Stream(vec![0u8; 16])),
                    ("dir", CfbNode::Stream(vec![0u8; 16])),
                ]),
            ),
        ],
        vec![(
            "Custom",
            CfbNode::Storage(vec![
                ("PROJECT", CfbNode::Stream(vec![0u8; 32])),
                (
                    "VBA",
                    CfbNode::Storage(vec![
                        ("_VBA_PROJECT", CfbNode::Stream(vec![0u8; 16])),
                        ("dir", CfbNode::Stream(vec![0u8; 16])),
                    ]),
                ),
            ]),
        )],
        vec![(
            "Outer",
            CfbNode::Storage(vec![(
                "Inner",
                CfbNode::Storage(vec![
                    ("PROJECT", CfbNode::Stream(vec![0u8; 32])),
                    (
                        "VBA",
                        CfbNode::Storage(vec![
                            ("_VBA_PROJECT", CfbNode::Stream(vec![0u8; 16])),
                            ("dir", CfbNode::Stream(vec![0u8; 16])),
                        ]),
                    ),
                ]),
            )]),
        )],
    ] {
        let package = cfb_container(tree);
        assert!(has_macros(&package).unwrap());
    }
}

#[test]
fn an_incomplete_project_shape_is_not_evidence() {
    let package = cfb_container(vec![
        ("PROJECT", CfbNode::Stream(vec![0u8; 32])),
        (
            "VBA",
            CfbNode::Storage(vec![("dir", CfbNode::Stream(vec![0u8; 16]))]),
        ),
    ]);
    assert!(!has_macros(&package).unwrap());
}

#[test]
fn a_generic_compound_file_answers_false() {
    let package = cfb_container(vec![("Data", CfbNode::Stream(vec![7u8; 64]))]);
    assert!(!has_macros(&package).unwrap());
}

#[test]
fn macro_evidence_in_any_office_stream_answers_true() {
    let package = cfb_container(vec![
        ("WordDocument", CfbNode::Stream(word_fib(0x0101, 0, 0))),
        (
            "Workbook",
            CfbNode::Stream(biff_globals(&[biff_record(0x00D3, &[])], &[])),
        ),
    ]);
    assert!(has_macros(&package).unwrap());
}

#[test]
fn an_encrypted_package_without_evidence_is_refused() {
    let package = cfb_container(vec![
        ("EncryptionInfo", CfbNode::Stream(vec![4u8, 0, 4, 0])),
        ("EncryptedPackage", CfbNode::Stream(vec![9u8; 4096])),
    ]);
    assert!(refusal(&package).contains("encrypted OOXML package"));

    // A clean stream beside the encrypted package cannot make it inspectable.
    let mixed = cfb_container(vec![
        ("WordDocument", CfbNode::Stream(word_fib(0x0101, 0, 0))),
        ("EncryptedPackage", CfbNode::Stream(vec![9u8; 4096])),
    ]);
    assert!(refusal(&mixed).contains("encrypted OOXML package"));
}

// --- OLE2: Word -------------------------------------------------------------

/// A Word FIB: the fixed 32-byte FibBase, the counted field groups, and the
/// `ccpMcr` slot at `0x58` (the Word 6.0/95 macro-text count; reserved from
/// Word 97 on).
fn word_fib(n_fib: u16, flags: u16, ccp_mcr: u32) -> Vec<u8> {
    let mut fib = vec![0u8; 0x5C];
    fib[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
    fib[2..4].copy_from_slice(&n_fib.to_le_bytes());
    fib[0x0A..0x0C].copy_from_slice(&flags.to_le_bytes());
    fib[0x58..0x5C].copy_from_slice(&ccp_mcr.to_le_bytes());
    fib
}

fn word_container(fib: Vec<u8>) -> Vec<u8> {
    cfb_container(vec![("WordDocument", CfbNode::Stream(fib))])
}

#[test]
fn a_word95_macro_text_count_answers_true() {
    let package = word_container(word_fib(0x0065, 0, 17));
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_word97_fib_ignores_the_macro_text_slot() {
    // From Word 97 on the slot at 0x58 is reserved: a value there is not a
    // macro-text count, and treating it as one reported every document as
    // macro-bearing.
    let package = word_container(word_fib(0x0101, 0, 17));
    assert!(!has_macros(&package).unwrap());
}

#[test]
fn an_encrypted_word_document_is_refused() {
    let package = word_container(word_fib(0x0065, 0x0100, 0));
    assert!(refusal(&package).contains("encrypted"));
}

#[test]
fn an_encrypted_word_document_with_a_macro_storage_answers_true() {
    let fib = word_fib(0x0065, 0x0100, 0);
    let package = cfb_container(vec![
        ("WordDocument", CfbNode::Stream(fib)),
        ("Macros", CfbNode::Storage(vec![])),
    ]);
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_truncated_word_fib_is_refused() {
    let package = cfb_container(vec![("WordDocument", CfbNode::Stream(vec![0u8; 8]))]);
    assert!(refusal(&package).contains("FIB"));
}

#[test]
fn a_truncated_word97_fib_is_refused() {
    let package = word_container(word_fib(0x0101, 0, 0)[..12].to_vec());
    assert!(refusal(&package).contains("truncated"));
}

#[test]
fn a_word_stream_without_the_fib_signature_is_refused() {
    let package = word_container(vec![0u8; 0x5C]);
    assert!(refusal(&package).contains("signature"));
}

// --- OLE2: Excel ------------------------------------------------------------

/// One BIFF record: its id, its body length, and the body.
fn biff_record(record_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = record_type.to_le_bytes().to_vec();
    out.extend((body.len() as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// A BIFF8 begin-of-file record for the given substream type.
fn biff_bof(substream: u16) -> Vec<u8> {
    let mut body = 0x0600u16.to_le_bytes().to_vec();
    body.extend(substream.to_le_bytes());
    body.extend([0u8; 12]);
    biff_record(0x0809, &body)
}

/// A `BoundSheet8` record whose sheet type byte is `dt`.
fn biff_boundsheet(dt: u8) -> Vec<u8> {
    let mut body = vec![0u8; 4]; // lbPlyPos
    body.push(0); // hsState
    body.push(dt);
    body.extend([3u8, 0, b'O', b'n', b'e']);
    biff_record(0x0085, &body)
}

/// A workbook globals substream: the begin-of-file record, the given records,
/// the end-of-file record, then whatever follows it in the stream.
fn biff_globals(records: &[Vec<u8>], after_eof: &[u8]) -> Vec<u8> {
    let mut out = biff_bof(0x0005);
    for record in records {
        out.extend_from_slice(record);
    }
    out.extend(biff_record(0x000A, &[]));
    out.extend_from_slice(after_eof);
    out
}

fn workbook_container(stream: Vec<u8>) -> Vec<u8> {
    cfb_container(vec![("Workbook", CfbNode::Stream(stream))])
}

#[test]
fn a_macro_sheet_declaration_answers_true() {
    let package = workbook_container(biff_globals(&[biff_boundsheet(0x01)], &[]));
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_vba_module_declaration_answers_true() {
    let package = workbook_container(biff_globals(&[biff_boundsheet(0x06)], &[]));
    assert!(has_macros(&package).unwrap());
}

#[test]
fn an_obproj_record_answers_true() {
    let package = workbook_container(biff_globals(&[biff_record(0x00D3, &[])], &[]));
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_clean_workbook_answers_false() {
    let package = workbook_container(biff_globals(
        &[biff_boundsheet(0x00), biff_record(0x01BD, &[])],
        &[],
    ));
    assert!(!has_macros(&package).unwrap());
}

#[test]
fn a_truncated_boundsheet_record_is_refused() {
    let package = workbook_container(biff_globals(&[biff_record(0x0085, &[0u8; 5])], &[]));
    assert!(refusal(&package).contains("BoundSheet8"));
}

#[test]
fn a_workbook_past_the_globals_byte_cap_is_refused() {
    // Seeking past bodies keeps memory flat, but it does not remove the
    // format walk's 8 MiB offset bound.
    let chunk = vec![b'x'; 8 * 1024];
    let mut records = vec![biff_boundsheet(0x00)];
    for _ in 0..1_500 {
        records.push(biff_record(0x00FC, &chunk)); // SST
    }
    let package = workbook_container(biff_globals(&records, &[]));
    assert!(package.len() > 8 * 1024 * 1024);
    assert!(refusal(&package).contains("8 MiB"));
}

#[test]
fn a_workbook_with_no_globals_end_record_is_refused() {
    let mut stream = biff_bof(0x0005);
    stream.extend(biff_boundsheet(0x00));
    let package = workbook_container(stream);
    assert!(refusal(&package).contains("end-of-file"));
}

#[test]
fn a_stream_that_does_not_open_on_workbook_globals_is_refused() {
    let mut stream = biff_bof(0x0010); // a worksheet substream
    stream.extend(biff_record(0x000A, &[]));
    let package = workbook_container(stream);
    assert!(refusal(&package).contains("globals"));
}

#[test]
fn a_stream_that_opens_on_a_macro_substream_answers_true() {
    let mut stream = biff_bof(0x0040); // an Excel 4.0 macro sheet substream
    stream.extend(biff_record(0x000A, &[]));
    assert!(has_macros(&workbook_container(stream)).unwrap());
}

#[test]
fn an_encrypted_workbook_without_a_project_record_is_refused() {
    let package = workbook_container(biff_globals(
        &[biff_record(0x002F, &[0x12, 0x34, 0x56, 0x78])],
        &[],
    ));
    assert!(refusal(&package).contains("encrypted"));
}

#[test]
fn an_encrypted_workbook_that_declares_a_project_answers_true() {
    let package = workbook_container(biff_globals(
        &[
            biff_record(0x002F, &[0x12, 0x34, 0x56, 0x78]),
            biff_record(0x00D3, &[]),
        ],
        &[],
    ));
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_ciphertext_sheet_type_after_filepass_is_not_read_as_a_macro() {
    // [MS-XLS] 2.2.10: from FilePass on, only record headers (and one
    // BoundSheet8 field) are in the clear. Ciphertext that happens to place
    // a macro-sheet type byte at BoundSheet8.dt must not answer true.
    for dt in [0x01u8, 0x06] {
        let package = workbook_container(biff_globals(
            &[
                biff_record(0x002F, &[0x12, 0x34, 0x56, 0x78]),
                biff_boundsheet(dt),
            ],
            &[],
        ));
        assert!(has_macros(&package).is_err(), "dt {dt:#04x} is ciphertext");
    }
}

#[test]
fn a_large_workbook_is_inspected_without_reading_its_sheets() {
    // 4 MiB of sheet data after the globals end record: the walk stops at
    // that record, so the pass must not read the sheets.
    let mut sheet = biff_bof(0x0010);
    let blob = vec![b'x'; 4 * 1024 * 1024];
    for chunk in blob.chunks(u16::MAX as usize) {
        sheet.extend(biff_record(0x003C, chunk));
    }
    sheet.extend(biff_record(0x000A, &[]));
    let stream = biff_globals(&[biff_boundsheet(0x00)], &sheet);
    let mut reader = CountingReader::new(workbook_container(stream));
    let len = reader.len();
    assert!(!has_macros_reader(&mut reader, len).unwrap());
    assert!(
        reader.bytes_read() < 64 * 1024,
        "read {} of {len} bytes",
        reader.bytes_read()
    );
}

// --- OLE2: PowerPoint -------------------------------------------------------

/// One PowerPoint record: the version/instance word, the record id, and the
/// body. A version word whose low nibble is `0xF` marks a container.
fn ppt_record(record_type: u16, version_word: u16, body: &[u8]) -> Vec<u8> {
    let mut out = version_word.to_le_bytes().to_vec();
    out.extend(record_type.to_le_bytes());
    out.extend((body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn ppt_atom(record_type: u16, body: &[u8]) -> Vec<u8> {
    ppt_record(record_type, 0, body)
}

fn ppt_container(record_type: u16, children: &[u8]) -> Vec<u8> {
    ppt_record(record_type, 0x000F, children)
}

/// A `VBAInfoContainer` holding one `VBAInfoAtom`.
fn ppt_vba_info(persist_id_ref: u32, has_macros: u32) -> Vec<u8> {
    let mut atom = persist_id_ref.to_le_bytes().to_vec();
    atom.extend(has_macros.to_le_bytes());
    atom.extend(2u32.to_le_bytes());
    ppt_container(0x03FF, &ppt_atom(0x0400, &atom))
}

/// A deck whose current `DocumentContainer` sits at offset zero and carries
/// `current` as its children, followed by the persist directory (persist id 1
/// names that container) and the user edit that names them both.
fn ppt_document(current: &[u8]) -> Vec<u8> {
    let mut stream = ppt_container(0x03E8, current);
    let mut directory = Vec::new();
    directory.extend((1u32 | (1 << 20)).to_le_bytes()); // persist id 1, one entry
    directory.extend(0u32.to_le_bytes()); // the DocumentContainer at offset 0
    let directory_offset = stream.len() as u32;
    stream.extend(ppt_atom(0x1772, &directory));
    let mut edit = Vec::new();
    edit.extend(0u32.to_le_bytes()); // lastSlideIdRef
    edit.extend(0u32.to_le_bytes()); // version fields
    edit.extend(0u32.to_le_bytes()); // offsetLastEdit
    edit.extend(directory_offset.to_le_bytes());
    edit.extend(1u32.to_le_bytes()); // docPersistIdRef
    edit.extend(0u32.to_le_bytes()); // persistIdSeed
    edit.extend(0u32.to_le_bytes()); // lastView + unused
    stream.extend(ppt_atom(0x0FF5, &edit));
    stream
}

/// The `Current User` stream naming the edit offset.
fn ppt_current_user(edit_offset: u32) -> Vec<u8> {
    let mut atom = Vec::new();
    atom.extend(20u32.to_le_bytes()); // the atom's own size
    atom.extend(0xE391_C05Fu32.to_le_bytes()); // headerToken: unencrypted
    atom.extend(edit_offset.to_le_bytes());
    atom.extend(0u16.to_le_bytes()); // lenUserName
    atom.extend(0u16.to_le_bytes()); // docFileVersion
    atom.push(0); // majorVersion
    atom.push(0); // minorVersion
    atom.extend(0u16.to_le_bytes());
    ppt_atom(0x0FF6, &atom)
}

/// A presentation container around one `PowerPoint Document` stream and the
/// `Current User` stream that names its current edit.
fn ppt_container_file(document: Vec<u8>) -> Vec<u8> {
    // The edit offset is the last user edit record in the stream; the fixture
    // builder appends it last, so its offset is the stream length minus its
    // own 36 bytes (8 header + 28 body).
    let edit_offset = (document.len() - 36) as u32;
    cfb_container(vec![
        ("PowerPoint Document", CfbNode::Stream(document)),
        (
            "Current User",
            CfbNode::Stream(ppt_current_user(edit_offset)),
        ),
    ])
}

#[test]
fn a_vba_info_atom_with_the_macro_flag_answers_true() {
    let package = ppt_container_file(ppt_document(&ppt_vba_info(5, 1)));
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_vba_info_atom_without_the_macro_flag_answers_false() {
    let package = ppt_container_file(ppt_document(&ppt_vba_info(5, 0)));
    assert!(!has_macros(&package).unwrap());
}

#[test]
fn a_clean_vba_info_atom_does_not_mask_a_later_positive_atom() {
    let mut children = ppt_vba_info(5, 0);
    children.extend(ppt_vba_info(6, 1));
    let package = ppt_container_file(ppt_document(&children));
    assert!(has_macros(&package).unwrap());
}

#[test]
fn a_vba_atom_beyond_the_current_document_extent_is_refused() {
    let mut atom = 5u32.to_le_bytes().to_vec();
    atom.extend(1u32.to_le_bytes());
    atom.extend(2u32.to_le_bytes());
    let children = ppt_atom(0x0400, &atom);
    for declared_len in [1u32, 8] {
        let mut document = ppt_document(&children);
        document[4..8].copy_from_slice(&declared_len.to_le_bytes());
        let package = ppt_container_file(document);
        assert!(
            has_macros(&package).is_err(),
            "a {declared_len}-byte DocumentContainer cannot contain the VBA atom"
        );
    }
}

#[test]
fn a_large_document_container_is_walked_without_materializing_it() {
    // 5 MiB of slide-list payload ahead of the VBA info: the walk steps over
    // each record's header and reads only the atom it is looking for, so a
    // deck whose current DocumentContainer is large is neither refused nor
    // read whole.
    let filler = vec![b'x'; 5 * 1024 * 1024];
    let mut children = ppt_atom(0x03F8, &filler);
    children.extend(ppt_vba_info(5, 1));
    let package = ppt_container_file(ppt_document(&children));
    let total = package.len();
    let mut reader = CountingReader::new(package);
    let len = reader.len();
    assert!(has_macros_reader(&mut reader, len).unwrap());
    assert!(
        reader.bytes_read() < 1024 * 1024,
        "read {} of {total} bytes",
        reader.bytes_read()
    );
}

#[test]
fn a_stale_deleted_document_does_not_answer_true() {
    // The current edit's persist directory names a clean DocumentContainer;
    // an older container still in the stream carries the deleted project.
    let stale = ppt_vba_info(5, 1);
    let current = ppt_atom(0x03F8, &[]); // SlideListWithText, no VBA info
    let mut document = ppt_container(0x03E8, &stale);
    let current_offset = document.len() as u32;
    document.extend(ppt_container(0x03E8, &current));
    let mut directory = Vec::new();
    directory.extend((1u32 | (1 << 20)).to_le_bytes());
    directory.extend(current_offset.to_le_bytes());
    let directory_offset = document.len() as u32;
    document.extend(ppt_atom(0x1772, &directory));
    let edit_offset = document.len() as u32;
    let mut edit = Vec::new();
    edit.extend(0u32.to_le_bytes());
    edit.extend(0u32.to_le_bytes());
    edit.extend(0u32.to_le_bytes());
    edit.extend(directory_offset.to_le_bytes());
    edit.extend(1u32.to_le_bytes());
    edit.extend(0u32.to_le_bytes());
    edit.extend(0u32.to_le_bytes());
    document.extend(ppt_atom(0x0FF5, &edit));
    let package = cfb_container(vec![
        ("PowerPoint Document", CfbNode::Stream(document)),
        (
            "Current User",
            CfbNode::Stream(ppt_current_user(edit_offset)),
        ),
    ]);
    assert!(!has_macros(&package).unwrap());
}

#[test]
fn a_truncated_persist_directory_entry_is_refused() {
    let mut document = ppt_document(&[]);
    let directory_offset = 8;
    document[directory_offset + 4..directory_offset + 8].copy_from_slice(&9u32.to_le_bytes());
    document.insert(directory_offset + 16, 0);
    let package = ppt_container_file(document);
    assert!(refusal(&package).contains("persist directory entry is truncated"));
}

#[test]
fn an_encrypted_presentation_is_refused() {
    let mut current_user = ppt_current_user(0);
    // headerToken at stream offset 12: the encrypted spelling.
    current_user[12..16].copy_from_slice(&0xF3D1_C4DFu32.to_le_bytes());
    let package = cfb_container(vec![
        ("PowerPoint Document", CfbNode::Stream(ppt_document(&[]))),
        ("Current User", CfbNode::Stream(current_user)),
    ]);
    assert!(refusal(&package).contains("encrypted"));
}

#[test]
fn a_presentation_without_a_current_user_stream_is_refused() {
    let package = cfb_container(vec![(
        "PowerPoint Document",
        CfbNode::Stream(ppt_document(&[])),
    )]);
    assert!(refusal(&package).contains("Current User"));
}

#[test]
fn an_edit_chain_longer_than_the_walk_follows_is_refused() {
    // 4,096 edits is the cap. One more is a refusal, never a silent answer
    // from whatever prefix of the chain resolved.
    let mut document = ppt_container(0x03E8, &ppt_atom(0x03F8, &[]));
    let mut directory_body = Vec::new();
    directory_body.extend((1u32 | (1 << 20)).to_le_bytes());
    directory_body.extend(0u32.to_le_bytes()); // the DocumentContainer at 0
    let directory_offset = document.len() as u32;
    document.extend(ppt_atom(0x1772, &directory_body));
    let mut previous_edit = 0u32;
    for _ in 0..4_097 {
        let mut edit = Vec::new();
        edit.extend(0u32.to_le_bytes()); // lastSlideIdRef
        edit.extend(0u32.to_le_bytes()); // version fields
        edit.extend(previous_edit.to_le_bytes());
        edit.extend(directory_offset.to_le_bytes());
        edit.extend(1u32.to_le_bytes()); // docPersistIdRef
        edit.extend(0u32.to_le_bytes()); // persistIdSeed
        edit.extend(0u32.to_le_bytes()); // lastView + unused
        previous_edit = document.len() as u32;
        document.extend(ppt_atom(0x0FF5, &edit));
    }
    let package = cfb_container(vec![
        ("PowerPoint Document", CfbNode::Stream(document)),
        (
            "Current User",
            CfbNode::Stream(ppt_current_user(previous_edit)),
        ),
    ]);
    assert!(refusal(&package).contains("longer than the 4096 edits"));
}

// --- The seekable reader's bounds ------------------------------------------

#[test]
fn macro_reader_preserves_ole_io_errors() {
    let mut reader = FailingSeekReader::new(LEGACY_DOC.to_vec(), 1);
    let len = reader.len();
    match has_macros_reader(&mut reader, len) {
        Err(DocumentError::Io(err)) => assert_eq!(err.to_string(), "injected seek failure"),
        other => panic!("an OLE read failure surfaced as {other:?}"),
    }
}

#[test]
fn macro_reader_preserves_zip_part_io_errors() {
    let mut reader = FailingSeekReader::new(write_docx_bytes(), 2);
    let len = reader.len();
    match has_macros_reader(&mut reader, len) {
        Err(DocumentError::Io(err)) => assert_eq!(err.to_string(), "injected seek failure"),
        other => panic!("a ZIP metadata read failure surfaced as {other:?}"),
    }
}

#[test]
fn a_large_package_is_inspected_without_reading_its_payload() {
    let payload = vec![0u8; 8 * 1024 * 1024];
    let package = docx_with(&[("word/media/image1.png", &payload)]);
    let total = package.len();
    let mut reader = CountingReader::new(package);
    let len = reader.len();
    assert!(!has_macros_reader(&mut reader, len).unwrap());
    // The pass reads the 1 MiB tail window plus the metadata parts it seeks
    // to, never the payload.
    assert!(
        reader.bytes_read() < 2 * 1024 * 1024,
        "read {} of {total} bytes",
        reader.bytes_read()
    );
}

#[test]
fn a_tail_decoy_eocd_cannot_hide_a_macro_bearing_central_directory() {
    let (package, _cd_start) = zip_with_tail_decoy_eocd(true);
    assert!(has_macros(&package).unwrap());
    let len = package.len() as u64;
    let mut reader = std::io::Cursor::new(package);
    assert!(has_macros_reader(&mut reader, len).unwrap());
}

#[test]
fn an_eocd_comment_decoy_cannot_hide_a_macro_bearing_package() {
    // Both a >1 MiB central directory inside the 17 MiB cap and a >17 MiB file
    // whose comment decoy points at offset 0 must still find the real macros.
    let mid = zip_with_eocd_comment_decoy(0, 4_500, true, 100, 100, 0);
    assert!(has_macros(&mid).unwrap());
    let big = zip_with_eocd_comment_decoy(18 * 1024 * 1024, 0, true, 100, 100, 0);
    assert!(has_macros(&big).unwrap());
}

#[test]
fn an_over_cap_central_directory_with_a_clean_tail_decoy_fails_closed() {
    // A real central directory past the 17 MiB seek cap must fail closed even
    // when a clean decoy EOCD sits inside the 1 MiB tail window.
    let mut package =
        zip_with_exact_region_len(crate::zip_audit::SEEK_DIRECTORY_REGION_CAP + 2048, false);
    let eocd_at = package.len() - 22;
    // Plant a valid 1-entry clean EOCD right before the real EOCD, pointing at
    // the last filler central-directory record inside the tail window.
    let last_cd = package[..eocd_at]
        .windows(4)
        .rposition(|window| window == ZIP_CENTRAL_SIG)
        .expect("package carries central-directory records");
    let decoy_at = eocd_at - 22;
    let mut decoy = Vec::with_capacity(22);
    decoy.extend_from_slice(&ZIP_EOCD_SIG);
    decoy.extend_from_slice(&0u16.to_le_bytes());
    decoy.extend_from_slice(&0u16.to_le_bytes());
    decoy.extend_from_slice(&1u16.to_le_bytes());
    decoy.extend_from_slice(&1u16.to_le_bytes());
    decoy.extend_from_slice(&0u32.to_le_bytes());
    decoy.extend_from_slice(&(last_cd as u32).to_le_bytes());
    decoy.extend_from_slice(&0u16.to_le_bytes());
    package[decoy_at..eocd_at].copy_from_slice(&decoy);
    match has_macros(&package) {
        Err(DocumentError::Convert(msg)) => assert!(msg.contains("17 MiB"), "{msg}"),
        other => panic!("over-cap directory with tail decoy surfaced as {other:?}"),
    }
}

#[test]
fn seek_directory_region_cap_boundary_is_exact() {
    let at_cap = zip_with_exact_region_len(crate::zip_audit::SEEK_DIRECTORY_REGION_CAP, false);
    assert!(!has_macros(&at_cap).unwrap());
    let at_cap_macro = zip_with_exact_region_len(crate::zip_audit::SEEK_DIRECTORY_REGION_CAP, true);
    assert!(has_macros(&at_cap_macro).unwrap());
    let over_cap =
        zip_with_exact_region_len(crate::zip_audit::SEEK_DIRECTORY_REGION_CAP + 1, false);
    match has_macros(&over_cap) {
        Err(DocumentError::Convert(msg)) => assert!(msg.contains("17 MiB"), "{msg}"),
        other => panic!("1 byte past SEEK_DIRECTORY_REGION_CAP surfaced as {other:?}"),
    }
}

#[test]
fn a_truncated_stored_metadata_part_is_refused() {
    let mut package = zip_of(&[("[Content_Types].xml", DOCX_CONTENT_TYPES)]);
    // Inflate the stored part's declared compressed size in the central
    // directory past EOF so the stored read comes up short.
    let cd = package
        .windows(4)
        .position(|window| window == ZIP_CENTRAL_SIG)
        .expect("central record");
    let inflated_len = (package.len() as u32) + 512;
    package[cd + 20..cd + 24].copy_from_slice(&inflated_len.to_le_bytes());
    package[cd + 24..cd + 28].copy_from_slice(&inflated_len.to_le_bytes());
    match has_macros(&package) {
        Err(DocumentError::Convert(msg)) => assert!(msg.contains("could not be read"), "{msg}"),
        other => panic!("truncated stored metadata surfaced as {other:?}"),
    }
}

#[test]
fn ppt_out_of_range_offsets_are_value_refusals_not_io_errors() {
    // Attacker-declared offsets past the PowerPoint Document stream length must
    // surface as DocumentError::Convert (ValueError), never DocumentError::Io.
    let build_with_persist_offset =
        |persist_offset: u32, doc_offset: u32, edit_offset_override: Option<u32>| {
            let mut document = ppt_container(0x03E8, &[]);
            let mut directory = Vec::new();
            directory.extend((1u32 | (1 << 20)).to_le_bytes());
            directory.extend(doc_offset.to_le_bytes());
            let dir_at = document.len() as u32;
            document.extend(ppt_atom(0x1772, &directory));
            let mut edit = Vec::new();
            edit.extend(0u32.to_le_bytes());
            edit.extend(0u32.to_le_bytes());
            edit.extend(0u32.to_le_bytes());
            edit.extend(
                if persist_offset == 0 {
                    dir_at
                } else {
                    persist_offset
                }
                .to_le_bytes(),
            );
            edit.extend(1u32.to_le_bytes());
            edit.extend(0u32.to_le_bytes());
            edit.extend(0u32.to_le_bytes());
            let edit_at = document.len() as u32;
            document.extend(ppt_atom(0x0FF5, &edit));
            cfb_container(vec![
                ("PowerPoint Document", CfbNode::Stream(document)),
                (
                    "Current User",
                    CfbNode::Stream(ppt_current_user(edit_offset_override.unwrap_or(edit_at))),
                ),
            ])
        };
    for (label, package) in [
        (
            "persist_at past EOF",
            build_with_persist_offset(0xFFFF_FFF0, 0, None),
        ),
        (
            "document offset past EOF",
            build_with_persist_offset(0, 0xFFFF_FFF0, None),
        ),
        (
            "current_edit past EOF",
            build_with_persist_offset(0, 0, Some(0xFFFF_FFF0)),
        ),
    ] {
        match has_macros(&package) {
            Err(DocumentError::Convert(_)) => {}
            other => panic!("{label} surfaced as {other:?}, expected Convert refusal"),
        }
    }
}

#[test]
fn repeated_ppt_persist_directory_offsets_are_read_once() {
    // 256 distinct UserEditAtoms all naming the same ~1 MiB PersistDirectoryAtom:
    // memoization reads and merges that atom exactly once instead of 256 times.
    let block_entries = 1023u32;
    let mut block = Vec::with_capacity((1 + block_entries as usize) * 4);
    block.extend((2u32 | (block_entries << 20)).to_le_bytes());
    block.resize((1 + block_entries as usize) * 4, 0);
    let mut atom = Vec::with_capacity(1024 * 1024);
    atom.extend((1u32 | (1 << 20)).to_le_bytes());
    atom.extend(0u32.to_le_bytes()); // persist id 1 -> DocumentContainer at 0
    while atom.len() + block.len() <= 1024 * 1024 {
        atom.extend_from_slice(&block);
    }

    let mut document = ppt_container(0x03E8, &[]);
    let directory_offset = document.len() as u32;
    document.extend(ppt_atom(0x1772, &atom));
    let mut previous_edit = 0u32;
    for _ in 0..256 {
        let mut edit = Vec::new();
        edit.extend(0u32.to_le_bytes());
        edit.extend(0u32.to_le_bytes());
        edit.extend(previous_edit.to_le_bytes());
        edit.extend(directory_offset.to_le_bytes());
        edit.extend(1u32.to_le_bytes());
        edit.extend(0u32.to_le_bytes());
        edit.extend(0u32.to_le_bytes());
        previous_edit = document.len() as u32;
        document.extend(ppt_atom(0x0FF5, &edit));
    }
    let package = cfb_container(vec![
        ("PowerPoint Document", CfbNode::Stream(document)),
        (
            "Current User",
            CfbNode::Stream(ppt_current_user(previous_edit)),
        ),
    ]);
    let mut reader = CountingReader::new(package);
    let len = reader.len();
    assert!(!has_macros_reader(&mut reader, len).unwrap());
    // Without memoization, 256 edits x 1 MiB would read >256 MiB.
    assert!(
        reader.bytes_read() < 4 * 1024 * 1024,
        "read {} bytes across 256 edits sharing one 1 MiB persist atom",
        reader.bytes_read()
    );
}

#[test]
fn cumulative_ppt_persist_directory_bytes_past_the_budget_are_refused() {
    // Five distinct ~4 MiB PersistDirectoryAtoms exceed the 16 MiB cumulative
    // budget even though each individual atom is within the 4 MiB per-atom cap.
    let atom_body = vec![0u8; 4 * 1024 * 1024];
    let mut document = ppt_container(0x03E8, &[]);
    let mut dir_offsets = Vec::new();
    for _ in 0..5 {
        dir_offsets.push(document.len() as u32);
        document.extend(ppt_atom(0x1772, &atom_body));
    }
    let mut previous_edit = 0u32;
    for dir_offset in dir_offsets {
        let mut edit = Vec::new();
        edit.extend(0u32.to_le_bytes());
        edit.extend(0u32.to_le_bytes());
        edit.extend(previous_edit.to_le_bytes());
        edit.extend(dir_offset.to_le_bytes());
        edit.extend(1u32.to_le_bytes());
        edit.extend(0u32.to_le_bytes());
        edit.extend(0u32.to_le_bytes());
        previous_edit = document.len() as u32;
        document.extend(ppt_atom(0x0FF5, &edit));
    }
    let package = cfb_container(vec![
        ("PowerPoint Document", CfbNode::Stream(document)),
        (
            "Current User",
            CfbNode::Stream(ppt_current_user(previous_edit)),
        ),
    ]);
    match has_macros(&package) {
        Err(DocumentError::Convert(msg)) => {
            assert!(msg.contains("persist directories exceed"), "{msg}")
        }
        other => panic!("over-budget persist chain surfaced as {other:?}"),
    }
}

#[test]
fn macro_reader_surfaces_short_reads_as_io_errors() {
    /// Serves the first `reads_left` reads faithfully, then behaves like a
    /// file truncated under the scan (returning 0 bytes at EOF while the
    /// caller still holds the opened length).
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

    // Prefix short read (file shrank below opened length).
    let mut short_prefix = std::io::Cursor::new(Vec::new());
    match has_macros_reader(&mut short_prefix, 64) {
        Err(DocumentError::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof),
        other => panic!("short prefix surfaced as {other:?}"),
    }
    // ZIP tail short read (file shrank after fstat).
    let docx = docx_with(&[]);
    let inflated_len = docx.len() as u64 + 4096;
    let mut short_zip = std::io::Cursor::new(docx);
    match has_macros_reader(&mut short_zip, inflated_len) {
        Err(DocumentError::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof),
        other => panic!("short ZIP tail surfaced as {other:?}"),
    }
    // ZIP metadata part local-header short read (file shrank after tail read).
    // Read 1 is the 8-byte prefix, read 2 is the tail window, so read 3 lands
    // on `[Content_Types].xml`'s local header.
    let deflated_docx = zip_container(&[
        ("[Content_Types].xml", 8, DOCX_CONTENT_TYPES, None),
        ("word/document.xml", 8, b"<w:document/>", None),
    ]);
    let len = deflated_docx.len() as u64;
    let mut shrunk_header = ShrinkAfter {
        inner: std::io::Cursor::new(deflated_docx.clone()),
        reads_left: 2,
    };
    match has_macros_reader(&mut shrunk_header, len) {
        Err(DocumentError::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof),
        other => panic!("shrink during metadata header surfaced as {other:?}"),
    }
    // ZIP deflated metadata body short read (header succeeds on read 3, body
    // hits EOF on read 4).
    let mut shrunk_body = ShrinkAfter {
        inner: std::io::Cursor::new(deflated_docx),
        reads_left: 3,
    };
    match has_macros_reader(&mut shrunk_body, len) {
        Err(DocumentError::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof),
        other => panic!("shrink during deflated metadata body surfaced as {other:?}"),
    }
    // Control: a genuinely truncated deflate stream inside an intact file
    // stays a typed Convert refusal, not an environmental Io error.
    let truncated_deflate = {
        use std::io::Write as _;
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(DOCX_CONTENT_TYPES).unwrap();
        let mut compressed = encoder.finish().unwrap();
        compressed.truncate(compressed.len() / 2);
        let mut raw = zip_of(&[("[Content_Types].xml", &compressed)]);
        // Flip method from stored (0) to deflated (8) in both local and central headers.
        raw[8..10].copy_from_slice(&8u16.to_le_bytes());
        let cd = raw
            .windows(4)
            .position(|window| window == ZIP_CENTRAL_SIG)
            .expect("central record");
        raw[cd + 10..cd + 12].copy_from_slice(&8u16.to_le_bytes());
        raw
    };
    match has_macros(&truncated_deflate) {
        Err(DocumentError::Convert(msg)) => assert!(msg.contains("could not be read"), "{msg}"),
        other => panic!("truncated deflate stream surfaced as {other:?}"),
    }
    // OLE container short read (file shrank after fstat).
    let inflated_ole = LEGACY_DOC.len() as u64 + 4096;
    let mut short_ole = std::io::Cursor::new(LEGACY_DOC.to_vec());
    match has_macros_reader(&mut short_ole, inflated_ole) {
        Err(DocumentError::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof),
        other => panic!("short OLE container surfaced as {other:?}"),
    }
}

// --- The legacy corpus: the positive and negative controls ------------------

#[test]
fn the_legacy_corpus_carries_no_macro_evidence() {
    // Real Word 6.0/95, BIFF, and PowerPoint 97 containers: the negative
    // control for every format-specific rule above.
    assert!(!has_macros(LEGACY_DOC).unwrap(), "t.doc");
    assert!(!has_macros(LEGACY_XLS).unwrap(), "book3.xls");
    assert!(!has_macros(LEGACY_PPT).unwrap(), "deck3.ppt");
}

#[test]
fn corrupt_ole_header_uses_lane_neutral_guard_refusal() {
    // Starts with the 8-byte CFB magic, followed by an invalid major version
    // (0x0000) so the pre-open guard rejects it as MsgError::NotMsg. The
    // surfaced refusal must stay lane-neutral rather than claiming an Outlook
    // .msg / MAPI property table failure.
    let mut corrupt = vec![0u8; 512];
    corrupt[..8].copy_from_slice(&crate::zip_audit::OLE_MAGIC);
    let message = refusal(&corrupt);
    assert_eq!(
        message,
        "has_macros: OLE pre-open guard: invalid or truncated OLE/CFB header or sector layout"
    );
    assert!(!message.contains("Outlook"), "{message}");
    assert!(!message.contains("MAPI"), "{message}");
}

#[test]
fn central_only_strong_encryption_and_local_name_mismatch_are_refused_on_both_macro_lanes() {
    // (a) Central-only strong encryption (0x40 in the central record, 0 in the
    // local header): both `has_macros` and `has_macros_reader` must refuse
    // naming the unreadable part instead of reading clear bytes.
    let mut strong_central = docx_with(&[]);
    let cd = strong_central
        .windows(4)
        .position(|window| window == ZIP_CENTRAL_SIG)
        .expect("central record for [Content_Types].xml");
    strong_central[cd + 8..cd + 10].copy_from_slice(&0x0040u16.to_le_bytes());

    // (b) Local/central name disagreement: local header renamed to
    // `[content_Types].xml` while the central directory names `[Content_Types].xml`.
    let mut name_mismatch = docx_with(&[]);
    assert_eq!(&name_mismatch[30..49], b"[Content_Types].xml");
    name_mismatch[31] = b'c';

    for (label, package) in [
        ("central-only strong encryption", strong_central),
        ("local/central name mismatch", name_mismatch),
    ] {
        match has_macros(&package) {
            Err(DocumentError::Convert(msg)) => {
                assert!(
                    msg.contains("[Content_Types].xml"),
                    "{label} (slice): {msg}"
                );
            }
            other => panic!("{label} (slice) surfaced as {other:?}"),
        }
        let len = package.len() as u64;
        match has_macros_reader(&mut std::io::Cursor::new(package), len) {
            Err(DocumentError::Convert(msg)) => {
                assert!(
                    msg.contains("[Content_Types].xml"),
                    "{label} (reader): {msg}"
                );
            }
            other => panic!("{label} (reader) surfaced as {other:?}"),
        }
    }
}

/// Build a valid CFB v3 container whose root storage holds `storage_count`
/// sub-storages (`s00000` .. `sNNNNN`) linked as a right-leaning degenerate
/// sibling spine, each containing a `PROJECT` stream. When `with_trailing_vba`
/// is true, the final storage at the bottom of the spine also holds a `VBA`
/// storage with `_VBA_PROJECT` and `dir` streams.
fn degenerate_spine_cfb(storage_count: usize, with_trailing_vba: bool) -> Vec<u8> {
    const SECTOR: usize = 512;
    const FAT_ENTRIES: usize = SECTOR / 4;
    const HEADER_DIFAT_ENTRIES: usize = 109;
    const NO_STREAM: u32 = 0xFFFF_FFFF;
    const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
    const FAT_SECTOR: u32 = 0xFFFF_FFFD;
    const FREE_SECTOR: u32 = 0xFFFF_FFFF;

    fn write_dir_entry(
        slot: &mut [u8],
        name: &str,
        obj_type: u8,
        left: u32,
        right: u32,
        child: u32,
    ) {
        let utf16: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        for (i, unit) in utf16.iter().enumerate() {
            slot[i * 2..i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
        }
        slot[64..66].copy_from_slice(&((utf16.len() * 2) as u16).to_le_bytes());
        slot[66] = obj_type;
        slot[67] = 1; // black node
        slot[68..72].copy_from_slice(&left.to_le_bytes());
        slot[72..76].copy_from_slice(&right.to_le_bytes());
        slot[76..80].copy_from_slice(&child.to_le_bytes());
        slot[116..120].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
        slot[120..128].copy_from_slice(&0u64.to_le_bytes());
    }

    let extra_entries = if with_trailing_vba { 3 } else { 0 };
    let total_entries = 1 + storage_count * 2 + extra_entries;
    let dir_sectors = total_entries.div_ceil(4);
    let mut fat_sectors = 1usize;
    loop {
        let total_sectors = fat_sectors + dir_sectors;
        let needed = total_sectors.div_ceil(FAT_ENTRIES);
        if needed == fat_sectors {
            break;
        }
        fat_sectors = needed;
    }
    assert!(
        fat_sectors <= HEADER_DIFAT_ENTRIES,
        "test fixture fits inside header DIFAT"
    );

    let total_sectors = fat_sectors + dir_sectors;
    let first_dir = fat_sectors;
    let mut out = vec![0u8; SECTOR * (total_sectors + 1)];

    // Header
    out[..8].copy_from_slice(&crate::zip_audit::OLE_MAGIC);
    out[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
    out[26..28].copy_from_slice(&3u16.to_le_bytes());
    out[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    out[30..32].copy_from_slice(&9u16.to_le_bytes());
    out[32..34].copy_from_slice(&6u16.to_le_bytes());
    out[44..48].copy_from_slice(&(fat_sectors as u32).to_le_bytes());
    out[48..52].copy_from_slice(&(first_dir as u32).to_le_bytes());
    out[56..60].copy_from_slice(&0x1000u32.to_le_bytes());
    out[60..64].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
    out[68..72].copy_from_slice(&END_OF_CHAIN.to_le_bytes());
    out[72..76].copy_from_slice(&0u32.to_le_bytes());
    for slot in 0..HEADER_DIFAT_ENTRIES {
        let value = if slot < fat_sectors {
            slot as u32
        } else {
            FREE_SECTOR
        };
        let at = 76 + slot * 4;
        out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    // FAT
    let mut fat = vec![FREE_SECTOR; fat_sectors * FAT_ENTRIES];
    for entry in fat.iter_mut().take(fat_sectors) {
        *entry = FAT_SECTOR;
    }
    for i in 0..dir_sectors {
        let sector = first_dir + i;
        fat[sector] = if i + 1 == dir_sectors {
            END_OF_CHAIN
        } else {
            (sector + 1) as u32
        };
    }
    for (i, entry) in fat.iter().enumerate() {
        let at = SECTOR + i * 4;
        out[at..at + 4].copy_from_slice(&entry.to_le_bytes());
    }

    // Directory entries
    let dir_base = SECTOR * (first_dir + 1);
    fn entry_slice(buf: &mut [u8], dir_base: usize, idx: usize) -> &mut [u8] {
        let start = dir_base + idx * 128;
        &mut buf[start..start + 128]
    }

    write_dir_entry(
        entry_slice(&mut out, dir_base, 0),
        "Root Entry",
        5,
        NO_STREAM,
        NO_STREAM,
        if storage_count > 0 { 1 } else { NO_STREAM },
    );

    let vba_idx = (1 + storage_count * 2) as u32;
    for i in 0..storage_count {
        let storage_idx = 1 + i * 2;
        let project_idx = storage_idx + 1;
        let right = if i + 1 < storage_count {
            (1 + (i + 1) * 2) as u32
        } else {
            NO_STREAM
        };
        let name = format!("s{i:05}");
        write_dir_entry(
            entry_slice(&mut out, dir_base, storage_idx),
            &name,
            1,
            NO_STREAM,
            right,
            project_idx as u32,
        );
        // "VBA" (len 3) < "PROJECT" (len 7) in CFB ordering, so VBA sits on
        // PROJECT's left sibling when attached to the final storage.
        let project_left = if with_trailing_vba && i + 1 == storage_count {
            vba_idx
        } else {
            NO_STREAM
        };
        write_dir_entry(
            entry_slice(&mut out, dir_base, project_idx),
            "PROJECT",
            2,
            project_left,
            NO_STREAM,
            NO_STREAM,
        );
    }

    if with_trailing_vba {
        let dir_stream_idx = vba_idx + 1;
        let vba_proj_idx = vba_idx + 2;
        // "dir" (len 3) < "_VBA_PROJECT" (len 12) in CFB ordering.
        write_dir_entry(
            entry_slice(&mut out, dir_base, vba_idx as usize),
            "VBA",
            1,
            NO_STREAM,
            NO_STREAM,
            dir_stream_idx,
        );
        write_dir_entry(
            entry_slice(&mut out, dir_base, dir_stream_idx as usize),
            "dir",
            2,
            NO_STREAM,
            vba_proj_idx,
            NO_STREAM,
        );
        write_dir_entry(
            entry_slice(&mut out, dir_base, vba_proj_idx as usize),
            "_VBA_PROJECT",
            2,
            NO_STREAM,
            NO_STREAM,
            NO_STREAM,
        );
    }

    out
}

#[test]
fn degenerate_spine_cfb_resolves_corroborated_projects_in_linear_pass() {
    // 8,000 storages in a right-leaning sibling spine (16,001 directory entries
    // total), each holding a PROJECT stream: linear resolution avoids the
    // quadratic per-entry tree search and returns exact false/true answers.
    let clean_spine = degenerate_spine_cfb(8_000, false);
    assert!(!has_macros(&clean_spine).unwrap());

    let macro_spine = degenerate_spine_cfb(8_000, true);
    assert!(has_macros(&macro_spine).unwrap());
}
