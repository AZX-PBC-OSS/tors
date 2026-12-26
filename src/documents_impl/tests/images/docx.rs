//! DOCX OOXML package extraction: provenance, captions, traversal order, and
//! selected-part integrity/budget behaviour.

use super::fixtures::*;
use super::*;

const DOCX_W_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const DOCX_A_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const DOCX_WP_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing";
const DOCX_PIC_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/picture";
const DOCX_R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const DOCX_V_NS: &str = "urn:schemas-microsoft-com:vml";
const DOCX_O_NS: &str = "urn:schemas-microsoft-com:office:office";
const IMAGE_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image";
const AUDIO_REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/audio";

const DOCX_CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Default Extension=\"png\" ContentType=\"image/png\"/>\
<Default Extension=\"jpeg\" ContentType=\"image/jpeg\"/>\
<Default Extension=\"gif\" ContentType=\"image/gif\"/>\
</Types>";

const DOCX_ROOT_RELS: &[u8] = b"<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
</Relationships>";

fn wrap_doc(body: &str) -> String {
    format!(
        r#"<?xml version="1.0"?>
<w:document xmlns:w="{DOCX_W_NS}" xmlns:a="{DOCX_A_NS}" xmlns:wp="{DOCX_WP_NS}" xmlns:pic="{DOCX_PIC_NS}" xmlns:r="{DOCX_R_NS}" xmlns:v="{DOCX_V_NS}" xmlns:o="{DOCX_O_NS}"><w:body>{body}</w:body></w:document>"#
    )
}

fn run_text(text: &str) -> String {
    format!("<w:r><w:t>{text}</w:t></w:r>")
}

fn paragraph_xml(inner: &str) -> String {
    format!("<w:p>{inner}</w:p>")
}

fn styled_paragraph(style: &str, inner: &str) -> String {
    format!("<w:p><w:pPr><w:pStyle w:val=\"{style}\"/></w:pPr>{inner}</w:p>")
}

fn caption_paragraph(text: &str) -> String {
    styled_paragraph("Caption", &run_text(text))
}

fn outline_paragraph(level: u8, inner: &str) -> String {
    format!("<w:p><w:pPr><w:outlineLvl w:val=\"{level}\"/></w:pPr>{inner}</w:p>")
}

fn drawing_xml(rid: &str, docpr_attrs: &str, cnv_attrs: &str) -> String {
    format!(
        r#"<w:r><w:drawing><wp:inline><wp:docPr id="1" name="Picture"{docpr_attrs}/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="0" name="p"{cnv_attrs}/></pic:nvPicPr><pic:blipFill><a:blip r:embed="{rid}"/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>"#
    )
}

fn standard_docx_entries(
    document_body: &str,
    rels: &[(&str, &str, &str)],
    media: &[(&str, u16, &[u8])],
) -> Vec<(String, u16, Vec<u8>)> {
    let mut entries = vec![
        (
            "[Content_Types].xml".to_string(),
            0u16,
            DOCX_CONTENT_TYPES.to_vec(),
        ),
        ("_rels/.rels".to_string(), 0, DOCX_ROOT_RELS.to_vec()),
        (
            "word/_rels/document.xml.rels".to_string(),
            0,
            rels_xml(rels).into_bytes(),
        ),
        (
            "word/document.xml".to_string(),
            0,
            wrap_doc(document_body).into_bytes(),
        ),
    ];
    for (name, method, body) in media {
        entries.push(((*name).to_string(), *method, body.to_vec()));
    }
    entries
}

fn docx_package(
    document_body: &str,
    rels: &[(&str, &str, &str)],
    media: &[(&str, u16, &[u8])],
) -> Vec<u8> {
    package_owned(&standard_docx_entries(document_body, rels, media))
}

fn docx_image_locations(
    document_body: &str,
    rels: &[(&str, &str, &str)],
    media: &[(&str, u16, &[u8])],
) -> Result<Vec<String>, DocumentError> {
    let bytes = docx_package(document_body, rels, media);
    let result = document_images(
        &bytes,
        Some("attrs.docx"),
        None,
        &DocumentImagesOptions::default(),
    )?;
    Ok(result
        .images
        .iter()
        .map(|image| image.location.clone().unwrap_or_default())
        .collect())
}

fn find_local_header(bytes: &[u8], name: &str) -> usize {
    for at in 0..bytes.len().saturating_sub(30) {
        if bytes[at..at + 4] == ZIP_LOCAL_HEADER_SIG {
            let len = u16::from_le_bytes([bytes[at + 26], bytes[at + 27]]) as usize;
            if bytes.get(at + 30..at + 30 + len) == Some(name.as_bytes()) {
                return at;
            }
        }
    }
    panic!("local header for {name} not found");
}

fn find_central_record(bytes: &[u8], name: &str) -> usize {
    for at in 0..bytes.len().saturating_sub(46) {
        if bytes[at..at + 4] == ZIP_CENTRAL_SIG {
            let len = u16::from_le_bytes([bytes[at + 28], bytes[at + 29]]) as usize;
            if bytes.get(at + 46..at + 46 + len) == Some(name.as_bytes()) {
                return at;
            }
        }
    }
    panic!("central record for {name} not found");
}

fn append_zip64_directory_claim(bytes: &[u8], entries: u64) -> Vec<u8> {
    let eocd = bytes.len() - 22;
    let cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().unwrap());
    let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap());
    let mut out = bytes.to_vec();
    out.resize(bytes.len() + entries as usize * 46, 0);
    let record = out.len() as u64;
    out.extend_from_slice(&ZIP64_EOCD_SIG);
    out.extend_from_slice(&44u64.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&entries.to_le_bytes());
    out.extend_from_slice(&u64::from(cd_size).to_le_bytes());
    out.extend_from_slice(&u64::from(cd_offset).to_le_bytes());
    out.extend_from_slice(&ZIP64_LOCATOR_SIG);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&record.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&ZIP_EOCD_SIG);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&u16::MAX.to_le_bytes());
    out.extend_from_slice(&u16::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn assert_docx_refused(label: &str, bytes: &[u8], needle: &str) {
    let options = DocumentImagesOptions::default();
    let err = document_images(bytes, Some("test.docx"), None, &options)
        .expect_err(&format!("{label}: whole-input call must refuse"));
    assert!(matches!(err, DocumentError::Convert(_)), "{label}: {err}");
    assert!(
        err.to_string()
            .to_lowercase()
            .contains(&needle.to_lowercase()),
        "{label}: {err} missing {needle}"
    );
    let mut reader = std::io::Cursor::new(bytes);
    let err = document_images_reader(
        &mut reader,
        bytes.len() as u64,
        Some("test.docx"),
        None,
        &options,
    )
    .expect_err(&format!("{label}: reader call must refuse"));
    assert!(matches!(err, DocumentError::Convert(_)), "{label}: {err}");
    assert!(
        err.to_string()
            .to_lowercase()
            .contains(&needle.to_lowercase()),
        "{label} (reader): {err} missing {needle}"
    );
}

#[test]
fn docx_extracts_provenance_alt_caption_and_shared_media() {
    let img_pre = png(1, 1);
    let img_logo = png(3, 4);
    let img_cnv = png(5, 6);
    let img_inhead = png(7, 8);
    let rels = [
        ("rIdPre", IMAGE_REL, "media/pre.png"),
        ("rIdLogo1", IMAGE_REL, "media/logo.png"),
        ("rIdLogo2", IMAGE_REL, "media/logo.png"),
        ("rIdCnv", IMAGE_REL, "media/cnv.png"),
        ("rIdInHead", IMAGE_REL, "media/inhead.png"),
    ];
    let mut body = String::new();
    body.push_str(&paragraph_xml(&drawing_xml(
        "rIdPre",
        r#" title="Pre title""#,
        "",
    )));
    body.push_str(&styled_paragraph("Heading1", &run_text("First")));
    let logo_run = format!(
        "{}{}",
        run_text("Intro "),
        drawing_xml(
            "rIdLogo1",
            r#" descr="Logo alt" title="Ignored""#,
            r#" descr="CNV ignored""#
        )
    );
    body.push_str(&paragraph_xml(&logo_run));
    body.push_str(&caption_paragraph("Logo caption"));
    body.push_str(&outline_paragraph(1, &run_text("Second")));
    body.push_str(&paragraph_xml(&drawing_xml(
        "rIdLogo2",
        r#" title="Title alt""#,
        r#" descr="CNV fallback""#,
    )));
    body.push_str(&paragraph_xml(&drawing_xml(
        "rIdCnv",
        "",
        r#" descr="CNV alt""#,
    )));
    let heading_three = format!(
        "{}{}",
        run_text("Third"),
        drawing_xml("rIdInHead", "", r#" title="CNV title""#)
    );
    body.push_str(&styled_paragraph("Heading3", &heading_three));
    body.push_str(&paragraph_xml(&run_text("Body after heading")));
    let media = [
        ("word/media/pre.png", 8u16, img_pre.as_slice()),
        ("word/media/logo.png", 8, img_logo.as_slice()),
        ("word/media/cnv.png", 0, img_cnv.as_slice()),
        ("word/media/inhead.png", 8, img_inhead.as_slice()),
    ];
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries.push(("word/media/orphan.png".into(), 0, png(9, 9)));
    entries.push(("docProps/thumbnail.jpeg".into(), 0, jpeg(10, 10)));
    entries.push((
        "word/header1.xml".into(),
        0,
        wrap_doc(&paragraph_xml(&drawing_xml("rIdLogo1", "", ""))).into_bytes(),
    ));
    let docx = package_owned(&entries);
    let options = DocumentImagesOptions::default();
    let result = document_images(&docx, Some("test.docx"), None, &options).unwrap();
    assert_eq!(result.format, "docx");
    assert_eq!(result.images.len(), 5);
    assert!(!result.entries_truncated);
    assert!(!result.bytes_truncated);
    assert!(
        result.unreadable_parts.is_empty(),
        "{:?}",
        result.unreadable_parts
    );

    let locations: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.location.as_deref())
        .collect();
    assert_eq!(
        locations,
        vec![
            Some("word/document.xml#rIdPre"),
            Some("word/document.xml#rIdLogo1"),
            Some("word/document.xml#rIdLogo2"),
            Some("word/document.xml#rIdCnv"),
            Some("word/document.xml#rIdInHead"),
        ]
    );
    let sections: Vec<usize> = result.images.iter().map(|image| image.section).collect();
    assert_eq!(sections, vec![0, 1, 2, 2, 3]);
    let headings: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.heading.as_deref())
        .collect();
    assert_eq!(
        headings,
        vec![
            None,
            Some("First"),
            Some("Second"),
            Some("Second"),
            Some("Third")
        ]
    );
    let alts: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.alt_text.as_deref())
        .collect();
    assert_eq!(
        alts,
        vec![
            Some("Pre title"),
            Some("Logo alt"),
            Some("Title alt"),
            Some("CNV alt"),
            Some("CNV title"),
        ]
    );
    assert_eq!(result.images[1].caption.as_deref(), Some("Logo caption"));
    for (index, image) in result.images.iter().enumerate() {
        assert_eq!(image.index, index);
        assert_eq!(image.format, Some("png"));
        assert_eq!(image.media_type, "image/png");
        assert_eq!(image.section_label, None);
        let data = image.data.as_ref().expect("include_bytes default true");
        assert_eq!(image.size_bytes, data.len());
        assert_eq!(image.sha256, const_hex::encode(Sha256::digest(data)));
    }
    for (index, expected) in [
        (0, (1u32, 1u32)),
        (1, (3, 4)),
        (2, (3, 4)),
        (3, (5, 6)),
        (4, (7, 8)),
    ] {
        let image = &result.images[index];
        assert_eq!(
            (image.width_px, image.height_px),
            (Some(expected.0), Some(expected.1))
        );
    }
    assert_eq!(
        result.images[0].source_path.as_deref(),
        Some("word/media/pre.png")
    );
    assert_eq!(
        result.images[1].source_path.as_deref(),
        Some("word/media/logo.png")
    );
    assert_eq!(
        result.images[2].source_path.as_deref(),
        Some("word/media/logo.png")
    );
    assert_eq!(
        result.images[3].source_path.as_deref(),
        Some("word/media/cnv.png")
    );
    assert_eq!(
        result.images[4].source_path.as_deref(),
        Some("word/media/inhead.png")
    );
    let first_logo = result.images[1].data.as_ref().unwrap();
    let second_logo = result.images[2].data.as_ref().unwrap();
    assert!(Arc::ptr_eq(first_logo, second_logo));
    assert_eq!(result.images[1].sha256, result.images[2].sha256);
    assert_eq!(result.images[1].size_bytes, result.images[2].size_bytes);
    assert!(
        result.images.iter().all(|image| image
            .source_path
            .as_deref()
            .is_none_or(|path| !path.contains("orphan")
                && !path.contains("thumbnail")
                && !path.contains("header")))
    );

    let mut reader = std::io::Cursor::new(&docx);
    let reader_result = document_images_reader(
        &mut reader,
        docx.len() as u64,
        Some("test.docx"),
        None,
        &options,
    )
    .unwrap();
    assert_eq!(reader_result, result);

    let meta = document_images(
        &docx,
        Some("test.docx"),
        None,
        &DocumentImagesOptions::default().with_include_bytes(false),
    )
    .unwrap();
    assert_include_bytes_parity(&result, &meta);
}

#[test]
fn docx_traverses_tables_text_boxes_and_vml_in_document_order() {
    let img_cell1 = png(1, 1);
    let img_cell2 = png(2, 2);
    let img_box = png(3, 3);
    let img_vml1 = png(4, 4);
    let img_vml2 = png(5, 5);
    let table = format!(
        "<w:tbl><w:tr><w:tc>{}</w:tc><w:tc>{}</w:tc></w:tr></w:tbl>",
        paragraph_xml(&drawing_xml("rIdCell1", "", "")),
        paragraph_xml(&drawing_xml("rIdCell2", r#" descr="Cell two""#, "")),
    );
    let text_box = paragraph_xml(&format!(
        "<w:r><w:pict><v:shape><w:txbxContent>{}</w:txbxContent></v:shape></w:pict></w:r>",
        paragraph_xml(&drawing_xml("rIdBox", "", r#" descr="Box alt""#)),
    ));
    let vml = format!(
        "{}{}",
        paragraph_xml(
            r#"<w:r><w:pict><v:shape><v:imagedata r:id="rIdVml1" o:relid="rIdVmlIgnored"/></v:shape></w:pict></w:r>"#
        ),
        paragraph_xml(
            r#"<w:r><w:pict><v:shape><v:imagedata o:relid="rIdVml2"/></v:shape></w:pict></w:r>"#
        ),
    );
    let body = format!(
        "{}{}{}{}",
        styled_paragraph("Heading1", &run_text("Flow")),
        table,
        text_box,
        vml
    );
    let rels = [
        ("rIdCell1", IMAGE_REL, "media/cell1.png"),
        ("rIdCell2", IMAGE_REL, "media/cell2.png"),
        ("rIdBox", IMAGE_REL, "media/box.png"),
        ("rIdVml1", IMAGE_REL, "custom/vml-one.bin"),
        ("rIdVml2", IMAGE_REL, "custom/vml-two.bin"),
    ];
    let media = [
        ("word/media/cell1.png", 0u16, img_cell1.as_slice()),
        ("word/media/cell2.png", 0, img_cell2.as_slice()),
        ("word/media/box.png", 0, img_box.as_slice()),
        ("word/custom/vml-one.bin", 0, img_vml1.as_slice()),
        ("word/custom/vml-two.bin", 0, img_vml2.as_slice()),
    ];
    let docx = docx_package(&body, &rels, &media);
    let result = document_images(
        &docx,
        Some("flow.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    let locations: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.location.as_deref())
        .collect();
    assert_eq!(
        locations,
        vec![
            Some("word/document.xml#rIdCell1"),
            Some("word/document.xml#rIdCell2"),
            Some("word/document.xml#rIdBox"),
            Some("word/document.xml#rIdVml1"),
            Some("word/document.xml#rIdVml2"),
        ]
    );
    let paths: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.source_path.as_deref())
        .collect();
    assert_eq!(
        paths,
        vec![
            Some("word/media/cell1.png"),
            Some("word/media/cell2.png"),
            Some("word/media/box.png"),
            Some("word/custom/vml-one.bin"),
            Some("word/custom/vml-two.bin"),
        ]
    );
    assert_eq!(result.images[1].alt_text.as_deref(), Some("Cell two"));
    assert_eq!(result.images[2].alt_text.as_deref(), Some("Box alt"));
    assert_eq!(result.images[3].alt_text, None);
    assert!(
        result
            .images
            .iter()
            .all(|image| image.section == 1 && image.heading.as_deref() == Some("Flow"))
    );
}

#[test]
fn docx_preserves_order_around_a_text_box_within_one_paragraph() {
    let before = png(1, 1);
    let inside = png(2, 2);
    let after = png(3, 3);
    let text_box = format!(
        "<w:r><w:pict><v:shape><w:txbxContent>{}</w:txbxContent></v:shape></w:pict></w:r>",
        styled_paragraph(
            "Heading2",
            &format!("{}{}", run_text("Inner"), drawing_xml("rIdInside", "", ""))
        )
    );
    let body = format!(
        "{}{}",
        styled_paragraph(
            "Heading1",
            &format!(
                "{}{}{}{}{}",
                run_text("Outer "),
                drawing_xml("rIdBefore", "", ""),
                text_box,
                drawing_xml("rIdAfter", "", ""),
                run_text(" heading")
            )
        ),
        caption_paragraph("After caption")
    );
    let rels = [
        ("rIdBefore", IMAGE_REL, "media/before.png"),
        ("rIdInside", IMAGE_REL, "media/inside.png"),
        ("rIdAfter", IMAGE_REL, "media/after.png"),
    ];
    let media = [
        ("word/media/before.png", 0u16, before.as_slice()),
        ("word/media/inside.png", 0, inside.as_slice()),
        ("word/media/after.png", 0, after.as_slice()),
    ];
    let docx = docx_package(&body, &rels, &media);
    let result = document_images(
        &docx,
        Some("nested-text-box.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    let locations: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.location.as_deref())
        .collect();
    assert_eq!(
        locations,
        vec![
            Some("word/document.xml#rIdBefore"),
            Some("word/document.xml#rIdInside"),
            Some("word/document.xml#rIdAfter"),
        ]
    );
    assert_eq!(
        result
            .images
            .iter()
            .map(|image| image.section)
            .collect::<Vec<_>>(),
        vec![1, 2, 1]
    );
    assert_eq!(
        result
            .images
            .iter()
            .map(|image| image.heading.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("Outer heading"), Some("Inner"), Some("Outer heading")]
    );
    assert_eq!(
        result
            .images
            .iter()
            .map(|image| image.caption.as_deref())
            .collect::<Vec<_>>(),
        vec![None, None, Some("After caption")]
    );
}

#[test]
fn docx_alternate_content_emits_one_rendering_per_picture() {
    let modern = drawing_xml("rIdModern", "", "")
        .replace("<w:r>", "")
        .replace("</w:r>", "");
    let modern_fallback =
        "<w:pict><v:shape><v:imagedata r:id=\"rIdModernFallback\"/></v:shape></w:pict>";
    let legacy = "<w:pict><v:shape><v:imagedata r:id=\"rIdLegacy\"/></v:shape></w:pict>";
    let body = paragraph_xml(&format!(
        "<w:r><mc:AlternateContent \
         xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\">\
         <mc:Choice Requires=\"a\">{modern}</mc:Choice>\
         <mc:Fallback>{modern_fallback}</mc:Fallback></mc:AlternateContent></w:r>"
    )) + &paragraph_xml(&format!(
        "<w:r><mc:AlternateContent \
         xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" \
         xmlns:future=\"urn:future\">\
         <mc:Choice Requires=\"future\"><future:rendering/></mc:Choice>\
         <mc:Fallback>{legacy}</mc:Fallback></mc:AlternateContent></w:r>"
    ));
    let rels = [
        ("rIdModern", IMAGE_REL, "media/shared.png"),
        ("rIdModernFallback", IMAGE_REL, "media/shared.png"),
        ("rIdLegacy", IMAGE_REL, "media/shared.png"),
    ];
    let image = png(2, 2);
    let media = [("word/media/shared.png", 0u16, image.as_slice())];
    let docx = docx_package(&body, &rels, &media);
    let options = DocumentImagesOptions::default();

    for (label, result) in [
        (
            "bytes",
            document_images(&docx, Some("alternate.docx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&docx),
                docx.len() as u64,
                Some("alternate.docx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(
            result
                .images
                .iter()
                .map(|image| image.location.as_deref())
                .collect::<Vec<_>>(),
            vec![
                Some("word/document.xml#rIdModern"),
                Some("word/document.xml#rIdLegacy")
            ],
            "{label}: each AlternateContent block is one visual placement"
        );
    }
}

#[test]
fn docx_headings_and_captions_preserve_run_whitespace() {
    let heading = styled_paragraph(
        "Heading1",
        "<w:r><w:t>Chapter</w:t><w:tab/><w:t>One</w:t><w:br/><w:t>Two</w:t></w:r>",
    );
    let image = paragraph_xml(&drawing_xml("rIdPic", "", ""));
    let caption = styled_paragraph(
        "Caption",
        "<w:r><w:t>Figure</w:t><w:tab/><w:t>One</w:t><w:cr/><w:t>Two</w:t></w:r>",
    );
    let body = format!("{heading}{image}{caption}");
    let img = png(2, 2);
    let document = docx_package(
        &body,
        &[("rIdPic", IMAGE_REL, "media/pic.png")],
        &[("word/media/pic.png", 0, &img)],
    );
    let options = DocumentImagesOptions::default();
    for (label, result) in [
        (
            "bytes",
            document_images(&document, Some("whitespace.docx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&document),
                document.len() as u64,
                Some("whitespace.docx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.images.len(), 1, "{label}");
        let image = &result.images[0];
        assert_eq!(image.section, 1, "{label}");
        assert_eq!(image.heading.as_deref(), Some("Chapter One Two"), "{label}");
        assert_eq!(image.caption.as_deref(), Some("Figure One Two"), "{label}");
    }
}

#[test]
fn docx_caption_paragraph_does_not_caption_an_image_it_contains() {
    let text_box = format!(
        "<w:r><w:pict><v:shape><w:txbxContent>{}</w:txbxContent></v:shape></w:pict></w:r>",
        paragraph_xml(&drawing_xml("rIdInside", "", ""))
    );
    let body = styled_paragraph(
        "Caption",
        &format!("{}{}", run_text("Containing caption"), text_box),
    );
    let rels = [("rIdInside", IMAGE_REL, "media/inside.png")];
    let inside = png(2, 2);
    let media = [("word/media/inside.png", 0u16, inside.as_slice())];
    let docx = docx_package(&body, &rels, &media);

    let result = document_images(
        &docx,
        Some("containing-caption.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(result.images.len(), 1);
    assert_eq!(
        result.images[0].caption, None,
        "a paragraph is not its own immediately following caption"
    );
}

#[test]
fn docx_empty_nested_heading_does_not_consume_a_section() {
    let before = png(1, 1);
    let inside = png(2, 2);
    let after = png(3, 3);
    let text_box = format!(
        "<w:r><w:pict><v:shape><w:txbxContent>{}</w:txbxContent></v:shape></w:pict></w:r>",
        styled_paragraph(
            "Heading2",
            &format!(
                "{}{}",
                run_text("Visible"),
                drawing_xml("rIdInside", "", "")
            )
        )
    );
    let body = styled_paragraph(
        "Heading1",
        &format!(
            "{}{}{}",
            drawing_xml("rIdBefore", "", ""),
            text_box,
            drawing_xml("rIdAfter", "", "")
        ),
    );
    let rels = [
        ("rIdBefore", IMAGE_REL, "media/before.png"),
        ("rIdInside", IMAGE_REL, "media/inside.png"),
        ("rIdAfter", IMAGE_REL, "media/after.png"),
    ];
    let media = [
        ("word/media/before.png", 0u16, before.as_slice()),
        ("word/media/inside.png", 0, inside.as_slice()),
        ("word/media/after.png", 0, after.as_slice()),
    ];
    let docx = docx_package(&body, &rels, &media);
    let result = document_images(
        &docx,
        Some("empty-nested-heading.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(
        result
            .images
            .iter()
            .map(|image| image.section)
            .collect::<Vec<_>>(),
        vec![0, 1, 1]
    );
    assert_eq!(
        result
            .images
            .iter()
            .map(|image| image.heading.as_deref())
            .collect::<Vec<_>>(),
        vec![None, Some("Visible"), Some("Visible")]
    );
}

#[test]
fn docx_outer_heading_covers_images_in_nested_paragraphs() {
    let text_box = |paragraph: String| {
        format!(
            "<w:r><w:pict><v:shape><w:txbxContent>{paragraph}</w:txbxContent></v:shape></w:pict></w:r>"
        )
    };
    let body = styled_paragraph(
        "Heading1",
        &format!(
            "{}{}{}",
            run_text("Outer"),
            text_box(styled_paragraph(
                "Heading2",
                &drawing_xml("rIdEmptyHeading", "", "")
            )),
            text_box(paragraph_xml(&drawing_xml("rIdPlain", "", "")))
        ),
    );
    let rels = [
        ("rIdEmptyHeading", IMAGE_REL, "media/empty.png"),
        ("rIdPlain", IMAGE_REL, "media/plain.png"),
    ];
    let empty = png(1, 1);
    let plain = png(2, 2);
    let media = [
        ("word/media/empty.png", 0u16, empty.as_slice()),
        ("word/media/plain.png", 0, plain.as_slice()),
    ];
    let docx = docx_package(&body, &rels, &media);

    let result = document_images(
        &docx,
        Some("nested-heading-ancestry.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(
        result
            .images
            .iter()
            .map(|image| image.section)
            .collect::<Vec<_>>(),
        vec![1, 1]
    );
    assert_eq!(
        result
            .images
            .iter()
            .map(|image| image.heading.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("Outer"), Some("Outer")]
    );
}

#[test]
fn empty_docx_returns_no_images_and_ignores_unreferenced_parts() {
    let entries = vec![
        (
            "[Content_Types].xml".to_string(),
            0u16,
            DOCX_CONTENT_TYPES.to_vec(),
        ),
        ("_rels/.rels".to_string(), 0, DOCX_ROOT_RELS.to_vec()),
        (
            "word/document.xml".to_string(),
            0,
            wrap_doc(&paragraph_xml(&run_text("No placements here"))).into_bytes(),
        ),
        ("word/media/orphan.png".to_string(), 0, png(2, 2)),
        ("docProps/thumbnail.jpeg".to_string(), 0, jpeg(3, 3)),
    ];
    let docx = package_owned(&entries);
    let options = DocumentImagesOptions::default();
    let result = document_images(&docx, Some("empty.docx"), None, &options).unwrap();
    assert_eq!(result.format, "docx");
    assert!(result.images.is_empty());
    assert!(!result.entries_truncated);
    assert!(!result.bytes_truncated);
    assert!(!result.text_truncated);
    assert_eq!(result.skipped_oversized, 0);
    assert!(result.unreadable_parts.is_empty());

    let mut reader = std::io::Cursor::new(&docx);
    let reader_result = document_images_reader(
        &mut reader,
        docx.len() as u64,
        Some("empty.docx"),
        None,
        &options,
    )
    .unwrap();
    assert_eq!(reader_result, result);

    for alias in ["docm", "dotx", "dotm"] {
        let aliased = document_images(&docx, None, Some(alias), &options).unwrap();
        assert_eq!(aliased, result, "{alias}");
    }
}

#[test]
fn docx_deflated_package_parts_read_through_the_checked_reader() {
    let img = png(2, 2);
    let body = paragraph_xml(&drawing_xml("rIdImg", "", ""));
    let rels = [("rIdImg", IMAGE_REL, "media/img.png")];
    let mut entries = standard_docx_entries(&body, &rels, &[]);
    for entry in entries.iter_mut() {
        entry.1 = 8;
    }
    entries.push(("word/media/img.png".into(), 8, img.clone()));
    let docx = package_owned(&entries);
    let result = document_images(
        &docx,
        Some("deflated.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(result.images.len(), 1);
    assert_eq!(result.images[0].data.as_deref(), Some(img.as_slice()));
    let mut reader = std::io::Cursor::new(&docx);
    let reader_result = document_images_reader(
        &mut reader,
        docx.len() as u64,
        Some("deflated.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(reader_result, result);
}

#[test]
fn docx_missing_image_target_records_diagnostic_and_continues() {
    let img_good = png(2, 2);
    let body = format!(
        "{}{}{}",
        paragraph_xml(&drawing_xml("rIdMissing", "", "")),
        paragraph_xml(&drawing_xml("rIdGood", "", "")),
        paragraph_xml(&drawing_xml("rIdUnknown", "", "")),
    );
    let rels = [
        ("rIdMissing", IMAGE_REL, "media/missing.png"),
        ("rIdGood", IMAGE_REL, "media/good.png"),
    ];
    let media = [("word/media/good.png", 0u16, img_good.as_slice())];
    let docx = docx_package(&body, &rels, &media);
    let result = document_images(
        &docx,
        Some("missing.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(result.images.len(), 1);
    assert_eq!(
        result.images[0].location.as_deref(),
        Some("word/document.xml#rIdGood")
    );
    assert_eq!(result.unreadable_parts.len(), 2);
    assert!(
        result.unreadable_parts[0].contains("word/document.xml#rIdMissing"),
        "{:?}",
        result.unreadable_parts
    );
    assert!(
        result.unreadable_parts[0].contains("missing"),
        "{:?}",
        result.unreadable_parts
    );
    assert!(
        result.unreadable_parts[1].contains("rIdUnknown"),
        "{:?}",
        result.unreadable_parts
    );
    assert!(
        result
            .unreadable_parts
            .iter()
            .all(|part| part.chars().count() <= DEFAULT_STRUCTURE_FIELD_CHARS)
    );
    assert!(!result.bytes_truncated);
    assert!(!result.entries_truncated);
}

#[test]
fn docx_missing_relationship_diagnostics_cannot_collide_with_media_cache_keys() {
    let body = format!(
        "{}{}{}{}",
        paragraph_xml(&drawing_xml("rIdActualRid", "", "")),
        paragraph_xml(&drawing_xml("rIdActualTarget", "", "")),
        paragraph_xml(&drawing_xml("rIdMissing", "", "")),
        paragraph_xml(&drawing_xml("rIdMissingTarget", "", ""))
    );
    let rels = [
        ("rIdActualRid", IMAGE_REL, "../missing-rid:rIdMissing"),
        (
            "rIdActualTarget",
            IMAGE_REL,
            "../missing-target:word/media/missing.png",
        ),
        ("rIdMissingTarget", IMAGE_REL, "/word/media/missing.png"),
    ];
    let first = png(1, 1);
    let second = png(2, 2);
    let media = [
        ("missing-rid:rIdMissing", 0u16, first.as_slice()),
        (
            "missing-target:word/media/missing.png",
            0u16,
            second.as_slice(),
        ),
    ];
    let mut entries = standard_docx_entries(&body, &rels, &media);
    let content_types = String::from_utf8(DOCX_CONTENT_TYPES.to_vec())
        .unwrap()
        .replace(
            "</Types>",
            "<Override PartName=\"/missing-rid:rIdMissing\" ContentType=\"image/png\"/>\
             <Override PartName=\"/missing-target:word/media/missing.png\" ContentType=\"image/png\"/>
             </Types>",
        );
    entries[0].2 = content_types.into_bytes();
    let docx = package_owned(&entries);

    let result = document_images(
        &docx,
        Some("cache-key-collision.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(result.images.len(), 2, "{:?}", result.images);
    assert_eq!(result.unreadable_parts.len(), 2);
    assert!(
        result
            .unreadable_parts
            .iter()
            .any(|part| part.contains("rIdMissing")),
        "{:?}",
        result.unreadable_parts
    );
    assert!(
        result
            .unreadable_parts
            .iter()
            .any(|part| part.contains("missing from the package")),
        "{:?}",
        result.unreadable_parts
    );

    let reader_result = document_images_reader(
        &mut std::io::Cursor::new(&docx),
        docx.len() as u64,
        Some("cache-key-collision.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(reader_result, result);
}

#[test]
fn docx_max_images_stops_before_reading_later_placements_in_the_same_paragraph() {
    let body = paragraph_xml(&format!(
        "{}{}{}",
        drawing_xml("rIdFirst", "", ""),
        drawing_xml("rIdSecond", "", ""),
        drawing_xml("rIdCorrupt", "", "")
    ));
    let rels = [
        ("rIdFirst", IMAGE_REL, "media/first.png"),
        ("rIdSecond", IMAGE_REL, "media/second.png"),
        ("rIdCorrupt", IMAGE_REL, "media/corrupt.png"),
    ];
    let first = png(1, 1);
    let second = png(2, 2);
    let corrupt = png(3, 3);
    let media = [
        ("word/media/first.png", 0u16, first.as_slice()),
        ("word/media/second.png", 0u16, second.as_slice()),
        ("word/media/corrupt.png", 8u16, corrupt.as_slice()),
    ];
    let mut docx = docx_package(&body, &rels, &media);
    let central = find_central_record(&docx, "word/media/corrupt.png");
    docx[central + 16] ^= 0xFF;
    let options = DocumentImagesOptions::default().with_max_images(1);

    for (label, result) in [
        (
            "bytes",
            document_images(&docx, Some("capped.docx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&docx),
                docx.len() as u64,
                Some("capped.docx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| {
            panic!("{label}: the placement cap must hide the later corrupt part: {err}")
        });
        assert_eq!(result.images.len(), 1, "{label}");
        assert_eq!(
            result.images[0].location.as_deref(),
            Some("word/document.xml#rIdFirst"),
            "{label}"
        );
        assert!(result.entries_truncated, "{label}");
        assert!(!result.bytes_truncated, "{label}");
        assert!(result.unreadable_parts.is_empty(), "{label}");
    }
}

#[test]
fn docx_stops_within_a_paragraph_once_the_placement_cap_is_reached() {
    let body = format!(
        "{}<w:p><w:r><w:t>trailing malformed",
        paragraph_xml(&format!(
            "{}{}",
            drawing_xml("rIdShared", "", ""),
            drawing_xml("rIdShared", "", "")
        ))
    );
    let rels = [("rIdShared", IMAGE_REL, "media/shared.png")];
    let img = png(1, 1);
    let media = [("word/media/shared.png", 0u16, img.as_slice())];
    let docx = docx_package(&body, &rels, &media);
    let options = DocumentImagesOptions::default().with_max_images(1);

    for (label, result) in [
        (
            "bytes",
            document_images(&docx, Some("early-stop.docx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&docx),
                docx.len() as u64,
                Some("early-stop.docx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| {
            panic!("{label}: the placement cap must stop scanning the paragraph: {err}")
        });
        assert_eq!(result.images.len(), 1, "{label}");
        assert_eq!(
            result.images[0].location.as_deref(),
            Some("word/document.xml#rIdShared"),
            "{label}"
        );
        assert!(result.entries_truncated, "{label}");
    }
}

#[test]
fn docx_early_stop_preserves_the_containing_heading() {
    let body = styled_paragraph(
        "Heading1",
        &format!(
            "{}{}{}",
            run_text("Capped heading"),
            drawing_xml("rIdShared", "", ""),
            drawing_xml("rIdShared", "", "")
        ),
    );
    let rels = [("rIdShared", IMAGE_REL, "media/shared.png")];
    let image = png(1, 1);
    let media = [("word/media/shared.png", 0u16, image.as_slice())];
    let docx = docx_package(&body, &rels, &media);
    let options = DocumentImagesOptions::default().with_max_images(1);

    for (label, result) in [
        (
            "bytes",
            document_images(&docx, Some("capped-heading.docx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&docx),
                docx.len() as u64,
                Some("capped-heading.docx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.images.len(), 1, "{label}");
        assert_eq!(result.images[0].section, 1, "{label}");
        assert_eq!(
            result.images[0].heading.as_deref(),
            Some("Capped heading"),
            "{label}"
        );
        assert!(result.entries_truncated, "{label}");
    }
}

#[test]
fn docx_stored_oversize_is_zero_work_while_deflated_oversize_charges_inspected() {
    let fit = png(1, 1);
    let stored_big = vec![b'x'; fit.len() + 8];
    let body = format!(
        "{}{}",
        paragraph_xml(&drawing_xml("rIdBig", "", "")),
        paragraph_xml(&drawing_xml("rIdFit", "", "")),
    );
    let rels = [
        ("rIdBig", IMAGE_REL, "media/big.png"),
        ("rIdFit", IMAGE_REL, "media/fit.png"),
    ];
    let media = [
        ("word/media/big.png", 0u16, stored_big.as_slice()),
        ("word/media/fit.png", 0, fit.as_slice()),
    ];
    let docx = docx_package(&body, &rels, &media);
    let options = DocumentImagesOptions::default()
        .with_max_image_bytes(fit.len())
        .with_max_total_bytes(fit.len());
    let result = document_images(&docx, Some("stored.docx"), None, &options).unwrap();
    assert_eq!(result.images.len(), 1);
    assert_eq!(
        result.images[0].location.as_deref(),
        Some("word/document.xml#rIdFit")
    );
    assert_eq!(result.images[0].size_bytes, fit.len());
    assert_eq!(result.skipped_oversized, 1);
    assert!(!result.bytes_truncated);
    assert!(!result.entries_truncated);

    let deflate_big = b"0123456789";
    let fit_small = b"abcd";
    let media = [
        ("word/media/big.png", 8u16, deflate_big.as_slice()),
        ("word/media/fit.png", 0, fit_small.as_slice()),
    ];
    let docx = docx_package(&body, &rels, &media);
    let options = DocumentImagesOptions::default()
        .with_max_image_bytes(4)
        .with_max_total_bytes(9);
    let result = document_images(&docx, Some("deflated.docx"), None, &options).unwrap();
    assert_eq!(result.images.len(), 1);
    assert_eq!(
        result.images[0].location.as_deref(),
        Some("word/document.xml#rIdFit")
    );
    assert_eq!(result.images[0].size_bytes, 4);
    assert_eq!(result.skipped_oversized, 1);
    assert!(!result.bytes_truncated);
    assert!(!result.entries_truncated);
}

#[test]
fn docx_ignores_unreferenced_oversized_declared_entries() {
    let img = png(2, 2);
    let document = wrap_doc(&paragraph_xml(&drawing_xml("rIdOk", "", "")));
    let rels = rels_xml(&[("rIdOk", IMAGE_REL, "media/ok.png")]);
    let owned = [
        (
            "[Content_Types].xml".to_string(),
            0u16,
            DOCX_CONTENT_TYPES.to_vec(),
        ),
        ("_rels/.rels".to_string(), 0, DOCX_ROOT_RELS.to_vec()),
        (
            "word/_rels/document.xml.rels".to_string(),
            0,
            rels.into_bytes(),
        ),
        ("word/document.xml".to_string(), 0, document.into_bytes()),
        ("word/media/ok.png".to_string(), 0, img.clone()),
    ];
    let entry_bodies: Vec<Entry<'_>> = owned
        .iter()
        .map(|(name, method, body)| Entry::honest(name, body.as_slice(), *method))
        .collect();
    let mut entries = entry_bodies;
    entries.push(Entry {
        declare: Some(150 * 1024 * 1024),
        local_name: Some("word/media/other-huge.mp4"),
        ..Entry::honest("word/media/huge.mp4", b"tiny", 8)
    });
    let docx = assemble(&entries);
    let result = document_images(
        &docx,
        Some("huge-orphan.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(result.images.len(), 1);
    assert_eq!(
        result.images[0].source_path.as_deref(),
        Some("word/media/ok.png")
    );
}

#[test]
fn docx_content_types_override_unknown_audio_video_and_external_relations() {
    let override_bytes = b"not-an-image-payload";
    let raw_bytes = b"raw undeclared payload";
    let fake_image = b"%PDF-1.4\nnot really an image";
    let clip_bytes = vec![b'z'; 128];
    let content_types = br#"<?xml version="1.0"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Default Extension="png" ContentType="image/png"/>
<Override PartName="/word/media/decal.dat" ContentType="image/vnd.example"/>
<Override PartName="/word/media/clip.mp4" ContentType="video/mp4"/>
</Types>"#;
    let body = format!(
        "{}{}{}{}{}{}{}",
        paragraph_xml(&drawing_xml("rIdOverride", "", "")),
        paragraph_xml(&drawing_xml("rIdRaw", "", "")),
        paragraph_xml(&drawing_xml("rIdFake", "", "")),
        paragraph_xml(&drawing_xml("rIdExternal", "", "")),
        paragraph_xml(&drawing_xml("rIdAudio", "", "")),
        paragraph_xml(&drawing_xml("rIdVideo", "", "")),
        paragraph_xml(&drawing_xml("rIdGood", "", "")),
    );
    let rels = rels_xml_modes(&[
        ("rIdOverride", IMAGE_REL, "media/decal.dat", ""),
        ("rIdRaw", IMAGE_REL, "media/raw.bin", ""),
        ("rIdFake", IMAGE_REL, "media/fake.png", ""),
        (
            "rIdExternal",
            IMAGE_REL,
            "https://example.com/image.png?x=1#frag",
            "External",
        ),
        ("rIdAudio", AUDIO_REL, "media/missing-audio.bin", ""),
        ("rIdVideo", IMAGE_REL, "media/clip.mp4", ""),
        ("rIdGood", IMAGE_REL, "media/good.png", ""),
    ]);
    let good = png(2, 3);
    let mut entries = standard_docx_entries(&body, &[], &[]);
    entries[0].2 = content_types.to_vec();
    entries[2].2 = rels.into_bytes();
    entries.push(("word/media/decal.dat".into(), 0, override_bytes.to_vec()));
    entries.push(("word/media/raw.bin".into(), 0, raw_bytes.to_vec()));
    entries.push(("word/media/fake.png".into(), 0, fake_image.to_vec()));
    entries.push(("word/media/clip.mp4".into(), 0, clip_bytes));
    entries.push(("word/media/good.png".into(), 0, good.clone()));
    let docx = package_owned(&entries);
    let result = document_images(
        &docx,
        Some("types.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    let locations: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.location.as_deref())
        .collect();
    assert_eq!(
        locations,
        vec![
            Some("word/document.xml#rIdOverride"),
            Some("word/document.xml#rIdRaw"),
            Some("word/document.xml#rIdFake"),
            Some("word/document.xml#rIdGood"),
        ]
    );
    assert_eq!(result.images[0].media_type, "image/vnd.example");
    assert_eq!(result.images[0].format, None);
    assert_eq!(result.images[1].media_type, "application/octet-stream");
    assert_eq!(result.images[1].format, None);
    assert_eq!(result.images[2].media_type, "application/octet-stream");
    assert_eq!(result.images[2].format, None);
    assert_eq!(result.images[3].media_type, "image/png");
    assert_eq!(result.images[3].format, Some("png"));
    assert_eq!(result.images[3].width_px, Some(2));
    assert_eq!(result.images[3].height_px, Some(3));
    assert_eq!(
        result.unreadable_parts.len(),
        2,
        "{:?}",
        result.unreadable_parts
    );
    assert!(
        result
            .unreadable_parts
            .iter()
            .any(|part| part.contains("unrecognized image bytes")),
        "{:?}",
        result.unreadable_parts
    );
    assert!(
        result
            .unreadable_parts
            .iter()
            .any(|part| part.contains("non-image container")),
        "{:?}",
        result.unreadable_parts
    );
}

#[test]
fn docx_requires_a_wordprocessingml_document_root_and_body() {
    let rels = [];
    for (label, document) in [
        ("wrong root", "<notDocument/>"),
        (
            "missing body",
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"/>",
        ),
    ] {
        let mut entries = standard_docx_entries("", &rels, &[]);
        entries[3].2 = document.as_bytes().to_vec();
        assert_docx_refused(label, &package_owned(&entries), "main document");
    }
}

#[test]
fn docx_integrity_and_opc_violations_fail_closed_as_whole_call_errors() {
    let img = png(2, 2);
    let body = format!(
        "{}{}",
        styled_paragraph("Heading1", &run_text("Title")),
        paragraph_xml(&drawing_xml("rIdImg", "", "")),
    );
    let rels = [("rIdImg", IMAGE_REL, "media/img.png")];
    let media = [("word/media/img.png", 8u16, img.as_slice())];
    let base = docx_package(&body, &rels, &media);

    let mut crc_bad = base.clone();
    let central = find_central_record(&crc_bad, "word/document.xml");
    crc_bad[central + 16] ^= 0xFF;
    assert_docx_refused("central CRC mismatch", &crc_bad, "CRC-32");

    let mut local_mismatch = base.clone();
    let local = find_local_header(&local_mismatch, "word/document.xml");
    local_mismatch[local + 30] = b'W';
    assert_docx_refused("local/central name mismatch", &local_mismatch, "disagrees");

    let mut unsupported = standard_docx_entries(&body, &rels, &media);
    unsupported[3].1 = 99;
    assert_docx_refused(
        "unsupported compression method",
        &package_owned(&unsupported),
        "compression method 99",
    );

    let mut encrypted = base.clone();
    let local = find_local_header(&encrypted, "word/document.xml");
    let central = find_central_record(&encrypted, "word/document.xml");
    let local_flags = u16::from_le_bytes([encrypted[local + 6], encrypted[local + 7]]) | 1;
    let central_flags = u16::from_le_bytes([encrypted[central + 8], encrypted[central + 9]]) | 1;
    encrypted[local + 6..local + 8].copy_from_slice(&local_flags.to_le_bytes());
    encrypted[central + 8..central + 10].copy_from_slice(&central_flags.to_le_bytes());
    assert_docx_refused("encrypted selected part", &encrypted, "encrypted");

    for duplicate_name in [
        "word/document.xml",
        "Word/Document.xml",
        "word\\document.xml",
    ] {
        let mut entries = standard_docx_entries(&body, &rels, &media);
        entries.push((duplicate_name.to_string(), 0, wrap_doc("").into_bytes()));
        assert_docx_refused(
            &format!("collision {duplicate_name}"),
            &package_owned(&entries),
            "collision",
        );
    }

    for piece in [
        "word/document.xml/[0].piece",
        "word/document.xml.last.piece",
    ] {
        let mut entries = standard_docx_entries(&body, &rels, &media);
        entries.push((piece.to_string(), 0, b"piece".to_vec()));
        assert_docx_refused(
            &format!("interleaved {piece}"),
            &package_owned(&entries),
            "interleaved",
        );
    }

    let duplicate_rid_rels = format!(
        r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdImg" Type="{IMAGE_REL}" Target="media/img.png"/><Relationship Id="rIdImg" Type="{IMAGE_REL}" Target="media/img.png"/></Relationships>"#
    );
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries[2].2 = duplicate_rid_rels.into_bytes();
    assert_docx_refused("duplicate rId", &package_owned(&entries), "duplicate Id");

    let duplicate_content_types = br#"<?xml version="1.0"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Default Extension="png" ContentType="image/png"/>
<Override PartName="/word/document.xml" ContentType="application/xml"/>
<Override PartName="/Word/Document.xml" ContentType="application/xml"/>
</Types>"#;
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries[0].2 = duplicate_content_types.to_vec();
    assert_docx_refused(
        "duplicate content-type override",
        &package_owned(&entries),
        "duplicate",
    );

    let duplicate_default = br#"<?xml version="1.0"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="xml" ContentType="application/xml"/>
<Default Extension="XML" ContentType="application/xml"/>
</Types>"#;
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries[0].2 = duplicate_default.to_vec();
    assert_docx_refused(
        "duplicate content-type default",
        &package_owned(&entries),
        "duplicate",
    );

    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries.push((
        "[Content_Types].xml".to_string(),
        0,
        DOCX_CONTENT_TYPES.to_vec(),
    ));
    assert_docx_refused(
        "duplicate content-types archive entry",
        &package_owned(&entries),
        "collision",
    );

    for (label, target, needle) in [
        (
            "root escape",
            "../../media/img.png",
            "escapes the package root",
        ),
        ("encoded slash", "media%2Fimg.png", "encoded slash"),
        ("encoded backslash", "media%5Cimg.png", "encoded slash"),
        ("query target", "media/img.png?x=1", "query or fragment"),
        ("fragment target", "media/img.png#frag", "query or fragment"),
        (
            "invalid percent escape",
            "media/%GG.png",
            "invalid percent escape",
        ),
        ("invalid utf8", "media/%FF.png", "invalid UTF-8"),
    ] {
        let bad_rels = format!(
            r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdImg" Type="{IMAGE_REL}" Target="{target}"/></Relationships>"#
        );
        let mut entries = standard_docx_entries(&body, &rels, &media);
        entries[2].2 = bad_rels.into_bytes();
        assert_docx_refused(label, &package_owned(&entries), needle);
    }

    let mut dtd_doc = wrap_doc(&paragraph_xml(&run_text("x")));
    dtd_doc = dtd_doc.replace(
        "<w:document",
        "<!DOCTYPE w:document [<!ENTITY x \"y\">]><w:document",
    );
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries[3].2 = dtd_doc.into_bytes();
    assert_docx_refused(
        "DTD declaration",
        &package_owned(&entries),
        "document type definition",
    );

    let entity_doc = wrap_doc("&xxe;");
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries[3].2 = entity_doc.into_bytes();
    assert_docx_refused(
        "unresolved entity",
        &package_owned(&entries),
        "only a DTD could resolve",
    );

    let mut nested = String::new();
    for _ in 0..101 {
        nested.push_str("<w:p>");
    }
    for _ in 0..101 {
        nested.push_str("</w:p>");
    }
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries[3].2 = wrap_doc(&nested).into_bytes();
    assert_docx_refused(
        "nesting depth over 100",
        &package_owned(&entries),
        "deeper than 100",
    );

    let mut empty_nested = String::new();
    for _ in 0..98 {
        empty_nested.push_str("<w:p>");
    }
    empty_nested.push_str("<w:tbl/>");
    for _ in 0..98 {
        empty_nested.push_str("</w:p>");
    }
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries[3].2 = wrap_doc(&empty_nested).into_bytes();
    assert_docx_refused(
        "empty element at nesting depth 101",
        &package_owned(&entries),
        "deeper than 100",
    );

    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries.retain(|(name, _, _)| name != "[Content_Types].xml");
    assert_docx_refused(
        "missing content types",
        &package_owned(&entries),
        "Content_Types",
    );

    let malformed_ct = b"<NotTypes/>";
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries[0].2 = malformed_ct.to_vec();
    assert_docx_refused(
        "malformed content types root",
        &package_owned(&entries),
        "not 'Types'",
    );

    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries.retain(|(name, _, _)| name != "_rels/.rels");
    assert_docx_refused(
        "missing package relationships",
        &package_owned(&entries),
        "_rels/.rels",
    );
}

#[test]
fn docx_over_cap_zip64_directory_does_not_fall_back_to_an_earlier_eocd() {
    let body = paragraph_xml(&drawing_xml("rIdImg", "", ""));
    let rels = [("rIdImg", IMAGE_REL, "media/img.png")];
    let img = png(2, 2);
    let media = [("word/media/img.png", 0u16, img.as_slice())];
    let base = docx_package(&body, &rels, &media);
    let hostile = append_zip64_directory_claim(&base, SNIFF_MAX_ZIP_ENTRIES + 1);
    let options = DocumentImagesOptions::default();
    let whole = document_images(&hostile, Some("over-cap.docx"), None, &options);
    assert!(
        matches!(whole, Err(DocumentError::Convert(_))),
        "an over-cap outer directory must not fall back to the earlier valid EOCD"
    );
    let mut reader = std::io::Cursor::new(&hostile);
    let seekable = document_images_reader(
        &mut reader,
        hostile.len() as u64,
        Some("over-cap.docx"),
        None,
        &options,
    );
    assert!(
        matches!(seekable, Err(DocumentError::Convert(_))),
        "the seekable entry point must enforce the same outer-directory cap"
    );
}

#[test]
fn docx_cumulative_read_backstop_and_inflate_ratio_bomb_fail_closed() {
    let img = png(2, 2);
    let body = paragraph_xml(&drawing_xml("rIdImg", "", ""));
    let rels = [("rIdImg", IMAGE_REL, "media/img.png")];
    let media = [("word/media/img.png", 0u16, img.as_slice())];
    let entries = standard_docx_entries(&body, &rels, &media);
    let docx = package_owned(&entries);
    let parts = first_eocd_zip_parts(ZipWindow::whole(&docx)).unwrap();
    let limits = ImageLimits::from_options(&DocumentImagesOptions::default()).unwrap();
    let reader = PackageReader::with_cumulative_cap(MemoryPartSource { bytes: &docx }, 120);
    let err = extract_docx_package(&parts, reader, &limits).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)), "{err}");
    assert!(err.to_string().contains("cumulative backstop"), "{err}");

    let bomb_body = vec![0u8; 16 * 1024 * 1024 + 4096];
    let mut entries = standard_docx_entries(&body, &rels, &media);
    entries[3].1 = 8;
    entries[3].2 = bomb_body;
    let bomb_package = package_owned(&entries);
    assert_docx_refused("inflate-ratio bomb", &bomb_package, "inflation-ratio");
}

#[test]
fn docx_zip_directory_entries_are_skipped_while_malformed_directories_fail_closed() {
    let img = png(4, 5);
    let body = paragraph_xml(&drawing_xml("rIdImg", "", ""));
    let rels = [("rIdImg", IMAGE_REL, "media/img.png")];
    let media = [("word/media/img.png", 0u16, img.as_slice())];

    // Place valid directory-only entries ahead of actual parts so any index
    // skew between OpcIndex and the ZipPart slice would fail immediately.
    let mut entries = vec![
        ("_rels/".to_string(), 0u16, Vec::new()),
        ("word/".to_string(), 0, Vec::new()),
        ("word/_rels/".to_string(), 0, Vec::new()),
        ("word/media/".to_string(), 0, Vec::new()),
        ("docProps/".to_string(), 8, Vec::new()),
        (r"word\embeddings\".to_string(), 0, Vec::new()),
    ];
    entries.extend(standard_docx_entries(&body, &rels, &media));
    let bytes = package_owned(&entries);
    let options = DocumentImagesOptions::default();

    let whole = document_images(&bytes, Some("repacked.docx"), None, &options)
        .expect("valid OOXML package with ZIP directory items must succeed");
    assert_eq!(whole.format, "docx");
    assert_eq!(whole.images.len(), 1);
    assert_eq!(
        whole.images[0].source_path.as_deref(),
        Some("word/media/img.png")
    );
    assert_eq!(
        (whole.images[0].width_px, whole.images[0].height_px),
        (Some(4), Some(5))
    );
    assert!(whole.unreadable_parts.is_empty());

    let mut cursor = std::io::Cursor::new(&bytes);
    let seekable = document_images_reader(
        &mut cursor,
        bytes.len() as u64,
        Some("repacked.docx"),
        None,
        &options,
    )
    .expect("seekable reader must accept directory items identically");
    assert_eq!(seekable, whole);

    for (label, bad_dir, payload) in [
        ("root slash", "/", b"".as_slice()),
        ("double trailing slash", "word//", b"".as_slice()),
        ("dot directory", "./", b"".as_slice()),
        ("parent traversal directory", "../", b"".as_slice()),
        ("nested traversal directory", "word/../", b"".as_slice()),
        (
            "non-empty trailing slash entry",
            "word/media/",
            b"unexpected bytes".as_slice(),
        ),
    ] {
        let mut bad_entries = vec![(bad_dir.to_string(), 0u16, payload.to_vec())];
        bad_entries.extend(standard_docx_entries(&body, &rels, &media));
        assert_docx_refused(label, &package_owned(&bad_entries), "malformed");
    }
}

#[test]
fn docx_tracked_change_paragraph_properties_do_not_shadow_outer_ppr() {
    let img_a = png(2, 2);
    let img_b = png(3, 3);
    let img_c = png(4, 4);
    let body = format!(
        // Paragraph 1: current style is Normal, but w:pPrChange holds an old
        // Heading1 revision; must stay preamble (section 0, heading None).
        "<w:p><w:pPr><w:pStyle w:val=\"Normal\"/>\
         <w:pPrChange w:id=\"1\" w:author=\"A\"><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr></w:pPrChange>\
         </w:pPr>{}{}</w:p>\
         <w:p><w:pPr>\
         <w:pPrChange w:id=\"2\" w:author=\"A\"><w:pPr><w:pStyle w:val=\"Caption\"/></w:pPr></w:pPrChange>\
         </w:pPr>{}{}</w:p>\
         <w:p><w:pPr>\
         <w:pPrChange w:id=\"3\" w:author=\"A\"><w:pPr><w:pStyle w:val=\"Normal\"/></w:pPr></w:pPrChange>\
         <w:outlineLvl w:val=\"0\"/>\
         </w:pPr>{}</w:p>\
         <w:p>{}{}</w:p>",
        run_text("Revised body text"),
        drawing_xml("rIdA", "", ""),
        run_text("Following normal paragraph"),
        drawing_xml("rIdB", "", ""),
        run_text("Real heading after revision"),
        run_text("Under real heading"),
        drawing_xml("rIdC", "", ""),
    );
    let rels = [
        ("rIdA", IMAGE_REL, "media/a.png"),
        ("rIdB", IMAGE_REL, "media/b.png"),
        ("rIdC", IMAGE_REL, "media/c.png"),
    ];
    let media = [
        ("word/media/a.png", 0u16, img_a.as_slice()),
        ("word/media/b.png", 0u16, img_b.as_slice()),
        ("word/media/c.png", 0u16, img_c.as_slice()),
    ];
    let bytes = docx_package(&body, &rels, &media);
    let result = document_images(
        &bytes,
        Some("revision.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .expect("valid docx with tracked-change paragraph properties");

    assert_eq!(result.images.len(), 3);
    assert_eq!(
        result
            .images
            .iter()
            .map(|img| img.section)
            .collect::<Vec<_>>(),
        vec![0, 0, 1]
    );
    assert_eq!(
        result
            .images
            .iter()
            .map(|img| img.heading.as_deref())
            .collect::<Vec<_>>(),
        vec![None, None, Some("Real heading after revision")]
    );
    assert_eq!(
        result
            .images
            .iter()
            .map(|img| img.caption.as_deref())
            .collect::<Vec<_>>(),
        vec![None, None, None],
        "a tracked-change Caption revision must not attach a caption to the preceding image"
    );
}

#[test]
fn docx_alternate_content_suppressed_fallback_not_reopened_by_nested_empty_choice() {
    let img_a = png(2, 2);
    let img_b = png(3, 3);
    let rels = [
        ("rIdA", IMAGE_REL, "media/a.png"),
        ("rIdB", IMAGE_REL, "media/b.png"),
    ];
    let media = [
        ("word/media/a.png", 0u16, img_a.as_slice()),
        ("word/media/b.png", 0u16, img_b.as_slice()),
    ];
    let nested_cases = [
        ("nested-empty-choice", "<mc:Choice/>".to_string()),
        (
            "nested-nonempty-choice",
            format!("<mc:Choice>{}</mc:Choice>", drawing_xml("rIdB", "", "")),
        ),
        (
            "nested-alternate-content",
            format!(
                "<mc:AlternateContent><mc:Choice>{}</mc:Choice><mc:Fallback>{}</mc:Fallback></mc:AlternateContent>",
                drawing_xml("rIdB", "", ""),
                drawing_xml("rIdB", "", ""),
            ),
        ),
    ];
    for (label, nested) in nested_cases {
        let body = format!(
            r#"<w:p><mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><mc:Choice Requires="x">{}</mc:Choice><mc:Fallback>{nested}{}</mc:Fallback></mc:AlternateContent></w:p>"#,
            drawing_xml("rIdA", "", ""),
            drawing_xml("rIdB", "", ""),
        );
        assert_eq!(
            docx_image_locations(&body, &rels, &media).expect("alternate-content docx reads"),
            vec!["word/document.xml#rIdA"],
            "{label}: a nested branch inside a suppressed Fallback must not reopen it"
        );
    }
}

#[test]
fn docx_blip_embed_requires_relationships_namespace() {
    let img_a = png(2, 2);
    let img_b = png(3, 3);
    let drawing_with_attrs = |attrs: &str| {
        format!(
            r#"<w:r><w:drawing><wp:inline><a:graphic><a:graphicData><pic:pic><pic:blipFill><a:blip xmlns:foo="urn:decoy" {attrs}/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r>"#
        )
    };
    let rels = [
        ("rIdA", IMAGE_REL, "media/a.png"),
        ("rIdB", IMAGE_REL, "media/b.png"),
    ];
    let media = [
        ("word/media/a.png", 0u16, img_a.as_slice()),
        ("word/media/b.png", 0u16, img_b.as_slice()),
    ];
    let locations = |attrs: &str| {
        docx_image_locations(
            &format!("<w:p>{}</w:p>", drawing_with_attrs(attrs)),
            &rels,
            &media,
        )
    };

    assert_eq!(
        locations(r#"r:embed="rIdA" foo:embed="rIdB""#).expect("decoy sibling reads"),
        vec!["word/document.xml#rIdA"],
        "only the relationships-namespaced r:embed must select a part"
    );
    assert_eq!(
        locations(
            r#"xmlns:rel="http://purl.oclc.org/ooxml/officeDocument/relationships" rel:embed="rIdA" a="1" b="2" c="3" d="4" e="5" f="6" g="7" h="8""#
        )
        .expect("strict relationships namespace reads"),
        vec!["word/document.xml#rIdA"],
        "strict relationships namespace and spilled attribute storage both select the part"
    );
    for attrs in [
        r#"embed="rIdB""#,
        r#"foo:embed="rIdB""#,
        r#"nope:embed="rIdB""#,
    ] {
        assert!(
            locations(attrs)
                .expect("non-qualifying decoys read")
                .is_empty(),
            "{attrs}: a non-relationships embed must not select a part"
        );
    }
    let err = locations(
        r#"xmlns:rel="http://schemas.openxmlformats.org/officeDocument/2006/relationships" r:embed="rIdA" rel:embed="rIdB""#,
    )
    .expect_err("two qualifying relationships embed attributes must refuse");
    assert!(err.to_string().contains("more than one"), "{err}");
}

#[test]
fn docx_vml_imagedata_requires_relationships_and_office_namespaces() {
    let img_a = png(2, 2);
    let img_b = png(3, 3);
    let rels = [
        ("rIdA", IMAGE_REL, "media/a.png"),
        ("rIdB", IMAGE_REL, "media/b.png"),
    ];
    let media = [
        ("word/media/a.png", 0u16, img_a.as_slice()),
        ("word/media/b.png", 0u16, img_b.as_slice()),
    ];
    let locations = |attrs: &str| {
        docx_image_locations(
            &format!(
                r#"<w:p><w:pict><v:shape><v:imagedata xmlns:foo="urn:decoy" {attrs}/></v:shape></w:pict></w:p>"#
            ),
            &rels,
            &media,
        )
    };

    assert_eq!(
        locations(r#"r:id="rIdA" o:relid="rIdB""#).expect("vml id preference reads"),
        vec!["word/document.xml#rIdA"]
    );
    assert_eq!(
        locations(r#"foo:id="rIdB" o:relid="rIdA""#).expect("office relid fallback reads"),
        vec!["word/document.xml#rIdA"]
    );
    assert!(
        locations(r#"foo:relid="rIdB""#)
            .expect("wrong-namespace relid decoy reads")
            .is_empty()
    );
}

#[test]
fn docx_heading_attributes_require_word_namespace() {
    let img = png(2, 2);
    let rels = [("rIdA", IMAGE_REL, "media/a.png")];
    let media = [("word/media/a.png", 0u16, img.as_slice())];
    let drawing = drawing_xml("rIdA", "", "");
    let body = format!(
        r#"<w:p><w:pPr><w:pStyle xmlns:foo="urn:decoy" foo:val="Heading1"/></w:pPr><w:r><w:t>DecoyStyle</w:t></w:r>{drawing}</w:p>
           <w:p><w:pPr><w:outlineLvl val="0"/></w:pPr><w:r><w:t>DecoyOutline</w:t></w:r>{drawing}</w:p>
           <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>RealStyle</w:t></w:r>{drawing}</w:p>
           <w:p><w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:r><w:t>RealOutline</w:t></w:r>{drawing}</w:p>"#
    );
    let bytes = docx_package(&body, &rels, &media);
    let result = document_images(
        &bytes,
        Some("headings.docx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .expect("heading-style docx reads");
    let headings: Vec<_> = result
        .images
        .iter()
        .map(|image| image.heading.as_deref())
        .collect();
    assert_eq!(
        headings,
        vec![None, None, Some("RealStyle"), Some("RealOutline")],
        "only w:val in the Word namespace selects a heading style"
    );
}
