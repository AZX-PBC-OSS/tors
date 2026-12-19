//! Deterministic in-memory OOXML and HTML workload fixtures for the
//! `document_images` Criterion bench: deterministic stored-ZIP packages built
//! with the existing `zip` dev-dependency, tiny image and HTML payload
//! builders, and the package layouts the bench measures.

use std::fmt::Write as _;
use std::io::{Cursor, Read as _, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

pub(super) const MIB: usize = 1024 * 1024;
pub(super) const HTML_SIZES: [usize; 5] = [MIB, 2 * MIB, 4 * MIB, 8 * MIB, 32 * MIB];
pub(super) const IMAGE_COUNTS: [usize; 3] = [10, 50, 200];
pub(super) const MANY_TINY_MAX_IMAGES: usize = 10_000;
pub(super) const SINGLE_IMAGE_PAYLOAD_BYTES: usize = 16 * MIB;

const BASE_DOCX_PAYLOAD_BYTES: usize = 512;
const BASE_HTML_TINY_PAYLOAD_BYTES: usize = 128;
const LARGE_VIDEO_BYTES: usize = 52 * MIB;
const LARGE_XLSX_ROW_BYTES: usize = 8 * MIB;
const EOCD_COMMENT_BYTES: usize = 60_000;
const ANCILLARY_PART_COUNT: usize = 400;
const SVG_PAYLOAD_BYTES: usize = 256 * 1024;

// --- deterministic ZIP packages ----------------------------------------------

fn zip_options() -> SimpleFileOptions {
    SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .last_modified_time(DateTime::default())
}

/// A minimal stored-ZIP package builder over the existing host-only `zip`
/// dev-dependency, with deterministic file timestamps. The `.mp4` case is
/// written from a zero reader so the fixture stays one in-memory buffer.
struct ZipPackage {
    writer: ZipWriter<Cursor<Vec<u8>>>,
}

impl ZipPackage {
    fn new() -> Self {
        Self {
            writer: ZipWriter::new(Cursor::new(Vec::new())),
        }
    }

    fn add(&mut self, name: &str, body: &[u8]) {
        self.writer
            .start_file(name, zip_options())
            .expect("bench ZIP entry starts");
        self.writer.write_all(body).expect("bench ZIP entry writes");
    }

    fn add_zeros(&mut self, name: &str, len: usize) {
        self.writer
            .start_file(name, zip_options())
            .expect("bench ZIP zero entry starts");
        let mut zeros = std::io::repeat(0).take(len as u64);
        std::io::copy(&mut zeros, &mut self.writer).expect("bench ZIP zero entry writes");
    }

    fn finish(self, comment: &[u8]) -> Vec<u8> {
        let mut writer = self.writer;
        if !comment.is_empty() {
            writer
                .set_raw_comment(comment.to_vec().into_boxed_slice())
                .expect("bench ZIP comment fits");
        }
        writer.finish().expect("bench ZIP finishes").into_inner()
    }
}

// --- deterministic image and text payload builders ---------------------------

fn push_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32fast::hash(&out[out.len() - data.len() - 4..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// A minimal PNG with a valid signature/IHDR and an IDAT chunk sized to
/// `total_len` bytes; the header-only prober never decodes the pixel data.
fn png_payload(width: u32, height: u32, total_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(total_len.max(64));
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    let overhead = out.len() + 12;
    let data_len = total_len.saturating_sub(overhead).max(1);
    out.extend_from_slice(&(data_len as u32).to_be_bytes());
    out.extend_from_slice(b"IDAT");
    let data_start = out.len();
    out.resize(data_start + data_len, 0);
    let crc = crc32fast::hash(&out[data_start - 4..]);
    out.extend_from_slice(&crc.to_be_bytes());
    out
}

fn percent_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 3);
    for &byte in bytes {
        out.push('%');
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn fill_to_target(prefix: &str, unit: &str, suffix: &str, target: usize) -> String {
    let budget = target.saturating_sub(prefix.len() + suffix.len());
    let reps = (budget / unit.len()).max(1);
    let mut out = String::with_capacity(prefix.len() + reps * unit.len() + suffix.len());
    out.push_str(prefix);
    for _ in 0..reps {
        out.push_str(unit);
    }
    out.push_str(suffix);
    out
}

// --- OOXML fixtures ----------------------------------------------------------

const REL_OFFICE_DOCUMENT: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
const REL_IMAGE: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image";
const REL_HEADER: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/header";
const REL_SLIDE: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide";
const REL_VIDEO: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/video";
const REL_WORKSHEET: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
const REL_DRAWING: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing";

fn content_types(extra_defaults: &[(&str, &str)], overrides: &[(&str, &str)]) -> Vec<u8> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>",
    );
    for (ext, ctype) in extra_defaults {
        write!(
            xml,
            "<Default Extension=\"{ext}\" ContentType=\"{ctype}\"/>"
        )
        .unwrap();
    }
    for (part, ctype) in overrides {
        write!(
            xml,
            "<Override PartName=\"{part}\" ContentType=\"{ctype}\"/>"
        )
        .unwrap();
    }
    xml.push_str("</Types>");
    xml.into_bytes()
}

fn rels_xml(rels: &[(&str, &str, &str)]) -> Vec<u8> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for (id, kind, target) in rels {
        write!(
            xml,
            "<Relationship Id=\"{id}\" Type=\"{kind}\" Target=\"{target}\"/>"
        )
        .unwrap();
    }
    xml.push_str("</Relationships>");
    xml.into_bytes()
}

fn push_zip_entry(builder: &mut ZipPackage, name: &str, body: Vec<u8>) {
    builder.add(name, &body);
}

pub(super) fn build_docx(
    image_count: usize,
    repeated: bool,
    extra_rels: &[(&str, &str, &str)],
    extra_entries: &[(&str, Vec<u8>)],
    comment: &[u8],
) -> Vec<u8> {
    let mut builder = ZipPackage::new();
    builder.add(
        "[Content_Types].xml",
        &content_types(&[("png", "image/png")], &[]),
    );
    builder.add(
        "_rels/.rels",
        &rels_xml(&[("rId1", REL_OFFICE_DOCUMENT, "word/document.xml")]),
    );

    let mut relationships: Vec<(String, String, String)> = Vec::new();
    let mut body = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" \
         xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" \
         xmlns:wp=\"http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing\" \
         xmlns:pic=\"http://schemas.openxmlformats.org/drawingml/2006/picture\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
         <w:body><w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr><w:r><w:t>Bench Heading</w:t></w:r></w:p>",
    );
    for index in 0..image_count {
        let rid = if repeated {
            "rId1".to_string()
        } else {
            format!("rId{}", index + 1)
        };
        write!(
            body,
            "<w:p><w:r><w:drawing><wp:inline>\
             <wp:docPr id=\"{}\" name=\"Picture {}\" descr=\"Bench {index}\"/>\
             <a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/picture\">\
             <pic:pic><pic:nvPicPr><pic:cNvPr id=\"{}\" name=\"p{}\"/><pic:cNvPicPr/></pic:nvPicPr>\
             <pic:blipFill><a:blip r:embed=\"{rid}\"/></pic:blipFill><pic:spPr/></pic:pic>\
             </a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>",
            index + 1,
            index + 1,
            index + 1,
            index + 1,
        )
        .unwrap();
    }
    body.push_str("</w:body></w:document>");
    builder.add("word/document.xml", body.as_bytes());

    if repeated {
        relationships.push((
            "rId1".to_string(),
            REL_IMAGE.to_string(),
            "media/logo.png".to_string(),
        ));
        push_zip_entry(
            &mut builder,
            "word/media/logo.png",
            png_payload(64, 64, BASE_DOCX_PAYLOAD_BYTES),
        );
    } else {
        for index in 0..image_count {
            relationships.push((
                format!("rId{}", index + 1),
                REL_IMAGE.to_string(),
                format!("media/image{}.png", index + 1),
            ));
            push_zip_entry(
                &mut builder,
                &format!("word/media/image{}.png", index + 1),
                png_payload(
                    16 + index as u32,
                    16 + (index as u32 % 64),
                    BASE_DOCX_PAYLOAD_BYTES,
                ),
            );
        }
    }
    for (id, kind, target) in extra_rels {
        relationships.push((
            (*id).to_string(),
            (*kind).to_string(),
            (*target).to_string(),
        ));
    }
    let rel_refs: Vec<(&str, &str, &str)> = relationships
        .iter()
        .map(|(id, kind, target)| (id.as_str(), kind.as_str(), target.as_str()))
        .collect();
    builder.add("word/_rels/document.xml.rels", &rels_xml(&rel_refs));
    for (name, body) in extra_entries {
        builder.add(name, body);
    }
    builder.finish(comment)
}

pub(super) fn build_eocd_comment_docx() -> Vec<u8> {
    build_docx(10, false, &[], &[], &vec![b'c'; EOCD_COMMENT_BYTES])
}

pub(super) fn build_large_video_pptx() -> Vec<u8> {
    let mut builder = ZipPackage::new();
    builder.add(
        "[Content_Types].xml",
        &content_types(
            &[("png", "image/png")],
            &[("/ppt/media/clip.mp4", "video/mp4")],
        ),
    );
    builder.add(
        "_rels/.rels",
        &rels_xml(&[("rId1", REL_OFFICE_DOCUMENT, "ppt/presentation.xml")]),
    );
    builder.add(
        "ppt/presentation.xml",
        br#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rIdSlide1"/></p:sldIdLst></p:presentation>"#,
    );
    builder.add(
        "ppt/_rels/presentation.xml.rels",
        &rels_xml(&[("rIdSlide1", REL_SLIDE, "slides/slide1.xml")]),
    );

    let mut shapes = String::from(
        "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Title\"/><p:cNvSpPr/>\
         <p:nvPr><p:ph type=\"title\"/></p:nvPr></p:nvSpPr><p:spPr/>\
         <p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>Large Video Deck</a:t></a:r></a:p></p:txBody></p:sp>",
    );
    let mut relationships = Vec::new();
    for index in 0..10 {
        let rid = format!("rId{}", index + 1);
        write!(
            shapes,
            "<p:pic><p:nvPicPr><p:cNvPr id=\"{}\" name=\"Picture {}\" descr=\"Bench {index}\"/>\
             <p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed=\"{rid}\"/></p:blipFill>\
             <p:spPr/></p:pic>",
            index + 10,
            index + 1,
        )
        .unwrap();
        relationships.push((
            rid,
            REL_IMAGE.to_string(),
            format!("../media/image{}.png", index + 1),
        ));
        push_zip_entry(
            &mut builder,
            &format!("ppt/media/image{}.png", index + 1),
            png_payload(32 + index as u32, 32, BASE_DOCX_PAYLOAD_BYTES),
        );
    }
    relationships.push((
        "rIdVideo".to_string(),
        REL_VIDEO.to_string(),
        "../media/clip.mp4".to_string(),
    ));
    let rel_refs: Vec<(&str, &str, &str)> = relationships
        .iter()
        .map(|(id, kind, target)| (id.as_str(), kind.as_str(), target.as_str()))
        .collect();
    let slide = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <p:sld xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" \
         xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
         <p:cSld name=\"Video Deck\"><p:spTree>{shapes}</p:spTree></p:cSld></p:sld>"
    );
    builder.add("ppt/slides/slide1.xml", slide.as_bytes());
    builder.add("ppt/slides/_rels/slide1.xml.rels", &rels_xml(&rel_refs));
    builder.add_zeros("ppt/media/clip.mp4", LARGE_VIDEO_BYTES);
    builder.finish(&[])
}

pub(super) fn build_large_row_xlsx() -> Vec<u8> {
    let mut builder = ZipPackage::new();
    builder.add(
        "[Content_Types].xml",
        &content_types(&[("png", "image/png")], &[]),
    );
    builder.add(
        "_rels/.rels",
        &rels_xml(&[("rId1", REL_OFFICE_DOCUMENT, "xl/workbook.xml")]),
    );
    builder.add(
        "xl/workbook.xml",
        br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Rows" sheetId="1" r:id="rIdSheet1"/></sheets></workbook>"#,
    );
    builder.add(
        "xl/_rels/workbook.xml.rels",
        &rels_xml(&[("rIdSheet1", REL_WORKSHEET, "worksheets/sheet1.xml")]),
    );

    let mut worksheet = String::with_capacity(LARGE_XLSX_ROW_BYTES + 128);
    worksheet.push_str(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>",
    );
    let row =
        "<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>benchmark row text</t></is></c></row>";
    while worksheet.len() < LARGE_XLSX_ROW_BYTES {
        worksheet.push_str(row);
    }
    worksheet.push_str("</sheetData></worksheet>");
    builder.add("xl/worksheets/sheet1.xml", worksheet.as_bytes());
    builder.add(
        "xl/worksheets/_rels/sheet1.xml.rels",
        &rels_xml(&[
            ("rIdDraw1", REL_DRAWING, "../drawings/drawing1.xml"),
            ("rIdDraw2", REL_DRAWING, "../drawings/drawing2.xml"),
        ]),
    );

    let first_drawing = r#"<?xml version="1.0" encoding="UTF-8"?>
<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><xdr:oneCellAnchor><xdr:from><xdr:col>0</xdr:col><xdr:row>0</xdr:row></xdr:from><xdr:pic><xdr:nvPicPr><xdr:cNvPr id="2" name="Picture 1" descr="Bench A1"/><xdr:cNvPicPr/></xdr:nvPicPr><xdr:blipFill><a:blip r:embed="rIdImg1"/></xdr:blipFill><xdr:spPr/></xdr:pic><xdr:clientData/></xdr:oneCellAnchor></xdr:wsDr>"#;
    builder.add("xl/drawings/drawing1.xml", first_drawing.as_bytes());
    builder.add(
        "xl/drawings/_rels/drawing1.xml.rels",
        &rels_xml(&[("rIdImg1", REL_IMAGE, "../media/image1.png")]),
    );
    let second_drawing = r#"<?xml version="1.0" encoding="UTF-8"?>
<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><xdr:twoCellAnchor><xdr:from><xdr:col>1</xdr:col><xdr:row>1</xdr:row></xdr:from><xdr:to><xdr:col>3</xdr:col><xdr:row>3</xdr:row></xdr:to><xdr:pic><xdr:nvPicPr><xdr:cNvPr id="3" name="Picture 2" descr="Bench B2"/><xdr:cNvPicPr/></xdr:nvPicPr><xdr:blipFill><a:blip r:embed="rIdImg2"/></xdr:blipFill><xdr:spPr/></xdr:pic><xdr:clientData/></xdr:twoCellAnchor></xdr:wsDr>"#;
    builder.add("xl/drawings/drawing2.xml", second_drawing.as_bytes());
    builder.add(
        "xl/drawings/_rels/drawing2.xml.rels",
        &rels_xml(&[("rIdImg2", REL_IMAGE, "../media/image2.png")]),
    );
    push_zip_entry(
        &mut builder,
        "xl/media/image1.png",
        png_payload(40, 40, BASE_DOCX_PAYLOAD_BYTES),
    );
    push_zip_entry(
        &mut builder,
        "xl/media/image2.png",
        png_payload(64, 48, BASE_DOCX_PAYLOAD_BYTES),
    );
    builder.finish(&[])
}

pub(super) fn build_ancillary_docx() -> Vec<u8> {
    let mut entries = Vec::with_capacity(ANCILLARY_PART_COUNT + 1);
    entries.push((
        "word/header1.xml".to_string(),
        b"<w:hdr xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"/>"
            .to_vec(),
    ));
    for index in 0..ANCILLARY_PART_COUNT {
        entries.push((
            format!("word/header{}.xml", index + 2),
            format!(
                "<w:hdr xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:p><w:r><w:t>Ancillary {index}</w:t></w:r></w:p></w:hdr>"
            )
            .into_bytes(),
        ));
    }
    let entry_refs: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(name, body)| (name.as_str(), body.clone()))
        .collect();
    build_docx(
        10,
        false,
        &[("rIdHeader", REL_HEADER, "header1.xml")],
        &entry_refs,
        &[],
    )
}

// --- HTML fixtures -----------------------------------------------------------

fn html_shell(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{title}</title></head><body>{body}</body></html>"
    )
}

fn tiny_png_data_url(width: u32, total_len: usize) -> String {
    let payload = png_payload(width, 16, total_len);
    format!("data:image/png;base64,{}", STANDARD.encode(payload))
}

pub(super) fn build_external_url_heavy(target: usize) -> (Vec<u8>, usize) {
    let data_image = tiny_png_data_url(8, BASE_HTML_TINY_PAYLOAD_BYTES);
    let prefix = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                  <title>External heavy</title></head><body><h1>External</h1><main>";
    let unit = "<p><img src=\"https://example.com/assets/photo.png\" alt=\"external\">\
                <img src=\"/relative/path/image.png\"><span>Filler prose for the streaming \
                scan across the page body without any embeddable data URL.</span></p>\n";
    let suffix = format!("</main><h2>End</h2><img src=\"{data_image}\"></body></html>");
    let html = fill_to_target(prefix, unit, &suffix, target);
    (html.into_bytes(), 1)
}

pub(super) fn build_malformed_heavy(target: usize) -> (Vec<u8>, usize) {
    let data_image = tiny_png_data_url(9, BASE_HTML_TINY_PAYLOAD_BYTES);
    let mut prefix = String::from(
        "<!DOCTYPE html><html><head><title>Malformed heavy</title></head>\
         <body><h1>Malformed</h1><main>",
    );
    for index in 0..10 {
        write!(prefix, "<img src=\"data:image/png;base64,@@@@{}\">", index).unwrap();
    }
    let unit = "<div><span><p class=unclosed>text &bogus; << <> \
                <!-- broken -- comment --> <a href=\"/x?a=1&b=2\">link</a> \
                <script>var x = '<img src=\"https://example.com/hidden.png\">';</script>\
                <style>.x { background: url(\"https://example.com/bg.png\") }</style>\
                <table><tr><td>cell<td>cell</table></span></div>\n";
    let suffix = format!("</main><img src=\"{data_image}\"></body></html>");
    let html = fill_to_target(&prefix, unit, &suffix, target);
    (html.into_bytes(), 1)
}

pub(super) fn build_many_tiny(target: usize) -> (Vec<u8>, usize) {
    let mut html = String::with_capacity(target + 256);
    html.push_str(
        "<!DOCTYPE html><html lang=\"en\"><head><title>Many tiny</title></head><body><h1>Tiny</h1>",
    );
    let mut count = 0usize;
    while html.len() < target {
        let width = 16 + count as u32;
        let url = tiny_png_data_url(width, BASE_HTML_TINY_PAYLOAD_BYTES);
        writeln!(html, "<img src=\"{url}\">").unwrap();
        count += 1;
    }
    html.push_str("</body></html>");
    let admitted = count.min(MANY_TINY_MAX_IMAGES);
    (html.into_bytes(), admitted)
}

pub(super) fn build_repeated_tiny(target: usize) -> (Vec<u8>, usize) {
    let data_image = tiny_png_data_url(16, BASE_HTML_TINY_PAYLOAD_BYTES);
    let prefix = html_shell("Early max", "<h1>Early</h1>");
    let unit = format!("<img src=\"{data_image}\">\n");
    let html = fill_to_target(&prefix, &unit, "", target);
    (html.into_bytes(), 1)
}

pub(super) fn build_single_cap_sized() -> (Vec<u8>, usize) {
    let payload = png_payload(640, 480, SINGLE_IMAGE_PAYLOAD_BYTES);
    let url = format!("data:image/png;base64,{}", STANDARD.encode(payload));
    let html = html_shell("Single cap", &format!("<h1>Cap</h1><img src=\"{url}\">"));
    (html.into_bytes(), 1)
}

fn svg_payload() -> Vec<u8> {
    let mut svg =
        String::from("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"256\" height=\"256\">");
    while svg.len() < SVG_PAYLOAD_BYTES - "</svg>".len() {
        svg.push_str("<rect x=\"0\" y=\"0\" width=\"1\" height=\"1\"/>");
    }
    svg.push_str("</svg>");
    svg.into_bytes()
}

pub(super) fn svg_payload_len() -> usize {
    svg_payload().len()
}

pub(super) fn build_svg_encoded(percent: bool) -> (Vec<u8>, usize) {
    let payload = svg_payload();
    let url = if percent {
        format!("data:image/svg+xml,{}", percent_encode(&payload))
    } else {
        format!("data:image/svg+xml;base64,{}", STANDARD.encode(&payload))
    };
    let html = html_shell("SVG", &format!("<h1>SVG</h1><img src=\"{url}\">"));
    (html.into_bytes(), 1)
}

pub(super) fn build_deep_nesting(target: usize) -> (Vec<u8>, usize) {
    const DEPTH: usize = 128;
    let data_image = tiny_png_data_url(12, BASE_HTML_TINY_PAYLOAD_BYTES);
    let prefix = format!(
        "<!DOCTYPE html><html><head><title>Deep nesting</title></head><body>{}",
        "<div class=\"layer\">".repeat(DEPTH)
    );
    let unit =
        "<p>Deeply nested paragraph text with <em>inline</em> markup and entities &amp; more.</p>";
    let suffix = format!(
        "{}<img src=\"{data_image}\"></body></html>",
        "</div>".repeat(DEPTH)
    );
    let html = fill_to_target(&prefix, unit, &suffix, target);
    (html.into_bytes(), 1)
}
