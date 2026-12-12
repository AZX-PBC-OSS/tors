//! Deterministic in-memory fixtures shared by more than one domain: the ZIP and
//! OLE container builders, the PDF page builders, and the conversion helper.

use super::*;

/// The committed legacy OLE corpus (`tests/legacy_corpus/`): real Word 6.0/95,
/// BIFF, and PowerPoint 97 bytes that no in-test builder can fake. The relative
/// path is from this file, so the fixture moves with its reader.
pub(super) const LEGACY_DOC: &[u8] = include_bytes!("../../../tests/legacy_corpus/t.doc");
pub(super) const LEGACY_XLS: &[u8] = include_bytes!("../../../tests/legacy_corpus/book3.xls");
pub(super) const LEGACY_PPT: &[u8] = include_bytes!("../../../tests/legacy_corpus/deck3.ppt");

/// The polluted-head HTML fixture: title, style, and script all noise a
/// web-page converter must not let into the body markdown, around a
/// structure-bearing body.
pub(super) const POLLUTED_HTML: &str = "<!DOCTYPE html>\
<html><head><title>Page Title</title>\
<style>body { color: red; }</style>\
<script>console.log(\"tracking junk\")</script></head>\
<body><h1>Real Heading</h1>\
<p>See the <a href=\"https://handbook.example.com/torque\">field handbook</a> for caf&#233; tables.</p>\
<ul><li>first checkpoint</li><li><ul><li>nested detail</li></ul></li></ul>\
<table><tr><th>Unit</th><th>Status</th></tr><tr><td>T-101</td><td>healthy</td></tr></table>\
</body></html>";

/// A hand-built [MS-CFB] (OLE) compound file with one named stream:
/// the minimal container: 512-byte header, one FAT sector, one
/// directory sector (Root Entry + the stream), then 8 sectors of junk
/// stream data (exactly the mini-stream cutoff, so the stream lives in
/// regular sectors and no mini FAT is needed). The byte layout was
/// verified parseable by cfb (anydoc's OLE reader) through the
/// installed wheel before being pinned here; the stream's content is
/// junk on purpose: these pins are about container identity, not about
/// any parser's success on fake BIFF bytes.
pub(super) fn ole_with_stream(name: &str) -> Vec<u8> {
    const SECTOR: usize = 512;
    const FREE: u32 = 0xFFFF_FFFF;
    const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
    const FAT_SECT: u32 = 0xFFFF_FFFD;
    const STREAM_SECTORS: usize = 8;

    fn dirent(name: &str, kind: u8, child: u32, start: u32, size: u64) -> [u8; 128] {
        let mut entry = [0u8; 128];
        let mut encoded: Vec<u16> = name.encode_utf16().collect();
        encoded.push(0);
        for (i, unit) in encoded.iter().enumerate() {
            entry[2 * i..2 * i + 2].copy_from_slice(&unit.to_le_bytes());
        }
        entry[64..66].copy_from_slice(&((encoded.len() * 2) as u16).to_le_bytes());
        entry[66] = kind;
        entry[67] = 1; // black
        entry[68..72].copy_from_slice(&FREE.to_le_bytes()); // left sibling
        entry[72..76].copy_from_slice(&FREE.to_le_bytes()); // right sibling
        entry[76..80].copy_from_slice(&child.to_le_bytes());
        entry[116..120].copy_from_slice(&start.to_le_bytes());
        entry[120..128].copy_from_slice(&size.to_le_bytes());
        entry
    }

    let data = [b'J'; STREAM_SECTORS * SECTOR];
    let mut fat = [FREE; 128];
    fat[0] = FAT_SECT;
    fat[1] = END_OF_CHAIN; // the directory sector's chain
    for i in 0..STREAM_SECTORS {
        fat[2 + i] = if i == STREAM_SECTORS - 1 {
            END_OF_CHAIN
        } else {
            (3 + i) as u32
        };
    }
    let mut header = vec![0u8; SECTOR];
    header[0..8].copy_from_slice(&OLE_MAGIC);
    header[24..26].copy_from_slice(&0x003Eu16.to_le_bytes()); // minor version
    header[26..28].copy_from_slice(&3u16.to_le_bytes()); // version 3
    header[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes()); // little-endian
    header[30..32].copy_from_slice(&9u16.to_le_bytes()); // 512-byte sectors
    header[32..34].copy_from_slice(&6u16.to_le_bytes()); // 64-byte mini sectors
    header[44..48].copy_from_slice(&1u32.to_le_bytes()); // one FAT sector
    header[48..52].copy_from_slice(&1u32.to_le_bytes()); // directory at sector 1
    header[56..60].copy_from_slice(&0x1000u32.to_le_bytes()); // mini-stream cutoff
    header[60..64].copy_from_slice(&END_OF_CHAIN.to_le_bytes()); // no mini FAT
    header[68..72].copy_from_slice(&END_OF_CHAIN.to_le_bytes()); // no DIFAT chain
    header[76..80].copy_from_slice(&0u32.to_le_bytes()); // DIFAT[0]: the FAT is sector 0
    for slot in 1..109 {
        header[76 + 4 * slot..80 + 4 * slot].copy_from_slice(&FREE.to_le_bytes());
    }
    let mut out = header;
    for entry in fat {
        out.extend(entry.to_le_bytes());
    }
    out.extend(dirent("Root Entry", 5, 1, END_OF_CHAIN, 0));
    out.extend(dirent(name, 2, FREE, 2, data.len() as u64));
    out.extend([0u8; 128]); // the sector's two unallocated entries
    out.extend([0u8; 128]);
    out.extend(data);
    out
}

/// A stored (method 0, no compression) zip of the given parts: the
/// container identity without any deflate dependency. CRC-32 is
/// computed bitwise for implementation independence from the crate's
/// production checksum dependency; correctness matters only so the
/// archive reads as well-formed to anydoc's package reader, which keys
/// on part names, never on file content.
pub(super) fn zip_of(parts: &[(&str, &[u8])]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in parts {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let name = name.as_bytes();
        // local file header: stored, no flags, no timestamps
        out.extend(b"PK\x03\x04");
        out.extend(20u16.to_le_bytes()); // version needed
        out.extend(0u16.to_le_bytes()); // flags
        out.extend(0u16.to_le_bytes()); // method: stored
        out.extend(0u16.to_le_bytes()); // time
        out.extend(0u16.to_le_bytes()); // date
        out.extend(crc.to_le_bytes());
        out.extend((data.len() as u32).to_le_bytes()); // compressed
        out.extend((data.len() as u32).to_le_bytes()); // uncompressed
        out.extend((name.len() as u16).to_le_bytes());
        out.extend(0u16.to_le_bytes()); // extra length
        out.extend(name);
        out.extend(*data);
        central.extend(b"PK\x01\x02");
        central.extend(20u16.to_le_bytes()); // version made by
        central.extend(20u16.to_le_bytes()); // version needed
        central.extend(0u16.to_le_bytes()); // flags
        central.extend(0u16.to_le_bytes()); // method: stored
        central.extend(0u16.to_le_bytes()); // time
        central.extend(0u16.to_le_bytes()); // date
        central.extend(crc.to_le_bytes());
        central.extend((data.len() as u32).to_le_bytes()); // compressed
        central.extend((data.len() as u32).to_le_bytes()); // uncompressed
        central.extend((name.len() as u16).to_le_bytes());
        central.extend(0u16.to_le_bytes()); // extra length
        central.extend(0u16.to_le_bytes()); // comment length
        central.extend(0u16.to_le_bytes()); // disk start
        central.extend(0u16.to_le_bytes()); // internal attributes
        central.extend(0u32.to_le_bytes()); // external attributes
        central.extend(offset.to_le_bytes()); // local header offset
        central.extend(name);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend(&central);
    out.extend(b"PK\x05\x06");
    out.extend(0u16.to_le_bytes()); // this disk
    out.extend(0u16.to_le_bytes()); // central-directory disk
    out.extend((parts.len() as u16).to_le_bytes()); // entries on this disk
    out.extend((parts.len() as u16).to_le_bytes()); // total entries
    out.extend(cd_size.to_le_bytes());
    out.extend(cd_offset.to_le_bytes());
    out.extend(0u16.to_le_bytes()); // comment length
    out
}

/// A minimal readable docx (the committed-corpus generator's shape):
/// [Content_Types].xml + word/document.xml with one paragraph.
pub(super) fn write_docx_bytes() -> Vec<u8> {
    let document = b"<?xml version=\"1.0\"?>\n<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>Torque figures</w:t></w:r></w:p></w:body></w:document>";
    let content_types = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
    zip_of(&[
        ("[Content_Types].xml", content_types),
        ("word/document.xml", document),
    ])
}

/// Wrap an object graph in the hand-built xref/trailer layout
/// (`pdf_impl`'s test module pins that layout; this one only needs a
/// document the pdf lane can actually convert).
pub(super) fn pdf_objects(objects: &[&[u8]]) -> Vec<u8> {
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![0usize];
    for (number, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", number + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets[1..] {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// A content-stream object around `content`.
pub(super) fn content_stream(content: &str) -> Vec<u8> {
    let mut v = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
    v.extend_from_slice(content.as_bytes());
    v.extend(b"\nendstream");
    v
}

/// A minimal readable two-page PDF (one Helvetica line per page).
pub(super) fn two_page_pdf(first: &str, second: &str) -> Vec<u8> {
    let s1 = content_stream(&format!("BT /F1 12 Tf 50 700 Td ({first}) Tj ET"));
    let s2 = content_stream(&format!("BT /F1 12 Tf 50 700 Td ({second}) Tj ET"));
    pdf_objects(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &s1,
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 7 0 R >>",
            &s2,
        ])
}

/// A minimal readable one-page PDF around `content`.
pub(super) fn one_page_pdf(content: &str) -> Vec<u8> {
    let stream = content_stream(content);
    pdf_objects(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &stream,
        ])
}

/// The must-fail probe: a conversion that succeeds is a test bug, not
/// an engine property. The name rides along so the extension fallback
/// and the error's named input both behave as in the payload.
pub(super) fn convert_err(name: &str, bytes: &[u8]) -> DocumentError {
    match to_markdown(bytes.to_vec(), Some(name), None, Backend::Auto, None) {
        Err(err) => err,
        Ok(_) => panic!("{name} converted, expected an error"),
    }
}
