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

/// A stored (method 0, no compression) zip of the given parts: the
/// container identity without any deflate dependency. CRC-32 is computed
/// with a small table-driven implementation (independent of the crate's
/// production checksum dependency) so the 65 MiB budget fixtures do not
/// spend minutes in the bitwise loop under the debug test profile;
/// correctness matters only so the archive reads as well-formed to anydoc's
/// package reader, which keys on part names, never on file content.
pub(super) fn zip_of(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let flagged: Vec<(&str, &[u8], u16)> = parts.iter().map(|(n, d)| (*n, *d, 0)).collect();
    zip_of_with_flags(&flagged)
}

/// [`zip_of`] with each entry's general-purpose flag word: the one builder for
/// containers whose parts declare encryption or a data descriptor.
pub(super) fn zip_of_with_flags(parts: &[(&str, &[u8], u16)]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        const TABLE: [u32; 256] = {
            let mut table = [0u32; 256];
            let mut index = 0usize;
            while index < 256 {
                let mut value = index as u32;
                let mut bit = 0;
                while bit < 8 {
                    value = if value & 1 != 0 {
                        (value >> 1) ^ 0xEDB8_8320
                    } else {
                        value >> 1
                    };
                    bit += 1;
                }
                table[index] = value;
                index += 1;
            }
            table
        };
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc = (crc >> 8) ^ TABLE[((crc ^ byte as u32) & 0xFF) as usize];
        }
        !crc
    }
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data, flags) in parts {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let name = name.as_bytes();
        // local file header: stored, no timestamps
        out.extend(b"PK\x03\x04");
        out.extend(20u16.to_le_bytes()); // version needed
        out.extend(flags.to_le_bytes());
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
        central.extend(flags.to_le_bytes());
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

/// A package whose content-types part claims deflate but carries invalid
/// compressed bytes. CRC and offsets remain otherwise well-formed.
pub(super) fn invalid_deflated_metadata() -> Vec<u8> {
    let mut bytes = zip_of(&[("[Content_Types].xml", b"<Types/>")]);
    bytes[8..10].copy_from_slice(&8u16.to_le_bytes());
    let central = bytes
        .windows(4)
        .position(|window| window == ZIP_CENTRAL_SIG)
        .expect("zip_of writes a central directory");
    bytes[central + 10..central + 12].copy_from_slice(&8u16.to_le_bytes());
    bytes
}

/// A CFB (OLE) container node for [`cfb_container`].
pub(super) enum CfbNode {
    /// A stream's bytes.
    Stream(Vec<u8>),
    /// A storage holding nested names: the shape a VBA project and its
    /// `PROJECT`/`VBA` children take.
    Storage(Vec<(&'static str, CfbNode)>),
}

/// Assemble a deterministic [MS-CFB] version 3 compound file from a tree of
/// root-level names: storages nest, and every stream lands in the mini stream
/// or in regular sectors by its own length.
///
/// The container is written by the `cfb` crate the production readers open
/// with, so a fixture cannot encode a hand-rolled understanding of the format:
/// the mini stream, the FAT, and the directory trees are the library's. No
/// timestamp is stamped unless a test asks for one, and none here does, so the
/// bytes are deterministic.
pub(super) fn cfb_container(tree: Vec<(&'static str, CfbNode)>) -> Vec<u8> {
    fn add(root: &mut cfb::CompoundFile<std::io::Cursor<Vec<u8>>>, path: &str, node: CfbNode) {
        match node {
            CfbNode::Storage(children) => {
                root.create_storage(path).expect("a fresh storage path");
                for (name, child) in children {
                    add(root, &format!("{path}/{name}"), child);
                }
            }
            CfbNode::Stream(data) => {
                use std::io::Write as _;
                let mut stream = root.create_stream(path).expect("a fresh stream path");
                stream.write_all(&data).expect("an in-memory stream write");
            }
        }
    }

    let mut root =
        cfb::CompoundFile::create_with_version(cfb::Version::V3, std::io::Cursor::new(Vec::new()))
            .expect("an in-memory compound file");
    for (name, node) in tree {
        add(&mut root, name, node);
    }
    root.flush().expect("an in-memory flush");
    root.into_inner().into_inner()
}

/// A compound file with one named stream of junk bytes: the container-identity
/// pins (a stream name and nothing else). The content is junk on purpose: a
/// stream name is what these fixtures test, not any parser's success on fake
/// document bytes.
pub(super) fn ole_with_stream(name: &'static str) -> Vec<u8> {
    cfb_container(vec![(name, CfbNode::Stream(vec![b'J'; 4096]))])
}

/// A reader that counts the bytes it is asked for, so a bounded pass can be
/// proved to read a fraction of a large container instead of all of it.
pub(super) struct CountingReader {
    inner: std::io::Cursor<Vec<u8>>,
    bytes_read: usize,
}

impl CountingReader {
    pub(super) fn new(bytes: Vec<u8>) -> Self {
        Self {
            inner: std::io::Cursor::new(bytes),
            bytes_read: 0,
        }
    }

    pub(super) fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    pub(super) fn len(&self) -> u64 {
        self.inner.get_ref().len() as u64
    }
}

impl std::io::Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.bytes_read += read;
        Ok(read)
    }
}

impl std::io::Seek for CountingReader {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(position)
    }
}

/// A reader whose seeks fail after a chosen number have succeeded.
pub(super) struct FailingSeekReader {
    inner: std::io::Cursor<Vec<u8>>,
    successful_seeks: usize,
    fail_after: usize,
}

impl FailingSeekReader {
    pub(super) fn new(bytes: Vec<u8>, fail_after: usize) -> Self {
        Self {
            inner: std::io::Cursor::new(bytes),
            successful_seeks: 0,
            fail_after,
        }
    }

    pub(super) fn len(&self) -> u64 {
        self.inner.get_ref().len() as u64
    }
}

impl std::io::Read for FailingSeekReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl std::io::Seek for FailingSeekReader {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        if self.successful_seeks == self.fail_after {
            return Err(std::io::Error::other("injected seek failure"));
        }
        self.successful_seeks += 1;
        self.inner.seek(position)
    }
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

/// Deterministic pseudo-random bytes that deflate cannot compress below their
/// raw length, so a prefix-boundary fixture genuinely places later ZIP entries
/// past `SNIFF_PREFIX_BYTES`.
pub(super) fn incompressible_bytes(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Build a stored ZIP whose central-directory region (`len - cd_start`) equals
/// `target_region_len` bytes to the exact byte, using at most ~280 entries.
pub(super) fn zip_with_exact_region_len(target_region_len: usize, with_macro: bool) -> Vec<u8> {
    const CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
    let mut base_entries: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", CONTENT_TYPES),
        ("word/document.xml", b"<w:document/>"),
    ];
    if with_macro {
        base_entries.push(("word/vbaProject.bin", b"project"));
    }
    let mut out = Vec::new();
    let mut local_offsets: Vec<u32> = Vec::new();
    for &(name, data) in &base_entries {
        local_offsets.push(out.len() as u32);
        write_stored_local(&mut out, name.as_bytes(), data);
    }

    let base_cd_size: usize = base_entries.iter().map(|(n, _)| 46 + n.len()).sum();
    let mut remaining = target_region_len
        .checked_sub(22 + base_cd_size)
        .expect("target_region_len must exceed base records + EOCD");
    let mut filler_comments: Vec<usize> = Vec::new();
    let filler_fixed = 46 + 5; // "f0000"
    while remaining > filler_fixed + usize::from(u16::MAX) {
        filler_comments.push(usize::from(u16::MAX));
        remaining -= filler_fixed + usize::from(u16::MAX);
    }
    if remaining < filler_fixed {
        let borrow = filler_fixed - remaining;
        let last = filler_comments
            .last_mut()
            .expect("target_region_len needs at least one filler record");
        *last -= borrow;
        remaining += borrow;
    }
    filler_comments.push(remaining - filler_fixed);

    let mut filler_names: Vec<String> = Vec::with_capacity(filler_comments.len());
    let mut filler_offsets: Vec<u32> = Vec::with_capacity(filler_comments.len());
    for i in 0..filler_comments.len() {
        let name = format!("f{i:04}");
        filler_offsets.push(out.len() as u32);
        write_stored_local(&mut out, name.as_bytes(), b"");
        filler_names.push(name);
    }

    let cd_start = out.len();
    for ((name, data), offset) in base_entries.iter().zip(local_offsets) {
        write_stored_cd(&mut out, name.as_bytes(), data, offset, &[]);
    }
    let comment_buf = vec![b'c'; usize::from(u16::MAX)];
    for ((name, &comment_len), offset) in filler_names
        .iter()
        .zip(&filler_comments)
        .zip(filler_offsets)
    {
        write_stored_cd(
            &mut out,
            name.as_bytes(),
            b"",
            offset,
            &comment_buf[..comment_len],
        );
    }
    let cd_size = out.len() - cd_start;
    let total = (base_entries.len() + filler_names.len()) as u16;
    write_eocd(&mut out, total, total, cd_size as u32, cd_start as u32, &[]);
    assert_eq!(out.len() - cd_start, target_region_len);
    out
}

/// A valid ZIP whose real central directory exceeds the 1 MiB tail window and
/// carries a forged EOCD inside a tail-window central-directory entry's comment
/// pointing at one clean filler entry.
pub(super) fn zip_with_tail_decoy_eocd(with_macro: bool) -> (Vec<u8>, usize) {
    const CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("[Content_Types].xml".to_string(), CONTENT_TYPES.to_vec()),
        ("word/document.xml".to_string(), b"<w:document/>".to_vec()),
    ];
    if with_macro {
        entries.push(("word/vbaProject.bin".to_string(), b"macro-project".to_vec()));
    }
    let pad = "a".repeat(240);
    for i in 0..4_500 {
        entries.push((format!("filler/{pad}{i:06}.txt"), Vec::new()));
    }

    let mut out = Vec::new();
    let mut local_offsets: Vec<u32> = Vec::with_capacity(entries.len());
    for (name, data) in &entries {
        local_offsets.push(out.len() as u32);
        write_stored_local(&mut out, name.as_bytes(), data);
    }

    let cd_start = out.len();
    let mut cd_offsets: Vec<u32> = Vec::with_capacity(entries.len());
    let target = entries.len() - 2;
    for (idx, ((name, data), offset)) in entries.iter().zip(local_offsets).enumerate() {
        cd_offsets.push(out.len() as u32);
        let mut comment = Vec::new();
        if idx + 1 == entries.len() {
            write_eocd(&mut comment, 1, 1, 0, cd_offsets[target], &[]);
        }
        write_stored_cd(&mut out, name.as_bytes(), data, offset, &comment);
    }
    let cd_size = out.len() - cd_start;
    let count = entries.len() as u16;
    write_eocd(&mut out, count, count, cd_size as u32, cd_start as u32, &[]);
    assert!(cd_start < out.len() - crate::zip_audit::SEEK_TAIL_WINDOW_BYTES);
    (out, cd_start)
}

/// A valid ZIP whose real EOCD carries a forged 22-byte EOCD inside its own
/// comment.
pub(super) fn zip_with_eocd_comment_decoy(
    payload_padding: usize,
    cd_padding_entries: usize,
    with_macro: bool,
    decoy_on_disk: u16,
    decoy_total: u16,
    decoy_cd_offset: u32,
) -> Vec<u8> {
    const CONTENT_TYPES: &[u8] = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("[Content_Types].xml".to_string(), CONTENT_TYPES.to_vec()),
        ("word/document.xml".to_string(), b"<w:document/>".to_vec()),
    ];
    if with_macro {
        entries.push(("word/vbaProject.bin".to_string(), b"macro-project".to_vec()));
    }
    if payload_padding > 0 {
        entries.push((
            "word/media/pad.bin".to_string(),
            vec![b'z'; payload_padding],
        ));
    }
    let pad = "b".repeat(240);
    for i in 0..cd_padding_entries {
        entries.push((format!("filler/{pad}{i:06}.txt"), Vec::new()));
    }

    let mut out = Vec::new();
    let mut local_offsets: Vec<u32> = Vec::with_capacity(entries.len());
    for (name, data) in &entries {
        local_offsets.push(out.len() as u32);
        write_stored_local(&mut out, name.as_bytes(), data);
    }
    let cd_start = out.len();
    for ((name, data), offset) in entries.iter().zip(local_offsets) {
        write_stored_cd(&mut out, name.as_bytes(), data, offset, &[]);
    }
    let cd_size = out.len() - cd_start;
    let mut comment = Vec::new();
    write_eocd(
        &mut comment,
        decoy_on_disk,
        decoy_total,
        0,
        decoy_cd_offset,
        &[],
    );
    let count = entries.len() as u16;
    write_eocd(
        &mut out,
        count,
        count,
        cd_size as u32,
        cd_start as u32,
        &comment,
    );
    out
}

pub(super) fn write_stored_local(out: &mut Vec<u8>, name: &[u8], data: &[u8]) {
    let len = data.len() as u32;
    out.extend_from_slice(&ZIP_LOCAL_HEADER_SIG);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(data);
}

pub(super) fn write_stored_cd(
    out: &mut Vec<u8>,
    name: &[u8],
    data: &[u8],
    local_offset: u32,
    comment: &[u8],
) {
    let len = data.len() as u32;
    out.extend_from_slice(&ZIP_CENTRAL_SIG);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&local_offset.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(comment);
}

pub(super) fn write_eocd(
    out: &mut Vec<u8>,
    on_disk: u16,
    total: u16,
    cd_size: u32,
    cd_offset: u32,
    comment: &[u8],
) {
    out.extend_from_slice(&ZIP_EOCD_SIG);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&on_disk.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
}
