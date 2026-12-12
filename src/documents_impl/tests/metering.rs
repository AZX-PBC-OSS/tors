//! Read metering: the bounded reader, the provisional read ceilings, and the
//! geometry surface's own metering and pre-read probe.

use super::*;

#[test]
fn read_bounded_exactly_at_ceiling_is_accepted() {
    use std::io::Cursor;
    let (bytes, over) =
        super::read_bounded_into(Cursor::new(vec![7u8; 200]), Vec::new(), 200).unwrap();
    assert_eq!(bytes.len(), 200);
    assert!(!over);
}

#[test]
fn read_bounded_one_past_ceiling_is_flagged() {
    use std::io::Cursor;
    let (_, over) = super::read_bounded_into(Cursor::new(vec![7u8; 201]), Vec::new(), 200).unwrap();
    assert!(over);
}

#[test]
fn read_bounded_infinite_stream_uses_bounded_geometric_growth() {
    use std::io::Read as _;
    // io::repeat is infinite; bounded geometric growth must stop at
    // ceiling + 1 and never allocate past ceiling + 1.
    let r: std::io::Repeat = std::io::repeat(0u8);
    let (bytes, over) = super::read_bounded_into(r.take(u64::MAX), Vec::new(), 1_000_000).unwrap();
    assert!(over);
    assert_eq!(bytes.len(), 1_000_001);
    assert!(
        bytes.capacity() <= 1_000_000 + 1,
        "capacity {} overshot ceiling + 1",
        bytes.capacity()
    );
}

#[test]
fn read_bounded_empty_reader_returns_empty() {
    use std::io::Cursor;
    let (bytes, over) =
        super::read_bounded_into(Cursor::new(Vec::<u8>::new()), Vec::new(), 200).unwrap();
    assert!(bytes.is_empty());
    assert!(!over);
}

#[test]
fn read_bounded_continues_from_a_prefix() {
    use std::io::Cursor;
    // buf already holds 3 bytes (a "prefix"); reader adds 2 more; ceiling 10.
    let (bytes, over) =
        super::read_bounded_into(Cursor::new(vec![9u8; 2]), vec![1u8, 2, 3], 10).unwrap();
    assert_eq!(bytes, vec![1, 2, 3, 9, 9]);
    assert!(!over);
}

const PROVISIONAL_FALLBACK: usize = 512 * 1024 * 1024;

#[test]
fn provisional_csv_prefix_picks_the_metered_ceiling() {
    // Two comma lines: the CSV heuristic routes to the anydoc lane.
    let prefix = b"unit,status\na,ok\nb,ok\n";
    let c = provisional_read_ceiling(
        prefix,
        Some("data.csv"),
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
}

#[test]
fn provisional_pdf_prefix_stays_unmetered() {
    let c = provisional_read_ceiling(
        b"%PDF-1.4\n...",
        Some("x.pdf"),
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, PROVISIONAL_FALLBACK);
}

#[test]
fn provisional_html_prefix_meters() {
    // The HTML lane amplifies at a measured ~23x input (a 48 MiB doctype
    // HTML peaked at 1118 MiB): it meters like anydoc/office_oxide, and
    // the fallback is the pdf lane's alone.
    let c = provisional_read_ceiling(
        b"<!doctype html><html><body>\n<h1>t</h1>\n",
        Some("x.html"),
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
}

// --- the geometry surface's own read metering and pre-read probe
// --- (keyed on the geometry capability table rather than conversion
// --- routing so no-geometry lanes stay unmetered) ---------------------

#[test]
fn the_geometry_ceiling_meters_the_office_and_message_rows() {
    // office row: the amplifying lane — the 32 MiB default. Both
    // resolution paths: an explicit format= (the bytes never
    // consulted) and the name-hint fallback (the bytes carry no
    // positive marker).
    assert_eq!(
        provisional_geometry_read_ceiling(
            b"\x00\x01",
            None,
            Some("docx"),
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        ),
        DEFAULT_ANYDOC_INPUT_LIMIT
    );
    assert_eq!(
        provisional_geometry_read_ceiling(
            b"\x00\x01",
            Some("a.docx"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        ),
        DEFAULT_ANYDOC_INPUT_LIMIT
    );
    // the pdf row: no default ceiling (pdf_oxide's own limits govern)
    assert_eq!(
        provisional_geometry_read_ceiling(
            b"%PDF-1.4\n...",
            Some("x.pdf"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        ),
        PROVISIONAL_FALLBACK
    );
    // the no-geometry row: no engine runs, no default ceiling — the
    // parity case the conversion table's ceiling broke (a 40 MiB html
    // answered [None] on data= and refused on path=). `.msg` is that
    // row's exception: it shares the OLE header with the office
    // containers, so a content-resolved or name-hinted message meters
    // exactly as the conversion lane does.
    for (bytes, hint) in [
        (&b"<!doctype html><html><body>\n<h1>t</h1>\n"[..], "x.html"),
        (b"unit,status\na,ok\n", "x.csv"),
        (b"{\\rtf1\\ansi x}", "x.rtf"),
    ] {
        assert_eq!(
            provisional_geometry_read_ceiling(
                bytes,
                Some(hint),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            PROVISIONAL_FALLBACK,
            "{hint}"
        );
    }
    // ZIP-based no-geometry rows (ODT/ODS/ODP/EPUB) whose central
    // directory lies past the sniff prefix stay unmetered on geometry
    // across every backend (preserving `path=`/`data=` parity), while the
    // conversion spine keeps metering all ZIP containers at 32 MiB and
    // `.pdf`-renamed ZIP containers stay metered on both spines.
    let truncated_zip = b"PK\x03\x04\x14\x00\x00\x00truncated";
    for hint in ["a.odt", "a.ods", "a.odp", "a.epub"] {
        for backend in [Backend::Auto, Backend::Oxide, Backend::Anydoc] {
            assert_eq!(
                provisional_geometry_read_ceiling(
                    truncated_zip,
                    Some(hint),
                    None,
                    backend,
                    PROVISIONAL_FALLBACK,
                ),
                PROVISIONAL_FALLBACK,
                "geometry ceiling must stay unmetered for truncated ZIP {hint} under {backend:?}"
            );
        }
        assert_eq!(
            provisional_read_ceiling(
                truncated_zip,
                Some(hint),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT,
            "conversion ceiling must still meter truncated ZIP {hint}"
        );
        // OLE containers cannot be ODT/ODS/ODP/EPUB and stay metered on
        // geometry even under those extensions.
        assert_eq!(
            provisional_geometry_read_ceiling(
                b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1truncated",
                Some(hint),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT,
            "geometry ceiling must meter OLE container named {hint}"
        );
    }
    assert_eq!(
        provisional_read_ceiling(
            truncated_zip,
            Some("a.pdf"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        ),
        DEFAULT_ANYDOC_INPUT_LIMIT,
        "conversion ceiling must meter truncated ZIP named a.pdf"
    );
    assert_eq!(
        provisional_geometry_read_ceiling(
            truncated_zip,
            Some("a.pdf"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        ),
        DEFAULT_ANYDOC_INPUT_LIMIT,
        "geometry ceiling must meter truncated ZIP named a.pdf"
    );
    assert_eq!(
        provisional_geometry_read_ceiling(
            b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
            Some("a.msg"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        ),
        DEFAULT_ANYDOC_INPUT_LIMIT
    );
    // unresolvable: meters — the safe direction (the office leg's
    // post-read default still binds if the full bytes resolve there)
    assert_eq!(
        provisional_geometry_read_ceiling(
            b"\x00\x01\x02",
            Some("blob.bin"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        ),
        DEFAULT_ANYDOC_INPUT_LIMIT
    );
    // and the office row meters under anydoc too (the refusal would
    // fire pre-read at the binding; the ceiling stays consistent)
    assert_eq!(
        provisional_geometry_read_ceiling(
            b"PK\x03\x04",
            Some("a.xlsx"),
            None,
            Backend::Anydoc,
            PROVISIONAL_FALLBACK,
        ),
        DEFAULT_ANYDOC_INPUT_LIMIT
    );
}

#[test]
fn the_geometry_probe_refuses_the_served_rows_and_defers_the_unresolvable() {
    // resolved to a served row under anydoc: the refusal, naming the
    // container the bytes are
    let err =
        probe_geometry_capability(b"%PDF-1.4\n", Some("x.pdf"), None, Backend::Anydoc).unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot serve the declared page-box geometry"),
        "{err:?}"
    );
    let docx = write_docx_bytes();
    let err = probe_geometry_capability(&docx, Some("a.docx"), None, Backend::Anydoc).unwrap_err();
    assert!(err.to_string().contains("for docx"), "{err:?}");
    // An extension-only ZIP prefix is not yet a resolved DOCX: its
    // directory may be beyond the probe and change the answer.
    assert_eq!(
        probe_geometry_capability(b"PK\x03\x04", Some("a.docx"), None, Backend::Anydoc).unwrap(),
        None
    );
    // resolved to the no-geometry row under anydoc: no refusal
    assert_eq!(
        probe_geometry_capability(
            b"<!doctype html><html><body>",
            Some("x.html"),
            None,
            Backend::Anydoc,
        )
        .unwrap(),
        Some(Kind::Html)
    );
    // auto/oxide refuse nothing on any row
    assert_eq!(
        probe_geometry_capability(b"%PDF-1.4\n", Some("x.pdf"), None, Backend::Auto).unwrap(),
        Some(Kind::Pdf)
    );
    // unresolvable: Ok(None), deferring refusal until the core resolves
    // the format on the full bytes (resolve format -> capability check)
    assert_eq!(
        probe_geometry_capability(b"garbage", None, None, Backend::Anydoc).unwrap(),
        None
    );
    // an explicit format= decides without the bytes at all
    let err =
        probe_geometry_capability(b"garbage", None, Some("pdf"), Backend::Anydoc).unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot serve the declared page-box geometry"),
        "{err:?}"
    );
}

#[test]
fn the_no_geometry_door_predicate_is_the_tables_row_not_a_second_spelling() {
    for name in [
        "html", "csv", "tsv", "rtf", "epub", "odt", "ods", "odp", "msg",
    ] {
        assert!(is_no_geometry_format(name), "{name}");
    }
    for name in ["pdf", "docx", "xlsx", "pptx", "doc", "xls", "ppt"] {
        assert!(!is_no_geometry_format(name), "{name}");
    }
    // an unknown name is simply not on the row (resolve rejects it
    // later, its own refusal)
    assert!(!is_no_geometry_format("flib"));
}

#[test]
fn provisional_html_prefix_meters_by_content_not_name() {
    // Content beats name: an html-named csv is metered; a csv-named html
    // is metered too — the lane guess reads the prefix's markers.
    let c = provisional_read_ceiling(
        b"<!doctype html><html><body>\n<h1>t</h1>\n",
        Some("x.csv"),
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
}

#[test]
fn provisional_pdf_named_csv_is_metered_by_content() {
    // Content beats name: a .pdf-named CSV must still get the metered ceiling.
    let prefix = b"unit,status\na,ok\nb,ok\n";
    let c = provisional_read_ceiling(
        prefix,
        Some("x.pdf"),
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
}

#[test]
fn provisional_unresolvable_prefix_errs_toward_the_metered_ceiling() {
    // A ZIP local-file header with no central directory cannot be resolved
    // from the prefix, and neither a metered nor an unmetered lane can be
    // told: the read errs SAFE at the metered ceiling, never the fallback.
    // Content that stays unresolvable is refused by resolve() anyway; an
    // extensionless metered file behind a content-blind leader must not
    // buy the fallback (a 64 KiB leader would else defeat read metering).
    let c = provisional_read_ceiling(
        b"PK\x03\x04\x14\x00",
        None,
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
}

#[test]
fn provisional_positively_unmetered_prefix_keeps_the_fallback() {
    // The fallback is reserved for prefixes that POSITIVELY resolve to an
    // unmetered lane (pdf) — here by name hint over pdf content.
    let c = provisional_read_ceiling(
        b"%PDF-1.4\n",
        Some("x.pdf"),
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, PROVISIONAL_FALLBACK);
}

#[test]
fn provisional_partial_last_line_does_not_skew_csv() {
    // A prefix cut mid-line must not miscount; only complete lines are fed.
    let prefix = b"a,b\nc,d\ne,"; // last line incomplete
    let c = provisional_read_ceiling(
        prefix,
        Some("f.csv"),
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT); // still CSV from the two complete lines
}

#[test]
fn read_bounded_usize_max_ceiling_does_not_overflow() {
    use std::io::Cursor;
    const CHUNK: usize = 64 * 1024;
    // The pub reader must be sound at extreme ceilings (`ceiling + 1`
    // would overflow) and must not pre-allocate `ceiling` on small reads.
    let (bytes, over) =
        super::read_bounded_into(Cursor::new(vec![0u8; 10]), Vec::new(), usize::MAX).unwrap();
    assert_eq!(bytes.len(), 10);
    assert!(!over);
    assert!(
        bytes.capacity() <= CHUNK,
        "tiny read with usize::MAX ceiling over-allocated: cap={}",
        bytes.capacity()
    );

    let (bytes, over) =
        super::read_bounded_into(Cursor::new(vec![1u8; 32]), Vec::new(), 512 * 1024 * 1024)
            .unwrap();
    assert_eq!(bytes.len(), 32);
    assert!(!over);
    assert!(
        bytes.capacity() <= CHUNK,
        "tiny read with 512 MiB ceiling over-allocated: cap={}",
        bytes.capacity()
    );
}

#[test]
fn read_bounded_reuses_spare_capacity_across_short_reads() {
    const CHUNK: usize = 64 * 1024;
    struct ShortReader {
        remaining: usize,
        step: usize,
    }
    impl std::io::Read for ShortReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Ok(0);
            }
            let n = self.remaining.min(self.step).min(buf.len());
            buf[..n].fill(0x5A);
            self.remaining -= n;
            Ok(n)
        }
    }
    let (bytes, over) = super::read_bounded_into(
        ShortReader {
            remaining: 500,
            step: 100,
        },
        Vec::new(),
        1_000_000,
    )
    .unwrap();
    assert!(!over);
    assert_eq!(bytes.len(), 500);
    assert!(bytes.iter().all(|&b| b == 0x5A));
    assert_eq!(
        bytes.capacity(),
        CHUNK,
        "short reads must reuse spare capacity without extra reservations"
    );
}

#[test]
fn read_bounded_prefilled_buffer_exact_and_excess_capacity() {
    use std::io::Cursor;
    const PREFIX_LEN: usize = 64 * 1024;

    // Exact-capacity pre-filled prefix grows cleanly and caps at ceiling + 1.
    let mut exact_prefix = vec![b'a'; PREFIX_LEN];
    exact_prefix.shrink_to_fit();
    assert_eq!(exact_prefix.capacity(), PREFIX_LEN);
    let ceiling = 256 * 1024;
    let (bytes, over) =
        super::read_bounded_into(Cursor::new(vec![b'b'; ceiling]), exact_prefix, ceiling).unwrap();
    assert!(over);
    assert_eq!(bytes.len(), ceiling + 1);
    assert!(bytes[..PREFIX_LEN].iter().all(|&b| b == b'a'));
    assert!(bytes[PREFIX_LEN..].iter().all(|&b| b == b'b'));
    assert!(
        bytes.capacity() <= ceiling + 1,
        "power-of-two ceiling snapped capacity {} past ceiling + 1",
        bytes.capacity()
    );

    // Excess-capacity pre-filled prefix consumes existing spare capacity
    // without reallocating.
    let mut excess_prefix = Vec::with_capacity(200_000);
    excess_prefix.resize(PREFIX_LEN, b'c');
    let (bytes, over) =
        super::read_bounded_into(Cursor::new(vec![b'd'; 10_000]), excess_prefix, 1_000_000)
            .unwrap();
    assert!(!over);
    assert_eq!(bytes.len(), PREFIX_LEN + 10_000);
    assert_eq!(bytes.capacity(), 200_000);
}

#[test]
fn read_bounded_zero_and_boundary_ceilings() {
    use std::io::{Cursor, Read as _};

    // ceiling == 0: empty reader accepted, 1-byte reader flagged.
    let (bytes, over) =
        super::read_bounded_into(Cursor::new(Vec::<u8>::new()), Vec::new(), 0).unwrap();
    assert!(!over);
    assert!(bytes.is_empty());

    let (bytes, over) = super::read_bounded_into(Cursor::new(vec![42u8]), Vec::new(), 0).unwrap();
    assert!(over);
    assert_eq!(bytes, vec![42u8]);

    // Exact ceiling and one-past-ceiling starting from a non-empty prefix.
    let (bytes, over) =
        super::read_bounded_into(Cursor::new(vec![9u8; 7]), vec![1u8, 2, 3], 10).unwrap();
    assert!(!over);
    assert_eq!(bytes.len(), 10);

    let (bytes, over) =
        super::read_bounded_into(Cursor::new(vec![9u8; 8]), vec![1u8, 2, 3], 10).unwrap();
    assert!(over);
    assert_eq!(bytes.len(), 11);

    // Power-of-two ceiling with infinite stream lands at ceiling + 1 with
    // no overshoot past max_cap.
    let pow2 = 256 * 1024;
    let (bytes, over) =
        super::read_bounded_into(std::io::repeat(0u8).take(u64::MAX), Vec::new(), pow2).unwrap();
    assert!(over);
    assert_eq!(bytes.len(), pow2 + 1);
    assert_eq!(bytes.capacity(), pow2 + 1);
}

#[test]
fn read_bounded_retries_after_interrupted_error() {
    struct InterruptOnceReader {
        interrupted: bool,
        payload: &'static [u8],
        pos: usize,
    }
    impl std::io::Read for InterruptOnceReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "interrupted read",
                ));
            }
            let rem = &self.payload[self.pos..];
            let n = rem.len().min(buf.len());
            buf[..n].copy_from_slice(&rem[..n]);
            self.pos += n;
            Ok(n)
        }
    }
    let (bytes, over) = super::read_bounded_into(
        InterruptOnceReader {
            interrupted: false,
            payload: b"after-eintr",
            pos: 0,
        },
        b"pre-".to_vec(),
        1024,
    )
    .unwrap();
    assert!(!over);
    assert_eq!(bytes, b"pre-after-eintr");
}

#[test]
fn looks_like_csv_respects_64kib_utf8_prefix_and_truncation_edges() {
    const PREFIX: usize = super::SNIFF_PREFIX_BYTES;

    // 2-, 3-, and 4-byte UTF-8 scalars straddling byte 65,536 at every
    // possible split offset must trim the artificial cut cleanly.
    for ch in ["é", "€", "😀"] {
        let char_bytes = ch.as_bytes();
        assert!(char_bytes.len() >= 2);
        for inside in 1..char_bytes.len() {
            let mut data = b"a,b\nc,d\ne,".to_vec();
            let pad = PREFIX - inside - data.len();
            data.extend(std::iter::repeat_n(b'x', pad));
            data.extend_from_slice(char_bytes);
            data.extend_from_slice(b"\nf,g\n");
            assert!(data.len() > PREFIX);
            assert_eq!(
                sniff(&data),
                Some("csv"),
                "UTF-8 char {ch:?} with {inside} byte(s) before 64 KiB boundary must still sniff as CSV"
            );
        }
    }

    // Invalid UTF-8 immediately before byte 65,536 must be rejected.
    let mut invalid_before_cut = b"a,b\nc,d\ne,".to_vec();
    invalid_before_cut.resize(PREFIX - 1, b'x');
    invalid_before_cut.push(0xFF);
    invalid_before_cut.extend_from_slice(b"tail\nf,g\n");
    assert_eq!(sniff(&invalid_before_cut), None);

    // Truncated multi-byte UTF-8 sequence at true EOF (len == 64 KiB,
    // not truncated) must still be rejected.
    let mut truncated_at_eof = b"a,b\nc,d\ne,".to_vec();
    truncated_at_eof.resize(PREFIX - 1, b'x');
    truncated_at_eof.push(0xC3); // incomplete 2-byte lead at true EOF
    assert_eq!(truncated_at_eof.len(), PREFIX);
    assert_eq!(sniff(&truncated_at_eof), None);

    // Truncated trailing row at the 64 KiB boundary after >= 2 complete
    // rows: complete rows decide, so a partial trailing row missing a
    // delimiter never poisons a valid CSV, while an inconsistent complete
    // prefix still rejects.
    let mut valid_with_truncated_tail = Vec::new();
    for _ in 0..3 {
        valid_with_truncated_tail.extend_from_slice(b"col1,");
        valid_with_truncated_tail.extend(std::iter::repeat_n(b'a', 20 * 1024));
        valid_with_truncated_tail.extend_from_slice(b",col3\n");
    }
    // 4th row crosses 64 KiB before its first comma appears.
    valid_with_truncated_tail.extend(std::iter::repeat_n(b'z', 10 * 1024));
    valid_with_truncated_tail.extend_from_slice(b",mid,end\n");
    assert!(valid_with_truncated_tail.len() > PREFIX);
    assert_eq!(sniff(&valid_with_truncated_tail), Some("csv"));

    let mut inconsistent_complete_prefix = b"a,b\nc,d,e\n".to_vec();
    inconsistent_complete_prefix.extend(std::iter::repeat_n(b'x', PREFIX));
    assert_eq!(sniff(&inconsistent_complete_prefix), None);

    // Multi-MiB valid CSV (accepted) and multi-MiB plain text (rejected).
    let big_csv = b"unit,status,region\nT-101,healthy,us-east\n".repeat(60_000);
    assert!(big_csv.len() > 2 * 1024 * 1024);
    assert_eq!(sniff(&big_csv), Some("csv"));

    let big_prose =
            b"This is plain text without consistent delimiters across lines.\nAnother line with a comma, right here.\n"
                .repeat(25_000);
    assert!(big_prose.len() > 2 * 1024 * 1024);
    assert_eq!(sniff(&big_prose), None);

    // Wide-row CSV (< 2 complete lines in 64 KiB): falls back to the
    // untrimmed 64 KiB prefix and still resolves CSV.
    let mut wide_row = b"unit,status\na,".to_vec();
    wide_row.extend(std::iter::repeat_n(b'x', 80 * 1024));
    assert_eq!(sniff(&wide_row), Some("csv"));

    // Prefix-local delimiter agreement: trailing non-CSV lines past 64 KiB
    // do not overturn an unambiguous >=2-row complete prefix.
    let mut later_non_csv = b"a,b\nc,d\n".to_vec();
    later_non_csv.extend(std::iter::repeat_n(b'x', 70 * 1024));
    later_non_csv.extend_from_slice(b"\nz\n");
    assert!(later_non_csv.len() > PREFIX);
    assert_eq!(sniff(&later_non_csv), Some("csv"));

    // Invalid UTF-8 strictly past byte 65,536 is outside the bounded
    // prefix and is not scanned.
    let mut invalid_after_cut = b"a,b\nc,d\n".to_vec();
    invalid_after_cut.resize(PREFIX, b'x');
    invalid_after_cut.extend_from_slice(&[0xFF, 0xFE, b'\n']);
    assert!(invalid_after_cut.len() > PREFIX);
    assert_eq!(sniff(&invalid_after_cut), Some("csv"));
}

#[test]
fn provisional_trimmed_head_metered_overrides_unmetered_prefix_fallback() {
    // Full prefix has a delimiter-less trailing partial row, so it falls
    // back to `.pdf` (unmetered); the newline-trimmed head (`a,b\nc,d\n`)
    // positively resolves CSV (metered) and must win.
    let prefix = b"a,b\nc,d\ne";
    assert_eq!(sniff(prefix), None);
    assert_eq!(sniff(b"a,b\nc,d\n"), Some("csv"));
    let c = provisional_read_ceiling(
        prefix,
        Some("x.pdf"),
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
}

#[test]
fn provisional_container_signatures_meter_before_extension_fallback() {
    // ZIP and OLE2 prefixes whose identifying directories lie past 64 KiB
    // cannot be classified by `sniff()` alone, yet must stay on the 32 MiB
    // metered lane across both tables even when named `.pdf` or `.html`.
    for (label, prefix) in [
        ("zip", &b"PK\x03\x04\x14\x00\x00\x00truncated"[..]),
        ("ole", &b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1truncated"[..]),
    ] {
        assert_eq!(
            sniff(prefix),
            None,
            "{label} prefix must leave authoritative sniff() unchanged"
        );
        assert_eq!(
            provisional_read_ceiling(
                prefix,
                Some("x.pdf"),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT,
            "conversion ceiling must meter {label} container named .pdf"
        );
        for hint in ["x.pdf", "x.html"] {
            assert_eq!(
                provisional_geometry_read_ceiling(
                    prefix,
                    Some(hint),
                    None,
                    Backend::Auto,
                    PROVISIONAL_FALLBACK,
                ),
                DEFAULT_ANYDOC_INPUT_LIMIT,
                "geometry ceiling must meter {label} container named {hint}"
            );
        }
        // Explicit `format="pdf"` still overrides content sniffing.
        assert_eq!(
            provisional_read_ceiling(
                prefix,
                Some("x.pdf"),
                Some("pdf"),
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            PROVISIONAL_FALLBACK,
            "explicit format=pdf must still override {label} container signature"
        );
    }
}

#[test]
fn provisional_long_row_csv_is_metered_from_untrimmed_prefix() {
    // A CSV whose second row is wider than the prefix, with no trailing
    // newline: trimming to complete lines leaves one line (not CSV), so the
    // metering must come from the UNTRIMMED prefix, which sees both rows.
    let mut prefix = b"unit,status\na,".to_vec();
    prefix.extend(std::iter::repeat_n(b'x', 80 * 1024));
    let c = provisional_read_ceiling(&prefix, None, None, Backend::Auto, PROVISIONAL_FALLBACK);
    assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
}

#[test]
fn provisional_long_row_csv_named_pdf_stays_metered() {
    // Long-row CSV with a `.pdf` name hint: trimming to the last newline
    // leaves only the header line (not CSV), which falls back to `.pdf`
    // (unmetered), while the full prefix resolves CSV (metered). The
    // metered resolution must win over the unmetered fallback.
    let mut prefix = b"unit,status\na,".to_vec();
    prefix.extend(std::iter::repeat_n(b'x', 80 * 1024));
    let c = provisional_read_ceiling(
        &prefix,
        Some("x.pdf"),
        None,
        Backend::Auto,
        PROVISIONAL_FALLBACK,
    );
    assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
}

#[test]
fn provisional_office_zip_with_embedded_newline_stays_metered_across_both_tables() {
    // A valid DOCX ZIP whose stored XML contains `\n` before the central
    // directory: the newline-trimmed `head` loses the EOCD and fails ZIP
    // sniffing (falling back to `.pdf` / `.html`), while the full `prefix`
    // positively resolves DOCX. Both provisional ceiling functions must
    // keep the metered ceiling.
    let docx = zip_of(&[
            (
                "[Content_Types].xml",
                b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
            ),
            (
                "_rels/.rels",
                b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>",
            ),
            ("word/document.xml", b"<w:document/>"),
        ]);
    let nl = docx
        .iter()
        .rposition(|&b| b == b'\n')
        .expect("fixture must contain a newline before EOCD");
    assert_eq!(sniff(&docx[..=nl]), None);
    assert_eq!(sniff(&docx), Some("docx"));

    assert_eq!(
        provisional_read_ceiling(
            &docx,
            Some("x.pdf"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        ),
        DEFAULT_ANYDOC_INPUT_LIMIT
    );
    for hint in ["x.pdf", "x.html", "x.csv", "x.odt"] {
        assert_eq!(
            provisional_geometry_read_ceiling(
                &docx,
                Some(hint),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT,
            "geometry ceiling must stay metered for DOCX named {hint}"
        );
        assert_eq!(
            provisional_geometry_read_ceiling(
                &docx,
                Some(hint),
                None,
                Backend::Anydoc,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT,
            "geometry ceiling under anydoc must stay metered for DOCX named {hint}"
        );
    }
}
