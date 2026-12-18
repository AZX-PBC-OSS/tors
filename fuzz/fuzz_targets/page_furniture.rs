//! Cross-page running furniture detection and stripping never panic on
//! arbitrary page text, stay deterministic, report exact UTF-8 byte and
//! Unicode scalar spans, keep pattern and line metadata consistent, and strip
//! exactly what an independent reverse-slice oracle removes.
//!
//! The input is one UTF-8 page payload (invalid bytes become U+FFFD through
//! the lossy conversion, which is deterministic). Pages are separated by the
//! line `<<<PAGE>>>` framed by newlines, so a seed file stays readable as the
//! pages it describes and the fuzzer mutates page text inside the multi-page
//! shape instead of losing the separators to random bytes.
//!
//! The target checks on every input:
//! - totality and strict determinism across two detection runs;
//! - retained UTF-8 byte spans on valid char boundaries whose slices equal the
//!   exact detected line content without its terminator;
//! - public Unicode scalar spans projected independently through
//!   `char_indices()` onto the same byte boundaries, never by indexing `&str`
//!   with a scalar offset;
//! - strictly ascending, non-overlapping matched lines and pattern metadata
//!   (unique ascending pages, band agreement, coverage denominator);
//! - `strip()` parity against a reverse-slice oracle over the retained byte
//!   spans for all three bands.
//!
//! The tracked seeds under `fuzz/seeds/page_furniture/` use the same framing
//! (pages joined by `\n<<<PAGE>>>\n`) and cover exact running headers,
//! progressing numeric and Roman folios, multi-document folio restarts,
//! odd/even parity, overflow digit runs, non-BMP text, and financial and
//! outline false-positive traps.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    FurnitureBand, FurnitureEvidence, FurnitureFingerprint, FurnitureLineTerminator,
    FurnitureOptions, FurnitureParity, FurniturePattern, FurnitureReport, FurnitureStripBand,
    detect_page_furniture, strip,
};

/// Keep each execution cheap; arbitrary structural cases below this bound
/// still exercise every invariant in the target. Curated seeds are well under
/// this cap.
const MAX_INPUT_BYTES: usize = 64 * 1024;

/// The page separator used by the seed corpus and arbitrary input.
const PAGE_SEPARATOR: &str = "\n<<<PAGE>>>\n";

/// `&[u8]` is the last field, so derived `arbitrary_take_rest` hands the target
/// the whole raw input with no framing header.
#[derive(Arbitrary, Debug)]
struct Input<'a> {
    pages: &'a [u8],
}

fuzz_target!(init: verify_committed_seeds(), |input: Input<'_>| {
    if input.pages.len() > MAX_INPUT_BYTES {
        return;
    }
    let owned = decode_pages(input.pages);
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    check_pages(&pages);
});

fn decode_pages(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .split(PAGE_SEPARATOR)
        .map(str::to_owned)
        .collect()
}

fn check_pages(pages: &[&str]) -> FurnitureReport {
    let options = FurnitureOptions::default();
    let report = detect_page_furniture(pages, options);
    let repeat = detect_page_furniture(pages, options);
    assert_eq!(report, repeat, "detection must be deterministic: {pages:?}");

    assert_eq!(
        report.page_count(),
        pages.len(),
        "report page count must match the input"
    );
    assert!(
        report.non_empty_page_count() <= report.page_count(),
        "non-empty page count exceeds page count: {report:?}"
    );

    let boundaries: Vec<Vec<usize>> = pages.iter().map(|page| char_boundaries(page)).collect();
    let mut previous_position: Option<(usize, usize)> = None;
    let mut previous_end: Option<(usize, usize)> = None;
    let mut pages_for_pattern: Vec<Vec<usize>> = vec![Vec::new(); report.patterns().len()];

    for (line_position, line) in report.lines().iter().enumerate() {
        assert!(
            line.page_index < pages.len(),
            "line page index out of range: {line:?}"
        );
        let position = (line.page_index, line.line_index);
        if let Some(previous) = previous_position {
            assert!(
                position > previous,
                "matched lines are not strictly ascending: {previous:?} then {position:?}"
            );
        }
        previous_position = Some(position);

        if let Some((previous_page, previous_byte_end)) = previous_end
            && previous_page == line.page_index
        {
            assert!(
                line.byte_start >= previous_byte_end,
                "matched lines overlap on page {}: {line:?}",
                line.page_index
            );
        }
        previous_end = Some((line.page_index, line.byte_end));

        let page = pages[line.page_index];
        assert!(
            line.byte_start <= line.byte_end,
            "inverted byte span: {line:?}"
        );
        let Some(byte_slice) = page.get(line.byte_start..line.byte_end) else {
            panic!(
                "byte span is not a valid UTF-8 character range in page {}: {line:?}",
                line.page_index
            );
        };
        assert!(
            !byte_slice.contains(['\r', '\n']),
            "matched line content must exclude its terminator: {line:?}"
        );
        assert!(
            line.byte_start == 0
                || page
                    .as_bytes()
                    .get(line.byte_start - 1)
                    .is_some_and(|&byte| byte == b'\r' || byte == b'\n'),
            "byte span must start at a physical line boundary: {line:?}"
        );

        let expectation = report
            .expected_line(line_position)
            .expect("report retains one expectation per matched line");
        assert_eq!(
            expectation.content, byte_slice,
            "retained line content must equal the byte span slice: {line:?}"
        );
        assert_eq!(
            report.expected_line_text(line_position),
            Some(byte_slice),
            "expected line text must equal the byte span slice: {line:?}"
        );
        assert!(
            terminator_matches(page, line.byte_end, expectation.terminator),
            "line terminator at byte {} does not match {:?}: {line:?}",
            line.byte_end,
            expectation.terminator
        );

        assert!(line.start <= line.end, "inverted scalar span: {line:?}");
        let page_boundaries = &boundaries[line.page_index];
        assert!(
            line.end < page_boundaries.len(),
            "scalar span is outside the page: {line:?}"
        );
        let start_byte = page_boundaries[line.start];
        let end_byte = page_boundaries[line.end];
        assert_eq!(
            (start_byte, end_byte),
            (line.byte_start, line.byte_end),
            "scalar span must project onto the retained byte span: {line:?}"
        );
        let Some(scalar_slice) = page.get(start_byte..end_byte) else {
            panic!("scalar projection landed off a character boundary: {line:?}");
        };
        assert_eq!(
            scalar_slice, byte_slice,
            "scalar projection must land on the byte span slice: {line:?}"
        );

        assert!(
            line.pattern_index < report.patterns().len(),
            "pattern index out of range: {line:?}"
        );
        let pattern = &report.patterns()[line.pattern_index];
        assert_eq!(
            pattern.band, line.band,
            "line and pattern bands must agree: {line:?}"
        );
        let pattern_pages = &mut pages_for_pattern[line.pattern_index];
        if pattern_pages.last() != Some(&line.page_index) {
            pattern_pages.push(line.page_index);
        }
    }

    for (pattern_index, pattern) in report.patterns().iter().enumerate() {
        assert!(
            !pattern.pages.is_empty(),
            "a qualified pattern must reference at least one matched line: {pattern:?}"
        );
        assert!(
            pattern.pages.windows(2).all(|pair| pair[0] < pair[1]),
            "pattern pages must be strictly ascending: {pattern:?}"
        );
        assert!(
            pattern
                .pages
                .iter()
                .all(|&page_index| page_index < pages.len()),
            "pattern page index out of range: {pattern:?}"
        );
        assert_eq!(
            pattern.pages, pages_for_pattern[pattern_index],
            "pattern pages must match the unique ascending pages of its lines: {pattern:?}"
        );
        assert!(
            report.non_empty_page_count() > 0,
            "a pattern requires at least one non-empty page"
        );
        let expected_coverage = pattern.pages.len() as f64 / report.non_empty_page_count() as f64;
        assert_eq!(
            pattern.coverage, expected_coverage,
            "pattern coverage must equal matched non-empty pages over non-empty pages: {pattern:?}"
        );
    }

    for band in [
        FurnitureStripBand::Both,
        FurnitureStripBand::Header,
        FurnitureStripBand::Footer,
    ] {
        let expected = reference_strip(pages, &report, band);
        let actual =
            strip(&report, pages, band).expect("strip must accept the pages it was detected from");
        assert_eq!(
            actual.pages,
            expected,
            "strip diverged from the reverse-slice oracle for band {}: {pages:?}",
            band.as_str()
        );
    }
    report
}

fn check_committed_seed(name: &str, bytes: &[u8]) -> FurnitureReport {
    let owned = decode_pages(bytes);
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = check_pages(&pages);
    assert!(
        report.page_count() >= 3,
        "committed seed {name} lost its multi-page framing"
    );
    report
}

fn seed_pattern<'a>(
    name: &str,
    report: &'a FurnitureReport,
    band: FurnitureBand,
    fingerprint: FurnitureFingerprint,
    template: &str,
) -> &'a FurniturePattern {
    report
        .patterns()
        .iter()
        .find(|pattern| {
            pattern.band == band
                && pattern.fingerprint == fingerprint
                && pattern.template == template
        })
        .unwrap_or_else(|| {
            panic!(
                "committed seed {name} missing {band:?} {fingerprint:?} pattern {template:?}: {:#?}",
                report.patterns()
            )
        })
}

/// Replay every curated document through all invariants and pin the detection
/// lane it is intended to reach, so a framing or corpus edit cannot silently
/// turn a seed into an arbitrary single-page or no-match input.
fn verify_committed_seeds() {
    let annual = check_committed_seed(
        "annual-report-exact-header.txt",
        include_bytes!("../seeds/page_furniture/annual-report-exact-header.txt"),
    );
    seed_pattern(
        "annual-report-exact-header.txt",
        &annual,
        FurnitureBand::Header,
        FurnitureFingerprint::Exact,
        "acme corporation annual report 2026",
    );
    seed_pattern(
        "annual-report-exact-header.txt",
        &annual,
        FurnitureBand::Footer,
        FurnitureFingerprint::NumericTemplate,
        "page #",
    );

    let numeric = check_committed_seed(
        "numeric-folios-multi-doc-restarts.txt",
        include_bytes!("../seeds/page_furniture/numeric-folios-multi-doc-restarts.txt"),
    );
    let footer = seed_pattern(
        "numeric-folios-multi-doc-restarts.txt",
        &numeric,
        FurnitureBand::Footer,
        FurnitureFingerprint::NumericTemplate,
        "page #",
    );
    assert_eq!(
        footer.pages,
        (0..18).collect::<Vec<_>>(),
        "multi-document seed lost one of its folio runs"
    );

    let roman = check_committed_seed(
        "roman-folios.txt",
        include_bytes!("../seeds/page_furniture/roman-folios.txt"),
    );
    seed_pattern(
        "roman-folios.txt",
        &roman,
        FurnitureBand::Footer,
        FurnitureFingerprint::NumericTemplate,
        "#",
    );

    let parity = check_committed_seed(
        "odd-even-recto-verso.txt",
        include_bytes!("../seeds/page_furniture/odd-even-recto-verso.txt"),
    );
    let recto = seed_pattern(
        "odd-even-recto-verso.txt",
        &parity,
        FurnitureBand::Header,
        FurnitureFingerprint::Exact,
        "recto running header",
    );
    assert_eq!(recto.parity, FurnitureParity::Odd);
    assert_eq!(recto.evidence, FurnitureEvidence::Quorum);
    assert_eq!(recto.pages, [0, 4, 6]);
    let verso = seed_pattern(
        "odd-even-recto-verso.txt",
        &parity,
        FurnitureBand::Header,
        FurnitureFingerprint::Exact,
        "verso running header",
    );
    assert_eq!(verso.parity, FurnitureParity::Even);
    assert_eq!(verso.evidence, FurnitureEvidence::Quorum);
    assert_eq!(verso.pages, [1, 5, 7]);

    let overflow = check_committed_seed(
        "overflow-digit-runs.txt",
        include_bytes!("../seeds/page_furniture/overflow-digit-runs.txt"),
    );
    seed_pattern(
        "overflow-digit-runs.txt",
        &overflow,
        FurnitureBand::Header,
        FurnitureFingerprint::Exact,
        "ledger volume 2026",
    );
    assert!(
        overflow.patterns().iter().all(|pattern| {
            pattern.fingerprint == FurnitureFingerprint::Exact || pattern.template != "page #"
        }),
        "overflowing folios must not form a numeric progression: {:#?}",
        overflow.patterns()
    );

    let traps = check_committed_seed(
        "financial-outline-traps.txt",
        include_bytes!("../seeds/page_furniture/financial-outline-traps.txt"),
    );
    assert!(
        traps.patterns().is_empty(),
        "financial and outline traps produced furniture: {:#?}",
        traps.patterns()
    );

    let unicode = check_committed_seed(
        "non-bmp-unicode-and-blank-page.txt",
        include_bytes!("../seeds/page_furniture/non-bmp-unicode-and-blank-page.txt"),
    );
    assert_eq!(unicode.page_count(), 6);
    assert_eq!(unicode.non_empty_page_count(), 5);
    seed_pattern(
        "non-bmp-unicode-and-blank-page.txt",
        &unicode,
        FurnitureBand::Header,
        FurnitureFingerprint::Exact,
        "résumé 序 報告 📊",
    );
    seed_pattern(
        "non-bmp-unicode-and-blank-page.txt",
        &unicode,
        FurnitureBand::Footer,
        FurnitureFingerprint::NumericTemplate,
        "page #",
    );
}

/// Byte offsets of every scalar boundary, plus the end-of-string boundary.
/// Converting scalar offsets through this table keeps the check independent
/// of the core's own byte tracking and avoids indexing `&str` by codepoint.
fn char_boundaries(page: &str) -> Vec<usize> {
    let mut boundaries: Vec<usize> = page.char_indices().map(|(index, _)| index).collect();
    boundaries.push(page.len());
    boundaries
}

fn terminator_matches(page: &str, end: usize, terminator: FurnitureLineTerminator) -> bool {
    let bytes = page.as_bytes();
    match terminator {
        FurnitureLineTerminator::None => end == bytes.len(),
        FurnitureLineTerminator::CrLf => {
            bytes.get(end) == Some(&b'\r') && bytes.get(end + 1) == Some(&b'\n')
        }
        FurnitureLineTerminator::Lf => bytes.get(end) == Some(&b'\n'),
        FurnitureLineTerminator::Cr => {
            bytes.get(end) == Some(&b'\r') && bytes.get(end + 1).copied() != Some(b'\n')
        }
    }
}

fn band_includes(band: FurnitureStripBand, line_band: FurnitureBand) -> bool {
    match band {
        FurnitureStripBand::Both => true,
        FurnitureStripBand::Header => line_band == FurnitureBand::Header,
        FurnitureStripBand::Footer => line_band == FurnitureBand::Footer,
    }
}

/// Independent reverse-slice strip oracle over the retained byte spans. The
/// terminator is read directly from the page bytes at each line's end, never
/// from the report's retained terminator metadata.
fn reference_strip(
    pages: &[&str],
    report: &FurnitureReport,
    band: FurnitureStripBand,
) -> Vec<Option<String>> {
    let mut output = vec![None; pages.len()];
    // Group matches once instead of rescanning the full report for every page.
    let mut selected_by_page = vec![Vec::new(); pages.len()];
    for line in report.lines() {
        if band_includes(band, line.band) {
            selected_by_page[line.page_index].push(line);
        }
    }
    for (page_index, &page) in pages.iter().enumerate() {
        let selected = &mut selected_by_page[page_index];
        if selected.is_empty() {
            continue;
        }
        selected.sort_by_key(|line| line.byte_start);
        let bytes = page.as_bytes();
        let mut chunks: Vec<&str> = Vec::new();
        let mut cursor = page.len();
        for line in selected.iter().rev() {
            let removal_end = if line.byte_end < page.len() {
                if bytes.get(line.byte_end) == Some(&b'\r')
                    && bytes.get(line.byte_end + 1) == Some(&b'\n')
                {
                    line.byte_end + 2
                } else if matches!(bytes.get(line.byte_end), Some(b'\r' | b'\n')) {
                    line.byte_end + 1
                } else {
                    line.byte_end
                }
            } else {
                line.byte_end
            };
            assert!(
                line.byte_start <= line.byte_end && removal_end <= cursor,
                "matched line spans overlap in the oracle: {line:?}"
            );
            chunks.push(&page[removal_end..cursor]);
            cursor = line.byte_start;
        }
        chunks.push(&page[..cursor]);
        chunks.reverse();
        output[page_index] = Some(chunks.concat());
    }
    output
}
