//! Cross-page running furniture detection and fail-closed stripping: realistic
//! corpora, evidence lanes, edge peeling, normalisation and precision guards,
//! exact byte and Unicode scalar offsets, and differential strip parity.

use super::super::furniture::{numeric_slot_comparisons, reset_numeric_slot_comparisons};
use crate::documents_impl::{
    FurnitureBand, FurnitureError, FurnitureEvidence, FurnitureFingerprint, FurnitureOptions,
    FurnitureParity, FurniturePattern, FurnitureReport, FurnitureStripBand, detect_page_furniture,
    strip, strip_with_expected,
};

const UNIQUE_WORDS: &[&str] = &[
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet",
    "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango",
    "uniform", "victor", "whiskey", "xray",
];

fn unique_line(prefix: &str, index: usize) -> String {
    format!("{prefix} {}", UNIQUE_WORDS[index])
}

fn dense_numeric_line(values: &[u64]) -> String {
    let mut line = String::from("row");
    for value in values {
        line.push(' ');
        line.push_str(&value.to_string());
    }
    line
}

fn dense_numeric_template(slots: usize) -> String {
    let mut template = String::from("row");
    for _ in 0..slots {
        template.push_str(" #");
    }
    template
}

fn dense_numeric_pages_with_values(
    page_count: usize,
    occurrence_pages: &[usize],
    values_per_occurrence: &[Vec<u64>],
) -> Vec<String> {
    assert_eq!(occurrence_pages.len(), values_per_occurrence.len());
    (0..page_count)
        .map(
            |page_index| match occurrence_pages.iter().position(|&page| page == page_index) {
                Some(position) => dense_numeric_line(&values_per_occurrence[position]),
                None => unique_line("Front line", page_index),
            },
        )
        .collect()
}

fn dense_numeric_pages(
    page_count: usize,
    slots: usize,
    occurrence_pages: &[usize],
    transition_slots: &[usize],
) -> Vec<String> {
    assert_eq!(
        occurrence_pages.len().saturating_sub(1),
        transition_slots.len()
    );
    let mut values = vec![0u64; slots];
    let values_per_occurrence: Vec<Vec<u64>> = occurrence_pages
        .iter()
        .enumerate()
        .map(|(position, _)| {
            if position > 0 {
                values[transition_slots[position - 1]] += 1;
            }
            values.clone()
        })
        .collect();
    dense_numeric_pages_with_values(page_count, occurrence_pages, &values_per_occurrence)
}

fn default_options() -> FurnitureOptions {
    FurnitureOptions::default()
}

fn pattern_for<'a>(
    report: &'a FurnitureReport,
    band: FurnitureBand,
    slot: usize,
    template: &str,
) -> &'a FurniturePattern {
    report
        .patterns()
        .iter()
        .find(|pattern| {
            pattern.band == band && pattern.slot == slot && pattern.template == template
        })
        .unwrap_or_else(|| {
            panic!(
                "missing pattern band={band:?} slot={slot} template={template:?}; got {:#?}",
                report.patterns()
            )
        })
}

fn assert_close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < 1e-12,
        "expected {expected}, got {actual}"
    );
}

fn lines_on_page(
    report: &FurnitureReport,
    page_index: usize,
) -> Vec<&crate::documents_impl::FurnitureLine> {
    report
        .lines()
        .iter()
        .filter(|line| line.page_index == page_index)
        .collect()
}

#[test]
fn annual_report_detects_running_header_and_folio() {
    let owned: Vec<String> = (0..6)
        .map(|index| {
            format!(
                "ACME Annual Report 2025\n{}\n{}\nPage {}",
                unique_line("Intro paragraph", index),
                unique_line("Closing paragraph", index),
                index + 1
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.page_count(), 6);
    assert_eq!(report.non_empty_page_count(), 6);
    assert_eq!(report.patterns().len(), 2);

    let header = pattern_for(&report, FurnitureBand::Header, 0, "acme annual report 2025");
    assert_eq!(header.fingerprint, FurnitureFingerprint::Exact);
    assert_eq!(header.sample, "ACME Annual Report 2025");
    assert_eq!(header.pages, vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(header.parity, FurnitureParity::All);
    assert_eq!(header.evidence, FurnitureEvidence::Quorum);
    assert_close(header.coverage, 1.0);

    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.fingerprint, FurnitureFingerprint::NumericTemplate);
    assert_eq!(footer.sample, "Page 1");
    assert_eq!(footer.pages, vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(footer.parity, FurnitureParity::All);
    assert_eq!(footer.evidence, FurnitureEvidence::Quorum);

    assert_eq!(report.lines().len(), 12);
    for page_index in 0..6 {
        let page_lines = lines_on_page(&report, page_index);
        assert_eq!(page_lines.len(), 2);
        assert_eq!(page_lines[0].line_index, 0);
        assert_eq!(page_lines[0].band, FurnitureBand::Header);
        assert_eq!(page_lines[0].pattern_index, 0);
        assert_eq!(page_lines[1].line_index, 3);
        assert_eq!(page_lines[1].band, FurnitureBand::Footer);
        assert_eq!(page_lines[1].pattern_index, 1);
    }
}

#[test]
fn bates_numbers_progress_through_numeric_template() {
    let owned: Vec<String> = (0..4)
        .map(|index| {
            format!(
                "IN THE MATTER OF ACME\n{}\nACME-{:06}",
                unique_line("Body paragraph", index),
                index + 1
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 2);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "in the matter of acme");
    assert_eq!(header.fingerprint, FurnitureFingerprint::Exact);
    assert_eq!(header.pages, vec![0, 1, 2, 3]);

    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "acme-#");
    assert_eq!(footer.fingerprint, FurnitureFingerprint::NumericTemplate);
    assert_eq!(footer.sample, "ACME-000001");
    assert_eq!(footer.pages, vec![0, 1, 2, 3]);
}

#[test]
fn fullwidth_folios_progress_through_numeric_template() {
    let folios = ["１", "２", "３", "４"];
    let owned: Vec<String> = folios
        .iter()
        .enumerate()
        .map(|(index, folio)| format!("{}\nPage {folio}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 1);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.fingerprint, FurnitureFingerprint::NumericTemplate);
    assert_eq!(footer.pages, vec![0, 1, 2, 3]);
    for (line_position, line) in report.lines().iter().enumerate() {
        let expected = format!("Page {}", folios[line.page_index]);
        assert_eq!(
            report.expected_line_text(line_position),
            Some(expected.as_str())
        );
    }
}

#[test]
fn concatenated_packets_restart_folio_runs() {
    let values = (1..=10).chain(1..=8);
    let owned: Vec<String> = values
        .enumerate()
        .map(|(index, value)| format!("{}\nPage {value}", unique_line("Packet body", index)))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 1);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.pages, (0..18).collect::<Vec<_>>());
    assert_eq!(report.lines().len(), 18);
}

#[test]
fn parity_quorum_detects_odd_and_even_running_lines() {
    let owned: Vec<String> = (0..10)
        .map(|index| {
            let header = match index {
                2 | 4 | 6 | 8 => "Running Title".to_string(),
                _ => unique_line("Opening line", index),
            };
            let footer = if index % 2 == 1 {
                "Verso Footer".to_string()
            } else {
                unique_line("Foot line", index)
            };
            format!("{header}\n{footer}")
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.6));

    assert_eq!(report.patterns().len(), 2);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "running title");
    assert_eq!(header.pages, vec![2, 4, 6, 8]);
    assert_eq!(header.parity, FurnitureParity::Odd);
    assert_eq!(header.evidence, FurnitureEvidence::Quorum);
    assert_close(header.coverage, 0.4);

    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "verso footer");
    assert_eq!(footer.pages, vec![1, 3, 5, 7, 9]);
    assert_eq!(footer.parity, FurnitureParity::Even);
    assert_eq!(footer.evidence, FurnitureEvidence::Quorum);
    assert_close(footer.coverage, 0.5);
}

#[test]
fn parity_quorum_requires_eighty_five_percent_of_cluster_support() {
    let shared_pages = [0usize, 1, 2, 4, 6, 8];
    let owned: Vec<String> = (0..12)
        .map(|index| {
            let header = if shared_pages.contains(&index) {
                "Shared Header".to_string()
            } else {
                unique_line("Opening", index)
            };
            format!("{header}\n{}", unique_line("Body", index))
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.8));

    assert!(
        report.patterns().is_empty(),
        "five of six supporting pages is below the 85% parity threshold: {:#?}",
        report.patterns()
    );
    assert!(report.lines().is_empty());
}

#[test]
fn run_lane_accepts_low_variability_contiguous_header() {
    let owned: Vec<String> = (0..9)
        .map(|index| {
            let header = if (2..=7).contains(&index) {
                "Chapter Two Running Header".to_string()
            } else {
                unique_line("Front line", index)
            };
            format!("{header}\n{}", unique_line("Body", index))
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.8));

    assert_eq!(report.patterns().len(), 1);
    let header = pattern_for(
        &report,
        FurnitureBand::Header,
        0,
        "chapter two running header",
    );
    assert_eq!(header.pages, vec![2, 3, 4, 5, 6, 7]);
    assert_eq!(header.parity, FurnitureParity::All);
    assert_eq!(header.evidence, FurnitureEvidence::Run);
    assert_close(header.coverage, 6.0 / 9.0);
}

#[test]
fn run_lane_rejects_high_variability_header() {
    let owned: Vec<String> = (0..8)
        .map(|index| {
            let header = if (2..=5).contains(&index) {
                "Chapter Header".to_string()
            } else {
                unique_line("Front line", index)
            };
            format!("{header}\n{}", unique_line("Body", index))
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.8));

    assert!(report.patterns().is_empty());
    assert!(report.lines().is_empty());
}

#[test]
fn run_lane_ignores_blank_pages_between_support() {
    let blank_pages = [4usize, 6, 8, 10];
    let owned: Vec<String> = (0..12)
        .map(|index| {
            if blank_pages.contains(&index) {
                String::new()
            } else {
                let header = match index {
                    2 | 3 | 5 | 7 | 9 | 11 => "Chapter Header".to_string(),
                    _ => unique_line("Front line", index),
                };
                format!("{header}\n{}", unique_line("Body", index))
            }
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.8));

    assert_eq!(report.non_empty_page_count(), 8);
    assert_eq!(report.patterns().len(), 1);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "chapter header");
    assert_eq!(header.pages, vec![2, 3, 5, 7, 9, 11]);
    assert_eq!(header.parity, FurnitureParity::All);
    assert_eq!(header.evidence, FurnitureEvidence::Run);
    assert_close(header.coverage, 0.75);
}

#[test]
fn global_quorum_accepts_exact_min_ratio_and_rejects_the_next_float() {
    let owned: Vec<String> = (0..4)
        .map(|index| {
            let header = if index < 3 {
                "Running Header".to_string()
            } else {
                unique_line("Opening", index)
            };
            format!("{header}\n{}", unique_line("Body", index))
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let at_boundary =
        detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.75));
    assert_eq!(at_boundary.patterns().len(), 1);
    assert_eq!(at_boundary.patterns()[0].pages, vec![0, 1, 2]);
    assert_eq!(
        at_boundary.patterns()[0].evidence,
        FurnitureEvidence::Quorum
    );

    let above_boundary = detect_page_furniture(
        &pages,
        FurnitureOptions::default().with_min_ratio(f64::from_bits(0.75f64.to_bits() + 1)),
    );
    assert!(above_boundary.patterns().is_empty());
}

#[test]
fn run_lane_rejects_textual_variability_at_exactly_one_half() {
    let headers = [
        "Repeated Opening",
        "Unique Opening Bravo",
        "Chapter Header",
        "Chapter Header",
        "Chapter Header",
        "Chapter Header",
        "Repeated Opening",
        "Unique Opening Charlie",
    ];
    let owned: Vec<String> = headers
        .iter()
        .enumerate()
        .map(|(index, header)| format!("{header}\n{}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.8));

    assert!(
        report.patterns().is_empty(),
        "four distinct exact clusters over eight candidates gives TVS 0.50, which must not qualify: {:#?}",
        report.patterns()
    );
}

#[test]
fn run_lane_accepts_same_parity_contiguous_run() {
    let owned: Vec<String> = (0..12)
        .map(|index| {
            let header = match index {
                2 | 4 | 6 => "Recto Header".to_string(),
                1 | 3 | 5 | 7 | 9 | 11 => "Verso Header".to_string(),
                _ => unique_line("Front line", index),
            };
            format!("{header}\n{}", unique_line("Body", index))
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.6));

    let recto = pattern_for(&report, FurnitureBand::Header, 0, "recto header");
    assert_eq!(recto.pages, vec![2, 4, 6]);
    assert_eq!(recto.parity, FurnitureParity::Odd);
    assert_eq!(recto.evidence, FurnitureEvidence::Run);
    assert_close(recto.coverage, 0.25);

    let verso = pattern_for(&report, FurnitureBand::Header, 0, "verso header");
    assert_eq!(verso.pages, vec![1, 3, 5, 7, 9, 11]);
    assert_eq!(verso.parity, FurnitureParity::Even);
    assert_eq!(verso.evidence, FurnitureEvidence::Quorum);
}

#[test]
fn mixed_line_endings_preserve_offsets_and_terminators() {
    let owned = [
        "Annual Report\nIntro alpha\nPage 1\n".to_string(),
        "Annual Report\r\nIntro bravo\r\nPage 2\r\n".to_string(),
        "Annual Report\rIntro charlie\rPage 3\r".to_string(),
    ];
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 2);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "annual report");
    assert_eq!(header.pages, vec![0, 1, 2]);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.pages, vec![0, 1, 2]);

    for page_index in 0..3 {
        let page_lines = lines_on_page(&report, page_index);
        assert_eq!(page_lines.len(), 2);
        let header_line = page_lines[0];
        assert_eq!(header_line.line_index, 0);
        assert_eq!(header_line.start, 0);
        assert_eq!(header_line.end, 13);
        assert_eq!(header_line.byte_start, 0);
        assert_eq!(header_line.byte_end, 13);

        let expected_footer_start = [26, 28, 28][page_index];
        let footer_line = page_lines[1];
        assert_eq!(footer_line.line_index, 2);
        assert_eq!(footer_line.start, expected_footer_start);
        assert_eq!(footer_line.end, expected_footer_start + 6);
        assert_eq!(footer_line.byte_start, expected_footer_start);
        assert_eq!(footer_line.byte_end, expected_footer_start + 6);
    }

    let both = strip(&report, &pages, FurnitureStripBand::Both).expect("strip succeeds");
    assert_eq!(
        both.pages,
        vec![
            Some("Intro alpha\n".to_string()),
            Some("Intro bravo\r\n".to_string()),
            Some("Intro charlie\r".to_string()),
        ]
    );

    let headers = strip(&report, &pages, FurnitureStripBand::Header).expect("strip succeeds");
    assert_eq!(
        headers.pages,
        vec![
            Some("Intro alpha\nPage 1\n".to_string()),
            Some("Intro bravo\r\nPage 2\r\n".to_string()),
            Some("Intro charlie\rPage 3\r".to_string()),
        ]
    );

    let footers = strip(&report, &pages, FurnitureStripBand::Footer).expect("strip succeeds");
    assert_eq!(
        footers.pages,
        vec![
            Some("Annual Report\nIntro alpha\n".to_string()),
            Some("Annual Report\r\nIntro bravo\r\n".to_string()),
            Some("Annual Report\rIntro charlie\r".to_string()),
        ]
    );
}

#[test]
fn non_bmp_content_offsets_match_unicode_scalars_and_bytes() {
    let owned: Vec<String> = (0..3)
        .map(|index| format!("Report 🚀 Title\nBody\nPage {}", index + 1))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());
    let header = pattern_for(&report, FurnitureBand::Header, 0, "report 🚀 title");
    assert_eq!(header.pages, vec![0, 1, 2]);

    for (page_index, &page) in pages.iter().enumerate() {
        let page_lines = lines_on_page(&report, page_index);
        let header_line = *page_lines[0];
        assert_eq!(header_line.start, 0);
        assert_eq!(header_line.end, 14);
        assert_eq!(header_line.byte_end, 17);
        let byte_slice = &page[header_line.byte_start..header_line.byte_end];
        assert_eq!(byte_slice, "Report 🚀 Title");
        let scalar_slice: String = page
            .chars()
            .skip(header_line.start)
            .take(header_line.end - header_line.start)
            .collect();
        assert_eq!(scalar_slice, byte_slice);
        let line_position = report
            .lines()
            .iter()
            .position(|line| *line == header_line)
            .unwrap();
        assert_eq!(
            report.expected_line_text(line_position),
            Some("Report 🚀 Title")
        );

        let footer_line = *page_lines.last().unwrap();
        assert_eq!(footer_line.line_index, 2);
        assert_eq!(footer_line.start, 20);
        assert_eq!(footer_line.end, 26);
        assert_eq!(
            &page[footer_line.byte_start..footer_line.byte_end],
            format!("Page {}", page_index + 1)
        );
    }
}

#[test]
fn short_pages_split_head_and_tail_without_sharing_lines() {
    let owned: Vec<String> = (0..4)
        .map(|index| format!("Running Header\nPage {}", index + 1))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 2);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "running header");
    assert_eq!(header.pages, vec![0, 1, 2, 3]);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.pages, vec![0, 1, 2, 3]);
    assert_eq!(report.lines().len(), 8);
}

#[test]
fn one_line_pages_prefer_higher_coverage_then_header() {
    // Equal initial coverage: both patterns cover four pages, and the shared
    // one-line page belongs to the header by the header tie-break.
    let owned: Vec<String> = (0..8)
        .map(|index| match index {
            0..=2 => format!(
                "Shared Title\n{}\n{}",
                unique_line("Body", index),
                unique_line("Foot", index)
            ),
            3..=5 => format!(
                "{}\n{} b\nShared Title",
                unique_line("Body", index),
                unique_line("Body", index)
            ),
            6 => "Shared Title".to_string(),
            _ => format!(
                "{}\n{} b\nShared Title",
                unique_line("Body", 7),
                unique_line("Body", 7)
            ),
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.4));

    let header = pattern_for(&report, FurnitureBand::Header, 0, "shared title");
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "shared title");
    assert_eq!(header.pages, vec![0, 1, 2, 6]);
    assert_eq!(footer.pages, vec![3, 4, 5, 7]);
    let page_six = lines_on_page(&report, 6);
    assert_eq!(page_six.len(), 1);
    assert_eq!(page_six[0].band, FurnitureBand::Header);

    // Higher coverage wins over the header tie-break: the footer pattern has
    // five supporting pages against the header's four.
    let owned: Vec<String> = (0..9)
        .map(|index| match index {
            0..=2 => format!(
                "Shared Title\n{}\n{}",
                unique_line("Body", index),
                unique_line("Foot", index)
            ),
            3..=5 => format!(
                "{}\n{} b\nShared Title",
                unique_line("Body", index),
                unique_line("Body", index)
            ),
            6 => "Shared Title".to_string(),
            7 | 8 => format!(
                "{}\n{} b\nShared Title",
                unique_line("Body", index),
                unique_line("Body", index)
            ),
            _ => unreachable!(),
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.4));

    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "shared title");
    assert_eq!(footer.pages, vec![3, 4, 5, 6, 7, 8]);
    let page_six = lines_on_page(&report, 6);
    assert_eq!(page_six.len(), 1);
    assert_eq!(page_six[0].band, FurnitureBand::Footer);
}

#[test]
fn one_line_pages_never_seed_both_bands() {
    let owned = [
        "Only Line".to_string(),
        "Only Line".to_string(),
        "Only Line".to_string(),
        "Only Line".to_string(),
    ];
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 1);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "only line");
    assert_eq!(header.pages, vec![0, 1, 2, 3]);
    assert!(
        !report
            .patterns()
            .iter()
            .any(|pattern| pattern.band == FurnitureBand::Footer)
    );
}

#[test]
fn whitespace_only_lines_skip_edge_ranks_without_losing_physical_index() {
    let owned: Vec<String> = (0..5)
        .map(|index| {
            format!(
                "\n   \nRunning Header\n{}\nPage {}\n\n",
                unique_line("Body paragraph", index),
                index + 1
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 2);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "running header");
    assert_eq!(header.pages, vec![0, 1, 2, 3, 4]);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.pages, vec![0, 1, 2, 3, 4]);

    for page_index in 0..5 {
        let page_lines = lines_on_page(&report, page_index);
        assert_eq!(page_lines.len(), 2);
        assert_eq!(page_lines[0].line_index, 2);
        assert_eq!(page_lines[0].start, 5);
        assert_eq!(page_lines[0].byte_start, 5);
        assert_eq!(page_lines[1].line_index, 4);
    }
}

#[test]
fn empty_pages_stay_in_page_count_but_out_of_coverage_denominator() {
    let owned = [
        "Annual Header\nBody alpha\nPage 1".to_string(),
        String::new(),
        "Annual Header\nBody bravo\nPage 2".to_string(),
        "   \n\t".to_string(),
        "Annual Header\nBody charlie\nPage 4".to_string(),
    ];
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.page_count(), 5);
    assert_eq!(report.non_empty_page_count(), 3);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "annual header");
    assert_eq!(header.pages, vec![0, 2, 4]);
    assert_close(header.coverage, 1.0);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.pages, vec![0, 2, 4]);
    assert_close(footer.coverage, 1.0);
}

#[test]
fn short_documents_emit_no_patterns() {
    let one_page = vec!["Running Header\nBody\nPage 1"];
    let report = detect_page_furniture(&one_page, default_options());
    assert_eq!(report.page_count(), 1);
    assert_eq!(report.non_empty_page_count(), 1);
    assert!(report.patterns().is_empty());
    assert!(report.lines().is_empty());

    let two_pages = vec![
        "Running Header\nBody 0\nPage 1",
        "Running Header\nBody 1\nPage 2",
    ];
    let report = detect_page_furniture(&two_pages, default_options());
    assert_eq!(report.page_count(), 2);
    assert_eq!(report.non_empty_page_count(), 2);
    assert!(report.patterns().is_empty());
    assert!(report.lines().is_empty());

    let mostly_empty = vec!["Running Header\nPage 1", "", "Running Header\nPage 2"];
    let report = detect_page_furniture(&mostly_empty, default_options());
    assert_eq!(report.page_count(), 3);
    assert_eq!(report.non_empty_page_count(), 2);
    assert!(report.patterns().is_empty());
    assert!(report.lines().is_empty());
}

#[test]
fn rejects_financial_amounts_percentages_and_grouped_numbers() {
    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "$",
            (1..=4)
                .map(|value| format!("{}\n${value}", unique_line("Invoice", value as usize - 1)))
                .collect(),
        ),
        (
            "€",
            (1..=4)
                .map(|value| format!("{}\n€{value}", unique_line("Invoice", value as usize - 1)))
                .collect(),
        ),
        (
            "£",
            (1..=4)
                .map(|value| format!("{}\n£{value}", unique_line("Invoice", value as usize - 1)))
                .collect(),
        ),
        (
            "¥",
            (1..=4)
                .map(|value| format!("{}\n¥{value}", unique_line("Invoice", value as usize - 1)))
                .collect(),
        ),
        (
            "%",
            (1..=4)
                .map(|value| format!("{}\n{value}%", unique_line("Invoice", value as usize - 1)))
                .collect(),
        ),
        (
            "decimal",
            (1..=4)
                .map(|value| format!("{}\n{value}.0", unique_line("Invoice", value as usize - 1)))
                .collect(),
        ),
        (
            "comma",
            (1..=4)
                .map(|value| {
                    format!(
                        "{}\n{value},000",
                        unique_line("Invoice", value as usize - 1)
                    )
                })
                .collect(),
        ),
        (
            "money total",
            (101..=104)
                .map(|value| {
                    format!(
                        "{}\n${value}.00",
                        unique_line("Invoice", value as usize - 101)
                    )
                })
                .collect(),
        ),
    ];

    for (name, owned) in cases {
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        let report = detect_page_furniture(&pages, default_options());
        assert!(
            report.patterns().is_empty(),
            "case {name} falsely detected {:#?}",
            report.patterns()
        );
        assert!(report.lines().is_empty(), "case {name} matched lines");
    }
}

#[test]
fn rejects_numbered_outlines_and_single_number_headings() {
    let outline_cases: Vec<Vec<String>> = vec![
        (1..=4)
            .map(|value| {
                format!(
                    "1.{value} Outline entry\n{}",
                    unique_line("Body", value as usize - 1)
                )
            })
            .collect(),
        (1..=4)
            .map(|value| {
                format!(
                    "{value}) Outline entry\n{}",
                    unique_line("Body", value as usize - 1)
                )
            })
            .collect(),
        (1..=4)
            .map(|value| {
                format!(
                    "{value}. Outline entry\n{}",
                    unique_line("Body", value as usize - 1)
                )
            })
            .collect(),
    ];
    for owned in outline_cases {
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        let report = detect_page_furniture(&pages, default_options());
        assert!(
            report.patterns().is_empty(),
            "outline falsely detected {:#?}",
            report.patterns()
        );
    }

    let headings = [
        "Chapter", "Section", "Part", "Question", "Item", "Figure", "Table", "Note", "Appendix",
        "Exhibit",
    ];
    for heading in headings {
        let owned: Vec<String> = (1..=4)
            .map(|value| {
                format!(
                    "{heading} {value}\n{}",
                    unique_line("Body", value as usize - 1)
                )
            })
            .collect();
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        let report = detect_page_furniture(&pages, default_options());
        assert!(
            report.patterns().is_empty(),
            "heading {heading} falsely detected {:#?}",
            report.patterns()
        );
    }

    for prefix in ["Chapter", "Chapter-", "Figure"] {
        let owned: Vec<String> = (1..=4)
            .map(|value| {
                format!(
                    "{prefix}{value}\n{}",
                    unique_line("Body", value as usize - 1)
                )
            })
            .collect();
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        let report = detect_page_furniture(&pages, default_options());
        assert!(
            report.patterns().is_empty(),
            "attached heading prefix {prefix} falsely detected {:#?}",
            report.patterns()
        );
    }
}

#[test]
fn accepts_multi_number_chapter_and_folio_header() {
    let owned: Vec<String> = (14..=17)
        .map(|folio| {
            format!(
                "Chapter 3 - {folio}\n{}",
                unique_line("Body", folio as usize - 14)
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 1);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "chapter # - #");
    assert_eq!(header.fingerprint, FurnitureFingerprint::NumericTemplate);
    assert_eq!(header.sample, "Chapter 3 - 14");
    assert_eq!(header.pages, vec![0, 1, 2, 3]);
}

#[test]
fn numeric_progression_rejects_bad_deltas_varying_slots_and_short_runs() {
    let bad_deltas: Vec<String> = [1, 3, 5, 7]
        .iter()
        .enumerate()
        .map(|(index, value)| format!("{}\nPage {value}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = bad_deltas.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    assert!(report.patterns().is_empty());

    let varying_slots: Vec<String> = (1..=4)
        .map(|value| {
            format!(
                "Chapter {value} - {value}\n{}",
                unique_line("Body", value as usize - 1)
            )
        })
        .collect();
    let pages: Vec<&str> = varying_slots.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    assert!(report.patterns().is_empty());

    let short_runs: Vec<String> = [1, 2, 1, 2]
        .iter()
        .enumerate()
        .map(|(index, value)| format!("{}\nPage {value}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = short_runs.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, FurnitureOptions::default().with_min_pages(4));
    assert!(report.patterns().is_empty());
}

#[test]
fn bands_can_be_disabled_independently() {
    let owned: Vec<String> = (1..=4)
        .map(|value| {
            let index = value as usize - 1;
            format!(
                "Running Header\n{}\n{}\n{}\nPage {value}",
                unique_line("Alpha", index),
                unique_line("Bravo", index),
                unique_line("Charlie", index)
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let header_only =
        detect_page_furniture(&pages, FurnitureOptions::default().with_footer_lines(0));
    assert_eq!(header_only.patterns().len(), 1);
    assert_eq!(header_only.patterns()[0].band, FurnitureBand::Header);

    let footer_only =
        detect_page_furniture(&pages, FurnitureOptions::default().with_header_lines(0));
    assert_eq!(footer_only.patterns().len(), 1);
    assert_eq!(footer_only.patterns()[0].band, FurnitureBand::Footer);

    let neither = detect_page_furniture(
        &pages,
        FurnitureOptions::default()
            .with_header_lines(0)
            .with_footer_lines(0),
    );
    assert!(neither.patterns().is_empty());
    assert!(neither.lines().is_empty());
}

#[test]
fn rejects_punctuation_only_and_overlong_candidates() {
    let punctuation: Vec<String> = (0..4)
        .map(|index| format!("-----\n{}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = punctuation.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    assert!(report.patterns().is_empty());

    let long_line = "A".repeat(257);
    let overlong: Vec<String> = (0..4)
        .map(|index| format!("{long_line}\n{}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = overlong.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    assert!(report.patterns().is_empty());

    let boundary_line = "A".repeat(256);
    let boundary: Vec<String> = (0..4)
        .map(|index| format!("{boundary_line}\n{}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = boundary.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    assert_eq!(report.patterns().len(), 1);
    assert_eq!(report.patterns()[0].template.len(), 256);
}

#[test]
fn repeated_mid_page_body_lines_are_peeled() {
    let owned: Vec<String> = (0..5)
        .map(|index| {
            format!(
                "Running Header\n{} discussion\nConfidential - internal use\n{}\nPage {}",
                unique_line("Section", index),
                unique_line("Details", index),
                index + 1
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 2);
    assert!(
        !report
            .patterns()
            .iter()
            .any(|pattern| pattern.template.contains("confidential"))
    );
    let header = pattern_for(&report, FurnitureBand::Header, 0, "running header");
    assert_eq!(header.pages, vec![0, 1, 2, 3, 4]);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.pages, vec![0, 1, 2, 3, 4]);
    assert_eq!(report.patterns()[0].template, "running header");
    assert_eq!(report.patterns()[0].band, FurnitureBand::Header);
    assert_eq!(report.patterns()[1].template, "page #");
    assert_eq!(report.patterns()[1].band, FurnitureBand::Footer);

    for page_index in 0..5 {
        let page_lines = lines_on_page(&report, page_index);
        assert_eq!(page_lines.len(), 2);
        assert_eq!(page_lines[0].line_index, 0);
        assert_eq!(page_lines[0].pattern_index, 0);
        assert_eq!(page_lines[1].line_index, 4);
        assert_eq!(page_lines[1].pattern_index, 1);
        for (line, template) in page_lines.iter().zip(["running header", "page #"]) {
            let pattern = &report.patterns()[line.pattern_index];
            assert_eq!(pattern.band, line.band);
            assert_eq!(pattern.template, template);
        }
    }
}

#[test]
fn normalizer_strips_zero_width_and_folds_dashes_quotes() {
    let zero_width = [
        "Annual\u{00AD} Report",
        "\u{FEFF}Annual Report",
        "Annual\u{200B} Report",
    ];
    let owned: Vec<String> = zero_width
        .iter()
        .enumerate()
        .map(|(index, header)| format!("{header}\n{}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    let header = pattern_for(&report, FurnitureBand::Header, 0, "annual report");
    assert_eq!(header.sample, "Annual\u{00AD} Report");
    assert_eq!(header.pages, vec![0, 1, 2]);

    let folded = [
        "CEO’s   Quarterly\tReport\nBody alpha\nQ1 — Overview".to_string(),
        "CEO's Quarterly Report\nBody bravo\nQ1 – Overview".to_string(),
        "CEO’s Quarterly Report\nBody charlie\nQ1 - Overview".to_string(),
    ];
    let pages: Vec<&str> = folded.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    let header = pattern_for(&report, FurnitureBand::Header, 0, "ceo's quarterly report");
    assert_eq!(header.sample, "CEO’s   Quarterly\tReport");
    assert_eq!(header.pages, vec![0, 1, 2]);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "q1 - overview");
    assert_eq!(footer.sample, "Q1 — Overview");
    assert_eq!(footer.pages, vec![0, 1, 2]);
}

#[test]
fn roman_folios_require_pagination_context_and_uniform_case() {
    let four_values = ["i", "ii", "iii", "iv"];
    let folio_cases: Vec<(&[&str], &str)> = vec![
        (&["i", "ii", "iii", "iv"], "#"),
        (&["- i -", "- ii -", "- iii -", "- iv -"], "- # -"),
        (&["I", "II", "III", "IV"], "#"),
        (&["Page i", "Page ii", "Page iii", "Page iv"], "page #"),
        (&["p. i", "p. ii", "p. iii", "p. iv"], "p. #"),
        (&["i of x", "ii of x", "iii of x", "iv of x"], "# of #"),
    ];
    for (scan_lines, expected_template) in folio_cases {
        let owned: Vec<String> = (0..4)
            .map(|index| format!("{}\n{}", unique_line("Body", index), scan_lines[index]))
            .collect();
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        let report = detect_page_furniture(&pages, default_options());
        let footer = pattern_for(&report, FurnitureBand::Footer, 0, expected_template);
        assert_eq!(footer.fingerprint, FurnitureFingerprint::NumericTemplate);
        assert_eq!(footer.pages, vec![0, 1, 2, 3]);
        assert_eq!(footer.sample, scan_lines[0]);
    }

    let non_pagination: Vec<String> = four_values
        .iter()
        .enumerate()
        .map(|(index, roman)| format!("{}\nVolume {roman}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = non_pagination.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    assert!(
        report.patterns().is_empty(),
        "Roman numerals outside pagination context falsely detected {:#?}",
        report.patterns()
    );

    let mixed_case: Vec<String> = ["I", "iI", "iIi", "iV"]
        .iter()
        .enumerate()
        .map(|(index, roman)| format!("{}\n{roman}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = mixed_case.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    assert!(
        report.patterns().is_empty(),
        "mixed-case Roman numerals falsely detected {:#?}",
        report.patterns()
    );
}

#[test]
fn overflowing_numeric_runs_do_not_panic_or_detect() {
    let owned: Vec<String> = (0..4)
        .map(|index| {
            format!(
                "{}\nPage 99999999999999999999999999{index}",
                unique_line("Body", index)
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    assert!(report.patterns().is_empty());
    assert!(report.lines().is_empty());

    let constant = "Page 18446744073709551616";
    let owned: Vec<String> = (0..4)
        .map(|index| format!("{}\n{constant}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    assert_eq!(report.patterns().len(), 1);
    assert_eq!(
        report.patterns()[0].fingerprint,
        FurnitureFingerprint::Exact
    );
    assert_eq!(report.patterns()[0].template, "page 18446744073709551616");
}

#[test]
fn folios_at_u64_boundary_retain_valid_progression() {
    let owned: Vec<String> = ((u64::MAX - 3)..=u64::MAX)
        .enumerate()
        .map(|(index, value)| format!("{}\nPage {value}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 1);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.fingerprint, FurnitureFingerprint::NumericTemplate);
    assert_eq!(footer.pages, vec![0, 1, 2, 3]);
}

fn band_includes(band: FurnitureStripBand, line_band: FurnitureBand) -> bool {
    match band {
        FurnitureStripBand::Both => true,
        FurnitureStripBand::Header => line_band == FurnitureBand::Header,
        FurnitureStripBand::Footer => line_band == FurnitureBand::Footer,
    }
}

fn reference_strip(
    pages: &[&str],
    report: &FurnitureReport,
    band: FurnitureStripBand,
) -> Vec<Option<String>> {
    let mut output: Vec<Option<String>> = vec![None; report.page_count()];
    for (page_index, &page) in pages.iter().enumerate() {
        let mut selected: Vec<&crate::documents_impl::FurnitureLine> = report
            .lines()
            .iter()
            .filter(|line| line.page_index == page_index && band_includes(band, line.band))
            .collect();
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
            chunks.push(&page[removal_end..cursor]);
            cursor = line.byte_start;
        }
        chunks.push(&page[..cursor]);
        chunks.reverse();
        output[page_index] = Some(chunks.concat());
    }
    output
}

fn strip_fixture() -> (Vec<String>, FurnitureReport) {
    let owned = vec![
        "Running Header\nBody alpha\nPage 1\n".to_string(),
        "Running Header\nBody bravo only\n".to_string(),
        "Running Header\nBody charlie\nPage 3\n".to_string(),
        "Body delta\nBody delta detail\nPage 4\n".to_string(),
        "Body echo only".to_string(),
        "Body foxtrot\nBody foxtrot detail\nPage 6\n".to_string(),
    ];
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    (owned, report)
}

#[test]
fn strip_matches_reverse_slice_oracle_for_all_bands() {
    let (owned, report) = strip_fixture();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    assert_eq!(report.patterns().len(), 2);
    let header = pattern_for(&report, FurnitureBand::Header, 0, "running header");
    assert_eq!(header.pages, vec![0, 1, 2]);
    let footer = pattern_for(&report, FurnitureBand::Footer, 0, "page #");
    assert_eq!(footer.pages, vec![0, 2, 3, 5]);

    for band in [
        FurnitureStripBand::Both,
        FurnitureStripBand::Header,
        FurnitureStripBand::Footer,
    ] {
        let expected = reference_strip(&pages, &report, band);
        let actual = strip(&report, &pages, band).expect("strip succeeds");
        assert_eq!(actual.pages, expected, "band {band:?} diverged from oracle");
    }

    let header_only = strip(&report, &pages, FurnitureStripBand::Header).unwrap();
    assert!(header_only.pages[3].is_none());
    assert!(header_only.pages[4].is_none());
    assert!(header_only.pages[5].is_none());
    assert_eq!(
        header_only.pages[0],
        Some("Body alpha\nPage 1\n".to_string())
    );
    assert_eq!(header_only.pages[1], Some("Body bravo only\n".to_string()));
    assert_eq!(
        header_only.pages[2],
        Some("Body charlie\nPage 3\n".to_string())
    );

    let footer_only = strip(&report, &pages, FurnitureStripBand::Footer).unwrap();
    assert!(footer_only.pages[1].is_none());
    assert!(footer_only.pages[4].is_none());
    assert_eq!(
        footer_only.pages[0],
        Some("Running Header\nBody alpha\n".to_string())
    );
    assert_eq!(
        footer_only.pages[3],
        Some("Body delta\nBody delta detail\n".to_string())
    );
}

#[test]
fn strip_leaves_untouched_pages_unallocated() {
    let (owned, report) = strip_fixture();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let both = strip(&report, &pages, FurnitureStripBand::Both).unwrap();
    assert!(both.pages[4].is_none());
    assert!(both.pages[1].is_some());
    assert!(both.pages[3].is_some());

    let headers = strip(&report, &pages, FurnitureStripBand::Header).unwrap();
    assert_eq!(
        headers.pages.iter().filter(|page| page.is_none()).count(),
        3
    );
}

#[test]
fn strip_with_expected_accepts_reordered_matched_lines() {
    let (owned, report) = strip_fixture();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let expected = strip(&report, &pages, FurnitureStripBand::Both).unwrap();

    let mut reversed: Vec<_> = report
        .lines()
        .iter()
        .copied()
        .zip(
            (0..report.lines().len())
                .map(|position| report.expected_line(position).expect("expectation exists")),
        )
        .collect();
    reversed.reverse();

    let actual = strip_with_expected(
        report.page_count(),
        reversed,
        &pages,
        FurnitureStripBand::Both,
    )
    .unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn strip_fails_closed_on_mismatched_input() {
    let (owned, report) = strip_fixture();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let short_pages = &pages[..2];
    assert_eq!(
        strip(&report, short_pages, FurnitureStripBand::Both),
        Err(FurnitureError::PageCountMismatch {
            expected: 6,
            actual: 2,
        })
    );

    let mut changed = owned.clone();
    changed[0] = "Running HeadXX\nBody alpha\nPage 1\n".to_string();
    let changed_pages: Vec<&str> = changed.iter().map(String::as_str).collect();
    assert_eq!(
        strip(&report, &changed_pages, FurnitureStripBand::Header),
        Err(FurnitureError::LineContentMismatch {
            page_index: 0,
            line_index: 0,
        })
    );

    let mut shortened = owned.clone();
    shortened[0] = "R".to_string();
    let shortened_pages: Vec<&str> = shortened.iter().map(String::as_str).collect();
    assert_eq!(
        strip(&report, &shortened_pages, FurnitureStripBand::Header),
        Err(FurnitureError::SpanOutOfBounds {
            page_index: 0,
            line_index: 0,
            byte_start: 0,
            byte_end: 14,
            page_bytes: 1,
        })
    );

    let mut terminator_changed = owned.clone();
    terminator_changed[0] = "Running Header\rBody alpha\nPage 1\n".to_string();
    let terminator_pages: Vec<&str> = terminator_changed.iter().map(String::as_str).collect();
    assert_eq!(
        strip(&report, &terminator_pages, FurnitureStripBand::Header),
        Err(FurnitureError::LineTerminatorMismatch {
            page_index: 0,
            line_index: 0,
        })
    );
}

#[test]
fn strip_refuses_whitespace_and_case_variants_of_expected_content() {
    let header = "  Running Header  ";
    let owned: Vec<String> = (0..3)
        .map(|index| {
            format!(
                "{header}\n{}\nPage {}\n",
                unique_line("Body", index),
                index + 1
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());
    strip(&report, &pages, FurnitureStripBand::Both).expect("the fixture strips cleanly");

    let variants = [
        ("case", "  RUNNING HEADER  "),
        ("reflowed whitespace", "Running Header    "),
        ("internal double space", "  Running  Header "),
    ];
    for (label, variant) in variants {
        let mut changed = owned.clone();
        changed[0] = format!("{variant}\n{}\nPage 1\n", unique_line("Body", 0));
        let changed_pages: Vec<&str> = changed.iter().map(String::as_str).collect();
        assert_eq!(
            strip(&report, &changed_pages, FurnitureStripBand::Both),
            Err(FurnitureError::LineContentMismatch {
                page_index: 0,
                line_index: 0,
            }),
            "case {label:?} must fail closed on the raw header content"
        );
    }
}

#[test]
fn strip_refuses_every_changed_line_terminator() {
    let cases = [
        ("crlf to lf", "\r\n", "\n"),
        ("lf to cr", "\n", "\r"),
        ("cr to crlf", "\r", "\r\n"),
        ("none to lf", "", "\n"),
    ];
    for (label, terminator, changed_terminator) in cases {
        let owned: Vec<String> = (0..3)
            .map(|index| format!("{}\nPage Footer{terminator}", unique_line("Body", index)))
            .collect();
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        let report = detect_page_furniture(&pages, default_options());
        assert_eq!(
            report.lines().len(),
            3,
            "case {label:?} should match one footer line per page: {:#?}",
            report.lines()
        );
        strip(&report, &pages, FurnitureStripBand::Both)
            .unwrap_or_else(|error| panic!("case {label:?} fixture strip failed: {error}"));

        let mut changed = owned.clone();
        changed[0] = format!(
            "{}\nPage Footer{changed_terminator}",
            unique_line("Body", 0)
        );
        let changed_pages: Vec<&str> = changed.iter().map(String::as_str).collect();
        assert_eq!(
            strip(&report, &changed_pages, FurnitureStripBand::Both),
            Err(FurnitureError::LineTerminatorMismatch {
                page_index: 0,
                line_index: 1,
            }),
            "case {label:?} must fail closed on the changed terminator"
        );
    }
}

#[test]
fn report_debug_retains_logical_per_line_expectations() {
    let owned: Vec<String> = (0..3)
        .map(|index| format!("{}\nPage {}\n", unique_line("Body", index), index + 1))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());

    let debug = format!("{report:?}");
    assert!(
        debug.ends_with(
            "expected_lines: [ExpectedLine { text: \"Page 1\", terminator: Lf }, \
             ExpectedLine { text: \"Page 2\", terminator: Lf }, \
             ExpectedLine { text: \"Page 3\", terminator: Lf }] }"
        ),
        "report Debug exposed packed storage instead of logical expectations: {debug}"
    );
}

#[test]
fn reports_compare_unequal_on_differing_expected_content_and_terminators() {
    let build = |header: &str, trailing_newline: bool| -> FurnitureReport {
        let suffix = if trailing_newline { "\n" } else { "" };
        let owned: Vec<String> = (0..3)
            .map(|index| {
                format!(
                    "{header}\n{}\nPage {}{suffix}",
                    unique_line("Body", index),
                    index + 1
                )
            })
            .collect();
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        detect_page_furniture(&pages, default_options())
    };

    let baseline = build(" Running Header  ", true);
    assert_eq!(baseline, build(" Running Header  ", true));

    // Same offsets, patterns, samples, and lines, different raw expected text.
    let reflowed = build("  Running Header ", true);
    assert_eq!(baseline.lines(), reflowed.lines());
    assert_eq!(baseline.patterns(), reflowed.patterns());
    assert_ne!(baseline.expected_line(0), reflowed.expected_line(0));
    assert_ne!(baseline, reflowed);

    // Same lines, patterns, and content, different terminator on the footer.
    let without_newline = build(" Running Header  ", false);
    assert_eq!(baseline.lines(), without_newline.lines());
    assert_eq!(baseline.patterns(), without_newline.patterns());
    let footer_position = baseline
        .lines()
        .iter()
        .rposition(|line| line.band == FurnitureBand::Footer)
        .expect("fixture has footer lines");
    assert_eq!(
        baseline.expected_line_text(footer_position),
        without_newline.expected_line_text(footer_position)
    );
    assert_ne!(
        baseline
            .expected_line(footer_position)
            .map(|line| line.terminator),
        without_newline
            .expected_line(footer_position)
            .map(|line| line.terminator)
    );
    assert_ne!(baseline, without_newline);
}

#[test]
fn strip_preserves_blank_lines_and_content_whitespace() {
    let owned: Vec<String> = (0..3)
        .map(|index| {
            format!(
                "\n  \n\tRunning Header  \n{}\n\nPage {}\n",
                unique_line("Body", index),
                index + 1
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 2);
    let stripped = strip(&report, &pages, FurnitureStripBand::Both).unwrap();
    assert_eq!(
        stripped.pages,
        vec![
            Some("\n  \nBody alpha\n\n".to_string()),
            Some("\n  \nBody bravo\n\n".to_string()),
            Some("\n  \nBody charlie\n\n".to_string()),
        ]
    );
    assert_eq!(
        stripped.pages,
        reference_strip(&pages, &report, FurnitureStripBand::Both)
    );
}

#[test]
fn report_is_deterministic_and_internally_consistent() {
    let owned: Vec<String> = (0..6)
        .map(|index| {
            format!(
                "Running Header\n{}\n\nPage {}\n",
                unique_line("Body paragraph", index),
                index + 1
            )
        })
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let first = detect_page_furniture(&pages, default_options());
    let second = detect_page_furniture(&pages, default_options());
    assert_eq!(first, second);

    let mut previous_position = None;
    for (line_position, line) in first.lines().iter().enumerate() {
        let position = (line.page_index, line.line_index);
        if let Some(previous) = previous_position {
            assert!(position > previous, "lines out of order: {position:?}");
        }
        previous_position = Some(position);

        let pattern = &first.patterns()[line.pattern_index];
        assert_eq!(pattern.band, line.band);
        let page = pages[line.page_index];
        let byte_slice = &page[line.byte_start..line.byte_end];
        let scalar_slice: String = page
            .chars()
            .skip(line.start)
            .take(line.end - line.start)
            .collect();
        assert_eq!(scalar_slice, byte_slice);
        assert_eq!(first.expected_line_text(line_position), Some(byte_slice));
    }

    for pattern in first.patterns() {
        let mut pages_for_pattern: Vec<usize> = first
            .lines()
            .iter()
            .filter(|line| {
                line.pattern_index == first.patterns().iter().position(|p| p == pattern).unwrap()
            })
            .map(|line| line.page_index)
            .collect();
        pages_for_pattern.dedup();
        assert_eq!(pattern.pages, pages_for_pattern);
        assert!(pattern.pages.windows(2).all(|pair| pair[0] < pair[1]));
        assert_close(
            pattern.coverage,
            pattern.pages.len() as f64 / first.non_empty_page_count() as f64,
        );
    }
}

#[test]
fn rejects_fullwidth_financial_percent_and_prefixed_outline_forms() {
    let wide = ['１', '２', '３', '４'];
    let mut rejected_cases: Vec<(String, Vec<String>)> = vec![
        (
            "fullwidth dollar".to_string(),
            (0..4)
                .map(|i| format!("{}\n＄{}", unique_line("Invoice", i), wide[i]))
                .collect(),
        ),
        (
            "fullwidth cent".to_string(),
            (0..4)
                .map(|i| format!("{}\n￠{}", unique_line("Invoice", i), i + 101))
                .collect(),
        ),
        (
            "fullwidth pound".to_string(),
            (0..4)
                .map(|i| format!("{}\n￡{}", unique_line("Invoice", i), wide[i]))
                .collect(),
        ),
        (
            "fullwidth yen".to_string(),
            (0..4)
                .map(|i| format!("{}\n￥{}", unique_line("Invoice", i), wide[i]))
                .collect(),
        ),
        (
            "fullwidth won".to_string(),
            (0..4)
                .map(|i| format!("{}\n￦{}", unique_line("Invoice", i), i + 101))
                .collect(),
        ),
        (
            "cent sign".to_string(),
            (0..4)
                .map(|i| format!("{}\n¢{}", unique_line("Invoice", i), i + 101))
                .collect(),
        ),
        (
            "won sign".to_string(),
            (0..4)
                .map(|i| format!("{}\n₩{}", unique_line("Invoice", i), i + 101))
                .collect(),
        ),
        (
            "rupee sign".to_string(),
            (0..4)
                .map(|i| format!("{}\n₹{}", unique_line("Invoice", i), i + 101))
                .collect(),
        ),
        (
            "fullwidth percent".to_string(),
            (0..4)
                .map(|i| format!("{}\n{}％", unique_line("Invoice", i), wide[i]))
                .collect(),
        ),
        (
            "fullwidth grouped amount".to_string(),
            (0..4)
                .map(|i| format!("{}\n{}，０００", unique_line("Invoice", i), wide[i]))
                .collect(),
        ),
        (
            "fullwidth decimal amount".to_string(),
            (0..4)
                .map(|i| format!("{}\n{}．００", unique_line("Invoice", i), wide[i]))
                .collect(),
        ),
        (
            "fullwidth dot outline".to_string(),
            (0..4)
                .map(|i| format!("{}．Outline entry\n{}", wide[i], unique_line("Body", i)))
                .collect(),
        ),
        (
            "fullwidth paren outline".to_string(),
            (0..4)
                .map(|i| format!("{}）Outline entry\n{}", wide[i], unique_line("Body", i)))
                .collect(),
        ),
        (
            "nested bullets dot outline".to_string(),
            (0..4)
                .map(|i| format!("• • {}. Outline entry\n{}", i + 1, unique_line("Body", i)))
                .collect(),
        ),
        (
            "nested dash and bullet paren outline".to_string(),
            (0..4)
                .map(|i| format!("- • {}) Outline entry\n{}", i + 1, unique_line("Body", i)))
                .collect(),
        ),
    ];

    let bullets = [
        "●", "○", "■", "□", "◆", "◇", "▪", "▫", "▸", "▹", "►", "▶", "➢", "➤", "➔", "→", "–", "-",
        "－", "*", "•", "‣", "◦", "·", "・",
    ];
    for bullet in bullets {
        rejected_cases.push((
            format!("bullet {bullet} outline"),
            (0..4)
                .map(|i| {
                    format!(
                        "{bullet} {}. Outline entry\n{}",
                        i + 1,
                        unique_line("Body", i)
                    )
                })
                .collect(),
        ));
    }

    for (name, owned) in rejected_cases {
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        let report = detect_page_furniture(&pages, default_options());
        assert!(
            report.patterns().is_empty(),
            "case {name} falsely detected {:#?}",
            report.patterns()
        );
        assert!(report.lines().is_empty(), "case {name} matched lines");
    }

    let romans = ["i", "ii", "iii", "iv"];
    let accepted_cases: Vec<(&str, Vec<String>, &str)> = vec![
        (
            "framed dash decimal folio",
            (1..=4)
                .map(|value| format!("{}\n- {value} -", unique_line("Body", value - 1)))
                .collect(),
            "- # -",
        ),
        (
            "framed dash roman folio",
            romans
                .iter()
                .enumerate()
                .map(|(index, roman)| format!("{}\n- {roman} -", unique_line("Body", index)))
                .collect(),
            "- # -",
        ),
        (
            "parenthesized folio",
            (1..=4)
                .map(|value| format!("{}\n({value})", unique_line("Body", value - 1)))
                .collect(),
            "(#)",
        ),
        (
            "bates folio",
            (1..=4)
                .map(|value| format!("{}\nACME-{value:06}", unique_line("Body", value - 1)))
                .collect(),
            "acme-#",
        ),
    ];

    for (name, owned, expected_template) in accepted_cases {
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        let report = detect_page_furniture(&pages, default_options());
        let footer = pattern_for(&report, FurnitureBand::Footer, 0, expected_template);
        assert_eq!(
            footer.fingerprint,
            FurnitureFingerprint::NumericTemplate,
            "case {name} should qualify on the numeric track"
        );
        assert_eq!(footer.pages, vec![0, 1, 2, 3], "case {name}");
    }
}

#[test]
fn patterns_preserve_first_seen_order_over_promotion_order() {
    // Cluster A is first seen on page 0 but promotes on page 3, whereas
    // cluster B is first seen on page 1 and promotes first on page 2.
    let headers = [
        "Header Alpha",
        "Header Beta",
        "Header Beta",
        "Header Alpha",
        "Header Alpha",
        "Header Beta",
    ];
    let owned: Vec<String> = headers
        .iter()
        .enumerate()
        .map(|(index, header)| format!("{header}\n{}", unique_line("Body", index)))
        .collect();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());

    assert_eq!(report.patterns().len(), 2);
    assert_eq!(report.patterns()[0].template, "header alpha");
    assert_eq!(report.patterns()[0].pages, vec![0, 3, 4]);
    assert_eq!(report.patterns()[1].template, "header beta");
    assert_eq!(report.patterns()[1].pages, vec![1, 2, 5]);
}

#[test]
fn report_accessors_keep_lines_and_expectations_aligned() {
    let (owned, report) = strip_fixture();
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    assert_eq!(report.page_count(), pages.len());
    assert_eq!(report.non_empty_page_count(), pages.len());
    assert_eq!(report.patterns().len(), 2);
    assert_eq!(report.lines().len(), 7);

    let expectations = report.line_expectations();
    assert_eq!(expectations.len(), report.lines().len());
    for (position, (line, expected)) in expectations.enumerate() {
        assert_eq!(line, report.lines()[position]);
        assert_eq!(report.expected_line(position), Some(expected));
        assert_eq!(report.expected_line_text(position), Some(expected.content));
        assert_eq!(
            &pages[line.page_index][line.byte_start..line.byte_end],
            expected.content
        );
    }
    assert_eq!(report.expected_line(report.lines().len()), None);
    assert_eq!(report.expected_line_text(report.lines().len()), None);

    let direct = report
        .strip(&pages, FurnitureStripBand::Both)
        .expect("report strip succeeds");
    let via_expectations = strip_with_expected(
        report.page_count(),
        report.line_expectations(),
        &pages,
        FurnitureStripBand::Both,
    )
    .expect("strip_with_expected succeeds");
    assert_eq!(direct, via_expectations);

    let cloned_patterns = report.patterns().to_vec();
    assert_eq!(report.into_patterns(), cloned_patterns);
}

#[test]
fn parity_quorum_enforces_sixty_percent_lane_floor() {
    let build_pages = |matched_odd: &[usize]| -> Vec<String> {
        (0..20)
            .map(|index| {
                let header = if matched_odd.contains(&index) {
                    "Recto Running Title".to_string()
                } else {
                    unique_line("Opening", index)
                };
                format!("{header}\n{}", unique_line("Body", index))
            })
            .collect()
    };

    // 5 of 10 odd pages (50%) falls below the 60% parity lane floor even when
    // min_ratio is 0.50.
    let five_of_ten = build_pages(&[0, 4, 8, 12, 16]);
    let pages: Vec<&str> = five_of_ten.iter().map(String::as_str).collect();
    let rejected = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.5));
    assert!(
        rejected.patterns().is_empty(),
        "5/10 odd pages must not clear the 60% parity lane floor: {:#?}",
        rejected.patterns()
    );

    // 6 of 10 odd pages (60%) meets the parity lane floor and qualifies as
    // (Odd, Quorum).
    let six_of_ten = build_pages(&[0, 4, 8, 12, 16, 18]);
    let pages: Vec<&str> = six_of_ten.iter().map(String::as_str).collect();
    let accepted = detect_page_furniture(&pages, FurnitureOptions::default().with_min_ratio(0.5));
    let header = pattern_for(&accepted, FurnitureBand::Header, 0, "recto running title");
    assert_eq!(header.parity, FurnitureParity::Odd);
    assert_eq!(header.evidence, FurnitureEvidence::Quorum);
    assert_eq!(header.pages, vec![0, 4, 8, 12, 16, 18]);
}

#[test]
fn run_lane_requires_at_least_four_pages_for_non_parity_run() {
    let build_pages = |run_len: usize| -> Vec<String> {
        (0..12)
            .map(|index| {
                let header = if index < run_len {
                    "Chapter One Header"
                } else {
                    "Chapter Two Header"
                };
                format!("{header}\n{}", unique_line("Body", index))
            })
            .collect()
    };
    let options = FurnitureOptions::default()
        .with_min_pages(3)
        .with_min_ratio(0.8);

    // Low TVS (2/12 < 0.50): three contiguous pages are below max(min_pages, 4).
    let three_pages = build_pages(3);
    let pages: Vec<&str> = three_pages.iter().map(String::as_str).collect();
    let rejected = detect_page_furniture(&pages, options);
    assert!(
        !rejected
            .patterns()
            .iter()
            .any(|pattern| pattern.template == "chapter one header"),
        "a 3-page non-parity run must not qualify at min_pages=3: {:#?}",
        rejected.patterns()
    );

    // Four contiguous pages meet max(min_pages, 4) and qualify as (All, Run).
    let four_pages = build_pages(4);
    let pages: Vec<&str> = four_pages.iter().map(String::as_str).collect();
    let accepted = detect_page_furniture(&pages, options);
    let header = pattern_for(&accepted, FurnitureBand::Header, 0, "chapter one header");
    assert_eq!(header.parity, FurnitureParity::All);
    assert_eq!(header.evidence, FurnitureEvidence::Run);
    assert_eq!(header.pages, vec![0, 1, 2, 3]);
}

#[test]
fn dense_numeric_lines_prefer_lower_tracked_slot_on_evidence_tie() {
    const SLOTS: usize = 64;
    let owned = dense_numeric_pages(12, SLOTS, &[0, 2, 4, 6, 7, 9, 11], &[5, 5, 5, 10, 10, 10]);
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options());
    let pattern = pattern_for(
        &report,
        FurnitureBand::Header,
        0,
        &dense_numeric_template(SLOTS),
    );
    assert_eq!(pattern.fingerprint, FurnitureFingerprint::NumericTemplate);
    assert_eq!(pattern.sample, dense_numeric_line(&vec![0; SLOTS]));
    assert_eq!(pattern.pages, vec![0, 2, 4, 6, 7, 9, 11]);
    assert_eq!(pattern.parity, FurnitureParity::Odd);
    assert_eq!(pattern.evidence, FurnitureEvidence::Quorum);
    assert_close(pattern.coverage, 7.0 / 12.0);
    assert_eq!(report.lines().len(), 7);
    for (line, expected) in report.line_expectations() {
        assert_eq!(expected.content, owned[line.page_index]);
    }
}

#[test]
fn dense_numeric_lines_prefer_longer_run_on_retained_count_tie() {
    const SLOTS: usize = 64;
    let owned = dense_numeric_pages(12, SLOTS, &[0, 2, 4, 6, 8, 9], &[5, 10, 10, 10, 5]);
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options().with_min_pages(2));
    let pattern = pattern_for(
        &report,
        FurnitureBand::Header,
        0,
        &dense_numeric_template(SLOTS),
    );
    assert_eq!(pattern.pages, vec![0, 2, 4, 6, 8, 9]);
    assert_eq!(pattern.parity, FurnitureParity::Odd);
    assert_eq!(pattern.evidence, FurnitureEvidence::Quorum);
    assert_close(pattern.coverage, 6.0 / 12.0);
}

#[test]
fn dense_numeric_lines_retain_every_qualifying_run() {
    const SLOTS: usize = 96;
    let folios = [10u64, 11, 12, 13, 1, 2, 3, 4];
    let values_per_occurrence: Vec<Vec<u64>> = folios
        .iter()
        .map(|&folio| {
            let mut values = vec![0u64; SLOTS];
            values[20] = folio;
            values
        })
        .collect();
    let occurrence_pages: Vec<usize> = (0..folios.len()).collect();
    let owned =
        dense_numeric_pages_with_values(folios.len(), &occurrence_pages, &values_per_occurrence);
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    let report = detect_page_furniture(&pages, default_options().with_min_ratio(0.75));
    let pattern = pattern_for(
        &report,
        FurnitureBand::Header,
        0,
        &dense_numeric_template(SLOTS),
    );
    assert_eq!(
        pattern.sample,
        dense_numeric_line(&values_per_occurrence[0])
    );
    assert_eq!(pattern.pages, occurrence_pages);
    assert_eq!(pattern.parity, FurnitureParity::All);
    assert_eq!(pattern.evidence, FurnitureEvidence::Quorum);
    assert_close(pattern.coverage, 1.0);
    assert_eq!(report.lines().len(), folios.len());
}

#[test]
fn dense_numeric_template_slot_comparisons_scale_linearly_with_slots() {
    const PAGES: usize = 48;
    let mut measured = Vec::new();
    for slots in [16usize, 96] {
        let line = dense_numeric_line(&vec![0; slots]);
        let owned: Vec<String> = (0..PAGES).map(|_| line.clone()).collect();
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

        reset_numeric_slot_comparisons();
        let report = detect_page_furniture(
            &pages,
            FurnitureOptions::default()
                .with_header_lines(1)
                .with_footer_lines(1),
        );
        let comparisons = numeric_slot_comparisons();

        assert_eq!(report.patterns().len(), 1);
        assert_eq!(
            report.patterns()[0].fingerprint,
            FurnitureFingerprint::Exact
        );
        assert_eq!(report.lines().len(), PAGES);
        let budget = (PAGES - 1) * slots;
        assert!(
            comparisons >= PAGES - 1,
            "dense numeric fixture must exercise slot comparisons, got {comparisons}"
        );
        assert!(
            comparisons <= budget * 2,
            "numeric slot comparisons grew superlinearly: {comparisons} for {slots} slots \
             over {PAGES} pages (linear budget {budget})"
        );
        measured.push((slots, comparisons.max(1)));
    }
    let (small_slots, small_comparisons) = measured[0];
    let (large_slots, large_comparisons) = measured[1];
    assert!(
        large_comparisons * small_slots <= small_comparisons * large_slots * 2,
        "numeric slot comparison work did not scale linearly across dense templates: \
         {small_slots} slots -> {small_comparisons}, {large_slots} slots -> {large_comparisons}"
    );
}

#[test]
fn dense_numeric_invalid_transitions_avoid_quadratic_slot_scans() {
    const PAGES: usize = 48;
    for slots in [16usize, 96] {
        let occurrence_pages: Vec<usize> = (0..PAGES).collect();
        let values_per_occurrence: Vec<Vec<u64>> = (0..PAGES)
            .map(|page_index| {
                let mut values = vec![0u64; slots];
                values[slots / 2..].fill(page_index as u64);
                values
            })
            .collect();
        let owned =
            dense_numeric_pages_with_values(PAGES, &occurrence_pages, &values_per_occurrence);
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

        reset_numeric_slot_comparisons();
        let report = detect_page_furniture(
            &pages,
            FurnitureOptions::default()
                .with_header_lines(1)
                .with_footer_lines(0),
        );
        let comparisons = numeric_slot_comparisons();

        assert!(report.patterns().is_empty());
        assert!(report.lines().is_empty());
        assert!(
            comparisons >= PAGES - 1,
            "dense invalid transitions must exercise slot comparisons, got {comparisons}"
        );
        assert!(
            comparisons <= (PAGES - 1) * slots,
            "multiple changing high slots caused quadratic comparison work: {comparisons} \
             for {slots} slots over {PAGES} pages"
        );
    }
}

#[test]
fn options_out_of_domain_values_clamp_or_return_empty_report() {
    let owned = [
        "Running Header\nBody alpha\nPage 1\n".to_string(),
        String::new(),
        "Running Header\nBody bravo\nPage 2\n".to_string(),
        "Running Header\nBody charlie\nPage 3\n".to_string(),
    ];
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();

    // Huge header_lines/footer_lines clamp to 16 instead of over-allocating.
    let clamped_slots = detect_page_furniture(
        &pages,
        FurnitureOptions::default()
            .with_header_lines(usize::MAX)
            .with_footer_lines(usize::MAX),
    );
    assert_eq!(clamped_slots.page_count(), 4);
    assert_eq!(clamped_slots.non_empty_page_count(), 3);
    assert_eq!(clamped_slots.patterns().len(), 2);

    // min_pages below 2 clamps to 2: a 1-page document emits nothing, while a
    // 2-page document qualifies.
    let one_page = ["Running Header\nBody alpha\n"];
    let two_pages = [
        "Running Header\nBody alpha\n",
        "Running Header\nBody bravo\n",
    ];
    for low_min_pages in [0usize, 1] {
        let opts = FurnitureOptions::default().with_min_pages(low_min_pages);
        let single = detect_page_furniture(&one_page, opts);
        assert_eq!(single.page_count(), 1);
        assert_eq!(single.non_empty_page_count(), 1);
        assert!(single.patterns().is_empty());

        let pair = detect_page_furniture(&two_pages, opts);
        assert_eq!(pair.page_count(), 2);
        assert_eq!(pair.non_empty_page_count(), 2);
        assert_eq!(pair.patterns().len(), 1);
    }

    // Non-finite or out-of-range min_ratio returns an empty report with
    // accurate page counts.
    for bad_ratio in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -0.5, 1.5] {
        let report = detect_page_furniture(
            &pages,
            FurnitureOptions::default().with_min_ratio(bad_ratio),
        );
        assert_eq!(report.page_count(), 4);
        assert_eq!(report.non_empty_page_count(), 3);
        assert!(report.patterns().is_empty(), "ratio {bad_ratio:?}");
        assert!(report.lines().is_empty(), "ratio {bad_ratio:?}");
    }
}
