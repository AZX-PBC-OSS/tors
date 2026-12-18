//! Criterion benches for cross-page running furniture detection and exact
//! stripping (`documents_impl::detect_page_furniture` and `strip`).
//!
//! Two deterministic corpus shapes:
//!
//! - `realistic`: a running exact header and a progressing numeric footer on
//!   every page, with unique body lines between them, measured at 16, 64, 256,
//!   1,024, and 4,096 pages. Every page contributes candidates at both edges,
//!   so both discovery and edge peeling do real work at every size, and
//!   stripping allocates a cleaned page for every page in the document.
//! - `all_unique`: every body line on every page is unique and no furniture
//!   repeats, the worst case for cluster discovery and the no-match strip
//!   path.
//!
//! Each detection cell is the whole core call (candidate extraction, two-track
//! normalisation, clustering, evidence evaluation, edge peeling, and report
//! assembly). Each strip cell validates and removes the selected matched lines
//! from a prebuilt report and returns the cleaned pages.
//!
//! Run locally with `cargo bench --no-default-features --features documents
//! --bench page_furniture`. CI only compiles it (`cargo bench --no-run` with
//! `--features documents --benches`). Sample sizes are criterion's defaults.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use tors::documents_impl::{
    FurnitureBand, FurnitureOptions, FurnitureStripBand, detect_page_furniture, strip,
};

const PAGE_COUNTS: [usize; 5] = [16, 64, 256, 1024, 4096];
const ALL_UNIQUE_PAGE_COUNT: usize = 256;

fn alphabetic_token(mut value: usize) -> String {
    let mut token = String::new();
    for _ in 0..4 {
        token.insert(0, char::from(b'a' + (value % 26) as u8));
        value /= 26;
    }
    token
}

fn realistic_document(page_count: usize) -> Vec<String> {
    (0..page_count)
        .map(|page_index| {
            let mut page = String::new();
            page.push_str("ACME Corporation Annual Report\n");
            for line_index in 0..8 {
                let token = alphabetic_token(page_index * 8 + line_index);
                page.push_str(&format!(
                    "Section {token} reviews operations item {token} for the quarter.\n"
                ));
            }
            page.push_str(&format!("Page {}\n", page_index + 1));
            page
        })
        .collect()
}

/// Unique alphabetic tokens keep lines distinct on both normalisation tracks,
/// while per-line numeric identifiers also exercise numeric cluster discovery.
fn all_unique_document(page_count: usize) -> Vec<String> {
    (0..page_count)
        .map(|page_index| {
            let mut page = String::new();
            for line_index in 0..12 {
                let entry = page_index * 12 + line_index;
                let token = alphabetic_token(entry);
                page.push_str(&format!(
                    "Unique paragraph {token} entry {entry} has no repeated wording anywhere.\n"
                ));
            }
            page
        })
        .collect()
}

fn total_bytes(owned: &[String]) -> u64 {
    owned.iter().map(|page| page.len() as u64).sum()
}

fn bench_detect(c: &mut Criterion) {
    let mut group = c.benchmark_group("page_furniture_detect");
    for page_count in PAGE_COUNTS {
        let owned = realistic_document(page_count);
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        group.throughput(Throughput::Bytes(total_bytes(&owned)));
        group.bench_function(BenchmarkId::new("realistic", page_count), |bench| {
            bench.iter(|| detect_page_furniture(black_box(&pages), FurnitureOptions::default()));
        });
    }

    let owned = all_unique_document(ALL_UNIQUE_PAGE_COUNT);
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    group.throughput(Throughput::Bytes(total_bytes(&owned)));
    group.bench_function(
        BenchmarkId::new("all_unique", ALL_UNIQUE_PAGE_COUNT),
        |bench| {
            bench.iter(|| detect_page_furniture(black_box(&pages), FurnitureOptions::default()));
        },
    );
    group.finish();
}

fn bench_strip(c: &mut Criterion) {
    let mut group = c.benchmark_group("page_furniture_strip");
    for page_count in PAGE_COUNTS {
        let owned = realistic_document(page_count);
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        let report = detect_page_furniture(&pages, FurnitureOptions::default());
        assert_eq!(
            report.patterns().len(),
            2,
            "the realistic corpus must produce exactly its header and footer patterns"
        );
        assert!(
            report
                .patterns()
                .iter()
                .any(|pattern| pattern.band == FurnitureBand::Header),
            "the realistic corpus lost its header workload"
        );
        assert!(
            report
                .patterns()
                .iter()
                .any(|pattern| pattern.band == FurnitureBand::Footer),
            "the realistic corpus lost its footer workload"
        );
        assert_eq!(
            report.lines().len(),
            page_count * 2,
            "the realistic corpus must strip one header and one footer from every page"
        );
        group.throughput(Throughput::Bytes(total_bytes(&owned)));
        group.bench_function(BenchmarkId::new("realistic", page_count), |bench| {
            bench.iter(|| {
                strip(
                    black_box(&report),
                    black_box(&pages),
                    FurnitureStripBand::Both,
                )
                .expect("strip on the detected pages cannot fail")
            });
        });
    }

    let owned = all_unique_document(ALL_UNIQUE_PAGE_COUNT);
    let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
    let report = detect_page_furniture(&pages, FurnitureOptions::default());
    assert!(
        report.lines().is_empty(),
        "the all-unique corpus must not produce matched furniture lines"
    );
    group.throughput(Throughput::Bytes(total_bytes(&owned)));
    group.bench_function(
        BenchmarkId::new("all_unique", ALL_UNIQUE_PAGE_COUNT),
        |bench| {
            bench.iter(|| {
                strip(
                    black_box(&report),
                    black_box(&pages),
                    FurnitureStripBand::Both,
                )
                .expect("strip on the detected pages cannot fail")
            });
        },
    );
    group.finish();
}

criterion_group!(benches, bench_detect, bench_strip);
criterion_main!(benches);
