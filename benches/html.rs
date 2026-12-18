//! Criterion benches for the HTML surfaces added with `documents`:
//! `html_links` (zero-DOM streaming link extraction) and
//! `html_extract(..., main_content=True/False)` over realistic and adversarial
//! HTML at 1 / 2 / 4 / 8 / 32 MiB.
//!
//! The workload recipes are local to this bench, following the
//! `benches/chunking.rs` pattern for bench-local corpora. They cover realistic
//! article pages with chrome and prose, deep/wide containers, flat omitted-end
//! HTML5 (`<p>`/`<li>`/`<tr>`/`<td>`), blockquote/list Markdown prefix
//! amplification near the preflight ceiling, metadata-heavy heads, and
//! late-`<base>` link-dense pages. `html_extract` renders `main_content=False`
//! and `main_content=True` separately so both the existing conversion lane and
//! the bounded article path show their scaling; adversarial shapes that cross a
//! preflight ceiling exercise the fail-closed zero-DOM refusal path at that
//! size.
//!
//! Run locally with `cargo bench --no-default-features --features
//! documents --bench html`; CI only compiles it (`cargo bench --no-run`,
//! under `--features documents --benches`). Sample size is 10 on every cell so
//! the 32 MiB adversarial cells stay practical; Criterion's CLI
//! `--measurement-time` and `--sample-size` remain available for shorter local
//! runs.

use std::borrow::Cow;
use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use tors::documents_impl::{
    ConvertOptions, HtmlExtractOptions, HtmlLinksOptions, html_extract_with_options_cow, html_links,
};

const SIZES: [usize; 5] = [
    1024 * 1024,
    2 * 1024 * 1024,
    4 * 1024 * 1024,
    8 * 1024 * 1024,
    32 * 1024 * 1024,
];

const WORKLOADS: [&str; 6] = [
    "realistic",
    "deep_wide_containers",
    "flat_omitted_end",
    "prefix_amplification",
    "metadata_heavy_heads",
    "late_base_link_dense",
];

fn wrap_with_unit(prefix: &str, unit: &str, suffix: &str, target: usize) -> String {
    let budget = target.saturating_sub(prefix.len() + suffix.len());
    let reps = (budget / unit.len()).max(1);
    let mut html = String::with_capacity(prefix.len() + reps * unit.len() + suffix.len());
    html.push_str(prefix);
    for _ in 0..reps {
        html.push_str(unit);
    }
    html.push_str(suffix);
    html
}

const PROSE_SENTENCE: &str = "The quarterly inspection found no structural \
    defects in the east span, and crews scheduled routine bearing service for \
    next month while readings stayed within tolerance across all sensors. ";

fn build_workload(workload: &str, target: usize) -> String {
    match workload {
        "realistic" => {
            let paragraph = PROSE_SENTENCE.repeat(5);
            let unit = format!(
                "<p>{paragraph}<a href=\"/reports/2026\">inspection report</a></p>\
                 <p>{paragraph}<a href=\"/maintenance\">service schedule</a></p>\
                 <ul><li>North tower: nominal</li><li>South tower: nominal</li></ul>"
            );
            wrap_with_unit(
                "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                 <title>Benchmark Article</title></head><body><header><nav>\
                 <a href=\"/home\">Home</a><a href=\"/news\">News</a>\
                 <a href=\"/subscribe\">Subscribe</a></nav></header><main><article>\
                 <h1>Benchmark Article</h1>",
                &unit,
                "</article></main><footer><p>Copyright 2026</p></footer></body></html>",
                target,
            )
        }
        "deep_wide_containers" => {
            let depth = 64;
            let prefix = format!(
                "<!DOCTYPE html><html><head><title>Containers</title></head>\
                 <body>{}",
                "<div class=\"layer\">".repeat(depth)
            );
            let suffix = format!("{}</body></html>", "</div>".repeat(depth));
            let prose = PROSE_SENTENCE.repeat(5);
            let unit = format!(
                "<div class=\"wide\"><span>cell</span><a href=\"/node\">node</a>\
                 <p>{prose}</p></div>"
            );
            wrap_with_unit(&prefix, &unit, &suffix, target)
        }
        "flat_omitted_end" => {
            let text = PROSE_SENTENCE.repeat(2);
            let unit = format!("<p>{text}<li>{text}<tr><td>{text}");
            wrap_with_unit(
                "<!DOCTYPE html><html><head><title>Flat</title></head><body>",
                &unit,
                "</body></html>",
                target,
            )
        }
        "prefix_amplification" => {
            let prefix = format!(
                "<!DOCTYPE html><html><head><title>Prefixes</title></head><body>{}{}",
                "<blockquote>".repeat(16),
                "<ul>".repeat(16)
            );
            let suffix = format!(
                "{}{}</body></html>",
                "</ul>".repeat(16),
                "</blockquote>".repeat(16)
            );
            let line = "prefix amplification text line\n";
            let unit = format!("<li>{}", line.repeat(256));
            wrap_with_unit(&prefix, &unit, &suffix, target)
        }
        "metadata_heavy_heads" => {
            let value = "metadata head value ".repeat(24);
            let unit = format!("<meta name=\"description\" content=\"{value}\">\n");
            wrap_with_unit(
                "<!DOCTYPE html><html><head><title>Metadata</title>",
                &unit,
                "</head><body><p>Body text.</p></body></html>",
                target,
            )
        }
        "late_base_link_dense" => wrap_with_unit(
            "<!DOCTYPE html><html><head><title>Link Dense</title></head><body><main>",
            "<a href=\"../section/entry-12345?ref=bench\" rel=\"nofollow\" \
             title=\"Entry\">Entry label text</a> ",
            "<base href=\"https://example.com/base/dir/\"></main></body></html>",
            target,
        ),
        other => panic!("unknown html bench workload {other:?}"),
    }
}

fn bench_html(c: &mut Criterion) {
    for workload in WORKLOADS {
        let mut group = c.benchmark_group(format!("html/{workload}"));
        group.sample_size(10);
        for size in SIZES {
            let html = build_workload(workload, size);
            let bytes = html.as_bytes();
            let label = format!("{}MiB", size / (1024 * 1024));
            group.throughput(Throughput::Bytes(bytes.len() as u64));
            group.bench_with_input(BenchmarkId::new("links", &label), bytes, |b, bytes| {
                b.iter(|| {
                    black_box(
                        html_links(black_box(bytes), &HtmlLinksOptions::default())
                            .expect("no explicit max_bytes is set"),
                    )
                });
            });
            for (name, main_content) in [("extract_default", false), ("extract_main_content", true)]
            {
                group.bench_with_input(BenchmarkId::new(name, &label), bytes, |b, bytes| {
                    b.iter(|| {
                        let result = html_extract_with_options_cow(
                            Cow::Borrowed(black_box(bytes)),
                            None,
                            HtmlExtractOptions::new(ConvertOptions::default(), main_content),
                        );
                        if !main_content
                            || matches!(
                                workload,
                                "realistic" | "deep_wide_containers" | "flat_omitted_end"
                            )
                        {
                            black_box(result.unwrap_or_else(|err| {
                                panic!("{workload} {label} {name} extraction failed: {err}")
                            }));
                        } else {
                            // These adversarial cells deliberately span both
                            // accepted extraction and preflight refusal paths.
                            drop(black_box(result));
                        }
                    });
                });
            }
        }
        group.finish();
    }
}

criterion_group!(benches, bench_html);
criterion_main!(benches);
