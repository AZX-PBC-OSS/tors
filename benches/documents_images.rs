//! Criterion benches for `document_images` over the OOXML and HTML lanes.
//!
//! The deterministic workload fixtures live in [`fixtures`]:
//!
//! - OOXML: DOCX scaling over 10 / 50 / 200 placements (`include_bytes=true`
//!   and `false`, repeated logo vs unique media), a large PPTX with a 52 MiB
//!   skipped stored `.mp4` plus 10 PNGs measured through the seekable reader,
//!   a large-row XLSX with 2 drawings whose worksheet row XML is never opened,
//!   and EOCD/ancillary-part layout cases (60 KiB EOCD comment and hundreds of
//!   unreferenced header/footer parts).
//! - HTML: external-URL-heavy and malformed-heavy streaming scans at 1 / 2 / 4
//!   / 8 / 32 MiB, many tiny unique images, a single default-cap-sized image,
//!   base64 vs percent-encoded SVG, deep nesting, and early `max_images`.
//!
//! Each workload is validated before measurement (format, expected placement
//! count, and opt-in metadata) so a fixture that silently becomes an error
//! path is never timed. Run locally with:
//! `cargo bench --no-default-features --features documents --bench
//! documents_images`; CI only compiles it (`cargo bench --no-run`). Sample
//! size is 10 per cell so the 32 MiB cells stay practical.

#[path = "documents_images/fixtures.rs"]
mod fixtures;

use std::hint::black_box;
use std::io::Cursor;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use tors::documents_impl::{
    DocumentImagesOptions, DocumentImagesResult, document_images, document_images_reader,
};

use fixtures::{
    HTML_SIZES, IMAGE_COUNTS, MANY_TINY_MAX_IMAGES, MIB, SINGLE_IMAGE_PAYLOAD_BYTES,
    build_ancillary_docx, build_deep_nesting, build_docx, build_eocd_comment_docx,
    build_external_url_heavy, build_large_row_xlsx, build_large_video_pptx, build_malformed_heavy,
    build_many_tiny, build_repeated_tiny, build_single_cap_sized, build_svg_encoded,
    svg_payload_len,
};

fn extract_checked(
    bytes: &[u8],
    format: &str,
    options: &DocumentImagesOptions,
) -> DocumentImagesResult {
    let result = document_images(bytes, None, Some(format), options)
        .unwrap_or_else(|err| panic!("{format} bench workload failed: {err}"));
    for (index, image) in result.images.iter().enumerate() {
        assert_eq!(image.index, index, "{format} bench placement index drifted");
    }
    result
}

fn bench_ooxml_docx_scale(c: &mut Criterion) {
    let mut group = c.benchmark_group("documents_images/ooxml_docx_scale");
    group.sample_size(10);
    for count in IMAGE_COUNTS {
        for repeated in [false, true] {
            let shape = if repeated { "repeated" } else { "unique" };
            let docx = build_docx(count, repeated, &[], &[], &[]);
            for include_bytes in [true, false] {
                let mode = if include_bytes {
                    "with_bytes"
                } else {
                    "metadata"
                };
                let options = DocumentImagesOptions::default().with_include_bytes(include_bytes);
                let result = extract_checked(&docx, "docx", &options);
                assert_eq!(
                    result.images.len(),
                    count,
                    "docx {shape} {count} {mode} lost placements"
                );
                assert_eq!(result.format, "docx");
                group.throughput(Throughput::Bytes(docx.len() as u64));
                let id = BenchmarkId::new(format!("{shape}/{count}"), mode);
                group.bench_function(id, |bench| {
                    bench.iter(|| {
                        black_box(
                            document_images(black_box(&docx), None, Some("docx"), &options)
                                .expect("validated DOCX workload must succeed"),
                        )
                    });
                });
            }
        }
    }
    group.finish();
}

fn bench_ooxml_special_cases(c: &mut Criterion) {
    let mut group = c.benchmark_group("documents_images/ooxml_special");
    group.sample_size(10);

    // Large PPTX with a 52 MiB skipped stored video plus 10 PNGs, driven
    // through the seekable reader so O(selected parts) scaling is visible.
    let deck = build_large_video_pptx();
    let options = DocumentImagesOptions::default();
    {
        let mut reader = Cursor::new(deck.as_slice());
        let result =
            document_images_reader(&mut reader, deck.len() as u64, None, Some("pptx"), &options)
                .expect("validated large-video PPTX must succeed");
        assert_eq!(result.format, "pptx");
        assert_eq!(result.images.len(), 10);
    }
    group.throughput(Throughput::Bytes(deck.len() as u64));
    group.bench_function("pptx_large_skipped_video", |bench| {
        bench.iter(|| {
            let mut reader = Cursor::new(black_box(deck.as_slice()));
            black_box(
                document_images_reader(
                    &mut reader,
                    deck.len() as u64,
                    None,
                    Some("pptx"),
                    &options,
                )
                .expect("validated large-video PPTX must succeed"),
            )
        });
    });

    // Large-row XLSX whose worksheet row XML is never opened or parsed.
    let book = build_large_row_xlsx();
    let result = extract_checked(&book, "xlsx", &options);
    assert_eq!(result.format, "xlsx");
    assert_eq!(result.images.len(), 2);
    assert_eq!(result.images[0].location.as_deref(), Some("A1"));
    assert_eq!(result.images[1].location.as_deref(), Some("B2"));
    group.throughput(Throughput::Bytes(book.len() as u64));
    group.bench_function("xlsx_large_rows_two_drawings", |bench| {
        bench.iter(|| {
            black_box(
                document_images(black_box(&book), None, Some("xlsx"), &options)
                    .expect("validated large-row XLSX must succeed"),
            )
        });
    });

    // EOCD trailing comment case.
    let commented_docx = build_eocd_comment_docx();
    let result = extract_checked(&commented_docx, "docx", &options);
    assert_eq!(result.images.len(), 10);
    group.throughput(Throughput::Bytes(commented_docx.len() as u64));
    group.bench_function("docx_eocd_comment", |bench| {
        bench.iter(|| {
            black_box(
                document_images(black_box(&commented_docx), None, Some("docx"), &options)
                    .expect("validated commented DOCX must succeed"),
            )
        });
    });

    // Ancillary headers/footers and unreferenced parts: none are opened.
    let ancillary_docx = build_ancillary_docx();
    let result = extract_checked(&ancillary_docx, "docx", &options);
    assert_eq!(result.images.len(), 10);
    group.throughput(Throughput::Bytes(ancillary_docx.len() as u64));
    group.bench_function("docx_ancillary_parts", |bench| {
        bench.iter(|| {
            black_box(
                document_images(black_box(&ancillary_docx), None, Some("docx"), &options)
                    .expect("validated ancillary-parts DOCX must succeed"),
            )
        });
    });

    group.finish();
}

fn bench_html_scan_scaling(c: &mut Criterion) {
    for (workload, build) in [
        (
            "html_external_url_heavy",
            build_external_url_heavy as fn(usize) -> (Vec<u8>, usize),
        ),
        ("html_malformed_heavy", build_malformed_heavy),
    ] {
        let mut group = c.benchmark_group(format!("documents_images/{workload}"));
        group.sample_size(10);
        let options = DocumentImagesOptions::default();
        for size in HTML_SIZES {
            let (html, expected_images) = build(size);
            let result = extract_checked(&html, "html", &options);
            assert_eq!(
                result.images.len(),
                expected_images,
                "{workload} at {size} bytes lost its trailing valid image"
            );
            let label = format!("{}MiB", size / MIB);
            group.throughput(Throughput::Bytes(html.len() as u64));
            group.bench_with_input(
                BenchmarkId::new("default_caps", &label),
                html.as_slice(),
                |bench, bytes| {
                    bench.iter(|| {
                        black_box(
                            document_images(black_box(bytes), None, Some("html"), &options)
                                .expect("validated HTML workload must succeed"),
                        )
                    });
                },
            );
        }
        group.finish();
    }
}

fn bench_html_shapes(c: &mut Criterion) {
    let mut group = c.benchmark_group("documents_images/html_shapes");
    group.sample_size(10);

    // Many tiny unique images.
    let many_options = DocumentImagesOptions::default().with_max_images(MANY_TINY_MAX_IMAGES);
    for size in [MIB, 2 * MIB] {
        let (html, expected_images) = build_many_tiny(size);
        let result = extract_checked(&html, "html", &many_options);
        assert_eq!(
            result.images.len(),
            expected_images,
            "many-tiny workload placement count drifted"
        );
        let label = format!("{}MiB", size / MIB);
        group.throughput(Throughput::Bytes(html.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("many_tiny", &label),
            html.as_slice(),
            |bench, bytes| {
                bench.iter(|| {
                    black_box(
                        document_images(black_box(bytes), None, Some("html"), &many_options)
                            .expect("validated many-tiny workload must succeed"),
                    )
                });
            },
        );
    }

    // Single image at the default per-image cap (16 MiB decoded).
    let (single_html, expected_images) = build_single_cap_sized();
    let default_options = DocumentImagesOptions::default();
    let result = extract_checked(&single_html, "html", &default_options);
    assert_eq!(result.images.len(), expected_images);
    assert_eq!(result.images[0].size_bytes, SINGLE_IMAGE_PAYLOAD_BYTES);
    assert_eq!(result.images[0].format, Some("png"));
    group.throughput(Throughput::Bytes(single_html.len() as u64));
    group.bench_function("single_cap_sized", |bench| {
        bench.iter(|| {
            black_box(
                document_images(
                    black_box(&single_html),
                    None,
                    Some("html"),
                    &default_options,
                )
                .expect("validated cap-sized image must succeed"),
            )
        });
    });

    // Base64 vs percent-encoded SVG of the same payload.
    for (label, percent) in [("base64", false), ("percent", true)] {
        let (html, expected_images) = build_svg_encoded(percent);
        let result = extract_checked(&html, "html", &default_options);
        assert_eq!(result.images.len(), expected_images);
        assert_eq!(result.images[0].media_type, "image/svg+xml");
        assert_eq!(result.images[0].format, Some("svg"));
        assert_eq!(result.images[0].size_bytes, svg_payload_len());
        group.throughput(Throughput::Bytes(html.len() as u64));
        group.bench_function(BenchmarkId::new("svg_encoded", label), |bench| {
            bench.iter(|| {
                black_box(
                    document_images(black_box(&html), None, Some("html"), &default_options)
                        .expect("validated SVG workload must succeed"),
                )
            });
        });
    }

    // Deep nesting.
    let (deep_html, expected_images) = build_deep_nesting(MIB);
    let result = extract_checked(&deep_html, "html", &default_options);
    assert_eq!(result.images.len(), expected_images);
    group.throughput(Throughput::Bytes(deep_html.len() as u64));
    group.bench_function("deep_nesting", |bench| {
        bench.iter(|| {
            black_box(
                document_images(black_box(&deep_html), None, Some("html"), &default_options)
                    .expect("validated deep-nesting workload must succeed"),
            )
        });
    });

    // Early max_images stop over a 32 MiB many-image page.
    let (early_html, expected_images) = build_repeated_tiny(32 * MIB);
    let early_options = DocumentImagesOptions::default().with_max_images(1);
    let result = extract_checked(&early_html, "html", &early_options);
    assert_eq!(result.images.len(), expected_images);
    assert!(
        result.entries_truncated,
        "early max_images must flag truncation"
    );
    group.throughput(Throughput::Bytes(early_html.len() as u64));
    group.bench_function("early_max_images", |bench| {
        bench.iter(|| {
            black_box(
                document_images(black_box(&early_html), None, Some("html"), &early_options)
                    .expect("validated early-max-images workload must succeed"),
            )
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_ooxml_docx_scale,
    bench_ooxml_special_cases,
    bench_html_scan_scaling,
    bench_html_shapes
);
criterion_main!(benches);
