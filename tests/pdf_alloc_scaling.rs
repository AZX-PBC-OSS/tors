#![cfg(feature = "documents")]
//! Process-wide allocation pins for the public PDF entry points.
//!
//! The public PDF APIs dispatch their parser work onto a scoped worker thread
//! (`with_depth_headroom`). A thread-local counter would see none of that work,
//! so this test installs a test-only process-wide atomic `GlobalAlloc` wrapper
//! and serializes measurements through a `Mutex<()>`. Every pin first runs a
//! warmup call and asserts its exact observable output, then measures the same
//! call with tracking enabled.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use tors::pdf_impl::{
    ClassifyOptions, ImageBytes, ImageDecode, InvisibleTextPolicy, classify_pages, form_fields,
    page_images, page_layout_with_analysis, page_tables,
};

struct CountingAllocator;

#[expect(
    unsafe_code,
    reason = "test-only process-wide GlobalAlloc wrapper counts parser allocations across the scoped PDF worker thread"
)]
unsafe impl GlobalAlloc for CountingAllocator {
    #[expect(unsafe_code, reason = "GlobalAlloc::alloc contract is unsafe")]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_allocation(layout.size());
        unsafe { System.alloc(layout) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::alloc_zeroed contract is unsafe")]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_allocation(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::realloc contract is unsafe")]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_allocation(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    #[expect(unsafe_code, reason = "GlobalAlloc::dealloc contract is unsafe")]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: CountingAllocator = CountingAllocator;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ALLOCATED_BYTES: AtomicUsize = AtomicUsize::new(0);
static MEASURE_LOCK: Mutex<()> = Mutex::new(());

fn note_allocation(bytes: usize) {
    if TRACKING.load(Ordering::Acquire) {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        ALLOCATED_BYTES.fetch_add(bytes, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug)]
struct AllocStats {
    calls: usize,
    bytes: usize,
}

fn assert_within(stats: AllocStats, calls: usize, bytes: usize, context: &str) {
    assert!(
        stats.calls <= calls,
        "{context}: {} allocations exceeded the {calls}-call ceiling (measured {stats:?})",
        stats.calls
    );
    assert!(
        stats.bytes <= bytes,
        "{context}: {} allocated bytes exceeded the {bytes}-byte ceiling (measured {stats:?})",
        stats.bytes
    );
}

struct MeasurementGuard {
    _lock: MutexGuard<'static, ()>,
}

impl MeasurementGuard {
    fn finish(&mut self) -> AllocStats {
        TRACKING.store(false, Ordering::Release);
        AllocStats {
            calls: ALLOCATIONS.load(Ordering::Relaxed),
            bytes: ALLOCATED_BYTES.load(Ordering::Relaxed),
        }
    }
}

impl Drop for MeasurementGuard {
    fn drop(&mut self) {
        TRACKING.store(false, Ordering::Release);
    }
}

/// Run `run` twice under the measurement lock: fixtures are built and the
/// untracked first pass warms any lazy engine state (with its output checked)
/// while tracking is off; the second pass counts every allocation made by the
/// call, worker thread included. `check` runs with tracking already off, so
/// assertions never pollute the counters.
fn measure<F, R>(
    mut fixture: impl FnMut() -> F,
    mut run: impl FnMut(F) -> R,
    mut check: impl FnMut(&R),
) -> AllocStats {
    let lock = MEASURE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    {
        let warm = run(fixture());
        check(&warm);
    }
    let measured_input = fixture();
    ALLOCATIONS.store(0, Ordering::Relaxed);
    ALLOCATED_BYTES.store(0, Ordering::Relaxed);
    TRACKING.store(true, Ordering::Release);
    let mut guard = MeasurementGuard { _lock: lock };
    let measured = run(measured_input);
    let stats = guard.finish();
    check(&measured);
    drop(measured);
    stats
}

fn pdf_from_objects(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (number, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", number + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

fn stream(body: &[u8]) -> Vec<u8> {
    let mut out = format!("<< /Length {} >>\nstream\n", body.len()).into_bytes();
    out.extend_from_slice(body);
    out.extend_from_slice(b"\nendstream");
    out
}

fn pdf_pages(contents: &[String], mediabox: &str) -> Vec<u8> {
    let kids = (0..contents.len())
        .map(|index| format!("{} 0 R", 4 + index * 2))
        .collect::<Vec<_>>()
        .join(" ");
    let mut objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        format!(
            "<< /Type /Pages /Kids [{kids}] /Count {} >>",
            contents.len()
        )
        .into_bytes(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ];
    for content in contents {
        let content_id = objects.len() + 2;
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox {mediabox} \
                 /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            )
            .into_bytes(),
        );
        objects.push(stream(content.as_bytes()));
    }
    pdf_from_objects(&objects)
}

fn sparse_unruled_pdf() -> Vec<u8> {
    let content = (0..12)
        .map(|row| {
            format!(
                "BT /F1 10 Tf 50 {} Td (sparse line {row}) Tj ET",
                700 - 12 * row
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    pdf_pages(&[content], "[0 0 612 792]")
}

fn dense_unruled_pdf(rows: usize) -> Vec<u8> {
    let height = rows * 12 + 40;
    let content = (0..rows)
        .map(|row| {
            format!(
                "BT /F1 10 Tf 50 {} Td (quarterly engineering report line {row}) Tj ET",
                height - 20 - 12 * row
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    pdf_pages(&[content], &format!("[0 0 612 {height}]"))
}

fn ascii_hex_four_stage() -> Vec<u8> {
    let mut stage = b"04 05 06 07>".to_vec();
    for _ in 0..3 {
        let mut hex = Vec::with_capacity(stage.len() * 2 + 1);
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        for &byte in &stage {
            hex.push(DIGITS[usize::from(byte >> 4)]);
            hex.push(DIGITS[usize::from(byte & 0x0f)]);
        }
        hex.push(b'>');
        stage = hex;
    }
    stage
}

fn multi_filter_images_pdf(count: usize) -> Vec<u8> {
    let mut content = Vec::new();
    let mut xobjects = Vec::new();
    for index in 0..count {
        let x = 10 + (index % 40) * 15;
        let y = 700 - (index / 40) * 15;
        content.extend_from_slice(
            format!("q 10 0 0 10 {x} {y} cm /Im{} Do Q\n", index + 1).as_bytes(),
        );
        xobjects.push(format!("/Im{} {} 0 R", index + 1, 5 + index));
    }
    let data = ascii_hex_four_stage();
    let mut objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
             /Resources << /XObject << {} >> >> /Contents 4 0 R >>",
            xobjects.join(" ")
        )
        .into_bytes(),
        stream(&content),
    ];
    for _ in 0..count {
        objects.push(
            format!(
                "<< /Type /XObject /Subtype /Image /Width 2 /Height 2 \
                 /ColorSpace /DeviceGray /BitsPerComponent 8 \
                 /Filter [/ASCIIHexDecode /ASCIIHexDecode /ASCIIHexDecode /ASCIIHexDecode] \
                 /Length {} >>\nstream\n",
                data.len()
            )
            .into_bytes(),
        );
        let last = objects.len() - 1;
        objects[last].extend_from_slice(&data);
        objects[last].extend_from_slice(b"\nendstream");
    }
    pdf_from_objects(&objects)
}

fn form_hierarchy_pdf(groups: usize, subgroups: usize) -> Vec<u8> {
    let root_title = "r".repeat(128);
    let subgroup_count = groups * subgroups;
    let first_group = 17;
    let first_subgroup = first_group + groups;
    let first_leaf = first_subgroup + subgroup_count;
    let group_refs = (0..groups)
        .map(|index| format!("{} 0 R", first_group + index))
        .collect::<Vec<_>>()
        .join(" ");
    let mut objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        b"<< /Fields [5 0 R] >>".to_vec(),
        format!("<< /T 6 0 R /FT 7 0 R /Ff 8 0 R /Kids [{group_refs}] >>").into_bytes(),
        format!("({root_title})").into_bytes(),
        b"/Tx".to_vec(),
        b"0".to_vec(),
        b"/State007".to_vec(),
        b"<< /N 11 0 R >>".to_vec(),
        b"<< /Off null /State000 null /State001 null /State002 null /State003 null \
           /State004 null /State005 null /State006 null /State007 null >>"
            .to_vec(),
        b"10".to_vec(),
        b"20".to_vec(),
        b"110".to_vec(),
        b"40".to_vec(),
        b"(tip)".to_vec(),
    ];
    for group in 0..groups {
        let subgroups_for_group = (0..subgroups)
            .map(|sub| format!("{} 0 R", first_subgroup + group * subgroups + sub))
            .collect::<Vec<_>>()
            .join(" ");
        objects
            .push(format!("<< /T (group{group:03}) /Kids [{subgroups_for_group}] >>").into_bytes());
    }
    for sub in 0..subgroup_count {
        let leaf_id = first_leaf + sub;
        objects.push(format!("<< /T (sub{sub:03}) /Kids [{leaf_id} 0 R] >>").into_bytes());
    }
    for _ in 0..subgroup_count {
        objects.push(
            b"<< /TU 16 0 R /Rect [12 0 R 13 0 R 14 0 R 15 0 R] /P 3 0 R \
              /AS 9 0 R /AP 10 0 R >>"
                .to_vec(),
        );
    }
    pdf_from_objects(&objects)
}

fn dense_two_column_page(rows: usize) -> Vec<u8> {
    let height = rows * 12 + 40;
    let content = (0..rows)
        .map(|row| {
            let y = height - 20 - 12 * row;
            format!(
                "BT /F1 10 Tf 50 {y} Td (left column body line number one) Tj ET\n\
                 BT /F1 10 Tf 320 {y} Td (right column text line number one) Tj ET"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    pdf_pages(&[content], &format!("[0 0 612 {height}]"))
}

fn banner_and_prose_page(cycles: usize, prose_rows: usize) -> Vec<u8> {
    let total_rows = cycles * (1 + prose_rows);
    let height = total_rows * 12 + 40;
    let mut ops = Vec::new();
    for cycle in 0..cycles {
        let banner_y = height - 20 - (cycle * (1 + prose_rows)) * 12;
        ops.push(format!(
            "BT /F1 12 Tf 20 {banner_y} Td (Section {cycle:02}: Quarterly Transformer Reliability and Fleet Maintenance Review Summary) Tj ET"
        ));
        for row in 0..prose_rows {
            let y = banner_y - 12 * (row + 1);
            ops.push(format!(
                "BT /F1 10 Tf 50 {y} Td (quarterly engineering report) Tj ET"
            ));
        }
    }
    pdf_pages(&[ops.join("\n")], &format!("[0 0 612 {height}]"))
}

fn wrapped_table_page(records: usize) -> String {
    let mut ops = Vec::new();
    for record in 0..records {
        let y = 740 - record * 48;
        ops.push(format!(
            "BT /F1 10 Tf 50 {y} Td (HVAC Rooftop Unit Replacement {record}) Tj ET"
        ));
        ops.push(format!("BT /F1 10 Tf 340 {y} Td (12,500) Tj ET"));
        ops.push(format!("BT /F1 10 Tf 420 {y} Td ($450,000) Tj ET"));
        for line in 1..=3 {
            ops.push(format!(
                "BT /F1 10 Tf 50 {} Td (Controls Upgrade Phase {record} line {line}) Tj ET",
                y - 12 * line
            ));
        }
    }
    ops.join("\n")
}

#[test]
fn worker_visibility_self_check() {
    let check = |pages: &Vec<tors::pdf_impl::PageTablesData>| {
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].page_index, 0);
        assert!(pages[0].tables.is_empty());
    };
    let small_stats = measure(
        sparse_unruled_pdf,
        |pdf| page_tables(pdf, None, None, "pdf").expect("sparse tables"),
        check,
    );
    let large_stats = measure(
        || dense_unruled_pdf(200),
        |pdf| page_tables(pdf, None, None, "pdf").expect("dense tables"),
        check,
    );
    assert!(
        small_stats.calls > 100,
        "the public call must report substantial parser-worker allocations, got {small_stats:?}"
    );
    assert!(
        large_stats.calls > small_stats.calls * 2,
        "worker allocations must scale with input size: small={small_stats:?} large={large_stats:?}"
    );
    assert!(
        large_stats.bytes > small_stats.bytes * 2,
        "worker allocation bytes must scale with input size: small={small_stats:?} large={large_stats:?}"
    );
}

#[test]
fn tables_rotation_zero_unruled_pin() {
    for label in ["sparse", "dense"] {
        let stats = measure(
            || match label {
                "sparse" => sparse_unruled_pdf(),
                "dense" => dense_unruled_pdf(200),
                _ => unreachable!(),
            },
            |pdf| page_tables(pdf, None, None, "pdf").expect("tables"),
            |pages| {
                assert_eq!(pages.len(), 1, "{label}");
                assert_eq!(pages[0].page_index, 0, "{label}");
                assert_eq!(pages[0].format, "pdf", "{label}");
                let geometry = pages[0].geometry.expect("geometry");
                assert_eq!(geometry.rotation, 0, "{label}");
                assert!(pages[0].tables.is_empty(), "{label}");
                assert!(!pages[0].tables_refused, "{label}");
            },
        );
        // Calibrated against the live measurements: sparse 3029 calls /
        // 779032 bytes (reverting to an unconditional span parse measured
        // 3078 / 782962), dense 68328 / 15668124 (reverted 69129 /
        // 15775534).
        let (calls, bytes) = match label {
            "sparse" => (3_060, 781_500),
            "dense" => (68_700, 15_695_000),
            _ => unreachable!(),
        };
        assert_within(
            stats,
            calls,
            bytes,
            &format!("rotation-0 unruled {label} tables"),
        );
    }
}

#[test]
fn images_multi_filter_pixels_pin() {
    let count = 200;
    let stats = measure(
        || multi_filter_images_pdf(count),
        |pdf| page_images(pdf, None, None, "pdf", ImageDecode::Pixels, None).expect("images"),
        |pages| {
            assert_eq!(pages.len(), 1);
            let images = &pages[0].images;
            assert_eq!(images.len(), count);
            for (index, image) in images.iter().enumerate() {
                assert_eq!(image.paint_order as usize, index);
                assert_eq!(image.filters, vec!["ASCIIHexDecode"; 4]);
                assert_eq!((image.width_px, image.height_px), (2, 2));
                match &image.data {
                    ImageBytes::Raw {
                        pixels,
                        width_px,
                        height_px,
                        components,
                        bits_per_component,
                        pixel_format,
                        ..
                    } => {
                        assert_eq!(pixels, &[4, 5, 6, 7]);
                        assert_eq!((*width_px, *height_px), (2, 2));
                        assert_eq!((*components, *bits_per_component), (1, 8));
                        assert_eq!(*pixel_format, tors::pdf_impl::PixelFormat::Grayscale);
                    }
                    other => panic!("image {index} did not decode raw: {other:?}"),
                }
            }
        },
    );
    // Calibrated baseline: 66960 calls / 9613794 bytes. Reintroducing the
    // discarded `Vec<String>` filter-name collections per image adds 2000
    // calls / 60800 bytes (measured 68960 / 9674594).
    assert_within(
        stats,
        67_960,
        9_643_794,
        "multi-filter page_images pixels decode",
    );
}

#[test]
fn forms_hierarchy_pin() {
    let groups = 120;
    let subgroups = 2;
    let stats = measure(
        || form_hierarchy_pdf(groups, subgroups),
        |pdf| form_fields(pdf, None).expect("form fields"),
        |fields| {
            assert_eq!(fields.len(), groups * subgroups);
            assert_eq!(
                fields[0].name.as_deref(),
                Some(format!("{}.group000.sub000", "r".repeat(128)).as_str())
            );
            assert_eq!(
                fields[fields.len() - 1].name.as_deref(),
                Some(
                    format!(
                        "{}.group{:03}.sub{:03}",
                        "r".repeat(128),
                        groups - 1,
                        subgroups * groups - 1
                    )
                    .as_str()
                )
            );
            assert!(fields.iter().all(|field| {
                field.field_type == tors::pdf_impl::FormFieldType::Text
                    && field.value == tors::pdf_impl::FormFieldValue::None
                    && field.tooltip.as_deref() == Some("tip")
                    && field.flags == 0
                    && field.options.is_empty()
                    && field.widgets.len() == 1
                    && field.widgets[0].page_index == Some(0)
                    && field.widgets[0].bbox == Some((10.0, 20.0, 100.0, 20.0))
                    && field.widgets[0].appearance_state.as_deref() == Some("State007")
                    && field.widgets[0].on_state.as_deref() == Some("State007")
            }));
        },
    );
    // Calibrated baseline: 16554 calls / 2981649 bytes. Reverting terminal-only
    // reference resolution adds per-reference HashSet+Vec churn (measured
    // 19440 / 3091317); restoring per-child ancestor-name cloning adds a
    // transient full-name String per titled internal child (measured 16914 /
    // 3029889).
    assert_within(stats, 18_054, 3_001_649, "deep/wide form hierarchy");
}

#[test]
fn classify_dense_columns_pin() {
    let options = ClassifyOptions::new(InvisibleTextPolicy::UseExisting);
    let stats = measure(
        || dense_two_column_page(300),
        |pdf| classify_pages(pdf, None, None, options).expect("classify"),
        |classification| {
            assert_eq!(classification.page_count, 1);
            assert_eq!(classification.pages.len(), 1);
            let columns = classification.pages[0].columns.as_ref().expect("columns");
            assert_eq!(columns.column_count, 2);
            assert_eq!(columns.left_line_count, 300);
            assert_eq!(columns.right_line_count, 300);
        },
    );
    // Calibrated baseline: 260881 calls / 65475132 bytes. Building and
    // dropping the full visual-order permutation again measured 260890 /
    // 65491484.
    assert_within(
        stats,
        260_887,
        65_487_132,
        "dense multi-column classify_pages",
    );
}

#[test]
fn layout_banner_prose_pin() {
    let cycles = 60;
    let prose_rows = 5;
    let stats = measure(
        || banner_and_prose_page(cycles, prose_rows),
        |pdf| page_layout_with_analysis(pdf, None, None, "pdf").expect("layout"),
        |pages| {
            assert_eq!(pages.len(), 1);
            let page = &pages[0];
            let span_count = cycles * (1 + prose_rows);
            assert_eq!(page.layout.spans.len(), span_count);
            assert_eq!(
                page.layout.spans[0].text,
                "Section 00: Quarterly Transformer Reliability and Fleet Maintenance Review Summary"
            );
            assert_eq!(
                page.layout.spans[span_count - 1].text,
                "quarterly engineering report"
            );
            let columns = page.columns.as_ref().expect("columns");
            assert_eq!(columns.column_count, 1);
            assert_eq!(columns.gutter, None);
            assert_eq!(columns.left_line_count, span_count);
            let order = page.visual_order.as_ref().expect("visual order");
            assert_eq!(order, &(0..span_count).collect::<Vec<_>>());
        },
    );
    // Calibrated baseline: 131898 calls / 30844712 bytes. Reinstating the
    // redundant per-band verification passes measured 132259 / 30877352.
    assert_within(
        stats,
        132_098,
        30_864_712,
        "banner and single-column prose layout",
    );
}

#[test]
fn layout_wrapped_table_pin() {
    let pages = 6;
    let records = 14;
    let stats = measure(
        || {
            let contents = (0..pages)
                .map(|_| wrapped_table_page(records))
                .collect::<Vec<_>>();
            pdf_pages(&contents, "[0 0 612 792]")
        },
        |pdf| page_layout_with_analysis(pdf, None, None, "pdf").expect("layout"),
        |out| {
            assert_eq!(out.len(), pages);
            for page in out {
                let span_count = records * 6;
                assert_eq!(page.layout.spans.len(), span_count);
                let columns = page.columns.as_ref().expect("columns");
                assert_eq!(columns.column_count, 1);
                assert_eq!(columns.left_line_count, records * 4);
                let order = page.visual_order.as_ref().expect("visual order");
                let reading = order
                    .iter()
                    .map(|&index| page.layout.spans[index].text.as_str())
                    .collect::<Vec<_>>();
                let expected = (0..records)
                    .flat_map(|record| {
                        [
                            format!("HVAC Rooftop Unit Replacement {record}"),
                            format!("Controls Upgrade Phase {record} line 1"),
                            format!("Controls Upgrade Phase {record} line 2"),
                            format!("Controls Upgrade Phase {record} line 3"),
                            "12,500".to_string(),
                            "$450,000".to_string(),
                        ]
                    })
                    .collect::<Vec<_>>();
                assert_eq!(reading, expected);
            }
        },
    );
    // Calibrated baseline: 160073 calls / 29199071 bytes. Reinstating the
    // second cell-member clone in record emission measured 160325 / 29201087.
    assert_within(stats, 160_193, 29_200_271, "dense wrapped-table layout");
}
