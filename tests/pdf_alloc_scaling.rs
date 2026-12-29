#![cfg(feature = "documents")]
//! Process-wide allocation pins for the public PDF entry points.
//!
//! The public PDF APIs dispatch their parser work onto a scoped worker thread
//! (`with_depth_headroom`), so a thread-local counter would see none of that
//! work; this test installs a test-only process-wide atomic `GlobalAlloc`
//! wrapper instead. Each test runs its measurement in a dedicated single-test
//! child process, so peer tests and the libtest harness cannot allocate inside
//! a measured window. Every pin first runs a warmup call and asserts its exact
//! observable output, then compares allocation deltas between paired public
//! calls on the same target instead of relying on absolute counts calibrated
//! on one host or toolchain.

use std::alloc::{GlobalAlloc, Layout, System};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tors::pdf_impl::{
    ClassifyOptions, ImageBytes, ImageDataError, ImageDecode, InvisibleTextPolicy, classify_pages,
    form_fields, page_images, page_layout, page_layout_with_analysis, page_tables,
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

const CHILD_ENV: &str = "TORS_PDF_ALLOC_SCALING_CHILD";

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

#[derive(Clone, Copy, Debug)]
struct AllocDelta {
    calls: i64,
    bytes: i64,
}

impl AllocStats {
    fn minus(self, base: AllocStats) -> AllocDelta {
        AllocDelta {
            calls: self.calls as i64 - base.calls as i64,
            bytes: self.bytes as i64 - base.bytes as i64,
        }
    }
}

fn assert_delta_within(delta: AllocDelta, calls: usize, bytes: usize, context: &str) {
    assert!(
        delta.calls <= calls as i64,
        "{context}: {} extra allocation calls exceed the {calls}-call ceiling ({delta:?})",
        delta.calls
    );
    assert!(
        delta.bytes <= bytes as i64,
        "{context}: {} extra allocated bytes exceed the {bytes}-byte ceiling ({delta:?})",
        delta.bytes
    );
}

fn assert_delta_at_least(delta: AllocDelta, calls: usize, bytes: usize, context: &str) {
    assert!(
        delta.calls >= calls as i64,
        "{context}: {} fewer allocation calls than the required {calls} ({delta:?})",
        delta.calls
    );
    assert!(
        delta.bytes >= bytes as i64,
        "{context}: {} fewer allocated bytes than the required {bytes} ({delta:?})",
        delta.bytes
    );
}

struct MeasurementGuard;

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

/// Run `run` twice: fixtures are built and the untracked first pass warms any
/// lazy engine state (with its output checked) while tracking is off; the
/// second pass counts every allocation made by the call, worker thread
/// included. `check` runs with tracking already off, so assertions never
/// pollute the counters.
fn measure<F, R>(
    mut fixture: impl FnMut() -> F,
    mut run: impl FnMut(F) -> R,
    mut check: impl FnMut(&R),
) -> AllocStats {
    {
        let warm = run(fixture());
        check(&warm);
    }
    let measured_input = fixture();
    ALLOCATIONS.store(0, Ordering::Relaxed);
    ALLOCATED_BYTES.store(0, Ordering::Relaxed);
    TRACKING.store(true, Ordering::Release);
    let mut guard = MeasurementGuard;
    let measured = run(measured_input);
    let stats = guard.finish();
    check(&measured);
    drop(measured);
    stats
}

/// Run one pin inside a dedicated single-test process. The allocator counter
/// is process-wide and the PDF entry points run on a scoped worker thread, so
/// only single-test process isolation keeps libtest and peer tests out of the
/// measured window under plain `cargo test`.
fn isolated(test_name: &str, body: impl FnOnce()) {
    if let Ok(child_test) = std::env::var(CHILD_ENV) {
        assert_eq!(
            child_test, test_name,
            "nested isolated allocation test {child_test} inside {test_name}"
        );
        body();
        return;
    }
    let exe = std::env::current_exe().expect("resolve the test executable");
    let output = Command::new(exe)
        .args(["--exact", test_name, "--test-threads=1"])
        .env(CHILD_ENV, test_name)
        .output()
        .expect("run the isolated allocation test process");
    assert!(
        output.status.success(),
        "isolated allocation test {test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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

fn pdf_pages_rotated(contents: &[String], mediabox: &str, rotation: Option<i32>) -> Vec<u8> {
    let kids = (0..contents.len())
        .map(|index| format!("{} 0 R", 4 + index * 2))
        .collect::<Vec<_>>()
        .join(" ");
    let rotate = rotation
        .map(|degrees| format!(" /Rotate {degrees}"))
        .unwrap_or_default();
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
                "<< /Type /Page /Parent 2 0 R /MediaBox {mediabox}{rotate} \
                 /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            )
            .into_bytes(),
        );
        objects.push(stream(content.as_bytes()));
    }
    pdf_from_objects(&objects)
}

fn pdf_pages(contents: &[String], mediabox: &str) -> Vec<u8> {
    pdf_pages_rotated(contents, mediabox, None)
}

fn sparse_unruled_pdf(rotation: Option<i32>) -> Vec<u8> {
    let content = (0..12)
        .map(|row| {
            format!(
                "BT /F1 10 Tf 50 {} Td (sparse line {row}) Tj ET",
                700 - 12 * row
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    pdf_pages_rotated(&[content], "[0 0 612 792]", rotation)
}

fn dense_unruled_pdf(rows: usize, rotation: Option<i32>) -> Vec<u8> {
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
    pdf_pages_rotated(&[content], &format!("[0 0 612 {height}]"), rotation)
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

fn filtered_images_pdf(count: usize, filters: &[&str], data: &[u8]) -> Vec<u8> {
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
    let chain = filters
        .iter()
        .map(|name| format!("/{name}"))
        .collect::<Vec<_>>()
        .join(" ");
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
                 /Filter [{chain}] /Length {} >>\nstream\n",
                data.len()
            )
            .into_bytes(),
        );
        let last = objects.len() - 1;
        objects[last].extend_from_slice(data);
        objects[last].extend_from_slice(b"\nendstream");
    }
    pdf_from_objects(&objects)
}

fn multi_filter_images_pdf(count: usize) -> Vec<u8> {
    let data = ascii_hex_four_stage();
    filtered_images_pdf(count, &["ASCIIHexDecode"; 4], &data)
}

fn form_widget_rich_pdf(groups: usize, subgroups: usize, widgets: usize, ap_null: bool) -> Vec<u8> {
    let root_title = "r".repeat(128);
    let sub_count = groups * subgroups;
    let first_group = 17;
    let first_sub = first_group + groups;
    let first_leaf = first_sub + sub_count;
    let first_widget = first_leaf + sub_count;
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
        let subgroup_refs = (0..subgroups)
            .map(|sub| format!("{} 0 R", first_sub + group * subgroups + sub))
            .collect::<Vec<_>>()
            .join(" ");
        objects.push(format!("<< /T (group{group:03}) /Kids [{subgroup_refs}] >>").into_bytes());
    }
    for sub in 0..sub_count {
        objects
            .push(format!("<< /T (sub{sub:03}) /Kids [{} 0 R] >>", first_leaf + sub).into_bytes());
    }
    for leaf in 0..sub_count {
        let widget_refs = (0..widgets)
            .map(|widget| format!("{} 0 R", first_widget + leaf * widgets + widget))
            .collect::<Vec<_>>()
            .join(" ");
        objects.push(
            format!("<< /FT 7 0 R /Ff 8 0 R /TU 16 0 R /Kids [{widget_refs}] >>").into_bytes(),
        );
    }
    let ap = if ap_null {
        "/AP null".to_string()
    } else {
        "/AP 10 0 R".to_string()
    };
    for _ in 0..sub_count * widgets {
        objects.push(
            format!("<< /Rect [12 0 R 13 0 R 14 0 R 15 0 R] /P 3 0 R /AS 9 0 R {ap} >>")
                .into_bytes(),
        );
    }
    pdf_from_objects(&objects)
}

fn form_untitled_chain_pdf(groups: usize, depth: usize, root_len: usize, titled: bool) -> Vec<u8> {
    let root_title = "r".repeat(root_len);
    let first_group = 17;
    let first_sub = first_group + groups;
    let first_leaf = first_sub + groups * depth;
    let first_widget = first_leaf + groups;
    let group_refs = (0..groups)
        .map(|index| format!("{} 0 R", first_group + index))
        .collect::<Vec<_>>()
        .join(" ");
    let root_title_entry = if titled { "/T 6 0 R" } else { "" };
    let mut objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        b"<< /Fields [5 0 R] >>".to_vec(),
        format!("<< {root_title_entry} /FT 7 0 R /Ff 8 0 R /Kids [{group_refs}] >>").into_bytes(),
        if titled {
            format!("({root_title})").into_bytes()
        } else {
            b"()".to_vec()
        },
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
        let sub = first_sub + group * depth;
        objects.push(format!("<< /Kids [{sub} 0 R] >>").into_bytes());
    }
    for group in 0..groups {
        for level in 0..depth {
            let next = if level + 1 < depth {
                first_sub + group * depth + level + 1
            } else {
                first_leaf + group
            };
            objects.push(format!("<< /Kids [{next} 0 R] >>").into_bytes());
        }
    }
    for group in 0..groups {
        objects.push(
            format!(
                "<< /FT 7 0 R /Ff 8 0 R /TU 16 0 R /Kids [{} 0 R] >>",
                first_widget + group
            )
            .into_bytes(),
        );
    }
    for _ in 0..groups {
        objects.push(
            b"<< /Rect [12 0 R 13 0 R 14 0 R 15 0 R] /P 3 0 R /AS 9 0 R /AP 10 0 R >>".to_vec(),
        );
    }
    pdf_from_objects(&objects)
}

fn dense_two_column_page(rows: usize, rotation: Option<i32>) -> Vec<u8> {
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
    pdf_pages_rotated(&[content], &format!("[0 0 612 {height}]"), rotation)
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

fn check_unruled_tables(pages: &[tors::pdf_impl::PageTablesData], label: &str, rotation: i32) {
    assert_eq!(pages.len(), 1, "{label}");
    assert_eq!(pages[0].page_index, 0, "{label}");
    assert_eq!(pages[0].format, "pdf", "{label}");
    let geometry = pages[0].geometry.expect("geometry");
    assert_eq!(geometry.rotation, rotation, "{label}");
    assert!(pages[0].tables.is_empty(), "{label}");
    assert!(!pages[0].tables_refused, "{label}");
}

#[test]
fn worker_visibility_self_check() {
    isolated("worker_visibility_self_check", || {
        let check = |pages: &Vec<tors::pdf_impl::PageTablesData>| {
            assert_eq!(pages.len(), 1);
            assert_eq!(pages[0].page_index, 0);
            assert!(pages[0].tables.is_empty());
        };
        let small_stats = measure(
            || sparse_unruled_pdf(None),
            |pdf| page_tables(pdf, None, None, "pdf").expect("sparse tables"),
            check,
        );
        let large_stats = measure(
            || dense_unruled_pdf(200, None),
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
    });
}

#[test]
fn tables_rotation_zero_unruled_pin() {
    isolated("tables_rotation_zero_unruled_pin", || {
        for label in ["sparse", "dense"] {
            let build = |rotation: i32| match label {
                "sparse" => sparse_unruled_pdf(Some(rotation)),
                "dense" => dense_unruled_pdf(200, Some(rotation)),
                _ => unreachable!(),
            };
            let rot0 = measure(
                || build(0),
                |pdf| page_tables(pdf, None, None, "pdf").expect("tables"),
                |pages| check_unruled_tables(pages, label, 0),
            );
            let rot90 = measure(
                || build(90),
                |pdf| page_tables(pdf, None, None, "pdf").expect("tables"),
                |pages| check_unruled_tables(pages, label, 90),
            );
            // Rotation 90 runs the gate's span-mappedness check and pays the
            // span parse that rotation 0 skips. The measured gap covers that
            // parse (sparse 49 calls / 3933 bytes, dense 801 / 107413);
            // parsing spans at rotation 0 collapses the gap to the rotation
            // mapping difference alone.
            let (calls, bytes) = match label {
                "sparse" => (20, 1_500),
                "dense" => (400, 50_000),
                _ => unreachable!(),
            };
            assert_delta_at_least(
                rot90.minus(rot0),
                calls,
                bytes,
                &format!("rotation-0 unruled {label} tables skip span parsing"),
            );
        }
    });
}

#[test]
fn images_multi_filter_pixels_pin() {
    isolated("images_multi_filter_pixels_pin", || {
        let count = 200;
        let valid_pdf = || multi_filter_images_pdf(count);
        let check_not_requested = |pages: &Vec<tors::pdf_impl::PageImagesData>| {
            assert_eq!(pages.len(), 1);
            let images = &pages[0].images;
            assert_eq!(images.len(), count);
            for (index, image) in images.iter().enumerate() {
                assert_eq!(image.paint_order as usize, index);
                assert_eq!(image.filters, vec!["ASCIIHexDecode"; 4]);
                assert_eq!((image.width_px, image.height_px), (2, 2));
                assert!(matches!(image.data, ImageBytes::NotRequested));
            }
        };
        let none = measure(
            valid_pdf,
            |pdf| page_images(pdf, None, None, "pdf", ImageDecode::None, None).expect("images"),
            check_not_requested,
        );
        let container = measure(
            valid_pdf,
            |pdf| {
                page_images(pdf, None, None, "pdf", ImageDecode::Container, None).expect("images")
            },
            check_not_requested,
        );
        // Container selects nothing on this chain and returns before the
        // decode; the optimized path allocates nothing extra there. Re-adding
        // the discarded filter-name collection adds 5 calls / 152 bytes per
        // image (1000 calls / 30400 bytes total).
        assert_delta_within(
            container.minus(none),
            8,
            512,
            "multi-filter container selection skips internal name collection",
        );

        let pixels = measure(
            valid_pdf,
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
        assert!(pixels.calls > container.calls);

        // Pixels on an unsupported chain runs the estimate before the engine
        // refuses the decode; Container returns before the estimate. The
        // measured difference is the decode attempt alone (7400 calls /
        // 615400 bytes). Re-adding the estimate's filter-name collection adds
        // 17 calls / 848 bytes per image (1700 calls / 84800 bytes).
        let filters = ["VeryLongUnsupportedFilterName"; 16];
        let unsupported_count = 100;
        let unsupported_pdf = || filtered_images_pdf(unsupported_count, &filters, b"abc");
        let check_unsupported_not_requested = |pages: &Vec<tors::pdf_impl::PageImagesData>| {
            assert_eq!(pages.len(), 1);
            let images = &pages[0].images;
            assert_eq!(images.len(), unsupported_count);
            for image in images {
                assert_eq!(image.filters, vec!["VeryLongUnsupportedFilterName"; 16]);
                assert!(matches!(image.data, ImageBytes::NotRequested));
            }
        };
        let unsupported_none = measure(
            unsupported_pdf,
            |pdf| page_images(pdf, None, None, "pdf", ImageDecode::None, None).expect("images"),
            check_unsupported_not_requested,
        );
        let unsupported_container = measure(
            unsupported_pdf,
            |pdf| {
                page_images(pdf, None, None, "pdf", ImageDecode::Container, None).expect("images")
            },
            check_unsupported_not_requested,
        );
        assert_delta_within(
            unsupported_container.minus(unsupported_none),
            8,
            512,
            "unsupported multi-filter container selection skips internal name collection",
        );
        let unsupported_pixels = measure(
            unsupported_pdf,
            |pdf| page_images(pdf, None, None, "pdf", ImageDecode::Pixels, None).expect("images"),
            |pages| {
                assert_eq!(pages.len(), 1);
                let images = &pages[0].images;
                assert_eq!(images.len(), unsupported_count);
                for image in images {
                    assert_eq!(image.filters, vec!["VeryLongUnsupportedFilterName"; 16]);
                    assert!(matches!(
                        &image.data,
                        ImageBytes::Error(ImageDataError::Unsupported(name))
                            if name == "VeryLongUnsupportedFilterName"
                    ));
                }
            },
        );
        assert_delta_within(
            unsupported_pixels.minus(unsupported_container),
            8_000,
            650_000,
            "multi-filter pixels estimate skips internal name collection",
        );
    });
}

#[test]
fn form_fields_hierarchy_pin() {
    isolated("form_fields_hierarchy_pin", || {
        // Terminal-only reference resolution: the same form with `/AP null`
        // skips the two indirect appearance lookups per widget. The measured
        // difference is the retained state name alone (1240 calls / 23552
        // bytes for 1200 widgets); restoring per-reference scratch sets raises
        // it by more than 6000 calls / 200000 bytes across the two lookups.
        let groups = 30;
        let subgroups = 2;
        let widgets = 20;
        let root = "r".repeat(128);
        let target = measure(
            || form_widget_rich_pdf(groups, subgroups, widgets, false),
            |pdf| form_fields(pdf, None).expect("form fields"),
            |fields| {
                assert_eq!(fields.len(), groups * subgroups);
                assert_eq!(
                    fields[0].name.as_deref(),
                    Some(format!("{root}.group000.sub000").as_str())
                );
                assert_eq!(
                    fields[fields.len() - 1].name.as_deref(),
                    Some(
                        format!(
                            "{root}.group{:03}.sub{:03}",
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
                        && field.widgets.len() == widgets
                        && field.widgets.iter().all(|widget| {
                            widget.page_index == Some(0)
                                && widget.bbox == Some((10.0, 20.0, 100.0, 20.0))
                                && widget.appearance_state.as_deref() == Some("State007")
                                && widget.on_state.as_deref() == Some("State007")
                        })
                }));
            },
        );
        let control = measure(
            || form_widget_rich_pdf(groups, subgroups, widgets, true),
            |pdf| form_fields(pdf, None).expect("form fields"),
            |fields| {
                assert_eq!(fields.len(), groups * subgroups);
                assert_eq!(
                    fields[0].name.as_deref(),
                    Some(format!("{root}.group000.sub000").as_str())
                );
                assert!(fields.iter().all(|field| {
                    field.field_type == tors::pdf_impl::FormFieldType::Text
                        && field.value == tors::pdf_impl::FormFieldValue::None
                        && field.tooltip.as_deref() == Some("tip")
                        && field.flags == 0
                        && field.options.is_empty()
                        && field.widgets.len() == widgets
                        && field.widgets.iter().all(|widget| {
                            widget.page_index == Some(0)
                                && widget.bbox == Some((10.0, 20.0, 100.0, 20.0))
                                && widget.appearance_state.as_deref() == Some("State007")
                                && widget.on_state.is_none()
                        })
                }));
            },
        );
        assert_delta_within(
            target.minus(control),
            control.calls / 10,
            control.bytes / 60,
            "form terminal references resolve without per-reference scratch sets",
        );

        // Shared ancestor names: the deep chain keeps one long root name but
        // its untitled containers inherit it without per-child transient
        // clones. The measured title-only gap against the untitled control is
        // 94 calls / 179780 bytes (5.6% of control bytes); re-cloning the
        // parent name per field child adds 800 calls / 1638400 bytes.
        let groups = 80;
        let depth = 8;
        let root_len = 2048;
        let expected_root = "r".repeat(root_len);
        let deep = measure(
            || form_untitled_chain_pdf(groups, depth, root_len, true),
            |pdf| form_fields(pdf, None).expect("form fields"),
            |fields| {
                assert_eq!(fields.len(), groups);
                assert!(fields.iter().all(|field| {
                    field.name.as_deref() == Some(expected_root.as_str())
                        && field.field_type == tors::pdf_impl::FormFieldType::Text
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
        let plain = measure(
            || form_untitled_chain_pdf(groups, depth, root_len, false),
            |pdf| form_fields(pdf, None).expect("form fields"),
            |fields| {
                assert_eq!(fields.len(), groups);
                assert!(fields.iter().all(|field| {
                    field.name.is_none()
                        && field.field_type == tors::pdf_impl::FormFieldType::Text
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
        assert_delta_within(
            deep.minus(plain),
            plain.calls / 50,
            plain.bytes / 8,
            "form ancestor names are shared without per-child cloning",
        );
    });
}

#[test]
fn classify_dense_columns_pin() {
    isolated("classify_dense_columns_pin", || {
        let options = ClassifyOptions::new(InvisibleTextPolicy::UseExisting);
        let readable = measure(
            || dense_two_column_page(300, None),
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
        let sideways = measure(
            || dense_two_column_page(300, Some(90)),
            |pdf| classify_pages(pdf, None, None, options).expect("classify"),
            |classification| {
                assert_eq!(classification.page_count, 1);
                assert_eq!(classification.pages.len(), 1);
                assert!(classification.pages[0].columns.is_none());
            },
        );
        // Rotation 90 declines column detection before flattening the visual
        // order, while still paying the engine's rotation mapping. The
        // measured byte gap is 106776; rebuilding the full visual-order
        // permutation at rotation 0 narrows it by 16352 bytes to 90424.
        let gap = sideways.minus(readable);
        assert!(
            gap.bytes >= 97_000,
            "columns-only classification kept the skipped visual-order bytes: gap {gap:?}"
        );
    });
}

#[test]
fn layout_banner_prose_pin() {
    isolated("layout_banner_prose_pin", || {
        let cycles = 60;
        let prose_rows = 5;
        let span_count = cycles * (1 + prose_rows);
        let build = || banner_and_prose_page(cycles, prose_rows);
        let layout = measure(
            build,
            |pdf| page_layout(pdf, None, None, "pdf").expect("layout"),
            |pages| {
                assert_eq!(pages.len(), 1);
                assert_eq!(pages[0].spans.len(), span_count);
            },
        );
        let analyzed = measure(
            build,
            |pdf| page_layout_with_analysis(pdf, None, None, "pdf").expect("layout"),
            |pages| {
                assert_eq!(pages.len(), 1);
                let page = &pages[0];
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
        // Analysis costs 2501 calls / 381816 bytes over plain layout.
        // Reinstating the redundant per-band verification passes adds 361
        // calls / 32640 bytes (2862 / 414456).
        assert_delta_within(
            analyzed.minus(layout),
            2_680,
            398_000,
            "multi-band banner and single-column prose analysis",
        );
    });
}

#[test]
fn layout_wrapped_table_pin() {
    isolated("layout_wrapped_table_pin", || {
        let pages = 6;
        let records = 14;
        let build = || {
            let contents = (0..pages)
                .map(|_| wrapped_table_page(records))
                .collect::<Vec<_>>();
            pdf_pages(&contents, "[0 0 612 792]")
        };
        let layout = measure(
            build,
            |pdf| page_layout(pdf, None, None, "pdf").expect("layout"),
            |out| {
                assert_eq!(out.len(), pages);
                for page in out {
                    assert_eq!(page.spans.len(), records * 6);
                }
            },
        );
        let analyzed = measure(
            build,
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
        // Analysis costs 4620 calls / 582192 bytes over plain layout.
        // Reinstating the second cell-member clone adds 252 calls / 2016
        // bytes (4872 / 584208).
        let analysis = analyzed.minus(layout);
        assert!(
            analysis.calls <= 4_750,
            "wrapped-table analysis exceeded the call ceiling: {analysis:?}"
        );
    });
}
