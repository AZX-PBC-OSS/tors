//! Criterion benchmarks for the native WebVTT/SRT transcript parser:
//! `to_markdown`, `to_text`, and `document_structure` measured separately over
//! a realistic and adversarial workload matrix.
//!
//! The matrix covers four one-hour realistic transcripts (Teams/Fathom
//! WebVTT with voices and a leading `NOTE`, YouTube word-timestamped WebVTT
//! with inline `<c>` timestamps, equivalent UTF-8 SRT, and equivalent CP1252
//! SRT) plus four hostile shapes: a huge skipped `STYLE` block, over-deep tag
//! nesting, and repeated unterminated `<` / `{\` tokens.
//!
//! The bench drives the borrowing `*_cow` entry points the Python binding
//! calls, so the measurement reflects the real parser/decode/render path
//! without adding a per-iteration input copy. Workloads are generated
//! deterministically in memory; no fixture files or external corpus are
//! needed. A validation pass before measurement asserts each workload
//! resolves to its expected format, produces the expected cue and diagnostic
//! counts, and exercises its distinguishing detector path, so a workload
//! that silently starts failing is never measured as an error path.
//!
//! Run locally with `cargo bench --locked --no-default-features --features
//! documents --bench documents_vtt` (release mode, no wall-clock pass/fail
//! thresholds; throughput is reported for inspection and regression
//! comparison). CI compiles the target (`cargo bench --no-run ...`).
//! Out-of-band allocation/RSS inspection uses the built release bench binary
//! directly (for example `/usr/bin/time -l`) because peak memory is a
//! process-level measurement Criterion's timing loop does not own.

use std::borrow::Cow;
use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use tors::documents_impl::{
    Backend, ConvertOptions, StructureOptions, StructurePayload, document_structure_cow,
    to_markdown_with_cow, to_text_with_cow,
};

const TEAM_LINES: [(&str, &str); 4] = [
    (
        "Alice",
        "Let's review the quarterly rollout plan and the open field risks.",
    ),
    (
        "Bob",
        "The maintenance window closes on Thursday after the torque check.",
    ),
    (
        "Priya",
        "We briefed the team on the numbers and they asked for a follow-up.",
    ),
    (
        "Alice",
        "Great, let's aim for Thursday and confirm the budget holds.",
    ),
];

const CP1252_LINES: [&str; 3] = [
    "It\u{2019}s caf\u{e9} week \u{2013} review the rollout plan.",
    "The team\u{2019}s budget note costs \u{20ac}5 and closes Thursday.",
    "Let\u{2019}s confirm the caf\u{e9} schedule and field risks.",
];

struct Workload {
    name: &'static str,
    format: &'static str,
    expected_cues: usize,
    expected_unreadable_parts: usize,
    expected_text_contains: Option<&'static str>,
    bytes: Vec<u8>,
}

fn timestamp(ms: u64, separator: char) -> String {
    let hours = ms / 3_600_000;
    let minutes = (ms / 60_000) % 60;
    let seconds = (ms / 1_000) % 60;
    let millis = ms % 1_000;
    format!("{hours:02}:{minutes:02}:{seconds:02}{separator}{millis:03}")
}

fn teams_fathom_vtt() -> Workload {
    const CUES: usize = 3_000;
    let mut out = String::with_capacity(CUES * 130);
    out.push_str("WEBVTT\n\nNOTE\n## Summary\nQuarterly engineering sync transcript.\n\n");
    for index in 0..CUES {
        let start = index as u64 * 1_200;
        let end = start + 1_100;
        let (speaker, text) = TEAM_LINES[index % TEAM_LINES.len()];
        out.push_str(&format!(
            "{} --> {}\n<v {speaker}>{text}\n\n",
            timestamp(start, '.'),
            timestamp(end, '.'),
        ));
    }
    Workload {
        name: "teams_fathom_vtt",
        format: "vtt",
        expected_cues: CUES,
        expected_unreadable_parts: 0,
        expected_text_contains: Some("quarterly rollout"),
        bytes: out.into_bytes(),
    }
}

fn youtube_word_timestamped_vtt() -> Workload {
    const CUES: usize = 5_000;
    const WORDS: [&str; 4] = ["welcome", "to", "the", "weekly"];
    let mut out = String::with_capacity(CUES * 130);
    out.push_str("WEBVTT\nKind: captions\nLanguage: en-US\n\n");
    for index in 0..CUES {
        let start = index as u64 * 720;
        let end = start + 720;
        let first = WORDS[index % WORDS.len()];
        let second = WORDS[(index + 1) % WORDS.len()];
        let third = WORDS[(index + 2) % WORDS.len()];
        out.push_str(&format!(
            "{} --> {} align:start position:0%\n\
             >> ALICE: {first}<{}><c> {second}</c><{}><c> {third}</c>\n\n",
            timestamp(start, '.'),
            timestamp(end, '.'),
            timestamp(start + 180, '.'),
            timestamp(start + 360, '.'),
        ));
    }
    Workload {
        name: "youtube_word_timestamped_vtt",
        format: "vtt",
        expected_cues: CUES,
        expected_unreadable_parts: 0,
        expected_text_contains: Some(">> ALICE:"),
        bytes: out.into_bytes(),
    }
}

fn srt_payload(index: usize) -> String {
    let (speaker, _) = TEAM_LINES[index % TEAM_LINES.len()];
    let text = CP1252_LINES[index % CP1252_LINES.len()];
    if index.is_multiple_of(7) {
        format!("<b>{speaker}:</b> <i>{text}</i><br>next line")
    } else {
        text.to_string()
    }
}

fn srt_utf8() -> Workload {
    const CUES: usize = 3_000;
    let mut out = String::with_capacity(CUES * 160);
    for index in 0..CUES {
        let start = index as u64 * 1_200;
        let end = start + 1_100;
        let payload = srt_payload(index);
        out.push_str(&format!(
            "{}\n{} --> {}\n{payload}\n\n",
            index + 1,
            timestamp(start, ','),
            timestamp(end, ','),
        ));
    }
    Workload {
        name: "srt_utf8",
        format: "srt",
        expected_cues: CUES,
        expected_unreadable_parts: 0,
        expected_text_contains: Some("caf\u{e9}"),
        bytes: out.into_bytes(),
    }
}

fn encode_cp1252(text: &str) -> Vec<u8> {
    let (bytes, _, had_unmapped) = encoding_rs::WINDOWS_1252.encode(text);
    assert!(
        !had_unmapped,
        "cp1252 benchmark text contains an unmapped scalar"
    );
    bytes.into_owned()
}

fn srt_cp1252() -> Workload {
    const CUES: usize = 3_000;
    let mut out = Vec::with_capacity(CUES * 140);
    for index in 0..CUES {
        let start = index as u64 * 1_200;
        let end = start + 1_100;
        let prefix = format!(
            "{}\r\n{} --> {}\r\n",
            index + 1,
            timestamp(start, ','),
            timestamp(end, ','),
        );
        out.extend_from_slice(prefix.as_bytes());
        out.extend_from_slice(&encode_cp1252(&srt_payload(index)));
        out.extend_from_slice(b"\r\n\r\n");
    }
    Workload {
        name: "srt_cp1252",
        format: "srt",
        expected_cues: CUES,
        expected_unreadable_parts: 0,
        expected_text_contains: Some("caf\u{e9}"),
        bytes: out,
    }
}

fn vtt_huge_style() -> Workload {
    let mut out = String::with_capacity(1_100_000);
    out.push_str("WEBVTT\n\nSTYLE\n");
    let rule = "::cue { color: red; background-color: black; }\n";
    for _ in 0..20_000 {
        out.push_str(rule);
    }
    out.push_str("\n00:00:01.000 --> 00:00:02.000\nAfter style\n");
    Workload {
        name: "vtt_huge_style",
        format: "vtt",
        expected_cues: 1,
        expected_unreadable_parts: 0,
        expected_text_contains: Some("After style"),
        bytes: out.into_bytes(),
    }
}

fn vtt_overdeep_tags() -> Workload {
    let mut out = String::new();
    out.push_str("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n");
    for _ in 0..200 {
        out.push_str("<b>");
    }
    out.push_str("too deep");
    for _ in 0..200 {
        out.push_str("</b>");
    }
    out.push_str("\n\n00:00:03.000 --> 00:00:04.000\nAfter deep nesting\n");
    Workload {
        name: "vtt_overdeep_tags",
        format: "vtt",
        expected_cues: 1,
        expected_unreadable_parts: 1,
        expected_text_contains: Some("After deep nesting"),
        bytes: out.into_bytes(),
    }
}

fn vtt_unterminated_lt() -> Workload {
    let mut out = String::with_capacity(160_000);
    out.push_str("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n");
    for _ in 0..50_000 {
        out.push_str("<a ");
    }
    out.push('\n');
    Workload {
        name: "vtt_unterminated_lt",
        format: "vtt",
        expected_cues: 1,
        expected_unreadable_parts: 0,
        expected_text_contains: None,
        bytes: out.into_bytes(),
    }
}

fn srt_unterminated_brace() -> Workload {
    // A short first cue keeps Block 2 visible inside the 64 KiB sniff prefix,
    // so content sniffing recognizes the multi-cue SRT before the huge
    // unterminated-brace payload in cue 2 is parsed.
    let mut out = Vec::with_capacity(160_000);
    out.extend_from_slice(
        b"1\n00:00:01,000 --> 00:00:02,000\nwarmup cue\n\n2\n00:00:03,000 --> 00:00:04,000\n",
    );
    for _ in 0..50_000 {
        out.extend_from_slice(b"{\\a ");
    }
    out.push(b'\n');
    Workload {
        name: "srt_unterminated_brace",
        format: "srt",
        expected_cues: 2,
        expected_unreadable_parts: 0,
        expected_text_contains: Some("{\\a"),
        bytes: out,
    }
}

fn workloads() -> Vec<Workload> {
    vec![
        teams_fathom_vtt(),
        youtube_word_timestamped_vtt(),
        srt_utf8(),
        srt_cp1252(),
        vtt_huge_style(),
        vtt_overdeep_tags(),
        vtt_unterminated_lt(),
        srt_unterminated_brace(),
    ]
}

/// Run every surface once per workload and assert the expected format, cue
/// count, diagnostic count, text sentinel, and UTF-8/CP1252 SRT equivalence so
/// the benchmark never measures an unexpectedly failing or unreachable path.
fn validate_workloads(workloads: &[Workload]) {
    let structure_options = StructureOptions::default();
    let mut srt_utf8_cues = None;
    let mut srt_cp1252_cues = None;
    for workload in workloads {
        let markdown = to_markdown_with_cow(
            Cow::Borrowed(&workload.bytes),
            None,
            None,
            Backend::Auto,
            None,
            ConvertOptions::default(),
        )
        .unwrap_or_else(|err| panic!("{} to_markdown failed: {err}", workload.name));
        assert_eq!(markdown.format, workload.format);
        if workload.expected_text_contains.is_some() {
            assert!(
                !markdown.output.is_empty(),
                "{} rendered empty markdown",
                workload.name
            );
        }

        let text = to_text_with_cow(
            Cow::Borrowed(&workload.bytes),
            None,
            None,
            Backend::Auto,
            None,
            ConvertOptions::default(),
        )
        .unwrap_or_else(|err| panic!("{} to_text failed: {err}", workload.name));
        assert_eq!(text.format, workload.format);
        if workload.expected_text_contains.is_some() {
            assert!(
                !text.output.is_empty(),
                "{} rendered empty text",
                workload.name
            );
        }

        let report = document_structure_cow(
            Cow::Borrowed(&workload.bytes),
            None,
            None,
            Backend::Auto,
            &structure_options,
        )
        .unwrap_or_else(|err| panic!("{} document_structure failed: {err}", workload.name));
        assert_eq!(report.format, workload.format);
        let StructurePayload::Vtt(structure) = report.payload else {
            panic!("{} returned a non-Vtt payload", workload.name);
        };
        assert_eq!(
            structure.cues.len(),
            workload.expected_cues,
            "{} cue count drifted",
            workload.name
        );
        assert_eq!(
            structure.unreadable_parts.len(),
            workload.expected_unreadable_parts,
            "{} diagnostic count drifted",
            workload.name
        );
        if let Some(sentinel) = workload.expected_text_contains {
            assert!(
                structure.cues.iter().any(|cue| cue.text.contains(sentinel)),
                "{} did not exercise {sentinel:?}",
                workload.name
            );
        }
        match workload.name {
            "srt_utf8" => srt_utf8_cues = Some(structure.cues),
            "srt_cp1252" => srt_cp1252_cues = Some(structure.cues),
            _ => {}
        }
    }
    assert!(
        srt_utf8_cues == srt_cp1252_cues,
        "UTF-8 and CP1252 SRT workloads must represent the same cues"
    );
}

fn benchmark_ids(workloads: &[Workload]) -> Vec<(BenchmarkId, &[u8])> {
    workloads
        .iter()
        .map(|workload| {
            (
                BenchmarkId::new(workload.format, workload.name),
                workload.bytes.as_slice(),
            )
        })
        .collect()
}

fn bench_markdown(c: &mut Criterion, workloads: &[Workload]) {
    let mut group = c.benchmark_group("documents_vtt_to_markdown");
    for (id, input) in benchmark_ids(workloads) {
        group.throughput(Throughput::Bytes(input.len() as u64));
        group.bench_with_input(id, &input, |b, &bytes| {
            b.iter(|| {
                let converted = to_markdown_with_cow(
                    Cow::Borrowed(black_box(bytes)),
                    None,
                    None,
                    Backend::Auto,
                    None,
                    ConvertOptions::default(),
                )
                .expect("validated benchmark workload converts");
                black_box(converted.output)
            })
        });
    }
    group.finish();
}

fn bench_text(c: &mut Criterion, workloads: &[Workload]) {
    let mut group = c.benchmark_group("documents_vtt_to_text");
    for (id, input) in benchmark_ids(workloads) {
        group.throughput(Throughput::Bytes(input.len() as u64));
        group.bench_with_input(id, &input, |b, &bytes| {
            b.iter(|| {
                let converted = to_text_with_cow(
                    Cow::Borrowed(black_box(bytes)),
                    None,
                    None,
                    Backend::Auto,
                    None,
                    ConvertOptions::default(),
                )
                .expect("validated benchmark workload converts");
                black_box(converted.output)
            })
        });
    }
    group.finish();
}

fn bench_structure(c: &mut Criterion, workloads: &[Workload]) {
    let mut group = c.benchmark_group("documents_vtt_document_structure");
    let structure_options = StructureOptions::default();
    for (id, input) in benchmark_ids(workloads) {
        group.throughput(Throughput::Bytes(input.len() as u64));
        group.bench_with_input(id, &input, |b, &bytes| {
            b.iter(|| {
                let report = document_structure_cow(
                    Cow::Borrowed(black_box(bytes)),
                    None,
                    None,
                    Backend::Auto,
                    &structure_options,
                )
                .expect("validated benchmark workload parses");
                black_box(report)
            })
        });
    }
    group.finish();
}

fn bench_documents_vtt(c: &mut Criterion) {
    let workloads = workloads();
    validate_workloads(&workloads);
    bench_markdown(c, &workloads);
    bench_text(c, &workloads);
    bench_structure(c, &workloads);
}

criterion_group!(benches, bench_documents_vtt);
criterion_main!(benches);
