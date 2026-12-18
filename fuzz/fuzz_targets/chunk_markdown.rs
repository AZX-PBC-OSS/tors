//! `chunk_markdown` never panics on arbitrary Markdown text, invalid budgets
//! still fail cleanly, and every accepted call returns well-formed chunks.
//!
//! The input is the Markdown text itself so the tracked seeds under
//! `fuzz/seeds/chunk_markdown/` replay verbatim. Budgets are derived from the
//! text's length and bytes into a small pressure-shaped set: the minimum
//! budget, a small budget with the maximum overlap, a budget inside the text
//! with both zero and maximum overlap, the whole-document budget, and one
//! past the end. That keeps the fuzz input readable while still driving every
//! packing path, including high-overlap progress and oversized blocks.
//!
//! Every result is checked against the public contract: non-vacuity, non-empty
//! UTF-8 slices in bounds, grapheme-cluster boundaries, strictly advancing
//! starts and ends, exact ASCII blank-line gap coverage, disjointness at zero
//! overlap, `section_path` fidelity and depth at most six, section-local
//! overlap bounded by `overlap` codepoints that never repeats a heading line
//! or intersects an atomic block, atomic block non-splitting, and codepoint
//! budget compliance (allowing only whole oversized atomic blocks or single
//! oversized grapheme clusters). The document oracle is a frozen differential
//! copy of the documented top-level grammar, so a production scanner or packer
//! regression fails here even when offsets remain well formed.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::chunk_markdown_impl::{ChunkMarkdownError, MarkdownChunk, chunk_markdown};
use unicode_segmentation::UnicodeSegmentation;

#[derive(Clone, Copy)]
struct Line<'a> {
    content: &'a str,
    start: usize,
    end: usize,
}

struct SectionSpan<'a> {
    start: usize,
    heading_end: usize,
    id: usize,
    path: Vec<&'a str>,
}

struct DocumentOracle<'a> {
    atomic: Vec<(usize, usize)>,
    sections: Vec<SectionSpan<'a>>,
}

fn budget_shapes(text: &str) -> Vec<(usize, usize)> {
    let total = text.chars().count();
    let bytes = text.as_bytes();
    let seed_wide = usize::from(u16::from_le_bytes([
        bytes.first().copied().unwrap_or(0),
        bytes.get(1).copied().unwrap_or(0),
    ]));
    let seed_b = bytes.get(bytes.len() / 2).copied().unwrap_or(0) as usize;
    let seed_c = bytes.last().copied().unwrap_or(0) as usize;
    let span = total.max(1);
    let pressure = 1 + seed_wide % span;
    let small = 1 + seed_b % 16;
    let whole = total.max(1);
    let pairs = [
        (1, 0),
        (2, 1),
        (small, 0),
        (small, small - 1),
        (pressure, 0),
        (pressure, seed_c % pressure),
        (pressure, pressure - 1),
        (whole, whole - 1),
        (whole.saturating_add(1), 0),
    ];
    let mut shapes = Vec::new();
    for (max_chars, overlap) in pairs {
        let shape = (max_chars, overlap);
        if max_chars >= 1 && overlap < max_chars && !shapes.contains(&shape) {
            shapes.push(shape);
        }
    }
    shapes
}

fn is_ascii_gap_whitespace(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn assert_contract(
    text: &str,
    chunks: &[MarkdownChunk],
    max_chars: usize,
    overlap: usize,
    oracle: &DocumentOracle<'_>,
) {
    assert_eq!(
        chunks.is_empty(),
        text.trim().is_empty(),
        "empty chunk list disagreed with text.trim().is_empty() at max_chars={max_chars} \
         overlap={overlap} on {text:?}"
    );
    if let (Some(first), Some(last)) = (chunks.first(), chunks.last()) {
        assert!(
            is_ascii_gap_whitespace(&text[..first.start]),
            "non-whitespace leading gap {:?} at max_chars={max_chars} overlap={overlap} on {text:?}",
            &text[..first.start]
        );
        assert!(
            is_ascii_gap_whitespace(&text[last.end..]),
            "non-whitespace trailing gap {:?} at max_chars={max_chars} overlap={overlap} on {text:?}",
            &text[last.end..]
        );
    }

    let mut grapheme_boundaries: Vec<usize> = UnicodeSegmentation::grapheme_indices(text, true)
        .map(|(byte_offset, _)| byte_offset)
        .collect();
    grapheme_boundaries.push(text.len());

    let mut previous: Option<(usize, usize, usize)> = None;
    for chunk in chunks {
        let (start, end) = (chunk.start, chunk.end);
        assert!(
            start < end,
            "empty or reversed chunk ({start}, {end}) at max_chars={max_chars} \
             overlap={overlap} on {text:?}"
        );
        assert!(
            end <= text.len(),
            "chunk end {end} past text length {} at max_chars={max_chars} \
             overlap={overlap} on {text:?}",
            text.len()
        );
        assert!(
            text.is_char_boundary(start) && text.is_char_boundary(end),
            "chunk ({start}, {end}) is not on UTF-8 char boundaries at \
             max_chars={max_chars} overlap={overlap} on {text:?}"
        );
        assert!(
            grapheme_boundaries.binary_search(&start).is_ok()
                && grapheme_boundaries.binary_search(&end).is_ok(),
            "chunk ({start}, {end}) splits a grapheme cluster at max_chars={max_chars} \
             overlap={overlap} on {text:?}"
        );
        assert!(
            chunk.section_path().len() <= 6,
            "section path deeper than six levels: {:?} on {text:?}",
            chunk.section_path()
        );

        let start_sec = &oracle.sections[oracle.sections.partition_point(|s| s.start <= start) - 1];
        let end_sec = &oracle.sections[oracle.sections.partition_point(|s| s.start < end) - 1];
        assert_eq!(
            start_sec.id, end_sec.id,
            "chunk ({start}, {end}) spans sections {} and {} at max_chars={max_chars} \
             overlap={overlap} on {text:?}",
            start_sec.id, end_sec.id
        );
        let titles: Vec<&str> = chunk.section_path().iter().map(|t| t.as_ref()).collect();
        assert_eq!(
            titles, start_sec.path,
            "section_path mismatch for chunk ({start}, {end}) at max_chars={max_chars} \
             overlap={overlap} on {text:?}"
        );
        assert!(
            titles.iter().all(|t| !t.is_empty()),
            "empty title in section_path {titles:?} on {text:?}"
        );

        if let Some((previous_start, previous_end, previous_sec_id)) = previous {
            assert!(
                start > previous_start,
                "chunk start {start} did not strictly advance past {previous_start} \
                 at max_chars={max_chars} overlap={overlap} on {text:?}"
            );
            assert!(
                end > previous_end,
                "chunk end {end} did not strictly advance past {previous_end} \
                 at max_chars={max_chars} overlap={overlap} on {text:?}"
            );
            if overlap == 0 {
                assert!(
                    start >= previous_end,
                    "zero-overlap chunks overlapped: ({previous_start}, {previous_end}) and \
                     ({start}, {end}) at max_chars={max_chars} on {text:?}"
                );
            }
            if start > previous_end {
                let gap = &text[previous_end..start];
                assert!(
                    is_ascii_gap_whitespace(gap),
                    "non-whitespace inter-chunk gap {gap:?} between ({previous_start}, \
                     {previous_end}) and ({start}, {end}) at max_chars={max_chars} \
                     overlap={overlap} on {text:?}"
                );
            }
            if start < previous_end {
                let overlap_chars = text[start..previous_end].chars().count();
                assert!(
                    overlap_chars <= overlap,
                    "overlap ({start}, {previous_end}) has {overlap_chars} codepoints > \
                     overlap={overlap} at max_chars={max_chars} on {text:?}"
                );
                assert_eq!(
                    start_sec.id, previous_sec_id,
                    "overlap crossed sections {previous_sec_id} -> {} at ({start}, {previous_end}) \
                     max_chars={max_chars} overlap={overlap} on {text:?}",
                    start_sec.id
                );
                assert!(
                    start >= start_sec.heading_end,
                    "overlap repeated heading line: start={start} < heading_end={} at \
                     max_chars={max_chars} overlap={overlap} on {text:?}",
                    start_sec.heading_end
                );
                let first_possible = oracle
                    .atomic
                    .partition_point(|&(_, block_end)| block_end <= start);
                if let Some(&(block_start, block_end)) = oracle.atomic.get(first_possible) {
                    assert!(
                        block_start >= previous_end,
                        "overlap ({start}, {previous_end}) intersects atomic block \
                         ({block_start}, {block_end}) at max_chars={max_chars} overlap={overlap} \
                         on {text:?}"
                    );
                }
            }
        }

        // Sorted, disjoint blocks make the last opener at or before an offset
        // the only block that can contain it.
        let containing_block = |offset: usize| {
            let index = oracle
                .atomic
                .partition_point(|&(block_start, _)| block_start <= offset);
            index.checked_sub(1).map(|index| oracle.atomic[index])
        };
        for (boundary, offset) in [("start", start), ("end", end)] {
            if let Some((block_start, block_end)) = containing_block(offset) {
                assert!(
                    !(offset > block_start && offset < block_end),
                    "chunk {boundary} {offset} splits atomic block ({block_start}, {block_end}) \
                     at max_chars={max_chars} overlap={overlap} on {text:?}"
                );
            }
        }

        let slice = &text[start..end];
        if slice.chars().count() > max_chars {
            assert!(
                oracle.atomic.binary_search(&(start, end)).is_ok()
                    || slice.graphemes(true).count() == 1,
                "chunk ({start}, {end}) = {slice:?} exceeded max_chars={max_chars} \
                 (overlap={overlap}) without being a whole atomic block or single grapheme on {text:?}"
            );
        }

        previous = Some((start, end, start_sec.id));
    }
}

fuzz_target!(|text: &str| {
    assert_eq!(
        chunk_markdown(text, 0, 0),
        Err(ChunkMarkdownError::InvalidMaxChars),
        "zero budget must be rejected before touching the text: {text:?}"
    );
    assert!(
        matches!(
            chunk_markdown(text, 3, 3),
            Err(ChunkMarkdownError::InvalidOverlap {
                overlap: 3,
                max_chars: 3
            })
        ),
        "overlap equal to max_chars must be rejected: {text:?}"
    );

    let oracle = scan_oracle(text);
    for (max_chars, overlap) in budget_shapes(text) {
        let chunks =
            chunk_markdown(text, max_chars, overlap).expect("the derived budget shapes are valid");
        assert_contract(text, &chunks, max_chars, overlap, &oracle);
    }
});

/// Frozen differential copy of the documented top-level grammar: extracts
/// atomic block byte spans and ATX heading section spans once per input.
fn scan_oracle(text: &str) -> DocumentOracle<'_> {
    let lines = physical_lines(text);
    let mut atomic = Vec::new();
    let mut sections = vec![SectionSpan {
        start: 0,
        heading_end: 0,
        id: 0,
        path: Vec::new(),
    }];
    let mut stack: Vec<(u8, &str)> = Vec::new();
    let mut next_id = 1usize;

    let mut index = 0usize;
    while index < lines.len() {
        let line = lines[index];
        if is_blank_line(line.content) {
            index += 1;
            continue;
        }
        if let Some(fence) = open_fence(line.content) {
            let mut end = text.len();
            let mut cursor = index + 1;
            while cursor < lines.len() {
                let candidate = lines[cursor];
                cursor += 1;
                if is_closing_fence(candidate.content, fence) {
                    end = candidate.end;
                    break;
                }
            }
            atomic.push((line.start, end));
            index = cursor;
            continue;
        }
        if let Some((level, title)) = atx_heading(line.content) {
            while stack.last().is_some_and(|&(depth, _)| depth >= level) {
                stack.pop();
            }
            if !title.is_empty() {
                stack.push((level, title));
            }
            sections.push(SectionSpan {
                start: line.start,
                heading_end: line.end,
                id: next_id,
                path: stack.iter().map(|&(_, t)| t).collect(),
            });
            next_id += 1;
            index += 1;
            continue;
        }
        if index + 1 < lines.len() && table_starts(line.content, lines[index + 1].content) {
            let mut end = lines[index + 1].end;
            let mut cursor = index + 2;
            while cursor < lines.len() {
                let row = lines[cursor];
                if is_blank_line(row.content)
                    || atx_heading(row.content).is_some()
                    || open_fence(row.content).is_some()
                {
                    break;
                }
                end = row.end;
                cursor += 1;
            }
            atomic.push((line.start, end));
            index = cursor;
            continue;
        }
        index += 1;
    }
    DocumentOracle { atomic, sections }
}

fn physical_lines(text: &str) -> Vec<Line<'_>> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let start = pos;
        let end = bytes[start..]
            .iter()
            .position(|&byte| byte == b'\r' || byte == b'\n')
            .map_or(bytes.len(), |relative| start + relative);
        let next = if bytes.get(end) == Some(&b'\r') && bytes.get(end + 1) == Some(&b'\n') {
            end + 2
        } else {
            (end + 1).min(bytes.len())
        };
        lines.push(Line {
            content: &text[start..end],
            start,
            end,
        });
        pos = next;
    }
    lines
}

fn is_blank_line(line: &str) -> bool {
    line.bytes().all(|byte| byte == b' ' || byte == b'\t')
}

fn atx_heading(line: &str) -> Option<(u8, &str)> {
    let bytes = line.as_bytes();
    let mut indent = 0usize;
    while indent < 3 && bytes.get(indent) == Some(&b' ') {
        indent += 1;
    }
    let mut run_end = indent;
    while bytes.get(run_end) == Some(&b'#') {
        run_end += 1;
    }
    let level = run_end - indent;
    if !(1..=6).contains(&level) || !matches!(bytes.get(run_end), None | Some(b' ') | Some(b'\t')) {
        return None;
    }
    let content = line[run_end..].trim_matches([' ', '\t']);
    let cbytes = content.as_bytes();
    let mut closing = content.len();
    while closing > 0 && cbytes[closing - 1] == b'#' {
        closing -= 1;
    }
    let title = if closing == content.len() {
        content
    } else if closing == 0 {
        ""
    } else if cbytes[closing - 1] == b' ' || cbytes[closing - 1] == b'\t' {
        content[..closing].trim_end_matches([' ', '\t'])
    } else {
        content
    };
    Some((level as u8, title))
}

fn fence_indent(line: &str) -> usize {
    line.as_bytes()
        .iter()
        .take(3)
        .take_while(|&&byte| byte == b' ')
        .count()
}

fn open_fence(line: &str) -> Option<(u8, usize)> {
    let indent = fence_indent(line);
    let rest = &line[indent..];
    let fence_byte = *rest.as_bytes().first()?;
    if fence_byte != b'`' && fence_byte != b'~' {
        return None;
    }
    let fence_len = rest
        .as_bytes()
        .iter()
        .take_while(|&&byte| byte == fence_byte)
        .count();
    if fence_len < 3 {
        return None;
    }
    let info = rest[fence_len..].trim();
    if fence_byte == b'`' && info.as_bytes().contains(&b'`') {
        return None;
    }
    Some((fence_byte, fence_len))
}

fn is_closing_fence(line: &str, fence: (u8, usize)) -> bool {
    let (fence_byte, fence_len) = fence;
    let indent = fence_indent(line);
    let rest = &line.as_bytes()[indent..];
    let run = rest.iter().take_while(|&&byte| byte == fence_byte).count();
    if run < fence_len {
        return false;
    }
    rest[run..]
        .iter()
        .all(|&byte| byte == b' ' || byte == b'\t' || byte == b'\r')
}

fn table_starts(header: &str, delimiter: &str) -> bool {
    if !has_top_level_indent(header)
        || !has_top_level_indent(delimiter)
        || !has_unescaped_pipe(header)
        || !has_unescaped_pipe(delimiter)
    {
        return false;
    }
    let delimiter_cells = row_cells(delimiter);
    delimiter_cells.len() == row_cells(header).len()
        && delimiter_cells.iter().all(|cell| is_delimiter_cell(cell))
}

fn has_top_level_indent(row: &str) -> bool {
    let spaces = row.bytes().take_while(|&byte| byte == b' ').count();
    spaces <= 3 && row.as_bytes().get(spaces) != Some(&b'\t')
}

fn unescaped_pipes(row: &str) -> impl Iterator<Item = usize> + '_ {
    let mut backslashes = 0usize;
    row.bytes().enumerate().filter_map(move |(index, byte)| {
        let escaped = backslashes % 2 == 1;
        backslashes = if byte == b'\\' { backslashes + 1 } else { 0 };
        (byte == b'|' && !escaped).then_some(index)
    })
}

fn has_unescaped_pipe(row: &str) -> bool {
    unescaped_pipes(row).next().is_some()
}

fn row_cells(row: &str) -> Vec<&str> {
    let mut cells = Vec::new();
    let mut start = 0usize;
    for pipe in unescaped_pipes(row) {
        cells.push(&row[start..pipe]);
        start = pipe + 1;
    }
    cells.push(&row[start..]);
    if cells.len() > 1 && cells[0].trim_matches([' ', '\t']).is_empty() {
        cells.remove(0);
    }
    if cells.len() > 1 && cells[cells.len() - 1].trim_matches([' ', '\t']).is_empty() {
        cells.pop();
    }
    cells
}

fn is_delimiter_cell(cell: &str) -> bool {
    let cell = cell.trim_matches([' ', '\t']);
    let cell = cell.strip_prefix(':').unwrap_or(cell);
    let cell = cell.strip_suffix(':').unwrap_or(cell);
    !cell.is_empty() && cell.bytes().all(|byte| byte == b'-')
}
