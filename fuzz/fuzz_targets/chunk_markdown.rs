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
//! Every result is checked against the public contract: chunks are non-empty
//! UTF-8 slices in bounds, starts and ends strictly increase, `section_path`
//! depth stays at or below six, and no chunk boundary splits a top-level
//! fenced code block or GFM pipe table. The block oracle is an independent
//! line walk over the documented top-level grammar, so a production scanner
//! regression that starts cutting an atomic block fails here even when the
//! offsets themselves remain well formed.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::chunk_markdown_impl::{ChunkMarkdownError, MarkdownChunk, chunk_markdown};

#[derive(Clone, Copy)]
struct Line<'a> {
    content: &'a str,
    start: usize,
    end: usize,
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

fn assert_contract(
    text: &str,
    chunks: &[MarkdownChunk],
    max_chars: usize,
    overlap: usize,
    atomic: &[(usize, usize)],
) {
    let mut previous: Option<(usize, usize)> = None;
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
        if let Some((previous_start, previous_end)) = previous {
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
        }
        assert!(
            chunk.section_path().len() <= 6,
            "section path deeper than six levels: {:?} on {text:?}",
            chunk.section_path()
        );
        // Sorted, disjoint blocks make the last opener at or before an offset
        // the only block that can contain it.
        let containing_block = |offset: usize| {
            let index = atomic.partition_point(|&(block_start, _)| block_start <= offset);
            index.checked_sub(1).map(|index| atomic[index])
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
        previous = Some((start, end));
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

    let atomic = atomic_blocks(text);
    for (max_chars, overlap) in budget_shapes(text) {
        let chunks =
            chunk_markdown(text, max_chars, overlap).expect("the derived budget shapes are valid");
        assert_contract(text, &chunks, max_chars, overlap, &atomic);
    }
});

/// Every top-level fenced code block and GFM pipe table, as byte spans into
/// `text`, re-derived from the documented line grammar.
fn atomic_blocks(text: &str) -> Vec<(usize, usize)> {
    let lines = physical_lines(text);
    let mut blocks = Vec::new();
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
            blocks.push((line.start, end));
            index = cursor;
            continue;
        }
        if is_atx_heading(line.content) {
            index += 1;
            continue;
        }
        if index + 1 < lines.len() && table_starts(line.content, lines[index + 1].content) {
            let mut end = lines[index + 1].end;
            let mut cursor = index + 2;
            while cursor < lines.len() {
                let row = lines[cursor];
                if is_blank_line(row.content)
                    || is_atx_heading(row.content)
                    || open_fence(row.content).is_some()
                {
                    break;
                }
                end = row.end;
                cursor += 1;
            }
            blocks.push((line.start, end));
            index = cursor;
            continue;
        }
        index += 1;
    }
    blocks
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

fn is_atx_heading(line: &str) -> bool {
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
    (1..=6).contains(&level) && matches!(bytes.get(run_end), None | Some(b' ') | Some(b'\t'))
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
