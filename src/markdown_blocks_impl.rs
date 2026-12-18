//! Top-level Markdown block scanning: the shared, crate-private grammar behind
//! [`crate::chunk_markdown_impl`] and, through [`atx_heading`], the heading
//! level of [`crate::chunk_hierarchical_impl`].
//!
//! The scanner is a single linear walk over the document's physical lines (LF,
//! CRLF, and lone CR, all three CommonMark line endings, found with
//! [`memchr::memchr2`]). Each line is classified once, in this order: blank
//! (spaces or tabs only), fenced code block, ATX heading, GFM pipe table, and
//! otherwise prose. Blocks are emitted in document order with the content span
//! they cover, so a caller can slice the original text verbatim and never sees a
//! synthesized string.
//!
//! The grammar is hand-rolled for the same reason [`crate::fence_impl`] hand-rolls
//! CommonMark §4.5: this is a small, well-specified sub-grammar whose exact scope
//! is the Markdown the engines and models this crate consumes actually emit, not a
//! general-purpose CommonMark engine. A full parser (`pulldown-cmark`, `comrak`)
//! would bring a different document model, an HTML rendering path neither consumer
//! wants, and a dependency this crate deliberately does not carry.
//!
//! Deliberate scope lines, all documented on the type that carries them:
//!
//! * Only fenced code blocks are atomic code, not indented ones: the same
//!   scope [`crate::fence_impl`] chose, for the same reason (the model-output
//!   shape this serves).
//! * The scanner applies a top-level 0 to 3-space grammar rather than full
//!   container parsing. Blockquotes (`> `) and 4-space-indented lines stay
//!   prose, and list markers (`- `, `* `, `1. `) cannot open fenced code
//!   blocks. A 0 to 3-space continuation line shaped like a fence opens a
//!   fenced code block, and any 0 to 3-space GFM pipe header+delimiter pair
//!   (including lines starting with a list marker such as `- | a |` followed
//!   by `- | - |`) is treated as an atomic table.
//! * Setext headings (`===`/`---` underlines) are not recognized, the same
//!   ATX-only choice [`crate::chunk_hierarchical_impl`] documents (no engine
//!   this crate ships emits them).
//! * Raw inline Markdown is kept verbatim: an ATX heading's title is the raw
//!   text between the hashes and the optional closing run, never
//!   emphasis-stripped or entity-decoded.
//!
//! Everything here is `O(N)`: every byte of the document is consumed by the
//! line walk at most once, the fence state machine only moves forward, and the
//! table recognizer looks one line ahead and never backtracks.

use std::iter::Peekable;

use memchr::memchr2;

use crate::fence_impl::{OpenFence, is_closing_fence, match_open_fence};

/// One physical line of the input: its content without the line terminator, and
/// its span in byte and codepoint units.
///
/// `start`/`end` are the byte offsets of `content`, `next_start` is the byte
/// offset of the following line's first byte (past the terminator, or
/// `text.len()` on the final line), and the `char_*` fields are the same three
/// positions counted in codepoints. An empty input yields no lines at all, and
/// a document ending in a terminator yields no empty final line.
#[derive(Clone, Copy)]
pub(crate) struct PhysicalLine<'a> {
    pub content: &'a str,
    pub start: usize,
    pub end: usize,
    pub next_start: usize,
    pub char_start: usize,
    pub char_end: usize,
    pub char_next_start: usize,
}

/// Every physical line of `text`, in order: one forward [`memchr::memchr2`]
/// walk hopping between `\r` and `\n` terminators, never re-scanning a byte and
/// never allocating.
pub(crate) struct PhysicalLines<'a> {
    text: &'a str,
    ascii: bool,
    byte: usize,
    char: usize,
}

impl<'a> PhysicalLines<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self {
            text,
            ascii: text.is_ascii(),
            byte: 0,
            char: 0,
        }
    }
}

impl<'a> Iterator for PhysicalLines<'a> {
    type Item = PhysicalLine<'a>;

    fn next(&mut self) -> Option<PhysicalLine<'a>> {
        let bytes = self.text.as_bytes();
        if self.byte >= bytes.len() {
            return None;
        }
        let start = self.byte;
        let end = memchr2(b'\r', b'\n', &bytes[start..]).map_or(bytes.len(), |rel| start + rel);
        let next_start = if bytes.get(end) == Some(&b'\r') && bytes.get(end + 1) == Some(&b'\n') {
            end + 2
        } else {
            (end + 1).min(bytes.len())
        };
        let content = &self.text[start..end];
        // The terminator is ASCII (none, `\r`, `\n`, or `\r\n`), so counting
        // the content's codepoints is the whole of this line's stride.
        let char_start = self.char;
        let char_end = char_start
            + if self.ascii {
                content.len()
            } else {
                content.chars().count()
            };
        let char_next_start = char_end + (next_start - end);
        self.byte = next_start;
        self.char = char_next_start;
        Some(PhysicalLine {
            content,
            start,
            end,
            next_start,
            char_start,
            char_end,
            char_next_start,
        })
    }
}

/// A recognized ATX heading line: its depth (`1..=6`) and its raw title.
///
/// `title` is the heading's raw inline Markdown with the surrounding spaces and
/// tabs and the optional closing `#` run removed, and it is the empty string for
/// a heading like `##` or `## ###`. Nothing is decoded: `# *a* \#` keeps
/// `*a* \#` verbatim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AtxHeading<'a> {
    pub level: u8,
    pub title: &'a str,
}

/// Recognize `line` as a CommonMark §4.2 ATX heading, or reject it.
///
/// The shape is at most three leading ASCII spaces, then one to six `#`, then a
/// space, a tab, or the end of the line. Anything else is ordinary content:
/// `#heading` (no separator), a seven-hash run, a tab-indented line, a
/// blockquote's `> # x`, and a four-space indented line are all prose.
pub(crate) fn atx_heading(line: &str) -> Option<AtxHeading<'_>> {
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
    if level == 0 || level > 6 {
        return None;
    }
    if !matches!(bytes.get(run_end), None | Some(b' ') | Some(b'\t')) {
        return None;
    }
    Some(AtxHeading {
        level: level as u8,
        title: atx_title(&line[run_end..]),
    })
}

/// The raw title of an ATX heading whose content starts at `content` (the text
/// after the opening hash run): strip surrounding spaces and tabs, then strip
/// the optional closing `#` run when CommonMark's rule allows it.
///
/// A closing run must be preceded by a space or tab (or be the whole content),
/// and `#`s that a backslash escapes are not a closing run. The two rules meet
/// exactly: an escaped run is preceded by a backslash, which is neither a space
/// nor a tab, so `# foo \#` and `# foo \###` keep their hashes verbatim while
/// `# foo ###` and `## ###` lose them.
fn atx_title(content: &str) -> &str {
    let content = content.trim_matches([' ', '\t']);
    let bytes = content.as_bytes();
    let mut run_start = content.len();
    while run_start > 0 && bytes[run_start - 1] == b'#' {
        run_start -= 1;
    }
    if run_start == content.len() {
        return content;
    }
    if run_start == 0 {
        return "";
    }
    if bytes[run_start - 1] != b' ' && bytes[run_start - 1] != b'\t' {
        return content;
    }
    content[..run_start].trim_end_matches([' ', '\t'])
}

/// One top-level block: what kind it is, the exact text it covers, and its span
/// in codepoints.
///
/// `content` is the block's verbatim slice of the input, and `start`/`end` are
/// that same region counted in codepoints, so a caller can slice the block it is
/// handed without re-deriving offsets. Closed blocks (headings, prose, tables,
/// and closed fences) exclude their trailing line terminator, while an unclosed
/// fence runs through EOF (including any trailing newline). Blank lines between
/// blocks belong to no block.
#[derive(Clone, Copy)]
pub(crate) struct Block<'a> {
    pub kind: BlockKind<'a>,
    pub content: &'a str,
    pub start: usize,
    pub end: usize,
}

impl Block<'_> {
    /// Is this a block whose bytes change meaning when cut (a fenced code block
    /// or a GFM pipe table)?
    pub(crate) fn is_atomic(&self) -> bool {
        matches!(self.kind, BlockKind::Fence | BlockKind::Table)
    }
}

/// The four top-level block shapes this scanner recognizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockKind<'a> {
    /// An ATX heading line, with its parsed level and raw title.
    Heading(AtxHeading<'a>),
    /// A fenced code block: the opening fence line through the closing fence
    /// line, or through the end of the input when the fence never closes.
    Fence,
    /// A GFM pipe table: the header row through the last body row.
    Table,
    /// A run of contiguous non-blank lines that are not any of the above.
    Prose,
}

/// A prose block under construction: the byte and codepoint spans accumulated
/// so far. The block itself is built at flush so its `content` stays a single
/// verbatim slice of the input.
#[derive(Clone, Copy)]
struct ProseSpan {
    byte_start: usize,
    byte_end: usize,
    char_start: usize,
    char_end: usize,
}

/// Streaming top-level Markdown block scanner over `text`.
///
/// Yields blocks in document order without materializing a `Vec<Block>`.
pub(crate) struct BlockScanner<'a> {
    text: &'a str,
    lines: Peekable<PhysicalLines<'a>>,
    pending: Option<Block<'a>>,
}

impl<'a> BlockScanner<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self {
            text,
            lines: PhysicalLines::new(text).peekable(),
            pending: None,
        }
    }
}

impl<'a> Iterator for BlockScanner<'a> {
    type Item = Block<'a>;

    fn next(&mut self) -> Option<Block<'a>> {
        if let Some(block) = self.pending.take() {
            return Some(block);
        }
        let mut prose: Option<ProseSpan> = None;
        while let Some(line) = self.lines.next() {
            if is_blank_line(line.content) {
                if let Some(span) = prose.take() {
                    return Some(prose_block(self.text, span));
                }
                continue;
            }
            if let Some(open) = match_open_fence(line.content) {
                let block = fence_block(&mut self.lines, line, self.text, &open);
                if let Some(span) = prose.take() {
                    self.pending = Some(block);
                    return Some(prose_block(self.text, span));
                }
                return Some(block);
            }
            if let Some(heading) = atx_heading(line.content) {
                let block = Block {
                    kind: BlockKind::Heading(heading),
                    content: line.content,
                    start: line.char_start,
                    end: line.char_end,
                };
                if let Some(span) = prose.take() {
                    self.pending = Some(block);
                    return Some(prose_block(self.text, span));
                }
                return Some(block);
            }
            if self
                .lines
                .peek()
                .is_some_and(|next| table_starts(line.content, next.content))
            {
                let block = table_block(&mut self.lines, line, self.text);
                if let Some(span) = prose.take() {
                    self.pending = Some(block);
                    return Some(prose_block(self.text, span));
                }
                return Some(block);
            }
            match &mut prose {
                Some(span) => {
                    span.byte_end = line.end;
                    span.char_end = line.char_end;
                }
                None => {
                    prose = Some(ProseSpan {
                        byte_start: line.start,
                        byte_end: line.end,
                        char_start: line.char_start,
                        char_end: line.char_end,
                    })
                }
            }
        }
        prose.map(|span| prose_block(self.text, span))
    }
}

/// A CommonMark blank line: empty, or spaces and tabs only.
fn is_blank_line(line: &str) -> bool {
    line.bytes().all(|b| b == b' ' || b == b'\t')
}

fn prose_block<'a>(text: &'a str, span: ProseSpan) -> Block<'a> {
    Block {
        kind: BlockKind::Prose,
        content: &text[span.byte_start..span.byte_end],
        start: span.char_start,
        end: span.char_end,
    }
}

/// The fenced code block opened by `open_line`: every line through the closing
/// fence, or every remaining line when the fence never closes.
fn fence_block<'a>(
    lines: &mut Peekable<PhysicalLines<'a>>,
    open_line: PhysicalLine<'a>,
    text: &'a str,
    open: &OpenFence<'_>,
) -> Block<'a> {
    // An unclosed fence runs to the end of the input, so the default span is
    // the opener line's own extent past its terminator.
    let mut end = (open_line.next_start, open_line.char_next_start);
    for line in lines.by_ref() {
        end = (line.next_start, line.char_next_start);
        if is_closing_fence(line.content, open) {
            end = (line.end, line.char_end);
            break;
        }
    }
    Block {
        kind: BlockKind::Fence,
        content: &text[open_line.start..end.0],
        start: open_line.char_start,
        end: end.1,
    }
}

/// The GFM pipe table starting with `header` (whose delimiter row is already
/// peeked): the header row through the last contiguous body row.
fn table_block<'a>(
    lines: &mut Peekable<PhysicalLines<'a>>,
    header: PhysicalLine<'a>,
    text: &'a str,
) -> Block<'a> {
    // The delimiter row is the peeked line: the caller only calls this when the
    // pair forms a table, so it belongs to the block either way.
    let mut end = match lines.next() {
        Some(row) => (row.end, row.char_end),
        None => (header.end, header.char_end),
    };
    loop {
        let terminates = lines.peek().is_none_or(|row| {
            is_blank_line(row.content)
                || atx_heading(row.content).is_some()
                || match_open_fence(row.content).is_some()
        });
        if terminates {
            break;
        }
        let Some(row) = lines.next() else { break };
        end = (row.end, row.char_end);
    }
    Block {
        kind: BlockKind::Table,
        content: &text[header.start..end.0],
        start: header.char_start,
        end: end.1,
    }
}

/// Do `header` and `delimiter` start a GFM pipe table?
///
/// Both rows must use top-level indentation and carry at least one unescaped
/// pipe (a table without one is either prose or indistinguishable from a setext
/// underline), the delimiter row must have exactly as many cells as the header
/// row, and every delimiter cell must be an alignment marker: optional `:`, one
/// or more `-`, optional `:`.
fn table_starts(header: &str, delimiter: &str) -> bool {
    if !has_top_level_indent(header) || !has_top_level_indent(delimiter) {
        return false;
    }
    // Check the delimiter row first: most non-table pairs fail on the first
    // delimiter cell (or lack an unescaped pipe) without scanning `header`.
    let Some(delimiter_cells) = count_row_cells(delimiter, is_delimiter_cell) else {
        return false;
    };
    count_row_cells(header, |_| true) == Some(delimiter_cells)
}

/// Does `row` stay within the zero-to-three-space indentation of a top-level
/// block? A leading tab is indentation too, not an outer pipe's padding.
fn has_top_level_indent(row: &str) -> bool {
    let spaces = row.bytes().take_while(|&b| b == b' ').count();
    spaces <= 3 && row.as_bytes().get(spaces) != Some(&b'\t')
}

/// The byte offsets of every unescaped pipe in `row`: a pipe preceded by an even
/// number of backslashes, so `\|` is cell content.
fn unescaped_pipes(row: &str) -> impl Iterator<Item = usize> + '_ {
    let mut backslashes = 0usize;
    row.bytes().enumerate().filter_map(move |(index, byte)| {
        let escaped = backslashes % 2 == 1;
        backslashes = if byte == b'\\' { backslashes + 1 } else { 0 };
        (byte == b'|' && !escaped).then_some(index)
    })
}

/// Count the cells of `row` split on unescaped pipes without allocating,
/// returning `None` if `row` has no unescaped pipe or if `accept` rejects any
/// cell.
///
/// Optional leading and trailing outer pipes whose outside segments are empty
/// or spaces/tabs only are dropped, while preserving at least one cell so bare
/// `"|"` and `"||"` stay one-cell rows (matching GFM splitting).
fn count_row_cells(row: &str, mut accept: impl FnMut(&str) -> bool) -> Option<usize> {
    let mut pipes = unescaped_pipes(row);
    let first_pipe = pipes.next()?;
    let mut count = 0usize;

    let first_cell = &row[..first_pipe];
    if !is_blank_line(first_cell) {
        if !accept(first_cell) {
            return None;
        }
        count += 1;
    }

    let mut start = first_pipe + 1;
    for pipe in pipes {
        let cell = &row[start..pipe];
        if !accept(cell) {
            return None;
        }
        count += 1;
        start = pipe + 1;
    }

    let last_cell = &row[start..];
    if count == 0 || !is_blank_line(last_cell) {
        if !accept(last_cell) {
            return None;
        }
        count += 1;
    }
    Some(count)
}

/// A GFM delimiter cell: optional leading `:`, one or more `-`, optional
/// trailing `:`.
fn is_delimiter_cell(cell: &str) -> bool {
    let cell = cell.trim_matches([' ', '\t']);
    let cell = cell.strip_prefix(':').unwrap_or(cell);
    let cell = cell.strip_suffix(':').unwrap_or(cell);
    !cell.is_empty() && cell.bytes().all(|b| b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_blocks(text: &str) -> Vec<Block<'_>> {
        BlockScanner::new(text).collect()
    }

    fn heading(line: &str) -> Option<(u8, &str)> {
        atx_heading(line).map(|heading| (heading.level, heading.title))
    }

    fn kinds<'a>(blocks: &[Block<'a>]) -> Vec<(&'a str, &'a str)> {
        blocks
            .iter()
            .map(|block| {
                let kind = match block.kind {
                    BlockKind::Heading(_) => "heading",
                    BlockKind::Fence => "fence",
                    BlockKind::Table => "table",
                    BlockKind::Prose => "prose",
                };
                (kind, block.content)
            })
            .collect()
    }

    #[test]
    fn atx_headings_follow_the_commonmark_shape() {
        assert_eq!(heading("# one"), Some((1, "one")));
        assert_eq!(heading("###### six"), Some((6, "six")));
        assert_eq!(
            heading("   ### indented three"),
            Some((3, "indented three"))
        );
        assert_eq!(heading("#\t tab separated"), Some((1, "tab separated")));
        assert_eq!(heading("#"), Some((1, "")));
        assert_eq!(heading("# "), Some((1, "")));
        // Everything below is ordinary content, one clause each.
        assert_eq!(heading("#no space"), None);
        assert_eq!(heading("####### seven"), None);
        assert_eq!(heading("    # four spaces"), None);
        assert_eq!(heading("\t# tab indent"), None);
        assert_eq!(heading("> # quoted"), None);
        assert_eq!(heading("- # listed"), None);
        assert_eq!(heading("prose # mid line"), None);
        assert_eq!(heading(""), None);
    }

    #[test]
    fn atx_closing_hashes_strip_only_when_commonmark_allows_it() {
        assert_eq!(heading("## closed ##"), Some((2, "closed")));
        assert_eq!(heading("## closed ##   "), Some((2, "closed")));
        assert_eq!(heading("## ###"), Some((2, "")));
        assert_eq!(heading("## # #"), Some((2, "#")));
        // A backslash-adjacent run is content for either backslash parity:
        // the hashes are not preceded by a space or tab.
        assert_eq!(heading("### foo \\#"), Some((3, "foo \\#")));
        assert_eq!(heading("### foo \\###"), Some((3, "foo \\###")));
        assert_eq!(heading("### foo \\\\###"), Some((3, "foo \\\\###")));
        // A run not preceded by a space is content.
        assert_eq!(heading("### foo#"), Some((3, "foo#")));
        // Raw inline Markdown is kept verbatim.
        assert_eq!(
            heading("# *em* `code` [link](x) &amp;"),
            Some((1, "*em* `code` [link](x) &amp;"))
        );
    }

    #[test]
    fn blocks_split_prose_on_blank_lines_and_structural_lines() {
        let text = "intro line\ntwo\n\n```\n# not a heading\n```\n\n# Heading\n\n| a | b |\n| - | - |\n| 1 | 2 |\n\nclosing words";
        let blocks = scan_blocks(text);
        assert_eq!(
            kinds(&blocks),
            vec![
                ("prose", "intro line\ntwo"),
                ("fence", "```\n# not a heading\n```"),
                ("heading", "# Heading"),
                ("table", "| a | b |\n| - | - |\n| 1 | 2 |"),
                ("prose", "closing words"),
            ]
        );
        // Every block's content is the verbatim slice its codepoint span names.
        for block in &blocks {
            let start = text
                .char_indices()
                .nth(block.start)
                .map_or(text.len(), |(byte, _)| byte);
            let end = text
                .char_indices()
                .nth(block.end)
                .map_or(text.len(), |(byte, _)| byte);
            assert_eq!(&text[start..end], block.content);
            assert_eq!(block.content.chars().count(), block.end - block.start);
        }
    }

    #[test]
    fn a_heading_marker_mid_prose_still_ends_the_prose_block() {
        // CommonMark lets an ATX heading interrupt a paragraph, so a heading
        // line is a block boundary even without a preceding blank line.
        let blocks = scan_blocks("body\n# Heading\nmore body");
        assert_eq!(
            kinds(&blocks),
            vec![
                ("prose", "body"),
                ("heading", "# Heading"),
                ("prose", "more body"),
            ]
        );
    }

    #[test]
    fn an_unclosed_fence_runs_to_the_end_of_the_input() {
        let text = "```rust\nfn main() {}\n# still code\n";
        let blocks = scan_blocks(text);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].kind, BlockKind::Fence);
        assert_eq!(blocks[0].content, text);
        assert_eq!(blocks[0].end, text.chars().count());

        // The opener line alone is a complete unclosed fence.
        let blocks = scan_blocks("```");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].kind, BlockKind::Fence);
        assert_eq!(blocks[0].content, "```");
    }

    #[test]
    fn pipe_tables_need_a_matching_alignment_delimiter_row() {
        let table = "| a | b |\n| --- | :-: |\n| 1 | 2 |";
        assert_eq!(
            kinds(&scan_blocks(table)),
            vec![("table", table)],
            "a valid table must stay one atomic block"
        );
        // Column count mismatch: prose, not a table.
        let mismatch = "| a | b |\n| --- |\n| 1 | 2 |";
        assert_eq!(kinds(&scan_blocks(mismatch)), vec![("prose", mismatch)]);
        // A delimiter cell that is not an alignment marker: prose too.
        let bad_cell = "| a | b |\n| --- | x |\n| 1 | 2 |";
        assert_eq!(kinds(&scan_blocks(bad_cell)), vec![("prose", bad_cell)]);
        // A header row without a pipe is not a pipe table.
        let no_pipe = "a\n---\nb";
        assert_eq!(kinds(&scan_blocks(no_pipe)), vec![("prose", no_pipe)]);
    }

    #[test]
    fn pipe_tables_allow_whitespace_outside_the_outer_pipes() {
        let table = "| a | b | \n| --- | --- |\n| 1 | 2 |";
        assert_eq!(kinds(&scan_blocks(table)), vec![("table", table)]);

        let indented = "  | a | b |\n| --- | --- |  \n| 1 | 2 |";
        assert_eq!(kinds(&scan_blocks(indented)), vec![("table", indented)]);
    }

    #[test]
    fn pipe_tables_require_top_level_indentation() {
        for text in [
            "    | a | b |\n    | - | - |\n    | 1 | 2 |",
            "\t| a | b |\n\t| - | - |\n\t| 1 | 2 |",
            "| a | b |\n    | - | - |\n| 1 | 2 |",
        ] {
            assert_eq!(kinds(&scan_blocks(text)), vec![("prose", text)]);
        }
    }

    #[test]
    fn escaped_pipes_stay_inside_their_cell() {
        let table = "| a \\| b | c |\n| --- | --- |\n| x \\| y | z |";
        assert_eq!(kinds(&scan_blocks(table)), vec![("table", table)]);
        // The escaped pipe keeps the header at two cells, so a three-cell
        // delimiter row is a mismatch rather than a table.
        let mismatch = "| a \\| b |\n| --- | --- |";
        assert_eq!(kinds(&scan_blocks(mismatch)), vec![("prose", mismatch)]);
    }

    #[test]
    fn table_body_rows_end_at_a_blank_line_heading_or_fence() {
        let table = "| a |\n| - |\n| 1 |";
        assert_eq!(
            kinds(&scan_blocks(&format!("{table}\n\nprose"))),
            vec![("table", table), ("prose", "prose")]
        );
        assert_eq!(
            kinds(&scan_blocks(&format!("{table}\n# Heading"))),
            vec![("table", table), ("heading", "# Heading")]
        );
        assert_eq!(
            kinds(&scan_blocks(&format!("{table}\n```\ncode\n```"))),
            vec![("table", table), ("fence", "```\ncode\n```")]
        );
        // A row without pipes is still a row (GFM pads and truncates cells).
        let ragged = "| a | b |\n| - | - |\nplain\n| 1 | 2 |";
        assert_eq!(kinds(&scan_blocks(ragged)), vec![("table", ragged)]);
    }

    #[test]
    fn container_markers_keep_nested_fences_and_tables_out_of_the_top_level() {
        for text in [
            "> ```\n> code\n> ```",
            "> | a | b |\n> | - | - |",
            // Four spaces is indented code, not a fence line.
            "- ```\n    code\n    ```",
        ] {
            assert_eq!(kinds(&scan_blocks(text)), vec![("prose", text)], "{text:?}");
        }
        // Within a list item, a continuation line indented by at most three
        // spaces is shaped exactly like a top-level fence. Without container
        // parsing it is read as one, the documented top-level-only scope:
        // everything after it stays inside that fence until a matching line.
        let text = "- ```\n  code\n  ```";
        assert_eq!(
            kinds(&scan_blocks(text)),
            vec![("prose", "- ```\n  code"), ("fence", "  ```")]
        );
        // A top-level 0 to 3-space GFM pipe header+delimiter pair whose first
        // cell starts with `-` (a valid alignment marker) is recognized as a
        // two-column pipe table.
        let listed_table = "- | a |\n- | - |\n- | 1 |";
        assert_eq!(
            kinds(&scan_blocks(listed_table)),
            vec![("table", listed_table)]
        );
    }

    #[test]
    fn table_cell_counting_handles_bare_and_outer_pipes() {
        assert_eq!(count_row_cells("no pipe", |_| true), None);
        assert_eq!(count_row_cells("|", |_| true), Some(1));
        assert_eq!(count_row_cells(" | ", |_| true), Some(1));
        assert_eq!(count_row_cells("||", |_| true), Some(1));
        assert_eq!(count_row_cells(" | | ", |_| true), Some(1));
        assert_eq!(count_row_cells("|||", |_| true), Some(2));
        assert_eq!(count_row_cells("|", is_delimiter_cell), None);
        assert_eq!(count_row_cells("||", is_delimiter_cell), None);
        assert_eq!(count_row_cells("| -", is_delimiter_cell), Some(1));
        assert_eq!(count_row_cells("- |", is_delimiter_cell), Some(1));
        assert_eq!(count_row_cells("| - |", is_delimiter_cell), Some(1));
        assert_eq!(count_row_cells("- | -", is_delimiter_cell), Some(2));
        assert_eq!(count_row_cells("| - | x |", is_delimiter_cell), None);
        // Bare pipes cannot form a table even when header and delimiter match in cell count.
        assert!(!table_starts("|", "|"));
        assert!(!table_starts("||", "||"));
        assert!(table_starts("| a", "| -"));
        assert!(table_starts("a |", "- |"));
    }

    #[test]
    fn physical_lines_cover_lf_crlf_and_lone_cr() {
        for text in ["a\nb\nc", "a\r\nb\r\nc", "a\rb\rc"] {
            let lines: Vec<&str> = PhysicalLines::new(text).map(|line| line.content).collect();
            assert_eq!(lines, vec!["a", "b", "c"], "{text:?}");
        }
        // No phantom line after a trailing terminator, and none for empty input.
        assert_eq!(PhysicalLines::new("a\n").count(), 1);
        assert_eq!(PhysicalLines::new("").count(), 0);
        // Byte and codepoint spans agree with the content of every line.
        let text = "é😀中\r\nsecond\nthird";
        let mut cp = 0usize;
        for line in PhysicalLines::new(text) {
            let byte_start = text
                .char_indices()
                .nth(cp)
                .map_or(text.len(), |(byte, _)| byte);
            assert_eq!(line.start, byte_start);
            assert_eq!(line.char_start, cp);
            assert_eq!(line.end, line.start + line.content.len());
            cp = line.char_next_start;
        }
        assert_eq!(cp, text.chars().count());
    }

    #[test]
    fn crlf_and_lone_cr_documents_recognize_the_same_blocks() {
        for (lf, crlf, cr) in [
            (
                "body\n# Heading\nmore",
                "body\r\n# Heading\r\nmore",
                "body\r# Heading\rmore",
            ),
            (
                "```\ncode\n```\n# H",
                "```\r\ncode\r\n```\r\n# H",
                "```\rcode\r```\r# H",
            ),
        ] {
            let expected = scan_blocks(lf);
            for text in [crlf, cr] {
                let blocks = scan_blocks(text);
                assert_eq!(blocks.len(), expected.len(), "{text:?}");
                for (block, expected_block) in blocks.iter().zip(&expected) {
                    assert_eq!(block.kind, expected_block.kind, "{text:?}");
                    // The span counts the document's own codepoints, and the
                    // content normalizes to the LF spelling of the same block.
                    assert_eq!(block.content.chars().count(), block.end - block.start);
                    let normalized = block.content.replace("\r\n", "\n").replace('\r', "\n");
                    assert_eq!(normalized, expected_block.content, "{text:?}");
                }
            }
        }
    }

    #[test]
    fn whitespace_only_lines_separate_blocks() {
        let blocks = scan_blocks("first\n   \n\t\nsecond");
        assert_eq!(
            kinds(&blocks),
            vec![("prose", "first"), ("prose", "second")]
        );
    }

    #[test]
    fn empty_and_blank_inputs_scan_to_no_blocks() {
        for text in ["", "\n", "\n\n", "   ", " \t\n \r\n"] {
            assert!(scan_blocks(text).is_empty(), "{text:?}");
        }
    }
}
