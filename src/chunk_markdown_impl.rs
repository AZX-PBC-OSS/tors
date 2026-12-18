//! Section-aware Markdown chunking: the pure-Rust core of
//! `tors.chunk_markdown`.
//!
//! The chunker walks the shared Markdown block scanner once, keeps a
//! stack of ATX heading levels so every chunk carries the `section_path` it sits
//! under, keeps fenced code blocks and GFM pipe tables whole, and packs prose
//! greedily under the caller's codepoint budget. Word-boundary overlap repeats
//! the tail of the previous chunk when the next one starts in the same section.
//!
//! # What a chunk is
//!
//! A chunk is a verbatim span of the input: `&text[chunk.start..chunk.end]` for
//! the byte offsets [`chunk_markdown`] returns, so nothing here synthesizes text
//! (no breadcrumb assembly, no rewritten headings). Leading and trailing blank
//! line separators between blocks are outside every chunk; the newlines inside a
//! chunk stay exactly where they were.
//!
//! Two documented exceptions can exceed `max_chars`:
//!
//! * An atomic block wider than the budget goes out alone as one oversized
//!   chunk. Splitting a fence or a table row would hand the caller broken
//!   Markdown, so the whole block wins over the budget. Callers that need a hard
//!   ceiling can post-split with [`crate::chunk_impl::chunk_text`].
//! * A single grapheme cluster wider than the budget (a long ZWJ emoji sequence,
//!   say) is kept whole rather than split mid-cluster, the same rule
//!   [`crate::chunk_impl::chunk_text`] applies.
//!
//! Overlap never pushes a chunk past the budget: the repeated prefix is part of
//! the chunk, so the chunk's own cut is computed from the snapped start.
//!
//! # Complexity
//!
//! Top-level blocks stream out of the internal block scanner straight into the
//! packer (no intermediate `Vec<Block>`), chunks accumulate into a single output vector (converted in place to UTF-8 byte offsets for
//! Rust callers, or returned directly in codepoint units for Python), and
//! per-block segmentation is built lazily for the active block: `sentence_bounds`
//! only when a prose block or heading actually has to be split and the block
//! could carry a sentence break, `word_bounds` only when a cut is needed or an
//! overlap snap looks in that block, and the grapheme-cluster index only for
//! hard cuts or non-ASCII boundary checks. Block segmentation is built at most
//! once per block and the grapheme index at most once per call, so
//! `overlap = max_chars - 1` stays linear: chunks are emitted as offsets, never
//! as re-materialized strings.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use crate::markdown_blocks_impl::{self, AtxHeading, Block, BlockKind};
use crate::segmentation_impl;
use crate::truncate_impl::{GraphemeIndex, char_count};

/// Why a chunking call failed: the budget arguments are unusable.
///
/// Rust callers get the typed failure instead of the panic the older chunkers
/// raise for the same conditions.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkMarkdownError {
    /// `max_chars` was zero: a non-empty chunk cannot fit in zero codepoints.
    InvalidMaxChars,
    /// `overlap` was at least `max_chars`, so a chunk could never advance.
    InvalidOverlap { overlap: usize, max_chars: usize },
}

impl fmt::Display for ChunkMarkdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChunkMarkdownError::InvalidMaxChars => write!(f, "max_chars must be >= 1"),
            ChunkMarkdownError::InvalidOverlap { overlap, max_chars } => write!(
                f,
                "overlap must be < max_chars (got overlap={overlap}, max_chars={max_chars})"
            ),
        }
    }
}

impl std::error::Error for ChunkMarkdownError {}

/// One chunk of a Markdown document: a verbatim span plus the heading path it
/// lives under.
///
/// `start` and `end` are UTF-8 byte offsets into the input text, and
/// `&text[start..end]` is the chunk's exact content. `section_path` is the
/// enclosing heading titles, outermost first, with the empty path for preamble
/// content ahead of the first heading.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkdownChunk {
    /// Byte offset of the chunk's first byte in the input.
    pub start: usize,
    /// Byte offset one past the chunk's last byte in the input.
    pub end: usize,
    /// The heading titles this chunk sits under, outermost first.
    ///
    /// Every chunk in one section shares one interned allocation, and headings
    /// with the same title text share one `Arc<str>`, so a caller caching a value
    /// per section or per title can key on that identity instead of on the
    /// strings.
    section_path: Arc<[Arc<str>]>,
    /// Dense per-call identity of the chunk's section: `0` for the preamble and
    /// `1, 2, ...` for each heading, in document order. Two sections with the
    /// same titles still get distinct ids, so sibling sections never merge.
    pub(crate) section_id: usize,
}

impl MarkdownChunk {
    /// The heading titles this chunk sits under, outermost first: empty for
    /// preamble content.
    pub fn section_path(&self) -> &[Arc<str>] {
        &self.section_path
    }
}

/// The pyo3 boundary's cached-index view of one call's chunks.
///
/// Unlike [`chunk_markdown`]'s UTF-8 byte offsets, `chunks` here keeps the
/// packer's native Python codepoint offsets intact, avoiding a
/// codepoint-to-byte-to-codepoint round-trip across the FFI boundary.
///
/// `titles` holds each distinct heading title once, addressed by the dense id
/// the packer assigned it; `section_title_ids` is indexed by the same dense
/// section id as [`MarkdownChunk::section_id`] and records the title ids of
/// that section's path outermost first. That lets the binding cache one
/// `Py<PyString>` per title and one `Py<PyTuple>` per section with O(1) Vec
/// indexing instead of hashing strings per chunk.
#[cfg(feature = "python")]
pub(crate) struct PythonChunkMarkdown {
    pub(crate) chunks: Vec<MarkdownChunk>,
    pub(crate) titles: Vec<Arc<str>>,
    pub(crate) section_title_ids: Vec<Arc<[usize]>>,
}

fn validate_budget(max_chars: usize, overlap: usize) -> Result<(), ChunkMarkdownError> {
    if max_chars == 0 {
        return Err(ChunkMarkdownError::InvalidMaxChars);
    }
    if overlap >= max_chars {
        return Err(ChunkMarkdownError::InvalidOverlap { overlap, max_chars });
    }
    Ok(())
}

/// Stream-scan and pack `text` into the chunker state. Both public spellings
/// share this one path so their packing can never drift apart.
fn pack_markdown(text: &str, max_chars: usize, overlap: usize) -> Packer<'_> {
    let mut packer = Packer::new(text, max_chars, overlap);
    packer.run();
    packer
}

/// Rewrite the emitted chunks' codepoint offsets in place to UTF-8 byte
/// offsets. Starts and ends are each strictly ascending, so two forward walks
/// convert every boundary in one pass apiece without allocating a second `Vec`.
fn finish_chunks(text: &str, mut chunks: Vec<MarkdownChunk>) -> Vec<MarkdownChunk> {
    codepoints_to_bytes(text, chunks.iter_mut().map(|chunk| &mut chunk.start));
    codepoints_to_bytes(text, chunks.iter_mut().map(|chunk| &mut chunk.end));
    chunks
}

/// The pyo3 boundary's entry point: same validation and packing as
/// [`chunk_markdown`], returning the packer's codepoint offsets directly along
/// with the dense title and section-path tables the binding caches its Python
/// strings and tuples against.
#[cfg(feature = "python")]
pub(crate) fn chunk_markdown_for_python(
    text: &str,
    max_chars: usize,
    overlap: usize,
) -> Result<PythonChunkMarkdown, ChunkMarkdownError> {
    validate_budget(max_chars, overlap)?;
    if text.trim().is_empty() {
        return Ok(PythonChunkMarkdown {
            chunks: Vec::new(),
            titles: Vec::new(),
            section_title_ids: Vec::new(),
        });
    }
    let packer = pack_markdown(text, max_chars, overlap);
    Ok(PythonChunkMarkdown {
        chunks: packer.emitted,
        titles: packer.titles.arcs,
        section_title_ids: packer.section_title_ids,
    })
}

/// Chunk `text` into section-aware spans of at most `max_chars` Unicode
/// codepoints, with `overlap` codepoints of word-aligned trailing context
/// repeated between consecutive chunks of the same section.
///
/// Returned `start` and `end` offsets are UTF-8 byte indices into `text`.
/// Only two cases can exceed `max_chars`: a single atomic block (fenced code
/// block or GFM pipe table) wider than `max_chars`, or a single grapheme
/// cluster wider than `max_chars`; both are emitted alone rather than split.
///
/// Empty and whitespace-only text returns no chunks. Both budget arguments are
/// validated before that early exit, so an unusable budget is an error no matter
/// what the text holds.
///
/// `overlap` is measured in Unicode codepoints and must be smaller than
/// `max_chars`: at `max_chars - 1` each chunk still advances by at least one
/// codepoint. Overlap is confined to one section, is never taken from an atomic
/// block or a heading line, and is declined after a chunk that itself exceeded
/// the budget or when a multi-codepoint grapheme cluster would push the chunk
/// past `max_chars`.
pub fn chunk_markdown(
    text: &str,
    max_chars: usize,
    overlap: usize,
) -> Result<Vec<MarkdownChunk>, ChunkMarkdownError> {
    validate_budget(max_chars, overlap)?;
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let packer = pack_markdown(text, max_chars, overlap);
    // The packer works in codepoints; the public Rust contract is byte offsets.
    Ok(finish_chunks(text, packer.emitted))
}

/// The section a chunk is being packed under.
struct Section {
    /// Dense per-call identity: the preamble is 0, each heading takes the next
    /// number, so identical sibling headings never merge.
    id: usize,
    /// The interned path shared by every chunk of the section.
    path: Arc<[Arc<str>]>,
    /// Open heading ancestors: `(level, interned title, dense title id)`,
    /// ascending by level. Carrying the id avoids rehashing a long ancestor
    /// title every time a child section builds its path.
    stack: Vec<(u8, Arc<str>, usize)>,
}

impl Section {
    fn preamble() -> Self {
        Self {
            id: 0,
            path: Arc::from(Vec::new()),
            stack: Vec::new(),
        }
    }
}

/// The chunk currently being packed, before it is emitted.
struct PendingChunk<'a> {
    /// Codepoint offset of the chunk's first character. It can sit before
    /// `content_start` when an overlap prefix was pulled from the previous
    /// chunk.
    start: usize,
    /// Codepoint offset where this chunk's own new content begins: the overlap
    /// prefix, when there is one, sits before it.
    content_start: usize,
    /// Codepoint offset one past the chunk's last character.
    end: usize,
    section_id: usize,
    path: Arc<[Arc<str>]>,
    /// The trailing run of prose this chunk can hand to the next chunk's
    /// overlap, if any.
    tail: Option<ProseTail<'a>>,
    /// The chunk holds only ATX heading-line content, so following prose may
    /// still ride with it.
    heading_only: bool,
}

impl PendingChunk<'_> {
    /// Does the chunk hold content of its own (beyond any overlap prefix)? An
    /// overlap prefix alone is not a chunk.
    fn has_content(&self) -> bool {
        self.end > self.content_start
    }
}

/// The trailing prose a chunk can contribute to the next chunk's overlap.
#[derive(Clone, Copy)]
struct ProseTail<'a> {
    /// The prose block the run lives in, used to segment it on demand.
    content: &'a str,
    /// Codepoint start of that block.
    block_start: usize,
    /// Codepoint offset where the trailing run starts: the start of the last
    /// prose block's consumed part, including an overlap prefix in that block,
    /// never inside an atomic block or a heading.
    run_start: usize,
}

impl<'a> ProseTail<'a> {
    fn new(block: &Block<'a>, chunk_start: usize, pos: usize) -> Self {
        Self {
            content: block.content,
            block_start: block.start,
            // Overlap from this block is part of its consumed prose. Overlap
            // from an earlier block is not, so that run starts at this block.
            run_start: if chunk_start >= block.start {
                chunk_start
            } else {
                pos
            },
        }
    }
}

/// Lazily built segmentation of the prose block the packer is currently working
/// in, keyed by the block's codepoint start (block starts are unique within a
/// document). Offsets are absolute codepoints.
struct ProseBounds<'a> {
    content: &'a str,
    block_start: usize,
    /// Whether the whole block is ASCII: computed once per block so chunk
    /// cuts never rescan the block to choose the grapheme path.
    ascii: bool,
    /// Whether this block's shape allows a sentence break at all.
    sentences_possible: bool,
    sentences: Option<Vec<(usize, usize)>>,
    words: Option<Vec<(usize, usize)>>,
    /// Word starts that are also grapheme boundaries, for overlap snapping.
    /// Cut selection needs safe ends rather than safe start/end pairs: a safe
    /// end remains valid even when its UAX segment began inside a cluster.
    word_starts: Option<Vec<usize>>,
    /// Forward-only cursors into the three boundary lists. Cut limits and
    /// overlap targets both advance monotonically within one block.
    sentence_cursor: usize,
    word_cursor: usize,
    overlap_cursor: usize,
}

impl<'a> ProseBounds<'a> {
    /// The empty slot: `block_start` past any real block start.
    const EMPTY: Self = Self {
        content: "",
        block_start: usize::MAX,
        ascii: true,
        sentences_possible: false,
        sentences: None,
        words: None,
        word_starts: None,
        sentence_cursor: 0,
        word_cursor: 0,
        overlap_cursor: 0,
    };

    fn new(content: &'a str, block_start: usize) -> Self {
        let ascii = content.is_ascii();
        Self {
            content,
            block_start,
            ascii,
            sentences_possible: sentences_possible(content, ascii),
            sentences: None,
            words: None,
            word_starts: None,
            sentence_cursor: 0,
            word_cursor: 0,
            overlap_cursor: 0,
        }
    }

    fn sentence_cut(
        &mut self,
        graphemes: Option<&GraphemeIndex>,
        from: usize,
        limit: usize,
    ) -> Option<usize> {
        let offset = self.block_start;
        let sentences = self.sentences.get_or_insert_with(|| {
            let mut bounds = shift(segmentation_impl::sentence_bounds(self.content), offset);
            if let Some(graphemes) = graphemes {
                bounds.retain(|&(_, end)| graphemes.is_boundary(end));
            }
            bounds
        });
        largest_segment_end(sentences, &mut self.sentence_cursor, from, limit)
    }

    fn words(&mut self, graphemes: Option<&GraphemeIndex>) {
        if self.words.is_some() {
            return;
        }
        let offset = self.block_start;
        let mut bounds = shift(segmentation_impl::word_bounds(self.content), offset);
        self.word_starts = Some(
            bounds
                .iter()
                .map(|&(start, _)| start)
                .filter(|&start| graphemes.is_none_or(|g| g.is_boundary(start)))
                .collect(),
        );
        if let Some(graphemes) = graphemes {
            bounds.retain(|&(_, end)| graphemes.is_boundary(end));
        }
        self.words = Some(bounds);
    }

    fn word_cut(
        &mut self,
        graphemes: Option<&GraphemeIndex>,
        from: usize,
        limit: usize,
    ) -> Option<usize> {
        self.words(graphemes);
        largest_segment_end(
            self.words.as_deref().unwrap_or(&[]),
            &mut self.word_cursor,
            from,
            limit,
        )
    }

    fn overlap_start(&mut self, graphemes: Option<&GraphemeIndex>, target: usize) -> Option<usize> {
        self.words(graphemes);
        first_start_at_or_after(
            self.word_starts.as_deref().unwrap_or(&[]),
            &mut self.overlap_cursor,
            target,
        )
    }
}

/// The zero-divergence ASCII gate for the sentence level: a pure-ASCII span with
/// none of `.`, `!`, `?`, `\r`, or `\n` cannot hold a sentence boundary, so the
/// sentence walk is skipped and the word walk answers directly. Non-ASCII text
/// always pays the sentence walk (its terminators are not byte-checkable).
fn sentences_possible(content: &str, ascii: bool) -> bool {
    let bytes = content.as_bytes();
    !ascii
        || memchr::memchr3(b'.', b'!', b'?', bytes).is_some()
        || memchr::memchr2(b'\r', b'\n', bytes).is_some()
}

fn shift(bounds: Vec<(usize, usize)>, offset: usize) -> Vec<(usize, usize)> {
    bounds
        .into_iter()
        .map(|(start, end)| (start + offset, end + offset))
        .collect()
}

/// The largest segment end in `(from, limit]`, or `None`. `limit` never
/// decreases within one block, so every boundary is inspected at most once.
fn largest_segment_end(
    bounds: &[(usize, usize)],
    cursor: &mut usize,
    from: usize,
    limit: usize,
) -> Option<usize> {
    while *cursor < bounds.len() && bounds[*cursor].1 <= limit {
        *cursor += 1;
    }
    if *cursor == 0 {
        return None;
    }
    let end = bounds[*cursor - 1].1;
    (end > from).then_some(end)
}

/// The first grapheme-safe word start at or after `target`, or `None` when no
/// later start remains in the block. `target` never decreases within a block.
fn first_start_at_or_after(starts: &[usize], cursor: &mut usize, target: usize) -> Option<usize> {
    while *cursor < starts.len() && starts[*cursor] < target {
        *cursor += 1;
    }
    starts.get(*cursor).copied()
}

/// Rewrite ascending codepoint offsets into byte offsets in one forward walk.
fn codepoints_to_bytes<'a>(text: &str, boundaries: impl IntoIterator<Item = &'a mut usize>) {
    if text.is_ascii() {
        return;
    }
    let mut chars = 0usize;
    let mut byte = 0usize;
    for boundary in boundaries {
        while chars < *boundary {
            let Some(ch) = text[byte..].chars().next() else {
                break;
            };
            byte += ch.len_utf8();
            chars += 1;
        }
        *boundary = byte;
    }
}

/// Interned heading titles: repeated titles share one `Arc<str>` and one dense
/// id, so both the Rust section paths and the Python boundary's cache tables
/// address a title without hashing its text per chunk.
struct TitleTable<'a> {
    ids: HashMap<&'a str, usize>,
    arcs: Vec<Arc<str>>,
}

impl<'a> TitleTable<'a> {
    fn new() -> Self {
        Self {
            ids: HashMap::new(),
            arcs: Vec::new(),
        }
    }

    fn intern(&mut self, title: &'a str) -> (Arc<str>, usize) {
        if let Some(&id) = self.ids.get(title) {
            return (Arc::clone(&self.arcs[id]), id);
        }
        let id = self.arcs.len();
        let interned: Arc<str> = Arc::from(title);
        self.ids.insert(title, id);
        self.arcs.push(Arc::clone(&interned));
        (interned, id)
    }
}

/// The packing state for one call.
struct Packer<'a> {
    text: &'a str,
    max_chars: usize,
    overlap: usize,
    section: Section,
    pending: Option<PendingChunk<'a>>,
    emitted: Vec<MarkdownChunk>,
    /// The trailing prose run of the most recently emitted chunk, available for
    /// overlap into the next chunk of the same section.
    previous_tail: Option<ProseTail<'a>>,
    /// Interned heading titles, shared across sections with the same title.
    titles: TitleTable<'a>,
    /// Per dense section id, the title ids of its path outermost first. Built
    /// only for the pyo3 boundary, which caches one Python tuple per section.
    #[cfg(feature = "python")]
    section_title_ids: Vec<Arc<[usize]>>,
    bounds: ProseBounds<'a>,
    graphemes: Option<GraphemeIndex>,
}

impl<'a> Packer<'a> {
    fn new(text: &'a str, max_chars: usize, overlap: usize) -> Self {
        Self {
            text,
            max_chars,
            overlap,
            section: Section::preamble(),
            pending: None,
            emitted: Vec::new(),
            previous_tail: None,
            titles: TitleTable::new(),
            #[cfg(feature = "python")]
            section_title_ids: vec![Arc::from(Vec::<usize>::new())],
            bounds: ProseBounds::EMPTY,
            graphemes: None,
        }
    }

    fn run(&mut self) {
        for block in markdown_blocks_impl::BlockScanner::new(self.text) {
            if let BlockKind::Heading(heading) = block.kind {
                self.flush();
                self.enter_section(&heading);
                self.pack_prose(&block, true);
            } else if block.is_atomic() {
                self.pack_atomic(&block);
            } else {
                self.pack_prose(&block, false);
            }
        }
        self.flush();
    }

    /// Start a new section at `heading`: pop the ancestors the heading closes,
    /// push its own title unless it is empty, and rebuild the interned path.
    fn enter_section(&mut self, heading: &AtxHeading<'a>) {
        self.section.id += 1;
        while self
            .section
            .stack
            .last()
            .is_some_and(|&(level, _, _)| level >= heading.level)
        {
            self.section.stack.pop();
        }
        if !heading.title.is_empty() {
            let (title, title_id) = self.titles.intern(heading.title);
            self.section.stack.push((heading.level, title, title_id));
        }
        self.section.path = self
            .section
            .stack
            .iter()
            .map(|(_, title, _)| Arc::clone(title))
            .collect();
        #[cfg(feature = "python")]
        {
            let title_ids: Vec<usize> = self
                .section
                .stack
                .iter()
                .map(|(_, _, title_id)| *title_id)
                .collect();
            self.section_title_ids.push(Arc::from(title_ids));
        }
    }

    /// Pack one prose block (or one ATX heading line, when `heading_line`), as
    /// much of it as the budget allows per chunk.
    fn pack_prose(&mut self, block: &Block<'a>, heading_line: bool) {
        let mut pos = block.start;
        while pos < block.end {
            let start = match &self.pending {
                Some(pending) => pending.start,
                None => self.open_at(pos, heading_line),
            };
            let limit = start.saturating_add(self.max_chars);
            if block.end <= limit {
                if let Some(pending) = self.pending.as_mut() {
                    pending.end = block.end;
                    pending.heading_only = heading_line;
                    pending.tail =
                        (!heading_line).then_some(ProseTail::new(block, pending.start, pos));
                }
                return;
            }
            let heading_only = self
                .pending
                .as_ref()
                .is_some_and(|pending| pending.heading_only);
            let has_content = self.pending.as_ref().is_some_and(PendingChunk::has_content);
            // Every branch that keeps the chunk open must be able to produce a
            // cut, or the loop below would reopen the same empty chunk forever:
            // so a chunk with no content of its own always takes a cut, falling
            // back to one whole grapheme cluster when no sentence or word
            // boundary fits.
            let cut = if !has_content {
                // The overlap snap only ever lands close enough that new content
                // still fits (see `overlap_start`), so this window is never
                // inverted.
                debug_assert!(
                    limit > pos,
                    "an empty chunk's budget always leaves room for content"
                );
                match self.prose_cut(block, pos, limit) {
                    Some(cut) => Some(cut),
                    None => {
                        let cut = self.hard_cut(pos, limit);
                        if cut > limit && start < pos {
                            // A multi-codepoint grapheme cluster at `pos` did
                            // not fit behind the overlap prefix: decline the
                            // overlap so the cluster fits within `max_chars` (or
                            // goes out alone if wider than `max_chars`).
                            if let Some(pending) = self.pending.as_mut() {
                                pending.start = pos;
                            }
                            continue;
                        }
                        Some(cut)
                    }
                }
            } else if heading_only && limit > pos {
                // The heading rides with its opening content, even though the
                // whole block does not fit: a lone heading chunk buys the caller
                // nothing. When no boundary fits, the next pass flushes the
                // heading and splits the rest from an empty chunk.
                self.prose_cut(block, pos, limit)
            } else {
                None
            };
            let Some(cut) = cut else {
                // The open chunk has no room left: close it and start the next.
                self.flush();
                continue;
            };
            if let Some(pending) = self.pending.as_mut() {
                pending.end = cut;
                pending.heading_only = false;
                pending.tail = (!heading_line).then_some(ProseTail::new(block, pending.start, pos));
            }
            if cut == block.end {
                return;
            }
            self.flush();
            pos = cut;
        }
    }

    /// Pack one atomic block, keeping it whole.
    fn pack_atomic(&mut self, block: &Block<'a>) {
        let length = block.end - block.start;
        if length > self.max_chars {
            // The documented single-block budget exception: the block goes out
            // alone, with no overlap prefix to make it even longer.
            self.flush();
            self.emit_atomic(block.start, block.end);
            return;
        }
        let fits = self
            .pending
            .as_ref()
            .is_some_and(|pending| block.end <= pending.start.saturating_add(self.max_chars));
        if fits {
            if let Some(pending) = self.pending.as_mut() {
                pending.end = block.end;
                // An atomic block never contributes overlap context: repeating
                // half a fence or a table row would hand back broken Markdown.
                pending.tail = None;
                pending.heading_only = false;
            }
            return;
        }
        self.flush();
        let start = self.overlap_start(block.start);
        // The overlap prefix is declined when it would leave no room for the
        // whole block.
        let start = if block.end - start <= self.max_chars {
            start
        } else {
            block.start
        };
        self.pending = Some(PendingChunk {
            start,
            content_start: block.start,
            end: block.end,
            section_id: self.section.id,
            path: Arc::clone(&self.section.path),
            tail: None,
            heading_only: false,
        });
    }

    fn emit_atomic(&mut self, start: usize, end: usize) {
        self.emitted.push(MarkdownChunk {
            start,
            end,
            section_path: Arc::clone(&self.section.path),
            section_id: self.section.id,
        });
        self.previous_tail = None;
    }

    /// Open a chunk whose content starts at `content_start`, pulling an overlap
    /// prefix from the previous chunk when the section and its tail allow it.
    /// Returns the chunk's start, which is where the caller's budget begins.
    fn open_at(&mut self, content_start: usize, heading_only: bool) -> usize {
        let start = self.overlap_start(content_start);
        self.pending = Some(PendingChunk {
            start,
            content_start,
            end: content_start,
            section_id: self.section.id,
            path: Arc::clone(&self.section.path),
            tail: None,
            heading_only,
        });
        start
    }

    /// Emit the open chunk, if it holds any content of its own. A chunk made only
    /// of an overlap prefix is not a chunk: it contains nothing the previous chunk
    /// did not already carry.
    fn flush(&mut self) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        if !pending.has_content() {
            return;
        }
        debug_assert!(
            pending.end > pending.start,
            "a packed chunk always spans at least one codepoint"
        );
        // A chunk that itself exceeded the budget (an oversized grapheme
        // cluster) has no context worth repeating.
        let oversized = pending.end.saturating_sub(pending.start) > self.max_chars;
        self.emitted.push(MarkdownChunk {
            start: pending.start,
            end: pending.end,
            section_path: pending.path,
            section_id: pending.section_id,
        });
        self.previous_tail = if oversized { None } else { pending.tail };
    }

    /// The start the next chunk should take: `content_start`, or a word-aligned
    /// position inside the previous chunk's trailing prose when overlap applies.
    fn overlap_start(&mut self, content_start: usize) -> usize {
        if self.overlap == 0 {
            return content_start;
        }
        let Some(previous) = self.emitted.last() else {
            return content_start;
        };
        let previous_start = previous.start;
        let previous_end = previous.end;
        let same_section = previous.section_id == self.section.id;
        let tail = self.previous_tail;
        if !same_section {
            return content_start;
        }
        let Some(tail) = tail else {
            return content_start;
        };
        // The overlap window is the previous chunk's trailing `overlap`
        // codepoints, never reaching back past the trailing prose run.
        let target = previous_end
            .saturating_sub(self.overlap)
            .max(tail.run_start);
        let ascii = self.bounds_for(tail.content, tail.block_start).ascii;
        if !ascii {
            self.ensure_graphemes();
        }
        let graphemes = if ascii { None } else { self.graphemes.as_ref() };
        let bounds = &mut self.bounds;
        let Some(candidate) = bounds.overlap_start(graphemes, target) else {
            return content_start;
        };
        // Strict forward progress and a usable budget, all O(1): the next chunk
        // must start after the previous one started, must not start at or past the
        // content it is meant to introduce, and must still have room for that
        // content inside the budget. The last clause matters when a separator run
        // between two blocks is wider than the budget the overlap leaves: snapping
        // back across it would put the chunk's cut window behind its own content
        // start and emit a chunk far past `max_chars`.
        let progress = candidate > previous_start
            && candidate < content_start
            && content_start - candidate < self.max_chars;
        if progress { candidate } else { content_start }
    }

    /// The segmentation of the prose block starting at `block_start`, built on
    /// first use and kept while the packer works in that block.
    fn bounds_for(&mut self, content: &'a str, block_start: usize) -> &mut ProseBounds<'a> {
        if self.bounds.block_start != block_start {
            self.bounds = ProseBounds::new(content, block_start);
        }
        &mut self.bounds
    }

    /// The best sentence-first cut of `block` in `(pos, limit]`, or `None` when
    /// no sentence or word boundary fits.
    fn prose_cut(&mut self, block: &Block<'a>, pos: usize, limit: usize) -> Option<usize> {
        let ascii = self.bounds_for(block.content, block.start).ascii;
        if !ascii {
            self.ensure_graphemes();
        }
        let graphemes = if ascii { None } else { self.graphemes.as_ref() };
        let bounds = &mut self.bounds;
        if bounds.sentences_possible
            && let Some(cut) = bounds.sentence_cut(graphemes, pos, limit)
        {
            return Some(cut);
        }
        bounds.word_cut(graphemes, pos, limit)
    }

    fn ensure_graphemes(&mut self) {
        if self.graphemes.is_some() {
            return;
        }
        let total = char_count(self.text);
        self.graphemes = Some(GraphemeIndex::build(self.text, total));
    }

    /// The largest grapheme-cluster-safe cut of the window `[start, limit]`,
    /// keeping one oversized cluster whole.
    fn hard_cut(&mut self, start: usize, limit: usize) -> usize {
        self.ensure_graphemes();
        self.graphemes
            .as_ref()
            .expect("the grapheme index was built above")
            .hard_cut(start, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(text: &str, max_chars: usize, overlap: usize) -> Vec<MarkdownChunk> {
        chunk_markdown(text, max_chars, overlap).expect("the budget is valid")
    }

    fn slices<'a>(text: &'a str, chunks: &[MarkdownChunk]) -> Vec<&'a str> {
        chunks
            .iter()
            .map(|chunk| &text[chunk.start..chunk.end])
            .collect()
    }

    fn paths(chunks: &[MarkdownChunk]) -> Vec<Vec<String>> {
        chunks
            .iter()
            .map(|chunk| {
                chunk
                    .section_path()
                    .iter()
                    .map(|title| title.to_string())
                    .collect()
            })
            .collect()
    }

    /// The invariants every result must satisfy: real spans, non-empty chunks,
    /// starts and ends each strictly advancing, and a heading path no deeper than
    /// six levels.
    fn assert_well_formed(text: &str, chunks: &[MarkdownChunk]) {
        let mut previous: Option<(usize, usize)> = None;
        for chunk in chunks {
            assert!(
                chunk.start < chunk.end,
                "empty or reversed chunk {chunk:?} in {text:?}"
            );
            assert!(
                chunk.end <= text.len(),
                "chunk past the text end: {chunk:?} in {text:?}"
            );
            assert!(
                text.is_char_boundary(chunk.start) && text.is_char_boundary(chunk.end),
                "chunk on a non-boundary offset: {chunk:?} in {text:?}"
            );
            if let Some((previous_start, previous_end)) = previous {
                assert!(
                    chunk.start > previous_start && chunk.end > previous_end,
                    "chunks did not strictly advance: {chunk:?} after ({previous_start}, \
                     {previous_end}) in {text:?}"
                );
            }
            assert!(
                chunk.section_path().len() <= 6,
                "section path deeper than six levels: {chunk:?}"
            );
            previous = Some((chunk.start, chunk.end));
        }
    }

    #[test]
    fn budget_arguments_are_validated_before_the_empty_text_exit() {
        assert_eq!(
            chunk_markdown("", 0, 0),
            Err(ChunkMarkdownError::InvalidMaxChars)
        );
        assert_eq!(
            chunk_markdown("   ", 5, 5),
            Err(ChunkMarkdownError::InvalidOverlap {
                overlap: 5,
                max_chars: 5
            })
        );
        assert_eq!(
            chunk_markdown("text", 3, 9),
            Err(ChunkMarkdownError::InvalidOverlap {
                overlap: 9,
                max_chars: 3
            })
        );
        assert_eq!(
            ChunkMarkdownError::InvalidMaxChars.to_string(),
            "max_chars must be >= 1"
        );
        assert_eq!(
            ChunkMarkdownError::InvalidOverlap {
                overlap: 4,
                max_chars: 4
            }
            .to_string(),
            "overlap must be < max_chars (got overlap=4, max_chars=4)"
        );
    }

    #[test]
    fn empty_and_whitespace_only_text_chunks_to_nothing() {
        for text in ["", "\n", "   \n\t\r\n", " \u{a0} "] {
            assert!(chunk(text, 5, 0).is_empty(), "{text:?}");
        }
    }

    #[test]
    fn preamble_content_has_an_empty_section_path() {
        let text = "intro paragraph\n\n# Title\n\nbody";
        let chunks = chunk(text, 1000, 0);
        assert_eq!(
            slices(text, &chunks),
            vec!["intro paragraph", "# Title\n\nbody"]
        );
        assert_eq!(
            paths(&chunks),
            vec![Vec::<String>::new(), vec!["Title".to_string()]]
        );
    }

    #[test]
    fn heading_stack_transitions_track_the_section_path() {
        let text = "# One\n\na\n\n### Three\n\nb\n\n## Two\n\nc\n\n# Again\n\nd";
        let chunks = chunk(text, 1000, 0);
        assert_eq!(
            paths(&chunks),
            vec![
                vec!["One"],
                vec!["One", "Three"],
                vec!["One", "Two"],
                vec!["Again"],
            ]
        );
    }

    #[test]
    fn empty_headings_are_omitted_from_the_section_path() {
        // `##` and `## ###` have no title: they close open headings at the same
        // or deeper level and add nothing, rather than contributing an empty
        // breadcrumb segment.
        let text = "# A\n\n##\n\nx\n\n## ###\n\ny";
        let chunks = chunk(text, 1000, 0);
        assert_eq!(paths(&chunks), vec![vec!["A"], vec!["A"], vec!["A"]]);
        assert_eq!(slices(text, &chunks), vec!["# A", "##\n\nx", "## ###\n\ny"]);

        let same_level = "# A\n## Old\n## \nbody";
        let same_level_chunks = chunk(same_level, 1000, 0);
        assert_eq!(
            paths(&same_level_chunks),
            vec![vec!["A"], vec!["A", "Old"], vec!["A"]]
        );
        assert_eq!(
            slices(same_level, &same_level_chunks),
            vec!["# A", "## Old", "## \nbody"]
        );
    }

    #[test]
    fn duplicate_sibling_headings_get_distinct_sections() {
        let text = "## Notes\n\na\n\n## Notes\n\nb";
        let chunks = chunk(text, 1000, 0);
        assert_eq!(paths(&chunks), vec![vec!["Notes"], vec!["Notes"]]);
        let ids: Vec<usize> = chunks.iter().map(|chunk| chunk.section_id).collect();
        assert_eq!(ids, vec![1, 2]);
        // Same title text, so the interned title allocation is shared.
        assert!(Arc::ptr_eq(
            &chunks[0].section_path()[0],
            &chunks[1].section_path()[0]
        ));
    }

    #[test]
    fn heading_only_sections_emit_heading_only_chunks() {
        // Consecutive headings, a trailing heading, and a heading with no
        // content: each heading line is content, so nothing is dropped.
        let text = "# A\n## B\nBody\n\n# Empty";
        let chunks = chunk(text, 1000, 0);
        assert_eq!(slices(text, &chunks), vec!["# A", "## B\nBody", "# Empty"]);
        assert_eq!(
            paths(&chunks),
            vec![vec!["A"], vec!["A", "B"], vec!["Empty"]]
        );
    }

    #[test]
    fn a_heading_rides_with_its_opening_prose() {
        // The heading plus the first words of its paragraph share a chunk even
        // though the paragraph does not fit, instead of an orphan heading chunk.
        let text = "# Heading\nalpha beta gamma delta";
        let chunks = chunk(text, 20, 0);
        assert_eq!(
            slices(text, &chunks),
            vec!["# Heading\nalpha beta", " gamma delta"]
        );
        assert!(chunks[0].section_path()[0].as_ref() == "Heading");
        assert!(chunks[1].section_path()[0].as_ref() == "Heading");
        assert!(Arc::ptr_eq(
            &chunks[0].section_path,
            &chunks[1].section_path
        ));
    }

    #[test]
    fn fenced_code_blocks_and_pipe_tables_stay_whole() {
        let text = "intro\n\n```python\ndef f():\n    return 1\n```\n\n| a | b |\n| - | - |\n| 1 | 2 |\n\noutro";
        let chunks = chunk(text, 1000, 0);
        assert_eq!(slices(text, &chunks), vec![text]);
        // A budget that fits the prose but not the fence still keeps the fence
        // in one piece.
        let chunks = chunk(text, 20, 0);
        assert_well_formed(text, &chunks);
        let fence = "```python\ndef f():\n    return 1\n```";
        let table = "| a | b |\n| - | - |\n| 1 | 2 |";
        let chunks_text = slices(text, &chunks);
        assert!(
            chunks_text.contains(&fence),
            "the fence was split: {chunks_text:?}"
        );
        assert!(
            chunks_text.contains(&table),
            "the table was split: {chunks_text:?}"
        );
    }

    #[test]
    fn an_oversized_atomic_block_goes_out_alone() {
        let fence = "```\nline one\nline two\nline three\n```";
        let table = "| a | b |\n| - | - |\n| one | two |\n| three | four |";
        for text in [
            format!("before\n\n{fence}\n\nafter"),
            format!("before\n\n{table}\n\nafter"),
        ] {
            let chunks = chunk(&text, 10, 0);
            assert_well_formed(&text, &chunks);
            let slices = slices(&text, &chunks);
            assert!(
                slices.contains(&fence) || slices.contains(&table),
                "the oversized block was cut: {slices:?}"
            );
            assert!(chunks.len() >= 3, "expected the block alone: {slices:?}");
        }
    }

    #[test]
    fn oversized_prose_splits_at_sentence_boundaries_first() {
        // "A. B. " is a sentence end inside the budget while the word level
        // would have run on to "C.", so the sentence boundary wins.
        let text = "A. B. C. D";
        let chunks = chunk(text, 8, 0);
        assert_eq!(slices(text, &chunks)[0], "A. B. ");
        assert_eq!(slices(text, &chunks), vec!["A. B. ", "C. D"]);
    }

    #[test]
    fn oversized_prose_without_sentence_breaks_splits_at_word_boundaries() {
        let text = "alpha beta gamma delta";
        let chunks = chunk(text, 12, 0);
        assert_eq!(slices(text, &chunks), vec!["alpha beta ", "gamma delta"]);
        // Every prose chunk stays inside the budget.
        for chunk in &chunks {
            assert!(text[chunk.start..chunk.end].chars().count() <= 12);
        }
    }

    #[test]
    fn oversized_single_words_fall_back_to_whole_grapheme_clusters() {
        // A ZWJ family emoji is one seven-codepoint cluster: a one-codepoint
        // budget keeps each cluster whole rather than splitting it.
        let text = "👨‍👩‍👧‍👦👨‍👩‍👧‍👦";
        let chunks = chunk(text, 1, 0);
        assert_eq!(chunks.len(), 2);
        assert_eq!(slices(text, &chunks), vec!["👨‍👩‍👧‍👦", "👨‍👩‍👧‍👦"]);
        // Combining marks stay with their base character too.
        let text = "e\u{301}e\u{301}e\u{301}";
        let chunks = chunk(text, 1, 0);
        assert_well_formed(text, &chunks);
        assert!(
            slices(text, &chunks)
                .iter()
                .all(|slice| *slice == "e\u{301}"),
            "{:?}",
            slices(text, &chunks)
        );
    }

    #[test]
    fn word_boundaries_never_split_a_combining_grapheme_cluster() {
        // Thai SARA AM is a separate UAX word segment but combines with the
        // preceding base into one grapheme cluster. The word-level cut must
        // reject that internal edge and keep the cluster whole.
        let text = "0\u{0e33}";
        let chunks = chunk(text, 1, 0);
        assert_eq!(slices(text, &chunks), vec![text]);
    }

    #[test]
    fn overlap_never_starts_inside_a_combining_grapheme_cluster() {
        let text = "a 0\u{0e33} b c d";
        for max_chars in 2..=6 {
            for overlap in 1..max_chars {
                let chunks = chunk(text, max_chars, overlap);
                assert!(
                    chunks.len() > 1,
                    "overlap was not exercised at max_chars={max_chars}, overlap={overlap}"
                );
                for chunk in chunks {
                    let slice = &text[chunk.start..chunk.end];
                    assert_eq!(
                        slice.contains('0'),
                        slice.contains('\u{0e33}'),
                        "the cluster split at max_chars={max_chars}, overlap={overlap}: {slice:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_heading_wider_than_the_budget_still_advances_past_its_own_words() {
        // A heading line with no word boundary inside the budget must fall back
        // to a grapheme cut instead of reopening an empty chunk forever.
        for (text, max_chars) in [
            ("# Heading", 1),
            ("# Supercalifragilisticexpialidocious", 8),
            ("## ###", 2),
            ("###### tight", 3),
        ] {
            let chunks = chunk(text, max_chars, 0);
            assert_well_formed(text, &chunks);
            assert!(
                !chunks.is_empty(),
                "an oversized heading produced no chunks: {text:?}"
            );
        }
    }

    #[test]
    fn a_budget_of_one_still_advances_through_every_shape() {
        for text in [
            "# A\n\nbody text here",
            "```\ncode\n```",
            "| a | b |\n| - | - |\n| 1 | 2 |",
            "👨‍👩‍👧‍👦 mixed 👨‍👩‍👧‍👦",
            "é😀中",
        ] {
            let chunks = chunk(text, 1, 0);
            assert_well_formed(text, &chunks);
            assert!(!chunks.is_empty());
        }
    }

    #[test]
    fn an_unclosed_fence_runs_to_the_end_of_the_document_as_one_chunk() {
        let text = "intro\n\n```python\ndef broken(:\n    pass";
        let chunks = chunk(text, 12, 0);
        assert_well_formed(text, &chunks);
        let slices = slices(text, &chunks);
        assert_eq!(slices, vec!["intro", "```python\ndef broken(:\n    pass"]);
    }

    #[test]
    fn raw_inline_markup_reaches_the_section_path_verbatim() {
        let text = "# *Emphasis* and `code` &amp;\n\nbody";
        let chunks = chunk(text, 1000, 0);
        assert_eq!(
            chunks[0].section_path()[0].as_ref(),
            "*Emphasis* and `code` &amp;"
        );
        assert_eq!(slices(text, &chunks), vec![text]);
    }

    #[test]
    fn chunk_offsets_are_utf8_byte_offsets() {
        let text = "# Séction 😀\n\nVoilà le contenu: é😀中.";
        let chunks = chunk(text, 12, 0);
        assert_well_formed(text, &chunks);
        assert_eq!(chunks[0].section_path()[0].as_ref(), "Séction 😀");
        // The spans are byte offsets: `end - start` counts bytes, not codepoints.
        let first = &text[chunks[0].start..chunks[0].end];
        assert_eq!(first, "# Séction 😀");
        assert_eq!(first.len(), chunks[0].end - chunks[0].start);
        assert_ne!(first.chars().count(), chunks[0].end - chunks[0].start);
    }

    #[test]
    fn crlf_and_lone_cr_documents_chunk_by_their_endings() {
        for text in [
            "# T\r\n\r\nbody one\r\n\r\nbody two",
            "# T\r\rbody one\r\rbody two",
        ] {
            let chunks = chunk(text, 1000, 0);
            assert_well_formed(text, &chunks);
            assert_eq!(chunks.len(), 1);
            assert_eq!(chunks[0].section_path()[0].as_ref(), "T");
            assert_eq!(slices(text, &chunks), vec![text]);
        }
    }

    #[test]
    fn overlap_repeats_word_aligned_context_inside_a_section() {
        let text = "alpha beta gamma delta epsilon zeta eta theta";
        let chunks = chunk(text, 18, 6);
        assert_well_formed(text, &chunks);
        let slices = slices(text, &chunks);
        assert!(chunks.len() > 1);
        // Every chunk after the first starts with content the previous chunk
        // also held: the repeated tail is real text, never a re-materialized
        // summary.
        for pair in slices.windows(2) {
            assert!(
                pair[0].contains(pair[1].trim_start().split(' ').next().unwrap()),
                "no overlap between {:?} and {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn overlap_uses_the_previous_chunks_full_trailing_prose() {
        let text = "aaa bbb ccc ddd eee fff";
        let chunks = chunk(text, 10, 7);
        let slices = slices(text, &chunks);
        assert_eq!(
            &slices[..3],
            &["aaa bbb ", " bbb ccc ", " ccc ddd "],
            "overlap must remain available when the previous chunk already starts with overlap"
        );
    }

    #[test]
    fn overlap_never_crosses_a_section_boundary() {
        let text = "# One\nalpha beta gamma delta epsilon\n\n# Two\nalpha beta gamma delta epsilon";
        let second_heading = text
            .find("# Two")
            .expect("the second heading is in the text");
        let chunks = chunk(text, 16, 10);
        assert_well_formed(text, &chunks);
        assert!(chunks.len() > 2, "expected several chunks: {chunks:?}");
        for chunk in &chunks {
            let slice = &text[chunk.start..chunk.end];
            match chunk.section_id {
                1 => assert!(
                    chunk.end <= second_heading,
                    "a first-section chunk reached into the second: {slice:?}"
                ),
                2 => assert!(
                    chunk.start >= second_heading,
                    "a second-section chunk repeated the first section: {slice:?}"
                ),
                other => panic!("unexpected section id {other}"),
            }
            let expected_title = if chunk.section_id == 1 { "One" } else { "Two" };
            assert_eq!(chunk.section_path()[0].as_ref(), expected_title);
        }
    }

    #[test]
    fn overlap_never_duplicates_an_atomic_block() {
        let text = "alpha beta gamma\n\n```\ncode line\n```\n\ndelta epsilon zeta";
        let chunks = chunk(text, 16, 8);
        assert_well_formed(text, &chunks);
        let fence = "```\ncode line\n```";
        let occurrences = slices(text, &chunks)
            .iter()
            .filter(|slice| slice.contains(fence))
            .count();
        assert_eq!(
            occurrences,
            1,
            "the fence was repeated: {:?}",
            slices(text, &chunks)
        );
        // A chunk that starts right after a fence starts with fresh prose, not
        // with a repeated fence tail.
        for chunk in &chunks {
            let slice = &text[chunk.start..chunk.end];
            assert!(!slice.starts_with("```") || slice.contains("code line"));
        }
    }

    #[test]
    fn overlap_stays_strictly_forward_at_the_maximum_overlap() {
        let text = "aaaa bbb ccc ddd";
        let max_chars = 9;
        let chunks = chunk(text, max_chars, max_chars - 1);
        assert_well_formed(text, &chunks);
        assert_eq!(
            &slices(text, &chunks)[..2],
            &["aaaa bbb ", " bbb ccc "],
            "the maximum-overlap snap was not exercised"
        );
        for chunk in &chunks {
            assert!(
                chunk.end - chunk.start <= max_chars,
                "overlap pushed a chunk past the budget: {:?}",
                &text[chunk.start..chunk.end]
            );
        }
        // One codepoint of new content per chunk at worst, so the loop is
        // bounded by the text length.
        assert!(chunks.len() <= text.len());
    }

    #[test]
    fn maximum_overlap_preserves_codepoint_budgets_with_multibyte_text() {
        let text = "é😀中 alpha βγδ εζη 漢字テスト";
        let max_chars = 7;
        let chunks = chunk(text, max_chars, max_chars - 1);
        assert_well_formed(text, &chunks);
        assert!(
            chunks.len() > 1,
            "expected multiple chunks at maximum overlap"
        );
        for chunk in chunks {
            let slice = &text[chunk.start..chunk.end];
            assert!(
                slice.chars().count() <= max_chars,
                "a multibyte chunk exceeded the codepoint budget: {slice:?}"
            );
        }
    }

    #[test]
    fn overlap_declines_when_multi_codepoint_grapheme_would_exceed_budget() {
        // Combining mark: overlap leaves 1 codepoint before `e\u{0301}` (2
        // codepoints). Overlap declines so `e\u{0301}` fits inside max_chars=6.
        let combining = "a bbb e\u{0301}";
        let chunks = chunk(combining, 6, 5);
        assert_well_formed(combining, &chunks);
        assert_eq!(slices(combining, &chunks), vec!["a bbb ", "e\u{0301}"]);
        for c in &chunks {
            assert!(combining[c.start..c.end].chars().count() <= 6);
        }

        // CRLF cluster: `\r\n` is a single 2-codepoint grapheme cluster.
        let crlf = "a bbb \r\nc";
        let chunks = chunk(crlf, 6, 5);
        assert_well_formed(crlf, &chunks);
        for c in &chunks {
            assert!(
                crlf[c.start..c.end].chars().count() <= 6,
                "CRLF cluster overran budget: {:?}",
                &crlf[c.start..c.end]
            );
        }

        // Oversized ZWJ family emoji (7 codepoints) under max_chars=6,
        // overlap=5: emitted alone without an overlap prefix.
        let family = "👨\u{200d}👩\u{200d}👧\u{200d}👦";
        let zwj = format!("a bbb {family}");
        let chunks = chunk(&zwj, 6, 5);
        assert_well_formed(&zwj, &chunks);
        assert_eq!(slices(&zwj, &chunks), vec!["a bbb ", family]);

        // Fitting ZWJ family emoji (7 codepoints) under max_chars=8, overlap=7:
        // overlap leaves 1 codepoint, so overlap declines and the emoji fits in 8.
        let zwj_fit = format!("a bbbbb {family}");
        let chunks = chunk(&zwj_fit, 8, 7);
        assert_well_formed(&zwj_fit, &chunks);
        assert_eq!(slices(&zwj_fit, &chunks), vec!["a bbbbb ", family]);
        for c in &chunks {
            assert!(zwj_fit[c.start..c.end].chars().count() <= 8);
        }
    }

    #[cfg(feature = "python")]
    #[test]
    fn python_codepoint_offsets_match_rust_byte_offsets() {
        let cases = [
            "# Title\n\nalpha beta gamma delta",
            "# Séction 😀\n\nVoilà le contenu: é😀中.",
            "# Combining\n\na bbb e\u{0301} 0\u{0e33} 漢字テスト",
            "# Emoji 👨\u{200d}👩\u{200d}👧\u{200d}👦\n\n👨\u{200d}👩\u{200d}👧\u{200d}👦 alpha beta\n\n```\ncode 😀\n```",
        ];
        for text in cases {
            let char_bytes: Vec<usize> = text
                .char_indices()
                .map(|(byte, _)| byte)
                .chain(std::iter::once(text.len()))
                .collect();
            for (max_chars, overlap) in [(6, 0), (6, 5), (12, 3), (1000, 0)] {
                let rust_chunks = chunk_markdown(text, max_chars, overlap).expect("valid budget");
                let py_out =
                    chunk_markdown_for_python(text, max_chars, overlap).expect("valid budget");
                assert_eq!(rust_chunks.len(), py_out.chunks.len());
                for (rc, pc) in rust_chunks.iter().zip(&py_out.chunks) {
                    assert_eq!(
                        &text[char_bytes[pc.start]..char_bytes[pc.end]],
                        &text[rc.start..rc.end],
                        "slice mismatch on {text:?} at max_chars={max_chars}, overlap={overlap}"
                    );
                    assert_eq!(rc.section_id, pc.section_id);
                    let py_path: Vec<&str> = py_out.section_title_ids[pc.section_id]
                        .iter()
                        .map(|&id| py_out.titles[id].as_ref())
                        .collect();
                    let rust_path: Vec<&str> =
                        rc.section_path().iter().map(|t| t.as_ref()).collect();
                    assert_eq!(py_path, rust_path);
                }
            }
        }
    }

    #[test]
    fn a_separator_run_wider_than_the_budget_never_pushes_a_chunk_past_it() {
        // The overlap window reaches back across a blank-line run wider than the
        // budget the snap leaves for new content, so the snap is declined rather
        // than emitting a chunk whose cut window sits behind its own content.
        let text = format!("aaa bbb cc{}\nnext words here", "\n".repeat(12));
        let chunks = chunk(&text, 10, 3);
        assert_well_formed(&text, &chunks);
        for chunk in &chunks {
            let slice = &text[chunk.start..chunk.end];
            assert!(
                slice.chars().count() <= 10,
                "a separator run pushed a chunk past the budget: {slice:?}"
            );
        }
    }

    #[test]
    fn overlap_is_declined_when_the_previous_chunk_is_shorter_than_it() {
        // The snap would land at or before the previous chunk's own start, which
        // would emit a chunk contained in its predecessor: overlap drops to zero
        // for that transition instead.
        let text = "# H\n\nabcd\n\nefgh";
        let chunks = chunk(text, 4, 3);
        assert_well_formed(text, &chunks);
        assert_eq!(slices(text, &chunks), vec!["# H", "abcd", "efgh"]);
    }

    #[test]
    fn overlap_is_declined_after_an_oversized_predecessor() {
        let fence = "```\nfirst line\nsecond line\n```";
        let text = format!("alpha beta\n\n{fence}\n\ngamma delta epsilon");
        let chunks = chunk(&text, 10, 9);
        assert_well_formed(&text, &chunks);
        // The chunk after the oversized fence starts at the following prose, not
        // inside the fence.
        let fence_chunk = chunks
            .iter()
            .position(|chunk| &text[chunk.start..chunk.end] == fence)
            .expect("the fence is one chunk");
        let next = &text[chunks[fence_chunk + 1].start..chunks[fence_chunk + 1].end];
        assert!(
            next.starts_with("gamma"),
            "the chunk after the oversized fence repeated it: {next:?}"
        );
    }

    #[test]
    fn chunks_never_carry_outer_whitespace_separators() {
        let text = "one\n\n\n\ntwo\n\n# Heading\n\n\n\nbody\n\n\n";
        let chunks = chunk(text, 1000, 0);
        assert_well_formed(text, &chunks);
        for chunk in &chunks {
            let slice = &text[chunk.start..chunk.end];
            assert_eq!(
                slice.trim(),
                slice,
                "chunk carries outer blank lines: {slice:?}"
            );
        }
    }

    #[test]
    fn internal_blank_lines_within_a_chunk_are_preserved() {
        let text = "one\n\n\n\ntwo";
        let chunks = chunk(text, 1000, 0);
        assert_eq!(slices(text, &chunks), vec!["one\n\n\n\ntwo"]);
    }

    /// A reproducible xorshift, the corpus generator the sibling chunkers use.
    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn pick<'a>(state: &mut u64, options: &[&'a str]) -> &'a str {
        options[(xorshift(state) % options.len() as u64) as usize]
    }

    #[test]
    fn a_generated_markdown_corpus_keeps_the_chunk_invariants() {
        let parts = [
            "plain prose here",
            "sentence one. sentence two!",
            "# Heading",
            "### Deep heading",
            "## ###",
            "```\ncode\n```",
            "~~~rust\nfn main() {}\n~~~",
            "| a | b |\n| - | - |\n| 1 | 2 |",
            "é😀中 漢字",
            "👨‍👩‍👧‍👦 emoji",
            "> quoted ```\n> not a fence",
            "   indented prose",
            "- list item # not a heading",
        ];
        let joins = ["\n", "\n\n", "\n\n\n", "\r\n", "\r"];
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..150 {
            let mut text = String::new();
            for _ in 0..(xorshift(&mut state) % 8) {
                text.push_str(pick(&mut state, &parts));
                text.push_str(pick(&mut state, &joins));
            }
            if xorshift(&mut state).is_multiple_of(3) {
                text.push_str(pick(&mut state, &parts));
            }
            for max_chars in [1usize, 2, 3, 5, 8, 13, 40, 1000] {
                for overlap in [0usize, 1, 2, max_chars - 1]
                    .into_iter()
                    .filter(|overlap| *overlap < max_chars)
                {
                    let chunks =
                        chunk_markdown(&text, max_chars, overlap).expect("the budget is valid");
                    assert_well_formed(&text, &chunks);
                    // The whole document is covered at overlap 0: joining the
                    // chunks with the dropped separators cannot lose content
                    // that is not whitespace.
                    if overlap == 0 && !text.trim().is_empty() {
                        let covered: String = chunks
                            .iter()
                            .map(|chunk| &text[chunk.start..chunk.end])
                            .collect::<Vec<_>>()
                            .join("");
                        let non_whitespace: String =
                            text.chars().filter(|ch| !ch.is_whitespace()).collect();
                        let covered_non_whitespace: String =
                            covered.chars().filter(|ch| !ch.is_whitespace()).collect();
                        assert_eq!(
                            covered_non_whitespace, non_whitespace,
                            "content was lost on {text:?} at max_chars={max_chars}"
                        );
                    }
                }
            }
        }
    }
}
