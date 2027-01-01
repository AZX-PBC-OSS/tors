//! Compiled charsets, boundaries, segments, and run-table matching.

use crate::char_class_impl::is_python_space;
use crate::redactor_error::{RedactorError, Result};

use super::schema::{Boundary, Charset};

/// A validated charset normalized once at compile time. Byte membership is
/// one bit test in a fixed 256-bit set, and equality compares the fixed-size
/// value (four words, never the configured string), so `RunTable` slots and
/// `DelimitedKey` keys compare in constant time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CompiledCharset {
    bits: [u64; 4],
    /// `non_ws_delim` is the one scalar-aware class: its `contains_char`
    /// reads Python whitespace rather than the byte bitmap.
    unicode_ws_delim: bool,
}

impl CompiledCharset {
    /// Validate and normalize a spec charset. `field` names the offending
    /// rule field in the fail-closed refusal; the configured length must be
    /// charged by the caller before this normalization deduplicates bytes.
    pub(super) fn compile(charset: &Charset, field: &str) -> Result<Self> {
        let mut bits = [0u64; 4];
        let unicode_ws_delim = match charset {
            Charset::Custom(chars) => {
                if chars.is_empty() || !chars.is_ascii() {
                    return Err(RedactorError::new(format!(
                        "{field} must be non-empty and ASCII only"
                    )));
                }
                for &byte in chars.as_bytes() {
                    bits[usize::from(byte) >> 6] |= 1u64 << (usize::from(byte) & 63);
                }
                false
            }
            named => {
                for byte in 0u8..=255 {
                    if named.contains(byte) {
                        bits[usize::from(byte) >> 6] |= 1u64 << (usize::from(byte) & 63);
                    }
                }
                matches!(named, Charset::NonWsDelim)
            }
        };
        Ok(Self {
            bits,
            unicode_ws_delim,
        })
    }

    /// Is `b` in the class? One bit test.
    #[inline]
    pub(super) fn contains(&self, b: u8) -> bool {
        (self.bits[usize::from(b) >> 6] >> (usize::from(b) & 63)) & 1 != 0
    }

    /// Is the scalar in the class? A non-ASCII scalar is outside every
    /// ASCII class; `non_ws_delim` is the one Unicode-aware class: its name
    /// means Python `\\s` whitespace, including its four file-separator
    /// controls beyond Rust's Unicode `White_Space` property.
    fn contains_char(&self, c: char) -> bool {
        if self.unicode_ws_delim {
            return !is_python_space(c) && !matches!(c, ',' | ';' | '"' | '\'' | '\\');
        }
        let mut buf = [0u8; 4];
        c.encode_utf8(&mut buf)
            .as_bytes()
            .iter()
            .all(|&b| self.contains(b))
    }
}

/// A spec boundary validated and normalized at compile time; the compiled
/// rules hold only this form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CompiledBoundary {
    None,
    Word,
    Token,
    Exclude(CompiledCharset),
}

impl CompiledBoundary {
    /// Validate and normalize a spec boundary, returning it and the
    /// configured charset bytes it charges before normalization.
    pub(super) fn compile(boundary: Boundary, field: &str) -> Result<(Self, usize)> {
        Ok(match boundary {
            Boundary::None => (Self::None, 0),
            Boundary::Word => (Self::Word, 0),
            Boundary::Token => (Self::Token, 0),
            Boundary::Exclude(charset) => {
                let bytes = charset.spec_bytes();
                let compiled =
                    CompiledCharset::compile(&charset, &format!("{field} exclude charset"))?;
                (Self::Exclude(compiled), bytes)
            }
        })
    }

    /// Is `c` a member of the boundary's class?
    fn excludes(&self, c: char) -> bool {
        match self {
            Self::None => false,
            // `word` and `token` are the ASCII classes the boundaries
            // spell; a non-ASCII scalar is outside both (Python's `\b`
            // reads a Unicode letter as a word char, but a redaction
            // anchor is ASCII by contract and the difference only ever
            // widens a match, never narrows one).
            Self::Word => c == '_' || c.is_ascii_alphanumeric(),
            Self::Token => c == '_' || c == '-' || c.is_ascii_alphanumeric(),
            Self::Exclude(charset) => charset.contains_char(c),
        }
    }

    pub(super) fn holds_before(&self, text: &str, start: usize) -> bool {
        match self {
            Self::None => true,
            _ => start == 0 || !self.excludes(prev_char(text, start)),
        }
    }

    pub(super) fn holds_after(&self, text: &str, end: usize) -> bool {
        match self {
            Self::None => true,
            _ => match next_char(text, end) {
                None => true,
                Some(c) => !self.excludes(c),
            },
        }
    }
}

fn prev_char(text: &str, pos: usize) -> char {
    text[..pos].chars().next_back().unwrap_or('\0')
}

pub(super) fn next_char(text: &str, pos: usize) -> Option<char> {
    text[pos..].chars().next()
}

/// A spec segment validated and normalized at compile time; the compiled
/// rules hold only this form, so no scan touches a spec `Charset`.
#[derive(Clone, Debug)]
pub(super) enum CompiledSeg {
    Literal {
        value: String,
        case_insensitive: bool,
        capture: bool,
    },
    Run {
        charset: CompiledCharset,
        min: usize,
        max: Option<usize>,
        maximal: bool,
        capture: bool,
    },
    Delimited {
        delim: u8,
        charset: CompiledCharset,
        min_parts: usize,
        max_parts: Option<usize>,
        min_part_len: usize,
        max_part_len: Option<usize>,
        trailing_delim: bool,
        capture: bool,
    },
    Repeat {
        item: Box<CompiledSeg>,
        min: usize,
        max: usize,
        sep: Option<String>,
        capture: bool,
    },
}

impl CompiledSeg {
    pub(super) fn capture(&self) -> bool {
        match self {
            Self::Literal { capture, .. }
            | Self::Run { capture, .. }
            | Self::Delimited { capture, .. }
            | Self::Repeat { capture, .. } => *capture,
        }
    }

    /// Whether this segment or any nested Repeat item asks to capture.
    /// Repeat matching produces one span for the whole repetition, so an
    /// item-level capture has no unambiguous meaning and must not be ignored.
    pub(super) fn has_capture(&self) -> bool {
        self.capture()
            || match self {
                Self::Repeat { item, .. } => item.has_capture(),
                _ => false,
            }
    }

    /// Match this segment at `pos`, ignoring capture flags (a Repeat's
    /// items never capture; the Repeat's own flag captures its span).
    pub(super) fn match_end(
        &self,
        bytes: &[u8],
        pos: usize,
        memo: &mut RunMemo<'_>,
    ) -> Option<usize> {
        match self {
            Self::Literal {
                value,
                case_insensitive,
                ..
            } => {
                let end = pos.checked_add(value.len())?;
                let slice = bytes.get(pos..end)?;
                if *case_insensitive {
                    slice.eq_ignore_ascii_case(value.as_bytes()).then_some(end)
                } else {
                    (slice == value.as_bytes()).then_some(end)
                }
            }
            Self::Run {
                charset,
                min,
                max,
                maximal,
                ..
            } => {
                // A maximal run consumes the whole class run (capped by
                // `max`); a bounded one consumes exactly `min`, leaving the
                // caller's next segment to decide the rest. Both are
                // deterministic — no backtracking — and the memo resolves a
                // run's end in O(1) after its first walk.
                let available = memo.end(charset, pos) - pos;
                if available < *min {
                    return None;
                }
                let mut end = if *maximal {
                    let count = match max {
                        Some(limit) => available.min(*limit),
                        None => available,
                    };
                    pos + count
                } else {
                    pos + *min
                };
                if !memo.text().is_char_boundary(end) {
                    if !*maximal {
                        return None;
                    }
                    end = floor_char_boundary(memo.text(), end);
                }
                if end - pos < *min { None } else { Some(end) }
            }
            Self::Delimited {
                delim,
                charset,
                min_parts,
                max_parts,
                min_part_len,
                max_part_len,
                trailing_delim,
                ..
            } => memo.match_delimited(
                pos,
                *delim,
                charset,
                *min_part_len,
                *max_part_len,
                DelimitedWindow {
                    min_parts: *min_parts,
                    max_parts: *max_parts,
                    trailing_delim: *trailing_delim,
                },
            ),
            Self::Repeat {
                item,
                min,
                max,
                sep,
                ..
            } => {
                let sep = sep.as_deref().map(str::as_bytes);
                let mut at = pos;
                let mut count = 0usize;
                while count < *max {
                    let mut next_at = at;
                    if count > 0
                        && let Some(sep) = sep
                    {
                        let sep_end = at.checked_add(sep.len())?;
                        if bytes.get(at..sep_end) != Some(sep) {
                            break;
                        }
                        next_at = sep_end;
                    }
                    let Some(item_end) = item.match_end(bytes, next_at, memo) else {
                        break;
                    };
                    if item_end == next_at {
                        // A zero-width item can never make progress.
                        break;
                    }
                    at = item_end;
                    count += 1;
                }
                if count < *min { None } else { Some(at) }
            }
        }
    }

    /// Match this segment at `pos` and report its own capture span when it
    /// carries one.
    fn match_at(
        &self,
        bytes: &[u8],
        pos: usize,
        memo: &mut RunMemo<'_>,
    ) -> Option<(usize, Option<(usize, usize)>)> {
        let end = self.match_end(bytes, pos, memo)?;
        let cap = self.capture().then_some((pos, end));
        Some((end, cap))
    }
}

/// Bytes of walking one memo slot may charge before it pays for a transient
/// dense table (`~4N` bytes per promoted charset `RunTable`, `~4N` per
/// promoted `OverlapSuffix`, up to `~12N` per promoted `DisjointSuffix` for
/// inputs `< 4 GiB`, dropped when the rule scan finishes). Above this budget
/// the table costs less than the walking it replaces and preserves O(N) DoS
/// immunity; below it the sparse bookkeeping stays a bounded constant per slot
/// with zero dense allocation. Operators bounding peak transient memory on
/// untrusted multi-MiB inputs should set `max_input_chars`.
const MIN_MEMO_BUDGET: usize = 4096;

/// The index a slot table holds where it has no answer.
pub(super) const NO_INDEX: usize = usize::MAX;

/// A per-position index table: packed into `u32` whenever the scan's text is
/// shorter than `u32::MAX` bytes (4 bytes per position instead of 8), with a
/// seamless `usize` fallback above, so a dense memo is half the size of a
/// `usize`-backed table.
pub(super) enum IndexBuf {
    Packed(Vec<u32>),
    Wide(Vec<usize>),
}

impl IndexBuf {
    pub(super) fn new(len: usize, value: usize, compact: bool) -> Self {
        if compact {
            Self::Packed(vec![pack(value); len])
        } else {
            Self::Wide(vec![value; len])
        }
    }

    fn with_capacity(capacity: usize, compact: bool) -> Self {
        if compact {
            Self::Packed(Vec::with_capacity(capacity))
        } else {
            Self::Wide(Vec::with_capacity(capacity))
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Packed(table) => table.len(),
            Self::Wide(table) => table.len(),
        }
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        match self {
            Self::Packed(table) => table.capacity(),
            Self::Wide(table) => table.capacity(),
        }
    }

    pub(super) fn get(&self, index: usize) -> usize {
        match self {
            Self::Packed(table) => table.get(index).map_or(NO_INDEX, |&value| unpack(value)),
            Self::Wide(table) => table.get(index).copied().unwrap_or(NO_INDEX),
        }
    }

    pub(super) fn set(&mut self, index: usize, value: usize) {
        match self {
            Self::Packed(table) => table[index] = pack(value),
            Self::Wide(table) => table[index] = value,
        }
    }

    pub(super) fn push(&mut self, value: usize) {
        match self {
            Self::Packed(table) => table.push(pack(value)),
            Self::Wide(table) => table.push(value),
        }
    }
}

fn pack(value: usize) -> u32 {
    if value == NO_INDEX {
        return u32::MAX;
    }
    u32::try_from(value).expect("packed tables only hold indices of a text shorter than u32::MAX")
}

fn unpack(value: u32) -> usize {
    if value == u32::MAX {
        NO_INDEX
    } else {
        value as usize
    }
}

/// One charset's run cache. Sparse — one remembered run, no heap — until the
/// bytes it walks pass the scan budget, then a dense backward run-end table
/// that answers every further query for that charset in one lookup.
pub(super) enum RunSlot {
    Sparse {
        /// Bounds of the last run resolved, kept so neighbouring and
        /// retreating queries resolve without re-walking it.
        last: Option<(usize, usize)>,
        /// Bytes this slot has walked resolving runs.
        scanned: usize,
    },
    Dense(IndexBuf),
}

impl RunSlot {
    pub(super) fn dense(&self) -> Option<&IndexBuf> {
        match self {
            Self::Dense(table) => Some(table),
            Self::Sparse { .. } => None,
        }
    }
}

/// The per-scan charset run table: one lazily-filled slot per distinct run
/// charset in the rule. A slot answers from its sparse memo until the walking
/// it charges passes the scan budget, then promotes once to a dense table — so
/// the whole scan walks each run a bounded number of times, whatever order its
/// candidates ask in, and pays at most one O(text) pass per charset it actually
/// thrashes.
pub(super) struct RunTable<'a> {
    /// The rule's distinct normalized run charsets, borrowed from the
    /// compiled rule so one scan never clones or re-normalizes them.
    charsets: &'a [CompiledCharset],
    /// One lazily filled cache per entry of `charsets`.
    pub(super) slots: Vec<RunSlot>,
    /// The scan's text. The one Unicode-aware class (`non_ws_delim`) decodes
    /// scalars, so it needs a `&str`; re-deriving one from the byte slice at
    /// every run walk would re-validate the WHOLE buffer per candidate — an
    /// O(text) cost at every candidate start, the quadratic shape this memo
    /// exists to remove.
    text: &'a str,
    /// Bytes of run walking one slot may charge before it goes dense.
    budget: usize,
}

impl<'a> RunTable<'a> {
    fn new(charsets: &'a [CompiledCharset], text: &'a str, budget: usize) -> Self {
        Self {
            charsets,
            slots: charsets
                .iter()
                .map(|_| RunSlot::Sparse {
                    last: None,
                    scanned: 0,
                })
                .collect(),
            text,
            budget,
        }
    }

    fn text(&self) -> &'a str {
        self.text
    }

    /// The end of the charset run starting at `pos` (memoized when a later or
    /// earlier position connects to that run), or `pos` outside the class.
    fn end(&mut self, charset: &CompiledCharset, pos: usize) -> usize {
        let pos = pos.min(self.text.len());
        let Some(slot) = self.charsets.iter().position(|known| known == charset) else {
            return run_end(self.text, self.text.as_bytes(), pos, charset);
        };
        if let Some(table) = self.slots[slot].dense() {
            return table.get(pos);
        }
        // An empty run at the end of the text can never become a useful entry:
        // answer it without evicting the run a retreating scan is reusing.
        if pos == self.text.len() {
            return pos;
        }
        let budget = self.budget;
        let RunSlot::Sparse { last, scanned } = &mut self.slots[slot] else {
            unreachable!("dense slots answer above")
        };
        let (end, work, next) = sparse_run_end(self.text, pos, charset, *last);
        *last = next;
        *scanned += work;
        let over_budget = *scanned > budget;
        if !over_budget {
            return end;
        }
        let dense = dense_run_table(self.text, charset);
        debug_assert_eq!(
            dense.get(pos),
            end,
            "the dense run table disagrees with the sparse walk it replaces"
        );
        self.slots[slot] = RunSlot::Dense(dense);
        end
    }

    /// Force `charset`'s slot dense, so a dense delimited table is built from
    /// O(1) run lookups rather than charging the sparse walk it supersedes.
    fn promote(&mut self, charset: &CompiledCharset) {
        let Some(slot) = self.charsets.iter().position(|known| known == charset) else {
            return;
        };
        if self.slots[slot].dense().is_some() {
            return;
        }
        self.slots[slot] = RunSlot::Dense(dense_run_table(self.text, charset));
    }
}

/// One sparse run query: the run's end, the bytes the walk charged, and the
/// memo entry to keep afterwards. An empty run never replaces a live one.
fn sparse_run_end(
    text: &str,
    pos: usize,
    charset: &CompiledCharset,
    last: Option<(usize, usize)>,
) -> (usize, usize, Option<(usize, usize)>) {
    match last {
        Some((start, end)) if start <= pos && pos < end => (end, 0, last),
        Some((start, end)) if pos < start => {
            // Retreat: walk from `pos` back up to the cached run's start. If it
            // connects, the cached run already carries the answer.
            let stop = run_end_until(text, text.as_bytes(), pos, start, charset);
            if stop == start {
                (end, stop - pos, Some((pos, end)))
            } else {
                let keep = if stop > pos { Some((pos, stop)) } else { last };
                (stop, stop - pos, keep)
            }
        }
        _ => {
            let end = run_end(text, text.as_bytes(), pos, charset);
            let keep = if end > pos { Some((pos, end)) } else { last };
            (end, end - pos, keep)
        }
    }
}

/// The dense run-end table for one charset: entry `p` is the end of the run
/// containing byte `p`, so every query is one lookup. Built in one backward
/// pass — a run walk is forward-only, its end is therefore already known when
/// its start is reached.
fn dense_run_table(text: &str, charset: &CompiledCharset) -> IndexBuf {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut table = IndexBuf::new(len + 1, 0, len < u32::MAX as usize);
    table.set(len, len);
    if charset.unicode_ws_delim {
        let mut end = len;
        for (index, scalar) in text.char_indices().rev() {
            let stop = is_python_space(scalar) || matches!(scalar, ',' | ';' | '"' | '\'' | '\\');
            if stop {
                end = index;
            }
            // A byte inside a scalar is not a run start of its own, so its
            // entry answers itself: every lookup stays at or past its position.
            for byte in index..index + scalar.len_utf8() {
                table.set(byte, end.max(byte));
            }
        }
    } else {
        let mut end = len;
        for index in (0..len).rev() {
            if !charset.contains(bytes[index]) {
                end = index;
            }
            table.set(index, end);
        }
    }
    table
}

/// The geometry key of one `Seg::Delimited` chain cache: parts depend only on
/// `(delim, charset, min_part_len, max_part_len)`, which is why the per-query
/// slicing lives in [`DelimitedWindow`] instead. `charset` is a fixed-size
/// compiled value, so key equality never scans a configured string.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct DelimitedKey {
    delim: u8,
    charset: CompiledCharset,
    min_part_len: usize,
    max_part_len: Option<usize>,
}

/// Which parts of a chain one query keeps. Two segments over the same geometry
/// share a cache slot because these only slice or extend the chain it builds.
#[derive(Clone, Copy)]
struct DelimitedWindow {
    min_parts: usize,
    max_parts: Option<usize>,
    trailing_delim: bool,
}

/// One `Delimited` geometry's chain cache: the parts it walks until that work
/// passes the scan budget, then the dense table that answers every further
/// query in one lookup. Promotion is one-way and happens at most once.
pub(super) enum DelimitedSlot {
    Sparse { walked: usize },
    Disjoint(DisjointSuffix),
    Overlap(OverlapSuffix),
}

/// Dense answer table for a `Delimited` whose delimiter is outside its part
/// charset, so parts are disjoint charset runs and a chain is parts joined by
/// exactly one delimiter byte each.
///
/// Every char boundary that starts a valid part is a node, in text order, and a
/// chain is a *consecutive* run of nodes — so a node's chain is the ordinal
/// slice `ordinal..=chain_last` and the `k`-th part's end is one indexed read.
/// That keeps an arbitrary `max_parts` O(1) without duplicating chain suffixes.
pub(super) struct DisjointSuffix {
    /// Ordinal of the part covering each byte position, or [`NO_INDEX`].
    pub(super) node: IndexBuf,
    /// End of each node's part.
    pub(super) ends: IndexBuf,
    /// Ordinal of the last node in each node's chain.
    pub(super) chain_last: IndexBuf,
    min_part_len: usize,
}

impl DisjointSuffix {
    /// One forward pass over the text's char boundaries. A boundary inside an
    /// already-built part is memoized only when its own part reaches the same
    /// end (it then has the same chain); otherwise it starts a node of its own,
    /// which is exactly what a capped part length inside a longer run produces.
    fn build(text: &str, key: &DelimitedKey, runs: &mut RunTable<'_>) -> Self {
        let bytes = text.as_bytes();
        let len = bytes.len();
        let compact = len < u32::MAX as usize;
        let mut node = IndexBuf::new(len + 1, NO_INDEX, compact);
        // There is at most one node per byte. Pre-sizing keeps geometric Vec
        // growth from pushing the packed three-table layout past its 12N budget.
        let mut ends = IndexBuf::with_capacity(len, compact);
        let mut pos = 0;
        while pos < len {
            if node.get(pos) == NO_INDEX {
                let part = part_len_at(pos, &key.charset, key.max_part_len, runs);
                if part >= key.min_part_len {
                    let end = pos + part;
                    let ordinal = ends.len();
                    ends.push(end);
                    node.set(pos, ordinal);
                    let mut inner = next_boundary(text, pos);
                    while inner < end
                        && part_len_at(inner, &key.charset, key.max_part_len, runs) == end - inner
                    {
                        node.set(inner, ordinal);
                        inner = next_boundary(text, inner);
                    }
                }
            }
            pos = next_boundary(text, pos);
        }
        // Backward: a node continues into its successor only through the one
        // delimiter byte that separates them, so every chain resolves in one
        // pass over the nodes.
        let mut chain_last = IndexBuf::new(ends.len(), NO_INDEX, compact);
        for ordinal in (0..ends.len()).rev() {
            let end = ends.get(ordinal);
            let continues = bytes.get(end) == Some(&key.delim) && node.get(end + 1) == ordinal + 1;
            let last = if continues {
                chain_last.get(ordinal + 1)
            } else {
                ordinal
            };
            chain_last.set(ordinal, last);
        }
        Self {
            node,
            ends,
            chain_last,
            min_part_len: key.min_part_len,
        }
    }

    fn match_at(
        &self,
        bytes: &[u8],
        pos: usize,
        delim: u8,
        window: DelimitedWindow,
    ) -> Option<usize> {
        let ordinal = self.node.get(pos);
        if ordinal == NO_INDEX {
            return None;
        }
        if self.ends.get(ordinal).saturating_sub(pos) < self.min_part_len {
            return None;
        }
        let available = self.chain_last.get(ordinal) - ordinal + 1;
        if available < window.min_parts {
            return None;
        }
        let used = window
            .max_parts
            .map_or(available, |limit| available.min(limit));
        let mut end = self.ends.get(ordinal + used - 1);
        if window.trailing_delim && bytes.get(end) == Some(&delim) {
            end += 1;
        }
        Some(end)
    }
}

/// Dense answer table for a `Delimited` whose delimiter is inside its part
/// charset with a capped part length. Every part but the last then has exact
/// length `max_part_len` — `delim` is ASCII and inside the charset, so the
/// char-boundary floor can never back off onto it — and is followed by the one
/// delimiter the next part starts after: a constant stride of
/// `max_part_len + 1`. So per position a chain is fully described by how many
/// parts it holds; its last part starts at `pos + (count - 1) * stride` and
/// its end comes from one O(1) lookup against the already-promoted dense
/// `RunTable`.
pub(super) struct OverlapSuffix {
    /// Parts in the chain starting at each position; 0 where no part starts (in
    /// particular wherever the first part is shorter than `min_part_len`).
    pub(super) count: IndexBuf,
    /// `max_part_len + 1`.
    stride: usize,
}

impl OverlapSuffix {
    /// One backward pass over the text's char boundaries: a position continues
    /// its successor's chain when its part is full-length and the delimiter
    /// that would separate them is where the stride puts it.
    fn build(text: &str, key: &DelimitedKey, cap: usize, runs: &mut RunTable<'_>) -> Self {
        let bytes = text.as_bytes();
        let len = bytes.len();
        let compact = len < u32::MAX as usize;
        let mut count = IndexBuf::new(len + 1, 0, compact);
        for (pos, _) in text.char_indices().rev() {
            let part = part_len_at(pos, &key.charset, key.max_part_len, runs);
            if part < key.min_part_len {
                continue;
            }
            let end = pos + part;
            if part == cap && bytes.get(end) == Some(&key.delim) && count.get(end + 1) > 0 {
                count.set(pos, count.get(end + 1) + 1);
            } else {
                count.set(pos, 1);
            }
        }
        Self {
            count,
            stride: cap + 1,
        }
    }

    fn match_at(
        &self,
        bytes: &[u8],
        pos: usize,
        delim: u8,
        charset: &CompiledCharset,
        window: DelimitedWindow,
        runs: &mut RunTable<'_>,
    ) -> Option<usize> {
        let available = self.count.get(pos);
        if available < window.min_parts {
            return None;
        }
        let used = window
            .max_parts
            .map_or(available, |limit| available.min(limit));
        let mut end = if used == available {
            let last_start = pos.checked_add((available - 1).checked_mul(self.stride)?)?;
            last_start + part_len_at(last_start, charset, Some(self.stride - 1), runs)
        } else {
            pos.checked_add((used - 1).checked_mul(self.stride)?)?
                .checked_add(self.stride - 1)?
        };
        if window.trailing_delim && bytes.get(end) == Some(&delim) {
            end += 1;
        }
        Some(end)
    }
}

/// One walk of a delimited chain from `pos`, bounded to `allowed` parts.
/// Returns the walk's answer and the parts it consumed, or gives up the moment
/// it crosses the caller's budget so a thrashed slot cannot spend a whole
/// document walking before it promotes.
enum DelimitedWalk {
    Done(Option<usize>, usize),
    OverBudget,
}

fn walk_delimited(
    bytes: &[u8],
    pos: usize,
    key: &DelimitedKey,
    window: DelimitedWindow,
    allowed: usize,
    runs: &mut RunTable<'_>,
) -> DelimitedWalk {
    let mut at = pos;
    let mut parts = 0usize;
    loop {
        if parts >= allowed {
            return DelimitedWalk::OverBudget;
        }
        let len = part_len_at(at, &key.charset, key.max_part_len, runs);
        if len < key.min_part_len {
            break;
        }
        parts += 1;
        at += len;
        if bytes.get(at) != Some(&key.delim) {
            break;
        }
        if window.max_parts.is_some_and(|limit| parts >= limit) {
            if window.trailing_delim && runs.text().is_char_boundary(at + 1) {
                at += 1;
            }
            break;
        }
        if parts >= allowed {
            return DelimitedWalk::OverBudget;
        }
        if part_len_at(at + 1, &key.charset, key.max_part_len, runs) >= key.min_part_len {
            at += 1;
        } else {
            // A non-ASCII delimiter byte can end inside a scalar. Leave that
            // byte unconsumed rather than returning an unsliceable match end.
            if window.trailing_delim && runs.text().is_char_boundary(at + 1) {
                at += 1;
            }
            break;
        }
    }
    let end = if parts < window.min_parts {
        None
    } else {
        Some(at)
    };
    DelimitedWalk::Done(end, parts)
}

/// The next char boundary after `pos`: at most three bytes ahead in UTF-8.
fn next_boundary(text: &str, pos: usize) -> usize {
    let mut next = pos + 1;
    while next < text.len() && !text.is_char_boundary(next) {
        next += 1;
    }
    next
}

/// The per-rule-scan memo of maximal charset runs and delimited part chains:
/// one lazily-filled run slot per distinct charset in the rule plus one chain
/// slot per distinct `Delimited` geometry. Non-thrashing scans allocate zero
/// dense bytes; each thrashing slot promotes at most once per rule scan to a
/// transient dense table (`~4N` bytes per promoted charset `RunTable`, `~4N`
/// per promoted `OverlapSuffix`, up to `~12N` per promoted `DisjointSuffix`
/// for inputs `< 4 GiB`, dropped when that rule finishes) — keeping both
/// `segment` and `context` rules strictly O(N) whatever order their candidates
/// ask in. Operators bounding peak transient memory on untrusted multi-MiB
/// inputs should set `max_input_chars` (default `None`).
pub(super) struct RunMemo<'a> {
    pub(super) runs: RunTable<'a>,
    pub(super) delimited: Vec<(DelimitedKey, DelimitedSlot)>,
    /// Parts one delimited slot may walk before it goes dense.
    delimited_budget: usize,
}

impl<'a> RunMemo<'a> {
    pub(super) fn new(charsets: &'a [CompiledCharset], text: &'a str) -> Self {
        let run_budget = text.len().max(MIN_MEMO_BUDGET);
        let delimited_budget = text.len().saturating_mul(2).max(MIN_MEMO_BUDGET);
        Self::with_budgets(charsets, text, run_budget, delimited_budget)
    }

    pub(super) fn with_budgets(
        charsets: &'a [CompiledCharset],
        text: &'a str,
        run_budget: usize,
        delimited_budget: usize,
    ) -> Self {
        Self {
            runs: RunTable::new(charsets, text, run_budget),
            delimited: Vec::new(),
            delimited_budget,
        }
    }

    #[inline]
    fn text(&self) -> &'a str {
        self.runs.text
    }

    /// The end of the charset run starting at `pos` (memoized when a
    /// later position lies inside that run), or `pos` outside the class.
    pub(super) fn end(&mut self, charset: &CompiledCharset, pos: usize) -> usize {
        self.runs.end(charset, pos)
    }

    /// Match one `Delimited` segment at `pos` against the scan's own text (the
    /// memo is built over it, so the bytes are never a second input).
    fn match_delimited(
        &mut self,
        pos: usize,
        delim: u8,
        charset: &CompiledCharset,
        min_part_len: usize,
        max_part_len: Option<usize>,
        window: DelimitedWindow,
    ) -> Option<usize> {
        let bytes = self.runs.text().as_bytes();
        let delim_in_charset = delim.is_ascii() && charset.contains_char(delim as char);
        // If the delimiter is itself in `charset` and parts are uncapped (or
        // capped at or beyond the entire input), the first part consumes every
        // delimiter byte in the run, so at most one part can ever match and no
        // delimiter can follow it.
        if delim_in_charset && max_part_len.is_none_or(|cap| cap >= bytes.len()) {
            let len = part_len_at(pos, charset, max_part_len, &mut self.runs);
            return if len < min_part_len || window.min_parts > 1 {
                None
            } else {
                Some(pos + len)
            };
        }
        let slot = match self.delimited.iter().position(|(known, _)| {
            known.delim == delim
                && known.min_part_len == min_part_len
                && known.max_part_len == max_part_len
                && known.charset == *charset
        }) {
            Some(slot) => slot,
            None => {
                let key = DelimitedKey {
                    delim,
                    charset: *charset,
                    min_part_len,
                    max_part_len,
                };
                self.delimited
                    .push((key, DelimitedSlot::Sparse { walked: 0 }));
                self.delimited.len() - 1
            }
        };
        let (dense, result) = {
            let (key, state) = &mut self.delimited[slot];
            match state {
                DelimitedSlot::Disjoint(dense) => {
                    return dense.match_at(bytes, pos, delim, window);
                }
                DelimitedSlot::Overlap(dense) => {
                    return dense.match_at(bytes, pos, delim, &key.charset, window, &mut self.runs);
                }
                DelimitedSlot::Sparse { walked } => {
                    // The spec permits non-ASCII `delim` bytes in Rust.
                    // A non-ASCII delimiter byte can neither guarantee a char
                    // boundary at `end + 1` nor satisfy the dense stride
                    // invariants below, so this `delim.is_ascii()` guard is
                    // load-bearing: it keeps non-ASCII delimiter walks on the
                    // exact char-boundary-safe sparse path (O(1) per part once
                    // runs are memoized) instead of promoting into an unsound
                    // dense table.
                    let allowed = if key.delim.is_ascii() {
                        self.delimited_budget.saturating_sub(*walked)
                    } else {
                        usize::MAX
                    };
                    match walk_delimited(bytes, pos, key, window, allowed, &mut self.runs) {
                        DelimitedWalk::Done(result, work) => {
                            *walked += work;
                            return result;
                        }
                        DelimitedWalk::OverBudget => {
                            *walked = self.delimited_budget;
                        }
                    }
                    // Promote once: the run slot first, so the table is built
                    // from O(1) run lookups rather than the sparse walk it
                    // supersedes.
                    self.runs.promote(&key.charset);
                    let text = self.runs.text();
                    if delim_in_charset {
                        let cap = max_part_len.expect(
                            "an uncapped in-charset delimiter takes the single-part answer above",
                        );
                        let dense = OverlapSuffix::build(text, key, cap, &mut self.runs);
                        let result =
                            dense.match_at(bytes, pos, delim, &key.charset, window, &mut self.runs);
                        (DelimitedSlot::Overlap(dense), result)
                    } else {
                        let dense = DisjointSuffix::build(text, key, &mut self.runs);
                        let result = dense.match_at(bytes, pos, delim, window);
                        (DelimitedSlot::Disjoint(dense), result)
                    }
                }
            }
        };
        self.delimited[slot].1 = dense;
        result
    }
}

/// The end of the charset run starting at `pos`.
pub(super) fn run_end(text: &str, bytes: &[u8], pos: usize, charset: &CompiledCharset) -> usize {
    run_end_until(text, bytes, pos, bytes.len(), charset)
}

/// The end of the charset run starting at `pos`, stopping at `limit` (a char boundary).
fn run_end_until(
    text: &str,
    bytes: &[u8],
    pos: usize,
    limit: usize,
    charset: &CompiledCharset,
) -> usize {
    if charset.unicode_ws_delim {
        // `pos` and `limit` are char boundaries by construction (every advance
        // is a whole scalar), so walking the scan's own text is the run walk.
        let mut end = pos;
        while end < limit
            && let Some(c) = text[end..limit].chars().next()
        {
            if is_python_space(c) || matches!(c, ',' | ';' | '"' | '\'' | '\\') {
                break;
            }
            end += c.len_utf8();
        }
        return end;
    }
    let mut end = pos;
    while end < limit && charset.contains(bytes[end]) {
        end += 1;
    }
    end
}

/// Back a byte-capped run end off to a whole-scalar boundary. UTF-8's
/// continuation bytes make this at most three steps; ASCII charsets never move.
pub(super) fn floor_char_boundary(text: &str, mut pos: usize) -> usize {
    while !text.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

/// The length of the part run at `pos`: charset bytes, capped at
/// `max_part_len`, never splitting a Unicode scalar.
fn part_len_at(
    pos: usize,
    charset: &CompiledCharset,
    max_part_len: Option<usize>,
    runs: &mut RunTable<'_>,
) -> usize {
    let pos = pos.min(runs.text.len());
    // A non-ASCII delimiter byte can leave the continuation probe inside a
    // scalar. No part can start there, and the run walker requires a boundary.
    if !runs.text().is_char_boundary(pos) {
        return 0;
    }
    let available = runs.end(charset, pos).saturating_sub(pos);
    let len = match max_part_len {
        Some(limit) => available.min(limit),
        None => available,
    };
    // `pos` is a char boundary for every position a rule can produce, but a
    // non-ASCII delimiter byte can continue a chain at one that is not, and the
    // floor must never walk back past the start it is measuring from.
    floor_char_boundary(runs.text, pos + len).max(pos) - pos
}

/// Match a segment sequence at `pos`: the concatenation, with the single
/// capturing segment's span reported (at most one is legal; compile
/// enforces that).
pub(super) fn match_segments(
    segments: &[CompiledSeg],
    bytes: &[u8],
    pos: usize,
    memo: &mut RunMemo<'_>,
) -> Option<(usize, Option<(usize, usize)>)> {
    let mut at = pos;
    let mut cap = None;
    for segment in segments {
        let (end, segment_cap) = segment.match_at(bytes, at, memo)?;
        if segment_cap.is_some() {
            cap = segment_cap;
        }
        at = end;
    }
    Some((at, cap))
}

/// Can any byte of this segment sequence be a `,`? A comma is what makes
/// the geo validator's answer depend on a capture's full suffix.
pub(super) fn segments_can_contain_comma(segments: &[CompiledSeg]) -> bool {
    segments.iter().any(|segment| match segment {
        CompiledSeg::Literal { value, .. } => value.contains(','),
        CompiledSeg::Run { charset, .. } => charset.contains(b','),
        CompiledSeg::Delimited { delim, charset, .. } => *delim == b',' || charset.contains(b','),
        CompiledSeg::Repeat { item, sep, .. } => {
            sep.as_deref().is_some_and(|sep| sep.contains(','))
                || segments_can_contain_comma(std::slice::from_ref(item))
        }
    })
}

/// Does this segment sequence admit a capture longer than the configured
/// bounds? An uncapped run or delimited part (or a repeat of one) can span
/// the text, and any such segment lets many different starts share one
/// capture end — which is what makes a per-capture scan quadratic.
pub(super) fn segments_unbounded(segments: &[CompiledSeg]) -> bool {
    segments.iter().any(|segment| match segment {
        CompiledSeg::Run {
            max: None,
            maximal: true,
            ..
        } => true,
        CompiledSeg::Delimited {
            max_parts,
            max_part_len,
            ..
        } => max_parts.is_none() || max_part_len.is_none(),
        CompiledSeg::Repeat { item, .. } => segments_unbounded(std::slice::from_ref(item)),
        _ => false,
    })
}
