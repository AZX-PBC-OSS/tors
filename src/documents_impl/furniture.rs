//! Cross-page running furniture detection and exact stripping.
//!
//! The detector reads physical page text, extracts candidate running lines
//! near each page's top and bottom edges, and clusters them on two normalised
//! tracks: exact text and a numeric template that collapses page-varying
//! decimal and Roman numerals. Evidence is then evaluated in priority order
//! (global quorum, 1-based page-parity quorum, and a contiguous run gated by a
//! textual variability score), and strict inward edge peeling keeps only
//! contiguous matched lines from each edge.
//!
//! The core is pure safe Rust, std-only, deterministic, and linear in the
//! total page text plus candidate occurrences. Across the discovery and emit
//! passes it retains only compact borrowed candidate descriptors in one flat
//! buffer and recomputes each candidate analysis transiently from reusable
//! scratch buffers. All offsets are retained in both UTF-8 bytes and Unicode
//! scalar values: the byte spans let callers slice the original page safely,
//! while the scalar spans are the public codepoint coordinates the Python view
//! exposes.

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;

/// The largest trimmed candidate line the detector considers, in Unicode
/// scalar values. Longer lines are almost always prose rather than a running
/// header or footer, and bounding them keeps per-candidate normalisation
/// small.
const MAX_CANDIDATE_SCALARS: usize = 256;

/// The inclusive maximum number of non-empty lines inspected at either edge.
const MAX_LINE_SLOTS: usize = 16;

/// The inclusive minimum supporting page count for detection.
const MIN_PAGES_FLOOR: usize = 2;

/// Which physical edge of the page a furniture line or pattern belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FurnitureBand {
    Header,
    Footer,
}

impl FurnitureBand {
    fn index(self) -> usize {
        match self {
            FurnitureBand::Header => 0,
            FurnitureBand::Footer => 1,
        }
    }

    /// The public spelling used by the binding layer and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            FurnitureBand::Header => "header",
            FurnitureBand::Footer => "footer",
        }
    }
}

/// The normalised track a furniture pattern was discovered on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FurnitureFingerprint {
    Exact,
    NumericTemplate,
}

impl FurnitureFingerprint {
    /// The public spelling used by the binding layer and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            FurnitureFingerprint::Exact => "exact",
            FurnitureFingerprint::NumericTemplate => "numeric_template",
        }
    }
}

/// The page-parity scope a pattern was supported on: all pages, 1-based odd
/// human pages (0-based even indices), or 1-based even human pages (0-based
/// odd indices).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FurnitureParity {
    All,
    Odd,
    Even,
}

impl FurnitureParity {
    /// The public spelling used by the binding layer and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            FurnitureParity::All => "all",
            FurnitureParity::Odd => "odd",
            FurnitureParity::Even => "even",
        }
    }
}

/// Which evidence lane qualified a pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FurnitureEvidence {
    Quorum,
    Run,
}

impl FurnitureEvidence {
    /// The public spelling used by the binding layer and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            FurnitureEvidence::Quorum => "quorum",
            FurnitureEvidence::Run => "run",
        }
    }
}

/// Caller-tuned detection knobs. `Default` is the documented Python default:
/// three header lines, three footer lines, at least three non-empty pages,
/// and a 0.5 coverage ratio.
///
/// Supported domain: `header_lines` and `footer_lines` in `0..=16`,
/// `min_pages >= 2`, and finite `min_ratio` in `(0.0, 1.0]`. Out-of-domain
/// line counts clamp to `16`, `min_pages` below `2` clamps to `2`, and a
/// non-finite or out-of-range `min_ratio` yields an empty report with
/// accurate page counts.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct FurnitureOptions {
    /// Maximum non-empty lines considered from the top edge of each page
    /// (`0..=16`; values above `16` are clamped to `16`, and `0` disables
    /// header detection).
    pub header_lines: usize,
    /// Maximum non-empty lines considered from the bottom edge of each page
    /// (`0..=16`; values above `16` are clamped to `16`, and `0` disables
    /// footer detection).
    pub footer_lines: usize,
    /// Minimum number of non-empty pages in the document and in a supporting
    /// evidence lane (`>= 2`; smaller values are clamped to `2`).
    pub min_pages: usize,
    /// Minimum document-wide quorum coverage (finite float in `(0.0, 1.0]`).
    /// Parity quorums floor their lane coverage at `max(min_ratio, 0.60)`;
    /// run evidence has its own thresholds, and post-peel coverage is not
    /// revalidated against this.
    pub min_ratio: f64,
}

impl Default for FurnitureOptions {
    fn default() -> Self {
        Self {
            header_lines: 3,
            footer_lines: 3,
            min_pages: 3,
            min_ratio: 0.5,
        }
    }
}

impl FurnitureOptions {
    /// Set the number of non-empty header lines examined per page.
    #[must_use]
    pub fn with_header_lines(mut self, header_lines: usize) -> Self {
        self.header_lines = header_lines;
        self
    }

    /// Set the number of non-empty footer lines examined per page.
    #[must_use]
    pub fn with_footer_lines(mut self, footer_lines: usize) -> Self {
        self.footer_lines = footer_lines;
        self
    }

    /// Set the minimum supporting page count.
    #[must_use]
    pub fn with_min_pages(mut self, min_pages: usize) -> Self {
        self.min_pages = min_pages;
        self
    }

    /// Set the document-wide quorum coverage ratio. Parity quorums use the
    /// greater of this and 0.60 as their lane-coverage floor.
    #[must_use]
    pub fn with_min_ratio(mut self, min_ratio: f64) -> Self {
        self.min_ratio = min_ratio;
        self
    }
}

/// One detected running pattern. `parity` and `evidence` reflect pre-peel
/// qualification while `pages` and `coverage` are recomputed from the
/// surviving matches after edge peeling, and `sample` is the first observed
/// trimmed original line for the cluster.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct FurniturePattern {
    /// The edge the pattern belongs to.
    pub band: FurnitureBand,
    /// Zero-based non-empty-line rank from the physical edge.
    pub slot: usize,
    /// The normalisation track that formed the pattern.
    pub fingerprint: FurnitureFingerprint,
    /// The canonical normalised template.
    pub template: String,
    /// The first observed trimmed original line, terminator excluded.
    pub sample: String,
    /// Actual zero-based matched pages after edge peeling, ascending and unique.
    pub pages: Vec<usize>,
    /// Fraction of non-empty pages the pattern covers after peeling.
    pub coverage: f64,
    /// The page-parity scope that supported the pattern.
    pub parity: FurnitureParity,
    /// The evidence lane that qualified the pattern.
    pub evidence: FurnitureEvidence,
}

/// One matched physical line on a page.
///
/// `start` and `end` are half-open Unicode scalar offsets into the page text;
/// `byte_start` and `byte_end` are the equivalent half-open UTF-8 byte
/// offsets. Both exclude the line terminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FurnitureLine {
    pub page_index: usize,
    /// Zero-based physical line index, including blank lines above it.
    pub line_index: usize,
    pub band: FurnitureBand,
    /// Inclusive Unicode scalar offset into the page text.
    pub start: usize,
    /// Exclusive Unicode scalar offset before the line terminator.
    pub end: usize,
    /// Inclusive UTF-8 byte offset into the page text.
    pub byte_start: usize,
    /// Exclusive UTF-8 byte offset before the line terminator.
    pub byte_end: usize,
    /// Index into [`FurnitureReport::patterns`].
    pub pattern_index: usize,
}

/// The complete detection report for one document.
///
/// Fields are private so `lines` and its retained per-line expectations stay
/// aligned by construction.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct FurnitureReport {
    /// Number of physical pages examined.
    page_count: usize,
    /// Number of pages with at least one non-blank line. Coverage uses this
    /// denominator while physical page indices and parity stay unchanged.
    non_empty_page_count: usize,
    /// Qualified patterns in deterministic first-seen order.
    patterns: Vec<FurniturePattern>,
    /// Surviving matched lines in ascending `(page_index, line_index)` order.
    lines: Vec<FurnitureLine>,
    /// Packed exact content and terminator expected for each entry in `lines`,
    /// retained for fail-closed stripping without exposing it in the public
    /// line shape.
    expected_lines: ExpectedLines,
}

impl FurnitureReport {
    fn empty(page_count: usize, non_empty_page_count: usize) -> Self {
        Self {
            page_count,
            non_empty_page_count,
            patterns: Vec::new(),
            lines: Vec::new(),
            expected_lines: ExpectedLines::default(),
        }
    }

    /// Number of physical pages examined.
    pub fn page_count(&self) -> usize {
        self.page_count
    }

    /// Number of pages with at least one non-blank line. Coverage uses this
    /// denominator while physical page indices and parity stay unchanged.
    pub fn non_empty_page_count(&self) -> usize {
        self.non_empty_page_count
    }

    /// Qualified patterns in deterministic first-seen order.
    pub fn patterns(&self) -> &[FurniturePattern] {
        &self.patterns
    }

    /// Surviving matched lines in ascending `(page_index, line_index)` order.
    pub fn lines(&self) -> &[FurnitureLine] {
        &self.lines
    }

    /// The exact detected line content for the line at `line_position` in
    /// [`FurnitureReport::lines`], excluding its terminator. Returns `None`
    /// when the position is out of range.
    pub fn expected_line_text(&self, line_position: usize) -> Option<&str> {
        self.expected_lines
            .get(line_position)
            .map(|expected| expected.content)
    }

    /// The exact detected line content and original terminator for the line at
    /// `line_position` in [`FurnitureReport::lines`]. Returns `None` when the
    /// position is out of range.
    pub fn expected_line(&self, line_position: usize) -> Option<FurnitureLineExpectation<'_>> {
        self.expected_lines.get(line_position)
    }

    /// Iterate over every matched line paired with its retained content and
    /// terminator expectation, in ascending `(page_index, line_index)` order.
    pub fn line_expectations(
        &self,
    ) -> impl ExactSizeIterator<Item = (FurnitureLine, FurnitureLineExpectation<'_>)> {
        debug_assert_eq!(self.lines.len(), self.expected_lines.len());
        self.lines.iter().copied().zip(self.expected_lines.iter())
    }

    /// Consume the report and return its qualified patterns in deterministic
    /// first-seen order.
    pub fn into_patterns(self) -> Vec<FurniturePattern> {
        self.patterns
    }

    /// Verify the supplied pages against this report and remove every matched
    /// physical line in `band`, including its original line terminator.
    pub fn strip(
        &self,
        pages: &[&str],
        band: FurnitureStripBand,
    ) -> Result<FurnitureStripResult, FurnitureError> {
        debug_assert_eq!(self.lines.len(), self.expected_lines.len());
        strip_with_expected(self.page_count, self.line_expectations(), pages, band)
    }
}

/// Which matched lines a strip operation removes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FurnitureStripBand {
    Both,
    Header,
    Footer,
}

impl FurnitureStripBand {
    /// The public spelling used by the binding layer.
    pub fn as_str(self) -> &'static str {
        match self {
            FurnitureStripBand::Both => "both",
            FurnitureStripBand::Header => "header",
            FurnitureStripBand::Footer => "footer",
        }
    }

    fn includes(self, band: FurnitureBand) -> bool {
        match self {
            FurnitureStripBand::Both => true,
            FurnitureStripBand::Header => band == FurnitureBand::Header,
            FurnitureStripBand::Footer => band == FurnitureBand::Footer,
        }
    }
}

/// The result of a fail-closed strip pass. Each entry aligns with the input
/// pages: `None` means the page had no selected matched lines and is unchanged,
/// while `Some(text)` is the stripped page.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FurnitureStripResult {
    pub pages: Vec<Option<String>>,
}

/// A fail-closed stripping refusal. The report retains expected line content
/// and terminators, so passing mismatched pages never silently corrupts text.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FurnitureError {
    /// The supplied pages do not match the report's document length.
    PageCountMismatch { expected: usize, actual: usize },
    /// A selected line span does not fit inside the supplied page or does not
    /// fall on UTF-8 character boundaries.
    SpanOutOfBounds {
        page_index: usize,
        line_index: usize,
        byte_start: usize,
        byte_end: usize,
        page_bytes: usize,
    },
    /// The supplied page text does not equal the expected line content at a
    /// selected line's span.
    LineContentMismatch {
        page_index: usize,
        line_index: usize,
    },
    /// The supplied page's terminator at a selected line differs from the one
    /// detected when the report was built.
    LineTerminatorMismatch {
        page_index: usize,
        line_index: usize,
    },
}

impl fmt::Display for FurnitureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FurnitureError::PageCountMismatch { expected, actual } => write!(
                f,
                "page count mismatch: report has {expected} pages, received {actual}"
            ),
            FurnitureError::SpanOutOfBounds {
                page_index,
                line_index,
                byte_start,
                byte_end,
                page_bytes,
            } => write!(
                f,
                "furniture line span out of bounds on page {page_index}, line {line_index}: \
                 bytes {byte_start}..{byte_end} in a {page_bytes}-byte page"
            ),
            FurnitureError::LineContentMismatch {
                page_index,
                line_index,
            } => write!(
                f,
                "furniture line content mismatch on page {page_index}, line {line_index}"
            ),
            FurnitureError::LineTerminatorMismatch {
                page_index,
                line_index,
            } => write!(
                f,
                "furniture line terminator mismatch on page {page_index}, line {line_index}"
            ),
        }
    }
}

impl std::error::Error for FurnitureError {}

/// The exact physical line terminator detected for a matched line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FurnitureLineTerminator {
    /// The line ended at the end of the page with no terminator.
    None,
    /// A CRLF (`\r\n`) terminator followed the line content.
    CrLf,
    /// A single LF (`\n`) terminator followed the line content.
    Lf,
    /// A single CR (`\r`) terminator followed the line content.
    Cr,
}

impl FurnitureLineTerminator {
    fn len(self) -> usize {
        match self {
            Self::None => 0,
            Self::CrLf => 2,
            Self::Lf | Self::Cr => 1,
        }
    }
}

/// The retained expectation for one matched physical line: its exact content
/// (terminator excluded) and the original terminator detected with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FurnitureLineExpectation<'a> {
    /// The exact physical line content, excluding its terminator.
    pub content: &'a str,
    /// The terminator detected with the line.
    pub terminator: FurnitureLineTerminator,
}

/// Packed retained expectations for a report's matched lines.
///
/// `text` holds every exact matched-line content concatenated, `spans` holds
/// each content's half-open byte range into `text`, and `terminators` holds
/// each line's original terminator. [`Self::push`] keeps the three buffers
/// aligned by construction, so retaining a report costs a constant number of
/// heap allocations regardless of matched-line count while keeping one copy of
/// the matched text bytes.
#[derive(Clone, Default, PartialEq, Eq)]
struct ExpectedLines {
    text: String,
    spans: Vec<Range<usize>>,
    terminators: Vec<FurnitureLineTerminator>,
}

/// Borrowed logical expectation used to keep the report's public `Debug`
/// output independent of the packed representation.
struct ExpectedLine<'a> {
    text: &'a str,
    terminator: FurnitureLineTerminator,
}

impl fmt::Debug for ExpectedLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExpectedLine")
            .field("text", &self.text)
            .field("terminator", &self.terminator)
            .finish()
    }
}

impl fmt::Debug for ExpectedLines {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.iter().map(|expected| ExpectedLine {
                text: expected.content,
                terminator: expected.terminator,
            }))
            .finish()
    }
}

impl ExpectedLines {
    fn reserve(&mut self, lines: usize, text_bytes: usize) {
        self.text.reserve(text_bytes);
        self.spans.reserve(lines);
        self.terminators.reserve(lines);
    }

    fn push(&mut self, content: &str, terminator: FurnitureLineTerminator) {
        let start = self.text.len();
        self.text.push_str(content);
        self.spans.push(start..self.text.len());
        self.terminators.push(terminator);
    }

    fn len(&self) -> usize {
        self.spans.len()
    }

    fn get(&self, position: usize) -> Option<FurnitureLineExpectation<'_>> {
        let span = self.spans.get(position)?;
        let terminator = *self.terminators.get(position)?;
        Some(FurnitureLineExpectation {
            content: &self.text[span.clone()],
            terminator,
        })
    }

    fn iter(&self) -> impl ExactSizeIterator<Item = FurnitureLineExpectation<'_>> {
        self.spans
            .iter()
            .zip(self.terminators.iter())
            .map(|(span, &terminator)| FurnitureLineExpectation {
                content: &self.text[span.clone()],
                terminator,
            })
    }

    fn shrink_to_fit(&mut self) {
        self.text.shrink_to_fit();
        self.spans.shrink_to_fit();
        self.terminators.shrink_to_fit();
    }
}

/// One physical line of a page, with content offsets and its terminator.
#[derive(Clone, Copy, Debug)]
struct PhysicalLine<'a> {
    index: usize,
    byte_start: usize,
    byte_end: usize,
    scalar_start: usize,
    scalar_end: usize,
    content: &'a str,
    terminator: FurnitureLineTerminator,
}

/// Stream physical lines split strictly on `\r\n`, `\n`, or `\r`, tracking
/// both byte and Unicode scalar offsets of the line content excluding the
/// terminator.
struct PhysicalLines<'a> {
    page: &'a str,
    start: usize,
    cursor: usize,
    scalar_position: usize,
    line_index: usize,
    finished: bool,
}

impl<'a> PhysicalLines<'a> {
    fn new(page: &'a str) -> Self {
        Self {
            page,
            start: 0,
            cursor: 0,
            scalar_position: 0,
            line_index: 0,
            finished: false,
        }
    }
}

impl<'a> Iterator for PhysicalLines<'a> {
    type Item = PhysicalLine<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let bytes = self.page.as_bytes();
        while self.cursor < bytes.len() {
            let terminator = match bytes[self.cursor] {
                b'\r' if bytes.get(self.cursor + 1) == Some(&b'\n') => {
                    Some(FurnitureLineTerminator::CrLf)
                }
                b'\r' => Some(FurnitureLineTerminator::Cr),
                b'\n' => Some(FurnitureLineTerminator::Lf),
                _ => None,
            };
            let Some(terminator) = terminator else {
                self.cursor += 1;
                continue;
            };
            let terminator_len = terminator.len();
            let content = &self.page[self.start..self.cursor];
            let scalar_len = content.chars().count();
            let line = PhysicalLine {
                index: self.line_index,
                byte_start: self.start,
                byte_end: self.cursor,
                scalar_start: self.scalar_position,
                scalar_end: self.scalar_position + scalar_len,
                content,
                terminator,
            };
            self.scalar_position += scalar_len + terminator_len;
            self.cursor += terminator_len;
            self.start = self.cursor;
            self.line_index += 1;
            return Some(line);
        }

        self.finished = true;
        let content = &self.page[self.start..];
        let scalar_len = content.chars().count();
        Some(PhysicalLine {
            index: self.line_index,
            byte_start: self.start,
            byte_end: bytes.len(),
            scalar_start: self.scalar_position,
            scalar_end: self.scalar_position + scalar_len,
            content,
            terminator: FurnitureLineTerminator::None,
        })
    }
}

fn physical_lines(page: &str) -> PhysicalLines<'_> {
    PhysicalLines::new(page)
}

fn is_ignorable_char(c: char) -> bool {
    matches!(c, '\u{00AD}' | '\u{200B}' | '\u{FEFF}')
}

/// A whitespace-only line. Zero-width characters do not make a line blank:
/// the normaliser drops them later, after physical edge ranks are assigned.
fn is_blank_line(content: &str) -> bool {
    content.chars().all(char::is_whitespace)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LetterCase {
    None,
    Upper,
    Lower,
    Mixed,
}

struct NormalizedToken {
    text: String,
    case: LetterCase,
}

/// One candidate line's collapsed numeric slots in template order. A slot
/// whose checked `u64` parse overflowed is marked in the compact overflow
/// bitset rather than widening every value to an `Option`.
#[derive(Clone, Default)]
struct SlotValues {
    values: Vec<u64>,
    overflow_bits: Vec<u64>,
}

impl SlotValues {
    fn clear(&mut self) {
        self.values.clear();
        self.overflow_bits.clear();
    }

    fn push(&mut self, value: Option<u64>) {
        let index = self.values.len();
        match value {
            Some(value) => self.values.push(value),
            None => {
                self.values.push(0);
                set_bitset_bit(&mut self.overflow_bits, index);
            }
        }
    }

    fn len(&self) -> usize {
        self.values.len()
    }

    fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    fn get(&self, index: usize) -> Option<u64> {
        compact_value_at(&self.values, &self.overflow_bits, index)
    }
}

fn compact_value_at(values: &[u64], overflow_bits: &[u64], index: usize) -> Option<u64> {
    let value = *values.get(index)?;
    if bitset_contains(overflow_bits, index) {
        None
    } else {
        Some(value)
    }
}

fn set_bitset_bit(bits: &mut Vec<u64>, index: usize) {
    let word = index / 64;
    if bits.len() <= word {
        bits.resize(word + 1, 0);
    }
    bits[word] |= 1u64 << (index % 64);
}

fn bitset_contains(bits: &[u64], index: usize) -> bool {
    bits.get(index / 64)
        .is_some_and(|word| word & (1u64 << (index % 64)) != 0)
}

struct NumericAnalysis<'a> {
    template: &'a str,
    /// One entry per collapsed numeric slot, in template order. `None` marks
    /// a run whose checked `u64` parse overflowed.
    values: &'a SlotValues,
}

struct CandidateAnalysis<'a> {
    exact: &'a str,
    numeric: Option<NumericAnalysis<'a>>,
}

/// Reusable buffers for one transient candidate analysis. Discovery and
/// matching read the borrowed view immediately, so no per-candidate strings or
/// value vectors are retained between passes or across pages.
#[derive(Default)]
struct CandidateAnalyzer {
    tokens: Vec<NormalizedToken>,
    token_count: usize,
    exact: String,
    template: String,
    values: SlotValues,
    pagination_positions: Vec<usize>,
}

impl CandidateAnalyzer {
    fn new() -> Self {
        Self::default()
    }

    fn analyze_candidate<'a>(&'a mut self, trimmed: &str) -> Option<CandidateAnalysis<'a>> {
        if trimmed.is_empty() {
            return None;
        }
        let mut scalar_count = 0usize;
        let mut has_alphanumeric = false;
        for c in trimmed.chars() {
            scalar_count += 1;
            if scalar_count > MAX_CANDIDATE_SCALARS {
                return None;
            }
            if c.is_alphanumeric() {
                has_alphanumeric = true;
            }
        }
        if !has_alphanumeric {
            return None;
        }

        // A single pass over whitespace-separated tokens strips zero-width
        // characters, folds dash and quote variants, collapses whitespace, and
        // lowercases while retaining each token's original letter case for the
        // Roman-numeral uniform-case rule.
        self.token_count = 0;
        for raw in trimmed.split(|c: char| c.is_whitespace()) {
            if raw.is_empty() {
                continue;
            }
            let token_index = self.token_count;
            if token_index == self.tokens.len() {
                self.tokens.push(NormalizedToken {
                    text: String::new(),
                    case: LetterCase::None,
                });
            }
            let slot = &mut self.tokens[token_index];
            slot.text.clear();
            slot.case = LetterCase::None;
            let mut saw_upper = false;
            let mut saw_lower = false;
            for c in raw.chars() {
                if is_ignorable_char(c) {
                    continue;
                }
                if c.is_ascii_uppercase() {
                    saw_upper = true;
                }
                if c.is_ascii_lowercase() {
                    saw_lower = true;
                }
                let folded = match c {
                    '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
                    '\u{2018}' | '\u{2019}' => '\'',
                    '\u{201C}' | '\u{201D}' => '"',
                    other => other,
                };
                for lower in folded.to_lowercase() {
                    slot.text.push(lower);
                }
            }
            if slot.text.is_empty() {
                continue;
            }
            slot.case = match (saw_upper, saw_lower) {
                (true, true) => LetterCase::Mixed,
                (true, false) => LetterCase::Upper,
                (false, true) => LetterCase::Lower,
                (false, false) => LetterCase::None,
            };
            self.token_count += 1;
        }
        if self.token_count == 0 {
            return None;
        }
        let tokens = &self.tokens[..self.token_count];
        self.exact.clear();
        for (index, token) in tokens.iter().enumerate() {
            if index > 0 {
                self.exact.push(' ');
            }
            self.exact.push_str(&token.text);
        }
        if self.exact.is_empty() {
            return None;
        }
        let numeric_present = build_numeric_template(
            tokens,
            &self.exact,
            &mut self.template,
            &mut self.values,
            &mut self.pagination_positions,
        );
        let numeric = numeric_present.then(|| NumericAnalysis {
            template: &self.template,
            values: &self.values,
        });
        Some(CandidateAnalysis {
            exact: &self.exact,
            numeric,
        })
    }
}

fn decimal_digit_value(c: char) -> Option<u64> {
    match c {
        '0'..='9' => Some(u64::from(c as u32 - '0' as u32)),
        '\u{FF10}'..='\u{FF19}' => Some(u64::from(c as u32 - 0xFF10)),
        _ => None,
    }
}

fn is_decimal_only_token(token: &str) -> bool {
    !token.is_empty() && token.chars().all(|c| decimal_digit_value(c).is_some())
}

const ROMAN_TABLE: &[(u64, &str)] = &[
    (1000, "m"),
    (900, "cm"),
    (500, "d"),
    (400, "cd"),
    (100, "c"),
    (90, "xc"),
    (50, "l"),
    (40, "xl"),
    (10, "x"),
    (9, "ix"),
    (5, "v"),
    (4, "iv"),
    (1, "i"),
];

fn format_roman(mut value: u64) -> Option<String> {
    if value == 0 || value > 3999 {
        return None;
    }
    let mut rendered = String::new();
    for &(unit, symbol) in ROMAN_TABLE {
        while value >= unit {
            rendered.push_str(symbol);
            value -= unit;
        }
    }
    Some(rendered)
}

/// Parse a canonical, case-uniform Roman numeral in the normalised lowercase
/// spelling, returning its value when it round-trips through canonical form.
fn roman_value(token: &NormalizedToken) -> Option<u64> {
    if !matches!(token.case, LetterCase::Upper | LetterCase::Lower) {
        return None;
    }
    if token.text.is_empty()
        || !token
            .text
            .chars()
            .all(|c| matches!(c, 'i' | 'v' | 'x' | 'l' | 'c' | 'd' | 'm'))
    {
        return None;
    }
    let mut total: i64 = 0;
    let mut previous = 0i64;
    for c in token.text.chars().rev() {
        let value = match c {
            'i' => 1,
            'v' => 5,
            'x' => 10,
            'l' => 50,
            'c' => 100,
            'd' => 500,
            'm' => 1000,
            _ => return None,
        };
        if value < previous {
            total -= value;
        } else {
            total += value;
            previous = value;
        }
    }
    if total <= 0 {
        return None;
    }
    let value = total as u64;
    if format_roman(value).as_deref() == Some(token.text.as_str()) {
        Some(value)
    } else {
        None
    }
}

fn is_numeric_word(token: &NormalizedToken) -> bool {
    is_decimal_only_token(&token.text) || roman_value(token).is_some()
}

fn is_page_cue(token: &str) -> bool {
    matches!(token, "page" | "p." | "p" | "pg" | "pg.")
}

/// If the whole normalised line is a recognised pagination form, fill
/// `positions` with the token indices that hold its numeric or Roman positions.
fn pagination_number_positions(tokens: &[NormalizedToken], positions: &mut Vec<usize>) -> bool {
    positions.clear();
    match tokens {
        [token] if is_numeric_word(token) => positions.push(0),
        [cue, token] if is_page_cue(&cue.text) && is_numeric_word(token) => positions.push(1),
        [left, token, right] if left.text == "-" && right.text == "-" && is_numeric_word(token) => {
            positions.push(1);
        }
        [first, of, last] if of.text == "of" && is_numeric_word(first) && is_numeric_word(last) => {
            positions.extend([0, 2]);
        }
        [cue, first, of, last]
            if is_page_cue(&cue.text)
                && is_numeric_word(first)
                && of.text == "of"
                && is_numeric_word(last) =>
        {
            positions.extend([1, 3]);
        }
        _ => return false,
    }
    true
}

fn is_currency_or_percent(c: char) -> bool {
    matches!(
        c,
        '$' | '\u{00A2}'..='\u{00A5}'
            | '\u{20A0}'..='\u{20CF}'
            | '\u{FF04}'
            | '\u{FFE0}'
            | '\u{FFE1}'
            | '\u{FFE5}'
            | '\u{FFE6}'
            | '%'
            | '\u{FF05}'
    )
}

fn is_decimal_or_group_sep(c: char) -> bool {
    matches!(c, '.' | ',' | '\u{FF0E}' | '\u{FF0C}')
}

fn is_outline_bullet_or_dash(c: char) -> bool {
    matches!(
        c,
        '-' | '\u{2013}'
            | '\u{FF0D}'
            | '*'
            | '\u{00B7}'
            | '\u{2022}'
            | '\u{2023}'
            | '\u{2192}'
            | '\u{25A0}'
            | '\u{25A1}'
            | '\u{25AA}'
            | '\u{25AB}'
            | '\u{25B6}'
            | '\u{25B8}'
            | '\u{25B9}'
            | '\u{25BA}'
            | '\u{25C6}'
            | '\u{25C7}'
            | '\u{25CB}'
            | '\u{25CF}'
            | '\u{25E6}'
            | '\u{2794}'
            | '\u{27A2}'
            | '\u{27A4}'
            | '\u{30FB}'
    )
}

const MAX_OUTLINE_PREFIX_MARKERS: usize = 4;

fn has_decimal_or_grouped_amount(exact: &str) -> bool {
    let mut previous: Option<char> = None;
    let mut chars = exact.chars().peekable();
    while let Some(c) = chars.next() {
        if is_decimal_or_group_sep(c)
            && let (Some(prev), Some(&next)) = (previous, chars.peek())
            && decimal_digit_value(prev).is_some()
            && decimal_digit_value(next).is_some()
        {
            return true;
        }
        previous = Some(c);
    }
    false
}

fn has_outline_prefix(exact: &str) -> bool {
    let mut chars = exact.chars().peekable();
    let mut skipped_markers = 0usize;
    while skipped_markers < MAX_OUTLINE_PREFIX_MARKERS
        && chars.peek().is_some_and(|&c| is_outline_bullet_or_dash(c))
    {
        chars.next();
        skipped_markers += 1;
        while chars.peek().is_some_and(|&c| c.is_whitespace()) {
            chars.next();
        }
    }
    match chars.peek() {
        Some(&c) if decimal_digit_value(c).is_some() => {}
        _ => return false,
    }
    while let Some(&c) = chars.peek() {
        if decimal_digit_value(c).is_some() {
            chars.next();
        } else {
            break;
        }
    }
    matches!(chars.next(), Some('.' | ')' | '\u{FF0E}' | '\u{FF09}'))
}

const HEADING_KEYWORDS: &[&str] = &[
    "chapter",
    "section",
    "part",
    "question",
    "item",
    "figure",
    "table",
    "note",
    "appendix",
    "exhibit",
    "schedule",
    "article",
    "clause",
    "step",
    "listing",
    "plate",
    "chart",
    "diagram",
    "example",
    "book",
    "volume",
    "vol",
    "unit",
    "lesson",
    "module",
    "problem",
    "exercise",
    "supplement",
    "attachment",
];

fn has_heading_keyword(tokens: &[NormalizedToken]) -> bool {
    // Accept separated and attached heading numbers without matching prefixes
    // inside unrelated words such as "party1".
    tokens.iter().any(|token| {
        HEADING_KEYWORDS.iter().any(|keyword| {
            let Some(suffix) = token.text.strip_prefix(keyword) else {
                return false;
            };
            suffix
                .chars()
                .find(|c| c.is_alphanumeric())
                .is_none_or(|c| decimal_digit_value(c).is_some())
        })
    })
}

fn build_numeric_template(
    tokens: &[NormalizedToken],
    exact: &str,
    template: &mut String,
    values: &mut SlotValues,
    pagination_positions: &mut Vec<usize>,
) -> bool {
    if exact.chars().any(is_currency_or_percent) {
        return false;
    }
    if has_decimal_or_grouped_amount(exact) || has_outline_prefix(exact) {
        return false;
    }

    let has_pagination_positions = pagination_number_positions(tokens, pagination_positions);
    values.clear();
    template.clear();
    for (token_index, token) in tokens.iter().enumerate() {
        if token_index > 0 {
            template.push(' ');
        }
        let collapse_roman =
            has_pagination_positions && pagination_positions.contains(&token_index);
        if collapse_roman && let Some(value) = roman_value(token) {
            template.push('#');
            values.push(Some(value));
            continue;
        }

        let mut chars = token.text.chars().peekable();
        while let Some(c) = chars.next() {
            let Some(first_digit) = decimal_digit_value(c) else {
                template.push(c);
                continue;
            };
            let mut value = Some(first_digit);
            while let Some(&next) = chars.peek() {
                let Some(next_digit) = decimal_digit_value(next) else {
                    break;
                };
                chars.next();
                value = value.and_then(|current| {
                    current
                        .checked_mul(10)
                        .and_then(|scaled| scaled.checked_add(next_digit))
                });
            }
            template.push('#');
            values.push(value);
        }
    }

    if values.is_empty() {
        return false;
    }
    if values.len() == 1 && !has_pagination_positions && has_heading_keyword(tokens) {
        return false;
    }
    template != exact
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ClusterScope {
    band: FurnitureBand,
    slot: usize,
    fingerprint: FurnitureFingerprint,
}

#[derive(Clone, Copy)]
enum ClusterValues<'a> {
    Exact,
    Numeric(&'a SlotValues),
}

impl ClusterValues<'_> {
    fn fingerprint(&self) -> FurnitureFingerprint {
        match self {
            Self::Exact => FurnitureFingerprint::Exact,
            Self::Numeric(_) => FurnitureFingerprint::NumericTemplate,
        }
    }

    fn into_first_values(self) -> FirstValues {
        match self {
            Self::Exact => FirstValues::Empty,
            Self::Numeric(values) => FirstValues::from_slot_values(values),
        }
    }
}

enum FirstValues {
    Empty,
    One(u64),
    Boxed(SlotValues),
}

impl FirstValues {
    fn from_slot_values(values: &SlotValues) -> Self {
        if values.len() == 1
            && let Some(value) = values.get(0)
        {
            return Self::One(value);
        }
        Self::Boxed(values.clone())
    }
}

/// Flat compact storage for a numeric-template cluster's per-occurrence slot
/// values. Rows keep their individual lengths because a template string can
/// collide across inputs with different literal-`#` placements, and the pair
/// check compares rows only when their lengths match.
#[derive(Default)]
struct NumericTable {
    row_ends: Vec<usize>,
    values: Vec<u64>,
    overflow_bits: Vec<u64>,
}

impl NumericTable {
    fn push_first_row(&mut self, first: FirstValues) {
        match first {
            FirstValues::Empty => self.row_ends.push(0),
            FirstValues::One(value) => {
                self.values.push(value);
                self.row_ends.push(self.values.len());
            }
            FirstValues::Boxed(values) => self.push_row(&values),
        }
    }

    fn push_row(&mut self, row: &SlotValues) {
        let SlotValues {
            values,
            overflow_bits,
        } = row;
        let start = self.values.len();
        if self.values.is_empty() && self.row_ends.is_empty() {
            self.values.clone_from(values);
            self.overflow_bits.clone_from(overflow_bits);
        } else {
            self.values.extend_from_slice(values);
            for (word_index, &word) in overflow_bits.iter().enumerate() {
                let mut remaining = word;
                while remaining != 0 {
                    let bit = remaining.trailing_zeros() as usize;
                    set_bitset_bit(&mut self.overflow_bits, start + word_index * 64 + bit);
                    remaining &= remaining - 1;
                }
            }
        }
        self.row_ends.push(self.values.len());
    }

    fn first_row_len(&self) -> usize {
        self.row_ends.first().copied().unwrap_or(0)
    }

    fn row_start(&self, row: usize) -> usize {
        if row == 0 {
            0
        } else {
            self.row_ends.get(row - 1).copied().unwrap_or(0)
        }
    }

    fn row_len(&self, row: usize) -> usize {
        let start = self.row_start(row);
        self.row_ends
            .get(row)
            .copied()
            .unwrap_or(start)
            .saturating_sub(start)
    }

    fn flat_value(&self, index: usize) -> Option<u64> {
        compact_value_at(&self.values, &self.overflow_bits, index)
    }
}

enum InternedCluster<'a> {
    Pending {
        first_seen_seq: usize,
        first_page: usize,
        sample: &'a str,
        first_values: FirstValues,
    },
    Promoted(usize),
}

struct Cluster<'a> {
    first_seen_seq: usize,
    band: FurnitureBand,
    slot: usize,
    fingerprint: FurnitureFingerprint,
    template: String,
    sample: &'a str,
    /// Page indices in strictly ascending discovery order.
    occurrences: Vec<usize>,
    /// Slot values aligned with `occurrences`, present for numeric templates.
    numeric: Option<NumericTable>,
}

struct DiscoveryState<'a> {
    /// Interning map only: output order always comes from `first_seen_seq`.
    interner: HashMap<ClusterScope, HashMap<String, InternedCluster<'a>>>,
    clusters: Vec<Cluster<'a>>,
    candidate_counts: [Vec<usize>; 2],
    exact_cluster_counts: [Vec<usize>; 2],
    next_seq: usize,
}

impl<'a> DiscoveryState<'a> {
    fn new(header_lines: usize, footer_lines: usize) -> Self {
        Self {
            interner: HashMap::new(),
            clusters: Vec::new(),
            candidate_counts: [vec![0; header_lines], vec![0; footer_lines]],
            exact_cluster_counts: [vec![0; header_lines], vec![0; footer_lines]],
            next_seq: 0,
        }
    }

    fn intern_cluster(
        &mut self,
        band: FurnitureBand,
        slot: usize,
        template: &str,
        sample: &'a str,
        page_index: usize,
        values: ClusterValues,
    ) {
        let fingerprint = values.fingerprint();
        let scope = ClusterScope {
            band,
            slot,
            fingerprint,
        };
        let by_template = self.interner.entry(scope).or_default();
        let Some(existing) = by_template.get_mut(template) else {
            if fingerprint == FurnitureFingerprint::Exact
                && let Some(count) = self.exact_cluster_counts[band.index()].get_mut(slot)
            {
                *count += 1;
            }
            let first_seen_seq = self.next_seq;
            self.next_seq += 1;
            by_template.insert(
                template.to_owned(),
                InternedCluster::Pending {
                    first_seen_seq,
                    first_page: page_index,
                    sample,
                    first_values: values.into_first_values(),
                },
            );
            return;
        };
        match existing {
            InternedCluster::Pending { first_page, .. } => {
                if *first_page == page_index {
                    return;
                }
                let index = self.clusters.len();
                let owned_template = template.to_owned();
                let previous = std::mem::replace(existing, InternedCluster::Promoted(index));
                let InternedCluster::Pending {
                    first_seen_seq,
                    first_page,
                    sample,
                    first_values,
                } = previous
                else {
                    unreachable!("occupied pending entry just matched Pending");
                };
                let numeric = match values {
                    ClusterValues::Exact => None,
                    ClusterValues::Numeric(current) => {
                        let mut table = NumericTable::default();
                        table.push_first_row(first_values);
                        table.push_row(current);
                        Some(table)
                    }
                };
                self.clusters.push(Cluster {
                    first_seen_seq,
                    band,
                    slot,
                    fingerprint,
                    template: owned_template,
                    sample,
                    occurrences: vec![first_page, page_index],
                    numeric,
                });
            }
            InternedCluster::Promoted(index) => {
                let cluster = &mut self.clusters[*index];
                if cluster.occurrences.last() != Some(&page_index) {
                    cluster.occurrences.push(page_index);
                    if let ClusterValues::Numeric(current) = values
                        && let Some(numeric) = cluster.numeric.as_mut()
                    {
                        numeric.push_row(current);
                    }
                }
            }
        }
    }

    fn register_candidate(
        &mut self,
        trimmed: &'a str,
        analysis: &CandidateAnalysis<'_>,
        band: FurnitureBand,
        slot: usize,
        page_index: usize,
    ) {
        let band_index = band.index();
        if let Some(count) = self.candidate_counts[band_index].get_mut(slot) {
            *count += 1;
        }
        self.intern_cluster(
            band,
            slot,
            analysis.exact,
            trimmed,
            page_index,
            ClusterValues::Exact,
        );
        if let Some(numeric) = &analysis.numeric {
            self.intern_cluster(
                band,
                slot,
                numeric.template,
                trimmed,
                page_index,
                ClusterValues::Numeric(numeric.values),
            );
        }
    }
}

/// The disjoint discovery slices for a page with `non_empty` non-empty lines.
/// When both bands are enabled and their quotas overlap, the lines are split
/// into a head slice and a tail slice without sharing a line; header gets the
/// extra line on an odd count, matching the header tie-break used later.
fn discovery_split(non_empty: usize, header_lines: usize, footer_lines: usize) -> (usize, usize) {
    match (header_lines, footer_lines) {
        (0, _) => (0, footer_lines.min(non_empty)),
        (_, 0) => (header_lines.min(non_empty), 0),
        _ if non_empty >= header_lines.saturating_add(footer_lines) => {
            (header_lines.min(non_empty), footer_lines.min(non_empty))
        }
        _ => {
            let head = header_lines.min(
                non_empty
                    .saturating_sub(footer_lines)
                    .max(non_empty.div_ceil(2)),
            );
            let tail = non_empty - head;
            (head, tail)
        }
    }
}

#[cfg(test)]
thread_local! {
    // Deterministic work evidence for numeric-dense scaling tests: counts the
    // slot comparisons performed by numeric run detection.
    static NUMERIC_SLOT_COMPARISONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_numeric_slot_comparison() {
    NUMERIC_SLOT_COMPARISONS.with(|count| count.set(count.get() + 1));
}

#[cfg(test)]
pub(super) fn reset_numeric_slot_comparisons() {
    NUMERIC_SLOT_COMPARISONS.with(|count| count.set(0));
}

#[cfg(test)]
pub(super) fn numeric_slot_comparisons() -> usize {
    NUMERIC_SLOT_COMPARISONS.with(std::cell::Cell::get)
}

/// The single slot that can track pagination between two consecutive
/// occurrences. A valid pair differs in exactly one slot, every other slot is
/// present and equal, and that slot's value advances by a positive delta no
/// larger than the page gap.
fn numeric_transition(
    cluster: &Cluster<'_>,
    numeric: &NumericTable,
    transition: usize,
    slot_count: usize,
) -> Option<usize> {
    let previous_len = numeric.row_len(transition);
    if previous_len != numeric.row_len(transition + 1) {
        return None;
    }
    let previous_start = numeric.row_start(transition);
    let current_start = numeric.row_start(transition + 1);
    let mut differing: Option<(usize, u64, u64)> = None;
    for slot in 0..previous_len {
        #[cfg(test)]
        note_numeric_slot_comparison();
        let (Some(previous_value), Some(current_value)) = (
            numeric.flat_value(previous_start + slot),
            numeric.flat_value(current_start + slot),
        ) else {
            return None;
        };
        if previous_value != current_value {
            if differing.is_some() {
                return None;
            }
            differing = Some((slot, previous_value, current_value));
        }
    }
    let (tracked, previous_value, current_value) = differing?;
    if tracked >= slot_count {
        return None;
    }
    let delta_value = current_value.checked_sub(previous_value)?;
    if delta_value == 0 {
        return None;
    }
    let previous_page = cluster.occurrences[transition];
    let current_page = cluster.occurrences[transition + 1];
    let delta_page = current_page.saturating_sub(previous_page);
    if delta_page == 0 || (delta_value as u128) > (delta_page as u128) {
        return None;
    }
    Some(tracked)
}

/// Visit every maximal same-slot run of consecutive valid transitions as
/// `(tracked_slot, first_occurrence, occurrence_count)`.
fn visit_numeric_runs(
    cluster: &Cluster<'_>,
    numeric: &NumericTable,
    slot_count: usize,
    mut visit: impl FnMut(usize, usize, usize),
) {
    let occurrence_count = cluster.occurrences.len();
    if occurrence_count < 2 {
        return;
    }
    let mut segment_label = numeric_transition(cluster, numeric, 0, slot_count);
    let mut segment_start = 0usize;
    for transition in 1..occurrence_count - 1 {
        let label = numeric_transition(cluster, numeric, transition, slot_count);
        if label != segment_label {
            if let Some(slot) = segment_label {
                let run_len = transition - segment_start + 1;
                visit(slot, segment_start, run_len);
            }
            segment_label = label;
            segment_start = transition;
        }
    }
    if let Some(slot) = segment_label {
        visit(slot, segment_start, occurrence_count - segment_start);
    }
}

/// Find a single page-tracking numeric slot for a numeric-template cluster,
/// retain every run of at least `min_pages`, and return the union of those
/// run pages in ascending physical order.
fn numeric_run_pages(cluster: &Cluster<'_>, min_pages: usize) -> Option<Vec<usize>> {
    let numeric = cluster.numeric.as_ref()?;
    let slot_count = numeric.first_row_len();
    if slot_count == 0 || cluster.occurrences.len() < min_pages {
        return None;
    }

    let mut retained_lens = vec![0usize; slot_count];
    let mut max_runs = vec![0usize; slot_count];
    visit_numeric_runs(cluster, numeric, slot_count, |slot, _, run_len| {
        if run_len >= min_pages {
            retained_lens[slot] += run_len;
            max_runs[slot] = max_runs[slot].max(run_len);
        }
    });

    let mut best_slot: Option<usize> = None;
    for slot in 0..slot_count {
        let retained_len = retained_lens[slot];
        if retained_len == 0 {
            continue;
        }
        let better = match best_slot {
            None => true,
            Some(best) => {
                retained_len > retained_lens[best]
                    || (retained_len == retained_lens[best] && max_runs[slot] > max_runs[best])
            }
        };
        if better {
            best_slot = Some(slot);
        }
    }
    let best_slot = best_slot?;

    let mut pages = Vec::new();
    visit_numeric_runs(cluster, numeric, slot_count, |slot, start, run_len| {
        if slot == best_slot && run_len >= min_pages {
            pages.extend_from_slice(&cluster.occurrences[start..start + run_len]);
        }
    });
    if pages.is_empty() { None } else { Some(pages) }
}

struct EvidenceContext {
    non_empty_page_count: usize,
    min_pages: usize,
    min_ratio: f64,
    non_empty_positions: Vec<Option<usize>>,
    parity_positions: [Vec<Option<usize>>; 2],
    parity_denominators: [usize; 2],
    tvs: [Vec<f64>; 2],
}

fn longest_contiguous_run(support_pages: &[usize], positions: &[Option<usize>]) -> usize {
    let mut longest = 0usize;
    let mut current = 0usize;
    let mut previous_position: Option<usize> = None;
    for &page_index in support_pages {
        let Some(position) = positions.get(page_index).copied().flatten() else {
            continue;
        };
        current = match previous_position {
            Some(previous) if position == previous + 1 => current + 1,
            _ => 1,
        };
        longest = longest.max(current);
        previous_position = Some(position);
    }
    longest
}

fn evaluate_evidence(
    cluster: &Cluster<'_>,
    support_pages: &[usize],
    context: &EvidenceContext,
) -> Option<(FurnitureParity, FurnitureEvidence)> {
    let support_len = support_pages.len();
    if support_len > 0
        && support_len as f64 / context.non_empty_page_count as f64 >= context.min_ratio
        && support_len >= context.min_pages
    {
        return Some((FurnitureParity::All, FurnitureEvidence::Quorum));
    }

    let mut parity_counts = [0usize; 2];
    for &page_index in support_pages {
        parity_counts[if page_index % 2 == 0 { 0 } else { 1 }] += 1;
    }
    let minimum_lane_coverage = context.min_ratio.max(0.60);
    let mut best_lane: Option<(FurnitureParity, usize, f64)> = None;
    for (lane_index, parity) in [(0usize, FurnitureParity::Odd), (1, FurnitureParity::Even)] {
        let lane_support = parity_counts[lane_index];
        if lane_support < context.min_pages
            || (lane_support as u128) * 100 < (support_len as u128) * 85
        {
            continue;
        }
        let denominator = context.parity_denominators[lane_index];
        if denominator == 0 {
            continue;
        }
        let lane_coverage = lane_support as f64 / denominator as f64;
        if lane_coverage < minimum_lane_coverage {
            continue;
        }
        let better = match best_lane {
            None => true,
            Some((_, best_support, best_coverage)) => {
                lane_coverage > best_coverage
                    || (lane_coverage == best_coverage && lane_support > best_support)
            }
        };
        if better {
            best_lane = Some((parity, lane_support, lane_coverage));
        }
    }
    if let Some((parity, _, _)) = best_lane {
        return Some((parity, FurnitureEvidence::Quorum));
    }

    let band_index = cluster.band.index();
    let tvs = context
        .tvs
        .get(band_index)
        .and_then(|slots| slots.get(cluster.slot))
        .copied()
        .unwrap_or(1.0);
    if tvs >= 0.50 || tvs.is_nan() {
        return None;
    }

    if longest_contiguous_run(support_pages, &context.non_empty_positions)
        >= context.min_pages.max(4)
    {
        return Some((FurnitureParity::All, FurnitureEvidence::Run));
    }

    let parity_threshold = context.min_pages.max(3);
    let odd_run = longest_contiguous_run(support_pages, &context.parity_positions[0]);
    let even_run = longest_contiguous_run(support_pages, &context.parity_positions[1]);
    let mut best_parity_run: Option<(FurnitureParity, usize)> = None;
    if odd_run >= parity_threshold {
        best_parity_run = Some((FurnitureParity::Odd, odd_run));
    }
    if even_run >= parity_threshold && best_parity_run.is_none_or(|(_, run)| even_run > run) {
        best_parity_run = Some((FurnitureParity::Even, even_run));
    }
    best_parity_run.map(|(parity, _)| (parity, FurnitureEvidence::Run))
}

#[derive(Default)]
struct SlotPatternLookup {
    exact: HashMap<String, usize>,
    numeric: HashMap<String, usize>,
}

impl SlotPatternLookup {
    fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.numeric.is_empty()
    }
}

fn pattern_better(
    candidate: usize,
    incumbent: usize,
    patterns: &[FurniturePattern],
    support_page_counts: &[usize],
) -> bool {
    let candidate_support = support_page_counts[candidate];
    let incumbent_support = support_page_counts[incumbent];
    if candidate_support != incumbent_support {
        return candidate_support > incumbent_support;
    }
    let candidate_is_header = patterns[candidate].band == FurnitureBand::Header;
    let incumbent_is_header = patterns[incumbent].band == FurnitureBand::Header;
    if candidate_is_header != incumbent_is_header {
        return candidate_is_header;
    }
    candidate < incumbent
}

/// The largest number of compact candidate lines a single page can retain.
const MAX_PAGE_CANDIDATES: usize = MAX_LINE_SLOTS * 2;

/// Fixed per-page metadata for the compact candidate lines retained in the
/// shared flat buffer. `head_indices` and `tail_indices` are candidate offsets
/// relative to `candidate_offset`; entries may share a candidate when a short
/// page's header and footer quotas overlap.
struct PageEdges {
    page_index: usize,
    candidate_offset: usize,
    non_empty_count: usize,
    head_count: u8,
    tail_count: u8,
    head_indices: [u8; MAX_LINE_SLOTS],
    tail_indices: [u8; MAX_LINE_SLOTS],
}

/// Split one page once and append only the head and tail non-empty lines that
/// discovery or matching can examine; interior body lines are never stored.
fn collect_page_edges<'a>(
    page: &'a str,
    page_index: usize,
    header_lines: usize,
    footer_lines: usize,
    candidates: &mut Vec<PhysicalLine<'a>>,
) -> Option<PageEdges> {
    let mut head_lines = [None; MAX_LINE_SLOTS];
    let mut tail_lines = [None; MAX_LINE_SLOTS];
    let mut head_count = 0usize;
    let mut tail_count = 0usize;
    let mut tail_start = 0usize;
    let mut non_empty_count = 0usize;

    for line in physical_lines(page) {
        if is_blank_line(line.content) {
            continue;
        }
        non_empty_count += 1;
        if head_count < header_lines {
            head_lines[head_count] = Some(line);
            head_count += 1;
        }
        if footer_lines > 0 {
            if tail_count < footer_lines {
                tail_lines[(tail_start + tail_count) % footer_lines] = Some(line);
                tail_count += 1;
            } else {
                tail_lines[tail_start] = Some(line);
                tail_start = (tail_start + 1) % footer_lines;
            }
        }
    }
    if non_empty_count == 0 {
        return None;
    }

    let candidate_offset = candidates.len();
    for head in &head_lines[..head_count] {
        candidates.push(head.expect("head slot populated"));
    }
    let mut head_indices = [0u8; MAX_LINE_SLOTS];
    for (slot, index) in head_indices.iter_mut().take(head_count).enumerate() {
        *index = slot as u8;
    }

    let mut ascending_tail_indices = [0u8; MAX_LINE_SLOTS];
    for logical in 0..tail_count {
        let line = tail_lines[(tail_start + logical) % footer_lines].expect("tail slot populated");
        let candidate_index = match candidates[candidate_offset..]
            .iter()
            .position(|candidate| candidate.index == line.index)
        {
            Some(index) => index,
            None => {
                let index = candidates.len() - candidate_offset;
                candidates.push(line);
                index
            }
        };
        ascending_tail_indices[logical] = candidate_index as u8;
    }
    let mut tail_indices = [0u8; MAX_LINE_SLOTS];
    for slot in 0..tail_count {
        tail_indices[slot] = ascending_tail_indices[tail_count - 1 - slot];
    }

    Some(PageEdges {
        page_index,
        candidate_offset,
        non_empty_count,
        head_count: head_count as u8,
        tail_count: tail_count as u8,
        head_indices,
        tail_indices,
    })
}

#[derive(Clone, Copy)]
struct PageMatch {
    band: FurnitureBand,
    pattern_index: usize,
    byte_start: usize,
    byte_end: usize,
    scalar_start: usize,
    scalar_end: usize,
}

fn set_page_match(
    matches: &mut [Option<PageMatch>],
    candidate_index: usize,
    line: &PhysicalLine<'_>,
    band: FurnitureBand,
    pattern_index: usize,
    patterns: &[FurniturePattern],
    support_page_counts: &[usize],
) {
    let replace = match &matches[candidate_index] {
        None => true,
        Some(existing) => pattern_better(
            pattern_index,
            existing.pattern_index,
            patterns,
            support_page_counts,
        ),
    };
    if replace {
        matches[candidate_index] = Some(PageMatch {
            band,
            pattern_index,
            byte_start: line.byte_start,
            byte_end: line.byte_end,
            scalar_start: line.scalar_start,
            scalar_end: line.scalar_end,
        });
    }
}

fn choose_slot_pattern(
    lookup: &SlotPatternLookup,
    analysis: &CandidateAnalysis<'_>,
    patterns: &[FurniturePattern],
    support_page_counts: &[usize],
) -> Option<usize> {
    let exact = lookup.exact.get(analysis.exact).copied();
    let numeric = analysis
        .numeric
        .as_ref()
        .and_then(|numeric| lookup.numeric.get(numeric.template).copied());
    match (exact, numeric) {
        (Some(exact), Some(numeric)) => {
            if pattern_better(numeric, exact, patterns, support_page_counts) {
                Some(numeric)
            } else {
                Some(exact)
            }
        }
        (Some(exact), None) => Some(exact),
        (None, Some(numeric)) => Some(numeric),
        (None, None) => None,
    }
}

/// Detect cross-page running header and footer patterns over a document's
/// physical pages and return the deterministic report.
pub fn detect_page_furniture(pages: &[&str], options: FurnitureOptions) -> FurnitureReport {
    let header_lines = options.header_lines.min(MAX_LINE_SLOTS);
    let footer_lines = options.footer_lines.min(MAX_LINE_SLOTS);
    let min_pages = options.min_pages.max(MIN_PAGES_FLOOR);
    let invalid_ratio =
        !options.min_ratio.is_finite() || options.min_ratio <= 0.0 || options.min_ratio > 1.0;

    if invalid_ratio || (header_lines == 0 && footer_lines == 0) || pages.len() < min_pages {
        let non_empty_page_count = pages.iter().filter(|&&page| !is_blank_line(page)).count();
        return FurnitureReport::empty(pages.len(), non_empty_page_count);
    }

    let mut discovery = DiscoveryState::new(header_lines, footer_lines);
    let mut analyzer = CandidateAnalyzer::new();

    let mut non_empty_page_count = 0usize;
    let mut non_empty_pages = Vec::new();
    let mut candidates: Vec<PhysicalLine<'_>> = Vec::new();
    let mut page_edges: Vec<PageEdges> = Vec::new();

    for (page_index, &page) in pages.iter().enumerate() {
        let Some(edges) = collect_page_edges(
            page,
            page_index,
            header_lines,
            footer_lines,
            &mut candidates,
        ) else {
            continue;
        };
        non_empty_page_count += 1;
        non_empty_pages.push(page_index);

        let (head_count, tail_count) =
            discovery_split(edges.non_empty_count, header_lines, footer_lines);
        let candidate_offset = edges.candidate_offset;
        for (slot, &index) in edges.head_indices.iter().take(head_count).enumerate() {
            let local_index = usize::from(index);
            let line = candidates[candidate_offset + local_index];
            let trimmed = line.content.trim();
            if let Some(analysis) = analyzer.analyze_candidate(trimmed) {
                discovery.register_candidate(
                    trimmed,
                    &analysis,
                    FurnitureBand::Header,
                    slot,
                    page_index,
                );
            }
        }
        for (slot, &index) in edges.tail_indices.iter().take(tail_count).enumerate() {
            let local_index = usize::from(index);
            let line = candidates[candidate_offset + local_index];
            let trimmed = line.content.trim();
            if let Some(analysis) = analyzer.analyze_candidate(trimmed) {
                discovery.register_candidate(
                    trimmed,
                    &analysis,
                    FurnitureBand::Footer,
                    slot,
                    page_index,
                );
            }
        }
        page_edges.push(edges);
    }

    if non_empty_page_count < min_pages {
        return FurnitureReport::empty(pages.len(), non_empty_page_count);
    }
    candidates.shrink_to_fit();

    let DiscoveryState {
        mut clusters,
        candidate_counts,
        exact_cluster_counts,
        ..
    } = discovery;

    clusters.sort_unstable_by_key(|cluster| cluster.first_seen_seq);

    let mut non_empty_positions = vec![None; pages.len()];
    let mut parity_positions = [vec![None; pages.len()], vec![None; pages.len()]];
    let mut parity_denominators = [0usize; 2];
    for (position, page_index) in non_empty_pages.into_iter().enumerate() {
        non_empty_positions[page_index] = Some(position);
        let parity_index = if page_index % 2 == 0 { 0 } else { 1 };
        parity_positions[parity_index][page_index] = Some(parity_denominators[parity_index]);
        parity_denominators[parity_index] += 1;
    }

    let mut tvs = [vec![0.0f64; header_lines], vec![0.0f64; footer_lines]];
    for band_index in 0..2 {
        for slot in 0..tvs[band_index].len() {
            let total = candidate_counts[band_index][slot];
            if total > 0 {
                tvs[band_index][slot] =
                    exact_cluster_counts[band_index][slot] as f64 / total as f64;
            }
        }
    }

    let evidence_context = EvidenceContext {
        non_empty_page_count,
        min_pages,
        min_ratio: options.min_ratio,
        non_empty_positions,
        parity_positions,
        parity_denominators,
        tvs,
    };

    let mut patterns: Vec<FurniturePattern> = Vec::new();
    for cluster in clusters {
        let support_pages = if cluster.fingerprint == FurnitureFingerprint::Exact {
            cluster.occurrences.clone()
        } else {
            let Some(pages) = numeric_run_pages(&cluster, min_pages) else {
                continue;
            };
            pages
        };
        if support_pages.len() < min_pages {
            continue;
        }
        let Some((parity, evidence)) =
            evaluate_evidence(&cluster, &support_pages, &evidence_context)
        else {
            continue;
        };
        let coverage = support_pages.len() as f64 / non_empty_page_count as f64;
        patterns.push(FurniturePattern {
            band: cluster.band,
            slot: cluster.slot,
            fingerprint: cluster.fingerprint,
            template: cluster.template,
            sample: cluster.sample.to_string(),
            pages: support_pages,
            coverage,
            parity,
            evidence,
        });
    }
    drop(evidence_context);

    if patterns.is_empty() {
        return FurnitureReport::empty(pages.len(), non_empty_page_count);
    }

    let mut lookup = [
        (0..header_lines)
            .map(|_| SlotPatternLookup::default())
            .collect::<Vec<_>>(),
        (0..footer_lines)
            .map(|_| SlotPatternLookup::default())
            .collect::<Vec<_>>(),
    ];
    for (pattern_index, pattern) in patterns.iter().enumerate() {
        let band_index = pattern.band.index();
        if let Some(slot) = lookup[band_index].get_mut(pattern.slot) {
            match pattern.fingerprint {
                FurnitureFingerprint::Exact => {
                    slot.exact.insert(pattern.template.clone(), pattern_index);
                }
                FurnitureFingerprint::NumericTemplate => {
                    slot.numeric.insert(pattern.template.clone(), pattern_index);
                }
            }
        }
    }

    let support_page_counts: Vec<usize> =
        patterns.iter().map(|pattern| pattern.pages.len()).collect();
    let mut pattern_pages: Vec<Vec<usize>> = Vec::with_capacity(patterns.len());
    for pattern in &mut patterns {
        let mut pages = std::mem::take(&mut pattern.pages);
        pages.clear();
        pattern_pages.push(pages);
    }

    let line_reserve = support_page_counts
        .iter()
        .sum::<usize>()
        .min(candidates.len());
    let candidate_text_bytes: usize = candidates.iter().map(|line| line.content.len()).sum();
    let expected_text_reserve = candidate_text_bytes
        .saturating_mul(line_reserve)
        .checked_div(candidates.len())
        .unwrap_or(0);
    let mut final_lines: Vec<FurnitureLine> = Vec::with_capacity(line_reserve);
    let mut expected = ExpectedLines::default();
    expected.reserve(line_reserve, expected_text_reserve);

    for edges in &page_edges {
        let page_index = edges.page_index;
        let candidate_offset = edges.candidate_offset;
        let head_count = usize::from(edges.head_count);
        let tail_count = usize::from(edges.tail_count);
        let mut matches: [Option<PageMatch>; MAX_PAGE_CANDIDATES] = [None; MAX_PAGE_CANDIDATES];

        for slot in 0..head_count {
            if lookup[0][slot].is_empty() {
                continue;
            }
            let local_index = usize::from(edges.head_indices[slot]);
            let line = candidates[candidate_offset + local_index];
            let trimmed = line.content.trim();
            let Some(analysis) = analyzer.analyze_candidate(trimmed) else {
                continue;
            };
            let Some(pattern_index) =
                choose_slot_pattern(&lookup[0][slot], &analysis, &patterns, &support_page_counts)
            else {
                continue;
            };
            set_page_match(
                &mut matches,
                local_index,
                &line,
                FurnitureBand::Header,
                pattern_index,
                &patterns,
                &support_page_counts,
            );
        }

        for slot in 0..tail_count {
            if lookup[1][slot].is_empty() {
                continue;
            }
            let local_index = usize::from(edges.tail_indices[slot]);
            let line = candidates[candidate_offset + local_index];
            let trimmed = line.content.trim();
            let Some(analysis) = analyzer.analyze_candidate(trimmed) else {
                continue;
            };
            let Some(pattern_index) =
                choose_slot_pattern(&lookup[1][slot], &analysis, &patterns, &support_page_counts)
            else {
                continue;
            };
            set_page_match(
                &mut matches,
                local_index,
                &line,
                FurnitureBand::Footer,
                pattern_index,
                &patterns,
                &support_page_counts,
            );
        }

        let mut kept_candidates = [0usize; MAX_PAGE_CANDIDATES];
        let mut kept_count = 0usize;
        for &index in &edges.head_indices[..head_count] {
            let local_index = usize::from(index);
            match matches[local_index] {
                Some(page_match) if page_match.band == FurnitureBand::Header => {
                    kept_candidates[kept_count] = local_index;
                    kept_count += 1;
                }
                _ => break,
            }
        }
        for &index in &edges.tail_indices[..tail_count] {
            let local_index = usize::from(index);
            match matches[local_index] {
                Some(page_match) if page_match.band == FurnitureBand::Footer => {
                    kept_candidates[kept_count] = local_index;
                    kept_count += 1;
                }
                _ => break,
            }
        }
        kept_candidates[..kept_count].sort_unstable();

        for &local_index in &kept_candidates[..kept_count] {
            let line = candidates[candidate_offset + local_index];
            let Some(page_match) = matches[local_index] else {
                continue;
            };
            final_lines.push(FurnitureLine {
                page_index,
                line_index: line.index,
                band: page_match.band,
                start: page_match.scalar_start,
                end: page_match.scalar_end,
                byte_start: page_match.byte_start,
                byte_end: page_match.byte_end,
                pattern_index: page_match.pattern_index,
            });
            expected.push(line.content, line.terminator);
            if let Some(pages) = pattern_pages.get_mut(page_match.pattern_index)
                && pages.last() != Some(&page_index)
            {
                pages.push(page_index);
            }
        }
    }

    drop(candidates);
    drop(page_edges);

    let mut old_to_new: Vec<Option<usize>> = vec![None; patterns.len()];
    let mut final_patterns = Vec::new();
    for (old_index, mut pattern) in patterns.into_iter().enumerate() {
        if pattern_pages[old_index].is_empty() {
            continue;
        }
        let new_index = final_patterns.len();
        old_to_new[old_index] = Some(new_index);
        pattern.pages = std::mem::take(&mut pattern_pages[old_index]);
        pattern.pages.shrink_to_fit();
        pattern.coverage = pattern.pages.len() as f64 / non_empty_page_count as f64;
        final_patterns.push(pattern);
    }

    for line in &mut final_lines {
        debug_assert!(
            old_to_new[line.pattern_index].is_some(),
            "every surviving line belongs to a surviving pattern"
        );
        line.pattern_index = old_to_new[line.pattern_index]
            .expect("every surviving line belongs to a surviving pattern");
    }

    final_lines.shrink_to_fit();
    expected.shrink_to_fit();

    FurnitureReport {
        page_count: pages.len(),
        non_empty_page_count,
        patterns: final_patterns,
        lines: final_lines,
        expected_lines: expected,
    }
}

fn terminator_matches(page: &str, end: usize, expected: FurnitureLineTerminator) -> bool {
    let bytes = page.as_bytes();
    match expected {
        FurnitureLineTerminator::None => end == bytes.len(),
        FurnitureLineTerminator::CrLf => {
            bytes.get(end) == Some(&b'\r') && bytes.get(end + 1) == Some(&b'\n')
        }
        FurnitureLineTerminator::Lf => bytes.get(end) == Some(&b'\n'),
        FurnitureLineTerminator::Cr => {
            bytes.get(end) == Some(&b'\r') && bytes.get(end + 1).copied() != Some(b'\n')
        }
    }
}

/// Validate `pages` against `report` and remove every selected matched
/// physical line plus its original terminator. Validation covers the full
/// selected set before any output is produced, so a mismatch fails closed.
pub fn strip(
    report: &FurnitureReport,
    pages: &[&str],
    band: FurnitureStripBand,
) -> Result<FurnitureStripResult, FurnitureError> {
    report.strip(pages, band)
}

/// Validate `pages` against explicit matched lines and their retained
/// expectations, then remove every selected line plus its original terminator.
/// Each iterator item carries one line and its aligned expectation. Selected
/// lines are ordered by page and byte offset before output, so callers may
/// supply filtered or reordered matches. Validation covers the full selected
/// set before any output is produced, so a mismatch fails closed.
pub fn strip_with_expected<'a, I>(
    page_count: usize,
    lines: I,
    pages: &[&str],
    band: FurnitureStripBand,
) -> Result<FurnitureStripResult, FurnitureError>
where
    I: IntoIterator<Item = (FurnitureLine, FurnitureLineExpectation<'a>)>,
{
    if pages.len() != page_count {
        return Err(FurnitureError::PageCountMismatch {
            expected: page_count,
            actual: pages.len(),
        });
    }

    let mut selected: Vec<(FurnitureLine, FurnitureLineExpectation<'a>)> = lines
        .into_iter()
        .filter(|(line, _)| band.includes(line.band))
        .collect();

    let in_output_order = selected.windows(2).all(|pair| {
        (pair[0].0.page_index, pair[0].0.byte_start) <= (pair[1].0.page_index, pair[1].0.byte_start)
    });
    if !in_output_order {
        selected.sort_by_key(|(line, _)| (line.page_index, line.byte_start));
    }

    for &(line, expected) in &selected {
        let Some(page) = pages.get(line.page_index) else {
            return Err(FurnitureError::SpanOutOfBounds {
                page_index: line.page_index,
                line_index: line.line_index,
                byte_start: line.byte_start,
                byte_end: line.byte_end,
                page_bytes: 0,
            });
        };
        let Some(actual) = page.get(line.byte_start..line.byte_end) else {
            return Err(FurnitureError::SpanOutOfBounds {
                page_index: line.page_index,
                line_index: line.line_index,
                byte_start: line.byte_start,
                byte_end: line.byte_end,
                page_bytes: page.len(),
            });
        };
        if actual != expected.content {
            return Err(FurnitureError::LineContentMismatch {
                page_index: line.page_index,
                line_index: line.line_index,
            });
        }
        if !terminator_matches(page, line.byte_end, expected.terminator) {
            return Err(FurnitureError::LineTerminatorMismatch {
                page_index: line.page_index,
                line_index: line.line_index,
            });
        }
    }

    let mut result: Vec<Option<String>> = vec![None; page_count];
    let mut selected_index = 0usize;
    for (page_index, &page) in pages.iter().enumerate() {
        if selected_index >= selected.len() || selected[selected_index].0.page_index != page_index {
            continue;
        }
        let mut output = String::with_capacity(page.len());
        let mut cursor = 0usize;
        while selected_index < selected.len() && selected[selected_index].0.page_index == page_index
        {
            let (line, expected) = selected[selected_index];
            let removal_end = match line.byte_end.checked_add(expected.terminator.len()) {
                Some(end) if end <= page.len() => end,
                _ => {
                    return Err(FurnitureError::SpanOutOfBounds {
                        page_index: line.page_index,
                        line_index: line.line_index,
                        byte_start: line.byte_start,
                        byte_end: line.byte_end,
                        page_bytes: page.len(),
                    });
                }
            };
            if cursor > line.byte_start {
                return Err(FurnitureError::SpanOutOfBounds {
                    page_index: line.page_index,
                    line_index: line.line_index,
                    byte_start: line.byte_start,
                    byte_end: line.byte_end,
                    page_bytes: page.len(),
                });
            }
            output.push_str(&page[cursor..line.byte_start]);
            cursor = removal_end;
            selected_index += 1;
        }
        output.push_str(&page[cursor..]);
        result[page_index] = Some(output);
    }

    Ok(FurnitureStripResult { pages: result })
}
