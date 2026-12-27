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
//! total page text plus candidate occurrences. All offsets are retained in
//! both UTF-8 bytes and Unicode scalar values: the byte spans let callers
//! slice the original page safely, while the scalar spans are the public
//! codepoint coordinates the Python view exposes.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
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

/// Split strictly on `\r\n`, `\n`, or `\r`, tracking both byte and Unicode
/// scalar offsets of the line content excluding the terminator.
fn split_physical_lines(page: &str) -> Vec<PhysicalLine<'_>> {
    let bytes = page.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut scalar_position = 0usize;
    let mut line_index = 0usize;

    while i < bytes.len() {
        let terminator = match bytes[i] {
            b'\r' if bytes.get(i + 1) == Some(&b'\n') => Some(FurnitureLineTerminator::CrLf),
            b'\r' => Some(FurnitureLineTerminator::Cr),
            b'\n' => Some(FurnitureLineTerminator::Lf),
            _ => None,
        };
        let Some(terminator) = terminator else {
            i += 1;
            continue;
        };
        let terminator_len = terminator.len();
        let content = &page[start..i];
        let scalar_len = content.chars().count();
        lines.push(PhysicalLine {
            index: line_index,
            byte_start: start,
            byte_end: i,
            scalar_start: scalar_position,
            scalar_end: scalar_position + scalar_len,
            content,
            terminator,
        });
        scalar_position += scalar_len + terminator_len;
        i += terminator_len;
        start = i;
        line_index += 1;
    }

    let content = &page[start..];
    let scalar_len = content.chars().count();
    lines.push(PhysicalLine {
        index: line_index,
        byte_start: start,
        byte_end: bytes.len(),
        scalar_start: scalar_position,
        scalar_end: scalar_position + scalar_len,
        content,
        terminator: FurnitureLineTerminator::None,
    });
    lines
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

struct NumericTemplate {
    template: String,
    /// One entry per collapsed numeric slot, in template order. `None` marks
    /// a run whose checked `u64` parse overflowed.
    values: Vec<Option<u64>>,
}

struct LineAnalysis {
    exact: String,
    numeric: Option<NumericTemplate>,
}

fn analyze_candidate(trimmed: &str) -> Option<LineAnalysis> {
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
    let mut tokens = Vec::new();
    for raw in trimmed.split(|c: char| c.is_whitespace()) {
        if raw.is_empty() {
            continue;
        }
        let mut text = String::with_capacity(raw.len());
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
                text.push(lower);
            }
        }
        if text.is_empty() {
            continue;
        }
        let case = match (saw_upper, saw_lower) {
            (true, true) => LetterCase::Mixed,
            (true, false) => LetterCase::Upper,
            (false, true) => LetterCase::Lower,
            (false, false) => LetterCase::None,
        };
        tokens.push(NormalizedToken { text, case });
    }
    if tokens.is_empty() {
        return None;
    }
    let exact = tokens
        .iter()
        .map(|token| token.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    if exact.is_empty() {
        return None;
    }
    let numeric = numeric_template(&tokens, &exact);
    Some(LineAnalysis { exact, numeric })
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

/// If the whole normalised line is a recognised pagination form, return the
/// token indices that hold its numeric or Roman positions.
fn pagination_number_positions(tokens: &[NormalizedToken]) -> Option<Vec<usize>> {
    match tokens {
        [token] if is_numeric_word(token) => Some(vec![0]),
        [cue, token] if is_page_cue(&cue.text) && is_numeric_word(token) => Some(vec![1]),
        [left, token, right] if left.text == "-" && right.text == "-" && is_numeric_word(token) => {
            Some(vec![1])
        }
        [first, of, last] if of.text == "of" && is_numeric_word(first) && is_numeric_word(last) => {
            Some(vec![0, 2])
        }
        [cue, first, of, last]
            if is_page_cue(&cue.text)
                && is_numeric_word(first)
                && of.text == "of"
                && is_numeric_word(last) =>
        {
            Some(vec![1, 3])
        }
        _ => None,
    }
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

fn numeric_template(tokens: &[NormalizedToken], exact: &str) -> Option<NumericTemplate> {
    if exact.chars().any(is_currency_or_percent) {
        return None;
    }
    if has_decimal_or_grouped_amount(exact) || has_outline_prefix(exact) {
        return None;
    }

    let pagination_positions = pagination_number_positions(tokens);
    let mut transformed_tokens = Vec::with_capacity(tokens.len());
    let mut values = Vec::new();

    for (token_index, token) in tokens.iter().enumerate() {
        let collapse_roman = pagination_positions
            .as_ref()
            .is_some_and(|positions| positions.contains(&token_index));
        if collapse_roman && let Some(value) = roman_value(token) {
            transformed_tokens.push("#".to_string());
            values.push(Some(value));
            continue;
        }

        let mut transformed = String::with_capacity(token.text.len());
        let mut chars = token.text.chars().peekable();
        while let Some(c) = chars.next() {
            let Some(first_digit) = decimal_digit_value(c) else {
                transformed.push(c);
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
            transformed.push('#');
            values.push(value);
        }
        transformed_tokens.push(transformed);
    }

    if values.is_empty() {
        return None;
    }
    if values.len() == 1 && pagination_positions.is_none() && has_heading_keyword(tokens) {
        return None;
    }
    let template = transformed_tokens.join(" ");
    if template == exact {
        return None;
    }
    Some(NumericTemplate { template, values })
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ClusterKey {
    band: FurnitureBand,
    slot: usize,
    fingerprint: FurnitureFingerprint,
    template: String,
}

struct Occurrence {
    page_index: usize,
    values: Vec<Option<u64>>,
}

enum FirstValues {
    Empty,
    One(u64),
    Boxed(Box<[Option<u64>]>),
}

impl FirstValues {
    fn from_vec(values: Vec<Option<u64>>) -> Self {
        match values.as_slice() {
            [] => Self::Empty,
            [Some(value)] => Self::One(*value),
            _ => Self::Boxed(values.into_boxed_slice()),
        }
    }

    fn into_vec(self) -> Vec<Option<u64>> {
        match self {
            Self::Empty => Vec::new(),
            Self::One(value) => vec![Some(value)],
            Self::Boxed(values) => values.into_vec(),
        }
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
    occurrences: Vec<Occurrence>,
}

struct DiscoveryState<'a> {
    /// Interning map only: output order always comes from `first_seen_seq`.
    interner: HashMap<ClusterKey, InternedCluster<'a>>,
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
        fingerprint: FurnitureFingerprint,
        template: String,
        sample: &'a str,
        occurrence: Occurrence,
    ) {
        let key = ClusterKey {
            band,
            slot,
            fingerprint,
            template,
        };
        match self.interner.entry(key) {
            Entry::Vacant(entry) => {
                if fingerprint == FurnitureFingerprint::Exact
                    && let Some(count) = self.exact_cluster_counts[band.index()].get_mut(slot)
                {
                    *count += 1;
                }
                let first_seen_seq = self.next_seq;
                self.next_seq += 1;
                entry.insert(InternedCluster::Pending {
                    first_seen_seq,
                    first_page: occurrence.page_index,
                    sample,
                    first_values: FirstValues::from_vec(occurrence.values),
                });
            }
            Entry::Occupied(mut entry) => match entry.get_mut() {
                InternedCluster::Pending { first_page, .. } => {
                    if *first_page == occurrence.page_index {
                        return;
                    }
                    let template = entry.key().template.clone();
                    let index = self.clusters.len();
                    let previous = entry.insert(InternedCluster::Promoted(index));
                    let InternedCluster::Pending {
                        first_seen_seq,
                        first_page,
                        sample,
                        first_values,
                    } = previous
                    else {
                        unreachable!("occupied pending entry just matched Pending");
                    };
                    self.clusters.push(Cluster {
                        first_seen_seq,
                        band,
                        slot,
                        fingerprint,
                        template,
                        sample,
                        occurrences: vec![
                            Occurrence {
                                page_index: first_page,
                                values: first_values.into_vec(),
                            },
                            occurrence,
                        ],
                    });
                }
                InternedCluster::Promoted(index) => {
                    let cluster = &mut self.clusters[*index];
                    if cluster
                        .occurrences
                        .last()
                        .is_none_or(|last| last.page_index != occurrence.page_index)
                    {
                        cluster.occurrences.push(occurrence);
                    }
                }
            },
        }
    }

    fn register_candidate(
        &mut self,
        line: &PhysicalLine<'a>,
        band: FurnitureBand,
        slot: usize,
        page_index: usize,
    ) {
        let trimmed = line.content.trim();
        let Some(analysis) = analyze_candidate(trimmed) else {
            return;
        };
        let band_index = band.index();
        if let Some(count) = self.candidate_counts[band_index].get_mut(slot) {
            *count += 1;
        }
        let LineAnalysis { exact, numeric } = analysis;
        self.intern_cluster(
            band,
            slot,
            FurnitureFingerprint::Exact,
            exact,
            trimmed,
            Occurrence {
                page_index,
                values: Vec::new(),
            },
        );
        if let Some(numeric) = numeric {
            self.intern_cluster(
                band,
                slot,
                FurnitureFingerprint::NumericTemplate,
                numeric.template,
                trimmed,
                Occurrence {
                    page_index,
                    values: numeric.values,
                },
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

fn numeric_pair_valid(previous: &Occurrence, current: &Occurrence, tracked: usize) -> bool {
    if previous.values.len() != current.values.len() || tracked >= previous.values.len() {
        return false;
    }
    let (Some(previous_value), Some(current_value)) =
        (previous.values[tracked], current.values[tracked])
    else {
        return false;
    };
    let Some(delta_value) = current_value.checked_sub(previous_value) else {
        return false;
    };
    if delta_value == 0 {
        return false;
    }
    let delta_page = current.page_index.saturating_sub(previous.page_index);
    if delta_page == 0 || (delta_value as u128) > (delta_page as u128) {
        return false;
    }
    for slot in 0..previous.values.len() {
        if slot == tracked {
            continue;
        }
        let (Some(a), Some(b)) = (previous.values[slot], current.values[slot]) else {
            return false;
        };
        if a != b {
            return false;
        }
    }
    true
}

/// Find a single page-tracking numeric slot for a numeric-template cluster,
/// retain every run of at least `min_pages`, and return the union of those
/// run pages in ascending physical order.
fn numeric_run_pages(cluster: &Cluster<'_>, min_pages: usize) -> Option<Vec<usize>> {
    let occurrences = &cluster.occurrences;
    let slot_count = occurrences.first()?.values.len();
    if slot_count == 0 {
        return None;
    }

    let mut best_pages: Vec<usize> = Vec::new();
    let mut best_max_run = 0usize;

    for tracked in 0..slot_count {
        let mut retained_pages = Vec::new();
        let mut max_run = 0usize;
        let mut run_start = 0usize;
        let mut run_len = 0usize;

        let mut index = 0usize;
        while index < occurrences.len() {
            if run_len == 0 {
                run_start = index;
                run_len = 1;
                index += 1;
            } else if numeric_pair_valid(&occurrences[index - 1], &occurrences[index], tracked) {
                run_len += 1;
                index += 1;
            } else {
                if run_len >= min_pages {
                    retained_pages.extend(
                        occurrences[run_start..run_start + run_len]
                            .iter()
                            .map(|occurrence| occurrence.page_index),
                    );
                    max_run = max_run.max(run_len);
                }
                run_start = index;
                run_len = 1;
                index += 1;
            }
        }
        if run_len >= min_pages {
            retained_pages.extend(
                occurrences[run_start..run_start + run_len]
                    .iter()
                    .map(|occurrence| occurrence.page_index),
            );
            max_run = max_run.max(run_len);
        }

        if !retained_pages.is_empty()
            && (retained_pages.len() > best_pages.len()
                || (retained_pages.len() == best_pages.len() && max_run > best_max_run))
        {
            best_pages = retained_pages;
            best_max_run = max_run;
        }
    }

    if best_pages.is_empty() {
        None
    } else {
        Some(best_pages)
    }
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

fn pattern_better(candidate: usize, incumbent: usize, patterns: &[FurniturePattern]) -> bool {
    let candidate_pattern = &patterns[candidate];
    let incumbent_pattern = &patterns[incumbent];
    if candidate_pattern.pages.len() != incumbent_pattern.pages.len() {
        return candidate_pattern.pages.len() > incumbent_pattern.pages.len();
    }
    let candidate_is_header = candidate_pattern.band == FurnitureBand::Header;
    let incumbent_is_header = incumbent_pattern.band == FurnitureBand::Header;
    if candidate_is_header != incumbent_is_header {
        return candidate_is_header;
    }
    candidate < incumbent
}

fn analysis_for_line<'cache>(
    cache: &'cache mut HashMap<usize, Option<LineAnalysis>>,
    line: &PhysicalLine<'_>,
) -> Option<&'cache LineAnalysis> {
    cache
        .entry(line.index)
        .or_insert_with(|| analyze_candidate(line.content.trim()))
        .as_ref()
}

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
    line: &PhysicalLine<'_>,
    band: FurnitureBand,
    pattern_index: usize,
    patterns: &[FurniturePattern],
) {
    let replace = match &matches[line.index] {
        None => true,
        Some(existing) => pattern_better(pattern_index, existing.pattern_index, patterns),
    };
    if replace {
        matches[line.index] = Some(PageMatch {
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
    analysis: &LineAnalysis,
    patterns: &[FurniturePattern],
) -> Option<usize> {
    let exact = lookup.exact.get(&analysis.exact).copied();
    let numeric = analysis
        .numeric
        .as_ref()
        .and_then(|numeric| lookup.numeric.get(&numeric.template).copied());
    match (exact, numeric) {
        (Some(exact), Some(numeric)) => {
            if pattern_better(numeric, exact, patterns) {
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

    let mut non_empty_page_count = 0usize;
    let mut non_empty_pages = Vec::new();

    for (page_index, &page) in pages.iter().enumerate() {
        let lines = split_physical_lines(page);
        let non_empty_lines: Vec<&PhysicalLine<'_>> = lines
            .iter()
            .filter(|line| !is_blank_line(line.content))
            .collect();
        if non_empty_lines.is_empty() {
            continue;
        }
        non_empty_page_count += 1;
        non_empty_pages.push(page_index);

        let (head_count, tail_count) =
            discovery_split(non_empty_lines.len(), header_lines, footer_lines);
        for (slot, line) in non_empty_lines[..head_count].iter().enumerate() {
            discovery.register_candidate(line, FurnitureBand::Header, slot, page_index);
        }
        let n = non_empty_lines.len();
        for slot in 0..tail_count {
            let line = non_empty_lines[n - 1 - slot];
            discovery.register_candidate(line, FurnitureBand::Footer, slot, page_index);
        }
    }

    if non_empty_page_count < min_pages {
        return FurnitureReport::empty(pages.len(), non_empty_page_count);
    }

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
            cluster
                .occurrences
                .iter()
                .map(|occurrence| occurrence.page_index)
                .collect()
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

    let mut final_lines: Vec<FurnitureLine> = Vec::new();
    let mut expected = ExpectedLines::default();
    let mut pattern_pages: Vec<Vec<usize>> = vec![Vec::new(); patterns.len()];

    for (page_index, &page) in pages.iter().enumerate() {
        let lines = split_physical_lines(page);
        let non_empty_lines: Vec<&PhysicalLine<'_>> = lines
            .iter()
            .filter(|line| !is_blank_line(line.content))
            .collect();
        if non_empty_lines.is_empty() {
            continue;
        }

        let mut matches: Vec<Option<PageMatch>> = (0..lines.len()).map(|_| None).collect();
        let mut analysis_cache: HashMap<usize, Option<LineAnalysis>> = HashMap::new();

        let header_slots = header_lines.min(non_empty_lines.len());
        for slot in 0..header_slots {
            if lookup[0][slot].is_empty() {
                continue;
            }
            let line = non_empty_lines[slot];
            let Some(analysis) = analysis_for_line(&mut analysis_cache, line) else {
                continue;
            };
            let Some(pattern_index) = choose_slot_pattern(&lookup[0][slot], analysis, &patterns)
            else {
                continue;
            };
            set_page_match(
                &mut matches,
                line,
                FurnitureBand::Header,
                pattern_index,
                &patterns,
            );
        }

        let footer_slots = footer_lines.min(non_empty_lines.len());
        for slot in 0..footer_slots {
            if lookup[1][slot].is_empty() {
                continue;
            }
            let line = non_empty_lines[non_empty_lines.len() - 1 - slot];
            let Some(analysis) = analysis_for_line(&mut analysis_cache, line) else {
                continue;
            };
            let Some(pattern_index) = choose_slot_pattern(&lookup[1][slot], analysis, &patterns)
            else {
                continue;
            };
            set_page_match(
                &mut matches,
                line,
                FurnitureBand::Footer,
                pattern_index,
                &patterns,
            );
        }

        let mut kept_indices = Vec::new();
        for line in &non_empty_lines {
            match &matches[line.index] {
                Some(page_match) if page_match.band == FurnitureBand::Header => {
                    kept_indices.push(line.index);
                }
                _ => break,
            }
        }
        for line in non_empty_lines.iter().rev() {
            match &matches[line.index] {
                Some(page_match) if page_match.band == FurnitureBand::Footer => {
                    kept_indices.push(line.index);
                }
                _ => break,
            }
        }
        kept_indices.sort_unstable();

        for line_index in kept_indices {
            let line = &lines[line_index];
            let Some(page_match) = &matches[line_index] else {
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

    let mut old_to_new: Vec<Option<usize>> = vec![None; patterns.len()];
    let mut final_patterns = Vec::new();
    for (old_index, mut pattern) in patterns.into_iter().enumerate() {
        if pattern_pages[old_index].is_empty() {
            continue;
        }
        let new_index = final_patterns.len();
        old_to_new[old_index] = Some(new_index);
        pattern.pages = std::mem::take(&mut pattern_pages[old_index]);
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
