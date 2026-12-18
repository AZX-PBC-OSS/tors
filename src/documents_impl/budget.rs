//! The structure budget the DOCX/XLSX/PPTX, ODF, and VTT/SRT builders charge
//! against: one entry cap, one cumulative emitted-text cap, and one scalar
//! cap on metadata fields, shared so none of those payloads can materialize
//! more objects or more text than the seam admits regardless of which format
//! built it.
//!
//! The caps bound PAYLOAD CONSTRUCTION, never the engine's parse: office_oxide
//! has already materialized its own objects by the time a builder runs, and the
//! ODF reader materializes text through these same limits as it walks, so
//! nothing here can un-spend a parse that already happened. What it does bound
//! is what crosses into the payload and then into Python, where per-object
//! overhead dominates a large document's cost. Exhaustion is always recorded
//! (`entries_truncated` / `text_truncated`) and never a refusal.

use super::{MAX_STRUCTURE_ENTRIES, MAX_STRUCTURE_TEXT_BYTES};

/// The per-field cap on bounded metadata strings (names, style ids, hrefs,
/// anchors, tooltips, alt text, markers, transcript headers, cue ids, speaker
/// names, unreadable-part names, damage notices), in Unicode scalar values:
/// 32,768, one above Excel's documented
/// in-cell limit, so a real field is never cut and a hostile one cannot size a
/// Python `str` by the file.
///
/// Prose is deliberately exempt: a document paragraph or transcript cue
/// text is bounded by the cumulative [`MAX_STRUCTURE_TEXT_BYTES`] budget
/// instead, never chopped at a scalar count that would silently shorten
/// legitimate text.
pub const DEFAULT_STRUCTURE_FIELD_CHARS: usize = 32_768;

/// How many unreadable-part diagnostics one payload reports. Past this the list
/// stops and the payload says it was truncated: a container with thousands of
/// broken parts must not turn its diagnostics into the payload's dominant cost.
pub(super) const MAX_UNREADABLE_PARTS: usize = 100;

/// One entry's admission against the budget.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admission {
    /// The entry's cost was charged; emit it.
    Admitted,
    /// The entry cap is spent: emit nothing further.
    EntryCapReached,
    /// The entry's text does not fit the cumulative text budget: emit nothing
    /// further (builders stop at the first refusal rather than searching for a
    /// smaller later entry).
    TextBudgetReached,
}

/// The shared admission state: remaining entries, remaining emitted text
/// bytes, and the two truncation flags the payload reports.
#[derive(Debug)]
pub(super) struct StructureBudget {
    remaining_entries: usize,
    remaining_text_bytes: usize,
    entries_truncated: bool,
    text_truncated: bool,
}

impl StructureBudget {
    /// A fresh budget at both ceilings.
    pub(super) fn new() -> Self {
        Self {
            remaining_entries: MAX_STRUCTURE_ENTRIES,
            remaining_text_bytes: MAX_STRUCTURE_TEXT_BYTES,
            entries_truncated: false,
            text_truncated: false,
        }
    }

    /// A budget with explicit ceilings: the link extractor pins its
    /// `max_links` entry ceiling this way, and unit tests drive fixture-scale
    /// arithmetic instead of 200,000 entries and 64 MiB of text.
    pub(super) fn with_ceilings(entries: usize, text_bytes: usize) -> Self {
        Self {
            remaining_entries: entries,
            remaining_text_bytes: text_bytes,
            entries_truncated: false,
            text_truncated: false,
        }
    }

    /// Admit one entry that emits `text_bytes` of UTF-8 text, whose own fields
    /// were already capped (`field_truncated` says whether a cap cut one).
    ///
    /// Entry-cap refusal sets only `entries_truncated`; text-budget refusal
    /// sets both flags, because the entry is omitted and its text with it.
    /// Exact boundaries are admitted: an entry costing exactly what remains is
    /// emitted, one byte past it is not.
    pub(super) fn admit(&mut self, text_bytes: usize, field_truncated: bool) -> Admission {
        if self.remaining_entries == 0 {
            self.entries_truncated = true;
            return Admission::EntryCapReached;
        }
        if text_bytes > self.remaining_text_bytes {
            self.entries_truncated = true;
            self.text_truncated = true;
            return Admission::TextBudgetReached;
        }
        self.remaining_entries -= 1;
        self.remaining_text_bytes -= text_bytes;
        self.text_truncated |= field_truncated;
        Admission::Admitted
    }

    /// Admit one entry that emits no text of its own (a section break, a nested
    /// table object): the entry cap alone decides.
    pub(super) fn admit_entry(&mut self, field_truncated: bool) -> bool {
        matches!(self.admit(0, field_truncated), Admission::Admitted)
    }

    /// Charge UTF-8 text bytes for an entry that was already admitted (for
    /// example, a block whose slot was reserved before descending into child
    /// blocks). Does not consume another entry slot.
    pub(super) fn charge_text(&mut self, text_bytes: usize, field_truncated: bool) -> bool {
        if text_bytes > self.remaining_text_bytes {
            self.entries_truncated = true;
            self.text_truncated = true;
            return false;
        }
        self.remaining_text_bytes -= text_bytes;
        self.text_truncated |= field_truncated;
        true
    }

    /// Whether any entry is still admissible. A caller testing this before
    /// walking stops without charging, and still records the truncation.
    pub(super) fn has_entries(&mut self) -> bool {
        if self.remaining_entries == 0 {
            self.entries_truncated = true;
            return false;
        }
        true
    }

    /// How many entries remain in the budget. Streaming builders use this to
    /// cap staging buffers before emitting a scope.
    pub(super) fn remaining_entries(&self) -> usize {
        self.remaining_entries
    }

    /// Record entries the payload lost without charging for them (the engine
    /// itself dropped them past its own report cap).
    pub(super) fn note_entries_truncated(&mut self) {
        self.entries_truncated = true;
    }

    /// Record a capped metadata field even when its entry is about to be
    /// omitted by the entry cap before ordinary admission can report it.
    pub(super) fn note_field_truncated(&mut self) {
        self.text_truncated = true;
    }

    /// Record an entry whose accumulated prose overflowed the remaining text
    /// budget: the entry is omitted whole, so both loss flags are set.
    pub(super) fn note_text_overflow(&mut self) {
        self.entries_truncated = true;
        self.text_truncated = true;
    }

    /// Record text that was dropped while no entry was omitted (a metadata
    /// field capped at the shared ceiling, or a resolved URL that did not fit
    /// the remaining text budget).
    pub(super) fn note_text_truncated(&mut self) {
        self.text_truncated = true;
    }

    /// The emitted UTF-8 bytes still admissible. Builders that materialize text
    /// themselves (the streaming ODF reader) bound their accumulators by this so
    /// one oversized prose block can never allocate past the budget.
    pub(super) fn remaining_text_bytes(&self) -> usize {
        self.remaining_text_bytes
    }

    pub(super) fn entries_truncated(&self) -> bool {
        self.entries_truncated
    }

    pub(super) fn text_truncated(&self) -> bool {
        self.text_truncated
    }
}

/// Bound `text` to `limit` Unicode scalar values: the borrowed prefix and
/// whether anything was cut. UTF-8 codepoint-boundary safe and no ellipsis.
/// The `len() <= limit` fast path is O(1) and exact (a byte count is never
/// below the scalar count), so short strings are never scanned.
pub(super) fn cap_text(text: &str, limit: usize) -> (&str, bool) {
    if text.len() <= limit {
        return (text, false);
    }
    match text.char_indices().nth(limit) {
        Some((cut, _)) => (&text[..cut], true),
        None => (text, false),
    }
}

/// [`cap_text`] at the shared metadata ceiling.
pub(super) fn cap_field(text: &str) -> (&str, bool) {
    cap_text(text, DEFAULT_STRUCTURE_FIELD_CHARS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_cap_admits_its_exact_boundary() {
        let mut budget = StructureBudget::with_ceilings(2, usize::MAX);
        assert_eq!(budget.admit(0, false), Admission::Admitted);
        assert_eq!(budget.admit(0, false), Admission::Admitted);
        assert_eq!(budget.admit(0, false), Admission::EntryCapReached);
        assert!(budget.entries_truncated());
        assert!(
            !budget.text_truncated(),
            "an entry-cap refusal omits nothing textual"
        );
    }

    #[test]
    fn the_text_budget_admits_its_exact_boundary_and_flags_both_sides() {
        let mut budget = StructureBudget::with_ceilings(usize::MAX, 10);
        assert_eq!(budget.admit(10, false), Admission::Admitted);
        assert!(!budget.text_truncated());
        assert_eq!(budget.admit(1, false), Admission::TextBudgetReached);
        assert!(
            budget.entries_truncated(),
            "an omitted entry is an omitted entry"
        );
        assert!(
            budget.text_truncated(),
            "the omitted entry's text went with it"
        );
    }

    #[test]
    fn a_capped_field_reports_text_truncation_without_omitting_the_entry() {
        let mut budget = StructureBudget::with_ceilings(usize::MAX, usize::MAX);
        assert_eq!(budget.admit(3, true), Admission::Admitted);
        assert!(budget.text_truncated());
        assert!(!budget.entries_truncated());
    }

    #[test]
    fn the_scalar_cap_counts_unicode_scalars_and_stops_on_a_boundary() {
        // "ab\u{1f600}" is three scalars and six bytes: the cap counts
        // scalars, and the cut lands on a char boundary.
        assert_eq!(cap_text("ab\u{1f600}", 3), ("ab\u{1f600}", false));
        assert_eq!(cap_text("ab\u{1f600}", 2), ("ab", true));
        assert_eq!(cap_text("ab\u{1f600}", 0), ("", true));
        let long = "x".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
        let (capped, cut) = cap_field(&long);
        assert!(cut);
        assert_eq!(capped.chars().count(), DEFAULT_STRUCTURE_FIELD_CHARS);
    }

    #[test]
    fn charge_text_accounts_for_already_admitted_entries_without_double_charging() {
        let mut budget = StructureBudget::with_ceilings(1, 10);
        assert_eq!(budget.remaining_entries(), 1);
        assert_eq!(budget.admit(4, false), Admission::Admitted);
        assert_eq!(budget.remaining_entries(), 0);
        // Exact remaining text fits even with zero entries left, because the
        // entry itself was already paid for.
        assert!(budget.charge_text(6, false));
        assert!(!budget.entries_truncated());
        assert!(!budget.text_truncated());
        // One byte past the text budget fails and sets both truncation flags.
        assert!(!budget.charge_text(1, false));
        assert!(budget.entries_truncated());
        assert!(budget.text_truncated());
    }
}
