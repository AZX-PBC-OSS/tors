//! Fired-label tracking and report span conversion.

use super::rules::CompiledRule;
use super::schema::SpanInfo;
use super::state::{InputSpan, byte_offsets_to_chars, order_by_key};

/// The distinct labels one scan has fired, one bit per `label_id`.
///
/// `[u64; 4]` is exactly [`MAX_RULES`] bits and a compiled redactor carries at
/// most one distinct label per rule, so every id fits a stack array: an insert
/// is one shift and one or, and no `Vec`, `HashSet`, or sort is allocated.
/// `missing` turns "every distinct label has fired" into an O(1) question,
/// which is what lets a scan stop with rules still to walk.
pub(super) struct FiredLabels {
    bits: [u64; 4],
    missing: usize,
}

impl FiredLabels {
    pub(super) fn new(distinct: usize) -> Self {
        Self {
            bits: [0; 4],
            missing: distinct,
        }
    }

    /// The fire predicate's set: complete at the first label, so the shared
    /// fire walk stops instead of classifying every rule.
    pub(super) fn stop_after_first() -> Self {
        Self {
            bits: [0; 4],
            missing: 1,
        }
    }

    pub(super) fn has(&self, id: usize) -> bool {
        self.bits[id / 64] & (1u64 << (id % 64)) != 0
    }

    pub(super) fn insert(&mut self, id: usize) {
        let word = &mut self.bits[id / 64];
        let mask = 1u64 << (id % 64);
        if *word & mask == 0 {
            *word |= mask;
            self.missing = self.missing.saturating_sub(1);
        }
    }

    pub(super) fn is_complete(&self) -> bool {
        self.missing == 0
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bits.iter().all(|word| *word == 0)
    }

    /// The fired labels in `distinct_labels`' own `str::cmp` order.
    pub(super) fn labels<'a>(&self, distinct_labels: &'a [Box<str>]) -> Vec<&'a str> {
        distinct_labels
            .iter()
            .enumerate()
            .filter(|(id, _)| self.has(*id))
            .map(|(_, label)| label.as_ref())
            .collect()
    }
}

/// Render every span's byte bounds as codepoint bounds.
fn to_codepoint_spans(text: &str, mut spans: Vec<SpanInfo>) -> Vec<SpanInfo> {
    let mut offsets = Vec::with_capacity(spans.len() * 2);
    for span in &spans {
        offsets.push(span.start);
        offsets.push(span.end);
    }
    let chars = byte_offsets_to_chars(text, offsets);
    for (index, span) in spans.iter_mut().enumerate() {
        span.start = chars[index * 2];
        span.end = chars[index * 2 + 1];
    }
    spans
}

/// A span report's answer: every INPUT-coordinate span as a codepoint
/// [`SpanInfo`], ordered by start (a stable pass, so equal starts keep the
/// order the stages reported them in).
pub(super) fn report_spans(
    rules: &[CompiledRule],
    text: &str,
    spans: &[InputSpan],
) -> Vec<SpanInfo> {
    if spans.is_empty() {
        return Vec::new();
    }
    let starts: Vec<usize> = spans.iter().map(|span| span.start).collect();
    let order = order_by_key(&starts);
    let spans: Vec<SpanInfo> = order
        .into_iter()
        .map(|index| &spans[index])
        .map(|span| SpanInfo {
            start: span.start,
            end: span.end,
            rule: rules[span.rule].name.clone(),
            label: rules[span.rule].label.clone(),
        })
        .collect();
    to_codepoint_spans(text, spans)
}
