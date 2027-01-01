//! The compiled redactor value and its read-only accessors.

use crate::limit_impl::LimitPolicy;
use crate::scrub_impl::PreservedAnchors;

use super::rules::CompiledRule;

/// A redaction spec compiled once: immutable, `Send + Sync`, and safe to
/// share across threads.
pub struct CompiledRedactor {
    pub(super) rules: Vec<CompiledRule>,
    /// Every rule `label`, deduplicated and sorted by `str::cmp`, one entry per
    /// [`CompiledRule::label_id`]. Computed once at compile time so a
    /// label-set scan sorts nothing.
    pub(super) distinct_labels: Vec<Box<str>>,
    /// Rule indices ordered by `(stage, declaration index)` so `contains`
    /// and `contains_folded` give every earlier stage a chance to stop the
    /// scan before later stages run.
    pub(super) fire_order: Vec<usize>,
    pub(super) salt: String,
    /// The union of every compiled builtin rule's active anchor owners, folded
    /// once at compile time so each builtin scan sees which companion lanes
    /// are present in the same redactor without changing per-rule isolation.
    pub(super) preserved_anchors: PreservedAnchors,
    /// The union of every compiled builtin's active header/key anchor frames,
    /// used only to restore fold-deleted source boundaries before a folded
    /// scan. It includes basic/extended auth frames that are not cross-lane
    /// preserved anchors.
    pub(super) folded_scan_anchors: PreservedAnchors,
    /// Bit `stage` is set when a compiled builtin in that same stage selects
    /// `auth_headers_strict`: same-stage legacy/extended companions scan
    /// outside strict frames and keep fallback spans inside them; after each
    /// rule's own filters, surviving strict candidates subsume companions in
    /// the same strict frame. This matches the fused preset's strict
    /// subsumption without changing cross-stage rule isolation or letting an
    /// exempt strict candidate hide a companion's secret.
    pub(super) strict_auth_stages: u8,
    /// Whether this redactor has a same-stage strict auth builtin paired with
    /// a legacy/extended auth companion, so candidate collection needs the
    /// post-filter strict-subsumption pass. A fused strict preset needs it only
    /// with an allowlist, the sole path that emits its internal fallback spans.
    pub(super) has_strict_subsumed_auth: bool,
    /// Whether a compiled builtin owns PEM private-key blocks and therefore
    /// masks their headers as well as their bodies.
    pub(super) has_pem_owner: bool,
    /// Whether a compiled log lane preserves PEM headers for a separate owner.
    pub(super) has_pem_preserving_lane: bool,
    /// Whether any compiled builtin needs folded owner or PEM anchor
    /// reconciliation or folded boundary restoration, so detection-only folds
    /// must retain source offset tables.
    pub(super) needs_folded_anchor_reconciliation: bool,
    /// Anchor family bitmask owned by unconditional rules in stages after each
    /// stage index.
    pub(super) later_stage_anchor_families: [u8; 4],
    /// True when `api_key_headers` is active only through allowlist-filtered
    /// rules alongside a separate conninfo builtin, so that conninfo builtin
    /// must emit a post-filter fallback for live `[?&]api_key=` values. The
    /// round pipelines carry post-filter owner claims across stages and map
    /// them through splices so a later-stage fallback cannot re-mask an earlier
    /// owner's replacement, including equal-byte fixed points.
    pub(super) has_deferred_api_key_query_composition: bool,
    /// Bit `stage` is set when at least one compiled rule belongs to that
    /// stage. Used to skip divergence tracking after the last populated
    /// stage.
    pub(super) populated_stages: u8,
    pub(super) max_spans: Option<usize>,
    pub(super) max_input_chars: Option<usize>,
    pub(super) limit_policy: LimitPolicy,
    pub(super) max_rounds: usize,
}

impl CompiledRedactor {
    pub(super) fn has_stage(&self, stage: u8) -> bool {
        (self.populated_stages & (1 << stage)) != 0
    }

    pub(super) fn has_later_stage(&self, stage: u8) -> bool {
        (self.populated_stages >> (stage + 1)) != 0
    }

    pub(super) fn needs_raw_shadow(&self) -> bool {
        self.populated_stages.count_ones() > 1 || self.max_rounds > 1
    }

    /// The rule count.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Is this redactor rule-free? A rule-free redactor is the identity.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The most Unicode scalar values one scan accepts, or `None` for no
    /// input cap.
    pub fn max_input_chars(&self) -> Option<usize> {
        self.max_input_chars
    }

    /// The replacement a [`LimitPolicy::Redact`] overflow answers with, or
    /// `None` under [`LimitPolicy::Throw`].
    pub fn overflow_replacement(&self) -> Option<&str> {
        match &self.limit_policy {
            LimitPolicy::Redact(replacement) => Some(replacement),
            LimitPolicy::Throw => None,
        }
    }
}
