//! Conninfo and query credential masking: credential lookup, container and
//! quote tails, record field validation, value readers, and the conninfo
//! scanner-grammar impl blocks.

use std::borrow::Cow;

use memchr::memchr_iter;

use crate::char_class_impl::is_python_space;
use crate::secret_impl;

use super::auth_strict::{
    auth_value_frame_at, strict_bare_query_value_end, strict_opaque_value,
    strict_preserved_prefix_end,
};
use super::cookie::{EnclosingWrapperInfo, enclosing_wrapper_at};
use super::framing::{auth_frame_closer_at, wrapper_json_string_end_with_stride};
use super::lexical::{
    QuoteFrame, has_odd_preceding_backslashes_since, is_canonical_value_suffix, quote_frame_before,
    skip_hspace, skip_hspace_back, skip_json_ws, skip_serialized_json_ws,
};
use super::names::{
    EXTENDED_PARAM_NAMES, extended_param_names_ending_at, match_name, shared_param_names_ending_at,
};
use super::quote_frames::{
    QuotedKeyMemberMode, StrictSiblingFlags, StrictSiblingRecorder, find_auth_quote_closer,
    is_strict_json_sibling_sequence_tail_record, serialized_outer_quote_run_start,
    strict_json_sibling_item_end,
};
use super::rules::{PreservedAnchors, QueryNames};

use super::scan_state::{
    AnchorScanMemo, AuthValueFrame, BareFrameKind, CONNINFO_NO_POS, ConninfoArityView,
    ConninfoContainerSpan, ConninfoLineMemo, ConninfoOpenQuotes, CredentialKeyIndex,
    HeaderValueSite, MAX_CONNINFO_ARITY, QuoteCloserMemo, WrapperProvenance, auth_frame_closer_len,
    bracket_line_bounds,
};
use super::spans::splice_edits;

/// Is `c` in the lookbehind class `[A-Za-z0-9_]` — explicitly ASCII (the
/// live chain spells the class; a Unicode letter such as `é` is NOT in
/// it, so `épassword=x` masks, where the `\b`-style Unicode word check
/// the userinfo rule needs would disagree).
fn is_conninfo_word_byte(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

const API_KEY_QUERY_NAME: &str = "api_key";

/// Outcome of the `api_key_headers` owner probe for one `[?&]api_key=` anchor.
/// Only [`Unowned`](Self::Unowned) lets the conninfo/query pass re-enter the
/// value; the others advance past the owner's extent.
enum ApiKeyOwnerOutcome {
    /// The owner resolved a non-empty credential span, possibly after a
    /// preserved redacted prefix.
    Span {
        owned_end: usize,
        owner_span: (usize, usize),
    },
    /// The owner preserved an existing redacted prefix and advanced past it.
    PreservedPrefix { owned_end: usize },
    /// The owner considered the anchor and intentionally kept empty or
    /// structural geometry such as `?api_key=,`, `?api_key=)`, or
    /// `?api_key=&next=1`.
    Declined { owned_end: usize },
    /// Leading literal whitespace escapes were skipped and the owner resolved
    /// nothing, so conninfo/query masking falls through.
    Unowned,
}

/// The exact byte end of a `[?&]api_key=` value owned by `api_key_headers`.
/// Mirrors the owning lane's strict scan so the conninfo pass advances its
/// cursor past the whole owned extent without re-masking the value or leaking
/// a compact sibling or a nested `;password=` inside it.
fn uri_query_api_key_owned_end(
    text: &str,
    name_start: usize,
    eq: usize,
    api_key_anchors: PreservedAnchors,
    memo: &mut AnchorScanMemo,
) -> ApiKeyOwnerOutcome {
    let frame_at = auth_value_frame_at(text, name_start, eq, false, memo);
    let frame = frame_at.frame;
    let frame_val_start = frame_at.value_start;
    let leading_escape_skipped = text
        .get(eq + 1..frame_val_start)
        .is_some_and(|prefix| prefix.contains('\\'));
    if frame_at.empty_wrapper_closer {
        return ApiKeyOwnerOutcome::Declined {
            owned_end: frame_val_start,
        };
    }
    let bytes = text.as_bytes();
    let site = HeaderValueSite {
        value_start: frame_val_start,
        raw_value_start: frame_at.raw_value_start,
        frame_start: name_start,
        frame,
        key_had_closing_quote: frame_at.key_had_closing_quote,
        bare_kind: BareFrameKind::UriQuery,
        wrapper: WrapperProvenance::from_parts(None, frame_at.enclosing_wrapper),
    };
    if let Some((start, end)) = strict_opaque_value(text, site, None, api_key_anchors, memo) {
        let (owned_end, owner_span) = if matches!(
            frame,
            AuthValueFrame::Bare { kind, .. } if kind.stops_at_query_amp()
        ) {
            let clamped = strict_bare_query_value_end(
                text,
                start,
                end,
                BareFrameKind::UriQuery,
                frame_val_start,
                api_key_anchors,
                memo,
            );
            (clamped, (start, clamped))
        } else if start == frame_val_start {
            let owned = if auth_frame_closer_at(bytes, end, frame) {
                end + auth_frame_closer_len(frame)
            } else {
                end
            };
            (owned, (start, end))
        } else {
            (end, (start, end))
        };
        if secret_impl::is_secret_correlation_token(&text[owner_span.0..owner_span.1]) {
            return ApiKeyOwnerOutcome::PreservedPrefix { owned_end };
        }
        return ApiKeyOwnerOutcome::Span {
            owned_end,
            owner_span,
        };
    }
    let owned = match frame {
        AuthValueFrame::Quoted(_)
        | AuthValueFrame::EscapedQuoted(_)
        | AuthValueFrame::DoubleEscapedQuoted(_)
        | AuthValueFrame::WrapperQuoted(_) => {
            find_auth_quote_closer(text, frame_val_start, frame, true, &mut memo.quote_closer)
                .map_or(frame_val_start, |closer| {
                    closer + auth_frame_closer_len(frame)
                })
        }
        AuthValueFrame::Bare { .. } => {
            strict_preserved_prefix_end(text, frame_val_start, api_key_anchors, true, memo)
                .unwrap_or(frame_val_start)
        }
    };
    if owned > frame_val_start {
        ApiKeyOwnerOutcome::PreservedPrefix { owned_end: owned }
    } else if leading_escape_skipped {
        ApiKeyOwnerOutcome::Unowned
    } else {
        ApiKeyOwnerOutcome::Declined { owned_end: owned }
    }
}

/// Mask the values of the shared and extended credential connection parameters:
/// one pass over the live chain's combined, case-insensitive anchor grammar — `query` selects
/// the URI query `[?&]` anchor
/// (the `uri_query_creds` rule, the SHARED six names; the
/// `uri_query_creds_extended` rule, the EXTENDED key set), `lookbehind`
/// the libpq keyword anchor (the `libpq_conninfo_creds` rule); the
/// default chain selects everything, which is the combined leftmost-first
/// pass, never two sequential substitutions (a value's `***` splice must
/// not become a new anchor for the other arm in the same round).
///
/// Name and delimiter are kept verbatim — the masked form still names
/// which setting carried the credential — and the value is replaced with
/// `***`. `[ \t]*` may surround the `=` (PostgreSQL's own conninfo
/// grammar tolerates `password = 'x'`; horizontal whitespace only, so an
/// arm never crosses a line). The value is a libpq single-quoted string
/// (`\'`/`\\` escapes and SQL's `''` doubling), a double-quoted string
/// (same escapes with `"`/`""`), or an unquoted token running to
/// whitespace or `&` —
/// deliberately NOT stopping at `@` (a password may legally contain an
/// unencoded `@`, so stopping there would leave the tail riding after the
/// `***`). An empty value is
/// not a mask (the unquoted alternative needs at least one char; quoted
/// values may be empty).
///
/// The quoted walk mirrors the grammar's `'(?:[^'\\]|\\.|'')*'` parse
/// exactly, including its backtracking: the grammar's ONLY choice point is
/// the doubled quote (take it as an escape, or stop and close), so a run of
/// quotes is consumed pairwise and, when the text then ends with no closing
/// quote, the last pair taken is revoked — its first quote closes the value.
/// Greedy-with-backtracking is therefore a single forward walk with one
/// saved position, never a rescan.
///
/// Anchoring is `=`-driven, not delimiter-driven: every match contains
/// exactly one `name=`, so the scan iterates `=` positions (memchr) and
/// reads the parameter name off the chars before it — this covers every
/// selected anchor grammar in one left-to-right pass, the live regex's
/// own scan order. A candidate fires when (a) the chars before the `=`
/// equal one of that anchor's names case-insensitively (longest first,
/// the leftmost-start preference the suffix overlaps
/// `password`/`sslpassword` — and, extended, `key`/`api_key`/
/// `access_key`, `token`/`sas_token` — need), (b) the anchor
/// immediately before the name is selected: `?`/`&` under the query
/// anchor, a non-`[A-Za-z0-9_]` char (or start of text) under the
/// lookbehind anchor, and (c) a value follows. When both anchors are
/// selected the query anchor is tried first per `=` (the leftmost-start
/// order the combined regex's alternation spells), the lookbehind only
/// if it does not fire; a failed longest match is never retried on a
/// shorter suffix name, whose anchor position would sit on a word char
/// inside the longer name and fail either anchor's check anyway.
/// Matches never overlap:
/// the cursor jumps past each consumed value, and a later name's anchor
/// cannot reach back into a consumed value (a value ends only at
/// whitespace, `&`, or a closing quote — every one of which is a valid,
/// non-word anchor position for a FOLLOWING name, never a straddling
/// one). Linear in the input, the contract every pass here owes the
/// scrub API: each `=` costs O(longest name) plus its own value walk.
pub(super) fn mask_conninfo_creds_edits(
    text: &str,
    query: QueryNames,
    lookbehind: bool,
    anchors: PreservedAnchors,
    defer_api_key_delegation: bool,
    api_key_fallbacks: &mut Vec<(usize, usize)>,
) -> Vec<(usize, usize)> {
    debug_assert!(query != QueryNames::None || lookbehind);
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    let mut owner_memo = AnchorScanMemo::default();
    let mut open_quotes = ConninfoOpenQuotes::new();
    let mut deferred_api_key_range: Option<(usize, usize)> = None;
    for eq in memchr_iter(b'=', bytes) {
        if eq < cursor {
            continue; // inside a previous value (values may hold =)
        }
        // (a) The parameter name ending before the `=`, longest first (the
        // `eq >= name.len()` guard: the text can open with `pwd=` before
        // any longer name could fit), per anchor: the query anchor's
        // list (the extended set when the extended rule selected it, a
        // superset of the shared six), then the lookbehind's (always
        // the shared six — libpq has no ops-param extension). `[ \t]*`
        // before the `=` is skipped first (libpq's `password = 'x'`).
        let name_end = skip_hspace_back(bytes, eq, cursor);
        if anchors.api_key && name_end >= API_KEY_QUERY_NAME.len() {
            let start = name_end - API_KEY_QUERY_NAME.len();
            if start >= cursor
                && start > 0
                && matches!(bytes[start - 1], b'?' | b'&')
                && bytes[start..name_end].eq_ignore_ascii_case(API_KEY_QUERY_NAME.as_bytes())
            {
                match uri_query_api_key_owned_end(
                    text,
                    start,
                    eq,
                    anchors.without_legacy(),
                    &mut owner_memo,
                ) {
                    ApiKeyOwnerOutcome::Unowned => {}
                    ApiKeyOwnerOutcome::Declined { owned_end }
                    | ApiKeyOwnerOutcome::PreservedPrefix { owned_end } => {
                        cursor = owned_end;
                        continue;
                    }
                    ApiKeyOwnerOutcome::Span {
                        owned_end,
                        owner_span,
                    } => {
                        if !defer_api_key_delegation {
                            cursor = owned_end;
                            continue;
                        }
                        if matches!(query, QueryNames::Extended | QueryNames::BareExtended) {
                            edits.push(owner_span);
                            api_key_fallbacks.push(owner_span);
                            cursor = owned_end;
                            continue;
                        }
                        let value_start = skip_hspace(bytes, eq + 1);
                        deferred_api_key_range = Some((value_start, owned_end));
                    }
                }
            }
        }
        let mut name_start = None;
        if query != QueryNames::None {
            let names = match query {
                QueryNames::Extended | QueryNames::BareExtended => {
                    extended_param_names_ending_at(bytes, name_end, cursor)
                }
                QueryNames::Shared | QueryNames::None => {
                    shared_param_names_ending_at(bytes, name_end, cursor)
                }
            };
            name_start = match_name(names, bytes, name_end, cursor);
            if let Some(start) = name_start {
                let anchored = (query == QueryNames::BareExtended && start == 0)
                    || (start > 0 && matches!(&bytes[start - 1], b'?' | b'&'));
                if !anchored {
                    name_start = None;
                }
            }
        }
        if name_start.is_none() && lookbehind {
            name_start = match_name(
                shared_param_names_ending_at(bytes, name_end, cursor),
                bytes,
                name_end,
                cursor,
            );
            if let Some(start) = name_start {
                let anchored = if start == 0 {
                    true // no preceding char: the lookbehind succeeds
                } else {
                    let mut prev = start - 1;
                    while !text.is_char_boundary(prev) {
                        prev -= 1;
                    }
                    !text[prev..]
                        .chars()
                        .next()
                        .is_some_and(is_conninfo_word_byte)
                };
                if !anchored {
                    name_start = None;
                }
            }
        }
        let Some(_) = name_start else {
            continue;
        };
        // (c) The value, after the `[ \t]*` that may follow the `=`.
        let value_start = skip_hspace(bytes, eq + 1);
        let end =
            match conninfo_credential_value(text, value_start, &mut open_quotes, &mut owner_memo) {
                CredentialValue::Absent => {
                    cursor = cursor.max(value_start);
                    continue;
                }
                CredentialValue::Mask(end) => {
                    edits.push((value_start, end));
                    if deferred_api_key_range.is_some_and(|(lo, hi)| value_start >= lo && end <= hi)
                    {
                        api_key_fallbacks.push((value_start, end));
                    }
                    end
                }
                CredentialValue::Preserve(end) => end,
            };
        cursor = end;
    }
    edits
}

/// One conninfo/query credential value's outcome.
enum CredentialValue {
    /// Replace `[value_start, end)` with `***` and resume at `end`.
    Mask(usize),
    /// The value is already the redacted form (a composed correlation token):
    /// keep it and resume at `end`.
    Preserve(usize),
    /// No value follows the `=`, so there is nothing to mask.
    Absent,
}

impl ConninfoArityView {
    fn build(&mut self, text: &str, line_start: usize, line_end: usize, arity: usize) {
        let bytes = text.as_bytes();
        let mut top: Option<usize> = None;
        let mut i = line_start;
        while i < line_end {
            let b = bytes[i];
            let quote_start = if arity == 0 {
                if matches!(b, b'"' | b'\'') {
                    let mut back = 0;
                    let mut k = i;
                    while k > line_start && bytes[k - 1] == b'\\' {
                        back += 1;
                        k -= 1;
                    }
                    (back % 2 == 0).then_some((i, b))
                } else {
                    None
                }
            } else if b == b'\\' {
                let mut j = i;
                while j < line_end && bytes[j] == b'\\' {
                    j += 1;
                }
                let marker = (j - i == arity && matches!(bytes.get(j), Some(b'"' | b'\'')))
                    .then(|| (i, bytes[j]));
                if marker.is_none() {
                    i = j;
                    continue;
                }
                marker
            } else {
                None
            };
            if let Some((marker_start, quote)) = quote_start {
                let mut end = None;
                let strides: &[usize] = if arity == 0 {
                    &[1]
                } else if arity % 2 == 1 {
                    &[arity + 1, arity + 2]
                } else {
                    &[arity + 2, arity + 1]
                };
                for &stride in strides {
                    end = wrapper_json_string_end_with_stride(
                        bytes,
                        marker_start,
                        quote,
                        arity,
                        stride,
                    );
                    if end.is_some() {
                        break;
                    }
                }
                let Some(end) = end else {
                    break;
                };
                if end > line_end {
                    break;
                }
                if let Some(ti) = top {
                    let open_byte = if self.spilled {
                        self.spans[ti].open_byte
                    } else {
                        self.inline.open_byte
                    };
                    if open_byte == b'{' {
                        let after = skip_serialized_json_ws(bytes, end, arity);
                        if bytes.get(after) == Some(&b':') {
                            let content_start = marker_start + arity + 1;
                            let content_end = end - (arity + 1);
                            if content_start <= content_end {
                                let name = &bytes[content_start..content_end];
                                // An escaped key's raw bytes are not its decoded
                                // name; treat any escape as unclassifiable and
                                // fail closed as a credential-named key.
                                if name.contains(&b'\\')
                                    || EXTENDED_PARAM_NAMES
                                        .iter()
                                        .any(|param| name.eq_ignore_ascii_case(param.as_bytes()))
                                {
                                    let slot = if self.spilled {
                                        &mut self.spans[ti]
                                    } else {
                                        &mut self.inline
                                    };
                                    slot.last_cred_key_pos = marker_start;
                                }
                            }
                        }
                    }
                }
                i = end;
                continue;
            }
            if matches!(b, b'{' | b'[' | b'(') {
                let span = ConninfoContainerSpan {
                    open_pos: i,
                    close_pos: CONNINFO_NO_POS,
                    open_byte: b,
                    last_cred_key_pos: CONNINFO_NO_POS,
                    parent: top.map_or(u32::MAX, |ti| ti as u32),
                };
                if !self.spilled && !self.inline_valid {
                    self.inline = span;
                    self.inline_valid = true;
                    top = Some(0);
                } else {
                    if !self.spilled {
                        let inline = self.inline;
                        self.spans.clear();
                        self.spans.push(inline);
                        self.inline_valid = false;
                        self.spilled = true;
                    }
                    let index = self.spans.len();
                    self.spans.push(span);
                    top = Some(index);
                }
                i += 1;
                continue;
            }
            if matches!(b, b'}' | b']' | b')') {
                if let Some(ti) = top {
                    let current = if self.spilled {
                        self.spans[ti]
                    } else {
                        self.inline
                    };
                    if matches!(
                        (current.open_byte, b),
                        (b'{', b'}') | (b'[', b']') | (b'(', b')')
                    ) {
                        if self.spilled {
                            self.spans[ti].close_pos = i;
                        } else {
                            self.inline.close_pos = i;
                        }
                        top = (current.parent != u32::MAX).then_some(current.parent as usize);
                    }
                }
                i += 1;
                continue;
            }
            i += 1;
        }
        if self.spilled {
            self.build_close_tree();
        }
    }
}

impl CredentialKeyIndex {
    fn populate(
        &mut self,
        bytes: &[u8],
        scan_start: usize,
        scan_end: usize,
        allow_escaped_ws: bool,
    ) {
        self.clear();
        let mut depth = 0usize;
        self.depth_events.push((scan_start, depth));
        let mut i = scan_start;
        while i < scan_end {
            let b = bytes[i];
            if matches!(b, b'"' | b'\'') {
                let mut back = 0usize;
                let mut k = i;
                while k > scan_start && bytes[k - 1] == b'\\' {
                    back += 1;
                    k -= 1;
                }
                if back.is_multiple_of(2) {
                    let Some(end) = wrapper_json_string_end_with_stride(bytes, i, b, 0, 1) else {
                        break;
                    };
                    if end > scan_end {
                        break;
                    }
                    let after = skip_json_ws(bytes, end, allow_escaped_ws);
                    if bytes.get(after) == Some(&b':') {
                        let content_start = i + 1;
                        let content_end = end - 1;
                        if content_start <= content_end {
                            let name = &bytes[content_start..content_end];
                            if name.contains(&b'\\')
                                || EXTENDED_PARAM_NAMES
                                    .iter()
                                    .any(|param| name.eq_ignore_ascii_case(param.as_bytes()))
                            {
                                self.credential_keys.entry(depth).or_default().push(i);
                            }
                        }
                    }
                    i = end;
                    continue;
                }
            }
            if matches!(b, b'{' | b'[' | b'(') {
                depth += 1;
                self.depth_events.push((i, depth));
                i += 1;
                continue;
            }
            if matches!(b, b'}' | b']' | b')') {
                depth = depth.saturating_sub(1);
                self.depth_events.push((i, depth));
                i += 1;
                continue;
            }
            i += 1;
        }
    }
}

impl ConninfoLineMemo {
    /// Recompute the line bounds and drop every line-scoped cache when `pos`
    /// leaves the cached line, before any arity-cap early return so the
    /// sibling-sequence memo never leaks offsets across lines.
    fn ensure_line(&mut self, text: &str, pos: usize) -> (usize, usize) {
        let bytes = text.as_bytes();
        let at = pos.min(bytes.len());
        if !self.line_valid || at < self.line_start || at > self.line_end {
            let (line_start, line_end) = bracket_line_bounds(bytes, at);
            self.line_valid = true;
            self.line_start = line_start;
            self.line_end = line_end;
            self.primary = ConninfoArityView::default();
            self.primary_valid = false;
            self.extra.clear();
            self.sibling_sequences.clear();
            self.independent_sibling_sequences.clear();
            self.sibling_starts.clear();
            self.frame_starts.clear();
            self.closed_sibling_sequences.clear();
            self.credential_keys_valid = false;
            self.line_credential_keys.clear();
            self.wrapper_credential_key_bounds = None;
            self.wrapper_credential_keys.clear();
            self.record_value_prefixes_valid = false;
            self.record_value_prefixes.clear();
        }
        (self.line_start, self.line_end)
    }

    /// Whether a quoted credential-named key sits at the same bracket depth
    /// as `start` within the inclusive `[start, stop]` range on this line.
    pub(super) fn has_credential_key_in(&mut self, text: &str, start: usize, stop: usize) -> bool {
        let (line_start, line_end) = self.ensure_line(text, start);
        if !self.credential_keys_valid {
            self.line_credential_keys
                .populate(text.as_bytes(), line_start, line_end, false);
            self.credential_keys_valid = true;
        }
        self.line_credential_keys.has_key_in(start, stop)
    }

    /// Whether a quoted credential-named key inside the active wrapper range
    /// `[range_start, range_end)` sits at the same bracket depth as `start`
    /// within the inclusive `[start, stop]` range.
    pub(super) fn has_credential_key_in_range(
        &mut self,
        text: &str,
        range_start: usize,
        range_end: usize,
        start: usize,
        stop: usize,
        allow_escaped_ws: bool,
    ) -> bool {
        self.ensure_line(text, start);
        let range_end = range_end.min(text.len());
        if range_start > range_end || start > range_end {
            return false;
        }
        let bounds = (range_start, range_end, allow_escaped_ws);
        if self.wrapper_credential_key_bounds != Some(bounds) {
            self.wrapper_credential_keys.populate(
                text.as_bytes(),
                range_start,
                range_end,
                allow_escaped_ws,
            );
            self.wrapper_credential_key_bounds = Some(bounds);
        }
        self.wrapper_credential_keys.has_key_in(start, stop)
    }

    /// Whether `opener` follows one or more complete strict JSON items on
    /// this line. One forward pass caches every later item position so a
    /// credential-bearing array with many members does not reparse its prefix.
    fn record_value_prefix_valid(
        &mut self,
        text: &str,
        line_start: usize,
        line_end: usize,
        opener: usize,
    ) -> bool {
        self.ensure_line(text, opener);
        if !self.record_value_prefixes_valid {
            let bounded = &text[..line_end];
            let bytes = bounded.as_bytes();
            let mut pos = line_start;
            let mut quote_closer = QuoteCloserMemo::default();
            while pos < line_end {
                let Some(end) = strict_json_sibling_item_end(
                    bounded,
                    pos,
                    false,
                    false,
                    StrictSiblingFlags::REPRESENTATION,
                    &mut quote_closer,
                    None,
                ) else {
                    break;
                };
                let comma = skip_hspace(bytes, end);
                if bytes.get(comma) != Some(&b',') {
                    break;
                }
                let next = skip_hspace(bytes, comma + 1);
                if next <= pos || next >= line_end {
                    break;
                }
                self.record_value_prefixes.push(next);
                pos = next;
            }
            self.record_value_prefixes_valid = true;
        }
        self.record_value_prefixes.binary_search(&opener).is_ok()
    }

    pub(super) fn view_mut(
        &mut self,
        text: &str,
        pos: usize,
        arity: usize,
    ) -> Option<&mut ConninfoArityView> {
        let (line_start, line_end) = self.ensure_line(text, pos);
        if arity > MAX_CONNINFO_ARITY {
            return None;
        }
        if self.primary_valid && self.primary.arity == arity {
            return Some(&mut self.primary);
        }
        if !self.primary_valid {
            self.primary_valid = true;
            self.primary.arity = arity;
            self.primary.build(text, line_start, line_end, arity);
            return Some(&mut self.primary);
        }
        match self.extra.binary_search_by_key(&arity, |view| view.arity) {
            Ok(index) => Some(&mut self.extra[index]),
            Err(index) => {
                self.extra.insert(index, ConninfoArityView::default());
                let view = &mut self.extra[index];
                view.arity = arity;
                view.build(text, line_start, line_end, arity);
                Some(view)
            }
        }
    }
}

impl AnchorScanMemo {
    /// The innermost unclosed container span in front of `pos` on its line in
    /// the given conninfo escape arity, built once per line and arity and
    /// queried without walking closed parent chains. Arity above
    /// `MAX_CONNINFO_ARITY` has no view and returns `None`.
    fn conninfo_span_at(
        &mut self,
        text: &str,
        pos: usize,
        arity: usize,
    ) -> Option<ConninfoContainerSpan> {
        self.conninfo_line
            .view_mut(text, pos, arity)?
            .active_at(pos)
    }

    /// Whether the strict sibling tail starting at `pos` is valid within the
    /// inclusive `stop_inclusive` container closer, reusing the line-scoped
    /// verdict memo and recording every visited sibling start. Validation runs
    /// over the bounded prefix with a fresh quote-closer memo so cached
    /// closers past `stop_inclusive` cannot leak into the verdict.
    pub(super) fn conninfo_sibling_tail_valid(
        &mut self,
        text: &str,
        pos: usize,
        stop_inclusive: usize,
        allow_escaped_ws: bool,
    ) -> bool {
        self.conninfo_sibling_tail_validation(text, pos, stop_inclusive, false, allow_escaped_ws)
            .0
    }

    /// Validate a record tail that may end before independent trailing text,
    /// returning the exclusive record endpoint. The endpoint bounds the
    /// credential-sibling check so trailing fields remain independent.
    fn conninfo_sibling_tail_end(
        &mut self,
        text: &str,
        pos: usize,
        stop_inclusive: usize,
    ) -> Option<usize> {
        self.conninfo_sibling_tail_validation(text, pos, stop_inclusive, true, false)
            .1
    }

    fn conninfo_sibling_tail_validation(
        &mut self,
        text: &str,
        pos: usize,
        stop_inclusive: usize,
        allow_independent_tail: bool,
        allow_escaped_ws: bool,
    ) -> (bool, Option<usize>) {
        self.conninfo_line.ensure_line(text, pos);
        if allow_independent_tail {
            if let Some(&end) = self.conninfo_line.independent_sibling_sequences.get(&(
                pos,
                stop_inclusive,
                allow_escaped_ws,
            )) {
                return (end.is_some(), end);
            }
        } else if let Some(&valid) =
            self.conninfo_line
                .sibling_sequences
                .get(&(pos, stop_inclusive, allow_escaped_ws))
        {
            return (valid, None);
        }
        let Some(bounded) = text.get(..=stop_inclusive) else {
            return (false, None);
        };
        let line_memo = &mut self.conninfo_line;
        line_memo.sibling_starts.clear();
        line_memo.frame_starts.clear();
        line_memo.closed_sibling_sequences.clear();
        line_memo.sibling_starts.push(pos);
        let mut independent_end = None;
        let valid = {
            let starts = &mut line_memo.sibling_starts;
            let frame_starts = &mut line_memo.frame_starts;
            let closed_starts = &mut line_memo.closed_sibling_sequences;
            let mut recorder = StrictSiblingRecorder {
                allow_logfmt_tail: true,
                starts: Some(starts),
                allow_independent_tail,
                independent_tail_end: Some(&mut independent_end),
                frame_starts: Some(frame_starts),
                closed_starts: Some(closed_starts),
            };
            let mut quote_closer = QuoteCloserMemo::default();
            let flags = StrictSiblingFlags {
                quoted_key_members: QuotedKeyMemberMode::Representation,
                allow_escaped_ws,
            };
            is_strict_json_sibling_sequence_tail_record(
                bounded,
                pos,
                false,
                false,
                flags,
                &mut quote_closer,
                &mut recorder,
            )
        };
        let end = valid.then(|| independent_end.unwrap_or(stop_inclusive + 1));
        for &(start, inner_close) in &line_memo.closed_sibling_sequences {
            line_memo
                .sibling_sequences
                .insert((start, inner_close, allow_escaped_ws), true);
        }
        for &start in &line_memo.sibling_starts {
            if allow_independent_tail {
                line_memo
                    .independent_sibling_sequences
                    .insert((start, stop_inclusive, allow_escaped_ws), end);
            } else {
                line_memo
                    .sibling_sequences
                    .insert((start, stop_inclusive, allow_escaped_ws), valid);
            }
        }
        (valid, end)
    }
}

/// How the tail after a plain quote in a conninfo value relates to an
/// enclosing serialized container.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConninfoQuoteTail {
    /// The quote closes a value inside a closed active container whose
    /// remaining sibling tail is a clean strict JSON continuation.
    CleanContainer,
    /// The tail is JSON-shaped but fails containment, credential-key, or
    /// strict sibling validation, so the value must fail closed through it.
    RejectedJson,
    /// The tail is not JSON-shaped; normal whitespace/`&` boundaries apply.
    NotJson,
}

/// Whether `pos` starts a serialized JSON sibling value or closer (or a
/// backslash-escaped key/value) after a comma in conninfo JSON tails.
fn conninfo_json_sibling_or_closer_starts_at(bytes: &[u8], pos: usize) -> bool {
    match bytes.get(pos) {
        Some(b'\\' | b'"' | b'\'' | b'{' | b'[' | b'}' | b']' | b'-' | b'0'..=b'9') => true,
        Some(_) => [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()]
            .iter()
            .any(|literal| {
                bytes.get(pos..).is_some_and(|tail| {
                    tail.starts_with(literal)
                        && !bytes
                            .get(pos + literal.len())
                            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                })
            }),
        None => false,
    }
}

/// Whether `pos` starts a JSON-shaped sibling value rather than an outer
/// closer.
fn conninfo_json_sibling_starts_at(bytes: &[u8], pos: usize) -> bool {
    !matches!(bytes.get(pos), Some(b'}' | b']'))
        && conninfo_json_sibling_or_closer_starts_at(bytes, pos)
}

/// Whether same-line whitespace after `after_quote` leads to a JSON-shaped
/// sibling, so a quoted record value cannot terminate cleanly at the
/// whitespace boundary.
fn conninfo_whitespace_separated_json_sibling(text: &str, after_quote: usize) -> bool {
    let mut pos = after_quote;
    let mut skipped = false;
    for c in text[after_quote..].chars() {
        if matches!(c, '\r' | '\n') || !is_python_space(c) {
            break;
        }
        skipped = true;
        pos += c.len_utf8();
    }
    skipped && conninfo_json_sibling_starts_at(text.as_bytes(), pos)
}

/// Classify the byte tail after a plain quote at `quote_pos` inside a conninfo
/// value starting at `start`. Containment proves the quote closes the active
/// container only when both endpoints sit in the same container, the container
/// has a real closer at or after the quote, no later same-container
/// credential-named key follows, and the strict sibling tail is clean.
fn conninfo_quote_tail(
    text: &str,
    start: usize,
    quote_pos: usize,
    memo: &mut AnchorScanMemo,
) -> ConninfoQuoteTail {
    let Some(span) = memo.conninfo_span_at(text, start, 0) else {
        return ConninfoQuoteTail::NotJson;
    };
    if memo
        .conninfo_span_at(text, quote_pos, 0)
        .map(|active| active.open_pos)
        != Some(span.open_pos)
    {
        return ConninfoQuoteTail::NotJson;
    }
    let bytes = text.as_bytes();
    let after_ws = skip_hspace(bytes, quote_pos + 1);
    let json_shaped = match bytes.get(after_ws) {
        Some(b'}' | b']') => true,
        Some(b',') => {
            let after_comma = skip_hspace(bytes, after_ws + 1);
            conninfo_json_sibling_or_closer_starts_at(bytes, after_comma)
                || (span.close_pos != CONNINFO_NO_POS && span.close_pos > quote_pos)
        }
        _ => false,
    };
    if !json_shaped {
        return ConninfoQuoteTail::NotJson;
    }
    let clean = span.close_pos != CONNINFO_NO_POS
        && span.close_pos > quote_pos
        && !span.has_credential_key_from(quote_pos + 1)
        && memo.conninfo_sibling_tail_valid(text, quote_pos + 1, span.close_pos, false);
    if clean {
        ConninfoQuoteTail::CleanContainer
    } else {
        ConninfoQuoteTail::RejectedJson
    }
}

/// How a quote inside a record relates to its enclosing wrapper and the
/// record's remaining JSON structure.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConninfoRecordField {
    /// The quote closes a record field cleanly; stop masking before it.
    Close,
    /// The quote starts a JSON-shaped record tail that fails strict sibling
    /// or credential-key containment; fail closed through the line.
    RejectJson,
    /// Not a record-field boundary; keep scanning.
    No,
}

/// Whether the indentation ending at `at` immediately follows an escaped
/// line break (`\n` or `\r`) whose backslash run is odd, so the escape is
/// active rather than an escaped literal backslash.
fn conninfo_ends_with_escaped_line_break(bytes: &[u8], at: usize, floor: usize) -> bool {
    if at < floor + 2 || !matches!(bytes[at - 1], b'n' | b'r') || bytes[at - 2] != b'\\' {
        return false;
    }
    let mut run_start = at - 2;
    while run_start > floor && bytes[run_start - 1] == b'\\' {
        run_start -= 1;
    }
    ((at - 1) - run_start) % 2 == 1
}

/// Whether `opener` opens a quoted value at a JSON record value position on
/// its line: a line-start array element (only indentation follows the line
/// start) or the value of a quoted JSON member key after `{`/`,`/`[`/line
/// start. An escaped line break before the indented value or key counts as
/// that record start. A prose/shell prefix such as `curl -H ` or `Error(`
/// fails this check.
fn conninfo_record_value_prefix_ok(bytes: &[u8], line_start: usize, opener: usize) -> bool {
    let before = skip_hspace_back(bytes, opener, line_start);
    if before == line_start || conninfo_ends_with_escaped_line_break(bytes, before, line_start) {
        return true;
    }
    if bytes[before - 1] != b':' {
        return false;
    }
    let key_end = skip_hspace_back(bytes, before - 1, line_start);
    let Some((QuoteFrame::Plain(quote), 1)) = quote_frame_before(bytes, key_end, line_start) else {
        return false;
    };
    let mut j = key_end.saturating_sub(2);
    loop {
        if j < line_start {
            return false;
        }
        if bytes[j] == quote && !has_odd_preceding_backslashes_since(bytes, j, line_start) {
            break;
        }
        if bytes[j] < 0x20 {
            return false;
        }
        if j == line_start {
            return false;
        }
        j -= 1;
    }
    let key_start = skip_hspace_back(bytes, j, line_start);
    key_start == line_start
        || conninfo_ends_with_escaped_line_break(bytes, key_start, line_start)
        || matches!(bytes[key_start - 1], b'{' | b',' | b'[')
}

/// Classify the plain quote at `quote_pos` inside the enclosing wrapper: an
/// inner quote followed directly by the wrapper closer (a repr top-level
/// string), an inner quote whose bounded sibling tail up to the wrapper
/// closer is a clean JSON continuation (a repr record), or the wrapper's own
/// closer followed by record framing that ends the line/record or a clean
/// same-line sibling tail of a multiline JSON record member. A malformed or
/// unanchored JSON-shaped tail stays fail-closed.
fn conninfo_quote_closes_record_field(
    text: &str,
    quote_pos: usize,
    enclosing: Option<EnclosingWrapperInfo>,
    memo: &mut AnchorScanMemo,
) -> ConninfoRecordField {
    let bytes = text.as_bytes();
    let Some(info) = enclosing else {
        return ConninfoRecordField::No;
    };
    let closer_start = info.closer_start;
    if quote_pos + 1 == closer_start {
        return ConninfoRecordField::Close;
    }
    if quote_pos < closer_start {
        let tail_start = skip_json_ws(bytes, quote_pos + 1, true);
        if memo.conninfo_sibling_tail_valid(text, quote_pos + 1, closer_start - 1, true) {
            if memo.conninfo_line.has_credential_key_in_range(
                text,
                info.opener_quote + 1,
                closer_start,
                tail_start,
                closer_start - 1,
                true,
            ) {
                return ConninfoRecordField::RejectJson;
            }
            return ConninfoRecordField::Close;
        }
        let wrapper_start = skip_json_ws(bytes, info.opener_quote + 1, true);
        let wrapper_starts_container = matches!(bytes.get(wrapper_start), Some(b'{' | b'['));
        let has_wrapper_credential_key = memo.conninfo_line.has_credential_key_in_range(
            text,
            info.opener_quote + 1,
            closer_start,
            tail_start,
            closer_start - 1,
            true,
        );
        let mut marker_start = quote_pos;
        while marker_start > 0 && bytes[marker_start - 1] == b'\\' {
            marker_start -= 1;
        }
        let serialized_arity = quote_pos - marker_start;
        let has_serialized_credential_key = serialized_arity > 0
            && memo
                .conninfo_span_at(text, quote_pos, serialized_arity)
                .is_some_and(|span| span.has_credential_key_from(quote_pos + 1));
        let tail_is_json_shaped = conninfo_json_sibling_or_closer_starts_at(bytes, tail_start)
            || (bytes.get(tail_start) == Some(&b',')
                && (conninfo_json_sibling_or_closer_starts_at(
                    bytes,
                    skip_json_ws(bytes, tail_start + 1, true),
                ) || has_wrapper_credential_key));
        if tail_is_json_shaped
            && (wrapper_starts_container
                || has_wrapper_credential_key
                || has_serialized_credential_key)
        {
            return ConninfoRecordField::RejectJson;
        }
        return ConninfoRecordField::No;
    }
    if conninfo_whitespace_separated_json_sibling(text, quote_pos + 1) {
        if quote_pos != closer_start
            || info.arity != 0
            || !matches!(info.wrapper, QuoteFrame::Plain(_))
        {
            return ConninfoRecordField::No;
        }
        let (line_start, line_end) = memo.conninfo_line.ensure_line(text, quote_pos);
        if !conninfo_record_value_prefix_ok(bytes, line_start, info.opener_quote)
            && !memo.conninfo_line.record_value_prefix_valid(
                text,
                line_start,
                line_end,
                info.opener_quote,
            )
        {
            return ConninfoRecordField::No;
        }
        return ConninfoRecordField::RejectJson;
    }
    if !matches!(
        bytes.get(quote_pos + 1),
        Some(b',' | b';' | b'&' | b')' | b']' | b'}')
    ) {
        return ConninfoRecordField::No;
    }
    let rest = skip_hspace(bytes, quote_pos + 2);
    if rest >= bytes.len() || matches!(bytes[rest], b'\r' | b'\n') {
        return ConninfoRecordField::Close;
    }
    let delimiter = bytes.get(quote_pos + 1).copied();
    if quote_pos != closer_start
        || info.arity != 0
        || !matches!(info.wrapper, QuoteFrame::Plain(_))
        || !matches!(delimiter, Some(b',' | b'}' | b']'))
    {
        return ConninfoRecordField::No;
    }
    if delimiter == Some(b',') {
        let after_comma = skip_hspace(bytes, quote_pos + 2);
        if !conninfo_json_sibling_or_closer_starts_at(bytes, after_comma) {
            return ConninfoRecordField::No;
        }
    }
    let (line_start, line_end) = memo.conninfo_line.ensure_line(text, quote_pos);
    if !conninfo_record_value_prefix_ok(bytes, line_start, info.opener_quote)
        && !memo.conninfo_line.record_value_prefix_valid(
            text,
            line_start,
            line_end,
            info.opener_quote,
        )
    {
        return ConninfoRecordField::No;
    }
    let stop = line_end.saturating_sub(1);
    if stop <= quote_pos {
        return ConninfoRecordField::No;
    }
    let Some(record_end) = memo.conninfo_sibling_tail_end(text, quote_pos + 1, stop) else {
        return ConninfoRecordField::RejectJson;
    };
    if memo
        .conninfo_line
        .has_credential_key_in(text, quote_pos + 1, record_end.saturating_sub(1))
    {
        return ConninfoRecordField::RejectJson;
    }
    ConninfoRecordField::Close
}

/// Whether the bytes after an escaped closing quote make the quote a
/// serialized container value or closer, requiring container containment.
fn conninfo_escaped_quote_needs_container(bytes: &[u8], after_quote: usize, arity: usize) -> bool {
    let after_ws = skip_serialized_json_ws(bytes, after_quote, arity);
    match bytes.get(after_ws) {
        Some(b')' | b']' | b'}') => true,
        Some(b',') => {
            after_ws == after_quote
                || conninfo_json_sibling_or_closer_starts_at(
                    bytes,
                    skip_serialized_json_ws(bytes, after_ws + 1, arity),
                )
        }
        _ => conninfo_json_sibling_or_closer_starts_at(bytes, after_ws),
    }
}

/// End of a conninfo value tail from `start`, stopping at whitespace, `&`,
/// and structural serialized/shell outer closers. Once a JSON-shaped tail has
/// failed containment only a newline can bound the fail-closed mask; a
/// validated clean enclosing closer still ends the value. `stop_at_start`
/// lets a quoted value's post-close walk recognize an outer closer sitting
/// directly at the closing quote.
fn conninfo_unquoted_tail_end(
    text: &str,
    start: usize,
    stop_at_start: bool,
    record_enclosing: Option<EnclosingWrapperInfo>,
    open_quotes: &mut ConninfoOpenQuotes,
    memo: &mut AnchorScanMemo,
) -> usize {
    let bytes = text.as_bytes();
    let (double_open, single_open) = open_quotes.opens_at(text, start);
    let enclosing_quote = record_enclosing.map(|info| match info.wrapper {
        QuoteFrame::Plain(q) | QuoteFrame::Escaped(q) => q,
    });
    let mut rejected_json_tail = false;
    let mut end = start;
    while let Some(c) = text[end..].chars().next() {
        if matches!(c, '\r' | '\n') || (!rejected_json_tail && (is_python_space(c) || c == '&')) {
            break;
        }
        if stop_at_start || end > start {
            if matches!(bytes[end], b'"' | b'\'') {
                let mut backslashes = 0;
                let mut probe = end;
                while probe > start && bytes[probe - 1] == b'\\' {
                    backslashes += 1;
                    probe -= 1;
                }
                if backslashes % 2 == 0 {
                    let enclosing_open = if bytes[end] == b'"' {
                        double_open
                    } else {
                        single_open
                    };
                    let doubled_quote = end > start && bytes[end - 1] == bytes[end];
                    let closes_enclosing_at_value_end =
                        end == start && stop_at_start && enclosing_open && !doubled_quote;
                    let canonical_redacted_prefix = &bytes[start..end] == b"***";
                    let json_close = match conninfo_quote_tail(text, start, end, memo) {
                        ConninfoQuoteTail::CleanContainer => true,
                        ConninfoQuoteTail::RejectedJson => {
                            rejected_json_tail = true;
                            false
                        }
                        ConninfoQuoteTail::NotJson => false,
                    };
                    let follows_boundary = match text[end + 1..].chars().next() {
                        None => true,
                        Some(next) => matches!(next, '\r' | '\n') || is_python_space(next),
                    };
                    let record_field = if record_enclosing.is_some()
                        && !doubled_quote
                        && !rejected_json_tail
                        && end > start
                    {
                        let field =
                            conninfo_quote_closes_record_field(text, end, record_enclosing, memo);
                        if field == ConninfoRecordField::RejectJson {
                            rejected_json_tail = true;
                        }
                        field
                    } else {
                        ConninfoRecordField::No
                    };
                    if enclosing_open
                        && !doubled_quote
                        && record_field != ConninfoRecordField::RejectJson
                        && (closes_enclosing_at_value_end
                            || canonical_redacted_prefix
                            || json_close
                            || (follows_boundary && !rejected_json_tail)
                            || record_field == ConninfoRecordField::Close)
                    {
                        break;
                    }
                }
            }
            if bytes[end] == b'\\' && bytes.get(end + 1) != Some(&b'\\') {
                let enclosing_open = match bytes.get(end + 1) {
                    Some(b'"') => double_open || enclosing_quote == Some(b'"'),
                    Some(b'\'') => single_open || enclosing_quote == Some(b'\''),
                    _ => false,
                };
                if enclosing_open {
                    let quote_pos = end + 1;
                    let mut run_start = end;
                    while run_start > start && bytes[run_start - 1] == b'\\' {
                        run_start -= 1;
                    }
                    let arity = end - run_start + 1;
                    let needs_container =
                        conninfo_escaped_quote_needs_container(bytes, quote_pos + 1, arity);
                    if needs_container {
                        let container_ok = match memo.conninfo_span_at(text, start, arity) {
                            Some(span)
                                if span.close_pos != CONNINFO_NO_POS
                                    && span.close_pos > quote_pos =>
                            {
                                memo.conninfo_span_at(text, quote_pos, arity)
                                    .map(|active| active.open_pos)
                                    == Some(span.open_pos)
                                    && !span.has_credential_key_from(quote_pos + 1)
                            }
                            _ => false,
                        };
                        if container_ok
                            && let Some(run_start) = serialized_outer_quote_run_start(
                                text,
                                end,
                                start,
                                &mut memo.quote_closer,
                            )
                        {
                            return run_start;
                        }
                        rejected_json_tail = true;
                    } else if !rejected_json_tail
                        && let Some(run_start) = serialized_outer_quote_run_start(
                            text,
                            end,
                            start,
                            &mut memo.quote_closer,
                        )
                    {
                        return run_start;
                    }
                }
            }
        }
        end += c.len_utf8();
    }
    end
}

/// Resolve the credential value at `value_start`: the libpq quoted legs
/// (whose whole interior may be a preserved correlation token), or the
/// unquoted token to whitespace/`&`.
///
/// The unquoted class is unchanged for real plaintext, so `key=x;token=y`
/// still masks whole. The two composed forms are the exception, because the
/// class would swallow the punctuation a repr or a comma-delimited record puts
/// after them and re-emit a different value on the next round: an already
/// masked `***` keeps its canonical suffix through an equal edit (which also
/// keeps `?password=***`'s fresh-object contract), and a correlation token is
/// preserved whole.
fn conninfo_credential_value(
    text: &str,
    value_start: usize,
    open_quotes: &mut ConninfoOpenQuotes,
    memo: &mut AnchorScanMemo,
) -> CredentialValue {
    let bytes = text.as_bytes();
    let enclosing = enclosing_wrapper_at(text, value_start, memo);
    if let Some(info) = enclosing
        && value_start >= info.closer_start
        && value_start < info.closer_end
    {
        return CredentialValue::Absent;
    }
    let clamp_enabled = match enclosing {
        Some(info) if matches!(info.wrapper, QuoteFrame::Plain(_)) && info.arity == 0 => {
            bytes.get(value_start) == Some(&b'\\')
                && matches!(
                    conninfo_quote_tail(text, value_start, info.closer_start, memo),
                    ConninfoQuoteTail::CleanContainer
                )
        }
        Some(info) if info.arity <= MAX_CONNINFO_ARITY => {
            if !conninfo_escaped_quote_needs_container(bytes, info.closer_end, info.arity) {
                true
            } else {
                let closer_last = info.closer_end.saturating_sub(1);
                let span = memo.conninfo_span_at(text, value_start, info.arity);
                let active = memo.conninfo_span_at(text, closer_last, info.arity);
                matches!(
                    span,
                    Some(span)
                        if span.close_pos != CONNINFO_NO_POS
                            && span.close_pos > closer_last
                            && active.map(|active| active.open_pos) == Some(span.open_pos)
                            && !span.has_credential_key_from(info.closer_end)
                )
            }
        }
        Some(_) | None => false,
    };
    let clamp_wrapper = |end: usize| {
        if !clamp_enabled {
            return end;
        }
        enclosing.map_or(end, |info| {
            if value_start < info.closer_start {
                end.min(info.closer_start)
            } else {
                end
            }
        })
    };
    let quoted_end = match bytes.get(value_start) {
        Some(b'\'' | b'"') => quoted_value_end(bytes, value_start),
        _ => None,
    };
    if let Some(end) = quoted_end {
        let tail_end = clamp_wrapper(conninfo_unquoted_tail_end(
            text,
            end,
            true,
            enclosing,
            open_quotes,
            memo,
        ));
        if tail_end > end && !is_canonical_value_suffix(&bytes[end..tail_end]) {
            return CredentialValue::Mask(tail_end);
        }
        if end >= value_start + 2
            && secret_impl::is_secret_correlation_token(&text[value_start + 1..end - 1])
        {
            return CredentialValue::Preserve(end);
        }
        return CredentialValue::Mask(end.min(clamp_wrapper(end)));
    }
    let end = clamp_wrapper(conninfo_unquoted_tail_end(
        text,
        value_start,
        false,
        enclosing,
        open_quotes,
        memo,
    ));
    if end == value_start {
        return CredentialValue::Absent;
    }
    let run = &text[value_start..end];
    if let Some(rest) = run.strip_prefix("***") {
        return if is_canonical_value_suffix(rest.as_bytes()) {
            CredentialValue::Mask(value_start + 3)
        } else {
            CredentialValue::Mask(end)
        };
    }
    if let Some(token_end) = secret_impl::secret_correlation_token_end_at(text, value_start)
        && token_end <= end
        && is_canonical_value_suffix(&bytes[token_end..end])
    {
        return CredentialValue::Preserve(end);
    }
    CredentialValue::Mask(end)
}

pub(super) fn mask_conninfo_creds(
    text: &str,
    query: QueryNames,
    lookbehind: bool,
    anchors: PreservedAnchors,
) -> Cow<'_, str> {
    let mut api_key_fallbacks = Vec::new();
    splice_edits(
        text,
        &mask_conninfo_creds_edits(
            text,
            query,
            lookbehind,
            anchors,
            false,
            &mut api_key_fallbacks,
        ),
        "***",
    )
}

/// The end of a quoted value opening at `open` (the quote byte), or
/// `None` when no closing quote can be parsed. Mirrors the grammar's
/// `'(?:[^'\\]|\\.|'')*'` parse (and its `"` twin) exactly: the doubled
/// quote is the grammar's only choice point, so quotes are consumed in
/// pairs and, when the value runs out without a closing quote, the last
/// pair taken is revoked and its first quote closes the value.
fn quoted_value_end(bytes: &[u8], open: usize) -> Option<usize> {
    let quote = bytes[open];
    let mut i = open + 1;
    let mut last_pair = None;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            // An unpairable escape (`\` before a real newline, `\.`'s own
            // refusal) ends the alternative; fall through to the revoke.
            if i + 1 < bytes.len() && bytes[i + 1] != b'\n' {
                i += 2;
                continue;
            }
            break;
        }
        if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                last_pair = Some(i);
                i += 2;
                continue;
            }
            return Some(i + 1);
        }
        i += 1;
    }
    last_pair.map(|pair| pair + 1)
}
