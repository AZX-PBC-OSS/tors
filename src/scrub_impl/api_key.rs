//! The `api_key_headers` pass: API-key header lane masking and
//! prefix-exempt list splitting.

use std::borrow::Cow;

use crate::char_class_impl::is_python_space;
use crate::secret_impl;

use super::auth_strict::{
    HeaderLaneMode, HeaderLaneOutputs, mask_header_lane_edits, strict_opaque_value,
    strict_preserved_prefix_end,
};
use super::lexical::skip_hspace;
use super::names::API_KEY_HEADER_NAMES;
use super::rules::{AllowMatch, BareListSpans, PreservedAnchors};
use super::scan_state::AnchorScanMemo;
use super::serialized_headers::ArrayLane;
use super::spans::{is_inside_exempt_region, merge_span_cmp, splice_edits};
use super::strict_tail::checked_comma_ows_list_span;

/// Mask the six `*api-key`/`api_key` header values. The names are separate
/// from `AUTH_HEADER_NAMES` because they are not `Authorization` spellings:
/// they carry a bare credential with no scheme at all, so every value uses
/// [`strict_opaque_value`]'s scheme-less grammar with comma-OWS list
/// continuation in bare frames.
pub(super) fn mask_api_key_headers_edits(
    text: &str,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    let anchors = anchors.without_legacy();
    mask_header_lane_edits(
        text,
        &API_KEY_HEADER_NAMES,
        HeaderLaneMode::Strict,
        ArrayLane::ApiKey,
        anchors,
        |text, site, separators, memo| strict_opaque_value(text, site, separators, anchors, memo),
        HeaderLaneOutputs::default(),
    )
}

/// The API-key edits and the splittable bare-list spans whose walk crossed at
/// least one separator, for nested allowlist checks.
pub(super) fn mask_api_key_headers_edits_with_bare_lists(
    text: &str,
    bare_lists: &mut BareListSpans,
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    let anchors = anchors.without_legacy();
    mask_header_lane_edits(
        text,
        &API_KEY_HEADER_NAMES,
        HeaderLaneMode::Strict,
        ArrayLane::ApiKey,
        anchors,
        |text, site, separators, memo| strict_opaque_value(text, site, separators, anchors, memo),
        HeaderLaneOutputs {
            bare_lists: Some(bare_lists),
            ..HeaderLaneOutputs::default()
        },
    )
}

pub(super) fn mask_api_key_headers(text: &str, anchors: PreservedAnchors) -> Cow<'_, str> {
    splice_edits(text, &mask_api_key_headers_edits(text, anchors), "***")
}

/// The masked and exempt elements of prefix-exempt list spans.
pub(super) struct ListExemptSplit {
    pub(super) masked: Vec<(usize, usize)>,
    pub(super) exempt: Vec<(usize, usize)>,
}

/// The non-exempt elements inside prefix-exempt list spans. The normal lane
/// keeps each whole-list span; whole-list exact exemptions stay atomic, while a
/// prefix exemption splits a bare comma-OWS list along the exact separators the
/// lane's own walk crossed, so a leading exempt element cannot hide a later
/// credential and the splitter can never diverge from the walk. Exempt
/// elements are also reported so a nested lane span inside one cannot mask an
/// element the enclosing rule's allowlist preserved.
///
pub(super) fn split_list_exempt_elements(
    text: &str,
    lists: &BareListSpans,
    allow: &mut dyn FnMut(usize, usize) -> AllowMatch,
    anchors: PreservedAnchors,
) -> ListExemptSplit {
    let mut split = ListExemptSplit {
        masked: Vec::new(),
        exempt: Vec::new(),
    };
    let mut memo = AnchorScanMemo::default();
    for list in &lists.spans {
        debug_assert!(
            list.start <= list.end
                && list.end <= text.len()
                && list.sep_start < list.sep_end
                && list.sep_end <= lists.separators.len()
        );
        if allow(list.start, list.end) != AllowMatch::Prefix {
            continue;
        }
        let mut element_start = list.start;
        for &(comma, next) in &lists.separators[list.sep_start..list.sep_end] {
            debug_assert!(element_start <= comma && comma < next && next <= list.end);
            if let Some(element) = checked_list_element_span(
                text,
                (element_start, comma),
                anchors,
                list.query_field,
                &mut memo,
            ) {
                if allow(element.0, element.1).is_allowed() {
                    split.exempt.push(element);
                } else {
                    split.masked.push(element);
                }
            }
            element_start = next;
        }
        if let Some(element) = checked_list_element_span(
            text,
            (element_start, list.end),
            anchors,
            list.query_field,
            &mut memo,
        ) {
            if allow(element.0, element.1).is_allowed() {
                split.exempt.push(element);
            } else {
                split.masked.push(element);
            }
        }
    }
    split
}

/// Subtract preserved exempt regions from one span, keeping the non-exempt
/// pieces so a fallback can never mask a preserved list element while still
/// covering any credential outside it.
fn subtract_exempt_regions(
    text: &str,
    (start, end): (usize, usize),
    regions: &[(usize, usize)],
    out: &mut Vec<(usize, usize)>,
) {
    let bytes = text.as_bytes();
    let preserved_piece = |start: usize, end: usize| {
        let piece = &text[start..end];
        piece.is_empty()
            || piece
                .split([',', ' ', '\t'])
                .filter(|segment| !segment.is_empty())
                .all(|segment| {
                    let trimmed = segment.trim_matches(|c| {
                        is_python_space(c)
                            || matches!(
                                c,
                                ',' | ';'
                                    | ':'
                                    | '&'
                                    | ')'
                                    | ']'
                                    | '}'
                                    | '>'
                                    | '?'
                                    | '='
                                    | '('
                                    | '['
                                    | '{'
                            )
                    });
                    trimmed.is_empty()
                        || trimmed == "***"
                        || secret_impl::is_secret_correlation_token(trimmed)
                })
    };
    let mut cursor = start;
    let first = regions.partition_point(|&(_, region_end)| region_end <= start);
    for &(region_start, region_end) in &regions[first..] {
        if region_end <= cursor {
            continue;
        }
        if region_start >= end {
            break;
        }
        let mask_end = region_start.min(end);
        if cursor < mask_end && !preserved_piece(cursor, mask_end) {
            out.push((cursor, mask_end));
        }
        cursor = cursor.max(region_end);
        while cursor < end && matches!(bytes[cursor], b',' | b' ' | b'\t') {
            cursor += 1;
        }
        if cursor >= end {
            break;
        }
    }
    if cursor < end && !preserved_piece(cursor, end) {
        out.push((cursor, end));
    }
}

/// Re-filter one span list against preserved exempt regions. A span that
/// exactly matches a companion fallback subtracts the exempt regions into its
/// surviving pieces; any other span drops when wholly inside an exempt region.
pub(super) fn rewrite_allowlist_spans(
    text: &str,
    spans: &mut Vec<(usize, usize)>,
    companion_before: &[(usize, usize)],
    exempt_regions: &[(usize, usize)],
) {
    let mut filtered = Vec::with_capacity(spans.len());
    for &span in spans.iter() {
        if companion_before
            .binary_search_by(|&candidate| merge_span_cmp(candidate, span))
            .is_ok()
        {
            subtract_exempt_regions(text, span, exempt_regions, &mut filtered);
        } else if !is_inside_exempt_region(span, exempt_regions) {
            filtered.push(span);
        }
    }
    *spans = filtered;
}

/// Restore the emitted-span merge order after exemption subtraction so a
/// provenance list remains an ordered subset for the redactor's pointer walk.
pub(super) fn canonicalize_provenance_spans(spans: &mut Vec<(usize, usize)>) {
    spans.sort_unstable_by(|&a, &b| merge_span_cmp(a, b));
    spans.dedup();
}

/// A nested list element unless it is empty or already preserved. Pre-comma
/// OWS after `***` or a correlation token stays outside any new edit.
fn checked_list_element_span(
    text: &str,
    span: (usize, usize),
    anchors: PreservedAnchors,
    query_field: bool,
    memo: &mut AnchorScanMemo,
) -> Option<(usize, usize)> {
    if strict_preserved_prefix_end(text, span.0, anchors, query_field, memo)
        .is_some_and(|end| skip_hspace(text.as_bytes(), end) == span.1)
    {
        None
    } else {
        checked_comma_ows_list_span(text, span)
    }
}
