//! The combined auth-header lane dispatch and strict-complement scanning.

use std::borrow::Cow;

use crate::char_class_impl::is_python_space;

use super::auth_frames::{auth_header_value, bare_scheme_value, is_auth_candidate_start};
use super::auth_legacy::mask_auth_headers_edits;
use super::auth_strict::{
    StrictFrameBuf, mask_auth_headers_extended_edits, mask_auth_headers_strict_edits,
    mask_auth_headers_strict_edits_with_bare_lists,
    mask_auth_headers_strict_edits_with_bare_lists_frames_and_candidates,
    mask_auth_headers_strict_edits_with_frames,
    mask_auth_headers_strict_edits_with_frames_and_candidates,
};
use super::auth_unknown::{checked_auth_span, checked_uncovered_auth_span};
use super::bearer::{mask_bare_bearer_edits, mask_bare_bearer_strict_edits};
use super::lexical::except_correlation_tokens;
use super::rules::{
    AUTH_LANE_CAPACITY, AuthHeaderLane, AuthLanes, BareListSpans, PreservedAnchors,
};
use super::scan_state::AnchorScanMemo;
use super::spans::{merge_overlapping_spans, splice_edits};

/// The span lists one auth-lane scan contributes, plus the strict lane's
/// splittable bare lists on the allowlist cold path.
pub(super) struct AuthLaneScan {
    pub(super) lists: [Vec<(usize, usize)>; AUTH_LANE_CAPACITY],
    pub(super) count: usize,
    /// Strict-owned frames with a strict credential candidate, retained for
    /// post-filter companion ownership decisions.
    pub(super) strict_candidate_frames: Vec<(usize, usize)>,
    /// The leading lists eligible for strict subsumption in a strict-owned
    /// stage. Bare-Bearer and independent non-auth lanes are not companion
    /// candidates.
    pub(super) companion_list_count: usize,
    pub(super) strict_bare_lists: Option<BareListSpans>,
    /// Index in `lists` of the strict header lane's own spans, when selected.
    pub(super) strict_list: Option<usize>,
}

/// Collect every span list the selected auth lanes contribute. Shared by
/// [`mask_auth_lanes`] and [`RuleSet::spans_with_allowlist`] so the chain and
/// the span path cannot drift on strict subsumption or lane dispatch.
/// `collect_strict_bare_lists` is supplied only on the allowlist cold path,
/// where the strict lane records its splittable bare-list spans. Strict frame
/// bookkeeping is allocated there whenever a legacy or extended companion is
/// selected, so each fallback can be reconciled after filtering.
pub(super) fn scan_auth_lanes(
    text: &str,
    auth: AuthLanes,
    extra_anchors: PreservedAnchors,
    strict_companion: bool,
    collect_strict_bare_lists: bool,
) -> AuthLaneScan {
    let anchors = auth.anchors | extra_anchors;
    let mut lists: [Vec<(usize, usize)>; AUTH_LANE_CAPACITY] = std::array::from_fn(|_| Vec::new());
    let mut count = 0usize;
    let mut strict_bare_lists = None;
    let mut strict_list = None;
    let mut strict_candidate_frames = Vec::new();
    match auth.headers {
        AuthHeaderLane::None => {}
        AuthHeaderLane::Basic => {
            if strict_companion {
                // A same-stage strict builtin owns the strict header frames;
                // this legacy lane scans only outside them and keeps fallback
                // spans inside each frame for the redactor to retain only when
                // the strict candidate itself is exempt or filtered out.
                let mut strict_frames = StrictFrameBuf::new();
                let _ = mask_auth_headers_strict_edits_with_frames_and_candidates(
                    text,
                    &mut strict_frames,
                    &mut strict_candidate_frames,
                    anchors,
                );
                lists[count] = mask_auth_headers_strict_complement_edits(
                    text,
                    strict_frames.as_slice(),
                    anchors,
                );
                count += 1;
                let fallback = restrict_spans_to_frames(
                    mask_auth_headers_edits(text, anchors.without_strict()),
                    &strict_candidate_frames,
                );
                if !fallback.is_empty() {
                    lists[count] = fallback;
                    count += 1;
                }
            } else {
                lists[count] = mask_auth_headers_edits(text, anchors);
                count += 1;
            }
        }
        AuthHeaderLane::Extended { with_auth_headers } => {
            if strict_companion {
                let mut strict_frames = StrictFrameBuf::new();
                let _ = mask_auth_headers_strict_edits_with_frames_and_candidates(
                    text,
                    &mut strict_frames,
                    &mut strict_candidate_frames,
                    anchors,
                );
                if with_auth_headers {
                    lists[count] = mask_auth_headers_strict_complement_edits(
                        text,
                        strict_frames.as_slice(),
                        anchors,
                    );
                    count += 1;
                }
                let fallback = restrict_spans_to_frames(
                    mask_auth_headers_extended_edits(text, anchors.without_strict()),
                    &strict_candidate_frames,
                );
                if !fallback.is_empty() {
                    lists[count] = fallback;
                    count += 1;
                }
            } else {
                if with_auth_headers {
                    lists[count] = mask_auth_headers_edits(text, anchors);
                    count += 1;
                }
                lists[count] = mask_auth_headers_extended_edits(text, anchors);
                count += 1;
            }
        }
        AuthHeaderLane::Strict {
            with_legacy_complement,
        } => {
            if collect_strict_bare_lists {
                let mut bare_lists = BareListSpans::default();
                let with_extended_companion = auth.anchors.auth_extended;
                let spans = if with_legacy_complement || with_extended_companion {
                    let mut strict_frames = StrictFrameBuf::new();
                    let spans =
                        mask_auth_headers_strict_edits_with_bare_lists_frames_and_candidates(
                            text,
                            &mut bare_lists,
                            &mut strict_frames,
                            &mut strict_candidate_frames,
                            anchors,
                        );
                    if with_legacy_complement {
                        lists[count] = mask_auth_headers_strict_complement_edits(
                            text,
                            strict_frames.as_slice(),
                            anchors,
                        );
                        count += 1;
                        let fallback = restrict_spans_to_frames(
                            mask_auth_headers_edits(text, anchors.without_strict()),
                            &strict_candidate_frames,
                        );
                        if !fallback.is_empty() {
                            lists[count] = fallback;
                            count += 1;
                        }
                    }
                    if with_extended_companion {
                        let fallback = restrict_spans_to_frames(
                            mask_auth_headers_extended_edits(text, anchors.without_strict()),
                            &strict_candidate_frames,
                        );
                        if !fallback.is_empty() {
                            lists[count] = fallback;
                            count += 1;
                        }
                    }
                    spans
                } else {
                    mask_auth_headers_strict_edits_with_bare_lists(text, &mut bare_lists, anchors)
                };
                strict_list = Some(count);
                lists[count] = spans;
                count += 1;
                strict_bare_lists = Some(bare_lists);
            } else if with_legacy_complement {
                let mut strict_frames = StrictFrameBuf::new();
                strict_list = Some(count);
                lists[count] =
                    mask_auth_headers_strict_edits_with_frames(text, &mut strict_frames, anchors);
                count += 1;
                lists[count] = mask_auth_headers_strict_complement_edits(
                    text,
                    strict_frames.as_slice(),
                    anchors,
                );
                count += 1;
            } else {
                strict_list = Some(count);
                lists[count] = mask_auth_headers_strict_edits(text, anchors);
                count += 1;
            }
        }
    }
    let internal_strict_companion = match auth.headers {
        AuthHeaderLane::Strict {
            with_legacy_complement,
        } => with_legacy_complement || auth.anchors.auth_extended,
        _ => false,
    };
    let companion_list_count = if strict_companion
        && matches!(
            auth.headers,
            AuthHeaderLane::Basic | AuthHeaderLane::Extended { .. }
        ) {
        count
    } else if collect_strict_bare_lists && internal_strict_companion {
        // The strict lane follows its legacy/extended complements and
        // fallbacks; it is not itself a companion candidate.
        strict_list.unwrap_or(count)
    } else {
        0
    };
    if auth.bare_bearer {
        lists[count] = mask_bare_bearer_edits(text);
        count += 1;
    }
    if auth.bare_bearer_strict {
        lists[count] = mask_bare_bearer_strict_edits(text);
        count += 1;
    }
    AuthLaneScan {
        lists,
        count,
        strict_candidate_frames,
        companion_list_count,
        strict_bare_lists,
        strict_list,
    }
}

/// Intersect sorted spans with the strict-owned header frames, keeping only
/// the byte ranges inside a frame. This lets a companion lane fall back to its
/// own scanner when a strict candidate is exempt without letting its wider
/// legacy spelling escape the strict frame and swallow an outer closer.
fn restrict_spans_to_frames(
    spans: Vec<(usize, usize)>,
    frames: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut frame_idx = 0usize;
    for (start, end) in spans {
        while frame_idx < frames.len() && frames[frame_idx].1 <= start {
            frame_idx += 1;
        }
        let mut i = frame_idx;
        while i < frames.len() && frames[i].0 < end {
            let clipped = (start.max(frames[i].0), end.min(frames[i].1));
            if clipped.0 < clipped.1 && out.last() != Some(&clipped) {
                out.push(clipped);
            }
            if frames[i].1 >= end {
                break;
            }
            i += 1;
        }
    }
    out
}

/// Scan outside strict-owned header frames for the legacy `auth_headers`
/// grammar: standalone `Bearer`/`Token`/`Basic`, hyphen-prefixed
/// `*Authorization:` (`X-Authorization:`), and Unicode-folded header names.
/// One linear pass over `text` with both `pos` and `frame_idx` strictly
/// monotonic.
fn mask_auth_headers_strict_complement_edits(
    text: &str,
    strict_frames: &[(usize, usize)],
    anchors: PreservedAnchors,
) -> Vec<(usize, usize)> {
    debug_assert!(anchors.auth_legacy);
    let mut memo = AnchorScanMemo::default();
    let mut spans = Vec::new();
    let mut frame_idx = 0usize;
    let mut pos = 0usize;
    let mut fail_closed_until = 0usize;
    let bytes = text.as_bytes();
    while pos < text.len() {
        while frame_idx < strict_frames.len() && strict_frames[frame_idx].1 <= pos {
            frame_idx += 1;
        }
        if pos < fail_closed_until {
            let mut chunk_start = pos;
            while chunk_start < fail_closed_until {
                let Some(c) = text[chunk_start..].chars().next() else {
                    break;
                };
                if matches!(c, '\r' | '\n') || !is_python_space(c) {
                    break;
                }
                chunk_start += c.len_utf8();
            }
            if chunk_start >= fail_closed_until {
                pos = fail_closed_until;
                fail_closed_until = 0;
                continue;
            }
            let mut at = chunk_start;
            let mut restarted = false;
            while at < fail_closed_until {
                while frame_idx < strict_frames.len() && strict_frames[frame_idx].1 <= at {
                    frame_idx += 1;
                }
                if let Some(&(fs, fe)) = strict_frames.get(frame_idx) {
                    if at >= fs {
                        if let Some((s, e)) = checked_uncovered_auth_span(text, chunk_start, at) {
                            spans.push((s, e));
                        }
                        at = fe;
                        chunk_start = fe;
                        continue;
                    }
                    if fs < fail_closed_until {
                        let limit = if fs > chunk_start && matches!(bytes[fs - 1], b'?' | b'&') {
                            fs - 1
                        } else {
                            fs
                        };
                        if limit > chunk_start
                            && let Some((s, e)) =
                                checked_uncovered_auth_span(text, chunk_start, limit)
                        {
                            spans.push((s, e));
                        }
                        pos = fs;
                        restarted = true;
                        break;
                    }
                }
                if is_auth_candidate_start(bytes[at])
                    && (auth_header_value(text, at, anchors, &mut memo).is_some()
                        || bare_scheme_value(text, at, anchors, &mut memo).is_some())
                {
                    if at > chunk_start
                        && let Some((s, e)) = checked_uncovered_auth_span(text, chunk_start, at)
                    {
                        spans.push((s, e));
                    }
                    fail_closed_until = 0;
                    pos = at;
                    restarted = true;
                    break;
                }
                let Some(c) = text[at..].chars().next() else {
                    break;
                };
                at += c.len_utf8();
            }
            if restarted {
                continue;
            }
            if fail_closed_until > chunk_start
                && let Some((s, e)) =
                    checked_uncovered_auth_span(text, chunk_start, fail_closed_until)
            {
                spans.push((s, e));
            }
            pos = fail_closed_until;
            fail_closed_until = 0;
            continue;
        }
        if let Some(&(start, end)) = strict_frames.get(frame_idx)
            && pos >= start
        {
            pos = end;
            continue;
        }
        if is_auth_candidate_start(bytes[pos])
            && let Some((start, end)) = auth_header_value(text, pos, anchors, &mut memo)
                .or_else(|| bare_scheme_value(text, pos, anchors, &mut memo))
        {
            if let Some(&(frame_start, frame_end)) = strict_frames.get(frame_idx)
                && end > frame_start
            {
                if start >= frame_start {
                    pos += 1;
                    continue;
                }
                let original_end = end;
                let mut prefix_end = frame_start;
                if prefix_end > start && matches!(bytes[prefix_end - 1], b'?' | b'&') {
                    prefix_end -= 1;
                }
                if let Some((s, e)) = checked_auth_span(text, (start, prefix_end)) {
                    spans.push((s, e));
                }
                if original_end > frame_end {
                    fail_closed_until = fail_closed_until.max(original_end);
                }
                pos = frame_end;
                continue;
            }
            if let Some((start, end)) = checked_auth_span(text, (start, end)) {
                spans.push((start, end));
                pos = end.max(pos + 1);
            } else {
                pos += 1;
            }
        } else {
            pos += 1;
        }
    }
    except_correlation_tokens(text, spans)
}

/// The combined auth-header slot: the resolved lanes collect their value spans
/// through [`scan_auth_lanes`] and the union is spliced once. On
/// overlapping matches the union keeps the widest selected span, and a framed
/// header value never hides a following bare-Bearer credential. At most
/// [`AUTH_LANE_CAPACITY`] span lists exist, and a no-fire pass allocates
/// nothing: each scanner reports an empty `Vec` without a heap allocation, and
/// an empty merge returns immediately without allocating.
pub(super) fn mask_auth_lanes(text: &str, auth: AuthLanes) -> Cow<'_, str> {
    let scan = scan_auth_lanes(text, auth, PreservedAnchors::default(), false, false);
    let mut refs: [&[(usize, usize)]; AUTH_LANE_CAPACITY] = [&[]; AUTH_LANE_CAPACITY];
    let mut non_empty = 0usize;
    for list in scan.lists.iter().take(scan.count) {
        if !list.is_empty() {
            refs[non_empty] = list;
            non_empty += 1;
        }
    }
    match non_empty {
        0 => Cow::Borrowed(text),
        // One scanner's spans are already ordered and non-overlapping, so a
        // single lane needs no merge pass (and no second buffer).
        1 => splice_edits(text, refs[0], "***"),
        _ => splice_edits(text, &merge_overlapping_spans(&refs[..non_empty]), "***"),
    }
}
