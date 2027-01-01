use super::anchors::{
    MAX_STRICT_ANCHOR_LEN, anchor_prefix_end, anchor_protect_start_known_anchor,
    classify_anchor_at, handoff_tail_transition, is_delegable_anchor_at,
};
use super::api_key::{mask_api_key_headers_edits_with_bare_lists, split_list_exempt_elements};
use super::auth_frames::legacy_effective_name_start;
use super::auth_legacy::{
    legacy_auth_value_span, legacy_quoted_content_is_empty_header_chain, mask_auth_headers_edits,
};
use super::auth_params::auth_bare_fail_closed_end;
use super::auth_strict::{
    StrictFrameBuf, auth_bare_query_value_end, auth_bare_query_value_has_fail_closed_quote,
    mask_auth_headers_strict_edits_with_bare_lists,
    mask_auth_headers_strict_edits_with_frames_and_candidates,
};
use super::auth_tail::prose_tail_clean_end;
use super::chain::{
    FAIL_CLOSED_SCRUB, MAX_SCRUB_ROUNDS, scrub_log_text_bounded, scrub_log_text_once,
};
use super::cookie::mask_cookie_headers_edits_into;
use super::names::{
    API_KEY_HEADER_NAMES, AUTH_HEADER_NAMES, COOKIE_HEADER_NAMES, EXTENDED_PARAM_NAMES,
    OAUTH_KEY_NAMES, PARAM_NAMES, extended_param_names_ending_at, oauth_key_names_ending_at,
    shared_param_names_ending_at,
};
use super::rules::BareListSpans;
use super::scan_state::{
    AnchorProbeMode, AuthValueFrame, BareFrameKind, ConninfoLineMemo,
    DIRECT_BRACKET_STACK_CAPACITY, DirectBracketStore, LineBracketTracker, MAX_CONNINFO_ARITY,
    QuoteCloserMemo, TailDecision, TailSuffixMode, scan_bracket_line,
};
use super::spans::{
    merge_lane_spans, merge_overlapping_spans, merge_owned_lane_spans, merge_span_cmp, splice_edits,
};
use super::*;
use crate::limit_impl::LimitPolicy;
use std::borrow::Cow;

mod anchors;
mod auth_rules;
mod auth_strict;
mod chain;
mod cookie;
mod framing_misc;
mod pg_detail;
mod query_conninfo;
mod serialized_arrays;
mod unknown_schemes;
mod uri_userinfo;

fn scrub(text: &str, rules: RuleSet) -> String {
    scrub_log_text(text, rules).into_owned()
}

fn all_anchors() -> PreservedAnchors {
    PreservedAnchors {
        cookie: true,
        oauth: true,
        api_key: true,
        auth_strict: true,
        auth_extended: true,
        auth_legacy: false,
    }
}

fn assert_fixed_point(text: &str, rules: RuleSet, want: &str) {
    assert_eq!(scrub(text, rules), want, "{rules:?} on {text:?}");
    assert_eq!(
        scrub(want, rules),
        want,
        "two-call fixed point failed for {rules:?} on {text:?}"
    );
    assert_eq!(
        scrub_log_text_once(want, rules).as_ref(),
        want,
        "one-round fixed point failed for {rules:?} on {text:?}"
    );
}

fn assert_unchanged(text: &str, rules: RuleSet) {
    assert_eq!(scrub(text, rules), text, "{rules:?} on {text:?}");
    let once = scrub_log_text_once(text, rules);
    assert_eq!(once.as_ref(), text, "{rules:?} on {text:?}");
    assert!(
        matches!(once, Cow::Borrowed(_)),
        "{rules:?} on {text:?} must stay borrowed"
    );
}

/// The enclosing builtin's exemption predicate for one rule: an exact match
/// wins over a prefix, exactly as the compiled allowlist resolves them.
fn allowlist<'a>(
    text: &'a str,
    exact: &'a [&'a str],
    prefixes: &'a [&'a str],
) -> impl FnMut(usize, usize) -> AllowMatch + 'a {
    move |start, end| {
        let subject = &text[start..end];
        if exact.contains(&subject) {
            AllowMatch::Exact
        } else if prefixes.iter().any(|prefix| subject.starts_with(prefix)) {
            AllowMatch::Prefix
        } else {
            AllowMatch::None
        }
    }
}
