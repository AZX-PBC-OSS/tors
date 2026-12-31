//! The `uri_userinfo` rule family: scheme and authority scanning, the
//! plain password, full-userinfo, and passwordless masks, and their
//! fused password + passwordless pass.

use std::borrow::Cow;

use memchr::memmem;

use super::lexical::{
    except_correlation_tokens, is_authority_hard_terminator, is_authority_log_delimiter,
    is_valid_host_prefix, scheme_start,
};
use super::pg_detail::escaped_detail_prefix_end;
use super::spans::{merge_overlapping_spans, splice_edits};

/// Whether `rest` begins with an ASCII field key immediately followed by `=`
/// (`[A-Za-z_][A-Za-z0-9_.-]*=`), with no whitespace skipped: the immediate
/// right context that makes a post-port `&`/`;`/`,` a `key=value` log field
/// rather than the next byte of a password. An empty value (`&a=`) and a
/// doubled `=` (`&op==1`) still qualify; an empty key (`&=`), a digit-led key
/// (`&1=2`), and an `@`-bearing run (`&ada@example.test`) do not.
fn starts_with_kv_key_eq(rest: &[u8]) -> bool {
    let Some((&first, body)) = rest.split_first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    for &b in body {
        if b == b'=' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
            return false;
        }
    }
    false
}

/// The offset of the log delimiter that ends a bare ported origin, or `None`
/// when the authority cannot be told apart from a password.
///
/// A `scheme://host:port` followed immediately by `&`, `;`, or `,` and a
/// `key=` field is a URL with a glued log field, not a credential, so the
/// caller must not let a userinfo scan swallow the field's `@`. Evaluated only
/// at the authority's FIRST `:`; a later colon or `@` never re-arms it. When
/// that first colon is not followed by this exact port-and-field shape, a
/// password carrying later `@` or `:` bytes keeps its whole mask
/// (`postgres://user:p@ss:word@host`).
///
/// `last_at_before_first_colon` is the last `@` before that colon, so an
/// email-shaped username does not have to look like a host: the host prefix
/// starts just after it (`user@contoso.com:8080&email=...`).
///
/// The canonical port is 1..=5 ASCII digits, no leading `0`, value
/// `1..=65_535`; `:0`, `:007`, `:08080`, `:65536`, and `:99999` therefore stay
/// password-shaped. Only `&`, `;`, and `,` count as the delimiter, and the
/// `key=` must start immediately after it. Reads the host run, at most five
/// port bytes, and the key prefix through [`starts_with_kv_key_eq`], allocates
/// nothing, and is strictly linear across the whole input:
/// `starts_with_kv_key_eq` runs at most once per `://` anchor (at its first
/// `:`) and consumes only `[A-Za-z0-9_.-]` before `=`, which cannot contain
/// `:` or `/`, so no `://` anchor can start inside a walked key and walks from
/// distinct anchors are disjoint.
///
/// The crate's other port predicate, `pii_impl::is_ascii_port`, accepts `0` and
/// leading zeros for the phone detector and is not reused: this rule must
/// reject those as non-canonical, and tightening the phone lane's helper would
/// change its classification.
fn post_port_log_boundary(
    bytes: &[u8],
    authority_start: usize,
    first_colon: usize,
    last_at_before_first_colon: Option<usize>,
) -> Option<usize> {
    let host_start = last_at_before_first_colon.map_or(authority_start, |at| at + 1);
    if !is_valid_host_prefix(bytes.get(host_start..first_colon)?) {
        return None;
    }
    let port_start = first_colon + 1;
    let mut end = port_start;
    let mut value = 0u32;
    while end - port_start < 5 {
        let Some(&digit) = bytes.get(end) else {
            break;
        };
        if !digit.is_ascii_digit() {
            break;
        }
        value = value * 10 + u32::from(digit - b'0');
        end += 1;
    }
    if end == port_start {
        return None;
    }
    if bytes[port_start] == b'0' || value > 65_535 {
        return None;
    }
    if !matches!(bytes.get(end), Some(b'&' | b';' | b',')) {
        return None;
    }
    starts_with_kv_key_eq(&bytes[end + 1..]).then_some(end)
}

/// The start of an authority-inline repr-escaped PostgreSQL `DETAIL:` marker
/// at `pos`, or `None`: the marker [`escaped_detail_prefix_end`] recognizes
/// (`(?:\\r)?\\n[ \t|+]*DETAIL:`), reached from a blank authority scan. Shared
/// by both userinfo scanners and the escaped `pg_detail_lines` segmenter so
/// the three recognize one gutter grammar. The `\r\n` leg is tested first, so
/// the `\n` half of a `\r\n` pair is never taken for a second marker start.
fn escaped_detail_start(bytes: &[u8], pos: usize, authority_start: usize) -> Option<usize> {
    let starts_marker = bytes[pos..].starts_with(b"\\r\\n")
        || (bytes[pos..].starts_with(b"\\n")
            && !(pos >= authority_start + 2 && &bytes[pos - 2..pos] == b"\\r"));
    (starts_marker && escaped_detail_prefix_end(bytes, pos).is_some()).then_some(pos)
}

/// Mask the password of `scheme://user:password@host` shapes: the scheme
/// run ending at a `://` (its first char a letter behind a word boundary —
/// a boundary the run's own `+`/`-`/`.` chars also create), the username
/// up to the first `:` or hard terminator or log delimiter (`@` is allowed so
/// email-shaped usernames such as `user@contoso.com:pass@host` mask cleanly),
/// and the password up to the **last** `@` within the authority component
/// (before a hard terminator or EOF, per RFC 3986 §3.2.1; empty usernames are
/// masked and empty passwords are left alone).
///
/// The two delimiter tiers are [`is_authority_hard_terminator`] (unconditional)
/// and [`is_authority_log_delimiter`] (before the first `:` only). The
/// username scan stops at either; the password scan stops only at a hard
/// terminator, so every RFC 3986 sub-delimiter and an unencoded `@` stay
/// inside a password and the lexical boundaries documented on the module
/// apply. The escaped-DETAIL boundary below and [`post_port_log_boundary`] are
/// the conditional ones: the former truncates the mask, while the latter emits
/// no edit at all for a bare ported origin followed by a glued `key=` log
/// field, so the field's `@` survives for the contact-email pass.
///
/// Escaped-DETAIL boundary: if an authority-inline repr-escaped PostgreSQL
/// `DETAIL:` marker (the exact prefix [`escaped_detail_prefix_end`] recognizes
/// for `pg_detail_lines`) appears before a hard terminator, the
/// earliest marker start becomes an unconditional fail-closed boundary and
/// `[colon + 1 .. detail_start]` masks to `***`, leaving the escaped `DETAIL:`
/// run intact for `pg_detail_lines` to drop without leaking either the
/// password or the DETAIL tail.
///
/// Strictly linear in the input: every `://` anchor carries `/` (which
/// terminates both the username and authority scans) and `:` (which
/// terminates both the backward scheme scan and the forward username scan),
/// both delimiter predicates are per-character tests,
/// [`post_port_log_boundary`] runs at most once per anchor at its first `:`
/// and its [`starts_with_kv_key_eq`] walk only consumes `[A-Za-z0-9_.-]`
/// (which cannot contain `:` or `/`, so walks from distinct `://` anchors are
/// disjoint), and
/// [`escaped_detail_prefix_end`] inspects each `[ \t|+]*` run at most once
/// (`\` is not in `[ \t|+]`, and a `\n` immediately preceded by `\r` inside
/// `[auth_start..]` was already tested from that `\r`). Walks at adjacent
/// anchors can re-read the intervening scheme run, but that overlap is only a
/// constant factor; the walks otherwise tile `text`. Each byte is therefore
/// visited a constant number of times even on adversarial inputs such as
/// `"a://u:" * K + "p" * M`, `"a://u:" + "@" * N`, `"a://u:\\n" + "|" * N`,
/// or `"url=https://x:8080&" + "k" * N + "@example.test"`.
pub(super) fn mask_uri_userinfo_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for anchor in memmem::find_iter(bytes, b"://") {
        if anchor < cursor || scheme_start(text, bytes, anchor).is_none() {
            continue;
        }
        // Username: up to the first `:` (the separator the mask needs), a
        // hard terminator, or a log delimiter; empty is a real shape and `@`
        // is permitted so email-shaped usernames
        // (`user@contoso.com:pass@host`) redact cleanly without crossing into
        // a path, query, fragment, or the next log field.
        let mut colon = None;
        let mut last_at_before_colon = None;
        for (idx, c) in text[anchor + 3..].char_indices() {
            if c == ':' {
                colon = Some(anchor + 3 + idx);
                break;
            }
            if c == '@' {
                last_at_before_colon = Some(anchor + 3 + idx);
            }
            if is_authority_hard_terminator(c) || is_authority_log_delimiter(c) {
                break;
            }
        }
        let Some(colon) = colon else {
            continue;
        };
        // Authority after `:`: scan forward once to the end of the authority
        // component (a hard terminator or EOF). Log delimiters stay password
        // content here, so every RFC 3986 sub-delimiter and an unencoded `@`
        // redact whole. Track both the last `@` (RFC 3986 §3.2.1) and the
        // earliest repr-escaped `DETAIL:` marker (sharing
        // `escaped_detail_prefix_end` with `drop_detail_escaped_edits`). An
        // authority-inline escaped `DETAIL:` marker stops the scan and fails
        // closed unconditionally at `detail_start`, masking
        // `[colon + 1 .. detail_start]` to `***` while leaving the marker
        // intact for `pg_detail_lines`. Require at least one char before the
        // edit end so empty passwords (`user:@host`, `user:\nDETAIL:...`) stay
        // untouched.
        let auth_start = colon + 1;
        let mut last_at = None;
        let mut detail_start = None;
        for (idx, c) in text[auth_start..].char_indices() {
            if is_authority_hard_terminator(c) {
                break;
            }
            let pos = auth_start + idx;
            if c == '\\'
                && let Some(start) = escaped_detail_start(bytes, pos, auth_start)
            {
                detail_start = Some(start);
                break;
            }
            if c == '@' {
                last_at = Some(pos);
            }
        }
        // A bare ported origin (`scheme://host:port&field=...`) ends at the
        // glued log field instead of masking through it, so the field's `@`
        // stays for the contact-email pass. `DETAIL:` keeps precedence, and the
        // predicate is evaluated once, at the first colon.
        if detail_start.is_none()
            && let Some(at) = last_at
            && post_port_log_boundary(bytes, anchor + 3, colon, last_at_before_colon)
                .is_some_and(|delimiter| delimiter < at)
        {
            continue;
        }
        let end = detail_start.or(last_at);
        let Some(end) = end.filter(|&end| end > auth_start) else {
            continue;
        };
        // The password only: the `:` and following `@` (or escaped DETAIL
        // boundary) stay verbatim.
        edits.push((auth_start, end));
        cursor = end + 1;
    }
    except_correlation_tokens(text, edits)
}

pub(super) fn mask_uri_userinfo(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_uri_userinfo_edits(text), "***")
}

/// True when `[start, end)` holds a userinfo byte that is not the `:`
/// separator: a non-empty username or password. A colon-only userinfo
/// (`https://:@host`) carries no credential bytes. Byte-safe on UTF-8: `:`
/// (0x3A) never appears inside a multi-byte sequence.
fn has_credential_byte(bytes: &[u8], start: usize, end: usize) -> bool {
    bytes[start..end].iter().any(|&b| b != b':')
}

/// The forward scan of one authority component, from just past `://` to the
/// first hard terminator, the first log delimiter before the first `:`, or an
/// escaped `DETAIL:` marker (or EOF). Shared by the full-userinfo and
/// passwordless-userinfo scanners so they cannot disagree about where an
/// authority ends or which marker truncates it. The plain password scanner
/// keeps its own username walk, and the fused
/// password + passwordless stage unions the plain and passwordless spans.
///
/// When [`post_port_log_boundary`] recognizes a bare ported origin followed by
/// a glued `key=` field, `last_at` moves back to the last `@` before the first
/// `:`, so the recorded userinfo ends at the absorbed username and the field's
/// `@` never anchors the widest modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AuthorityScan {
    authority_start: usize,
    first_colon: Option<usize>,
    last_at: Option<usize>,
    detail_start: Option<usize>,
}

fn scan_authority(text: &str, bytes: &[u8], authority_start: usize) -> AuthorityScan {
    let mut first_colon = None;
    let mut last_at = None;
    let mut last_at_before_first_colon = None;
    let mut detail_start = None;
    for (idx, c) in text[authority_start..].char_indices() {
        if is_authority_hard_terminator(c)
            || (first_colon.is_none() && is_authority_log_delimiter(c))
        {
            break;
        }
        let pos = authority_start + idx;
        if c == '\\'
            && let Some(start) = escaped_detail_start(bytes, pos, authority_start)
        {
            detail_start = Some(start);
            break;
        }
        match c {
            '@' => {
                last_at = Some(pos);
                if first_colon.is_none() {
                    last_at_before_first_colon = Some(pos);
                }
            }
            ':' if first_colon.is_none() => first_colon = Some(pos),
            _ => {}
        }
    }
    if detail_start.is_none()
        && let (Some(colon), Some(at)) = (first_colon, last_at)
        && post_port_log_boundary(bytes, authority_start, colon, last_at_before_first_colon)
            .is_some_and(|delimiter| delimiter < at)
    {
        last_at = last_at_before_first_colon;
    }
    AuthorityScan {
        authority_start,
        first_colon,
        last_at,
        detail_start,
    }
}

/// Mask the WHOLE userinfo of `scheme://userinfo@host` shapes to
/// `scheme://***@host` — `uri_userinfo`'s widest mode, covering the
/// passwordless `scheme://token@host` authority `uri_userinfo` leaves alone.
///
/// One authority scan per `://` anchor (sharing [`scheme_start`] and
/// [`escaped_detail_start`] with [`mask_uri_userinfo_edits`]) tracks the last
/// `@` (RFC 3986 §3.2.1: the userinfo ends at the last `@` before a hard
/// terminator or EOF), the first `:`, and the earliest authority-inline
/// escaped `DETAIL:` marker. A bare ported origin whose glued `key=` field is
/// recognized by [`post_port_log_boundary`] records no trailing `@` as
/// userinfo (`https://example.test:8080&email=...` stays untouched, while
/// `https://token@host:8080&email=...` masks only `token`). Without a marker
/// the edit covers
/// `[authority_start, last_at)` and fires only when that span holds a real
/// userinfo byte — not an empty (`https://@host`) or colon-only
/// (`https://:@host`) one — so a `host:port` authority with no `@` is never
/// mistaken for userinfo.
///
/// `detail_start` is NOT an independent match anchor: it exists to fail
/// closed, so it truncates the edit there only when a real candidate was
/// already seen — an `@` with a non-empty userinfo, or (with no `@`) a `:`
/// whose username or password has bytes. `https://u:p@ss\nDETAIL:`,
/// `postgres://user:secret\nDETAIL:` and `https://token@h\nDETAIL:` therefore
/// mask through the marker, while `https://example.com\nDETAIL:`,
/// `https://@host\nDETAIL:` and `https://:\nDETAIL:` stay untouched.
/// Truncating at the marker (not at `last_at`) is the fail-closed direction:
/// text after an `@` may be the tail of a password carrying an unencoded `@`,
/// so a marker never leaves less masked than the plain mask would.
///
/// Strictly linear in the input, by [`mask_uri_userinfo_edits`]'s argument:
/// every forward authority scan stops at the next hard terminator, the first
/// log delimiter before the first `:`, or EOF, and
/// [`escaped_detail_prefix_end`] inspects each gutter run at most once. The
/// credential-byte check re-reads only the matched userinfo span, adding one
/// bounded walk rather than a new complexity class.
pub(super) fn mask_uri_userinfo_full_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for anchor in memmem::find_iter(bytes, b"://") {
        if anchor < cursor || scheme_start(text, bytes, anchor).is_none() {
            continue;
        }
        let scan = scan_authority(text, bytes, anchor + 3);
        let (end, eligible) = match (scan.detail_start, scan.last_at) {
            (Some(detail), Some(at)) => (
                detail,
                at > scan.authority_start && has_credential_byte(bytes, scan.authority_start, at),
            ),
            (Some(detail), None) => (
                detail,
                scan.first_colon.is_some()
                    && has_credential_byte(bytes, scan.authority_start, detail),
            ),
            (None, Some(at)) => (
                at,
                at > scan.authority_start && has_credential_byte(bytes, scan.authority_start, at),
            ),
            (None, None) => continue,
        };
        if !eligible {
            continue;
        }
        edits.push((scan.authority_start, end));
        cursor = end;
    }
    except_correlation_tokens(text, edits)
}

pub(super) fn mask_uri_userinfo_full(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_uri_userinfo_full_edits(text), "***")
}

/// Mask the passwordless `scheme://token@host` authority to
/// `scheme://***@host`: the opt-in `uri_userinfo_passwordless` lane, which
/// closes the one hole `uri_userinfo` leaves: a bare token in the authority
/// carries no `:` for the password rule to anchor on.
///
/// One authority scan per `://` anchor (shared with the full mask through
/// [`scan_authority`]) fires iff the userinfo-ending `@` sits past the
/// authority start AND no `:` precedes it in the authority. That second
/// condition is what keeps every `user:password@host` shape out of this lane:
/// `scheme://user:pass@host`, `scheme://u:p@ss@host`,
/// `scheme://user@contoso.com:pass@host`, and `https://:@host` all carry a
/// colon before their userinfo-ending `@`, so the password
/// rule owns them and this one adds nothing. `https://@host` has no userinfo
/// byte at all. A bare ported origin with a glued `key=` field
/// ([`post_port_log_boundary`]) records the last `@` before that first colon,
/// so `https://token@host:8080&email=...` masks `token` instead of skipping
/// the lane on the field's later `@`. The mask runs to `detail_start` when an
/// escaped `DETAIL:` marker truncates the authority (the fail-closed
/// direction), otherwise to the `@` itself, so the `@` and host stay verbatim.
pub(super) fn mask_uri_userinfo_passwordless_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for anchor in memmem::find_iter(bytes, b"://") {
        if anchor < cursor || scheme_start(text, bytes, anchor).is_none() {
            continue;
        }
        let scan = scan_authority(text, bytes, anchor + 3);
        let Some(at) = scan.last_at else { continue };
        if at <= scan.authority_start || scan.first_colon.is_some_and(|colon| colon < at) {
            continue;
        }
        let end = scan.detail_start.unwrap_or(at);
        edits.push((scan.authority_start, end));
        cursor = end;
    }
    except_correlation_tokens(text, edits)
}

pub(super) fn mask_uri_userinfo_passwordless(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_uri_userinfo_passwordless_edits(text), "***")
}

/// The fused `uri_userinfo` + `uri_userinfo_passwordless` pass: both scanners
/// run over the input independently and their spans are unioned before the one
/// splice, so a selection naming both masks a password and a passwordless
/// token in one chain stage. The two scanners stay the byte-pinned standalone
/// contracts (the plain password scanner's username scan deliberately does not
/// share [`scan_authority`]), which is why this pass unions their spans rather
/// than deriving both from one scan.
pub(super) fn mask_uri_userinfo_with_passwordless(text: &str) -> Cow<'_, str> {
    let password = mask_uri_userinfo_edits(text);
    let token = mask_uri_userinfo_passwordless_edits(text);
    match (password.is_empty(), token.is_empty()) {
        (true, true) => Cow::Borrowed(text),
        (false, true) => splice_edits(text, &password, "***"),
        (true, false) => splice_edits(text, &token, "***"),
        (false, false) => {
            let merged = merge_overlapping_spans(&[&password, &token]);
            splice_edits(text, &merged, "***")
        }
    }
}
