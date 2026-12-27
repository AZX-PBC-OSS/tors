//! `scrub_pii` never panics on an arbitrary string, and its output is
//! EXACTLY the pipeline the contract describes — asserted as a
//! full-output differential, the strongest shape:
//!
//! * The oracle side of this harness transcribes the two quoted
//!   grammars plus both extensions past the source (the domestic
//!   matcher and the api-key families; char-space, per-position, the
//!   regex engine's own order of operations — try every start, greedy
//!   runs, backtracked split/final-digit — spelled nothing like the
//!   byte scanners the transform drives) with its own Nd table, then
//!   computes the expected output by running the transform's own
//!   pipeline order: the keys pass over the input, then the email pass
//!   over the keys result, then the phone grammar over the email pass's
//!   result, token breakers and all. Every pass reads the same salt —
//!   the binding's one unified default tag at `salt=None`, or the
//!   lane's explicit string. The transform's
//!   output must be byte-identical at every salt lane, for the
//!   default-rules pipeline and for each single-rule pipeline. This
//!   subsumes every accounting corner the earlier survivor-counting
//!   shape could not express: an email pass eating a phone-shaped
//!   local part whole (`440..1.0III0@…` consuming `…440..1`), an email
//!   token's verbatim domain carrying a phone shape the phone pass
//!   cannot scrub (glued to hex-alphabet letters), the digest-hex
//!   reconstruction corners (a token's hex tail is local-part material,
//!   so a token followed by `@`-shaped text can re-spell an eaten
//!   match), and the keys-rule corners (a key tail swallowing a
//!   phone-shaped digit run, a key token's digest hex feeding the email
//!   pass) — all of those are exact output, not counted absence.
//! * Convergence, structurally: the second pass over the differential
//!   output is a fixed point (a third pass is the identity), and
//!   phone-only and keys-only are strictly idempotent.
//! * The identity path never lies: a borrowed return is exactly the
//!   expected output being the input (no match existed on either side
//!   of the differential).
//!
//! The keys grammar here transcribes the scanner EXACTLY — the family
//! table in longest-prefix-first order with fall-through (a too-short
//! tail falls through to the shorter heads the left boundary permits),
//! the per-family tail alphabets (the shared key charset, the AWS
//! uppercase-only run, the Azure base64-plus-`=` run), the PEM span
//! (words-pinned BEGIN/END markers, the first verifying END wins) and
//! the JWT segment grammar behind their markers, the three-state
//! prefix-boundary rule (`Clean` / `Hyphen` / `Blocked`: a prefix glued
//! to a preceding word char is mid-token, a literal `'-'` admits only
//! the hyphen-permitted heads, before any family — the escape,
//! ANSI CSI and PEM BEGIN carves aside), and the mask selection (the
//! first holding grammar wins; an unselected span is spent whole and
//! preserved verbatim) — so a drift on either side fails as a
//! differential mismatch naming the input.
//!
//! The oracle's digests are spelled independently (sha2 + const-hex,
//! the same hand-synced-to-root pin discipline the normalize target's
//! oracle uses) so the token construction is a transcription too, not
//! a call into the code under test.
//!
//! The opt-in structured rules (`credit_card`, `us_ssn`, `iban`,
//! `ipv4`) get an ORACLE-FREE lane: their validators are the grammar
//! (no independent transcription would add signal), so the lane pins the
//! properties a checksum-validated redaction must hold — the report text
//! equals the scrub text, the pass is a fixed point after one run, and
//! every emitted span is a valid candidate of its own rule (re-validated
//! here through the public validators).

#![no_main]

use std::borrow::Cow;

use libfuzzer_sys::fuzz_target;
use tors::pii_impl::{
    KEY_FAMILY_MASK_ALL, KeyFamily, PiiRules, SpanKind, StructuredRule, StructuredRules,
    iban_mod97, ipv4, luhn, scrub_pii, scrub_pii_report, us_ssn,
};

/// Independent Nd table for the oracle side of this harness: an
/// own transcription of Unicode 16.0.0 Nd ranges, deliberately NOT
/// imported from `pii_impl::is_nd` (which it checks). If the two
/// tables ever disagree, the phone-match invariants below fail and
/// the harness — not the transform — names the drift.
const ORACLE_ND_RANGES: [(u32, u32); 71] = [
    (0x0030, 0x0039),
    (0x0660, 0x0669),
    (0x06F0, 0x06F9),
    (0x07C0, 0x07C9),
    (0x0966, 0x096F),
    (0x09E6, 0x09EF),
    (0x0A66, 0x0A6F),
    (0x0AE6, 0x0AEF),
    (0x0B66, 0x0B6F),
    (0x0BE6, 0x0BEF),
    (0x0C66, 0x0C6F),
    (0x0CE6, 0x0CEF),
    (0x0D66, 0x0D6F),
    (0x0DE6, 0x0DEF),
    (0x0E50, 0x0E59),
    (0x0ED0, 0x0ED9),
    (0x0F20, 0x0F29),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x17E0, 0x17E9),
    (0x1810, 0x1819),
    (0x1946, 0x194F),
    (0x19D0, 0x19D9),
    (0x1A80, 0x1A89),
    (0x1A90, 0x1A99),
    (0x1B50, 0x1B59),
    (0x1BB0, 0x1BB9),
    (0x1C40, 0x1C49),
    (0x1C50, 0x1C59),
    (0xA620, 0xA629),
    (0xA8D0, 0xA8D9),
    (0xA900, 0xA909),
    (0xA9D0, 0xA9D9),
    (0xA9F0, 0xA9F9),
    (0xAA50, 0xAA59),
    (0xABF0, 0xABF9),
    (0xFF10, 0xFF19),
    (0x0104A0, 0x0104A9),
    (0x010D30, 0x010D39),
    (0x010D40, 0x010D49),
    (0x011066, 0x01106F),
    (0x0110F0, 0x0110F9),
    (0x011136, 0x01113F),
    (0x0111D0, 0x0111D9),
    (0x0112F0, 0x0112F9),
    (0x011450, 0x011459),
    (0x0114D0, 0x0114D9),
    (0x011650, 0x011659),
    (0x0116C0, 0x0116C9),
    (0x0116D0, 0x0116E3),
    (0x011730, 0x011739),
    (0x0118E0, 0x0118E9),
    (0x011950, 0x011959),
    (0x011BF0, 0x011BF9),
    (0x011C50, 0x011C59),
    (0x011D50, 0x011D59),
    (0x011DA0, 0x011DA9),
    (0x011F50, 0x011F59),
    (0x016130, 0x016139),
    (0x016A60, 0x016A69),
    (0x016AC0, 0x016AC9),
    (0x016B50, 0x016B59),
    (0x016D70, 0x016D79),
    (0x01CCF0, 0x01CCF9),
    (0x01D7CE, 0x01D7FF),
    (0x01E140, 0x01E149),
    (0x01E2F0, 0x01E2F9),
    (0x01E4F0, 0x01E4F9),
    (0x01E5F1, 0x01E5FA),
    (0x01E950, 0x01E959),
    (0x01FBF0, 0x01FBF9),
];

#[inline]
fn oracle_is_nd(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    let cp = c as u32;
    ORACLE_ND_RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn is_local_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')
}

fn is_domain_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-')
}

fn is_phone_class_char(c: char) -> bool {
    oracle_is_nd(c) || matches!(c, '-' | '.' | ' ' | '(' | ')')
}

fn is_phone_sep_char(c: char) -> bool {
    matches!(c, '-' | '.' | ' ' | '(' | ')')
}

fn is_token_hex(c: char) -> bool {
    c.is_ascii_digit() || matches!(c, 'a'..='f')
}

/// A token span in char space: `~` + 12 digest hex, exactly as the
/// transform's byte-level `token_span_end_at` defines it (a prefix, a
/// `~`, twelve lowercase-hex digest chars). Returns the span END (char
/// index, exclusive).
fn token_span_end_at_chars(chars: &[char], tilde: usize) -> Option<usize> {
    if chars.get(tilde) != Some(&'~') {
        return None;
    }
    const TOKEN_HEX: usize = 12;
    let end = tilde + 1 + TOKEN_HEX;
    if end > chars.len() {
        return None;
    }
    if chars[tilde + 1..end].iter().all(|&c| is_token_hex(c)) {
        Some(end)
    } else {
        None
    }
}

/// The token span covering `off` (strictly inside), or `None` — the
/// char-space twin of the transform's `token_span_containing`: a run
/// starting inside a digest is digest tail, not a number's head.
fn token_span_containing_chars(chars: &[char], off: usize) -> Option<usize> {
    const TOKEN_HEX: usize = 12;
    let lo = off.saturating_sub(TOKEN_HEX);
    let hi = off.min(chars.len().saturating_sub(1));
    for tilde in lo..=hi {
        if chars.get(tilde) != Some(&'~') {
            continue;
        }
        if let Some(end) = token_span_end_at_chars(chars, tilde)
            && tilde <= off
            && off < end
        {
            return Some(end);
        }
    }
    None
}

/// Whether a token span ends exactly at `pos` — the char-space twin of
/// the transform's `token_ends_at`: the byte after a finished token is
/// a clean boundary.
fn token_ends_at_chars(chars: &[char], pos: usize) -> bool {
    const TOKEN_HEX: usize = 12;
    pos > TOKEN_HEX
        && chars.get(pos - 1 - TOKEN_HEX) == Some(&'~')
        && chars[pos - TOKEN_HEX..pos].iter().all(|&c| is_token_hex(c))
}

/// The canonical RFC 4122 / 9562 UUID opening at `start`, as the char
/// index one past it — the twin of the transform's
/// `canonical_uuid_end_at`: `8-4-4-4-12` groups of ASCII hex, hyphen
/// separated, bounded on both sides by a non-ASCII-alphanumeric char.
/// The boundary test is ASCII-only (`char::is_ascii_alphanumeric`),
/// matching the transform's byte check: `char::is_alphanumeric` is true
/// for `é`, so the shorter spelling would reject a UUID the transform
/// treats as bounded.
fn canonical_uuid_end_at_chars(chars: &[char], start: usize) -> Option<usize> {
    const GROUP_WIDTHS: [usize; 5] = [8, 4, 4, 4, 12];
    if start > 0 && chars[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let mut i = start;
    for (group, width) in GROUP_WIDTHS.iter().enumerate() {
        if group > 0 {
            if chars.get(i) != Some(&'-') {
                return None;
            }
            i += 1;
        }
        let seg = chars.get(i..i + width)?;
        if !seg.iter().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        i += width;
    }
    if chars.get(i).is_some_and(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(i)
}

/// The end of a canonical UUID covering `off` whose own start is at or
/// after `min_start` — the twin of the transform's
/// `canonical_uuid_containing` (only the 36-char window that could hold
/// such a start is tried).
fn canonical_uuid_containing_chars(chars: &[char], off: usize, min_start: usize) -> Option<usize> {
    const UUID_LEN: usize = 36;
    let lo = off.saturating_sub(UUID_LEN - 1).max(min_start);
    let hi = off.min(chars.len().saturating_sub(1));
    for start in lo..=hi {
        if let Some(end) = canonical_uuid_end_at_chars(chars, start)
            && start <= off
            && off < end
        {
            return Some(end);
        }
    }
    None
}

/// Whether `s` starts with `prefix` at char index `at` — the char-space
/// prefix compare the key family table drives.
fn starts_with_at(chars: &[char], at: usize, prefix: &str) -> bool {
    prefix
        .chars()
        .enumerate()
        .all(|(k, pc)| chars.get(at + k) == Some(&pc))
}

/// The key-tail charset every family shares (and the JWT segments'
/// base64url): `[A-Za-z0-9_-]`, char-space twin of the scanner's byte
/// class.
fn is_key_tail_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

/// Whether `i` opens the PEM BEGIN head — the one position no non-PEM
/// tail may consume through (`PEM_BEGIN_HEAD`): swallowing the head
/// leaves the block unanchored and its body verbatim.
fn pem_begin_head_at(chars: &[char], i: usize) -> bool {
    starts_with_at(chars, i, "-----BEGIN ")
}

/// A maximal run of `keep` chars at `at`, cut at a PEM BEGIN head.
fn tail_run_until(chars: &[char], at: usize, keep: impl Fn(char) -> bool) -> usize {
    let mut end = at;
    while end < chars.len() && keep(chars[end]) {
        if chars[end] == '-' && pem_begin_head_at(chars, end) {
            break;
        }
        end += 1;
    }
    end
}

/// The run of backslashes ending just before `at` (never crossing the
/// string start) — the char-space twin of the scanner's
/// `backslash_run_before`, the odd-backslash discipline's counter.
fn backslash_run_before_at(chars: &[char], at: usize) -> usize {
    let mut run = 0usize;
    while run < at && chars[at - 1 - run] == '\\' {
        run += 1;
    }
    run
}

/// Whether the key-charset char at `i - 1` ends a complete escape
/// sequence, the char-space twin of the scanner's `escape_ends_before`:
/// the same grammar, one spelling per arm — `%XX` (`%` + two hex
/// digits), `\uXXXX` (`\` `u` + four hex digits, no odd-backslash
/// recount: the documented released over-trigger on an escaped
/// backslash directly before the spelling), `\UHHHHHHHH` (`\` `U` +
/// eight hex digits, the same position-pinned discipline), `\xHH`
/// (`\` `x` + two hex digits, the backslash run before the `x` ODD),
/// `\NNN` (`\` + 1-3 octal digits, maximal munch, the run ending exactly
/// here and the backslash run before it ODD), and `\X` (any byte after
/// an ODD backslash run). Escaped text is a CLEAN boundary, the escape's
/// tail byte being formatting material, not a word; a partial escape is
/// not a boundary, and an escaped backslash is a literal keeping its
/// neighbor mid-token.
fn escape_ends_before_at(chars: &[char], i: usize) -> bool {
    if i >= 3
        && chars[i - 3] == '%'
        && chars[i - 2].is_ascii_hexdigit()
        && chars[i - 1].is_ascii_hexdigit()
    {
        return true;
    }
    if i >= 6
        && chars[i - 6] == '\\'
        && chars[i - 5] == 'u'
        && chars[i - 4].is_ascii_hexdigit()
        && chars[i - 3].is_ascii_hexdigit()
        && chars[i - 2].is_ascii_hexdigit()
        && chars[i - 1].is_ascii_hexdigit()
    {
        return true;
    }
    if i >= 10
        && chars[i - 10] == '\\'
        && chars[i - 9] == 'U'
        && chars[i - 8..i].iter().all(|&c| c.is_ascii_hexdigit())
    {
        return true;
    }
    if i >= 4
        && chars[i - 4] == '\\'
        && chars[i - 3] == 'x'
        && chars[i - 2].is_ascii_hexdigit()
        && chars[i - 1].is_ascii_hexdigit()
        && backslash_run_before_at(chars, i - 3) % 2 == 1
    {
        return true;
    }
    let mut digits = 0usize;
    while digits < i && digits <= 3 && matches!(chars[i - 1 - digits], '0'..='7') {
        digits += 1;
    }
    if (1..=3).contains(&digits)
        && digits < i
        && chars[i - 1 - digits] == '\\'
        && backslash_run_before_at(chars, i - digits) % 2 == 1
    {
        return true;
    }
    backslash_run_before_at(chars, i - 1) % 2 == 1
}

/// Whether the key-charset char at `i - 1` ends an ANSI CSI escape
/// sequence (`ESC [ params final`) — the raw-ESC arm of the escape
/// grammar, the char-space twin of the scanner's `ansi_csi_ends_before`:
/// the final byte `U+0040..=U+007E`, the walk back over the
/// parameter/intermediate class (`U+0020..=U+003F`), and the `ESC [`
/// head directly before the walked run (a `[` in prose without the ESC
/// byte never carves).
fn ansi_csi_ends_before_at(chars: &[char], i: usize) -> bool {
    if !('\u{40}'..='\u{7e}').contains(&chars[i - 1]) {
        return false;
    }
    let mut j = i - 1;
    while j > 0 && ('\u{20}'..='\u{3f}').contains(&chars[j - 1]) {
        j -= 1;
    }
    j >= 2 && chars[j - 1] == '[' && chars[j - 2] == '\u{1b}'
}

/// The family indices into `KeyFamily::ALL` — the spec's name order
/// (`openai`, `anthropic`, `google`, `fireworks`, `modal`, `github`,
/// `minted`, `jwt`, `aws`, `xai`, `gcp_oauth`, `pem`, `azure`,
/// `gitlab`, then the appended `airtable`, `sendgrid`,
/// `webhook_secret`, `huggingface`, `groq`, `npm`, `pypi`, `slack`,
/// `stripe`), the same hand-synced pin discipline as the Nd table
/// above; bit `i` of the selection mask is family `ALL[i]`
/// (`KEY_FAMILY_MASK_ALL` is all twenty-three).
const FAM_OPENAI: usize = 0;
const FAM_ANTHROPIC: usize = 1;
const FAM_GOOGLE: usize = 2;
const FAM_FIREWORKS: usize = 3;
const FAM_MODAL: usize = 4;
const FAM_GITHUB: usize = 5;
const FAM_MINTED: usize = 6;
const FAM_JWT: usize = 7;
const FAM_AWS: usize = 8;
const FAM_XAI: usize = 9;
const FAM_GCP_OAUTH: usize = 10;
const FAM_PEM: usize = 11;
const FAM_AZURE: usize = 12;
const FAM_GITLAB: usize = 13;
const FAM_AIRTABLE: usize = 14;
const FAM_SENDGRID: usize = 15;
const FAM_WEBHOOK_SECRET: usize = 16;
const FAM_HUGGINGFACE: usize = 17;
const FAM_GROQ: usize = 18;
const FAM_NPM: usize = 19;
const FAM_PYPI: usize = 20;
const FAM_SLACK: usize = 21;
const FAM_STRIPE: usize = 22;

/// The per-family tail alphabet: most families share the key charset,
/// AWS access-key IDs are uppercase-plus-digits only, Azure storage
/// secrets and the Standard Webhooks `whsec_`/`whsk_` tails run the
/// base64-plus-`=` alphabet (`whsec_` adds the `_`/`-` characters
/// Stripe's non-base64 secrets carry), and the plain alphanumeric
/// vendor tails exclude the separator so identifier-shaped prose never
/// matches. The span families (JWT, PEM) carry no tail run and never
/// appear in this table — a new tail-run family is one row below plus
/// one arm in `tail_run_end`, nothing else moves.
#[derive(Clone, Copy)]
enum TailClass {
    Key,
    Aws,
    Azure,
    Alnum,
    Hex,
    Whsec,
}

/// The AWS tail alphabet `[0-9A-Z]`: lowercase ends the run (an `AKIA`
/// head glued to lowercase tail material is a shorter, non-matching
/// head — the scanner's own maximal-run spelling).
fn is_aws_tail_char(c: char) -> bool {
    c.is_ascii_digit() || c.is_ascii_uppercase()
}

/// The Azure tail alphabet `[A-Za-z0-9+/=]`: the connection-string
/// secret alphabet, padding and trailing `=` consumed into the run.
fn is_azure_tail_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')
}

/// The maximal tail run for one alphabet class from `at` — the
/// char-space twin of the scanner's byte run.
fn tail_run_end(chars: &[char], at: usize, class: TailClass) -> usize {
    tail_run_until(chars, at, |c| match class {
        TailClass::Key => is_key_tail_char(c),
        TailClass::Aws => is_aws_tail_char(c),
        TailClass::Azure => is_azure_tail_char(c),
        TailClass::Whsec => is_azure_tail_char(c) || matches!(c, '_' | '-'),
        TailClass::Alnum => c.is_ascii_alphanumeric(),
        TailClass::Hex => c.is_ascii_hexdigit(),
    })
}

/// Whether `tail` is exactly a canonical `8-4-4-4-12` ASCII-hex UUID,
/// case-insensitive: the twin of `pii_impl::is_canonical_uuid`.
fn is_canonical_uuid_tail(tail: &[char]) -> bool {
    tail.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| tail[i] == '-')
        && tail
            .iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

/// The urlsafe guard on a maximal key-charset tail, the twin of
/// `pii_impl::is_urlsafe_token_tail`: not all hex, not a canonical UUID, a
/// segment carrying both a lowercase and a segment-internal uppercase
/// letter, and either a digit or an adjacent uppercase pair. Linear; the UUID
/// shape check is fixed-width.
fn is_urlsafe_token_tail(tail: &[char]) -> bool {
    let mut all_hex = true;
    let mut has_digit = false;
    let mut has_upper_pair = false;
    let mut prev_upper = false;
    let mut seg_lower = false;
    let mut seg_inner_upper = false;
    let mut seg_first = true;
    let mut mixed_segment = false;
    for &c in tail {
        if matches!(c, '-' | '_') {
            mixed_segment = mixed_segment || (seg_lower && seg_inner_upper);
            seg_lower = false;
            seg_inner_upper = false;
            seg_first = true;
            prev_upper = false;
            all_hex = false;
            continue;
        }
        all_hex = all_hex && c.is_ascii_hexdigit();
        has_digit = has_digit || c.is_ascii_digit();
        let upper = c.is_ascii_uppercase();
        has_upper_pair = has_upper_pair || (prev_upper && upper);
        prev_upper = upper;
        if c.is_ascii_lowercase() {
            seg_lower = true;
        } else if upper && !seg_first {
            seg_inner_upper = true;
        }
        seg_first = false;
    }
    mixed_segment = mixed_segment || (seg_lower && seg_inner_upper);
    !all_hex && !is_canonical_uuid_tail(tail) && mixed_segment && (has_digit || has_upper_pair)
}

/// Whether a row's maximal tail is the shape: at least `min_tail` chars,
/// plus the urlsafe guard for the two minted gateway heads (`w-` is
/// unconditional from 43 up, the legacy band; `wa-` is guarded at every
/// width).
fn tail_accepted(prefix: &str, tail: &[char], min_tail: usize) -> bool {
    if tail.len() < min_tail {
        return false;
    }
    match prefix {
        "w-" if tail.len() >= 43 => true,
        "w-" | "wa-" => is_urlsafe_token_tail(tail),
        _ => true,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftBoundary {
    Clean,
    Hyphen,
    Blocked,
}

fn left_boundary_at(chars: &[char], i: usize) -> LeftBoundary {
    if i == 0
        || !is_key_tail_char(chars[i - 1])
        || escape_ends_before_at(chars, i)
        || ansi_csi_ends_before_at(chars, i)
        || pem_begin_head_at(chars, i)
    {
        LeftBoundary::Clean
    } else if chars[i - 1] == '-' {
        LeftBoundary::Hyphen
    } else {
        LeftBoundary::Blocked
    }
}

/// The family table, the scanner's own order: (literal prefix, minimum
/// tail length, family index, tail alphabet, hyphen-permitted),
/// LONGEST-PREFIX-FIRST with fall-through on a too-short tail — skipping
/// the heads a `Hyphen` boundary does not admit. An independent
/// transcription of `pii_impl::KEY_GRAMMARS` (the `KEY_FAMILIES` name is
/// the Python binding's family-name tuple, a different thing) — the same
/// hand-synced pin discipline as the Nd table above. Rows whose prefixes
/// share no head byte can never tie at one position, so the order among
/// them is immaterial; only the `sk-` prefix chain
/// (`sk-svcacct-`/`sk-proj-`/`sk-ant-` over bare `sk-`) exercises the
/// fall-through, and the `gl…` rows are one provider's documented
/// token-prefix enumeration (no row a prefix of another).
const KEY_FAMILIES: &[(&str, usize, usize, TailClass, bool)] = &[
    ("_gitlab_session=", 40, FAM_GITLAB, TailClass::Azure, true),
    ("github_pat_", 22, FAM_GITHUB, TailClass::Key, true),
    ("sk-svcacct-", 20, FAM_OPENAI, TailClass::Key, true),
    ("AccountKey=", 40, FAM_AZURE, TailClass::Azure, true),
    ("sk-proj-", 20, FAM_OPENAI, TailClass::Key, true),
    ("sk-ant-", 20, FAM_ANTHROPIC, TailClass::Key, true),
    ("azxdev_", 20, FAM_MINTED, TailClass::Key, true),
    ("glpat-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glagent-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glsoat-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glrtr-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glcbt-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glptt-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glimt-", 20, FAM_GITLAB, TailClass::Key, true),
    ("gloas-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glft-", 20, FAM_GITLAB, TailClass::Key, true),
    ("gldt-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glrt-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glwt-", 20, FAM_GITLAB, TailClass::Key, true),
    ("glffct-", 20, FAM_GITLAB, TailClass::Key, true),
    ("ya29.", 20, FAM_GCP_OAUTH, TailClass::Key, true),
    ("ghp_", 36, FAM_GITHUB, TailClass::Key, true),
    ("gho_", 36, FAM_GITHUB, TailClass::Key, true),
    ("ghu_", 36, FAM_GITHUB, TailClass::Key, true),
    ("ghs_", 36, FAM_GITHUB, TailClass::Key, true),
    ("ghr_", 36, FAM_GITHUB, TailClass::Key, true),
    ("AIza", 35, FAM_GOOGLE, TailClass::Key, true),
    ("AKIA", 16, FAM_AWS, TailClass::Aws, true),
    ("ASIA", 16, FAM_AWS, TailClass::Aws, true),
    ("A3T", 17, FAM_AWS, TailClass::Aws, true),
    ("AGPA", 16, FAM_AWS, TailClass::Aws, true),
    ("AIDA", 16, FAM_AWS, TailClass::Aws, true),
    ("AIPA", 16, FAM_AWS, TailClass::Aws, true),
    ("ANPA", 16, FAM_AWS, TailClass::Aws, true),
    ("ANVA", 16, FAM_AWS, TailClass::Aws, true),
    ("AROA", 16, FAM_AWS, TailClass::Aws, true),
    ("xai-", 20, FAM_XAI, TailClass::Key, false),
    ("fw-", 20, FAM_FIREWORKS, TailClass::Key, false),
    ("fw_", 20, FAM_FIREWORKS, TailClass::Key, true),
    ("whsec_", 24, FAM_WEBHOOK_SECRET, TailClass::Whsec, true),
    ("whsk_", 24, FAM_WEBHOOK_SECRET, TailClass::Azure, true),
    ("ak-", 20, FAM_MODAL, TailClass::Key, false),
    ("wk-", 20, FAM_MODAL, TailClass::Key, false),
    ("wd-", 43, FAM_MINTED, TailClass::Key, false),
    ("w-", 32, FAM_MINTED, TailClass::Key, false),
    ("wa-", 32, FAM_MINTED, TailClass::Key, false),
    ("cn-", 20, FAM_MINTED, TailClass::Key, false),
    ("sk_live_", 24, FAM_STRIPE, TailClass::Alnum, true),
    ("sk_test_", 24, FAM_STRIPE, TailClass::Alnum, true),
    ("sk-", 20, FAM_OPENAI, TailClass::Key, false),
    ("pypi-AgE", 50, FAM_PYPI, TailClass::Key, true),
    ("pk_live_", 24, FAM_STRIPE, TailClass::Alnum, true),
    ("pk_test_", 24, FAM_STRIPE, TailClass::Alnum, true),
    ("rk_live_", 24, FAM_STRIPE, TailClass::Alnum, true),
    ("rk_test_", 24, FAM_STRIPE, TailClass::Alnum, true),
    ("npm_", 36, FAM_NPM, TailClass::Alnum, true),
    ("hf_", 20, FAM_HUGGINGFACE, TailClass::Alnum, true),
    ("gsk_", 20, FAM_GROQ, TailClass::Alnum, true),
];

#[derive(Clone, Copy)]
struct SplitRow {
    head: &'static str,
    width: usize,
    delim: char,
    min_second: usize,
    first_class: TailClass,
    second_class: TailClass,
    fam: usize,
    allows_hyphen_left: bool,
}

/// The SEGMENTED rows, checked before the run table at every position.
/// The Cennan PAT (`cn-` + 12 + `.` + 43+) precedes the legacy `cn-` 20+
/// run in the scanner's own order; the Airtable ID and the SendGrid key
/// are the other two.
const KEY_SPLITS: &[SplitRow] = &[
    SplitRow {
        head: "cn-",
        width: 12,
        delim: '.',
        min_second: 43,
        first_class: TailClass::Key,
        second_class: TailClass::Key,
        fam: FAM_MINTED,
        allows_hyphen_left: false,
    },
    SplitRow {
        head: "pat",
        width: 14,
        delim: '.',
        min_second: 64,
        first_class: TailClass::Alnum,
        second_class: TailClass::Hex,
        fam: FAM_AIRTABLE,
        allows_hyphen_left: true,
    },
    SplitRow {
        head: "SG.",
        width: 22,
        delim: '.',
        min_second: 43,
        first_class: TailClass::Key,
        second_class: TailClass::Key,
        fam: FAM_SENDGRID,
        allows_hyphen_left: true,
    },
];

/// The segmented rows at one position: the exact-width first run, one
/// delimiter byte, then the second run's minimum.
fn split_end(chars: &[char], start: usize, row: &SplitRow) -> Option<usize> {
    if !starts_with_at(chars, start, row.head) {
        return None;
    }
    let at = start + row.head.chars().count();
    let first_end = tail_run_end(chars, at, row.first_class);
    if first_end - at != row.width || chars.get(first_end) != Some(&row.delim) {
        return None;
    }
    let second_end = tail_run_end(chars, first_end + 1, row.second_class);
    (second_end - (first_end + 1) >= row.min_second).then_some(second_end)
}

/// The Slack family at one position, char-space: case-insensitive
/// `xox[abprso]-`, one-or-more (digit-run + `-`) sections, then a
/// maximal alphanumeric final run (a digit run not followed by a dash
/// opens that final run).
fn slack_match_at_chars(chars: &[char], start: usize) -> Option<usize> {
    if start + 5 > chars.len() || chars[start + 4] != '-' {
        return None;
    }
    let head: String = chars[start..start + 4]
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if head.chars().count() != 4
        || !head.starts_with("xox")
        || !matches!(&head[3..], "a" | "b" | "p" | "r" | "s" | "o" | "\u{017f}")
    {
        return None;
    }
    let mut i = start + 5;
    let mut sections = 0usize;
    loop {
        let digit_start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        if i == digit_start {
            break;
        }
        if i >= chars.len() || chars[i] != '-' {
            i = digit_start;
            break;
        }
        i += 1;
        sections += 1;
    }
    if sections == 0 {
        return None;
    }
    let final_start = i;
    while i < chars.len() && chars[i].is_ascii_alphanumeric() {
        i += 1;
    }
    (i > final_start).then_some(i)
}

/// The JWT family at one position, char-space: the `Bearer eyJ` marker,
/// then three maximal `[A-Za-z0-9_-]+` segments single-dot separated
/// (the marker consumed the first segment's `eyJ` head, so at least one
/// more charset char is required before the first dot). The match END,
/// or None.
fn jwt_match_at_chars(chars: &[char], start: usize) -> Option<usize> {
    const SCHEME: &str = "bearer";
    const HEADER: &str = "eyJ";
    if start + SCHEME.len() > chars.len() {
        return None;
    }
    if !SCHEME
        .chars()
        .enumerate()
        .all(|(k, sc)| chars[start + k].to_ascii_lowercase() == sc)
    {
        return None;
    }
    let mut i = start + SCHEME.len();
    while i < chars.len() && matches!(chars[i], ' ' | '\t' | '\r' | '\n') {
        i += 1;
    }
    if i == start + SCHEME.len() || !starts_with_at(chars, i, HEADER) {
        return None;
    }
    i += HEADER.len();
    for seg in 0..3 {
        let run_start = i;
        i = tail_run_until(chars, i, is_key_tail_char);
        if i == run_start {
            return None; // an empty segment: the grammar's `+` is one-or-more
        }
        if seg < 2 {
            if i >= chars.len() || chars[i] != '.' {
                return None; // the single dot into the next segment
            }
            i += 1;
        }
    }
    Some(i)
}

/// Parse a PEM label's words at `i`: `word( SP word)*` closed by
/// ` PRIVATE KEY BLOCK-----` (the PGP label's own) or
/// ` PRIVATE KEY-----`, the greedy terminator-first transcription — at
/// each word end the closes are tried (BLOCK first) before the single
/// space into the next word, so `RSA PRIVATE KEY-----` closes with
/// words `RSA`; the zero-word PKCS#8 `PRIVATE KEY-----` close and
/// double-spaced labels are handled separately (accepted and refused,
/// respectively). Returns the words' span (for
/// the BEGIN/END equality check) and the index past the closing dashes.
fn pem_label_at(chars: &[char], mut i: usize) -> Option<((usize, usize), usize)> {
    const CLOSE: &str = " PRIVATE KEY-----";
    const BLOCK_CLOSE: &str = " PRIVATE KEY BLOCK-----";
    // RFC 7468 section 4's PKCS#8 label carries ZERO algorithm words, so
    // the close's head has no separating space.
    if starts_with_at(chars, i, "PRIVATE KEY-----") {
        return Some(((i, i), i + "PRIVATE KEY-----".len()));
    }
    // The PGP-shaped `PRIVATE KEY BLOCK` close still needs a word.
    let wstart = i;
    loop {
        let mut j = i;
        while j < chars.len() && chars[j].is_ascii_alphanumeric() {
            j += 1;
        }
        if j == i {
            return None; // an empty word: a leading or double space
        }
        if starts_with_at(chars, j, BLOCK_CLOSE) {
            return Some(((wstart, j), j + BLOCK_CLOSE.chars().count()));
        }
        if starts_with_at(chars, j, CLOSE) {
            return Some(((wstart, j), j + CLOSE.chars().count()));
        }
        if j < chars.len() && chars[j] == ' ' {
            i = j + 1; // exactly one single space into the next word
            continue;
        }
        return None;
    }
}

/// The PEM family at one position, char-space: `-----BEGIN `, the words
/// grammar, any body chars including newlines, then the FIRST
/// `-----END ` whose words parse AND equal the BEGIN words (an earlier
/// END naming other words is skipped, not fatal; an END whose words
/// fail to parse is skipped the same way — mismatch or absence alike
/// is a non-match). The match END, or None.
///
/// Adversarial-time note: entry is gated on the literal `-----BEGIN `
/// (prose pays one prefix compare per position, nothing more), and the
/// END search is a single monotonic forward pass — each `-----END `
/// candidate is visited once, stepping one char so overlapping markers
/// stay exact. There is deliberately NO body-length cap: "any chars" is
/// transcribed literally, so `B` BEGINs with no verifying END cost
/// `O(B·n)`; at fuzz scale that is noise, the same class as the
/// oracle's existing maximal-tail rescans. A cap would be a semantic
/// choice the differential must catch, not one smuggled into the oracle.
fn pem_match_at_chars(chars: &[char], start: usize) -> Option<usize> {
    const OPEN: &str = "-----BEGIN ";
    const MARKER: &str = "-----END ";
    if !starts_with_at(chars, start, OPEN) {
        return None;
    }
    let ((wstart, wend), mut k) = pem_label_at(chars, start + OPEN.chars().count())?;
    while k + MARKER.chars().count() <= chars.len() {
        if starts_with_at(chars, k, MARKER)
            && let Some(((wstart2, wend2), end)) = pem_label_at(chars, k + MARKER.chars().count())
            && chars[wstart2..wend2] == chars[wstart..wend]
        {
            return Some(end);
        }
        k += 1;
    }
    None
}

/// One key-span hit: char-space `(start, end)`, the token-prefix length
/// (`plen` — 3 for PEM, whose token prefix is the literal `PEM`, not
/// input material), the family index into `KeyFamily::ALL`, and whether
/// the lane's mask selects it. Unselected hits are spent whole and
/// preserved verbatim downstream: never redacted, never re-entered.
struct KeyHit {
    start: usize,
    end: usize,
    plen: usize,
    fam: usize,
    selected: bool,
}

/// The key match set at one lane mask: every position whose grammar
/// HOLDS, in the scanner's leftmost walk. Transcribes the scanner
/// exactly — the three-state prefix-boundary rule first (`Blocked` is
/// mid-token for every family; a literal `'-'` is `Hyphen`, which only
/// the hyphen-permitted heads admit; a PEM BEGIN head is the carved-out
/// clean boundary, the twin of `pem_begin_head_at`), then the segmented
/// rows, then the family table longest-first with fall-through to the
/// heads the boundary permits, then
/// the Slack and span families (no marker head prefixes a table head or
/// vice versa, so trying them after it IS longest-first). The FIRST
/// holding grammar wins its span even when its family is unselected —
/// there is no fall-through past a hold on mask grounds; the mask only
/// decides redact versus spent-whole-verbatim, recorded per hit. The
/// tail run is maximal but CUT at a PEM head (`tail_run_until`); a
/// non-matching position advances one char.
fn key_matches_of(s: &str, mask: u32) -> Vec<KeyHit> {
    let chars: Vec<char> = s.chars().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let boundary = left_boundary_at(&chars, i);
        if boundary == LeftBoundary::Blocked {
            i += 1;
            continue;
        }
        let mut hit = None;
        for row in KEY_SPLITS {
            if boundary == LeftBoundary::Hyphen && !row.allows_hyphen_left {
                continue;
            }
            if let Some(end) = split_end(&chars, i, row) {
                hit = Some((end, row.head.chars().count(), row.fam));
                break;
            }
        }
        if hit.is_none() {
            for &(prefix, min_tail, fam, class, allows_hyphen_left) in KEY_FAMILIES {
                if boundary == LeftBoundary::Hyphen && !allows_hyphen_left {
                    continue;
                }
                if !starts_with_at(&chars, i, prefix) {
                    continue;
                }
                let tail_start = i + prefix.chars().count();
                let tail_end = tail_run_end(&chars, tail_start, class);
                if tail_accepted(prefix, &chars[tail_start..tail_end], min_tail) {
                    hit = Some((tail_end, prefix.chars().count(), fam));
                    break;
                }
                // A too-short tail falls through to the shorter heads
                // this boundary permits.
            }
        }
        if hit.is_none() {
            hit = slack_match_at_chars(&chars, i).map(|end| (end, "xoxb".len(), FAM_SLACK));
        }
        if hit.is_none() && boundary == LeftBoundary::Clean {
            hit = pem_match_at_chars(&chars, i).map(|end| (end, "PEM".len(), FAM_PEM));
        }
        if hit.is_none() && boundary == LeftBoundary::Clean {
            hit = jwt_match_at_chars(&chars, i).map(|end| (end, "Bearer".len(), FAM_JWT));
        }
        match hit {
            Some((end, plen, fam)) => {
                found.push(KeyHit {
                    start: i,
                    end,
                    plen,
                    fam,
                    selected: mask & (1u32 << fam) != 0,
                });
                i = end;
            }
            None => i += 1,
        }
    }
    found
}

/// The email grammar at one start position: the maximal local run, a
/// literal `@`, then the domain's greedy split (longest middle first,
/// the largest dot with a two-plus-letter tail inside the maximal
/// domain run). Returns the match END (char index) on success.
fn email_match_at(chars: &[char], start: usize) -> Option<usize> {
    let mut i = start;
    while i < chars.len() && is_local_char(chars[i]) {
        i += 1;
    }
    if i == start || i >= chars.len() || chars[i] != '@' {
        return None;
    }
    let run_start = i + 1;
    let mut run_end = run_start;
    while run_end < chars.len() && is_domain_char(chars[run_end]) {
        run_end += 1;
    }
    let run = &chars[run_start..run_end];
    for len in (1..run.len()).rev() {
        if run[len] == '.' {
            let mut j = len + 1;
            while j < run.len() && run[j].is_ascii_alphabetic() {
                j += 1;
            }
            if j - len > 2 {
                return Some(run_start + j);
            }
        }
    }
    None
}

/// The INTERNATIONAL phone grammar at one start position: a literal `+`,
/// an Nd digit, then the greedy class run backtracked to its last Nd
/// digit at char index 6 or beyond (the middle holds at least six
/// chars). Returns the match END (char index) on success.
fn intl_match_at(chars: &[char], start: usize) -> Option<usize> {
    if chars[start] != '+' || start + 1 >= chars.len() || !oracle_is_nd(chars[start + 1]) {
        return None;
    }
    let mut run_end = start + 2;
    while run_end < chars.len() && is_phone_class_char(chars[run_end]) {
        run_end += 1;
    }
    // The final digit sits at the largest index in [start + 8, run_end)
    // holding an Nd char (index start+8 makes the middle exactly six).
    ((start + 8)..run_end)
        .rev()
        .find(|&idx| oracle_is_nd(chars[idx]))
        .map(|idx| idx + 1)
}

/// Parse a two-ASCII-digit slice, char space (the twin of the
/// transform's `parse_two_ascii_digits`).
fn parse_two_ascii_digits_chars(s: &[char]) -> Option<u8> {
    if s.len() == 2 && s[0].is_ascii_digit() && s[1].is_ascii_digit() {
        Some((s[0] as u8 - b'0') * 10 + (s[1] as u8 - b'0'))
    } else {
        None
    }
}

/// Whether `s` spells an ISO/log calendar date + hour prefix
/// (`YYYY-MM-DD HH` or `YYYY.MM.DD HH`, one or more spaces before the
/// two-digit hour) — the twin of the transform's `is_iso_date_hour`.
fn is_iso_date_hour_chars(s: &[char]) -> bool {
    if s.len() < 13 || !s[0..4].iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let sep = s[4];
    if sep != '-' && sep != '.' {
        return false;
    }
    let Some(month) = parse_two_ascii_digits_chars(&s[5..7]) else {
        return false;
    };
    if s[7] != sep || !(1..=12).contains(&month) {
        return false;
    }
    let Some(day) = parse_two_ascii_digits_chars(&s[8..10]) else {
        return false;
    };
    if !(1..=31).contains(&day) {
        return false;
    }
    let hour_start = s.len() - 2;
    if hour_start <= 10 || !s[10..hour_start].iter().all(|&c| c == ' ') {
        return false;
    }
    parse_two_ascii_digits_chars(&s[hour_start..]).is_some_and(|hour| hour <= 23)
}

/// Whether `s` is a dotted-quad IPv4 address or netmask — the twin of
/// the transform's `ipv4` test in `is_non_phone_domestic_shape` (four
/// octets of one to three ASCII digits, each `<= 255`).
fn is_ipv4_dotted_quad_chars(s: &[char]) -> bool {
    let parts: Vec<&[char]> = s.split(|&c| c == '.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            (1..=3).contains(&p.len())
                && p.iter().all(|c| c.is_ascii_digit())
                && p.iter()
                    .fold(0u32, |v, &c| v * 10 + u32::from(c as u8 - b'0'))
                    <= 255
        })
}

/// Whether `s` is an ASCII TCP/UDP port number (`0..=65535`, 1..=5
/// digits) — the twin of the transform's `is_ascii_port`.
fn is_ascii_port_chars(s: &[char]) -> bool {
    (1..=5).contains(&s.len())
        && s.iter().all(|c| c.is_ascii_digit())
        && s.iter()
            .fold(0u32, |v, &c| v * 10 + u32::from(c as u8 - b'0'))
            <= 65_535
}

/// Whether a domestic candidate is a non-phone technical shape — the
/// twin of the transform's `is_non_phone_domestic_shape`: an ISO/log
/// date + hour prefix (optionally behind a single `1 ` line/count
/// prefix), a dotted-quad IPv4 address or netmask, or a dotted quad
/// followed by space(s) and a port. The exclusion is what keeps the
/// oracle from tokenizing a timestamp the transform declines.
fn is_non_phone_domestic_shape_chars(candidate: &[char]) -> bool {
    let lead = candidate
        .iter()
        .take_while(|c| matches!(c, '-' | '.' | '(' | ')' | ' '))
        .count();
    let core = &candidate[lead..];
    if is_iso_date_hour_chars(core) {
        return true;
    }
    if core.first() == Some(&'1') {
        let rest = &core[1..];
        let spaces = rest.iter().take_while(|&&c| c == ' ').count();
        if spaces > 0 && is_iso_date_hour_chars(&rest[spaces..]) {
            return true;
        }
    }
    if is_ipv4_dotted_quad_chars(core) {
        return true;
    }
    if let Some(sp) = core.iter().position(|&c| c == ' ') {
        let port = &core[sp..];
        let spaces = port.iter().take_while(|&&c| c == ' ').count();
        if is_ipv4_dotted_quad_chars(&core[..sp]) && is_ascii_port_chars(&port[spaces..]) {
            return true;
        }
    }
    false
}

/// The width cut's group re-scan — char-space twin of the transform's
/// `domestic_group_spans`: a maximal un-plussed run wider than the NANP
/// shapes may be several numbers BRIDGED by a space
/// (`415-555-2671 415-555-2672`), and the width test spending it whole
/// would silently leak every number in it. Walk the run once, cutting
/// the groups the domestic grammar accepts: the digit count reaches
/// exactly 10 (or 11 with an ASCII leading `1`) at a digit whose
/// following separator run — up to the NEXT digit, or the run's end —
/// carries a SPACE, or reaches the run's end (the idempotence
/// contract, the transform's own cut rule — see its doc). The group
/// carries a separator STRICTLY BETWEEN its first and last digit (the
/// bare cut, re-checked on the space-trimmed span), and the group
/// starts clean (the single-run clean-boundary rule, digest
/// composition impossible). A cut never fires mid-spelling: a 4-digit
/// credit-card group's count passes through 10 only inside a digit run,
/// and a dash-chained id has
/// digits after every completing digit whose separator run holds no
/// space. Overshoot re-anchors at the first space after a digit since
/// the group start (discarding only the leading residue token without
/// skipping internal spaces of a following phone), or advances forward
/// past the unspaced token to the next space (or `run_end`) when none
/// was seen so dash-chained identifiers never re-anchor mid-token.
/// Every rewind discards at least one digit and every attempt scans at
/// most 12 digits before cutting or overshooting, so the pass stays
/// linear.
///
/// A REJECTED ASCII-`1`-led 10-digit group bridged to more digits stays
/// unspent: the bridged 11th digit can still complete the 11-digit NANP
/// shape, and spending the rejection would leave a residue pass 2
/// re-anchors as a fresh leading-`1` run (breaking idempotence). Of the
/// rejection reasons only the clean start cannot change by growing the
/// group (it reads the char left of the group), so the separator and
/// non-phone-shape checks are simply re-evaluated at the 11th digit;
/// a rejected 11-digit group spends as before (no wider NANP shape
/// exists). The stale rewind anchor is cleared, and the bridge space
/// past digit 10 — strictly after the rejected group — re-records it,
/// so an overshoot rewinds past that group, never into it.
fn domestic_group_spans_at(
    chars: &[char],
    run_start: usize,
    run_end: usize,
    chained_uuid_tail: bool,
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    // Group 1 starts where the single-run match would (leading spaces
    // are word separation); a later group starts after the previous
    // group's last digit, its own bridge spaces skipped.
    let mut gs = run_start;
    while gs < run_end && chars[gs] == ' ' {
        gs += 1;
    }
    let mut count = 0usize;
    let mut first: Option<char> = None;
    let mut first_digit_end = gs;
    let mut first_space: Option<usize> = None;
    let mut i = gs;
    while i < run_end {
        let c = chars[i];
        if oracle_is_nd(c) {
            i += 1;
            count += 1;
            if first.is_none() {
                first = Some(c);
                first_digit_end = i;
            }
            let complete = count == 10 || (count == 11 && first == Some('1'));
            if complete {
                // The separator run after the completing digit, up to the
                // next digit or the run's end (the transform's own cut
                // rule: the idempotence contract — see
                // domestic_group_spans_at's doc).
                let mut e = i;
                while e < run_end && !oracle_is_nd(chars[e]) {
                    e += 1;
                }
                let bridged = e < run_end && chars[i..e].contains(&' ');
                if bridged || (e == run_end && !chained_uuid_tail) {
                    // Candidate group [gs, i): trim its leading spaces, then
                    // the two cuts on the trimmed span.
                    let mut s = gs;
                    while s < i && chars[s] == ' ' {
                        s += 1;
                    }
                    let clean_start = s == 0
                        || !matches!(chars[s - 1], '~' | 'a'..='f')
                        || token_ends_at_chars(chars, s);
                    if chars[first_digit_end..i]
                        .iter()
                        .any(|&c| is_phone_sep_char(c))
                        && clean_start
                        && !is_non_phone_domestic_shape_chars(&chars[s..i])
                    {
                        spans.push((s, i));
                    } else if count == 10 && first == Some('1') && bridged && clean_start {
                        // Unspent: the bridged 11th digit can still complete
                        // the 11-digit shape (see the doc). The bridge space
                        // re-records the rewind anchor past this group.
                        first_space = None;
                        continue;
                    }
                    // Spent: the next group starts past the bridge spaces.
                    let mut j = i;
                    while j < run_end && chars[j] == ' ' {
                        j += 1;
                    }
                    gs = j;
                    i = j;
                    count = 0;
                    first = None;
                    first_digit_end = j;
                    first_space = None;
                    continue;
                }
            }
            if count == 12 || (count == 11 && first != Some('1')) {
                let mut anchor = match first_space {
                    Some(sp) => sp,
                    None => {
                        let mut k = i;
                        while k < run_end && chars[k] != ' ' {
                            k += 1;
                        }
                        k
                    }
                };
                while anchor < run_end && chars[anchor] == ' ' {
                    anchor += 1;
                }
                gs = anchor;
                i = anchor;
                count = 0;
                first = None;
                first_digit_end = anchor;
                first_space = None;
            }
        } else if is_phone_sep_char(c) {
            if c == ' ' && count > 0 && first_space.is_none() {
                first_space = Some(i + 1);
            }
            i += 1;
        } else {
            break; // not class material: the run ended (defensive)
        }
    }
    spans
}

/// The full phone match set: the international grammar at every `+`,
/// and the domestic extension over un-plussed runs — a FULL class run
/// of exactly ten Nd digits, or eleven with an ASCII leading `1`,
/// carrying at least one separator strictly between its first and last
/// digit (the bare-run cut), never behind a `+` (international
/// territory), leading spaces skipped — with the transform's token-span
/// semantics transcribed exactly: the scan steps over `~` + 12-hex
/// token spans (a run never forms from digest material, so a number
/// following a token keeps its own clean run and matches), and a match
/// starting exactly at a
/// token's end is clean (the finished token is a word boundary).
/// Canonical UUIDs are domestic breakers on the same terms as the
/// transform's: a run opening inside one is UUID material and the scan
/// resumes past the UUID, a domestic run stops short of one instead of
/// walking into its digits, and a number chained to one stays out.
/// Char indices, never bytes: the grammars must agree on units with
/// each other (never with the transform's byte offsets).
fn phone_matches_of(s: &str) -> Vec<(usize, usize)> {
    let chars: Vec<char> = s.chars().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        // A token head at the cursor: step over the whole span.
        if chars[i] == '~'
            && let Some(end) = token_span_end_at_chars(&chars, i)
        {
            i = end;
            continue;
        }
        if chars[i] == '+' {
            if let Some(end) = intl_match_at(&chars, i) {
                found.push((i, end));
                i = end;
                continue;
            }
            i += 1;
            continue;
        }
        if !is_phone_class_char(chars[i]) {
            i += 1;
            continue;
        }
        // A run starting inside a token digest is digest tail: resume
        // after the token so the composed run never forms and the real
        // number following it keeps its own clean run.
        if let Some(end) = token_span_containing_chars(&chars, i) {
            i = end;
            continue;
        }
        // A run opening inside a canonical UUID is UUID material, not a
        // number's head. The frontier bounds the search to UUIDs whose
        // opening groups this pass has not already tokenized (`+`-led
        // matches can consume them), which is what keeps phone-only
        // strictly idempotent. A `+`-led run stays international
        // territory and never takes the UUID path.
        let run_start = i;
        let plussed = run_start > 0 && chars[run_start - 1] == '+';
        let emitted = found.last().map_or(0, |&(_, end)| end);
        if !plussed && let Some(end) = canonical_uuid_containing_chars(&chars, run_start, emitted) {
            i = end;
            continue;
        }
        // A class run starting at i (never at a `+`: those broke above),
        // cut short of a canonical UUID's opening digit exactly as the
        // transform's domestic scan cuts it.
        let mut j = i;
        let mut digits = 0;
        let mut first_digit: Option<char> = None;
        let mut first_digit_end = run_start;
        let mut last_digit_idx = None;
        let mut seen_non_space = false;
        let mut leading_spaces = 0;
        let mut stopped_at_uuid = false;
        while j < chars.len() && is_phone_class_char(chars[j]) {
            let nd = oracle_is_nd(chars[j]);
            if nd && !plussed && canonical_uuid_end_at_chars(&chars, j).is_some() {
                stopped_at_uuid = true;
                break;
            }
            if nd {
                digits += 1;
                if first_digit.is_none() {
                    first_digit = Some(chars[j]);
                    first_digit_end = j + 1;
                }
                last_digit_idx = Some(j);
            }
            if !seen_non_space {
                if chars[j] == ' ' {
                    leading_spaces += 1;
                } else {
                    seen_non_space = true;
                }
            }
            j += 1;
        }
        if plussed {
            // International territory: the grammar above either matched
            // the run whole or the run is the ported non-match. The
            // domestic arms must not fire here.
            i = j;
            continue;
        }
        // A digit-less run (separators only) holds no match and no group.
        let Some(last_digit_idx) = last_digit_idx else {
            i = j;
            continue;
        };
        let run_end = j;
        // A prefix chained to the UUID is part of that identifier, not a
        // number: the twin of the transform's `chained_to_canonical_uuid`.
        let chained = stopped_at_uuid && !chars[last_digit_idx + 1..run_end].contains(&' ');
        let nanp = digits == 10 || (digits == 11 && first_digit == Some('1'));
        if nanp && !chained {
            let start = run_start + leading_spaces;
            let end = last_digit_idx + 1;
            // The clean-boundary rule, exactly as the transform
            // spells it: the match's first char not glued to a `~`
            // or a lowercase a-f (the token-interior alphabet) —
            // UNLESS the match starts exactly where a token span
            // ends (the finished token is a word boundary).
            let clean = start == 0
                || !matches!(chars[start - 1], '~' | 'a'..='f')
                || token_ends_at_chars(&chars, start);
            if clean
                && chars[first_digit_end..end]
                    .iter()
                    .any(|&c| is_phone_sep_char(c))
                && !is_non_phone_domestic_shape_chars(&chars[start..end])
            {
                found.push((start, end));
                i = end;
                continue;
            }
        }
        // The width cut spent this run whole: the group re-scan
        // emits every space-bridged number the run bridges (the
        // bare/id/dash-chain neighbors stay out); the scan resumes
        // after the run either way.
        found.extend(domestic_group_spans_at(&chars, run_start, run_end, chained));
        i = run_end;
    }
    found
}

/// The non-overlapping leftmost match set over `s` for one grammar, in
/// the regex engine's own scanning order. Char indices, not bytes: the
/// phone grammar's Nd digits are multi-byte, and the two grammars must
/// agree on units with each other (never with the transform's byte
/// offsets).
fn matches_of(s: &str, match_at: fn(&[char], usize) -> Option<usize>) -> Vec<(usize, usize)> {
    let chars: Vec<char> = s.chars().collect();
    let mut found = Vec::new();
    let mut pos = 0;
    while pos < chars.len() {
        match match_at(&chars, pos) {
            Some(end) => {
                found.push((pos, end));
                pos = end;
            }
            None => pos += 1,
        }
    }
    found
}

/// The token digest, spelled independently of the transform: sha256
/// (salt || matched) truncated to 12 lowercase hex chars, via sha2 +
/// const-hex directly (the same hand-synced pin discipline as the
/// normalize target's oracle) — the transform routes through its own
/// token_digest, so the construction is a transcription too.
fn token_digest(salt: &str, matched: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(matched.as_bytes());
    let digest = hasher.finalize();
    const_hex::encode(&digest.as_slice()[..6])
}

/// Substitute every span (leftmost, non-overlapping, in order) with the
/// token the token_of closure emits for it, char-space.
fn substitute(
    chars: &[char],
    spans: &[(usize, usize)],
    token_of: impl Fn(&str) -> String,
) -> String {
    let mut out = String::with_capacity(chars.len());
    let mut pos = 0;
    for &(start, end) in spans {
        if start > pos {
            out.extend(chars[pos..start].iter());
        }
        let matched: String = chars[start..end].iter().collect();
        out.push_str(&token_of(&matched));
        pos = end;
    }
    out.extend(chars[pos..].iter());
    out
}

/// The email token for a matched address: `@domain~digest`, the domain
/// being the match's own domain portion verbatim (the single `@` in
/// the span splits local from domain — the local class excludes `@`).
fn email_token(salt: &str, matched: &str) -> String {
    let at = matched
        .find('@')
        .expect("an email match holds exactly one @");
    let domain = &matched[at + 1..];
    format!("@{domain}~{}", token_digest(salt, matched))
}

/// The phone token for a matched number: a `+`-led match keeps its
/// first three code points (the dialling prefix), `~`, the digest; any
/// other spelling gets the digest alone: its head digits are the area
/// code, the identifying half a visible prefix would surface (the
/// oracle's `_scrub_phone_token` rule).
fn phone_token(salt: &str, matched: &str) -> String {
    if matched.starts_with('+') {
        let prefix: String = matched.chars().take(3).collect();
        format!("{prefix}~{}", token_digest(salt, matched))
    } else {
        format!("~{}", token_digest(salt, matched))
    }
}

/// The key token for a matched credential: the family prefix verbatim
/// (the first `prefix_len` chars of the match — the non-secret half
/// that says which credential to rotate), `~`, the digest of the FULL
/// match.
fn key_token(salt: &str, matched: &str, prefix_len: usize) -> String {
    let prefix: String = matched.chars().take(prefix_len).collect();
    format!("{prefix}~{}", token_digest(salt, matched))
}

/// Substitute every key hit (leftmost, non-overlapping, in order):
/// selected hits become their token — the family prefix verbatim (the
/// first `plen` chars of the match, via `key_token`), except PEM whose
/// token prefix is the literal `PEM` — while unselected hits are spent
/// whole and preserved verbatim (the skipped semantics: no redaction
/// inside, the scan resumes after the end), char-space.
fn substitute_keys(chars: &[char], hits: &[KeyHit], salt: &str) -> String {
    let mut out = String::with_capacity(chars.len());
    let mut pos = 0;
    for hit in hits {
        if hit.start > pos {
            out.extend(chars[pos..hit.start].iter());
        }
        if hit.selected {
            let matched: String = chars[hit.start..hit.end].iter().collect();
            if hit.fam == FAM_PEM {
                out.push_str(&format!("PEM~{}", token_digest(salt, &matched)));
            } else {
                out.push_str(&key_token(salt, &matched, hit.plen));
            }
        } else {
            out.extend(chars[hit.start..hit.end].iter());
        }
        pos = hit.end;
    }
    out.extend(chars[pos..].iter());
    out
}

/// The expected default-rules output at one lane mask and salt: the
/// keys pass over the input (the lane's family mask — unselected spans
/// flow through preserved verbatim), then the email pass over the keys
/// result, then the phone grammar over the email pass's result — the
/// transform's own pipeline order, token breakers and all (each pass's
/// match set is computed on the intermediate exactly as the transform
/// does). Every pass reads the SAME salt, the binding's one unified
/// tag.
fn expected_both(s: &str, salt: &str, mask: u32) -> String {
    let chars: Vec<char> = s.chars().collect();
    let keys = key_matches_of(s, mask);
    let after_keys = substitute_keys(&chars, &keys, salt);
    let after_keys_chars: Vec<char> = after_keys.chars().collect();
    let emails = matches_of(&after_keys, email_match_at);
    let mid = substitute(&after_keys_chars, &emails, |m| email_token(salt, m));
    let mid_chars: Vec<char> = mid.chars().collect();
    let phones = phone_matches_of(&mid);
    substitute(&mid_chars, &phones, |m| phone_token(salt, m))
}

/// The expected phone-only output: the phone grammar over the raw
/// input, no other pass.
fn expected_phone_only(s: &str, salt: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let phones = phone_matches_of(s);
    substitute(&chars, &phones, |m| phone_token(salt, m))
}

/// The expected keys-only output at one lane mask and salt: the key
/// grammar over the raw input, no other pass — selected spans tokenized,
/// unselected spans verbatim.
fn expected_keys_only(s: &str, salt: &str, mask: u32) -> String {
    let chars: Vec<char> = s.chars().collect();
    let keys = key_matches_of(s, mask);
    substitute_keys(&chars, &keys, salt)
}

fuzz_target!(|s: &str| {
    // The family-selection bits, resolved off `KeyFamily::ALL` by name
    // (bit `i` is family `ALL[i]`): the mask lanes are mask-ALL (today's
    // three salt lanes, behavior unchanged), all-but-jwt, and
    // single-family aws. Lanes are multiplicative, so each lane computes
    // each output once and reuses it across its asserts.
    let bit = |name: &str| {
        1u32 << KeyFamily::ALL
            .iter()
            .position(|f| f.name() == name)
            .expect("the oracle names families off KeyFamily::ALL")
    };
    let masks = [
        KEY_FAMILY_MASK_ALL,
        KEY_FAMILY_MASK_ALL ^ bit("jwt"),
        bit("aws"),
    ];
    for mask in masks {
        // The salt lanes: unsalted ("" for every rule — the source-parity
        // spelling), the unified default tag (salt=None's resolution,
        // the same constant for EVERY rule), and an explicit caller
        // secret (one salt for every rule — the binding's explicit-salt
        // semantic, distinct from the default so the lane is a real
        // override).
        for salt in ["", tors::pii_impl::DEFAULT_SALT, "site"] {
            let rules = PiiRules {
                email: true,
                phone: true,
                keys: true,
                key_families: mask,
                // The structured rules are opt-in and have their own
                // invariant lane below; the shape-rule oracle here is
                // unchanged by them (the lane's output is byte-identical
                // to the pre-ticket pipeline).
                structured: tors::pii_impl::StructuredRules::NONE,
            };
            // The full-output differential: the transcription's own pipeline
            // (keys pass at the lane mask, email pass over its result, phone
            // grammar over that, token breakers and all) must produce
            // byte-identical output to the transform, at every salt lane and
            // every mask lane. This subsumes survivor accounting: email-eaten
            // phone shapes, domain-borne phone shapes the phone pass cannot
            // scrub, the digest-hex reconstruction corners, and the keys-rule
            // corners (a key tail swallowing a phone-shaped digit run; a key
            // token's digest hex feeding the email pass; an unselected span
            // flowing verbatim into the contact passes) are all exact output,
            // not counted absence. A disagreement here is either a transform
            // bug or an oracle drift — the panic names the input either way.
            let out = scrub_pii(s, rules, salt);
            assert_eq!(
                out.as_ref(),
                &expected_both(s, salt, mask),
                "the default-rules pipeline diverged from the oracle at salt \
                 {salt:?} mask {mask:#06x}"
            );

            // The report-vs-scrub consistency: the report's text is the
            // scrub's text for the same args, in every lane (pure Rust, no
            // marshalling — the report path cannot drift from the text path).
            let rep = scrub_pii_report(s, rules, salt);
            assert_eq!(
                rep.text,
                out.as_ref(),
                "scrub_pii_report text diverged from scrub_pii at salt \
                 {salt:?} mask {mask:#06x}"
            );

            // Convergence, structurally: the second pass over the
            // differential output is a fixed point (a third pass is the
            // identity).
            let twice = scrub_pii(out.as_ref(), rules, salt);
            assert!(
                matches!(scrub_pii(twice.as_ref(), rules, salt), Cow::Borrowed(_)),
                "the converged output is not a fixed point on {s:?}"
            );

            // Keys-only: the key grammar over the raw input at the lane mask
            // (the lane's one salt), and the pass is strictly idempotent — a key
            // token is a fixed point by construction (the prefix ends
            // `-`/`_`/`=`/`.` or is `AIza`/`AKIA`/`ASIA`/`PEM`/`Bearer`,
            // the next byte is `~`, and no family prefix is spellable
            // inside 12 lowercase digest hex: every prefix carries a
            // distinctive char outside `[0-9a-f]` — an uppercase
            // `A`/`K`/`I`/`S`/`P`/`E`/`M`/`B`, a lowercase `y`, or a
            // `-`, `_`, `.`, or `=`).
            let keys_only = PiiRules {
                email: false,
                phone: false,
                keys: true,
                key_families: mask,
                structured: tors::pii_impl::StructuredRules::NONE,
            };
            let konce = scrub_pii(s, keys_only, salt);
            assert_eq!(
                konce.as_ref(),
                &expected_keys_only(s, salt, mask),
                "the keys-only pipeline diverged from the oracle at salt \
                 {salt:?} mask {mask:#06x}"
            );
            assert!(
                matches!(scrub_pii(konce.as_ref(), keys_only, salt), Cow::Borrowed(_)),
                "keys-only is not idempotent on {s:?}"
            );
            let krep = scrub_pii_report(s, keys_only, salt);
            assert_eq!(
                krep.text,
                konce.as_ref(),
                "scrub_pii_report text diverged from keys-only scrub_pii at salt \
                 {salt:?} mask {mask:#06x}"
            );

            // Phone-only: the phone grammar over the raw input, and the
            // pass is strictly idempotent. The mask is inert with keys
            // off, so this runs only on the mask-ALL lanes (today's
            // asserts, unchanged).
            if mask == KEY_FAMILY_MASK_ALL {
                let phone_only = PiiRules {
                    email: false,
                    phone: true,
                    keys: false,
                    key_families: mask,
                    structured: tors::pii_impl::StructuredRules::NONE,
                };
                let once = scrub_pii(s, phone_only, salt);
                assert_eq!(
                    once.as_ref(),
                    &expected_phone_only(s, salt),
                    "the phone-only pipeline diverged from the oracle at salt {salt:?}"
                );
                assert!(
                    matches!(scrub_pii(once.as_ref(), phone_only, salt), Cow::Borrowed(_)),
                    "phone-only is not idempotent on {s:?}"
                );
            }
        }
    }

    // The structured lane: every structured rule at once, with the
    // shape rules off, so a span can only come from one of the four
    // validators. No oracle transcribes a checksum; what is asserted is
    // that whatever fires is a valid candidate, that the accounting is
    // the text, that every CreditCard span has non-ASCII-alphanumeric
    // neighbors on both edges, that neither credit_card nor iban
    // overlaps any bounded canonical UUID, and that the pass converges
    // in one run.
    let structured_only = PiiRules {
        email: false,
        phone: false,
        keys: false,
        key_families: KEY_FAMILY_MASK_ALL,
        structured: StructuredRules::ALL,
    };
    let char_indices: Vec<(usize, char)> = s.char_indices().collect();
    let chars: Vec<char> = char_indices.iter().map(|&(_, c)| c).collect();
    let uuid_spans: Vec<(usize, usize)> = (0..chars.len())
        .filter_map(|i| {
            let end_char = canonical_uuid_end_at_chars(&chars, i)?;
            let u_start = char_indices[i].0;
            let u_end = char_indices.get(end_char).map_or(s.len(), |&(b, _)| b);
            Some((u_start, u_end))
        })
        .collect();
    for salt in ["", tors::pii_impl::DEFAULT_SALT] {
        let out = scrub_pii(s, structured_only, salt);
        let rep = scrub_pii_report(s, structured_only, salt);
        assert_eq!(
            rep.text,
            out.as_ref(),
            "structured report text diverged from the scrub at salt {salt:?}"
        );
        for span in &rep.spans {
            let SpanKind::Structured(rule) = span.kind else {
                panic!("a shape-rule span in the structured-only lane on {s:?}");
            };
            let matched = &s[span.start..span.end];
            let valid = match rule {
                StructuredRule::CreditCard => {
                    let digits = matched.bytes().filter(|b| b.is_ascii_digit()).count();
                    (13..=19).contains(&digits) && luhn(matched)
                }
                StructuredRule::UsSsn => us_ssn(matched),
                StructuredRule::Iban => iban_mod97(matched),
                StructuredRule::Ipv4 => ipv4(matched),
            };
            assert!(
                valid,
                "{rule:?} emitted an invalid span {matched:?} on {s:?}"
            );
            if rule == StructuredRule::CreditCard {
                let bytes = s.as_bytes();
                assert!(
                    span.start == 0 || !bytes[span.start - 1].is_ascii_alphanumeric(),
                    "CreditCard span {matched:?} ({}..{}) had an ASCII-alphanumeric left neighbor on {s:?}",
                    span.start,
                    span.end,
                );
                assert!(
                    bytes
                        .get(span.end)
                        .is_none_or(|b| !b.is_ascii_alphanumeric()),
                    "CreditCard span {matched:?} ({}..{}) had an ASCII-alphanumeric right neighbor on {s:?}",
                    span.start,
                    span.end,
                );
            }
            if matches!(rule, StructuredRule::CreditCard | StructuredRule::Iban) {
                for &(u_start, u_end) in &uuid_spans {
                    assert!(
                        !(span.start < u_end && u_start < span.end),
                        "{rule:?} span {matched:?} ({}..{}) overlapped canonical UUID {:?} \
                         ({u_start}..{u_end}) on {s:?}",
                        span.start,
                        span.end,
                        &s[u_start..u_end]
                    );
                }
            }
        }
        assert!(
            matches!(
                scrub_pii(out.as_ref(), structured_only, salt),
                Cow::Borrowed(_)
            ),
            "structured-only is not idempotent on {s:?}"
        );
    }
});
