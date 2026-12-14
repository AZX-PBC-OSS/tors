//! `scrub_pii`'s keys pass agrees with its escape-grammar twin on
//! ESCAPE-DENSE inputs: raw fuzzer strings essentially never spell the
//! escape shapes the boundary rule has to answer (`%XX`, `\uXXXX`,
//! backslash runs of every parity and length 0-6, and every accepted
//! spellings `\xHH` and octal among them), so the existing `pii` target's byte-drain
//! generator starves exactly the region where the boundary rule lives.
//! This target assembles inputs from a grammar: escape spellings and
//! standalone `'-'` fillers glued directly to key-shaped tokens, with
//! boundary-shaping fillers (` `, `:`, `_`, `-`) between them, so nearly
//! every input lands on a boundary-rule question. The token pieces cover
//! hyphen-permitted and
//! hyphen-denied heads and all three segmented rows, with tails one byte
//! short of, at, and one byte over each pinned width — so the hyphen arm
//! of the left boundary, the clean-only fall-through asymmetry and the
//! bounded first-segment walk are all reachable on short fuzz runs.
//!
//! The oracle is a full-output differential against a hand-synced twin
//! of the keys pass, the `pii` target's discipline narrowed to one
//! pipeline stage: the three-state prefix-boundary rule (`Clean` /
//! `Hyphen` / `Blocked` — a prefix glued to a preceding word char is
//! mid-token, a literal `'-'` admits only the hyphen-permitted heads,
//! UNLESS a recognized escape sequence, an ANSI CSI sequence or a PEM
//! BEGIN head ends right before it), the family table with fall-through
//! to the heads the boundary permits,
//! the span families, the mask lanes, and the token digests (sha2 +
//! const-hex, spelled independently). The keys-only lane isolates the
//! stage: no email/phone interaction is possible in either machine.
//!
//! The escape grammar is the impl's own contract table, transcribed arm
//! for arm (`%XX`, `\uXXXX`, `\UHHHHHHH`, `\xHH`, octal `\NNN` maximal
//! munch, the odd-count backslash run, and the ANSI CSI spelling) — the
//! former KNOWN-UNFIXED holes (`\xHH`, octal, ANSI: the impl pinned them
//! as leaks while #100's fix carried only the first three arms) closed
//! when the impl learned those arms, and this twin learned them in the
//! same sweep, exactly the header's sync condition. The differential
//! pins impl == twin on every arm, including the escaped-backslash
//! negatives (`\\x41` stays mid-token in both machines).
//!
//! Beyond the differential: the keys-only pass is strictly idempotent
//! (a second pass is a borrowed fixed point) at every salt lane, and
//! the report twin's text is byte-identical to the scrub's.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::pii_impl::{KEY_FAMILY_MASK_ALL, KeyFamily, PiiRules, scrub_pii, scrub_pii_report};

// --- the twin: a hand-synced transcription of the keys pass -------------
// (copied piecewise from the `pii` target's oracle — same table, same
// boundary rule, same token construction — narrowed to keys-only lanes;
// the email/phone passes are never armed below, so their grammars are
// not transcribed here).

fn is_key_tail_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

/// The odd-backslash discipline's counter: the run of backslashes
/// ending just before `at` (the `pii` target's twin, ported).
fn backslash_run_before_at(chars: &[char], at: usize) -> usize {
    let mut run = 0usize;
    while run < at && chars[at - 1 - run] == '\\' {
        run += 1;
    }
    run
}

/// Whether the key-charset char at `i - 1` ends a complete escape
/// sequence, the boundary rule's escape recognition transcribed exactly
/// from the impl's grammar (one spelling per arm): `%XX`, `\uXXXX`
/// (position-pinned; the documented released over-trigger on an escaped
/// backslash directly before the spelling), `\UHHHHHHH`, `\xHH` and
/// maximal-munch octal `\NNN` (both pinned backslashes unescaped — an
/// odd backslash run before the spelling's first letter/digit), and the
/// odd-count backslash run `\X`. The former KNOWN-UNFIXED hole (`\xHH`,
/// octal, ANSI) closed when the impl learned those arms — the module
/// header's own condition for syncing this twin.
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
    let mut slashes = 0usize;
    while slashes + 2 <= i && chars[i - 2 - slashes] == '\\' {
        slashes += 1;
    }
    slashes % 2 == 1
}

/// The ANSI CSI spelling (`ESC [`, parameter bytes `0x20..=0x3F`, final
/// byte `0x40..=0x7E`): a colored-log quote before a key head is a clean
/// boundary. A `[31m` without the ESC is literal, mid-token.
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

#[derive(Clone, Copy)]
enum TailClass {
    Key,
    Aws,
    Azure,
    Alnum,
    Hex,
    Whsec,
}

fn tail_run_end(chars: &[char], at: usize, class: TailClass) -> usize {
    tail_run_until(chars, at, |c| match class {
        TailClass::Key => is_key_tail_char(c),
        TailClass::Aws => c.is_ascii_digit() || c.is_ascii_uppercase(),
        TailClass::Azure => c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='),
        TailClass::Whsec => c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'),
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

/// A maximal run of `keep` chars at `at`, cut at a PEM BEGIN head
/// (`PEM_BEGIN_HEAD`): no non-PEM tail may consume one, or the block's
/// header never anchors and its body is emitted verbatim.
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

/// The SEGMENTED rows, checked before the run table.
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

fn starts_with_at(chars: &[char], at: usize, prefix: &str) -> bool {
    prefix
        .chars()
        .enumerate()
        .all(|(k, pc)| chars.get(at + k) == Some(&pc))
}

/// The JWT family at one position (the span families stay transcribed so
/// an accidentally-spelled `Bearer eyJ…` in glued material is scored the
/// same way the impl scores it, not skipped by the twin).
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
            return None;
        }
        if seg < 2 {
            if i >= chars.len() || chars[i] != '.' {
                return None;
            }
            i += 1;
        }
    }
    Some(i)
}

/// The PEM label's words grammar: `word( SP word)*` closed by the PGP or
/// plain ` PRIVATE KEY( BLOCK)?-----` tail, greedy terminator-first.
fn pem_label_at(chars: &[char], mut i: usize) -> Option<((usize, usize), usize)> {
    const CLOSE: &str = " PRIVATE KEY-----";
    const BLOCK_CLOSE: &str = " PRIVATE KEY BLOCK-----";
    // RFC 7468 section 4's PKCS#8 label: zero algorithm words.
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
            return None;
        }
        if starts_with_at(chars, j, BLOCK_CLOSE) {
            return Some(((wstart, j), j + BLOCK_CLOSE.chars().count()));
        }
        if starts_with_at(chars, j, CLOSE) {
            return Some(((wstart, j), j + CLOSE.chars().count()));
        }
        if j < chars.len() && chars[j] == ' ' {
            i = j + 1;
            continue;
        }
        return None;
    }
}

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

struct KeyHit {
    start: usize,
    end: usize,
    plen: usize,
    fam: usize,
    selected: bool,
}

/// The PEM BEGIN head (the carve's twin): any `-----BEGIN ` literal is a
/// clean boundary past the word-glue rule — a previous block's close
/// armor, a shared close and a vendor token's tail are one class.
fn pem_begin_head_at(chars: &[char], i: usize) -> bool {
    starts_with_at(chars, i, "-----BEGIN ")
}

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

fn token_digest(salt: &str, matched: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(matched.as_bytes());
    let digest = hasher.finalize();
    const_hex::encode(&digest.as_slice()[..6])
}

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
                let prefix: String = matched.chars().take(hit.plen).collect();
                out.push_str(&format!("{prefix}~{}", token_digest(salt, &matched)));
            }
        } else {
            out.extend(chars[hit.start..hit.end].iter());
        }
        pos = hit.end;
    }
    out.extend(chars[pos..].iter());
    out
}

// --- the grammar-aware generator ---------------------------------------

/// A canonical run-row head with its pinned tail width and class:
/// hyphen-permitted and hyphen-denied rows both, so the boundary gate
/// always gets a real question.
const KEY_RUN_HEADS: &[(&str, usize, TailClass)] = &[
    ("github_pat_", 22, TailClass::Key),
    ("AIza", 35, TailClass::Key),
    ("AKIA", 16, TailClass::Aws),
    ("sk-ant-", 20, TailClass::Key),
    ("sk-", 20, TailClass::Key),
    ("whsec_", 24, TailClass::Whsec),
    ("hf_", 20, TailClass::Alnum),
    ("ak-", 20, TailClass::Key),
];

/// A canonical segmented row: the literal head, its pinned first-segment
/// width, and the second segment's minimum and class.
const KEY_SPLIT_HEADS: &[(&str, usize, TailClass, usize, TailClass)] = &[
    ("SG.", 22, TailClass::Key, 43, TailClass::Key),
    ("pat", 14, TailClass::Alnum, 64, TailClass::Hex),
    ("cn-", 12, TailClass::Key, 43, TailClass::Key),
];

/// The base62 alphabet every vendor tail class admits a subset of.
const B62_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// The shared key charset: base62 plus the two separators.
const KEY_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-";
/// The Azure class: base64 plus the padding `=`.
const AZURE_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/=";
/// The Standard Webhooks `whsec_` class: the Azure set plus the two
/// separators Stripe's non-base64 secrets carry.
const WHSEC_ALPHABET: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/_-=";

/// The alphabet one tail class admits, so a generated run is a valid run
/// of its row's own class rather than a near-miss of the wrong shape.
fn class_alphabet(class: TailClass) -> &'static [u8] {
    match class {
        TailClass::Key => KEY_ALPHABET,
        TailClass::Aws => b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        TailClass::Azure => AZURE_ALPHABET,
        TailClass::Whsec => WHSEC_ALPHABET,
        TailClass::Alnum => B62_ALPHABET,
        TailClass::Hex => b"0123456789abcdefABCDEF",
    }
}

/// Append `len` chars of `class` from the tail entropy's low bits (cycling
/// the alphabet when it runs dry).
fn push_run(out: &mut String, class: TailClass, len: usize, seed: u8) {
    let alphabet = class_alphabet(class);
    for k in 0..len {
        out.push(alphabet[(seed as usize + k) % alphabet.len()] as char);
    }
}

/// One input piece. The set is chosen so the byte-drain economy of the
/// raw `pii` generator is inverted: every piece either IS a boundary-rule
/// question or supplies the key-tail byte that makes the next key one.
#[derive(arbitrary::Arbitrary, Debug)]
enum Piece {
    /// A hyphen-permitted or hyphen-denied run row ([`KEY_RUN_HEADS`] by
    /// low bits) with a tail one byte short, at, or one byte over its
    /// pinned minimum — so both the match and the fall-through fire.
    Key(u8),
    /// A segmented row ([`KEY_SPLIT_HEADS`]) whose first segment is one
    /// byte short of, at, or one byte over its pinned width, so the
    /// bounded first-segment walk and the width refusal are reachable.
    SplitKey(u8),
    /// `%XY` with hex X/Y (a recognized escape), or `%zq` with the low
    /// bit choosing non-hex letters (NOT an escape: `%` itself is not a
    /// key-tail char, but the trailing letter is, so the glued key after
    /// it answers the mid-token rule through the non-escape arm).
    Pct(bool),
    /// `\uXXXX` with hex digits (recognized), or `\u00zq` (not).
    Uxx(bool),
    /// `\xHH` — the literal hex-escape spelling, recognized when its
    /// pinned backslash run is odd.
    Xhh,
    /// `\NNN` octal — recognized under the same maximal-munch rule.
    Octal,
    /// A backslash run of length 0..=6 (parity is the boundary rule's
    /// whole question: odd = one escape, even = escaped backslashes).
    Backslashes(u8),
    /// A raw ESC control byte (U+001B): not a key-tail char, so the
    /// glued key after it is a clean boundary through the plain arm.
    RawEsc,
    /// ` ` / `:` / `_` / `-` fillers, one per left-boundary state: ` ` and
    /// `:` are non-tail chars (a clean boundary), `_` is a word char (the
    /// blocked mid-token arm), and `-` is the hyphen arm.
    Filler(u8),
}

impl Piece {
    fn push(&self, out: &mut String, tail_byte: u8) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        match self {
            Piece::Key(k) => {
                let (head, min, class) = KEY_RUN_HEADS[*k as usize % KEY_RUN_HEADS.len()];
                let tail_len = min - 1 + (tail_byte as usize % 3);
                out.push_str(head);
                push_run(out, class, tail_len, tail_byte);
            }
            Piece::SplitKey(k) => {
                let (head, width, first, second_min, second) =
                    KEY_SPLIT_HEADS[*k as usize % KEY_SPLIT_HEADS.len()];
                let first_len = width - 1 + (tail_byte as usize % 3);
                out.push_str(head);
                push_run(out, first, first_len, tail_byte);
                out.push('.');
                push_run(out, second, second_min, tail_byte);
            }
            Piece::Pct(hex) => {
                out.push('%');
                if *hex {
                    out.push(HEX[tail_byte as usize % 16] as char);
                    out.push(HEX[(tail_byte as usize + 3) % 16] as char);
                } else {
                    out.push('z');
                    out.push('q');
                }
            }
            Piece::Uxx(hex) => {
                out.push_str("\\u");
                if *hex {
                    for k in 0..4 {
                        out.push(HEX[(tail_byte as usize + k) % 16] as char);
                    }
                } else {
                    out.push_str("00zq");
                }
            }
            Piece::Xhh => {
                out.push_str("\\x");
                out.push(HEX[tail_byte as usize % 16] as char);
                out.push(HEX[(tail_byte as usize + 7) % 16] as char);
            }
            Piece::Octal => {
                out.push('\\');
                for k in 1..4 {
                    out.push(char::from(b'0' + ((tail_byte as usize + k) % 8) as u8));
                }
            }
            Piece::Backslashes(n) => {
                for _ in 0..(n % 7) {
                    out.push('\\');
                }
            }
            Piece::RawEsc => out.push('\u{1b}'),
            Piece::Filler(k) => out.push(match k % 4 {
                0 => ' ',
                1 => ':',
                2 => '_',
                _ => '-',
            }),
        }
    }
}

#[derive(arbitrary::Arbitrary, Debug)]
struct Input {
    pieces: Vec<Piece>,
    /// Per-piece tail-byte source (keeps the tails varied at useful rates
    /// without spending input bytes on a per-piece byte).
    tail: u8,
}

fuzz_target!(|input: Input| {
    let mut s = String::new();
    for (idx, piece) in input.pieces.iter().enumerate() {
        piece.push(&mut s, input.tail.wrapping_add(idx as u8));
    }
    // Every generated input is non-degenerate at useful rates: pieces are
    // cheap, so even a 2-piece input usually carries a key glued to an
    // escape; nothing to shape further.

    // The keys-only lanes: mask-ALL and the single-family openai lane
    // (unselected spans are spent whole and preserved verbatim — the
    // mask decides redact vs verbatim, never detection, so the single-
    // family lane exercises the selected=false substitute arm).
    let bit = |name: &str| {
        1u32 << KeyFamily::ALL
            .iter()
            .position(|f| f.name() == name)
            .expect("the oracle names families off KeyFamily::ALL")
    };
    for mask in [KEY_FAMILY_MASK_ALL, bit("openai")] {
        let rules = PiiRules {
            email: false,
            phone: false,
            keys: true,
            key_families: mask,
            structured: tors::pii_impl::StructuredRules::NONE,
        };
        for salt in ["", tors::pii_impl::DEFAULT_SALT, "site"] {
            let out = scrub_pii(&s, rules, salt);
            let chars: Vec<char> = s.chars().collect();
            let expected = substitute_keys(&chars, &key_matches_of(&s, mask), salt);
            assert_eq!(
                out.as_ref(),
                &expected,
                "the keys-only pass diverged from the escape-grammar twin at salt \
                 {salt:?} mask {mask:#06x}"
            );

            // The report twin's text is byte-identical to the scrub's.
            let rep = scrub_pii_report(&s, rules, salt);
            assert_eq!(
                rep.text,
                out.as_ref(),
                "scrub_pii_report text diverged from scrub_pii at salt {salt:?}"
            );

            // Keys-only is strictly idempotent: a second pass is a
            // borrowed fixed point (a key token's prefix ends `-` and its
            // tail is digest hex; no family re-matches inside it).
            assert!(
                matches!(
                    scrub_pii(out.as_ref(), rules, salt),
                    std::borrow::Cow::Borrowed(_)
                ),
                "keys-only is not idempotent on {s:?}"
            );
        }
    }
});
