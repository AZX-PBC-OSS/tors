//! `scrub_secrets` never panics on an arbitrary string, and its output
//! is EXACTLY the pipeline the contract describes — asserted as a
//! full-output differential, the strongest shape (the `pii` target's
//! discipline over the secret-token grammars):
//!
//! * The oracle side of this harness transcribes the grammars in char
//!   space, per position, in the scanner's own order (the shared
//!   boundary gate, then the prefix table, then the opt-in legacy hex
//!   class, then PEM): the AWS 16-minimum tail consumed maximally (one
//!   long key — the idempotence contract; a shorter run is the
//!   near-miss refusal), the Slack section grammar
//!   transcribed from the CITED detect-secrets detector as a chunk
//!   classification (`xox(?:a|b|p|o|s|r)-(?:\d+-)+[a-z0-9]+` under
//!   IGNORECASE: dash-terminated digit-run chunks are the `(?:\d+-)+`
//!   repetitions, the first remaining chunk starts the maximal
//!   `[a-z0-9]+` final run — the final class consumes digits, so a
//!   digit-led final section matches), the Stripe six-prefix table
//!   with the maximal 24+ tail, the GitHub prefixed 36-minimum tail
//!   consumed maximally (the aws posture), the fine-grained PAT and
//!   every major-service vendor row, the opt-in
//!   legacy exactly-40 hex run at a word boundary, and the PEM
//!   span (the label words parse, the first verifying END wins). The
//!   transform's output must be byte-identical to the oracle's splice
//!   for every rule lane exercised below.
//!   This subsumes the accounting corners: span consumption, the
//!   width minimums and their near-miss refusals (a short run is a
//!   longer word's fragment; a longer run is ONE LONG key consumed
//!   maximally — the keys rule's own doctrine, the idempotence
//!   contract), the boundary gate's mid-token refusals, and
//!   the escape carve-outs (which the oracle transcribes too). The
//!   oracle is anchored to the cited detector spellings, NOT to the
//!   implementation — a bug-for-bug transcription cannot catch grammar
//!   drift such as refusing a digit-led Slack final section.
//! * The structured lane: a token-grammar-aware generator (a valid
//!   head, the tail skeleton, boundary jitter) so COMPLETE token
//!   spellings — digit-led slack final sections included — occur at
//!   meaningful rates instead of the flat alphabet's combinatorial
//!   mercy. Every canonical `VENDOR_ROWS` row (and the `gh?_` and
//!   `Bearer eyJ` marker lanes) is spellable, at a tail one byte short
//!   of, at, and one byte over its pinned width, and each case picks an
//!   explicit left-boundary lead — none, a literal `'-'`, or a word
//!   byte — so `Clean`, `Hyphen` and `Blocked` are all reachable across
//!   the corpus. The jitter itself is boundary-clean (no
//!   key-charset chars, no `%`/`\` spellings), where oracle parity is
//!   exact; the hostile-glue and escape shapes ride the raw lane, whose
//!   oracle transcribes the carve-outs.
//! * The report-vs-scrub consistency: `scrub_secrets_report`'s text is
//!   the scrub's text for the same args, and every span re-derives from
//!   the INPUT (one pass, input coordinates).
//! * Strict idempotence: the second pass over any output is the
//!   identity (tokens are fixed points by construction).
//! * The identity path never lies: a borrowed return is exactly the
//!   expected output being the input.
//!
//! The oracle's digests are spelled independently (sha2 + const-hex,
//! the same hand-synced-to-root pin discipline the pii target's oracle
//! uses) so the token construction is a transcription too, not a call
//! into the code under test.

#![no_main]

use std::borrow::Cow;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::secret_impl::{
    SECRETS_DEFAULT_SALT, SecretKind, SecretRules, scrub_secrets, scrub_secrets_report,
};

// --- the oracle's class helpers (char space) ----------------------------

fn is_key_tail(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

fn is_aws_tail(c: char) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit()
}

fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}

fn is_legacy_glue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The run of backslashes ending just before `at` (never crossing the
/// string start) — the odd-backslash discipline's counter.
fn backslash_run_before(chars: &[char], at: usize) -> usize {
    let mut run = 0usize;
    while run < at && chars[at - 1 - run] == '\\' {
        run += 1;
    }
    run
}

/// Whether the glue char at `i - 1` ends a complete escape sequence —
/// the char-space transcription of `pii_impl::escape_ends_before`:
/// `%XX`, `\uXXXX`, `\UHHHHHHHH`, `\xHH` (odd backslash run before the
/// `x`), `\NNN` (1-3 octal digits, maximal munch, odd run), `\X` (odd
/// run), so escaped text is a clean boundary and a partial escape is
/// not.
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
        && backslash_run_before(chars, i - 3) % 2 == 1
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
        && backslash_run_before(chars, i - digits) % 2 == 1
    {
        return true;
    }
    backslash_run_before(chars, i - 1) % 2 == 1
}

/// Whether the glue char at `i - 1` ends an ANSI CSI sequence (`ESC [`
/// params final) — the char-space transcription of
/// `pii_impl::ansi_csi_ends_before`.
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

/// Whether `i` opens the PEM BEGIN head — the char-space transcription
/// of `pii_impl::pem_begin_head_at` (armor and glued key material are
/// not a word, so any `-----BEGIN ` literal is a clean boundary).
fn pem_begin_head_at(chars: &[char], i: usize) -> bool {
    "-----BEGIN "
        .chars()
        .enumerate()
        .all(|(k, pc)| chars.get(i + k) == Some(&pc))
}

// --- the five grammars at one position (char space) --------------------

fn starts_with_at(chars: &[char], at: usize, prefix: &str) -> bool {
    prefix
        .chars()
        .enumerate()
        .all(|(k, pc)| chars.get(at + k) == Some(&pc))
}

/// The tail alphabet of a canonical vendor row.
#[derive(Clone, Copy)]
enum VClass {
    Key,
    Aws,
    Alnum,
    Hex,
    Whsec,
    Whsk,
}

fn is_vclass(c: char, class: VClass) -> bool {
    match class {
        VClass::Key => is_key_tail(c),
        VClass::Aws => is_aws_tail(c),
        VClass::Alnum => c.is_ascii_alphanumeric(),
        VClass::Hex => is_hex(c),
        VClass::Whsec => c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'),
        VClass::Whsk => c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='),
    }
}

/// The alphabet one vendor tail class admits, so a generated tail is a
/// valid run of its row's own class rather than a near-miss of the wrong
/// shape.
fn vclass_alphabet(class: VClass) -> &'static [u8] {
    // The shared key charset: base62 plus the two separators.
    const KEY: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-";
    // Azure: base64 plus the padding `=`.
    const AZURE: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/=";
    // The `whsec_` class: the Azure set plus the separators Stripe's
    // non-base64 secrets carry.
    const WHSEC: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/_-=";
    match class {
        VClass::Key => KEY,
        VClass::Aws => AWS_TAIL,
        VClass::Alnum => B62,
        VClass::Hex => HEX,
        VClass::Whsec => WHSEC,
        VClass::Whsk => AZURE,
    }
}

/// The tail shape of a canonical vendor row: one maximal run with a
/// minimum width, one maximal run carrying the urlsafe guard (with the
/// legacy width past which the guard does not apply), or an exact-width
/// run, one delimiter, then a second minimum-width run.
#[derive(Clone, Copy)]
enum VTail {
    Run(usize, VClass),
    GuardedRun(usize, VClass, Option<usize>),
    Split(usize, char, usize, VClass, VClass),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LeftBoundary {
    Clean,
    Hyphen,
    Blocked,
}

fn left_boundary_at(chars: &[char], i: usize) -> LeftBoundary {
    if i == 0
        || !is_key_tail(chars[i - 1])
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

/// One canonical grammar row: the literal head, the tail shape, and whether
/// a literal ASCII `'-'` immediately before the head is accepted.
#[derive(Clone, Copy)]
struct VRow {
    head: &'static str,
    tail: VTail,
    allows_hyphen_left: bool,
}

/// The secret surface's canonical rows (`pii_impl::KEY_GRAMMARS`
/// filtered to the grammars this scanner carries, in deterministic
/// longest-prefix-first order within each head-byte group).
const VENDOR_ROWS: &[VRow] = &[
    VRow {
        head: "github_pat_",
        tail: VTail::Run(22, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glagent-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glsoat-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glffct-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glpat-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glrtr-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glcbt-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glptt-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glimt-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "gloas-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glft-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "gldt-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glrt-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "glwt-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "gsk_",
        tail: VTail::Run(20, VClass::Alnum),
        allows_hyphen_left: true,
    },
    VRow {
        head: "sk-svcacct-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "sk-proj-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "sk_live_",
        tail: VTail::Run(24, VClass::Alnum),
        allows_hyphen_left: true,
    },
    VRow {
        head: "sk_test_",
        tail: VTail::Run(24, VClass::Alnum),
        allows_hyphen_left: true,
    },
    VRow {
        head: "sk-ant-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "sk-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: false,
    },
    VRow {
        head: "pypi-AgE",
        tail: VTail::Run(50, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "pk_live_",
        tail: VTail::Run(24, VClass::Alnum),
        allows_hyphen_left: true,
    },
    VRow {
        head: "pk_test_",
        tail: VTail::Run(24, VClass::Alnum),
        allows_hyphen_left: true,
    },
    VRow {
        head: "pat",
        tail: VTail::Split(14, '.', 64, VClass::Alnum, VClass::Hex),
        allows_hyphen_left: true,
    },
    VRow {
        head: "AccountKey=",
        tail: VTail::Run(40, VClass::Whsk),
        allows_hyphen_left: true,
    },
    VRow {
        head: "AIza",
        tail: VTail::Run(35, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "AKIA",
        tail: VTail::Run(16, VClass::Aws),
        allows_hyphen_left: true,
    },
    VRow {
        head: "ASIA",
        tail: VTail::Run(16, VClass::Aws),
        allows_hyphen_left: true,
    },
    VRow {
        head: "azxdev_",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "ak-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: false,
    },
    VRow {
        head: "fw-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: false,
    },
    VRow {
        head: "fw_",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "whsec_",
        tail: VTail::Run(24, VClass::Whsec),
        allows_hyphen_left: true,
    },
    VRow {
        head: "whsk_",
        tail: VTail::Run(24, VClass::Whsk),
        allows_hyphen_left: true,
    },
    VRow {
        head: "wk-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: false,
    },
    VRow {
        head: "wd-",
        tail: VTail::Run(43, VClass::Key),
        allows_hyphen_left: false,
    },
    VRow {
        head: "w-",
        tail: VTail::GuardedRun(32, VClass::Key, Some(43)),
        allows_hyphen_left: false,
    },
    VRow {
        head: "wa-",
        tail: VTail::GuardedRun(32, VClass::Key, None),
        allows_hyphen_left: false,
    },
    VRow {
        head: "cn-",
        tail: VTail::Split(12, '.', 43, VClass::Key, VClass::Key),
        allows_hyphen_left: false,
    },
    VRow {
        head: "cn-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: false,
    },
    VRow {
        head: "xai-",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: false,
    },
    VRow {
        head: "ya29.",
        tail: VTail::Run(20, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "npm_",
        tail: VTail::Run(36, VClass::Alnum),
        allows_hyphen_left: true,
    },
    VRow {
        head: "hf_",
        tail: VTail::Run(20, VClass::Alnum),
        allows_hyphen_left: true,
    },
    VRow {
        head: "SG.",
        tail: VTail::Split(22, '.', 43, VClass::Key, VClass::Key),
        allows_hyphen_left: true,
    },
    VRow {
        head: "rk_live_",
        tail: VTail::Run(24, VClass::Alnum),
        allows_hyphen_left: true,
    },
    VRow {
        head: "rk_test_",
        tail: VTail::Run(24, VClass::Alnum),
        allows_hyphen_left: true,
    },
    VRow {
        head: "_gitlab_session=",
        tail: VTail::Run(40, VClass::Whsk),
        allows_hyphen_left: true,
    },
];

/// The end offset of one row's tail at `at`, or None.
fn row_tail_end(chars: &[char], at: usize, tail: VTail) -> Option<usize> {
    match tail {
        VTail::Run(min, class) => {
            let j = run_end(chars, at, class);
            (j - at >= min).then_some(j)
        }
        VTail::GuardedRun(min, class, unconditional) => {
            let j = run_end(chars, at, class);
            let width = j - at;
            if width < min {
                return None;
            }
            if unconditional.is_some_and(|floor| width >= floor) {
                return Some(j);
            }
            is_urlsafe_token_tail(&chars[at..j]).then_some(j)
        }
        VTail::Split(width, delim, min, first, second) => {
            let j = run_end(chars, at, first);
            if j - at != width || chars.get(j) != Some(&delim) {
                return None;
            }
            let start = j + 1;
            let k = run_end(chars, start, second);
            (k - start >= min).then_some(k)
        }
    }
}

/// Whether `tail` is exactly a canonical `8-4-4-4-12` ASCII-hex UUID,
/// case-insensitive: the twin of `pii_impl::is_canonical_uuid`.
fn is_canonical_uuid_tail(tail: &[char]) -> bool {
    tail.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| tail[i] == '-')
        && tail
            .iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || is_hex(c))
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
        all_hex = all_hex && is_hex(c);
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

/// A maximal run of one class at `at`, cut at a PEM BEGIN head
/// (`PEM_BEGIN_HEAD`): no non-PEM tail may consume one, or the block's
/// header never anchors and its body is emitted verbatim.
fn run_end(chars: &[char], at: usize, class: VClass) -> usize {
    let mut j = at;
    while j < chars.len() && is_vclass(chars[j], class) {
        if chars[j] == '-' && pem_begin_head_at(chars, j) {
            break;
        }
        j += 1;
    }
    j
}

/// The secret-surface kind one canonical head reports, gated on the
/// lane's selection: the twin of `secret_impl::secret_grammar_for`.
fn secret_kind_for(head: &str, rules: SecretRules) -> Option<SecretKind> {
    let (kind, selected) = match head {
        "AKIA" | "ASIA" => (SecretKind::AwsAccessKey, rules.aws_access_key()),
        "ghp_" | "gho_" | "ghu_" | "ghs_" | "ghr_" => {
            (SecretKind::GitHubToken, rules.github_token())
        }
        "github_pat_" => (SecretKind::GitHubPat, rules.github_pat()),
        "pat" => (SecretKind::AirtableToken, rules.airtable_token()),
        "SG." => (SecretKind::SendGridKey, rules.sendgrid_key()),
        "whsec_" | "whsk_" => (SecretKind::WebhookSecret, rules.webhook_secret()),
        "hf_" => (SecretKind::HuggingFaceToken, rules.huggingface_token()),
        "gsk_" => (SecretKind::GroqKey, rules.groq_key()),
        "npm_" => (SecretKind::NpmToken, rules.npm_token()),
        "pypi-AgE" => (SecretKind::PypiToken, rules.pypi_token()),
        "sk_live_" | "rk_live_" | "pk_live_" => (SecretKind::StripeLive, rules.stripe_key()),
        "sk_test_" | "rk_test_" | "pk_test_" => (SecretKind::StripeTest, rules.stripe_key()),
        "sk-" | "sk-proj-" | "sk-svcacct-" => (SecretKind::OpenAiKey, rules.openai_key()),
        "sk-ant-" => (SecretKind::AnthropicKey, rules.anthropic_key()),
        "AIza" => (SecretKind::GoogleApiKey, rules.google_api_key()),
        "xai-" => (SecretKind::XaiKey, rules.xai_key()),
        "ya29." => (SecretKind::GcpOauthToken, rules.gcp_oauth_token()),
        "AccountKey=" => (SecretKind::AzureAccountKey, rules.azure_account_key()),
        "glagent-" | "glsoat-" | "glffct-" | "glpat-" | "glrtr-" | "glcbt-" | "glptt-"
        | "glimt-" | "gloas-" | "glft-" | "gldt-" | "glrt-" | "glwt-" | "_gitlab_session=" => {
            (SecretKind::GitLabToken, rules.gitlab_token())
        }
        "ak-" | "wk-" => (SecretKind::ModalToken, rules.modal_token()),
        "fw-" | "fw_" => (SecretKind::FireworksKey, rules.fireworks_key()),
        "azxdev_" | "wd-" | "w-" | "wa-" | "cn-" => (SecretKind::MintedToken, rules.minted_token()),
        _ => return None,
    };
    selected.then_some(kind)
}

fn jwt_match_at(chars: &[char], start: usize) -> Option<usize> {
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
        i = run_end(chars, i, VClass::Key);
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

/// The Slack grammar at `pos`, transcribed from the CITED
/// detect-secrets detector (`xox(?:a|b|p|o|s|r)-(?:\d+-)+[a-z0-9]+`
/// under IGNORECASE) as a CHUNK CLASSIFICATION -- an independent
/// spelling of the section grammar, not the implementation's
/// pointer-walk shape: the post-head remainder splits on `-`; a chunk
/// that is exactly a digit run AND dash-terminated is one `(\d+-)`
/// repetition; the first remaining chunk starts the final `[a-z0-9]+`
/// run, maximal over its class (the final class consumes digits, so a
/// digit-led final section matches). One
/// dash-terminated digit section is required and the final run must be
/// non-empty. Single pass, no backtracking (the pinned refusals: a
/// trailing dash run is not re-absorbed into the final class --
/// `xoxb-1-2-3-` stays unredacted, tests/test_secret_grammars.py).
fn slack_match_at(chars: &[char], pos: usize) -> Option<usize> {
    let fold = |c: char| c.to_ascii_lowercase();
    if chars.get(pos + 4) != Some(&'-')
        || !matches!(chars.get(pos).copied().map(fold), Some('x'))
        || chars.get(pos + 1).copied().map(fold) != Some('o')
        || chars.get(pos + 2).copied().map(fold) != Some('x')
        || !matches!(
            chars.get(pos + 3).copied().map(fold),
            Some('a' | 'b' | 'p' | 'r' | 's' | 'o' | '\u{017f}')
        )
    {
        return None;
    }
    let mut i = pos + 5;
    let mut sections = 0usize;
    let final_run: Option<usize> = loop {
        // One chunk: up to the next dash (or the end).
        let chunk_start = i;
        let mut j = i;
        while j < chars.len() && chars[j] != '-' {
            j += 1;
        }
        // A chunk that is a NON-EMPTY digit run and dash-terminated is
        // one `(\d+-)` repetition (the emptiness gates the all-digits
        // test: an empty chunk between two dashes is vacuously
        // digit-free material for the final run, never a section).
        if chunk_start < j
            && chars[chunk_start..j].iter().all(|&c| c.is_ascii_digit())
            && chars.get(j) == Some(&'-')
        {
            sections += 1;
            i = j + 1;
            continue;
        }
        // The first non-section chunk starts the final `[a-z0-9]+`
        // run, maximal (it stops at the chunk's own dash or the end).
        let mut end = chunk_start;
        while end < chars.len() && chars[end].is_ascii_alphanumeric() {
            end += 1;
        }
        break (end > chunk_start).then_some(end);
    };
    if sections == 0 {
        return None;
    }
    final_run
}

fn github_modern_match_at(chars: &[char], pos: usize) -> Option<usize> {
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if !starts_with_at(chars, pos, prefix) {
            continue;
        }
        let tail_start = pos + 4;
        let mut end = tail_start;
        while end < chars.len() && chars[end].is_ascii_alphanumeric() {
            end += 1;
        }
        return (end - tail_start >= 36).then_some(end);
    }
    None
}

fn github_legacy_match_at(chars: &[char], pos: usize) -> Option<usize> {
    let mut end = pos;
    while end < chars.len() && is_hex(chars[end]) {
        end += 1;
    }
    if end - pos != 40 {
        return None;
    }
    if chars.get(end).copied().is_some_and(is_legacy_glue) {
        return None;
    }
    Some(end)
}

/// Parse a PEM label's words at `i`: `word( SP word)*` closed by
/// ` PRIVATE KEY-----` or ` PRIVATE KEY BLOCK-----`, the
/// terminator-first transcription of `pii_impl::pem_marker_end`.
/// Returns the words' span and the index past the close.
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

/// The PEM span at `start`: `-----BEGIN `, the label grammar, any body
/// chars, then the first `-----END ` whose label parses AND spells the
/// same words. `truncate_through_eof` is the `pem_key_truncated` lane:
/// when the BEGIN header parses and no matching END exists, the match
/// runs through the end of the text.
fn pem_match_at(chars: &[char], start: usize, truncate_through_eof: bool) -> Option<usize> {
    const BEGIN: &str = "-----BEGIN ";
    const MARKER: &str = "-----END ";
    if !starts_with_at(chars, start, BEGIN) {
        return None;
    }
    let ((wstart, wend), mut k) = pem_label_at(chars, start + BEGIN.chars().count())?;
    while k + MARKER.chars().count() <= chars.len() {
        if starts_with_at(chars, k, MARKER)
            && let Some(((wstart2, wend2), end)) = pem_label_at(chars, k + MARKER.chars().count())
            && chars[wstart2..wend2] == chars[wstart..wend]
        {
            return Some(end);
        }
        k += 1;
    }
    truncate_through_eof.then_some(chars.len())
}

// --- the oracle's scan + splice (char space) ----------------------------

struct Hit {
    start: usize,
    end: usize,
    kind: SecretKind,
    /// The token head: the match's own bytes, or the grammar's constant
    /// label (`github` for the legacy 40-hex class, `PEM` for a block).
    head: String,
}

fn scan_of(s: &str, rules: SecretRules) -> Vec<Hit> {
    let chars: Vec<char> = s.chars().collect();
    let mut found = Vec::new();
    let mut i = 0usize;
    let truncate = rules.pem_key_truncated();
    let pem_enabled = rules.pem_key() || truncate;
    while i < chars.len() {
        let c = chars[i];
        let boundary = left_boundary_at(&chars, i);
        // The first HOLDING ENABLED grammar wins the position. Disabled
        // rows are skipped before their tail walk, matching production:
        // a discarded walk could otherwise rescan the suffix at every
        // later clean anchor. The later marker/legacy arms run only
        // after the enabled table rows.
        let mut hit: Option<(usize, SecretKind, &'static str)> = None;
        if boundary != LeftBoundary::Blocked {
            for row in VENDOR_ROWS {
                if boundary == LeftBoundary::Hyphen && !row.allows_hyphen_left {
                    continue;
                }
                if !starts_with_at(&chars, i, row.head) {
                    continue;
                }
                let Some(kind) = secret_kind_for(row.head, rules) else {
                    continue;
                };
                if let Some(end) = row_tail_end(&chars, i + row.head.chars().count(), row.tail) {
                    hit = Some((end, kind, row.head));
                    break;
                }
            }
            // The five `gh?_` heads keep this module's base62 tail class
            // (the 0.18 rule's pinned divergence); they are not rows.
            if hit.is_none() && c == 'g' && rules.github_token() {
                hit =
                    github_modern_match_at(&chars, i).map(|end| (end, SecretKind::GitHubToken, ""));
            }
            if hit.is_none()
                && boundary == LeftBoundary::Clean
                && matches!(c, 'B' | 'b')
                && rules.jwt_token()
            {
                hit = jwt_match_at(&chars, i).map(|end| (end, SecretKind::JwtToken, ""));
            }
            if hit.is_none() && rules.slack_token() && matches!(c, 'x' | 'X') {
                hit = slack_match_at(&chars, i).map(|end| (end, SecretKind::SlackToken, ""));
            }
            // The bare 40-hex class is tried ONLY when no prefixed or
            // marker grammar matched at this position and boundary is Clean.
            if hit.is_none()
                && boundary == LeftBoundary::Clean
                && rules.github_legacy_token()
                && is_hex(c)
                && (i == 0 || !is_legacy_glue(chars[i - 1]))
            {
                hit = github_legacy_match_at(&chars, i)
                    .map(|end| (end, SecretKind::GitHubLegacyToken, "github"));
            }
            if hit.is_none() && boundary == LeftBoundary::Clean && pem_enabled && c == '-' {
                hit = pem_match_at(&chars, i, truncate)
                    .map(|end| (end, SecretKind::PemPrivateKey, "PEM"));
            }
        }
        match hit {
            Some((end, kind, head)) => {
                // A row's head is the match's own bytes (its literal
                // length); the marker arms above pass their constant.
                let head = if head.is_empty() {
                    match kind {
                        SecretKind::GitHubToken => chars[i..i + 4].iter().collect(),
                        SecretKind::SlackToken => chars[i..i + 4].iter().collect(),
                        SecretKind::JwtToken => chars[i..i + 6].iter().collect(),
                        _ => String::new(),
                    }
                } else if matches!(
                    kind,
                    SecretKind::GitHubLegacyToken | SecretKind::PemPrivateKey
                ) {
                    head.to_owned()
                } else {
                    chars[i..i + head.chars().count()].iter().collect()
                };
                found.push(Hit {
                    start: i,
                    end,
                    kind,
                    head,
                });
                i = end;
            }
            None => i += 1,
        }
    }
    found
}

/// The token digest, spelled independently of the transform: sha256
/// (salt || matched) truncated to 12 lowercase hex chars (the pii
/// target's own hand-synced pin discipline).
fn token_digest(salt: &str, matched: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(matched.as_bytes());
    let digest = hasher.finalize();
    const_hex::encode(&digest.as_slice()[..6])
}

fn expected_secrets(
    s: &str,
    rules: SecretRules,
    salt: &str,
) -> (String, Vec<(usize, usize)>, [usize; SecretKind::ALL.len()]) {
    let chars: Vec<char> = s.chars().collect();
    let hits = scan_of(s, rules);
    let mut out = String::with_capacity(chars.len());
    let mut pos = 0usize;
    let mut spans = Vec::new();
    let mut counts = [0usize; SecretKind::ALL.len()];
    for hit in &hits {
        if hit.start > pos {
            out.extend(chars[pos..hit.start].iter());
        }
        let matched: String = chars[hit.start..hit.end].iter().collect();
        out.push_str(&hit.head);
        out.push('~');
        out.push_str(&token_digest(salt, &matched));
        spans.push((hit.start, hit.end));
        counts[hit.kind as usize] += 1;
        pos = hit.end;
    }
    out.extend(chars[pos..].iter());
    (out, spans, counts)
}

// --- the structured lane: per-grammar token skeletons --------------------

/// Which grammar a structured case spells.
#[derive(Clone, Copy, Debug, Arbitrary)]
enum Grammar {
    Slack,
    Aws,
    Stripe,
    GithubModern,
    GithubLegacy,
    /// Any canonical [`VENDOR_ROWS`] row, by index: every vendor tail
    /// shape (the dashed `whsec_` class, the segmented rows, the base64
    /// Azure class) and every hyphen flag, without duplicating the table.
    Vendor(u8),
    /// `Bearer eyJ…`: the JWT marker lane.
    Jwt,
}

/// Boundary-clean jitter alphabet: punctuation and CJK only — nothing
/// in the shared glue class, no `%`/`\` escape spellings, no dash — so
/// the surrounding jitter cannot change the explicit lead's boundary state
/// (the hostile-glue and escape shapes ride the raw lane).
const JITTER: &[u8] = " \t=,;:.!?()[]{}\"'`|\u{e9}\u{3042}\u{1f600}".as_bytes();
const DIGITS: &[u8] = b"0123456789";
const B62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const AWS_TAIL: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const HEX: &[u8] = b"0123456789abcdefABCDEF";

/// Spell `len` chars of `alphabet` from the entropy slice (deterministic
/// in the bytes; falls back to a cycling filler when it runs dry).
fn spell(entropy: &mut &[u8], alphabet: &[u8], len: usize) -> String {
    (0..len)
        .map(|k| match entropy.first() {
            Some(&e) => {
                *entropy = &entropy[1..];
                alphabet[e as usize % alphabet.len()] as char
            }
            None => alphabet[k % alphabet.len()] as char,
        })
        .collect()
}

/// A token-grammar-aware case: a complete per-grammar token skeleton
/// (valid head + tail structure) with boundary jitter, so complete
/// token spellings — digit-led Slack final sections included — occur at
/// meaningful rates rather than relying on flat-alphabet coincidence.
#[derive(Debug, Arbitrary)]
struct TokenCase {
    grammar: Grammar,
    /// Slack digit-section count bias and section width bias (and the
    /// vendor/JWT tail-width bias: `min - 1`, `min`, `min + 1`).
    sections: u8,
    width: u8,
    /// Slack final-run length bias.
    final_len: u8,
    /// Slack final run starts with a digit (the leak direction).
    digit_led: bool,
    pre_len: u8,
    post_len: u8,
    /// The char glued directly before the token: none (the clean case),
    /// a literal `'-'` (the hyphen arm), or a word byte (the blocked
    /// arm) — the three `LeftBoundary` states.
    lead: u8,
    entropy: Vec<u8>,
}

impl TokenCase {
    /// The bare token and the token in boundary-clean jitter: two
    /// inputs, both run through every rule lane.
    fn expand(self) -> (String, String) {
        let mut ent = self.entropy.as_slice();
        let token = match self.grammar {
            Grammar::Slack => {
                const HEADS: &[&str] = &[
                    "xoxb", "xoxp", "xoxa", "xoxo", "xoxs", "xoxr", "XOXB", "XOXP",
                ];
                let head = match ent.first() {
                    Some(&e) => {
                        ent = &ent[1..];
                        HEADS[e as usize % HEADS.len()]
                    }
                    None => HEADS[0],
                };
                let n_sections = 1 + (self.sections % 4) as usize;
                let section_width = 1 + (self.width % 13) as usize;
                let section_list: Vec<String> = (0..n_sections)
                    .map(|_| spell(&mut ent, DIGITS, section_width))
                    .collect();
                let final_width = 1 + (self.final_len % 40) as usize;
                let final_run = if self.digit_led {
                    spell(&mut ent, DIGITS, 1) + &spell(&mut ent, B62, final_width - 1)
                } else {
                    spell(&mut ent, B62, final_width)
                };
                format!("{head}-{}-{final_run}", section_list.join("-"))
            }
            Grammar::Aws => {
                let head = match ent.first() {
                    Some(&e) => {
                        ent = &ent[1..];
                        if e & 1 == 0 { "AKIA" } else { "ASIA" }
                    }
                    None => "AKIA",
                };
                format!("{head}{}", spell(&mut ent, AWS_TAIL, 16))
            }
            Grammar::Stripe => {
                const PREFIXES: &[&str] = &[
                    "sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_",
                ];
                let prefix = match ent.first() {
                    Some(&e) => {
                        ent = &ent[1..];
                        PREFIXES[e as usize % PREFIXES.len()]
                    }
                    None => PREFIXES[0],
                };
                let tail_width = 24 + (self.width % 24) as usize;
                format!("{prefix}{}", spell(&mut ent, B62, tail_width))
            }
            Grammar::GithubModern => {
                const PREFIXES: &[&str] = &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"];
                let prefix = match ent.first() {
                    Some(&e) => {
                        ent = &ent[1..];
                        PREFIXES[e as usize % PREFIXES.len()]
                    }
                    None => PREFIXES[0],
                };
                format!("{prefix}{}", spell(&mut ent, B62, 36))
            }
            Grammar::GithubLegacy => spell(&mut ent, HEX, 40),
            Grammar::Vendor(k) => {
                let row = &VENDOR_ROWS[k as usize % VENDOR_ROWS.len()];
                let mut token = String::from(row.head);
                match row.tail {
                    // One byte short of, at, and one byte over the pinned
                    // minimum: both the near-miss refusal and the match fire.
                    VTail::Run(min, class) => {
                        let width = min.saturating_sub(1) + (self.width % 3) as usize;
                        token.push_str(&spell(&mut ent, vclass_alphabet(class), width));
                    }
                    VTail::GuardedRun(min, class, unconditional) => {
                        // Exercise both the guarded minimum (`min - 1 / min /
                        // min + 1`) and the upper band: `floor - 1 / floor /
                        // floor + 1` when an unconditional floor exists (`w-`
                        // at 42/43/44), or a 43+ band (43/44/45) when every
                        // width stays guarded (`wa-`). Both scanners apply the
                        // guard, so the differential stays exact either way.
                        let slot = (self.width % 6) as usize;
                        let width = if slot < 3 {
                            min.saturating_sub(1) + slot
                        } else if let Some(floor) = unconditional {
                            floor.saturating_sub(1) + (slot - 3)
                        } else {
                            min.max(43) + (slot - 3)
                        };
                        token.push_str(&spell(&mut ent, vclass_alphabet(class), width));
                    }
                    VTail::Split(width, delim, min, first, second) => {
                        let first_width = width.saturating_sub(1) + (self.width % 3) as usize;
                        token.push_str(&spell(&mut ent, vclass_alphabet(first), first_width));
                        token.push(delim);
                        token.push_str(&spell(&mut ent, vclass_alphabet(second), min));
                    }
                }
                token
            }
            Grammar::Jwt => {
                // `Bearer` + space + `eyJ`, then the three maximal segments
                // (the marker consumed the first segment's own head).
                let mut token = String::from("Bearer eyJ");
                for seg in 0..3 {
                    let width = 8 + (self.width % 5) as usize;
                    token.push_str(&spell(&mut ent, vclass_alphabet(VClass::Key), width));
                    if seg < 2 {
                        token.push('.');
                    }
                }
                token
            }
        };
        let pre = spell(&mut ent, JITTER, (self.pre_len % 5) as usize);
        let post = spell(&mut ent, JITTER, (self.post_len % 5) as usize);
        let lead = match self.lead % 3 {
            0 => "",
            1 => "-",
            _ => "_",
        };
        (token.clone(), format!("{pre}{lead}{token}{post}"))
    }
}

/// One structured or raw case: the raw lane keeps the hostile shapes
/// (glue, escapes, partial spellings); the token lane guarantees
/// complete grammar spellings.
#[derive(Debug, Arbitrary)]
enum FuzzInput {
    Raw(String),
    Token(TokenCase),
}

fn run_lanes(s: &str) {
    let aws_slack = {
        let mut r = SecretRules::EMPTY;
        r |= SecretRules::AWS_ACCESS_KEY;
        r |= SecretRules::SLACK_TOKEN;
        r
    };
    let rules_lanes = [
        SecretRules::ALL,
        SecretRules::DEFAULT,
        aws_slack,
        SecretRules::STRIPE_KEY,
        SecretRules::GITHUB_TOKEN,
        SecretRules::GITHUB_PAT,
        SecretRules::GITHUB_LEGACY_TOKEN,
        SecretRules::PEM_KEY,
        SecretRules::PEM_KEY_TRUNCATED,
        SecretRules::AIRTABLE_TOKEN,
        SecretRules::SENDGRID_KEY,
        SecretRules::WEBHOOK_SECRET,
        SecretRules::HUGGINGFACE_TOKEN,
        SecretRules::GROQ_KEY,
        SecretRules::NPM_TOKEN,
        SecretRules::PYPI_TOKEN,
    ];
    for rules in rules_lanes {
        let (expected, spans, counts) = expected_secrets(s, rules, SECRETS_DEFAULT_SALT);
        let out = scrub_secrets(s, rules, SECRETS_DEFAULT_SALT);
        assert_eq!(
            out.as_ref(),
            expected.as_str(),
            "the secrets scrub diverged from the oracle for rules {:?}",
            rules
        );

        // The report-vs-scrub consistency + the span round-trip: the
        // report's text is the scrub's text, its per-kind counts are the
        // oracle's, and every span re-derives
        // a non-empty shape from the INPUT (one pass, input coords;
        // char indices here — the oracle's units).
        let rep = scrub_secrets_report(s, rules, SECRETS_DEFAULT_SALT);
        assert_eq!(rep.text, out.as_ref());
        assert_eq!(rep.kind_counts, counts, "kind counts for rules {rules:?}");
        // The spans tile the input and are exactly the oracle's. The
        // oracle scans char space, the report speaks byte offsets: map
        // the oracle's spans through one prefix sum.
        let mut byte_at = Vec::with_capacity(s.chars().count() + 1);
        let mut acc = 0usize;
        for c in s.chars() {
            byte_at.push(acc);
            acc += c.len_utf8();
        }
        byte_at.push(acc);
        let byte_spans: Vec<(usize, usize)> = spans
            .iter()
            .map(|&(start, end)| (byte_at[start], byte_at[end]))
            .collect();
        assert_eq!(
            rep.spans
                .iter()
                .map(|span| (span.start, span.end))
                .collect::<Vec<_>>(),
            byte_spans,
            "the report's spans diverged from the oracle for rules {rules:?}"
        );
        let mut cursor = 0usize;
        let mut rebuilt = String::new();
        for span in &rep.spans {
            assert!(span.start >= cursor);
            assert!(span.start < span.end);
            rebuilt.push_str(&s[cursor..span.start]);
            rebuilt.push_str(&s[span.start..span.end]);
            cursor = span.end;
        }
        rebuilt.push_str(&s[cursor..]);
        assert_eq!(rebuilt, s, "the report's spans do not tile the input");

        // Strict idempotence: the second pass is the identity object.
        let once = out.into_owned();
        let twice = scrub_secrets(&once, rules, SECRETS_DEFAULT_SALT);
        assert!(
            matches!(twice, Cow::Borrowed(_)) && twice == once,
            "scrub_secrets is not idempotent for rules {:?} on {s:?}",
            rules
        );
    }
}

fuzz_target!(|input: FuzzInput| {
    match input {
        FuzzInput::Raw(s) => run_lanes(&s),
        FuzzInput::Token(case) => {
            let (token, jittered) = case.expand();
            run_lanes(&token);
            run_lanes(&jittered);
        }
    }
});
