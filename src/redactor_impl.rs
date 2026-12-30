//! The declarative, zero-regex, backtracking-free redaction engine behind
//! `tors.CompiledRedactor`: application-specific redaction patterns compiled
//! once from a closed rule vocabulary, scanned in one detached pass per rule,
//! and replayed as fail-closed spans. This module also re-exports
//! [`CompiledKeyMatcher`] and [`LimitedKeyMatcher`] (with their option, mode,
//! case-fold, limit-policy, and budget definitions) alongside [`RedactorError`]
//! and [`RedactorErrorKind`].
//!
//! # Why a vocabulary instead of regexes
//!
//! The consumers this replaces (TaskQ, Warden, Cennan, WFA) each hand-roll
//! a chain of Python `re` substitutions. Every one of those chains is a
//! GIL hold and a backtracking surface, and their overlap/allowlist
//! handling differs per site — the direction of failure nobody can audit.
//! A closed vocabulary of seven rule kinds (`builtin`, `prefix`, `segment`,
//! `context`, `kv`, `literals`, `url`), each compiled to an explicit
//! finite-state walker, keeps the pipeline's precedence rules the engine's,
//! not each
//! caller's, and its scans free of regex backtracking.
//!
//! - `builtin` invokes one built-in rule or namespace preset atomically
//!   (`log:<rule>`, `secret:<rule>`, `pii:<rule>`, or a family spelling such
//!   as `log:all`): the same span scanners the free functions use, asked for
//!   the byte spans they would redact rather than for the rewritten text.
//! - `prefix` is one aho-corasick automaton over the rule's prefixes plus
//!   a charset-bounded tail walk (the `sk-…`, `SG.…`, `pat…` shape).
//! - `segment` is a bounded sequence of literal/run/delimited/repeat
//!   segments walked from an explicit start position, with boundaries
//!   checked at both ends (the `/seg/seg` path and `123 Main Street`
//!   shapes).
//! - `context` is one aho-corasick automaton over trigger phrases plus a
//!   horizontal-only separator budget and a value-segment walk (the
//!   `mrn 12345678`, `DOB: 02/29/2024` shape).
//! - `kv` is one `memchr2(b'=', b':')` pass that resolves the key at each
//!   delimiter with `CompiledKeyMatcher`'s engine (the same canonicalization,
//!   folding, camelCase, and separator equivalence the standalone matcher
//!   uses, asked which registered key ends there) and reads the value
//!   forwards (the `password=…` shape, with `exact`/`segment`/`substring` key
//!   matching, four anchors, optional spaces around the delimiter and five
//!   quote modes).
//! - `literals` is one Aho-Corasick automaton over a runtime set of literal
//!   strings (known secrets, hostnames, customer identifiers), read
//!   start-ordered and longest-first at each start so a literal nested inside
//!   a longer one is suppressed rather than reported beside it.
//! - `url` is the RFC 3986 ASCII URL scanner in `url_scan_impl`: one forward
//!   walk anchored on `://` over the configured schemes, reporting each whole
//!   URL token, with `allow_hosts` exempting a token whose host the operator
//!   named.
//!
//! Every pass visits each byte a bounded number of times: the
//! `aho-corasick` walks are linear, `kv`'s delimiter loop is linear in the
//! delimiters (plus a bounded backward canonicalization no longer than the
//! longest registered key, over one reused scratch buffer), and every maximal
//! charset run — a prefix
//! tail, a segment run, a delimited part — goes through one per-scan memo.
//! A memo slot answers from a constant-size sparse record until the work it
//! has charged passes a budget proportional to the text, then promotes once
//! to a dense index that answers every later query in one lookup. So a run is
//! walked a bounded number of times and a chain of parts is walked a bounded
//! number of times for the whole scan, whatever order candidates ask in, and a
//! scan that only probes a few positions pays no O(n) table at all.
//! A rule scan without the builtin log rules' memo-backed anchor handoffs is
//! therefore O(n), and a stage is O(n · rules) for a fixed compiled spec;
//! those cold memo-backed handoff chains are O(n log n). A `literals` rule
//! also does work per reported candidate, so heavily nested spellings increase
//! per-position work even though the horizon bounds buffered starts.
//!
//! No host callback, no regex engine, no new dependency: `aho-corasick`
//! and `memchr` are already direct dependencies of the redaction family,
//! and the nine validators are closed pure-Rust predicates (`luhn`,
//! `iban_mod97`, `ipv4`, `us_ssn` reuse `pii_impl`'s, the one place those
//! checksums live).
//!
//! # The pipeline
//!
//! Rules carry a `stage` (`0..=3`) and the stages run in order, each one
//! scanning the previous stage's output. Inside one stage the order is
//! fixed:
//!
//! 1. generate candidates (per rule, ascending rule index);
//! 2. drop empty spans;
//! 3. apply `allow_exact` / `allow_prefixes` (to a `kv` candidate's inner
//!    value, otherwise to the candidate's full text) and a `url` rule's
//!    `allow_hosts` exemptions, always against the original stage text;
//! 4. apply the rule's validator to the captured sub-span when the rule
//!    defines one, the full span otherwise, reading the bytes of the lane
//!    the candidate was found in;
//! 5. resolve overlaps;
//! 6. splice once.
//!
//! Steps 3 and 4 are filters BEFORE resolution, which is the security
//! property this engine exists for: an allowlisted or checksum-invalid
//! higher-priority candidate can never swallow a valid lower-priority
//! secret that overlaps it — it is simply not a candidate by the time
//! overlaps are resolved.
//!
//! # Fail-closed overlap resolution
//!
//! Overlapping survivors within one stage are grouped by their provisional
//! match union `[min(start)..max(end)]`. The cluster's metadata (rule, label,
//! replacement, and `counts` entry) comes from its **winning** candidate,
//! ranked by `(priority desc, original span length desc, original start asc,
//! rule index asc, capture length desc)`.
//!
//! Two narrow same-value cases resolve as alternative recognizers for one
//! field and emit the winning candidate's own match geometry instead of the
//! cluster union:
//!
//! - every candidate in the cluster is a `context` rule with
//!   `redact_target = Value` and a non-empty value capture, and all share the
//!   same value start (`cap.start`); or
//! - every candidate in the cluster is a capture-targeting `kv` rule
//!   (`preserve_key = true` or `mask_capture`, excluding `drop`) and all share
//!   the exact same non-empty value capture and closing boundary (`cap` and
//!   `end`).
//!
//! Before clustering, a nested log-builtin candidate that starts at its anchor
//! frame's value boundary is dropped when an outranking surviving log-builtin
//! candidate fully covers that anchor frame and either covers the nested
//! candidate whole or ends at a `&` query separator before its fail-closed
//! tail, matching the canonical pass chain erasing the nested anchor. Each
//! candidate's filters have already run, so an exempt outer owner cannot hide
//! the nested credential.
//!
//! Membership still uses the provisional union while scanning, so any
//! incompatible candidate that overlaps even a losing alternative's tail
//! joins the cluster and forces the ordinary fail-closed union for the whole
//! cluster. Folded provenance narrows those cases: a fold-only candidate (no
//! raw provenance) never forms a same-value alternative with a raw-lane or
//! projected obligation, so mixed clusters fall back to the fail-closed union;
//! a projected raw-shadow obligation keeps its authority when it outranks a
//! competing candidate, and a candidate that displaces it must cover the
//! obligation's capture; at equal priority a fold-widened alternative whose geometry changed
//! under folding may replace the raw winner only when its capture covers the
//! losing capture (higher priority still outranks geometry). In every
//! non-alternative cluster, the union `[min(start)..max(end)]`
//! is redacted whole whenever the union expanded past the winning candidate,
//! or whenever any losing candidate's redaction window falls outside the
//! winner's capture (except an exact same-span full-match override against a
//! non-empty capture, which applies only to a candidate from the same lane and
//! never to a projected obligation). A `token` replacement digests the rendered window, and
//! a `mask_capture` replacement whose union expanded or failed capture
//! coverage masks the whole union rather than trusting a frame that no longer
//! covers every secret in the cluster.
//!
//! `scrub_folded` runs that pipeline per stage: fold the stage input, detect
//! over the folded text, and filter, resolve and splice, mapping each
//! surviving candidate back to the stage input's offsets before containment
//! and the splice, so an evasion fold can reveal a secret but can never
//! rewrite unrelated output. Each lane validates the bytes it scanned: the
//! folded lane validates the folded capture, and both lanes run the allowlist
//! against the original stage text. Detection is the
//! union of that folded lane and a direct scan of the stage input, because a
//! fold is lossy: it drops whitespace, controls, and invisible scalars and
//! expands NFKC sequences, any of which can be the boundary, separator, or
//! validator-clean span the raw text relied on. The folded scans are
//! therefore monotonic over the raw ones — a fold can reveal a match, never
//! hide one. An identity fold skips the offset tables and the second lane.
//! Only a stage after a splice refolds: a stage that replaces nothing leaves
//! the text unchanged, so every later stage would fold the same bytes.
//! Resolved `find_spans_folded` reports that very pass, mapped back to the
//! input, so its spans and the redaction cannot disagree.
//! `contains_folded` is the same fold-then-detect union answering only the
//! fire predicate: one fold serves every stage, because a stage that fires
//! nothing splices nothing. `matched_labels` and `matched_labels_folded`
//! answer the classification those predicates imply: the sorted,
//! deduplicated `label` of every rule that fires, from the same fire walk.
//! The outer walk collects no report span list, performs no per-scan label
//! sort, and allocates no Rust label strings (builtin detectors still run
//! their own scan internally).
//!
//! # Caps
//!
//! Compile time refuses a spec that reaches past the engine's budgets
//! (256 rules, 64 KiB of total spec bytes counting the overflow
//! replacement, 16 segments per rule, 32 separator bytes, 128 allowlist
//! entries, 32 schemes of at most 64 bytes, 128 `allow_hosts` entries, and
//! every named literal non-empty); runtime refuses to answer
//! past `max_input_chars` or `max_spans` instead of silently truncating a
//! report.
//!
//! Non-thrashing scans allocate zero dense memo bytes. When a rule's sparse
//! walk budget is exceeded on adversarial or repetitive text, a thrashing slot
//! promotes at most once per rule scan to a transient dense table (`~4N` bytes
//! per promoted charset `RunTable`, `~4N` per promoted `OverlapSuffix`, and up
//! to `~12N` per promoted `DisjointSuffix` for inputs `< 4 GiB`, dropped as
//! soon as that rule finishes) to keep run resolution O(N).
//! Operators bounding worst-case transient memory on untrusted multi-MiB
//! inputs should set `max_input_chars` (default `None`).
//!
//! [`LimitPolicy::Redact`] turns exactly the four bounded-work refusals
//! (input, character, span, and round limits) into a fail-closed answer:
//! `scrub` returns the configured replacement and `contains` answers `true`,
//! while `find_spans`, `find_spans_folded`, `scrub_report`, `matched_labels`,
//! and `matched_labels_folded` still refuse, because a report or
//! classification that cannot be completed must never look clean. Every other
//! refusal — a `Refused`, such as `fold_fullstop` without an NFKC mode — is a
//! bad argument and always propagates.
//!
//! The policy type and the input cap's scalar count come from
//! `limit_impl`, the module the standalone scrubbers share, so both engines
//! answer a limit the same way; [`LimitPolicy`] is re-exported here to keep
//! `tors::redactor_impl::LimitPolicy` the one public path.
//!
//! # Bounded rounds
//!
//! `max_rounds` (default `1`, refused outside `1..=`[`MAX_ROUNDS`]) repeats
//! the four stages until a round makes no changing edits (cancelling edits
//! across or within stages do not count as converged), so a rule at a later stage
//! that produces what an earlier stage consumes still converges. One round is
//! one pass, and `max_rounds = 1` is the single pass every earlier release
//! shipped: no confirmation scan, no growth ceiling, no second look.
//!
//! A later round keeps only the spans whose replacement differs from the bytes
//! it replaces, which is what makes a self-idempotent rule (`kv` with
//! `preserve_key`, `log:uri_userinfo`) cheap to repeat: its region stays
//! verbatim, so it records no span, charges no `max_spans`, and keeps the
//! printability mask around it intact. A round that changes nothing ends the
//! scan with success; the last allowed round is followed by one non-recording
//! confirmation pass, so a text still changing at the cap refuses with
//! [`RedactorErrorKind::RoundLimitExceeded`] instead of returning output that
//! is not a fixed point.
//!
//! A later round also proves the text stays inside a fixed growth ceiling,
//! `max(8N, 64 KiB, 2 * L0)` for `N` input bytes and `L0` bytes after the first
//! round, before it copies each slice. That is what stops `a -> aa` from
//! doubling without bound. `max_input_chars` stays an input-admission limit,
//! so a legitimate expansion (a 95-scalar input converging to 106) is never
//! refused for outgrowing a cap it was admitted under.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use memchr::memchr2_iter;

use crate::char_class_impl::is_python_space;
use crate::fold_impl::{self, PrintabilityMask};
use crate::key_matcher_impl::{KeyScanScratch, KvSuffixHit, is_key_continue};
use crate::limit_impl;
use crate::pii_impl::{self, PiiRules};
use crate::redactor_error::Result;
use crate::scrub_impl::{
    ANCHOR_FAMILY_API_KEY, ANCHOR_FAMILY_AUTH_LEGACY, ANCHOR_FAMILY_AUTH_STRICT,
    ANCHOR_FAMILY_COOKIE, ANCHOR_FAMILY_OAUTH, ANCHOR_FAMILY_PEM, AllowMatch, AnchorFrame,
    AnchorScanMemo, LogRule, PreparedFoldedAnchors, PreservedAnchors, RuleSet,
    active_anchor_frames, header_left_boundary_ok, is_inside_exempt_region,
    legacy_hyphen_suffix_frame_end, merge_exempt_regions, preserved_anchor_frame_end_with_memo,
    preserved_anchor_raw_frame_valid, preserved_anchor_spans_split,
};
use crate::secret_impl::SecretRules;
use crate::url_scan_impl::{UrlScanner, UrlSpan};

pub use crate::key_matcher_impl::{
    CompiledKeyMatcher, KeyCaseFold, KeyMatcherLimitPolicy, KeyMatcherOptions, KeyMode,
    LimitedKeyMatcher, MAX_KEY_MATCHER_BYTES, MAX_KEY_MATCHER_KEYS,
};
pub use crate::limit_impl::{LIMIT_POLICY_NAMES, LimitPolicy, MAX_BINDING_INTEGER};
pub use crate::redactor_error::{MAX_SPEC_BYTES, RedactorError, RedactorErrorKind};

/// The `rule` schema's `kind` discriminants, in documentation order.
pub const RULE_KIND_NAMES: &[&str] = &[
    "builtin", "prefix", "segment", "context", "kv", "literals", "url",
];
/// The `segment` schema's `kind` discriminants, in documentation order.
pub const SEGMENT_KIND_NAMES: &[&str] = &["literal", "run", "delimited", "repeat"];
/// The `replace` descriptor's `mode` discriminants, in documentation order.
pub const REPLACE_MODE_NAMES: &[&str] = &["literal", "template", "token", "drop", "mask_capture"];

/// The `Replace.token` domain-separation salt `salt=None` resolves to: a
/// distinct tag from every other tors surface's digest, so a compiled
/// redactor's tokens can never be cross-referenced against `scrub_pii`'s.
pub const REDACTOR_DEFAULT_SALT: &str = "tors/compiled_redactor/v1";

/// The most rules one compiled redactor may carry.
pub const MAX_RULES: usize = 256;
/// The most segments one `segment`/`context` rule may carry.
pub const MAX_SEGMENTS: usize = 16;
/// The most separator bytes one `context` rule's `sep_chars` may carry.
pub const MAX_SEP_BYTES: usize = 32;
/// The most entries one `allow_prefixes`/`allow_exact` list may carry.
pub const MAX_ALLOWLIST: usize = 128;
/// The most items one `Repeat` segment may ask for.
pub const MAX_REPEAT: usize = 16;
/// The most convergence rounds one compiled redactor may be configured with;
/// the same cap the standalone scrubbers' fixed-point chains use.
pub const MAX_ROUNDS: usize = 32;

// --- charsets and boundaries ---------------------------------------------

/// An ASCII byte class a run or part consumes. The named sets are the
/// documented vocabulary; `Custom` is a caller's explicit char set (non-empty
/// ASCII only, so a multi-byte scalar can never be split by a run). A
/// directly constructed `Custom` that violates this is refused when a
/// redactor compiles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Charset {
    Alnum,
    Alpha,
    Digits,
    Hex,
    UpperAlnum,
    Token,
    TokenDot,
    Base64,
    PathSeg,
    NonWsDelim,
    Custom(String),
}

impl Charset {
    /// The named sets, in documentation order.
    pub const NAMES: [&'static str; 10] = [
        "alnum",
        "alpha",
        "digits",
        "hex",
        "upper_alnum",
        "token",
        "token_dot",
        "base64",
        "path_seg",
        "non_ws_delim",
    ];

    /// The set one of [`Self::NAMES`] names.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "alnum" => Self::Alnum,
            "alpha" => Self::Alpha,
            "digits" => Self::Digits,
            "hex" => Self::Hex,
            "upper_alnum" => Self::UpperAlnum,
            "token" => Self::Token,
            "token_dot" => Self::TokenDot,
            "base64" => Self::Base64,
            "path_seg" => Self::PathSeg,
            "non_ws_delim" => Self::NonWsDelim,
            _ => return None,
        })
    }

    /// A caller's explicit char set: non-empty, ASCII only (a non-ASCII
    /// byte class could split a scalar, which no rule may do).
    pub fn from_chars(chars: &str) -> Option<Self> {
        if chars.is_empty() || !chars.is_ascii() {
            return None;
        }
        Some(Self::Custom(chars.to_owned()))
    }

    /// Is `b` in the class's byte-level membership test? `non_ws_delim`
    /// accepts non-ASCII bytes here; its actual run walker decodes complete
    /// scalars so Unicode whitespace still terminates the run.
    pub fn contains(&self, b: u8) -> bool {
        match self {
            Self::Alnum => b.is_ascii_alphanumeric(),
            Self::Alpha => b.is_ascii_alphabetic(),
            Self::Digits => b.is_ascii_digit(),
            Self::Hex => b.is_ascii_hexdigit(),
            Self::UpperAlnum => b.is_ascii_digit() || b.is_ascii_uppercase(),
            Self::Token => b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'),
            Self::TokenDot => b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'),
            Self::Base64 => b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='),
            Self::PathSeg => b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'),
            Self::NonWsDelim => {
                !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
                    && !matches!(b, b',' | b';' | b'"' | b'\'' | b'\\')
            }
            Self::Custom(chars) => chars.as_bytes().contains(&b),
        }
    }

    /// Bytes retained by this charset in the compiled spec.
    fn spec_bytes(&self) -> usize {
        match self {
            Self::Custom(chars) => chars.len(),
            _ => 0,
        }
    }
}

/// A validated charset normalized once at compile time. Byte membership is
/// one bit test in a fixed 256-bit set, and equality compares the fixed-size
/// value (four words, never the configured string), so `RunTable` slots and
/// `DelimitedKey` keys compare in constant time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CompiledCharset {
    bits: [u64; 4],
    /// `non_ws_delim` is the one scalar-aware class: its `contains_char`
    /// reads Python whitespace rather than the byte bitmap.
    unicode_ws_delim: bool,
}

impl CompiledCharset {
    /// Validate and normalize a spec charset. `field` names the offending
    /// rule field in the fail-closed refusal; the configured length must be
    /// charged by the caller before this normalization deduplicates bytes.
    fn compile(charset: &Charset, field: &str) -> Result<Self> {
        let mut bits = [0u64; 4];
        let unicode_ws_delim = match charset {
            Charset::Custom(chars) => {
                if chars.is_empty() || !chars.is_ascii() {
                    return Err(RedactorError::new(format!(
                        "{field} must be non-empty and ASCII only"
                    )));
                }
                for &byte in chars.as_bytes() {
                    bits[usize::from(byte) >> 6] |= 1u64 << (usize::from(byte) & 63);
                }
                false
            }
            named => {
                for byte in 0u8..=255 {
                    if named.contains(byte) {
                        bits[usize::from(byte) >> 6] |= 1u64 << (usize::from(byte) & 63);
                    }
                }
                matches!(named, Charset::NonWsDelim)
            }
        };
        Ok(Self {
            bits,
            unicode_ws_delim,
        })
    }

    /// Is `b` in the class? One bit test.
    #[inline]
    fn contains(&self, b: u8) -> bool {
        (self.bits[usize::from(b) >> 6] >> (usize::from(b) & 63)) & 1 != 0
    }

    /// Is the scalar in the class? A non-ASCII scalar is outside every
    /// ASCII class; `non_ws_delim` is the one Unicode-aware class: its name
    /// means Python `\\s` whitespace, including its four file-separator
    /// controls beyond Rust's Unicode `White_Space` property.
    fn contains_char(&self, c: char) -> bool {
        if self.unicode_ws_delim {
            return !is_python_space(c) && !matches!(c, ',' | ';' | '"' | '\'' | '\\');
        }
        let mut buf = [0u8; 4];
        c.encode_utf8(&mut buf)
            .as_bytes()
            .iter()
            .all(|&b| self.contains(b))
    }
}

/// A rule's left/right anchor. The boundary holds when the adjacent scalar
/// is NOT in the set (`none` always holds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Boundary {
    None,
    Word,
    Token,
    Exclude(Charset),
}

impl Boundary {
    /// The named boundaries, in documentation order.
    pub const NAMES: [&'static str; 3] = ["none", "word", "token"];

    /// A named boundary, or `None` for anything else.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "none" => Self::None,
            "word" => Self::Word,
            "token" => Self::Token,
            _ => return None,
        })
    }
}

/// A spec boundary validated and normalized at compile time; the compiled
/// rules hold only this form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompiledBoundary {
    None,
    Word,
    Token,
    Exclude(CompiledCharset),
}

impl CompiledBoundary {
    /// Validate and normalize a spec boundary, returning it and the
    /// configured charset bytes it charges before normalization.
    fn compile(boundary: Boundary, field: &str) -> Result<(Self, usize)> {
        Ok(match boundary {
            Boundary::None => (Self::None, 0),
            Boundary::Word => (Self::Word, 0),
            Boundary::Token => (Self::Token, 0),
            Boundary::Exclude(charset) => {
                let bytes = charset.spec_bytes();
                let compiled =
                    CompiledCharset::compile(&charset, &format!("{field} exclude charset"))?;
                (Self::Exclude(compiled), bytes)
            }
        })
    }

    /// Is `c` a member of the boundary's class?
    fn excludes(&self, c: char) -> bool {
        match self {
            Self::None => false,
            // `word` and `token` are the ASCII classes the boundaries
            // spell; a non-ASCII scalar is outside both (Python's `\b`
            // reads a Unicode letter as a word char, but a redaction
            // anchor is ASCII by contract and the difference only ever
            // widens a match, never narrows one).
            Self::Word => c == '_' || c.is_ascii_alphanumeric(),
            Self::Token => c == '_' || c == '-' || c.is_ascii_alphanumeric(),
            Self::Exclude(charset) => charset.contains_char(c),
        }
    }

    fn holds_before(&self, text: &str, start: usize) -> bool {
        match self {
            Self::None => true,
            _ => start == 0 || !self.excludes(prev_char(text, start)),
        }
    }

    fn holds_after(&self, text: &str, end: usize) -> bool {
        match self {
            Self::None => true,
            _ => match next_char(text, end) {
                None => true,
                Some(c) => !self.excludes(c),
            },
        }
    }
}

fn prev_char(text: &str, pos: usize) -> char {
    text[..pos].chars().next_back().unwrap_or('\0')
}

fn next_char(text: &str, pos: usize) -> Option<char> {
    text[pos..].chars().next()
}

// --- segments ------------------------------------------------------------

/// One segment of a `segment`/`context` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seg {
    Literal {
        value: String,
        case_insensitive: bool,
        capture: bool,
    },
    /// A charset run. `maximal` consumes the whole run (up to `max`), so a
    /// following segment must match right after it; `maximal = false`
    /// consumes exactly `min` (a fixed-width field). Both are one forward
    /// walk with no backtracking.
    Run {
        charset: Charset,
        min: usize,
        max: Option<usize>,
        maximal: bool,
        capture: bool,
    },
    /// `part (delim part)*`: a delimiter-separated run. The delimiter only
    /// belongs to the match when another part follows it, so a trailing
    /// delimiter is consumed only under `trailing_delim`.
    Delimited {
        delim: u8,
        charset: Charset,
        min_parts: usize,
        max_parts: Option<usize>,
        min_part_len: usize,
        max_part_len: Option<usize>,
        trailing_delim: bool,
        capture: bool,
    },
    /// `item (sep? item)*` bounded to `min..=max` iterations. `sep = None`
    /// concatenates the items (a repetition of fixed-width fields); a
    /// zero-width item never repeats, so the walk always advances.
    Repeat {
        item: Box<Seg>,
        min: usize,
        max: usize,
        sep: Option<String>,
        capture: bool,
    },
}

/// A spec segment validated and normalized at compile time; the compiled
/// rules hold only this form, so no scan touches a spec `Charset`.
#[derive(Clone, Debug)]
enum CompiledSeg {
    Literal {
        value: String,
        case_insensitive: bool,
        capture: bool,
    },
    Run {
        charset: CompiledCharset,
        min: usize,
        max: Option<usize>,
        maximal: bool,
        capture: bool,
    },
    Delimited {
        delim: u8,
        charset: CompiledCharset,
        min_parts: usize,
        max_parts: Option<usize>,
        min_part_len: usize,
        max_part_len: Option<usize>,
        trailing_delim: bool,
        capture: bool,
    },
    Repeat {
        item: Box<CompiledSeg>,
        min: usize,
        max: usize,
        sep: Option<String>,
        capture: bool,
    },
}

impl CompiledSeg {
    fn capture(&self) -> bool {
        match self {
            Self::Literal { capture, .. }
            | Self::Run { capture, .. }
            | Self::Delimited { capture, .. }
            | Self::Repeat { capture, .. } => *capture,
        }
    }

    /// Whether this segment or any nested Repeat item asks to capture.
    /// Repeat matching produces one span for the whole repetition, so an
    /// item-level capture has no unambiguous meaning and must not be ignored.
    fn has_capture(&self) -> bool {
        self.capture()
            || match self {
                Self::Repeat { item, .. } => item.has_capture(),
                _ => false,
            }
    }

    /// Match this segment at `pos`, ignoring capture flags (a Repeat's
    /// items never capture; the Repeat's own flag captures its span).
    fn match_end(&self, bytes: &[u8], pos: usize, memo: &mut RunMemo<'_>) -> Option<usize> {
        match self {
            Self::Literal {
                value,
                case_insensitive,
                ..
            } => {
                let end = pos.checked_add(value.len())?;
                let slice = bytes.get(pos..end)?;
                if *case_insensitive {
                    slice.eq_ignore_ascii_case(value.as_bytes()).then_some(end)
                } else {
                    (slice == value.as_bytes()).then_some(end)
                }
            }
            Self::Run {
                charset,
                min,
                max,
                maximal,
                ..
            } => {
                // A maximal run consumes the whole class run (capped by
                // `max`); a bounded one consumes exactly `min`, leaving the
                // caller's next segment to decide the rest. Both are
                // deterministic — no backtracking — and the memo resolves a
                // run's end in O(1) after its first walk.
                let available = memo.end(charset, pos) - pos;
                if available < *min {
                    return None;
                }
                let mut end = if *maximal {
                    let count = match max {
                        Some(limit) => available.min(*limit),
                        None => available,
                    };
                    pos + count
                } else {
                    pos + *min
                };
                if !memo.text().is_char_boundary(end) {
                    if !*maximal {
                        return None;
                    }
                    end = floor_char_boundary(memo.text(), end);
                }
                if end - pos < *min { None } else { Some(end) }
            }
            Self::Delimited {
                delim,
                charset,
                min_parts,
                max_parts,
                min_part_len,
                max_part_len,
                trailing_delim,
                ..
            } => memo.match_delimited(
                pos,
                *delim,
                charset,
                *min_part_len,
                *max_part_len,
                DelimitedWindow {
                    min_parts: *min_parts,
                    max_parts: *max_parts,
                    trailing_delim: *trailing_delim,
                },
            ),
            Self::Repeat {
                item,
                min,
                max,
                sep,
                ..
            } => {
                let sep = sep.as_deref().map(str::as_bytes);
                let mut at = pos;
                let mut count = 0usize;
                while count < *max {
                    let mut next_at = at;
                    if count > 0
                        && let Some(sep) = sep
                    {
                        let sep_end = at.checked_add(sep.len())?;
                        if bytes.get(at..sep_end) != Some(sep) {
                            break;
                        }
                        next_at = sep_end;
                    }
                    let Some(item_end) = item.match_end(bytes, next_at, memo) else {
                        break;
                    };
                    if item_end == next_at {
                        // A zero-width item can never make progress.
                        break;
                    }
                    at = item_end;
                    count += 1;
                }
                if count < *min { None } else { Some(at) }
            }
        }
    }

    /// Match this segment at `pos` and report its own capture span when it
    /// carries one.
    fn match_at(
        &self,
        bytes: &[u8],
        pos: usize,
        memo: &mut RunMemo<'_>,
    ) -> Option<(usize, Option<(usize, usize)>)> {
        let end = self.match_end(bytes, pos, memo)?;
        let cap = self.capture().then_some((pos, end));
        Some((end, cap))
    }
}

/// Bytes of walking one memo slot may charge before it pays for a transient
/// dense table (`~4N` bytes per promoted charset `RunTable`, `~4N` per
/// promoted `OverlapSuffix`, up to `~12N` per promoted `DisjointSuffix` for
/// inputs `< 4 GiB`, dropped when the rule scan finishes). Above this budget
/// the table costs less than the walking it replaces and preserves O(N) DoS
/// immunity; below it the sparse bookkeeping stays a bounded constant per slot
/// with zero dense allocation. Operators bounding peak transient memory on
/// untrusted multi-MiB inputs should set `max_input_chars`.
const MIN_MEMO_BUDGET: usize = 4096;

/// The index a slot table holds where it has no answer.
const NO_INDEX: usize = usize::MAX;

/// A per-position index table: packed into `u32` whenever the scan's text is
/// shorter than `u32::MAX` bytes (4 bytes per position instead of 8), with a
/// seamless `usize` fallback above, so a dense memo is half the size of a
/// `usize`-backed table.
enum IndexBuf {
    Packed(Vec<u32>),
    Wide(Vec<usize>),
}

impl IndexBuf {
    fn new(len: usize, value: usize, compact: bool) -> Self {
        if compact {
            Self::Packed(vec![pack(value); len])
        } else {
            Self::Wide(vec![value; len])
        }
    }

    fn with_capacity(capacity: usize, compact: bool) -> Self {
        if compact {
            Self::Packed(Vec::with_capacity(capacity))
        } else {
            Self::Wide(Vec::with_capacity(capacity))
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Packed(table) => table.len(),
            Self::Wide(table) => table.len(),
        }
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        match self {
            Self::Packed(table) => table.capacity(),
            Self::Wide(table) => table.capacity(),
        }
    }

    fn get(&self, index: usize) -> usize {
        match self {
            Self::Packed(table) => table.get(index).map_or(NO_INDEX, |&value| unpack(value)),
            Self::Wide(table) => table.get(index).copied().unwrap_or(NO_INDEX),
        }
    }

    fn set(&mut self, index: usize, value: usize) {
        match self {
            Self::Packed(table) => table[index] = pack(value),
            Self::Wide(table) => table[index] = value,
        }
    }

    fn push(&mut self, value: usize) {
        match self {
            Self::Packed(table) => table.push(pack(value)),
            Self::Wide(table) => table.push(value),
        }
    }
}

fn pack(value: usize) -> u32 {
    if value == NO_INDEX {
        return u32::MAX;
    }
    u32::try_from(value).expect("packed tables only hold indices of a text shorter than u32::MAX")
}

fn unpack(value: u32) -> usize {
    if value == u32::MAX {
        NO_INDEX
    } else {
        value as usize
    }
}

/// One charset's run cache. Sparse — one remembered run, no heap — until the
/// bytes it walks pass the scan budget, then a dense backward run-end table
/// that answers every further query for that charset in one lookup.
enum RunSlot {
    Sparse {
        /// Bounds of the last run resolved, kept so neighbouring and
        /// retreating queries resolve without re-walking it.
        last: Option<(usize, usize)>,
        /// Bytes this slot has walked resolving runs.
        scanned: usize,
    },
    Dense(IndexBuf),
}

impl RunSlot {
    fn dense(&self) -> Option<&IndexBuf> {
        match self {
            Self::Dense(table) => Some(table),
            Self::Sparse { .. } => None,
        }
    }
}

/// The per-scan charset run table: one lazily-filled slot per distinct run
/// charset in the rule. A slot answers from its sparse memo until the walking
/// it charges passes the scan budget, then promotes once to a dense table — so
/// the whole scan walks each run a bounded number of times, whatever order its
/// candidates ask in, and pays at most one O(text) pass per charset it actually
/// thrashes.
struct RunTable<'a> {
    /// The rule's distinct normalized run charsets, borrowed from the
    /// compiled rule so one scan never clones or re-normalizes them.
    charsets: &'a [CompiledCharset],
    /// One lazily filled cache per entry of `charsets`.
    slots: Vec<RunSlot>,
    /// The scan's text. The one Unicode-aware class (`non_ws_delim`) decodes
    /// scalars, so it needs a `&str`; re-deriving one from the byte slice at
    /// every run walk would re-validate the WHOLE buffer per candidate — an
    /// O(text) cost at every candidate start, the quadratic shape this memo
    /// exists to remove.
    text: &'a str,
    /// Bytes of run walking one slot may charge before it goes dense.
    budget: usize,
    /// Test-only accounting: bytes walked and dense tables built, so the
    /// complexity tests can pin the budget and the one-way promotion.
    #[cfg(test)]
    scanned: usize,
    #[cfg(test)]
    promotions: usize,
}

impl<'a> RunTable<'a> {
    fn new(charsets: &'a [CompiledCharset], text: &'a str, budget: usize) -> Self {
        Self {
            charsets,
            slots: charsets
                .iter()
                .map(|_| RunSlot::Sparse {
                    last: None,
                    scanned: 0,
                })
                .collect(),
            text,
            budget,
            #[cfg(test)]
            scanned: 0,
            #[cfg(test)]
            promotions: 0,
        }
    }

    fn text(&self) -> &'a str {
        self.text
    }

    /// The end of the charset run starting at `pos` (memoized when a later or
    /// earlier position connects to that run), or `pos` outside the class.
    fn end(&mut self, charset: &CompiledCharset, pos: usize) -> usize {
        let pos = pos.min(self.text.len());
        let Some(slot) = self.charsets.iter().position(|known| known == charset) else {
            return run_end(self.text, self.text.as_bytes(), pos, charset);
        };
        if let Some(table) = self.slots[slot].dense() {
            return table.get(pos);
        }
        // An empty run at the end of the text can never become a useful entry:
        // answer it without evicting the run a retreating scan is reusing.
        if pos == self.text.len() {
            return pos;
        }
        let budget = self.budget;
        let RunSlot::Sparse { last, scanned } = &mut self.slots[slot] else {
            unreachable!("dense slots answer above")
        };
        let (end, work, next) = sparse_run_end(self.text, pos, charset, *last);
        *last = next;
        *scanned += work;
        let over_budget = *scanned > budget;
        #[cfg(test)]
        {
            self.scanned += work;
        }
        if !over_budget {
            return end;
        }
        let dense = dense_run_table(self.text, charset);
        debug_assert_eq!(
            dense.get(pos),
            end,
            "the dense run table disagrees with the sparse walk it replaces"
        );
        #[cfg(test)]
        {
            self.promotions += 1;
        }
        self.slots[slot] = RunSlot::Dense(dense);
        end
    }

    /// Force `charset`'s slot dense, so a dense delimited table is built from
    /// O(1) run lookups rather than charging the sparse walk it supersedes.
    fn promote(&mut self, charset: &CompiledCharset) {
        let Some(slot) = self.charsets.iter().position(|known| known == charset) else {
            return;
        };
        if self.slots[slot].dense().is_some() {
            return;
        }
        #[cfg(test)]
        {
            self.promotions += 1;
        }
        self.slots[slot] = RunSlot::Dense(dense_run_table(self.text, charset));
    }
}

/// One sparse run query: the run's end, the bytes the walk charged, and the
/// memo entry to keep afterwards. An empty run never replaces a live one.
fn sparse_run_end(
    text: &str,
    pos: usize,
    charset: &CompiledCharset,
    last: Option<(usize, usize)>,
) -> (usize, usize, Option<(usize, usize)>) {
    match last {
        Some((start, end)) if start <= pos && pos < end => (end, 0, last),
        Some((start, end)) if pos < start => {
            // Retreat: walk from `pos` back up to the cached run's start. If it
            // connects, the cached run already carries the answer.
            let stop = run_end_until(text, text.as_bytes(), pos, start, charset);
            if stop == start {
                (end, stop - pos, Some((pos, end)))
            } else {
                let keep = if stop > pos { Some((pos, stop)) } else { last };
                (stop, stop - pos, keep)
            }
        }
        _ => {
            let end = run_end(text, text.as_bytes(), pos, charset);
            let keep = if end > pos { Some((pos, end)) } else { last };
            (end, end - pos, keep)
        }
    }
}

/// The dense run-end table for one charset: entry `p` is the end of the run
/// containing byte `p`, so every query is one lookup. Built in one backward
/// pass — a run walk is forward-only, its end is therefore already known when
/// its start is reached.
fn dense_run_table(text: &str, charset: &CompiledCharset) -> IndexBuf {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut table = IndexBuf::new(len + 1, 0, len < u32::MAX as usize);
    table.set(len, len);
    if charset.unicode_ws_delim {
        let mut end = len;
        for (index, scalar) in text.char_indices().rev() {
            let stop = is_python_space(scalar) || matches!(scalar, ',' | ';' | '"' | '\'' | '\\');
            if stop {
                end = index;
            }
            // A byte inside a scalar is not a run start of its own, so its
            // entry answers itself: every lookup stays at or past its position.
            for byte in index..index + scalar.len_utf8() {
                table.set(byte, end.max(byte));
            }
        }
    } else {
        let mut end = len;
        for index in (0..len).rev() {
            if !charset.contains(bytes[index]) {
                end = index;
            }
            table.set(index, end);
        }
    }
    table
}

/// The geometry key of one `Seg::Delimited` chain cache: parts depend only on
/// `(delim, charset, min_part_len, max_part_len)`, which is why the per-query
/// slicing lives in [`DelimitedWindow`] instead. `charset` is a fixed-size
/// compiled value, so key equality never scans a configured string.
#[derive(Clone, PartialEq, Eq)]
struct DelimitedKey {
    delim: u8,
    charset: CompiledCharset,
    min_part_len: usize,
    max_part_len: Option<usize>,
}

/// Which parts of a chain one query keeps. Two segments over the same geometry
/// share a cache slot because these only slice or extend the chain it builds.
#[derive(Clone, Copy)]
struct DelimitedWindow {
    min_parts: usize,
    max_parts: Option<usize>,
    trailing_delim: bool,
}

/// One `Delimited` geometry's chain cache: the parts it walks until that work
/// passes the scan budget, then the dense table that answers every further
/// query in one lookup. Promotion is one-way and happens at most once.
enum DelimitedSlot {
    Sparse { walked: usize },
    Disjoint(DisjointSuffix),
    Overlap(OverlapSuffix),
}

impl DelimitedSlot {
    /// Test-only: has this slot promoted to its dense table? The complexity
    /// tests read the promotion through this one accessor rather than matching
    /// the variant at every assertion site.
    #[cfg(test)]
    fn is_dense(&self) -> bool {
        !matches!(self, Self::Sparse { .. })
    }
}

/// Dense answer table for a `Delimited` whose delimiter is outside its part
/// charset, so parts are disjoint charset runs and a chain is parts joined by
/// exactly one delimiter byte each.
///
/// Every char boundary that starts a valid part is a node, in text order, and a
/// chain is a *consecutive* run of nodes — so a node's chain is the ordinal
/// slice `ordinal..=chain_last` and the `k`-th part's end is one indexed read.
/// That keeps an arbitrary `max_parts` O(1) without duplicating chain suffixes.
struct DisjointSuffix {
    /// Ordinal of the part covering each byte position, or [`NO_INDEX`].
    node: IndexBuf,
    /// End of each node's part.
    ends: IndexBuf,
    /// Ordinal of the last node in each node's chain.
    chain_last: IndexBuf,
    min_part_len: usize,
}

impl DisjointSuffix {
    /// One forward pass over the text's char boundaries. A boundary inside an
    /// already-built part is memoized only when its own part reaches the same
    /// end (it then has the same chain); otherwise it starts a node of its own,
    /// which is exactly what a capped part length inside a longer run produces.
    fn build(text: &str, key: &DelimitedKey, runs: &mut RunTable<'_>) -> Self {
        let bytes = text.as_bytes();
        let len = bytes.len();
        let compact = len < u32::MAX as usize;
        let mut node = IndexBuf::new(len + 1, NO_INDEX, compact);
        // There is at most one node per byte. Pre-sizing keeps geometric Vec
        // growth from pushing the packed three-table layout past its 12N budget.
        let mut ends = IndexBuf::with_capacity(len, compact);
        let mut pos = 0;
        while pos < len {
            if node.get(pos) == NO_INDEX {
                let part = part_len_at(pos, &key.charset, key.max_part_len, runs);
                if part >= key.min_part_len {
                    let end = pos + part;
                    let ordinal = ends.len();
                    ends.push(end);
                    node.set(pos, ordinal);
                    let mut inner = next_boundary(text, pos);
                    while inner < end
                        && part_len_at(inner, &key.charset, key.max_part_len, runs) == end - inner
                    {
                        node.set(inner, ordinal);
                        inner = next_boundary(text, inner);
                    }
                }
            }
            pos = next_boundary(text, pos);
        }
        // Backward: a node continues into its successor only through the one
        // delimiter byte that separates them, so every chain resolves in one
        // pass over the nodes.
        let mut chain_last = IndexBuf::new(ends.len(), NO_INDEX, compact);
        for ordinal in (0..ends.len()).rev() {
            let end = ends.get(ordinal);
            let continues = bytes.get(end) == Some(&key.delim) && node.get(end + 1) == ordinal + 1;
            let last = if continues {
                chain_last.get(ordinal + 1)
            } else {
                ordinal
            };
            chain_last.set(ordinal, last);
        }
        Self {
            node,
            ends,
            chain_last,
            min_part_len: key.min_part_len,
        }
    }

    fn match_at(
        &self,
        bytes: &[u8],
        pos: usize,
        delim: u8,
        window: DelimitedWindow,
    ) -> Option<usize> {
        let ordinal = self.node.get(pos);
        if ordinal == NO_INDEX {
            return None;
        }
        if self.ends.get(ordinal).saturating_sub(pos) < self.min_part_len {
            return None;
        }
        let available = self.chain_last.get(ordinal) - ordinal + 1;
        if available < window.min_parts {
            return None;
        }
        let used = window
            .max_parts
            .map_or(available, |limit| available.min(limit));
        let mut end = self.ends.get(ordinal + used - 1);
        if window.trailing_delim && bytes.get(end) == Some(&delim) {
            end += 1;
        }
        Some(end)
    }
}

/// Dense answer table for a `Delimited` whose delimiter is inside its part
/// charset with a capped part length. Every part but the last then has exact
/// length `max_part_len` — `delim` is ASCII and inside the charset, so the
/// char-boundary floor can never back off onto it — and is followed by the one
/// delimiter the next part starts after: a constant stride of
/// `max_part_len + 1`. So per position a chain is fully described by how many
/// parts it holds; its last part starts at `pos + (count - 1) * stride` and
/// its end comes from one O(1) lookup against the already-promoted dense
/// `RunTable`.
struct OverlapSuffix {
    /// Parts in the chain starting at each position; 0 where no part starts (in
    /// particular wherever the first part is shorter than `min_part_len`).
    count: IndexBuf,
    /// `max_part_len + 1`.
    stride: usize,
}

impl OverlapSuffix {
    /// One backward pass over the text's char boundaries: a position continues
    /// its successor's chain when its part is full-length and the delimiter
    /// that would separate them is where the stride puts it.
    fn build(text: &str, key: &DelimitedKey, cap: usize, runs: &mut RunTable<'_>) -> Self {
        let bytes = text.as_bytes();
        let len = bytes.len();
        let compact = len < u32::MAX as usize;
        let mut count = IndexBuf::new(len + 1, 0, compact);
        for (pos, _) in text.char_indices().rev() {
            let part = part_len_at(pos, &key.charset, key.max_part_len, runs);
            if part < key.min_part_len {
                continue;
            }
            let end = pos + part;
            if part == cap && bytes.get(end) == Some(&key.delim) && count.get(end + 1) > 0 {
                count.set(pos, count.get(end + 1) + 1);
            } else {
                count.set(pos, 1);
            }
        }
        Self {
            count,
            stride: cap + 1,
        }
    }

    fn match_at(
        &self,
        bytes: &[u8],
        pos: usize,
        delim: u8,
        charset: &CompiledCharset,
        window: DelimitedWindow,
        runs: &mut RunTable<'_>,
    ) -> Option<usize> {
        let available = self.count.get(pos);
        if available < window.min_parts {
            return None;
        }
        let used = window
            .max_parts
            .map_or(available, |limit| available.min(limit));
        let mut end = if used == available {
            let last_start = pos.checked_add((available - 1).checked_mul(self.stride)?)?;
            last_start + part_len_at(last_start, charset, Some(self.stride - 1), runs)
        } else {
            pos.checked_add((used - 1).checked_mul(self.stride)?)?
                .checked_add(self.stride - 1)?
        };
        if window.trailing_delim && bytes.get(end) == Some(&delim) {
            end += 1;
        }
        Some(end)
    }
}

/// One walk of a delimited chain from `pos`, bounded to `allowed` parts.
/// Returns the walk's answer and the parts it consumed, or gives up the moment
/// it crosses the caller's budget so a thrashed slot cannot spend a whole
/// document walking before it promotes.
enum DelimitedWalk {
    Done(Option<usize>, usize),
    OverBudget,
}

fn walk_delimited(
    bytes: &[u8],
    pos: usize,
    key: &DelimitedKey,
    window: DelimitedWindow,
    allowed: usize,
    runs: &mut RunTable<'_>,
) -> DelimitedWalk {
    let mut at = pos;
    let mut parts = 0usize;
    loop {
        if parts >= allowed {
            return DelimitedWalk::OverBudget;
        }
        let len = part_len_at(at, &key.charset, key.max_part_len, runs);
        if len < key.min_part_len {
            break;
        }
        parts += 1;
        at += len;
        if bytes.get(at) != Some(&key.delim) {
            break;
        }
        if window.max_parts.is_some_and(|limit| parts >= limit) {
            if window.trailing_delim && runs.text().is_char_boundary(at + 1) {
                at += 1;
            }
            break;
        }
        if parts >= allowed {
            return DelimitedWalk::OverBudget;
        }
        if part_len_at(at + 1, &key.charset, key.max_part_len, runs) >= key.min_part_len {
            at += 1;
        } else {
            // A non-ASCII delimiter byte can end inside a scalar. Leave that
            // byte unconsumed rather than returning an unsliceable match end.
            if window.trailing_delim && runs.text().is_char_boundary(at + 1) {
                at += 1;
            }
            break;
        }
    }
    let end = if parts < window.min_parts {
        None
    } else {
        Some(at)
    };
    DelimitedWalk::Done(end, parts)
}

/// The next char boundary after `pos`: at most three bytes ahead in UTF-8.
fn next_boundary(text: &str, pos: usize) -> usize {
    let mut next = pos + 1;
    while next < text.len() && !text.is_char_boundary(next) {
        next += 1;
    }
    next
}

/// The per-rule-scan memo of maximal charset runs and delimited part chains:
/// one lazily-filled run slot per distinct charset in the rule plus one chain
/// slot per distinct `Delimited` geometry. Non-thrashing scans allocate zero
/// dense bytes; each thrashing slot promotes at most once per rule scan to a
/// transient dense table (`~4N` bytes per promoted charset `RunTable`, `~4N`
/// per promoted `OverlapSuffix`, up to `~12N` per promoted `DisjointSuffix`
/// for inputs `< 4 GiB`, dropped when that rule finishes) — keeping both
/// `segment` and `context` rules strictly O(N) whatever order their candidates
/// ask in. Operators bounding peak transient memory on untrusted multi-MiB
/// inputs should set `max_input_chars` (default `None`).
struct RunMemo<'a> {
    runs: RunTable<'a>,
    delimited: Vec<(DelimitedKey, DelimitedSlot)>,
    /// Parts one delimited slot may walk before it goes dense.
    delimited_budget: usize,
    /// Test-only accounting, so the complexity tests can pin the budget and
    /// the one-way promotion of both slot kinds.
    #[cfg(test)]
    walked: usize,
    #[cfg(test)]
    promotions: usize,
}

impl<'a> RunMemo<'a> {
    fn new(charsets: &'a [CompiledCharset], text: &'a str) -> Self {
        let run_budget = text.len().max(MIN_MEMO_BUDGET);
        let delimited_budget = text.len().saturating_mul(2).max(MIN_MEMO_BUDGET);
        Self::with_budgets(charsets, text, run_budget, delimited_budget)
    }

    fn with_budgets(
        charsets: &'a [CompiledCharset],
        text: &'a str,
        run_budget: usize,
        delimited_budget: usize,
    ) -> Self {
        Self {
            runs: RunTable::new(charsets, text, run_budget),
            delimited: Vec::new(),
            delimited_budget,
            #[cfg(test)]
            walked: 0,
            #[cfg(test)]
            promotions: 0,
        }
    }

    #[inline]
    fn text(&self) -> &'a str {
        self.runs.text
    }

    /// The end of the charset run starting at `pos` (memoized when a
    /// later position lies inside that run), or `pos` outside the class.
    fn end(&mut self, charset: &CompiledCharset, pos: usize) -> usize {
        self.runs.end(charset, pos)
    }

    /// Match one `Delimited` segment at `pos` against the scan's own text (the
    /// memo is built over it, so the bytes are never a second input).
    fn match_delimited(
        &mut self,
        pos: usize,
        delim: u8,
        charset: &CompiledCharset,
        min_part_len: usize,
        max_part_len: Option<usize>,
        window: DelimitedWindow,
    ) -> Option<usize> {
        let bytes = self.runs.text().as_bytes();
        let delim_in_charset = delim.is_ascii() && charset.contains_char(delim as char);
        // If the delimiter is itself in `charset` and parts are uncapped (or
        // capped at or beyond the entire input), the first part consumes every
        // delimiter byte in the run, so at most one part can ever match and no
        // delimiter can follow it.
        if delim_in_charset && max_part_len.is_none_or(|cap| cap >= bytes.len()) {
            let len = part_len_at(pos, charset, max_part_len, &mut self.runs);
            return if len < min_part_len || window.min_parts > 1 {
                None
            } else {
                Some(pos + len)
            };
        }
        let slot = match self.delimited.iter().position(|(known, _)| {
            known.delim == delim
                && known.min_part_len == min_part_len
                && known.max_part_len == max_part_len
                && known.charset == *charset
        }) {
            Some(slot) => slot,
            None => {
                let key = DelimitedKey {
                    delim,
                    charset: *charset,
                    min_part_len,
                    max_part_len,
                };
                self.delimited
                    .push((key, DelimitedSlot::Sparse { walked: 0 }));
                self.delimited.len() - 1
            }
        };
        let (dense, result) = {
            let (key, state) = &mut self.delimited[slot];
            match state {
                DelimitedSlot::Disjoint(dense) => {
                    return dense.match_at(bytes, pos, delim, window);
                }
                DelimitedSlot::Overlap(dense) => {
                    return dense.match_at(bytes, pos, delim, &key.charset, window, &mut self.runs);
                }
                DelimitedSlot::Sparse { walked } => {
                    // The spec permits non-ASCII `delim` bytes in Rust.
                    // A non-ASCII delimiter byte can neither guarantee a char
                    // boundary at `end + 1` nor satisfy the dense stride
                    // invariants below, so this `delim.is_ascii()` guard is
                    // load-bearing: it keeps non-ASCII delimiter walks on the
                    // exact char-boundary-safe sparse path (O(1) per part once
                    // runs are memoized) instead of promoting into an unsound
                    // dense table.
                    let allowed = if key.delim.is_ascii() {
                        self.delimited_budget.saturating_sub(*walked)
                    } else {
                        usize::MAX
                    };
                    match walk_delimited(bytes, pos, key, window, allowed, &mut self.runs) {
                        DelimitedWalk::Done(result, work) => {
                            *walked += work;
                            #[cfg(test)]
                            {
                                self.walked += work;
                            }
                            return result;
                        }
                        DelimitedWalk::OverBudget => {
                            #[cfg(test)]
                            {
                                self.walked += allowed;
                            }
                            *walked = self.delimited_budget;
                        }
                    }
                    // Promote once: the run slot first, so the table is built
                    // from O(1) run lookups rather than the sparse walk it
                    // supersedes.
                    self.runs.promote(&key.charset);
                    let text = self.runs.text();
                    if delim_in_charset {
                        let cap = max_part_len.expect(
                            "an uncapped in-charset delimiter takes the single-part answer above",
                        );
                        let dense = OverlapSuffix::build(text, key, cap, &mut self.runs);
                        let result =
                            dense.match_at(bytes, pos, delim, &key.charset, window, &mut self.runs);
                        (DelimitedSlot::Overlap(dense), result)
                    } else {
                        let dense = DisjointSuffix::build(text, key, &mut self.runs);
                        let result = dense.match_at(bytes, pos, delim, window);
                        (DelimitedSlot::Disjoint(dense), result)
                    }
                }
            }
        };
        #[cfg(test)]
        {
            self.promotions += 1;
        }
        self.delimited[slot].1 = dense;
        result
    }
}

/// The end of the charset run starting at `pos`.
fn run_end(text: &str, bytes: &[u8], pos: usize, charset: &CompiledCharset) -> usize {
    run_end_until(text, bytes, pos, bytes.len(), charset)
}

/// The end of the charset run starting at `pos`, stopping at `limit` (a char boundary).
fn run_end_until(
    text: &str,
    bytes: &[u8],
    pos: usize,
    limit: usize,
    charset: &CompiledCharset,
) -> usize {
    if charset.unicode_ws_delim {
        // `pos` and `limit` are char boundaries by construction (every advance
        // is a whole scalar), so walking the scan's own text is the run walk.
        let mut end = pos;
        while end < limit
            && let Some(c) = text[end..limit].chars().next()
        {
            if is_python_space(c) || matches!(c, ',' | ';' | '"' | '\'' | '\\') {
                break;
            }
            end += c.len_utf8();
        }
        return end;
    }
    let mut end = pos;
    while end < limit && charset.contains(bytes[end]) {
        end += 1;
    }
    end
}

/// Back a byte-capped run end off to a whole-scalar boundary. UTF-8's
/// continuation bytes make this at most three steps; ASCII charsets never move.
fn floor_char_boundary(text: &str, mut pos: usize) -> usize {
    while !text.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

/// The length of the part run at `pos`: charset bytes, capped at
/// `max_part_len`, never splitting a Unicode scalar.
fn part_len_at(
    pos: usize,
    charset: &CompiledCharset,
    max_part_len: Option<usize>,
    runs: &mut RunTable<'_>,
) -> usize {
    let pos = pos.min(runs.text.len());
    // A non-ASCII delimiter byte can leave the continuation probe inside a
    // scalar. No part can start there, and the run walker requires a boundary.
    if !runs.text().is_char_boundary(pos) {
        return 0;
    }
    let available = runs.end(charset, pos).saturating_sub(pos);
    let len = match max_part_len {
        Some(limit) => available.min(limit),
        None => available,
    };
    // `pos` is a char boundary for every position a rule can produce, but a
    // non-ASCII delimiter byte can continue a chain at one that is not, and the
    // floor must never walk back past the start it is measuring from.
    floor_char_boundary(runs.text, pos + len).max(pos) - pos
}

/// Match a segment sequence at `pos`: the concatenation, with the single
/// capturing segment's span reported (at most one is legal; compile
/// enforces that).
fn match_segments(
    segments: &[CompiledSeg],
    bytes: &[u8],
    pos: usize,
    memo: &mut RunMemo<'_>,
) -> Option<(usize, Option<(usize, usize)>)> {
    let mut at = pos;
    let mut cap = None;
    for segment in segments {
        let (end, segment_cap) = segment.match_at(bytes, at, memo)?;
        if segment_cap.is_some() {
            cap = segment_cap;
        }
        at = end;
    }
    Some((at, cap))
}

// --- validators -----------------------------------------------------------

/// A closed, pure-Rust validator. `luhn`, `iban_mod97`, `ipv4` and
/// `us_ssn` reuse `pii_impl`'s checks (one implementation of each
/// checksum in the crate); the rest are local.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validator {
    Luhn,
    IbanMod97,
    Ipv4,
    UsSsn,
    UsAbaRouting,
    UsNpiLuhn,
    HasDigit,
    GeoCoordinates,
    CalendarDate,
}

impl Validator {
    /// The validator names, in documentation order.
    pub const NAMES: [&'static str; 9] = [
        "luhn",
        "iban_mod97",
        "ipv4",
        "us_ssn",
        "us_aba_routing",
        "us_npi_luhn",
        "has_digit",
        "geo_coordinates",
        "calendar_date",
    ];

    /// The validator one of [`Self::NAMES`] names.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "luhn" => Self::Luhn,
            "iban_mod97" => Self::IbanMod97,
            "ipv4" => Self::Ipv4,
            "us_ssn" => Self::UsSsn,
            "us_aba_routing" => Self::UsAbaRouting,
            "us_npi_luhn" => Self::UsNpiLuhn,
            "has_digit" => Self::HasDigit,
            "geo_coordinates" => Self::GeoCoordinates,
            "calendar_date" => Self::CalendarDate,
            _ => return None,
        })
    }

    /// Can this validator answer every suffix of `capture` in one linear
    /// pass (so a nested capture family costs one pass, not one per start)?
    /// `has_digit` can (a reverse scan). `geo_coordinates` can only when the
    /// capture carries no comma — the comma is what makes each suffix a
    /// distinct decimal pair — and compile refuses the combination that
    /// would leave a comma-bearing family unbounded (see
    /// `compile_rule`). Every other validator is decided inside a
    /// bounded window, so it needs no pass at all.
    fn sweeps(self, capture: &str) -> bool {
        match self {
            Self::HasDigit => true,
            Self::GeoCoordinates => !capture.contains(','),
            _ => false,
        }
    }

    /// Does `candidate` pass?
    pub fn validate(self, candidate: &str) -> bool {
        match self {
            Self::Luhn => pii_impl::luhn(candidate),
            Self::IbanMod97 => pii_impl::iban_mod97(candidate),
            Self::Ipv4 => pii_impl::ipv4(candidate),
            Self::UsSsn => pii_impl::us_ssn(candidate),
            Self::UsAbaRouting => aba_routing(candidate),
            Self::UsNpiLuhn => npi_luhn(candidate),
            Self::HasDigit => candidate.bytes().any(|b| b.is_ascii_digit()),
            Self::GeoCoordinates => geo_coordinates(candidate),
            Self::CalendarDate => calendar_date(candidate),
        }
    }
}

impl Validator {
    /// The spec field a nestable rule must bound for this validator to stay
    /// linear, or `None` when the rule shape already keeps it linear.
    ///
    /// Only `geo_coordinates` can fail this: its verdict is a scan of a
    /// comma-separated decimal pair, which is not composable across a
    /// capture's suffixes, so a *nestable* capture (a prefix tail, a context
    /// value, a segment rule's last captured segment or whole match) that may
    /// be both unbounded and comma-bearing can present Theta(n) overlapping
    /// captures of length Theta(n). A bounded capture costs a configured
    /// constant per candidate, and a comma-free one is answered by a single
    /// suffix pass.
    ///
    /// A `kv` capture needs no bound. A comma-bearing one is quoted (the
    /// unquoted class stops at `,`), and a quoted capture is the inner value
    /// of a quote run, so the delimiters inside it do not re-validate the
    /// run: a scan reads the quoted captures' bytes a constant number of
    /// times, total O(n). An unquoted capture is comma-free, and nested ones
    /// are answered by one suffix pass. A `literals` capture is one configured
    /// literal, so its length is a compile-time constant and a scan of it is
    /// bounded by construction.
    fn capture_needs_a_bound(self, kind: &RuleKind) -> Option<&'static str> {
        if self != Self::GeoCoordinates {
            return None;
        }
        match kind {
            RuleKind::Prefix {
                tail_charset,
                max_tail,
                ..
            } => (max_tail.is_none() && tail_charset.contains(b',')).then_some(
                "geo_coordinates needs a bounded or comma-free capture: the tail charset can \
                 contain ',', so set max_tail",
            ),
            RuleKind::Context { value_segments, .. } => {
                // A context rule's capture is always the whole value. A
                // marked segment does not narrow validator targeting.
                (segments_can_contain_comma(value_segments) && segments_unbounded(value_segments))
                    .then_some(
                        "geo_coordinates needs a bounded or comma-free capture: the value can \
                     contain ',' and has an unbounded run; give every run a max",
                    )
            }
            RuleKind::Segment { segments, .. } => {
                // A segment rule's capture is its last capture-marked
                // segment, or the whole match when none is marked
                // (`match_segments`). Those candidates used to be disjoint,
                // which is what allowed an unbounded capture here; a
                // rejected candidate now resumes one scalar in instead of
                // spending its span (so it cannot hide an overlapping
                // candidate), and distinct starts can share one capture end
                // — Theta(n) overlapping comma-bearing captures of length
                // Theta(n), each needing its own decimal-pair scan. Bound it
                // exactly as the two shapes above.
                let capture = segments
                    .iter()
                    .rev()
                    .find(|segment| segment.capture())
                    .map_or(segments.as_slice(), std::slice::from_ref);
                (segments_can_contain_comma(capture) && segments_unbounded(capture)).then_some(
                    "geo_coordinates needs a bounded or comma-free capture: the last captured \
                 segment can contain ',' and has an unbounded run; give every run a max",
                )
            }
            // No nestable capture: a built-in rule's spans are its own, a `kv`
            // capture is bounded by its quote run (see above), a `literals`
            // capture is one configured literal, and a `url` rule reports
            // whole tokens with no capture at all.
            RuleKind::Builtin(_) | RuleKind::Kv(_) | RuleKind::Literals(_) | RuleKind::Url(_) => {
                None
            }
        }
    }
}

/// Can any byte of this segment sequence be a `,`? A comma is what makes
/// the geo validator's answer depend on a capture's full suffix.
fn segments_can_contain_comma(segments: &[CompiledSeg]) -> bool {
    segments.iter().any(|segment| match segment {
        CompiledSeg::Literal { value, .. } => value.contains(','),
        CompiledSeg::Run { charset, .. } => charset.contains(b','),
        CompiledSeg::Delimited { delim, charset, .. } => *delim == b',' || charset.contains(b','),
        CompiledSeg::Repeat { item, sep, .. } => {
            sep.as_deref().is_some_and(|sep| sep.contains(','))
                || segments_can_contain_comma(std::slice::from_ref(item))
        }
    })
}

/// Does this segment sequence admit a capture longer than the configured
/// bounds? An uncapped run or delimited part (or a repeat of one) can span
/// the text, and any such segment lets many different starts share one
/// capture end — which is what makes a per-capture scan quadratic.
fn segments_unbounded(segments: &[CompiledSeg]) -> bool {
    segments.iter().any(|segment| match segment {
        CompiledSeg::Run {
            max: None,
            maximal: true,
            ..
        } => true,
        CompiledSeg::Delimited {
            max_parts,
            max_part_len,
            ..
        } => max_parts.is_none() || max_part_len.is_none(),
        CompiledSeg::Repeat { item, .. } => segments_unbounded(std::slice::from_ref(item)),
        _ => false,
    })
}

/// The ABA routing-number checksum: nine digits, weighted 3-7-1 repeating.
fn aba_routing(candidate: &str) -> bool {
    // Nine digits exactly: the length gate comes first so a long candidate
    // is refused without a walk (this validator is one of the ones a
    // near-miss flood can point at).
    if candidate.len() != 9 || candidate.bytes().any(|b| !b.is_ascii_digit()) {
        return false;
    }
    const WEIGHTS: [u32; 9] = [3, 7, 1, 3, 7, 1, 3, 7, 1];
    let sum: u32 = candidate
        .bytes()
        .zip(WEIGHTS)
        .map(|(b, w)| u32::from(b - b'0') * w)
        .sum();
    sum.is_multiple_of(10)
}

/// The NPI checksum: ten digits, validated as the Luhn checksum of the
/// health-industry prefix `80840` followed by the identifier.
fn npi_luhn(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    if bytes.len() != 10 || bytes.iter().any(|b| !b.is_ascii_digit()) {
        return false;
    }
    let mut prefixed = [0u8; 15];
    prefixed[..5].copy_from_slice(b"80840");
    prefixed[5..].copy_from_slice(bytes);
    let Ok(prefixed) = std::str::from_utf8(&prefixed) else {
        return false;
    };
    pii_impl::luhn(prefixed)
}

/// A decimal number the geo validator accepts: an optional `-`, then
/// digits, then an optional fractional part. Nothing else (no exponent, no
/// `+`, no surrounding space — the validator trims the parts itself).
fn parse_decimal(text: &str) -> Option<f64> {
    let body = text.strip_prefix('-').unwrap_or(text);
    if body.is_empty() {
        return None;
    }
    let mut seen_dot = false;
    for b in body.bytes() {
        match b {
            b'0'..=b'9' => {}
            b'.' if !seen_dot => seen_dot = true,
            _ => return None,
        }
    }
    text.parse::<f64>().ok()
}

/// `lat, lon` with `lat` in `[-90, 90]` and `lon` in `[-180, 180]`.
fn geo_coordinates(candidate: &str) -> bool {
    let Some((lat, lon)) = candidate.split_once(',') else {
        return false;
    };
    let (Some(lat), Some(lon)) = (parse_decimal(lat.trim()), parse_decimal(lon.trim())) else {
        return false;
    };
    (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)
}

/// A D/M/Y or M/D/Y date, leap-year aware: `"02/29/2024"` is valid,
/// `"02/29/2023"` is not. Either reading may satisfy the calendar (a
/// value like `13/01/2024` only reads as D/M/Y). Years are Gregorian, so a
/// century year is a leap year exactly when divisible by 400.
fn calendar_date(candidate: &str) -> bool {
    // Three fields of at most four digits and two separators: no valid
    // date is longer than 14 bytes, so refuse a longer candidate before
    // splitting it.
    if candidate.len() > 14 {
        return false;
    }
    let mut nums = [0u32; 3];
    let mut count = 0usize;
    for part in candidate.split(['/', '-']) {
        if count == 3 {
            return false;
        }
        let part = part.trim();
        if part.is_empty() || part.len() > 4 || part.bytes().any(|b| !b.is_ascii_digit()) {
            return false;
        }
        let Ok(value) = part.parse::<u32>() else {
            return false;
        };
        nums[count] = value;
        count += 1;
    }
    if count != 3 {
        return false;
    }
    let [a, b, year] = nums;
    valid_ymd(year, b, a) || valid_ymd(year, a, b)
}

fn valid_ymd(year: u32, month: u32, day: u32) -> bool {
    if year == 0 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    day <= days
}

/// Per-scan validator memory. Two shapes make a naive per-candidate
/// validator quadratic on an adversarial input, and one entry answers each:
///
/// - a family of candidates whose captures are **nested with one shared
///   end** (every `sk-` marker in `"sk-"*N` sees the same tail run, so each
///   candidate would re-walk that tail). [`SuffixVerdicts`] answers every
///   suffix of the run from one reverse pass, so the family costs one pass
///   over its longest capture.
/// - a repeated **identical** capture (overlapping trigger phrases that
///   collapse onto the same value), answered by the one-entry `last` memo —
///   for a validator a pass cannot answer (a comma-bearing geo value) that
///   memo is what keeps the shape O(1).
///
/// A validator whose verdict is decided by a bounded window never needs
/// this: it costs a constant per candidate.
///
/// A scan is bound to one lane's bytes and never shared: the two lanes of a
/// folded stage hold different text at the same byte offsets, so a verdict
/// cached in one would be replayed for different bytes in the other.
struct ValidatorScan<'a> {
    /// The lane's text. A validator reads the bytes the rule actually
    /// matched, which for the folded lane is the folded text.
    text: &'a str,
    suffixes: Option<SuffixVerdicts>,
    /// The last validation of one scan: `(rule, start, end, verdict)`.
    last: Option<(usize, usize, usize, bool)>,
}

struct SuffixVerdicts {
    rule: usize,
    validator: Validator,
    /// The shared capture end; `verdicts[i]` answers
    /// `validator.validate(&text[lo + i..end])`.
    end: usize,
    lo: usize,
    verdicts: Vec<bool>,
}

impl<'a> ValidatorScan<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            suffixes: None,
            last: None,
        }
    }

    /// `validator.validate(capture)`, reusing one reverse pass when the
    /// capture is a suffix of a family already swept.
    fn validate(&mut self, rule: usize, validator: Validator, start: usize, end: usize) -> bool {
        if let Some((last_rule, last_start, last_end, verdict)) = self.last
            && last_rule == rule
            && last_start == start
            && last_end == end
        {
            // The same capture again (overlapping triggers collapsing onto
            // one value): nothing to recompute, whatever the validator.
            return verdict;
        }
        // A verdict from the family already swept is O(1) and needs no
        // inspection of the capture (asking `sweeps` here would scan every
        // hidden copy of a shared tail, which is the quadratic shape this
        // cache exists to remove).
        if let Some(cached) = &self.suffixes
            && cached.rule == rule
            && cached.validator == validator
            && cached.end == end
            && cached.lo <= start
            && start < end
        {
            return cached.verdicts[start - cached.lo];
        }
        let capture = &self.text[start..end];
        let verdict = if start >= end || !validator.sweeps(capture) {
            // A bounded validator, an empty capture, or a capture a pass
            // cannot answer (a comma-bearing geo value): answer this
            // capture alone. Only a nestable family could make per-capture
            // work quadratic, and compile refuses the unbounded version of
            // that combination.
            validator.validate(capture)
        } else {
            self.sweep(rule, validator, capture, start, end)
        };
        self.last = Some((rule, start, end, verdict));
        verdict
    }

    /// One reverse pass over `capture` answers every suffix of it.
    fn sweep(
        &mut self,
        rule: usize,
        validator: Validator,
        capture: &str,
        start: usize,
        end: usize,
    ) -> bool {
        // A new family (or a start left of the cache): one reverse pass
        // over the whole capture answers every suffix in it. The buffer is
        // reused across families, so a `max_tail`-bounded flood rebuilds
        // into the same allocation instead of one per candidate.
        let mut verdicts = self
            .suffixes
            .take()
            .map(|cached| cached.verdicts)
            .unwrap_or_default();
        verdicts.clear();
        verdicts.resize(end - start, false);
        fill_suffix_verdicts(validator, capture.as_bytes(), &mut verdicts);
        let verdict = verdicts[0];
        self.suffixes = Some(SuffixVerdicts {
            rule,
            validator,
            end,
            lo: start,
            verdicts,
        });
        verdict
    }
}

/// Fill `verdicts[i]` with `validator.validate(&run[i..])` for every
/// suffix of one nested capture family. Only validators for which
/// [`Validator::sweeps`] answered `true` get here.
fn fill_suffix_verdicts(validator: Validator, run: &[u8], verdicts: &mut [bool]) {
    // `geo_coordinates` needs a comma between its two parts, and this pass
    // is only asked for a capture that carries none: no suffix of it can be
    // a coordinate pair, so the `false` defaults stand. `has_digit` is the
    // one whose family answer is a reverse scan; a future validator that
    // opts into a sweep adds its own arm here.
    if let Validator::HasDigit = validator {
        let mut seen = false;
        for (slot, byte) in verdicts.iter_mut().zip(run.iter()).rev() {
            seen |= byte.is_ascii_digit();
            *slot = seen;
        }
    }
}

// --- replacements ---------------------------------------------------------

/// How a resolved span becomes output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replace {
    /// The literal string, replacing the whole match.
    Literal(String),
    /// A template over `{label}` and `{rule}` only.
    Template(String),
    /// `<prefix>~<12 hex of sha256(salt || matched)>`, or `~<digest>` when
    /// `prefix` is `None`.
    Token(Option<String>),
    /// Delete the match.
    Drop,
    /// Preserve the match's non-secret frame and replace only the captured
    /// value sub-span with `mask` (falling back to the whole union when a
    /// fail-closed merge grew past the winning rule's bounds or left a losing
    /// candidate's redaction window uncovered).
    MaskCapture(String),
}

impl Replace {
    /// Reject a template placeholder that is not `{label}`/`{rule}`.
    fn validate(&self) -> Result<()> {
        if let Self::Template(template) = self {
            let mut rest = template.as_str();
            while let Some(open) = rest.find('{') {
                if rest[..open].contains('}') {
                    return Err(RedactorError::new(format!(
                        "template has an unmatched '}}': {template:?}"
                    )));
                }
                let after = &rest[open + 1..];
                let Some(close) = after.find('}') else {
                    return Err(RedactorError::new(format!(
                        "template has an unclosed '{{': {template:?}"
                    )));
                };
                let name = &after[..close];
                if name != "label" && name != "rule" {
                    return Err(RedactorError::new(format!(
                        "unknown template placeholder {{{name}}}: only {{label}} and {{rule}} are allowed"
                    )));
                }
                rest = &after[close + 1..];
            }
            if rest.contains('}') {
                return Err(RedactorError::new(format!(
                    "template has an unmatched '}}': {template:?}"
                )));
            }
        }
        Ok(())
    }

    fn spec_bytes(&self) -> usize {
        match self {
            Self::Literal(value) => value.len(),
            Self::Template(template) => template.len(),
            Self::Token(Some(prefix)) => prefix.len(),
            Self::Token(None) | Self::Drop => 0,
            Self::MaskCapture(mask) => mask.len(),
        }
    }
}

// --- rule specs -----------------------------------------------------------

/// One built-in rule, by namespace: the atomic unit a `builtin` rule names.
///
/// A namespace preset string such as `"log:all"` selects a whole rule family
/// as ONE builtin, so it counts as one rule against [`MAX_RULES`], attributes
/// every match to the caller's `name`/`label`, and honours the same allowlists
/// and replacement as an individual builtin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinRule {
    Log(LogRule),
    /// A whole log rule preset: `"log:default"` or `"log:all"`.
    LogPreset(RuleSet),
    Secret(SecretRules),
    Pii(PiiRules),
}

impl BuiltinRule {
    /// Every preset spec [`Self::parse`] accepts, for the bindings' refusal
    /// messages: one list so Python, JSON, and WASM/TS name the same closed
    /// set.
    pub const PRESET_SPECS: [&'static str; 7] = [
        "log:default",
        "log:all",
        "secret:default",
        "secret:all",
        "pii:default",
        "pii:structured",
        "pii:all",
    ];

    /// The preset spellings as a refusal message's quoted list, e.g.
    /// `'log:default', 'log:all', ...`, so every binding names the same
    /// closed set.
    pub fn preset_specs_quoted() -> String {
        Self::PRESET_SPECS
            .iter()
            .map(|spec| format!("'{spec}'"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Parse `"log:<rule>"`, `"secret:<rule>"` or `"pii:<rule>"`, or one of
    /// the namespace presets (`"log:default"`, `"log:all"`, `"secret:default"`,
    /// `"secret:all"`, `"pii:default"`, `"pii:structured"`, `"pii:all"`).
    /// Invented aliases such as `"log:none"` or `"pii:rules"` are refused.
    pub fn parse(spec: &str) -> Option<Self> {
        let (namespace, name) = spec.split_once(':')?;
        match namespace {
            "log" => LogRule::from_name(name)
                .map(Self::Log)
                .or_else(|| RuleSet::from_preset(name).map(Self::LogPreset)),
            "secret" => SecretRules::from_name(name)
                .map(Self::Secret)
                .or_else(|| SecretRules::from_preset(name).map(Self::Secret)),
            "pii" => pii_impl::rules_from_name(name)
                .map(Self::Pii)
                .or_else(|| PiiRules::from_preset(name).map(Self::Pii)),
            _ => None,
        }
    }

    /// The owner-valid anchors this builtin's lanes preserve, folded into a
    /// literal `CompiledRedactor`'s compile-time ownership metadata.
    fn owned_anchors(self) -> PreservedAnchors {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).owned_anchors(),
            Self::LogPreset(rules) => rules.owned_anchors(),
            Self::Secret(_) | Self::Pii(_) => PreservedAnchors::default(),
        }
    }

    /// Whether this builtin's strict or API-key lanes must reconcile folded
    /// candidates without legacy auth anchors. Other log lanes retain the
    /// legacy anchors their own delegation contract preserves.
    fn uses_legacy_free_anchor_frames(self) -> bool {
        let owned = self.owned_anchors();
        owned.auth_strict || owned.api_key
    }

    /// The active header/key anchors whose folded scan boundaries may need
    /// restoring after a separator fold deletion.
    fn folded_scan_anchors(self) -> PreservedAnchors {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).folded_scan_anchors(),
            Self::LogPreset(rules) => rules.folded_scan_anchors(),
            Self::Secret(_) | Self::Pii(_) => PreservedAnchors::default(),
        }
    }

    /// Whether this builtin must be subsumed by a same-stage
    /// `auth_headers_strict` builtin: the legacy/extended auth lanes without
    /// owning strict themselves. A preset that already selects strict resolves
    /// its own lanes and is not a companion.
    fn is_strict_auth_companion(self) -> bool {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).is_strict_auth_companion(),
            Self::LogPreset(rules) => rules.is_strict_auth_companion(),
            Self::Secret(_) | Self::Pii(_) => false,
        }
    }

    /// Whether one fused selection owns strict auth and its basic/extended
    /// companion. With an allowlist, that selection emits fallback spans which
    /// need the same post-filter suppression as separately expanded rules.
    fn has_internal_strict_auth_companion(self) -> bool {
        let rules = match self {
            Self::Log(rule) => RuleSet::from_rule(rule),
            Self::LogPreset(rules) => rules,
            Self::Secret(_) | Self::Pii(_) => return false,
        };
        rules.has_internal_strict_auth_companion()
    }

    /// Whether this builtin owns an `api_key_headers` lane.
    fn owns_api_key_headers(self) -> bool {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).owns_api_key_headers(),
            Self::LogPreset(rules) => rules.owns_api_key_headers(),
            Self::Secret(_) | Self::Pii(_) => false,
        }
    }

    /// Whether this builtin owns any conninfo-based query or libpq lane.
    fn has_conninfo_lane(self) -> bool {
        match self {
            Self::Log(rule) => RuleSet::from_rule(rule).has_conninfo_lane(),
            Self::LogPreset(rules) => rules.has_conninfo_lane(),
            Self::Secret(_) | Self::Pii(_) => false,
        }
    }

    /// The spans this rule alone redacts, in input byte coordinates. `allow`
    /// receives a candidate's span and decides whether its substitution
    /// applies; callers map that span onto the original lane before answering.
    /// `extra_anchors` carries the companion owners compiled into the same
    /// redactor, so separately composed builtins preserve each other's anchors.
    /// `strict_auth` lists the spans that came from the strict auth lane so the
    /// redactor can subsume legacy/extended siblings after filtering.
    fn spans(
        self,
        text: &str,
        salt: &str,
        allow: Option<&mut dyn FnMut(usize, usize) -> AllowMatch>,
        extra_anchors: PreservedAnchors,
        strict_companion: bool,
        defer_api_key_delegation: bool,
    ) -> BuiltinSpans {
        let from_rule = |spans: crate::scrub_impl::RuleSpans| BuiltinSpans {
            spans: spans.spans,
            strict_auth: spans.strict_auth,
            strict_candidate_frames: spans.strict_candidate_frames,
            auth_companion: spans.auth_companion,
            api_key_owner: spans.api_key_owner,
            api_key_query_fallback: spans.api_key_query_fallback,
            anchor_aware_all: spans.anchor_aware_all,
            anchor_aware: spans.anchor_aware,
            quoted_containers: spans.quoted_containers,
            exempt_regions: spans.exempt_regions,
        };
        match self {
            Self::Log(rule) => from_rule(RuleSet::from_rule(rule).spans_with_allowlist(
                text,
                allow,
                extra_anchors,
                strict_companion,
                defer_api_key_delegation,
            )),
            Self::LogPreset(rules) => from_rule(rules.spans_with_allowlist(
                text,
                allow,
                extra_anchors,
                strict_companion,
                defer_api_key_delegation,
            )),
            Self::Secret(rules) => {
                let spans = if let Some(allow_fn) = allow {
                    crate::secret_impl::scan_secrets_with_allowlist(text, rules, |start, end| {
                        allow_fn(start, end).is_allowed()
                    })
                } else {
                    crate::secret_impl::scan_secrets(text, rules)
                };
                BuiltinSpans {
                    spans: spans
                        .into_iter()
                        .map(|span| (span.start, span.end))
                        .collect(),
                    strict_auth: Vec::new(),
                    strict_candidate_frames: Vec::new(),
                    auth_companion: Vec::new(),
                    api_key_owner: Vec::new(),
                    api_key_query_fallback: Vec::new(),
                    anchor_aware_all: false,
                    anchor_aware: Vec::new(),
                    quoted_containers: Vec::new(),
                    exempt_regions: Vec::new(),
                }
            }
            // The span-only PII scan applies exemptions during its internal
            // passes, so an exempt candidate cannot consume text a nested or
            // later candidate needs, and returns original-coordinate spans
            // without rendering report text, counts, or ordinary digests.
            Self::Pii(rules) => {
                let spans = if let Some(allow_fn) = allow {
                    let mut allow_pii = |start, end| allow_fn(start, end).is_allowed();
                    pii_impl::scrub_pii_spans(text, rules, salt, Some(&mut allow_pii))
                } else {
                    pii_impl::scrub_pii_spans(text, rules, salt, None)
                };
                BuiltinSpans {
                    spans,
                    strict_auth: Vec::new(),
                    strict_candidate_frames: Vec::new(),
                    auth_companion: Vec::new(),
                    api_key_owner: Vec::new(),
                    api_key_query_fallback: Vec::new(),
                    anchor_aware_all: false,
                    anchor_aware: Vec::new(),
                    quoted_containers: Vec::new(),
                    exempt_regions: Vec::new(),
                }
            }
        }
    }
}

/// One builtin rule's raw scan result. `strict_auth` is the sorted subset of
/// `spans` owned by the strict auth-header lane; a candidate built from one of
/// those spans can subsume a same-stage legacy/extended companion after that
/// companion's own exemptions have already been applied.
#[derive(Default)]
struct BuiltinSpans {
    spans: Vec<(usize, usize)>,
    strict_auth: Vec<(usize, usize)>,
    /// Strict-owned frames with a strict credential candidate, in the scanned
    /// lane's coordinates. Used to suppress companion fallback by frame after
    /// each rule's own filters have run.
    strict_candidate_frames: Vec<(usize, usize)>,
    /// The basic/extended auth subset eligible for strict subsumption. This
    /// is span-level provenance because a preset also emits independent lanes.
    auth_companion: Vec<(usize, usize)>,
    /// All `api_key_headers` spans, used to suppress conninfo fallbacks that
    /// overlap a surviving header-lane owner at the same or an earlier stage.
    api_key_owner: Vec<(usize, usize)>,
    /// Conninfo fallback spans for a deferred `[?&]api_key=` value.
    api_key_query_fallback: Vec<(usize, usize)>,
    /// Whether every emitted span came from an anchor-aware lane.
    anchor_aware_all: bool,
    /// Anchor-aware lane spans when the selection mixes lanes.
    anchor_aware: Vec<(usize, usize)>,
    /// Cookie/OAuth spans whose scanner resolved a quoted value frame.
    quoted_containers: Vec<(usize, usize)>,
    /// Prefix-exempt list elements preserved by this builtin's allowlist, in
    /// the scanned lane's coordinates.
    exempt_regions: Vec<(usize, usize)>,
}

/// How a `kv` rule's configured key relates to the text before the
/// delimiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMatch {
    /// The key occupies the whole token before the delimiter.
    Exact,
    /// The key ends at a `separators` boundary of a longer key path.
    Segment,
    /// The key ends the text before the delimiter, wherever it starts.
    Substring,
}

impl KeyMatch {
    pub const NAMES: [&'static str; 3] = ["exact", "segment", "substring"];

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "exact" => Self::Exact,
            "segment" => Self::Segment,
            "substring" => Self::Substring,
            _ => return None,
        })
    }
}

/// Where a `kv` key may start. An anchor judges the start of the enclosing
/// key token, not the matched key suffix, while replacement geometry still
/// targets the suffix. This is the whole `separators`-joined path under
/// `segment` (including a non-delimiter separator such as `/`), and the whole
/// run of key bytes under `substring`. Tokenization is ASCII by default and
/// registration-driven under Unicode substring folding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// `?`, `&`, `;`, `,`, `{`, `[`, a quote, or start of text.
    Query,
    /// Whitespace, `&`, `;`, or start of text.
    Conninfo,
    /// A quoted key (`"key":`, `'key':`, `\"key\":`).
    Json,
    /// Line start or whitespace.
    Header,
}

impl Anchor {
    pub const NAMES: [&'static str; 4] = ["query", "conninfo", "json", "header"];

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "query" => Self::Query,
            "conninfo" => Self::Conninfo,
            "json" => Self::Json,
            "header" => Self::Header,
            _ => return None,
        })
    }

    fn holds(self, bytes: &[u8], token_start: usize, key_end: usize) -> bool {
        match self {
            Self::Query => {
                token_start == 0
                    || matches!(
                        bytes[token_start - 1],
                        b'?' | b'&' | b';' | b',' | b'{' | b'[' | b'"' | b'\'' | b'\\'
                    )
            }
            Self::Conninfo => {
                token_start == 0
                    || matches!(bytes[token_start - 1], b'&' | b';')
                    || bytes[token_start - 1].is_ascii_whitespace()
            }
            Self::Json => {
                let quoted_before =
                    token_start > 0 && matches!(bytes[token_start - 1], b'"' | b'\'' | b'\\');
                let quoted_after = matches!(bytes.get(key_end), Some(b'"' | b'\'' | b'\\'));
                quoted_before && quoted_after
            }
            Self::Header => {
                token_start == 0
                    || matches!(bytes[token_start - 1], b'\n' | b'\r')
                    || bytes[token_start - 1].is_ascii_whitespace()
            }
        }
    }
}

/// How a `kv` rule's value is quoted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuoteMode {
    /// `'…'`, `\` escapes.
    Single,
    /// `"…"`, `\` escapes.
    Double,
    /// `"…"`, or the repr-escaped `\"…\"` / `\'…\'`.
    JsonEscaped,
    /// libpq `'…'` with `''` doubling and `\` escapes.
    LibpqSingle,
    /// A run to whitespace/`&`/`;`/`,`/a quote.
    Unquoted,
}

impl QuoteMode {
    pub const NAMES: [&'static str; 5] = [
        "single",
        "double",
        "json_escaped",
        "libpq_single",
        "unquoted",
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "single" => Self::Single,
            "double" => Self::Double,
            "json_escaped" => Self::JsonEscaped,
            "libpq_single" => Self::LibpqSingle,
            "unquoted" => Self::Unquoted,
            _ => return None,
        })
    }

    /// The value at `start`: where its closing framing ends and the inner
    /// span the credential occupies, or `None`.
    fn value_span(self, bytes: &[u8], start: usize) -> Option<ValueSpan> {
        match self {
            Self::Single => quoted_span(bytes, start, b'\'', b'\\'),
            Self::Double => quoted_span(bytes, start, b'"', b'\\'),
            Self::JsonEscaped => {
                if bytes.get(start) == Some(&b'\\') {
                    json_escaped_span(bytes, start)
                } else {
                    quoted_span(bytes, start, b'"', b'\\')
                }
            }
            Self::LibpqSingle => libpq_span(bytes, start),
            Self::Unquoted => {
                let mut i = start;
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b' ' | b'\t' | b'\n' | b'\r' | b'&' | b';' | b',' | b'"' | b'\''
                    )
                {
                    i += 1;
                }
                (i > start).then_some(ValueSpan {
                    end: i,
                    inner: (start, i),
                })
            }
        }
    }
}

/// One parsed `kv` value: where the value ends (surrounding quotes included)
/// and the inner span a capture-preserving replacement, validator, or allowlist
/// targets.
#[derive(Clone, Copy)]
struct ValueSpan {
    /// Just past the value's closing quote, when it has one.
    end: usize,
    /// The credential between the quotes; the run itself when unquoted.
    inner: (usize, usize),
}

/// The memo of the last `unquoted` value run. An unquoted value ends where
/// the non-value class begins, so every start inside one run answers the
/// same end — which is what a rejected candidate asks for when the scan
/// resumes inside the value it declined.
#[derive(Default)]
struct UnquotedRuns(Option<(usize, usize)>);

impl UnquotedRuns {
    fn span(&mut self, bytes: &[u8], start: usize) -> Option<ValueSpan> {
        if let Some((run_start, run_end)) = self.0
            && run_start <= start
            && start < run_end
        {
            return Some(ValueSpan {
                end: run_end,
                inner: (start, run_end),
            });
        }
        let span = QuoteMode::Unquoted.value_span(bytes, start)?;
        self.0 = Some((start, span.end));
        Some(span)
    }
}

/// A JSON string encoded inside another JSON string. The outer `\"` (or
/// repr-escaped `\'`) opens the inner quote. Decoding one outer escape at a
/// time tracks the inner escape state, so an escaped inner quote stays
/// content and only the inner closing quote terminates the value.
fn json_escaped_span(bytes: &[u8], start: usize) -> Option<ValueSpan> {
    let quote = match bytes.get(start..start + 2) {
        Some(b"\\\"") => b'"',
        Some(b"\\'") => b'\'',
        _ => return None,
    };
    let mut i = start + 2;
    let mut inner_escaped = false;
    while i < bytes.len() {
        let (decoded, next) = if bytes[i] == b'\\' && i + 1 < bytes.len() {
            (bytes[i + 1], i + 2)
        } else {
            (bytes[i], i + 1)
        };
        if inner_escaped {
            inner_escaped = false;
        } else if decoded == b'\\' {
            inner_escaped = true;
        } else if decoded == quote {
            return Some(ValueSpan {
                end: next,
                inner: (start + 2, i),
            });
        }
        i = next;
    }
    None
}

/// A quoted run opening at `start`: the index just past its closing `quote`,
/// with `escape`-prefixed bytes skipped, and the inner span between them.
fn quoted_span(bytes: &[u8], start: usize, quote: u8, escape: u8) -> Option<ValueSpan> {
    if bytes.get(start) != Some(&quote) {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b if b == escape => i += 2,
            b if b == quote => {
                return Some(ValueSpan {
                    end: i + 1,
                    inner: (start + 1, i),
                });
            }
            _ => i += 1,
        }
    }
    None
}

/// A libpq `'…'` run: `''` doubling and `\` escapes are content, the first
/// other `'` closes it.
fn libpq_span(bytes: &[u8], start: usize) -> Option<ValueSpan> {
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
            b'\'' => {
                return Some(ValueSpan {
                    end: i + 1,
                    inner: (start + 1, i),
                });
            }
            _ => i += 1,
        }
    }
    None
}

/// Where a `context` rule's match ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedactTarget {
    /// Redact the value segments after the trigger and separator.
    Value,
    /// Redact trigger, separator and value.
    Full,
}

impl RedactTarget {
    pub const NAMES: [&'static str; 2] = ["value", "full"];

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "value" => Self::Value,
            "full" => Self::Full,
            _ => return None,
        })
    }
}

/// The compiled form of one rule kind.
enum RuleKind {
    Builtin(BuiltinRule),
    Prefix {
        prefixes: AhoCorasick,
        min_tail: usize,
        max_tail: Option<usize>,
        maximal: bool,
        tail_charset: CompiledCharset,
        left: CompiledBoundary,
        right: CompiledBoundary,
        escape_carveouts: bool,
    },
    Segment {
        segments: Vec<CompiledSeg>,
        run_slots: Vec<CompiledCharset>,
        left: CompiledBoundary,
        right: CompiledBoundary,
    },
    Context {
        phrases: AhoCorasick,
        sep_chars: Vec<char>,
        max_sep_bytes: usize,
        value_segments: Vec<CompiledSeg>,
        run_slots: Vec<CompiledCharset>,
        left: CompiledBoundary,
        right: CompiledBoundary,
    },
    /// A `key = value` shape: the key is read backwards from each
    /// `=`/`:` delimiter, the value forwards. [`KvScan`] carries the compiled
    /// key engine and the value's quote grammar. Boxed so the largest rule
    /// variant does not set the size of every compiled rule.
    Kv(Box<KvScan>),
    /// A runtime set of literal strings matched by one automaton.
    Literals(LiteralScan),
    /// Every whole URL token over the rule's schemes, with host exemptions.
    Url(UrlScanner),
}

/// One compiled `literals` rule: the shared literal automaton, the longest
/// literal (which bounds how far a start's matches can lag behind the scan,
/// see [`literal_candidates`]), and the two anchors each occurrence holds.
struct LiteralScan {
    automaton: AhoCorasick,
    max_literal_bytes: usize,
    left: CompiledBoundary,
    right: CompiledBoundary,
}

/// One compiled `kv` rule: the shared key engine, the boundary and anchor
/// vocabulary the enclosing key token is read with, and the value grammar.
struct KvScan {
    /// The shared key-matching engine, compiled for the delimiter-shaped
    /// question (`CompiledKeyMatcher::compile_for_kv`).
    matcher: CompiledKeyMatcher,
    key_match: KeyMatch,
    /// The configured `separators`, as written: the enclosing-token walk and
    /// (with `folded_separators` off) the key boundary read these literal
    /// bytes.
    separators: String,
    /// In `segment` matching, whether the boundary reads the engine's folded
    /// separator mask instead of the literal bytes, which is what
    /// `case_fold="unicode"` and `separator_equivalence` ask for.
    folded_separators: bool,
    anchors: Vec<Anchor>,
    allow_spaces: bool,
    quote_modes: Vec<QuoteMode>,
}

/// One rule, before compilation: the shape the Python mapping and the Rust
/// tests both build. `kind` carries the per-kind fields; the rest is the
/// shared policy every kind accepts.
pub struct RuleSpec {
    pub name: String,
    pub label: Option<String>,
    pub priority: i16,
    pub stage: u8,
    pub validator: Option<Validator>,
    pub allow_prefixes: Vec<String>,
    pub allow_exact: Vec<String>,
    /// Compare `allow_prefixes`/`allow_exact` under ASCII case folding.
    /// Affects nothing but the allowlists, and is implied by no other field.
    pub allow_case_insensitive: bool,
    /// The rule's replacement. `None` means the `"***"` literal; the Python
    /// constructor folds its `default_replace` into every spec before
    /// compiling, so this fallback only applies to direct Rust callers.
    pub replace: Option<Replace>,
    pub kind: RuleSpecKind,
}

/// The per-kind fields of a [`RuleSpec`], uncompiled.
///
/// `#[non_exhaustive]` because a new rule kind is an additive feature, and a
/// caller's exhaustive match over the kinds would otherwise stop compiling on
/// a minor release.
#[non_exhaustive]
pub enum RuleSpecKind {
    /// One built-in rule, invoked atomically.
    Builtin { builtin: BuiltinRule },
    /// A marker set plus a charset-bounded tail. `escape_carveouts` admits a
    /// marker past a failed left boundary when an escape sequence ends right
    /// before it (`%2Fsk-…`, a `\uXXXX` escape, an ANSI CSI span), because
    /// that glue is formatting, not the marker's own token.
    Prefix {
        prefixes: Vec<String>,
        min_tail: usize,
        max_tail: Option<usize>,
        maximal: bool,
        tail_charset: Charset,
        case_insensitive: bool,
        left: Boundary,
        right: Boundary,
        escape_carveouts: bool,
    },
    /// A bounded segment sequence, walked from each candidate start.
    Segment {
        segments: Vec<Seg>,
        case_insensitive: bool,
        left: Boundary,
        right: Boundary,
    },
    /// A trigger phrase, a horizontal separator run, and a value. The
    /// separator may be zero to `max_sep_bytes` bytes long but at least one
    /// separator byte is required (otherwise the "context" is a prefix).
    Context {
        phrases: Vec<String>,
        value_segments: Vec<Seg>,
        sep_chars: String,
        max_sep_bytes: usize,
        case_insensitive: bool,
        left: Boundary,
        right: Boundary,
        target: RedactTarget,
    },
    /// A `key = value` shape: the key is read backwards from each
    /// `=`/`:` delimiter, the value forwards. `key_match` scopes how much
    /// text before the delimiter counts as the key; `anchors` names the
    /// positions a key may start at (an empty list accepts any). The key
    /// lookup itself is `CompiledKeyMatcher`'s engine, so `split_camel_case`,
    /// `separator_equivalence`, and `case_fold` mean what they mean there.
    /// The legacy `segment` ASCII/non-equivalent left boundary reads
    /// `separators` literally rather than using the engine's folded separator mask.
    Kv {
        keys: Vec<String>,
        key_match: KeyMatch,
        separators: String,
        anchors: Vec<Anchor>,
        allow_spaces: bool,
        quote_modes: Vec<QuoteMode>,
        case_insensitive: bool,
        split_camel_case: bool,
        separator_equivalence: bool,
        case_fold: KeyCaseFold,
        preserve_key: bool,
    },
    /// A runtime set of literal strings, matched by one automaton. Every
    /// entry must be non-empty; the set as written is charged against
    /// [`MAX_SPEC_BYTES`] before duplicates are removed. `left`/`right`
    /// anchor each occurrence like any other rule's match.
    Literals {
        literals: Vec<String>,
        case_insensitive: bool,
        left: Boundary,
        right: Boundary,
    },
    /// Every RFC 3986 ASCII URL whose scheme is in `schemes`, reported as one
    /// whole token from the scheme's first byte through its path, query, and
    /// fragment. `schemes` is `1..=32` scheme spellings, ASCII-lowercased,
    /// deduplicated, and sorted at compile time; `allow_hosts` is at most 128
    /// host spellings (an exact hostname, IPv4 address, IPv6 literal, or a
    /// leading `*.domain` wildcard) whose URL tokens are exempt.
    ///
    /// The rule defines no capture, so `mask_capture` is refused, and a URL is
    /// meaningful as a whole, so `validator` is refused too.
    Url {
        schemes: Vec<String>,
        allow_hosts: Vec<String>,
    },
}

// --- the compiled redactor -------------------------------------------------

struct CompiledRule {
    name: String,
    label: String,
    /// This rule's `label` as an index into
    /// [`CompiledRedactor::distinct_labels`], assigned at compile time so a
    /// label-set scan addresses its bitset directly.
    label_id: u8,
    priority: i16,
    stage: u8,
    validator: Option<Validator>,
    allowlist: AllowList,
    replace: Replace,
    /// Source-independent replacement bytes: a literal's length, a template's
    /// expanded length, a token's framed digest length, or a capture mask's
    /// length. Computed once so a later-round growth check never renders to
    /// learn how large the replacement will be.
    replacement_len: usize,
    /// Whether `replace` targets the capture span for literal/template/token
    /// (`kv`'s `preserve_key`).
    replace_capture: bool,
    /// Whether this rule's replacement targets its capture sub-span, derived
    /// once at compile time from `replace`, `replace_capture`, and `kind`.
    targets_capture: bool,
    /// Whether this builtin's strict or API-key lanes reconcile folded
    /// candidates without legacy auth anchors.
    legacy_free_anchor_frames: bool,
    /// Anchor families this log builtin's own lanes protect.
    log_anchor_families: u8,
    kind: RuleKind,
}

impl CompiledRule {
    /// Whether this rule declares an allowlist. Allowlist checks need the
    /// candidate projected back to the original text; validator checks do not.
    fn has_allowlist(&self) -> bool {
        !self.allowlist.is_empty()
    }

    /// Whether filtering needs the candidate projected onto the original
    /// stage text for an allowlist or URL host exemption.
    fn needs_original_projection(&self) -> bool {
        self.has_allowlist() || matches!(&self.kind, RuleKind::Url(scan) if scan.has_allow_hosts())
    }

    /// Whether this rule is a legacy/extended auth builtin that a same-stage
    /// strict auth builtin must subsume after filters run.
    fn is_strict_auth_companion(&self) -> bool {
        matches!(&self.kind, RuleKind::Builtin(builtin) if builtin.is_strict_auth_companion())
    }

    fn has_internal_strict_auth_companion(&self) -> bool {
        matches!(&self.kind, RuleKind::Builtin(builtin) if builtin.has_internal_strict_auth_companion())
    }

    /// The text `allow_exact`/`allow_prefixes` are matched against: a `kv`
    /// candidate's unquoted value (the same target as its validator), the
    /// full match for every other kind. An exempt `kv` match still spends
    /// its whole `key=value` span during enumeration.
    fn allowlist_subject<'t>(&self, candidate: &Candidate, text: &'t str) -> &'t str {
        match (&self.kind, candidate.cap) {
            (RuleKind::Kv(_), Some((start, end))) => &text[start..end],
            _ => &text[candidate.start..candidate.end],
        }
    }

    /// Whether a `url` rule's host exemptions cover this candidate, read from
    /// the candidate projected onto the original stage text.
    ///
    /// The projection is what makes the exemption safe: a folded lane never
    /// reads its own bytes for the host, so an invisible or lookalike scalar
    /// cannot spell a host the operator allowlisted.
    fn host_exempts(&self, candidate: &Candidate, text: &str) -> bool {
        match &self.kind {
            RuleKind::Url(scan) if scan.has_allow_hosts() => scan.exempts_candidate(
                text,
                UrlSpan {
                    start: candidate.start,
                    end: candidate.end,
                },
            ),
            _ => false,
        }
    }
}

/// One rule's `allow_exact`/`allow_prefixes` lists, in the shape the scan
/// tests them in: sorted, deduplicated, prefix-free, and folded once at
/// compilation so a candidate costs no allocation and at most one binary
/// search per list.
///
/// ASCII folding (`allow_case_insensitive`) lowercases `A-Z` only, exactly
/// like the RFC 9110 auth scheme vocabulary it exists for (`Bearer ***`,
/// `bAsIc ***`, `Token ***`), and preserves UTF-8 boundaries because an
/// ASCII byte can never be part of a multi-byte scalar.
struct AllowList {
    /// The exempt whole values, sorted and deduplicated.
    exact: Vec<Box<str>>,
    /// The exempt value prefixes, sorted and prefix-free: no entry is a
    /// prefix of another, so only the last entry sorting at or before a
    /// candidate can be its prefix.
    prefixes: Vec<Box<str>>,
    case_insensitive: bool,
}

impl AllowList {
    fn new(allow_exact: &[String], allow_prefixes: &[String], case_insensitive: bool) -> Self {
        let folded = |entries: &[String]| -> Vec<Box<str>> {
            let mut out: Vec<Box<str>> = entries
                .iter()
                .map(|entry| {
                    if case_insensitive {
                        entry.to_ascii_lowercase().into_boxed_str()
                    } else {
                        Box::from(entry.as_str())
                    }
                })
                .collect();
            out.sort_unstable();
            out.dedup();
            out
        };
        let exact = folded(allow_exact);
        let mut prefixes = folded(allow_prefixes);
        // Keep only the entries no earlier (shorter, therefore smaller) entry
        // already covers: `a`, `ab`, `b` keeps `a` and `b`.
        let mut pruned: Vec<Box<str>> = Vec::with_capacity(prefixes.len());
        for entry in prefixes.drain(..) {
            if pruned
                .last()
                .is_some_and(|kept| entry.starts_with(kept.as_ref()))
            {
                continue;
            }
            pruned.push(entry);
        }
        Self {
            exact,
            prefixes: pruned,
            case_insensitive,
        }
    }

    fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.prefixes.is_empty()
    }

    /// How `subject` matches this allowlist. Exact matches are checked first
    /// so an explicit whole-value exemption wins over a prefix match. One
    /// binary search per list, no allocation.
    fn match_kind(&self, subject: &str) -> AllowMatch {
        if self
            .exact
            .binary_search_by(|entry| self.compare(entry, subject))
            .is_ok()
        {
            AllowMatch::Exact
        } else if self.matches_prefix(subject) {
            AllowMatch::Prefix
        } else {
            AllowMatch::None
        }
    }

    /// Is `subject` exempt? One binary search per list, no allocation.
    fn allows(&self, subject: &str) -> bool {
        self.match_kind(subject).is_allowed()
    }

    /// In the prefix-free list, the last entry at or before `subject` is the
    /// only one that can be a prefix of it (see [`Self::new`]).
    fn matches_prefix(&self, subject: &str) -> bool {
        let position = self
            .prefixes
            .partition_point(|entry| self.compare(entry, subject) != std::cmp::Ordering::Greater);
        self.prefixes
            .get(position.wrapping_sub(1))
            .is_some_and(|entry| {
                subject.len() >= entry.len()
                    && self.equal_span(entry, &subject.as_bytes()[..entry.len()])
            })
    }

    /// Sort order for `binary_search_by`/`partition_point`: the stored entries
    /// are already folded, so only the candidate side is folded here.
    fn compare(&self, entry: &str, subject: &str) -> std::cmp::Ordering {
        if self.case_insensitive {
            entry
                .bytes()
                .cmp(subject.bytes().map(|byte| byte.to_ascii_lowercase()))
        } else {
            entry.as_bytes().cmp(subject.as_bytes())
        }
    }

    fn equal_span(&self, entry: &str, span: &[u8]) -> bool {
        if self.case_insensitive {
            span.eq_ignore_ascii_case(entry.as_bytes())
        } else {
            span == entry.as_bytes()
        }
    }
}

/// One candidate span, in the current stage text's byte coordinates.
#[derive(Clone, Copy, Debug)]
struct Candidate {
    start: usize,
    /// Exclusive end.
    end: usize,
    /// The rule's capture sub-span, when it defines one.
    cap: Option<(usize, usize)>,
    /// The rule index.
    rule: usize,
    /// Whether this candidate came from a strict auth-header lane and can
    /// subsume a same-stage legacy/extended companion candidate.
    strict_auth: bool,
    /// Whether this candidate came from the basic/extended auth subset of a
    /// companion builtin, rather than an independent lane in that builtin.
    auth_companion: bool,
    /// Whether this candidate is an `api_key_headers` query owner.
    api_key_owner: bool,
    /// Whether this candidate is a deferred conninfo fallback for an
    /// `[?&]api_key=` value owned by a separately filtered rule.
    api_key_query_fallback: bool,
    /// Whether the producing lane's own scanner already consulted preserved
    /// anchors.
    anchor_aware: bool,
    /// Whether the producing scanner resolved a quoted or wrapper-quoted value
    /// container for this span.
    quoted_container: bool,
    /// Which detection lane produced this candidate.
    lane: Lane,
    /// Whether a raw-shadow projection injected this candidate to cover a
    /// later-stage or later-round obligation. Synthetic obligations poison
    /// same-value narrowing and same-span capture overrides so a fold-only
    /// candidate cannot narrow away a required raw redaction.
    synthetic_obligation: bool,
}

impl Candidate {
    fn new(start: usize, end: usize, cap: Option<(usize, usize)>, rule: usize) -> Self {
        Self {
            start,
            end,
            cap,
            rule,
            strict_auth: false,
            auth_companion: false,
            api_key_owner: false,
            api_key_query_fallback: false,
            anchor_aware: false,
            quoted_container: false,
            lane: Lane::Raw,
            synthetic_obligation: false,
        }
    }
}

/// Source Unicode scalar index for a folded start boundary `index`, or `None`
/// when `index` is at folded EOF (`origins.len()`).
///
/// A deletion immediately before the first kept scalar may itself be
/// credential material (`ascii_printable` drops printable non-ASCII too). Start
/// after the previous kept source scalar, not at the current one, so that gap
/// cannot survive redaction. Repeated origins are an NFKC expansion, not a
/// deletion gap: taking the minimum keeps the whole expanded source scalar.
fn folded_start_origin(origins: &[usize], index: usize) -> Option<usize> {
    let current = *origins.get(index)?;
    let previous_end = if index == 0 {
        0
    } else {
        origins[index - 1].saturating_add(1)
    };
    Some(previous_end.min(current))
}

/// Source Unicode scalar index for a folded end boundary `index`, or `None`
/// when `index` is at a non-empty fold's EOF (`origins.len()`).
///
/// Extends through a deletion gap to the next kept scalar, and through
/// trailing deletions at EOF. Repeated origins still collapse an NFKC
/// expansion to its one source scalar.
fn folded_end_origin(origins: &[usize], index: usize) -> Option<usize> {
    if index == 0 {
        return Some(0);
    }
    let next = *origins.get(index)?;
    let last_end = origins[index - 1].saturating_add(1);
    Some(last_end.max(next))
}

/// O(1) candidate-boundary mapping after one linear table construction.
/// The tables are built lazily by the folded lane, only when a candidate
/// exists on a mutated fold.
struct FoldedMapper {
    boundaries: Vec<(usize, usize)>,
}

impl FoldedMapper {
    fn new(original: &str, folded_text: &str, origins: &[usize]) -> Self {
        let folded_chars = origins.len();
        debug_assert_eq!(folded_text.chars().count(), folded_chars);
        let mut original_offsets: Vec<usize> =
            original.char_indices().map(|(index, _)| index).collect();
        original_offsets.push(original.len());
        let original_chars = original_offsets.len() - 1;
        let map_start = |index: usize| {
            folded_start_origin(origins, index).map_or(original_offsets[original_chars], |origin| {
                original_offsets[origin.min(original_chars)]
            })
        };
        let map_end = |index: usize| {
            folded_end_origin(origins, index).map_or(original_offsets[original_chars], |origin| {
                original_offsets[origin.min(original_chars)]
            })
        };
        let mut boundaries = vec![(0, 0); folded_text.len() + 1];
        for (index, (byte, _)) in folded_text.char_indices().enumerate() {
            boundaries[byte] = (map_start(index), map_end(index));
        }
        boundaries[folded_text.len()] = (map_start(folded_chars), map_end(folded_chars));
        Self { boundaries }
    }

    fn map(&self, candidate: &Candidate) -> Candidate {
        let cap = candidate.cap.map(|(start, end)| {
            if start == end {
                // An empty capture has no final character of its own. Map
                // both sides through the preceding character so deletion
                // folds cannot invert it.
                let offset = self.boundaries[start].1;
                (offset, offset)
            } else {
                (self.boundaries[start].0, self.boundaries[end].1)
            }
        });
        Candidate {
            start: self.boundaries[candidate.start].0,
            end: self.boundaries[candidate.end].1,
            cap,
            ..*candidate
        }
    }

    /// Project any folded byte span `[start, end)` of step boundaries onto the
    /// stage text, using the same boundary map as [`Self::map`].
    fn map_span(&self, start: usize, end: usize) -> (usize, usize) {
        (self.boundaries[start].0, self.boundaries[end].1)
    }
}

/// Forward-only cursor mapping nondecreasing Unicode scalar indices in
/// `original` to byte offsets without allocating a full-text offset table.
struct SourceByteCursor<'a> {
    chars: std::str::CharIndices<'a>,
    original_len: usize,
    char_index: usize,
    byte: usize,
}

impl<'a> SourceByteCursor<'a> {
    fn new(original: &'a str) -> Self {
        let mut chars = original.char_indices();
        let byte = chars.next().map_or(original.len(), |(b, _)| b);
        Self {
            chars,
            original_len: original.len(),
            char_index: 0,
            byte,
        }
    }

    fn byte_at(&mut self, target_char: usize) -> usize {
        debug_assert!(target_char >= self.char_index);
        while self.char_index < target_char {
            self.char_index += 1;
            self.byte = self.chars.next().map_or(self.original_len, |(b, _)| b);
        }
        self.byte
    }
}

/// Forward-only cursor mapping nondecreasing folded byte boundaries to folded
/// Unicode scalar indices without allocating a table.
struct FoldedByteCursor<'a> {
    chars: std::str::CharIndices<'a>,
    len: usize,
    char_index: usize,
    byte: usize,
}

impl<'a> FoldedByteCursor<'a> {
    fn new(folded: &'a str) -> Self {
        let mut chars = folded.char_indices();
        let byte = chars.next().map_or(folded.len(), |(b, _)| b);
        Self {
            chars,
            len: folded.len(),
            char_index: 0,
            byte,
        }
    }

    fn char_at(&mut self, target_byte: usize) -> usize {
        debug_assert!(target_byte >= self.byte);
        while self.byte < target_byte {
            self.char_index += 1;
            self.byte = self.chars.next().map_or(self.len, |(b, _)| b);
        }
        debug_assert_eq!(self.byte, target_byte);
        self.char_index
    }
}

/// Project folded byte spans in place onto `original`'s byte coordinates,
/// matching [`FoldedMapper::map_span`] byte-for-byte without allocating a
/// [`FoldedMapper`] table.
///
/// Uses independent monotonic cursors for start and end boundaries on both
/// sides: `origins` is nondecreasing, so `min(origins[k - 1] + 1, origins[k])`
/// and `max(origins[k - 1] + 1, origins[k])` are individually nondecreasing,
/// and spans may touch or overlap (as adjacent unmerged anchor frames do) while
/// their starts and ends stay monotonic.
struct FoldedSpanProjector<'a> {
    origins: &'a [usize],
    folded_len: usize,
    original_len: usize,
    folded_start: FoldedByteCursor<'a>,
    folded_end: FoldedByteCursor<'a>,
    original_start: SourceByteCursor<'a>,
    original_end: SourceByteCursor<'a>,
}

impl<'a> FoldedSpanProjector<'a> {
    fn new(original: &'a str, folded_text: &'a str, origins: &'a [usize]) -> Self {
        debug_assert_eq!(folded_text.chars().count(), origins.len());
        debug_assert!(origins.windows(2).all(|pair| pair[0] <= pair[1]));
        Self {
            origins,
            folded_len: folded_text.len(),
            original_len: original.len(),
            folded_start: FoldedByteCursor::new(folded_text),
            folded_end: FoldedByteCursor::new(folded_text),
            original_start: SourceByteCursor::new(original),
            original_end: SourceByteCursor::new(original),
        }
    }

    fn map_span(&mut self, start: usize, end: usize) -> (usize, usize) {
        debug_assert!(start <= end && end <= self.folded_len);
        let start_idx = self.folded_start.char_at(start);
        let end_idx = self.folded_end.char_at(end);
        let orig_start = folded_start_origin(self.origins, start_idx)
            .map_or(self.original_len, |origin| {
                self.original_start.byte_at(origin)
            });
        let orig_end = folded_end_origin(self.origins, end_idx)
            .map_or(self.original_len, |origin| {
                self.original_end.byte_at(origin)
            });
        (orig_start, orig_end)
    }

    /// Project a folded anchor frame used as a value-boundary marker. `end`
    /// follows the start-boundary convention of [`FoldedMapper::map`], so it
    /// lands exactly where the folded candidate's start does. `start` names the
    /// kept scalar that opens the frame or its preceding delimiter; pulling it
    /// back over a fold-deleted scalar would make anchor-name recovery skip
    /// onto the delimiter instead of the name.
    fn map_value_boundary_span(&mut self, start: usize, end: usize) -> (usize, usize) {
        debug_assert!(start <= end && end <= self.folded_len);
        let start_idx = self.folded_start.char_at(start);
        let end_idx = self.folded_end.char_at(end);
        let orig_start = self
            .origins
            .get(start_idx)
            .copied()
            .map_or(self.original_len, |origin| {
                self.original_start.byte_at(origin)
            });
        let orig_end = folded_start_origin(self.origins, end_idx)
            .map_or(self.original_len, |origin| {
                self.original_end.byte_at(origin)
            });
        (orig_start, orig_end)
    }
}

#[cfg(all(test, feature = "fold"))]
fn map_sorted_folded_spans(
    original: &str,
    folded_text: &str,
    origins: &[usize],
    spans: &mut [(usize, usize)],
) {
    if spans.is_empty() {
        return;
    }
    let mut projector = FoldedSpanProjector::new(original, folded_text, origins);
    for span in spans {
        let (start, end) = *span;
        *span = projector.map_span(start, end);
    }
}

fn map_sorted_folded_anchor_frames(
    original: &str,
    folded_text: &str,
    origins: &[usize],
    frames: &mut [AnchorFrame],
) {
    if frames.is_empty() {
        return;
    }
    let mut projector = FoldedSpanProjector::new(original, folded_text, origins);
    for frame in frames {
        let (start, end) = projector.map_span(frame.start, frame.end);
        frame.start = start;
        frame.end = end;
    }
}

/// Project folded anchor frames whose `end` is a value-boundary marker matched
/// against a projected candidate start, using the same start-boundary
/// convention for both endpoints.
fn map_sorted_folded_anchor_value_frames(
    original: &str,
    folded_text: &str,
    origins: &[usize],
    frames: &mut [AnchorFrame],
) {
    if frames.is_empty() {
        return;
    }
    let mut projector = FoldedSpanProjector::new(original, folded_text, origins);
    for frame in frames {
        let (start, end) = projector.map_value_boundary_span(frame.start, frame.end);
        frame.start = start;
        frame.end = end;
    }
}

/// One stage's merged survivors plus, when divergence tracking is active, the
/// independent raw-lane survivor list the raw/folded comparison resolves.
struct StageCandidates {
    /// Folded and raw lane survivors merged, reconciled, and suppressed.
    surviving: Vec<Candidate>,
    /// Whether this stage's folded and raw resolution can differ.
    may_diverge: bool,
    /// Raw-lane-only survivors matching an independent raw stage scan, or
    /// `None` when divergence tracking is disabled.
    raw_divergence: Option<Vec<Candidate>>,
}

/// Request-scoped lazy folded-lane projection and anchor state, shared across
/// unchanged stages of one round and reset whenever a stage splices and
/// refolds.
#[derive(Default)]
struct FoldedCache {
    mapper: Option<FoldedMapper>,
    anchors: Option<PreparedFoldedAnchors>,
    anchors_without_legacy: Option<PreparedFoldedAnchors>,
    /// Strict candidate frames in original stage coordinates, collected from
    /// the same builtin scans that produced the candidates being suppressed.
    strict_candidate_frames: Vec<(usize, usize)>,
    /// Raw-lane-only strict candidate frames for the divergence snapshot, kept
    /// apart from the merged folded+raw frames so a folded-only strict frame
    /// cannot suppress a raw-lane companion in the raw comparison.
    raw_strict_candidate_frames: Vec<(usize, usize)>,
    /// Per-rule original-coordinate intervals preserved by a prefix-exempt
    /// list split in either lane. Empty unless an allowlisted builtin produced
    /// a splittable list exemption on a mutated fold.
    exempt_regions: Vec<Vec<(usize, usize)>>,
}

impl FoldedCache {
    fn record_strict_candidate_frames(&mut self, frames: &[(usize, usize)]) {
        merge_strict_candidate_frames(&mut self.strict_candidate_frames, frames);
    }

    fn record_raw_strict_candidate_frames(&mut self, frames: &[(usize, usize)]) {
        merge_strict_candidate_frames(&mut self.raw_strict_candidate_frames, frames);
    }

    fn record_exempt_regions(&mut self, rule: usize, regions: Vec<(usize, usize)>) {
        if regions.is_empty() {
            return;
        }
        if self.exempt_regions.len() <= rule {
            self.exempt_regions.resize(rule + 1, Vec::new());
        }
        let existing = &mut self.exempt_regions[rule];
        if existing.is_empty() {
            *existing = merge_exempt_regions(regions);
        } else {
            let mut merged = std::mem::take(existing);
            merged.extend(regions);
            *existing = merge_exempt_regions(merged);
        }
    }

    fn is_exempt(&self, candidate: &Candidate) -> bool {
        self.is_exempt_span(candidate.rule, candidate.start, candidate.end)
    }

    fn is_exempt_span(&self, rule: usize, start: usize, end: usize) -> bool {
        self.exempt_regions
            .get(rule)
            .is_some_and(|regions| is_inside_exempt_region((start, end), regions))
    }
}

fn merge_strict_candidate_frames(dst: &mut Vec<(usize, usize)>, frames: &[(usize, usize)]) {
    if frames.is_empty() {
        return;
    }
    if frames.windows(2).all(|pair| pair[0].1 <= pair[1].0)
        && dst.last().is_none_or(|&(_, end)| end <= frames[0].0)
    {
        dst.extend_from_slice(frames);
        return;
    }
    dst.extend_from_slice(frames);
    dst.sort_unstable();
    dst.dedup();
    // Raw and folded projections of one logical header can have different
    // start offsets after a deleted separator. Nested strict frames also
    // overlap by construction. Canonicalize those overlapping projections
    // to their shared owner so exact frame comparisons remain meaningful;
    // adjacent headers stay distinct.
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(dst.len());
    for &(start, end) in dst.iter() {
        if let Some(last) = merged.last_mut()
            && start < last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    *dst = merged;
}

fn strict_candidate_frame_index(frames: &[(usize, usize)], candidate: &Candidate) -> Option<usize> {
    let index = frames
        .partition_point(|&(start, _)| start <= candidate.start)
        .checked_sub(1)?;
    frames
        .get(index)
        .is_some_and(|&(start, end)| start <= candidate.start && candidate.end <= end)
        .then_some(index)
}

/// Concrete candidate-projection dispatch shared by every lane walk so
/// [`CompiledRedactor::collect_lane_survivors`] compiles once instead of
/// monomorphizing per closure shape.
enum LaneMapper<'a> {
    Raw,
    Folded {
        original: &'a str,
        folded: &'a str,
        origins: Option<&'a [usize]>,
        mapper: &'a mut Option<FoldedMapper>,
    },
}

impl LaneMapper<'_> {
    fn map(&mut self, candidate: &Candidate) -> Candidate {
        match self {
            Self::Raw => Candidate {
                lane: Lane::Raw,
                ..*candidate
            },
            Self::Folded {
                original,
                folded,
                origins,
                mapper,
            } => {
                let origins = origins
                    .expect("folded candidate projection requires a mutated fold with offsets");
                let mut mapped = mapper
                    .get_or_insert_with(|| FoldedMapper::new(original, folded, origins))
                    .map(candidate);
                mapped.lane = Lane::Folded;
                mapped
            }
        }
    }

    fn map_span(&mut self, start: usize, end: usize) -> (usize, usize) {
        match self {
            Self::Raw => (start, end),
            Self::Folded {
                original,
                folded,
                origins,
                mapper,
            } => {
                let origins = origins
                    .expect("folded candidate projection requires a mutated fold with offsets");
                mapper
                    .get_or_insert_with(|| FoldedMapper::new(original, folded, origins))
                    .map_span(start, end)
            }
        }
    }
}

fn lane_mapper<'a>(
    lane: Lane,
    original: &'a str,
    folded: Option<&'a MutatedFold>,
    mapper: &'a mut Option<FoldedMapper>,
) -> LaneMapper<'a> {
    match lane {
        Lane::Raw => LaneMapper::Raw,
        Lane::Folded | Lane::FoldedRawValue => {
            let folded = folded.expect("folded lane requires a mutated fold");
            LaneMapper::Folded {
                original,
                folded: folded.text.as_str(),
                origins: folded.origins.as_deref(),
                mapper,
            }
        }
    }
}

/// Concrete survivor consumer shared by every lane walk so
/// [`CompiledRedactor::collect_lane_survivors`] compiles once.
enum SurvivorSink<'a, 'r> {
    Candidates(&'a mut Vec<Candidate>),
    Unresolved(&'a mut UnresolvedSpans<'r>),
    FirstHit(&'a mut bool),
}

impl SurvivorSink<'_, '_> {
    fn push(&mut self, candidate: Candidate) -> Verdict {
        match self {
            Self::Candidates(out) => {
                out.push(candidate);
                Verdict::Keep
            }
            Self::Unresolved(report) => report.keep(candidate),
            Self::FirstHit(fired) => {
                **fired = true;
                Verdict::Stop
            }
        }
    }
}

fn anchor_spans_for_lane(anchors: &PreparedFoldedAnchors, lane: Lane) -> &[AnchorFrame] {
    match anchors {
        PreparedFoldedAnchors::Empty => &[],
        PreparedFoldedAnchors::Shared(spans) => spans,
        PreparedFoldedAnchors::Split { raw, folded } => match lane {
            Lane::Raw => raw,
            Lane::Folded | Lane::FoldedRawValue => folded,
        },
    }
}

fn coalesce_anchor_frames(frames: &mut Vec<AnchorFrame>) {
    let mut write = 0usize;
    for read in 0..frames.len() {
        let frame = frames[read];
        if write > 0 && frame.start <= frames[write - 1].end {
            let last = &mut frames[write - 1];
            last.end = last.end.max(frame.end);
            last.families |= frame.families;
        } else {
            frames[write] = frame;
            write += 1;
        }
    }
    frames.truncate(write);
}

/// Whether a builtin rule owns PEM private-key blocks and masks their headers.
fn builtin_owns_pem(builtin: &BuiltinRule) -> bool {
    match builtin {
        BuiltinRule::Log(LogRule::SecretTokens | LogRule::PemKeyTruncated)
        | BuiltinRule::LogPreset(_) => true,
        BuiltinRule::Secret(rules) => rules.pem_key() || rules.pem_key_truncated(),
        BuiltinRule::Log(_) | BuiltinRule::Pii(_) => false,
    }
}

/// Whether a folded survivor of `rule` either starts at `x` or earlier with
/// end at least `y`, using the running max end over `(rule, start)` order.
fn folded_rule_covers(
    folded_entries: &[(usize, usize, usize)],
    rule: usize,
    x: usize,
    y: usize,
) -> bool {
    let hi = folded_entries.partition_point(|&(r, s, _)| r < rule || (r == rule && s <= x));
    hi > 0 && {
        let (r, _, max_end) = folded_entries[hi - 1];
        r == rule && max_end >= y
    }
}

/// Whether an independent surviving candidate covers the entire suffix a
/// trim would discard. Non-auth anchors need that survivor to start exactly at
/// the anchor's value start; auth anchors accept an anchor-aware survivor
/// anywhere between the value start and the next anchor (or the candidate
/// end). In both cases, mere prefix coverage is not ownership: the survivor
/// must reach the crossing candidate's end so no credential tail is abandoned.
fn independent_survivor_owns(
    anchor: AnchorFrame,
    candidate: &Candidate,
    anchors: &[AnchorFrame],
    anchor_idx: usize,
    all_spans: &[(usize, usize)],
    aware_spans: &[(usize, usize)],
) -> bool {
    if anchor.families & (ANCHOR_FAMILY_COOKIE | ANCHOR_FAMILY_OAUTH | ANCHOR_FAMILY_API_KEY) != 0 {
        let pos = all_spans.partition_point(|&(start, _)| start < anchor.end);
        return all_spans[pos..]
            .iter()
            .take_while(|&&(start, _)| start == anchor.end)
            .any(|&(_, end)| end >= candidate.end);
    }
    let mut bound = candidate.end;
    if let Some(next) = anchors.get(anchor_idx + 1)
        && next.start < bound
    {
        bound = next.start;
    }
    let pos = aware_spans.partition_point(|&(start, _)| start < anchor.end);
    pos < aware_spans.len()
        && aware_spans[pos].0 >= anchor.end
        && aware_spans[pos].0 < bound
        && aware_spans[pos].1 >= candidate.end
}

/// Reconcile one candidate against its lane's coalesced anchor frames.
fn reconcile_candidate_anchors(
    candidate: &mut Candidate,
    anchors: &[AnchorFrame],
    later_stage_anchors: u8,
    has_pem_owner: bool,
    folded_entries: &[(usize, usize, usize)],
    all_spans: &[(usize, usize)],
    aware_spans: &[(usize, usize)],
) -> bool {
    if anchors.is_empty() {
        return true;
    }
    if candidate.anchor_aware && candidate.lane == Lane::Folded {
        // The anchor-aware folded scanner already preserved every anchor its
        // grammar declined to cross, so value-crossing cuts are off; only a
        // candidate ending inside an anchor's own frame (a projection artifact
        // around NFKC expansion or a restored separator) trims without
        // dropping value bytes.
        for anchor in anchors {
            if anchor.start >= candidate.end {
                break;
            }
            if candidate.start < anchor.start && candidate.end <= anchor.end {
                candidate.end = anchor.start;
                break;
            }
        }
        return candidate.end > candidate.start;
    }
    let mut idx = anchors.partition_point(|anchor| anchor.end <= candidate.start);
    while idx < anchors.len() {
        let anchor = anchors[idx];
        if anchor.start >= candidate.end {
            break;
        }
        if candidate.anchor_aware {
            if folded_rule_covers(folded_entries, candidate.rule, anchor.start, anchor.end)
                || folded_rule_covers(
                    folded_entries,
                    candidate.rule,
                    candidate.start,
                    candidate.end,
                )
            {
                idx += 1;
                continue;
            }
            if candidate.start < anchor.start {
                candidate.end = anchor.start;
                break;
            }
            if candidate.end <= anchor.end {
                return false;
            }
            candidate.start = anchor.end;
            idx += 1;
            continue;
        }
        if candidate.quoted_container {
            return true;
        }
        if candidate.start < anchor.start {
            if candidate.end <= anchor.end {
                candidate.end = anchor.start;
                break;
            }
            let owned = if anchor.families & ANCHOR_FAMILY_PEM != 0 && !has_pem_owner {
                true
            } else {
                later_stage_anchors & anchor.families != 0
                    || independent_survivor_owns(
                        anchor,
                        candidate,
                        anchors,
                        idx,
                        all_spans,
                        aware_spans,
                    )
            };
            if owned {
                candidate.end = anchor.start;
                break;
            }
            idx += 1;
            continue;
        }
        if candidate.end <= anchor.end {
            return false;
        }
        candidate.start = anchor.end;
        if candidate.start >= candidate.end {
            return false;
        }
        idx += 1;
    }
    candidate.end > candidate.start
}

/// A linear merge over the folded scan's sorted, non-overlapping anchor spans
/// across one rule lane's start-ordered candidates. The cursor advances only
/// past anchors already ended at the candidate start; candidate spans never
/// rewrite an anchor. A candidate starting before an anchor keeps its prefix,
/// one starting inside an anchor keeps only the suffix past it, and one wholly
/// inside an anchor is dropped.
struct AnchorCursor<'a> {
    anchors: &'a [AnchorFrame],
    next: usize,
}

impl<'a> AnchorCursor<'a> {
    fn new(anchors: &'a [AnchorFrame]) -> Self {
        Self { anchors, next: 0 }
    }

    fn trim(&mut self, mut candidate: Candidate) -> Option<Candidate> {
        while self.next < self.anchors.len() && self.anchors[self.next].end <= candidate.start {
            self.next += 1;
        }
        let mut index = self.next;
        while index < self.anchors.len() {
            let (anchor_start, anchor_end) = {
                let anchor = self.anchors[index];
                (anchor.start, anchor.end)
            };
            if candidate.end <= anchor_start {
                self.next = index;
                return (candidate.end > candidate.start).then_some(candidate);
            }
            if candidate.start < anchor_start {
                candidate.end = anchor_start;
                self.next = index;
                return (candidate.end > candidate.start).then_some(candidate);
            }
            if candidate.end <= anchor_end {
                self.next = index;
                return None;
            }
            candidate.start = anchor_end;
            index += 1;
        }
        self.next = index;
        (candidate.end > candidate.start).then_some(candidate)
    }
}

/// A mutated fold detached from its input lifetime, carrying the origin map
/// required to project folded candidates back to stage byte coordinates.
struct MutatedFold {
    /// The folded scan text, with fold-deleted source separators restored
    /// before active header/key anchors whose left boundary they supplied (or
    /// a synthetic space when NFKC gluing deleted nothing).
    text: String,
    /// Per scan-text scalar source scalar index, when offsets were requested.
    /// Restored separators carry their original source indices; a synthetic
    /// space maps to the preceding source scalar whose NFKC expansion glued
    /// the anchor to a word, keeping that scalar outside the redacted span.
    origins: Option<Vec<usize>>,
}

/// Carry a [`PrintabilityMask`] across one folded stage's splice: every masked
/// source character outside a replaced window keeps its index in the spliced
/// output, so later stages fold it as the non-printable scalar it originally
/// was. A masked character inside a replaced window leaves with the secret it
/// hid. The windows can be narrower than the resolved spans: a context or KV
/// replacement preserves its frame, including any masked characters there.
/// `replacement_chars[k]` is the k-th window's replacement length in
/// characters, so the output index is tracked without re-measuring the splice.
/// Runs only on the surrogate lane; an ordinary input's empty mask returns
/// immediately.
fn carried_mask(
    text: &str,
    replaced_windows: &[(usize, usize)],
    replacement_chars: &[usize],
    mask: PrintabilityMask<'_>,
) -> Vec<usize> {
    debug_assert_eq!(
        replacement_chars.len(),
        replaced_windows.len(),
        "one replacement length per replaced window"
    );
    let mut carried = Vec::with_capacity(mask.len());
    let mut masked = mask.iter().peekable();
    let mut cursor = 0usize;
    let mut text_chars = 0usize;
    let mut out_chars = 0usize;
    for (index, &(start, end)) in replaced_windows.iter().enumerate() {
        let run = &text[cursor..start];
        let kept = carry_run(run, text_chars, out_chars, &mut masked, &mut carried);
        text_chars += kept + text[start..end].chars().count();
        out_chars += kept + replacement_chars[index];
        cursor = end;
    }
    carry_run(
        &text[cursor..],
        text_chars,
        out_chars,
        &mut masked,
        &mut carried,
    );
    carried
}

/// One untouched run of [`carried_mask`]'s walk: each masked source character
/// in `run` (whose first character is source index `run_start`) lands at
/// `out_start + offset`. Returns the run's character count.
fn carry_run(
    run: &str,
    run_start: usize,
    out_start: usize,
    masked: &mut std::iter::Peekable<std::slice::Iter<'_, usize>>,
    carried: &mut Vec<usize>,
) -> usize {
    let mut chars = 0usize;
    for (offset, _) in run.chars().enumerate() {
        let source = run_start + offset;
        while masked.next_if(|&&next| next < source).is_some() {}
        if masked.next_if(|&&next| next == source).is_some() {
            carried.push(out_start + offset);
        }
        chars = offset + 1;
    }
    chars
}

/// One resolved span mapped back to the input text's byte coordinates, with
/// the index of the rule that owns its metadata.
#[derive(Clone, Copy, Debug)]
struct InputSpan {
    start: usize,
    end: usize,
    rule: usize,
}

/// A resolved (disjoint) span plus the candidate that owns its metadata.
///
/// `capture_covers_cluster` permits a frame-preserving winner to render only
/// `winner.cap` (checked alongside `!expanded` and the compiled
/// `targets_capture` flag in `render_window`): true for a singleton, a non-empty same-value alternative
/// group, or an unexpanded cluster where every non-empty loser redaction window
/// is covered by `winner.cap` (or is an exact same-span full-match override
/// against a non-empty capture).
#[derive(Clone, Copy, Debug)]
struct Resolved {
    start: usize,
    end: usize,
    winner: Candidate,
    capture_covers_cluster: bool,
}

/// Where a folded scan records what each stage replaced, in the input text's
/// byte coordinates. Only a span report builds one: `scrub_folded` has none,
/// so it never pays for the provenance walk or the span buffer.
struct SpanTrail {
    /// The current stage text → input text map, re-anchored per splice.
    map: OriginMap,
    spans: Vec<InputSpan>,
}

impl SpanTrail {
    fn new(input_len: usize) -> Self {
        Self {
            map: OriginMap::identity(input_len),
            spans: Vec::new(),
        }
    }

    /// Record one stage's resolved spans, in that stage text's coordinates,
    /// with each span's rendered byte length in the stage output.
    fn record(&mut self, resolved: &[Resolved], rendered_lens: &[usize]) {
        let (mapped, next) = self.map.splice(resolved, rendered_lens);
        self.spans.extend(mapped);
        self.map = next;
    }
}

/// The unresolved folded report's accumulator. It charges the span budget as
/// each unique span is reported, so a flood aborts at `max_spans + 1` instead
/// of after its lane, and deduplicates only exact projected
/// `(start, end, rule)` ties — the one repeat two lanes can produce.
struct UnresolvedSpans<'a> {
    redactor: &'a CompiledRedactor,
    /// Whether a second lane was scanned, and so whether a repeat is possible.
    dedupe: bool,
    reported: HashSet<(usize, usize, usize)>,
    spans: Vec<InputSpan>,
    overflow: Option<RedactorError>,
}

impl<'a> UnresolvedSpans<'a> {
    fn new(redactor: &'a CompiledRedactor, dedupe: bool) -> Self {
        Self {
            redactor,
            dedupe,
            reported: HashSet::new(),
            spans: Vec::new(),
            overflow: None,
        }
    }

    /// Record one surviving candidate; `Stop` ends the lane at the first span
    /// past the budget.
    fn keep(&mut self, candidate: Candidate) -> Verdict {
        let tie = (candidate.start, candidate.end, candidate.rule);
        if self.dedupe && !self.reported.insert(tie) {
            return Verdict::Keep;
        }
        self.spans.push(InputSpan {
            start: candidate.start,
            end: candidate.end,
            rule: candidate.rule,
        });
        match self.redactor.check_spans(self.spans.len()) {
            Ok(()) => Verdict::Keep,
            Err(error) => {
                self.overflow = Some(error);
                Verdict::Stop
            }
        }
    }
}

/// One reported span, in codepoint indices of the input text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpanInfo {
    pub start: usize,
    pub end: usize,
    pub rule: String,
    pub label: String,
}

/// `scrub_report`'s answer: the scrubbed text, the per-rule counts in
/// first-fire order, and the redaction spans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub text: String,
    pub counts: Vec<(String, usize)>,
    pub spans: Vec<SpanInfo>,
}

/// The distinct labels one scan has fired, one bit per `label_id`.
///
/// `[u64; 4]` is exactly [`MAX_RULES`] bits and a compiled redactor carries at
/// most one distinct label per rule, so every id fits a stack array: an insert
/// is one shift and one or, and no `Vec`, `HashSet`, or sort is allocated.
/// `missing` turns "every distinct label has fired" into an O(1) question,
/// which is what lets a scan stop with rules still to walk.
struct FiredLabels {
    bits: [u64; 4],
    missing: usize,
}

impl FiredLabels {
    fn new(distinct: usize) -> Self {
        Self {
            bits: [0; 4],
            missing: distinct,
        }
    }

    /// The fire predicate's set: complete at the first label, so the shared
    /// fire walk stops instead of classifying every rule.
    fn stop_after_first() -> Self {
        Self {
            bits: [0; 4],
            missing: 1,
        }
    }

    fn has(&self, id: usize) -> bool {
        self.bits[id / 64] & (1u64 << (id % 64)) != 0
    }

    fn insert(&mut self, id: usize) {
        let word = &mut self.bits[id / 64];
        let mask = 1u64 << (id % 64);
        if *word & mask == 0 {
            *word |= mask;
            self.missing = self.missing.saturating_sub(1);
        }
    }

    fn is_complete(&self) -> bool {
        self.missing == 0
    }

    fn is_empty(&self) -> bool {
        self.bits.iter().all(|word| *word == 0)
    }

    /// The fired labels in `distinct_labels`' own `str::cmp` order.
    fn labels<'a>(&self, distinct_labels: &'a [Box<str>]) -> Vec<&'a str> {
        distinct_labels
            .iter()
            .enumerate()
            .filter(|(id, _)| self.has(*id))
            .map(|(_, label)| label.as_ref())
            .collect()
    }
}

/// Which detection lane a rule walk is reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    /// The input's own bytes.
    Raw,
    /// A mutated fold's bytes, projected back onto the input for allowlists.
    Folded,
    /// A folded candidate with a raw same-value alternative. Resolution uses
    /// this provenance to preserve ordinary alternatives without treating a
    /// different match frame as an exact raw twin for capture overrides.
    FoldedRawValue,
}

/// Everything [`CompiledRedactor::compile_with_options`] needs.
///
/// `#[non_exhaustive]` because every limit the engine grows is another field
/// here: a caller constructs one from [`Default`], so a new limit stays an
/// additive change rather than a break at every call site.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompiledRedactorOptions {
    /// `Replace.token` domain-separation salt: `None` is
    /// [`REDACTOR_DEFAULT_SALT`], `""` selects unsalted digests.
    pub salt: Option<String>,
    /// The most redactions one scan may report before it refuses.
    pub max_spans: Option<usize>,
    /// The most Unicode scalar values one scan may accept.
    pub max_input_chars: Option<usize>,
    /// What a limit overflow answers.
    pub limit_policy: LimitPolicy,
    /// How many value-changing rounds one scan may run (`1..=`[`MAX_ROUNDS`]).
    /// `1` is the single pass every earlier release shipped; a larger value
    /// repeats all four stages until a round makes no changing edits
    /// (cancelling edits across or within stages do not count as converged).
    /// When the round budget is spent, one non-recording confirmation pass
    /// checks for further edits.
    pub max_rounds: usize,
}

// Hand-written, not derived: a derived `Default` would put `max_rounds` at
// `0`, which compilation refuses, so every scan of a default option set would
// answer a refusal instead of the single pass it asks for.
impl Default for CompiledRedactorOptions {
    fn default() -> Self {
        Self {
            salt: None,
            max_spans: None,
            max_input_chars: None,
            limit_policy: LimitPolicy::default(),
            max_rounds: 1,
        }
    }
}

/// What one convergence round's splice is allowed to do.
#[derive(Clone, Copy)]
enum RoundCaps<'a> {
    /// The first round keeps every resolved span, exactly as one pass always
    /// did, with no multi-round growth ceiling.
    Initial,
    /// Later rounds keep only the spans whose replacement changes bytes and
    /// enforce the multi-round growth ceiling before every append.
    Later(&'a GrowthCeiling),
}

impl<'a> RoundCaps<'a> {
    fn record_all(self) -> bool {
        matches!(self, Self::Initial)
    }

    fn ceiling(self) -> Option<&'a GrowthCeiling> {
        match self {
            Self::Initial => None,
            Self::Later(ceiling) => Some(ceiling),
        }
    }
}

/// Fold state returned by [`CompiledRedactor::folded_round`] so the multi-round
/// driver reuses an already-valid fold on raw-only rounds or quiet trailing
/// stages and refolds only when the last populated stage spliced.
enum RoundFold {
    Ready(Option<MutatedFold>),
    NeedsRefold,
}

/// One folded round's result: the folded output when any stage spliced,
/// whether the fold still matches that output, and whether each lane changed
/// bytes.
struct FoldedRoundOutcome {
    next: Option<(String, Vec<usize>)>,
    fold: RoundFold,
    fold_changed: bool,
    raw_changed: bool,
}

/// One raw obligation candidate's deduplication key.
type ObligationKey = (usize, usize, Option<(usize, usize)>, usize);

/// One actual redaction window spliced into a text: the current-text byte
/// range a rule replaced and the replacement's own byte length.
#[derive(Clone, Copy, Debug)]
struct WindowEdit {
    start: usize,
    end: usize,
    rep_len: usize,
}

/// One earlier-stage `api_key_headers` owner claim in current text coordinates.
type OwnerClaim = (usize, usize);

/// Sort and merge owner claims into sorted, disjoint ranges in place.
fn normalize_owner_claims_in_place(claims: &mut Vec<OwnerClaim>) {
    claims.retain(|&(start, end)| start < end);
    if claims.len() <= 1 {
        return;
    }
    claims.sort_unstable();
    let mut write = 1usize;
    for read in 1..claims.len() {
        let (start, end) = claims[read];
        if start <= claims[write - 1].1 {
            claims[write - 1].1 = claims[write - 1].1.max(end);
        } else {
            claims[write] = (start, end);
            write += 1;
        }
    }
    claims.truncate(write);
}

/// Extend normalized owner claims with any owner-flagged candidates, keeping
/// the sorted disjoint invariant. No allocation or work when none are present.
fn extend_owner_claims(claims: &mut Vec<OwnerClaim>, candidates: &[Candidate]) {
    if !candidates.iter().any(|candidate| candidate.api_key_owner) {
        return;
    }
    claims.extend(owner_claims_from_candidates(candidates));
    normalize_owner_claims_in_place(claims);
}

/// Owner claims from surviving candidates that carry the `api_key_owner` flag.
fn owner_claims_from_candidates(candidates: &[Candidate]) -> Vec<OwnerClaim> {
    candidates
        .iter()
        .filter(|candidate| candidate.api_key_owner)
        .map(|candidate| (candidate.start, candidate.end))
        .collect()
}

/// Whether `(start, end)` overlaps any range in sorted, disjoint `claims`.
fn claims_overlap(claims: &[OwnerClaim], start: usize, end: usize) -> bool {
    let partition = claims.partition_point(|&(claim_start, _)| claim_start < end);
    partition > 0 && claims[partition - 1].1 > start
}

/// Suppress deferred `api_key` fallback candidates that overlap an owner claim
/// carried from an earlier stage.
fn suppress_api_key_fallbacks_over_claims(candidates: &mut Vec<Candidate>, claims: &[OwnerClaim]) {
    if claims.is_empty() || !candidates.iter().any(|c| c.api_key_query_fallback) {
        return;
    }
    candidates.retain(|candidate| {
        !candidate.api_key_query_fallback || !claims_overlap(claims, candidate.start, candidate.end)
    });
}

/// Carry owner claims across one stage splice in one forward sweep. A claim
/// boundary inside a replaced window collapses to the replacement's start (for
/// a claim start) or expands to its end (for a claim end).
fn map_claims_through_windows(claims: &[OwnerClaim], windows: &[WindowEdit]) -> Vec<OwnerClaim> {
    debug_assert!(
        claims.windows(2).all(|pair| pair[0].1 < pair[1].0),
        "owner claims must be sorted and disjoint"
    );
    if claims.is_empty() || windows.is_empty() {
        return claims.to_vec();
    }
    let mut mapped: Vec<OwnerClaim> = Vec::with_capacity(claims.len());
    let mut window_index = 0usize;
    let mut delta = 0isize;
    for &(start, end) in claims {
        while window_index < windows.len() && windows[window_index].end <= start {
            let window = windows[window_index];
            delta += window.rep_len as isize - (window.end - window.start) as isize;
            window_index += 1;
        }
        let mapped_start = if window_index < windows.len() && windows[window_index].start < start {
            (windows[window_index].start as isize + delta) as usize
        } else {
            (start as isize + delta) as usize
        };
        while window_index < windows.len() && windows[window_index].end <= end {
            let window = windows[window_index];
            delta += window.rep_len as isize - (window.end - window.start) as isize;
            window_index += 1;
        }
        let mapped_end = if window_index < windows.len() && windows[window_index].start < end {
            ((windows[window_index].start as isize + delta) as usize)
                .saturating_add(windows[window_index].rep_len)
        } else {
            (end as isize + delta) as usize
        };
        if mapped_start >= mapped_end {
            continue;
        }
        if let Some(last) = mapped.last_mut()
            && mapped_start <= last.1
        {
            last.1 = last.1.max(mapped_end);
        } else {
            mapped.push((mapped_start, mapped_end));
        }
    }
    mapped
}

/// Lazy raw-pipeline shadow state for multi-stage and multi-round folded
/// scans. A single-stage, single-round redactor never allocates one.
enum RawShadow {
    /// Single-stage, single-round scan: no later stage or round can consume a
    /// raw obligation, so the shadow is permanently disabled.
    Disabled,
    /// The raw lane's output is byte-identical to the folded output.
    Synchronized,
    /// The raw and folded lanes diverged after a shared stage input `B`; both
    /// maps anchor their current text back to `B`.
    Diverged {
        raw_text: String,
        raw_map: OriginMap,
        fold_map: OriginMap,
        raw_ceiling: Option<GrowthCeiling>,
        raw_claims: Vec<OwnerClaim>,
    },
    /// The raw lane reached its fixed point; its buffers are dropped and it is
    /// not scanned again.
    Converged,
}

/// The multi-round growth ceiling: `max(8N, 64 KiB, 2 * L0)` for `N` input
/// bytes and `L0` bytes after the first round.
///
/// A multi-round scan can expand without bound (`a -> aa` doubles the text
/// every round), so a later round proves the next append keeps its output
/// inside this fixed budget BEFORE the bytes are copied. The 64 KiB floor
/// leaves ordinary label expansions room; the proportional terms scale with
/// the input and with what the first round already produced.
#[derive(Clone)]
struct GrowthCeiling {
    limit: usize,
    input_bytes: usize,
    round0_bytes: usize,
}

impl GrowthCeiling {
    fn new(input_bytes: usize, round0_bytes: usize) -> Result<Self> {
        match (input_bytes.checked_mul(8), round0_bytes.checked_mul(2)) {
            (Some(eight_n), Some(two_l0)) => Ok(Self {
                limit: eight_n.max(64 * 1024).max(two_l0),
                input_bytes,
                round0_bytes,
            }),
            // A bound this arithmetic cannot represent is no bound at all, so
            // no later round may run: refuse instead of scanning unbounded.
            _ => Err(RedactorError::growth_ceiling_overflow(
                input_bytes,
                round0_bytes,
            )),
        }
    }

    fn check(&self, len: usize, rule: &str, stage: u8) -> Result<()> {
        if len > self.limit {
            return Err(RedactorError::growth_ceiling_exceeded(
                self.input_bytes,
                self.round0_bytes,
                self.limit,
                rule,
                stage,
            ));
        }
        Ok(())
    }
}

/// One stage's splice: the stage's new text and the [`PrintabilityMask`] that
/// follows it. The edits it kept are already charged and, on the reporting
/// paths, already recorded, so only the text, mask, and change flag outlive
/// the splice.
struct StageSplice {
    text: String,
    /// The carried mask, empty when the stage carried none.
    mask: Vec<usize>,
    /// Whether any kept edit changed its own source bytes. This is not
    /// derivable from the stage's final text because disjoint edits can
    /// cancel one another within the stage.
    changed: bool,
}

/// The fold one folded pipeline applies to every stage and every round: the
/// mode, whether `fold_fullstop` runs, and the folded output's own cap.
#[derive(Clone, Copy)]
struct FoldArgs {
    mode: fold_impl::Mode,
    fullstop: bool,
    max_chars: Option<usize>,
}

impl FoldArgs {
    /// Fold `text` under `mask`, keeping the offset maps a candidate needs to
    /// be projected back onto the stage text.
    fn apply<'t>(
        &self,
        text: &'t str,
        mask: PrintabilityMask<'_>,
    ) -> Result<fold_impl::Folded<'t>> {
        fold_impl::fold_with_offsets_masked(
            text,
            self.mode,
            self.fullstop,
            self.max_chars,
            true,
            mask,
        )
        .map_err(RedactorError::from_fold)
    }
}

/// What one convergence accumulates across its stages and rounds: the
/// cumulative `max_spans` charge every round shares, and on the reporting
/// paths the provenance trail that maps each recorded span back to the input.
/// A scrub collects no trail, so it pays for none.
struct RoundLedger {
    charged: usize,
    trail: Option<SpanTrail>,
}

impl RoundLedger {
    fn new<const COLLECT: bool>(input_len: usize) -> Self {
        Self {
            charged: 0,
            trail: if COLLECT {
                Some(SpanTrail::new(input_len))
            } else {
                None
            },
        }
    }

    /// Whether this scan walks the kept edits, which is the only reason to
    /// retain them past their splice.
    fn collects_trail(&self) -> bool {
        self.trail.is_some()
    }

    /// Charge edits against `max_spans` before their output is built. The
    /// counter is cumulative across rounds, so a later round cannot spend a
    /// budget an earlier one already used.
    fn charge(&mut self, redactor: &CompiledRedactor, additional: usize) -> Result<()> {
        self.charged = self.charged.saturating_add(additional);
        redactor.check_spans(self.charged)
    }

    /// Record one stage's kept edits on the reporting paths.
    fn record_stage(&mut self, kept: usize, edits: &[Resolved], lengths: &[usize]) {
        debug_assert!(
            !self.collects_trail() || kept == edits.len(),
            "a scan that walks the kept edits buffers every one of them"
        );
        if let Some(trail) = &mut self.trail {
            trail.record(edits, lengths);
        }
    }

    fn into_spans(self) -> Vec<InputSpan> {
        self.trail.map_or_else(Vec::new, |trail| trail.spans)
    }
}

/// A redaction spec compiled once: immutable, `Send + Sync`, and safe to
/// share across threads.
pub struct CompiledRedactor {
    rules: Vec<CompiledRule>,
    /// Every rule `label`, deduplicated and sorted by `str::cmp`, one entry per
    /// [`CompiledRule::label_id`]. Computed once at compile time so a
    /// label-set scan sorts nothing.
    distinct_labels: Vec<Box<str>>,
    /// Rule indices ordered by `(stage, declaration index)` so `contains`
    /// and `contains_folded` give every earlier stage a chance to stop the
    /// scan before later stages run.
    fire_order: Vec<usize>,
    salt: String,
    /// The union of every compiled builtin rule's active anchor owners, folded
    /// once at compile time so each builtin scan sees which companion lanes
    /// are present in the same redactor without changing per-rule isolation.
    preserved_anchors: PreservedAnchors,
    /// The union of every compiled builtin's active header/key anchor frames,
    /// used only to restore fold-deleted source boundaries before a folded
    /// scan. It includes basic/extended auth frames that are not cross-lane
    /// preserved anchors.
    folded_scan_anchors: PreservedAnchors,
    /// Bit `stage` is set when a compiled builtin in that same stage selects
    /// `auth_headers_strict`: same-stage legacy/extended companions scan
    /// outside strict frames and keep fallback spans inside them; after each
    /// rule's own filters, surviving strict candidates subsume companions in
    /// the same strict frame. This matches the fused preset's strict
    /// subsumption without changing cross-stage rule isolation or letting an
    /// exempt strict candidate hide a companion's secret.
    strict_auth_stages: u8,
    /// Whether this redactor has a same-stage strict auth builtin paired with
    /// a legacy/extended auth companion, so candidate collection needs the
    /// post-filter strict-subsumption pass. A fused strict preset needs it only
    /// with an allowlist, the sole path that emits its internal fallback spans.
    has_strict_subsumed_auth: bool,
    /// Whether a compiled builtin owns PEM private-key blocks and therefore
    /// masks their headers as well as their bodies.
    has_pem_owner: bool,
    /// Whether a compiled log lane preserves PEM headers for a separate owner.
    has_pem_preserving_lane: bool,
    /// Whether any compiled builtin needs folded owner or PEM anchor
    /// reconciliation or folded boundary restoration, so detection-only folds
    /// must retain source offset tables.
    needs_folded_anchor_reconciliation: bool,
    /// Anchor family bitmask owned by unconditional rules in stages after each
    /// stage index.
    later_stage_anchor_families: [u8; 4],
    /// True when `api_key_headers` is active only through allowlist-filtered
    /// rules alongside a separate conninfo builtin, so that conninfo builtin
    /// must emit a post-filter fallback for live `[?&]api_key=` values. The
    /// round pipelines carry post-filter owner claims across stages and map
    /// them through splices so a later-stage fallback cannot re-mask an earlier
    /// owner's replacement, including equal-byte fixed points.
    has_deferred_api_key_query_composition: bool,
    /// Bit `stage` is set when at least one compiled rule belongs to that
    /// stage. Used to skip divergence tracking after the last populated
    /// stage.
    populated_stages: u8,
    max_spans: Option<usize>,
    max_input_chars: Option<usize>,
    limit_policy: LimitPolicy,
    max_rounds: usize,
}

impl CompiledRedactor {
    /// Compile `specs`. `salt` follows the `Replace.token` contract
    /// (`None` = [`REDACTOR_DEFAULT_SALT`], `""` = unsalted).
    pub fn compile(
        specs: Vec<RuleSpec>,
        salt: Option<String>,
        max_spans: Option<usize>,
    ) -> Result<Self> {
        Self::compile_with_options(
            specs,
            CompiledRedactorOptions {
                salt,
                max_spans,
                ..CompiledRedactorOptions::default()
            },
        )
    }

    /// Compile `specs` with the full option set: token salt, `max_spans`,
    /// `max_input_chars`, `max_rounds`, and the limit overflow policy.
    pub fn compile_with_options(
        specs: Vec<RuleSpec>,
        options: CompiledRedactorOptions,
    ) -> Result<Self> {
        let CompiledRedactorOptions {
            salt,
            max_spans,
            max_input_chars,
            limit_policy,
            max_rounds,
        } = options;
        if max_rounds == 0 || max_rounds > MAX_ROUNDS {
            return Err(RedactorError::new(format!(
                "max_rounds must be in 1..={MAX_ROUNDS}, not {max_rounds}"
            )));
        }
        if specs.len() > MAX_RULES {
            return Err(RedactorError::new(format!(
                "too many rules: {} (maximum {MAX_RULES})",
                specs.len()
            )));
        }
        // The policy's own budget first (a replacement no standalone answer
        // could carry), then the spec budget, which charges it again beside
        // the rules: every fail-closed scrub answer clones it, so an
        // unbounded one would be an unbounded per-scan allocation.
        limit_impl::validate_limit_policy(&limit_policy)?;
        let mut spec_bytes = match &limit_policy {
            LimitPolicy::Redact(replacement) => replacement.len(),
            LimitPolicy::Throw => 0,
        };
        check_spec_budget(spec_bytes)?;
        let mut rules = Vec::with_capacity(specs.len());
        let mut preserved_anchors = PreservedAnchors::default();
        let mut folded_scan_anchors = PreservedAnchors::default();
        let mut strict_auth_stages = 0u8;
        let mut populated_stages = 0u8;
        let mut has_unfiltered_api_key_headers = false;
        let mut has_separate_conninfo_rule = false;
        for (index, spec) in specs.into_iter().enumerate() {
            let (rule, bytes) = compile_rule(spec, index)?;
            populated_stages |= 1 << rule.stage;
            if let RuleKind::Builtin(builtin) = &rule.kind {
                let owned = builtin.owned_anchors();
                preserved_anchors |= owned;
                folded_scan_anchors |= builtin.folded_scan_anchors();
                if owned.auth_strict {
                    strict_auth_stages |= 1 << rule.stage;
                }
                if builtin.owns_api_key_headers() && !rule.has_allowlist() {
                    has_unfiltered_api_key_headers = true;
                }
                if !builtin.owns_api_key_headers() && builtin.has_conninfo_lane() {
                    has_separate_conninfo_rule = true;
                }
            }
            spec_bytes = spec_bytes.saturating_add(bytes);
            check_spec_budget(spec_bytes)?;
            rules.push(rule);
        }
        let distinct_labels = number_labels(&mut rules);
        let fire_order = stage_fire_order(&rules);
        let has_strict_subsumed_auth =
            has_strict_subsumed_auth_composition(&rules, strict_auth_stages);
        let has_pem_owner = rules_have_pem_owner(&rules);
        let has_pem_preserving_lane = rules_have_pem_preserving_lane(&rules);
        debug_assert!(!preserved_anchors.any() || folded_scan_anchors.any());
        let needs_folded_anchor_reconciliation =
            folded_scan_anchors.any() || has_pem_preserving_lane;
        let later_stage_anchor_families =
            std::array::from_fn(|stage| later_stage_anchor_families(&rules, stage as u8));
        Ok(Self {
            rules,
            distinct_labels,
            fire_order,
            salt: salt.unwrap_or_else(|| REDACTOR_DEFAULT_SALT.to_owned()),
            preserved_anchors,
            folded_scan_anchors,
            strict_auth_stages,
            has_strict_subsumed_auth,
            has_pem_owner,
            has_pem_preserving_lane,
            needs_folded_anchor_reconciliation,
            later_stage_anchor_families,
            has_deferred_api_key_query_composition: preserved_anchors.api_key
                && !has_unfiltered_api_key_headers
                && has_separate_conninfo_rule,
            populated_stages,
            max_spans,
            max_input_chars,
            limit_policy,
            max_rounds,
        })
    }

    fn has_stage(&self, stage: u8) -> bool {
        (self.populated_stages & (1 << stage)) != 0
    }

    fn has_later_stage(&self, stage: u8) -> bool {
        (self.populated_stages >> (stage + 1)) != 0
    }

    fn needs_raw_shadow(&self) -> bool {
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

    /// Redact `text`. `Cow::Borrowed` exactly when the output is the input
    /// (no rule fired, a replacement reproduced the matched text, or the
    /// overflow replacement equals the input).
    pub fn scrub<'a>(&self, text: &'a str) -> Result<Cow<'a, str>> {
        self.limit_answer(
            self.raw_pipeline::<false>(text).map(|(out, _)| out),
            |replacement| overflow_cow(replacement, text),
        )
    }

    /// Does at least one rule fire? Ordinary compositions stop at the first
    /// surviving candidate, so a hit costs one rule's scan. A same-stage
    /// strict-auth composition or a deferred `api_key` owner/fallback
    /// composition may scan additional rules because companion labels,
    /// owner claims, and fallback suppression are known only after per-rule
    /// filters and post-filter resolution. This is the fire
    /// predicate, not a text-difference predicate: a replacement that
    /// happens to reproduce the matched text still answers `true` while
    /// [`Self::scrub`] returns the input unchanged. Under
    /// [`LimitPolicy::Redact`] an input past `max_input_chars` answers `true`
    /// (fail-closed) instead of refusing.
    ///
    /// `max_rounds` does not change this answer: the predicate inspects
    /// `text` itself, never the text a later round would produce.
    pub fn contains(&self, text: &str) -> Result<bool> {
        self.limit_answer(self.contains_body(text), |_| true)
    }

    fn contains_body(&self, text: &str) -> Result<bool> {
        self.check_input_chars(text)?;
        let mut fired = FiredLabels::stop_after_first();
        self.fire_labels(text, None, &mut fired);
        Ok(!fired.is_empty())
    }

    /// The sorted, deduplicated labels of the rules that fire on `text`.
    ///
    /// A rule's label is its `label`, or its `name` when the spec set none, so
    /// this is a classification (which kinds of sensitive data are present)
    /// rather than a rule list: two rules can share one label, and it is
    /// distinct from [`Self::scrub_report`]'s `counts`, which is keyed on the
    /// rule name.
    ///
    /// It answers the same unresolved, no-splice scan as
    /// `find_spans(text, false)`. When the compared calls complete within
    /// their configured budgets, it is non-empty exactly when
    /// [`Self::contains`] is true and equal to that report's label set, sorted.
    /// Outside same-stage strict-auth compositions and deferred `api_key`
    /// owner/fallback compositions, each rule stops at its first surviving
    /// candidate, a rule whose label already fired is not scanned at all, and
    /// the scan stops once every distinct label has fired. Those collected
    /// paths gather candidates before recording labels so suppressed
    /// companions or later-stage `api_key` fallbacks cannot fire. The outer
    /// walk collects no report
    /// span list, performs no per-scan label sort, and allocates no Rust label
    /// strings (builtin detectors still run their own scan internally).
    ///
    /// A limit overflow always refuses, whatever the [`LimitPolicy`]: a
    /// classification that could not be completed must never look clean (even
    /// where [`Self::contains`] answers `true` under [`LimitPolicy::Redact`]).
    /// Classification emits no span list, so `max_spans` is never consulted
    /// (which means `find_spans(text, false)` can refuse with
    /// `SpanLimitExceeded` on inputs that `matched_labels` classifies).
    pub fn matched_labels(&self, text: &str) -> Result<Vec<&str>> {
        self.check_input_chars(text)?;
        let mut fired = FiredLabels::new(self.distinct_labels.len());
        self.fire_labels(text, None, &mut fired);
        Ok(fired.labels(&self.distinct_labels))
    }

    /// [`Self::matched_labels`] after folding: the labels of the rules that
    /// fire over the raw text OR the folded text, in `str::cmp` order. The
    /// fold arguments mean what they mean in [`Self::scrub_folded`].
    ///
    /// When the compared calls complete within their configured budgets, it is
    /// non-empty exactly when [`Self::contains_folded`] is true and equal to
    /// `find_spans_folded(text, ..., false)`'s label set, sorted, because both
    /// scan the same two lanes: the raw lane and, for a mutated fold, the
    /// folded lane projected back onto the original text. A limit overflow
    /// always refuses, whatever the [`LimitPolicy`] (even where
    /// [`Self::contains_folded`] answers `true` under [`LimitPolicy::Redact`]),
    /// and `max_spans` is never consulted because classification emits no span
    /// list.
    pub fn matched_labels_folded(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
    ) -> Result<Vec<&str>> {
        self.matched_labels_folded_masked(text, mode, fold_fullstop, max_chars, &[])
    }

    /// [`Self::matched_labels_folded`] over text carrying a
    /// [`PrintabilityMask`], the label set of [`Self::scrub_folded_masked`].
    /// Printability-sensitive modes fold masked positions as non-printable, so
    /// a secret behind a neutralized lone surrogate is classified where it sits.
    pub fn matched_labels_folded_masked(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<Vec<&str>> {
        let folded = self.detection_fold(text, mode, fold_fullstop, max_chars, mask)?;
        // A rule-free redactor has nothing to fire; the fold above already
        // enforced the fold arguments, exactly as in
        // `find_spans_folded_unresolved`.
        if self.is_empty() {
            return Ok(Vec::new());
        }
        let mut fired = FiredLabels::new(self.distinct_labels.len());
        self.fire_labels(text, folded.as_ref(), &mut fired);
        Ok(fired.labels(&self.distinct_labels))
    }

    /// The candidate spans. With `resolve_overlaps`, the staged convergence
    /// pipeline is replayed (each stage splices before the next scans) and
    /// each stage's resolved spans are mapped back to the input. They are
    /// disjoint within one stage of one round; spans from different stages or
    /// rounds can overlap when a later edit matches an earlier replacement.
    /// Without it, every rule's surviving candidates are reported against the
    /// input text, unresolved.
    ///
    /// A limit overflow always refuses, whatever the [`LimitPolicy`]: a
    /// report that cannot be completed must never look clean.
    pub fn find_spans(&self, text: &str, resolve_overlaps: bool) -> Result<Vec<SpanInfo>> {
        if !resolve_overlaps {
            self.check_input_chars(text)?;
            let mut scan = ValidatorScan::new(text);
            let mut cache = FoldedCache::default();
            let mut report = UnresolvedSpans::new(self, false);
            if self.has_strict_subsumed_auth || self.has_deferred_api_key_query_composition {
                let mut candidates = Vec::new();
                for index in 0..self.rules.len() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Raw,
                        None,
                        &mut cache,
                        text,
                        &mut scan,
                        &mut SurvivorSink::Candidates(&mut candidates),
                        None,
                    );
                }
                self.suppress_strict_subsumed_auth(&mut candidates, &cache.strict_candidate_frames);
                self.suppress_subsumed_api_key_query(&mut candidates);
                for candidate in candidates {
                    report.keep(candidate);
                    if report.overflow.is_some() {
                        break;
                    }
                }
            } else {
                for index in 0..self.rules.len() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Raw,
                        None,
                        &mut cache,
                        text,
                        &mut scan,
                        &mut SurvivorSink::Unresolved(&mut report),
                        None,
                    );
                    if report.overflow.is_some() {
                        break;
                    }
                }
            }
            if let Some(error) = report.overflow {
                return Err(error);
            }
            return Ok(report_spans(&self.rules, text, &report.spans));
        }
        // `raw_pipeline` reports each stage's spans in start order, so one
        // extra pass puts the whole report in order without a comparison sort.
        let (_, collected) = self.raw_pipeline::<true>(text)?;
        Ok(report_spans(&self.rules, text, &collected))
    }

    /// Redact `text` and account for every redaction. The text and the
    /// spans come from ONE convergence scan, so `report.text == scrub(text)`
    /// is true by construction. A limit overflow always refuses, whatever the
    /// [`LimitPolicy`]: a report that cannot be completed must never look
    /// clean.
    pub fn scrub_report(&self, text: &str) -> Result<Report> {
        let (scrubbed, collected) = self.raw_pipeline::<true>(text)?;
        // Counts are one entry per distinct rule name, in the order each name
        // first fires, with rules that share a name merging into one entry. A
        // report that redacted nothing builds neither lookup table.
        let mut counts: Vec<(String, usize)> = Vec::new();
        if !collected.is_empty() {
            // Resolve each rule's slot once, so the per-span work is a push
            // after the first hit rather than a scan of the counts so far.
            let mut slot_by_rule: Vec<Option<usize>> = vec![None; self.rules.len()];
            let mut slot_by_name: HashMap<&str, usize> = HashMap::new();
            for span in &collected {
                let slot = match slot_by_rule[span.rule] {
                    Some(slot) => slot,
                    None => {
                        let name = self.rules[span.rule].name.as_str();
                        let slot = *slot_by_name.entry(name).or_insert_with(|| {
                            counts.push((name.to_owned(), 0));
                            counts.len() - 1
                        });
                        slot_by_rule[span.rule] = Some(slot);
                        slot
                    }
                };
                counts[slot].1 += 1;
            }
        }
        Ok(Report {
            text: scrubbed.into_owned(),
            counts,
            spans: report_spans(&self.rules, text, &collected),
        })
    }

    /// Run the staged pipeline over `text` until a round makes no changing
    /// edits, returning the stitched text and, when `COLLECT`, every resolved
    /// span mapped back to INPUT byte coordinates (with its rule index).
    ///
    /// `COLLECT = false` is [`Self::scrub`], which needs only the text: its
    /// provenance walk and span buffer are monomorphized away rather than
    /// merely left empty. `COLLECT = true` is [`Self::scrub_report`] and the
    /// resolved [`Self::find_spans`], so a report and the redaction come out
    /// of ONE convergence scan and cannot disagree.
    ///
    /// One round is one pass over stages `0..=3`, exactly as before
    /// `max_rounds` existed. A later round runs only when the previous one
    /// changed bytes, and a round with no changing edits ends the scan
    /// immediately.
    fn raw_pipeline<'a, const COLLECT: bool>(
        &self,
        text: &'a str,
    ) -> Result<(Cow<'a, str>, Vec<InputSpan>)> {
        self.check_input_chars(text)?;
        if self.is_empty() {
            return Ok((Cow::Borrowed(text), Vec::new()));
        }
        let mut ledger = RoundLedger::new::<COLLECT>(text.len());
        let Some((out, round_changed)) = self.raw_round(text, RoundCaps::Initial, &mut ledger)?
        else {
            return Ok((Cow::Borrowed(text), ledger.into_spans()));
        };
        let mut current: Cow<'a, str> = Cow::Owned(out);
        if self.max_rounds > 1 && round_changed {
            // Only a round that changed bytes can grow the text, so the
            // ceiling is derived here rather than on the single-pass path.
            let ceiling = GrowthCeiling::new(text.len(), current.len())?;
            let caps = RoundCaps::Later(&ceiling);
            let mut changed_rounds = 1usize;
            loop {
                if changed_rounds >= self.max_rounds {
                    // The round budget is spent on rounds that changed bytes.
                    // One non-recording pass proves the text is a fixed point;
                    // anything else is the round-limit refusal.
                    self.confirm_raw(&current, self.max_rounds, &ceiling)?;
                    break;
                }
                let Some((next, _)) = self.raw_round(&current, caps, &mut ledger)? else {
                    break;
                };
                current = Cow::Owned(next);
                changed_rounds += 1;
            }
        }
        // Reports consume the text by value and do not need the scrub's
        // borrow restoration comparison.
        let out = if COLLECT {
            current
        } else {
            borrowed_if_unchanged(current, text)
        };
        Ok((out, ledger.into_spans()))
    }

    /// Run the four stages once over `text`, returning the round's text and
    /// whether any stage changed bytes. `None` means no stage needed a splice.
    /// Net equality at the round boundary does not clear the change flag when
    /// one stage undid another stage's edit.
    ///
    /// The first round (`caps.record_all()`) is exactly the single pass: every
    /// resolved span is rendered, recorded, and charged, so the accounting and
    /// the recorded spans match the release that had no rounds at all. Later
    /// rounds keep only the spans whose replacement changes bytes, so a
    /// self-idempotent rule leaves its region verbatim and charges nothing a
    /// second time.
    fn raw_round(
        &self,
        text: &str,
        caps: RoundCaps<'_>,
        ledger: &mut RoundLedger,
    ) -> Result<Option<(String, bool)>> {
        let mut spliced: Option<String> = None;
        let mut changed = false;
        let deferred = self.has_deferred_api_key_query_composition;
        let mut owner_claims: Vec<OwnerClaim> = Vec::new();
        for stage in 0..=3u8 {
            let source = spliced.as_deref().unwrap_or(text);
            let mut candidates = self.candidates(stage, source);
            if candidates.is_empty() {
                continue;
            }
            if deferred {
                suppress_api_key_fallbacks_over_claims(&mut candidates, &owner_claims);
                if candidates.is_empty() {
                    continue;
                }
            }
            if deferred {
                extend_owner_claims(&mut owner_claims, &candidates);
            }
            let resolved = resolve_raw(&candidates, &self.rules, source, self.preserved_anchors);
            let mut windows = Vec::new();
            let splice_result = self.splice_stage(
                source,
                stage,
                &resolved,
                &[],
                caps,
                Some(&mut *ledger),
                deferred.then_some(&mut windows),
            )?;
            if deferred && !windows.is_empty() {
                owner_claims = map_claims_through_windows(&owner_claims, &windows);
            }
            let Some(splice) = splice_result else {
                continue;
            };
            // A stage can undo an earlier stage's bytes, and disjoint edits
            // can cancel within one stage. The splice tracks each edit rather
            // than inferring convergence from the final text.
            if splice.changed {
                changed = true;
            }
            spliced = Some(splice.text);
        }
        Ok(spliced.map(|out| (out, changed)))
    }

    /// One non-recording confirmation pass over `text`: does any rule still
    /// change bytes? It records no span, charges no budget, allocates no stage
    /// output, and stops at the first changing resolved span.
    ///
    /// Every stage is scanned against `text` itself rather than against a
    /// spliced copy: the pass stops at the first stage that would change
    /// anything, and in a real round every stage before that one splices
    /// nothing, so the text it would have scanned is this same `text`.
    fn confirm_raw(&self, text: &str, rounds: usize, ceiling: &GrowthCeiling) -> Result<()> {
        let deferred = self.has_deferred_api_key_query_composition;
        let mut owner_claims: Vec<OwnerClaim> = Vec::new();
        for stage in 0..=3u8 {
            let mut candidates = self.candidates(stage, text);
            if candidates.is_empty() {
                continue;
            }
            if deferred {
                suppress_api_key_fallbacks_over_claims(&mut candidates, &owner_claims);
                if candidates.is_empty() {
                    continue;
                }
                extend_owner_claims(&mut owner_claims, &candidates);
            }
            let resolved = resolve_raw(&candidates, &self.rules, text, self.preserved_anchors);
            self.confirm_unchanged(text, &resolved, stage, rounds, ceiling)?;
        }
        Ok(())
    }

    /// Run each stage as fold → detect → unfold → filter → resolve → splice.
    /// Later stages see the previous stage's output exactly as they do in
    /// [`Self::scrub`]; an unrelated non-ASCII scalar therefore cannot turn
    /// off stage ordering. Every splice targets the stage's input text, so an
    /// evasion fold can reveal a secret but can never rewrite other bytes.
    ///
    /// Detection unions the folded lane with a direct scan of the same stage
    /// input, and a lazy raw shadow tracks the raw pipeline whenever more
    /// stages or rounds can follow a divergence. Every match the raw scan
    /// finds therefore survives the fold across all stages and rounds: an
    /// earlier folded edit that consumes a later anchor yields a fail-closed
    /// obligation over the remaining secret window, so a fold can only reveal
    /// more and never uncovers a raw redaction.
    pub fn scrub_folded<'a>(
        &self,
        text: &'a str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
    ) -> Result<Cow<'a, str>> {
        self.scrub_folded_masked(text, mode, fold_fullstop, max_chars, &[])
    }

    /// [`Self::scrub_folded`] over text carrying a [`PrintabilityMask`]:
    /// printability-sensitive modes treat masked positions (neutralized lone
    /// surrogates) as non-printable in every stage, so a secret hidden behind
    /// one is revealed exactly as it is by `fold_with_offsets_masked`.
    ///
    /// The mask follows the splice: a masked character outside a redacted span
    /// keeps its position in that stage's output, so later stages retain its
    /// original printability classification. An ordinary
    /// surrogate-free input carries no mask and pays none of that bookkeeping.
    pub fn scrub_folded_masked<'a>(
        &self,
        text: &'a str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<Cow<'a, str>> {
        self.limit_answer(
            self.folded_pipeline::<false>(text, mode, fold_fullstop, max_chars, mask)
                .map(|(out, _)| borrowed_if_unchanged(out, text)),
            |replacement| overflow_cow(replacement, text),
        )
    }

    /// The candidate spans [`Self::scrub_folded`] replaces, in codepoint
    /// indices of `text`. With `resolve_overlaps`, they are exactly the spans
    /// the convergence pipeline replaced, mapped back to the input; without
    /// it, every lane's surviving candidates are reported against the input
    /// text. The fold arguments mean what they mean in [`Self::scrub_folded`].
    ///
    /// A limit overflow always refuses, whatever the [`LimitPolicy`]: a
    /// report that cannot be completed must never look clean.
    pub fn find_spans_folded(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        resolve_overlaps: bool,
    ) -> Result<Vec<SpanInfo>> {
        self.find_spans_folded_masked(text, mode, fold_fullstop, max_chars, resolve_overlaps, &[])
    }

    /// [`Self::find_spans_folded`] over text carrying a [`PrintabilityMask`],
    /// the span report of [`Self::scrub_folded_masked`]. Masked positions are
    /// scanned as non-printable in every stage and follow the splice, so a
    /// secret behind a neutralized surrogate is reported where it sits in the
    /// input.
    pub fn find_spans_folded_masked(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        resolve_overlaps: bool,
        mask: PrintabilityMask<'_>,
    ) -> Result<Vec<SpanInfo>> {
        if !resolve_overlaps {
            return self.find_spans_folded_unresolved(text, mode, fold_fullstop, max_chars, mask);
        }
        let (_, spans) =
            self.folded_pipeline::<true>(text, mode, fold_fullstop, max_chars, mask)?;
        Ok(report_spans(&self.rules, text, &spans))
    }

    /// The unresolved fold report: the input folded ONCE, then both lanes
    /// scanned rule by rule with their own contained-candidate cursors. Each
    /// lane keeps its allowlist, validator, and containment verdicts, so an
    /// overlapping candidate in the other lane survives instead of resolving
    /// through the same-value alternative and fail-closed union rules the
    /// resolved report applies.
    fn find_spans_folded_unresolved(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<Vec<SpanInfo>> {
        // See `folded_pipeline`: the fold arguments win over the input cap.
        fold_impl::check_fold_options(mode, fold_fullstop).map_err(RedactorError::from_fold)?;
        self.check_input_chars(text)?;
        let folded =
            fold_impl::fold_with_offsets_masked(text, mode, fold_fullstop, max_chars, true, mask)
                .map_err(RedactorError::from_fold)?;
        // A rule-free redactor has nothing to report; the fold above already
        // enforced the fold arguments, exactly as in `folded_pipeline`.
        if self.is_empty() {
            return Ok(Vec::new());
        }
        // An identity fold's own bytes are the raw bytes, so only a mutated
        // fold has a second lane to scan, and only two lanes can project the
        // same candidate twice.
        let folded = self.detach_prepared_fold(text, folded);
        let folded_text = folded.as_ref().map(|folded| folded.text.as_str());
        let mut cache = FoldedCache::default();
        // Each lane keeps its own validator memo: the folded and raw texts
        // share byte offsets but not bytes, so one lane's cached verdict must
        // never answer the other's capture.
        let mut folded_scan = ValidatorScan::new(folded_text.unwrap_or(text));
        let mut raw_scan = ValidatorScan::new(text);
        let mut report = UnresolvedSpans::new(self, folded.is_some());
        let reconcile_active = self.folded_anchor_reconciliation_active(folded.as_ref());
        let cross_lane_exemptions = self.has_folded_builtin_allowlist(folded.as_ref());
        if reconcile_active
            || self.has_strict_subsumed_auth
            || self.has_deferred_api_key_query_composition
            || cross_lane_exemptions
        {
            let mut candidates = Vec::new();
            for index in 0..self.rules.len() {
                if folded.is_some() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Folded,
                        folded.as_ref(),
                        &mut cache,
                        text,
                        &mut folded_scan,
                        &mut SurvivorSink::Candidates(&mut candidates),
                        None,
                    );
                }
                self.collect_lane_survivors(
                    index,
                    CandidateWalk::All,
                    Lane::Raw,
                    folded.as_ref(),
                    &mut cache,
                    text,
                    &mut raw_scan,
                    &mut SurvivorSink::Candidates(&mut candidates),
                    None,
                );
            }
            if reconcile_active {
                self.reconcile_folded_anchors(&mut candidates, &cache);
                self.contain_stage_candidates(&mut candidates);
            }
            self.retain_cross_lane_exempt_candidates(&mut candidates, &cache);
            self.suppress_strict_subsumed_auth(&mut candidates, &cache.strict_candidate_frames);
            self.suppress_subsumed_api_key_query(&mut candidates);
            for candidate in candidates {
                report.keep(candidate);
                if report.overflow.is_some() {
                    break;
                }
            }
        } else {
            for index in 0..self.rules.len() {
                if folded.is_some() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Folded,
                        folded.as_ref(),
                        &mut cache,
                        text,
                        &mut folded_scan,
                        &mut SurvivorSink::Unresolved(&mut report),
                        None,
                    );
                }
                if report.overflow.is_none() {
                    self.collect_lane_survivors(
                        index,
                        CandidateWalk::All,
                        Lane::Raw,
                        folded.as_ref(),
                        &mut cache,
                        text,
                        &mut raw_scan,
                        &mut SurvivorSink::Unresolved(&mut report),
                        None,
                    );
                }
                if report.overflow.is_some() {
                    break;
                }
            }
        }
        match report.overflow {
            Some(error) => Err(error),
            None => Ok(report_spans(&self.rules, text, &report.spans)),
        }
    }

    /// Run the folded stages over `text` until a round makes no changing edits,
    /// returning the stitched result and, when `COLLECT`, every resolved span
    /// mapped back to INPUT byte coordinates.
    ///
    /// `COLLECT = false` is [`Self::scrub_folded_masked`], which needs only
    /// the text: its provenance walk and span buffer are monomorphized away
    /// rather than merely left empty. `COLLECT = true` is the resolved
    /// [`Self::find_spans_folded_masked`], so the report and the redaction
    /// come out of ONE convergence scan and cannot disagree.
    ///
    /// Each round is one pass over stages `0..=3`, with the fold and the
    /// [`PrintabilityMask`] carried from the previous round, so a masked
    /// position keeps its index across rounds exactly as it does across
    /// stages.
    fn folded_pipeline<'a, const COLLECT: bool>(
        &self,
        text: &'a str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<(Cow<'a, str>, Vec<InputSpan>)> {
        // The fold arguments are checked BEFORE the input cap so an
        // incoherent `fold_fullstop` is always `Refused`, never reported as
        // (or swallowed by the policy as) a limit overflow.
        fold_impl::check_fold_options(mode, fold_fullstop).map_err(RedactorError::from_fold)?;
        self.check_input_chars(text)?;
        // Stage 0 always folds, even with no rules: `max_chars` and
        // `fold_fullstop` must fire on a rule-free redactor exactly as they
        // do on a compiled one.
        let fold_args = FoldArgs {
            mode,
            fullstop: fold_fullstop,
            max_chars,
        };
        let fold = self.detach_prepared_fold(text, fold_args.apply(text, mask)?);
        // A rule-free redactor cannot match, so no stage can splice: the fold
        // above is the whole scan, and it already enforced the fold arguments.
        if self.is_empty() {
            return Ok((Cow::Borrowed(text), Vec::new()));
        }
        let mut ledger = RoundLedger::new::<COLLECT>(text.len());
        let mut shadow = if self.needs_raw_shadow() {
            RawShadow::Synchronized
        } else {
            RawShadow::Disabled
        };
        let outcome = self.folded_round(
            text,
            fold,
            mask,
            RoundCaps::Initial,
            fold_args,
            &mut ledger,
            &mut shadow,
            self.max_rounds > 1,
        )?;
        let mut fold_changed = outcome.fold_changed;
        let mut raw_changed = outcome.raw_changed;
        if self.max_rounds == 1 || (!fold_changed && !raw_changed) {
            let current = outcome
                .next
                .map_or(Cow::Borrowed(text), |(out, _)| Cow::Owned(out));
            return Ok((current, ledger.into_spans()));
        }
        let mut current: Cow<'a, str>;
        let mut next_mask: Vec<usize>;
        match outcome.next {
            Some((out, mask_out)) => {
                current = Cow::Owned(out);
                next_mask = mask_out;
            }
            None => {
                current = Cow::Borrowed(text);
                next_mask = mask.to_vec();
            }
        }
        let mut next_fold = outcome.fold;
        if !raw_changed && matches!(shadow, RawShadow::Diverged { .. }) {
            shadow = RawShadow::Converged;
        } else if let RawShadow::Diverged {
            raw_text,
            raw_ceiling,
            ..
        } = &mut shadow
        {
            *raw_ceiling = Some(GrowthCeiling::new(text.len(), raw_text.len())?);
        }
        if self.max_rounds > 1 && (fold_changed || raw_changed) {
            let ceiling = GrowthCeiling::new(text.len(), current.len())?;
            let caps = RoundCaps::Later(&ceiling);
            let mut changed_rounds = 1usize;
            loop {
                let fold = match next_fold {
                    RoundFold::Ready(prepared) => prepared,
                    RoundFold::NeedsRefold => {
                        self.detach_prepared_fold(&current, fold_args.apply(&current, &next_mask)?)
                    }
                };
                if changed_rounds >= self.max_rounds {
                    self.confirm_folded(
                        &current,
                        fold.as_ref(),
                        self.max_rounds,
                        &ceiling,
                        &shadow,
                    )?;
                    break;
                }
                let outcome = self.folded_round(
                    &current,
                    fold,
                    &next_mask,
                    caps,
                    fold_args,
                    &mut ledger,
                    &mut shadow,
                    true,
                )?;
                fold_changed = outcome.fold_changed;
                raw_changed = outcome.raw_changed;
                next_fold = outcome.fold;
                if let Some((next, mask_next)) = outcome.next {
                    current = Cow::Owned(next);
                    next_mask = mask_next;
                }
                if !raw_changed && matches!(shadow, RawShadow::Diverged { .. }) {
                    shadow = RawShadow::Converged;
                }
                if !fold_changed && !raw_changed {
                    break;
                }
                changed_rounds += 1;
            }
        }
        Ok((current, ledger.into_spans()))
    }

    /// One folded round: every stage spliced in order, refolding after each
    /// splice so the next stage sees the text a single-pass scan would. The
    /// raw shadow advances alongside once it diverges from the folded lane,
    /// and its obligations are projected back onto the folded candidates before
    /// each stage resolves. Returns the folded output when any stage spliced,
    /// whether the folded lane changed bytes, and whether the raw lane did.
    #[expect(
        clippy::too_many_arguments,
        reason = "round driver threads borrowed round state without allocating a wrapper"
    )]
    fn folded_round(
        &self,
        text: &str,
        mut fold: Option<MutatedFold>,
        mask: &[usize],
        caps: RoundCaps<'_>,
        fold_args: FoldArgs,
        ledger: &mut RoundLedger,
        shadow: &mut RawShadow,
        has_later_round: bool,
    ) -> Result<FoldedRoundOutcome> {
        let mut spliced: Option<String> = None;
        let mut carried: Vec<usize> = mask.to_vec();
        let mut fold_changed = false;
        let mut raw_changed = false;
        let mut fold_ready = true;
        let mut cache = FoldedCache::default();
        let deferred = self.has_deferred_api_key_query_composition;
        let mut folded_claims: Vec<OwnerClaim> = Vec::new();
        let mut raw_claims: Vec<OwnerClaim> = match shadow {
            RawShadow::Diverged { raw_claims, .. } => std::mem::take(raw_claims),
            _ => Vec::new(),
        };
        for stage in 0..=3u8 {
            if !self.has_stage(stage) {
                continue;
            }
            let source = spliced.as_deref().unwrap_or(text);
            let divergence_possible = matches!(shadow, RawShadow::Synchronized)
                && fold.is_some()
                && (self.has_later_stage(stage) || has_later_round);
            let StageCandidates {
                mut surviving,
                may_diverge,
                mut raw_divergence,
            } = self.stage_candidates_with_meta(
                source,
                stage,
                fold.as_ref(),
                divergence_possible,
                &mut cache,
            );

            let raw_stage_resolved = self.diverged_raw_stage(
                stage,
                source,
                shadow,
                &cache,
                &mut surviving,
                deferred.then_some(&mut raw_claims),
            )?;
            if deferred {
                suppress_api_key_fallbacks_over_claims(&mut surviving, &folded_claims);
            }
            let requires_claim_merge =
                deferred && surviving.iter().any(|candidate| candidate.api_key_owner);
            let mut current_claims: Vec<OwnerClaim> = Vec::new();
            if requires_claim_merge {
                current_claims = folded_claims.clone();
                extend_owner_claims(&mut current_claims, &surviving);
            }
            let resolved_f = if surviving.is_empty() {
                Vec::new()
            } else {
                resolve(
                    surviving,
                    &self.rules,
                    source,
                    self.preserved_anchors,
                    fold.as_ref(),
                )
            };

            let mut just_diverged = false;
            if divergence_possible && may_diverge {
                // The raw lane was already scanned once for this stage; its
                // independent raw-only survivors come from that same scan.
                let mut raw_cands = raw_divergence
                    .take()
                    .expect("divergence tracking collects the raw-lane survivors");
                if deferred {
                    suppress_api_key_fallbacks_over_claims(&mut raw_cands, &folded_claims);
                }
                let resolved_r = if raw_cands.is_empty() {
                    Vec::new()
                } else {
                    resolve_raw(&raw_cands, &self.rules, source, self.preserved_anchors)
                };
                if !same_resolved_splices(&self.rules, &resolved_f, &resolved_r) {
                    // Stages before this divergence had identical raw and
                    // folded splices, so their changes belong to the raw
                    // round's convergence state too.
                    raw_changed |= fold_changed;
                    let raw_ceiling = caps.ceiling().cloned();
                    if deferred {
                        raw_claims = if requires_claim_merge {
                            current_claims.clone()
                        } else {
                            folded_claims.clone()
                        };
                    }
                    let (raw_text, raw_map, changed) = self.init_diverged_raw(
                        source,
                        stage,
                        &resolved_r,
                        caps,
                        deferred.then_some(&mut raw_claims),
                    )?;
                    raw_changed |= changed;
                    *shadow = RawShadow::Diverged {
                        raw_text,
                        raw_map,
                        fold_map: OriginMap::identity(source.len()),
                        raw_ceiling,
                        raw_claims: raw_claims.clone(),
                    };
                    just_diverged = true;
                }
            }

            if deferred && requires_claim_merge {
                folded_claims = current_claims.clone();
            }
            if !resolved_f.is_empty() {
                let need_windows = deferred || matches!(shadow, RawShadow::Diverged { .. });
                let mut fold_windows = Vec::new();
                if let Some(splice) = self.splice_stage(
                    source,
                    stage,
                    &resolved_f,
                    &carried,
                    caps,
                    Some(&mut *ledger),
                    need_windows.then_some(&mut fold_windows),
                )? {
                    if deferred && !fold_windows.is_empty() {
                        let base = if requires_claim_merge {
                            &current_claims
                        } else {
                            &folded_claims
                        };
                        folded_claims = map_claims_through_windows(base, &fold_windows);
                    }
                    if splice.changed {
                        fold_changed = true;
                    }
                    if let RawShadow::Diverged { fold_map, .. } = shadow {
                        *fold_map = fold_map.splice_windows(&fold_windows);
                    }
                    // The last populated stage's output is folded by the next
                    // round's driver when needed, so a single-round scan never
                    // folds a text no later stage reads.
                    if self.has_later_stage(stage) {
                        fold = self.detach_prepared_fold(
                            &splice.text,
                            fold_args.apply(&splice.text, &splice.mask)?,
                        );
                    } else {
                        fold = None;
                        fold_ready = false;
                    }
                    cache = FoldedCache::default();
                    spliced = Some(splice.text);
                    carried = splice.mask;
                }
            }

            if !just_diverged
                && let Some(resolved_r) = raw_stage_resolved
                && let RawShadow::Diverged {
                    raw_text,
                    raw_map,
                    raw_ceiling,
                    ..
                } = shadow
            {
                debug_assert_eq!(caps.record_all(), raw_ceiling.is_none());
                let raw_caps = raw_ceiling.as_ref().map_or(caps, RoundCaps::Later);
                let mut raw_windows = Vec::new();
                let raw_splice = self.splice_stage(
                    raw_text,
                    stage,
                    &resolved_r,
                    &[],
                    raw_caps,
                    None,
                    Some(&mut raw_windows),
                )?;
                if let Some(splice) = raw_splice {
                    *raw_text = splice.text;
                    *raw_map = raw_map.splice_windows(&raw_windows);
                    if deferred && !raw_windows.is_empty() {
                        raw_claims = map_claims_through_windows(&raw_claims, &raw_windows);
                    }
                    raw_changed |= splice.changed;
                }
            }

            if !self.has_later_stage(stage) {
                break;
            }
        }
        if deferred
            && let RawShadow::Diverged {
                raw_claims: stored, ..
            } = shadow
        {
            *stored = raw_claims;
        }
        if matches!(shadow, RawShadow::Synchronized) {
            raw_changed = fold_changed;
        }
        Ok(FoldedRoundOutcome {
            next: spliced.map(|out| (out, carried)),
            fold: if fold_ready {
                RoundFold::Ready(fold)
            } else {
                RoundFold::NeedsRefold
            },
            fold_changed,
            raw_changed,
        })
    }

    /// Initialize the diverged shadow from the shared stage input `source` and
    /// advance its raw lane through this stage's raw edits. The stage that
    /// caused divergence is not re-injected into itself.
    fn init_diverged_raw(
        &self,
        source: &str,
        stage: u8,
        resolved_r: &[Resolved],
        caps: RoundCaps<'_>,
        claims: Option<&mut Vec<OwnerClaim>>,
    ) -> Result<(String, OriginMap, bool)> {
        let identity = OriginMap::identity(source.len());
        let mut windows = Vec::new();
        let splice = self.splice_stage(
            source,
            stage,
            resolved_r,
            &[],
            caps,
            None,
            Some(&mut windows),
        )?;
        if let Some(claims) = claims
            && !windows.is_empty()
        {
            *claims = map_claims_through_windows(claims, &windows);
        }
        let Some(splice) = splice else {
            return Ok((source.to_owned(), identity, false));
        };
        let raw_map = identity.splice_windows(&windows);
        Ok((splice.text, raw_map, splice.changed))
    }

    /// Scan the diverged raw shadow's copy of the stage input and project its
    /// raw edits onto the folded candidates. Returns the resolved raw edits
    /// when the shadow has any for this stage.
    fn diverged_raw_stage(
        &self,
        stage: u8,
        fold_text: &str,
        shadow: &RawShadow,
        cache: &FoldedCache,
        surviving: &mut Vec<Candidate>,
        claims: Option<&mut Vec<OwnerClaim>>,
    ) -> Result<Option<Vec<Resolved>>> {
        let RawShadow::Diverged {
            raw_text,
            raw_map,
            fold_map,
            ..
        } = shadow
        else {
            return Ok(None);
        };
        let mut raw_cands = self.candidates(stage, raw_text);
        if raw_cands.is_empty() {
            return Ok(None);
        }
        if let Some(claims) = claims {
            suppress_api_key_fallbacks_over_claims(&mut raw_cands, claims);
            if raw_cands.is_empty() {
                return Ok(None);
            }
            extend_owner_claims(claims, &raw_cands);
        }
        let resolved_r = resolve_raw(&raw_cands, &self.rules, raw_text, self.preserved_anchors);
        project_raw_obligations(
            &self.rules,
            &resolved_r,
            &raw_cands,
            raw_map,
            fold_map,
            fold_text,
            cache,
            surviving,
        )?;
        Ok(Some(resolved_r))
    }

    /// One non-recording confirmation pass over `text` under `fold`: does any
    /// surviving candidate still change bytes on either the folded lane or a
    /// diverged raw lane? It records no span, charges no budget, allocates no
    /// stage output, and stops at the first changing resolved span.
    ///
    /// As in `confirm_raw`, every stage reads the same `text` and the same
    /// fold, which is the text and fold a real round would hand it up to the
    /// first stage that changes anything.
    fn confirm_folded(
        &self,
        text: &str,
        fold: Option<&MutatedFold>,
        rounds: usize,
        ceiling: &GrowthCeiling,
        shadow: &RawShadow,
    ) -> Result<()> {
        let mut cache = FoldedCache::default();
        let deferred = self.has_deferred_api_key_query_composition;
        let mut folded_claims: Vec<OwnerClaim> = Vec::new();
        let mut raw_claims: Vec<OwnerClaim> = match shadow {
            RawShadow::Diverged { raw_claims, .. } => raw_claims.clone(),
            _ => Vec::new(),
        };
        for stage in 0..=3u8 {
            if !self.has_stage(stage) {
                continue;
            }
            let StageCandidates { mut surviving, .. } =
                self.stage_candidates_with_meta(text, stage, fold, false, &mut cache);
            if let Some(resolved_r) = self.diverged_raw_stage(
                stage,
                text,
                shadow,
                &cache,
                &mut surviving,
                deferred.then_some(&mut raw_claims),
            )? {
                let RawShadow::Diverged {
                    raw_text,
                    raw_ceiling,
                    ..
                } = shadow
                else {
                    unreachable!("diverged_raw_stage returns Some only for a diverged shadow");
                };
                let raw_limit = raw_ceiling.as_ref().unwrap_or(ceiling);
                self.confirm_unchanged(raw_text, &resolved_r, stage, rounds, raw_limit)?;
            }
            if deferred {
                suppress_api_key_fallbacks_over_claims(&mut surviving, &folded_claims);
                extend_owner_claims(&mut folded_claims, &surviving);
            }
            if !surviving.is_empty() {
                let resolved_f =
                    resolve(surviving, &self.rules, text, self.preserved_anchors, fold);
                self.confirm_unchanged(text, &resolved_f, stage, rounds, ceiling)?;
            }
        }
        Ok(())
    }

    /// One stage's surviving candidates, in ORIGINAL `text` byte coordinates:
    /// the union of the folded lane and the raw lane, plus whether a folded
    /// lane survivor or exemption could make this stage's resolution differ
    /// from the raw pipeline. `track_divergence` is false when no transition
    /// is possible, avoiding an extra survivor buffer on the disabled fast
    /// path; when true, the raw lane is collected once and its separate
    /// divergence survivors are derived from that same scan.
    ///
    /// A mutated fold is lossy — it drops whitespace, controls, and invisible
    /// scalars and expands NFKC sequences — so it can destroy the token
    /// boundary, rule separator, or validator-clean span the raw text relied
    /// on (`"x\t<jwt>"`, `"™<jwt>"`, `"\t4111111111111111"` under
    /// `renderless`). Scanning only the folded text would let a fold hide a
    /// match `scrub` finds; running both lanes is what makes the folded scans
    /// monotonic over the raw ones. An identity fold runs one lane only: its
    /// own bytes are the raw bytes.
    fn stage_candidates_with_meta(
        &self,
        text: &str,
        stage: u8,
        folded: Option<&MutatedFold>,
        track_divergence: bool,
        cache: &mut FoldedCache,
    ) -> StageCandidates {
        // Each lane validates against its own bytes. Projection and anchor
        // state live in `cache` and are built lazily only when needed, then
        // reused across unchanged stages of the same round.
        let mut folded_scan =
            ValidatorScan::new(folded.map_or(text, |folded| folded.text.as_str()));
        let mut raw_scan = ValidatorScan::new(text);
        let mut surviving = Vec::new();
        let mut raw_divergence = track_divergence.then(Vec::new);
        // Raw-only strict frames track this stage alone, matching the fresh
        // cache an independent raw stage scan starts from.
        cache.raw_strict_candidate_frames.clear();
        let reconcile_active = self.folded_anchor_reconciliation_active(folded);
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.stage != stage {
                continue;
            }
            if folded.is_some() {
                self.collect_lane_survivors(
                    index,
                    CandidateWalk::All,
                    Lane::Folded,
                    folded,
                    cache,
                    text,
                    &mut folded_scan,
                    &mut SurvivorSink::Candidates(&mut surviving),
                    None,
                );
            }
            // Raw lane with its own contained-candidate cursor: a later-offset
            // folded survivor must not suppress an earlier-offset raw match, or
            // vice versa. Exact `(span, rule)` ties between the two lanes are
            // broken by capture width in `beats`, independent of lane order.
            self.collect_lane_survivors(
                index,
                CandidateWalk::All,
                Lane::Raw,
                folded,
                cache,
                text,
                &mut raw_scan,
                &mut SurvivorSink::Candidates(&mut surviving),
                raw_divergence.as_mut(),
            );
        }
        if reconcile_active {
            self.reconcile_folded_anchors(&mut surviving, cache);
            self.contain_stage_candidates(&mut surviving);
        }
        self.retain_cross_lane_exempt_candidates(&mut surviving, cache);
        self.suppress_strict_subsumed_auth(&mut surviving, &cache.strict_candidate_frames);
        self.suppress_subsumed_api_key_query(&mut surviving);
        if let Some(raw) = raw_divergence.as_mut() {
            self.suppress_strict_subsumed_auth(raw, &cache.raw_strict_candidate_frames);
            self.suppress_subsumed_api_key_query(raw);
        }
        let may_diverge = track_divergence
            && (surviving
                .iter()
                .any(|candidate| candidate.lane == Lane::Folded)
                || reconcile_active
                || !cache.exempt_regions.is_empty());
        StageCandidates {
            surviving,
            may_diverge,
            raw_divergence,
        }
    }

    /// Reconcile every builtin candidate in `candidates` against its lane's
    /// prepared anchor frames in original byte coordinates.
    fn reconcile_folded_anchors(&self, candidates: &mut Vec<Candidate>, cache: &FoldedCache) {
        if candidates.is_empty() {
            return;
        }
        let later_masks = self.later_stage_anchor_families;
        let has_pem_owner = self.has_pem_owner;
        let starts: Vec<usize> = candidates.iter().map(|c| c.start).collect();
        let all_spans: Vec<(usize, usize)> = order_by_key(&starts)
            .into_iter()
            .map(|index| {
                let candidate = candidates[index];
                (candidate.start, candidate.end)
            })
            .collect();
        let aware_candidates: Vec<(usize, usize)> = candidates
            .iter()
            .filter(|c| c.anchor_aware)
            .map(|c| (c.start, c.end))
            .collect();
        let aware_keys: Vec<usize> = aware_candidates.iter().map(|&(start, _)| start).collect();
        let aware_spans: Vec<(usize, usize)> = order_by_key(&aware_keys)
            .into_iter()
            .map(|index| aware_candidates[index])
            .collect();
        // Candidates are collected rule-by-rule, and each builtin rule's spans
        // are start-ordered, so the folded survivors already arrive in
        // `(rule, start)` order. A rule owns a bounded lane count, so deriving
        // the running maximum here avoids sorting the input-sized candidate
        // set while preserving the lookup order `folded_rule_covers` expects.
        let mut folded_entries: Vec<(usize, usize, usize)> = Vec::with_capacity(candidates.len());
        for candidate in candidates.iter().filter(|c| {
            c.lane == Lane::Folded && matches!(self.rules[c.rule].kind, RuleKind::Builtin(_))
        }) {
            let (rule, start, end) = (candidate.rule, candidate.start, candidate.end);
            debug_assert!(
                folded_entries
                    .last()
                    .is_none_or(|&(last_rule, last_start, _)| {
                        rule > last_rule || (rule == last_rule && last_start <= start)
                    }),
                "folded survivors must arrive in (rule, start) order"
            );
            let max_end = match folded_entries.last() {
                Some(&(last_rule, _, max_end)) if last_rule == rule => max_end.max(end),
                _ => end,
            };
            folded_entries.push((rule, start, max_end));
        }
        let mut write = 0usize;
        for read in 0..candidates.len() {
            let mut candidate = candidates[read];
            let keep = match &self.rules[candidate.rule].kind {
                RuleKind::Builtin(_) => {
                    let without_legacy =
                        self.anchor_policy_without_legacy(&self.rules[candidate.rule]);
                    let prepared = if without_legacy {
                        cache.anchors_without_legacy.as_ref()
                    } else {
                        cache.anchors.as_ref()
                    };
                    let anchors = prepared.map_or(&[][..], |prepared| {
                        anchor_spans_for_lane(prepared, candidate.lane)
                    });
                    let stage = usize::from(self.rules[candidate.rule].stage).min(3);
                    reconcile_candidate_anchors(
                        &mut candidate,
                        anchors,
                        later_masks[stage],
                        has_pem_owner,
                        &folded_entries,
                        &all_spans,
                        &aware_spans,
                    )
                }
                _ => true,
            };
            if keep && candidate.end > candidate.start {
                candidates[write] = candidate;
                write += 1;
            }
        }
        candidates.truncate(write);
    }

    /// Per-rule, per-lane contained-candidate suppression, run after anchor
    /// reconciliation so contained spans collapse identically to the single-lane
    /// raw scan, except for nested strict/fallback pairs retained for ownership.
    fn contain_stage_candidates(&self, candidates: &mut Vec<Candidate>) {
        if candidates.is_empty() {
            return;
        }
        let mut write = 0usize;
        let mut current: Option<(usize, Lane)> = None;
        let mut covered: Option<Candidate> = None;
        for read in 0..candidates.len() {
            let candidate = candidates[read];
            if current != Some((candidate.rule, candidate.lane)) {
                current = Some((candidate.rule, candidate.lane));
                covered = None;
            }
            if let Some(covering) = covered
                // A fused companion fallback may contain the strict
                // credential or an independent candidate whose survival
                // decides whether that fallback is needed. Keep both until
                // post-filter suppression.
                && !(covering.auth_companion && !candidate.auth_companion)
                && self.contained_by_covered(&self.rules[candidate.rule], candidate, covering)
            {
                continue;
            }
            if covered.is_none_or(|current| {
                candidate.end > current.end
                    || (candidate.end == current.end && candidate.start < current.start)
            }) {
                covered = Some(candidate);
            }
            candidates[write] = candidate;
            write += 1;
        }
        candidates.truncate(write);
    }

    /// Drop candidates whose span lies inside a prefix-exempt list element
    /// that the same rule preserved in either folded lane. Local lane spans
    /// already exclude their own exemptions inside `spans_with_allowlist`; this
    /// pass carries the provenance across the raw and folded lanes so a header
    /// visible only after folding still protects its exempt element from the
    /// other lane's nested match.
    fn retain_cross_lane_exempt_candidates(
        &self,
        candidates: &mut Vec<Candidate>,
        cache: &FoldedCache,
    ) {
        if candidates.is_empty() || cache.exempt_regions.is_empty() {
            return;
        }
        candidates.retain(|candidate| !cache.is_exempt(candidate));
    }

    /// Whether a mutated fold has an allowlisted builtin whose folded lane can
    /// report list-exemption provenance for cross-lane reconciliation.
    fn has_folded_builtin_allowlist(&self, folded: Option<&MutatedFold>) -> bool {
        folded.is_some_and(|folded| folded.origins.is_some())
            && self
                .rules
                .iter()
                .any(|rule| matches!(rule.kind, RuleKind::Builtin(_)) && rule.has_allowlist())
    }

    /// Drop companion legacy/extended auth candidates whose strict-owned
    /// frame still has a surviving strict candidate. This runs AFTER every
    /// rule's allowlist and validator filters, so an exempt strict candidate
    /// leaves its companion fallback available. Frame-aware suppression also
    /// covers a companion span disjoint from the strict value span; overlap
    /// alone cannot represent that ownership. Ordered candidate walks and
    /// indexed frame lookups keep suppression O(N log N); only the mark pass
    /// reorders indices, leaving the candidate vector's resolution and
    /// reporting order unchanged.
    fn suppress_strict_subsumed_auth(
        &self,
        candidates: &mut Vec<Candidate>,
        frames: &[(usize, usize)],
    ) {
        if !self.has_strict_subsumed_auth
            || !candidates.iter().any(|candidate| candidate.strict_auth)
        {
            return;
        }
        let mut strict = std::array::from_fn::<_, 4, _>(|_| Vec::new());
        let mut companions = std::array::from_fn::<_, 4, _>(|_| Vec::new());
        for (index, candidate) in candidates.iter().enumerate() {
            let stage = usize::from(self.rules[candidate.rule].stage);
            if candidate.auth_companion {
                companions[stage].push(index);
            } else if candidate.strict_auth {
                strict[stage].push(index);
            }
        }
        let mut suppressed = vec![false; candidates.len()];
        for stage in 0..4 {
            if companions[stage].is_empty() || strict[stage].is_empty() {
                continue;
            }
            let mut active_frames = vec![false; frames.len()];
            for &strict_index in &strict[stage] {
                if let Some(frame_index) =
                    strict_candidate_frame_index(frames, &candidates[strict_index])
                {
                    active_frames[frame_index] = true;
                }
            }
            let strict_order = order_by_key(
                &strict[stage]
                    .iter()
                    .map(|&index| candidates[index].start)
                    .collect::<Vec<_>>(),
            );
            let companion_order = order_by_key(
                &companions[stage]
                    .iter()
                    .map(|&index| candidates[index].start)
                    .collect::<Vec<_>>(),
            );
            let mut strict_cursor = 0usize;
            let mut max_strict_end = 0usize;
            for companion_position in companion_order {
                let companion_index = companions[stage][companion_position];
                let companion = candidates[companion_index];
                while strict_cursor < strict_order.len() {
                    let strict_index = strict[stage][strict_order[strict_cursor]];
                    let strict = candidates[strict_index];
                    if strict.start > companion.start {
                        break;
                    }
                    max_strict_end = max_strict_end.max(strict.end);
                    strict_cursor += 1;
                }
                let active_frame_owner = strict_candidate_frame_index(frames, &companion)
                    .is_some_and(|frame_index| active_frames[frame_index]);
                suppressed[companion_index] = active_frame_owner || max_strict_end >= companion.end;
            }
        }
        let mut index = 0usize;
        candidates.retain(|_| {
            let keep = !suppressed[index];
            index += 1;
            keep
        });
    }

    /// Drop conninfo fallback candidates for a deferred `[?&]api_key=` value
    /// when a surviving `api_key_headers` owner at the same or an earlier stage
    /// overlaps them. Because every rule's own allowlist and validator filters
    /// have already run, an exempt or rejected owner emits no surviving owner
    /// candidate and leaves the fallback to mask the secret. Owners are indexed
    /// per stage with a prefix-max-end table so overlap checks stay O(log N)
    /// per fallback across the four stages.
    fn suppress_subsumed_api_key_query(&self, candidates: &mut Vec<Candidate>) {
        if !self.has_deferred_api_key_query_composition
            || !candidates.iter().any(|c| c.api_key_query_fallback)
            || !candidates.iter().any(|c| c.api_key_owner)
        {
            return;
        }
        let mut owners: [Vec<(usize, usize)>; 4] = std::array::from_fn(|_| Vec::new());
        for candidate in candidates.iter().filter(|c| c.api_key_owner) {
            let stage = usize::from(self.rules[candidate.rule].stage);
            owners[stage].push((candidate.start, candidate.end));
        }
        let mut prefix_max_end: [Vec<usize>; 4] = std::array::from_fn(|_| Vec::new());
        for (stage, list) in owners.iter_mut().enumerate() {
            list.sort_unstable();
            let mut max_end = 0usize;
            prefix_max_end[stage] = list
                .iter()
                .map(|&(_, end)| {
                    max_end = max_end.max(end);
                    max_end
                })
                .collect();
        }
        let mut suppressed = vec![false; candidates.len()];
        for (index, candidate) in candidates.iter().enumerate() {
            if !candidate.api_key_query_fallback {
                continue;
            }
            let stage = usize::from(self.rules[candidate.rule].stage);
            for owner_stage in 0..=stage {
                let list = &owners[owner_stage];
                let partition = list.partition_point(|&(start, _)| start < candidate.end);
                if partition > 0 && prefix_max_end[owner_stage][partition - 1] > candidate.start {
                    suppressed[index] = true;
                    break;
                }
            }
        }
        let mut index = 0usize;
        candidates.retain(|_| {
            let keep = !suppressed[index];
            index += 1;
            keep
        });
    }

    /// Collect one rule's survivors from one lane. Candidates are enumerated
    /// over `scan.text` (so a validator reads the exact bytes the rule matched)
    /// and projected via `lane` / `cache` into `text`'s byte coordinates for
    /// allowlist checks, containment, anchor reconciliation, and
    /// `CandidateWalk::All` survivors (while `CandidateWalk::FirstSurvivor`
    /// passes the unprojected candidate to `survivor` when no anchor
    /// reconciliation applies, so fire predicates without an allowlist skip
    /// projection). When `raw_divergence` is supplied for a raw-lane walk, the
    /// same filtered matches are also collected with inline raw containment
    /// for the independent raw divergence comparison. Both `LaneMapper` and
    /// `SurvivorSink` are concrete enums so this walk compiles once across
    /// every caller.
    #[expect(
        clippy::too_many_arguments,
        reason = "single concrete walk collapses 12 WASM monomorphizations into 1"
    )]
    fn collect_lane_survivors(
        &self,
        index: usize,
        walk: CandidateWalk,
        lane: Lane,
        folded: Option<&MutatedFold>,
        cache: &mut FoldedCache,
        text: &str,
        scan: &mut ValidatorScan<'_>,
        survivor: &mut SurvivorSink<'_, '_>,
        mut raw_divergence: Option<&mut Vec<Candidate>>,
    ) {
        let rule = &self.rules[index];
        let source = scan.text;
        let strict_companion = self.strict_auth_stages & (1 << rule.stage) != 0;
        let is_builtin = matches!(rule.kind, RuleKind::Builtin(_));
        let without_legacy = rule.legacy_free_anchor_frames && self.preserved_anchors.auth_legacy;
        // A builtin's internal passes need the same original-text exemption
        // decision as the outer filter. Compute their spans before `keep`
        // borrows the mapper for validation, containment, and collection.
        let builtin_spans = match &rule.kind {
            RuleKind::Builtin(builtin) => {
                let defer_api_key_delegation =
                    self.has_deferred_api_key_query_composition && !builtin.owns_api_key_headers();
                if rule.has_allowlist() {
                    let mut map = lane_mapper(lane, text, folded, &mut cache.mapper);
                    let mut allow = |start, end| {
                        let mapped = map.map(&Candidate::new(start, end, None, index));
                        rule.allowlist.match_kind(&text[mapped.start..mapped.end])
                    };
                    builtin.spans(
                        source,
                        &self.salt,
                        Some(&mut allow),
                        self.preserved_anchors,
                        strict_companion,
                        defer_api_key_delegation,
                    )
                } else {
                    builtin.spans(
                        source,
                        &self.salt,
                        None,
                        self.preserved_anchors,
                        strict_companion,
                        defer_api_key_delegation,
                    )
                }
            }
            _ => BuiltinSpans::default(),
        };
        if folded.is_some() && !builtin_spans.exempt_regions.is_empty() {
            let mapped: Vec<(usize, usize)> = {
                let mut map = lane_mapper(lane, text, folded, &mut cache.mapper);
                builtin_spans
                    .exempt_regions
                    .iter()
                    .map(|&(start, end)| map.map_span(start, end))
                    .collect()
            };
            cache.record_exempt_regions(index, mapped);
        }
        if self.has_strict_subsumed_auth && !builtin_spans.strict_candidate_frames.is_empty() {
            let frames: Vec<(usize, usize)> = {
                let mut map = lane_mapper(lane, text, folded, &mut cache.mapper);
                builtin_spans
                    .strict_candidate_frames
                    .iter()
                    .map(|&(start, end)| map.map_span(start, end))
                    .collect()
            };
            cache.record_strict_candidate_frames(&frames);
            if lane == Lane::Raw && raw_divergence.is_some() {
                cache.record_raw_strict_candidate_frames(&frames);
            }
        }
        let anchor_spans: &[AnchorFrame] = if is_builtin
            && !builtin_spans.spans.is_empty()
            && self.needs_folded_anchor_reconciliation
            && let Some(folded) = folded
            && let Some(origins) = folded.origins.as_deref()
        {
            let prepared = if without_legacy {
                cache.anchors_without_legacy.get_or_insert_with(|| {
                    self.prepare_folded_anchors(text, &folded.text, origins, true)
                })
            } else {
                cache.anchors.get_or_insert_with(|| {
                    self.prepare_folded_anchors(text, &folded.text, origins, false)
                })
            };
            anchor_spans_for_lane(prepared, lane)
        } else {
            &[]
        };
        let folded_anchors_active = folded.is_some_and(|folded| folded.origins.is_some())
            && self.needs_folded_anchor_reconciliation;
        let defer_containment = walk == CandidateWalk::All && folded_anchors_active;
        let mut anchor_cursor = AnchorCursor::new(anchor_spans);
        let mut map = lane_mapper(lane, text, folded, &mut cache.mapper);
        let mut covered: Option<Candidate> = None;
        let mut raw_covered: Option<Candidate> = None;
        debug_assert!(raw_divergence.is_none() || walk == CandidateWalk::All);
        let mut keep = |candidate: &Candidate| match self.filter(candidate, scan, text, &mut map) {
            Verdict::Keep => {
                if walk == CandidateWalk::FirstSurvivor {
                    // The fire predicate stops at the first survivor and does
                    // not project spans when no rule carries an allowlist or
                    // folded anchor reconciliation.
                    let candidate = if is_builtin && !anchor_spans.is_empty() {
                        let mapped = map.map(candidate);
                        if mapped.anchor_aware && lane == Lane::Folded {
                            mapped
                        } else {
                            match anchor_cursor.trim(mapped) {
                                Some(trimmed) => trimmed,
                                None => return Verdict::Drop,
                            }
                        }
                    } else {
                        *candidate
                    };
                    return survivor.push(candidate);
                }
                // Containment is a mapped-original question: a candidate an
                // earlier survivor of this rule already covered is redundant.
                // Check both ends because `AhoCorasick::find_overlapping_iter`
                // (used by `Prefix` and `Context`) emits in ascending end order,
                // so an inner pattern ending earlier (`e1 < e2`, `s2 < s1`) can
                // reach the same match end before the enclosing match arrives.
                let mapped = map.map(candidate);
                if let Some(raw_out) = raw_divergence.as_deref_mut() {
                    // The independent raw scan has no folded-lane projection,
                    // anchor partner, or deferred containment: it keeps raw
                    // containment inline and never consults folded frames or
                    // cross-lane exemption regions.
                    let redundant = raw_covered.is_some_and(|covering| {
                        !(covering.auth_companion && !mapped.auth_companion)
                            && self.contained_by_covered(rule, mapped, covering)
                    });
                    if !redundant {
                        if raw_covered.is_none_or(|current| {
                            mapped.end > current.end
                                || (mapped.end == current.end && mapped.start < current.start)
                        }) {
                            raw_covered = Some(mapped);
                        }
                        raw_out.push(mapped);
                    }
                }
                if defer_containment {
                    return survivor.push(mapped);
                }
                let mapped = if is_builtin && !anchor_spans.is_empty() {
                    match anchor_cursor.trim(mapped) {
                        Some(trimmed) => trimmed,
                        None => return Verdict::Drop,
                    }
                } else {
                    mapped
                };
                if let Some(covering) = covered
                    // A fused companion fallback may contain the strict
                    // credential or an independent candidate whose survival
                    // decides whether that fallback is needed. Keep both until
                    // post-filter suppression.
                    && !(covering.auth_companion && !mapped.auth_companion)
                    && self.contained_by_covered(rule, mapped, covering)
                {
                    return Verdict::Drop;
                }
                if covered.is_none_or(|current| {
                    mapped.end > current.end
                        || (mapped.end == current.end && mapped.start < current.start)
                }) {
                    covered = Some(mapped);
                }
                survivor.push(mapped)
            }
            verdict => verdict,
        };
        rule_candidates(rule, index, walk, source, &mut keep, &builtin_spans);
    }

    /// Whether a candidate is redundant because an earlier survivor of the
    /// same rule covers its redaction window without changing alternative
    /// poisoning.
    fn contained_by_covered(
        &self,
        rule: &CompiledRule,
        mapped: Candidate,
        covering: Candidate,
    ) -> bool {
        if mapped.start < covering.start || mapped.end > covering.end {
            return false;
        }
        let capture_covered = match covering.cap {
            Some(cap) if rule.targets_capture => candidate_window_covered(rule, &mapped, cap),
            _ => true,
        };
        let can_form_alternatives = match &rule.kind {
            RuleKind::Context { .. } => rule.replace_capture,
            RuleKind::Kv(_) => rule.targets_capture,
            _ => false,
        };
        let alternative_compatible =
            !can_form_alternatives || same_value_alternative(&mapped, &covering, &self.rules);
        capture_covered && alternative_compatible
    }

    /// Does at least one rule fire after folding? [`Self::scrub_folded`]'s
    /// fire predicate without the splice: `fold_fullstop` and `max_chars` are
    /// enforced exactly as there, and the first surviving candidate answers.
    ///
    /// The fold runs once, and no stage splice decides whether a rule fires,
    /// so each rule is walked once. The candidate projection table is built
    /// only when a rule with an exemption produces a candidate or a builtin
    /// rule needs folded owner-anchor coordinates, and the exemption reads the
    /// candidate projected onto the ORIGINAL `text`; the validator reads the
    /// folded capture the rule matched, so the two agree with `scrub_folded`. An identity fold answers from the raw lane alone,
    /// and a mutated fold asks the raw lane first: a raw match answers before
    /// the folded lane runs, and only a clean raw scan pays for the
    /// fold-revealed lane.
    pub fn contains_folded(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
    ) -> Result<bool> {
        self.contains_folded_masked(text, mode, fold_fullstop, max_chars, &[])
    }

    /// [`Self::contains_folded`] over text carrying a [`PrintabilityMask`], the
    /// fire predicate of [`Self::scrub_folded_masked`]. The fold runs once
    /// with the mask, so printability-sensitive modes classify masked
    /// positions as non-printable in the folded lane's scan.
    pub fn contains_folded_masked(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<bool> {
        self.limit_answer(
            self.contains_folded_body(text, mode, fold_fullstop, max_chars, mask),
            |_| true,
        )
    }

    fn contains_folded_body(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<bool> {
        let folded = self.detection_fold(text, mode, fold_fullstop, max_chars, mask)?;
        let mut fired = FiredLabels::stop_after_first();
        // A raw match answers before the folded lane runs, and an identity
        // fold's own bytes ARE the raw bytes, so its lane cannot answer.
        self.fire_labels(text, folded.as_ref(), &mut fired);
        Ok(!fired.is_empty())
    }

    /// Fold `text` for a detection-only scan, the preparation
    /// [`Self::contains_folded`] and [`Self::matched_labels_folded`] share.
    ///
    /// The fold arguments are checked BEFORE the input cap, so an incoherent
    /// `fold_fullstop` is always `Refused`, never reported as (or swallowed by
    /// the policy as) a limit overflow. Offsets are requested only when an
    /// allowlist, URL host exemption, same-stage strict-auth composition, or a
    /// builtin that reconciles or restores folded owner or PEM anchors needs
    /// them; a validator reads its own lane's bytes and needs none.
    fn detection_fold(
        &self,
        text: &str,
        mode: fold_impl::Mode,
        fold_fullstop: bool,
        max_chars: Option<usize>,
        mask: PrintabilityMask<'_>,
    ) -> Result<Option<MutatedFold>> {
        fold_impl::check_fold_options(mode, fold_fullstop).map_err(RedactorError::from_fold)?;
        self.check_input_chars(text)?;
        let need_offsets = self.has_strict_subsumed_auth
            || self.needs_folded_anchor_reconciliation
            || self
                .rules
                .iter()
                .any(CompiledRule::needs_original_projection);
        let folded = fold_impl::fold_with_offsets_masked(
            text,
            mode,
            fold_fullstop,
            max_chars,
            need_offsets,
            mask,
        )
        .map_err(RedactorError::from_fold)?;
        Ok(self.detach_prepared_fold(text, folded))
    }

    /// Whether a mutated fold currently needs cross-lane anchor
    /// reconciliation for this redactor.
    fn folded_anchor_reconciliation_active(&self, folded: Option<&MutatedFold>) -> bool {
        folded.is_some_and(|folded| folded.origins.is_some())
            && self.needs_folded_anchor_reconciliation
    }

    /// Which anchor cache entry a rule's builtin reconciles against.
    fn anchor_policy_without_legacy(&self, rule: &CompiledRule) -> bool {
        rule.legacy_free_anchor_frames && self.preserved_anchors.auth_legacy
    }

    /// Scan `folded_text` once for owner-valid and PEM anchor frames and
    /// project them onto `text`'s byte coordinates without building a
    /// [`FoldedMapper`]. Called lazily by [`Self::collect_lane_survivors`]
    /// only when a builtin actually produces spans on a mutated fold.
    fn prepare_folded_anchors(
        &self,
        text: &str,
        folded_text: &str,
        origins: &[usize],
        without_legacy: bool,
    ) -> PreparedFoldedAnchors {
        let raw_include_pem = self.has_pem_preserving_lane;
        let folded_include_pem = raw_include_pem && !self.has_pem_owner;
        // `without_legacy` selects the strict/API-key reconciliation policy:
        // those lanes fail closed across legacy auth frames instead of carving
        // them out. Non-strict reconciliation and boundary restoration retain
        // the full anchor set their delegation contract preserves.
        let anchor_frames = if without_legacy {
            self.preserved_anchors.without_legacy()
        } else {
            self.preserved_anchors
        };
        let mut anchors = preserved_anchor_spans_split(
            folded_text,
            anchor_frames,
            raw_include_pem,
            folded_include_pem,
        );
        let mut raw_memo = AnchorScanMemo::default();
        anchors = match anchors {
            PreparedFoldedAnchors::Empty => PreparedFoldedAnchors::Empty,
            PreparedFoldedAnchors::Shared(mut spans) => {
                map_sorted_folded_anchor_frames(text, folded_text, origins, &mut spans);
                if spans.iter().all(|&frame| {
                    preserved_anchor_raw_frame_valid(text, frame, anchor_frames, &mut raw_memo)
                }) {
                    coalesce_anchor_frames(&mut spans);
                    PreparedFoldedAnchors::Shared(spans)
                } else {
                    let mut folded = spans.clone();
                    coalesce_anchor_frames(&mut folded);
                    let mut write = 0usize;
                    for read in 0..spans.len() {
                        let frame = spans[read];
                        if preserved_anchor_raw_frame_valid(
                            text,
                            frame,
                            anchor_frames,
                            &mut raw_memo,
                        ) {
                            spans[write] = frame;
                            write += 1;
                        }
                    }
                    spans.truncate(write);
                    coalesce_anchor_frames(&mut spans);
                    PreparedFoldedAnchors::Split { raw: spans, folded }
                }
            }
            PreparedFoldedAnchors::Split {
                mut raw,
                mut folded,
            } => {
                map_sorted_folded_anchor_frames(text, folded_text, origins, &mut raw);
                map_sorted_folded_anchor_frames(text, folded_text, origins, &mut folded);
                coalesce_anchor_frames(&mut folded);
                let mut write = 0usize;
                for read in 0..raw.len() {
                    let frame = raw[read];
                    if preserved_anchor_raw_frame_valid(text, frame, anchor_frames, &mut raw_memo) {
                        raw[write] = frame;
                        write += 1;
                    }
                }
                raw.truncate(write);
                coalesce_anchor_frames(&mut raw);
                PreparedFoldedAnchors::Split { raw, folded }
            }
        };
        anchors
    }

    /// Detach a mutated fold from its borrowed input lifetime and prepare its
    /// scan text. Identity folds return `None`; a mutated fold without offset
    /// tables (only possible for a rule set that never projects a folded
    /// candidate) keeps its raw folded bytes.
    fn detach_prepared_fold(
        &self,
        original: &str,
        folded: fold_impl::Folded<'_>,
    ) -> Option<MutatedFold> {
        if matches!(folded.text, Cow::Borrowed(_)) {
            return None;
        }
        let text = folded.text.into_owned();
        let (text, origins) = match folded.origins {
            Some(origins) => {
                debug_assert_eq!(origins.len(), text.chars().count());
                let (text, origins) = self.restore_folded_boundaries(original, text, origins);
                (text, Some(origins))
            }
            None => (text, None),
        };
        Some(MutatedFold { text, origins })
    }

    /// Restore fold-deleted source scalars before every active header/key
    /// anchor frame whose original left boundary the fold erased (or insert a
    /// synthetic space when NFKC gluing deleted nothing), so folded owner
    /// scans see the boundary and stop a preceding value before the anchor.
    /// Each restored scalar keeps its original source identity for projection.
    fn restore_folded_boundaries(
        &self,
        original: &str,
        folded_text: String,
        origins: Vec<usize>,
    ) -> (String, Vec<usize>) {
        let anchors = self.folded_scan_anchors;
        // A secret-owning rule masks the PEM block, so its folded candidate
        // also consumes a deleted preceding separator to keep the redacted
        // output a fixed point. Without such an owner, an auth or bare-Bearer
        // lane still needs that separator restored so it cannot consume the
        // preserved PEM header. Other builtin-only redactors need no PEM scan.
        let restore_pem_boundaries = self.has_pem_preserving_lane && !self.has_pem_owner;
        if origins.is_empty() || (!anchors.any() && !restore_pem_boundaries) {
            return (folded_text, origins);
        }
        debug_assert_eq!(origins.len(), folded_text.chars().count());
        // Origins are nondecreasing, so one forward source cursor answers byte
        // offsets without allocating a second full-text index table.
        let mut source_chars = original.char_indices();
        let mut next_source = 0usize;
        let mut source_byte = 0usize;
        let mut source_byte_at = |char_index: usize| {
            while next_source <= char_index {
                next_source += 1;
                source_byte = source_chars.next().map_or(original.len(), |(byte, _)| byte);
            }
            source_byte
        };
        let bytes = folded_text.as_bytes();
        // (folded byte, source char start/end, original byte start/end, prev origin).
        // A non-empty source range restores the original fold-deleted scalars
        // byte for byte (so newlines keep their line semantics); an empty range
        // inserts a synthetic space for NFKC gluing that deleted nothing.
        let mut insertions: Vec<(usize, usize, usize, usize, usize, usize)> = Vec::new();
        // Strictly monotonic run tracker for >19-byte hyphen-prefixed legacy
        // auth anchors so each ASCII name run is scanned at most once even
        // under zero-width-interleaved inputs.
        let mut legacy_run_end = 0usize;
        let mut legacy_run_match: Option<(usize, usize)> = None;
        let mut byte = 0usize;
        let mut k = 0usize;
        let mut anchor_memo = AnchorScanMemo::default();
        while byte < bytes.len() {
            let ch = folded_text[byte..]
                .chars()
                .next()
                .expect("byte index is a char boundary");
            if bytes[byte].is_ascii_alphanumeric()
                || (restore_pem_boundaries && bytes[byte] == b'-')
            {
                let origin_gap = k > 0 && origins[k] > origins[k - 1].saturating_add(1);
                let folded_boundary_ok = header_left_boundary_ok(bytes, byte);
                let needs_restore = !folded_boundary_ok
                    || (origin_gap
                        && !folded_text[..byte]
                            .chars()
                            .next_back()
                            .is_some_and(is_python_space));
                if needs_restore {
                    let source = origins[k];
                    let (start, end) = if origin_gap {
                        (origins[k - 1].saturating_add(1), source)
                    } else {
                        (source, source)
                    };
                    let from = source_byte_at(start);
                    let to = source_byte_at(end);
                    if header_left_boundary_ok(original.as_bytes(), to) {
                        let frame_end = preserved_anchor_frame_end_with_memo(
                            &folded_text,
                            byte,
                            anchors,
                            restore_pem_boundaries,
                            &mut anchor_memo,
                        )
                        .or_else(|| {
                            if !(anchors.auth_legacy && bytes[byte].is_ascii_alphanumeric()) {
                                return None;
                            }
                            if byte >= legacy_run_end {
                                let mut run_end = byte;
                                let mut found = None;
                                while run_end < bytes.len()
                                    && (bytes[run_end].is_ascii_alphanumeric()
                                        || matches!(bytes[run_end], b'_' | b'.' | b'-'))
                                {
                                    if found.is_none()
                                        && bytes[run_end] == b'-'
                                        && run_end > byte
                                        && let Some(end) =
                                            legacy_hyphen_suffix_frame_end(&folded_text, run_end)
                                    {
                                        found = Some((run_end, end));
                                    }
                                    run_end += 1;
                                }
                                legacy_run_end = run_end;
                                legacy_run_match = found;
                            }
                            legacy_run_match.and_then(|(h, end)| (h > byte).then_some(end))
                        });
                        if let Some(frame_end) = frame_end {
                            let prev_origin = if k > 0 { origins[k - 1] } else { 0 };
                            insertions.push((byte, start, end, from, to, prev_origin));
                            k += folded_text[byte..frame_end].chars().count();
                            byte = frame_end;
                            continue;
                        }
                    }
                }
            }
            byte += ch.len_utf8();
            k += 1;
        }
        if insertions.is_empty() {
            return (folded_text, origins);
        }
        let restored: usize = insertions
            .iter()
            .map(|&(_, start, end, _, _, _)| (end - start).max(1))
            .sum();
        let mut text = String::with_capacity(folded_text.len().saturating_add(restored));
        let mut prepared_origins = Vec::with_capacity(origins.len().saturating_add(restored));
        let mut next_insertion = insertions.into_iter().peekable();
        for ((position, ch), origin) in folded_text.char_indices().zip(origins) {
            while next_insertion
                .peek()
                .is_some_and(|&(at, _, _, _, _, _)| at == position)
            {
                let (_, start, end, from, to, prev_origin) =
                    next_insertion.next().expect("peeked insertion exists");
                if start < end {
                    let mut source = start;
                    for restored_char in original[from..to].chars() {
                        text.push(restored_char);
                        prepared_origins.push(source);
                        source += 1;
                    }
                    debug_assert_eq!(source, end);
                } else {
                    text.push(' ');
                    prepared_origins.push(prev_origin);
                }
            }
            text.push(ch);
            prepared_origins.push(origin);
        }
        (text, prepared_origins)
    }

    /// The surviving candidates of one stage, filters applied.
    fn candidates(&self, stage: u8, text: &str) -> Vec<Candidate> {
        let mut scan = ValidatorScan::new(text);
        let mut cache = FoldedCache::default();
        let mut out = Vec::new();
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.stage != stage {
                continue;
            }
            self.collect_lane_survivors(
                index,
                CandidateWalk::All,
                Lane::Raw,
                None,
                &mut cache,
                text,
                &mut scan,
                &mut SurvivorSink::Candidates(&mut out),
                None,
            );
        }
        self.suppress_strict_subsumed_auth(&mut out, &cache.strict_candidate_frames);
        self.suppress_subsumed_api_key_query(&mut out);
        out
    }

    /// The allowlist and validator filters, applied BEFORE overlap
    /// resolution so an excluded candidate cannot suppress another rule's
    /// secret. The allowlist and a `url` rule's host exemptions read the
    /// candidate projected into `text`'s coordinates: an exempt region is a
    /// deliberately exempt region of the
    /// original text, so an invisible or compatibility lookalike cannot spoof
    /// it. The validator reads the capture in `scan`'s lane, the bytes the
    /// rule actually matched. An exemption runs first, so an exempt match is
    /// reported as `Skip` rather than left open by a validator rejection
    /// (`Drop`); the enumeration then decides whether `Skip` spends a region
    /// (`segment`/`kv`, and `url` always advances past its whole token) or only
    /// that candidate (`prefix`/`context`/`literals`).
    ///
    /// `map` projects a lane candidate into `text`'s coordinates. The filter
    /// calls it only for an allowlist check or a `url` rule's host exemption.
    fn filter(
        &self,
        candidate: &Candidate,
        scan: &mut ValidatorScan<'_>,
        text: &str,
        map: &mut LaneMapper<'_>,
    ) -> Verdict {
        if candidate.end <= candidate.start {
            return Verdict::Drop;
        }
        let rule = &self.rules[candidate.rule];
        if rule.needs_original_projection() {
            // Both exemptions are mapped-original questions, so both read the
            // same projection and neither reads a folded lane's own bytes.
            let mapped = map.map(candidate);
            if rule.allowlist.allows(rule.allowlist_subject(&mapped, text))
                || rule.host_exempts(&mapped, text)
            {
                return Verdict::Skip;
            }
        }
        let Some(validator) = rule.validator else {
            return Verdict::Keep;
        };
        let (start, end) = candidate.cap.unwrap_or((candidate.start, candidate.end));
        if scan.validate(candidate.rule, validator, start, end) {
            Verdict::Keep
        } else {
            Verdict::Drop
        }
    }

    /// Record the label of every rule that fires on `text`, and on `folded`'s
    /// text when the fold mutated it, in `fired`. This is the one fire walk
    /// behind [`Self::contains`], [`Self::contains_folded`],
    /// [`Self::matched_labels`], and [`Self::matched_labels_folded`]: a rule
    /// whose label already fired is not rescanned, and the walk stops as soon
    /// as `fired` is complete (which [`FiredLabels::stop_after_first`] makes
    /// the first survivor).
    ///
    /// The raw lane runs first without building [`FoldedMapper`] or running
    /// the folded candidate lane (raw builtin hits still project folded anchors
    /// lazily for trimming when a mutated fold carries them), so a raw hit
    /// returns before the folded candidate lane runs. Within each lane, rules
    /// run in `fire_order` (`(stage, declaration index)`), so earlier stages
    /// can stop `contains` / `contains_folded` before later stages run without
    /// repeating stage scans.
    ///
    /// The collected path covers same-stage strict-auth composition, deferred
    /// `api_key` owner/fallback composition, and mutated folds with allowlisted
    /// builtins: it collects both lanes before cross-lane suppression,
    /// owner-stage fallback suppression, and list-exemption reconciliation;
    /// the ordinary path keeps the early exits above.
    fn fire_labels(&self, text: &str, folded: Option<&MutatedFold>, fired: &mut FiredLabels) {
        if self.has_strict_subsumed_auth
            || self.has_deferred_api_key_query_composition
            || self.has_folded_builtin_allowlist(folded)
        {
            self.fire_labels_collected(text, folded, fired);
            return;
        }
        let mut cache = FoldedCache::default();
        let mut raw_scan = ValidatorScan::new(text);
        let mut folded_scan = folded.map(|folded| ValidatorScan::new(folded.text.as_str()));
        for lane in [Lane::Raw, Lane::Folded] {
            let scan = match lane {
                Lane::Raw => &mut raw_scan,
                Lane::Folded | Lane::FoldedRawValue => {
                    let Some(scan) = folded_scan.as_mut() else {
                        return;
                    };
                    scan
                }
            };
            for &index in &self.fire_order {
                self.fire_label(index, fired, lane, folded, &mut cache, text, scan);
                if fired.is_complete() {
                    return;
                }
            }
        }
    }

    /// The [`Self::fire_labels`] path for strict-auth compositions, deferred
    /// `api_key` owner/fallback compositions, and folded builtin allowlists:
    /// collect every rule's surviving candidates across both lanes, reconcile
    /// folded anchors and cross-lane list exemptions, apply strict subsumption
    /// and owner-stage `api_key` fallback suppression after per-rule filters,
    /// then record surviving labels.
    fn fire_labels_collected(
        &self,
        text: &str,
        folded: Option<&MutatedFold>,
        fired: &mut FiredLabels,
    ) {
        let mut cache = FoldedCache::default();
        let mut raw_scan = ValidatorScan::new(text);
        let mut folded_scan = folded.map(|folded| ValidatorScan::new(folded.text.as_str()));
        let mut candidates = Vec::new();
        for lane in [Lane::Raw, Lane::Folded] {
            let scan = match lane {
                Lane::Raw => &mut raw_scan,
                Lane::Folded | Lane::FoldedRawValue => {
                    let Some(scan) = folded_scan.as_mut() else {
                        break;
                    };
                    scan
                }
            };
            for index in 0..self.rules.len() {
                self.collect_lane_survivors(
                    index,
                    CandidateWalk::All,
                    lane,
                    folded,
                    &mut cache,
                    text,
                    scan,
                    &mut SurvivorSink::Candidates(&mut candidates),
                    None,
                );
            }
        }
        if self.folded_anchor_reconciliation_active(folded) {
            self.reconcile_folded_anchors(&mut candidates, &cache);
            self.contain_stage_candidates(&mut candidates);
        }
        self.retain_cross_lane_exempt_candidates(&mut candidates, &cache);
        self.suppress_strict_subsumed_auth(&mut candidates, &cache.strict_candidate_frames);
        self.suppress_subsumed_api_key_query(&mut candidates);
        for candidate in candidates {
            fired.insert(self.rules[candidate.rule].label_id.into());
            if fired.is_complete() {
                return;
            }
        }
    }

    /// Does rule `index` have a surviving candidate in `scan`'s lane? This is
    /// the shared fire predicate: `FirstSurvivor` stops at the rule's first
    /// surviving candidate, so a hit costs one rule's scan, and projection is
    /// consulted only when the rule declares an allowlist, URL host exemption,
    /// or folded anchor reconciliation.
    fn rule_fires(
        &self,
        index: usize,
        lane: Lane,
        folded: Option<&MutatedFold>,
        cache: &mut FoldedCache,
        text: &str,
        scan: &mut ValidatorScan<'_>,
    ) -> bool {
        let mut fired = false;
        self.collect_lane_survivors(
            index,
            CandidateWalk::FirstSurvivor,
            lane,
            folded,
            cache,
            text,
            scan,
            &mut SurvivorSink::FirstHit(&mut fired),
            None,
        );
        fired
    }

    /// Record rule `index`'s label in `fired` when it fires, skipping the scan
    /// entirely when an earlier rule already fired the same label.
    #[expect(
        clippy::too_many_arguments,
        reason = "forwards lane and shared FoldedCache without allocating a wrapper"
    )]
    fn fire_label(
        &self,
        index: usize,
        fired: &mut FiredLabels,
        lane: Lane,
        folded: Option<&MutatedFold>,
        cache: &mut FoldedCache,
        text: &str,
        scan: &mut ValidatorScan<'_>,
    ) {
        let id = usize::from(self.rules[index].label_id);
        if !fired.has(id) && self.rule_fires(index, lane, folded, cache, text, scan) {
            fired.insert(id);
        }
    }

    fn check_spans(&self, count: usize) -> Result<()> {
        match self.max_spans {
            Some(max) if count > max => Err(RedactorError::span_limit_exceeded(max)),
            _ => Ok(()),
        }
    }

    /// Refuse a text longer than the compiled `max_input_chars`, measured in
    /// Unicode scalar values by the shared guard
    /// ([`limit_impl::over_input_chars`]) the standalone scrubbers run too.
    fn check_input_chars(&self, text: &str) -> Result<()> {
        let Some(max) = self.max_input_chars else {
            return Ok(());
        };
        if limit_impl::over_input_chars(text, max) {
            return Err(RedactorError::input_limit_exceeded(max));
        }
        Ok(())
    }

    /// Apply the compiled [`LimitPolicy`] to a scan outcome. Under
    /// `LimitPolicy::Redact`, a limit overflow is answered with `on_limit`
    /// instead of propagating; every other refusal still propagates, so a
    /// bad argument is never reported as a redaction.
    fn limit_answer<T>(&self, outcome: Result<T>, on_limit: impl FnOnce(&str) -> T) -> Result<T> {
        match (outcome, &self.limit_policy) {
            (Err(error), LimitPolicy::Redact(replacement)) if error.is_limit_exceeded() => {
                Ok(on_limit(replacement))
            }
            (outcome, _) => outcome,
        }
    }

    /// Append one resolved span's replacement for the current stage text,
    /// returning the source window actually replaced. Frame-preserving rules
    /// replace only their capture, not the whole resolved span.
    fn render(&self, span: &Resolved, text: &str, out: &mut String) -> (usize, usize) {
        render_span(&self.rules, &self.salt, span, text, out)
    }

    /// Splice one stage's `resolved` spans into `text`, under the round's
    /// [`RoundCaps`].
    ///
    /// The first round renders every resolved span into the stage output,
    /// exactly as the single-pass engine did. A later round renders each span
    /// into a reused scratch buffer first and keeps it only when the bytes
    /// differ from the slice it replaces: a self-idempotent rule therefore
    /// leaves its region verbatim, so it records no span, charges no budget,
    /// and keeps the [`PrintabilityMask`] positions around it intact. `None`
    /// means no span changed bytes, so the caller keeps its current text.
    ///
    /// The stage is charged and, on the reporting paths, recorded here, so the
    /// kept edits never leave this function and a scrub buffers none of them.
    /// Two measures per edit, never interchangeable: `lengths` feeds the
    /// provenance walk each replacement's rendered byte length, while the
    /// carried mask needs the scalar counts of the narrow window `render`
    /// actually replaced. A frame-preserving replacement (`kv` value-only,
    /// `context` target, `mask_capture`) makes the two differ, and mixing them
    /// corrupts every offset after it.
    #[expect(
        clippy::too_many_arguments,
        reason = "stage driver threads borrowed round state without allocating a wrapper"
    )]
    fn splice_stage(
        &self,
        text: &str,
        stage: u8,
        resolved: &[Resolved],
        mask: PrintabilityMask<'_>,
        caps: RoundCaps<'_>,
        mut ledger: Option<&mut RoundLedger>,
        mut windows: Option<&mut Vec<WindowEdit>>,
    ) -> Result<Option<StageSplice>> {
        if resolved.is_empty() {
            return Ok(None);
        }
        let collect = ledger.as_deref().is_some_and(RoundLedger::collects_trail);
        let record_all = caps.record_all();
        let ceiling = caps.ceiling();
        if record_all {
            // The first round keeps every resolved span, so its whole stage
            // charge is known before the output allocation, as it was in the
            // single-pass engine.
            if let Some(ledger) = ledger.as_mut() {
                ledger.charge(self, resolved.len())?;
            }
        }
        let mut out = String::with_capacity(if record_all { text.len() } else { 0 });
        let mut edits: Vec<Resolved> = Vec::new();
        let mut lengths: Vec<usize> = if collect {
            Vec::with_capacity(resolved.len())
        } else {
            Vec::new()
        };
        let mut replaced_windows: Vec<(usize, usize)> = Vec::new();
        let mut replacement_chars: Vec<usize> = Vec::new();
        let mut scratch = String::new();
        let mut kept = 0usize;
        let mut changed = false;
        let mut cursor = 0usize;
        let mut growth_rule: Option<&str> = None;
        let mut last_rule: Option<&str> = None;
        for span in resolved {
            let rule_name = self.rules[span.winner.rule].name.as_str();
            let rendered_start;
            let window;
            let edit_changed;
            if record_all && self.max_rounds == 1 {
                // Keep the single-pass path's direct render and allocation
                // shape. Multi-round scans render through scratch below so
                // they can detect edits that cancel within one stage.
                push_stage_slice(
                    &mut out,
                    &text[cursor..span.start],
                    ceiling,
                    rule_name,
                    stage,
                )?;
                rendered_start = out.len();
                window = self.render(span, text, &mut out);
                edit_changed =
                    out.as_bytes()[rendered_start..] != text.as_bytes()[span.start..span.end];
                changed |= edit_changed;
            } else {
                let source_len = span.end - span.start;
                let rendered_len = rendered_span_len(&self.rules, span);
                let projected_len = out
                    .len()
                    .saturating_add(span.start - cursor)
                    .saturating_add(rendered_len);
                let mut checked = false;
                if !record_all && rendered_len != source_len {
                    // Different lengths prove a changing edit, so preserve the
                    // span budget's precedence before checking growth. The
                    // length check itself allocates nothing.
                    if let Some(ledger) = ledger.as_mut() {
                        ledger.charge(self, 1)?;
                    }
                    checked = true;
                    if let Some(ceiling) = ceiling {
                        ceiling.check(projected_len, rule_name, stage)?;
                    }
                }
                scratch.clear();
                window = self.render(span, text, &mut scratch);
                let differs = scratch.as_bytes() != &text.as_bytes()[span.start..span.end];
                if !record_all {
                    if !differs {
                        continue;
                    }
                    if !checked {
                        // Equal-length replacements are bounded by the source
                        // span, so rendering cannot run away. Charge and check
                        // only now that the bytes prove a real edit.
                        if let Some(ledger) = ledger.as_mut() {
                            ledger.charge(self, 1)?;
                        }
                        if let Some(ceiling) = ceiling {
                            ceiling.check(projected_len, rule_name, stage)?;
                        }
                    }
                }
                changed |= differs;
                edit_changed = differs;
                if rendered_len > source_len {
                    growth_rule = Some(rule_name);
                }
                push_stage_slice(
                    &mut out,
                    &text[cursor..span.start],
                    ceiling,
                    rule_name,
                    stage,
                )?;
                rendered_start = out.len();
                push_stage_slice(&mut out, &scratch, ceiling, rule_name, stage)?;
            }
            if edit_changed && let Some(windows) = windows.as_deref_mut() {
                windows.push(WindowEdit {
                    start: window.0,
                    end: window.1,
                    rep_len: self.rules[span.winner.rule].replacement_len,
                });
            }
            if !mask.is_empty() {
                replaced_windows.push(window);
                let rendered_chars = out[rendered_start..].chars().count();
                let preserved_chars = text[span.start..window.0].chars().count()
                    + text[window.1..span.end].chars().count();
                replacement_chars.push(rendered_chars - preserved_chars);
            }
            if collect {
                // Round zero already has the complete resolved slice. Only a
                // later round needs a separate buffer for its changing edits.
                if !record_all {
                    edits.push(*span);
                }
                lengths.push(out.len() - rendered_start);
            }
            last_rule = Some(rule_name);
            kept += 1;
            cursor = span.end;
        }
        if kept == 0 {
            debug_assert!(!record_all, "the first round keeps every resolved span");
            return Ok(None);
        }
        let tail_rule = growth_rule
            .or(last_rule)
            .unwrap_or_else(|| self.rules[resolved[0].winner.rule].name.as_str());
        push_stage_slice(&mut out, &text[cursor..], ceiling, tail_rule, stage)?;
        let carried = if mask.is_empty() {
            Vec::new()
        } else {
            carried_mask(text, &replaced_windows, &replacement_chars, mask)
        };
        if let Some(ledger) = ledger.as_mut() {
            ledger.record_stage(kept, if record_all { resolved } else { &edits }, &lengths);
        }
        Ok(Some(StageSplice {
            text: out,
            mask: carried,
            changed,
        }))
    }

    /// Refuse `rounds` when any of `resolved` still changes bytes in `text`.
    ///
    /// The confirmation pass behind a spent round budget: it records nothing
    /// and charges nothing, and stops at the first changing span. A different
    /// rendered length proves change without rendering. Equal-length
    /// replacements render into one reused scratch buffer bounded by the source
    /// span.
    fn confirm_unchanged(
        &self,
        text: &str,
        resolved: &[Resolved],
        stage: u8,
        rounds: usize,
        ceiling: &GrowthCeiling,
    ) -> Result<()> {
        let mut scratch = String::new();
        for span in resolved {
            let source_len = span.end - span.start;
            let replacement_len = rendered_span_len(&self.rules, span);
            let rule_name = self.rules[span.winner.rule].name.as_str();
            if replacement_len != source_len {
                ceiling.check(
                    text.len()
                        .saturating_sub(source_len)
                        .saturating_add(replacement_len),
                    rule_name,
                    stage,
                )?;
                return Err(RedactorError::round_limit_exceeded(
                    rounds, rule_name, stage,
                ));
            }
            scratch.clear();
            self.render(span, text, &mut scratch);
            if scratch.as_bytes() != &text.as_bytes()[span.start..span.end] {
                return Err(RedactorError::round_limit_exceeded(
                    rounds, rule_name, stage,
                ));
            }
        }
        Ok(())
    }
}

/// Whether a redactor has a same-stage strict auth builtin paired with a
/// legacy/extended auth companion, so candidate collection needs the
/// post-filter strict-subsumption pass. A fused strict preset needs it only with
/// an allowlist, the sole path that emits its internal fallback spans.
fn has_strict_subsumed_auth_composition(rules: &[CompiledRule], strict_auth_stages: u8) -> bool {
    strict_auth_stages != 0
        && rules.iter().any(|rule| {
            strict_auth_stages & (1 << rule.stage) != 0
                && (rule.is_strict_auth_companion()
                    || (rule.has_allowlist() && rule.has_internal_strict_auth_companion()))
        })
}

/// Whether a compiled builtin owns PEM private-key blocks and therefore masks
/// their headers as well as their bodies.
fn rules_have_pem_owner(rules: &[CompiledRule]) -> bool {
    rules.iter().any(|rule| match &rule.kind {
        RuleKind::Builtin(builtin) => builtin_owns_pem(builtin),
        _ => false,
    })
}

/// Whether a compiled log lane preserves PEM headers for a separate owner.
fn rules_have_pem_preserving_lane(rules: &[CompiledRule]) -> bool {
    rules.iter().any(|rule| {
        matches!(
            &rule.kind,
            RuleKind::Builtin(
                BuiltinRule::Log(
                    LogRule::AuthHeaders
                        | LogRule::AuthHeadersExtended
                        | LogRule::AuthHeadersStrict
                        | LogRule::BareBearer
                        | LogRule::BareBearerStrict
                        | LogRule::ApiKeyHeaders,
                ) | BuiltinRule::LogPreset(_),
            )
        )
    })
}

/// Anchor family bitmask owned by unconditional rules in stages after `stage`.
fn later_stage_anchor_families(rules: &[CompiledRule], stage: u8) -> u8 {
    let mut mask = 0u8;
    for rule in rules {
        // A later stage's allowlist can exempt the value this trim would leave
        // behind. Only an unconditional owner proves coverage; otherwise keep
        // the earlier stage's fail-closed raw geometry.
        if rule.stage <= stage || rule.has_allowlist() {
            continue;
        }
        if let RuleKind::Builtin(builtin) = &rule.kind {
            let anchors = builtin.owned_anchors();
            if anchors.cookie {
                mask |= ANCHOR_FAMILY_COOKIE;
            }
            if anchors.oauth {
                mask |= ANCHOR_FAMILY_OAUTH;
            }
            if anchors.api_key {
                mask |= ANCHOR_FAMILY_API_KEY;
            }
            if anchors.auth_strict {
                mask |= ANCHOR_FAMILY_AUTH_STRICT;
            }
            if anchors.auth_legacy {
                mask |= ANCHOR_FAMILY_AUTH_LEGACY;
            }
            if builtin_owns_pem(builtin) {
                mask |= ANCHOR_FAMILY_PEM;
            }
        }
    }
    mask
}

/// The compile-time spec budget: refuse once the accumulated spec bytes pass
/// [`MAX_SPEC_BYTES`]. The caller accumulates with `saturating_add`, so a
/// 32-bit target cannot wrap a huge spec past this check.
fn check_spec_budget(used: usize) -> Result<()> {
    if used > MAX_SPEC_BYTES {
        return Err(RedactorError::new(format!(
            "the compiled spec exceeds the {MAX_SPEC_BYTES}-byte budget"
        )));
    }
    Ok(())
}

/// Assign every rule its distinct-label id and return the labels sorted by
/// `str::cmp`, one entry per id: rule `n`'s label is `labels[rule.label_id]`.
///
/// Two rules may share a label (a caller classifying by kind rather than by
/// name), so the ids are per distinct label, not per rule. Sorting here is
/// what lets [`CompiledRedactor::matched_labels`] answer in `str::cmp` order
/// without sorting at scan time.
fn number_labels(rules: &mut [CompiledRule]) -> Vec<Box<str>> {
    let mut order: Vec<usize> = (0..rules.len()).collect();
    order.sort_unstable_by(|&a, &b| rules[a].label.cmp(&rules[b].label));
    let mut labels: Vec<Box<str>> = Vec::new();
    for index in order {
        if labels
            .last()
            .is_none_or(|last| last.as_ref() != rules[index].label.as_str())
        {
            labels.push(Box::from(rules[index].label.as_str()));
        }
        // Compilation refuses more than `MAX_RULES` rules, so the last id is
        // at most `MAX_RULES - 1`, which fits `u8` and the scan's bitset.
        rules[index].label_id = u8::try_from(labels.len() - 1)
            .expect("a compiled redactor has at most MAX_RULES distinct labels");
    }
    labels
}

/// Return rule indices in `(stage, declaration index)` order so fire walks
/// (`contains`, `contains_folded`, `matched_labels`, `matched_labels_folded`)
/// consult earlier stages before later ones.
fn stage_fire_order(rules: &[CompiledRule]) -> Vec<usize> {
    let mut order = Vec::with_capacity(rules.len());
    for stage in 0..=3u8 {
        for (index, rule) in rules.iter().enumerate() {
            if rule.stage == stage {
                order.push(index);
            }
        }
    }
    order
}

/// A limit overflow's answer under [`LimitPolicy::Redact`]: the replacement,
/// borrowed from the input exactly when it is the input, so a caller can
/// still rely on `Cow::Borrowed` meaning `is`.
fn overflow_cow<'a>(replacement: &str, text: &'a str) -> Cow<'a, str> {
    if replacement == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(replacement.to_owned())
    }
}

/// Keep the `Cow::Borrowed` identity invariant: a scan that reproduced its
/// input borrows it again instead of owning an equal copy.
fn borrowed_if_unchanged<'a>(out: Cow<'a, str>, text: &'a str) -> Cow<'a, str> {
    match out {
        Cow::Owned(out) if out == text => Cow::Borrowed(text),
        other => other,
    }
}

/// Append one slice of a stage output after proving the result stays inside
/// the round's growth ceiling.
///
/// The guard runs BEFORE the bytes are copied, so a runaway round refuses
/// without first allocating past the bound it is about to breach.
/// `saturating_add` keeps the check total: a sum this side of the address
/// space would saturate far above any representable ceiling and so fail closed
/// rather than wrap into an apparently small length.
fn push_stage_slice(
    out: &mut String,
    chunk: &str,
    ceiling: Option<&GrowthCeiling>,
    rule: &str,
    stage: u8,
) -> Result<()> {
    if let Some(ceiling) = ceiling {
        ceiling.check(out.len().saturating_add(chunk.len()), rule, stage)?;
    }
    out.push_str(chunk);
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Expanded template bytes produced by the render under test.
    static TEMPLATE_RENDERED_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Does `rule` preserve a frame around its capture when it owns an unexpanded
/// span? Derived once at compile time into `CompiledRule::targets_capture`.
fn rule_targets_capture(rule: &CompiledRule) -> bool {
    match &rule.replace {
        Replace::MaskCapture(_) => true,
        // KV's Drop deliberately removes the whole pair; a context Drop
        // still honours its independent value/full target.
        Replace::Drop => rule.replace_capture && matches!(rule.kind, RuleKind::Context { .. }),
        Replace::Literal(_) | Replace::Template(_) | Replace::Token(_) => rule.replace_capture,
    }
}

/// The byte slice a single candidate asks to redact on its own.
fn candidate_window(rule: &CompiledRule, candidate: &Candidate) -> (usize, usize) {
    match candidate.cap {
        Some(cap) if rule.targets_capture => cap,
        _ => (candidate.start, candidate.end),
    }
}

/// Is a candidate's non-empty redaction window contained in `cap`?
fn candidate_window_covered(
    rule: &CompiledRule,
    candidate: &Candidate,
    cap: (usize, usize),
) -> bool {
    let (start, end) = candidate_window(rule, candidate);
    start >= end || (start >= cap.0 && end <= cap.1)
}

/// The source window a rule replaces, shared by rendering and the exact
/// rendered-length calculation.
fn render_window(rule: &CompiledRule, span: &Resolved) -> (usize, usize) {
    let winner = span.winner;
    let expanded = span.start != winner.start || span.end != winner.end;
    // Frame-preserving rules replace only their capture. A fail-closed merge
    // beyond the winning candidate, or an uncovered loser outside the winner's
    // capture, makes the whole union the window instead.
    let targets_capture = !expanded && span.capture_covers_cluster && rule.targets_capture;
    match winner.cap {
        Some(cap) if targets_capture => cap,
        _ => (span.start, span.end),
    }
}

/// Whether two resolved stage outputs would splice the same bytes: same
/// geometry, rule, and actual redaction window for every span.
fn same_resolved_splices(rules: &[CompiledRule], a: &[Resolved], b: &[Resolved]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(left, right)| {
            left.start == right.start
                && left.end == right.end
                && left.winner.rule == right.winner.rule
                && render_window(&rules[left.winner.rule], left)
                    == render_window(&rules[right.winner.rule], right)
        })
}

/// Map candidate geometry into the shared pre-divergence coordinates. Starts
/// and ends are ordered independently, so overlapping candidates still cost
/// one linear boundary walk rather than a search per candidate.
fn candidate_keys_in_origin(candidates: &[Candidate], map: &OriginMap) -> Vec<ObligationKey> {
    fn boundaries(
        candidates: &[Candidate],
        map: &OriginMap,
        captures: bool,
    ) -> Vec<(usize, usize)> {
        let window = |candidate: &Candidate| {
            if captures {
                candidate.cap.unwrap_or((candidate.start, candidate.end))
            } else {
                (candidate.start, candidate.end)
            }
        };
        let starts: Vec<usize> = candidates.iter().map(|c| window(c).0).collect();
        let ends: Vec<usize> = candidates.iter().map(|c| window(c).1).collect();
        let mut mapped_starts = vec![0usize; candidates.len()];
        let mut mapped_ends = vec![0usize; candidates.len()];
        let mut start_cursor = 0usize;
        for index in order_by_key(&starts) {
            mapped_starts[index] = map.map_pos(&mut start_cursor, starts[index]);
        }
        let mut end_cursor = 0usize;
        for index in order_by_key(&ends) {
            mapped_ends[index] = map.map_end_pos(&mut end_cursor, ends[index]);
        }
        mapped_starts.into_iter().zip(mapped_ends).collect()
    }

    let spans = boundaries(candidates, map, false);
    let captures = boundaries(candidates, map, true);
    candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| {
            (
                spans[index].0,
                spans[index].1,
                candidate.cap.map(|_| captures[index]),
                candidate.rule,
            )
        })
        .collect()
}

/// Deduplicate exact candidate twins across detection lanes. A folded candidate
/// with a raw twin is an ordinary raw alternative; one without it is fold-only
/// and must not narrow a raw candidate's redaction window. Context and KV raw
/// twins use their value geometry because a fold-deleted leading scalar can
/// legitimately widen the match frame without changing the alternative value.
fn canonicalize_candidates(
    candidates: &mut Vec<Candidate>,
    rules: &[CompiledRule],
) -> HashMap<ObligationKey, usize> {
    let mut raw_context_values: HashMap<(usize, usize), usize> = HashMap::new();
    let mut raw_kv_values: HashMap<(usize, usize, usize), usize> = HashMap::new();
    for candidate in candidates.iter().filter(|c| c.lane != Lane::Folded) {
        let rule = &rules[candidate.rule];
        let Some((cap_start, cap_end)) = candidate.cap else {
            continue;
        };
        match &rule.kind {
            RuleKind::Context { .. } if rule.replace_capture => {
                raw_context_values
                    .entry((candidate.rule, cap_start))
                    .and_modify(|end| *end = (*end).min(cap_end))
                    .or_insert(cap_end);
            }
            RuleKind::Kv(_) if rule.targets_capture => {
                raw_kv_values
                    .entry((candidate.rule, cap_start, candidate.end))
                    .and_modify(|end| *end = (*end).min(cap_end))
                    .or_insert(cap_end);
            }
            _ => {}
        }
    }
    let mut indices: HashMap<ObligationKey, usize> = HashMap::with_capacity(candidates.len());
    let mut canonical: Vec<Candidate> = Vec::with_capacity(candidates.len());
    for mut candidate in candidates.drain(..) {
        if candidate.lane == Lane::Folded {
            let rule = &rules[candidate.rule];
            let has_raw_value_twin = match (&rule.kind, candidate.cap) {
                (RuleKind::Context { .. }, Some((cap_start, cap_end))) if rule.replace_capture => {
                    raw_context_values
                        .get(&(candidate.rule, cap_start))
                        .is_some_and(|raw_end| cap_end >= *raw_end)
                }
                (RuleKind::Kv(_), Some((cap_start, cap_end))) if rule.targets_capture => {
                    raw_kv_values
                        .get(&(candidate.rule, cap_start, candidate.end))
                        .is_some_and(|raw_end| cap_end >= *raw_end)
                }
                _ => false,
            };
            if has_raw_value_twin {
                candidate.lane = Lane::FoldedRawValue;
            }
        }
        let key = (
            candidate.start,
            candidate.end,
            candidate.cap,
            candidate.rule,
        );
        if let Some(&index) = indices.get(&key) {
            if candidate.lane == Lane::Raw {
                canonical[index].lane = Lane::Raw;
            } else if candidate.lane == Lane::FoldedRawValue
                && canonical[index].lane == Lane::Folded
            {
                canonical[index].lane = Lane::FoldedRawValue;
            }
            canonical[index].synthetic_obligation |= candidate.synthetic_obligation;
        } else {
            indices.insert(key, canonical.len());
            canonical.push(candidate);
        }
    }
    *candidates = canonical;
    indices
}

/// Project each resolved raw edit's actual redaction window into the folded
/// stage text and append a fail-closed obligation wherever any of that window
/// remains verbatim in the folded text. Exact duplicates are canonicalized and
/// overlap resolution merges covered obligations into the final folded edits.
/// Obligations carry `cap = None` unless the raw match frame and capture both
/// survive wholly verbatim and affinely, so an earlier folded edit that
/// consumed a later anchor cannot leave the remaining secret bytes behind.
#[expect(
    clippy::too_many_arguments,
    reason = "forwards borrowed raw-shadow maps and stage FoldedCache without allocating a wrapper"
)]
fn project_raw_obligations(
    rules: &[CompiledRule],
    resolved_r: &[Resolved],
    raw_candidates: &[Candidate],
    raw_map: &OriginMap,
    fold_map: &OriginMap,
    fold_text: &str,
    cache: &FoldedCache,
    surviving: &mut Vec<Candidate>,
) -> Result<()> {
    let mut raw_window_cursor = 0usize;
    let mut raw_span_cursor = 0usize;
    let mut fold_window_cursor = OrigToCurCursor::new(fold_map);
    let mut fold_span_cursor = OrigToCurCursor::new(fold_map);
    let mut existing: Option<HashMap<ObligationKey, usize>> = None;
    for span_r in resolved_r {
        let rule = &rules[span_r.winner.rule];
        let (window_start, window_end) = render_window(rule, span_r);
        if window_start >= window_end {
            continue;
        }
        let (orig_window_start, orig_window_end, _) =
            raw_map.map_span_with_verbatim(&mut raw_window_cursor, window_start, window_end);
        if orig_window_start >= orig_window_end
            || !fold_window_cursor.has_verbatim_in(orig_window_start, orig_window_end)
        {
            continue;
        }
        let (orig_start, orig_end, raw_all_verbatim) =
            raw_map.map_span_with_verbatim(&mut raw_span_cursor, span_r.start, span_r.end);
        let (fold_start, fold_end, fold_all_verbatim) =
            fold_span_cursor.project_span(orig_start, orig_end);
        if fold_start > fold_end
            || fold_end > fold_text.len()
            || !fold_text.is_char_boundary(fold_start)
            || !fold_text.is_char_boundary(fold_end)
        {
            return Err(RedactorError::new(format!(
                "folded provenance projection produced an invalid span {fold_start}..{fold_end}"
            )));
        }
        // Respect cross-lane allowlist exemptions established by the folded
        // stage before initializing the dedup table or injecting an obligation.
        if cache.is_exempt_span(span_r.winner.rule, fold_start, fold_end) {
            continue;
        }
        let expanded = span_r.start != span_r.winner.start || span_r.end != span_r.winner.end;
        let raw_targeted_capture = !expanded
            && span_r.capture_covers_cluster
            && rule.targets_capture
            && span_r.winner.cap.is_some();
        let cap = if raw_all_verbatim
            && fold_all_verbatim
            && raw_targeted_capture
            && orig_window_start < orig_window_end
        {
            Some((
                fold_start + (orig_window_start - orig_start),
                fold_start + (orig_window_end - orig_start),
            ))
        } else {
            None
        };
        if let Some((cap_start, cap_end)) = cap
            && (cap_start > cap_end
                || cap_end > fold_text.len()
                || !fold_text.is_char_boundary(cap_start)
                || !fold_text.is_char_boundary(cap_end))
        {
            return Err(RedactorError::new(format!(
                "folded provenance projection produced an invalid capture {cap_start}..{cap_end}"
            )));
        }
        let seen = existing.get_or_insert_with(|| {
            // A raw scan of the diverged folded text is not necessarily a
            // candidate the raw shadow saw: an earlier folded edit may have
            // created its boundary or anchor. Preserve same-value narrowing
            // only for exact original-geometry candidates present in the raw
            // shadow; every other candidate is fold-only for poisoning.
            let raw_keys: HashSet<ObligationKey> =
                candidate_keys_in_origin(raw_candidates, raw_map)
                    .into_iter()
                    .collect();
            let folded_keys = candidate_keys_in_origin(surviving, fold_map);
            for (candidate, key) in surviving.iter_mut().zip(folded_keys) {
                if candidate.lane == Lane::Raw && !raw_keys.contains(&key) {
                    candidate.lane = Lane::Folded;
                }
            }
            // An exact raw twin makes a folded candidate an ordinary raw
            // alternative, not a fold-only candidate that may narrow a raw
            // obligation. Canonicalize those duplicates before resolution.
            canonicalize_candidates(surviving, rules)
        });
        let key = (fold_start, fold_end, cap, span_r.winner.rule);
        if let Some(&index) = seen.get(&key) {
            // Deduplication must not strip the obligation's poisoning: this
            // exact candidate still has to resist a fold-only alternative.
            surviving[index].synthetic_obligation = true;
        } else {
            seen.insert(key, surviving.len());
            let mut candidate = Candidate::new(fold_start, fold_end, cap, span_r.winner.rule);
            candidate.synthetic_obligation = true;
            surviving.push(candidate);
        }
    }
    Ok(())
}

/// Exact rendered bytes for `span`, including any preserved frame but without
/// allocating the replacement. Template expansion was measured at compile
/// time, so this is arithmetic over the rule and the render window.
fn rendered_span_len(rules: &[CompiledRule], span: &Resolved) -> usize {
    let rule = &rules[span.winner.rule];
    let (window_start, window_end) = render_window(rule, span);
    (window_start - span.start)
        .saturating_add(rule.replacement_len)
        .saturating_add(span.end - window_end)
}

fn render_span(
    rules: &[CompiledRule],
    salt: &str,
    span: &Resolved,
    text: &str,
    out: &mut String,
) -> (usize, usize) {
    let rule = &rules[span.winner.rule];
    let (window_start, window_end) = render_window(rule, span);
    out.push_str(&text[span.start..window_start]);
    #[cfg(test)]
    let rendered_start = out.len();
    match &rule.replace {
        Replace::MaskCapture(mask) => out.push_str(mask),
        Replace::Literal(value) => out.push_str(value),
        Replace::Template(template) => {
            append_rendered_template(template, &rule.label, &rule.name, out)
        }
        Replace::Token(prefix) => {
            if let Some(prefix) = prefix.as_deref() {
                out.push_str(prefix);
            }
            out.push('~');
            pii_impl::write_token_digest(out, salt, &text[window_start..window_end]);
        }
        Replace::Drop => {}
    }
    #[cfg(test)]
    if matches!(&rule.replace, Replace::Template(_)) {
        TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.set(out.len() - rendered_start));
    }
    out.push_str(&text[window_end..span.end]);
    (window_start, window_end)
}

/// Exact bytes `append_rendered_template` appends, without rendering it.
/// Compilation validates the placeholders; the fallback cases mirror the
/// renderer's verbatim suffix handling so the two length calculations agree.
fn rendered_template_len(template: &str, label: &str, rule: &str) -> usize {
    let mut len = template.len();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            return len;
        };
        let replacement_len = match &after[..close] {
            "label" => label.len(),
            "rule" => rule.len(),
            _ => return len,
        };
        len = len
            .saturating_sub(close + 2)
            .saturating_add(replacement_len);
        rest = &after[close + 1..];
    }
    len
}

/// Append placeholders recognized in the template directly to `out`. Metadata
/// is copied verbatim: a label such as `{rule}` is data, not another
/// substitution pass.
fn append_rendered_template(template: &str, label: &str, rule: &str, out: &mut String) {
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            // Compilation rejects this shape; retaining it verbatim keeps
            // this renderer total even for a future direct caller.
            out.push_str(&rest[open..]);
            return;
        };
        match &after[..close] {
            "label" => out.push_str(label),
            "rule" => out.push_str(rule),
            // Compilation rejects unknown placeholders. Copy an unknown one
            // rather than silently deleting metadata if this helper changes.
            _ => {
                out.push_str(&rest[open..]);
                return;
            }
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
}

/// The radix width of [`order_by_key`]: eleven bits per pass, so a 64-bit
/// key is ordered in six stable counting passes.
const ORDER_RADIX_BITS: usize = 11;
const ORDER_RADIX: usize = 1 << ORDER_RADIX_BITS;

/// Up to this many keys a comparison sort beats setting up the radix buffers,
/// and its stability is exactly what the radix passes give.
const ORDER_SORT_MAX_KEYS: usize = 128;

#[cfg(test)]
thread_local! {
    /// Radix passes on this test thread; synchronous calls cannot interleave.
    static ORDER_RADIX_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The ascending order of `keys`, in linear time: a stable LSD radix sort
/// over eleven-bit digits, skipping the passes a bounded key range cannot
/// reach. Every key the engine orders is a position in a text whose length
/// bounds it, and a dense report has as many keys as bytes, so the comparison
/// sort this replaces would be the only superlinear step left in a scan.
fn order_by_key(keys: &[usize]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..keys.len()).collect();
    if keys.len() <= ORDER_SORT_MAX_KEYS {
        order.sort_by_key(|&index| keys[index]);
        return order;
    }
    let max_key = keys.iter().copied().max().expect("at least one key");
    let mut buffer = vec![0usize; keys.len()];
    let mut counts = [0usize; ORDER_RADIX];
    let mut shift = 0;
    while shift < usize::BITS as usize && max_key >> shift != 0 {
        #[cfg(test)]
        ORDER_RADIX_PASSES.with(|passes| passes.set(passes.get() + 1));
        counts.fill(0);
        for &index in &order {
            counts[(keys[index] >> shift) & (ORDER_RADIX - 1)] += 1;
        }
        let mut position = 0;
        for count in &mut counts {
            let next = position + *count;
            *count = position;
            position = next;
        }
        for &index in &order {
            let digit = (keys[index] >> shift) & (ORDER_RADIX - 1);
            buffer[counts[digit]] = index;
            counts[digit] += 1;
        }
        std::mem::swap(&mut order, &mut buffer);
        shift += ORDER_RADIX_BITS;
    }
    order
}

/// Are `a` and `b` mutually compatible same-value alternative recognizers?
///
/// Both clauses require a non-empty value capture and define disjoint
/// equivalence keys:
/// - `Context` with `redact_target="value"` (`replace_capture == true`) and a
///   non-empty value capture sharing `cap.start` (alternative value grammars
///   for the same field, including nested trigger phrases and folded
///   leading-invisible alignments);
/// - `Kv` with capture-targeting replacement (`preserve_key=true` or
///   `MaskCapture`, excluding `Drop` and `preserve_key=false`) sharing the same
///   non-empty value capture `cap` and closing boundary `end` (nested key
///   suffixes or folded leading-invisible alignments with identical unquoted
///   value and closing framing, zero tail-drop risk).
fn same_value_alternative(a: &Candidate, b: &Candidate, rules: &[CompiledRule]) -> bool {
    // Exact raw twins and raw same-value alternatives are canonicalized before
    // resolution. Only a candidate with no raw provenance may not narrow a raw
    // candidate, whether that candidate came from the stage scan or a shadow.
    if (a.lane == Lane::Folded && b.lane != Lane::Folded)
        || (b.lane == Lane::Folded && a.lane != Lane::Folded)
        || (a.synthetic_obligation && b.lane == Lane::Folded)
        || (b.synthetic_obligation && a.lane == Lane::Folded)
    {
        return false;
    }
    let rule_a = &rules[a.rule];
    let rule_b = &rules[b.rule];
    let compatible = match (&rule_a.kind, &rule_b.kind) {
        (RuleKind::Context { .. }, RuleKind::Context { .. })
            if rule_a.replace_capture && rule_b.replace_capture =>
        {
            matches!((a.cap, b.cap), (Some((sa, ea)), Some((sb, eb))) if sa < ea && sb < eb && sa == sb)
        }
        (RuleKind::Kv(_), RuleKind::Kv(_)) if rule_a.targets_capture && rule_b.targets_capture => {
            matches!(a.cap, Some((s, e)) if s < e) && a.cap == b.cap && a.end == b.end
        }
        _ => false,
    };
    if !compatible {
        return false;
    }
    let capture_covers = |winner: &Candidate, loser: &Candidate| match (winner.cap, loser.cap) {
        (Some((ws, we)), Some((ls, le))) => ws <= ls && we >= le,
        _ => false,
    };
    if a.synthetic_obligation || b.synthetic_obligation {
        let (synthetic, other) = if a.synthetic_obligation {
            (a, b)
        } else {
            (b, a)
        };
        // The shadow already resolved the raw alternatives. Its winner keeps
        // that authority; any candidate displacing it must cover the obligation.
        return beats(synthetic, other, rules) || capture_covers(other, synthetic);
    }
    let a_folded_value = a.lane == Lane::FoldedRawValue;
    let b_folded_value = b.lane == Lane::FoldedRawValue;
    if !a_folded_value && !b_folded_value {
        return true;
    }
    if rule_a.priority != rule_b.priority {
        // Priority outranks geometry, so folding cannot change this relative
        // ranking or the raw pipeline's chosen alternative.
        return true;
    }
    // Equal-priority alternatives use span geometry before rule order. A fold
    // can widen that geometry and elect a narrower capture than the raw scan;
    // permit the changed ranking only when it preserves the loser's coverage.
    let (winner, loser) = if beats(a, b, rules) { (a, b) } else { (b, a) };
    capture_covers(winner, loser)
}

/// For an unexpanded non-alternative cluster with a frame-preserving winner,
/// verify that every non-empty candidate redaction window in `cluster` is
/// covered by `winner.cap` (or is an exact same-span full-match priority
/// override against a non-empty capture).
fn cluster_capture_covers(
    candidates: &[Candidate],
    cluster: &[usize],
    rules: &[CompiledRule],
    winner: Candidate,
) -> bool {
    let winner_rule = &rules[winner.rule];
    let Some((cap_start, cap_end)) = winner.cap.filter(|_| winner_rule.targets_capture) else {
        return false;
    };
    if cluster.len() <= 1 || (cap_start == winner.start && cap_end == winner.end) {
        return true;
    }
    for &idx in cluster {
        let c = candidates[idx];
        let c_rule = &rules[c.rule];
        let covered = candidate_window_covered(c_rule, &c, (cap_start, cap_end))
            || (!c_rule.targets_capture
                && !c.synthetic_obligation
                && c.lane == winner.lane
                && c.start == winner.start
                && c.end == winner.end
                && cap_start < cap_end);
        if !covered {
            return false;
        }
    }
    true
}

/// Active overlap cluster tracked during `resolve`.
struct ActiveCluster {
    union_start: usize,
    union_end: usize,
    winner: Candidate,
    cluster_lo: usize,
    alternatives_only: bool,
}

fn emit_cluster(
    cluster: ActiveCluster,
    cluster_hi: usize,
    candidates: &[Candidate],
    order: &[usize],
    rules: &[CompiledRule],
) -> Resolved {
    if cluster.alternatives_only {
        debug_assert!(
            cluster_hi - cluster.cluster_lo <= 1 || cluster.winner.cap.is_some_and(|(s, e)| s < e),
            "multi-candidate same-value alternative cluster must have a non-empty winner capture",
        );
        return Resolved {
            start: cluster.winner.start,
            end: cluster.winner.end,
            winner: cluster.winner,
            capture_covers_cluster: true,
        };
    }
    let expanded =
        cluster.union_start != cluster.winner.start || cluster.union_end != cluster.winner.end;
    let capture_covers_cluster = !expanded
        && cluster_capture_covers(
            candidates,
            &order[cluster.cluster_lo..cluster_hi],
            rules,
            cluster.winner,
        );
    Resolved {
        start: cluster.union_start,
        end: cluster.union_end,
        winner: cluster.winner,
        capture_covers_cluster,
    }
}

/// The anchor families a log builtin's own lanes protect. Non-log, secret,
/// PII, and builtin rules without an anchor namespace return zero and take no
/// part in nested-anchor ownership.
fn log_builtin_anchor_families(rule: &CompiledRule) -> u8 {
    let RuleKind::Builtin(builtin) = &rule.kind else {
        return 0;
    };
    if !matches!(builtin, BuiltinRule::Log(_) | BuiltinRule::LogPreset(_)) {
        return 0;
    }
    let owned = builtin.owned_anchors();
    let mut families = 0u8;
    if owned.cookie {
        families |= ANCHOR_FAMILY_COOKIE;
    }
    if owned.oauth {
        families |= ANCHOR_FAMILY_OAUTH;
    }
    if owned.api_key {
        families |= ANCHOR_FAMILY_API_KEY;
    }
    if owned.auth_strict {
        families |= ANCHOR_FAMILY_AUTH_STRICT;
    }
    if owned.auth_legacy {
        families |= ANCHOR_FAMILY_AUTH_LEGACY;
    }
    families
}

/// The name offset of an anchor frame whose protected start may include the
/// separator immediately before the key name.
fn anchor_name_start(text: &str, frame_start: usize) -> usize {
    match text[frame_start..].chars().next() {
        Some(c) if c.is_ascii_alphanumeric() => frame_start,
        Some(c) => frame_start + c.len_utf8(),
        None => frame_start,
    }
}

/// Drop a builtin candidate whose anchor name and delimiter another surviving
/// log-builtin candidate masks. The earlier lane's replacement erases the
/// nested anchor before its scanner could fire in the canonical pass chain;
/// without this, a fail-closed nested span can extend past its own anchor to
/// swallow a safe query sibling in failure resolution's union.
///
/// Runs only when two log-builtin candidates overlap and only for candidates
/// whose span starts at an owner-valid anchor frame's value boundary. Every
/// candidate's own filters have already run, so an exempted or rejected owner
/// never suppresses a surviving nested credential.
fn suppress_nested_builtin_anchors(
    candidates: &[Candidate],
    rules: &[CompiledRule],
    text: &str,
    anchors: PreservedAnchors,
    folded: Option<&MutatedFold>,
) -> Option<Vec<bool>> {
    if candidates.len() < 2 || !anchors.any() {
        return None;
    }
    let families: Vec<u8> = candidates
        .iter()
        .map(|candidate| rules[candidate.rule].log_anchor_families)
        .collect();
    let candidate_starts: Vec<usize> = candidates.iter().map(|c| c.start).collect();
    let mut order = order_by_key(&candidate_starts);
    order.retain(|&index| families[index] != 0);
    if order.len() < 2 {
        return None;
    }
    let mut max_end = 0usize;
    let mut overlapping = false;
    for &index in &order {
        let candidate = candidates[index];
        if candidate.start < max_end {
            overlapping = true;
            break;
        }
        max_end = max_end.max(candidate.end);
    }
    if !overlapping {
        return None;
    }
    let mut frames = active_anchor_frames(text, anchors);
    if let Some(folded) = folded
        && let Some(origins) = folded.origins.as_deref()
    {
        let mut projected = active_anchor_frames(&folded.text, anchors);
        map_sorted_folded_anchor_value_frames(text, &folded.text, origins, &mut projected);
        if !projected.is_empty() {
            frames.extend_from_slice(&projected);
            frames.sort_unstable_by_key(|frame| (frame.end, frame.start, frame.families));
        }
    }
    if frames.is_empty() {
        return None;
    }
    let mut suppressed = vec![false; candidates.len()];
    let mut active_survivors: Vec<usize> = Vec::new();
    let mut any = false;
    for &index in &order {
        let candidate = candidates[index];
        active_survivors.retain(|&survivor| candidates[survivor].end > candidate.start);
        let frame_start = frames.partition_point(|frame| frame.end < candidate.start);
        let mut nested = false;
        for frame in &frames[frame_start..] {
            if frame.end != candidate.start {
                break;
            }
            if frame.families & families[index] == 0 {
                continue;
            }
            let anchor_start = anchor_name_start(text, frame.start);
            let suppressed_by = active_survivors.iter().any(|&survivor_index| {
                let survivor = candidates[survivor_index];
                survivor.start <= anchor_start
                    && (survivor.end >= candidate.end
                        || text.as_bytes().get(survivor.end) == Some(&b'&'))
                    && beats(&survivor, &candidate, rules)
            });
            if suppressed_by {
                suppressed[index] = true;
                any = true;
                nested = true;
                break;
            }
        }
        if !nested {
            active_survivors.push(index);
        }
    }
    any.then_some(suppressed)
}

/// Group overlapping candidates within one stage into resolved disjoint spans.
///
/// Cluster membership always uses the provisional match union `[min(start),
/// max(end))`. If every candidate in the cluster is a compatible same-value
/// alternative, the ranked winner's own match geometry is emitted; otherwise
/// the provisional match union is emitted with capture coverage verified before
/// any frame-preserving render.
fn resolve_raw(
    candidates: &[Candidate],
    rules: &[CompiledRule],
    text: &str,
    anchors: PreservedAnchors,
) -> Vec<Resolved> {
    resolve_raw_with_fold(candidates, rules, text, anchors, None)
}

fn resolve_raw_with_fold(
    candidates: &[Candidate],
    rules: &[CompiledRule],
    text: &str,
    anchors: PreservedAnchors,
    folded: Option<&MutatedFold>,
) -> Vec<Resolved> {
    let suppressed = suppress_nested_builtin_anchors(candidates, rules, text, anchors, folded);
    let filtered = suppressed.map(|suppressed| {
        candidates
            .iter()
            .enumerate()
            .filter(|(index, _)| !suppressed[*index])
            .map(|(_, candidate)| *candidate)
            .collect::<Vec<_>>()
    });
    let candidates = filtered.as_deref().unwrap_or(candidates);
    // Start order only: the cluster below merges every equal-start and
    // overlapping candidate, and `beats` breaks ties fail-closed down to
    // capture width (`order_by_key` is also a stable sort, so identical-rank
    // candidates stay deterministic).
    let starts: Vec<usize> = candidates.iter().map(|c| c.start).collect();
    let order = order_by_key(&starts);
    let mut out: Vec<Resolved> = Vec::new();
    let mut cluster: Option<ActiveCluster> = None;
    for (pos, &index) in order.iter().enumerate() {
        let candidate = candidates[index];
        match &mut cluster {
            Some(active) if candidate.start < active.union_end => {
                if active.alternatives_only {
                    active.alternatives_only =
                        same_value_alternative(&candidate, &active.winner, rules);
                }
                active.union_end = active.union_end.max(candidate.end);
                active.union_start = active.union_start.min(candidate.start);
                if beats(&candidate, &active.winner, rules) {
                    active.winner = candidate;
                }
            }
            _ => {
                if let Some(finished) = cluster.take() {
                    out.push(emit_cluster(finished, pos, candidates, &order, rules));
                }
                cluster = Some(ActiveCluster {
                    union_start: candidate.start,
                    union_end: candidate.end,
                    winner: candidate,
                    cluster_lo: pos,
                    alternatives_only: true,
                });
            }
        }
    }
    if let Some(finished) = cluster {
        out.push(emit_cluster(
            finished,
            order.len(),
            candidates,
            &order,
            rules,
        ));
    }
    out
}

/// Canonicalize mixed-lane candidates, then resolve them.
fn resolve(
    mut candidates: Vec<Candidate>,
    rules: &[CompiledRule],
    text: &str,
    anchors: PreservedAnchors,
    folded: Option<&MutatedFold>,
) -> Vec<Resolved> {
    let has_raw = candidates.iter().any(|c| c.lane != Lane::Folded);
    let has_folded_capture = candidates
        .iter()
        .any(|c| c.lane == Lane::Folded && rules[c.rule].targets_capture);
    // Shadow projection has already deduplicated and classified its candidates.
    let already_canonical = candidates.iter().any(|c| c.synthetic_obligation);
    if has_raw && has_folded_capture && !already_canonical {
        canonicalize_candidates(&mut candidates, rules);
    }
    resolve_raw_with_fold(&candidates, rules, text, anchors, folded)
}

/// The winning candidate's ranking: priority desc, original span length
/// desc, original start asc, rule index asc, capture length desc.
/// Capture length breaks exact `(span, rule)` ties between the folded and
/// raw lanes fail-closed: whichever lane's capture covers more original
/// bytes wins (whether the folded lane absorbed a fold-dropped separator or
/// the raw lane kept a scalar that NFKC folded into a separator).
fn beats(candidate: &Candidate, current: &Candidate, rules: &[CompiledRule]) -> bool {
    let cap_len = |c: &Candidate| {
        c.cap
            .map_or(c.end - c.start, |(start, end)| end.saturating_sub(start))
    };
    let a = &rules[candidate.rule];
    let b = &rules[current.rule];
    let rank_a = (
        a.priority,
        candidate.end - candidate.start,
        std::cmp::Reverse(candidate.start),
        std::cmp::Reverse(candidate.rule),
        cap_len(candidate),
    );
    let rank_b = (
        b.priority,
        current.end - current.start,
        std::cmp::Reverse(current.start),
        std::cmp::Reverse(current.rule),
        cap_len(current),
    );
    rank_a > rank_b
}

/// What the enumeration does with one candidate, as the caller's verdict.
///
/// `Keep` and `Drop` are ordinary filters; `Skip` exempts a whole segment
/// region without emitting it; `Stop` is `contains`'s early exit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    /// Emit it. Contained matches are suppressed by the caller; a partial
    /// overlap must still reach fail-closed resolution.
    Keep,
    /// Drop it but keep walking: a rejected validator verdict is not a
    /// licence to spend the span.
    Drop,
    /// Do not emit it, but spend the span of a segment/kv match: the operator
    /// declared this region exempt, including anything nested inside it. For
    /// `prefix`/`context`/`builtin`/`literals` a `Skip` is non-consuming, so
    /// only that candidate is dropped and a nested one stays enumerable.
    Skip,
    /// Emit it and end the walk; nothing later can change the answer.
    Stop,
}

/// What a lane walk needs from its candidates.
///
/// Every collect-style caller wants the full survivor list in source order.
/// The fire predicate (`contains*`) answers at its first surviving candidate
/// and its closure returns [`Verdict::Stop`], so a rule whose enumeration has
/// to order candidates may skip that ordering for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CandidateWalk {
    /// Every surviving candidate, in the rule's enumeration order.
    All,
    /// The first surviving candidate is the whole answer.
    FirstSurvivor,
}

/// One rule's candidate enumeration for `text`.
///
/// `keep` is the caller's verdict on a candidate: the enumeration emits
/// only what the caller keeps. For `segment` and `kv`, only an EXEMPT match
/// consumes its span: any other match can have a partial overlap that extends
/// beyond it, and spending the span here would hide the tail the fail-closed
/// union exists to redact (`docs/api.md`, the rule mapping). Every caller
/// passes the same predicate its own post-pass would apply; the folded lane
/// reads its candidates in folded coordinates, and the predicate validates
/// the folded capture while it allowlists the candidate projected back onto
/// the original stage text. `builtin_spans` carries builtin spans whose
/// internal exemptions already used that projection; every other kind passes
/// an empty `BuiltinSpans`.
fn rule_candidates<F: FnMut(&Candidate) -> Verdict>(
    rule: &CompiledRule,
    index: usize,
    walk: CandidateWalk,
    text: &str,
    keep: &mut F,
    builtin_spans: &BuiltinSpans,
) {
    match &rule.kind {
        RuleKind::Builtin(_) => {
            // Provenance lists are deduplicated subsets of `spans` in the same
            // merge order, so membership needs no per-candidate binary search.
            // A wider independent lane can contain a strict span; carry that
            // ownership on the wider candidate because per-rule containment
            // will suppress the nested strict candidate before cross-rule
            // strict subsumption runs.
            let mut strict_index = 0usize;
            let mut companion_index = 0usize;
            let mut api_key_owner_index = 0usize;
            let mut api_key_fallback_index = 0usize;
            let mut anchor_index = 0usize;
            let mut quoted_index = 0usize;
            for &span in &builtin_spans.spans {
                let (start, end) = span;
                let strict_span = builtin_spans.strict_auth.get(strict_index);
                let strict_auth = strict_span.is_some_and(|&(strict_start, strict_end)| {
                    start <= strict_start && strict_end <= end
                });
                let strict_exact = strict_span == Some(&span);
                // A wider fallback can contain a strict span which is also
                // emitted next. Advance only past the strict span itself so
                // the nested candidate retains its ownership for suppression.
                strict_index += usize::from(strict_exact);
                let companion_span =
                    builtin_spans.auth_companion.get(companion_index) == Some(&span);
                companion_index += usize::from(companion_span);
                // An exact strict/fallback duplicate is the strict survivor,
                // not a companion that may suppress itself. Only a wider
                // fallback remains companion-eligible.
                let auth_companion = companion_span && !strict_exact;
                let api_key_owner =
                    builtin_spans.api_key_owner.get(api_key_owner_index) == Some(&span);
                api_key_owner_index += usize::from(api_key_owner);
                let api_key_query_fallback = builtin_spans
                    .api_key_query_fallback
                    .get(api_key_fallback_index)
                    == Some(&span);
                api_key_fallback_index += usize::from(api_key_query_fallback);
                let anchor_aware_span = !builtin_spans.anchor_aware_all
                    && builtin_spans.anchor_aware.get(anchor_index) == Some(&span);
                let anchor_aware = builtin_spans.anchor_aware_all || anchor_aware_span;
                anchor_index += usize::from(anchor_aware_span);
                let quoted_container =
                    builtin_spans.quoted_containers.get(quoted_index) == Some(&span);
                quoted_index += usize::from(quoted_container);
                let mut candidate = Candidate::new(start, end, None, index);
                candidate.strict_auth = strict_auth;
                candidate.auth_companion = auth_companion;
                candidate.api_key_owner = api_key_owner;
                candidate.api_key_query_fallback = api_key_query_fallback;
                candidate.anchor_aware = anchor_aware;
                candidate.quoted_container = quoted_container;
                if matches!(keep(&candidate), Verdict::Stop) {
                    break;
                }
            }
        }
        RuleKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            left,
            right,
            escape_carveouts,
        } => {
            let bytes = text.as_bytes();
            let mut memo = RunMemo::new(std::slice::from_ref(tail_charset), text);
            for hit in prefixes.find_overlapping_iter(text) {
                let start = hit.start();
                let tail_start = hit.end();
                // A failed left boundary rejects the candidate UNLESS the
                // glue before it is a complete escape sequence (`%2F`,
                // `\u0022`, a CSI span): then the marker starts fresh
                // behind formatting rather than inside a longer token.
                let escape_glue = *escape_carveouts
                    && start > 0
                    && (pii_impl::escape_ends_before(bytes, start)
                        || pii_impl::ansi_csi_ends_before(bytes, start));
                if !left.holds_before(text, start) && !escape_glue {
                    continue;
                }
                // The tail is one charset run from `tail_start`; the memo
                // resolves its end in O(1) after the run's first walk, so a
                // flood of repeated prefixes sharing one long tail stays
                // linear.
                let available = memo.end(tail_charset, tail_start) - tail_start;
                let count = match max_tail {
                    Some(limit) => available.min(*limit),
                    None => available,
                };
                if count < *min_tail {
                    continue;
                }
                let mut end = tail_start + count;
                if !*maximal {
                    end = tail_start + *min_tail;
                }
                if !text.is_char_boundary(end) {
                    if !*maximal {
                        continue;
                    }
                    end = floor_char_boundary(text, end);
                    if end - tail_start < *min_tail {
                        continue;
                    }
                }
                if !right.holds_after(text, end) {
                    continue;
                }
                let candidate = Candidate::new(start, end, Some((tail_start, end)), index);
                if matches!(keep(&candidate), Verdict::Stop) {
                    break;
                }
            }
        }
        RuleKind::Segment {
            segments,
            run_slots,
            left,
            right,
        } => {
            let bytes = text.as_bytes();
            let mut memo = RunMemo::new(run_slots, text);
            let mut pos = 0usize;
            while pos < text.len() {
                if left.holds_before(text, pos)
                    && let Some((end, cap)) = match_segments(segments, bytes, pos, &mut memo)
                    && end > pos
                    && right.holds_after(text, end)
                {
                    let candidate = Candidate::new(pos, end, cap, index);
                    // A contained survivor is redundant and the caller
                    // suppresses it, but a later match can extend beyond this
                    // one (`aba` in `ababa`). Resume one scalar in so that
                    // partial overlap reaches the fail-closed union instead
                    // of leaving its tail behind. An exempt region alone
                    // spends its span. One attempt per position plus the run
                    // memo keep that linear.
                    match keep(&candidate) {
                        Verdict::Keep | Verdict::Drop => {}
                        Verdict::Skip => {
                            pos = end;
                            continue;
                        }
                        Verdict::Stop => break,
                    }
                }
                pos += next_char(text, pos).map_or(1, char::len_utf8);
            }
        }
        RuleKind::Context {
            phrases,
            sep_chars,
            max_sep_bytes,
            value_segments,
            run_slots,
            left,
            right,
        } => {
            let bytes = text.as_bytes();
            let mut memo = RunMemo::new(run_slots, text);
            for hit in phrases.find_overlapping_iter(text) {
                let phrase_start = hit.start();
                let phrase_end = hit.end();
                if !left.holds_before(text, phrase_start) {
                    continue;
                }
                // The horizontal separator: at most `max_sep_bytes`, never
                // crossing a line (compile refuses `\n`/`\r` in the set).
                let mut value_start = phrase_end;
                let mut sep_bytes = 0usize;
                while sep_bytes < *max_sep_bytes {
                    match next_char(text, value_start) {
                        Some(c)
                            if sep_chars.contains(&c)
                                && sep_bytes + c.len_utf8() <= *max_sep_bytes =>
                        {
                            sep_bytes += c.len_utf8();
                            value_start += c.len_utf8();
                        }
                        _ => break,
                    }
                }
                // The separator is what makes a trigger a context: zero
                // separator bytes is `mrnabc`, an identifier, not a field.
                if sep_bytes == 0 {
                    continue;
                }
                let Some((value_end, _)) =
                    match_segments(value_segments, bytes, value_start, &mut memo)
                else {
                    continue;
                };
                if !right.holds_after(text, value_end) {
                    continue;
                }
                // The match is always the full phrase..value frame (so a
                // report names what the rule matched and `mask_capture`
                // can preserve the frame); `redact_target` decides whether
                // a literal/template/token replacement replaces only the
                // value (`replace_capture`) or the whole frame.
                let candidate = Candidate::new(
                    phrase_start,
                    value_end,
                    Some((value_start, value_end)),
                    index,
                );
                if matches!(keep(&candidate), Verdict::Stop) {
                    break;
                }
            }
        }
        RuleKind::Kv(scan) => {
            kv_candidates(index, text, scan, keep);
        }
        RuleKind::Literals(scan) => {
            literal_candidates(
                scan,
                text,
                index,
                walk == CandidateWalk::FirstSurvivor,
                keep,
            );
        }
        RuleKind::Url(scan) => {
            // A URL token is whole and never overlaps the next one, so the
            // walk needs no ordering and the first survivor stops it.
            scan.find_spans(text, |span| {
                let candidate = Candidate::new(span.start, span.end, None, index);
                match keep(&candidate) {
                    Verdict::Stop => std::ops::ControlFlow::Break(()),
                    _ => std::ops::ControlFlow::Continue(()),
                }
            });
        }
    }
}

/// One `literals` rule's candidate spans.
///
/// Aho-Corasick reports matches in ascending END order. For nested literals
/// that can present a shorter spelling before the longer one that contains it
/// (`foo` before `foo_bar` in `foo_bar`), so an unresolved span report would
/// list the nested spelling beside the longer literal and overlap resolution
/// would see a redundant candidate. This walk groups matches by START and
/// presents each start longest first, which makes the caller's containment
/// suppression deterministic: the longest literal at a start wins, and only a
/// match that extends past it survives. A match the allowlist or validator
/// rejects does not spend its span, so a shorter literal nested inside a
/// rejected longer one is still enumerated.
///
/// Grouping costs a bounded buffer. A match starting at `s` ends no later than
/// `s + max_literal_bytes`, and the spec budget bounds that at
/// [`MAX_SPEC_BYTES`], so a start has reported every match it has once a hit
/// ends past `s + max_literal_bytes`. Starts are drained at that horizon and
/// the rest at end of input, so only the active window is buffered whatever
/// the literal set's shape.
///
/// `first_survivor` is the fire predicate's walk: order is irrelevant to it,
/// so it scans the automaton directly and stops at the first candidate the
/// caller keeps, with no buffer at all.
fn literal_candidates<F: FnMut(&Candidate) -> Verdict>(
    scan: &LiteralScan,
    text: &str,
    index: usize,
    first_survivor: bool,
    keep: &mut F,
) {
    literal_candidates_with_pending_hook(scan, text, index, first_survivor, keep, |_| {});
}

fn literal_candidates_with_pending_hook<F: FnMut(&Candidate) -> Verdict>(
    scan: &LiteralScan,
    text: &str,
    index: usize,
    first_survivor: bool,
    keep: &mut F,
    mut on_pending: impl FnMut(usize),
) {
    let bounded = |hit: &aho_corasick::Match| {
        scan.left.holds_before(text, hit.start()) && scan.right.holds_after(text, hit.end())
    };
    if first_survivor {
        for hit in scan.automaton.find_overlapping_iter(text) {
            if !bounded(&hit) {
                continue;
            }
            let candidate = Candidate::new(hit.start(), hit.end(), None, index);
            if matches!(keep(&candidate), Verdict::Stop) {
                return;
            }
        }
        return;
    }
    let mut pending: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for hit in scan.automaton.find_overlapping_iter(text) {
        if !bounded(&hit) {
            continue;
        }
        pending.entry(hit.start()).or_default().push(hit.end());
        on_pending(pending.len());
        while let Some((&start, _)) = pending.first_key_value() {
            // Every match starting at `start` has ended by
            // `start + max_literal_bytes`; once this hit ends past that, the
            // start is complete.
            if start.saturating_add(scan.max_literal_bytes) >= hit.end() {
                break;
            }
            let ends = pending.remove(&start).expect("the first key is present");
            if drain_literal_start(ends, start, index, keep) {
                return;
            }
        }
    }
    for (start, ends) in pending {
        if drain_literal_start(ends, start, index, keep) {
            return;
        }
    }
}

/// Present one start's literal ends longest first, and report whether the
/// caller asked the walk to stop. A literal match is one literal, never a
/// region, so its exemptions and rejections spend nothing (`Skip` is
/// non-consuming, matching `builtin`/`prefix`/`context`).
fn drain_literal_start<F: FnMut(&Candidate) -> Verdict>(
    mut ends: Vec<usize>,
    start: usize,
    index: usize,
    keep: &mut F,
) -> bool {
    ends.sort_unstable_by(|a, b| b.cmp(a));
    ends.dedup();
    for end in ends {
        let candidate = Candidate::new(start, end, None, index);
        if matches!(keep(&candidate), Verdict::Stop) {
            return true;
        }
    }
    false
}

fn kv_candidates(
    index: usize,
    text: &str,
    scan: &KvScan,
    keep: &mut impl FnMut(&Candidate) -> Verdict,
) {
    let KvScan {
        matcher,
        key_match,
        separators,
        folded_separators,
        anchors,
        allow_spaces,
        quote_modes,
    } = scan;
    let (allow_spaces, folded_separators) = (*allow_spaces, *folded_separators);
    let bytes = text.as_bytes();
    // One reusable buffer for the whole delimiter loop: resolving a key costs
    // no per-delimiter allocation.
    let mut scratch = KeyScanScratch::new();
    let mut consumed = 0usize;
    // A rejected candidate does not spend its value, so the delimiters
    // inside it are enumerated too and each asks for the end of the run it
    // starts in. Nested `unquoted` candidates share one run end (the class
    // excludes whitespace and separators but neither `=` nor `:`). Each quote
    // grammar's walks are disjoint, and the closed mode set bounds re-reads
    // across grammars. The memo keeps a delimiter-dense rejection linear: a
    // walk is only performed at a start at or past the memoized run's end, so
    // the unquoted walks are disjoint too.
    let mut unquoted = UnquotedRuns::default();
    for delim in memchr2_iter(b'=', b':', bytes) {
        if delim < consumed {
            continue;
        }
        let mut key_end = delim;
        if allow_spaces {
            while key_end > consumed && matches!(bytes[key_end - 1], b' ' | b'\t') {
                key_end -= 1;
            }
        }
        // A quoted key's closing quote is framing, not part of the key.
        // `Anchor::Json` checks it at `key_end`, after this adjustment.
        if key_end > consumed && matches!(bytes[key_end - 1], b'"' | b'\'') {
            key_end -= 1;
            if key_end > consumed && bytes[key_end - 1] == b'\\' {
                key_end -= 1;
            }
        }
        // Compile rejects empty keys, so when `key_end` sits exactly at
        // `consumed` no key fits between them and nothing can match; this
        // also keeps `key_end - 1` in bounds when both are zero.
        if key_end == consumed {
            continue;
        }
        let (key_start, token_start) = match key_match {
            KeyMatch::Substring => {
                let Some((key_start, token_start)) =
                    matcher.substring_key(text, key_end, consumed, &mut scratch)
                else {
                    continue;
                };
                (key_start, token_start)
            }
            KeyMatch::Exact | KeyMatch::Segment => {
                // The suffix geometry `kv` has always had: the longest
                // registered key ending at the delimiter whose left boundary
                // holds, falling through to a shorter suffix when the longer
                // one starts inside a word. The engine resolves the keys in
                // canonical space (folding, camelCase, separator equivalence)
                // and this loop keeps the boundary rule.
                let segment = *key_match == KeyMatch::Segment;
                let key_start = matcher.suffix_key(
                    text,
                    key_end,
                    consumed,
                    &mut scratch,
                    &mut |hit: KvSuffixHit| {
                        let mut boundary = hit.start == 0 || hit.camel_boundary;
                        if !boundary {
                            let previous = bytes[hit.start - 1];
                            boundary = !is_key_continue(previous);
                            if !boundary && segment {
                                boundary = if folded_separators {
                                    matcher.is_separator(previous)
                                } else {
                                    separators.as_bytes().contains(&previous)
                                };
                            }
                        }
                        boundary
                    },
                );
                let Some(key_start) = key_start else {
                    continue;
                };
                // Anchors judge the start of the enclosing key token, not the
                // matched suffix: `?api_key=1` under `Anchor::Query` is
                // anchored at the `?` before `api`, not at the `_` before `key`.
                let token_start = if anchors.is_empty() || !segment {
                    key_start
                } else {
                    segment_token_start(bytes, key_start, consumed, separators)
                };
                (key_start, token_start)
            }
        };
        // Anchors judge the start of the enclosing key token (`token_start`);
        // replacement geometry still starts at `key_start`.
        if !anchors.is_empty()
            && !anchors
                .iter()
                .any(|anchor| anchor.holds(bytes, token_start, key_end))
        {
            continue;
        }
        let mut value_start = delim + 1;
        if allow_spaces {
            while value_start < bytes.len() && matches!(bytes[value_start], b' ' | b'\t') {
                value_start += 1;
            }
        }
        // Overlapping quote grammars must not make caller order a secrecy
        // decision: ordinary `single` closes on the first half of a libpq
        // doubled quote, while `libpq_single` consumes the whole value. The
        // longest full value wins, and its inner span is the one the
        // replacement and filters target.
        let Some(value) = quote_modes
            .iter()
            .filter_map(|mode| match mode {
                QuoteMode::Unquoted => unquoted.span(bytes, value_start),
                mode => mode.value_span(bytes, value_start),
            })
            .max_by_key(|span| span.end)
        else {
            continue;
        };
        // An empty quoted value is not a credential: mask nothing rather
        // than rewriting `""` to `"***"`.
        if value.inner.0 == value.inner.1 {
            continue;
        }
        let candidate = Candidate::new(key_start, value.end, Some(value.inner), index);
        // An allowlisted pair is the operator declaring the region safe and
        // spends its value. Every other verdict leaves later delimiters
        // visible: a nested pair inside this value is its own candidate (an
        // unquoted value even ends at its opening quote), so consuming a
        // survivor would hide that tail. The caller suppresses contained
        // survivors; resolution unions the partial overlaps.
        match keep(&candidate) {
            Verdict::Keep | Verdict::Drop => {}
            Verdict::Skip => consumed = value.end,
            Verdict::Stop => return,
        }
    }
}

/// The start of the key token enclosing a `Segment`-matched key suffix, which
/// is what an anchor judges (`Candidate.start` stays at the suffix).
///
/// Both `is_key_continue` and `separators` are ASCII, so stepping back from
/// the valid UTF-8 boundary `key_start` keeps a valid boundary. Neither
/// crosses `=`/`:`, so walks across delimiters stay disjoint and bounded at
/// `consumed` (out of any allowlisted value).
fn segment_token_start(bytes: &[u8], key_start: usize, consumed: usize, separators: &str) -> usize {
    let mut start = key_start;
    while start > consumed {
        let b = bytes[start - 1];
        let part_of_token =
            is_key_continue(b) || (!matches!(b, b'=' | b':') && separators.as_bytes().contains(&b));
        if !part_of_token {
            break;
        }
        start -= 1;
    }
    start
}

// --- compilation -----------------------------------------------------------

/// Compile one rule, returning it and its spec-byte weight.
fn compile_rule(spec: RuleSpec, index: usize) -> Result<(CompiledRule, usize)> {
    let RuleSpec {
        name,
        label,
        priority,
        stage,
        validator,
        allow_prefixes,
        allow_exact,
        allow_case_insensitive,
        replace,
        kind,
    } = spec;
    let context = |field: &str| format!("rule {index} ({name}): {field}");
    if name.is_empty() {
        return Err(RedactorError::new(context("name must be non-empty")));
    }
    if stage > 3 {
        return Err(RedactorError::new(context("stage must be in 0..=3")));
    }
    let label = label.unwrap_or_else(|| name.clone());
    let mut spec_bytes = name.len().saturating_add(label.len());
    spec_bytes =
        spec_bytes.saturating_add(check_allowlist(&allow_prefixes, "allow_prefixes", &name)?);
    spec_bytes = spec_bytes.saturating_add(check_allowlist(&allow_exact, "allow_exact", &name)?);
    let replace = replace.unwrap_or(Replace::Literal("***".to_owned()));
    replace
        .validate()
        .map_err(|err| RedactorError::new(context(err.message())))?;
    let replacement_len = match &replace {
        Replace::Literal(value) => value.len(),
        Replace::Template(template) => rendered_template_len(template, &label, &name),
        Replace::Token(prefix) => prefix.as_deref().unwrap_or("").len() + 13,
        Replace::Drop => 0,
        Replace::MaskCapture(mask) => mask.len(),
    };
    spec_bytes = spec_bytes.saturating_add(replace.spec_bytes());

    let (kind, has_capture, replace_capture) = compile_kind(kind, &name, &mut spec_bytes)?;
    if matches!(replace, Replace::MaskCapture(_)) && !has_capture {
        return Err(RedactorError::new(context(
            "mask_capture requires a rule that defines a capture (prefix/context/kv, or a segment marked capture)",
        )));
    }
    if validator.is_some() && matches!(kind, RuleKind::Builtin(_)) {
        return Err(RedactorError::new(context(
            "validator is not allowed on a builtin rule",
        )));
    }
    // A URL is redacted as a whole token, and every generic validator asks a
    // question about a narrower capture than that, so `validator="ipv4"` on a
    // URL rule would validate nothing a caller means.
    if validator.is_some() && matches!(kind, RuleKind::Url(_)) {
        return Err(RedactorError::new(context(
            "validator is not allowed on a url rule",
        )));
    }
    if let Some(validator) = validator
        && let Some(refusal) = validator.capture_needs_a_bound(&kind)
    {
        return Err(RedactorError::new(context(refusal)));
    }
    let mut rule = CompiledRule {
        name,
        label,
        // Assigned by `number_labels` once every rule has compiled.
        label_id: 0,
        priority,
        stage,
        validator,
        allowlist: AllowList::new(&allow_exact, &allow_prefixes, allow_case_insensitive),
        replace,
        replacement_len,
        replace_capture,
        targets_capture: false,
        legacy_free_anchor_frames: false,
        log_anchor_families: 0,
        kind,
    };
    rule.targets_capture = rule_targets_capture(&rule);
    rule.legacy_free_anchor_frames = matches!(&rule.kind,
        RuleKind::Builtin(builtin) if builtin.uses_legacy_free_anchor_frames());
    rule.log_anchor_families = log_builtin_anchor_families(&rule);
    Ok((rule, spec_bytes))
}

fn check_allowlist(entries: &[String], field: &str, name: &str) -> Result<usize> {
    if entries.len() > MAX_ALLOWLIST {
        return Err(RedactorError::new(format!(
            "rule {name}: {field} has {} entries (maximum {MAX_ALLOWLIST})",
            entries.len()
        )));
    }
    let mut bytes = 0usize;
    for entry in entries {
        if entry.is_empty() {
            return Err(RedactorError::new(format!(
                "rule {name}: {field} entries must be non-empty"
            )));
        }
        bytes = bytes.saturating_add(entry.len());
    }
    Ok(bytes)
}

fn compile_kind(
    kind: RuleSpecKind,
    name: &str,
    spec_bytes: &mut usize,
) -> Result<(RuleKind, bool, bool)> {
    let context = |field: &str| format!("rule {name}: {field}");
    match kind {
        RuleSpecKind::Builtin { builtin } => Ok((RuleKind::Builtin(builtin), false, false)),
        RuleSpecKind::Prefix {
            prefixes,
            min_tail,
            max_tail,
            maximal,
            tail_charset,
            case_insensitive,
            left,
            right,
            escape_carveouts,
        } => {
            if prefixes.is_empty() {
                return Err(RedactorError::new(context("prefixes must be non-empty")));
            }
            for prefix in &prefixes {
                if prefix.is_empty() {
                    return Err(RedactorError::new(context(
                        "prefix entries must be non-empty",
                    )));
                }
                *spec_bytes = spec_bytes.saturating_add(prefix.len());
            }
            if min_tail == 0 {
                return Err(RedactorError::new(context("min_tail must be >= 1")));
            }
            if max_tail.is_some_and(|max| max < min_tail) {
                return Err(RedactorError::new(context("max_tail must be >= min_tail")));
            }
            *spec_bytes = (*spec_bytes).saturating_add(tail_charset.spec_bytes());
            let tail_charset = CompiledCharset::compile(&tail_charset, &context("tail_charset"))?;
            let (left, left_bytes) = CompiledBoundary::compile(left, &context("left"))?;
            let (right, right_bytes) = CompiledBoundary::compile(right, &context("right"))?;
            *spec_bytes = (*spec_bytes)
                .saturating_add(left_bytes)
                .saturating_add(right_bytes);
            let automaton = build_automaton(&prefixes, case_insensitive)
                .map_err(|err| RedactorError::new(context(&err)))?;
            Ok((
                RuleKind::Prefix {
                    prefixes: automaton,
                    min_tail,
                    max_tail,
                    maximal,
                    tail_charset,
                    left,
                    right,
                    escape_carveouts,
                },
                true,
                false,
            ))
        }
        RuleSpecKind::Segment {
            segments,
            case_insensitive,
            left,
            right,
        } => {
            let segments =
                compile_segments(segments, name, "segments", case_insensitive, spec_bytes)?;
            let (left, left_bytes) = CompiledBoundary::compile(left, &context("left"))?;
            let (right, right_bytes) = CompiledBoundary::compile(right, &context("right"))?;
            *spec_bytes = (*spec_bytes)
                .saturating_add(left_bytes)
                .saturating_add(right_bytes);
            let captures = segments.iter().filter(|segment| segment.capture()).count();
            if captures > 1 {
                return Err(RedactorError::new(context(
                    "at most one segment may set capture",
                )));
            }
            let run_slots = run_charsets(&segments);
            Ok((
                RuleKind::Segment {
                    segments,
                    run_slots,
                    left,
                    right,
                },
                captures == 1,
                false,
            ))
        }
        RuleSpecKind::Context {
            phrases,
            value_segments,
            sep_chars,
            max_sep_bytes,
            case_insensitive,
            left,
            right,
            target,
        } => {
            if phrases.is_empty() {
                return Err(RedactorError::new(context("phrases must be non-empty")));
            }
            for phrase in &phrases {
                if phrase.is_empty() {
                    return Err(RedactorError::new(context(
                        "phrase entries must be non-empty",
                    )));
                }
                *spec_bytes = spec_bytes.saturating_add(phrase.len());
            }
            if max_sep_bytes == 0 || max_sep_bytes > MAX_SEP_BYTES {
                return Err(RedactorError::new(format!(
                    "rule {name}: max_sep_bytes must be in 1..={MAX_SEP_BYTES}"
                )));
            }
            if sep_chars.len() > MAX_SEP_BYTES {
                return Err(RedactorError::new(format!(
                    "rule {name}: sep_chars is longer than {MAX_SEP_BYTES} bytes"
                )));
            }
            let sep: Vec<char> = sep_chars.chars().collect();
            if sep.iter().any(|&c| c == '\n' || c == '\r') {
                return Err(RedactorError::new(context(
                    "sep_chars must not contain a newline or carriage return",
                )));
            }
            *spec_bytes = (*spec_bytes).saturating_add(sep_chars.len());
            let (left, left_bytes) = CompiledBoundary::compile(left, &context("left"))?;
            let (right, right_bytes) = CompiledBoundary::compile(right, &context("right"))?;
            *spec_bytes = (*spec_bytes)
                .saturating_add(left_bytes)
                .saturating_add(right_bytes);
            let value_segments = compile_segments(
                value_segments,
                name,
                "value_segments",
                case_insensitive,
                spec_bytes,
            )?;
            if value_segments
                .iter()
                .filter(|segment| segment.capture())
                .count()
                > 1
            {
                return Err(RedactorError::new(context(
                    "at most one segment may set capture",
                )));
            }
            let automaton = build_automaton(&phrases, case_insensitive)
                .map_err(|err| RedactorError::new(context(&err)))?;
            let replace_capture = target == RedactTarget::Value;
            let run_slots = run_charsets(&value_segments);
            Ok((
                RuleKind::Context {
                    phrases: automaton,
                    sep_chars: sep,
                    max_sep_bytes,
                    value_segments,
                    run_slots,
                    left,
                    right,
                },
                true,
                replace_capture,
            ))
        }
        RuleSpecKind::Kv {
            keys,
            key_match,
            separators,
            anchors,
            allow_spaces,
            quote_modes,
            case_insensitive,
            split_camel_case,
            separator_equivalence,
            case_fold,
            preserve_key,
        } => {
            if keys.is_empty() {
                return Err(RedactorError::new(context("keys must be non-empty")));
            }
            for key in &keys {
                if key.is_empty() {
                    return Err(RedactorError::new(context("key entries must be non-empty")));
                }
                *spec_bytes = spec_bytes.saturating_add(key.len());
            }
            if quote_modes.is_empty() {
                return Err(RedactorError::new(context("quote_modes must be non-empty")));
            }
            if separators.len() > MAX_SEP_BYTES {
                return Err(RedactorError::new(context(&format!(
                    "separators is longer than {MAX_SEP_BYTES} bytes"
                ))));
            }
            *spec_bytes = spec_bytes.saturating_add(separators.len());
            // The key lookup is the shared engine's, so every option it
            // shares with `CompiledKeyMatcher` is validated once there; the
            // rule context is added back here.
            let folded_separators = separator_equivalence || case_fold == KeyCaseFold::Unicode;
            let matcher = CompiledKeyMatcher::compile_for_kv(
                keys,
                KeyMatcherOptions {
                    mode: match key_match {
                        KeyMatch::Exact => KeyMode::Exact,
                        KeyMatch::Segment => KeyMode::Segment,
                        KeyMatch::Substring => KeyMode::Substring,
                    },
                    separators: separators.clone(),
                    case_insensitive,
                    case_fold,
                    split_camel_case,
                    separator_equivalence,
                },
            )
            .map_err(|err| RedactorError::new(context(err.message())))?;
            Ok((
                RuleKind::Kv(Box::new(KvScan {
                    matcher,
                    key_match,
                    separators,
                    folded_separators,
                    anchors,
                    allow_spaces,
                    quote_modes,
                })),
                true,
                preserve_key,
            ))
        }
        RuleSpecKind::Literals {
            literals,
            case_insensitive,
            left,
            right,
        } => {
            if literals.is_empty() {
                return Err(RedactorError::new(context("literals must be non-empty")));
            }
            for literal in &literals {
                if literal.is_empty() {
                    return Err(RedactorError::new(context(
                        "literal entries must be non-empty",
                    )));
                }
                // Charge every spelling as written, before deduplication:
                // the budget bounds what the caller configured, not what
                // survived the union.
                *spec_bytes = spec_bytes.saturating_add(literal.len());
            }
            let (left, left_bytes) = CompiledBoundary::compile(left, &context("left"))?;
            let (right, right_bytes) = CompiledBoundary::compile(right, &context("right"))?;
            *spec_bytes = (*spec_bytes)
                .saturating_add(left_bytes)
                .saturating_add(right_bytes);
            let mut literals = literals;
            literals.sort_unstable();
            literals.dedup();
            let max_literal_bytes = literals.iter().map(String::len).max().unwrap_or(0);
            let automaton = build_literals_automaton(&literals, case_insensitive)
                .map_err(|err| RedactorError::new(context(&err)))?;
            Ok((
                RuleKind::Literals(LiteralScan {
                    automaton,
                    max_literal_bytes,
                    left,
                    right,
                }),
                false,
                false,
            ))
        }
        RuleSpecKind::Url {
            schemes,
            allow_hosts,
        } => {
            let (scanner, bytes) = UrlScanner::compile(&schemes, &allow_hosts)
                .map_err(|err| RedactorError::new(context(err.message())))?;
            *spec_bytes = spec_bytes.saturating_add(bytes);
            // A URL is redacted whole: there is no capture for a frame
            // replacement to preserve.
            Ok((RuleKind::Url(scanner), false, false))
        }
    }
}

/// The distinct charsets a segment sequence resolves runs for, in first-use
/// order: every `Run`/`Delimited` charset (`RunMemo`'s slots). Equivalent
/// normalized charsets share one slot.
fn run_charsets(segments: &[CompiledSeg]) -> Vec<CompiledCharset> {
    fn collect(seg: &CompiledSeg, out: &mut Vec<CompiledCharset>) {
        match seg {
            CompiledSeg::Run { charset, .. } | CompiledSeg::Delimited { charset, .. } => {
                if !out.contains(charset) {
                    out.push(*charset);
                }
            }
            CompiledSeg::Repeat { item, .. } => collect(item, out),
            CompiledSeg::Literal { .. } => {}
        }
    }
    let mut out = Vec::new();
    for segment in segments {
        collect(segment, &mut out);
    }
    out
}

/// Validate, charge as written, and normalize one spec segment into its
/// compiled form. `field` names the offending field on a refusal.
fn compile_seg(
    segment: Seg,
    field: &str,
    case_insensitive: bool,
    remaining: &mut usize,
    spec_bytes: &mut usize,
) -> Result<CompiledSeg> {
    // Repeat items are segments of this rule too. Charge every nesting
    // level before recursing so a config cannot bypass the segment budget
    // (or exhaust the native stack) through a chain of Repeat items.
    if *remaining == 0 {
        return Err(RedactorError::new(format!(
            "segments must hold at most {MAX_SEGMENTS} entries, including nested repeat items"
        )));
    }
    *remaining -= 1;
    match segment {
        Seg::Literal {
            value,
            case_insensitive: own_case,
            capture,
        } => {
            if value.is_empty() {
                return Err(RedactorError::new("segment literal must be non-empty"));
            }
            *spec_bytes = (*spec_bytes).saturating_add(value.len());
            Ok(CompiledSeg::Literal {
                value,
                case_insensitive: own_case || case_insensitive,
                capture,
            })
        }
        Seg::Run {
            charset,
            min,
            max,
            maximal,
            capture,
        } => {
            if max.is_some_and(|max| max < min) {
                return Err(RedactorError::new("run max must be >= min"));
            }
            *spec_bytes = (*spec_bytes).saturating_add(charset.spec_bytes());
            let charset = CompiledCharset::compile(&charset, &format!("{field}.charset"))?;
            Ok(CompiledSeg::Run {
                charset,
                min,
                max,
                maximal,
                capture,
            })
        }
        Seg::Delimited {
            delim,
            charset,
            min_parts,
            max_parts,
            min_part_len,
            max_part_len,
            trailing_delim,
            capture,
        } => {
            if min_parts == 0 {
                return Err(RedactorError::new("delimited min_parts must be >= 1"));
            }
            if min_part_len == 0 {
                return Err(RedactorError::new("delimited min_part_len must be >= 1"));
            }
            if max_parts.is_some_and(|max| max < min_parts) {
                return Err(RedactorError::new(
                    "delimited max_parts must be >= min_parts",
                ));
            }
            if let Some(max) = max_part_len
                && max < min_part_len
            {
                return Err(RedactorError::new(
                    "delimited max_part_len must be >= min_part_len",
                ));
            }
            *spec_bytes = (*spec_bytes).saturating_add(charset.spec_bytes());
            let charset = CompiledCharset::compile(&charset, &format!("{field}.charset"))?;
            Ok(CompiledSeg::Delimited {
                delim,
                charset,
                min_parts,
                max_parts,
                min_part_len,
                max_part_len,
                trailing_delim,
                capture,
            })
        }
        Seg::Repeat {
            item,
            min,
            max,
            sep,
            capture,
        } => {
            if max == 0 || max > MAX_REPEAT {
                return Err(RedactorError::new(format!(
                    "repeat max must be in 1..={MAX_REPEAT}"
                )));
            }
            if min > max {
                return Err(RedactorError::new("repeat min must be <= max"));
            }
            let item = compile_seg(
                *item,
                &format!("{field}.item"),
                case_insensitive,
                remaining,
                spec_bytes,
            )?;
            if item.has_capture() {
                return Err(RedactorError::new(
                    "repeat items must not set capture; capture the repeat itself",
                ));
            }
            *spec_bytes = (*spec_bytes).saturating_add(sep.as_ref().map_or(0, String::len));
            Ok(CompiledSeg::Repeat {
                item: Box::new(item),
                min,
                max,
                sep,
                capture,
            })
        }
    }
}

/// Validate, charge, and normalize a segment list. `field` is the spec field
/// name used in a charset refusal.
fn compile_segments(
    segments: Vec<Seg>,
    name: &str,
    field: &str,
    case_insensitive: bool,
    spec_bytes: &mut usize,
) -> Result<Vec<CompiledSeg>> {
    if segments.is_empty() || segments.len() > MAX_SEGMENTS {
        return Err(RedactorError::new(format!(
            "rule {name}: segments must hold 1..={MAX_SEGMENTS} entries"
        )));
    }
    let mut remaining = MAX_SEGMENTS;
    let mut compiled = Vec::with_capacity(segments.len());
    for (index, segment) in segments.into_iter().enumerate() {
        let path = format!("{field}[{index}]");
        let compiled_seg =
            compile_seg(segment, &path, case_insensitive, &mut remaining, spec_bytes)
                .map_err(|err| RedactorError::new(format!("rule {name}: {}", err.message())))?;
        compiled.push(compiled_seg);
    }
    Ok(compiled)
}

fn build_automaton(
    patterns: &[String],
    case_insensitive: bool,
) -> std::result::Result<AhoCorasick, String> {
    AhoCorasickBuilder::new()
        // Overlapping iteration must see every configured alternative: a
        // leftmost-longest hit can fail its tail while a shorter one fires.
        .match_kind(MatchKind::Standard)
        .ascii_case_insensitive(case_insensitive)
        .build(patterns)
        .map_err(|err| format!("could not build the pattern automaton: {err}"))
}

/// The one automaton a `literals` rule drives.
///
/// A literal set is runtime data (known secrets, hostnames, customer
/// identifiers), so its entropy and its size are both caller-controlled. The
/// engine's auto-selector would build a dense DFA for a small set, whose
/// transition table is sized for every byte in every state; the contiguous NFA
/// is the lean representation of the same language, so the kind is pinned.
/// `MAX_SPEC_BYTES` keeps every legal literal set well below the contiguous
/// NFA's state-id ceiling.
fn build_literals_automaton(
    literals: &[String],
    case_insensitive: bool,
) -> std::result::Result<AhoCorasick, String> {
    let mut builder = AhoCorasickBuilder::new();
    builder
        .match_kind(MatchKind::Standard)
        .ascii_case_insensitive(case_insensitive)
        .kind(Some(AhoCorasickKind::ContiguousNFA));
    builder
        .build(literals)
        .map_err(|err| format!("could not build the literal automaton: {err}"))
}

// --- offset mapping --------------------------------------------------------

/// The original position of `pos` in a stitched text: verbatim stretches
/// map affinely, replaced stretches collapse to their source span.
#[derive(Clone, Copy, Debug)]
struct Piece {
    cur_start: usize,
    cur_end: usize,
    orig_start: usize,
    orig_end: usize,
    verbatim: bool,
}

struct OriginMap {
    pieces: Vec<Piece>,
    len: usize,
}

/// Append a piece to a window-exact map, coalescing it with the previous
/// non-verbatim piece only when their source ranges overlap or both are
/// zero-width insertions at the same source position.
fn push_coalesced(pieces: &mut Vec<Piece>, piece: Piece) {
    if let Some(last) = pieces.last_mut()
        && !last.verbatim
        && !piece.verbatim
        && (last.orig_end > piece.orig_start
            || (last.orig_start == last.orig_end
                && piece.orig_start == piece.orig_end
                && last.orig_start == piece.orig_start))
    {
        debug_assert_eq!(last.cur_end, piece.cur_start);
        last.cur_end = piece.cur_end;
        last.orig_start = last.orig_start.min(piece.orig_start);
        last.orig_end = last.orig_end.max(piece.orig_end);
        return;
    }
    pieces.push(piece);
}

/// A forward-only cursor projecting nondecreasing original-coordinate spans
/// into a current text through an [`OriginMap`], with a one-entry memo so a
/// dense sequence of matches inside one replaced stretch stays linear.
struct OrigToCurCursor<'a> {
    pieces: &'a [Piece],
    idx: usize,
    last_verbatim: Option<(usize, usize, bool)>,
    last_projection: Option<(usize, usize, (usize, usize, bool))>,
}

impl<'a> OrigToCurCursor<'a> {
    fn new(map: &'a OriginMap) -> Self {
        Self {
            pieces: &map.pieces,
            idx: 0,
            last_verbatim: None,
            last_projection: None,
        }
    }

    /// True iff a verbatim piece intersects `[orig_start, orig_end)`.
    fn has_verbatim_in(&mut self, orig_start: usize, orig_end: usize) -> bool {
        if orig_start >= orig_end || self.pieces.is_empty() {
            return false;
        }
        if let Some((last_start, last_end, result)) = self.last_verbatim
            && last_start == orig_start
            && last_end == orig_end
        {
            return result;
        }
        while self.idx + 1 < self.pieces.len() && self.pieces[self.idx].orig_end <= orig_start {
            self.idx += 1;
        }
        let mut piece_index = self.idx;
        let mut found = false;
        while piece_index < self.pieces.len() {
            let piece = self.pieces[piece_index];
            if piece.orig_start >= orig_end {
                break;
            }
            if piece.verbatim && piece.orig_end > orig_start && piece.orig_start < orig_end {
                found = true;
                break;
            }
            piece_index += 1;
        }
        self.last_verbatim = Some((orig_start, orig_end, found));
        found
    }

    /// Project `[orig_start, orig_end)` into `(cur_start, cur_end,
    /// all_verbatim)`. The start skips leading zero-width insertions, the end
    /// stops before trailing ones, and any interior non-verbatim piece clears
    /// `all_verbatim`.
    fn project_span(&mut self, orig_start: usize, orig_end: usize) -> (usize, usize, bool) {
        if let Some((last_start, last_end, result)) = self.last_projection
            && last_start == orig_start
            && last_end == orig_end
        {
            return result;
        }
        if self.pieces.is_empty() {
            return (0, 0, false);
        }
        while self.idx + 1 < self.pieces.len() && self.pieces[self.idx].orig_end <= orig_start {
            self.idx += 1;
        }
        let first = self.pieces[self.idx];
        let cur_start = if first.verbatim {
            first.cur_start + (orig_start - first.orig_start)
        } else {
            first.cur_start
        };
        let mut last = self.idx;
        let mut all_verbatim = first.verbatim;
        while last + 1 < self.pieces.len() && self.pieces[last + 1].orig_start < orig_end {
            last += 1;
            all_verbatim &= self.pieces[last].verbatim;
        }
        let tail = self.pieces[last];
        let cur_end = if tail.verbatim {
            tail.cur_start + (orig_end - tail.orig_start)
        } else {
            tail.cur_end
        };
        all_verbatim &= cur_end.saturating_sub(cur_start) == orig_end.saturating_sub(orig_start);
        let result = (cur_start, cur_end, all_verbatim);
        self.last_projection = Some((orig_start, orig_end, result));
        result
    }
}

impl OriginMap {
    fn identity(len: usize) -> Self {
        Self {
            pieces: vec![Piece {
                cur_start: 0,
                cur_end: len,
                orig_start: 0,
                orig_end: len,
                verbatim: true,
            }],
            len,
        }
    }

    /// Splice this stage's `spans` (current coordinates, start ordered and
    /// disjoint) into three pieces per span, and report them in input
    /// coordinates. Every position asked of the map is non-decreasing, so
    /// both sweeps below advance their piece cursor forward only: the
    /// staged report stays linear, where a per-position binary search
    /// would make it O(spans log pieces).
    fn splice(&self, spans: &[Resolved], lengths: &[usize]) -> (Vec<InputSpan>, Self) {
        let mut pieces = Vec::with_capacity(self.pieces.len() + spans.len() + 1);
        let mut mapped = Vec::with_capacity(spans.len());
        let mut new_len = 0usize;
        let mut map_cursor = 0usize;
        let mut copy_cursor = 0usize;
        let mut cursor = 0usize;
        for (span, &length) in spans.iter().zip(lengths) {
            let start = self.map_pos(&mut map_cursor, span.start);
            let end = self.map_end_pos(&mut map_cursor, span.end);
            mapped.push(InputSpan {
                start,
                end,
                rule: span.winner.rule,
            });
            self.copy(
                &mut copy_cursor,
                cursor,
                span.start,
                &mut pieces,
                &mut new_len,
                false,
            );
            pieces.push(Piece {
                cur_start: new_len,
                cur_end: new_len + length,
                orig_start: start,
                orig_end: end,
                verbatim: false,
            });
            new_len += length;
            cursor = span.end;
        }
        self.copy(
            &mut copy_cursor,
            cursor,
            self.len,
            &mut pieces,
            &mut new_len,
            false,
        );
        (
            mapped,
            Self {
                pieces,
                len: new_len,
            },
        )
    }

    /// The original position of a span start, advancing `cursor` (a piece
    /// index) forward. Callers ask in non-decreasing order. At a zero-length
    /// replacement, a start belongs to the text after the replacement.
    fn map_pos(&self, cursor: &mut usize, pos: usize) -> usize {
        self.map_boundary(cursor, pos, false)
    }

    /// The original position of a span end. Unlike a start, an end exactly
    /// before a zero-length replacement must stay before the dropped source
    /// bytes rather than expanding the reported span through them.
    fn map_end_pos(&self, cursor: &mut usize, pos: usize) -> usize {
        self.map_boundary(cursor, pos, true)
    }

    fn map_boundary(&self, cursor: &mut usize, pos: usize, is_end: bool) -> usize {
        if pos >= self.len {
            if is_end {
                // Trailing drops have no current-text width. An end at the
                // current EOF belongs before those drops, not after them.
                let mut index = self.pieces.len().saturating_sub(1);
                while index > 0 && self.pieces[index].cur_start == self.pieces[index].cur_end {
                    index -= 1;
                }
                *cursor = index;
                return self.pieces[index].orig_end;
            }
            return self.pieces.last().map_or(pos, |piece| piece.orig_end);
        }
        while *cursor + 1 < self.pieces.len() {
            let piece = &self.pieces[*cursor];
            // An END belongs to the piece that ends at this boundary. For a
            // verbatim piece that is naturally before any following drop;
            // for a replacement it retains the replacement's whole source
            // interval. A START instead belongs to the piece after every
            // replacement/drop ending here.
            if piece.cur_end < pos || (!is_end && piece.cur_end == pos) {
                *cursor += 1;
            } else {
                break;
            }
        }
        let piece = &self.pieces[*cursor];
        if piece.verbatim {
            piece.orig_start + (pos - piece.cur_start)
        } else if !is_end || pos <= piece.cur_start {
            // A later span that STARTS inside this replacement still
            // derives from the replacement's whole source span. Mapping
            // that start to orig_end would collapse a span contained in
            // the replacement to zero width.
            piece.orig_start
        } else {
            piece.orig_end
        }
    }

    /// Splice actual redaction windows, disjoint and start-ordered in current
    /// coordinates, into a window-exact coalesced map. Preserved frames
    /// outside each window stay verbatim. Empty captures and drops are legal
    /// and leave every piece non-inverting.
    fn splice_windows(&self, edits: &[WindowEdit]) -> Self {
        let mut pieces = Vec::with_capacity(self.pieces.len() + edits.len() * 2 + 1);
        let mut new_len = 0usize;
        let mut map_cursor = 0usize;
        let mut copy_cursor = 0usize;
        let mut cursor = 0usize;
        for edit in edits {
            let (orig_start, orig_end) = if edit.start == edit.end {
                let origin = self.map_pos(&mut map_cursor, edit.start);
                (origin, origin)
            } else {
                let start = self.map_pos(&mut map_cursor, edit.start);
                let end = self.map_end_pos(&mut map_cursor, edit.end);
                (start, end)
            };
            self.copy(
                &mut copy_cursor,
                cursor,
                edit.start,
                &mut pieces,
                &mut new_len,
                true,
            );
            push_coalesced(
                &mut pieces,
                Piece {
                    cur_start: new_len,
                    cur_end: new_len + edit.rep_len,
                    orig_start,
                    orig_end,
                    verbatim: false,
                },
            );
            new_len += edit.rep_len;
            cursor = edit.end;
        }
        self.copy(
            &mut copy_cursor,
            cursor,
            self.len,
            &mut pieces,
            &mut new_len,
            true,
        );
        let orig_len = self.pieces.last().map_or(0, |piece| piece.orig_end);
        debug_assert!(pieces.len() <= 2 * orig_len + 1);
        Self {
            pieces,
            len: new_len,
        }
    }

    /// Map a non-empty current-text range `[start, end)` to its original
    /// range and whether every piece it touches is verbatim.
    fn map_span_with_verbatim(
        &self,
        cursor: &mut usize,
        start: usize,
        end: usize,
    ) -> (usize, usize, bool) {
        let orig_start = self.map_pos(cursor, start);
        let start_piece = *cursor;
        let orig_end = self.map_end_pos(cursor, end);
        let end_piece = *cursor;
        let all_verbatim = start_piece <= end_piece
            && !self.pieces.is_empty()
            && self.pieces[start_piece..=end_piece]
                .iter()
                .all(|piece| piece.verbatim)
            && orig_end.saturating_sub(orig_start) == end.saturating_sub(start);
        (orig_start, orig_end, all_verbatim)
    }

    /// Append the map of the current-text range `[from, to)` as pieces,
    /// advancing `cursor` forward (callers pass non-decreasing ranges).
    /// Zero-width pieces at either boundary are retained: a later span END at
    /// that boundary must still stop before the source bytes they replaced.
    fn copy(
        &self,
        cursor: &mut usize,
        from: usize,
        to: usize,
        out: &mut Vec<Piece>,
        new_len: &mut usize,
        coalesce: bool,
    ) {
        while *cursor < self.pieces.len() {
            let piece = &self.pieces[*cursor];
            if piece.cur_end < from || (piece.cur_end == from && piece.cur_start < piece.cur_end) {
                *cursor += 1;
            } else {
                break;
            }
        }
        while *cursor < self.pieces.len() {
            let piece = &self.pieces[*cursor];
            if piece.cur_start > to
                || (piece.cur_start == to && piece.cur_start < piece.cur_end)
                || (from == to && piece.cur_start < piece.cur_end)
            {
                break;
            }
            let start = piece.cur_start.max(from);
            let end = piece.cur_end.min(to);
            let (orig_start, orig_end) = if piece.verbatim {
                (
                    piece.orig_start + (start - piece.cur_start),
                    piece.orig_start + (end - piece.cur_start),
                )
            } else {
                (piece.orig_start, piece.orig_end)
            };
            let copied = Piece {
                cur_start: *new_len,
                cur_end: *new_len + (end - start),
                orig_start,
                orig_end,
                verbatim: piece.verbatim,
            };
            if coalesce {
                push_coalesced(out, copied);
            } else {
                out.push(copied);
            }
            *new_len += end - start;
            if end < piece.cur_end {
                // The range ends inside this piece: a later range resumes
                // here, so leave the cursor on it.
                break;
            }
            *cursor += 1;
        }
    }
}

/// Byte offsets to codepoint offsets, in one pass over the text (the
/// offsets may arrive unsorted and duplicated).
fn byte_offsets_to_chars(text: &str, offsets: Vec<usize>) -> Vec<usize> {
    let order = order_by_key(&offsets);
    let mut out = vec![0usize; offsets.len()];
    let mut byte = 0usize;
    let mut chars = 0usize;
    for index in order {
        let target = offsets[index].min(text.len());
        chars += text[byte..target].chars().count();
        byte = target;
        out[index] = chars;
    }
    out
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
fn report_spans(rules: &[CompiledRule], text: &str, spans: &[InputSpan]) -> Vec<SpanInfo> {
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

#[cfg(test)]
mod folded_tests;

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn rule(name: &str, kind: RuleSpecKind) -> RuleSpec {
        RuleSpec {
            name: name.to_owned(),
            label: None,
            priority: 0,
            stage: 0,
            validator: None,
            allow_prefixes: Vec::new(),
            allow_exact: Vec::new(),
            allow_case_insensitive: false,
            replace: None,
            kind,
        }
    }

    pub(super) fn compile(specs: Vec<RuleSpec>) -> CompiledRedactor {
        CompiledRedactor::compile(specs, None, None).expect("specs compile")
    }

    pub(super) fn scrub(redactor: &CompiledRedactor, text: &str) -> String {
        redactor.scrub(text).expect("scan runs").into_owned()
    }

    #[test]
    fn owner_claims_map_through_changed_and_empty_windows() {
        let growing = [WindowEdit {
            start: 2,
            end: 4,
            rep_len: 3,
        }];
        assert_eq!(
            map_claims_through_windows(&[(0, 1), (3, 5), (6, 7)], &growing),
            vec![(0, 1), (2, 6), (7, 8)]
        );
        let mut unsorted = vec![(3, 5), (0, 1), (6, 7), (3, 4)];
        normalize_owner_claims_in_place(&mut unsorted);
        assert_eq!(unsorted, vec![(0, 1), (3, 5), (6, 7)]);

        let empty = [WindowEdit {
            start: 2,
            end: 4,
            rep_len: 0,
        }];
        assert_eq!(
            map_claims_through_windows(&[(3, 4), (5, 6)], &empty),
            vec![(3, 4)]
        );

        let multiple = [
            WindowEdit {
                start: 2,
                end: 4,
                rep_len: 3,
            },
            WindowEdit {
                start: 6,
                end: 8,
                rep_len: 0,
            },
        ];
        assert_eq!(
            map_claims_through_windows(&[(1, 9)], &multiple),
            vec![(1, 8)]
        );
    }

    pub(super) fn prefix(name: &str, prefixes: &[&str], min_tail: usize) -> RuleSpec {
        rule(
            name,
            RuleSpecKind::Prefix {
                prefixes: prefixes.iter().map(|p| (*p).to_owned()).collect(),
                min_tail,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::Token,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        )
    }

    pub(super) fn literal_segments(literals: &[&str]) -> RuleSpecKind {
        RuleSpecKind::Segment {
            segments: literals
                .iter()
                .map(|value| Seg::Literal {
                    value: (*value).to_owned(),
                    case_insensitive: false,
                    capture: false,
                })
                .collect(),
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        }
    }

    pub(super) fn context(name: &str, phrases: &[&str], value: Vec<Seg>) -> RuleSpec {
        rule(
            name,
            RuleSpecKind::Context {
                phrases: phrases.iter().map(|p| (*p).to_owned()).collect(),
                value_segments: value,
                sep_chars: " \t:#-.".to_owned(),
                max_sep_bytes: 8,
                case_insensitive: true,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Value,
            },
        )
    }

    pub(super) fn run(charset: Charset, min: usize, max: Option<usize>) -> Seg {
        Seg::Run {
            charset,
            min,
            max,
            maximal: true,
            capture: false,
        }
    }

    fn custom(chars: &str) -> Charset {
        Charset::from_chars(chars).expect("ascii charset")
    }

    fn kv_rule(name: &str, keys: &[&str]) -> RuleSpec {
        rule(
            name,
            RuleSpecKind::Kv {
                keys: keys.iter().map(|k| (*k).to_owned()).collect(),
                key_match: KeyMatch::Exact,
                separators: "._-".to_owned(),
                anchors: vec![Anchor::Query, Anchor::Conninfo],
                allow_spaces: false,
                quote_modes: vec![QuoteMode::Unquoted],
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        )
    }

    /// A `kv` rule's key-matching options, set on an existing spec.
    fn kv_key_options(
        keys: &[&str],
        split_camel_case: bool,
        separator_equivalence: bool,
        case_fold: KeyCaseFold,
    ) -> RuleSpec {
        rule(
            "kv",
            RuleSpecKind::Kv {
                keys: keys.iter().map(|k| (*k).to_owned()).collect(),
                key_match: KeyMatch::Segment,
                separators: "._-".to_owned(),
                anchors: Vec::new(),
                allow_spaces: false,
                quote_modes: vec![QuoteMode::Unquoted],
                case_insensitive: true,
                split_camel_case,
                separator_equivalence,
                case_fold,
                preserve_key: true,
            },
        )
    }

    pub(super) fn literals(name: &str, literals: &[&str]) -> RuleSpec {
        rule(
            name,
            RuleSpecKind::Literals {
                literals: literals
                    .iter()
                    .map(|literal| (*literal).to_owned())
                    .collect(),
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )
    }

    // --- builtin + staged pipeline -----------------------------------------

    fn fold_secret(names: &[&str]) -> SecretRules {
        names.iter().fold(SecretRules::EMPTY, |acc, name| {
            acc | SecretRules::from_name(name).expect("secret name parses")
        })
    }

    fn fold_pii(names: &[&str]) -> PiiRules {
        let mut acc = PiiRules {
            email: false,
            phone: false,
            keys: false,
            key_families: 0,
            structured: pii_impl::StructuredRules::NONE,
        };
        for name in names {
            let one = pii_impl::rules_from_name(name).expect("pii name parses");
            acc.email |= one.email;
            acc.phone |= one.phone;
            acc.keys |= one.keys;
            acc.key_families |= one.key_families;
            for sr in pii_impl::StructuredRule::ALL {
                if one.structured.contains(sr) {
                    acc.structured = acc.structured.with(sr);
                }
            }
        }
        acc
    }

    #[test]
    fn every_builtin_preset_parses_to_its_exported_selection() {
        let fold_log = |names: &[&str]| {
            names.iter().fold(RuleSet::EMPTY, |acc, name| {
                acc | RuleSet::from_rule(LogRule::from_name(name).expect("log name parses"))
            })
        };

        assert_eq!(
            BuiltinRule::parse("log:default"),
            Some(BuiltinRule::LogPreset(fold_log(
                &crate::scrub_impl::LOG_RULES_DEFAULT_NAMES
            )))
        );
        assert_eq!(
            BuiltinRule::parse("log:all"),
            Some(BuiltinRule::LogPreset(fold_log(
                crate::scrub_impl::LOG_RULES_ALL_NAMES
            )))
        );
        assert_eq!(
            BuiltinRule::parse("secret:default"),
            Some(BuiltinRule::Secret(fold_secret(
                &crate::secret_impl::SECRET_RULES_DEFAULT_NAMES
            )))
        );
        assert_eq!(
            BuiltinRule::parse("secret:all"),
            Some(BuiltinRule::Secret(fold_secret(
                &crate::secret_impl::SECRET_RULE_NAMES
            )))
        );
        assert_eq!(
            BuiltinRule::parse("pii:default"),
            Some(BuiltinRule::Pii(fold_pii(
                &pii_impl::PII_RULES_DEFAULT_NAMES
            )))
        );
        assert_eq!(
            BuiltinRule::parse("pii:structured"),
            Some(BuiltinRule::Pii(fold_pii(
                &pii_impl::PII_RULES_STRUCTURED_NAMES
            )))
        );
        assert_eq!(
            BuiltinRule::parse("pii:all"),
            Some(BuiltinRule::Pii(fold_pii(&pii_impl::PII_RULES_ALL_NAMES)))
        );
        assert_eq!(BuiltinRule::PRESET_SPECS.len(), 7);

        // Pin the exact closed set across the namespace × preset cross-product:
        // any parser arm omitted from `PRESET_SPECS` (or vice versa) fails here.
        for ns in ["log", "secret", "pii"] {
            for suffix in [
                "default",
                "structured",
                "all",
                "none",
                "basic",
                "extended",
                "rules",
            ] {
                let spec = format!("{ns}:{suffix}");
                assert_eq!(
                    BuiltinRule::parse(&spec).is_some(),
                    BuiltinRule::PRESET_SPECS.contains(&spec.as_str()),
                    "preset bijection mismatch for {spec}"
                );
            }
        }
        // No rule name collides with a preset name, so the rule-first parse
        // cannot shadow a preset.
        for name in ["default", "structured", "all"] {
            assert_eq!(LogRule::from_name(name), None, "{name}");
            assert_eq!(SecretRules::from_name(name), None, "{name}");
            assert_eq!(pii_impl::rules_from_name(name), None, "{name}");
        }
        // Bare names and empty suffixes stay refused fail-closed.
        for alias in ["default", "all", "structured", "log:", "secret:", "pii:"] {
            assert_eq!(BuiltinRule::parse(alias), None, "{alias}");
        }
    }

    #[test]
    fn secret_and_pii_presets_match_exported_constant_selections_on_multi_rule_fixtures() {
        // Hits both default secret rules (AWS key, GitHub PAT) and opt-in rules
        // (`hex_secret_40`, `pem_key_truncated`).
        let secret_fixture = "aws=AKIAABCDEFGHIJKLMNOP \
                              gh=ghp_0123456789abcdef0123456789abcdef0123 \
                              commit 0123456789abcdef0123456789abcdef01234567 \
                              -----BEGIN PRIVATE KEY-----\nabc";
        for (spec, names) in [
            (
                "secret:default",
                crate::secret_impl::SECRET_RULES_DEFAULT_NAMES.as_slice(),
            ),
            (
                "secret:all",
                crate::secret_impl::SECRET_RULE_NAMES.as_slice(),
            ),
        ] {
            let redactor = compile(vec![rule(
                "secrets",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse(spec).expect("known preset"),
                },
            )]);
            let got: Vec<(usize, usize)> = redactor
                .find_spans(secret_fixture, false)
                .expect("runs")
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
            let want: Vec<(usize, usize)> =
                crate::secret_impl::scan_secrets(secret_fixture, fold_secret(names))
                    .into_iter()
                    .map(|span| (span.start, span.end))
                    .collect();
            assert!(!got.is_empty(), "{spec}");
            assert_eq!(got, want, "{spec}");
        }

        // Hits every PII default rule (email, phone, api_keys) and every
        // structured rule (iban, credit_card, us_ssn, ipv4).
        let pii_fixture = "mail a@b.co call 415-555-2671 key AKIAABCDEFGHIJKLMNOP \
                           iban DE89370400440532013000 card 4111111111111111 \
                           ssn 123-45-6789 ip 192.168.0.1";
        for (spec, names) in [
            ("pii:default", pii_impl::PII_RULES_DEFAULT_NAMES.as_slice()),
            (
                "pii:structured",
                pii_impl::PII_RULES_STRUCTURED_NAMES.as_slice(),
            ),
            ("pii:all", pii_impl::PII_RULES_ALL_NAMES.as_slice()),
        ] {
            let redactor = compile(vec![rule(
                "pii",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse(spec).expect("known preset"),
                },
            )]);
            let got: Vec<(usize, usize)> = redactor
                .find_spans(pii_fixture, false)
                .expect("runs")
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
            let want: Vec<(usize, usize)> =
                pii_impl::scrub_pii_report(pii_fixture, fold_pii(names), REDACTOR_DEFAULT_SALT)
                    .spans
                    .into_iter()
                    .map(|span| (span.start, span.end))
                    .collect();
            assert!(!got.is_empty(), "{spec}");
            assert_eq!(got, want, "{spec}");
        }
    }

    #[test]
    fn pii_builtin_matches_report_when_structured_candidate_follows_email() {
        let specs = || {
            vec![rule(
                "pii",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Pii(PiiRules::ALL),
                },
            )]
        };
        // Final digest hex classes flip between the default salt and
        // `custom-salt` for these addresses: `user5@example.com` ends in a
        // letter (`b`) by default and a digit (`3`) with `custom-salt`;
        // `user0@example.com` is the reverse (`7` vs `c`). `a@b.co` ends in a
        // digit under both salts and is the digit-ending control.
        for (salt, salt_opt) in [
            (REDACTOR_DEFAULT_SALT, None),
            ("custom-salt", Some("custom-salt".to_owned())),
        ] {
            let redactor =
                CompiledRedactor::compile(specs(), salt_opt, None).expect("the redactor compiles");
            for (text, fires_default, fires_custom) in [
                ("user5@example.com123-45-6789", true, false),
                ("user5@example.com192.168.0.1", true, false),
                ("user0@example.com123-45-6789", false, true),
                ("user0@example.com192.168.0.1", false, true),
                ("a@b.co123-45-6789", false, false),
                ("a@b.co192.168.0.1", false, false),
            ] {
                let got: Vec<(usize, usize)> = redactor
                    .find_spans(text, false)
                    .expect("the scan runs")
                    .into_iter()
                    .map(|span| (span.start, span.end))
                    .collect();
                let want: Vec<(usize, usize)> =
                    pii_impl::scrub_pii_report(text, PiiRules::ALL, salt)
                        .spans
                        .into_iter()
                        .map(|span| (span.start, span.end))
                        .collect();
                assert_eq!(got, want, "{text:?} with salt {salt:?}");
                let structured_fires = if salt == REDACTOR_DEFAULT_SALT {
                    fires_default
                } else {
                    fires_custom
                };
                let structured_start = text.len() - 11;
                let expected: Vec<(usize, usize)> = if structured_fires {
                    vec![(0, structured_start), (structured_start, text.len())]
                } else {
                    vec![(0, structured_start)]
                };
                assert_eq!(got, expected, "{text:?} with salt {salt:?}");
            }
        }
    }

    #[test]
    fn pii_builtin_matches_report_when_key_digest_feeds_email_local_part() {
        // With `custom-salt`, the real key digest makes the email token's
        // digest end in `d` (letter), while the old placeholder path produced
        // a digest ending in `4` (digit). The following SSN/IPv4 then fires
        // only in the report path unless the keys token carried its real
        // digest into the email local part.
        let redactor = CompiledRedactor::compile(
            vec![rule(
                "pii",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Pii(PiiRules::ALL),
                },
            )],
            Some("custom-salt".to_owned()),
            None,
        )
        .expect("the redactor compiles");
        for text in [
            "AKIAABCDEFGHIJKLMNOP@example.com123-45-6789",
            "AKIAABCDEFGHIJKLMNOP@example.com192.168.0.1",
        ] {
            let got: Vec<(usize, usize)> = redactor
                .find_spans(text, false)
                .expect("the scan runs")
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
            let want: Vec<(usize, usize)> =
                pii_impl::scrub_pii_report(text, PiiRules::ALL, "custom-salt")
                    .spans
                    .into_iter()
                    .map(|span| (span.start, span.end))
                    .collect();
            assert_eq!(got, want, "{text:?}");
            let structured_start = text.len() - 11;
            assert_eq!(
                got,
                vec![(0, 20), (20, 32), (structured_start, text.len())],
                "{text:?}"
            );
        }
    }

    #[test]
    fn builtin_presets_redact_their_whole_family_as_one_rule() {
        let cases = [
            (
                "log:default",
                "https://u:pw@h?token=x",
                "https://u:***@h?token=***",
            ),
            ("log:all", "Bearer status-secret", "Bearer ***"),
            ("secret:default", "key AKIAABCDEFGHIJKLMNOP", "key ***"),
            (
                "secret:all",
                "commit 0123456789abcdef0123456789abcdef01234567",
                "commit ***",
            ),
            ("pii:default", "mail a@b.co now", "mail *** now"),
            ("pii:structured", "card 4111111111111111", "card ***"),
            (
                "pii:all",
                "mail a@b.co card 4111111111111111",
                "mail *** card ***",
            ),
        ];
        for (spec, text, expected) in cases {
            let mut built = rule(
                "family",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse(spec).expect("a known preset"),
                },
            );
            built.label = Some("family label".to_owned());
            let redactor = compile(vec![built]);
            // A preset is ONE rule against MAX_RULES, with the caller's
            // identity on every match.
            assert_eq!(redactor.len(), 1, "{spec}");
            let report = redactor.scrub_report(text).expect("scan runs");
            assert_eq!(report.text, expected, "{spec}");
            // Every match attributes to the one caller-named rule.
            assert_eq!(report.counts.len(), 1, "{spec}");
            assert_eq!(report.counts[0].1, report.spans.len(), "{spec}");
            assert!(
                report
                    .spans
                    .iter()
                    .all(|span| span.rule == "family" && span.label == "family label"),
                "{spec}: {:?}",
                report.spans
            );
        }
    }

    #[test]
    fn pii_builtin_presets_have_the_exported_membership() {
        let redactors = [
            (
                "pii:default",
                compile(vec![rule(
                    "pii",
                    RuleSpecKind::Builtin {
                        builtin: BuiltinRule::Pii(PiiRules::BOTH),
                    },
                )]),
            ),
            (
                "pii:structured",
                compile(vec![rule(
                    "pii",
                    RuleSpecKind::Builtin {
                        builtin: BuiltinRule::Pii(PiiRules::STRUCTURED),
                    },
                )]),
            ),
            (
                "pii:all",
                compile(vec![rule(
                    "pii",
                    RuleSpecKind::Builtin {
                        builtin: BuiltinRule::Pii(PiiRules::ALL),
                    },
                )]),
            ),
        ];
        for (text, default, structured, all) in [
            ("mail a@b.co", true, false, true),
            ("call 415-555-2671", true, false, true),
            ("key AKIAABCDEFGHIJKLMNOP", true, false, true),
            ("card 4111111111111111", false, true, true),
            ("ssn 123-45-6789", false, true, true),
            ("iban DE89370400440532013000", false, true, true),
            ("ip 192.168.0.1", false, true, true),
        ] {
            for ((spec, redactor), expected) in redactors.iter().zip([default, structured, all]) {
                assert_eq!(
                    redactor.contains(text).expect("scan runs"),
                    expected,
                    "{spec} selected the wrong PII family on {text:?}"
                );
            }
        }
    }

    #[test]
    fn a_builtin_preset_honours_the_shared_allowlists() {
        let mut exempting = rule(
            "bearer",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:all").expect("a known preset"),
            },
        );
        exempting.allow_prefixes = vec!["public-".to_owned()];
        let redactor = compile(vec![exempting]);
        assert_eq!(
            scrub(
                &redactor,
                "Bearer public-token-1234567890 Bearer secret-token-1234567890"
            ),
            "Bearer public-token-1234567890 Bearer ***"
        );
        let mut exact = rule(
            "bearer",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:all").expect("a known preset"),
            },
        );
        exact.allow_exact = vec!["TRUSTED-token-1234567890".to_owned()];
        exact.allow_case_insensitive = true;
        let redactor = compile(vec![exact]);
        assert_eq!(
            scrub(&redactor, "Bearer trusted-token-1234567890"),
            "Bearer trusted-token-1234567890"
        );
    }

    #[test]
    fn a_prefix_exempt_strict_auth_list_still_masks_a_later_credential() {
        // The compiled redactor's own allowlist path: an exempt leading element
        // must not hide a later credential in a bare comma-OWS list, while a
        // quoted value and an `#auth-param` list stay one candidate.
        let redactor = |builtin: &str, exact: &[&str], prefixes: &[&str]| {
            let mut spec = rule(
                "auth",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
                },
            );
            spec.allow_exact = exact.iter().map(|entry| (*entry).to_owned()).collect();
            spec.allow_prefixes = prefixes.iter().map(|entry| (*entry).to_owned()).collect();
            compile(vec![spec])
        };
        for builtin in ["log:auth_headers_strict", "log:all"] {
            for (text, prefixes, want, want_span) in [
                (
                    "Authorization: CustomScheme public-a, secret-b",
                    &["CustomScheme public-"][..],
                    "Authorization: CustomScheme public-a, ***",
                    (38, 46),
                ),
                (
                    "Authorization: CustomScheme public-a, token=secret",
                    &["CustomScheme public-"][..],
                    "Authorization: CustomScheme public-a, ***",
                    (38, 50),
                ),
                (
                    "Authorization: public-a, secret-b",
                    &["public-"][..],
                    "Authorization: public-a, ***",
                    (25, 33),
                ),
            ] {
                let redactor = redactor(builtin, &[], prefixes);
                assert_eq!(scrub(&redactor, text), want, "{builtin}: {text:?}");
                let spans: Vec<(usize, usize)> = redactor
                    .find_spans(text, true)
                    .expect("runs")
                    .into_iter()
                    .map(|span| (span.start, span.end))
                    .collect();
                assert_eq!(spans, vec![want_span], "{builtin}: {text:?}");
                // The exemption survives, so the masked value is a fixed point.
                assert_eq!(scrub(&redactor, want), want, "{builtin}: {text:?}");
                assert!(!redactor.contains(want).expect("runs"), "{builtin}");
            }
            // A comma inside a quoted value never splits, so the whole value
            // masks even under a prefix entry.
            assert_eq!(
                scrub(
                    &redactor(builtin, &[], &["CustomScheme public-"]),
                    "Authorization: CustomScheme \"public-a, secret-b\""
                ),
                "Authorization: ***",
                "{builtin}"
            );
            // A `#auth-param` list and a whole-credential exemption are atomic
            // however the exemption is spelled.
            for (text, exact, prefixes) in [
                (
                    "Authorization: CustomScheme public-a=1, secret-b=2",
                    &[][..],
                    &["CustomScheme public-"][..],
                ),
                (
                    "Authorization: CustomScheme public-a, secret-b",
                    &["CustomScheme public-a, secret-b"][..],
                    &[][..],
                ),
                (
                    "Authorization: CustomScheme public-a, secret-b",
                    &["CustomScheme public-a, secret-b"][..],
                    &["CustomScheme public-"][..],
                ),
            ] {
                let redactor = redactor(builtin, exact, prefixes);
                let want = if builtin == "log:all" {
                    "Authorization: CustomScheme ***"
                } else {
                    text
                };
                assert_eq!(scrub(&redactor, text), want, "{builtin}: {text:?}");
                assert_eq!(
                    !redactor.contains(text).expect("runs"),
                    want == text,
                    "{builtin}"
                );
            }
        }
    }

    #[test]
    fn compiled_unknown_scheme_allowlist_subjects_are_credential_only_and_atomic() {
        let redactor = |builtin: &str, exact: &[&str], prefixes: &[&str]| {
            let mut spec = rule(
                "auth",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
                },
            );
            spec.allow_exact = exact.iter().map(|entry| (*entry).to_owned()).collect();
            spec.allow_prefixes = prefixes.iter().map(|entry| (*entry).to_owned()).collect();
            compile(vec![spec])
        };
        for builtin in ["log:auth_headers", "log:auth_headers_extended"] {
            let exact = redactor(builtin, &["tok123"], &[]);
            assert_eq!(
                scrub(&exact, "Authorization: CustomScheme tok123"),
                "Authorization: CustomScheme tok123",
                "{builtin}"
            );
            assert!(
                !exact
                    .contains("Authorization: CustomScheme tok123")
                    .expect("runs")
            );
            let scheme_subject = redactor(builtin, &["CustomScheme tok123"], &[]);
            assert_eq!(
                scrub(&scheme_subject, "Authorization: CustomScheme tok123"),
                "Authorization: CustomScheme ***",
                "{builtin}"
            );
            let atomic = redactor(builtin, &["public-a, secret-b"], &[]);
            assert_eq!(
                scrub(&atomic, "Authorization: CustomScheme public-a, secret-b"),
                "Authorization: CustomScheme public-a, secret-b",
                "{builtin}"
            );
            let plain = redactor(builtin, &[], &[]);
            let text = "Authorization: CustomScheme tok123";
            let start = text.find("tok123").expect("credential offset");
            let spans: Vec<(usize, usize)> = plain
                .find_spans(text, true)
                .expect("runs")
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
            assert_eq!(spans, vec![(start, start + "tok123".len())], "{builtin}");

            let ambiguous = "Authorization: AbcdefGhijKlmnop token=SECRETALPHA";
            let value_start = ambiguous.find("AbcdefGhijKlmnop").expect("scheme offset");
            let whole_exact = redactor(builtin, &["AbcdefGhijKlmnop token=SECRETALPHA"], &[]);
            assert_eq!(scrub(&whole_exact, ambiguous), ambiguous, "{builtin}");
            assert!(
                whole_exact
                    .find_spans(ambiguous, true)
                    .expect("runs")
                    .is_empty(),
                "{builtin}"
            );
            let prefix_exact = redactor(builtin, &[], &["AbcdefGhijKlmnop"]);
            assert_eq!(scrub(&prefix_exact, ambiguous), ambiguous, "{builtin}");
            let suffix_exact = redactor(builtin, &["token=SECRETALPHA"], &[]);
            assert_eq!(
                scrub(&suffix_exact, ambiguous),
                "Authorization: ***",
                "{builtin}"
            );
            let ambiguous_spans: Vec<(usize, usize)> = suffix_exact
                .find_spans(ambiguous, true)
                .expect("runs")
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
            assert_eq!(
                ambiguous_spans,
                vec![(value_start, ambiguous.len())],
                "{builtin}"
            );
            assert_eq!(
                scrub(&plain, "Authorization: AbcdefGhijKlmnop ***"),
                "Authorization: *** ***",
                "{builtin}"
            );
        }
    }

    #[test]
    fn compiled_unknown_scheme_strict_subsumes_companion_and_falls_back_when_exempt() {
        let mut strict = rule(
            "strict",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:auth_headers_strict").expect("known builtin"),
            },
        );
        strict.allow_exact = vec!["SSWS tok123".to_owned()];
        let redactor = compile(vec![
            strict,
            rule(
                "legacy",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse("log:auth_headers").expect("known builtin"),
                },
            ),
        ]);
        assert_eq!(
            scrub(&redactor, "Authorization: SSWS tok123"),
            "Authorization: SSWS ***"
        );
        let strict_only = compile(vec![rule(
            "strict",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:auth_headers_strict").expect("known builtin"),
            },
        )]);
        assert_eq!(
            scrub(&strict_only, "Authorization: SSWS tok123"),
            "Authorization: ***"
        );
    }

    #[test]
    fn the_secret_preset_redacts_the_guarded_gateway_bands_and_spares_slugs() {
        // The compiled-redactor surface rides the same `scan_secrets` table:
        // the new `w-`/`wa-` bands redact whole, while the guard's slug
        // negatives stay visible.
        let redactor = compile(vec![rule(
            "secrets",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("secret:all").expect("a known preset"),
            },
        )]);
        for head in ["w-", "wa-"] {
            let token = format!("{head}{}", "aA1z".repeat(8));
            assert_eq!(scrub(&redactor, &token), "***", "{head}");
        }
        for slug in [
            "wa-north-west-energy-rfp-2026-annual",
            "wa-WashingtonStateDeptOfEcologyWaAb",
            "w-0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(scrub(&redactor, slug), slug, "{slug}");
        }
    }

    #[test]
    fn a_builtin_preset_refuses_a_validator_and_mask_capture() {
        let mut validated = rule(
            "family",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("secret:all").expect("a known preset"),
            },
        );
        validated.validator = Some(Validator::HasDigit);
        let error = CompiledRedactor::compile(vec![validated], None, None)
            .err()
            .expect("a validator on a builtin is refused");
        assert!(error.message().contains("validator"), "{}", error.message());

        let mut masked = rule(
            "family",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:all").expect("a known preset"),
            },
        );
        masked.replace = Some(Replace::MaskCapture("***".to_owned()));
        let error = CompiledRedactor::compile(vec![masked], None, None)
            .err()
            .expect("mask_capture on a builtin is refused");
        assert!(
            error.message().contains("mask_capture"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn a_builtin_preset_counts_once_against_the_rule_budget() {
        let presets = |count: usize| {
            (0..count)
                .map(|index| {
                    rule(
                        &format!("r{index}"),
                        RuleSpecKind::Builtin {
                            builtin: BuiltinRule::LogPreset(RuleSet::ALL),
                        },
                    )
                })
                .collect::<Vec<_>>()
        };
        let redactor = compile(presets(MAX_RULES));
        assert_eq!(redactor.len(), MAX_RULES);
        let error = CompiledRedactor::compile(presets(MAX_RULES + 1), None, None)
            .err()
            .expect("one rule over the budget");
        assert!(
            error.message().contains("too many rules"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn a_log_preset_scans_once_where_the_chain_iterates() {
        // A preset scans the stage input once, so the userinfo mask and the
        // escaped-newline DETAIL deletion are two adjacent spans and each
        // gets its own replacement. `scrub_log_text` masks the userinfo
        // first and its next round deletes the whole remainder, answering
        // one `***`. `docs/api.md` and `docs/wasm.md` document the
        // divergence; this pins it.
        let redactor = compile(vec![rule(
            "family",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::LogPreset(RuleSet::ALL),
            },
        )]);
        let divergent = "https://u:p@h\\nDETAIL:secret";
        assert_eq!(scrub(&redactor, divergent), "https://******");
        assert_eq!(
            crate::scrub_impl::scrub_log_text(divergent, RuleSet::ALL),
            "https://***"
        );
    }

    #[test]
    fn log_presets_match_their_expanded_builtin_rules() {
        let cases = [
            "postgres://u:pw@h/db?password=p1&access_token=t2",
            "Authorization: Bearer https://'@h",
            "Proxy-Authorization: Basic dXNlcjpwYXNz",
            "Authorization: Digest username=\"u\", response=\"abc123\"",
            "curl -H 'Cookie: sid=abc; theme=dark' -H 'Bearer status-secret'",
            "https://token@host/?X-Amz-Signature=abcdef&password=p1",
            "key=abc host=h password=p2 AKIAABCDEFGHIJKLMNOP",
            "E('msg\\nDETAIL: secret') https://u:p@ss\\nDETAIL:x@h",
            "Bearer eyJabcdefghij.eyJabcdefghij.abcdefghij",
            "-----BEGIN PRIVATE KEY-----\nabc",
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: DPoP x-api-key: secret123",
            "Authorization: proxy_authorization : secret123",
            "Authorization: Bearer ***Cookie: sid=secret123",
            "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
        ];
        for (preset, names) in [
            (
                "log:default",
                &crate::scrub_impl::LOG_RULES_DEFAULT_NAMES[..],
            ),
            ("log:all", crate::scrub_impl::LOG_RULES_ALL_NAMES),
        ] {
            let family = compile(vec![rule(
                "family",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse(preset).expect("a known preset"),
                },
            )]);
            let expanded = compile(
                names
                    .iter()
                    .map(|name| {
                        rule(
                            name,
                            RuleSpecKind::Builtin {
                                builtin: BuiltinRule::Log(
                                    LogRule::from_name(name).expect("a known log rule"),
                                ),
                            },
                        )
                    })
                    .collect(),
            );
            for text in cases {
                assert_eq!(
                    scrub(&family, text),
                    scrub(&expanded, text),
                    "{preset} disagreed with its individual rules on {text:?}"
                );
            }
        }
    }

    pub(super) fn builtin_rule(name: &str, spec: &str) -> RuleSpec {
        rule(
            name,
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(spec).expect("a known builtin spec"),
            },
        )
    }

    #[test]
    fn compiled_redactor_preserves_active_owner_anchors_across_compositions() {
        let all = compile(vec![builtin_rule("all", "log:all")]);
        for (text, want) in [
            (
                "Authorization: Bearer x-api-key: secret123",
                "Authorization: Bearer x-api-key: ***",
            ),
            (
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
            (
                "Authorization: DPoP access_token: secret123",
                "Authorization: DPoP access_token: ***",
            ),
            (
                "Authorization: proxy_authorization : secret123",
                "Authorization: proxy_authorization : ***",
            ),
        ] {
            assert_eq!(scrub(&all, text), want, "log:all on {text:?}");
        }
        let default = compile(vec![builtin_rule("default", "log:default")]);
        for (text, want) in [
            (
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
            (
                "Authorization: Bearer access_token : secret123",
                "Authorization: Bearer access_token : ***",
            ),
            (
                "Authorization: Bearer x-api-key:secret123",
                "Authorization: Bearer ***",
            ),
        ] {
            assert_eq!(scrub(&default, text), want, "log:default on {text:?}");
        }
        let compositions: Vec<(Vec<RuleSpec>, &str, &str)> = vec![
            (
                vec![
                    builtin_rule("auth", "log:auth_headers"),
                    builtin_rule("cookie", "log:cookie_headers"),
                ],
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
            (
                vec![
                    builtin_rule("auth", "log:auth_headers"),
                    builtin_rule("oauth", "log:oauth_tokens"),
                ],
                "Authorization: Bearer access_token=secret123",
                "Authorization: Bearer access_token=***",
            ),
            (
                vec![
                    builtin_rule("auth", "log:auth_headers"),
                    builtin_rule("keys", "log:api_key_headers"),
                ],
                "Authorization: Bearer x-api-key: secret123",
                "Authorization: Bearer x-api-key: ***",
            ),
            (
                vec![
                    builtin_rule("ext", "log:auth_headers_extended"),
                    builtin_rule("cookie", "log:cookie_headers"),
                ],
                "Authorization: DPoP Cookie: sid=secret123",
                "Authorization: DPoP Cookie: ***",
            ),
            (
                vec![
                    builtin_rule("ext", "log:auth_headers_extended"),
                    builtin_rule("keys", "log:api_key_headers"),
                ],
                "Authorization: DPoP x-api-key: secret123",
                "Authorization: DPoP x-api-key: ***",
            ),
            (
                vec![
                    builtin_rule("ext", "log:auth_headers_extended"),
                    builtin_rule("oauth", "log:oauth_tokens"),
                ],
                "Authorization: DPoP access_token: secret123",
                "Authorization: DPoP access_token: ***",
            ),
            (
                vec![
                    RuleSpec {
                        stage: 0,
                        ..builtin_rule("auth", "log:auth_headers")
                    },
                    RuleSpec {
                        stage: 1,
                        ..builtin_rule("cookie", "log:cookie_headers")
                    },
                ],
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
            (
                vec![
                    RuleSpec {
                        stage: 0,
                        ..builtin_rule("auth", "log:auth_headers")
                    },
                    RuleSpec {
                        stage: 1,
                        ..builtin_rule("keys", "log:api_key_headers")
                    },
                ],
                "Authorization: Bearer x-api-key: secret123",
                "Authorization: Bearer x-api-key: ***",
            ),
            (
                vec![
                    RuleSpec {
                        stage: 0,
                        ..builtin_rule("auth", "log:auth_headers_extended")
                    },
                    RuleSpec {
                        stage: 1,
                        ..builtin_rule("oauth", "log:oauth_tokens")
                    },
                ],
                "Authorization: DPoP access_token: secret123",
                "Authorization: DPoP access_token: ***",
            ),
        ];
        for (specs, text, want) in compositions {
            let redactor = compile(specs);
            assert_eq!(scrub(&redactor, text), want, "composition on {text:?}");
            assert!(redactor.contains(text).expect("contains runs"));
            assert_eq!(scrub(&redactor, want), want, "2-call fixed point");
        }
    }

    #[test]
    fn compiled_redactor_keeps_query_sibling_when_outer_owner_masks_nested_anchor() {
        let text = r#"x-api-key=access_token=\"SECRETMARK42\"&secret2"#;
        let want = "x-api-key=***&secret2";
        for rules in [
            vec![builtin_rule("all", "log:all")],
            vec![
                builtin_rule("cookies", "log:cookie_headers"),
                builtin_rule("oauth", "log:oauth_tokens"),
                builtin_rule("keys", "log:api_key_headers"),
            ],
        ] {
            let redactor = compile(rules);
            let out = scrub(&redactor, text);
            assert_eq!(out, want, "nested escaped OAuth query sibling");
            assert!(!out.contains("SECRETMARK42"));
            assert_eq!(scrub(&redactor, want), want, "2-call fixed point");
        }
        let strict = r#"Authorization=access_token=\"SECRETMARK42\"&secret2"#;
        let redactor = compile(vec![
            builtin_rule("strict", "log:auth_headers_strict"),
            builtin_rule("oauth", "log:oauth_tokens"),
        ]);
        assert_eq!(scrub(&redactor, strict), "Authorization=***&secret2");
    }

    #[test]
    fn compiled_redactor_full_auth_stage_chain_preserves_owner_anchors() {
        for (owner, text, want) in [
            (
                "log:cookie_headers",
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
            (
                "log:api_key_headers",
                "Authorization: DPoP x-api-key: secret123",
                "Authorization: DPoP x-api-key: ***",
            ),
            (
                "log:oauth_tokens",
                "Authorization: access_token = secret123",
                "Authorization: access_token = ***",
            ),
        ] {
            let redactor = compile(vec![
                RuleSpec {
                    stage: 0,
                    ..builtin_rule("auth", "log:auth_headers")
                },
                RuleSpec {
                    stage: 1,
                    ..builtin_rule("extended", "log:auth_headers_extended")
                },
                RuleSpec {
                    stage: 2,
                    ..builtin_rule("strict", "log:auth_headers_strict")
                },
                RuleSpec {
                    stage: 3,
                    ..builtin_rule("owner", owner)
                },
            ]);
            assert_eq!(scrub(&redactor, text), want, "{owner} on {text:?}");
            assert_eq!(scrub(&redactor, want), want, "2-call fixed point");
            assert!(redactor.contains(text).expect("contains runs"));
        }
    }

    #[test]
    fn compiled_redactor_reports_and_folded_scans_preserve_owner_anchors() {
        let redactor = compile(vec![
            RuleSpec {
                stage: 0,
                ..builtin_rule("auth", "log:auth_headers")
            },
            RuleSpec {
                stage: 1,
                ..builtin_rule("cookie", "log:cookie_headers")
            },
        ]);
        let text = "Authorization: Bearer Cookie: sid=secret123";
        let want = "Authorization: Bearer Cookie: ***";
        assert_eq!(scrub(&redactor, text), want);
        assert!(redactor.contains(text).expect("contains runs"));
        assert_eq!(
            redactor.matched_labels(text).expect("labels run"),
            vec!["cookie"]
        );
        let spans = redactor.find_spans(text, true).expect("spans run");
        assert_eq!(spans.len(), 1);
        assert_eq!(
            (spans[0].rule.as_str(), spans[0].label.as_str()),
            ("cookie", "cookie")
        );
        assert_eq!(&text[spans[0].start..spans[0].end], "sid=secret123");
        let report = redactor.scrub_report(text).expect("report runs");
        assert_eq!(report.text, want);
        assert_eq!(report.spans, spans);
        assert_eq!(report.counts, vec![("cookie".to_owned(), 1)]);
        let mode = fold_impl::Mode::AsciiPrintable;
        assert_eq!(
            redactor
                .scrub_folded(text, mode, false, None)
                .expect("folded scrub runs"),
            want
        );
        assert!(
            redactor
                .contains_folded(text, mode, false, None)
                .expect("folded contains runs")
        );
        assert_eq!(
            redactor
                .matched_labels_folded(text, mode, false, None)
                .expect("folded labels run"),
            vec!["cookie"]
        );

        let split = "Authori\u{200b}zation: Bearer Co\u{200b}okie: sid=secret123";
        let split_want = "Authori\u{200b}zation: Bearer Co\u{200b}okie: ***";
        assert!(!redactor.contains(split).expect("raw scan runs"));
        assert_eq!(
            redactor
                .scrub_folded(split, mode, false, None)
                .expect("mutated folded scrub runs"),
            split_want
        );
        assert!(
            redactor
                .contains_folded(split, mode, false, None)
                .expect("mutated folded contains runs")
        );
        assert_eq!(
            redactor
                .matched_labels_folded(split, mode, false, None)
                .expect("mutated folded labels run"),
            vec!["cookie"]
        );
        let folded_spans = redactor
            .find_spans_folded(split, mode, false, None, true)
            .expect("mutated folded spans run");
        assert_eq!(folded_spans.len(), 1);
        assert_eq!(folded_spans[0].rule, "cookie");
        assert_eq!(
            split
                .chars()
                .skip(folded_spans[0].start)
                .take(folded_spans[0].end - folded_spans[0].start)
                .collect::<String>(),
            "sid=secret123"
        );
    }

    #[test]
    fn folded_owner_anchors_survive_a_raw_auth_candidate() {
        let text = "Authorization: Bearer x-api-\u{200b}key: secret123";
        let expected = "Authorization: Bearer x-api-\u{200b}key: ***";
        let mode = fold_impl::Mode::AsciiPrintable;
        for (rules, owner) in [
            (vec![builtin_rule("all", "log:all")], "all"),
            (
                vec![
                    builtin_rule("auth", "log:auth_headers"),
                    builtin_rule("keys", "log:api_key_headers"),
                ],
                "keys",
            ),
        ] {
            let redactor = compile(rules);
            let out = redactor
                .scrub_folded(text, mode, false, None)
                .expect("folded scrub runs");
            assert_eq!(out, expected, "{owner}");
            assert_eq!(
                redactor
                    .scrub_folded(&out, mode, false, None)
                    .expect("second folded scrub runs"),
                expected,
                "{owner} fixed point"
            );
            assert_eq!(
                redactor
                    .matched_labels_folded(text, mode, false, None)
                    .expect("folded labels run"),
                vec![owner],
                "{owner} owns the only surviving label"
            );
            let spans = redactor
                .find_spans_folded(text, mode, false, None, true)
                .expect("folded spans run");
            assert_eq!(spans.len(), 1, "{owner}");
            assert_eq!(spans[0].rule, owner);
            assert_eq!(
                text.chars()
                    .skip(spans[0].start)
                    .take(spans[0].end - spans[0].start)
                    .collect::<String>(),
                "secret123",
                "{owner} masks only the secret"
            );
            assert!(
                redactor
                    .contains_folded(text, mode, false, None)
                    .expect("folded contains runs"),
                "{owner}"
            );
        }
    }

    #[test]
    fn folded_deleted_separators_do_not_strand_owner_anchors() {
        let text = "Authorization: Bearer x-api-\u{200b}key: secret123\nCookie: sid=secret456\naccess_\u{200b}token: secret789";
        let expected =
            "Authorization: Bearer x-api-\u{200b}key: ***\nCookie: ***\naccess_\u{200b}token: ***";
        let mode = fold_impl::Mode::AsciiPrintable;
        let redactor = compile(vec![builtin_rule("all", "log:all")]);
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scrub runs");
        assert_eq!(out, expected);
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, false, None)
                .expect("second folded scrub runs"),
            expected,
            "folded result is a fixed point"
        );
        for secret in ["secret123", "secret456", "secret789"] {
            assert!(!out.contains(secret), "leaked {secret}");
        }
        for anchor in [
            "x-api-\u{200b}key: ***",
            "Cookie: ***",
            "access_\u{200b}token: ***",
        ] {
            assert!(out.contains(anchor), "lost {anchor}");
        }
        let spans = redactor
            .find_spans_folded(text, mode, false, None, false)
            .expect("folded spans run");
        assert_eq!(spans.len(), 3, "one surviving span per owner value");
    }

    #[test]
    fn folded_bare_bearer_preserves_a_mid_value_pem_header() {
        let pem = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
        for spec in ["log:bare_bearer", "log:bare_bearer_strict"] {
            let redactor = compile(vec![builtin_rule("bearer", spec)]);
            let text = format!("Bearer abcdef123456\n{pem}");
            let expected = format!("Bearer ***\n{pem}");
            let out = redactor
                .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("folded bare-Bearer scrub runs");
            assert_eq!(out, expected, "{spec}");
            assert_eq!(
                redactor
                    .scrub_folded(&out, fold_impl::Mode::AsciiPrintable, false, None)
                    .expect("second folded bare-Bearer scrub runs"),
                expected,
                "{spec} fixed point"
            );

            #[cfg(feature = "fold")]
            {
                let text = format!("Bearer abcdef123456\u{fb00}{pem}");
                let expected = format!("Bearer ***\u{fb00}{pem}");
                let out = redactor
                    .scrub_folded(&text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                    .expect("NFKC folded bare-Bearer scrub runs");
                assert_eq!(out, expected, "{spec} NFKC");
                assert_eq!(
                    redactor
                        .scrub_folded(&out, fold_impl::Mode::NfkcDefaultIgnorable, false, None,)
                        .expect("second NFKC folded bare-Bearer scrub runs"),
                    expected,
                    "{spec} NFKC fixed point"
                );
            }
        }
    }

    #[test]
    fn folded_pem_reconciliation_is_scoped_to_pem_preserving_lanes() {
        let redactor = compile(vec![rule(
            "literal",
            RuleSpecKind::Literals {
                literals: vec!["abcdef-----BEGIN PRIVATE KEY-----".to_owned()],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )]);
        let out = redactor
            .scrub_folded(
                "abcdef\u{e9}-----BEGIN PRIVATE KEY-----",
                fold_impl::Mode::AsciiPrintable,
                false,
                None,
            )
            .expect("folded literal scrub runs");
        assert_eq!(out, "***");
    }

    #[test]
    fn folded_anchor_reconciliation_stays_linear_over_dense_fields() {
        let fields = 4_000;
        let text = format!("{}\u{200b}", "x-api-key: secret123 ".repeat(fields));
        let redactor = compile(vec![builtin_rule("all", "log:all")]);
        let out = redactor
            .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("dense folded scrub runs");
        assert_eq!(out.matches("x-api-key: ***").count(), fields);
        assert_eq!(out.matches("secret123").count(), 0);
        // The shared empty separator after the final field is trimmed by the
        // converged stage, matching the single-field case.
        assert_eq!(out.len(), text.len() - fields * 6 - "\u{200b}".len() - 1);
    }

    #[test]
    fn anchor_cursor_reconciles_dense_spans_without_rescans() {
        let anchors: Vec<AnchorFrame> = (0..20_000)
            .map(|i| AnchorFrame {
                start: i * 8,
                end: i * 8 + 4,
                families: ANCHOR_FAMILY_COOKIE,
            })
            .collect();
        let mut cursor = AnchorCursor::new(&anchors);
        let mut last_next = 0;
        for i in 0..20_000 {
            let candidate = Candidate {
                start: i * 8 + 5,
                end: i * 8 + 7,
                cap: None,
                rule: 0,
                strict_auth: false,
                auth_companion: false,
                api_key_owner: false,
                api_key_query_fallback: false,
                anchor_aware: false,
                quoted_container: false,
                lane: Lane::Raw,
                synthetic_obligation: false,
            };
            let trimmed = cursor
                .trim(candidate)
                .expect("value after its anchor survives");
            assert_eq!(trimmed.start, candidate.start);
            assert_eq!(trimmed.end, candidate.end);
            assert!(
                cursor.next >= last_next,
                "anchor cursor never rescans backwards"
            );
            last_next = cursor.next;
        }
        assert_eq!(cursor.next, anchors.len());
    }

    #[test]
    fn strict_auth_provenance_survives_fusion_with_another_preset_lane() {
        let jwt = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.{}", "A".repeat(43));
        let text = format!("Authorization: Bearer {jwt}");
        let redactor = compile(vec![
            builtin_rule("all", "log:all"),
            builtin_rule("companion", "log:auth_headers"),
        ]);

        let out = scrub(&redactor, &text);
        assert_eq!(out, "Authorization: ***");
        assert!(!out.contains(&jwt));
        assert!(out.starts_with("Authorization: "));
        assert_eq!(scrub(&redactor, &out), out);
        assert_eq!(
            redactor.matched_labels(&text).expect("labels run"),
            vec!["all"]
        );
        let spans = redactor.find_spans(&text, false).expect("spans run");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].rule, "all");
        assert_eq!((spans[0].start, spans[0].end), (15, text.len()));

        let exempt_outer = compile(vec![
            RuleSpec {
                allow_exact: vec![format!("Bearer {jwt}")],
                ..builtin_rule("all", "log:all")
            },
            builtin_rule("companion", "log:auth_headers"),
        ]);
        let out = scrub(&exempt_outer, &text);
        assert_eq!(out, "Authorization: Bearer ***");
        assert_eq!(scrub(&exempt_outer, &out), out);
        assert_eq!(
            exempt_outer.matched_labels(&text).expect("labels run"),
            vec!["all"]
        );
        let spans = exempt_outer.find_spans(&text, false).expect("spans run");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].rule, "all");
        assert_eq!((spans[0].start, spans[0].end), (22, text.len()));
    }

    #[test]
    fn compiled_redactor_allowlists_and_standalone_builtins_keep_anchor_contracts() {
        let allowed_secret = compile(vec![RuleSpec {
            allow_exact: vec!["secret123".to_owned()],
            ..builtin_rule("all", "log:all")
        }]);
        assert_eq!(
            scrub(
                &allowed_secret,
                "Authorization: Bearer x-api-key: secret123"
            ),
            "Authorization: Bearer x-api-key: secret123"
        );
        let allowed_anchor = compile(vec![RuleSpec {
            allow_exact: vec!["x-api-key:".to_owned()],
            ..builtin_rule("all", "log:all")
        }]);
        assert_eq!(
            scrub(
                &allowed_anchor,
                "Authorization: Bearer x-api-key: secret123"
            ),
            "Authorization: Bearer x-api-key: ***"
        );
        for (spec, text, want) in [
            (
                "log:auth_headers",
                "Authorization: Bearer Cookie:sid=secret123",
                "Authorization: Bearer ***",
            ),
            (
                "log:auth_headers_extended",
                "Authorization: Bearer Cookie:sid=secret123",
                "Authorization: Bearer ***",
            ),
            (
                "log:auth_headers",
                "Authorization: Bearer x-api-key=secret123",
                "Authorization: Bearer ***",
            ),
            (
                "log:auth_headers_extended",
                "Authorization: Bearer x-api-key=secret123",
                "Authorization: Bearer ***",
            ),
        ] {
            let redactor = compile(vec![builtin_rule("only", spec)]);
            assert_eq!(scrub(&redactor, text), want, "{spec} on {text:?}");
        }
    }

    #[test]
    fn exempt_strict_auth_builtin_does_not_suppress_independent_companions() {
        let text = "Authorization: Bearer abcdef123456";
        let want = "Authorization: Bearer ***";
        for spec in ["log:auth_headers", "log:auth_headers_extended"] {
            let redactor = compile(vec![
                RuleSpec {
                    allow_exact: vec!["abcdef123456".to_owned()],
                    ..builtin_rule("strict", "log:auth_headers_strict")
                },
                builtin_rule("companion", spec),
            ]);
            assert_eq!(scrub(&redactor, text), want, "{spec}");
            assert_eq!(scrub(&redactor, want), want, "{spec} fixed point");
            assert!(redactor.contains(text).expect("contains runs"));
            assert_eq!(
                redactor.matched_labels(text).expect("labels run"),
                vec!["companion"],
                "{spec}"
            );
            let spans = redactor.find_spans(text, false).expect("spans run");
            assert_eq!(
                spans
                    .iter()
                    .map(|span| (span.start, span.end, span.rule.as_str()))
                    .collect::<Vec<_>>(),
                vec![(22, 34, "companion")],
                "{spec}"
            );

            let strict_wins = compile(vec![
                builtin_rule("companion", spec),
                builtin_rule("strict", "log:auth_headers_strict"),
            ]);
            let framed = "(Authorization: Bearer abcdef123456)";
            assert_eq!(
                scrub(&strict_wins, framed),
                "(Authorization: Bearer ***)",
                "{spec}"
            );
            assert_eq!(
                strict_wins.matched_labels(framed).expect("labels run"),
                vec!["strict"],
                "{spec}"
            );
        }
    }

    #[test]
    fn expanded_log_all_does_not_retain_companion_fallbacks_in_rejected_strict_frames() {
        let preset = compile(vec![builtin_rule("family", "log:all")]);
        let expanded = compile(
            crate::scrub_impl::LOG_RULES_ALL_NAMES
                .iter()
                .map(|name| builtin_rule(name, &format!("log:{name}")))
                .collect(),
        );
        for text in [
            "'Authorization: Bearer 'Authorization: Bearer '",
            "'Authorization: Bearer 'Authorization: Bearer 'ab1234",
            "'Authorization: Bearer 'Authorization: Bearer 'Bearer ",
        ] {
            let preset_out = scrub(&preset, text);
            assert_eq!(preset_out, scrub(&expanded, text), "{text:?}");
            assert_eq!(
                scrub(&preset, &preset_out),
                preset_out,
                "{text:?} fused fixed point"
            );
            assert_eq!(
                scrub(&expanded, &preset_out),
                preset_out,
                "{text:?} expanded fixed point"
            );
        }
    }

    #[test]
    fn warden_fs_path_is_staged_after_uri_userinfo() {
        let redactor = compile(vec![
            rule(
                "uri_userinfo",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Log(LogRule::UriUserinfo),
                },
            ),
            RuleSpec {
                stage: 1,
                allow_prefixes: vec!["/v1/".to_owned(), "/admin/".to_owned(), "/api/".to_owned()],
                replace: Some(Replace::Literal("[removed]".to_owned())),
                ..rule(
                    "fs_path",
                    RuleSpecKind::Segment {
                        segments: vec![
                            Seg::Literal {
                                value: "/".to_owned(),
                                case_insensitive: false,
                                capture: false,
                            },
                            Seg::Delimited {
                                delim: b'/',
                                charset: Charset::PathSeg,
                                min_parts: 1,
                                max_parts: None,
                                min_part_len: 1,
                                max_part_len: None,
                                trailing_delim: false,
                                capture: false,
                            },
                        ],
                        case_insensitive: false,
                        left: Boundary::Exclude(custom(":/")),
                        right: Boundary::None,
                    },
                )
            },
        ]);
        assert_eq!(
            scrub(&redactor, "https://user:pass@host/var/app/file.py"),
            "https://user:***@host[removed]"
        );
        assert_eq!(
            scrub(&redactor, "https://user:pass@host/v1/file.py"),
            "https://user:***@host/v1/file.py"
        );
    }

    #[test]
    fn a_phone_stage_leaves_a_bearer_token_whole_for_the_bearer_rule() {
        // Stage 0's `pii:contact_phone` must not fire on a credential's
        // bare digit run (no separator between digits), or its `***`
        // literal would break the `b64token` run stage 1's
        // `log:bare_bearer` needs to see — the tail `abcdef` would leak.
        let redactor = compile(vec![
            rule(
                "phone",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Pii(
                        pii_impl::rules_from_name("contact_phone").expect("a known PII rule"),
                    ),
                },
            ),
            RuleSpec {
                stage: 1,
                ..rule(
                    "bearer",
                    RuleSpecKind::Builtin {
                        builtin: BuiltinRule::Log(LogRule::BareBearer),
                    },
                )
            },
        ]);
        let text = "Bearer opaque-token-1234567890abcdef";
        assert_eq!(scrub(&redactor, text), "Bearer ***");
        let spans = redactor.find_spans(text, true).expect("scan runs");
        assert_eq!(
            spans
                .iter()
                .map(|s| (s.start, s.end, s.rule.as_str()))
                .collect::<Vec<_>>(),
            vec![(7, 36, "bearer")]
        );
    }

    #[test]
    fn taskq_hold_tokens_and_bare_auth_schemes() {
        let hold = rule(
            "hold_token",
            RuleSpecKind::Prefix {
                prefixes: [
                    "sk-", "sk_", "sk.", "pk-", "pk_", "pk.", "rk-", "rk_", "rk.",
                ]
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
                min_tail: 7,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::TokenDot,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        );
        let mut bearer = context(
            "bare_auth",
            &["bearer", "basic", "token"],
            vec![run(Charset::NonWsDelim, 16, None)],
        );
        bearer.validator = Some(Validator::HasDigit);
        bearer.label = Some("auth".to_owned());
        let redactor = compile(vec![hold, bearer]);
        assert_eq!(scrub(&redactor, "account=sk-12345678"), "account=***");
        assert_eq!(scrub(&redactor, "ask-12345678"), "ask-12345678");
        assert_eq!(scrub(&redactor, "approve"), "approve");
        assert_eq!(scrub(&redactor, "Bearer tok1234567890abcdef"), "Bearer ***");
        assert_eq!(
            scrub(&redactor, "token revocation-algorithm"),
            "token revocation-algorithm"
        );
    }

    #[test]
    fn warden_compliance_detectors() {
        let mrn = context(
            "mrn",
            &["mrn", "medical record no"],
            vec![run(
                custom("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"),
                6,
                Some(10),
            )],
        );
        let mut npi = context("npi", &["npi"], vec![run(Charset::Digits, 10, Some(10))]);
        npi.validator = Some(Validator::UsNpiLuhn);
        let mut routing = context(
            "bank_routing",
            &["routing number"],
            vec![run(Charset::Digits, 9, Some(9))],
        );
        routing.validator = Some(Validator::UsAbaRouting);
        let passport = context(
            "passport",
            &["passport", "passport no"],
            vec![run(Charset::UpperAlnum, 6, Some(9))],
        );
        let license = context(
            "driver_license",
            &["driver's license", "drivers license"],
            vec![run(Charset::UpperAlnum, 6, Some(10))],
        );
        let mut dob = context(
            "date_of_birth",
            &["dob", "date of birth"],
            vec![run(custom("0123456789/-"), 8, Some(10))],
        );
        dob.validator = Some(Validator::CalendarDate);
        let diagnosis = rule(
            "diagnosis_code",
            RuleSpecKind::Segment {
                segments: vec![
                    run(custom("ABCDEFGHIJKLMNOPQRSTVWXYZ"), 1, Some(1)),
                    run(Charset::Digits, 2, Some(2)),
                    Seg::Literal {
                        value: ".".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    run(Charset::UpperAlnum, 1, Some(4)),
                ],
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
            },
        );
        let mut coordinates = rule(
            "coordinates",
            RuleSpecKind::Segment {
                segments: vec![
                    // Bounded: a `geo_coordinates` capture may not be both
                    // unbounded and comma-bearing (compile refuses the
                    // quadratic shape), and a coordinate pair's text is
                    // short. The assertions below are unchanged.
                    run(custom("-0123456789."), 1, Some(24)),
                    Seg::Literal {
                        value: ", ".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    run(custom("-0123456789."), 1, Some(24)),
                ],
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
            },
        );
        coordinates.validator = Some(Validator::GeoCoordinates);

        let redactor = compile(vec![
            mrn,
            npi,
            routing,
            passport,
            license,
            dob,
            diagnosis,
            coordinates,
        ]);
        assert_eq!(scrub(&redactor, "mrn 12345678"), "mrn ***");
        assert_eq!(
            scrub(&redactor, "medical record no: AB-12345"),
            "medical record no: ***"
        );
        assert_eq!(scrub(&redactor, "mrn 123"), "mrn 123");
        assert_eq!(scrub(&redactor, "npi: 1234567893"), "npi: ***");
        assert_eq!(scrub(&redactor, "npi: 1234567890"), "npi: 1234567890");
        assert_eq!(
            scrub(&redactor, "routing number: 021000021"),
            "routing number: ***"
        );
        assert_eq!(
            scrub(&redactor, "routing number: 021000022"),
            "routing number: 021000022"
        );
        assert_eq!(
            scrub(&redactor, "passport no: AB1234567"),
            "passport no: ***"
        );
        assert_eq!(
            scrub(&redactor, "driver's license # D12345678"),
            "driver's license # ***"
        );
        assert_eq!(scrub(&redactor, "DOB: 02/29/2024"), "DOB: ***");
        assert_eq!(scrub(&redactor, "DOB: 02/29/2023"), "DOB: 02/29/2023");
        assert_eq!(scrub(&redactor, "J45.909"), "***");
        assert_eq!(scrub(&redactor, "U07.1"), "U07.1");
        assert_eq!(scrub(&redactor, "37.7749, -122.4194"), "***");
        assert_eq!(scrub(&redactor, "95.1234, 10.1234"), "95.1234, 10.1234");
    }

    #[test]
    fn warden_supplemental_query_and_spaced_libpq_kv() {
        let query = rule(
            "query_creds",
            RuleSpecKind::Kv {
                keys: ["api-key", "password", "client_secret", "sharedaccesskey"]
                    .iter()
                    .map(|k| (*k).to_owned())
                    .collect(),
                key_match: KeyMatch::Exact,
                separators: "._-".to_owned(),
                anchors: vec![Anchor::Query],
                allow_spaces: false,
                quote_modes: vec![QuoteMode::Unquoted],
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        );
        let conninfo = rule(
            "conninfo_creds",
            RuleSpecKind::Kv {
                keys: ["pwd", "password"]
                    .iter()
                    .map(|k| (*k).to_owned())
                    .collect(),
                key_match: KeyMatch::Exact,
                separators: "._-".to_owned(),
                anchors: vec![Anchor::Conninfo],
                allow_spaces: true,
                quote_modes: vec![QuoteMode::LibpqSingle, QuoteMode::Double],
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        );
        let redactor = compile(vec![query, conninfo]);
        assert_eq!(
            scrub(
                &redactor,
                "?api-key=k1;password=p2&client_secret=s3&sharedaccesskey=a4&ok=1"
            ),
            "?api-key=***;password=***&client_secret=***&sharedaccesskey=***&ok=1"
        );
        assert_eq!(
            scrub(&redactor, "host=db pwd = 'my''pass' password = \"secret\""),
            "host=db pwd = '***' password = \"***\""
        );
    }

    #[test]
    fn wfa_builtin_secret_rules_catch_vendor_material() {
        let redactor = compile(vec![
            rule(
                "pem",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Secret(SecretRules::PEM_KEY_TRUNCATED),
                },
            ),
            rule(
                "airtable",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Secret(SecretRules::AIRTABLE_TOKEN),
                },
            ),
            rule(
                "sendgrid",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Secret(SecretRules::SENDGRID_KEY),
                },
            ),
            rule(
                "webhook",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Secret(SecretRules::WEBHOOK_SECRET),
                },
            ),
        ]);
        let airtable = format!("pat{}.{}", "A".repeat(14), "0123456789abcdef".repeat(4));
        let sendgrid = format!("SG.{}.{}", "B".repeat(22), "C".repeat(43));
        let webhook = format!("whsec_{}", "D".repeat(32));
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIabc\n";
        let text = format!("{airtable} {sendgrid} {webhook} {pem}");
        let out = scrub(&redactor, &text);
        assert_eq!(out, "*** *** *** ***");
    }

    // --- replacements -------------------------------------------------------

    #[test]
    fn token_digests_are_pinned_for_every_salt_spelling() {
        let rule_for = |name: &str| {
            rule(
                name,
                RuleSpecKind::Prefix {
                    prefixes: vec!["secret".to_owned()],
                    min_tail: 6,
                    max_tail: None,
                    maximal: true,
                    tail_charset: Charset::Token,
                    case_insensitive: false,
                    left: Boundary::Token,
                    right: Boundary::None,
                    escape_carveouts: false,
                },
            )
        };
        let with = |salt: Option<&str>| {
            let mut spec = rule_for("token");
            spec.replace = Some(Replace::Token(Some("tok".to_owned())));
            CompiledRedactor::compile(vec![spec], salt.map(str::to_owned), None).expect("compiles")
        };
        assert_eq!(scrub(&with(None), "secret1234567890"), "tok~a53aa2d1d971");
        assert_eq!(
            scrub(&with(Some("")), "secret1234567890"),
            "tok~23f4d99f562b"
        );
        assert_eq!(
            scrub(&with(Some("custom")), "secret1234567890"),
            "tok~571dab0e0062"
        );
        let mut bare = rule_for("token");
        bare.replace = Some(Replace::Token(None));
        let bare = CompiledRedactor::compile(vec![bare], None, None).expect("compiles");
        assert_eq!(scrub(&bare, "secret1234567890"), "~a53aa2d1d971");
    }

    #[test]
    fn template_replaces_label_and_rule() {
        let mut spec = prefix("sk", &["sk-"], 4);
        spec.label = Some("api key".to_owned());
        spec.replace = Some(Replace::Template("[{label}/{rule}]".to_owned()));
        let redactor = compile(vec![spec]);
        assert_eq!(scrub(&redactor, "sk-abc12345"), "[api key/sk]");
    }

    #[test]
    fn mask_capture_preserves_the_frame_on_every_kind() {
        // prefix: the tail is captured.
        let mut prefix_rule = prefix("sk", &["sk-"], 4);
        prefix_rule.replace = Some(Replace::MaskCapture("***".to_owned()));
        let redactor = compile(vec![prefix_rule]);
        assert_eq!(scrub(&redactor, "sk-abc12345"), "sk-***");

        // context: the value is captured, the phrase survives.
        let mut bearer = context("bearer", &["bearer"], vec![run(Charset::Token, 6, None)]);
        bearer.replace = Some(Replace::MaskCapture("***".to_owned()));
        let redactor = compile(vec![bearer]);
        assert_eq!(scrub(&redactor, "Bearer secret1234567890"), "Bearer ***");

        // kv: the value is captured, key and delimiter survive.
        let mut password = kv_rule("password", &["password"]);
        password.replace = Some(Replace::MaskCapture("***".to_owned()));
        let redactor = compile(vec![password]);
        assert_eq!(scrub(&redactor, "?password=hunter2"), "?password=***");

        // segment: the marked segment is captured.
        let mut marked = rule(
            "card",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "card:".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Run {
                        charset: Charset::Digits,
                        min: 4,
                        max: Some(4),
                        maximal: false,
                        capture: true,
                    },
                ],
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
            },
        );
        marked.replace = Some(Replace::MaskCapture("#".to_owned()));
        let redactor = compile(vec![marked]);
        // The capture sub-span is replaced by the mask once; the frame is
        // preserved verbatim.
        assert_eq!(scrub(&redactor, "card:1234"), "card:#");
    }

    #[test]
    fn a_validator_checks_the_captured_sub_span() {
        // The frame ("id:XXXX") is not a Luhn number; the captured value is.
        let mut spec = rule(
            "card",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "id:".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Run {
                        charset: Charset::Digits,
                        min: 16,
                        max: Some(16),
                        maximal: false,
                        capture: true,
                    },
                ],
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
            },
        );
        spec.validator = Some(Validator::Luhn);
        spec.replace = Some(Replace::Literal("***".to_owned()));
        let redactor = compile(vec![spec]);
        assert_eq!(scrub(&redactor, "id:4111111111111111"), "***");
        assert_eq!(
            scrub(&redactor, "id:4111111111111112"),
            "id:4111111111111112"
        );
    }

    #[test]
    fn escape_carveouts_admit_a_marker_behind_an_escape() {
        let mut plain = prefix("sk", &["sk-"], 4);
        plain.kind = match plain.kind {
            RuleSpecKind::Prefix {
                prefixes,
                min_tail,
                max_tail,
                maximal,
                tail_charset,
                case_insensitive,
                left,
                right,
                ..
            } => RuleSpecKind::Prefix {
                prefixes,
                min_tail,
                max_tail,
                maximal,
                tail_charset,
                case_insensitive,
                left,
                right,
                escape_carveouts: false,
            },
            other => other,
        };
        assert_eq!(
            scrub(&compile(vec![plain]), "x%2Fsk-abc12345"),
            "x%2Fsk-abc12345"
        );
        let mut carved = prefix("sk", &["sk-"], 4);
        carved.kind = match carved.kind {
            RuleSpecKind::Prefix {
                prefixes,
                min_tail,
                max_tail,
                maximal,
                tail_charset,
                case_insensitive,
                left,
                right,
                ..
            } => RuleSpecKind::Prefix {
                prefixes,
                min_tail,
                max_tail,
                maximal,
                tail_charset,
                case_insensitive,
                left,
                right,
                escape_carveouts: true,
            },
            other => other,
        };
        assert_eq!(scrub(&compile(vec![carved]), "x%2Fsk-abc12345"), "x%2F***");
    }

    #[test]
    fn a_capped_maximal_run_still_stops_at_its_cap() {
        let rule = rule(
            "run",
            RuleSpecKind::Segment {
                segments: vec![Seg::Run {
                    charset: Charset::Digits,
                    min: 1,
                    max: Some(2),
                    maximal: true,
                    capture: false,
                }],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        let redactor = compile(vec![rule]);
        // The memo resolves the whole digit run (5 bytes) once; the cap
        // still bounds each match to two digits. Those capped matches
        // partially overlap, so fail-closed resolution emits their one union
        // rather than spending the first match and hiding the later tails.
        assert_eq!(scrub(&redactor, "12345"), "***");
    }

    #[test]
    fn a_long_interior_run_stays_a_non_match() {
        // The shape a per-start re-walk would make quadratic: every `a`
        // start reaches the same long run and fails the same literal.
        // tests/test_redactor.py's flood cell pins that shape's output, not
        // its cost: this module must stay off the wall clock (wasm builds
        // have no ambient source for it) and the redactor's Python cells
        // assert no timing, so benches/redactor.rs owns the cost side.
        let rule = rule(
            "field",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "a".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Run {
                        charset: Charset::Token,
                        min: 1,
                        max: None,
                        maximal: true,
                        capture: false,
                    },
                    Seg::Literal {
                        value: "x".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        let redactor = compile(vec![rule]);
        let text = format!("{}{}", "a".repeat(200_000), "b".repeat(200_000));
        assert_eq!(redactor.scrub(&text).expect("runs"), text);
    }

    #[test]
    fn repeat_without_a_separator_concatenates_fixed_width_items() {
        let rule = rule(
            "groups",
            RuleSpecKind::Segment {
                segments: vec![Seg::Repeat {
                    item: Box::new(Seg::Run {
                        charset: Charset::Digits,
                        min: 2,
                        max: Some(2),
                        maximal: false,
                        capture: false,
                    }),
                    min: 3,
                    max: 3,
                    sep: None,
                    capture: false,
                }],
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
            },
        );
        let redactor = compile(vec![rule]);
        assert_eq!(scrub(&redactor, "123456"), "***");
        assert_eq!(scrub(&redactor, "12345"), "12345");
    }

    #[test]
    fn kv_drop_replaces_the_whole_pair_not_just_the_value() {
        // `preserve_key` is a literal/template/token rule: a Drop removes
        // the pair, never leaving `password=` behind.
        let mut spec = kv_rule("password", &["password"]);
        spec.replace = Some(Replace::Drop);
        let redactor = compile(vec![spec]);
        assert_eq!(scrub(&redactor, "?password=hunter2&x=1"), "?&x=1");
    }

    // --- the kv key lookup --------------------------------------------------

    /// A `kv` rule over an arbitrary key list: any start position and only
    /// the `unquoted` grammar, so the assertions see pure key resolution.
    fn kv_lookup_spec(keys: Vec<String>, key_match: KeyMatch, case_insensitive: bool) -> RuleSpec {
        rule(
            "kv",
            RuleSpecKind::Kv {
                keys,
                key_match,
                separators: "-".to_owned(),
                anchors: Vec::new(),
                allow_spaces: false,
                quote_modes: vec![QuoteMode::Unquoted],
                case_insensitive,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        )
    }

    /// A key list large enough to make a per-delimiter scan over all keys
    /// visible: generated names, overlapping suffixes, mixed ASCII casing,
    /// and non-ASCII keys.
    fn large_kv_keys() -> Vec<String> {
        let mut keys: Vec<String> = (0..100).map(|i| format!("secret_{i:03}")).collect();
        keys.extend([
            "key".to_owned(),
            "api_key".to_owned(),
            "aws_secret_access_key".to_owned(),
            "Api_Key".to_owned(),
            "clé".to_owned(),
            "mot_de_passe".to_owned(),
        ]);
        keys
    }

    #[test]
    fn kv_key_lookup_resolves_overlapping_suffix_keys_longest_first() {
        let redactor = compile(vec![kv_lookup_spec(
            vec![
                "key".to_owned(),
                "api_key".to_owned(),
                "aws_secret_access_key".to_owned(),
            ],
            KeyMatch::Exact,
            true,
        )]);
        // The longest byte-matching key owns the delimiter even though its
        // shorter suffixes match the same bytes.
        assert_eq!(
            scrub(&redactor, "aws_secret_access_key=x"),
            "aws_secret_access_key=***"
        );
        assert_eq!(scrub(&redactor, "api_key=x"), "api_key=***");
        assert_eq!(scrub(&redactor, "key=x"), "key=***");
        // An exact boundary rejects a key that only shares the tail.
        assert_eq!(scrub(&redactor, "skey=x"), "skey=x");
    }

    #[test]
    fn kv_key_lookup_falls_through_when_a_longer_key_fails_its_boundary() {
        // `x-key` byte-matches at the delimiter but starts inside a word;
        // the shorter suffix `key` begins right after the separator and
        // takes the match. `Drop` replaces the whole pair from the winning
        // key's start, so which key won is visible in the output.
        let mut spec = kv_lookup_spec(
            vec!["x-key".to_owned(), "key".to_owned()],
            KeyMatch::Segment,
            true,
        );
        spec.replace = Some(Replace::Drop);
        let redactor = compile(vec![spec]);
        assert_eq!(scrub(&redactor, "ax-key=1"), "ax-");
        // When the longer key's boundary holds, it pre-empts the suffix.
        assert_eq!(scrub(&redactor, "a-x-key=1"), "a-");
    }

    #[test]
    fn kv_key_lookup_substring_prefers_the_longest_matching_suffix() {
        let mut spec = kv_lookup_spec(
            vec!["x-key".to_owned(), "key".to_owned()],
            KeyMatch::Substring,
            true,
        );
        spec.replace = Some(Replace::Drop);
        let redactor = compile(vec![spec]);

        // Both keys match with no boundary to reject the longer one. Drop
        // exposes the winning start: `key` alone would leave `ax-` behind.
        assert_eq!(scrub(&redactor, "ax-key=1"), "a");
    }

    #[test]
    fn kv_key_lookup_matches_both_case_modes() {
        let insensitive = compile(vec![kv_lookup_spec(
            vec!["Api_Key".to_owned(), "clé".to_owned()],
            KeyMatch::Exact,
            true,
        )]);
        assert_eq!(scrub(&insensitive, "API_KEY=x"), "API_KEY=***");
        // Non-ASCII letters have no ASCII case fold: É is not é.
        assert_eq!(scrub(&insensitive, "CLÉ=x"), "CLÉ=x");
        assert_eq!(scrub(&insensitive, "clé=x"), "clé=***");

        let sensitive = compile(vec![kv_lookup_spec(
            vec!["Api_Key".to_owned()],
            KeyMatch::Exact,
            false,
        )]);
        assert_eq!(scrub(&sensitive, "api_key=x"), "api_key=x");
        assert_eq!(scrub(&sensitive, "Api_Key=x"), "Api_Key=***");
    }

    #[test]
    fn kv_key_lookup_scales_to_large_custom_key_lists() {
        let redactor = compile(vec![kv_lookup_spec(large_kv_keys(), KeyMatch::Exact, true)]);
        assert_eq!(
            scrub(&redactor, "?aws_secret_access_key=x&secret_042=y&ok=1"),
            "?aws_secret_access_key=***&secret_042=***&ok=1"
        );
        assert_eq!(scrub(&redactor, "?none=missing"), "?none=missing");
        // No match at all: the input is returned by reference, untouched.
        let untouched = redactor.scrub("?nothing=here").expect("scan runs");
        assert!(matches!(untouched, Cow::Borrowed(_)));
    }

    #[test]
    fn kv_key_lookup_is_not_bounded_by_the_standalone_key_cap() {
        // A `kv` rule's keys are charged against the redactor's own spec
        // budget, never against `MAX_KEY_MATCHER_KEYS`: a rule may register
        // more keys than one standalone matcher could.
        let keys: Vec<String> = (0..MAX_KEY_MATCHER_KEYS + 1)
            .map(|i| format!("key_{i}"))
            .collect();
        let last = keys.last().expect("a key").clone();
        let redactor = compile(vec![kv_lookup_spec(keys, KeyMatch::Exact, true)]);
        assert_eq!(
            scrub(&redactor, &format!("?{last}=x")),
            format!("?{last}=***")
        );
    }

    #[test]
    fn kv_key_lookup_keeps_the_legacy_literal_separator_boundary() {
        // With the ASCII fold and no separator equivalence, the boundary test
        // reads the `separators` bytes exactly as written, so a separator
        // letter's other case is an ordinary key byte rather than a boundary.
        let mut literal = kv_lookup_spec(vec!["key".to_owned()], KeyMatch::Segment, true);
        if let RuleSpecKind::Kv { separators, .. } = &mut literal.kind {
            *separators = "s".to_owned();
        }
        let literal = compile(vec![literal]);
        assert_eq!(scrub(&literal, "xskey=1"), "xskey=***");
        assert_eq!(scrub(&literal, "xSkey=1"), "xSkey=1");

        // Equivalence is what asks for the shared, folded separator mask.
        let mut equivalent = kv_lookup_spec(vec!["key".to_owned()], KeyMatch::Segment, true);
        if let RuleSpecKind::Kv {
            separators,
            separator_equivalence,
            ..
        } = &mut equivalent.kind
        {
            *separators = "s".to_owned();
            *separator_equivalence = true;
        }
        let equivalent = compile(vec![equivalent]);
        assert_eq!(scrub(&equivalent, "xskey=1"), "xskey=***");
        assert_eq!(scrub(&equivalent, "xSkey=1"), "xSkey=***");
    }

    #[test]
    fn kv_exact_key_match_honours_separator_equivalence() {
        // `exact` key matching accepts any configured separator spelling of
        // the whole key token, so one registration covers the dash and the
        // underscore a caller's metadata actually carries.
        let mut spec = kv_lookup_spec(
            vec![
                "set-cookie".to_owned(),
                "x-csrf-token".to_owned(),
                "cookie".to_owned(),
            ],
            KeyMatch::Exact,
            true,
        );
        if let RuleSpecKind::Kv {
            separators,
            separator_equivalence,
            ..
        } = &mut spec.kind
        {
            *separators = "._-".to_owned();
            *separator_equivalence = true;
        }
        let redactor = compile(vec![spec]);
        assert_eq!(
            scrub(
                &redactor,
                "set-cookie=1&set_cookie=2&x_csrf_token=3&cookie=4"
            ),
            "set-cookie=***&set_cookie=***&x_csrf_token=***&cookie=***"
        );
        // The key token is still the whole key: a registration glued into a
        // longer token stays untouched, whatever the separator spelling.
        assert_eq!(
            scrub(
                &redactor,
                "cookie_banner=5&cookie_consent=6&mycookie=7&x-set-cookie=8"
            ),
            "cookie_banner=5&cookie_consent=6&mycookie=7&x-set-cookie=8"
        );
    }

    #[test]
    fn kv_exact_key_match_folds_unicode_before_separator_equivalence() {
        let mut spec = kv_lookup_spec(vec!["a_b".to_owned()], KeyMatch::Exact, true);
        if let RuleSpecKind::Kv {
            separators,
            separator_equivalence,
            case_fold,
            ..
        } = &mut spec.kind
        {
            *separators = "k_".to_owned();
            *separator_equivalence = true;
            *case_fold = KeyCaseFold::Unicode;
        }
        let redactor = compile(vec![spec]);
        // The Kelvin sign folds to the configured `k` separator before the
        // suffix trie canonicalizes it, including its raw-byte width change.
        assert_eq!(
            scrub(&redactor, "aKb=1&akb=2&aKb=3&a_b=4&a-b=5"),
            "aKb=***&akb=***&aKb=***&a_b=***&a-b=5"
        );
    }

    #[test]
    fn kv_exact_key_match_and_separator_equivalence_keep_each_anchors_geometry() {
        // An `exact` key match resolves the whole key token, so the anchor
        // judges the matched key's own start and a separator spelling never
        // moves it.
        let make = |anchors: Vec<Anchor>| {
            let mut spec = kv_lookup_spec(
                vec!["set-cookie".to_owned(), "x-csrf-token".to_owned()],
                KeyMatch::Exact,
                true,
            );
            if let RuleSpecKind::Kv {
                separators,
                separator_equivalence,
                anchors: spec_anchors,
                allow_spaces,
                quote_modes,
                ..
            } = &mut spec.kind
            {
                *separators = "._-".to_owned();
                *separator_equivalence = true;
                *spec_anchors = anchors;
                *allow_spaces = true;
                *quote_modes = vec![QuoteMode::Single, QuoteMode::Double, QuoteMode::Unquoted];
            }
            compile(vec![spec])
        };

        let query = make(vec![Anchor::Query]);
        assert_eq!(scrub(&query, "?set_cookie=1"), "?set_cookie=***");
        assert_eq!(scrub(&query, "&x_csrf_token=2"), "&x_csrf_token=***");
        // The key resolves, but the byte before it is not a query anchor.
        assert_eq!(scrub(&query, "x/set_cookie=3"), "x/set_cookie=3");

        let conninfo = make(vec![Anchor::Conninfo]);
        assert_eq!(scrub(&conninfo, "set_cookie=1"), "set_cookie=***");
        assert_eq!(
            scrub(&conninfo, "host=db x_csrf_token=2"),
            "host=db x_csrf_token=***"
        );
        assert_eq!(scrub(&conninfo, "?set_cookie=3"), "?set_cookie=3");

        let header = make(vec![Anchor::Header]);
        assert_eq!(scrub(&header, "set_cookie=1"), "set_cookie=***");
        assert_eq!(
            scrub(&header, "Host: a\nSet_Cookie: 2"),
            "Host: a\nSet_Cookie: ***"
        );
        assert_eq!(scrub(&header, "?set_cookie=3"), "?set_cookie=3");

        let json = make(vec![Anchor::Json]);
        assert_eq!(
            scrub(&json, "{\"set_cookie\": \"4\"}"),
            "{\"set_cookie\": \"***\"}"
        );
        assert_eq!(
            scrub(&json, "{'x_csrf_token': '5'}"),
            "{'x_csrf_token': '***'}"
        );
        assert_eq!(scrub(&json, "set_cookie=6"), "set_cookie=6");
    }

    #[test]
    fn kv_key_lookup_skips_a_delimiter_with_no_key_room_before_it() {
        // `key_end` can land exactly on `consumed`: a leading `=`/`:`, a
        // leading quote the key adjustment strips, or leading spaces under
        // `allow_spaces`. Nothing can match in an empty key region, and the
        // empty region must not be read backwards into the text before it.
        let redactor = compile(vec![kv_lookup_spec(
            vec!["password".to_owned()],
            KeyMatch::Exact,
            true,
        )]);
        assert_eq!(scrub(&redactor, "=x"), "=x");
        assert_eq!(scrub(&redactor, ":x"), ":x");
        assert_eq!(scrub(&redactor, "\"=x"), "\"=x");
        // A real pair right after the empty one still resolves.
        assert_eq!(scrub(&redactor, "=password=x"), "=password=***");

        let mut spaced = kv_lookup_spec(vec!["password".to_owned()], KeyMatch::Exact, true);
        if let RuleSpecKind::Kv { allow_spaces, .. } = &mut spaced.kind {
            *allow_spaces = true;
        }
        let spaced = compile(vec![spaced]);
        assert_eq!(scrub(&spaced, "  =x"), "  =x");
        assert_eq!(scrub(&spaced, "password = x"), "password = ***");
    }

    #[test]
    fn kv_anchors_evaluate_at_enclosing_key_token_start() {
        let make =
            |key_match: KeyMatch, separators: &str, anchors: Vec<Anchor>, preserve_key: bool| {
                compile(vec![rule(
                    "k",
                    RuleSpecKind::Kv {
                        keys: vec!["key".to_owned()],
                        key_match,
                        separators: separators.to_owned(),
                        anchors,
                        allow_spaces: true,
                        split_camel_case: false,
                        separator_equivalence: false,
                        case_fold: KeyCaseFold::Ascii,
                        quote_modes: vec![
                            QuoteMode::Single,
                            QuoteMode::Double,
                            QuoteMode::JsonEscaped,
                            QuoteMode::Unquoted,
                        ],
                        case_insensitive: true,
                        preserve_key,
                    },
                )])
            };

        for key_match in [KeyMatch::Segment, KeyMatch::Substring] {
            let unanchored = make(key_match, "._-", Vec::new(), true);

            let query = make(key_match, "._-", vec![Anchor::Query], true);
            for (input, expected) in [
                ("?api_key=1", "?api_key=***"),
                ("&x-api-key=1", "&x-api-key=***"),
                ("api_key=1", "api_key=***"),
                ("?key=1", "?key=***"),
            ] {
                assert_eq!(
                    scrub(&query, input),
                    expected,
                    "{key_match:?} query {input}"
                );
                assert_eq!(scrub(&query, input), scrub(&unanchored, input));
            }
            for rejected in ["foo api_key=1", "!api_key=1"] {
                assert_eq!(
                    scrub(&query, rejected),
                    rejected,
                    "{key_match:?} query reject {rejected}"
                );
            }

            let conninfo = make(key_match, "._-", vec![Anchor::Conninfo], true);
            for (input, expected) in [
                ("api_key=1", "api_key=***"),
                ("host=db api_key=1", "host=db api_key=***"),
                ("a=b;api_key=1", "a=b;api_key=***"),
            ] {
                assert_eq!(
                    scrub(&conninfo, input),
                    expected,
                    "{key_match:?} conninfo {input}"
                );
                assert_eq!(scrub(&conninfo, input), scrub(&unanchored, input));
            }
            assert_eq!(scrub(&conninfo, "?api_key=1"), "?api_key=1");

            let json = make(key_match, "._-", vec![Anchor::Json], true);
            for (input, expected) in [
                (r#"{"api_key": "1"}"#, r#"{"api_key": "***"}"#),
                ("{'api_key': '1'}", "{'api_key': '***'}"),
                (r#"\"api_key\": \"1\""#, r#"\"api_key\": \"***\""#),
                (r#"{"key": "1"}"#, r#"{"key": "***"}"#),
            ] {
                assert_eq!(scrub(&json, input), expected, "{key_match:?} json {input}");
                assert_eq!(scrub(&json, input), scrub(&unanchored, input));
            }
            for rejected in ["?api_key=1", r#"api_key": "1""#, r#""not api_key": "1""#] {
                assert_eq!(
                    scrub(&json, rejected),
                    rejected,
                    "{key_match:?} json reject {rejected}"
                );
            }

            let header = make(key_match, "._-", vec![Anchor::Header], true);
            for (input, expected) in [
                ("x-api-key: 1", "x-api-key: ***"),
                ("Host: a\nx-api-key: 1", "Host: a\nx-api-key: ***"),
                ("  x-api-key: 1", "  x-api-key: ***"),
            ] {
                assert_eq!(
                    scrub(&header, input),
                    expected,
                    "{key_match:?} header {input}"
                );
                assert_eq!(scrub(&header, input), scrub(&unanchored, input));
            }
            for rejected in ["?x-api-key=1", r#""x-api-key": "1""#] {
                assert_eq!(
                    scrub(&header, rejected),
                    rejected,
                    "{key_match:?} header reject {rejected}"
                );
            }

            // Replacement geometry keeps Candidate.start at the matched key suffix.
            let drop_key = make(key_match, "._-", vec![Anchor::Query], false);
            let drop_unanchored = make(key_match, "._-", Vec::new(), false);
            assert_eq!(scrub(&drop_key, "?api_key=1"), "?api_***");
            assert_eq!(
                scrub(&drop_key, "?api_key=1"),
                scrub(&drop_unanchored, "?api_key=1")
            );
            assert_eq!(
                drop_key.find_spans("?api_key=1", true).expect("scan runs"),
                drop_unanchored
                    .find_spans("?api_key=1", true)
                    .expect("scan runs")
            );
        }

        // Non-separator prefix matches substring but not segment.
        let sub_query = make(KeyMatch::Substring, "._-", vec![Anchor::Query], true);
        let seg_query = make(KeyMatch::Segment, "._-", vec![Anchor::Query], true);
        assert_eq!(scrub(&sub_query, "?mykey=1"), "?mykey=***");
        assert_eq!(scrub(&seg_query, "?mykey=1"), "?mykey=1");

        // Exact matching remains unchanged: whole token only.
        let exact_query = make(KeyMatch::Exact, "._-", vec![Anchor::Query], true);
        let exact_json = make(KeyMatch::Exact, "._-", vec![Anchor::Json], true);
        assert_eq!(scrub(&exact_query, "?key=1"), "?key=***");
        assert_eq!(scrub(&exact_query, "?api_key=1"), "?api_key=1");
        assert_eq!(scrub(&exact_json, r#"{"key": "1"}"#), r#"{"key": "***"}"#);
        assert_eq!(
            scrub(&exact_json, r#"{"api_key": "1"}"#),
            r#"{"api_key": "1"}"#
        );

        // A custom `segment` separator joins the key path the anchor judges,
        // but `Exact` still sees only its own token.
        let seg_slash_query = make(KeyMatch::Segment, "/", vec![Anchor::Query], true);
        let seg_slash_json = make(KeyMatch::Segment, "/", vec![Anchor::Json], true);
        let seg_slash_header = make(KeyMatch::Segment, "/", vec![Anchor::Header], true);
        let seg_slash_unanchored = make(KeyMatch::Segment, "/", Vec::new(), true);
        for (redactor, input, expected) in [
            (&seg_slash_query, "?foo/key=1", "?foo/key=***"),
            (
                &seg_slash_json,
                r#"{"foo/key": "1"}"#,
                r#"{"foo/key": "***"}"#,
            ),
            (&seg_slash_header, "x/api/key: 1", "x/api/key: ***"),
        ] {
            assert_eq!(scrub(redactor, input), expected, "segment / {input}");
            assert_eq!(scrub(redactor, input), scrub(&seg_slash_unanchored, input));
        }
        assert_eq!(scrub(&seg_slash_query, "bar foo/key=1"), "bar foo/key=1");
        assert_eq!(
            scrub(&seg_slash_query, "https://host/api/key=1"),
            "https://host/api/key=1"
        );
        let exact_slash = make(KeyMatch::Exact, "/", vec![Anchor::Query], true);
        assert_eq!(scrub(&exact_slash, "?foo/key=1"), "?foo/key=1");

        // The token walk is ASCII, so a non-ASCII prefix is outside the
        // anchor contract (`Boundary::excludes` documents the same scope):
        // the anchored rule leaves it alone, the unanchored one masks it.
        let json_anchored = make(KeyMatch::Segment, "._-", vec![Anchor::Json], true);
        let json_unanchored = make(KeyMatch::Segment, "._-", Vec::new(), true);
        assert_eq!(
            scrub(&json_anchored, r#"{"clé_api_key": "1"}"#),
            r#"{"clé_api_key": "1"}"#
        );
        assert_eq!(
            scrub(&json_unanchored, r#"{"clé_api_key": "1"}"#),
            r#"{"clé_api_key": "***"}"#
        );
    }

    #[test]
    fn kv_substring_matches_prefix_middle_and_suffix_stems() {
        let make =
            |keys: Vec<&str>, anchors: Vec<Anchor>, case_insensitive: bool, preserve_key: bool| {
                compile(vec![rule(
                    "kv",
                    RuleSpecKind::Kv {
                        keys: keys.into_iter().map(str::to_owned).collect(),
                        key_match: KeyMatch::Substring,
                        separators: "._-".to_owned(),
                        anchors,
                        allow_spaces: true,
                        split_camel_case: false,
                        separator_equivalence: false,
                        case_fold: KeyCaseFold::Ascii,
                        quote_modes: vec![
                            QuoteMode::Single,
                            QuoteMode::Double,
                            QuoteMode::JsonEscaped,
                            QuoteMode::Unquoted,
                        ],
                        case_insensitive,
                        preserve_key,
                    },
                )])
            };

        let conninfo = make(
            vec!["auth", "password", "key"],
            vec![Anchor::Conninfo, Anchor::Query],
            true,
            true,
        );
        for (input, expected) in [
            ("auth_foo=SuperSecretPw", "auth_foo=***"),
            ("password_hash=SuperSecretPw", "password_hash=***"),
            ("my_auth_bar=SuperSecretPw", "my_auth_bar=***"),
            ("?keyspace=SuperSecretPw&ok=1", "?keyspace=***&ok=1"),
            (
                "host=db PASSWORD_HASH='s3 cr3t'",
                "host=db PASSWORD_HASH='***'",
            ),
            ("user_auth=SuperSecretPw", "user_auth=***"),
        ] {
            assert_eq!(scrub(&conninfo, input), expected, "{input}");
        }
        // A sensitive word in an earlier token must not taint a later unrelated key.
        assert_eq!(
            scrub(&conninfo, "auth foo=SuperSecretPw"),
            "auth foo=SuperSecretPw"
        );
        assert_eq!(
            scrub(&conninfo, "password other_field=SuperSecretPw"),
            "password other_field=SuperSecretPw"
        );

        let json = make(vec!["key", "auth"], vec![Anchor::Json], true, true);
        assert_eq!(
            scrub(&json, r#"{"keyspace": "SuperSecretPw"}"#),
            r#"{"keyspace": "***"}"#
        );
        assert_eq!(
            scrub(&json, r#"{"my_auth_id": "SuperSecretPw"}"#),
            r#"{"my_auth_id": "***"}"#
        );
        assert_eq!(
            scrub(&json, r#"\"keyspace\": \"SuperSecretPw\""#),
            r#"\"keyspace\": \"***\""#
        );
        assert_eq!(
            scrub(&json, r#"{"not keyspace": "SuperSecretPw"}"#),
            r#"{"not keyspace": "SuperSecretPw"}"#
        );

        let header = make(vec!["auth"], vec![Anchor::Header], true, true);
        assert_eq!(
            scrub(&header, "X-Auth-User: SuperSecretPw"),
            "X-Auth-User: ***"
        );
        assert_eq!(
            scrub(&header, "Host: a\nAuth-Meta: SuperSecretPw"),
            "Host: a\nAuth-Meta: ***"
        );

        // Replacement geometry with preserve_key=false and Drop starts at the
        // earliest-longest matched substring inside the enclosing key token.
        let drop_key = make(vec!["key", "api_key"], vec![Anchor::Query], true, false);
        assert_eq!(scrub(&drop_key, "?keyspace=1"), "?***");
        assert_eq!(scrub(&drop_key, "?my_keyspace=1"), "?my_***");
        assert_eq!(scrub(&drop_key, "?my_api_key_v2=1"), "?my_***");

        let mut drop_spec = kv_lookup_spec(
            vec!["abc".to_owned(), "abcd".to_owned()],
            KeyMatch::Substring,
            true,
        );
        drop_spec.replace = Some(Replace::Drop);
        let drop_redactor = compile(vec![drop_spec]);
        assert_eq!(scrub(&drop_redactor, "xabcdy=1"), "x");
        assert_eq!(scrub(&drop_redactor, "xabcy=1"), "x");

        // Case sensitivity is honoured.
        let sensitive = make(vec!["Auth"], vec![Anchor::Conninfo], false, true);
        assert_eq!(scrub(&sensitive, "auth_foo=1"), "auth_foo=1");
        assert_eq!(scrub(&sensitive, "Auth_foo=1"), "Auth_foo=***");

        // Non-ASCII configured keys match at any offset inside their token,
        // while ASCII-only rules keep ASCII-scoped anchors.
        let unicode = make(vec!["clé"], vec![Anchor::Json, Anchor::Query], true, true);
        assert_eq!(
            scrub(&unicode, r#"{"clé_hash": "1"}"#),
            r#"{"clé_hash": "***"}"#
        );
        assert_eq!(scrub(&unicode, "?my_clé_hash=1"), "?my_clé_hash=***");
        assert_eq!(scrub(&unicode, "?CLÉ_hash=1"), "?CLÉ_hash=1");
        assert_eq!(
            scrub(&json, r#"{"clé_keyspace": "1"}"#),
            r#"{"clé_keyspace": "1"}"#
        );

        // Allowlists and validators target the inner value on prefix/mid matches.
        let mut filtered = rule(
            "kv",
            RuleSpecKind::Kv {
                keys: vec!["password".to_owned()],
                key_match: KeyMatch::Substring,
                separators: "._-".to_owned(),
                anchors: vec![Anchor::Query],
                allow_spaces: false,
                quote_modes: vec![QuoteMode::Double, QuoteMode::Unquoted],
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        );
        filtered.allow_exact = vec!["public1".to_owned()];
        filtered.validator = Some(Validator::HasDigit);
        let filtered = compile(vec![filtered]);
        assert_eq!(
            scrub(
                &filtered,
                "?password_hash=public1&password_salt=nodigits&password_v2=secret9"
            ),
            "?password_hash=public1&password_salt=nodigits&password_v2=***"
        );

        // Adversarial long key + delimiter flood stays strictly linear.
        let long_key = format!(
            "?{}password{}={}",
            "a".repeat(20_000),
            "b".repeat(20_000),
            "secret"
        );
        let expected = format!("?{}password{}=***", "a".repeat(20_000), "b".repeat(20_000));
        assert_eq!(scrub(&conninfo, &long_key), expected);
    }

    #[test]
    fn kv_key_matching_options_are_the_key_matchers_own() {
        // The default fold is ASCII, so a Unicode case equivalent is simply a
        // different key...
        let ascii = compile(vec![kv_rule("password", &["password"])]);
        assert_eq!(scrub(&ascii, "password=secret"), "password=***");
        assert_eq!(scrub(&ascii, "PASSWORD=secret"), "PASSWORD=***");
        assert_eq!(scrub(&ascii, "paſsword=secret"), "paſsword=secret");

        // ...while `case_fold: Unicode` asks the shared engine for the same
        // simple folding `CompiledKeyMatcher` applies.
        let unicode = compile(vec![kv_key_options(
            &["password"],
            false,
            false,
            KeyCaseFold::Unicode,
        )]);
        assert_eq!(scrub(&unicode, "paſsword=secret"), "paſsword=***");
        assert_eq!(scrub(&unicode, "PASSWORD=secret"), "PASSWORD=***");
        assert_eq!(scrub(&unicode, "passwörd=secret"), "passwörd=secret");

        // The two segmentations compose exactly as they do on the standalone
        // matcher: a camelCase suffix and every separator spelling resolve to
        // one registered key.
        let composed = compile(vec![kv_key_options(
            &["api_key"],
            true,
            true,
            KeyCaseFold::Ascii,
        )]);
        for text in [
            "userApiKey=1",
            "x-api-key=1",
            "x.api.key=1",
            "x_api_key=1",
            "x-apiKey=1",
        ] {
            assert_eq!(scrub(&composed, text), text.replace("=1", "=***"), "{text}");
        }
        assert_eq!(scrub(&composed, "xapikey=1"), "xapikey=1");
        // A camelCase boundary may also start the key, which is what lets a
        // `segment` rule see `ApiKey` inside `userApiKey`.
        assert_eq!(scrub(&composed, "user_xApiKey=1"), "user_xApiKey=***");
    }

    // --- literals -----------------------------------------------------------

    #[test]
    fn literals_match_a_runtime_set_and_report_each_occurrence() {
        let redactor = compile(vec![literals("known", &["alpha-secret", "beta-secret"])]);
        let text = "x alpha-secret y beta-secret z";
        assert_eq!(scrub(&redactor, text), "x *** y *** z");
        assert_eq!(
            redactor.find_spans(text, true).expect("runs"),
            vec![
                SpanInfo {
                    start: 2,
                    end: 14,
                    rule: "known".to_owned(),
                    label: "known".to_owned(),
                },
                SpanInfo {
                    start: 17,
                    end: 28,
                    rule: "known".to_owned(),
                    label: "known".to_owned(),
                },
            ]
        );
        let report = redactor.scrub_report(text).expect("runs");
        assert_eq!(report.text, "x *** y *** z");
        assert_eq!(report.counts, vec![("known".to_owned(), 2)]);
        assert!(redactor.contains(text).expect("runs"));
        assert!(!redactor.contains("nothing here").expect("runs"));
    }

    #[test]
    fn literals_present_each_start_longest_first() {
        // Aho-Corasick reports matches by ascending end, which would present
        // `foo` (ending at 3) before `foo_bar` (ending at 7) and leave both as
        // survivors. Each start is presented longest first instead, so the
        // contained spelling is suppressed rather than reported beside it.
        let redactor = compile(vec![literals("known", &["foo", "foo_bar"])]);
        assert_eq!(
            redactor.find_spans("foo_bar", false).expect("runs"),
            vec![SpanInfo {
                start: 0,
                end: 7,
                rule: "known".to_owned(),
                label: "known".to_owned(),
            }]
        );
        assert_eq!(scrub(&redactor, "foo_bar foo"), "*** ***");
        // Widely separated matches are still reported when the horizon drains
        // the earlier start before the later hit arrives.
        let spread = format!("foo{}foo_bar", "x".repeat(40));
        assert_eq!(
            scrub(&redactor, &spread),
            format!("***{}***", "x".repeat(40))
        );
        // A match that starts inside another but extends past it is a partial
        // overlap, not a containment: it survives and the union is the whole
        // span.
        let overlapping = compile(vec![literals("known", &["foo", "o_bar"])]);
        assert_eq!(scrub(&overlapping, "foo_bar"), "***");
    }

    #[test]
    fn literal_horizon_bounds_pending_starts_on_match_dense_input() {
        let nested = ["a", "aa", "aaa", "aaaa", "aaaaa", "aaaaaa", "aaaaaaa"];
        let redactor = compile(vec![literals("known", &nested)]);
        let RuleKind::Literals(scan) = &redactor.rules[0].kind else {
            panic!("expected literal scan");
        };
        assert_eq!(scan.max_literal_bytes, 7);

        let text = "a".repeat(10_000);
        let mut peak_pending = 0usize;
        let mut emitted = 0usize;
        let mut last_start = 0usize;
        literal_candidates_with_pending_hook(
            scan,
            &text,
            0,
            false,
            &mut |candidate| {
                assert!(candidate.start >= last_start);
                last_start = candidate.start;
                emitted += 1;
                Verdict::Keep
            },
            |pending_len| {
                peak_pending = peak_pending.max(pending_len);
            },
        );
        // Deleting or inverting the mid-scan horizon drain lets `pending` grow
        // to all 10,000 starts instead of staying inside the active window.
        assert!(
            peak_pending <= scan.max_literal_bytes + 1,
            "peak pending starts {peak_pending} exceeded horizon bound {}",
            scan.max_literal_bytes + 1
        );
        assert_eq!(emitted, 10_000 * 7 - 21);
    }

    #[test]
    fn literals_a_rejected_longer_literal_never_hides_a_shorter_one() {
        // The exemption declares `foo_bar` safe, not the `foo` inside it: a
        // non-consuming rejection leaves the shorter literal enumerable.
        let mut allowed = literals("known", &["foo", "foo_bar"]);
        allowed.allow_exact = vec!["foo_bar".to_owned()];
        assert_eq!(scrub(&compile(vec![allowed]), "foo_bar"), "***_bar");

        let mut validated = literals("known", &["AB12", "ABCD"]);
        validated.validator = Some(Validator::HasDigit);
        assert_eq!(scrub(&compile(vec![validated]), "ABCD AB12"), "ABCD ***");
    }

    #[test]
    fn literals_can_carry_a_comma_with_the_geo_validator() {
        // The one validator with a linearity constraint refuses an unbounded
        // comma-bearing capture on prefix/context/segment; a literal capture
        // is a compile-time constant, so it compiles and validates as written.
        let mut spec = literals("geo", &["1,2", "91,0"]);
        spec.validator = Some(Validator::GeoCoordinates);
        let redactor = compile(vec![spec]);
        assert_eq!(scrub(&redactor, "at 1,2 and 91,0"), "at *** and 91,0");
    }

    #[test]
    fn literals_partial_overlaps_union_into_one_fail_closed_span() {
        let redactor = compile(vec![literals("known", &["foo_bar", "bar_baz"])]);
        assert_eq!(scrub(&redactor, "foo_bar_baz"), "***");
        assert_eq!(
            redactor.find_spans("foo_bar_baz", true).expect("runs"),
            vec![SpanInfo {
                start: 0,
                end: 11,
                rule: "known".to_owned(),
                label: "known".to_owned(),
            }]
        );
    }

    #[test]
    fn literals_boundaries_anchor_each_occurrence() {
        let mut redactor = literals("known", &["secret"]);
        if let RuleSpecKind::Literals { left, right, .. } = &mut redactor.kind {
            *left = Boundary::Token;
            *right = Boundary::Token;
        }
        let redactor = compile(vec![redactor]);
        assert_eq!(
            scrub(&redactor, "secret secretive xsecret secret-suffix"),
            "*** secretive xsecret secret-suffix"
        );

        // The `exclude` boundary refuses a literal glued to any class member.
        let mut excluded = literals("digits", &["42"]);
        if let RuleSpecKind::Literals { left, .. } = &mut excluded.kind {
            *left = Boundary::Exclude(custom("0123456789x"));
        }
        assert_eq!(scrub(&compile(vec![excluded]), "142 42 x42"), "142 *** x42");
    }

    #[test]
    fn literals_case_insensitive_folds_ascii_only() {
        let mut folded = literals("known", &["TeSt", "vÉ"]);
        if let RuleSpecKind::Literals {
            case_insensitive, ..
        } = &mut folded.kind
        {
            *case_insensitive = true;
        }
        let redactor = compile(vec![folded]);
        assert_eq!(scrub(&redactor, "test TEST vé VÉ"), "*** *** vé ***");
    }

    #[test]
    fn literals_automaton_is_a_contiguous_nfa() {
        // The automaton kind is a memory contract, not an implementation
        // detail: a dense DFA's table is sized for every byte in every state,
        // which a runtime literal set must not be allowed to allocate.
        let redactor = compile(vec![literals("known", &["alpha-secret", "beta-secret"])]);
        match &redactor.rules[0].kind {
            RuleKind::Literals(scan) => {
                assert_eq!(scan.automaton.kind(), AhoCorasickKind::ContiguousNFA);
                assert_eq!(scan.max_literal_bytes, "alpha-secret".len());
            }
            other => panic!(
                "a literals rule compiled as {}",
                std::any::type_name_of_val(other)
            ),
        }
    }

    #[test]
    fn literals_refuse_an_empty_set_and_empty_entries() {
        let empty = CompiledRedactor::compile(vec![literals("known", &[])], None, None)
            .err()
            .expect("an empty set is refused");
        assert!(empty.message().contains("literals must be non-empty"));
        let blank = CompiledRedactor::compile(vec![literals("known", &["a", ""])], None, None)
            .err()
            .expect("an empty entry is refused");
        assert!(
            blank
                .message()
                .contains("literal entries must be non-empty")
        );
    }

    #[test]
    fn literals_charge_the_spec_budget_before_deduplication() {
        // Two 40 KiB spellings deduplicate to one, but the budget weighs the
        // configured set as written: 80 KiB is past `MAX_SPEC_BYTES`.
        let long = "a".repeat(40_000);
        let doubled = CompiledRedactor::compile(
            vec![literals("known", &[long.as_str(), long.as_str()])],
            None,
            None,
        )
        .err()
        .expect("a doubled literal set is over budget");
        assert!(doubled.message().contains("budget"));
        // One spelling of the same size compiles, and deduplication keeps a
        // repeated set a single pattern.
        let single = compile(vec![literals("known", &[long.as_str()])]);
        assert_eq!(single.find_spans("x", false).expect("runs"), Vec::new());
        let repeated = compile(vec![literals("known", &["ab", "ab", "abc"])]);
        assert_eq!(scrub(&repeated, "abc ab"), "*** ***");
    }

    #[test]
    fn literals_define_no_capture_so_mask_capture_is_refused() {
        let mut spec = literals("known", &["foo"]);
        spec.replace = Some(Replace::MaskCapture("***".to_owned()));
        let error = CompiledRedactor::compile(vec![spec], None, None)
            .err()
            .expect("mask_capture needs a capture");
        assert!(error.message().contains("mask_capture"));
    }

    #[test]
    fn literals_are_detected_through_an_evasion_fold() {
        let redactor = compile(vec![literals("known", &["alphasecret"])]);
        let text = "alpha\u{200b}secret";
        assert_eq!(scrub(&redactor, text), text);
        let folded = redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs");
        assert_eq!(folded, "***");
        assert!(
            redactor
                .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("runs")
        );
    }

    #[test]
    fn literals_allowlists_read_the_original_lane_in_a_folded_scan() {
        // The fold reveals the literal; the exemption reads the candidate
        // projected back onto the original text, so the invisible-joined
        // spelling is the one an operator can exempt.
        let mut spec = literals("known", &["abc"]);
        spec.allow_exact = vec!["a\u{200b}bc".to_owned()];
        let redactor = compile(vec![spec]);
        let text = "a\u{200b}bc";
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("runs"),
            text
        );
        assert!(
            !redactor
                .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("runs")
        );
    }

    // --- url rules ----------------------------------------------------------

    pub(super) fn url_rule(name: &str, schemes: &[&str], allow_hosts: &[&str]) -> RuleSpec {
        rule(
            name,
            RuleSpecKind::Url {
                schemes: schemes.iter().map(|scheme| (*scheme).to_owned()).collect(),
                allow_hosts: allow_hosts.iter().map(|host| (*host).to_owned()).collect(),
            },
        )
    }

    #[test]
    fn a_url_rule_redacts_each_whole_token_across_every_scan_path() {
        let redactor = compile(vec![url_rule("link", &["http", "https"], &[])]);
        let text = "GET https://example.com/a?b=1#c then http://other.test/x";
        assert_eq!(scrub(&redactor, text), "GET *** then ***");

        let spans = redactor.find_spans(text, true).expect("runs");
        assert_eq!(spans.len(), 2);
        assert_eq!(
            spans
                .iter()
                .map(|span| (&text[span.start..span.end], span.label.as_str()))
                .collect::<Vec<_>>(),
            [
                ("https://example.com/a?b=1#c", "link"),
                ("http://other.test/x", "link")
            ]
        );
        // The unresolved span report is the same two candidates.
        assert_eq!(
            redactor
                .find_spans(text, false)
                .expect("runs")
                .iter()
                .map(|span| span.start)
                .collect::<Vec<_>>(),
            spans.iter().map(|span| span.start).collect::<Vec<_>>()
        );

        let report = redactor.scrub_report(text).expect("runs");
        assert_eq!(report.text, scrub(&redactor, text));
        assert_eq!(report.counts, [("link".to_owned(), 2)]);
        assert_eq!(report.spans.len(), 2);

        assert!(redactor.contains(text).expect("runs"));
        assert_eq!(redactor.matched_labels(text).expect("runs"), ["link"]);
        assert!(!redactor.contains("nothing to see").expect("runs"));
    }

    #[test]
    fn a_url_rule_redacts_credentialed_urls_whole() {
        let redactor = compile(vec![url_rule("link", &["https"], &[])]);
        let text = "https://admin:hunter2@docs.example.com/path";
        assert_eq!(scrub(&redactor, text), "***");
    }

    #[test]
    fn url_host_exemptions_skip_only_the_named_hosts() {
        let redactor = compile(vec![url_rule(
            "link",
            &["https"],
            &["docs.example.com", "*.internal.test", "[2001:db8::1]"],
        )]);
        // Exempt hosts stay in the clear, whole token and all.
        for kept in [
            "see https://docs.example.com/a?b=1 now",
            "see https://docs.example.com/redirect?u=https://evil.test/x now",
            "see https://DOCS.Example.com./ now",
            "see https://a.internal.test/x now",
            "see https://a.b.internal.test/x now",
            "see https://[2001:db8::1]:8443/x now",
        ] {
            assert_eq!(scrub(&redactor, kept), kept, "{kept:?}");
            assert!(!redactor.contains(kept).expect("runs"), "{kept:?}");
        }
        // A bare wildcard domain, a suffix spoof, and an unlisted host are
        // not exempt.
        for redacted in [
            "see https://internal.test/x now",
            "see https://docs.example.com.evil.com/x now",
            "see https://evil-docs.example.com/x now",
            "see https://docs.example.com@evil.test/x now",
        ] {
            assert_eq!(scrub(&redactor, redacted), "see *** now", "{redacted:?}");
        }
    }

    #[test]
    fn url_host_exemptions_refuse_percent_encoded_authorities() {
        let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
        for (text, expected) in [
            ("https://docs.example.com%2eevil.test/x", "***"),
            ("https://docs.example.com.%2eevil.test/x", "***"),
            ("https://docs.example.com:80%2fevil.test/x", "***"),
            (
                "https://docs.example.com:8080%2f/path?token=SECRET123",
                "***",
            ),
            ("https://docs.example.com:8080O?token=SECRET123", "***"),
            ("https://docs.example.com|x?token=SECRET123", "***"),
            ("https://a%61.com|x?token=SECRET123", "***"),
            ("https://docs.example.com:/path?token=SECRET123", "***"),
        ] {
            assert_eq!(scrub(&redactor, text), expected, "{text:?}");
            assert!(redactor.contains(text).expect("runs"), "{text:?}");
        }
        let path_percent = "https://docs.example.com/a%ZZ?q=%#%";
        assert_eq!(scrub(&redactor, path_percent), path_percent);
        assert!(!redactor.contains(path_percent).expect("runs"));
    }

    #[test]
    fn url_host_exemptions_refuse_a_non_ascii_authority_prefix() {
        let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
        for (text, expected) in [
            (
                "https://docs.example.com\u{200b}.evil.test/secret",
                "***\u{200b}.evil.test/secret",
            ),
            (
                "https://docs.example.com.\u{200b}.evil.test/secret",
                "***.\u{200b}.evil.test/secret",
            ),
        ] {
            assert_eq!(scrub(&redactor, text), expected, "{text:?}");
            assert!(redactor.contains(text).expect("runs"), "{text:?}");
        }

        // Non-ASCII path text is outside the authority and does not change an
        // honest host exemption.
        let honest = "https://docs.example.com/café";
        assert_eq!(scrub(&redactor, honest), honest);
        assert!(!redactor.contains(honest).expect("runs"));
    }

    #[test]
    fn url_host_exemptions_never_cover_userinfo() {
        let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
        // The host is exempt, but the credentials beside it are not, so the
        // whole token is redacted.
        for text in [
            "https://admin:hunter2@docs.example.com/",
            "https://token@docs.example.com/",
        ] {
            assert_eq!(scrub(&redactor, text), "***", "{text:?}");
        }
        assert_eq!(
            scrub(&redactor, "https://docs.example.com/"),
            "https://docs.example.com/"
        );
    }

    #[test]
    fn url_host_exemptions_read_the_original_lane_in_a_folded_scan() {
        const MODE: fold_impl::Mode = fold_impl::Mode::AsciiPrintable;
        // The fold joins an invisible scalar and reveals the allowlisted
        // host; the exemption is judged on the original text, where the host
        // is not the one the operator named, so the URL is still redacted.
        let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
        let spoofed = "https://docs.exa\u{200b}mple.com/secret";
        assert_eq!(
            redactor
                .scrub_folded(spoofed, MODE, false, None)
                .expect("runs"),
            "***"
        );
        assert!(
            redactor
                .contains_folded(spoofed, MODE, false, None)
                .expect("runs")
        );
        assert_eq!(
            redactor
                .matched_labels_folded(spoofed, MODE, false, None)
                .expect("runs"),
            ["link"]
        );
        let spans = redactor
            .find_spans_folded(spoofed, MODE, false, None, true)
            .expect("runs");
        assert_eq!(
            geometry(&spans),
            [(0, spoofed.chars().count())],
            "the report covers the whole original token"
        );
        let unresolved = redactor
            .find_spans_folded(spoofed, MODE, false, None, false)
            .expect("runs");
        assert_eq!(
            geometry(&unresolved),
            [
                (0, spoofed.chars().count()),
                (0, "https://docs.exa".chars().count()),
            ],
            "unresolved reporting keeps the folded token and the raw prefix"
        );
        // An allowlisted prefix must not exempt a different folded host. The
        // original parse stops at the invisible scalar, before `.evil.com`,
        // so it does not describe the whole projected candidate.
        let suffix_spoof = "https://docs.example.com\u{200b}.evil.com/secret";
        assert_eq!(
            redactor
                .scrub_folded(suffix_spoof, MODE, false, None)
                .expect("runs"),
            "***"
        );
        assert!(
            redactor
                .contains_folded(suffix_spoof, MODE, false, None)
                .expect("runs")
        );
        // The same fold leaves an honest exempt URL alone.
        let honest = "https://docs.example.com/secret";
        assert_eq!(
            redactor
                .scrub_folded(honest, MODE, false, None)
                .expect("runs"),
            honest
        );
        assert!(
            redactor
                .matched_labels_folded(honest, MODE, false, None)
                .expect("runs")
                .is_empty()
        );
    }

    #[test]
    fn folded_only_url_matches_do_not_exempt_an_unparsable_original() {
        const MODE: fold_impl::Mode = fold_impl::Mode::AsciiPrintable;
        let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
        // The fold removes the invisible scalar and reveals an allowlisted
        // URL. The original does not parse as that URL, so detection must fail
        // closed rather than exempting it or projecting without offsets.
        let spoofed = "h\u{200b}ttps://docs.example.com/secret";
        assert!(
            redactor
                .contains_folded(spoofed, MODE, false, None)
                .expect("runs")
        );
        assert_eq!(
            redactor
                .matched_labels_folded(spoofed, MODE, false, None)
                .expect("runs"),
            ["link"]
        );
        assert_eq!(
            redactor
                .scrub_folded(spoofed, MODE, false, None)
                .expect("runs"),
            "***"
        );
    }

    #[test]
    fn url_allow_exact_still_exempts_a_whole_credentialed_token() {
        // `allow_hosts` refuses userinfo by design; the reviewed spelling for
        // one exact credentialed URL stays `allow_exact`.
        let mut spec = url_rule("link", &["https"], &["docs.example.com"]);
        spec.allow_exact = vec!["https://admin:hunter2@docs.example.com/".to_owned()];
        let redactor = compile(vec![spec]);
        let text = "https://admin:hunter2@docs.example.com/";
        assert_eq!(scrub(&redactor, text), text);
        assert!(!redactor.contains(text).expect("runs"));
    }

    #[test]
    fn url_rules_define_no_capture_and_refuse_a_validator() {
        let mut masked = url_rule("link", &["https"], &[]);
        masked.replace = Some(Replace::MaskCapture("***".to_owned()));
        assert!(refuses(vec![masked]).contains("mask_capture"));

        let mut validated = url_rule("link", &["https"], &[]);
        validated.validator = Some(Validator::Ipv4);
        let error = CompiledRedactor::compile(vec![validated], None, None)
            .err()
            .expect("a url rule refuses a validator");
        assert_eq!(error.kind(), RedactorErrorKind::Refused);
        assert!(
            error
                .message()
                .contains("validator is not allowed on a url rule")
        );
    }

    #[test]
    fn url_rules_refuse_an_invalid_scheme_or_host_in_the_rule_context() {
        assert!(refuses(vec![url_rule("link", &[], &[])]).contains("rule link: schemes"));
        assert!(
            refuses(vec![url_rule(
                "link",
                &["https"],
                &["https://docs.example.com"]
            )])
            .contains("rule link: allow_hosts entry")
        );
    }

    #[test]
    fn url_specs_are_charged_against_the_redactor_budget() {
        // The scanner's own byte charge reaches the redactor's budget: one
        // entry that fills the whole budget leaves nothing for the rule.
        let long = "a".repeat(MAX_SPEC_BYTES);
        assert!(refuses(vec![url_rule("link", &["https"], &[long.as_str()])]).contains("budget"));
    }

    #[test]
    fn a_url_rule_converges_across_rounds() {
        // Stage 1 spells a URL and stage 0 redacts URLs, so the pair needs a
        // second pass to reach the fixed point.
        fn specs() -> Vec<RuleSpec> {
            let mut drop = url_rule("link", &["http", "https"], &[]);
            drop.stage = 0;
            drop.replace = Some(Replace::Drop);
            let mut spell = literals("origin", &["PLACEHOLDER"]);
            spell.stage = 1;
            spell.replace = Some(Replace::Literal("http://b.test".to_owned()));
            vec![drop, spell]
        }

        assert_eq!(
            scrub(&with_rounds(specs(), 1), "PLACEHOLDER"),
            "http://b.test",
            "one round sees the origin, not the URL it spells"
        );
        assert_eq!(scrub(&with_rounds(specs(), 2), "PLACEHOLDER"), "");
    }

    #[test]
    fn a_self_idempotent_url_replacement_charges_one_span_across_rounds() {
        // Round 1 matches the URL the rule itself wrote; the replacement is
        // byte-identical, so the round records nothing and charges no second
        // `max_spans`.
        let mut spec = url_rule("link", &["https"], &[]);
        spec.replace = Some(Replace::Literal("https://masked.test".to_owned()));
        let options = CompiledRedactorOptions {
            max_rounds: 2,
            max_spans: Some(1),
            ..CompiledRedactorOptions::default()
        };
        let redactor =
            CompiledRedactor::compile_with_options(vec![spec], options).expect("compiles");
        let text = "https://secret.test/path";
        assert_eq!(scrub(&redactor, text), "https://masked.test");

        let report = redactor.scrub_report(text).expect("runs");
        assert_eq!(report.text, "https://masked.test");
        assert_eq!(report.counts, [("link".to_owned(), 1)]);
        assert_eq!(report.spans.len(), 1);
        assert_eq!(redactor.find_spans(text, true).expect("runs").len(), 1);
    }

    // --- allowlists ---------------------------------------------------------

    #[test]
    fn an_allowlist_is_sorted_deduplicated_and_prefix_free() {
        // The stored lists are the scan's whole representation: sorted exact
        // entries, and prefixes with every longer spelling of an earlier one
        // dropped, so one binary search answers a candidate.
        let case_insensitive = AllowList::new(
            &["Beta".to_owned(), "alpha".to_owned(), "alpha".to_owned()],
            &[
                "ab".to_owned(),
                "abc".to_owned(),
                "abcd".to_owned(),
                "b".to_owned(),
                "ba".to_owned(),
            ],
            true,
        );
        assert_eq!(
            case_insensitive
                .exact
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>(),
            ["alpha", "beta"]
        );
        assert_eq!(
            case_insensitive
                .prefixes
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>(),
            ["ab", "b"]
        );
        // Folding reaches every spelling, and only the folded span decides.
        for (subject, exempt) in [
            ("ALPHA", true),
            ("beta", true),
            ("alph", false),
            ("AB", true),
            ("AbCdE", true),
            ("abc", true),
            ("bcd", true),
            ("ba", true),
            ("c", false),
            ("", false),
        ] {
            assert_eq!(case_insensitive.allows(subject), exempt, "{subject:?}");
        }

        // The same entries compared exactly: `ALPHA` is a different value.
        let sensitive = AllowList::new(&["Beta".to_owned()], &["ab".to_owned()], false);
        assert!(sensitive.allows("Beta"));
        assert!(!sensitive.allows("beta"));
        assert!(sensitive.allows("abc"));
        assert!(!sensitive.allows("AB"));

        // Exact matches win over prefix matches when both apply.
        assert_eq!(case_insensitive.match_kind("beta"), AllowMatch::Exact);
        assert_eq!(case_insensitive.match_kind("BETA"), AllowMatch::Exact);
        assert_eq!(case_insensitive.match_kind("bcd"), AllowMatch::Prefix);
        assert_eq!(case_insensitive.match_kind("c"), AllowMatch::None);
        let overlap = AllowList::new(
            &["public-a, private-b".to_owned()],
            &["public-".to_owned()],
            false,
        );
        assert_eq!(overlap.match_kind("public-a, private-b"), AllowMatch::Exact);
        assert_eq!(overlap.match_kind("public-a"), AllowMatch::Prefix);
        assert_eq!(overlap.match_kind("private-b"), AllowMatch::None);

        assert!(AllowList::new(&[], &[], false).is_empty());
    }

    #[test]
    fn every_rule_kind_applies_an_allowlist_to_its_own_matches() {
        // One exemption per kind, each read on that kind's own candidate: the
        // whole match for `builtin`, `prefix`, `segment`, and `context`, and
        // the captured value for `kv`.
        let mut builtin = rule(
            "bearer",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Log(LogRule::BareBearer),
            },
        );
        builtin.allow_prefixes = vec!["trusted-token-".to_owned()];
        let mut token = prefix("sk", &["sk-"], 4);
        token.allow_exact = vec!["sk-public".to_owned()];
        let mut segment = rule(
            "code",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "id-".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    run(Charset::Token, 4, None),
                ],
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
            },
        );
        segment.allow_exact = vec!["id-public".to_owned()];
        let mut context = rule(
            "ctx",
            RuleSpecKind::Context {
                phrases: vec!["k".to_owned()],
                value_segments: vec![run(Charset::NonWsDelim, 1, None)],
                sep_chars: ":".to_owned(),
                max_sep_bytes: 1,
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Value,
            },
        );
        context.allow_prefixes = vec!["k:k".to_owned()];
        let mut secret = rule(
            "kv",
            RuleSpecKind::Kv {
                keys: vec!["password".to_owned()],
                key_match: KeyMatch::Exact,
                separators: "._-".to_owned(),
                anchors: Vec::new(),
                allow_spaces: false,
                quote_modes: vec![QuoteMode::Unquoted],
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        );
        secret.allow_exact = vec!["hunter2".to_owned()];
        let redactor = compile(vec![builtin, token, segment, context, secret]);

        let bearer = "Bearer trusted-token-1234567890";
        assert_eq!(scrub(&redactor, bearer), bearer);
        assert_eq!(
            scrub(&redactor, "Bearer other-token-1234567890"),
            "Bearer ***"
        );
        assert_eq!(scrub(&redactor, "sk-public sk-private"), "sk-public ***");
        assert_eq!(scrub(&redactor, "id-public id-secret"), "id-public ***");
        // An exempt outer context candidate skips only that candidate so a
        // nested candidate still redacts, while a non-exempt outer match
        // redacts normally.
        assert_eq!(scrub(&redactor, "k:k:x"), "k:k:***");
        assert_eq!(scrub(&redactor, "k:k k:secret"), "k:k k:***");
        assert_eq!(
            scrub(&redactor, "password=hunter2&password=other"),
            "password=hunter2&password=***"
        );
    }

    #[test]
    fn an_allowlist_folds_ascii_case_only() {
        let mut token = prefix("sk", &["sk-"], 4);
        token.allow_prefixes = vec!["SK-PUB".to_owned()];
        token.allow_case_insensitive = true;
        let folded = compile(vec![token]);
        assert_eq!(scrub(&folded, "sk-public"), "sk-public");
        assert_eq!(scrub(&folded, "sk-private"), "***");

        // A non-ASCII case pair is a different value: ASCII folding is a
        // byte-level map, never a Unicode one.
        let mut accented = rule(
            "kv",
            RuleSpecKind::Kv {
                keys: vec!["password".to_owned()],
                key_match: KeyMatch::Exact,
                separators: "._-".to_owned(),
                anchors: Vec::new(),
                allow_spaces: false,
                quote_modes: vec![QuoteMode::Unquoted],
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        );
        accented.allow_exact = vec!["VÉ".to_owned()];
        accented.allow_case_insensitive = true;
        let accented = compile(vec![accented]);
        assert_eq!(scrub(&accented, "password=VÉ"), "password=VÉ");
        assert_eq!(scrub(&accented, "password=vé"), "password=***");
    }

    // --- the security ordering ---------------------------------------------

    #[test]
    fn an_allowlisted_high_priority_candidate_cannot_hide_a_secret() {
        let mut high = prefix("outer", &["aa-"], 4);
        high.priority = 10;
        high.allow_prefixes = vec!["aa-AAAA".to_owned()];
        high.replace = Some(Replace::Literal("[outer]".to_owned()));
        let mut low = prefix("inner", &["secret"], 5);
        low.priority = 0;
        low.kind = match low.kind {
            RuleSpecKind::Prefix {
                prefixes,
                min_tail,
                max_tail,
                maximal,
                tail_charset,
                case_insensitive,
                right,
                escape_carveouts,
                ..
            } => RuleSpecKind::Prefix {
                prefixes,
                min_tail,
                max_tail,
                maximal,
                tail_charset,
                case_insensitive,
                left: Boundary::Word,
                right,
                escape_carveouts,
            },
            other => other,
        };
        let redactor = compile(vec![high, low]);
        assert_eq!(scrub(&redactor, "aa-AAAA-secret12345"), "aa-AAAA-***");
    }

    #[test]
    fn a_validator_rejected_high_priority_candidate_cannot_hide_a_secret() {
        let mut high = prefix("outer", &["abcdefgh-"], 4);
        high.priority = 10;
        high.validator = Some(Validator::Luhn);
        high.replace = Some(Replace::Literal("[outer]".to_owned()));
        let mut low = prefix("inner", &["secret"], 3);
        low.priority = 0;
        low.kind = match low.kind {
            RuleSpecKind::Prefix {
                prefixes,
                min_tail,
                max_tail,
                maximal,
                tail_charset,
                case_insensitive,
                right,
                escape_carveouts,
                ..
            } => RuleSpecKind::Prefix {
                prefixes,
                min_tail,
                max_tail,
                maximal,
                tail_charset,
                case_insensitive,
                left: Boundary::Word,
                right,
                escape_carveouts,
            },
            other => other,
        };
        let redactor = compile(vec![high, low]);
        assert_eq!(scrub(&redactor, "abcdefgh-secret123"), "abcdefgh-***");
    }

    #[test]
    fn a_rejected_high_priority_candidate_neither_merges_nor_suppresses() {
        let mut outer = rule("outer", literal_segments(&["abcd1fghij"]));
        outer.priority = 10;
        outer.validator = Some(Validator::Luhn);
        outer.replace = Some(Replace::Literal("<A>".to_owned()));
        // The outer candidate fails its own validator, so it is not a
        // candidate at resolution time: the inner span fires alone and the
        // union never includes the rejected bytes.
        let inner = rule("inner", literal_segments(&["fghijklmno"]));
        let rejected = compile(vec![outer, inner]);
        assert_eq!(scrub(&rejected, "abcd1fghijklmno!"), "abcd1***!");
        // The same pair with a validator that passes merges into [0..15).
        let mut outer = rule("outer", literal_segments(&["abcd1fghij"]));
        outer.priority = 10;
        outer.validator = Some(Validator::HasDigit);
        outer.replace = Some(Replace::Literal("<A>".to_owned()));
        let accepted = compile(vec![
            outer,
            rule("inner", literal_segments(&["fghijklmno"])),
        ]);
        assert_eq!(scrub(&accepted, "abcd1fghijklmno!"), "<A>!");
    }

    #[test]
    fn a_segment_rejected_by_its_validator_does_not_spend_its_span() {
        // The same-rule face of the rule-mapping contract: a segment match
        // the validator refuses is not the number, so an overlapping match
        // starting inside it must still be enumerated. Consuming the
        // rejected span here would leave the input unchanged — the silent
        // under-redaction this test pins against.
        let mut card = rule(
            "card",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Run {
                        charset: Charset::Digits,
                        min: 1,
                        max: None,
                        maximal: true,
                        capture: true,
                    },
                    Seg::Literal {
                        value: "x".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        card.validator = Some(Validator::Luhn);
        let redactor = compile(vec![card]);
        // The 16-digit match is Luhn-invalid; the 15-digit match one byte
        // in passes, so a span survives and the output is not the input.
        assert!(!Validator::Luhn.validate("1378282246310005"));
        assert!(Validator::Luhn.validate("378282246310005"));
        let spans = redactor
            .find_spans("1378282246310005x", false)
            .expect("scan runs");
        let geometry: Vec<(usize, usize)> =
            spans.iter().map(|span| (span.start, span.end)).collect();
        assert_eq!(geometry, vec![(1, 17)]);
        assert_ne!(scrub(&redactor, "1378282246310005x"), "1378282246310005x");
        // Valid suffix matches wholly contained in the first survivor are
        // redundant, so the unresolved report still contains one span rather
        // than the whole suffix family.
        let spans = redactor
            .find_spans("378282246310005x", false)
            .expect("scan runs");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].start, 0);
    }

    #[test]
    fn an_allowlisted_segment_region_exempts_what_is_nested_in_it() {
        // The allowlist is a REGION declaration, not a per-candidate
        // verdict: `/v1/...` is an API path the operator exempted, so a
        // shorter match inside that path is not re-examined (the Warden
        // staged-path rule's contract). The validator lane above is the
        // opposite case and resumes.
        let mut exempt = rule(
            "fs_path",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "/".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Delimited {
                        delim: b'/',
                        charset: Charset::PathSeg,
                        min_parts: 1,
                        max_parts: None,
                        min_part_len: 1,
                        max_part_len: None,
                        trailing_delim: false,
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::Exclude(custom(":/")),
                right: Boundary::None,
            },
        );
        exempt.allow_prefixes = vec!["/v1/".to_owned()];
        let redactor = compile(vec![exempt]);
        assert_eq!(scrub(&redactor, "host/v1/file.py"), "host/v1/file.py");
        assert_eq!(scrub(&redactor, "host/var/file.py"), "host***");
        // The folded lane applies the exemption to the ORIGINAL text and
        // still spends the region instead of redacting a nested path.
        assert_eq!(
            redactor
                .scrub_folded(
                    "host/v1/sub/ｆile.py",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "host/v1/sub/ｆile.py"
        );
        assert_eq!(
            redactor
                .scrub_folded(
                    "host/var/ｆile.py",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "host***"
        );
        // The exemption is per lane: a folded `Skip` never suppresses a match
        // the raw lane found, so a fold that fuses an exempt path with a live
        // one cannot exempt the live one. Dropping the line break must
        // redact `/var/secret`, not exempt both paths through one region.
        assert_eq!(
            redactor
                .scrub_folded(
                    "/v1/ok\n/var/secret",
                    fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "/v1/ok\n***"
        );
        // The unresolved report keeps the raw lane's live match even though
        // the folded lane exempts the fused region.
        let spans = redactor
            .find_spans_folded(
                "/v1/ok\n/var/secret",
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                false,
                None,
                false,
            )
            .expect("folded scan runs");
        assert_eq!(geometry(&spans), vec![(7, 18)]);
        assert_eq!(spans[0].rule, "fs_path");
        #[cfg(feature = "fold")]
        assert_eq!(
            redactor
                .scrub_folded(
                    "/v1/ok\n/var/secret",
                    fold_impl::Mode::NfkcRenderless,
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "/v1/ok\n***"
        );
        // The same narrowing where the fold reunites a path the raw text
        // splits: the raw `/v1` fragment is redacted rather than exempted by
        // the folded region that starts with it.
        assert_eq!(
            redactor
                .scrub_folded(
                    "host/v1/ｆile.py",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "host***/ｆile.py"
        );
    }

    fn luhn_kv_card(quote_modes: Vec<QuoteMode>, allow_prefixes: Vec<String>) -> RuleSpec {
        let mut card = rule(
            "card",
            RuleSpecKind::Kv {
                keys: vec!["password".to_owned()],
                key_match: KeyMatch::Substring,
                separators: "._-".to_owned(),
                anchors: Vec::new(),
                allow_spaces: false,
                quote_modes,
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        );
        card.validator = Some(Validator::Luhn);
        card.allow_prefixes = allow_prefixes;
        card
    }

    #[test]
    fn a_kv_match_rejected_by_its_validator_does_not_spend_its_value() {
        // The `kv` face of the rule-mapping contract. An unquoted value
        // runs past `:`/`=`, so a rejected pair CONTAINS the delimiters of
        // the pairs nested inside it; spending its value would leave the
        // valid card number in the output, unreported.
        let redactor = compile(vec![luhn_kv_card(vec![QuoteMode::Unquoted], Vec::new())]);
        let text = "password=x:password=378282246310005";
        assert!(!Validator::Luhn.validate("x:password=378282246310005"));
        assert!(Validator::Luhn.validate("378282246310005"));
        let spans = redactor.find_spans(text, false).expect("scan runs");
        let geometry: Vec<(usize, usize)> =
            spans.iter().map(|span| (span.start, span.end)).collect();
        assert_eq!(geometry, vec![(11, 35)]);
        assert_eq!(scrub(&redactor, text), "password=x:password=***");
        assert!(redactor.contains(text).expect("no input cap"));

        // A quoted rejected value nests the same way: the unquoted pair
        // inside it is a candidate of the same rule and survives.
        let quoted = compile(vec![luhn_kv_card(
            vec![QuoteMode::Single, QuoteMode::Unquoted],
            Vec::new(),
        )]);
        let text = "password='1=password=378282246310005'";
        assert_eq!(scrub(&quoted, text), "password='1=password=***'");
    }

    #[test]
    fn an_allowlisted_kv_pair_still_spends_its_value() {
        // The other side of the same decision: an exempt pair is the
        // operator declaring the region safe, so what is nested in it is
        // not re-examined — the `fs_path` lane's contract, in the `kv` arm.
        // The allowlist reads the unquoted value, so the exempt prefix is the
        // value's own `x:` rather than the full `password=x:` pair.
        let redactor = compile(vec![luhn_kv_card(
            vec![QuoteMode::Unquoted],
            vec!["x:".to_owned()],
        )]);
        let text = "password=x:password=378282246310005";
        assert_eq!(scrub(&redactor, text), text);
    }

    #[test]
    fn a_full_span_kv_allowlist_does_not_exempt_the_unquoted_value() {
        // `allow_prefixes` targets the credential, not the `key=value` frame:
        // the old full-span entry does not exempt this pair, so a value
        // that merely starts with the key's own text is still redacted.
        let mut full_span = kv_rule("password", &["password"]);
        full_span.allow_prefixes = vec!["password=vault:".to_owned()];
        let redactor = compile(vec![full_span]);
        assert_eq!(scrub(&redactor, "password=vault:secret"), "password=***");

        let mut value_prefix = kv_rule("password", &["password"]);
        value_prefix.allow_prefixes = vec!["vault:".to_owned()];
        let redactor = compile(vec![value_prefix]);
        assert_eq!(
            scrub(&redactor, "password=vault:secret"),
            "password=vault:secret"
        );
    }

    fn every_quote_mode() -> Vec<QuoteMode> {
        vec![
            QuoteMode::Single,
            QuoteMode::Double,
            QuoteMode::JsonEscaped,
            QuoteMode::LibpqSingle,
            QuoteMode::Unquoted,
        ]
    }

    /// A `kv` rule over the credential names these tests write, with any
    /// quote mode reachable from any position.
    fn quoted_kv(quote_modes: Vec<QuoteMode>) -> RuleSpec {
        rule(
            "secret",
            RuleSpecKind::Kv {
                keys: ["password", "pwd", "token", "loc"]
                    .iter()
                    .map(|key| (*key).to_owned())
                    .collect(),
                key_match: KeyMatch::Substring,
                separators: "._-".to_owned(),
                anchors: Vec::new(),
                allow_spaces: true,
                quote_modes,
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        )
    }

    #[test]
    fn kv_preserves_quote_framing_across_every_quote_mode() {
        let redactor = compile(vec![quoted_kv(every_quote_mode())]);
        assert_eq!(
            scrub(&redactor, r#"{"password": "secret"}"#),
            r#"{"password": "***"}"#
        );
        assert_eq!(
            scrub(&redactor, "{'password': 'secret'}"),
            "{'password': '***'}"
        );
        assert_eq!(
            scrub(&redactor, r#"\"password\": \"secret\""#),
            r#"\"password\": \"***\""#
        );
        assert_eq!(
            scrub(&redactor, r#"\'password\': \'secret\'"#),
            r#"\'password\': \'***\'"#
        );
        // `single` closes on the first half of a libpq doubled quote;
        // `libpq_single` consumes the whole value, and the longest wins.
        assert_eq!(scrub(&redactor, "pwd = 'my''pass'"), "pwd = '***'");
        assert_eq!(scrub(&redactor, "?token=abc"), "?token=***");

        // The reported span is the whole pair (closing quote included);
        // only the capture is inner.
        let spans = redactor
            .find_spans(r#"{"password": "secret"}"#, true)
            .expect("scan runs");
        assert_eq!(spans.len(), 1);
        assert_eq!((spans[0].start, spans[0].end), (2, 21));
    }

    #[test]
    fn kv_leaves_empty_quoted_values_untouched() {
        let redactor = compile(vec![quoted_kv(every_quote_mode())]);
        for text in [
            r#"{"password": ""}"#,
            "{'password': ''}",
            r#"\"password\": \"\""#,
            r#"\'password\': \'\'"#,
            "pwd = ''",
            "?token=",
        ] {
            let out = redactor.scrub(text).expect("scan runs");
            assert!(matches!(out, Cow::Borrowed(_)), "{text:?} -> {out:?}");
            assert_eq!(out, text);
            assert!(!redactor.contains(text).expect("no input cap"));
            assert!(redactor.find_spans(text, false).expect("runs").is_empty());
        }
    }

    #[test]
    fn kv_replacements_target_the_unquoted_value() {
        // preserve_key=False still replaces the whole `key=value` span,
        // which starts at the key (the key's opening quote is framing) and
        // ends past the value's closing quote.
        let mut whole = quoted_kv(vec![QuoteMode::Double]);
        if let RuleSpecKind::Kv { preserve_key, .. } = &mut whole.kind {
            *preserve_key = false;
        }
        let redactor = compile(vec![whole]);
        assert_eq!(scrub(&redactor, r#"{"password": "secret"}"#), "{\"***}");

        // mask_capture preserves the frame, quotes included.
        let mut masked = quoted_kv(vec![QuoteMode::Double]);
        masked.replace = Some(Replace::MaskCapture("###".to_owned()));
        let redactor = compile(vec![masked]);
        assert_eq!(
            scrub(&redactor, r#"{"password": "secret"}"#),
            "{\"password\": \"###\"}"
        );

        // A token digests the unquoted value, not the quotes around it.
        let mut token = quoted_kv(vec![QuoteMode::Double]);
        token.replace = Some(Replace::Token(None));
        let redactor = compile(vec![token]);
        let digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, "secret");
        assert_eq!(
            scrub(&redactor, r#"{"password": "secret"}"#),
            format!(r#"{{"password": "~{digest}"}}"#)
        );

        // A template replaces the value only, and a drop removes the pair.
        let mut templated = quoted_kv(vec![QuoteMode::Double]);
        templated.replace = Some(Replace::Template("[{rule}]".to_owned()));
        let redactor = compile(vec![templated]);
        assert_eq!(
            scrub(&redactor, r#"{"password": "secret"}"#),
            r#"{"password": "[secret]"}"#
        );

        let mut dropped = quoted_kv(vec![QuoteMode::Double]);
        dropped.replace = Some(Replace::Drop);
        let redactor = compile(vec![dropped]);
        assert_eq!(scrub(&redactor, r#"{"password": "secret"}"#), "{\"}");

        // A partial overlap that grows past the pair's own bounds falls back
        // to masking the whole union: the capture frame no longer describes
        // the secret once the union includes the tail.
        let mut overlapping = quoted_kv(vec![QuoteMode::Double]);
        overlapping.priority = 10;
        overlapping.replace = Some(Replace::MaskCapture("###".to_owned()));
        let mut tail = rule("tail", literal_segments(&["\"tail"]));
        tail.priority = 0;
        let redactor = compile(vec![overlapping, tail]);
        assert_eq!(scrub(&redactor, "password=\"secret\"tail"), "###");
    }

    #[test]
    fn kv_validators_read_the_unquoted_value() {
        let mut luhn = quoted_kv(vec![QuoteMode::Double, QuoteMode::Single]);
        luhn.validator = Some(Validator::Luhn);
        let redactor = compile(vec![luhn]);
        assert_eq!(
            scrub(&redactor, r#"{"password": "378282246310005"}"#),
            r#"{"password": "***"}"#
        );
        let invalid = r#"{"password": "378282246310006"}"#;
        assert_eq!(scrub(&redactor, invalid), invalid);

        let mut digits = quoted_kv(vec![QuoteMode::Double]);
        digits.validator = Some(Validator::HasDigit);
        let redactor = compile(vec![digits]);
        assert_eq!(
            scrub(&redactor, r#"{"password": "abc123"}"#),
            r#"{"password": "***"}"#
        );
        assert_eq!(
            scrub(&redactor, r#"{"password": "abc"}"#),
            r#"{"password": "abc"}"#
        );

        let mut geo = quoted_kv(vec![QuoteMode::Double]);
        geo.validator = Some(Validator::GeoCoordinates);
        let redactor = compile(vec![geo]);
        assert_eq!(
            scrub(&redactor, r#"{"loc": "37.7749, -122.4194"}"#),
            r#"{"loc": "***"}"#
        );
        let near_miss = r#"{"loc": "95.1234, 10.1234"}"#;
        assert_eq!(scrub(&redactor, near_miss), near_miss);
    }

    #[test]
    fn kv_allowlists_read_the_unquoted_value() {
        let mut exact = quoted_kv(vec![QuoteMode::Double]);
        exact.allow_exact = vec!["dummy".to_owned()];
        let redactor = compile(vec![exact]);
        assert_eq!(
            scrub(&redactor, r#"{"password": "dummy"}"#),
            r#"{"password": "dummy"}"#
        );
        assert_eq!(
            scrub(&redactor, r#"{"password": "dummy2"}"#),
            r#"{"password": "***"}"#
        );

        // A quoted spelling of the exempt value is not the exempt value.
        let mut quoted_exact = quoted_kv(vec![QuoteMode::Double]);
        quoted_exact.allow_exact = vec!["\"dummy\"".to_owned()];
        let redactor = compile(vec![quoted_exact]);
        assert_eq!(
            scrub(&redactor, r#"{"password": "dummy"}"#),
            r#"{"password": "***"}"#
        );

        // An exempt pair spends its whole span, so the nested `password=`
        // inside the exempt value is never re-examined (the unquoted mode is
        // enabled, so it would otherwise be its own candidate).
        let mut prefix = quoted_kv(vec![QuoteMode::Double, QuoteMode::Unquoted]);
        prefix.allow_prefixes = vec!["dummy".to_owned()];
        let redactor = compile(vec![prefix]);
        let nested = r#"{"password": "dummy:password=378282246310005"}"#;
        assert_eq!(scrub(&redactor, nested), nested);
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_kv_quoted_capture_maps_back_to_the_original_quotes() {
        let redactor = compile(vec![quoted_kv(vec![QuoteMode::Single])]);
        let text = "password='sec\u{200b}ret'";
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("folded scan runs"),
            "password='***'"
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_kv_match_rejected_by_its_validator_does_not_spend_its_value() {
        let redactor = compile(vec![luhn_kv_card(vec![QuoteMode::Unquoted], Vec::new())]);
        // The nested delimiter is a fullwidth `=` that only NFKC folds to
        // one, so the direct scan cannot see the nested pair at all.
        let text = "password=x:password＝378282246310005";
        assert_eq!(scrub(&redactor, text), text);
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::NfkcInvisible, true, None)
                .expect("folded scan runs"),
            "password=x:password＝***"
        );
        // The rejected outer candidate does not spend the folded value and
        // hide the valid nested candidate from the unresolved report.
        let spans = redactor
            .find_spans_folded(text, fold_impl::Mode::NfkcInvisible, true, None, false)
            .expect("folded scan runs");
        assert_eq!(geometry(&spans), vec![(11, 35)]);
        assert_eq!(spans[0].rule, "card");
    }

    #[test]
    fn partial_overlaps_merge_into_a_fail_closed_union() {
        let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
        outer.priority = 10;
        outer.replace = Some(Replace::Literal("<A>".to_owned()));
        let mut inner = rule("inner", literal_segments(&["fghijklmno"]));
        inner.priority = 0;
        inner.replace = Some(Replace::Literal("<B>".to_owned()));
        let redactor = compile(vec![outer, inner]);
        assert_eq!(scrub(&redactor, "abcdefghijklmno!"), "<A>!");
        let report = redactor.scrub_report("abcdefghijklmno!").expect("runs");
        assert_eq!(report.counts, vec![("outer".to_owned(), 1)]);
        assert_eq!(report.spans.len(), 1);
        assert_eq!((report.spans[0].start, report.spans[0].end), (0, 15));
    }

    #[test]
    fn an_expanded_mask_capture_masks_the_whole_union() {
        let mut outer = rule(
            "outer",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "abcdef".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Run {
                        charset: Charset::Alpha,
                        min: 4,
                        max: Some(4),
                        maximal: false,
                        capture: true,
                    },
                ],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        outer.priority = 10;
        outer.replace = Some(Replace::MaskCapture("<mask>".to_owned()));
        let mut inner = rule("inner", literal_segments(&["ghijklmno"]));
        inner.priority = 0;
        let redactor = compile(vec![outer, inner]);
        // fallback: the union grew past `outer`'s own bounds
        assert_eq!(scrub(&redactor, "abcdefghijklmno!"), "<mask>!");
        // unexpanded: the capture frame survives
        assert_eq!(scrub(&redactor, "abcdefghij!"), "abcdef<mask>!");
    }

    // --- same-value overlap resolution -------------------------------------

    /// A `context` rule matching the JSON array value of `set-cookie` or
    /// `x-api-key`. `peel` adds the trailing delimiter run (`non_ws_delim`)
    /// that lets the lower-priority recognizer consume the closing brace.
    fn json_array_context(name: &str, priority: i16, peel: bool) -> RuleSpec {
        let mut segments = vec![
            Seg::Literal {
                value: " [\"".to_owned(),
                case_insensitive: false,
                capture: false,
            },
            Seg::Repeat {
                item: Box::new(Seg::Run {
                    charset: custom(
                        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789=;/ _.-",
                    ),
                    min: 1,
                    max: None,
                    maximal: true,
                    capture: false,
                }),
                min: 1,
                max: 16,
                sep: Some("\", \"".to_owned()),
                capture: false,
            },
            Seg::Literal {
                value: "\"]".to_owned(),
                case_insensitive: false,
                capture: false,
            },
        ];
        if peel {
            segments.push(Seg::Run {
                charset: Charset::NonWsDelim,
                min: 1,
                max: Some(1),
                maximal: true,
                capture: false,
            });
        }
        let mut spec = rule(
            name,
            RuleSpecKind::Context {
                phrases: vec!["set-cookie\"".to_owned(), "x-api-key\"".to_owned()],
                value_segments: segments,
                sep_chars: ":".to_owned(),
                max_sep_bytes: 1,
                case_insensitive: true,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Value,
            },
        );
        spec.priority = priority;
        spec.replace = Some(Replace::Literal(" \"***\"".to_owned()));
        spec
    }

    #[test]
    fn same_value_context_alternatives_preserve_json_frames() {
        let text = r#"{"set-cookie": ["session=abc; Path=/"]}"#;
        let nested = r#"{"headers": {"x-api-key": ["k1", "k2"]}, "status": 200}"#;
        let specs = || {
            vec![
                json_array_context("full_array", 4, false),
                json_array_context("prefix_peel", 3, true),
            ]
        };
        let redactor = compile(specs());
        assert_eq!(scrub(&redactor, text), r#"{"set-cookie": "***"}"#);
        assert_eq!(
            scrub(&redactor, nested),
            r#"{"headers": {"x-api-key": "***"}, "status": 200}"#
        );

        let report = redactor.scrub_report(text).expect("scan runs");
        assert_eq!(report.text, r#"{"set-cookie": "***"}"#);
        assert_eq!(geometry(&report.spans), vec![(2, 38)]);
        assert_eq!(report.spans[0].rule, "full_array");
        assert_eq!(report.counts, vec![("full_array".to_owned(), 1)]);
        assert_eq!(
            geometry(&redactor.find_spans(nested, true).expect("scan runs")),
            vec![(14, 38)]
        );
        for name in fold_impl::MODE_NAMES {
            let mode = fold_impl::Mode::from_name(name).expect("a listed mode parses");
            let fullstop = mode.folds_fullstop();
            assert_eq!(
                redactor
                    .scrub_folded(text, mode, fullstop, None)
                    .expect("folded scan runs"),
                r#"{"set-cookie": "***"}"#,
                "folded parity in {name}"
            );
            assert_eq!(
                redactor
                    .scrub_folded(nested, mode, fullstop, None)
                    .expect("folded scan runs"),
                r#"{"headers": {"x-api-key": "***"}, "status": 200}"#,
                "nested folded parity in {name}"
            );
        }

        let unresolved = redactor.find_spans(text, false).expect("scan runs");
        let unresolved_nested = redactor.find_spans(nested, false).expect("scan runs");
        assert_eq!(geometry(&unresolved_nested), vec![(14, 38), (14, 39)]);
        assert_eq!(geometry(&unresolved), vec![(2, 38), (2, 39)]);
        assert_eq!(
            unresolved
                .iter()
                .map(|span| span.rule.as_str())
                .collect::<Vec<_>>(),
            vec!["full_array", "prefix_peel"]
        );
        assert!(redactor.contains(text).expect("scan runs"));
        assert_eq!(
            redactor.matched_labels(text).expect("scan runs"),
            vec!["full_array", "prefix_peel"]
        );

        // One changing round converges and the output is a borrowed fixed
        // point on rescan.
        let two = CompiledRedactor::compile_with_options(specs(), round_options(2))
            .expect("specs compile");
        assert_eq!(scrub(&two, text), r#"{"set-cookie": "***"}"#);
        assert!(matches!(
            two.scrub(r#"{"set-cookie": "***"}"#).expect("scan runs"),
            Cow::Borrowed(fixed) if fixed == r#"{"set-cookie": "***"}"#
        ));

        // One resolved span fits a one-span budget; the two unresolved
        // survivors need two.
        let one_span = CompiledRedactor::compile(specs(), None, Some(1)).expect("compiles");
        assert_eq!(scrub(&one_span, text), r#"{"set-cookie": "***"}"#);
        assert_eq!(
            one_span
                .find_spans(text, false)
                .expect_err("two unresolved survivors exceed one span")
                .kind(),
            RedactorErrorKind::SpanLimitExceeded
        );
        let two_spans = CompiledRedactor::compile(specs(), None, Some(2)).expect("compiles");
        assert_eq!(
            geometry(&two_spans.find_spans(text, false).expect("two fit")),
            vec![(2, 38), (2, 39)]
        );
    }

    /// A `context` rule for `phrase<sep><value>` with the value segments
    /// supplied, left and right boundaries open and the value target selected.
    pub(super) fn context_value(name: &str, phrase: &str, sep: &str, value: Vec<Seg>) -> RuleSpec {
        rule(
            name,
            RuleSpecKind::Context {
                phrases: vec![phrase.to_owned()],
                value_segments: value,
                sep_chars: sep.to_owned(),
                max_sep_bytes: sep.len(),
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                target: RedactTarget::Value,
            },
        )
    }

    /// A `kv` rule with the key-matching and replacement options the
    /// same-value overlap tests vary.
    fn kv_spec(
        name: &str,
        keys: &[&str],
        key_match: KeyMatch,
        quote_modes: Vec<QuoteMode>,
        priority: i16,
        preserve_key: bool,
    ) -> RuleSpec {
        let mut spec = rule(
            name,
            RuleSpecKind::Kv {
                keys: keys.iter().map(|key| (*key).to_owned()).collect(),
                key_match,
                separators: "._-".to_owned(),
                anchors: Vec::new(),
                allow_spaces: false,
                quote_modes,
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key,
            },
        );
        spec.priority = priority;
        spec
    }

    #[test]
    fn same_value_context_alternatives_fold_and_preserve_nested_phrases() {
        let specs = || {
            vec![
                json_array_context("full_array", 4, false),
                json_array_context("prefix_peel", 3, true),
            ]
        };

        // A leading invisible scalar is dropped by the fold; the folded and
        // raw candidates map back to the same value start and still resolve
        // as same-value alternatives.
        let leading = "{\"\u{200b}set-cookie\": [\"session=abc; Path=/\"]}";
        let redactor = compile(specs());
        assert_eq!(
            scrub(&redactor, leading),
            "{\"\u{200b}set-cookie\": \"***\"}"
        );
        assert_eq!(
            redactor
                .scrub_folded(leading, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("folded scan runs"),
            "{\"\u{200b}set-cookie\": \"***\"}"
        );
        assert!(
            redactor
                .contains_folded(leading, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("folded scan runs")
        );
        let folded_spans = redactor
            .find_spans_folded(leading, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("folded scan runs");
        assert_eq!(folded_spans.len(), 1);
        assert_eq!(folded_spans[0].rule, "full_array");
        assert_eq!(
            redactor.matched_labels(leading).expect("scan runs"),
            vec!["full_array", "prefix_peel"]
        );

        // An unrelated trailing invisible keeps the fold mutated while both
        // lanes produce the same JSON span.
        let trailing = "{\"set-cookie\": [\"session=abc; Path=/\"]}\u{200b}";
        assert_eq!(
            redactor
                .scrub_folded(trailing, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("folded scan runs"),
            "{\"set-cookie\": \"***\"}\u{200b}"
        );

        // A fold-revealed fullwidth trigger and brackets map the redaction
        // back over the original scalars and preserve the frame.
        #[cfg(feature = "fold")]
        {
            let fullwidth = "{\"\u{ff53}et-cookie\": \u{ff3b}\"session=abc; Path=/\"\u{ff3d}}";
            assert_eq!(
                redactor
                    .scrub_folded(fullwidth, fold_impl::Mode::NfkcInvisible, true, None)
                    .expect("folded scan runs"),
                "{\"\u{ff53}et-cookie\": \"***\"}"
            );
        }

        // Nested trigger phrases share the same value start. The winner's own
        // match geometry decides the span start, and a preceding span stays
        // disjoint.
        let nested_rule = |name: &str, phrase: &str, priority: i16| {
            let mut spec = json_array_context(name, priority, false);
            if let RuleSpecKind::Context { phrases, .. } = &mut spec.kind {
                *phrases = vec![phrase.to_owned()];
            }
            spec
        };
        let text = "{\"set-cookie\": [\"session=abc; Path=/\"]}";
        for (cookie_priority, set_cookie_priority, expected_start) in
            [(10, 0, 6usize), (0, 10, 2usize)]
        {
            let redactor = compile(vec![
                nested_rule("short", "cookie\"", cookie_priority),
                nested_rule("long", "set-cookie\"", set_cookie_priority),
                {
                    let mut prefix = rule("open", literal_segments(&["{\""]));
                    prefix.priority = 20;
                    prefix.replace = Some(Replace::Literal("<<".to_owned()));
                    prefix
                },
            ]);
            let report = redactor.scrub_report(text).expect("scan runs");
            assert_eq!(report.text, "<<set-cookie\": \"***\"}");
            assert_eq!(geometry(&report.spans), vec![(0, 2), (expected_start, 38)]);
            assert_eq!(
                report.spans[1].rule,
                if cookie_priority > set_cookie_priority {
                    "short"
                } else {
                    "long"
                }
            );
        }
    }

    #[test]
    fn same_value_context_alternatives_pin_the_winners_value_extent() {
        let short = |name: &str, priority: i16| {
            let mut spec = context_value(
                name,
                "key",
                ":",
                vec![Seg::Run {
                    charset: Charset::Alpha,
                    min: 1,
                    max: Some(1),
                    maximal: false,
                    capture: false,
                }],
            );
            spec.priority = priority;
            spec
        };
        let long = |name: &str, priority: i16| {
            let mut spec = context_value(name, "key", ":", vec![run(Charset::Alpha, 1, None)]);
            spec.priority = priority;
            spec
        };

        // A higher-priority shorter alternative owns the value extent; equal
        // priority still picks the longer match fail closed.
        let shorter = compile(vec![short("short", 4), long("long", 3)]);
        assert_eq!(scrub(&shorter, "key:abcdef"), "key:***bcdef");
        let equal = compile(vec![short("short", 3), long("long", 3)]);
        assert_eq!(scrub(&equal, "key:abcdef"), "key:***");

        // Every replacement mode uses the winner's capture for a same-value
        // alternative cluster.
        let token_digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, "a");
        let cases = [
            (None, "key:***bcdef".to_owned()),
            (
                Some(Replace::Template("[{rule}]".to_owned())),
                "key:[short]bcdef".to_owned(),
            ),
            (
                Some(Replace::Token(None)),
                format!("key:~{token_digest}bcdef"),
            ),
            (Some(Replace::Drop), "key:bcdef".to_owned()),
            (
                Some(Replace::MaskCapture("###".to_owned())),
                "key:###bcdef".to_owned(),
            ),
        ];
        for (replace, expected) in &cases {
            let mut a = short("short", 4);
            let mut b = long("long", 3);
            a.replace = replace.clone();
            b.replace = replace.clone();
            assert_eq!(
                scrub(&compile(vec![a, b]), "key:abcdef"),
                *expected,
                "replacement {replace:?}"
            );
        }

        // An incompatible bridge over the losing tail poisons the cluster and
        // forces the whole union through every replacement mode.
        let union_digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, "key:abcdef");
        let bridge_cases = [
            (None, "***".to_owned()),
            (
                Some(Replace::Template("[{rule}]".to_owned())),
                "[short]".to_owned(),
            ),
            (Some(Replace::Token(None)), format!("~{union_digest}")),
            (Some(Replace::Drop), String::new()),
            (
                Some(Replace::MaskCapture("###".to_owned())),
                "###".to_owned(),
            ),
        ];
        for (replace, expected) in &bridge_cases {
            let mut a = short("short", 4);
            let mut b = long("long", 3);
            a.replace = replace.clone();
            b.replace = replace.clone();
            let bridge = rule("bridge", literal_segments(&["bcdef"]));
            assert_eq!(
                scrub(&compile(vec![a, b, bridge]), "key:abcdef"),
                *expected,
                "bridge replacement {replace:?}"
            );
        }
    }

    #[test]
    fn same_value_kv_alternatives_preserve_the_full_key_and_exclusions() {
        let key = || {
            kv_spec(
                "key",
                &["key"],
                KeyMatch::Substring,
                vec![QuoteMode::Unquoted],
                10,
                true,
            )
        };
        let api_key = |priority: i16| {
            kv_spec(
                "api_key",
                &["api_key"],
                KeyMatch::Substring,
                vec![QuoteMode::Unquoted],
                priority,
                true,
            )
        };

        let text = "api_key=secret";
        let report = compile(vec![key(), api_key(0)])
            .scrub_report(text)
            .expect("scan runs");
        assert_eq!(report.text, "api_key=***");
        assert_eq!(geometry(&report.spans), vec![(4, 14)]);
        assert_eq!(report.spans[0].rule, "key");

        // The longer key winning by priority still owns the full span and
        // preserves the key frame.
        let longer = compile(vec![key(), api_key(20)]);
        assert_eq!(scrub(&longer, text), "api_key=***");
        assert_eq!(
            geometry(&longer.find_spans(text, true).expect("scan runs")),
            vec![(0, 14)]
        );

        // `mask_capture` targets the value independently of `preserve_key`.
        let mut masked_key = kv_spec(
            "masked_key",
            &["key"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            10,
            false,
        );
        masked_key.replace = Some(Replace::MaskCapture("###".to_owned()));
        assert_eq!(
            scrub(&compile(vec![masked_key, api_key(0)]), text),
            "api_key=###"
        );

        // Folded and raw nested-key candidates project to the same capture
        // and closing boundary, so the shorter key still preserves the frame.
        let leading = "\u{200b}api_key=secret";
        let folded = compile(vec![key(), api_key(0)]);
        assert_eq!(
            folded
                .scrub_folded(leading, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("folded scan runs"),
            "\u{200b}api_key=***"
        );
        let spans = folded
            .find_spans_folded(leading, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("folded scan runs");
        assert_eq!(geometry(&spans), vec![(5, 15)]);
        assert_eq!(spans[0].rule, "key");

        // Drop and preserve_key=false are not capture-preserving alternatives.
        let mut dropped = key();
        dropped.replace = Some(Replace::Drop);
        assert_eq!(scrub(&compile(vec![dropped, api_key(0)]), text), "");
        let no_key = kv_spec(
            "key",
            &["key"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            10,
            false,
        );
        assert_eq!(scrub(&compile(vec![no_key, api_key(0)]), text), "***");

        // Different captures and closing bounds on the same field stay on the
        // fail-closed union path.
        let mixed_quotes = kv_spec(
            "password",
            &["password"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted, QuoteMode::Double],
            10,
            true,
        );
        let nested_quotes = "password=x:password=\"secret\"";
        assert_eq!(scrub(&compile(vec![mixed_quotes]), nested_quotes), "***");

        // A kv and a context candidate for the same value are never
        // same-value alternatives, even when their value starts match.
        let cross_text = "api_password=secret";
        let kv = kv_spec(
            "kv",
            &["api_password"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            0,
            true,
        );
        let mut context_rule =
            context_value("ctx", "password", "=", vec![run(Charset::Token, 1, None)]);
        context_rule.priority = 10;
        assert_eq!(scrub(&compile(vec![context_rule, kv]), cross_text), "***");
    }

    #[test]
    fn incompatible_cluster_members_poison_same_value_alternatives() {
        // A and B are same-value alternatives; C overlaps only B's tail and
        // must still join the provisional union cluster.
        let value_rule = |name: &str, max: usize, priority: i16| {
            let mut spec = context_value(
                name,
                "key",
                ":",
                vec![Seg::Run {
                    charset: Charset::Alpha,
                    min: 1,
                    max: Some(max),
                    maximal: true,
                    capture: false,
                }],
            );
            spec.priority = priority;
            spec
        };
        let text = "key:abcdefghij";
        let a = value_rule("a", 3, 4);
        let b = value_rule("b", 6, 3);
        let c = rule("c", literal_segments(&["defghij"]));
        let report = compile(vec![a, b, c])
            .scrub_report(text)
            .expect("scan runs");
        assert_eq!(report.text, "***");
        assert_eq!(geometry(&report.spans), vec![(0, 14)]);
        assert_eq!(report.spans[0].rule, "a");

        // Poisoning is permanent: a compatible candidate arriving after the
        // incompatible one cannot restore same-value alternative selection.
        let text = "key:abcdef";
        let a = value_rule("a", 1, 10);
        let b = value_rule("b", 2, 0);
        let c = value_rule("c", 3, 0);
        let bridge = rule("bridge", literal_segments(&["key:"]));
        let mut trailing = context_value(
            "trailing",
            "ey",
            ":",
            vec![Seg::Run {
                charset: Charset::Alpha,
                min: 1,
                max: Some(6),
                maximal: true,
                capture: false,
            }],
        );
        trailing.priority = 0;
        let redactor = compile(vec![a, b, c, bridge, trailing]);
        assert_eq!(scrub(&redactor, text), "***");
        assert_eq!(
            geometry(&redactor.find_spans(text, true).expect("scan runs")),
            vec![(0, 10)]
        );
    }

    #[test]
    fn incompatible_contained_context_candidates_still_poison_alternatives() {
        let mut nested = context_value("nested", "key", ":", vec![run(custom("abcdef:"), 1, None)]);
        if let RuleSpecKind::Context { phrases, .. } = &mut nested.kind {
            *phrases = vec!["key".to_owned(), "abc".to_owned()];
        }
        let mut short = context_value(
            "short",
            "key",
            ":",
            vec![Seg::Run {
                charset: Charset::Alpha,
                min: 1,
                max: Some(3),
                maximal: true,
                capture: false,
            }],
        );
        short.priority = 10;

        // The enclosing `key` candidate contains the `abc` candidate, but
        // their value starts differ. Containment must not discard that
        // incompatible loser before it can poison the shortened winner.
        assert_eq!(scrub(&compile(vec![nested, short]), "key:abc:def"), "***");
    }

    #[test]
    fn incompatible_contained_kv_candidates_still_poison_alternatives() {
        let nested = kv_spec(
            "nested",
            &["api_key", "key"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            0,
            true,
        );
        let winner = kv_spec(
            "winner",
            &["key"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            10,
            true,
        );

        // The nested `key=secret` candidate has a different capture from its
        // enclosing `api_key` candidate, so it must survive containment and
        // force the union instead of preserving the outer key frame.
        assert_eq!(
            scrub(&compile(vec![nested, winner]), "api_key=key=secret"),
            "***"
        );
    }

    #[test]
    fn contained_segment_capture_outside_covering_capture_forces_union() {
        let mut nested = rule(
            "nested",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Run {
                        charset: Charset::Alpha,
                        min: 1,
                        max: Some(1),
                        maximal: false,
                        capture: true,
                    },
                    Seg::Literal {
                        value: ":".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    run(custom("abcdef:"), 1, None),
                ],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        nested.replace = Some(Replace::MaskCapture("***".to_owned()));

        // The enclosing candidate captures only `a`. Its contained `bc:def`
        // candidate captures `b`, which the enclosing mask cannot cover.
        assert_eq!(scrub(&compile(vec![nested]), "a:bc:def"), "***");
    }

    #[test]
    fn capture_coverage_guard_preserves_same_span_override_idioms() {
        let token_key = "azxdev_1234567890abcdef12345678";
        for (prefix_priority, builtin_priority, expected) in [(10, 0, "azxdev_***"), (0, 10, "***")]
        {
            let mut pref = prefix("token_keep", &["azxdev_"], 8);
            pref.priority = prefix_priority;
            pref.replace = Some(Replace::MaskCapture("***".to_owned()));
            let mut builtin = rule(
                "secrets",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse("secret:all").expect("known preset"),
                },
            );
            builtin.priority = builtin_priority;
            assert_eq!(scrub(&compile(vec![pref, builtin]), token_key), expected);
        }

        let field = |name: &str, target: RedactTarget, priority: i16| {
            let mut spec =
                context_value(name, "x-api-key", ":", vec![run(Charset::Token, 1, None)]);
            if let RuleSpecKind::Context { target: t, .. } = &mut spec.kind {
                *t = target;
            }
            spec.priority = priority;
            spec
        };
        for (value_priority, full_priority, expected) in [(10, 0, "x-api-key:***"), (0, 10, "***")]
        {
            let value = field("value", RedactTarget::Value, value_priority);
            let full = field("full", RedactTarget::Full, full_priority);
            assert_eq!(
                scrub(&compile(vec![value, full]), "x-api-key:secret"),
                expected
            );
        }

        for (keep_priority, drop_priority, expected) in [(10, 0, "password=***"), (0, 10, "***")] {
            let keep = kv_spec(
                "keep",
                &["password"],
                KeyMatch::Substring,
                vec![QuoteMode::Unquoted],
                keep_priority,
                true,
            );
            let drop_key = kv_spec(
                "drop_key",
                &["password"],
                KeyMatch::Substring,
                vec![QuoteMode::Unquoted],
                drop_priority,
                false,
            );
            assert_eq!(
                scrub(&compile(vec![keep, drop_key]), "password=secret"),
                expected
            );
        }
    }

    #[test]
    fn capture_coverage_guard_closes_frame_and_empty_capture_leaks() {
        let anchor = || {
            let mut spec = context_value(
                "anchor",
                "alice@example.com",
                ": ",
                vec![run(Charset::Token, 1, None)],
            );
            spec.priority = 10;
            spec
        };
        let text = "alice@example.com: secret123";

        // A disjoint PII match sits in the winner's unredacted anchor.
        let pii = || {
            rule(
                "email",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse("pii:contact_email").expect("known preset"),
                },
            )
        };
        let report = compile(vec![anchor(), pii()])
            .scrub_report(text)
            .expect("scan runs");
        assert_eq!(report.text, "***");
        assert_eq!(geometry(&report.spans), vec![(0, 28)]);
        assert_eq!(report.spans[0].rule, "anchor");

        // Token rendering also digests the whole unexpanded union, not just
        // the winning capture that failed to cover the anchor's PII.
        let mut token_anchor = anchor();
        token_anchor.replace = Some(Replace::Token(None));
        let digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, text);
        assert_eq!(
            scrub(&compile(vec![token_anchor, pii()]), text),
            format!("~{digest}")
        );

        // A partial frame and capture overlap is uncovered too.
        let partial = rule("partial", literal_segments(&["alice@example.com: s"]));
        assert_eq!(scrub(&compile(vec![anchor(), partial]), text), "***");

        // An empty-capture winner cannot claim coverage over a non-empty loser.
        let mut empty_winner = context_value(
            "empty_winner",
            "key",
            ": ",
            vec![Seg::Run {
                charset: Charset::Token,
                min: 0,
                max: Some(0),
                maximal: true,
                capture: false,
            }],
        );
        empty_winner.priority = 10;
        let prefix_loser = rule("prefix_loser", literal_segments(&["key: "]));
        assert_eq!(
            scrub(&compile(vec![empty_winner, prefix_loser]), "key: "),
            "***"
        );

        // An empty-capture loser covers zero bytes and does not force fallback.
        let mut winner = context_value("winner", "key", ": ", vec![run(Charset::Token, 1, None)]);
        winner.priority = 10;
        let mut empty_loser = context_value(
            "empty_loser",
            "key",
            ":",
            vec![Seg::Run {
                charset: Charset::Token,
                min: 0,
                max: Some(0),
                maximal: true,
                capture: false,
            }],
        );
        empty_loser.priority = 0;
        assert_eq!(
            scrub(&compile(vec![winner, empty_loser]), "key: secret"),
            "key: ***"
        );

        // A frame-preserving loser with a shifted capture start is uncovered.
        let mut winner = context_value("winner", "key", ": ", vec![run(Charset::Token, 1, None)]);
        winner.priority = 10;
        let mut shifted = context_value(
            "shifted",
            "key",
            ":",
            vec![Seg::Literal {
                value: " secret".to_owned(),
                case_insensitive: false,
                capture: false,
            }],
        );
        shifted.priority = 0;
        assert_eq!(scrub(&compile(vec![winner, shifted]), "key: secret"), "***");

        // A builtin or literal wholly inside the winner's capture keeps the
        // frame because every loser window is covered.
        let token_key = "azxdev_1234567890abcdef12345678";
        let kv = kv_spec(
            "kv",
            &["password"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            10,
            true,
        );
        let builtin = rule(
            "secrets",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("secret:all").expect("known preset"),
            },
        );
        assert_eq!(
            scrub(
                &compile(vec![kv, builtin]),
                &format!("password={token_key}")
            ),
            "password=***"
        );

        let mut winner = context_value("winner", "key", ": ", vec![run(Charset::Token, 1, None)]);
        winner.priority = 10;
        let inner = rule("inner", literal_segments(&["secret"]));
        assert_eq!(
            scrub(&compile(vec![winner, inner]), "key: super-secret"),
            "key: ***"
        );

        // An empty-capture Context(Value) winner sharing cap.start with a
        // non-empty Context(Value) loser cannot qualify as a same-value
        // alternative; it falls back to the fail-closed union instead of
        // leaving the loser's value in the clear.
        let empty_value_seg = || {
            vec![Seg::Run {
                charset: Charset::Token,
                min: 0,
                max: Some(0),
                maximal: true,
                capture: false,
            }]
        };
        let mut empty_winner = context_value("empty_winner", "key", ": ", empty_value_seg());
        empty_winner.priority = 10;
        let mut non_empty_loser = context_value(
            "non_empty_loser",
            "key",
            ": ",
            vec![run(Charset::Token, 1, None)],
        );
        non_empty_loser.priority = 0;
        let report = compile(vec![empty_winner, non_empty_loser])
            .scrub_report("key: secret")
            .expect("scan runs");
        assert_eq!(report.text, "***");
        assert_eq!(geometry(&report.spans), vec![(0, 11)]);
        assert_eq!(report.spans[0].rule, "empty_winner");

        // Reversing priorities: a non-empty Context(Value) winner sharing exact
        // cap.start with an empty-capture Context(Value) loser still preserves
        // its frame because the empty loser covers zero bytes.
        let mut non_empty_winner = context_value(
            "non_empty_winner",
            "key",
            ": ",
            vec![run(Charset::Token, 1, None)],
        );
        non_empty_winner.priority = 10;
        let mut empty_same_start_loser =
            context_value("empty_same_start_loser", "key", ": ", empty_value_seg());
        empty_same_start_loser.priority = 0;
        assert_eq!(
            scrub(
                &compile(vec![non_empty_winner, empty_same_start_loser]),
                "key: secret"
            ),
            "key: ***"
        );

        // Two same-span empty-capture Context(Value) rules on "key: " and a
        // solo empty-capture rule on "key: " both preserve the frame.
        let mut empty_high = context_value("empty_high", "key", ": ", empty_value_seg());
        empty_high.priority = 10;
        let mut empty_low = context_value("empty_low", "key", ": ", empty_value_seg());
        empty_low.priority = 0;
        assert_eq!(
            scrub(&compile(vec![empty_high, empty_low]), "key: "),
            "key: ***"
        );
        let solo_empty = context_value("solo_empty", "key", ": ", empty_value_seg());
        assert_eq!(scrub(&compile(vec![solo_empty]), "key: "), "key: ***");

        // A nullable Context(Value) rule (min: 0) on a folded leading-invisible
        // value produces an empty raw capture and a non-empty folded capture;
        // the non-empty folded winner preserves the frame and masks the secret.
        let nullable = context_value("nullable", "key", ": ", vec![run(Charset::Token, 0, None)]);
        assert_eq!(
            compile(vec![nullable])
                .scrub_folded(
                    "key: \u{200b}secret",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "key: ***"
        );
    }

    #[test]
    fn enclosing_matches_survive_inner_substring_patterns() {
        for prefixes in [["key", "api-key-"], ["api-key-", "key"]] {
            let mut spec = prefix("p", &prefixes, 4);
            if let RuleSpecKind::Prefix { left, .. } = &mut spec.kind {
                *left = Boundary::Word;
            }
            let redactor = compile(vec![spec]);
            let report = redactor.scrub_report("api-key-12345").expect("scan runs");
            assert_eq!(report.text, "***", "prefixes {prefixes:?}");
            assert_eq!(geometry(&report.spans), vec![(0, 13)]);
        }

        for phrases in [["cookie", "set-cookie:"], ["set-cookie:", "cookie"]] {
            let spec = rule(
                "c",
                RuleSpecKind::Context {
                    phrases: phrases.iter().map(|p| (*p).to_owned()).collect(),
                    value_segments: vec![run(Charset::Token, 4, None)],
                    sep_chars: ": ".to_owned(),
                    max_sep_bytes: 2,
                    case_insensitive: false,
                    left: Boundary::Word,
                    right: Boundary::Word,
                    target: RedactTarget::Full,
                },
            );
            let report = compile(vec![spec])
                .scrub_report("set-cookie: abcd")
                .expect("scan runs");
            assert_eq!(report.text, "***", "phrases {phrases:?}");
            assert_eq!(geometry(&report.spans), vec![(0, 16)]);
        }

        // The folded lane keeps the enclosing match as well, including when
        // the inner match ends earlier in folded coordinates.
        for prefixes in [["key", "api-key-"], ["api-key-", "key"]] {
            let mut spec = prefix("p", &prefixes, 4);
            if let RuleSpecKind::Prefix { left, .. } = &mut spec.kind {
                *left = Boundary::Word;
            }
            let redactor = compile(vec![spec]);
            assert_eq!(
                redactor
                    .scrub_folded(
                        "api-\u{200b}key-12345",
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        None,
                    )
                    .expect("folded scan runs"),
                "***",
                "folded prefixes {prefixes:?}"
            );
        }
        for phrases in [["cookie", "set-cookie:"], ["set-cookie:", "cookie"]] {
            let spec = rule(
                "c",
                RuleSpecKind::Context {
                    phrases: phrases.iter().map(|p| (*p).to_owned()).collect(),
                    value_segments: vec![run(Charset::Token, 4, None)],
                    sep_chars: ": ".to_owned(),
                    max_sep_bytes: 2,
                    case_insensitive: false,
                    left: Boundary::Word,
                    right: Boundary::Word,
                    target: RedactTarget::Full,
                },
            );
            let redactor = compile(vec![spec]);
            assert_eq!(
                redactor
                    .scrub_folded(
                        "set-\u{200b}cookie: abcd",
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        None,
                    )
                    .expect("folded scan runs"),
                "***",
                "folded phrases {phrases:?}"
            );
        }
    }

    #[test]
    fn equal_end_suffix_patterns_respect_rejection_and_allowlists() {
        for prefixes in [["key-", "api-key-"], ["api-key-", "key-"]] {
            let mut spec = prefix("p", &prefixes, 4);
            if let RuleSpecKind::Prefix { left, .. } = &mut spec.kind {
                *left = Boundary::Word;
            }
            assert_eq!(
                scrub(&compile(vec![spec]), "api-key-12345"),
                "***",
                "prefixes {prefixes:?}"
            );

            let mut allowed = prefix("p", &prefixes, 4);
            if let RuleSpecKind::Prefix { left, .. } = &mut allowed.kind {
                *left = Boundary::Word;
            }
            allowed.allow_exact = vec!["api-key-12345".to_owned()];
            assert_eq!(
                scrub(&compile(vec![allowed]), "api-key-12345"),
                "api-***",
                "allowlisted enclosing prefix {prefixes:?}"
            );
            let mut folded = prefix("p", &prefixes, 4);
            if let RuleSpecKind::Prefix { left, .. } = &mut folded.kind {
                *left = Boundary::Word;
            }
            assert_eq!(
                compile(vec![folded])
                    .scrub_folded(
                        "api-\u{200b}key-12345",
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        None,
                    )
                    .expect("folded scan runs"),
                "***",
                "folded equal-end prefixes {prefixes:?}"
            );
        }

        let equal_end_context = |phrases: &[&str]| {
            rule(
                "c",
                RuleSpecKind::Context {
                    phrases: phrases.iter().map(|p| (*p).to_owned()).collect(),
                    value_segments: vec![run(Charset::Token, 4, None)],
                    sep_chars: ": ".to_owned(),
                    max_sep_bytes: 2,
                    case_insensitive: false,
                    left: Boundary::Word,
                    right: Boundary::Word,
                    target: RedactTarget::Full,
                },
            )
        };
        for phrases in [["cookie", "set-cookie"], ["set-cookie", "cookie"]] {
            assert_eq!(
                scrub(
                    &compile(vec![equal_end_context(&phrases)]),
                    "set-cookie: abcd"
                ),
                "***",
                "phrases {phrases:?}"
            );
            let mut allowed = equal_end_context(&phrases);
            allowed.allow_exact = vec!["set-cookie: abcd".to_owned()];
            assert_eq!(
                scrub(&compile(vec![allowed]), "set-cookie: abcd"),
                "set-***",
                "allowlisted enclosing context {phrases:?}"
            );
            assert_eq!(
                compile(vec![equal_end_context(&phrases)])
                    .scrub_folded(
                        "set-\u{200b}cookie: abcd",
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        None,
                    )
                    .expect("folded scan runs"),
                "***",
                "folded equal-end context {phrases:?}"
            );
        }

        // A validator-rejected enclosing literal leaves the inner suffix
        // match enumerable.
        let mut card = literals("card", &["378282246310005", "card-378282246310005"]);
        card.validator = Some(Validator::Luhn);
        assert_eq!(
            scrub(&compile(vec![card]), "card-378282246310005"),
            "card-***"
        );
    }

    #[test]
    fn allowlisted_and_rejected_high_priority_alternatives_disappear_before_clustering() {
        let specs = |mut full: RuleSpec| {
            let mut peel = json_array_context("prefix_peel", 3, true);
            peel.priority = 3;
            full.priority = 4;
            vec![full, peel]
        };
        let text = "{\"set-cookie\": [\"session=abc; Path=/\"]}";

        let mut full = json_array_context("full_array", 4, false);
        full.allow_exact = vec!["SET-COOKIE\": [\"SESSION=ABC; PATH=/\"]".to_owned()];
        full.allow_case_insensitive = true;
        let report = compile(specs(full)).scrub_report(text).expect("scan runs");
        assert_eq!(report.text, "{\"set-cookie\": \"***\"");
        assert_eq!(geometry(&report.spans), vec![(2, 39)]);
        assert_eq!(report.spans[0].rule, "prefix_peel");

        let mut rejected = json_array_context("full_array", 4, false);
        rejected.validator = Some(Validator::HasDigit);
        let report = compile(specs(rejected))
            .scrub_report(text)
            .expect("scan runs");
        assert_eq!(report.text, "{\"set-cookie\": \"***\"");
        assert_eq!(geometry(&report.spans), vec![(2, 39)]);
        assert_eq!(report.spans[0].rule, "prefix_peel");
    }

    #[test]
    fn same_value_alternative_provenance_keeps_loser_only_outer_bytes_intact() {
        let text = "{\"set-cookie\": [\"session=abc; Path=/\"]}";
        let mut close = rule("close", literal_segments(&["}"]));
        close.stage = 1;
        close.replace = Some(Replace::Literal("]".to_owned()));
        let specs = vec![
            json_array_context("full_array", 4, false),
            json_array_context("prefix_peel", 3, true),
            close,
        ];
        let redactor = compile(specs);
        let report = redactor.scrub_report(text).expect("scan runs");
        assert_eq!(report.text, "{\"set-cookie\": \"***\"]");
        assert_eq!(geometry(&report.spans), vec![(2, 38), (38, 39)]);
        assert_eq!(report.spans[1].rule, "close");

        // A later-stage edit wholly inside a losing nested phrase's prefix
        // also maps back to the input rather than to the narrowed winner.
        let mut short = json_array_context("short", 10, false);
        if let RuleSpecKind::Context { phrases, .. } = &mut short.kind {
            *phrases = vec!["cookie\"".to_owned()];
        }
        let mut long = json_array_context("long", 0, false);
        if let RuleSpecKind::Context { phrases, .. } = &mut long.kind {
            *phrases = vec!["set-cookie\"".to_owned()];
        }
        let mut lost_prefix = rule("lost_prefix", literal_segments(&["set-"]));
        lost_prefix.stage = 1;
        lost_prefix.replace = Some(Replace::Literal("<".to_owned()));
        let redactor = compile(vec![short, long, lost_prefix]);
        let report = redactor.scrub_report(text).expect("scan runs");
        assert_eq!(report.text, "{\"<cookie\": \"***\"}");
        assert_eq!(geometry(&report.spans), vec![(2, 6), (6, 38)]);
        assert_eq!(report.spans[0].rule, "lost_prefix");
        assert_eq!(report.spans[1].rule, "short");

        // An unrelated trailing invisible forces both folded and raw lanes
        // without expanding the later prefix match across a deletion gap.
        let trailing = "{\"set-cookie\": [\"session=abc; Path=/\"]}\u{200b}";
        assert_eq!(
            redactor
                .scrub_folded(trailing, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("folded scan runs"),
            "{\"<cookie\": \"***\"}\u{200b}"
        );
        let folded = redactor
            .find_spans_folded(trailing, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("folded scan runs");
        assert_eq!(geometry(&folded), vec![(2, 6), (6, 38)]);
        assert_eq!(folded[0].rule, "lost_prefix");
        assert_eq!(folded[1].rule, "short");

        // A masked surrogate in the same stage's tail survives the splice
        // with its printability position carried into the later stage.
        let mut ak = prefix("ak", &["ak-"], 4);
        ak.stage = 1;
        let redactor = compile(vec![
            json_array_context("full_array", 4, false),
            json_array_context("prefix_peel", 3, true),
            ak,
        ]);
        let text = "{\"set-cookie\": [\"session=abc; Path=/\"]} ak-\u{fffd}abc12345";
        let masked_position = text
            .chars()
            .position(|scalar| scalar == '\u{fffd}')
            .expect("the fixture carries the surrogate");
        assert_eq!(
            redactor
                .scrub_folded_masked(text, RENDERLESS, false, None, &[masked_position],)
                .expect("folded scan runs"),
            "{\"set-cookie\": \"***\"} ***"
        );
    }

    #[test]
    fn a_token_digests_the_merged_union_slice() {
        let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
        outer.priority = 10;
        outer.replace = Some(Replace::Token(None));
        let inner = rule("inner", literal_segments(&["fghijklmno"]));
        let redactor = compile(vec![outer, inner]);
        let digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, "abcdefghijklmno");
        assert_eq!(scrub(&redactor, "abcdefghijklmno!"), format!("~{digest}!"));
    }

    // --- identity, reports, caps -------------------------------------------

    #[test]
    fn scrub_is_the_identity_object_when_nothing_fires() {
        let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
        let text = "nothing sensitive here";
        let out = redactor.scrub(text).expect("runs");
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out, text);
    }

    #[test]
    fn contains_stops_at_the_first_firing_rule() {
        let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
        assert!(redactor.contains("sk-abc12345").expect("no input cap"));
        assert!(!redactor.contains("nothing here").expect("no input cap"));
    }

    #[test]
    fn find_spans_reports_codepoint_bounds_and_both_resolution_modes() {
        let redactor = compile(vec![
            rule("outer", literal_segments(&["abcdefghij"])),
            rule("inner", literal_segments(&["fghijklmno"])),
        ]);
        let resolved = redactor.find_spans("abcdefghijklmno", true).expect("runs");
        assert_eq!(resolved.len(), 1);
        assert_eq!((resolved[0].start, resolved[0].end), (0, 15));
        let raw = redactor.find_spans("abcdefghijklmno", false).expect("runs");
        assert_eq!(raw.len(), 2);
        // Codepoints, not bytes: "é" is one codepoint and two bytes.
        let accented = compile(vec![rule("acute", literal_segments(&["é"]))]);
        let spans = accented.find_spans("é!", true).expect("runs");
        assert_eq!((spans[0].start, spans[0].end), (0, 1));
    }

    // --- matched labels ----------------------------------------------------

    fn labelled(name: &str, label: &str, literals: &[&str]) -> RuleSpec {
        let mut spec = rule(name, literal_segments(literals));
        spec.label = Some(label.to_owned());
        spec
    }

    /// The sorted, deduplicated label set `find_spans(text, false)` implies:
    /// the oracle `matched_labels` is defined against.
    fn unresolved_span_labels(redactor: &CompiledRedactor, text: &str) -> Vec<String> {
        let mut labels: Vec<String> = redactor
            .find_spans(text, false)
            .expect("runs")
            .into_iter()
            .map(|span| span.label)
            .collect();
        labels.sort_unstable();
        labels.dedup();
        labels
    }

    #[test]
    fn matched_labels_reports_each_firing_label_sorted_and_deduplicated() {
        // Two rules share one label: the classification names that kind once,
        // whichever of them fires.
        let redactor = compile(vec![
            labelled("z_last", "credential", &["ZED"]),
            labelled("a_first", "credential", &["ALPHA"]),
            labelled("pii", "identifier", &["4111"]),
            labelled("never", "absent", &["never-present"]),
        ]);
        assert_eq!(
            redactor.matched_labels("ALPHA 4111 ZED").expect("runs"),
            vec!["credential", "identifier"]
        );
        assert_eq!(
            redactor.matched_labels("ZED only").expect("runs"),
            vec!["credential"]
        );
        assert!(
            redactor
                .matched_labels("nothing here")
                .expect("runs")
                .is_empty()
        );
    }

    #[test]
    fn matched_labels_defaults_to_the_rule_name_where_report_counts_keep_it() {
        let redactor = compile(vec![
            rule("sk", literal_segments(&["sk-"])),
            labelled("api_key", "credential", &["apikey-"]),
        ]);
        let text = "sk-1 and apikey-2";
        assert_eq!(
            redactor.matched_labels(text).expect("runs"),
            vec!["credential", "sk"]
        );
        // `counts` is keyed on the rule NAME: a label is the classification.
        assert_eq!(
            redactor.scrub_report(text).expect("runs").counts,
            vec![("sk".to_owned(), 1), ("api_key".to_owned(), 1)]
        );
    }

    #[test]
    fn matched_labels_agrees_with_contains_and_the_unresolved_span_labels() {
        // All seven rule kinds plus a namespace preset, so the invariant is
        // stated over every rule shape the engine has.
        let mut preset = rule(
            "preset",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("secret:default").expect("a preset"),
            },
        );
        preset.label = Some("credentials".to_owned());
        let mut exact = kv_rule("kv", &["password"]);
        exact.label = Some("credentials".to_owned());
        let redactor = compile(vec![
            prefix("prefix", &["sk-"], 4),
            exact,
            preset,
            rule("segment", literal_segments(&["/etc/passwd"])),
            context(
                "context",
                &["dob"],
                vec![run(custom("0123456789/"), 10, Some(10))],
            ),
            literals("literals", &["alpha-secret"]),
            url_rule("url", &["https"], &[]),
        ]);
        let samples = [
            ("", Vec::new()),
            ("nothing sensitive at all", Vec::new()),
            ("sk-abc12345", vec!["prefix"]),
            ("password=hunter2", vec!["credentials"]),
            ("token AKIAABCDEFGHIJKLMNOP", vec!["credentials"]),
            ("see /etc/passwd", vec!["segment"]),
            ("dob 02/29/2024", vec!["context"]),
            ("alpha-secret", vec!["literals"]),
            ("https://example.com", vec!["url"]),
            (
                "sk-abc12345 password=hunter2 /etc/passwd alpha-secret",
                vec!["credentials", "literals", "prefix", "segment"],
            ),
        ];
        for (text, expected) in samples {
            let labels = redactor.matched_labels(text).expect("runs");
            assert_eq!(labels, expected, "{text:?}");
            assert_eq!(
                labels.is_empty(),
                !redactor.contains(text).expect("runs"),
                "{text:?}: matched_labels and contains disagree"
            );
            assert_eq!(labels, unresolved_span_labels(&redactor, text), "{text:?}");
        }
    }

    #[test]
    fn matched_labels_reports_a_rule_the_resolved_report_hides() {
        // Resolved mode keeps one winner of an overlap; the classification is
        // the unresolved scan, so both rules that matched are named.
        let redactor = compile(vec![
            labelled("outer", "outer-kind", &["abcdefghij"]),
            labelled("inner", "inner-kind", &["fghijklmno"]),
        ]);
        let text = "abcdefghijklmno";
        assert_eq!(
            redactor.matched_labels(text).expect("runs"),
            vec!["inner-kind", "outer-kind"]
        );
        assert_eq!(
            redactor.find_spans(text, true).expect("runs").len(),
            1,
            "the resolved report keeps one span"
        );
    }

    #[test]
    fn matched_labels_refuses_an_oversized_input_whatever_the_policy() {
        // Under the redact policy `contains` answers `true`; a classification
        // that never examined the text must not look clean, so it refuses.
        let redactor = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "[overflow]");
        assert!(redactor.contains("sk-abc12345").expect("policy answers"));
        let error = redactor
            .matched_labels("sk-abc12345")
            .expect_err("a classification refuses");
        assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
    }

    #[test]
    fn matched_labels_never_consults_the_span_budget() {
        // Classification emits no span list, so `max_spans` cannot bound the
        // scan: a zero budget still classifies every firing rule.
        let redactor = CompiledRedactor::compile(
            vec![prefix("sk", &["sk-"], 4), prefix("pk", &["pk-"], 4)],
            None,
            Some(0),
        )
        .expect("compiles");
        let text = "sk-abc12345 and pk-def67890";
        assert!(
            redactor.scrub(text).is_err(),
            "the span budget still bounds a scrub"
        );
        assert_eq!(
            redactor.matched_labels(text).expect("runs"),
            vec!["pk", "sk"]
        );
    }

    #[test]
    fn fire_order_runs_earlier_stages_first_for_out_of_stage_order_rules() {
        let mut late_first = labelled("late_a", "stage1", &["LATE-A"]);
        late_first.stage = 1;
        let mut late_second = labelled("late_b", "stage1_b", &["LATE-B"]);
        late_second.stage = 1;
        let mut early = labelled("early", "stage0", &["EARLY"]);
        early.stage = 0;

        let redactor = compile(vec![late_first, late_second, early]);
        assert_eq!(
            redactor.fire_order,
            vec![2, 0, 1],
            "fire_order places stage 0 before stage 1 while preserving declaration order within a stage"
        );

        assert!(redactor.contains("EARLY").expect("runs"));
        assert!(redactor.contains("LATE-A").expect("runs"));
        assert!(!redactor.contains("nothing").expect("runs"));
        assert_eq!(
            redactor
                .matched_labels("LATE-B EARLY LATE-A")
                .expect("runs"),
            vec!["stage0", "stage1", "stage1_b"]
        );
        assert_eq!(
            redactor
                .matched_labels_folded(
                    "EA\u{200b}RLY LATE-A",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                )
                .expect("runs"),
            vec!["stage0", "stage1"]
        );
    }

    #[test]
    fn matched_labels_folded_classifies_both_lanes() {
        let redactor = compile(vec![
            prefix("cennan", &["w-"], 32),
            rule("token", literal_segments(&["raw-token"])),
        ]);
        let evasion = format!("w-\u{200b}{}", "a".repeat(32));
        let mode = fold_impl::Mode::AsciiPrintable;
        assert!(
            redactor.matched_labels(&evasion).expect("runs").is_empty(),
            "the raw bytes do not match the grammar"
        );
        assert_eq!(
            redactor
                .matched_labels_folded(&evasion, mode, false, None)
                .expect("runs"),
            vec!["cennan"]
        );
        let mixed = format!("raw-token {evasion}");
        assert_eq!(
            redactor
                .matched_labels_folded(&mixed, mode, false, None)
                .expect("runs"),
            vec!["cennan", "token"]
        );
        for text in [evasion.as_str(), mixed.as_str(), "nothing", ""] {
            let labels = redactor
                .matched_labels_folded(text, mode, false, None)
                .expect("runs");
            assert_eq!(
                labels.is_empty(),
                !redactor
                    .contains_folded(text, mode, false, None)
                    .expect("runs"),
                "{text:?}: matched_labels_folded and contains_folded disagree"
            );
            let mut expected: Vec<String> = redactor
                .find_spans_folded(text, mode, false, None, false)
                .expect("runs")
                .into_iter()
                .map(|span| span.label)
                .collect();
            expected.sort_unstable();
            expected.dedup();
            assert_eq!(labels, expected, "{text:?}");
        }
    }

    #[test]
    fn matched_labels_folded_projects_an_allowlist_onto_the_original() {
        // The allowlist reads the candidate mapped back to the original text,
        // so an exempt raw value stays exempt even where the fold hides the
        // lookalike: the offset request is what keeps the two lanes from
        // classifying the same text differently.
        let mut exempt = prefix("sk", &["sk-"], 4);
        exempt.allow_exact = vec!["sk-demo".to_owned()];
        let redactor = compile(vec![exempt]);
        let mode = fold_impl::Mode::AsciiPrintable;
        assert!(
            redactor
                .matched_labels_folded("sk-demo", mode, false, None)
                .expect("runs")
                .is_empty()
        );
        assert_eq!(
            redactor
                .matched_labels_folded("sk-\u{200b}demo", mode, false, None)
                .expect("runs"),
            vec!["sk"]
        );
    }

    #[test]
    fn matched_labels_covers_the_full_rule_budget() {
        // 256 rules with 256 distinct labels is `MAX_RULES`: the last label id
        // is 255, the top bit of the 32-byte set, so this pins the bitset's
        // boundary and the `u8` id without a 257th rule to reach it.
        let specs: Vec<RuleSpec> = (0..MAX_RULES)
            .map(|index| {
                let mut spec = rule(
                    &format!("r{index:03}"),
                    literal_segments(&[&format!("secret{index:03}")]),
                );
                spec.label = Some(format!("kind{index:03}"));
                spec
            })
            .collect();
        let redactor = compile(specs);
        let text: Vec<String> = (0..MAX_RULES)
            .map(|index| format!("secret{index:03}"))
            .collect();
        let text = text.join(" ");
        let expected: Vec<String> = (0..MAX_RULES)
            .map(|index| format!("kind{index:03}"))
            .collect();
        assert_eq!(redactor.matched_labels(&text).expect("runs"), expected);
        assert_eq!(unresolved_span_labels(&redactor, &text), expected);
    }

    #[test]
    fn matched_labels_folded_treats_a_masked_position_as_non_printable() {
        // The Python boundary neutralizes a lone surrogate to U+FFFD and marks
        // its character position. That scalar is printable, so only the mask
        // rejoins the literal it was splitting; without it the classification
        // would disagree with the fire predicate on the same argument.
        let redactor = compile(vec![literals("known", &["AKIAIOSFODNN7EXAMPLE"])]);
        let text = "AKIA\u{fffd}IOSFODNN7EXAMPLE";
        let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
        assert!(
            redactor
                .matched_labels_folded(text, mode, false, None)
                .expect("runs")
                .is_empty(),
            "the neutralized scalar is printable, so the raw fold keeps it"
        );
        assert_eq!(
            redactor
                .matched_labels_folded_masked(text, mode, false, None, &[4])
                .expect("runs"),
            vec!["known"]
        );
        assert!(
            redactor
                .contains_folded_masked(text, mode, false, None, &[4])
                .expect("runs"),
            "the mask is what makes the classification agree with the fire predicate"
        );
    }

    #[test]
    fn matched_labels_folded_enforces_the_fold_arguments() {
        let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
        // A bad `fold_fullstop` is a refusal, never a limit overflow.
        let refused = redactor
            .matched_labels_folded("x", fold_impl::Mode::AsciiPrintable, true, None)
            .expect_err("an impossible fold_fullstop refuses");
        assert!(!refused.is_limit_exceeded());
        // `max_chars` is fail-closed whatever the policy.
        let policy = redacting(vec![prefix("sk", &["sk-"], 4)], 64, "[overflow]");
        let error = policy
            .matched_labels_folded(
                "sk-abc12345",
                fold_impl::Mode::AsciiPrintable,
                false,
                Some(4),
            )
            .expect_err("over the fold budget");
        assert_eq!(error.kind(), RedactorErrorKind::CharLimitExceeded);
    }

    #[test]
    fn scrub_report_spans_match_resolved_find_spans() {
        let mut stage0 = rule("stage0", literal_segments(&["BETA"]));
        stage0.stage = 0;
        stage0.replace = Some(Replace::Literal("<S0>".to_owned()));
        let mut stage1_early = rule("stage1_early", literal_segments(&["ALPHA"]));
        stage1_early.stage = 1;
        stage1_early.replace = Some(Replace::Literal("<S1>".to_owned()));
        let mut stage1_overlap = rule("stage1_overlap", literal_segments(&["<S0>!"]));
        stage1_overlap.stage = 1;
        stage1_overlap.replace = Some(Replace::Literal("<BOTH>".to_owned()));
        let redactor = compile(vec![stage0, stage1_early, stage1_overlap]);

        // Stage 1 matches before stage 0: collected out of start order while
        // counts keep pipeline first-fire order.
        let out_of_order = "ALPHA BETA";
        let report = redactor.scrub_report(out_of_order).expect("runs");
        assert_eq!(
            report.spans,
            redactor.find_spans(out_of_order, true).expect("runs")
        );
        assert_eq!(
            report.counts,
            vec![("stage0".to_owned(), 1), ("stage1_early".to_owned(), 1)]
        );
        assert_eq!(
            report
                .spans
                .iter()
                .map(|span| (span.start, span.end, span.rule.as_str()))
                .collect::<Vec<_>>(),
            vec![(0, 5, "stage1_early"), (6, 10, "stage0")]
        );

        // Equal-start cross-stage overlap and multibyte UTF-8 offsets.
        let cross_stage = "é 🔐 ALPHA BETA!";
        let report = redactor.scrub_report(cross_stage).expect("runs");
        assert_eq!(
            report.spans,
            redactor.find_spans(cross_stage, true).expect("runs")
        );
        assert_eq!(
            report
                .spans
                .iter()
                .map(|span| (span.start, span.end, span.rule.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (4, 9, "stage1_early"),
                (10, 14, "stage0"),
                (10, 15, "stage1_overlap"),
            ]
        );

        // Empty and no-match inputs.
        for clean in ["", "plain é 🔐 text"] {
            let report = redactor.scrub_report(clean).expect("runs");
            assert!(report.counts.is_empty());
            assert!(report.spans.is_empty());
            assert_eq!(
                report.spans,
                redactor.find_spans(clean, true).expect("runs")
            );
        }
    }

    #[test]
    fn scrub_report_counts_merge_same_name_rules_in_first_fire_order() {
        // Two rules share a name: their hits merge into one count entry, kept
        // at the position where that name first fired, and each rule resolves
        // its slot once rather than scanning the counts per span.
        let redactor = compile(vec![
            rule("shared", literal_segments(&["aa"])),
            rule("other", literal_segments(&["bb"])),
            rule("shared", literal_segments(&["cc"])),
        ]);
        let report = redactor.scrub_report("cc bb aa aa").expect("runs");
        assert_eq!(
            report.counts,
            vec![("shared".to_owned(), 3), ("other".to_owned(), 1)]
        );
        // The scrubbed text is the same pass as `scrub`, and no rule fires on
        // a text it cannot match.
        assert_eq!(report.text, "*** *** *** ***");
        assert!(
            redactor
                .scrub_report("nothing")
                .expect("runs")
                .counts
                .is_empty()
        );
    }

    #[test]
    fn max_spans_refuses_instead_of_truncating() {
        let spec = prefix("sk", &["sk-"], 4);
        let redactor = CompiledRedactor::compile(vec![spec], None, Some(1)).expect("compiles");
        let two = "sk-abc12345 and sk-def67890";
        let err = redactor.scrub(two).expect_err("second span refused");
        assert!(err.message().contains("max_spans"), "{}", err.message());
        assert_eq!(scrub(&redactor, "sk-abc12345"), "***");
    }

    // --- bounded max_rounds ------------------------------------------------

    /// A literal rule at `stage` that rewrites `from` to `to`.
    pub(super) fn rewrite(name: &str, stage: u8, from: &str, to: &str) -> RuleSpec {
        let mut spec = literals(name, &[from]);
        spec.stage = stage;
        spec.replace = Some(Replace::Literal(to.to_owned()));
        spec
    }

    pub(super) fn round_options(max_rounds: usize) -> CompiledRedactorOptions {
        CompiledRedactorOptions {
            max_rounds,
            ..CompiledRedactorOptions::default()
        }
    }

    pub(super) fn with_rounds(specs: Vec<RuleSpec>, max_rounds: usize) -> CompiledRedactor {
        CompiledRedactor::compile_with_options(specs, round_options(max_rounds))
            .expect("specs compile")
    }

    /// Two links of a chain that needs a second round: stage 1 turns `G` into
    /// `XY` and stage 0 expands `XY`, so no single pass can see both.
    fn two_link_cascade() -> Vec<RuleSpec> {
        vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", "abcdefghijkl"),
        ]
    }

    /// Three links, one per round: stage 2 turns `ccc` into `bbb`, stage 1
    /// `bbb` into `aaa`, and stage 0 `aaa` into the final redaction.
    fn three_link_cascade() -> Vec<RuleSpec> {
        vec![
            rewrite("third", 2, "ccc", "bbb"),
            rewrite("second", 1, "bbb", "aaa"),
            rewrite("first", 0, "aaa", "***"),
        ]
    }

    #[test]
    fn max_rounds_is_validated_at_compile_time() {
        assert_eq!(MAX_ROUNDS, 32, "the documented round cap");
        for max_rounds in [0, MAX_ROUNDS + 1] {
            let error =
                CompiledRedactor::compile_with_options(Vec::new(), round_options(max_rounds))
                    .err()
                    .expect("out of range");
            assert_eq!(error.kind(), RedactorErrorKind::Refused);
            assert!(
                error.message().contains("max_rounds"),
                "{}",
                error.message()
            );
        }
        for max_rounds in [1, MAX_ROUNDS] {
            with_rounds(Vec::new(), max_rounds);
        }
    }

    #[test]
    fn the_default_option_set_is_one_round() {
        // A derived `Default` would zero the field and refuse every ordinary
        // scan, so the default is pinned both as a value and as behaviour.
        assert_eq!(CompiledRedactorOptions::default().max_rounds, 1);
        let redactor = CompiledRedactor::compile_with_options(
            vec![rewrite("double", 0, "a", "aa")],
            CompiledRedactorOptions::default(),
        )
        .expect("the default options compile");
        assert_eq!(scrub(&redactor, "a"), "aa");
    }

    #[test]
    fn one_round_runs_the_single_pass_only() {
        let redactor = with_rounds(two_link_cascade(), 1);
        assert_eq!(scrub(&redactor, "G"), "XY", "stage 1's own output stands");
        // The single-pass replacement every earlier release shipped.
        let double = with_rounds(vec![rewrite("double", 0, "a", "aa")], 1);
        assert_eq!(scrub(&double, "a"), "aa");
    }

    #[test]
    fn a_second_round_converges_a_two_link_cascade() {
        let redactor = with_rounds(two_link_cascade(), 2);
        let text = "G";
        assert_eq!(scrub(&redactor, text), "abcdefghijkl");
        // The report comes out of the same pass as the redaction.
        let report = redactor.scrub_report(text).expect("converged");
        assert_eq!(report.text, scrub(&redactor, text));
        assert_eq!(
            report.spans,
            redactor.find_spans(text, true).expect("converged")
        );
        assert_eq!(
            report.counts,
            vec![("grow".to_owned(), 1), ("expand".to_owned(), 1)]
        );
        // One edit per round, so two spans are charged and the confirmation
        // pass behind the spent budget charges nothing.
        let two_spans = CompiledRedactor::compile_with_options(
            two_link_cascade(),
            CompiledRedactorOptions {
                max_spans: Some(2),
                ..round_options(2)
            },
        )
        .expect("specs compile");
        assert_eq!(scrub(&two_spans, text), "abcdefghijkl");
        let one_span = CompiledRedactor::compile_with_options(
            two_link_cascade(),
            CompiledRedactorOptions {
                max_spans: Some(1),
                ..round_options(2)
            },
        )
        .expect("specs compile");
        let error = one_span.scrub(text).expect_err("two edits, one span");
        assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
        // The folded pipeline converges to the same text and span geometry.
        let folded = redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("converged");
        assert_eq!(folded, "abcdefghijkl");
        let folded_spans = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("converged");
        assert_eq!(geometry(&folded_spans), geometry(&report.spans));
    }

    #[test]
    fn every_multi_round_refold_enforces_max_chars() {
        let redactor = with_rounds(two_link_cascade(), 2);
        // The input and round 0's `XY` fit. Only the converged round's
        // twelve-scalar output crosses the fold's independent cap.
        let error = redactor
            .scrub_folded("G", fold_impl::Mode::AsciiPrintable, false, Some(11))
            .expect_err("the final refold crosses max_chars");
        assert_eq!(error.kind(), RedactorErrorKind::CharLimitExceeded);
    }

    #[test]
    fn a_third_link_refuses_at_two_rounds() {
        let two = with_rounds(three_link_cascade(), 2);
        let error = two.scrub("ccc").expect_err("still changing");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert!(
            error.message().contains("max_rounds"),
            "{}",
            error.message()
        );
        assert!(error.is_limit_exceeded(), "the round cap is a limit");
        // The same chain converges once the budget covers all three links.
        let three = with_rounds(three_link_cascade(), 3);
        assert_eq!(scrub(&three, "ccc"), "***");
    }

    #[test]
    fn folded_only_growth_can_refuse_while_the_raw_lane_is_converged() {
        let redactor = with_rounds(vec![rewrite("double", 0, "ab", "abab")], 2);
        let text = "a\u{200b}b";

        assert_eq!(scrub(&redactor, text), text);
        let error = redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("the fold reveals a rule that keeps growing");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    }

    #[test]
    fn cancelling_stage_edits_do_not_prove_a_fixed_point() {
        let specs = || {
            vec![
                rewrite("forward", 0, "a", "b"),
                rewrite("back", 1, "b", "a"),
            ]
        };
        // The single pass retains its old net output, but every stage still
        // changes bytes on every repeated round. Equal round-boundary text is
        // therefore not the zero-edit fixed point the round contract requires.
        assert_eq!(scrub(&with_rounds(specs(), 1), "a"), "a");
        let redactor = with_rounds(specs(), 2);
        let error = redactor.scrub("a").expect_err("the stages keep editing");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
        let error = redactor
            .scrub_folded("a", fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("the folded stages keep editing");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    }

    #[test]
    fn cancelling_edits_within_one_stage_do_not_prove_a_fixed_point() {
        let specs = || {
            vec![
                rewrite("drop", 0, "a", ""),
                rewrite("restore", 0, "b", "ab"),
            ]
        };
        // The two disjoint edits cancel in the stage's final bytes, but the
        // stage still changes bytes on every pass and must not converge.
        assert_eq!(scrub(&with_rounds(specs(), 1), "ab"), "ab");
        let redactor = with_rounds(specs(), 2);
        let error = redactor.scrub("ab").expect_err("the stage keeps editing");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
        let error = redactor
            .scrub_folded("ab", fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("the folded stage keeps editing");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    }

    #[test]
    fn a_multi_round_scan_does_not_bound_its_output_by_max_input_chars() {
        // `max_input_chars` admits input, never an intermediate or final
        // output: a 95-scalar input may converge to 106 scalars under a
        // 100-scalar cap.
        let text = format!("{}G{}", "a".repeat(50), "a".repeat(44));
        assert_eq!(text.chars().count(), 95);
        let specs = || {
            vec![
                rewrite("grow", 1, "G", "XY"),
                rewrite("expand", 0, "XY", "abcdefghijkl"),
            ]
        };
        let capped = CompiledRedactor::compile_with_options(
            specs(),
            CompiledRedactorOptions {
                max_input_chars: Some(100),
                ..round_options(2)
            },
        )
        .expect("specs compile");
        let out = scrub(&capped, &text);
        assert_eq!(out.chars().count(), 106);
        let folded = capped
            .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("the folded output may outgrow the input cap");
        assert_eq!(folded.chars().count(), 106);
        // The cap still refuses an input past it.
        let over = "a".repeat(101);
        assert_eq!(
            capped.scrub(&over).expect_err("input past the cap").kind(),
            RedactorErrorKind::InputLimitExceeded
        );
        // And no cap at all is required for a multi-round scan.
        let uncapped = with_rounds(specs(), 2);
        assert_eq!(scrub(&uncapped, "G"), "abcdefghijkl");
    }

    #[test]
    fn the_growth_ceiling_admits_the_bound_and_refuses_one_past_it() {
        // A 100-byte input with a 101-byte first round leaves `B` at its
        // 64 KiB floor, so each case differs only in the second round's
        // expansion.
        let text = format!("{}G{}", "a".repeat(50), "a".repeat(49));
        assert_eq!(text.len(), 100);
        let grow = |replacement: &str| {
            let specs = vec![
                rewrite("grow", 1, "G", "XY"),
                rewrite("expand", 0, "XY", replacement),
            ];
            CompiledRedactor::compile_with_options(specs, round_options(2)).expect("specs compile")
        };
        // Round 1 writes `L0 - 2 + K` bytes: 65535, 65536 (the ceiling), and
        // one past it.
        for (expansion, expected) in [(65_436usize, 65_535usize), (65_437, 65_536)] {
            let out = grow(&"z".repeat(expansion))
                .scrub(&text)
                .expect("inside the ceiling");
            assert_eq!(out.len(), expected);
        }
        let error = grow(&"z".repeat(65_438))
            .scrub(&text)
            .expect_err("one past the ceiling");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert_eq!(
            error.message(),
            "max_rounds growth ceiling exceeded: 65536 bytes from a 100-byte input and a 101-byte first round (rule \"expand\" in stage 0)"
        );
    }

    pub(super) fn assert_template_growth_refusal_before_render(
        redactor: &CompiledRedactor,
        text: &str,
    ) {
        for folded in [false, true] {
            TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.set(0));
            let error = if folded {
                redactor
                    .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                    .expect_err("the template crosses the growth ceiling")
            } else {
                redactor
                    .scrub(text)
                    .expect_err("the template crosses the growth ceiling")
            };
            assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
            assert_eq!(
                TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.get()),
                0,
                "the growth check must run before allocating the expanded template (folded={folded})"
            );
        }
    }

    #[test]
    fn later_round_growth_is_checked_before_template_expansion() {
        let name = "r".repeat(128);
        let mut expand = rewrite(&name, 0, "XY", "");
        expand.replace = Some(Replace::Template("{rule}".repeat(600)));
        let redactor = with_rounds(vec![rewrite("grow", 1, "G", "XY"), expand], 2);

        assert_template_growth_refusal_before_render(&redactor, "G");
    }

    #[test]
    fn diverged_raw_shadow_checks_growth_before_template_expansion() {
        let name = "r".repeat(128);
        let mut expand = rewrite(&name, 0, "XY", "");
        expand.replace = Some(Replace::Template("{rule}".repeat(600)));
        let redactor = with_rounds(
            vec![
                prefix("tok", &["tok-"], 3),
                rewrite("plant_grow", 1, "P", "XY"),
                expand,
            ],
            2,
        );

        assert_template_growth_refusal_before_render(&redactor, "tok-123\tP");
    }

    #[test]
    fn diverged_raw_shadow_attributes_tail_growth_refusal_to_growing_rule() {
        let expand_name = format!("expand_{}", "x".repeat(121));
        let mut expand = rewrite(&expand_name, 0, "XY", "");
        expand.replace = Some(Replace::Template("{rule}".repeat(511)));
        let redactor = with_rounds(
            vec![
                prefix("tok", &["tok-"], 3),
                expand,
                rewrite("shrink", 0, "SSSS", "x"),
                rewrite("plant_grow", 1, "P", "XY"),
                rewrite("plant_shrink", 1, "Q", "SSSS"),
            ],
            2,
        );
        let text = format!("tok-123\tP Q {}", "a".repeat(200));

        let raw_err = redactor
            .scrub(&text)
            .expect_err("raw pipeline crosses the growth ceiling on the trailing slice");
        let folded_err = redactor
            .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("diverged raw shadow crosses the growth ceiling on the trailing slice");

        assert_eq!(raw_err.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert_eq!(folded_err.kind(), RedactorErrorKind::RoundLimitExceeded);
        let expected_rule = format!("(rule {expand_name:?} in stage 0)");
        assert!(
            raw_err.message().contains(&expected_rule),
            "unexpected raw error: {}",
            raw_err.message()
        );
        assert_eq!(
            folded_err.message(),
            raw_err.message(),
            "diverged raw shadow must attribute trailing-slice growth refusal to the growing rule, matching scrub()"
        );
    }

    #[test]
    fn confirmation_growth_is_checked_before_template_expansion() {
        let name = "r".repeat(128);
        let mut expand = rewrite(&name, 0, "TRIGGER", "");
        expand.replace = Some(Replace::Template("{rule}".repeat(600)));
        let redactor = with_rounds(
            vec![
                rewrite("grow", 1, "G", "XY"),
                rewrite("reveal", 1, "XY", "TRIGGER"),
                expand,
            ],
            2,
        );

        assert_template_growth_refusal_before_render(&redactor, "G");
    }

    #[test]
    fn template_expansion_admits_the_exact_growth_ceiling() {
        let name = "r".repeat(128);
        let mut expand = rewrite(&name, 0, "XY", "");
        expand.replace = Some(Replace::Template("{rule}".repeat(512)));
        let redactor = with_rounds(vec![rewrite("grow", 1, "G", "XY"), expand], 2);

        TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.set(0));
        let out = redactor.scrub("G").expect("the exact ceiling fits");
        assert_eq!(out.len(), 65_536);
        assert_eq!(TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.get()), 65_536);
    }

    #[test]
    fn capture_and_token_growth_checks_match_rendered_lengths() {
        let cases = [
            (Replace::MaskCapture("m".repeat(15)), true),
            (Replace::MaskCapture("m".repeat(16)), false),
            (Replace::Token(Some("t".repeat(4))), true),
            (Replace::Token(Some("t".repeat(5))), false),
        ];
        // N = 10,000 bytes and L0 = 45,000 bytes, so B = 90,000.
        // Each exact replacement is 17 bytes plus the preserved separator.
        let text = "G ".repeat(5_000);
        for (replace, fits) in cases {
            let mut capture = prefix("capture", &["XY"], 6);
            capture.replace = Some(replace);
            let redactor = with_rounds(vec![rewrite("grow", 1, "G", "XYabcdef"), capture], 2);
            let result = redactor.scrub(&text);
            if fits {
                assert_eq!(
                    result.expect("the exact ceiling fits").len(),
                    90_000,
                    "the rendered length and the precomputed length agree"
                );
            } else {
                assert_eq!(
                    result.expect_err("one byte past the ceiling").kind(),
                    RedactorErrorKind::RoundLimitExceeded
                );
            }
        }
    }

    #[test]
    fn span_budget_refuses_before_a_growth_capped_later_round_splice() {
        let text = format!("{}G{}", "a".repeat(50), "a".repeat(49));
        let redactor = CompiledRedactor::compile_with_options(
            vec![
                rewrite("grow", 1, "G", "XY"),
                rewrite("expand", 0, "XY", "z".repeat(65_438).as_str()),
            ],
            CompiledRedactorOptions {
                max_spans: Some(1),
                ..round_options(2)
            },
        )
        .expect("specs compile");
        // Round 0 spends the only span. The next changing edit must refuse
        // that budget before its splice attempts an expansion past the
        // ceiling, rather than rendering the whole stage before checking.
        let error = redactor
            .scrub(&text)
            .expect_err("the second span is refused");
        assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
    }

    #[test]
    fn the_growth_ceiling_refuses_a_bound_its_arithmetic_cannot_hold() {
        for (input_bytes, round0_bytes) in [(usize::MAX, 0), (1, usize::MAX / 2 + 1)] {
            let error = GrowthCeiling::new(input_bytes, round0_bytes)
                .err()
                .expect("a ceiling this arithmetic cannot represent");
            assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
            assert!(
                error.message().contains("overflowed"),
                "{}",
                error.message()
            );
        }
        // The exact boundary the checks allow.
        assert!(GrowthCeiling::new(usize::MAX / 8, usize::MAX / 2).is_ok());
    }

    #[test]
    fn a_self_idempotent_kv_rule_is_not_recharged_after_the_first_round() {
        // `password=<value>` renders `password=***`, so round 1 re-fires the
        // same rule on its own output and reproduces those bytes. That second
        // match must charge nothing: one span is the whole budget.
        let redactor = CompiledRedactor::compile_with_options(
            vec![kv_rule("kv", &["password"])],
            CompiledRedactorOptions {
                max_spans: Some(1),
                ..round_options(2)
            },
        )
        .expect("specs compile");
        let text = "password=hunter2";
        assert_eq!(scrub(&redactor, text), "password=***");
        let report = redactor.scrub_report(text).expect("converged");
        assert_eq!(report.text, "password=***");
        assert_eq!(report.counts, vec![("kv".to_owned(), 1)]);
        assert_eq!(geometry(&report.spans), vec![(0, 16)]);
        assert_eq!(
            report.spans,
            redactor.find_spans(text, true).expect("converged")
        );
        // A round 0 that changes no bytes keeps the borrow.
        assert!(matches!(
            redactor.scrub("password=***").expect("converged"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn no_op_edits_preserve_origin_coordinates_for_later_changes() {
        // Round 1 resolves the self-idempotent KV match beside a real edit in
        // the same stage. Only the real edit may be recorded, and the map must
        // carry the no-op region without shifting either span back to the `G`.
        let redactor = CompiledRedactor::compile_with_options(
            vec![
                kv_rule("kv", &["password"]),
                rewrite("grow", 1, "G", "XY"),
                rewrite("expand", 0, "XY", "z"),
            ],
            CompiledRedactorOptions {
                max_spans: Some(3),
                ..round_options(2)
            },
        )
        .expect("specs compile");
        let text = "password=hunter2 G";
        let report = redactor.scrub_report(text).expect("converged");
        assert_eq!(report.text, "password=*** z");
        assert_eq!(
            report.counts,
            vec![
                ("kv".to_owned(), 1),
                ("grow".to_owned(), 1),
                ("expand".to_owned(), 1),
            ]
        );
        assert_eq!(geometry(&report.spans), vec![(0, 16), (17, 18), (17, 18)]);
        assert_eq!(
            report.spans,
            redactor.find_spans(text, true).expect("converged")
        );
        assert_eq!(
            report.spans,
            redactor
                .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect("converged")
        );
    }

    #[test]
    fn a_self_idempotent_userinfo_rule_is_not_recharged_after_the_first_round() {
        let redactor = CompiledRedactor::compile_with_options(
            vec![rule(
                "userinfo",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Log(LogRule::UriUserinfo),
                },
            )],
            CompiledRedactorOptions {
                max_spans: Some(1),
                ..round_options(2)
            },
        )
        .expect("specs compile");
        let text = "https://u:hunter2@h";
        assert_eq!(scrub(&redactor, text), "https://u:***@h");
        let report = redactor.scrub_report(text).expect("converged");
        assert_eq!(report.counts, vec![("userinfo".to_owned(), 1)]);
        assert_eq!(geometry(&report.spans), vec![(10, 17)]);
    }

    #[test]
    fn a_no_op_round_keeps_the_carried_printability_mask() {
        // Stage 1 removes the `ZZ` that blocks the card's digit run, and stage
        // 0 reveals the card behind a neutralized lone surrogate only once the
        // blocking bytes are gone. The mask therefore has to survive round 0's
        // splices, including the self-idempotent kv match the round repeats.
        let card = || {
            let mut spec = rule(
                "reveal",
                RuleSpecKind::Prefix {
                    prefixes: vec!["ak-".to_owned()],
                    min_tail: 16,
                    max_tail: None,
                    maximal: true,
                    tail_charset: Charset::Digits,
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                    escape_carveouts: false,
                },
            );
            spec.replace = Some(Replace::Literal("[card]".to_owned()));
            spec
        };
        let specs = || {
            vec![
                kv_rule("kv", &["password"]),
                card(),
                rewrite("unblock", 1, "ZZ", ""),
            ]
        };
        let text = "password=hunter2 ak-ZZ\u{fffd}4111111111111111";
        let masked_position = text
            .chars()
            .position(|scalar| scalar == '\u{fffd}')
            .expect("the fixture carries the surrogate");
        let redactor = with_rounds(specs(), 2);
        assert_eq!(
            redactor
                .scrub_folded_masked(text, RENDERLESS, false, None, &[masked_position])
                .expect("converged"),
            "password=*** [card]"
        );
        // Without a carried mask the printable replacement scalar breaks the
        // digit run, so the extra round cannot reveal the card.
        assert_eq!(
            redactor
                .scrub_folded(text, RENDERLESS, false, None)
                .expect("converged"),
            "password=*** ak-\u{fffd}4111111111111111"
        );
        // One round cannot reach the card at all, mask or not.
        let single = with_rounds(specs(), 1);
        assert_eq!(
            single
                .scrub_folded_masked(text, RENDERLESS, false, None, &[masked_position])
                .expect("single pass"),
            "password=*** ak-4111111111111111"
        );
    }

    /// Both round refusals (a text still changing after `max_rounds`, and a
    /// splice that would pass the growth ceiling) must reach every method the
    /// same way: the two scrubs answer the policy, the reports always refuse.
    fn assert_round_limit_routing(specs: impl Fn() -> Vec<RuleSpec>, text: &str) {
        let throwing = with_rounds(specs(), 2);
        let redacting = CompiledRedactor::compile_with_options(
            specs(),
            CompiledRedactorOptions {
                limit_policy: LimitPolicy::Redact("[overflow]".to_owned()),
                ..round_options(2)
            },
        )
        .expect("specs compile");
        let mode = fold_impl::Mode::AsciiPrintable;
        assert_eq!(
            throwing.scrub(text).expect_err("refuses").kind(),
            RedactorErrorKind::RoundLimitExceeded
        );
        assert_eq!(
            throwing
                .scrub_folded(text, mode, false, None)
                .expect_err("refuses")
                .kind(),
            RedactorErrorKind::RoundLimitExceeded
        );
        // The policy answers the two scrubs fail-closed.
        assert_eq!(redacting.scrub(text).expect("policy answers"), "[overflow]");
        assert_eq!(
            redacting
                .scrub_folded(text, mode, false, None)
                .expect("policy answers"),
            "[overflow]"
        );
        // A report or a resolved span list can never be answered fail-closed.
        for error in [
            throwing.scrub_report(text).expect_err("reports refuse"),
            throwing.find_spans(text, true).expect_err("spans refuse"),
            throwing
                .find_spans_folded(text, mode, false, None, true)
                .expect_err("spans refuse"),
            redacting.scrub_report(text).expect_err("reports refuse"),
            redacting.find_spans(text, true).expect_err("spans refuse"),
            redacting
                .find_spans_folded(text, mode, false, None, true)
                .expect_err("spans refuse"),
        ] {
            assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
        }
    }

    #[test]
    fn round_limits_route_through_the_limit_policy() {
        // One refusal from the round budget, one from the growth ceiling.
        assert_round_limit_routing(|| vec![rewrite("double", 0, "a", "aa")], "a");
        let growth = format!("{}G{}", "a".repeat(50), "a".repeat(49));
        assert_round_limit_routing(
            || {
                vec![
                    rewrite("grow", 1, "G", "XY"),
                    rewrite("expand", 0, "XY", "z".repeat(65_438).as_str()),
                ]
            },
            &growth,
        );
    }

    #[test]
    fn round_limit_message_names_rule_and_stage_without_leaking_input() {
        let secret = "sk-live-SUPERSECRET987654";
        // Equal-length ping-pong across stages 1 and 2: stage 1 fires first in
        // the confirmation pass and never echoes the matched secret bytes.
        let mut forward = rule(
            "token_forward",
            RuleSpecKind::Literals {
                literals: vec![secret.to_owned()],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        forward.stage = 1;
        forward.replace = Some(Replace::Literal("sk-live-ALTSECRET00000000".to_owned()));
        let mut back = rule(
            "token_back",
            RuleSpecKind::Literals {
                literals: vec!["sk-live-ALTSECRET00000000".to_owned()],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        back.stage = 2;
        back.replace = Some(Replace::Literal(secret.to_owned()));
        let raw_redactor = with_rounds(vec![forward, back], 2);

        let raw_error = raw_redactor.scrub(secret).expect_err("raw refuses");
        assert_eq!(raw_error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert_eq!(
            raw_error.message(),
            "max_rounds exceeded: still changing after 2 rounds (rule \"token_forward\" in stage 1)"
        );
        assert!(
            !raw_error.message().contains("SUPERSECRET")
                && !raw_error.message().contains("ALTSECRET"),
            "round-limit message must never echo matched bytes: {}",
            raw_error.message()
        );

        // Non-ASCII folded ping-pong so `mutated_fold` is `Some` on every round
        // and on the confirmation pass: only the folded lane can match
        // `folded_secret`.
        let folded_secret = "sk-live-\u{200b}SUPERSECRET987654";
        let folded_alt = "sk-live-ALTSECRET00000000000";
        assert_eq!(folded_secret.len(), folded_alt.len());
        let mut folded_forward = rule(
            "token_forward",
            RuleSpecKind::Literals {
                literals: vec![secret.to_owned()],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        folded_forward.stage = 1;
        folded_forward.replace = Some(Replace::Literal(folded_alt.to_owned()));
        let mut folded_back = rule(
            "token_back",
            RuleSpecKind::Literals {
                literals: vec![folded_alt.to_owned()],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        folded_back.stage = 2;
        folded_back.replace = Some(Replace::Literal(folded_secret.to_owned()));
        let folded_redactor = with_rounds(vec![folded_forward, folded_back], 2);
        let folded_error = folded_redactor
            .scrub_folded(folded_secret, fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("folded refuses");
        assert_eq!(folded_error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert_eq!(
            folded_error.message(),
            "max_rounds exceeded: still changing after 2 rounds (rule \"token_forward\" in stage 1)"
        );
        assert!(
            !folded_error.message().contains("SUPERSECRET")
                && !folded_error.message().contains("ALTSECRET"),
            "round-limit message must never echo matched bytes: {}",
            folded_error.message()
        );

        // Length-changing confirmation failure also names the offending rule
        // and stage without including matched input bytes.
        let grow = rewrite("grow_loop", 2, "SECRET", "SECRETSECRET");
        let growing = with_rounds(vec![grow], 2);
        let error = growing.scrub(secret).expect_err("length-changing refuses");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert_eq!(
            error.message(),
            "max_rounds exceeded: still changing after 2 rounds (rule \"grow_loop\" in stage 2)"
        );
        assert!(
            !error.message().contains("SECRET") && !error.message().contains("sk-live"),
            "round-limit message must never echo matched bytes: {}",
            error.message()
        );

        // Growth-ceiling refusals also name the offending rule and stage
        // without echoing matched secret bytes, on both raw and folded lanes.
        let growth_redactor = with_rounds(
            vec![
                rewrite("seed_stage", 2, secret, "TRIGGER"),
                rewrite("burst_expand", 1, "TRIGGER", &"Z".repeat(35_000)),
            ],
            2,
        );
        let growth_raw = format!("{secret} {secret}");
        let growth_folded = format!("{folded_secret} {folded_secret}");
        for growth_error in [
            growth_redactor
                .scrub(&growth_raw)
                .expect_err("raw growth refuses"),
            growth_redactor
                .scrub_folded(&growth_folded, fold_impl::Mode::AsciiPrintable, false, None)
                .expect_err("folded growth refuses"),
        ] {
            assert_eq!(growth_error.kind(), RedactorErrorKind::RoundLimitExceeded);
            assert!(
                growth_error
                    .message()
                    .ends_with("(rule \"burst_expand\" in stage 1)"),
                "growth-ceiling message must name rule and stage: {}",
                growth_error.message()
            );
            assert!(
                !growth_error.message().contains("SUPERSECRET")
                    && !growth_error.message().contains("TRIGGER")
                    && !growth_error.message().contains("sk-live"),
                "growth-ceiling message must never echo matched bytes: {}",
                growth_error.message()
            );
        }
    }

    #[test]
    fn single_input_methods_stay_on_original_coordinates_across_rounds() {
        let redactor = with_rounds(two_link_cascade(), 2);
        let mode = fold_impl::Mode::AsciiPrintable;
        // `expand` fires only on round 1's `XY`. None of these methods may
        // classify or report that later-round match on the original `G`.
        assert!(redactor.contains("G").expect("single input"));
        assert!(
            redactor
                .contains_folded("G", mode, false, None)
                .expect("single input")
        );
        assert_eq!(
            redactor.matched_labels("G").expect("single input"),
            vec!["grow"]
        );
        assert_eq!(
            redactor
                .matched_labels_folded("G", mode, false, None)
                .expect("single input"),
            vec!["grow"]
        );
        let unresolved = redactor.find_spans("G", false).expect("single input");
        assert_eq!(geometry(&unresolved), vec![(0, 1)]);
        assert_eq!(unresolved[0].rule, "grow");
        let folded = redactor
            .find_spans_folded("G", mode, false, None, false)
            .expect("single input");
        assert_eq!(geometry(&folded), vec![(0, 1)]);
        assert_eq!(folded[0].rule, "grow");
    }

    // --- input limits and overflow policy ----------------------------------

    fn options(
        max_input_chars: Option<usize>,
        limit_policy: LimitPolicy,
    ) -> CompiledRedactorOptions {
        CompiledRedactorOptions {
            max_input_chars,
            limit_policy,
            ..CompiledRedactorOptions::default()
        }
    }

    fn capped(specs: Vec<RuleSpec>, max_input_chars: usize) -> CompiledRedactor {
        CompiledRedactor::compile_with_options(
            specs,
            options(Some(max_input_chars), LimitPolicy::Throw),
        )
        .expect("specs compile")
    }

    fn redacting(
        specs: Vec<RuleSpec>,
        max_input_chars: usize,
        replacement: &str,
    ) -> CompiledRedactor {
        CompiledRedactor::compile_with_options(
            specs,
            options(
                Some(max_input_chars),
                LimitPolicy::Redact(replacement.to_owned()),
            ),
        )
        .expect("specs compile")
    }

    #[test]
    fn max_input_chars_counts_scalar_values_and_includes_the_exact_cap() {
        let redactor = capped(Vec::new(), 3);
        // Three scalars, whatever their UTF-8 widths.
        for text in ["", "abc", "ééé", "日本語", "a\u{1f600}b"] {
            assert_eq!(redactor.scrub(text).expect("within the cap"), text);
        }
        for text in [
            "abcd",
            "éééé",
            "日本語x",
            "a\u{1f600}bc",
            "\u{10000}\u{10000}\u{10000}\u{10000}",
        ] {
            let error = redactor.scrub(text).expect_err("over the cap");
            assert_eq!(
                error.kind(),
                RedactorErrorKind::InputLimitExceeded,
                "{text:?} is over a three-scalar cap"
            );
        }
        let zero = capped(Vec::new(), 0);
        assert_eq!(zero.scrub("").expect("empty fits"), "");
        assert_eq!(
            zero.scrub("a")
                .expect_err("one scalar over a zero cap")
                .kind(),
            RedactorErrorKind::InputLimitExceeded
        );
    }

    #[test]
    fn every_scan_method_enforces_max_input_chars_even_on_a_rule_free_redactor() {
        let redactor = capped(Vec::new(), 3);
        let over = "abcd";
        let expect_limit = |error: RedactorError| {
            assert_eq!(
                error.kind(),
                RedactorErrorKind::InputLimitExceeded,
                "{}",
                error.message()
            );
        };
        expect_limit(redactor.scrub(over).expect_err("over the cap"));
        expect_limit(redactor.contains(over).expect_err("over the cap"));
        expect_limit(redactor.find_spans(over, true).expect_err("over the cap"));
        expect_limit(redactor.find_spans(over, false).expect_err("over the cap"));
        expect_limit(redactor.scrub_report(over).expect_err("over the cap"));
        expect_limit(
            redactor
                .scrub_folded(over, fold_impl::Mode::AsciiPrintable, false, None)
                .expect_err("over the cap"),
        );
        expect_limit(
            redactor
                .contains_folded(over, fold_impl::Mode::AsciiPrintable, false, None)
                .expect_err("over the cap"),
        );
        expect_limit(
            redactor
                .scrub_folded_masked(over, fold_impl::Mode::AsciiPrintable, false, None, &[])
                .expect_err("over the cap"),
        );
        expect_limit(
            redactor
                .contains_folded_masked(over, fold_impl::Mode::AsciiPrintable, false, None, &[])
                .expect_err("over the cap"),
        );
        expect_limit(
            redactor
                .find_spans_folded(over, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect_err("over the cap"),
        );
        expect_limit(
            redactor
                .find_spans_folded(over, fold_impl::Mode::AsciiPrintable, false, None, false)
                .expect_err("over the cap"),
        );
        // The cap is a bound, not a rewrite: the identity holds at the cap.
        assert_eq!(redactor.scrub("abc").expect("within the cap"), "abc");
        assert!(!redactor.contains("abc").expect("within the cap"));
    }

    #[test]
    fn input_span_and_char_budgets_count_as_limit_overflows() {
        let input = capped(Vec::new(), 1).scrub("ab").expect_err("over the cap");
        let spans = CompiledRedactor::compile(vec![prefix("sk", &["sk-"], 4)], None, Some(0))
            .expect("compiles")
            .scrub("sk-abc12345")
            .expect_err("over the span budget");
        let chars = compile(vec![prefix("sk", &["sk-"], 4)])
            .scrub_folded(
                "sk-abc12345",
                fold_impl::Mode::AsciiPrintable,
                false,
                Some(1),
            )
            .expect_err("over the char budget");
        for error in [input, spans, chars] {
            assert!(error.is_limit_exceeded(), "{error} is a limit overflow");
        }
        // A refusal is a bad argument, not bounded work: the public scan path
        // still surfaces it and the policy does not treat it as a limit.
        let refused = compile(vec![prefix("sk", &["sk-"], 4)])
            .scrub_folded("x", fold_impl::Mode::AsciiPrintable, true, None)
            .expect_err("an impossible fold_fullstop refuses");
        assert!(!refused.is_limit_exceeded());
        assert_eq!(
            RedactorErrorKind::InputLimitExceeded.as_str(),
            "input_limit_exceeded"
        );
    }

    #[test]
    fn limit_policy_redact_answers_scrub_and_contains_fail_closed() {
        let over = "sk-abc12345";
        // The input cap is 3 scalars, so every scan of `over` overflows.
        let redactor = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "[overflow]");
        assert_eq!(redactor.scrub(over).expect("policy answers"), "[overflow]");
        assert!(redactor.contains(over).expect("policy answers"));
        let mode = fold_impl::Mode::AsciiPrintable;
        assert_eq!(
            redactor
                .scrub_folded(over, mode, false, None)
                .expect("policy answers"),
            "[overflow]"
        );
        assert!(
            redactor
                .contains_folded(over, mode, false, None)
                .expect("policy answers")
        );
        // A replacement equal to the input keeps the borrow contract intact.
        let echo = redacting(Vec::new(), 1, over);
        assert!(matches!(
            echo.scrub(over).expect("policy answers"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            echo.scrub_folded(over, mode, false, None)
                .expect("policy answers"),
            Cow::Borrowed(_)
        ));
        // Within the cap the policy is invisible and the rule still redacts.
        let within = redacting(vec![prefix("sk", &["sk-"], 4)], 32, "[overflow]");
        assert_eq!(within.scrub(over).expect("within the cap"), "***");
        assert!(within.contains(over).expect("within the cap"));
    }

    #[test]
    fn limit_policy_redact_still_refuses_span_reports() {
        let over = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "***");
        let text = "sk-abc12345";
        for error in [
            over.find_spans(text, true).expect_err("spans refuse"),
            over.find_spans(text, false).expect_err("spans refuse"),
            over.find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect_err("spans refuse"),
            over.find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
                .expect_err("spans refuse"),
            over.scrub_report(text).expect_err("reports refuse"),
        ] {
            assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
        }
        // The span budget is a limit overflow too: `scrub` answers, the two
        // span reports still refuse a report they cannot complete.
        let budget = CompiledRedactor::compile_with_options(
            vec![prefix("sk", &["sk-"], 4)],
            CompiledRedactorOptions {
                max_spans: Some(1),
                limit_policy: LimitPolicy::Redact("***".to_owned()),
                ..CompiledRedactorOptions::default()
            },
        )
        .expect("compiles");
        let two = "sk-abc12345 and sk-def67890";
        assert_eq!(budget.scrub(two).expect("policy answers"), "***");
        for error in [
            budget.find_spans(two, true).expect_err("spans refuse"),
            budget.find_spans(two, false).expect_err("spans refuse"),
            budget
                .find_spans_folded(two, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect_err("spans refuse"),
            budget
                .find_spans_folded(two, fold_impl::Mode::AsciiPrintable, false, None, false)
                .expect_err("spans refuse"),
            budget.scrub_report(two).expect_err("reports refuse"),
        ] {
            assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
        }
        // The fold budget is the third limit overflow a report must never
        // turn into a successful fallback, including on a rule-free redactor.
        let char_budget = CompiledRedactor::compile_with_options(
            Vec::new(),
            options(None, LimitPolicy::Redact("***".to_owned())),
        )
        .expect("compiles");
        for resolve_overlaps in [true, false] {
            let error = char_budget
                .find_spans_folded(
                    "abc",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    Some(1),
                    resolve_overlaps,
                )
                .expect_err("char limit refuses");
            assert_eq!(error.kind(), RedactorErrorKind::CharLimitExceeded);
        }
    }

    #[test]
    fn limit_policy_redact_discards_partial_staged_output() {
        let mut first = prefix("first", &["aa-"], 4);
        first.replace = Some(Replace::Literal("<first>".to_owned()));
        let mut second = prefix("second", &["bb-"], 4);
        second.stage = 1;
        let redactor = CompiledRedactor::compile_with_options(
            vec![first, second],
            CompiledRedactorOptions {
                max_spans: Some(1),
                limit_policy: LimitPolicy::Redact("[overflow]".to_owned()),
                ..CompiledRedactorOptions::default()
            },
        )
        .expect("compiles");
        let text = "aa-aaaa bb-bbbb";
        // Stage 0 has already replaced its match when stage 1 overflows the
        // cumulative span budget. Neither public body may leak that partial
        // output instead of the configured fail-closed answer.
        assert_eq!(redactor.scrub(text).expect("policy answers"), "[overflow]");
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("policy answers"),
            "[overflow]"
        );
    }

    #[test]
    fn limit_policy_redact_answers_the_folded_limits() {
        let redactor = CompiledRedactor::compile_with_options(
            Vec::new(),
            options(None, LimitPolicy::Redact("***".to_owned())),
        )
        .expect("compiles");
        let mode = fold_impl::Mode::AsciiPrintable;
        // The fold's own `max_chars` refusal is a limit overflow: the policy
        // answers it instead of the partial buffer or an error.
        assert_eq!(
            redactor
                .scrub_folded("abc", mode, false, Some(1))
                .expect("policy answers"),
            "***"
        );
        assert!(
            redactor
                .contains_folded("abc", mode, false, Some(1))
                .expect("policy answers")
        );
        // ... and so is a folded stage that exceeds `max_spans`.
        let budget = CompiledRedactor::compile_with_options(
            vec![prefix("sk", &["sk-"], 4)],
            CompiledRedactorOptions {
                max_spans: Some(1),
                limit_policy: LimitPolicy::Redact("***".to_owned()),
                ..CompiledRedactorOptions::default()
            },
        )
        .expect("compiles");
        assert_eq!(
            budget
                .scrub_folded("sk-abc12345 sk-\u{200b}def67890", mode, false, None)
                .expect("policy answers"),
            "***"
        );
    }

    #[test]
    fn fold_argument_refusals_win_over_the_input_limit() {
        let over = "sk-abc12345";
        let redactor = capped(vec![prefix("sk", &["sk-"], 4)], 3);
        // An incoherent `fold_fullstop` is a bad argument, never a limit
        // overflow, so it answers `Refused` before the input cap is read.
        let error = redactor
            .scrub_folded(over, fold_impl::Mode::AsciiPrintable, true, None)
            .expect_err("an impossible fold_fullstop refuses");
        assert_eq!(error.kind(), RedactorErrorKind::Refused);
        // ... and the input cap outranks the fold's char cap.
        let error = redactor
            .scrub_folded(over, fold_impl::Mode::AsciiPrintable, false, Some(1))
            .expect_err("the input cap wins");
        assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
        // The fail-closed policy swallows limit overflows only, so the fold
        // argument refusal still reaches the caller.
        let redacting_over = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "***");
        for error in [
            redacting_over
                .scrub_folded(over, fold_impl::Mode::AsciiPrintable, true, None)
                .expect_err("the refusal is not a limit overflow"),
            redacting_over
                .contains_folded(over, fold_impl::Mode::AsciiPrintable, true, None)
                .expect_err("the refusal is not a limit overflow"),
        ] {
            assert_eq!(error.kind(), RedactorErrorKind::Refused);
        }
        for resolve_overlaps in [true, false] {
            let error = redacting_over
                .find_spans_folded(
                    over,
                    fold_impl::Mode::AsciiPrintable,
                    true,
                    None,
                    resolve_overlaps,
                )
                .expect_err("fold arguments precede the input cap");
            assert_eq!(error.kind(), RedactorErrorKind::Refused);
        }
    }

    #[test]
    fn compile_with_options_charges_the_overflow_replacement_against_the_spec_budget() {
        let oversized = "x".repeat(MAX_SPEC_BYTES + 1);
        let error = CompiledRedactor::compile_with_options(
            Vec::new(),
            options(None, LimitPolicy::Redact(oversized)),
        )
        .err()
        .expect("the replacement is spec bytes");
        assert_eq!(error.kind(), RedactorErrorKind::Refused);
        assert!(error.message().contains("budget"), "{}", error.message());

        // The inclusive budget covers the replacement AND the rules, not
        // merely each in isolation.
        let at_budget = "x".repeat(MAX_SPEC_BYTES);
        CompiledRedactor::compile_with_options(
            Vec::new(),
            options(None, LimitPolicy::Redact(at_budget.clone())),
        )
        .expect("a replacement exactly at the budget compiles");
        let error = CompiledRedactor::compile_with_options(
            vec![prefix("sk", &["sk-"], 4)],
            options(None, LimitPolicy::Redact(at_budget)),
        )
        .err()
        .expect("rule bytes share the replacement's budget");
        assert_eq!(error.kind(), RedactorErrorKind::Refused);

        let redactor = CompiledRedactor::compile_with_options(
            vec![prefix("sk", &["sk-"], 4)],
            options(Some(64), LimitPolicy::Redact("***".to_owned())),
        )
        .expect("compiles");
        assert_eq!(redactor.max_input_chars(), Some(64));
        assert_eq!(redactor.overflow_replacement(), Some("***"));

        let throwing = compile(vec![prefix("sk", &["sk-"], 4)]);
        assert_eq!(throwing.max_input_chars(), None);
        assert_eq!(throwing.overflow_replacement(), None);
    }

    // --- folded detection ---------------------------------------------------

    #[test]
    fn scrub_folded_detects_through_invisibles_and_splices_the_original() {
        // Cennan's two PAT skeleton shapes: `w-`/`wa-` + 32, and
        // `cn-` + 12 + `.` + 43.
        let mut short = prefix("cennan_pat", &["wa-", "w-"], 32);
        if let RuleSpecKind::Prefix { tail_charset, .. } = &mut short.kind {
            *tail_charset = Charset::TokenDot;
        }
        let mut minted = prefix("cennan_minted", &["cn-"], 56);
        if let RuleSpecKind::Prefix { tail_charset, .. } = &mut minted.kind {
            *tail_charset = Charset::TokenDot;
        }
        let redactor = compile(vec![short, minted]);
        let text = format!("w-\u{200b}{}", "a".repeat(32));
        let folded = redactor
            .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs");
        assert_eq!(folded, "***");
        let text = format!("cn-123456\u{2014}789012.{}", "b".repeat(43));
        let folded = redactor
            .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs");
        assert_eq!(folded, "***");
    }

    #[test]
    fn scrub_folded_preserves_trailing_text_when_later_stage_folds_as_identity() {
        // Stage 0 redacts the only non-ASCII/invisible scalar in the text into
        // pure ASCII, so stage 1's fold is an identity (`origins == None`).
        // Stage 1 matching that replacement must not swallow trailing text to EOF.
        let mut stage0 = prefix("stage0", &["sk-"], 4);
        stage0.replace = Some(Replace::Literal("<STAGE0>".to_owned()));
        let mut stage1 = rule("stage1", literal_segments(&["<STAGE0>"]));
        stage1.stage = 1;
        stage1.replace = Some(Replace::Literal("<STAGE1>".to_owned()));
        let redactor = compile(vec![stage0, stage1]);

        let text = "lead sk-ab\u{200b}c12345 trailing text";
        for mode in [
            fold_impl::Mode::AsciiPrintable,
            fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
        ] {
            let out = redactor
                .scrub_folded(text, mode, false, None)
                .expect("runs");
            assert_eq!(out, "lead <STAGE1> trailing text", "{mode:?}");
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn scrub_folded_unfolds_nfkc_candidates_onto_the_original() {
        // Fullwidth `ｓｋ－` is `sk-` only after NFKC; the ORIGINAL fullwidth
        // span is what gets redacted.
        let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
        let text = "ｓｋ\u{ff0d}abc12345";
        let folded = redactor
            .scrub_folded(
                text,
                fold_impl::Mode::NfkcInvisible,
                true,
                Some(text.chars().count() * 18),
            )
            .expect("runs");
        assert_eq!(folded, "***");
        // An NFKC mapping that turns a non-secret into a secret still gets
        // the original span, and a plain function call is untouched.
        assert_eq!(
            redactor
                .scrub_folded("nothing here", fold_impl::Mode::NfkcInvisible, true, None)
                .expect("runs"),
            "nothing here"
        );
    }

    // --- folded fire predicate ----------------------------------------------

    /// Did `scrub_folded` fire? Observable because the spec's replacement is
    /// `Drop`: dropping a non-empty match always changes the text.
    fn dropping(redactor: &CompiledRedactor, text: &str, mode: fold_impl::Mode) -> bool {
        redactor
            .scrub_folded(text, mode, false, None)
            .expect("runs")
            != text
    }

    /// Every fold mode this build accepts.
    pub(super) fn fold_modes() -> Vec<fold_impl::Mode> {
        #[cfg(feature = "fold")]
        const NFKC: &[fold_impl::Mode] = &[
            fold_impl::Mode::NfkcInvisible,
            fold_impl::Mode::NfkcDefaultIgnorable,
            fold_impl::Mode::NfkcRenderless,
        ];
        #[cfg(not(feature = "fold"))]
        const NFKC: &[fold_impl::Mode] = &[];
        [
            &[
                fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
                fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable),
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                fold_impl::Mode::AsciiPrintable,
            ][..],
            NFKC,
        ]
        .concat()
    }

    #[test]
    fn contains_folded_matches_scrub_folded_across_modes_and_stages() {
        let mut sk = prefix("sk", &["sk-"], 4);
        sk.replace = Some(Replace::Drop);
        // Stage 0 never matches, so stage 1 must reach the SAME single fold.
        let mut later = prefix("later", &["ak-"], 4);
        later.stage = 1;
        later.replace = Some(Replace::Drop);
        let redactor = compile(vec![sk, later]);

        let cases = [
            ("sk-abc12345", fold_impl::Mode::AsciiPrintable),
            ("sk-\u{200b}abc12345", fold_impl::Mode::AsciiPrintable),
            (
                "sk-\u{200b}abc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
            ),
            ("ak-\u{200b}abc12345", fold_impl::Mode::AsciiPrintable),
            (
                "ak-abc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
            ),
            ("nothing \u{200b}here", fold_impl::Mode::AsciiPrintable),
            ("sk-ab", fold_impl::Mode::AsciiPrintable),
            ("", fold_impl::Mode::AsciiPrintable),
        ];
        for (text, mode) in cases {
            assert_eq!(
                redactor
                    .contains_folded(text, mode, false, None)
                    .expect("runs"),
                dropping(&redactor, text, mode),
                "contains_folded disagrees with scrub_folded on {text:?} in {mode:?}"
            );
        }
        // The identity-fold lane answers exactly `contains`.
        for text in ["sk-abc12345", "ak-abc12345", "nothing here", "sk-ab"] {
            assert_eq!(
                redactor
                    .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                    .expect("runs"),
                redactor.contains(text).expect("no input cap"),
                "the identity fold did not delegate to contains for {text:?}"
            );
        }
    }

    #[test]
    fn contains_folded_answers_the_fire_predicate_not_a_text_difference() {
        // The replacement reproduces the match, so `scrub_folded` returns the
        // input unchanged while the rule demonstrably fires.
        let mut sk = prefix("sk", &["sk-"], 4);
        sk.replace = Some(Replace::Literal("sk-abc12345".to_owned()));
        let redactor = compile(vec![sk]);
        let text = "sk-abc12345";
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("runs"),
            text
        );
        assert!(
            redactor
                .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("runs")
        );
        assert!(redactor.contains(text).expect("no input cap"));
    }

    #[test]
    #[cfg(feature = "fold")]
    fn contains_folded_validates_the_folded_capture() {
        // Superscript digits fold to ASCII under NFKC. The validator reads
        // the folded capture, so the Luhn-valid run fires and the ORIGINAL
        // superscript span is what gets redacted.
        let mut card = rule(
            "card",
            RuleSpecKind::Segment {
                segments: vec![run(Charset::Digits, 16, Some(16))],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        card.validator = Some(Validator::Luhn);
        card.replace = Some(Replace::Drop);
        let redactor = compile(vec![card]);
        let superscript = format!("\u{2074}{}", "\u{b9}".repeat(15));
        assert_eq!(
            redactor
                .scrub_folded(&superscript, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs"),
            ""
        );
        assert!(
            redactor
                .contains_folded(&superscript, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs")
        );
        let spans = redactor
            .find_spans_folded(
                &superscript,
                fold_impl::Mode::NfkcInvisible,
                false,
                None,
                true,
            )
            .expect("runs");
        assert_eq!(geometry(&spans), vec![(0, superscript.chars().count())]);

        // The folded-invalid control: the same 16-digit shape with a wrong
        // check digit. The rule matches, the validator rejects the folded
        // bytes, so nothing fires.
        let invalid = format!("\u{2074}{}\u{b2}", "\u{b9}".repeat(14));
        assert_eq!(
            redactor
                .scrub_folded(&invalid, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs"),
            invalid
        );
        assert!(
            !redactor
                .contains_folded(&invalid, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs")
        );

        // Mode isolation: the table modes keep superscripts as non-ASCII
        // scalars, so the digit run never forms.
        for mode in [
            fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
            fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable),
            fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
        ] {
            assert!(
                !redactor
                    .contains_folded(&superscript, mode, false, None)
                    .expect("runs"),
                "{mode:?}"
            );
        }
    }

    /// The valid bytes with an invisible injected in the middle, so the raw
    /// lane never matches and the folded lane does.
    #[cfg(feature = "fold")]
    fn split_by(value: &str, invisible: char) -> String {
        let mid = value.len() / 2;
        let mid = (0..=mid)
            .rev()
            .find(|index| value.is_char_boundary(*index))
            .expect("a char boundary");
        format!("{}{invisible}{}", &value[..mid], &value[mid..])
    }

    /// A Luhn card behind one prefix, capturing the tail.
    #[cfg(feature = "fold")]
    fn masked_card_prefix() -> RuleSpec {
        let mut card = rule(
            "card",
            RuleSpecKind::Prefix {
                prefixes: vec!["ACM-".to_owned()],
                min_tail: 16,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::Digits,
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                escape_carveouts: false,
            },
        );
        card.validator = Some(Validator::Luhn);
        card.replace = Some(Replace::MaskCapture("***".to_owned()));
        card
    }

    #[cfg(feature = "fold")]
    fn assert_folded_only_match(redactor: &CompiledRedactor, text: &str) {
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        assert_eq!(scrub(redactor, text), text, "the raw lane must not match");
        assert!(
            dropping(redactor, text, mode),
            "the folded lane must fire on {text:?}"
        );
        assert!(
            redactor
                .contains_folded(text, mode, false, None)
                .expect("runs"),
            "contains_folded must fire on {text:?}"
        );
        let whole = (0, text.chars().count());
        let resolved = redactor
            .find_spans_folded(text, mode, false, None, true)
            .expect("runs");
        assert_eq!(geometry(&resolved), vec![whole], "resolved report");
        let unresolved = redactor
            .find_spans_folded(text, mode, false, None, false)
            .expect("runs");
        assert_eq!(geometry(&unresolved), vec![whole], "unresolved report");
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_lane_validators_match_a_card_split_by_invisibles() {
        let redactor = compile(vec![masked_card_prefix()]);
        // A card split by three internal zero-width spaces, one with an
        // adjacent deletion gap right after the prefix, and another split
        // in three places.
        for text in [
            "ACM-4012\u{200b}8888\u{200b}8888\u{200b}1881",
            "ACM-\u{200b}4012888888881881",
            "ACM-4111\u{200b}8888\u{200b}8888\u{200b}1881",
        ] {
            assert_folded_only_match(&redactor, text);
        }
        // `mask_capture` keeps the frame and masks the whole original tail,
        // including a deletion gap adjacent to the frame.
        for text in [
            "ACM-4012\u{200b}8888\u{200b}8888\u{200b}1881",
            "ACM-\u{200b}4012888888881881",
        ] {
            assert_eq!(
                redactor
                    .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                    .expect("runs"),
                "ACM-***",
                "{text:?}"
            );
        }
    }

    /// One Luhn rule of each custom kind whose capture is `value`, paired
    /// with the text that hides the first half from the raw lane.
    #[cfg(feature = "fold")]
    fn luhn_rule_for_kind(kind: &str, value: &str) -> (RuleSpec, String) {
        let split = split_by(value, '\u{200b}');
        match kind {
            "prefix" => {
                let mut rule = rule(
                    "card",
                    RuleSpecKind::Prefix {
                        prefixes: vec!["ACM-".to_owned()],
                        min_tail: 16,
                        max_tail: None,
                        maximal: true,
                        tail_charset: Charset::Digits,
                        case_insensitive: false,
                        left: Boundary::None,
                        right: Boundary::None,
                        escape_carveouts: false,
                    },
                );
                rule.validator = Some(Validator::Luhn);
                rule.replace = Some(Replace::Drop);
                (rule, format!("ACM-{split}"))
            }
            "segment" => {
                let mut rule = rule(
                    "card",
                    RuleSpecKind::Segment {
                        segments: vec![run(Charset::Digits, 16, Some(16))],
                        case_insensitive: false,
                        left: Boundary::None,
                        right: Boundary::None,
                    },
                );
                rule.validator = Some(Validator::Luhn);
                rule.replace = Some(Replace::Drop);
                (rule, split)
            }
            "context" => {
                let mut rule = context("card", &["card"], vec![run(Charset::Digits, 16, Some(16))]);
                rule.validator = Some(Validator::Luhn);
                rule.replace = Some(Replace::Drop);
                (rule, format!("card:{split}"))
            }
            "delimited" => {
                let mut rule = rule(
                    "card",
                    RuleSpecKind::Segment {
                        segments: vec![delimited(
                            b'-',
                            Charset::Digits,
                            4,
                            Some(4),
                            4,
                            Some(4),
                            false,
                        )],
                        case_insensitive: false,
                        left: Boundary::None,
                        right: Boundary::None,
                    },
                );
                rule.validator = Some(Validator::Luhn);
                rule.replace = Some(Replace::Drop);
                // Four hyphen-separated groups of four digits, with the
                // invisible inside the last group.
                let (head, tail) = value[12..].split_at(2);
                let invisible = '\u{200b}';
                (
                    rule,
                    format!(
                        "{}-{}-{}-{head}{invisible}{tail}",
                        &value[0..4],
                        &value[4..8],
                        &value[8..12]
                    ),
                )
            }
            _ => {
                let mut rule = rule(
                    "card",
                    RuleSpecKind::Kv {
                        keys: vec!["password".to_owned()],
                        key_match: KeyMatch::Exact,
                        separators: "._-".to_owned(),
                        anchors: Vec::new(),
                        allow_spaces: false,
                        quote_modes: vec![QuoteMode::Unquoted],
                        case_insensitive: true,
                        split_camel_case: false,
                        separator_equivalence: false,
                        case_fold: KeyCaseFold::Ascii,
                        preserve_key: true,
                    },
                );
                rule.validator = Some(Validator::Luhn);
                rule.replace = Some(Replace::Drop);
                (rule, format!("password={split}"))
            }
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_lane_validators_read_the_folded_capture_for_every_rule_kind() {
        for kind in ["prefix", "segment", "delimited", "context", "kv"] {
            let (rule, text) = luhn_rule_for_kind(kind, "4111888888881881");
            let redactor = compile(vec![rule]);
            let mode = fold_impl::Mode::NfkcDefaultIgnorable;
            assert_eq!(scrub(&redactor, &text), text, "{kind}: the raw lane");
            assert!(dropping(&redactor, &text, mode), "{kind}: the folded lane");
            assert!(
                redactor
                    .contains_folded(&text, mode, false, None)
                    .expect("runs"),
                "{kind}: contains_folded"
            );
            let whole = (0, text.chars().count());
            let spans = redactor
                .find_spans_folded(&text, mode, false, None, true)
                .expect("runs");
            assert_eq!(geometry(&spans), vec![whole], "{kind}: resolved report");

            let (rejecting_rule, rejected_text) = luhn_rule_for_kind(kind, "4111888888881882");
            let rejected = compile(vec![rejecting_rule]);
            assert_eq!(
                rejected
                    .scrub_folded(&rejected_text, mode, false, None)
                    .expect("runs"),
                rejected_text,
                "{kind}: a folded-invalid capture must not fire"
            );
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_lane_validators_read_the_folded_capture_for_every_validator() {
        for (validator, valid, invalid) in [
            (Validator::Luhn, "4111888888881881", "4111888888881882"),
            (
                Validator::IbanMod97,
                "GB82WEST12345698765432",
                "GB82WEST12345698765433",
            ),
            (Validator::Ipv4, "192.168.0.1", "256.0.0.1"),
            (Validator::UsSsn, "123-45-6789", "666-45-6789"),
            (Validator::UsAbaRouting, "021000021", "021000022"),
            (Validator::UsNpiLuhn, "1234567893", "1234567890"),
            (Validator::HasDigit, "ab1d", "abxd"),
            (
                Validator::GeoCoordinates,
                "37.7749,-122.4194",
                "95.1234,10.1234",
            ),
            (Validator::CalendarDate, "02/29/2024", "02/29/2023"),
        ] {
            assert!(
                validator.validate(valid),
                "{validator:?} rejects its sample"
            );
            assert!(
                !validator.validate(invalid),
                "{validator:?} accepts its rejected sample"
            );

            let mut hull = rule("v", literal_segments(&[valid]));
            hull.validator = Some(validator);
            hull.replace = Some(Replace::Drop);
            let redactor = compile(vec![hull]);
            let text = split_by(valid, '\u{200b}');
            let mode = fold_impl::Mode::NfkcDefaultIgnorable;
            assert_eq!(scrub(&redactor, &text), text, "{validator:?}: raw lane");
            assert!(
                dropping(&redactor, &text, mode),
                "{validator:?}: folded lane"
            );
            assert!(
                redactor
                    .contains_folded(&text, mode, false, None)
                    .expect("runs"),
                "{validator:?}: contains_folded"
            );

            let mut rejected_hull = rule("v", literal_segments(&[invalid]));
            rejected_hull.validator = Some(validator);
            rejected_hull.replace = Some(Replace::Drop);
            let rejected = compile(vec![rejected_hull]);
            let text = split_by(invalid, '\u{200b}');
            assert_eq!(
                rejected
                    .scrub_folded(&text, mode, false, None)
                    .expect("runs"),
                text,
                "{validator:?}: a folded-invalid capture must not fire"
            );
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn a_folded_lane_validator_fires_exactly_when_the_mode_removes_the_split() {
        let valid = "4111888888881881";
        let mut hull = rule("v", literal_segments(&[valid]));
        hull.validator = Some(Validator::Luhn);
        hull.replace = Some(Replace::Drop);
        let redactor = compile(vec![hull]);
        // U+2063 is Default Ignorable but outside the minimal set, so the
        // seven modes disagree on whether the literal appears.
        let text = split_by(valid, '\u{2063}');
        for mode in fold_modes() {
            let folded = fold_impl::fold_with_offsets(&text, mode, false, None, false)
                .expect("folds")
                .text
                .into_owned();
            let fires = folded.contains(valid);
            assert_eq!(
                dropping(&redactor, &text, mode),
                fires,
                "{mode:?} must fire exactly when its fold removes U+2063"
            );
            assert_eq!(
                redactor
                    .contains_folded(&text, mode, false, None)
                    .expect("runs"),
                fires,
                "{mode:?} predicate"
            );
        }
        // The mode-isolation pin on the two ends of that split.
        assert!(!dropping(
            &redactor,
            &text,
            fold_impl::Mode::Strip(fold_impl::StripMode::Minimal)
        ));
        assert!(dropping(
            &redactor,
            &text,
            fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable)
        ));
    }

    #[test]
    fn folded_lanes_do_not_share_validator_memoization() {
        // The raw and folded lanes hold different bytes at the same offsets.
        // One scan answering both would replay the folded verdict for the raw
        // capture and report a raw span that no rule validated.
        let mut sk = rule(
            "sk",
            RuleSpecKind::Prefix {
                prefixes: vec!["sk-".to_owned()],
                min_tail: 1,
                max_tail: Some(5),
                maximal: true,
                tail_charset: Charset::NonWsDelim,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        );
        sk.validator = Some(Validator::HasDigit);
        sk.replace = Some(Replace::Drop);
        let redactor = compile(vec![sk]);
        // Raw tail bytes 3..8 are `a\u{200b}a` (no digit); the folded tail is
        // `aa111` (a digit). Only the folded survivor is reported.
        let text = "sk-a\u{200b}a111";
        let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Minimal);
        let spans = redactor
            .find_spans_folded(text, mode, false, None, false)
            .expect("runs");
        assert_eq!(geometry(&spans), vec![(0, text.chars().count())]);
    }

    #[test]
    #[cfg(feature = "fold")]
    fn nfkc_folded_lanes_do_not_share_validator_memoization() {
        let mut sk = rule(
            "sk",
            RuleSpecKind::Prefix {
                prefixes: vec!["ACM-".to_owned()],
                min_tail: 1,
                max_tail: Some(16),
                maximal: true,
                tail_charset: Charset::NonWsDelim,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        );
        sk.validator = Some(Validator::HasDigit);
        sk.replace = Some(Replace::Drop);
        let redactor = compile(vec![sk]);
        // The raw capture is four fullwidth digits and `abcd` (no ASCII
        // digit); the folded capture holds `1234`. Only the folded span is
        // reported, and it covers the whole original tail.
        let text = "ACM-\u{ff11}\u{ff12}\u{ff13}\u{ff14}abcdefghijkl";
        let spans = redactor
            .find_spans_folded(text, fold_impl::Mode::NfkcInvisible, false, None, false)
            .expect("runs");
        assert_eq!(geometry(&spans), vec![(0, text.chars().count())]);
    }

    #[test]
    #[cfg(feature = "fold")]
    fn an_allowlisted_region_outranks_a_nested_valid_card() {
        // The allowlist runs on the mapped original text and before the
        // validator, so an exempt outer value spends its region and the
        // valid card nested inside it is never reported.
        let mut card = luhn_kv_card(vec![QuoteMode::Unquoted], vec!["vault:".to_owned()]);
        card.replace = Some(Replace::MaskCapture("***".to_owned()));
        let exempt = compile(vec![card]);
        // A zero-width space hides the key from the raw lane and a fullwidth
        // `=` hides the nested pair from it too, so only the folded lane sees
        // either pair.
        let text = "pass\u{200b}word=vault:password\u{ff1d}378282246310005";
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        assert!(!exempt.contains(text).expect("runs"));
        assert_eq!(
            exempt.scrub_folded(text, mode, false, None).expect("runs"),
            text
        );
        assert!(
            !exempt
                .contains_folded(text, mode, false, None)
                .expect("runs")
        );
        assert!(
            exempt
                .find_spans_folded(text, mode, false, None, false)
                .expect("runs")
                .is_empty()
        );

        // Removing the allowlist reveals the nested card.
        let mut revealed = luhn_kv_card(vec![QuoteMode::Unquoted], Vec::new());
        revealed.replace = Some(Replace::MaskCapture("***".to_owned()));
        let revealed = compile(vec![revealed]);
        assert!(
            revealed
                .contains_folded(text, mode, false, None)
                .expect("runs")
        );
        assert_eq!(
            revealed
                .scrub_folded(text, mode, false, None)
                .expect("runs"),
            "pass\u{200b}word=vault:password\u{ff1d}***"
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn a_folded_allowlist_lookalike_is_not_exempted() {
        let mut sk = prefix("sk", &["sk-"], 4);
        sk.allow_exact = vec!["sk-abc12345".to_owned()];
        sk.replace = Some(Replace::Drop);
        let redactor = compile(vec![sk]);
        // The folded text spells the exempt value; the original span does not,
        // so the exemption must not apply (fail closed).
        let text = "ｓｋ－abc12345";
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs"),
            ""
        );
        assert!(
            redactor
                .contains_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs")
        );

        // An allowance for the actual original span still survives the fold.
        let mut exempt = prefix("sk", &["sk-"], 4);
        exempt.allow_exact = vec![text.to_owned()];
        exempt.replace = Some(Replace::Drop);
        let exempt = compile(vec![exempt]);
        assert_eq!(
            exempt
                .scrub_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs"),
            text
        );
        assert!(
            !exempt
                .contains_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs")
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn a_builtin_folded_allowlist_judges_original_text_and_rejects_lookalikes() {
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        let mut pii = rule(
            "pii",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("pii:default").expect("known preset"),
            },
        );
        pii.allow_exact = vec!["a@b.co".to_owned()];
        let redactor = compile(vec![pii]);

        // Folded lookalike spells the exempt ASCII email after dropping the
        // zero-width space, but the original span does not match the allowlist.
        let lookalike = "mail a\u{200b}@b.co";
        assert!(
            redactor
                .contains_folded(lookalike, mode, false, None)
                .expect("runs")
        );
        assert_eq!(
            redactor
                .scrub_folded(lookalike, mode, false, None)
                .expect("runs"),
            "mail ***"
        );

        // Original-spelling exemption still holds under a mutated fold when an
        // earlier invisible shifts folded byte offsets.
        let shifted_exempt = "note\u{200b}: a@b.co";
        assert!(
            !redactor
                .contains_folded(shifted_exempt, mode, false, None)
                .expect("runs")
        );
        assert_eq!(
            redactor
                .scrub_folded(shifted_exempt, mode, false, None)
                .expect("runs"),
            shifted_exempt
        );

        // Exempt original spelling stays intact while a folded lookalike in
        // the same mutated input is redacted.
        let mixed = "note\u{200b}: a@b.co and c\u{200b}@d.co";
        assert!(
            redactor
                .contains_folded(mixed, mode, false, None)
                .expect("runs")
        );
        assert_eq!(
            redactor
                .scrub_folded(mixed, mode, false, None)
                .expect("runs"),
            "note\u{200b}: a@b.co and ***"
        );

        // Allowlisting the exact original lookalike spelling exempts it across
        // both contains_folded and scrub_folded.
        let mut exempt_lookalike = rule(
            "pii",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("pii:default").expect("known preset"),
            },
        );
        exempt_lookalike.allow_exact = vec!["a\u{200b}@b.co".to_owned()];
        let exempt_lookalike = compile(vec![exempt_lookalike]);
        assert!(
            !exempt_lookalike
                .contains_folded(lookalike, mode, false, None)
                .expect("runs")
        );
        assert_eq!(
            exempt_lookalike
                .scrub_folded(lookalike, mode, false, None)
                .expect("runs"),
            lookalike
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn a_folded_rejection_never_hides_a_raw_survivor() {
        // The raw lane accepts the 16 ASCII digits; the folded lane sees the
        // trailing fullwidth digit as a 17th digit, so Luhn rejects there.
        // The union must still redact the raw span.
        let redactor = compile(vec![masked_card_prefix()]);
        let text = "ACM-4111888888881881\u{ff11}";
        assert!(redactor.contains(text).expect("runs"));
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs"),
            "ACM-***\u{ff11}"
        );
        assert!(
            redactor
                .contains_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs")
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn a_stage_splice_is_refolded_for_a_later_validator() {
        // Stage 0 writes an invisible-split card; stage 1 refolds that output
        // and validates the rejoined capture. A cached or unrefolded scan
        // would leave the card in clear.
        let mut seed = rule("seed", literal_segments(&["key"]));
        seed.replace = Some(Replace::Literal("ACM-\u{200b}4111888888881881".to_owned()));
        let mut card = masked_card_prefix();
        card.stage = 1;
        let redactor = compile(vec![seed, card]);
        assert_eq!(
            redactor
                .scrub_folded("key", fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                .expect("runs"),
            "ACM-***"
        );
    }

    #[test]
    fn folded_lane_containment_uses_mapped_original_coordinates() {
        let modes: &[fold_impl::Mode] = &[
            fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
            #[cfg(feature = "fold")]
            fold_impl::Mode::NfkcDefaultIgnorable,
        ];

        let digit_x = rule(
            "digit_x",
            RuleSpecKind::Segment {
                segments: vec![
                    run(Charset::Digits, 1, None),
                    Seg::Literal {
                        value: "x".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        let redactor = compile(vec![digit_x]);
        let text = "4111\u{200b}1111x";

        for &mode in modes {
            // The folded lane yields one outer span covering the whole input;
            // later starting offsets inside that folded match share the same
            // mapped end and must be suppressed instead of inflating into 9
            // spans. The raw lane independently matches the trailing ASCII run.
            let unresolved = redactor
                .find_spans_folded(text, mode, false, None, false)
                .expect("runs");
            assert_eq!(
                geometry(&unresolved),
                vec![(0, 10), (5, 10)],
                "unresolved geometry for {mode:?}"
            );
            assert_eq!(
                redactor
                    .scrub_folded(text, mode, false, None)
                    .expect("runs"),
                "***",
                "scrub_folded union for {mode:?}"
            );
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn an_allowlist_free_mutated_fold_is_not_the_identity() {
        // No allowlist means the fire predicate folds without offsets. A
        // mutated fold still owns the second lane, and the validator reads
        // the folded capture.
        let redactor = compile(vec![masked_card_prefix()]);
        let text = "ACM-4111\u{200b}888888881881";
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                .expect("runs"),
            "ACM-***"
        );
        assert!(
            redactor
                .contains_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                .expect("runs")
        );
    }

    #[test]
    fn contains_folded_enforces_the_fold_arguments() {
        let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
        let tight = redactor
            .contains_folded(
                "sk-abc12345",
                fold_impl::Mode::AsciiPrintable,
                false,
                Some(4),
            )
            .expect_err("max_chars refuses");
        assert!(tight.message().contains("max_chars"), "{}", tight.message());
        let fullstop = redactor
            .contains_folded("x", fold_impl::Mode::AsciiPrintable, true, None)
            .expect_err("fold_fullstop refuses");
        assert!(
            fullstop.message().contains("fold_fullstop"),
            "{}",
            fullstop.message()
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn contains_folded_nfkc_renderless_reveals_renderless_and_turkish_evasions() {
        let mut sk = prefix("sk", &["sk-"], 4);
        sk.replace = Some(Replace::Drop);
        let redactor = compile(vec![sk]);
        for text in [
            "sk-\u{3164}abc12345",
            "sk-ab\u{130}cdef",
            "sk-ab\u{131}cdef",
        ] {
            for mode in [
                fold_impl::Mode::NfkcInvisible,
                fold_impl::Mode::NfkcRenderless,
            ] {
                assert_eq!(
                    redactor
                        .contains_folded(text, mode, true, None)
                        .expect("runs"),
                    dropping(&redactor, text, mode),
                    "contains_folded disagrees with scrub_folded on {text:?} in {mode:?}"
                );
            }
            assert!(
                !redactor
                    .contains_folded(text, fold_impl::Mode::NfkcInvisible, true, None)
                    .expect("runs"),
                "nfkc_invisible must not see through {text:?}"
            );
            assert!(
                redactor
                    .contains_folded(text, fold_impl::Mode::NfkcRenderless, true, None)
                    .expect("runs"),
                "nfkc_renderless must see through {text:?}"
            );
        }
        // Fullwidth `ｓｋ－` is `sk-` only after NFKC.
        let fullwidth = "ｓｋ\u{ff0d}abc12345";
        assert!(
            redactor
                .contains_folded(fullwidth, fold_impl::Mode::NfkcInvisible, true, None)
                .expect("runs")
        );
    }

    #[test]
    fn folded_scan_is_monotonic_over_raw_scan_across_boundary_dropping_modes() {
        let jwt_redactor = compile(vec![rule(
            "jwt_tokens",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Log(LogRule::JwtTokens),
            },
        )]);
        let aws_redactor = compile(vec![rule(
            "aws_access_key",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Secret(SecretRules::AWS_ACCESS_KEY),
            },
        )]);
        let gh_redactor = compile(vec![rule(
            "github_token",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Secret(SecretRules::GITHUB_TOKEN),
            },
        )]);
        let mut luhn_card = rule(
            "card",
            RuleSpecKind::Segment {
                segments: vec![run(Charset::Digits, 16, Some(16))],
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
            },
        );
        luhn_card.validator = Some(Validator::Luhn);
        let luhn_redactor = compile(vec![luhn_card]);

        let jwt = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.{}", "A".repeat(43));
        let gh = format!("ghp_{}", "a".repeat(36));

        let cases: Vec<(&CompiledRedactor, String, &str)> = vec![
            (&jwt_redactor, format!("x\t{jwt}"), "x\t***"),
            (
                &aws_redactor,
                "label\nAKIAIOSFODNN7EXAMPLE".to_owned(),
                "label\n***",
            ),
            (&gh_redactor, format!("foo\u{00a0}{gh}"), "foo\u{00a0}***"),
            (&jwt_redactor, format!("user\r\n{jwt}"), "user\r\n***"),
            (&jwt_redactor, format!("x\u{200b}{jwt}"), "x\u{200b}***"),
            (&jwt_redactor, format!("™{jwt}"), "™***"),
            (&luhn_redactor, "\t4111111111111111".to_owned(), "\t***"),
        ];

        for (redactor, text, expected_raw) in &cases {
            assert!(
                redactor.contains(text).expect("no input cap"),
                "raw contains failed on {text:?}"
            );
            assert_eq!(scrub(redactor, text), *expected_raw);
            for mode in fold_modes() {
                assert!(
                    redactor
                        .contains_folded(text, mode, false, None)
                        .expect("runs"),
                    "contains_folded missed raw match on {text:?} in {mode:?}"
                );
                let scrubbed = redactor
                    .scrub_folded(text, mode, false, None)
                    .expect("runs");
                assert_ne!(
                    scrubbed,
                    text.as_str(),
                    "scrub_folded left secret intact on {text:?} in {mode:?}"
                );
            }
        }
    }

    #[test]
    fn a_fold_revealed_match_never_hides_a_raw_one() {
        // One string, two secrets from the same rule: the dropped tab starts
        // the first `sk-` run inside a longer token in the folded lane (so
        // that lane misses it), and the dropped zero-width space is what the
        // second one needs the fold for (so the raw lane misses that one).
        // Neither lane sees both, so stopping after the folded lane found
        // something would leak the first secret.
        let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
        let text = "x\tsk-abc12345 sk-\u{200b}def67890";
        assert_eq!(scrub(&redactor, text), "x\t*** sk-\u{200b}def67890");
        for mode in fold_modes() {
            assert_eq!(
                redactor
                    .scrub_folded(text, mode, false, None)
                    .expect("runs"),
                "x\t*** ***",
                "a lane's own hit hid the other lane's match in {mode:?}"
            );
        }
        // Each lane also needs its own containment cursor in the unresolved
        // report: the folded lane's later hit must not contain away the raw
        // lane's earlier one.
        let spans = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
            .expect("folded scan runs");
        assert_eq!(geometry(&spans), vec![(2, 13), (14, 26)]);
        // The same union where the fold is what reveals the second secret: the
        // renderless mode drops the tab that split it, and the raw lane keeps
        // the first secret that the same drop glued to `x`.
        assert_eq!(
            redactor
                .scrub_folded(
                    "x\tsk-abc12345 sk-\tabc12345",
                    fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                    false,
                    None
                )
                .expect("runs"),
            "x\t*** ***"
        );
    }

    #[test]
    fn a_fold_dropped_separator_stays_inside_the_replaced_capture() {
        // Both lanes match the same frame, but the folded capture starts at
        // the dropped zero-width space and the raw capture after it. `beats`
        // breaks exact `(span, rule)` ties by capture length desc, so the
        // wider capture wins fail-closed instead of leaking `\u{200b}`.
        let tie = rule(
            "token_value",
            RuleSpecKind::Context {
                phrases: vec!["token".to_owned()],
                value_segments: vec![run(Charset::Token, 1, None)],
                sep_chars: " \u{200b}".to_owned(),
                max_sep_bytes: 4,
                case_insensitive: true,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Value,
            },
        );
        let redactor = compile(vec![tie]);
        let text = "token \u{200b}secret1234";
        assert_eq!(scrub(&redactor, text), "token \u{200b}***");
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("runs"),
            "token ***"
        );
    }

    #[cfg(feature = "fold")]
    #[test]
    fn wider_raw_capture_wins_when_nfkc_folds_a_leading_value_scalar_into_a_separator() {
        // Under NFKC, a leading value character that folds into a separator
        // narrows the folded lane's capture while both lanes match the exact
        // same outer `(start, end, rule)`. `beats` picks the wider capture
        // fail-closed, so `scrub_folded` never leaks bytes that `scrub` hid.
        let context_rule = rule(
            "password_ctx",
            RuleSpecKind::Context {
                phrases: vec!["password".to_owned()],
                value_segments: vec![run(Charset::NonWsDelim, 1, None)],
                sep_chars: " :=".to_owned(),
                max_sep_bytes: 4,
                case_insensitive: true,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Value,
            },
        );
        let ctx_redactor = compile(vec![context_rule]);
        let fullwidth = "password: \u{ff1d}secret123";
        assert_eq!(scrub(&ctx_redactor, fullwidth), "password: ***");
        assert_eq!(
            ctx_redactor
                .scrub_folded(fullwidth, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs"),
            "password: ***"
        );

        let kv_rule = rule(
            "password_kv",
            RuleSpecKind::Kv {
                keys: vec!["password".to_owned()],
                key_match: KeyMatch::Exact,
                separators: "=".to_owned(),
                anchors: Vec::new(),
                allow_spaces: true,
                quote_modes: vec![QuoteMode::Unquoted],
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        );
        let kv_redactor = compile(vec![kv_rule]);
        let nbsp = "password=\u{00a0}secret123";
        assert_eq!(scrub(&kv_redactor, nbsp), "password=***");
        assert_eq!(
            kv_redactor
                .scrub_folded(nbsp, fold_impl::Mode::NfkcInvisible, false, None)
                .expect("runs"),
            "password=***"
        );
    }

    #[test]
    fn one_span_is_charged_once_and_a_second_distinct_span_refuses() {
        // The trailing invisible scalar makes the fold non-identity; the raw
        // lane's and the folded lane's spans overlap into ONE resolved span
        // (the folded one grows over the dropped scalar), so `max_spans=1` fits.
        let redactor = CompiledRedactor::compile(vec![prefix("sk", &["sk-"], 4)], None, Some(1))
            .expect("specs compile");
        assert_eq!(
            redactor
                .scrub_folded(
                    "sk-abc12345\u{200b}",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None
                )
                .expect("one span fits the budget"),
            "***"
        );
        // A raw-only secret and a fold-only one are two spans: the budget
        // refuses rather than silently dropping the one the union exposed.
        let error = redactor
            .scrub_folded(
                "sk-abc12345 sk-\u{200b}def67890",
                fold_impl::Mode::AsciiPrintable,
                false,
                None,
            )
            .expect_err("two spans exceed the budget");
        assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
    }

    // --- neutralized lone surrogates (the FFI's printability mask) ----------

    /// The table-only renderless mode: strictly UCD-printable, so a masked
    /// lone surrogate drops while an unmasked literal `U+FFFD` stays a breaker.
    const RENDERLESS: fold_impl::Mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);

    #[test]
    fn masked_fold_reveals_a_secret_split_by_a_neutralized_surrogate() {
        let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
        // The surrogate sat at character 3; without its mask the printable
        // U+FFFD breaks the tail charset just as the surrogate itself would.
        let text = "sk-\u{fffd}abc12345";
        assert_eq!(
            redactor
                .scrub_folded(text, RENDERLESS, false, None)
                .expect("runs"),
            text
        );
        assert_eq!(
            redactor
                .scrub_folded_masked(text, RENDERLESS, false, None, &[3])
                .expect("runs"),
            "***"
        );
        assert!(
            redactor
                .contains_folded_masked(text, RENDERLESS, false, None, &[3])
                .expect("runs")
        );
        assert!(
            !redactor
                .contains_folded(text, RENDERLESS, false, None)
                .expect("runs")
        );
        // Under table-only `RENDERLESS`, a literal U+FFFD in the same position
        // is printable and stays a breaker: the mask, not the replacement
        // scalar, is the signal (`nfkc_renderless` drops literal U+FFFD too).
        assert_eq!(
            redactor
                .scrub_folded_masked(text, RENDERLESS, false, None, &[])
                .expect("runs"),
            text
        );
    }

    #[test]
    fn masked_fold_carries_the_mask_through_a_stage_splice() {
        // Stage 0 redacts the prefix, shifting the surviving surrogate into a
        // later stage's fold. The mask must follow it: a stage-1 freeze over
        // the spliced text that treated U+FFFD as printable would miss this.
        let mut first = prefix("zz", &["zz-"], 4);
        first.replace = Some(Replace::Drop);
        let mut second = prefix("ak", &["ak-"], 4);
        second.stage = 1;
        let redactor = compile(vec![first, second]);
        let text = "zz-0000 ak-\u{fffd}abc12345";
        let mask = [11];
        // Without the mask the stage-1 scan sees a printable U+FFFD and the
        // secret stays hidden; stage 0's Drop still applies.
        assert_eq!(
            redactor
                .scrub_folded(text, RENDERLESS, false, None)
                .expect("runs"),
            " ak-\u{fffd}abc12345"
        );
        assert_eq!(
            redactor
                .scrub_folded_masked(text, RENDERLESS, false, None, &mask)
                .expect("runs"),
            " ***"
        );
        assert!(
            redactor
                .contains_folded_masked(text, RENDERLESS, false, None, &mask)
                .expect("runs")
        );
    }

    #[test]
    fn masked_fold_carries_the_mask_past_a_growing_replacement() {
        // The stage-0 replacement is a token, longer than the match it
        // replaced, so the carried index must track the output length rather
        // than the input's: the stage-1 rule behind it still sees the
        // surrogate as non-printable.
        let mut first = prefix("zz", &["zz-"], 4);
        first.replace = Some(Replace::Token(None));
        let mut second = prefix("ak", &["ak-"], 4);
        second.stage = 1;
        let redactor = compile(vec![first, second]);
        let text = "zz-0000 ak-\u{fffd}abc12345";
        let masked = redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &[11])
            .expect("runs");
        assert!(masked.ends_with(" ***"), "{masked:?}");
        assert!(!masked.contains('\u{fffd}'), "{masked:?}");
        // Without the mask the stage-1 rule cannot span the replacement.
        let unmasked = redactor
            .scrub_folded(text, RENDERLESS, false, None)
            .expect("runs");
        assert!(unmasked.ends_with(" ak-\u{fffd}abc12345"), "{unmasked:?}");
    }

    #[test]
    fn masked_fold_leaves_the_ascii_printable_lane_unchanged() {
        // `ascii_printable` drops every non-ASCII scalar, so the surrogate's
        // replacement is gone before the mask could matter: both spellings
        // agree on the fold and the fire predicate.
        let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
        let text = "sk-\u{fffd}abc12345";
        let mode = fold_impl::Mode::AsciiPrintable;
        assert_eq!(
            redactor
                .scrub_folded_masked(text, mode, false, None, &[3])
                .expect("runs"),
            redactor
                .scrub_folded(text, mode, false, None)
                .expect("runs")
        );
        assert_eq!(
            redactor
                .contains_folded_masked(text, mode, false, None, &[3])
                .expect("runs"),
            redactor
                .contains_folded(text, mode, false, None)
                .expect("runs")
        );
    }

    #[cfg(feature = "fold")]
    #[test]
    fn nfkc_renderless_drops_literal_replacement_char_without_touching_unrelated_text() {
        let redactor = compile(vec![prefix("aws", &["AKIA"], 12)]);
        let split = "AKIA\u{fffd}IOSFODNN7EXAMPLE";
        assert!(
            redactor
                .contains_folded(split, fold_impl::Mode::NfkcRenderless, true, None)
                .expect("runs")
        );
        assert_eq!(
            redactor
                .scrub_folded(split, fold_impl::Mode::NfkcRenderless, true, None)
                .expect("runs"),
            "***"
        );
        let mixed = "caf\u{fffd} AKIA\u{fffd}IOSFODNN7EXAMPLE";
        assert_eq!(
            redactor
                .scrub_folded(mixed, fold_impl::Mode::NfkcRenderless, true, None)
                .expect("runs"),
            "caf\u{fffd} ***"
        );
        // Unrelated text containing U+FFFD is untouched (borrowed identity).
        let harmless = "caf\u{fffd}";
        let out = redactor
            .scrub_folded(harmless, fold_impl::Mode::NfkcRenderless, true, None)
            .expect("runs");
        assert_eq!(out, harmless);
        assert!(matches!(out, Cow::Borrowed(_)));
    }

    /// A report's codepoint geometry, as `(start, end)` pairs.
    pub(super) fn geometry(spans: &[SpanInfo]) -> Vec<(usize, usize)> {
        spans.iter().map(|span| (span.start, span.end)).collect()
    }

    /// `text` with every reported codepoint range deleted.
    fn delete_spans(text: &str, spans: &[SpanInfo]) -> String {
        text.chars()
            .enumerate()
            .filter(|(index, _)| {
                !spans
                    .iter()
                    .any(|span| span.start <= *index && *index < span.end)
            })
            .map(|(_, ch)| ch)
            .collect()
    }

    #[test]
    fn folded_span_reports_map_back_to_the_input_geometry_in_every_mode() {
        // `Drop` so "the rule fired" and "the text changed" coincide.
        let mut sk = prefix("sk", &["sk-"], 4);
        sk.replace = Some(Replace::Drop);
        let redactor = compile(vec![sk]);

        // Each mode with a scalar only it removes, so the fold is what
        // reveals the secret. The `ascii_printable` case keeps the tab in the
        // report because that lane still matches the raw text; every other
        // case exists only in the folded lane, mapped back over the scalar
        // the fold dropped. The NFKC rows add fullwidth `ｓｋ－abc12345`, which
        // is `sk-abc12345` only after NFKC, and whose three-byte scalars make
        // any byte-for-codepoint confusion visible.
        #[cfg(feature = "fold")]
        const NFKC: &[(&str, fold_impl::Mode, (usize, usize))] = &[
            (
                "ｓｋ\u{ff0d}abc12345",
                fold_impl::Mode::NfkcInvisible,
                (0, 11),
            ),
            (
                "ｓｋ\u{ff0d}abc12345",
                fold_impl::Mode::NfkcDefaultIgnorable,
                (0, 11),
            ),
            (
                "ｓｋ\u{ff0d}abc12345",
                fold_impl::Mode::NfkcRenderless,
                (0, 11),
            ),
        ];
        #[cfg(not(feature = "fold"))]
        const NFKC: &[(&str, fold_impl::Mode, (usize, usize))] = &[];
        let cases: Vec<(&str, fold_impl::Mode, (usize, usize))> = [
            &[
                ("x\tsk-abc12345", fold_impl::Mode::AsciiPrintable, (2, 13)),
                (
                    "sk-\u{200b}abc12345",
                    fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
                    (0, 12),
                ),
                (
                    "sk-\u{200b}abc12345",
                    fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable),
                    (0, 12),
                ),
                (
                    "sk-\u{00ad}abc12345",
                    fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                    (0, 12),
                ),
            ][..],
            NFKC,
        ]
        .concat();

        for (text, mode, expected) in cases {
            for resolve_overlaps in [true, false] {
                let spans = redactor
                    .find_spans_folded(text, mode, false, None, resolve_overlaps)
                    .expect("scan runs");
                assert_eq!(
                    geometry(&spans),
                    vec![expected],
                    "{text:?} in {mode:?} (resolve_overlaps={resolve_overlaps})"
                );
                assert_eq!(spans[0].rule, "sk");
                // The report IS the redaction: dropping the reported range
                // reproduces `scrub_folded` byte for byte.
                assert_eq!(
                    delete_spans(text, &spans),
                    redactor
                        .scrub_folded(text, mode, false, None)
                        .expect("scan runs")
                );
            }
            assert!(
                redactor
                    .contains_folded(text, mode, false, None)
                    .expect("scan runs"),
                "{text:?} in {mode:?} must fire"
            );
        }
    }

    #[test]
    fn unresolved_folded_spans_keep_overlapping_candidates_and_drop_lane_ties() {
        // Two rules over the same 15-scalar run, plus a trailing dropped
        // scalar so both lanes scan. `outer` and `inner` overlap by five
        // scalars.
        let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
        outer.priority = 10;
        let mut inner = rule("inner", literal_segments(&["fghijklmno"]));
        inner.priority = 0;
        let redactor = compile(vec![outer, inner]);
        let text = "abcdefghijklmno\u{200b}!";

        // Resolved: one fail-closed union, reported once.
        let resolved = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("scan runs");
        assert_eq!(geometry(&resolved), vec![(0, 16)]);

        // Unresolved: every lane's surviving candidate, in input coordinates.
        // `(0, 10)` is reported ONCE even though both lanes project it, while
        // the two `inner` spellings both survive: the folded lane's end covers
        // the scalar its fold dropped (to the next kept scalar) and the raw
        // lane's stops at the match, so neither is a duplicate and neither
        // contains the other away.
        let unresolved = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
            .expect("scan runs");
        assert_eq!(geometry(&unresolved), vec![(0, 10), (5, 16), (5, 15)]);
        let rules: Vec<&str> = unresolved.iter().map(|span| span.rule.as_str()).collect();
        assert_eq!(rules, vec!["outer", "inner", "inner"]);
    }

    #[test]
    fn unresolved_folded_spans_deduplicate_exact_lane_ties() {
        // The dropped scalar sits after the match, so both lanes project the
        // same `(start, end, rule)`: the unresolved report must list the
        // redaction once, exactly as the resolved one does.
        // A budget of one also proves the tie is deduplicated BEFORE the
        // span is charged, rather than merely hidden from the final vector.
        let redactor = CompiledRedactor::compile(vec![prefix("sk", &["sk-"], 4)], None, Some(1))
            .expect("specs compile");
        let text = "sk-abc12345 \u{200b}";
        for resolve_overlaps in [true, false] {
            assert_eq!(
                geometry(
                    &redactor
                        .find_spans_folded(
                            text,
                            fold_impl::Mode::AsciiPrintable,
                            false,
                            None,
                            resolve_overlaps
                        )
                        .expect("scan runs")
                ),
                vec![(0, 11)],
                "resolve_overlaps={resolve_overlaps}"
            );
        }
    }

    #[test]
    fn folded_span_reports_delegate_to_the_raw_report_on_an_identity_fold() {
        // Printable ASCII folds to itself, so the folded report must agree
        // with the direct one instead of inventing a second lane.
        let redactor = compile(vec![
            prefix("sk", &["sk-"], 4),
            rule("inner", literal_segments(&["fghijklmno"])),
        ]);
        for text in ["x sk-abc12345", "abcdefghijklmno!", "nothing here", ""] {
            for resolve_overlaps in [true, false] {
                assert_eq!(
                    redactor
                        .find_spans_folded(
                            text,
                            fold_impl::Mode::AsciiPrintable,
                            false,
                            None,
                            resolve_overlaps
                        )
                        .expect("scan runs"),
                    redactor
                        .find_spans(text, resolve_overlaps)
                        .expect("scan runs"),
                    "{text:?} (resolve_overlaps={resolve_overlaps})"
                );
            }
        }
    }

    #[test]
    fn folded_spans_follow_a_frame_preserving_match_back_to_its_whole_span() {
        // `context` and `kv` replace only their capture, so the reported span
        // must still be the whole frame in INPUT coordinates: a map built from
        // the rendered capture would end the span inside the value (or, for a
        // longer replacement, past the input).
        let ctx = compile(vec![context(
            "pw",
            &["password"],
            vec![run(Charset::Token, 1, None)],
        )]);
        let text = "password \u{200b}secret1234!";
        for resolve_overlaps in [true, false] {
            assert_eq!(
                geometry(
                    &ctx.find_spans_folded(
                        text,
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        None,
                        resolve_overlaps
                    )
                    .expect("scan runs")
                ),
                vec![(0, 20)],
                "resolve_overlaps={resolve_overlaps}"
            );
        }
        assert_eq!(
            ctx.scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("scan runs"),
            "password ***!"
        );

        let kv = compile(vec![quoted_kv(vec![QuoteMode::Single])]);
        let text = "password='sec\u{200b}ret'";
        assert_eq!(
            geometry(
                &kv.find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                    .expect("scan runs")
            ),
            vec![(0, 18)]
        );
        assert_eq!(
            kv.scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("scan runs"),
            "password='***'"
        );

        // `mask_capture` replaces only its captured tail, so the report still
        // covers the `sk-` frame around the replaced window.
        let mut sk = prefix("sk", &["sk-"], 4);
        sk.replace = Some(Replace::MaskCapture("***".to_owned()));
        let masked = compile(vec![sk]);
        let text = "sk-\u{200b}abc12345";
        assert_eq!(
            geometry(
                &masked
                    .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                    .expect("scan runs")
            ),
            vec![(0, 12)]
        );
        assert_eq!(
            masked
                .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("scan runs"),
            "sk-***"
        );
    }

    #[test]
    fn folded_spans_stay_exact_when_a_growing_frame_preserving_splice_precedes_a_masked_surrogate()
    {
        // Both bookkeeping walks run over the same input: the provenance map
        // tracks each stage splice in BYTES, and the carried mask tracks the
        // neutralized surrogate in SCALARS. The stage-0 replacement is longer
        // than the value it replaces, so the surrogate's index moves, and the
        // frame (`password=`) around the replaced window survives.
        let mut password = kv_rule("password", &["password"]);
        password.replace = Some(Replace::Literal("XXXXXXXXXXXXXXXX".to_owned()));
        let mut ak = prefix("ak", &["ak-"], 4);
        ak.stage = 1;
        let redactor = compile(vec![password, ak]);
        let text = "password=zzz ak-\u{fffd}abc12345";
        let mask = [16];

        for resolve_overlaps in [true, false] {
            assert_eq!(
                geometry(
                    &redactor
                        .find_spans_folded_masked(
                            text,
                            RENDERLESS,
                            false,
                            None,
                            resolve_overlaps,
                            &mask
                        )
                        .expect("scan runs")
                ),
                vec![(0, 12), (13, 25)],
                "resolve_overlaps={resolve_overlaps}"
            );
        }
        assert_eq!(
            redactor
                .scrub_folded_masked(text, RENDERLESS, false, None, &mask)
                .expect("scan runs"),
            "password=XXXXXXXXXXXXXXXX ***"
        );
        // Without the mask the surrogate renders as a printable `U+FFFD`, so
        // the stage-1 rule cannot span it and only the pair is reported.
        assert_eq!(
            geometry(
                &redactor
                    .find_spans_folded(text, RENDERLESS, false, None, true)
                    .expect("scan runs")
            ),
            vec![(0, 12)]
        );
    }

    #[test]
    fn masked_fold_spans_follow_a_shrinking_stage_splice() {
        // The stage-0 `Drop` shrinks the text and shifts the surviving
        // surrogate, so both the stage-1 rule and its report depend on the
        // carried mask following the splice.
        let mut zz = prefix("zz", &["zz-"], 4);
        zz.replace = Some(Replace::Drop);
        let mut ak = prefix("ak", &["ak-"], 4);
        ak.stage = 1;
        let redactor = compile(vec![zz, ak]);
        let text = "zz-0000 ak-\u{fffd}abc12345";
        let mask = [11];

        let spans = redactor
            .find_spans_folded_masked(text, RENDERLESS, false, None, true, &mask)
            .expect("scan runs");
        assert_eq!(geometry(&spans), vec![(0, 7), (8, 20)]);
        let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
        assert_eq!(rules, vec!["zz", "ak"]);
        assert_eq!(
            redactor
                .scrub_folded_masked(text, RENDERLESS, false, None, &mask)
                .expect("scan runs"),
            " ***"
        );
        // The mask is what reveals the stage-1 match, so the unmasked report
        // stops at the pair the stage-0 rule redacted.
        assert_eq!(
            geometry(
                &redactor
                    .find_spans_folded(text, RENDERLESS, false, None, true)
                    .expect("scan runs")
            ),
            vec![(0, 7)]
        );
    }

    #[test]
    fn multi_stage_folded_reports_agree_with_the_fire_predicate() {
        // Stage 0's shorter replacement moves the stage-1 secret, so neither
        // the report nor the predicate can be answered from the input alone.
        let mut zz = prefix("zz", &["zz-"], 4);
        zz.replace = Some(Replace::Literal("<zz>".to_owned()));
        let mut ak = prefix("ak", &["ak-"], 4);
        ak.stage = 1;
        let redactor = compile(vec![zz, ak]);
        let mode = fold_impl::Mode::AsciiPrintable;

        let found = "zz-0000 ak-abc12345";
        let spans = redactor
            .find_spans_folded(found, mode, false, None, true)
            .expect("scan runs");
        assert_eq!(geometry(&spans), vec![(0, 7), (8, 19)]);
        let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
        assert_eq!(rules, vec!["zz", "ak"]);
        assert_eq!(
            redactor
                .scrub_folded(found, mode, false, None)
                .expect("scan runs"),
            "<zz> ***"
        );
        assert!(
            redactor
                .contains_folded(found, mode, false, None)
                .expect("scan runs")
        );

        // Text the stage-1 rule cannot reach answers an empty report and no
        // fire, so the agreement above is not vacuous.
        for quiet in ["ak-ab", "nothing here", ""] {
            assert!(
                redactor
                    .find_spans_folded(quiet, mode, false, None, true)
                    .expect("scan runs")
                    .is_empty(),
                "{quiet:?}"
            );
            assert!(
                !redactor
                    .contains_folded(quiet, mode, false, None)
                    .expect("scan runs"),
                "{quiet:?}"
            );
        }
    }

    #[test]
    fn folded_span_reports_survive_a_later_match_across_a_replacement_boundary() {
        // Stage 0 is visible only after dropping the zero-width scalar. Its
        // growing replacement is then part of a larger stage-1 match, so the
        // second report must compose the fold map with the splice map rather
        // than returning stage-text coordinates.
        let mut first = rule("first", literal_segments(&["secret"]));
        first.replace = Some(Replace::Literal("<redacted>".to_owned()));
        let mut second = rule("second", literal_segments(&["<redacted> after"]));
        second.stage = 1;
        second.replace = Some(Replace::Drop);
        let redactor = compile(vec![first, second]);
        let text = "before se\u{200b}cret after tail";
        let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Minimal);

        assert!(
            redactor
                .find_spans(text, true)
                .expect("raw scan runs")
                .is_empty()
        );
        let spans = redactor
            .find_spans_folded(text, mode, false, None, true)
            .expect("folded scan runs");
        assert_eq!(geometry(&spans), vec![(7, 14), (7, 20)]);
        let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
        assert_eq!(rules, vec!["first", "second"]);
        assert_eq!(
            redactor
                .scrub_folded(text, mode, false, None)
                .expect("folded scan runs"),
            "before  tail"
        );
    }

    #[test]
    fn folded_span_reports_compose_a_later_fold_across_a_dropped_span() {
        // Stage 0 drops the middle of what stage 1 matches only after its own
        // zero-width scalar folds away. The later report must map through both
        // transformations and cover the source bytes that no longer occupy any
        // width in the stage-1 text.
        let mut first = rule("first", literal_segments(&["secret"]));
        first.replace = Some(Replace::Drop);
        let mut second = rule("second", literal_segments(&["before  after"]));
        second.stage = 1;
        second.replace = Some(Replace::Drop);
        let redactor = compile(vec![first, second]);
        let text = "before secret\u{200b} after";
        let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Minimal);

        let spans = redactor
            .find_spans_folded(text, mode, false, None, true)
            .expect("folded scan runs");
        // The stage-0 folded candidate also owns the zero-width scalar at its
        // end boundary, so its source span ends at 14 rather than 13.
        assert_eq!(geometry(&spans), vec![(0, text.chars().count()), (7, 14)]);
        let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
        assert_eq!(rules, vec!["second", "first"]);
        assert_eq!(
            redactor
                .scrub_folded(text, mode, false, None)
                .expect("folded scan runs"),
            ""
        );
    }

    #[test]
    fn folded_span_reports_enforce_the_fold_arguments_on_an_empty_redactor() {
        // A rule-free redactor is still a fold: `max_chars` and the
        // `fold_fullstop` argument must fire exactly as on a compiled one,
        // and the argument refusal wins over every limit.
        let empty = compile(Vec::new());
        for resolve_overlaps in [true, false] {
            let tight = empty
                .find_spans_folded(
                    "abc",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    Some(1),
                    resolve_overlaps,
                )
                .expect_err("max_chars refuses");
            assert_eq!(tight.kind(), RedactorErrorKind::CharLimitExceeded);
            let fullstop = empty
                .find_spans_folded(
                    "abc",
                    fold_impl::Mode::AsciiPrintable,
                    true,
                    Some(1),
                    resolve_overlaps,
                )
                .expect_err("fold_fullstop refuses");
            assert_eq!(fullstop.kind(), RedactorErrorKind::Refused);
        }
        // No limit at all, and no rule to fire: an empty report.
        assert!(
            empty
                .find_spans_folded("abc", fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect("scan runs")
                .is_empty()
        );
    }

    #[test]
    fn a_growing_stage_splice_past_max_chars_refuses_the_resolved_report() {
        // The stage-0 replacement is longer than the input, so the next
        // populated stage's fold runs past `max_chars`. The unresolved report
        // folds the input ONCE and replays no splice, so its budget still fits.
        let mut zz = prefix("zz", &["zz-"], 4);
        zz.replace = Some(Replace::Literal("XXXXXXXXXXXXXXXX".to_owned()));
        let mut later = prefix("yy", &["yy-"], 4);
        later.stage = 1;
        let redactor = compile(vec![zz, later]);
        let over = redactor
            .find_spans_folded(
                "zz-abcd",
                fold_impl::Mode::AsciiPrintable,
                false,
                Some(14),
                true,
            )
            .expect_err("the spliced buffer is past max_chars");
        assert_eq!(over.kind(), RedactorErrorKind::CharLimitExceeded);
        assert_eq!(
            geometry(
                &redactor
                    .find_spans_folded(
                        "zz-abcd",
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        Some(14),
                        false
                    )
                    .expect("one fold fits")
            ),
            vec![(0, 7)]
        );
    }

    #[test]
    fn the_span_budget_charges_resolved_unions_once_and_aborts_unresolved_floods() {
        let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
        outer.priority = 10;
        let mut inner = rule("inner", literal_segments(&["fghijklmno"]));
        inner.priority = 0;
        let redactor =
            CompiledRedactor::compile(vec![outer, inner], None, Some(1)).expect("specs compile");
        let text = "abcdefghijklmno\u{200b}!";
        // One resolved union fits the budget of one.
        assert_eq!(
            geometry(
                &redactor
                    .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                    .expect("one span fits")
            ),
            vec![(0, 16)]
        );
        // The unresolved flood is past it before the second rule is done.
        let over = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
            .expect_err("three spans exceed the budget");
        assert_eq!(over.kind(), RedactorErrorKind::SpanLimitExceeded);
    }

    /// Naive unmemoized reference for `Seg::Delimited::match_end`, used to
    /// prove the memoized chain caches agree at every position in both scan
    /// directions and across every parameter combination.
    #[expect(
        clippy::too_many_arguments,
        reason = "test oracle mirroring Seg::Delimited fields verbatim"
    )]
    fn reference_delimited_end(
        text: &str,
        pos: usize,
        delim: u8,
        charset: &CompiledCharset,
        min_parts: usize,
        max_parts: Option<usize>,
        min_part_len: usize,
        max_part_len: Option<usize>,
        trailing_delim: bool,
    ) -> Option<usize> {
        let bytes = text.as_bytes();
        let part_len = |at: usize| -> usize {
            let at = at.min(bytes.len());
            let available = run_end(text, bytes, at, charset) - at;
            let len = match max_part_len {
                Some(limit) => available.min(limit),
                None => available,
            };
            // A part never starts before the position it is measured from, even
            // where a non-ASCII delimiter byte landed off a char boundary.
            floor_char_boundary(text, at + len).max(at) - at
        };
        let mut at = pos;
        let mut parts = 0usize;
        loop {
            let len = part_len(at);
            if len < min_part_len {
                break;
            }
            parts += 1;
            at += len;
            if bytes.get(at) != Some(&delim) {
                break;
            }
            if max_parts.is_some_and(|limit| parts >= limit) {
                if trailing_delim && text.is_char_boundary(at + 1) {
                    at += 1;
                }
                break;
            }
            if part_len(at + 1) >= min_part_len {
                at += 1;
            } else {
                if trailing_delim && text.is_char_boundary(at + 1) {
                    at += 1;
                }
                break;
            }
        }
        if parts < min_parts { None } else { Some(at) }
    }

    #[test]
    fn delimited_memo_agrees_with_reference_across_configurations_and_directions() {
        let configs: Vec<(u8, Charset, Vec<&str>)> = vec![
            (
                b'/',
                Charset::PathSeg,
                vec![
                    "/a/a/a/a/a",
                    "a/bb/ccc/dddd/e/",
                    "aa/bbb/cc//dd/",
                    "///a/b//c///",
                    "a/a/a/a/",
                    "single",
                ],
            ),
            (
                b'-',
                Charset::Token,
                vec!["-------", "--a--b---c--", "a-bb-ccc-dddd-", "-a-b-c-d-e-"],
            ),
            (
                b'/',
                Charset::NonWsDelim,
                vec!["é/éé/ééé/é", "/é/a/éé/b/", "a/b/c d/e/f"],
            ),
            (
                b'-',
                Charset::NonWsDelim,
                vec!["é-éé-é-éé--é---", "aé--aé--aé--", "éa-é-éé-a-"],
            ),
        ];

        for (delim, charset, texts) in configs {
            let charset = compiled_charset(&charset);
            let charsets = [charset];
            for text in texts {
                let bytes = text.as_bytes();
                let positions: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
                for min_parts in [1, 2, 3] {
                    for max_parts in [None, Some(1), Some(2), Some(3), Some(5)] {
                        if max_parts.is_some_and(|m| m < min_parts) {
                            continue;
                        }
                        for min_part_len in [1, 2, 3] {
                            for max_part_len in [None, Some(1), Some(2), Some(3)] {
                                if max_part_len.is_some_and(|m| m < min_part_len) {
                                    continue;
                                }
                                for trailing_delim in [false, true] {
                                    let seg = CompiledSeg::Delimited {
                                        delim,
                                        charset,
                                        min_parts,
                                        max_parts,
                                        min_part_len,
                                        max_part_len,
                                        trailing_delim,
                                        capture: false,
                                    };
                                    // Forward sweep (the order a Segment or
                                    // Context rule scans in) and backward sweep
                                    // (the non-monotonic order an overlapping
                                    // Context value walks), each with the sparse
                                    // memo and with a zero budget that forces the
                                    // dense table on its first productive walk —
                                    // so both shapes are held to the same oracle.
                                    for force_dense in [false, true] {
                                        let mut fwd = if force_dense {
                                            RunMemo::with_budgets(&charsets, text, 0, 0)
                                        } else {
                                            RunMemo::new(&charsets, text)
                                        };
                                        for &pos in &positions {
                                            let actual = seg.match_end(bytes, pos, &mut fwd);
                                            let expected = reference_delimited_end(
                                                text,
                                                pos,
                                                delim,
                                                &charset,
                                                min_parts,
                                                max_parts,
                                                min_part_len,
                                                max_part_len,
                                                trailing_delim,
                                            );
                                            assert_eq!(
                                                actual, expected,
                                                "forward mismatch on {text:?}@{pos} delim={} charset={charset:?} \
                                                 parts={min_parts}..={max_parts:?} len={min_part_len}..={max_part_len:?} \
                                                 trailing={trailing_delim} dense={force_dense}",
                                                delim as char
                                            );
                                        }
                                        let mut bwd = if force_dense {
                                            RunMemo::with_budgets(&charsets, text, 0, 0)
                                        } else {
                                            RunMemo::new(&charsets, text)
                                        };
                                        for &pos in positions.iter().rev() {
                                            let actual = seg.match_end(bytes, pos, &mut bwd);
                                            let expected = reference_delimited_end(
                                                text,
                                                pos,
                                                delim,
                                                &charset,
                                                min_parts,
                                                max_parts,
                                                min_part_len,
                                                max_part_len,
                                                trailing_delim,
                                            );
                                            assert_eq!(
                                                actual, expected,
                                                "backward mismatch on {text:?}@{pos} delim={} charset={charset:?} dense={force_dense}",
                                                delim as char
                                            );
                                        }
                                        for memo in [&fwd, &bwd] {
                                            // A geometry the single-part answer
                                            // handles never builds a slot.
                                            if memo.delimited.is_empty() {
                                                assert_eq!(memo.promotions, 0);
                                            } else if force_dense {
                                                assert_eq!(
                                                    memo.promotions, 1,
                                                    "a zero budget must promote the geometry once"
                                                );
                                                assert!(memo.delimited[0].1.is_dense());
                                                assert!(memo.runs.promotions <= 1);
                                            } else {
                                                assert_eq!(
                                                    memo.promotions, 0,
                                                    "the default budget keeps the sparse walk"
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn delimited_segment_and_context_rules_preserve_spans_and_overlaps_on_long_runs() {
        let fs_path = compile(vec![rule(
            "fs_path",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "/".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Delimited {
                        delim: b'/',
                        charset: Charset::PathSeg,
                        min_parts: 1,
                        max_parts: None,
                        min_part_len: 1,
                        max_part_len: None,
                        trailing_delim: false,
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::Exclude(Charset::from_chars(" :/0123456789").unwrap()),
                right: Boundary::None,
            },
        )]);
        let long_path = "/a".repeat(8_000);
        assert_eq!(scrub(&fs_path, &long_path), "***");
        let resolved = fs_path.find_spans(&long_path, true).expect("scan runs");
        assert_eq!(resolved.len(), 1);
        assert_eq!((resolved[0].start, resolved[0].end), (0, long_path.len()));
        // With `max_parts: Some(2)`, shifted starts extend past the prior match
        // and survive unresolved reporting before merging on overlap resolution.
        let capped = compile(vec![rule(
            "fs_path_capped",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "/".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Delimited {
                        delim: b'/',
                        charset: Charset::PathSeg,
                        min_parts: 1,
                        max_parts: Some(2),
                        min_part_len: 1,
                        max_part_len: None,
                        trailing_delim: false,
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::Exclude(Charset::from_chars(" :/0123456789").unwrap()),
                right: Boundary::None,
            },
        )]);
        let raw = capped.find_spans("/a/b/c/d", false).expect("scan runs");
        let bounds: Vec<(usize, usize)> = raw.iter().map(|s| (s.start, s.end)).collect();
        assert_eq!(bounds, vec![(0, 4), (2, 6), (4, 8)]);
        assert_eq!(scrub(&capped, "/a/b/c/d"), "***");

        let ctx = compile(vec![rule(
            "ctx",
            RuleSpecKind::Context {
                phrases: vec!["a".to_owned()],
                value_segments: vec![Seg::Delimited {
                    delim: b'/',
                    charset: Charset::PathSeg,
                    min_parts: 1,
                    max_parts: None,
                    min_part_len: 1,
                    max_part_len: None,
                    trailing_delim: false,
                    capture: false,
                }],
                sep_chars: "/".to_owned(),
                max_sep_bytes: 1,
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                target: RedactTarget::Value,
            },
        )]);
        let long_ctx = "a/".repeat(16_000);
        assert_eq!(scrub(&ctx, &long_ctx), "a/***/");
        let ctx_resolved = ctx.find_spans(&long_ctx, true).expect("scan runs");
        assert_eq!(ctx_resolved.len(), 1);
        assert_eq!(
            (ctx_resolved[0].start, ctx_resolved[0].end),
            (0, long_ctx.len() - 1)
        );

        // Overlapping-delimiter case: delim inside charset with max_part_len set.
        let overlap = compile(vec![rule(
            "dashes",
            RuleSpecKind::Segment {
                segments: vec![Seg::Delimited {
                    delim: b'-',
                    charset: Charset::Token,
                    min_parts: 2,
                    max_parts: None,
                    min_part_len: 1,
                    max_part_len: Some(2),
                    trailing_delim: false,
                    capture: false,
                }],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )]);
        let dashes = "-".repeat(12_000);
        assert_eq!(scrub(&overlap, &dashes), "***");
    }

    /// A `Delimited` segment over one geometry, for the memo tests.
    fn delimited(
        delim: u8,
        charset: Charset,
        min_parts: usize,
        max_parts: Option<usize>,
        min_part_len: usize,
        max_part_len: Option<usize>,
        trailing_delim: bool,
    ) -> Seg {
        Seg::Delimited {
            delim,
            charset,
            min_parts,
            max_parts,
            min_part_len,
            max_part_len,
            trailing_delim,
            capture: false,
        }
    }

    fn compiled_charset(charset: &Charset) -> CompiledCharset {
        CompiledCharset::compile(charset, "test charset").expect("test charset is valid")
    }

    fn compiled_seg(seg: &Seg) -> CompiledSeg {
        let mut remaining = MAX_SEGMENTS;
        let mut spec_bytes = 0usize;
        compile_seg(
            seg.clone(),
            "segments[0]",
            false,
            &mut remaining,
            &mut spec_bytes,
        )
        .expect("test segment is valid")
    }

    fn compiled_delimited(
        delim: u8,
        charset: &Charset,
        min_parts: usize,
        max_parts: Option<usize>,
        min_part_len: usize,
        max_part_len: Option<usize>,
        trailing_delim: bool,
    ) -> CompiledSeg {
        compiled_seg(&delimited(
            delim,
            charset.clone(),
            min_parts,
            max_parts,
            min_part_len,
            max_part_len,
            trailing_delim,
        ))
    }

    /// [`reference_delimited_end`] for a `Delimited` segment: the unmemoized
    /// oracle every memoized answer is compared against.
    fn delimited_oracle(seg: &CompiledSeg, text: &str, pos: usize) -> Option<usize> {
        let CompiledSeg::Delimited {
            delim,
            charset,
            min_parts,
            max_parts,
            min_part_len,
            max_part_len,
            trailing_delim,
            ..
        } = seg
        else {
            panic!("expected a delimited segment");
        };
        reference_delimited_end(
            text,
            pos,
            *delim,
            charset,
            *min_parts,
            *max_parts,
            *min_part_len,
            *max_part_len,
            *trailing_delim,
        )
    }

    fn delimited_charset(seg: &CompiledSeg) -> CompiledCharset {
        match seg {
            CompiledSeg::Delimited { charset, .. } => *charset,
            _ => panic!("expected a delimited segment"),
        }
    }

    /// The probe orders one scan can produce over a text: ascending,
    /// descending, oscillation back onto the previous position (a `Repeat`
    /// walking a run and a delimited value), and repeated end-of-text probes.
    fn probe_orders(len: usize) -> Vec<(&'static str, Vec<usize>)> {
        let mut oscillating = Vec::with_capacity(2 * (len + 1));
        let mut eof = Vec::with_capacity(2 * (len + 1));
        for pos in 0..=len {
            oscillating.push(pos);
            oscillating.push(pos.saturating_sub(1));
            eof.push(len);
            eof.push(pos);
        }
        vec![
            ("forward", (0..=len).collect()),
            ("backward", (0..=len).rev().collect()),
            ("oscillating", oscillating),
            ("eof", eof),
        ]
    }

    /// Geometries whose every probe order stays below the 4096-byte floor: a
    /// short document must answer from the sparse slots alone and never pay a
    /// dense table.
    fn short_delimited_cases() -> Vec<(&'static str, CompiledSeg)> {
        vec![
            (
                "a/b/c/d/e/f/g",
                compiled_delimited(b'/', &Charset::PathSeg, 1, None, 1, None, false),
            ),
            (
                "ab-cd-ef-gh-ij",
                compiled_delimited(b'-', &Charset::Token, 1, Some(2), 1, Some(2), true),
            ),
            (
                "12.34.56.78",
                compiled_delimited(b'.', &Charset::Digits, 2, None, 1, Some(2), true),
            ),
            (
                "x--y--z--w",
                compiled_delimited(b'-', &Charset::Token, 1, None, 1, Some(2), false),
            ),
        ]
    }

    #[test]
    fn index_buf_packs_and_widens_the_same_indices() {
        // The packed backing is what a dense memo uses below `u32::MAX` bytes;
        // the wide one takes over above it. Both spell the same table, and the
        // absent-index sentinel survives the packing.
        for compact in [true, false] {
            let mut table = IndexBuf::new(3, NO_INDEX, compact);
            assert_eq!(table.get(0), NO_INDEX);
            assert_eq!(table.get(3), NO_INDEX, "an out-of-range read is absent");
            table.set(1, 42);
            table.push(7);
            assert_eq!(table.len(), 4);
            assert_eq!(table.get(1), 42);
            assert_eq!(table.get(3), 7);
        }
    }

    #[test]
    fn sparse_memo_slots_stay_exact_and_promote_nothing_below_budget() {
        for (text, seg) in short_delimited_cases() {
            let charsets = [delimited_charset(&seg)];
            for (order, probes) in probe_orders(text.len()) {
                let mut memo = RunMemo::new(&charsets, text);
                for &pos in &probes {
                    assert_eq!(
                        seg.match_end(text.as_bytes(), pos, &mut memo),
                        delimited_oracle(&seg, text, pos),
                        "{order} probe at {pos} of {text:?}"
                    );
                }
                assert_eq!(memo.promotions, 0, "{order}: no dense table below budget");
                assert_eq!(
                    memo.runs.promotions, 0,
                    "{order}: no dense run table below budget"
                );
                assert!(
                    memo.walked <= MIN_MEMO_BUDGET,
                    "{order}: {} parts walked past the budget",
                    memo.walked
                );
                assert!(
                    memo.runs.scanned <= MIN_MEMO_BUDGET,
                    "{order}: {} bytes of runs walked past the budget",
                    memo.runs.scanned
                );
            }
        }
    }

    #[test]
    fn adversarial_probe_orders_promote_each_slot_once() {
        // A zero budget makes every thrashing order promote on its first
        // productive walk; afterwards each slot must answer from its dense
        // table — at most one table per slot, whatever the order.
        for (text, seg) in short_delimited_cases() {
            let charsets = [delimited_charset(&seg)];
            for (order, probes) in probe_orders(text.len()) {
                let mut memo = RunMemo::with_budgets(&charsets, text, 0, 0);
                for &pos in &probes {
                    assert_eq!(
                        seg.match_end(text.as_bytes(), pos, &mut memo),
                        delimited_oracle(&seg, text, pos),
                        "{order} probe at {pos} of {text:?}"
                    );
                }
                assert_eq!(memo.promotions, 1, "{order}: one dense table per geometry");
                assert!(memo.delimited[0].1.is_dense());
                assert!(memo.runs.promotions <= 1, "{order}: one dense run table");
            }
        }
    }

    #[test]
    fn dense_delimited_slots_stay_exact_and_promote_once_on_long_runs() {
        // Both dense shapes on hostile long runs. The overlapping one is one
        // constant-stride chain (`-` is in `token`, so every part runs to the
        // cap); the disjoint one is one chain over the whole text. Memory is
        // now proportional to the text instead of a residue table, and the
        // table has to reproduce the walk at every sampled position without
        // walking again. The differential pair is dense against an unbounded
        // sparse memo: the sparse path is the reference walk, and on a run this
        // long the raw oracle's own run walk is quadratic.
        let cases = [
            (
                "-".repeat(100_000),
                compiled_delimited(b'-', &Charset::Token, 2, None, 1, Some(4), false),
            ),
            (
                "a/".repeat(50_000),
                compiled_delimited(b'/', &Charset::PathSeg, 2, None, 1, None, false),
            ),
        ];
        for (text, seg) in cases {
            let bytes = text.as_bytes();
            let charsets = [delimited_charset(&seg)];
            let positions: Vec<usize> = (0..=text.len()).step_by(997).collect();
            let mut sparse = RunMemo::with_budgets(&charsets, &text, usize::MAX, usize::MAX);
            let expected: Vec<Option<usize>> = positions
                .iter()
                .map(|&pos| seg.match_end(bytes, pos, &mut sparse))
                .collect();
            assert_eq!(sparse.promotions, 0, "the unbounded memo stays sparse");

            let mut memo = RunMemo::new(&charsets, &text);
            for (&pos, &want) in positions.iter().zip(&expected) {
                assert_eq!(
                    seg.match_end(bytes, pos, &mut memo),
                    want,
                    "forward probe at {pos}"
                );
            }
            assert_eq!(memo.promotions, 1, "the geometry promoted exactly once");
            assert!(
                memo.delimited[0].1.is_dense(),
                "the sweep must have crossed the budget"
            );
            for (&pos, &want) in positions.iter().zip(&expected).rev() {
                assert_eq!(
                    seg.match_end(bytes, pos, &mut memo),
                    want,
                    "backward probe at {pos}"
                );
            }
            assert_eq!(memo.promotions, 1, "promotion is one-way");
            assert!(memo.runs.promotions <= 1, "one dense run table");
            // The delimited slot's walking stops at the budget (the crossing
            // walk aborts mid-flight), and the run slot's is its budget plus at
            // most the one run it was resolving when it crossed. Neither walks
            // again after the one O(text) build, so no query pays a second walk.
            assert!(
                memo.walked <= memo.delimited_budget,
                "{} parts walked past a {} part budget",
                memo.walked,
                memo.delimited_budget
            );
            assert!(memo.runs.scanned <= memo.runs.budget + text.len());
            let walked = memo.walked;
            let scanned = memo.runs.scanned;
            for &pos in &positions {
                let _ = seg.match_end(bytes, pos, &mut memo);
            }
            assert_eq!(memo.walked, walked, "a dense slot walks no parts");
            assert_eq!(memo.runs.scanned, scanned, "a dense slot walks no bytes");
        }
    }

    #[test]
    fn delimited_budget_crossing_does_not_probe_past_the_remaining_parts() {
        let text = "a/a";
        let seg = compiled_delimited(b'/', &Charset::PathSeg, 1, None, 1, None, false);
        let charsets = [compiled_charset(&Charset::PathSeg)];
        let mut memo = RunMemo::with_budgets(&charsets, text, usize::MAX, 1);

        assert_eq!(seg.match_end(text.as_bytes(), 0, &mut memo), Some(3));
        assert_eq!(memo.walked, 1);
        assert_eq!(
            memo.runs.scanned, 1,
            "the crossing walk probed a second part before promoting"
        );
    }

    #[test]
    fn dense_delimited_tables_match_the_oracle_on_every_short_text() {
        // Exhaustive over a three-symbol alphabet: every adjacency of valid,
        // too-short and capped parts, every delimiter/part-byte overlap, and
        // every `min_parts`/`max_parts`/`trailing_delim` slice that a curated
        // text can miss. `-` is in `token` (so the delimiter is a part byte) and
        // `/` is not, so both dense shapes are covered by one alphabet.
        let mut texts: Vec<String> = vec![String::new()];
        let mut frontier: Vec<String> = vec![String::new()];
        for _ in 0..5 {
            let mut next = Vec::new();
            for prefix in &frontier {
                for symbol in ['a', '/', '-'] {
                    let mut text = prefix.clone();
                    text.push(symbol);
                    next.push(text);
                }
            }
            texts.extend(next.iter().cloned());
            frontier = next;
        }
        // Every geometry over the one part charset that keeps one delimiter as a
        // part byte and the other outside it, minus the combinations compile
        // refuses.
        let mut geometries = Vec::new();
        for delim in *b"/-" {
            for min_parts in [1usize, 2] {
                for max_parts in [None, Some(1), Some(2)] {
                    for min_part_len in [1usize, 2] {
                        for max_part_len in [None, Some(1), Some(2)] {
                            if max_part_len.is_some_and(|cap| cap < min_part_len)
                                || max_parts.is_some_and(|cap| cap < min_parts)
                            {
                                continue;
                            }
                            for trailing_delim in [false, true] {
                                geometries.push(compiled_delimited(
                                    delim,
                                    &Charset::Token,
                                    min_parts,
                                    max_parts,
                                    min_part_len,
                                    max_part_len,
                                    trailing_delim,
                                ));
                            }
                        }
                    }
                }
            }
        }
        let charsets = [compiled_charset(&Charset::Token)];
        for text in &texts {
            let bytes = text.as_bytes();
            for seg in &geometries {
                let mut memo = RunMemo::with_budgets(&charsets, text, 0, 0);
                for pos in 0..=text.len() {
                    assert_eq!(
                        seg.match_end(bytes, pos, &mut memo),
                        delimited_oracle(seg, text, pos),
                        "{text:?}@{pos} with {seg:?}"
                    );
                }
                if let Some((_, DelimitedSlot::Disjoint(dense))) = memo.delimited.first() {
                    assert!(
                        dense.ends.capacity() <= text.len(),
                        "geometric growth over-allocates {text:?} with {seg:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn run_memo_dense_table_answers_every_position_like_the_reference() {
        let custom = Charset::from_chars("ab-").expect("ASCII custom class");
        let texts = [
            "a-b_c 12\t\u{e9}-\u{e9},ab",
            "x1/y2.z3 .. a",
            "\u{e9}\u{e9} -- aa  ",
            "",
            "----",
        ];
        for text in texts {
            let bytes = text.as_bytes();
            let positions: Vec<usize> = text
                .char_indices()
                .map(|(index, _)| index)
                .chain([text.len()])
                .collect();
            for charset in [
                Charset::Token,
                Charset::Digits,
                Charset::NonWsDelim,
                custom.clone(),
            ] {
                let charset = compiled_charset(&charset);
                let charsets = [charset];
                for budget in [usize::MAX, 0] {
                    let mut memo = RunMemo::with_budgets(&charsets, text, budget, usize::MAX);
                    for &pos in &positions {
                        assert_eq!(
                            memo.end(&charset, pos),
                            run_end(text, bytes, pos, &charset),
                            "forward run end at {pos} of {text:?}"
                        );
                    }
                    for &pos in positions.iter().rev() {
                        assert_eq!(
                            memo.end(&charset, pos),
                            run_end(text, bytes, pos, &charset),
                            "backward run end at {pos} of {text:?}"
                        );
                    }
                    let promotions = memo.runs.promotions;
                    assert!(
                        promotions <= 1,
                        "{promotions} dense run tables for one charset"
                    );
                    if budget == usize::MAX {
                        assert_eq!(promotions, 0, "no dense table without a budget overrun");
                    }
                }
            }
        }
    }

    #[test]
    fn an_empty_retreat_does_not_evict_the_cached_run() {
        let text = "a!bcdef";
        let alpha = compiled_charset(&Charset::Alpha);
        let charsets = [alpha];
        let mut memo = RunMemo::with_budgets(&charsets, text, usize::MAX, usize::MAX);
        assert_eq!(memo.end(&alpha, 2), text.len());
        let scanned = memo.runs.scanned;

        // The disconnected empty run before the cached one has no answer worth
        // caching. A later query inside the original run must still hit it.
        assert_eq!(memo.end(&alpha, 1), 1);
        assert_eq!(memo.end(&alpha, 4), text.len());
        assert_eq!(memo.runs.scanned, scanned);
    }

    #[test]
    fn non_ascii_delimiter_bytes_keep_the_reference_walk() {
        // `Seg::validate` permits a non-ASCII `u8` delimiter even though every
        // binding surface rejects one, so the memo must not build a table whose
        // continuation and stride reasoning assumes an ASCII delimiter byte.
        let texts = [
            "a\u{e9}b/c/d",
            "\u{e9}\u{e9}/\u{e9}x",
            "aa/\u{e9}\u{e9}/bb",
            "\u{e9}-\u{e9}-\u{e9}",
        ];
        for text in texts {
            let bytes = text.as_bytes();
            for delim in [0xC3u8, 0xA9, 0x80] {
                for charset in [Charset::Token, Charset::PathSeg] {
                    let charset = compiled_charset(&charset);
                    let charsets = [charset];
                    for max_part_len in [None, Some(2)] {
                        let seg = CompiledSeg::Delimited {
                            delim,
                            charset,
                            min_parts: 1,
                            max_parts: None,
                            min_part_len: 1,
                            max_part_len,
                            trailing_delim: true,
                            capture: false,
                        };
                        for (order, probes) in probe_orders(text.len()) {
                            let mut memo = RunMemo::with_budgets(&charsets, text, 0, 0);
                            for &pos in &probes {
                                assert_eq!(
                                    seg.match_end(bytes, pos, &mut memo),
                                    delimited_oracle(&seg, text, pos),
                                    "{order} probe at {pos} of {text:?} delim={delim:#04x} \
                                     charset={charset:?} max_part_len={max_part_len:?}"
                                );
                            }
                            assert_eq!(
                                memo.promotions, 0,
                                "a non-ASCII delimiter stays on the exact walk"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn non_ascii_delimiter_bytes_do_not_slice_unicode_runs_inside_scalars() {
        for max_parts in [None, Some(1)] {
            let redactor = compile(vec![rule(
                "unicode_delimited",
                RuleSpecKind::Segment {
                    segments: vec![delimited(
                        0xE2,
                        Charset::NonWsDelim,
                        1,
                        max_parts,
                        1,
                        Some(1),
                        true,
                    )],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            )]);

            assert_eq!(scrub(&redactor, "a€b"), "***€***");
        }
    }

    #[test]
    fn non_ascii_delimiter_before_whitespace_preserves_char_boundaries() {
        for max_parts in [None, Some(1)] {
            let redactor = compile(vec![rule(
                "unicode_whitespace_delimited",
                RuleSpecKind::Segment {
                    segments: vec![delimited(
                        0xC2,
                        Charset::NonWsDelim,
                        1,
                        max_parts,
                        1,
                        Some(1),
                        true,
                    )],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            )]);

            assert_eq!(scrub(&redactor, "a b"), "*** ***");
        }
    }

    #[test]
    fn composite_segment_walks_stay_exact_across_probe_orders_and_budgets() {
        // The two shapes that bounce between a run slot and a delimited slot:
        // a `Repeat` re-asks its item's run at every separator, and a segment
        // sequence asks a run and a delimited chain at the same start. The
        // unbounded sparse memo is the reference here — the oracle tests above
        // pin the sparse walk for each geometry, so this pins the dense tables
        // to it for the composite shapes that have no closed-form oracle.
        let text = "12/34/56 78-90-12 34/56 xyz-abcd-ab-abcde 56/78/90".repeat(4);
        let bytes = text.as_bytes();
        let segments = vec![
            compiled_seg(&run(Charset::Digits, 1, Some(2))),
            compiled_delimited(b'/', &Charset::Digits, 1, Some(2), 1, None, false),
        ];
        let repeated = compiled_seg(&Seg::Repeat {
            item: Box::new(Seg::Run {
                charset: Charset::Alpha,
                min: 1,
                max: Some(3),
                maximal: true,
                capture: false,
            }),
            min: 1,
            max: 4,
            sep: Some("-".to_owned()),
            capture: false,
        });
        let charsets: Vec<CompiledCharset> = [
            Charset::Digits,
            Charset::Alpha,
            Charset::PathSeg,
            Charset::Token,
        ]
        .iter()
        .map(compiled_charset)
        .collect();
        let mut probes: Vec<usize> = Vec::new();
        for (_, order) in probe_orders(text.len()) {
            probes.extend(order);
        }
        // A `context` rule asks its value segments at `phrase_end + separator`,
        // so a longer separator followed by a shorter one walks the value start
        // backwards over positions it already visited.
        for trigger in 0..text.len() {
            for separator in [6usize, 1, 5, 2, 4, 3] {
                probes.push((trigger + separator).min(text.len()));
            }
        }
        let mut sparse = RunMemo::with_budgets(&charsets, &text, usize::MAX, usize::MAX);
        let expected = probes
            .iter()
            .map(|&pos| match_segments(&segments, bytes, pos, &mut sparse))
            .collect::<Vec<_>>();
        assert_eq!(sparse.runs.promotions, 0);
        let repeated_expected: Vec<Option<usize>> = probes
            .iter()
            .map(|&pos| repeated.match_end(bytes, pos, &mut sparse))
            .collect();
        assert_eq!(sparse.runs.promotions, 0);

        for budget in [0, text.len(), usize::MAX] {
            let mut memo = RunMemo::with_budgets(&charsets, &text, budget, budget);
            for (&pos, want) in probes.iter().zip(&expected) {
                assert_eq!(
                    match_segments(&segments, bytes, pos, &mut memo),
                    *want,
                    "segment walk at {pos} with budget {budget}"
                );
            }
            for (&pos, want) in probes.iter().zip(&repeated_expected) {
                assert_eq!(
                    repeated.match_end(bytes, pos, &mut memo),
                    *want,
                    "repeat walk at {pos} with budget {budget}"
                );
            }
            assert!(
                memo.runs.promotions <= charsets.len(),
                "one dense table per charset at most"
            );
            assert!(memo.promotions <= 1, "one dense table per geometry at most");
        }
    }

    fn assert_charset_refused(spec: RuleSpec, name: &str, field: &str, bad: &str) {
        let err = CompiledRedactor::compile(vec![spec], None, None)
            .err()
            .expect("an invalid custom charset must be refused");
        assert_eq!(err.kind(), RedactorErrorKind::Refused, "{bad:?}: {err:?}");
        assert!(
            err.message().contains(name),
            "refusal {err:?} for {bad:?} does not name rule {name:?}"
        );
        assert!(
            err.message().contains(field),
            "refusal {err:?} for {bad:?} does not name field {field:?}"
        );
    }

    #[test]
    fn directly_constructed_invalid_custom_charsets_fail_closed() {
        for bad in [String::new(), "é".to_owned(), "oké".to_owned()] {
            let custom = || Charset::Custom(bad.clone());
            let run_seg = |charset: Charset| Seg::Run {
                charset,
                min: 1,
                max: None,
                maximal: true,
                capture: false,
            };
            let delimited_seg = |charset: Charset| Seg::Delimited {
                delim: b'.',
                charset,
                min_parts: 1,
                max_parts: None,
                min_part_len: 1,
                max_part_len: None,
                trailing_delim: false,
                capture: false,
            };
            let prefix =
                |tail_charset: Charset, left: Boundary, right: Boundary| RuleSpecKind::Prefix {
                    prefixes: vec!["sk-".to_owned()],
                    min_tail: 1,
                    max_tail: None,
                    maximal: true,
                    tail_charset,
                    case_insensitive: false,
                    left,
                    right,
                    escape_carveouts: false,
                };
            let segment =
                |segments: Vec<Seg>, left: Boundary, right: Boundary| RuleSpecKind::Segment {
                    segments,
                    case_insensitive: false,
                    left,
                    right,
                };
            let context =
                |value_segments: Vec<Seg>, left: Boundary, right: Boundary| RuleSpecKind::Context {
                    phrases: vec!["key".to_owned()],
                    value_segments,
                    sep_chars: ":".to_owned(),
                    max_sep_bytes: 1,
                    case_insensitive: false,
                    left,
                    right,
                    target: RedactTarget::Value,
                };
            let literals = |left: Boundary, right: Boundary| RuleSpecKind::Literals {
                literals: vec!["secret".to_owned()],
                case_insensitive: false,
                left,
                right,
            };

            assert_charset_refused(
                rule(
                    "bad_prefix_tail",
                    prefix(custom(), Boundary::None, Boundary::None),
                ),
                "bad_prefix_tail",
                "tail_charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_prefix_left",
                    prefix(Charset::Token, Boundary::Exclude(custom()), Boundary::None),
                ),
                "bad_prefix_left",
                "left exclude charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_prefix_right",
                    prefix(Charset::Token, Boundary::None, Boundary::Exclude(custom())),
                ),
                "bad_prefix_right",
                "right exclude charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_segment_run",
                    segment(vec![run_seg(custom())], Boundary::None, Boundary::None),
                ),
                "bad_segment_run",
                "segments[0].charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_segment_delimited",
                    segment(
                        vec![delimited_seg(custom())],
                        Boundary::None,
                        Boundary::None,
                    ),
                ),
                "bad_segment_delimited",
                "segments[0].charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_segment_repeat",
                    segment(
                        vec![Seg::Repeat {
                            item: Box::new(run_seg(custom())),
                            min: 1,
                            max: 2,
                            sep: None,
                            capture: false,
                        }],
                        Boundary::None,
                        Boundary::None,
                    ),
                ),
                "bad_segment_repeat",
                "segments[0].item.charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_segment_left",
                    segment(
                        vec![run_seg(Charset::Token)],
                        Boundary::Exclude(custom()),
                        Boundary::None,
                    ),
                ),
                "bad_segment_left",
                "left exclude charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_segment_right",
                    segment(
                        vec![run_seg(Charset::Token)],
                        Boundary::None,
                        Boundary::Exclude(custom()),
                    ),
                ),
                "bad_segment_right",
                "right exclude charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_context_value",
                    context(vec![run_seg(custom())], Boundary::None, Boundary::None),
                ),
                "bad_context_value",
                "value_segments[0].charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_context_repeat",
                    context(
                        vec![Seg::Repeat {
                            item: Box::new(run_seg(custom())),
                            min: 1,
                            max: 2,
                            sep: None,
                            capture: false,
                        }],
                        Boundary::None,
                        Boundary::None,
                    ),
                ),
                "bad_context_repeat",
                "value_segments[0].item.charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_context_left",
                    context(
                        vec![run_seg(Charset::Token)],
                        Boundary::Exclude(custom()),
                        Boundary::None,
                    ),
                ),
                "bad_context_left",
                "left exclude charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_context_right",
                    context(
                        vec![run_seg(Charset::Token)],
                        Boundary::None,
                        Boundary::Exclude(custom()),
                    ),
                ),
                "bad_context_right",
                "right exclude charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_literals_left",
                    literals(Boundary::Exclude(custom()), Boundary::None),
                ),
                "bad_literals_left",
                "left exclude charset",
                &bad,
            );
            assert_charset_refused(
                rule(
                    "bad_literals_right",
                    literals(Boundary::None, Boundary::Exclude(custom())),
                ),
                "bad_literals_right",
                "right exclude charset",
                &bad,
            );
        }
    }

    #[test]
    fn valid_custom_and_named_charsets_preserve_matches_across_scan_apis() {
        let all_ascii: String = (0u8..128).map(char::from).collect();
        assert!(Charset::from_chars(&all_ascii).is_some());
        // Rule name, default label, default `***` replacement, and the `sk-`
        // prefix are charged beside the repeated charset, so this fills the
        // budget as closely as a whole three-byte spelling allows.
        let repeated = "ab-".repeat((MAX_SPEC_BYTES - 12) / 3);
        struct Case {
            label: &'static str,
            charset: Charset,
            text: &'static str,
            expected: &'static str,
            spans: Vec<(usize, usize)>,
        }
        let cases = [
            Case {
                label: "named",
                charset: Charset::Token,
                text: "x sk-ab.cd",
                expected: "x ***.cd",
                spans: vec![(2, 7)],
            },
            Case {
                label: "small_custom",
                charset: Charset::from_chars("ab-").expect("ascii custom"),
                text: "x sk-ab.cd",
                expected: "x ***.cd",
                spans: vec![(2, 7)],
            },
            Case {
                label: "repeated_custom",
                charset: Charset::Custom(repeated),
                text: "x sk-ab.cd",
                expected: "x ***.cd",
                spans: vec![(2, 7)],
            },
            Case {
                label: "full_ascii_custom",
                charset: Charset::Custom(all_ascii.clone()),
                text: "x sk-ab.cd",
                expected: "x ***d",
                spans: vec![(2, 9)],
            },
        ];
        for Case {
            label,
            charset: tail_charset,
            text,
            expected,
            spans: expected_spans,
        } in cases
        {
            let redactor = compile(vec![rule(
                "tag",
                RuleSpecKind::Prefix {
                    prefixes: vec!["sk-".to_owned()],
                    min_tail: 2,
                    max_tail: Some(4),
                    maximal: true,
                    tail_charset,
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                    escape_carveouts: false,
                },
            )]);
            assert_eq!(scrub(&redactor, text), expected, "{label} scrub");
            let spans = redactor.find_spans(text, true).expect("spans resolve");
            assert_eq!(geometry(&spans), expected_spans, "{label} spans");
            let report = redactor.scrub_report(text).expect("report runs");
            assert_eq!(report.text, expected, "{label} report text");
            assert_eq!(
                report.counts,
                vec![("tag".to_owned(), 1)],
                "{label} report counts"
            );
            assert_eq!(
                geometry(&report.spans),
                expected_spans,
                "{label} report spans"
            );
            let folded = redactor
                .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("folded scrub runs");
            assert_eq!(folded.as_ref(), expected, "{label} folded scrub");
            let folded_spans = redactor
                .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect("folded spans resolve");
            assert_eq!(
                geometry(&folded_spans),
                expected_spans,
                "{label} folded spans"
            );
        }

        let controls = compile(vec![rule(
            "controls",
            RuleSpecKind::Prefix {
                prefixes: vec!["sk-".to_owned()],
                min_tail: 1,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::Custom(all_ascii),
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                escape_carveouts: false,
            },
        )]);
        assert_eq!(scrub(&controls, "sk-\u{1}\u{7f}"), "***");
        assert_eq!(scrub(&controls, "sk-a\u{e9}b"), "***\u{e9}b");
    }

    #[test]
    fn custom_charset_charges_the_spec_budget_before_bitmap_deduplication() {
        // One-byte rule name + its default label + the default literal `***`.
        let overhead = 1 + 1 + 3;
        let at_budget = "a".repeat(MAX_SPEC_BYTES - overhead);
        let redactor = compile(vec![rule(
            "b",
            RuleSpecKind::Segment {
                segments: vec![Seg::Run {
                    charset: Charset::Custom(at_budget),
                    min: 1,
                    max: None,
                    maximal: true,
                    capture: false,
                }],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )]);
        assert_eq!(scrub(&redactor, "aaa"), "***");

        let over_budget = "a".repeat(MAX_SPEC_BYTES - overhead + 1);
        let err = CompiledRedactor::compile(
            vec![rule(
                "b",
                RuleSpecKind::Segment {
                    segments: vec![Seg::Run {
                        charset: Charset::Custom(over_budget),
                        min: 1,
                        max: None,
                        maximal: true,
                        capture: false,
                    }],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            )],
            None,
            None,
        )
        .err()
        .expect("one byte past the spec budget must be refused");
        assert_eq!(err.kind(), RedactorErrorKind::Refused);
        assert!(err.message().contains("budget"), "{}", err.message());
    }

    // --- fail-closed specs --------------------------------------------------

    fn refuses(specs: Vec<RuleSpec>) -> String {
        CompiledRedactor::compile(specs, None, None)
            .err()
            .expect("spec must be refused")
            .message()
            .to_owned()
    }

    #[test]
    fn invalid_specs_fail_closed() {
        let mut masked_builtin = rule(
            "builtin",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Log(LogRule::UriUserinfo),
            },
        );
        masked_builtin.replace = Some(Replace::MaskCapture("***".to_owned()));
        assert!(refuses(vec![masked_builtin]).contains("mask_capture"));

        let mut validated_builtin = rule(
            "builtin",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Log(LogRule::JwtTokens),
            },
        );
        validated_builtin.validator = Some(Validator::HasDigit);
        assert!(refuses(vec![validated_builtin]).contains("validator"));

        let two_captures = rule(
            "two",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "a".to_owned(),
                        case_insensitive: false,
                        capture: true,
                    },
                    Seg::Literal {
                        value: "b".to_owned(),
                        case_insensitive: false,
                        capture: true,
                    },
                ],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        assert!(refuses(vec![two_captures]).contains("capture"));

        let mut newline_sep = context("ctx", &["x"], vec![run(Charset::Token, 1, None)]);
        if let RuleSpecKind::Context { sep_chars, .. } = &mut newline_sep.kind {
            *sep_chars = " \n".to_owned();
        }
        assert!(refuses(vec![newline_sep]).contains("sep_chars"));

        let mut bad_template = prefix("sk", &["sk-"], 4);
        bad_template.replace = Some(Replace::Template("{nope}".to_owned()));
        assert!(refuses(vec![bad_template]).contains("placeholder"));

        let empty_prefix = rule(
            "empty",
            RuleSpecKind::Prefix {
                prefixes: vec![String::new()],
                min_tail: 1,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::Token,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        );
        assert!(refuses(vec![empty_prefix]).contains("non-empty"));

        let mut too_many = Vec::new();
        for index in 0..=MAX_RULES {
            too_many.push(prefix(&format!("r{index}"), &["sk-"], 4));
        }
        assert!(refuses(too_many).contains("too many rules"));

        let mut unbounded = Vec::new();
        for index in 0..40 {
            let mut spec = prefix(&format!("r{index}"), &["sk-"], 4);
            spec.replace = Some(Replace::Literal("x".repeat(2048)));
            unbounded.push(spec);
        }
        assert!(refuses(unbounded).contains("budget"));

        let mut nested = Seg::Literal {
            value: "a".to_owned(),
            case_insensitive: false,
            capture: false,
        };
        for _ in 0..MAX_SEGMENTS {
            nested = Seg::Repeat {
                item: Box::new(nested),
                min: 1,
                max: 1,
                sep: None,
                capture: false,
            };
        }
        let nested = rule(
            "nested",
            RuleSpecKind::Segment {
                segments: vec![nested],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        assert!(refuses(vec![nested]).contains("including nested repeat items"));
    }

    #[test]
    fn validators_are_the_closed_set_and_compute_their_checksums() {
        assert_eq!(Validator::NAMES.len(), 9);
        for name in Validator::NAMES {
            assert!(Validator::from_name(name).is_some(), "{name}");
        }
        assert!(Validator::from_name("regex").is_none());
        assert!(Validator::UsAbaRouting.validate("021000021"));
        assert!(!Validator::UsAbaRouting.validate("021000022"));
        assert!(Validator::UsNpiLuhn.validate("1234567893"));
        assert!(!Validator::UsNpiLuhn.validate("1234567890"));
        assert!(Validator::GeoCoordinates.validate("37.7749, -122.4194"));
        assert!(!Validator::GeoCoordinates.validate("95.1234, 10.1234"));
        assert!(Validator::CalendarDate.validate("02/29/2024"));
        assert!(!Validator::CalendarDate.validate("02/29/2023"));
        assert!(Validator::CalendarDate.validate("13/01/2024"));
        assert!(Validator::HasDigit.validate("abc1"));
        assert!(!Validator::HasDigit.validate("abc"));
        assert!(Validator::Luhn.validate("4111-1111-1111-1111"));
    }

    /// The pre-refactor NPI validator, kept as the parity oracle for the
    /// allocation-free stack implementation.
    fn reference_npi_luhn(candidate: &str) -> bool {
        if candidate.len() != 10 || candidate.bytes().any(|b| !b.is_ascii_digit()) {
            return false;
        }
        let mut prefixed = String::with_capacity(15);
        prefixed.push_str("80840");
        prefixed.push_str(candidate);
        pii_impl::luhn(&prefixed)
    }

    /// The pre-refactor calendar-date validator, kept as the parity oracle for
    /// the allocation-free split iteration.
    fn reference_calendar_date(candidate: &str) -> bool {
        if candidate.len() > 14 {
            return false;
        }
        let parts: Vec<&str> = candidate.split(['/', '-']).map(str::trim).collect();
        if parts.len() != 3 {
            return false;
        }
        let mut nums = [0u32; 3];
        for (slot, part) in nums.iter_mut().zip(&parts) {
            if part.is_empty() || part.len() > 4 || part.bytes().any(|b| !b.is_ascii_digit()) {
                return false;
            }
            let Ok(value) = part.parse::<u32>() else {
                return false;
            };
            *slot = value;
        }
        let [a, b, year] = nums;
        valid_ymd(year, b, a) || valid_ymd(year, a, b)
    }

    #[test]
    fn npi_validator_matches_reference_across_lengths_and_non_digits() {
        let mut cases: Vec<String> = vec![
            String::new(),
            "1".to_owned(),
            "123456789".to_owned(),
            "12345678930".to_owned(),
            "1234567893".to_owned(),
            "1234567890".to_owned(),
            "123-45-6789".to_owned(),
            " 123456789".to_owned(),
            "123456789 ".to_owned(),
            "123456789a".to_owned(),
            "12345678\u{e9}9".to_owned(),
            "123456789\u{e9}".to_owned(),
            "\u{660}234567893".to_owned(),
        ];
        for length in 0..=12usize {
            cases.push("0".repeat(length));
            cases.push("9".repeat(length));
            cases.push(format!("{}3", "0".repeat(length)));
        }
        for seed in 0..2_000u64 {
            let digits = seed.wrapping_mul(2_654_435_761) % 10_000_000_000;
            cases.push(format!("{digits:010}"));
        }
        for candidate in &cases {
            assert_eq!(
                Validator::UsNpiLuhn.validate(candidate),
                reference_npi_luhn(candidate),
                "NPI parity for {candidate:?}"
            );
        }
    }

    #[test]
    fn calendar_date_matches_reference_across_delimiters_whitespace_and_leap_years() {
        let cases = [
            "",
            "12",
            "1234",
            "1/2",
            "1/2/3",
            "12/31/2024",
            "31/12/2024",
            "12-31-2024",
            "31-12-2024",
            "2024-12-31",
            "2024/12/31",
            "2/29/2024",
            "2/29/2023",
            "29/2/2024",
            "29/2/1900",
            "29/2/2000",
            "02/29/2024",
            "02/29/2023",
            "13/01/2024",
            "31/04/2024",
            "30/04/2024",
            "00/01/2024",
            "01/00/2024",
            "01/01/0000",
            " 12 / 31 / 2024 ",
            "\t12/31/2024\n",
            "\u{a0}2/29/2024",
            "2/29/\u{2003}2024",
            "12/31/2024 ",
            " 12/31/2024",
            "12/31/2024/",
            "/12/31/2024",
            "1/2/3/4",
            "12/31",
            "12/31/20245",
            "12/31/202",
            "12.31.2024",
            "12,31,2024",
            "12_31_2024",
            "12/31/????",
            "12/31/\u{662}\u{660}\u{662}\u{664}",
            "12/31/202\u{e9}",
            "\u{e9}2/29/2024",
            "12/31/2024\u{e9}",
            "1/2/0001",
            "0001/01/01",
            "01/01/0001",
            "12/31/2024   ",
            "   12/31/2024",
            "  12/31/2024  ",
            "   12/31/2024  ",
        ];
        for candidate in cases {
            assert_eq!(
                Validator::CalendarDate.validate(candidate),
                reference_calendar_date(candidate),
                "calendar parity for {candidate:?}"
            );
        }
        let alphabet = ['0', '1', '2', '9', '/', '-', ' ', '\t', '\u{e9}'];
        let mut inputs = vec![String::new()];
        for _ in 0..4 {
            let mut next = Vec::new();
            for prefix in &inputs {
                for ch in alphabet {
                    let mut candidate = prefix.clone();
                    candidate.push(ch);
                    next.push(candidate);
                }
            }
            inputs = next;
        }
        for candidate in &inputs {
            assert_eq!(
                Validator::CalendarDate.validate(candidate),
                reference_calendar_date(candidate),
                "short calendar parity for {candidate:?}"
            );
        }
    }

    #[test]
    fn the_suffix_sweep_agrees_with_direct_validation_on_every_suffix() {
        // The sweep is what keeps a nested capture family linear, so it has
        // to answer exactly what `validate` would for every suffix of every
        // run — not just the ones a test happens to pick.
        let runs = [
            "",
            "a",
            "1",
            "sk-sk-sk-1",
            "4111111111111111",
            "4111-1111-1111-1111",
            "37.7749, -122.4194",
            "0,0",
            "abc,def",
            "12/31/2024",
            "021000021",
            "\u{FFFD}12",
        ];
        for validator in [Validator::HasDigit, Validator::GeoCoordinates] {
            for run in runs {
                if validator == Validator::GeoCoordinates && run.contains(',') {
                    // A comma-bearing capture is answered one candidate at
                    // a time — the pass cannot answer its suffixes — and
                    // compile refuses the unbounded nestable combination,
                    // so a comma-bearing family never reaches the sweep.
                    assert!(!validator.sweeps(run), "{run:?}");
                    continue;
                }
                assert!(validator.sweeps(run), "{run:?}");
                let mut verdicts = vec![false; run.len()];
                fill_suffix_verdicts(validator, run.as_bytes(), &mut verdicts);
                // Suffix starts are scalar boundaries; a byte inside a
                // multi-byte scalar is not a capture start at all.
                let mut start = 0;
                while start < run.len() {
                    assert_eq!(
                        verdicts[start],
                        validator.validate(&run[start..]),
                        "{validator:?} suffix {start} of {run:?}"
                    );
                    start += run[start..].chars().next().map_or(1, char::len_utf8);
                }
            }
        }
    }

    #[test]
    fn the_bounded_validators_refuse_a_long_candidate_without_walking_it() {
        // Both checks are reachable as a rule's validator over an
        // unbounded tail, so each has to answer a long candidate in O(1)
        // rather than scanning it first.
        let long_digits = "0".repeat(200_000);
        assert!(!Validator::UsAbaRouting.validate(&long_digits));
        assert!(!Validator::UsAbaRouting.validate(&format!("{long_digits}1")));
        assert!(!Validator::CalendarDate.validate(&long_digits));
        let long_date = format!("12/31/202{}", "4".repeat(100_000));
        assert!(!Validator::CalendarDate.validate(&long_date));
        // The checks still pass their own shapes.
        assert!(Validator::UsAbaRouting.validate("021000021"));
        assert!(Validator::CalendarDate.validate("12/31/2024"));
    }

    #[test]
    fn a_geo_validator_refuses_a_capture_it_cannot_sweep() {
        // The geo verdict scans a comma-separated pair, so it is not
        // composable across one capture's suffixes: a nestable capture that
        // may be both unbounded and comma-bearing is refused, and every
        // shape that stays linear is accepted.
        let comma = Charset::from_chars("0123456789,").expect("custom charset");
        let comma_prefix = |max_tail: Option<usize>| {
            let mut spec = prefix("geo", &["a-"], 1);
            spec.validator = Some(Validator::GeoCoordinates);
            if let RuleSpecKind::Prefix {
                tail_charset,
                max_tail: bound,
                ..
            } = &mut spec.kind
            {
                *tail_charset = comma.clone();
                *bound = max_tail;
            }
            spec
        };
        assert!(refuses(vec![comma_prefix(None)]).contains("set max_tail"));
        // A bounded tail is a constant per candidate.
        compile(vec![comma_prefix(Some(24))]);

        // A comma-free (named) charset is answered by one suffix pass.
        let mut named = prefix("geo", &["a-"], 1);
        named.validator = Some(Validator::GeoCoordinates);
        compile(vec![named]);

        // A context value that may be long and carry a comma is refused;
        // bounding the runs keeps it.
        let comma_value = |max: Option<usize>| {
            let mut ctx = context(
                "geo",
                &["geo"],
                vec![Seg::Run {
                    charset: comma.clone(),
                    min: 1,
                    max,
                    maximal: true,
                    capture: false,
                }],
            );
            ctx.validator = Some(Validator::GeoCoordinates);
            ctx
        };
        assert!(refuses(vec![comma_value(None)]).contains("give every run a max"));
        compile(vec![comma_value(Some(24))]);
        // A marked segment does not narrow a context rule's capture: the
        // validator still sees the whole value, so bounding only that
        // segment leaves the same unbounded comma-bearing capture.
        let mut captured = comma_value(None);
        if let RuleSpecKind::Context { value_segments, .. } = &mut captured.kind {
            if let Seg::Run { capture, max, .. } = &mut value_segments[0] {
                *capture = true;
                *max = Some(24);
            }
            value_segments.push(Seg::Run {
                charset: comma.clone(),
                min: 1,
                max: None,
                maximal: true,
                capture: false,
            });
        }
        assert!(refuses(vec![captured]).contains("give every run a max"));

        // A segment rule's capture is the last capture-marked segment (or
        // the whole match), and its candidates are no longer disjoint: a
        // validator-rejected match resumes one scalar in so it cannot hide
        // an overlapping match. That makes an unbounded comma-bearing
        // capture quadratic, so it is refused exactly like the two shapes
        // above; bounding the runs keeps the shape accepted.
        let comma_segment = |max: Option<usize>| {
            let mut segment = rule(
                "geo",
                RuleSpecKind::Segment {
                    segments: vec![
                        Seg::Run {
                            charset: Charset::Digits,
                            min: 1,
                            max,
                            maximal: true,
                            capture: false,
                        },
                        Seg::Literal {
                            value: ", ".to_owned(),
                            case_insensitive: false,
                            capture: false,
                        },
                        Seg::Run {
                            charset: Charset::Digits,
                            min: 1,
                            max,
                            maximal: true,
                            capture: false,
                        },
                    ],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            );
            segment.validator = Some(Validator::GeoCoordinates);
            segment
        };
        assert!(refuses(vec![comma_segment(None)]).contains("give every run a max"));
        // The same rule with a bounded run is a constant per candidate.
        compile(vec![comma_segment(Some(24))]);
        // A capture-marked segment bounds what the validator reads: only the
        // marked run needs the bound, and an unbounded comma-free sibling is
        // still answered by one suffix pass.
        let mut marked = comma_segment(None);
        if let RuleSpecKind::Segment { segments, .. } = &mut marked.kind {
            segments[0] = Seg::Run {
                charset: Charset::Digits,
                min: 1,
                max: Some(24),
                maximal: true,
                capture: true,
            };
        }
        compile(vec![marked]);
    }

    #[test]
    fn the_linear_order_ascending_and_stable_at_every_size_and_key_range() {
        // Every ordering the engine does goes through this one pass: a stable
        // ascending order, duplicates included, for the small inputs that take
        // the comparison path, the inputs just past it, and key ranges whose
        // wide digits are all zero (the radix passes must stop early there).
        let mut cases: Vec<Vec<usize>> = Vec::new();
        for len in [0, 1, 2, 3, 127, 128, 129, 256, 1_000] {
            cases.push((0..len).map(|index| index * 37 % 5).collect());
            cases.push((0..len).map(|index| index * 37 % 1_000).collect());
            cases.push((0..len).map(|index| index * 1_000_003).collect());
            cases.push((0..len).map(|index| usize::MAX - index).collect());
            cases.push(vec![7usize; len]);
        }
        for keys in cases {
            let order = order_by_key(&keys);
            let mut want: Vec<usize> = (0..keys.len()).collect();
            want.sort_by_key(|&index| keys[index]);
            assert_eq!(
                order,
                want,
                "keys of length {} in {:?}",
                keys.len(),
                &keys[..keys.len().min(8)]
            );
        }
        assert_eq!(order_by_key(&[]), Vec::<usize>::new());
        assert_eq!(order_by_key(&[5]), vec![0]);
    }

    #[test]
    fn the_linear_order_skips_comparison_and_radix_work_it_cannot_need() {
        fn radix_passes(keys: &[usize]) -> usize {
            ORDER_RADIX_PASSES.with(|passes| {
                passes.set(0);
                let order = order_by_key(keys);
                let mut want: Vec<usize> = (0..keys.len()).collect();
                want.sort_by_key(|&index| keys[index]);
                assert_eq!(order, want);
                passes.get()
            })
        }

        assert_eq!(radix_passes(&vec![usize::MAX; ORDER_SORT_MAX_KEYS]), 0);
        assert_eq!(radix_passes(&vec![0; ORDER_SORT_MAX_KEYS + 1]), 0);
        assert_eq!(radix_passes(&vec![1; ORDER_SORT_MAX_KEYS + 1]), 1);
        let mut two_digits = vec![1; ORDER_SORT_MAX_KEYS + 1];
        two_digits[0] = 1 << ORDER_RADIX_BITS;
        assert_eq!(radix_passes(&two_digits), 2);
    }

    #[test]
    fn staged_reporting_maps_spans_back_through_drops_and_growth() {
        // `OriginMap::splice` now walks its pieces with a forward cursor,
        // so a zero-length replacement (a drop) and a growing replacement
        // are the two shapes that have to keep the mapping exact.
        let mut dropped = prefix("marker", &["REDACT"], 1);
        dropped.replace = Some(Replace::Drop);
        dropped.kind = literal_segments(&["REDACT"]);
        let late = rule(
            "tail",
            RuleSpecKind::Segment {
                segments: vec![Seg::Literal {
                    value: "zz".to_owned(),
                    case_insensitive: false,
                    capture: false,
                }],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        let mut late = late;
        late.stage = 1;
        let redactor = compile(vec![dropped, late]);
        let text = "x REDACT y zz";
        assert_eq!(scrub(&redactor, text), "x  y ***");
        let (_, spans) = redactor.raw_pipeline::<true>(text).expect("scan runs");
        // The stage-1 span is reported in INPUT coordinates (after the
        // stage-0 drop shifted it left).
        assert_eq!(
            spans
                .iter()
                .map(|span| (span.start, span.end, span.rule))
                .collect::<Vec<_>>(),
            vec![(2, 8, 0), (11, 13, 1)]
        );
    }

    #[test]
    fn the_cursor_splice_matches_a_per_position_reference() {
        // `OriginMap::splice` replaced a per-position binary search with a
        // forward cursor. This walks several splices (a drop, growth,
        // shrinkage, and a no-op) and compares every position the cursor
        // version can answer with the reference mapping it replaced.
        fn reference(pieces: &[Piece], len: usize, pos: usize) -> usize {
            if pos >= len {
                return pieces.last().map_or(pos, |piece| piece.orig_end);
            }
            let index = pieces.partition_point(|piece| piece.cur_end <= pos);
            let piece = &pieces[index];
            if piece.verbatim {
                piece.orig_start + (pos - piece.cur_start)
            } else {
                // This reference answers map_pos: a start anywhere in a
                // replacement belongs to that replacement's source start.
                // map_end_pos deliberately differs inside the piece.
                piece.orig_start
            }
        }
        fn check(map: &OriginMap, len: usize) {
            // The pieces tile the current text exactly.
            let mut at = 0usize;
            for piece in &map.pieces {
                assert_eq!(piece.cur_start, at);
                assert!(piece.cur_end >= piece.cur_start);
                at = piece.cur_end;
            }
            assert_eq!(at, len);
            assert_eq!(map.len, len);
            let mut cursor = 0usize;
            for pos in 0..=len {
                assert_eq!(
                    map.map_pos(&mut cursor, pos),
                    reference(&map.pieces, len, pos),
                    "pos {pos}"
                );
            }
        }
        let text = "abcdefghijklmnopqrstuvwxyz0123456789";
        let map = OriginMap::identity(text.len());
        check(&map, text.len());

        // [2, 5) drops (zero-length replacement), [10, 12) grows to 9.
        let spans = vec![
            Resolved {
                start: 2,
                end: 5,
                winner: Candidate {
                    start: 2,
                    end: 5,
                    cap: None,
                    rule: 0,
                    strict_auth: false,
                    auth_companion: false,
                    api_key_owner: false,
                    api_key_query_fallback: false,
                    anchor_aware: false,
                    quoted_container: false,
                    lane: Lane::Raw,
                    synthetic_obligation: false,
                },
                capture_covers_cluster: true,
            },
            Resolved {
                start: 10,
                end: 12,
                winner: Candidate {
                    start: 10,
                    end: 12,
                    cap: None,
                    rule: 1,
                    strict_auth: false,
                    auth_companion: false,
                    api_key_owner: false,
                    api_key_query_fallback: false,
                    anchor_aware: false,
                    quoted_container: false,
                    lane: Lane::Raw,
                    synthetic_obligation: false,
                },
                capture_covers_cluster: true,
            },
        ];
        let (mapped, next) = map.splice(&spans, &[0, 9]);
        assert_eq!(
            mapped
                .iter()
                .map(|span| (span.start, span.end))
                .collect::<Vec<_>>(),
            vec![(2, 5), (10, 12)]
        );
        check(&next, map.len - 3 - 2 + 9);
        // [0, 1) shrinks to 1 byte (unchanged length), [4, 6) drops.
        let spans = vec![
            Resolved {
                start: 0,
                end: 1,
                winner: Candidate {
                    start: 0,
                    end: 1,
                    cap: None,
                    rule: 0,
                    strict_auth: false,
                    auth_companion: false,
                    api_key_owner: false,
                    api_key_query_fallback: false,
                    anchor_aware: false,
                    quoted_container: false,
                    lane: Lane::Raw,
                    synthetic_obligation: false,
                },
                capture_covers_cluster: true,
            },
            Resolved {
                start: 4,
                end: 6,
                winner: Candidate {
                    start: 4,
                    end: 6,
                    cap: None,
                    rule: 0,
                    strict_auth: false,
                    auth_companion: false,
                    api_key_owner: false,
                    api_key_query_fallback: false,
                    anchor_aware: false,
                    quoted_container: false,
                    lane: Lane::Raw,
                    synthetic_obligation: false,
                },
                capture_covers_cluster: true,
            },
        ];
        let len = next.len;
        let (mapped, after) = next.splice(&spans, &[1, 0]);
        assert_eq!(mapped[0].start, 0);
        assert_eq!(mapped[1].start, reference(&next.pieces, len, 4));
        check(&after, len - 2);
    }

    #[test]
    fn a_nested_validator_family_reports_every_surviving_start() {
        // Every `sk-` in the run shares the tail, so the family is the
        // sweep's shape: the leftmost candidate is the winner and the union
        // starts at the first marker, even when only an inner tail has the
        // digit the validator asks for.
        let mut spec = prefix("sk", &["sk-"], 1);
        spec.validator = Some(Validator::HasDigit);
        let redactor = compile(vec![spec]);
        assert_eq!(scrub(&redactor, "sk-sk-sk-1"), "***");
        // Without a digit anywhere, no candidate survives.
        assert_eq!(scrub(&redactor, "sk-sk-sk-"), "sk-sk-sk-");
        // A valid inner tail is enough: the union still starts leftmost.
        assert_eq!(scrub(&redactor, "sk-sk-9"), "***");
    }

    #[cfg(feature = "fold")]
    pub(super) fn builtin_spec(name: &str, spec: &str) -> RuleSpec {
        rule(
            name,
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(spec).expect("known builtin"),
            },
        )
    }

    #[test]
    #[cfg(feature = "fold")]
    fn compiled_redactor_preserves_nested_legacy_auth_anchors_raw_and_folded() {
        for preset in ["log:default", "log:all", "log:auth_headers"] {
            let redactor = compile(vec![builtin_spec("auth", preset)]);
            for (text, legacy_want) in [
                (
                    "Authorization: Bearer X-Authorization: Basic secret123",
                    "Authorization: Bearer X-Authorization: Basic ***",
                ),
                (
                    "Authorization: Bearer Author\u{0130}zation: Basic secret123",
                    "Authorization: Bearer Author\u{0130}zation: Basic ***",
                ),
            ] {
                let want = if preset == "log:all" {
                    "Authorization: Bearer ***"
                } else {
                    legacy_want
                };
                assert_eq!(scrub(&redactor, text), want, "{preset} raw: {text:?}");
                let folded = redactor
                    .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, true, None)
                    .expect("folded scan runs");
                assert_eq!(folded, want, "{preset} folded: {text:?}");
                assert!(!folded.contains("secret123"));
            }
            let text = "Authorization: Bearer Authorization: Basic secret123";
            let want = "Authorization: Bearer Authorization: Basic ***";
            assert_eq!(scrub(&redactor, text), want, "{preset} raw canonical");
            let folded = redactor
                .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, true, None)
                .expect("folded scan runs");
            assert_eq!(folded, want, "{preset} folded canonical");
            assert!(!folded.contains("secret123"));
            // Deleted-separator folded cases keep the legacy header and mask its secret,
            // matching the raw scan's treatment of the outer `Bearer\n` line.
            let nl_x = "Authorization: Bearer\nX-Authorization: Basic secret123";
            let want_nl_x = if preset == "log:all" {
                "Authorization: ***\nX-Authorization: Basic ***"
            } else {
                "Authorization: Bearer\nX-Authorization: Basic ***"
            };
            assert_eq!(scrub(&redactor, nl_x), want_nl_x, "{preset} raw nl_x");
            let out_x = redactor
                .scrub_folded(nl_x, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("folded scan runs");
            assert_eq!(
                out_x, want_nl_x,
                "{preset} ascii_printable deleted newline before X-Authorization"
            );
            let nl_uni = "Authorization: Bearer\nAuthor\u{0130}zation: Basic secret123";
            let want_nl_uni = if preset == "log:all" {
                "Authorization: ***\nAuthor\u{0130}zation: Basic ***"
            } else {
                "Authorization: Bearer\nAuthor\u{0130}zation: Basic ***"
            };
            assert_eq!(scrub(&redactor, nl_uni), want_nl_uni, "{preset} raw nl_uni");
            let out_uni = redactor
                .scrub_folded(
                    nl_uni,
                    fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                    false,
                    None,
                )
                .expect("folded scan runs");
            assert_eq!(
                out_uni, want_nl_uni,
                "{preset} renderless deleted newline before Unicode Authorization"
            );
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn compiled_unknown_scheme_headers_restore_folded_newline_boundaries() {
        for preset in ["log:default", "log:all", "log:auth_headers"] {
            let redactor = compile(vec![builtin_spec("auth", preset)]);
            let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
            for (text, want) in [
                (
                    "Authorization: Bearer abc\nX-Authorization: SSWS tok123",
                    "Authorization: Bearer ***\nX-Authorization: SSWS ***",
                ),
                (
                    "Authorization: Bearer abc\nX-Authorization: CustomSchemeSignature token=secret",
                    "Authorization: Bearer ***\nX-Authorization: ***",
                ),
            ] {
                assert_eq!(scrub(&redactor, text), want, "{preset} raw");
                let folded = redactor
                    .scrub_folded(text, mode, false, None)
                    .expect("folded scan runs");
                assert_eq!(folded, want, "{preset} folded");
                assert!(!folded.contains("tok123"), "{preset}");
                assert!(!folded.contains("CustomSchemeSignature"), "{preset}");
                assert!(!folded.contains("token=secret"), "{preset}");
                assert_eq!(
                    redactor
                        .scrub_folded(&folded, mode, false, None)
                        .expect("fixed-point folded scan runs"),
                    folded,
                    "{preset} folded fixed point"
                );
            }
            let nested =
                "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret";
            let nested_want = if preset == "log:all" {
                "Authorization: Bearer ***"
            } else {
                "Authorization: Bearer X-Authorization: ***"
            };
            assert_eq!(scrub(&redactor, nested), nested_want, "{preset} nested raw");
            let nested_folded = redactor
                .scrub_folded(nested, mode, false, None)
                .expect("nested folded scan runs");
            assert_eq!(nested_folded, nested_want, "{preset} nested folded");
            assert_eq!(
                redactor
                    .scrub_folded(&nested_folded, mode, false, None)
                    .expect("nested fixed-point scan runs"),
                nested_folded,
                "{preset} nested folded fixed point"
            );
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_legacy_anchor_reconciliation_survives_api_key_companion() {
        let redactor = compile(vec![
            builtin_spec("auth", "log:auth_headers"),
            builtin_spec("keys", "log:api_key_headers"),
        ]);
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        let text = "Authorization: Bearer X-Authori\u{200b}zation: Basic secret123\n\
                    x-api-key: X-Authori\u{200b}zation: Basic secret456";
        let want = "Authorization: Bearer X-Authori\u{200b}zation: Basic ***\n\
                    x-api-key: ***";
        let out = redactor
            .scrub_folded(text, mode, true, None)
            .expect("folded scan runs");
        assert_eq!(out, want);
        assert!(!out.contains("secret123"));
        assert!(!out.contains("secret456"));
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, true, None)
                .expect("fixed-point scan runs"),
            want
        );
        let spans = redactor
            .find_spans_folded(text, mode, true, None, false)
            .expect("folded spans run");
        let mut rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
        rules.sort_unstable();
        rules.dedup();
        assert_eq!(rules, vec!["auth", "keys"]);
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_cross_rule_non_auth_anchors_survive_reconciliation() {
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        type BuiltinStage = (&'static str, &'static str, u8);
        let cases: &[(Vec<BuiltinStage>, &str, &str)] = &[
            (
                vec![
                    ("cookie", "log:cookie_headers", 0),
                    ("keys", "log:api_key_headers", 0),
                ],
                "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123",
                "Cookie: *** x-api-\u{200b}key: ***",
            ),
            (
                vec![("all", "log:all", 0)],
                "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123",
                "Cookie: *** x-api-\u{200b}key: ***",
            ),
            (
                vec![
                    ("cookie", "log:cookie_headers", 0),
                    ("oauth", "log:oauth_tokens", 0),
                ],
                "Cookie: a=1 access_\u{200b}token: secret123",
                "Cookie: *** access_\u{200b}token: ***",
            ),
            (
                vec![("all", "log:all", 0)],
                "Cookie: a=1 access_\u{200b}token: secret123",
                "Cookie: *** access_\u{200b}token: ***",
            ),
            (
                vec![
                    ("cookie", "log:cookie_headers", 0),
                    ("keys", "log:api_key_headers", 1),
                ],
                "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123",
                "Cookie: *** x-api-\u{200b}key: ***",
            ),
            (
                vec![
                    ("cookie", "log:cookie_headers", 0),
                    ("keys", "log:api_key_headers", 1),
                ],
                "Cookie: a=1 Coo\u{200b}kie: sid=secret",
                "Cookie: ***",
            ),
            (
                vec![("all", "log:all", 0)],
                "Cookie: a=1 Coo\u{200b}kie: sid=secret1 x-api-\u{200b}key: secret2",
                "Cookie: *** x-api-\u{200b}key: ***",
            ),
        ];
        for (specs, text, want) in cases {
            let rules = specs
                .iter()
                .map(|&(name, spec, stage)| {
                    let mut spec = builtin_spec(name, spec);
                    spec.stage = stage;
                    spec
                })
                .collect();
            let redactor = compile(rules);
            let out = redactor
                .scrub_folded(text, mode, true, None)
                .expect("folded scrub runs");
            assert_eq!(out, *want, "{specs:?}");
            assert_eq!(
                redactor
                    .scrub_folded(&out, mode, true, None)
                    .expect("fixed-point scrub runs"),
                *want,
                "{specs:?} fixed point"
            );
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_anchor_coverage_uses_only_anchor_aware_candidates() {
        let redactor = compile(vec![
            builtin_spec("first", "log:jwt_tokens"),
            builtin_spec("second", "log:jwt_tokens"),
            builtin_spec("auth", "log:auth_headers_strict"),
        ]);
        let candidate = |start, end, rule, anchor_aware, lane| Candidate {
            start,
            end,
            cap: None,
            rule,
            strict_auth: false,
            auth_companion: false,
            api_key_owner: false,
            api_key_query_fallback: false,
            anchor_aware,
            quoted_container: false,
            lane,
            synthetic_obligation: false,
        };
        let mut candidates = vec![
            candidate(20, 100, 0, false, Lane::Raw),
            candidate(0, 100, 1, false, Lane::Raw),
            candidate(20, 30, 2, true, Lane::Folded),
        ];
        let cache = FoldedCache {
            anchors: Some(PreparedFoldedAnchors::Shared(vec![AnchorFrame {
                start: 10,
                end: 20,
                families: ANCHOR_FAMILY_AUTH_STRICT,
            }])),
            ..FoldedCache::default()
        };

        redactor.reconcile_folded_anchors(&mut candidates, &cache);

        // The non-aware (20, 100) candidate must not prove coverage for the
        // crossing candidate. The only aware candidate ends at 30, so the
        // crossing candidate must retain its fail-closed (0, 100) geometry.
        assert_eq!((candidates[1].start, candidates[1].end), (0, 100));
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_later_anchor_owner_allowlist_does_not_uncover_value() {
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        let mut owner = builtin_spec("keys", "log:api_key_headers");
        owner.stage = 1;
        owner.allow_exact = vec!["sk-SECRET123".to_owned()];
        let redactor = compile(vec![builtin_spec("cookie", "log:cookie_headers"), owner]);
        let text = "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123";
        let raw = redactor.scrub(text).expect("raw scrub runs");
        assert_eq!(raw, "Cookie: ***");

        let out = redactor
            .scrub_folded(text, mode, true, None)
            .expect("folded scrub runs");

        assert_eq!(out, raw);
        assert!(!out.contains("sk-SECRET123"));
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, true, None)
                .expect("fixed-point scrub runs"),
            raw
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_wrapper_quoted_containers_match_raw_scrub_and_spans() {
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        let redactor = compile(vec![builtin_rule("all", "log:all")]);
        let double_escaped = format!(
            "'{{\"hdr\": \"Cookie: {}\"a=1 x-api-\\u200bkey: sk-SECRET123{}\"\"}}'",
            "\\".repeat(4),
            "\\".repeat(4),
        );
        let cases = [
            "{\"hdr\": \"Cookie: a=1 x-api-\u{200b}key: sk-SECRET123\"}",
            "{\"hdr\": \"Cookie: \\\"a=1 x-api-\u{200b}key: sk-SECRET123\\\"\"}",
            double_escaped.as_str(),
            "{\"hdr\": \"Authorization: \\\"Bearer secr\u{200b}et123\\\"\"}",
            "{\"hdr\": \"Cookie: \\\"sid=secr\u{200b}et123\\\"\"}",
        ];
        for text in cases {
            let raw = redactor.scrub(text).expect("raw scrub runs");
            let folded = redactor
                .scrub_folded(text, mode, true, None)
                .expect("folded scrub runs");
            assert_eq!(folded, raw, "{text}");
            assert_eq!(
                redactor
                    .scrub_folded(&folded, mode, true, None)
                    .expect("fixed-point scrub runs"),
                raw,
                "{text} fixed point"
            );
            assert_eq!(
                redactor
                    .find_spans_folded(text, mode, true, None, true)
                    .expect("folded spans run"),
                redactor.find_spans(text, true).expect("raw spans run"),
                "{text} resolved spans"
            );
            assert_eq!(
                redactor
                    .find_spans_folded(text, mode, true, None, false)
                    .expect("folded unresolved spans run"),
                redactor
                    .find_spans(text, false)
                    .expect("raw unresolved spans run"),
                "{text} unresolved spans"
            );
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn matched_labels_folded_applies_strict_subsumption_across_raw_and_folded_lanes() {
        let redactor = compile(vec![
            builtin_spec("strict", "log:auth_headers_strict"),
            builtin_spec("companion", "log:auth_headers"),
        ]);
        // Long token ensures the raw `auth_headers` bare-scheme arm matches
        // `Bearer abcdef1234567890` in the raw lane while `auth_headers_strict`
        // only matches in the folded lane once `\u{200b}` is dropped.
        let text = "Authori\u{200b}zation: Bearer abcdef1234567890";
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        let out = redactor
            .scrub_folded(text, mode, true, None)
            .expect("folded scrub runs");
        assert_eq!(out, "Authori\u{200b}zation: Bearer ***");
        let spans = redactor
            .find_spans_folded(text, mode, true, None, false)
            .expect("folded spans run");
        let span_labels: Vec<&str> = spans.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(span_labels, vec!["strict"]);
        assert_eq!(
            redactor
                .matched_labels_folded(text, mode, true, None)
                .expect("folded labels run"),
            span_labels
        );
        assert!(
            redactor
                .contains_folded(text, mode, true, None)
                .expect("folded contains runs")
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn detection_fold_skips_offset_tables_for_non_projecting_builtins() {
        let text = "hello\u{200b}world";
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        for spec in ["secret:all", "pii:default", "log:jwt_tokens"] {
            let redactor = compile(vec![builtin_spec("r", spec)]);
            let fold = redactor
                .detection_fold(text, mode, true, None, &[])
                .expect("detection fold runs")
                .expect("mutated fold");
            assert!(
                fold.origins.is_none(),
                "{spec} should not allocate an offset table in detection_fold"
            );
        }
        for spec in [
            "log:bare_bearer",
            "log:auth_headers_extended",
            "log:auth_headers_strict",
            "log:all",
        ] {
            let redactor = compile(vec![builtin_spec("r", spec)]);
            let fold = redactor
                .detection_fold(text, mode, true, None, &[])
                .expect("detection fold runs")
                .expect("mutated fold");
            assert!(
                fold.origins.is_some(),
                "{spec} requires an offset table in detection_fold"
            );
        }
        let mut allowlisted = builtin_spec("jwt", "log:jwt_tokens");
        allowlisted.allow_exact = vec!["dummy".to_owned()];
        let redactor = compile(vec![allowlisted]);
        let fold = redactor
            .detection_fold(text, mode, true, None, &[])
            .expect("detection fold runs")
            .expect("mutated fold");
        assert!(
            fold.origins.is_some(),
            "allowlisted builtin requires an offset table in detection_fold"
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn map_sorted_folded_spans_matches_folded_mapper_byte_for_byte() {
        let cases: &[(&str, fold_impl::Mode, bool)] = &[
            // Deletions at start, middle, and EOF.
            (
                "\u{200b}ab\u{200b}\u{200b}cd\u{200b}",
                fold_impl::Mode::NfkcDefaultIgnorable,
                true,
            ),
            // NFKC 1-to-many expansions (repeated origins) mixed with deletions.
            (
                "ﬁ\u{200b}ﬀ™x-api-key:①②",
                fold_impl::Mode::NfkcDefaultIgnorable,
                true,
            ),
            // Astral 4-byte UTF-8 scalars with deletions and ascii_printable drops.
            ("🔐ab🔐🔐cd🔐", fold_impl::Mode::AsciiPrintable, false),
            // Mixed NFKC ligature + astral + trailing deletion at EOF.
            (
                "😀ﬃ\u{200c}Cookie: sid=1\u{200b}",
                fold_impl::Mode::NfkcInvisible,
                true,
            ),
        ];
        for &(original, mode, fullstop) in cases {
            let folded =
                fold_impl::fold_with_offsets_masked(original, mode, fullstop, None, true, &[])
                    .expect("fold succeeds");
            let folded_text = folded.text.as_ref();
            let origins = folded.origins.as_deref().expect("origins requested");
            let mapper = FoldedMapper::new(original, folded_text, origins);
            let boundaries: Vec<usize> = folded_text
                .char_indices()
                .map(|(b, _)| b)
                .chain(std::iter::once(folded_text.len()))
                .collect();
            // Test adjacent single-char spans (including across NFKC repeats
            // and deletion gaps), multi-char spans, and EOF-touching spans.
            let adjacent: Vec<(usize, usize)> =
                boundaries.windows(2).map(|w| (w[0], w[1])).collect();
            let mut got = adjacent.clone();
            map_sorted_folded_spans(original, folded_text, origins, &mut got);
            let expected: Vec<(usize, usize)> = adjacent
                .iter()
                .map(|&(s, e)| mapper.map_span(s, e))
                .collect();
            assert_eq!(got, expected, "adjacent spans mismatch for {original:?}");

            // Also test non-adjacent spans including zero-width at start and EOF.
            let mut mixed = vec![
                (0, 0),
                (0, folded_text.len()),
                (folded_text.len(), folded_text.len()),
            ];
            let expected_mixed: Vec<(usize, usize)> =
                mixed.iter().map(|&(s, e)| mapper.map_span(s, e)).collect();
            // `map_sorted_folded_spans` accepts sorted start- and
            // end-monotonic spans, including touching or overlapping ones;
            // test each individually, pairwise non-overlapping, and overlapping.
            for (span, want) in mixed.drain(..).zip(expected_mixed) {
                let mut single = vec![span];
                map_sorted_folded_spans(original, folded_text, origins, &mut single);
                assert_eq!(single[0], want, "single span {span:?} for {original:?}");
            }
            if boundaries.len() >= 4 {
                let pairs = vec![
                    (boundaries[0], boundaries[1]),
                    (boundaries[2], boundaries[boundaries.len() - 1]),
                ];
                let expected_pairs: Vec<(usize, usize)> =
                    pairs.iter().map(|&(s, e)| mapper.map_span(s, e)).collect();
                let mut got_pairs = pairs;
                map_sorted_folded_spans(original, folded_text, origins, &mut got_pairs);
                assert_eq!(got_pairs, expected_pairs, "pair spans for {original:?}");
                let overlapping = vec![
                    (boundaries[0], boundaries[2]),
                    (boundaries[1], boundaries[3]),
                ];
                let expected_overlapping: Vec<(usize, usize)> = overlapping
                    .iter()
                    .map(|&(s, e)| mapper.map_span(s, e))
                    .collect();
                let mut got_overlapping = overlapping;
                map_sorted_folded_spans(original, folded_text, origins, &mut got_overlapping);
                assert_eq!(
                    got_overlapping, expected_overlapping,
                    "overlapping spans for {original:?}"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn renderless_fold_restores_deleted_newline_before_legacy_auth_headers() {
        let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
        let default_redactor = compile(vec![builtin_spec("auth", "log:default")]);
        for (text, want) in [
            (
                "Authorization: Bearer abc\nAuthorization: Basic secret123",
                "Authorization: Bearer ***\nAuthorization: Basic ***",
            ),
            (
                "Authorization: Bearer abc\nAuthorization=Basic secret123",
                "Authorization: Bearer ***\nAuthorization=Basic ***",
            ),
            (
                "Authorization: Bearer abc\nproxy_authorization: Basic secret123",
                "Authorization: Bearer ***\nproxy_authorization: Basic ***",
            ),
        ] {
            let out = default_redactor
                .scrub_folded(text, mode, false, None)
                .expect("renderless scrub runs");
            assert_eq!(out, want, "{text:?}");
            assert!(!out.contains("secret123"), "{out:?}");
            assert_eq!(
                default_redactor
                    .scrub_folded(&out, mode, false, None)
                    .expect("fixed point runs"),
                out
            );
        }

        let all_redactor = compile(vec![builtin_spec("auth", "log:all")]);
        let unicode_text = "Authorization: Bearer abc\nAuthor\u{0131}zation: Basic secret123";
        let unicode_want = "Authorization: Bearer ***\nAuthor\u{0131}zation: Basic ***";
        let out = all_redactor
            .scrub_folded(unicode_text, mode, false, None)
            .expect("renderless unicode scrub runs");
        assert_eq!(out, unicode_want);
        assert!(!out.contains("secret123"));
        assert_eq!(
            all_redactor
                .scrub_folded(&out, mode, false, None)
                .expect("fixed point runs"),
            out
        );
    }

    #[test]
    #[cfg(feature = "fold")]
    fn folded_scans_preserve_long_hyphen_prefixed_legacy_auth_anchors() {
        for preset in ["log:default", "log:all"] {
            let redactor = compile(vec![builtin_spec("auth", preset)]);
            for (text, legacy_want) in [
                (
                    "Authorization: Bearer X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic secret123",
                    "Authorization: Bearer X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic ***",
                ),
                (
                    "Authorization: Bearer tok|X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic secret123",
                    "Authorization: Bearer ***|X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic ***",
                ),
            ] {
                let want = if preset == "log:all" {
                    "Authorization: Bearer ***"
                } else {
                    legacy_want
                };
                let out = redactor
                    .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                    .expect("folded scrub runs");
                assert_eq!(out, want, "{preset} on {text:?}");
                assert!(!out.contains("secret123"));
                assert_eq!(
                    redactor
                        .scrub_folded(&out, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                        .expect("fixed point runs"),
                    out
                );
            }

            let nl_text = "Authorization: Bearer abc\nX-Very-Long-Custom-Prefix-Authorization: Basic secret123";
            let nl_want =
                "Authorization: Bearer ***\nX-Very-Long-Custom-Prefix-Authorization: Basic ***";
            let renderless = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
            let out = redactor
                .scrub_folded(nl_text, renderless, false, None)
                .expect("renderless long hyphen scrub runs");
            assert_eq!(out, nl_want, "{preset} renderless");
            assert!(!out.contains("secret123"));
            assert_eq!(
                redactor
                    .scrub_folded(&out, renderless, false, None)
                    .expect("fixed point runs"),
                out
            );
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn staged_folded_splice_resets_cache_and_projects_later_stage_spans() {
        let mut stage0 = builtin_spec("auth", "log:auth_headers");
        stage0.stage = 0;
        let mut stage1 = builtin_spec("cookie", "log:cookie_headers");
        stage1.stage = 1;
        let redactor = compile(vec![stage0, stage1]);

        let text = "Authorization: Bearer abcdef1234567890 Co\u{200b}okie: sid=secret123";
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        let want = "Authorization: Bearer *** Co\u{200b}okie: ***";

        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("staged folded scrub runs");
        assert_eq!(out, want);
        assert!(!out.contains("abcdef1234567890"));
        assert!(!out.contains("secret123"));

        let spans = redactor
            .find_spans_folded(text, mode, false, None, true)
            .expect("staged folded spans run");
        assert_eq!(
            spans
                .iter()
                .map(|span| (
                    span.start,
                    span.end,
                    span.rule.as_str(),
                    span.label.as_str()
                ))
                .collect::<Vec<_>>(),
            vec![(22, 38, "auth", "auth"), (48, 61, "cookie", "cookie")]
        );
        assert_eq!(
            redactor
                .matched_labels_folded(text, mode, false, None)
                .expect("folded labels run"),
            vec!["auth", "cookie"]
        );
    }
}
