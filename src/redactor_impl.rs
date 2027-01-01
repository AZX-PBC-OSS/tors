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

#[cfg(test)]
use std::borrow::Cow;

#[cfg(test)]
use crate::fold_impl;
#[cfg(test)]
use crate::pii_impl;
#[cfg(all(test, feature = "fold"))]
use crate::scrub_impl::ANCHOR_FAMILY_AUTH_STRICT;
#[cfg(test)]
use crate::scrub_impl::ANCHOR_FAMILY_COOKIE;
#[cfg(all(test, feature = "fold"))]
use crate::scrub_impl::PreparedFoldedAnchors;
#[cfg(test)]
use crate::scrub_impl::{AllowMatch, AnchorFrame, LogRule, RuleSet};
#[cfg(test)]
use aho_corasick::AhoCorasickKind;

pub use crate::key_matcher_impl::{
    CompiledKeyMatcher, KeyCaseFold, KeyMatcherLimitPolicy, KeyMatcherOptions, KeyMode,
    LimitedKeyMatcher, MAX_KEY_MATCHER_BYTES, MAX_KEY_MATCHER_KEYS,
};
pub use crate::limit_impl::{LIMIT_POLICY_NAMES, LimitPolicy, MAX_BINDING_INTEGER};
pub use crate::redactor_error::{MAX_SPEC_BYTES, RedactorError, RedactorErrorKind};

mod compile;
mod engine;
mod folded;
mod folded_map;
mod pipeline;
mod report;
mod resolve;
mod round_state;
mod rules;
mod schema;
mod segments;
mod state;
mod validators;

pub use engine::CompiledRedactor;
pub use schema::{
    Anchor, Boundary, BuiltinRule, Charset, CompiledRedactorOptions, KeyMatch, MAX_ALLOWLIST,
    MAX_REPEAT, MAX_ROUNDS, MAX_RULES, MAX_SEGMENTS, MAX_SEP_BYTES, QuoteMode,
    REDACTOR_DEFAULT_SALT, REPLACE_MODE_NAMES, RULE_KIND_NAMES, RedactTarget, Replace, Report,
    RuleSpec, RuleSpecKind, SEGMENT_KIND_NAMES, Seg, SpanInfo,
};
pub use validators::Validator;

#[cfg(test)]
use compile::compile_seg;
#[cfg(test)]
use folded_map::AnchorCursor;
#[cfg(all(test, feature = "fold"))]
use folded_map::{FoldedCache, FoldedMapper, map_sorted_folded_spans};
#[cfg(test)]
use resolve::{Verdict, literal_candidates_with_pending_hook};
#[cfg(test)]
use round_state::{
    FoldArgs, GrowthCeiling, RawShadow, RoundCaps, RoundFold, RoundLedger,
    map_claims_through_windows, normalize_owner_claims_in_place,
};
#[cfg(test)]
use rules::{AllowList, Candidate, Lane, RuleKind};
#[cfg(test)]
use segments::{CompiledCharset, CompiledSeg, RunMemo, floor_char_boundary, match_segments};
#[cfg(test)]
use state::{
    ORDER_RADIX_BITS, ORDER_SORT_MAX_KEYS, OrigToCurCursor, OriginMap, Piece, Resolved, WindowEdit,
    order_by_key,
};

#[cfg(test)]
mod folded_tests;

#[cfg(test)]
mod tests;
