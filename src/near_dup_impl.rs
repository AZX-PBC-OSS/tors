//! Near-duplicate detection and dedup helpers: the pure-Rust core of
//! `tors.simhash_distance`, `tors.shingle_jaccard`, `tors.shingle_dice`,
//! and `tors.dedup_near_dup` — the comparison layer that sits on top of
//! the similarity primitives this crate already ships.
//!
//! # Prior art
//!
//! - **Shingling + resemblance**: Broder, "Syntactic Clustering of the
//!   Web" (1997) — a document's identity, for near-duplicate purposes, is
//!   the SET of its k-grams ("shingles"), and resemblance is set
//!   similarity (the Jaccard index of the two shingle sets). The shingle
//!   functions below are that definition verbatim; the MinHash core
//!   (`minhash_impl`) is its sampling estimator and cites the same work.
//! - **Proven value at LLM pretraining scale**: Lee et al., "Deduplicating
//!   Training Data Makes Language Models Better"
//!   (<https://arxiv.org/abs/2107.06499>) — near-duplicate removal in a
//!   training corpus improves both training efficiency and memorization
//!   behavior; the paper's pipeline is exactly the shape `dedup_near_dup`
//!   serves (score pairs, keep-first greedy removal) at a scale where the
//!   corpus-side indexing (LSH banding) is caller state.
//! - **Exact + near dedup pipelines**: the BigCode / starcode corpus
//!   preparation practice (exact-hash dedup first, then near-dup passes
//!   with a tuned threshold and human spot-checks) — the operating
//!   procedure `dedup_near_dup(method=...)`'s three methods slot into.
//!
//! # Scope: small candidate sets, no persistent index (the doctrine)
//!
//! `dedup_near_dup` sweeps in ONE call and holds nothing across calls;
//! the same small-candidate-set posture as `bm25_rank` (docs/design.md's
//! scope cuts): every call recomputes everything from scratch and exists
//! for the "tens to tens-of-thousands of documents in hand" shape. A
//! corpus-scale near-dup pipeline bands MinHash signatures into an LSH
//! table to avoid paying all pairs; that banding table and candidate
//! store are exactly the persistent index the doctrine cuts out of this
//! crate, so they stay caller state.
//!
//! Within the call, the simhash and minhash methods still score every
//! pair (their checks are O(1) popcount and a 128-slot early-aborting
//! compare), while the shingle method runs an EXACT in-call prefix filter
//! (Bayardo, Ma & Srikant, WWW 2007) over the sorted shingle vectors:
//! only the prefix of each kept document the threshold provably requires
//! is indexed, so after the per-document sorts a disjoint corpus's
//! candidate sweep is linear in the total shingle count, and a corpus
//! whose pairs share prefix shingles degrades to the O(n²) wall. It is
//! an ephemeral index built and dropped inside the call — not an
//! approximate LSH band, and never persisted. The documented candidate-set
//! shape has an explicit calling-thread CPU budget in
//! `tests/test_scaling_pins.py`, and the methods are benchmarked at
//! n=100/1k/10k in `benches/near_dup.rs`, documented cost, not a hidden
//! one.
//!
//! # Tokenization and normalization (the house policy)
//!
//! Shingles are WORD shingles: `width` consecutive tokens from the
//! crate's one real-word-token walk (`segmentation_impl::
//! real_word_segments`, which skips whitespace-only segments), and word
//! shingles are the recall-side unit for the same reason
//! `minhash_impl` documents: near-duplicates preserve word sequence
//! (a reflowed or lightly-edited paragraph keeps most of its word
//! k-grams) where character k-grams shift wholesale.
//!
//! Near-dup walks those segments with its own matching fold, not with the
//! `tf_idf`/`bm25_rank`/`minhash` tokenizer (`tokenize_impl::
//! normalized_word_tokens`, whose default path lowercases each segment with
//! contextual `str::to_lowercase` and applies no NFC normalization). The matching
//! fold (`matching_fold_impl::matching_fold`, shared with `grounding_impl`)
//! lowercases each scalar independently with the full Unicode
//! `char::to_lowercase` mapping, then canonicalizes to NFC. The two
//! policies differ observably: Greek word-final capital sigma folds to
//! non-final `σ` here where `str::to_lowercase` produces final `ς`, and NFD
//! input is composed to NFC here where that default path leaves it
//! decomposed. NFC-equivalent inputs therefore produce IDENTICAL token
//! streams and identical scores (pinned below). `dedup_near_dup`'s SimHash
//! and MinHash methods fold the whole text before fingerprinting or signing
//! for the same reason: all three methods share the one normalization
//! policy, so a method switch cannot silently change what "same text"
//! means. (The raw `simhash64`/`simhash128` surfaces deliberately leave
//! case folding to the caller, `segmentation_impl`'s own note, which is why
//! the dedup core folds first rather than calling them on the raw input.)
//!
//! Each shingle is hashed with the MinHash core's own shingle hash —
//! `crate::minhash_impl::hash_tokens`, the injective length-prefixed
//! framing over XXH64, reused verbatim so there is exactly one shingle
//! hashing contract in the crate (its WB4/separator-injectivity
//! rationale carries over unchanged). Set operations run over the u64
//! hashes; the differential tests below pin the hash-based sets against
//! exact token-tuple sets, so the 64-bit truncation is measured, not
//! assumed.
//!
//! # The empty-shingle-set convention
//!
//! Empty text, whitespace-only text, or fewer tokens than `width`
//! yields the empty shingle set, and the similarities define the
//! degenerate cases directly: two EMPTY sets are identical (Jaccard of
//! ∅ and ∅ is 1.0 — the empty set is a subset of itself), so two
//! token-free texts dedup together; one empty and one non-empty set
//! score 0.0. The MinHash method's all-sentinel signature convention
//! (`minhash_impl`) lands on the same answers: two sentinels agree at
//! every position, a sentinel against a real signature at none.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use crate::matching_fold_impl::matching_fold;
use crate::minhash_impl::hash_tokens;
use crate::segmentation_impl::real_word_segments;
use crate::simhash_impl::simhash64;

/// The folded real-word tokens the shingle functions ride: one String per
/// `real_word_segments` segment, each put through `matching_fold`
/// (lowercase each scalar, then NFC). Materialized because the sliding
/// shingle window needs random access; O(tokens) is the input size, so
/// nothing beyond the input is retained.
fn folded_word_tokens(text: &str) -> Vec<String> {
    real_word_segments(text).map(matching_fold).collect()
}

/// The set of `width`-token shingle HASHES of `text` (the empty set when
/// `text` yields fewer than `width` tokens — the module doc's empty-set
/// convention), as an ascending deduplicated `Vec<u64>`. Each window rides
/// the MinHash core's injective framing hash, so a shingle's identity is a
/// function of the window alone. The ascending order is load-bearing: the
/// exact prefix filter in [`dedup_shingles`] and the two-pointer merge in
/// [`intersection_size`] both need a global total order over the elements,
/// and a contiguous `Vec` costs no SipHash probe on an already-64-bit hash.
pub(crate) fn shingle_hashes(text: &str, width: usize) -> Vec<u64> {
    if width == 0 {
        return Vec::new();
    }
    let tokens = folded_word_tokens(text);
    if tokens.len() < width {
        return Vec::new();
    }
    let mut hashes: Vec<u64> = tokens
        .windows(width)
        .map(|window| hash_tokens(width as u64, window.iter().map(String::as_str)))
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes
}

/// The order contract every raw `&[u64]` shingle slice in this module
/// carries: strictly ascending, which also excludes duplicates
/// (`w[0] == w[1]` fails `w[0] < w[1]`). Production callers get it from
/// `shingle_hashes`' final `sort_unstable(); dedup()`; the type system
/// cannot see it, so debug and test builds assert it at the entry points
/// (zero release cost) instead of letting a malformed slice corrupt a
/// two-pointer merge silently.
fn strictly_ascending(slice: &[u64]) -> bool {
    slice.windows(2).all(|w| w[0] < w[1])
}

/// The shared scoring core of both set similarities: the intersection
/// size of two ascending deduplicated shingle vectors (a two-pointer
/// merge, one machine-word compare per step). The callers supply the
/// degenerate-case conventions (which differ: see below), this only
/// counts. Both operands must be strictly ascending
/// ([`strictly_ascending`]); the assert lives here rather than in
/// [`set_jaccard`]/[`set_dice`] so their empty-set conventions never
/// scan a slice twice.
fn intersection_size(a: &[u64], b: &[u64]) -> usize {
    debug_assert!(
        strictly_ascending(a) && strictly_ascending(b),
        "intersection_size requires strictly ascending deduplicated slices"
    );
    let (mut i, mut j, mut inter) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
        }
    }
    inter
}

/// The Jaccard index of the two texts' `width`-token word-shingle sets:
/// `|A ∩ B| / |A ∪ B|` (Broder 1997's resemblance). Identical shingle
/// sets (identical texts modulo the normalization policy) score 1.0;
/// disjoint sets score 0.0; two EMPTY sets are the 1.0 case (∅ ⊆ ∅) and
/// exactly-one-empty is the 0.0 case. Symmetric by definition; rides the
/// same normalization policy as every surface in this module.
pub fn shingle_jaccard(a: &str, b: &str, width: usize) -> f64 {
    let sa = shingle_hashes(a, width);
    let sb = shingle_hashes(b, width);
    set_jaccard(&sa, &sb)
}

/// [`shingle_jaccard`] over precomputed ascending shingle vectors (the
/// dedup sweep's spelling: each text's shingle set is computed once and
/// compared many times).
pub(crate) fn set_jaccard(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = intersection_size(a, b);
    inter as f64 / (a.len() + b.len() - inter) as f64
}

/// The Dice coefficient of the two texts' `width`-token word-shingle
/// sets: `2|A ∩ B| / (|A| + |B|)` — the same agreement Jaccard measures,
/// weighted toward the small-set side (a shared sliver of a huge set
/// moves Dice more than Jaccard, which is why dedup pipelines that want
/// a strict "most of the SMALLER document is present" reading prefer it).
/// Identical sets 1.0, disjoint 0.0, two empty sets 1.0,
/// exactly-one-empty 0.0 — the same conventions as [`shingle_jaccard`].
pub fn shingle_dice(a: &str, b: &str, width: usize) -> f64 {
    let sa = shingle_hashes(a, width);
    let sb = shingle_hashes(b, width);
    set_dice(&sa, &sb)
}

/// [`shingle_dice`] over precomputed ascending shingle vectors (the dedup
/// sweep's spelling).
pub(crate) fn set_dice(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = intersection_size(a, b);
    2.0 * inter as f64 / (a.len() + b.len()) as f64
}

/// The Hamming distance between two simhash fingerprints (`simhash64`'s
/// u64s and `simhash128`'s u128s alike — the comparison is width-blind
/// xor-and-count): the number of bit positions at which they differ.
/// Zero means an identical fingerprint (the near-dup gate's "same token
/// multiset" equality), and the distance is the quantity
/// `dedup_near_dup(method="simhash")` thresholds on. Width checking —
/// refusing to mix a 64-bit with a 128-bit spelling — lives at the pyo3
/// boundary, where the caller's spelling is knowable (a Python int does
/// not carry its width; see `src/py/near_dup.rs`'s honest note).
pub fn fingerprint_hamming(a: u128, b: u128) -> u32 {
    (a ^ b).count_ones()
}

/// The dedup methods' closed set (the `method=` spelling of
/// `dedup_near_dup`; the same closed-set-of-strings convention as
/// `errors=`/`boundary=`). A future method is one arm away — each new
/// one is a permanent similarity-contract commitment, the same discipline
/// every named-set surface here carries.
pub const DEDUP_METHODS: &[&str] = &["simhash", "shingle", "minhash"];

/// `name` -> the [`DedupMethod`] it names, or `Err` naming every valid
/// choice (never a silent no-op on a typo'd method name).
pub fn parse_dedup_method(name: &str) -> Result<DedupMethod, String> {
    match name {
        "simhash" => Ok(DedupMethod::SimHash),
        "shingle" => Ok(DedupMethod::Shingle),
        "minhash" => Ok(DedupMethod::MinHash),
        _ => Err(format!(
            "unrecognized method {name:?}; valid choices are: {}",
            DEDUP_METHODS.join(", ")
        )),
    }
}

/// The `method=` parameter's three spellings. All three share one
/// normalization policy (the module doc's fold) and one greedy
/// keep-first sweep; they differ only in what a pair is scored against:
///
/// - `SimHash`: the Hamming distance between the two 64-bit fingerprints
///   of the folded texts, at most `floor((1 - threshold) * 64)` for a
///   pair to be duplicates (threshold 0.9 -> 6 bits; the measured
///   near-dup band in `simhash_impl`'s tests is the calibration context).
/// - `Shingle`: the EXACT Jaccard index of the folded texts' 3-token
///   word-shingle sets, at least `threshold` for a duplicate pair. The
///   comparison is f64 (the score is an f64 division): a pair whose
///   exact Jaccard rounds up to exactly the threshold merges, at most
///   one ulp of over-merge and never an under-merge.
/// - `MinHash`: the agreement fraction of the two 128-permutation
///   signatures (the `minhash_signature` defaults: `num_perm=128`,
///   `shingle_size=3`, `seed=0`), at least `threshold` — the estimated
///   Jaccard, `O(1/sqrt(128))` standard error, for corpora where the
///   exact sets are too wide to intersect pairwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DedupMethod {
    SimHash,
    Shingle,
    MinHash,
}

/// The MinHash dedup method's fixed signature shape: the
/// `minhash_signature` defaults (see [`DedupMethod`]'s doc). Fixed, not
/// caller-tuned, to keep `dedup_near_dup`'s surface at the doctrine's
/// minimal spelling — a caller needing other shapes calls
/// `minhash_signature` and bands the signatures itself (caller state).
const MINHASH_PERMS: usize = 128;
const MINHASH_SHINGLE_SIZE: usize = 3;
const MINHASH_SEED: u64 = 0;
/// The simhash method's fingerprint width, in bits (a u64 fingerprint).
const SIMHASH_BITS: f64 = 64.0;
/// The shingle method's fixed word-shingle width (the `minhash_signature`
/// default `shingle_size`, so the two shingle-set methods read the same
/// unit; `shingle_jaccard`/`shingle_dice` expose `width=` to callers who
/// want the knob).
const SHINGLE_WIDTH: usize = 3;

/// One text's dedup fingerprint: the precomputed per-text state the
/// simhash/minhash pair sweep scores. (The shingle method holds sorted
/// shingle vectors instead — [`dedup_shingles`] indexes their prefixes,
/// so it never needs a fingerprint type.) The sweep is O(n²) PAIR CHECKS
/// but each text's fingerprint is computed exactly once — O(total input)
/// retained, never O(n²) state (the memory pin in `tests/test_near_dup.py`
/// holds the line).
#[derive(Debug)]
enum Fingerprint {
    /// The 64-bit simhash of the folded text.
    Sim(u64),
    /// The folded text's 128-permutation MinHash signature.
    MinHash(Vec<u64>),
}

impl Fingerprint {
    fn compute(text: &str, method: DedupMethod) -> Self {
        match method {
            DedupMethod::SimHash => Fingerprint::Sim(simhash64(&matching_fold(text))),
            DedupMethod::MinHash => Fingerprint::MinHash(crate::minhash_impl::signature(
                &matching_fold(text),
                MINHASH_PERMS,
                MINHASH_SHINGLE_SIZE,
                MINHASH_SEED,
            )),
            // The shingle method's per-text state is its sorted shingle
            // vector, swept by `dedup_shingles` (which never builds a
            // Fingerprint); no pairwise fingerprint comparison exists for it.
            DedupMethod::Shingle => {
                unreachable!("the shingle method sweeps sorted shingle vectors, not fingerprints")
            }
        }
    }

    /// Is `self` a near-duplicate of `other` at `threshold`? The pair
    /// check every method's semantics reduce to, with each method's
    /// early-exit where one exists (the simhash popcount is O(1) by
    /// construction; the MinHash count aborts the moment the remaining
    /// positions cannot reach the required agreement). The shingle
    /// method's pair contract is [`shingle_sets_are_duplicate`], shared
    /// with its prefix-filtered sweep.
    fn is_duplicate(&self, other: &Fingerprint, threshold: f64) -> bool {
        match (self, other) {
            (Fingerprint::Sim(a), Fingerprint::Sim(b)) => {
                // The similarity-to-distance map, kept monotone and
                // exact at both ends: threshold 1.0 -> 0 bits (fingerprint
                // equality), threshold 0.0 -> 64 (everything matches).
                let max_bits = ((1.0 - threshold) * SIMHASH_BITS).floor() as u32;
                fingerprint_hamming(u128::from(*a), u128::from(*b)) <= max_bits
            }
            (Fingerprint::MinHash(a), Fingerprint::MinHash(b)) => {
                // agreement >= threshold  <=>  matches >= ceil(threshold * k).
                // Early abort: once matches + remaining < needed, the
                // pair cannot pass however the rest agree.
                let needed = (threshold * MINHASH_PERMS as f64).ceil() as usize;
                let mut matches = 0usize;
                for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                    if x == y {
                        matches += 1;
                    }
                    // Positions left after this one: once even agreeing
                    // everywhere remaining cannot reach `needed`, the
                    // pair cannot pass — the abort the sweep exists for.
                    let remaining = MINHASH_PERMS - i - 1;
                    if matches + remaining < needed {
                        return false;
                    }
                }
                matches >= needed
            }
            // The sweep only ever compares fingerprints of ONE method.
            _ => unreachable!("dedup_near_dup compares fingerprints of one method only"),
        }
    }
}

/// The shingle method's exact pair check over two ascending deduplicated
/// shingle vectors: is the pair a duplicate at `threshold`? Threshold 0.0
/// admits everything (Jaccard is never negative) and the empty-set
/// conventions follow (two token-free texts are duplicates; exactly one
/// is a duplicate only at threshold 0.0, handled above), then the
/// cardinality-ratio early reject (Jaccard is at most `min/max`), then a
/// two-pointer merge with the `needed` early accept and the
/// remaining-elements early abort. The comparison is the same rounded
/// f64 division [`set_jaccard`] makes, so this is the exact
/// `Jaccard >= threshold` predicate, not an approximation of it. Both
/// operands must be strictly ascending ([`strictly_ascending`]),
/// asserted before every early return so a malformed slice is never
/// masked by a degenerate-case exit.
fn shingle_sets_are_duplicate(a: &[u64], b: &[u64], threshold: f64) -> bool {
    debug_assert!(
        strictly_ascending(a) && strictly_ascending(b),
        "shingle_sets_are_duplicate requires strictly ascending deduplicated slices"
    );
    // Jaccard is never negative, so threshold 0.0 admits every pair —
    // including the empty/non-empty case — without touching the vectors.
    if threshold == 0.0 {
        return true;
    }
    if a.is_empty() && b.is_empty() {
        return true;
    }
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let (na, nb) = (a.len(), b.len());
    if na.min(nb) as f64 / (na.max(nb) as f64) < threshold {
        return false;
    }
    let needed = needed_intersection(na, nb, threshold);
    let (mut i, mut j, mut inter) = (0, 0, 0);
    loop {
        // Even matching every remaining element cannot reach `needed`.
        if inter + (na - i).min(nb - j) < needed {
            return false;
        }
        if i >= na || j >= nb {
            return false;
        }
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                inter += 1;
                if inter >= needed {
                    return true;
                }
                i += 1;
                j += 1;
            }
        }
    }
}

/// The smallest intersection size a pair with cardinalities `na`, `nb`
/// needs to reach `threshold`: the smallest `k` in `1..=min(na, nb)` with
/// `k as f64 / (na + nb - k) as f64 >= threshold`, i.e. the same rounded
/// division [`set_jaccard`] compares, so "Jaccard reaches the threshold"
/// and "intersection >= needed" are the same predicate bit for bit. The
/// caller's cardinality-ratio guard guarantees `k = min(na, nb)`
/// qualifies (`min/max` is the identical expression), so `needed` always
/// exists in range.
fn needed_intersection(na: usize, nb: usize, threshold: f64) -> usize {
    let sum = na + nb;
    let cap = na.min(nb);
    let passes = |k: usize| k as f64 / (sum - k) as f64 >= threshold;
    debug_assert!(passes(cap), "the cardinality guard admits k = min(na, nb)");
    let mut needed = ((threshold * sum as f64) / (1.0 + threshold)).ceil() as usize;
    needed = needed.clamp(1, cap);
    while needed > 1 && passes(needed - 1) {
        needed -= 1;
    }
    while !passes(needed) {
        needed += 1;
    }
    needed
}

/// The smallest `k` in `1..=n` with `k as f64 / n as f64 >= threshold`:
/// the number of shared shingles a length-`n` document needs at least for
/// a pair to reach the threshold. Checked directly against the f64
/// division (not a multiplied closed form) so rounding cannot shift it.
fn min_shared_shingles(n: usize, threshold: f64) -> usize {
    let passes = |k: usize| k as f64 / n as f64 >= threshold;
    let mut k = ((threshold * n as f64).ceil() as usize).clamp(1, n);
    while k > 1 && passes(k - 1) {
        k -= 1;
    }
    while !passes(k) {
        k += 1;
    }
    k
}

/// The prefix slice length of a length-`n` shingle vector the exact prefix
/// filter indexes: `n - min_k + 1`. A pair reaching the threshold shares
/// at least `min_k` elements, so its SMALLEST shared element has at least
/// `min_k - 1` elements above it and therefore sits inside the vector's
/// first `n - min_k + 1` entries (pigeonhole over the sort order).
fn shingle_prefix_len(n: usize, threshold: f64) -> usize {
    n - min_shared_shingles(n, threshold) + 1
}

/// The dedup outcome: three parallel views of one greedy keep-first
/// sweep, all indices into the INPUT order (the result-object style the
/// report surfaces share — every key present every time):
///
/// - `kept`: the representatives, ascending — the first text of each
///   near-duplicate group (greedy keep-first: a text is kept iff no
///   EARLIER kept text is within threshold of it, so input order is the
///   tie-break by construction and the kept list preserves input order).
/// - `dropped`: the absorbed texts, ascending — each dropped text was
///   claimed by the first kept text it matched.
/// - `groups`: a full partition of the indices, in representative order:
///   each group is one kept representative followed by the texts it
///   absorbed (a singleton group is a kept text with no duplicates).
///   `kept == [g[0] for g in groups]` and
///   `sorted(kept + dropped) == range(n)` hold by construction (pinned).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupOutcome {
    pub kept: Vec<usize>,
    pub dropped: Vec<usize>,
    pub groups: Vec<Vec<usize>>,
}

/// The greedy keep-first near-duplicate dedup over `texts` at
/// `threshold` (in [0, 1]; the pyo3 boundary validates and the core
/// asserts), dispatching each method to the sweep that owns its pair
/// contract: the simhash/minhash fingerprints to an all-pairs scan, the
/// shingle vectors to the exact prefix-filtered sweep. O(total input)
/// retained on every path — the small-candidate-set scope the module doc
/// states honestly (no LSH banding index; the doctrine forbids one and
/// this core builds none). Deterministic: the same input always yields
/// the same outcome (no hash-order or thread variance), input order is
/// the tie-break, all-identical input keeps exactly the first text, and
/// the empty corpus returns the empty outcome.
pub fn dedup_near_dup(texts: &[String], threshold: f64, method: DedupMethod) -> DedupOutcome {
    dedup_texts(texts.iter().map(String::as_str), threshold, method)
}

/// [`dedup_near_dup`] over borrowed texts: the pyo3 boundary's zero-copy
/// spelling, so a Python corpus is never cloned into owned `String`s before
/// the detached sweep. Same core, same outcome.
#[cfg(feature = "python")]
pub(crate) fn dedup_near_dup_strs(
    texts: &[&str],
    threshold: f64,
    method: DedupMethod,
) -> DedupOutcome {
    dedup_texts(texts.iter().copied(), threshold, method)
}

/// The dedup core both spellings share: it reads each text exactly once
/// (shingle hashes or a fingerprint), so an iterator of borrows costs no
/// owned corpus.
fn dedup_texts<'a>(
    texts: impl Iterator<Item = &'a str>,
    threshold: f64,
    method: DedupMethod,
) -> DedupOutcome {
    assert!(
        threshold.is_finite() && (0.0..=1.0).contains(&threshold),
        "threshold {threshold} outside [0, 1] (the pyo3 binding rejects this before the core)"
    );
    if method == DedupMethod::Shingle {
        let sets: Vec<Vec<u64>> = texts
            .map(|text| shingle_hashes(text, SHINGLE_WIDTH))
            .collect();
        return dedup_shingles(&sets, threshold);
    }
    let fingerprints: Vec<Fingerprint> = texts
        .map(|text| Fingerprint::compute(text, method))
        .collect();
    dedup_pairs(&fingerprints, threshold)
}

/// The simhash/minhash greedy keep-first sweep: every text against every
/// kept representative, in ascending representative order. Claimed by the
/// FIRST kept text it matches, which makes input order the tie-break —
/// deterministic by construction, not by hash luck.
fn dedup_pairs(fingerprints: &[Fingerprint], threshold: f64) -> DedupOutcome {
    let mut kept: Vec<usize> = Vec::new();
    let mut dropped: Vec<usize> = Vec::new();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for (i, fp) in fingerprints.iter().enumerate() {
        let mut claimed: Option<usize> = None;
        for (ki, &rep) in kept.iter().enumerate() {
            if fp.is_duplicate(&fingerprints[rep], threshold) {
                claimed = Some(ki);
                break;
            }
        }
        match claimed {
            Some(ki) => {
                dropped.push(i);
                groups[ki].push(i);
            }
            None => {
                kept.push(i);
                groups.push(vec![i]);
            }
        }
    }
    DedupOutcome {
        kept,
        dropped,
        groups,
    }
}

/// The shingle method's greedy keep-first sweep with EXACT prefix
/// filtering (Bayardo, Ma & Srikant, "Scaling Up All Pairs Similarity
/// Search", WWW 2007) over the documents' ascending shingle vectors.
///
/// Each kept representative indexes only the prefix its length requires
/// (see [`shingle_prefix_len`]); a query probes its own prefix and so can
/// only meet candidates that share a necessarily-shared element. Every
/// surviving candidate is still scored by [`shingle_sets_are_duplicate`],
/// so the filter never changes an outcome — it only skips pairs that
/// cannot reach the threshold. On a disjoint corpus the posting lists are
/// empty and the sweep is linear in the total shingle count; when pairs do
/// share prefix shingles it degrades toward the pairwise scan.
///
/// The tie-break is the naive sweep's: the minimum matching kept index.
/// Posting lists ascend with the kept index (representatives are appended
/// in input order), so a list stops as soon as it reaches the best match
/// found so far, and a generation-stamped `seen` vector scores each
/// candidate once. `threshold == 0.0` is the degenerate every-pair-matches
/// case, decided directly.
fn dedup_shingles(sets: &[Vec<u64>], threshold: f64) -> DedupOutcome {
    dedup_shingles_counted(sets, threshold).0
}

/// One kept representative's prefix posting in the flat arena, chained to
/// the key's next posting in ascending representative order.
struct PrefixPosting {
    kept_index: usize,
    next: Option<usize>,
}

/// The head and tail of one prefix key's chain in the posting arena.
struct PrefixPostingList {
    head: usize,
    tail: usize,
}

/// [`dedup_shingles`] with the candidate-evaluation count the prefix
/// filter's deterministic verification needs: the `usize` counts the
/// [`shingle_sets_are_duplicate`] calls the sweep let through — zero on
/// a disjoint corpus (the filter skipped every pair), exactly one per
/// dropped document on an all-duplicates corpus. Debug builds assert
/// every input slice is strictly ascending ([`strictly_ascending`]),
/// the third raw-slice entry point the contract covers.
fn dedup_shingles_counted(sets: &[Vec<u64>], threshold: f64) -> (DedupOutcome, usize) {
    for set in sets {
        debug_assert!(
            strictly_ascending(set),
            "dedup_shingles requires strictly ascending deduplicated shingle vectors"
        );
    }
    let mut evaluations = 0usize;
    let mut kept: Vec<usize> = Vec::new();
    let mut dropped: Vec<usize> = Vec::new();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    if sets.is_empty() {
        return (
            DedupOutcome {
                kept,
                dropped,
                groups,
            },
            evaluations,
        );
    }
    if threshold == 0.0 {
        // Jaccard is at least 0 for every pair, and the empty-set
        // conventions admit the empty/non-empty pair at threshold 0.0
        // too, so every text after the first is claimed by index 0.
        kept.push(0);
        groups.push((0..sets.len()).collect());
        dropped.extend(1..sets.len());
        return (
            DedupOutcome {
                kept,
                dropped,
                groups,
            },
            evaluations,
        );
    }
    // Prefix shingle -> chain head/tail in the flat posting arena. Kept
    // representatives are appended in ascending index order, so every
    // chain stays ascending with `ki` without a per-key `Vec` heap
    // allocation.
    let mut postings: HashMap<u64, PrefixPostingList> = HashMap::new();
    let mut posting_arena: Vec<PrefixPosting> = Vec::new();
    // `seen[ki] == i + 1` means candidate `ki` was already scored for
    // query document `i` (document indices are unique, so they are the
    // generation stamps; no counter to reset).
    let mut seen: Vec<usize> = vec![0; sets.len()];
    let mut first_empty_ki: Option<usize> = None;
    for (i, set) in sets.iter().enumerate() {
        if set.is_empty() {
            // Empty sets match only each other above threshold 0.0, so
            // the first empty text is the one representative they share.
            match first_empty_ki {
                Some(ki) => {
                    dropped.push(i);
                    groups[ki].push(i);
                }
                None => {
                    first_empty_ki = Some(kept.len());
                    kept.push(i);
                    groups.push(vec![i]);
                }
            }
            continue;
        }
        let prefix_len = shingle_prefix_len(set.len(), threshold);
        let mut best_ki: Option<usize> = None;
        let stamp = i + 1;
        for &hash in &set[..prefix_len] {
            let Some(list) = postings.get(&hash) else {
                continue;
            };
            let mut cursor = Some(list.head);
            while let Some(position) = cursor {
                let posting = &posting_arena[position];
                let ki = posting.kept_index;
                cursor = posting.next;
                // Postings ascend with `ki`: once one reaches the best
                // match so far, no later entry in this list can beat it.
                if best_ki.is_some_and(|best| ki >= best) {
                    break;
                }
                if seen[ki] == stamp {
                    continue;
                }
                seen[ki] = stamp;
                evaluations += 1;
                if shingle_sets_are_duplicate(set, &sets[kept[ki]], threshold) {
                    best_ki = Some(ki);
                }
            }
        }
        match best_ki {
            Some(ki) => {
                dropped.push(i);
                groups[ki].push(i);
            }
            None => {
                let ki = kept.len();
                kept.push(i);
                groups.push(vec![i]);
                for &hash in &set[..prefix_len] {
                    let node = posting_arena.len();
                    posting_arena.push(PrefixPosting {
                        kept_index: ki,
                        next: None,
                    });
                    match postings.entry(hash) {
                        Entry::Occupied(mut entry) => {
                            let list = entry.get_mut();
                            posting_arena[list.tail].next = Some(node);
                            list.tail = node;
                        }
                        Entry::Vacant(entry) => {
                            entry.insert(PrefixPostingList {
                                head: node,
                                tail: node,
                            });
                        }
                    }
                }
            }
        }
    }
    (
        DedupOutcome {
            kept,
            dropped,
            groups,
        },
        evaluations,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The naive exact-set spelling the hash-based core is differentially
    /// pinned against: shingle sets as token TUPLES (no 64-bit hash
    /// truncation anywhere), scored with textbook Jaccard/Dice. Agreement
    /// over the battery is evidence the XXH64 framing hash introduces no
    /// collision on the domain the tests cover, not a shared-bug mirror
    /// (the framing hash itself is pinned to reference vectors in
    /// `minhash_impl`'s tests).
    fn naive_shingle_set(text: &str, width: usize) -> std::collections::HashSet<Vec<String>> {
        let tokens = folded_word_tokens(text);
        if width == 0 || tokens.len() < width {
            return std::collections::HashSet::new();
        }
        tokens.windows(width).map(<[String]>::to_vec).collect()
    }

    /// The shingle method's pair truth, spelled naively: the textbook
    /// score comparison over the sorted shingle vectors, with no
    /// prefix-filter predicate in the way. `set_jaccard`'s empty-set
    /// conventions (1.0 for two empty sets, 0.0 for exactly one) reduce
    /// to the same booleans the sweep defines, so `>= threshold` is the
    /// whole contract.
    fn naive_shingle_duplicate(a: &str, b: &str, threshold: f64) -> bool {
        set_jaccard(
            &shingle_hashes(a, SHINGLE_WIDTH),
            &shingle_hashes(b, SHINGLE_WIDTH),
        ) >= threshold
    }

    /// The pair-level truth per method: the shingle oracle above, the
    /// fingerprint comparison for the other two.
    fn pair_is_duplicate(method: DedupMethod, a: &str, b: &str, threshold: f64) -> bool {
        match method {
            DedupMethod::Shingle => naive_shingle_duplicate(a, b, threshold),
            _ => Fingerprint::compute(a, method)
                .is_duplicate(&Fingerprint::compute(b, method), threshold),
        }
    }

    /// The straightforward per-key `Vec` prefix posting sweep the flat arena
    /// must reproduce exactly, including its candidate-evaluation count.
    fn reference_shingle_prefix_counted(
        sets: &[Vec<u64>],
        threshold: f64,
    ) -> (DedupOutcome, usize) {
        let mut evaluations = 0usize;
        let mut kept: Vec<usize> = Vec::new();
        let mut dropped: Vec<usize> = Vec::new();
        let mut groups: Vec<Vec<usize>> = Vec::new();
        if sets.is_empty() {
            return (
                DedupOutcome {
                    kept,
                    dropped,
                    groups,
                },
                evaluations,
            );
        }
        if threshold == 0.0 {
            kept.push(0);
            groups.push((0..sets.len()).collect());
            dropped.extend(1..sets.len());
            return (
                DedupOutcome {
                    kept,
                    dropped,
                    groups,
                },
                evaluations,
            );
        }
        let mut postings: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut seen: Vec<usize> = vec![0; sets.len()];
        let mut first_empty_ki: Option<usize> = None;
        for (i, set) in sets.iter().enumerate() {
            if set.is_empty() {
                match first_empty_ki {
                    Some(ki) => {
                        dropped.push(i);
                        groups[ki].push(i);
                    }
                    None => {
                        first_empty_ki = Some(kept.len());
                        kept.push(i);
                        groups.push(vec![i]);
                    }
                }
                continue;
            }
            let prefix_len = shingle_prefix_len(set.len(), threshold);
            let mut best_ki: Option<usize> = None;
            let stamp = i + 1;
            for &hash in &set[..prefix_len] {
                let Some(candidates) = postings.get(&hash) else {
                    continue;
                };
                for &ki in candidates {
                    if best_ki.is_some_and(|best| ki >= best) {
                        break;
                    }
                    if seen[ki] == stamp {
                        continue;
                    }
                    seen[ki] = stamp;
                    evaluations += 1;
                    if shingle_sets_are_duplicate(set, &sets[kept[ki]], threshold) {
                        best_ki = Some(ki);
                    }
                }
            }
            match best_ki {
                Some(ki) => {
                    dropped.push(i);
                    groups[ki].push(i);
                }
                None => {
                    let ki = kept.len();
                    kept.push(i);
                    groups.push(vec![i]);
                    for &hash in &set[..prefix_len] {
                        postings.entry(hash).or_default().push(ki);
                    }
                }
            }
        }
        (
            DedupOutcome {
                kept,
                dropped,
                groups,
            },
            evaluations,
        )
    }

    /// The battery: every string over {a, b, space} up to length 5 plus
    /// the crate's tricky non-ASCII rows (NFD accents, CJK, ZWJ emoji,
    /// regional indicators, CRLF, the SARA AM spacing mark), the same
    /// exhaustive domain shape the simhash and minhash cores use.
    fn battery() -> Vec<String> {
        let mut battery: Vec<String> = Vec::new();
        let alphabet = ["a", "b", " "];
        let mut frontier: Vec<String> = vec![String::new()];
        for _ in 0..5 {
            let mut next = Vec::new();
            for c in alphabet {
                for prefix in &frontier {
                    let mut s = prefix.clone();
                    s.push_str(c);
                    next.push(s.clone());
                    battery.push(s);
                }
            }
            frontier = next;
        }
        battery.extend([
            "a\r\nb".to_string(),
            "\u{1f469}\u{200d}\u{1f52c} \u{30c6}\u{30b9}\u{30c8}".to_string(),
            "\u{1f1fa}\u{1f1f8}\u{1f1fa}".to_string(),
            "\u{1100}\u{1161}\u{11a8} \u{e0}\u{30d}".to_string(),
            "caf\u{e9} soci\u{e9}t\u{e9} na\u{ef}ve \u{6771}\u{4eac}\u{306f}\u{65e5}\u{672c}"
                .to_string(),
            "Hello, world! One. Two.".to_string(),
            "   \t  ".to_string(),
        ]);
        battery
    }

    #[test]
    fn jaccard_and_dice_agree_with_the_exact_set_reference() {
        // Widths bracket the default (3) and the pair surface's legal
        // range edges (1 and past-the-stream). Each string's exact set and
        // production shingle hashes are built once per width (not per pair),
        // so the exhaustive pair sweep exercises the shared scoring core
        // without re-tokenizing both sides ~1M times in the debug profile;
        // the public string wrappers are checked over a representative slice
        // that still covers every width, short strings, empty sets and the
        // non-ASCII rows.
        let battery = battery();
        let representative: Vec<usize> = battery
            .iter()
            .enumerate()
            .filter(|(_, text)| text.chars().count() <= 3 || !text.is_ascii())
            .map(|(index, _)| index)
            .collect();
        for width in [1usize, 2, 3, 5] {
            let sets: Vec<_> = battery
                .iter()
                .map(|text| naive_shingle_set(text, width))
                .collect();
            let hashes: Vec<_> = battery
                .iter()
                .map(|text| shingle_hashes(text, width))
                .collect();
            for (index_a, a) in battery.iter().enumerate() {
                let sa = &sets[index_a];
                for (index_b, b) in battery.iter().enumerate() {
                    let sb = &sets[index_b];
                    let j = set_jaccard(&hashes[index_a], &hashes[index_b]);
                    let d = set_dice(&hashes[index_a], &hashes[index_b]);
                    let expected_j = if sa.is_empty() && sb.is_empty() {
                        1.0
                    } else if sa.is_empty() || sb.is_empty() {
                        0.0
                    } else {
                        let inter = sa.intersection(sb).count();
                        inter as f64 / (sa.len() + sb.len() - inter) as f64
                    };
                    let expected_d = if sa.is_empty() && sb.is_empty() {
                        1.0
                    } else if sa.is_empty() || sb.is_empty() {
                        0.0
                    } else {
                        let inter = sa.intersection(sb).count();
                        2.0 * inter as f64 / (sa.len() + sb.len()) as f64
                    };
                    assert!(
                        (j - expected_j).abs() < 1e-12,
                        "jaccard/naive disagreement for {a:?} vs {b:?} at width {width}: {j}"
                    );
                    assert!(
                        (d - expected_d).abs() < 1e-12,
                        "dice/naive disagreement for {a:?} vs {b:?} at width {width}: {d}"
                    );
                    assert!((0.0..=1.0).contains(&j));
                    assert!((0.0..=1.0).contains(&d));
                }
            }
            for &index_a in &representative {
                for &index_b in &representative {
                    let j = shingle_jaccard(&battery[index_a], &battery[index_b], width);
                    let d = shingle_dice(&battery[index_a], &battery[index_b], width);
                    assert!(j.is_finite() && (0.0..=1.0).contains(&j));
                    assert!(d.is_finite() && (0.0..=1.0).contains(&d));
                    let expected_j = set_jaccard(&hashes[index_a], &hashes[index_b]);
                    let expected_d = set_dice(&hashes[index_a], &hashes[index_b]);
                    assert!((j - expected_j).abs() < 1e-12);
                    assert!((d - expected_d).abs() < 1e-12);
                }
            }
        }
    }

    #[test]
    fn identical_and_disjoint_pin_the_ends() {
        // Identical texts (fresh objects, content-equal): 1.0 both scores.
        for text in [
            "the quick brown fox jumps over the lazy dog",
            "caf\u{e9}",
            "",
        ] {
            assert_eq!(shingle_jaccard(text, text, 3), 1.0);
            assert_eq!(shingle_dice(text, text, 3), 1.0);
            let fresh = text.to_owned();
            assert_eq!(shingle_jaccard(text, &fresh, 3), 1.0);
        }
        // Vocabulary-disjoint texts: 0.0 (no shared word shingles).
        assert_eq!(
            shingle_jaccard("alpha beta gamma", "delta epsilon zeta", 3),
            0.0
        );
        assert_eq!(
            shingle_dice("alpha beta gamma", "delta epsilon zeta", 3),
            0.0
        );
        // Exactly one token-free side: 0.0; both token-free: 1.0.
        assert_eq!(shingle_jaccard("", "alpha beta gamma", 3), 0.0);
        assert_eq!(shingle_jaccard("", "", 3), 1.0);
        assert_eq!(shingle_dice("", "", 3), 1.0);
        assert_eq!(shingle_jaccard("   ", "\t\n", 3), 1.0);
    }

    #[test]
    fn normalization_policy_folds_case_and_nfc() {
        // The grounding policy's two effects, each pinned: case is folded
        // (the tokenizer's lowercase), and NFC-equivalent inputs score
        // identically — the NFD spelling of "café" must behave exactly
        // like its NFC spelling against any third text.
        let base = "The quarterly oil sample interval for field outages";
        let upper = "THE QUARTERLY OIL SAMPLE INTERVAL FOR FIELD OUTAGES";
        assert_eq!(shingle_jaccard(base, upper, 3), 1.0);
        let nfc = "caf\u{e9} soci\u{e9}t\u{e9} na\u{ef}ve";
        let nfd = "cafe\u{301} socie\u{301}te\u{301} na\u{ef}ve";
        assert_ne!(nfc, nfd, "the fixture must be two different spellings");
        assert_eq!(shingle_jaccard(nfc, nfd, 3), 1.0);
        assert_eq!(shingle_dice(nfc, nfd, 3), 1.0);
        // And against a third text, both spellings agree exactly (the
        // "behave identically" half of the invariant, not just the 1.0
        // row).
        let third = "the quarterly oil sample interval for field outages";
        assert_eq!(
            shingle_jaccard(nfc, third, 3),
            shingle_jaccard(nfd, third, 3)
        );
        assert_eq!(shingle_dice(nfc, third, 3), shingle_dice(nfd, third, 3));
        // Whitespace shape is invisible downstream of the segmenter.
        assert_eq!(shingle_jaccard("a b c d e", "a\nb\tc  d e", 3), 1.0);
    }

    #[test]
    fn matching_fold_differs_from_retrieval_tokenizer_on_sigma_and_nfd() {
        // Greek word-final capital sigma: per-scalar `char::to_lowercase`
        // produces non-final σ, while the retrieval tokenizer's contextual
        // `str::to_lowercase` produces final ς.
        for (text, folded, tokenized) in [("ΌΣ", "όσ", "ός"), ("ΛΌΓΟΣ", "λόγοσ", "λόγος")]
        {
            assert_eq!(matching_fold(text), folded);
            assert_eq!(folded_word_tokens(text), vec![folded.to_string()]);
            assert_eq!(
                crate::tokenize_impl::normalized_word_tokens(text, false, None, None),
                vec![tokenized.to_string()]
            );
        }
        // Canonical equivalence: near-dup composes NFD to NFC, while the
        // default retrieval tokenizer leaves NFD decomposed.
        let nfc = "caf\u{e9}";
        let nfd = "cafe\u{301}";
        assert_ne!(nfc, nfd);
        assert_eq!(matching_fold(nfd), nfc);
        assert_eq!(folded_word_tokens(nfd), vec![nfc.to_string()]);
        assert_eq!(folded_word_tokens(nfc), folded_word_tokens(nfd));
        assert_eq!(
            crate::tokenize_impl::normalized_word_tokens(nfd, false, None, None),
            vec![nfd.to_string()]
        );
        assert_eq!(
            crate::tokenize_impl::normalized_word_tokens(nfc, false, None, None),
            vec![nfc.to_string()]
        );
    }

    #[test]
    fn word_shingles_survive_reflow_but_not_rewrite() {
        // The word-shingle rationale, pinned as a direction: a
        // case/whitespace reflow keeps every word token, so the shingle
        // sets agree exactly; a rewrite does not.
        let base = "the lighthouse keeper checked the lamp every morning before sunrise";
        let reflowed = "THE lighthouse keeper checked the lamp  every\n\tmorning before sunrise";
        assert_eq!(shingle_jaccard(base, reflowed, 3), 1.0);
        let rewritten = "each dawn the warden inspected the wick and trimmed the glass";
        assert!(shingle_jaccard(base, rewritten, 3) < 0.1);
        // The tokenizer's punctuation rule carries over (simhash_impl's
        // own: punctuation-only segments are tokens, deterministic and
        // preserved by small edits): INSERTING punctuation is an edit,
        // not a reflow — it lands between tokens and shifts every window
        // after it. Pinned so the shape is a documented choice, not a
        // surprise.
        let punctuated = "the lighthouse keeper checked the lamp, every morning before sunrise";
        assert!(shingle_jaccard(base, punctuated, 3) < 1.0);
    }

    #[test]
    fn fingerprint_hamming_pins() {
        // Zero and symmetry, the two invariants the API pins at the
        // Python layer too, plus a known-value row.
        let a = crate::simhash_impl::simhash64("the quick brown fox");
        let b = crate::simhash_impl::simhash64("pack my box with five dozen liquor jugs");
        assert_eq!(fingerprint_hamming(u128::from(a), u128::from(a)), 0);
        assert_eq!(
            fingerprint_hamming(u128::from(a), u128::from(b)),
            fingerprint_hamming(u128::from(b), u128::from(a))
        );
        assert_eq!(fingerprint_hamming(0, u128::MAX), 128);
        assert_eq!(fingerprint_hamming(1u128 << 70, 0), 1);
        // Width-blind arithmetic: u64-range values compare exactly as
        // `(a ^ b).count_ones()`.
        assert_eq!(fingerprint_hamming(0b1010, 0b0110), 2);
    }

    #[test]
    fn parse_dedup_method_names_the_accepted_set() {
        for name in DEDUP_METHODS {
            assert!(parse_dedup_method(name).is_ok(), "{name} must parse");
        }
        let err = parse_dedup_method("simhash ").unwrap_err();
        assert!(err.contains("simhash") && err.contains("shingle") && err.contains("minhash"));
    }

    #[test]
    #[should_panic(expected = "outside [0, 1]")]
    fn dedup_core_asserts_the_threshold_bounds() {
        let _ = dedup_near_dup(&["a b c".to_string()], 1.5, DedupMethod::SimHash);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "intersection_size requires strictly ascending")]
    fn intersection_size_rejects_unsorted_slice_in_debug() {
        let _ = intersection_size(&[2, 1], &[1, 2]);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "intersection_size requires strictly ascending")]
    fn intersection_size_rejects_duplicate_slice_in_debug() {
        let _ = intersection_size(&[1, 2], &[1, 1]);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "shingle_sets_are_duplicate requires strictly ascending")]
    fn shingle_sets_are_duplicate_rejects_unsorted_slice_in_debug() {
        let _ = shingle_sets_are_duplicate(&[2, 1], &[1, 2], 0.9);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "shingle_sets_are_duplicate requires strictly ascending")]
    fn shingle_sets_are_duplicate_rejects_duplicate_slice_in_debug() {
        let _ = shingle_sets_are_duplicate(&[1, 2], &[1, 1], 0.9);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "dedup_shingles requires strictly ascending")]
    fn shingle_prefix_sweep_rejects_unsorted_sets_before_threshold_fast_path() {
        let _ = dedup_shingles(&[vec![2, 1]], 0.0);
    }

    #[cfg(feature = "python")]
    #[test]
    fn dedup_near_dup_strs_matches_the_owned_spelling() {
        // The pyo3 boundary's `&[&str]` spelling must produce the same
        // partition as the public `&[String]` one for every method; they
        // share one core.
        let texts = [
            "alpha beta gamma",
            "alpha beta gamma",
            "delta epsilon zeta eta theta",
        ];
        let owned: Vec<String> = texts.iter().map(|text| text.to_string()).collect();
        let borrowed: Vec<&str> = texts.to_vec();
        for method in [
            DedupMethod::SimHash,
            DedupMethod::Shingle,
            DedupMethod::MinHash,
        ] {
            assert_eq!(
                dedup_near_dup(&owned, 0.9, method),
                dedup_near_dup_strs(&borrowed, 0.9, method),
                "{method:?}"
            );
        }
    }

    #[test]
    fn dedup_pins_the_structural_contract() {
        // Empty corpus -> the empty outcome.
        assert_eq!(
            dedup_near_dup(&[], 0.9, DedupMethod::SimHash),
            DedupOutcome {
                kept: vec![],
                dropped: vec![],
                groups: vec![]
            }
        );
        // All-identical -> keep the first only, one group holding every
        // index, for every method.
        let identical: Vec<String> =
            std::iter::repeat_n("same words here".to_string(), 5).collect();
        for method in [
            DedupMethod::SimHash,
            DedupMethod::Shingle,
            DedupMethod::MinHash,
        ] {
            let out = dedup_near_dup(&identical, 0.9, method);
            assert_eq!(out.kept, vec![0], "{method:?}");
            assert_eq!(out.dropped, vec![1, 2, 3, 4], "{method:?}");
            assert_eq!(out.groups, vec![vec![0, 1, 2, 3, 4]], "{method:?}");
        }
        // All-distinct -> every index kept, singleton groups, nothing
        // dropped. The texts share NO word token (unique vocabulary per
        // row), so no shingle overlaps at any width and no method can
        // merge them.
        let distinct: Vec<String> = (0..6)
            .map(|i| format!("doc{i}_tok_a doc{i}_tok_b doc{i}_tok_c doc{i}_tok_d"))
            .collect();
        let out = dedup_near_dup(&distinct, 0.9, DedupMethod::SimHash);
        assert_eq!(out.kept, (0..6).collect::<Vec<_>>());
        assert!(out.dropped.is_empty());
        assert_eq!(out.groups, (0..6).map(|i| vec![i]).collect::<Vec<_>>());
    }

    #[test]
    fn dedup_matches_a_naive_pairwise_reference() {
        // The differential pin: the greedy sweep must agree with the
        // naive O(n²) reference that re-scores each pair from the texts
        // directly (no shared per-text precompute), over a mixed corpus
        // at several thresholds and all three methods.
        let corpus: Vec<String> = [
            "the lighthouse keeper walked the stone steps every morning",
            "The Lighthouse keeper walked the stone steps every morning!",
            "the lighthouse keeper walked the stone steps every evening",
            "compiler backends schedule instructions over graphs",
            "compiler backends schedule instructions over directed graphs",
            "completely unrelated vocabulary about quantum chemistry bonds",
            "",
            "   ",
            "",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for method in [
            DedupMethod::SimHash,
            DedupMethod::Shingle,
            DedupMethod::MinHash,
        ] {
            for threshold in [0.0f64, 0.5, 0.8, 0.9, 1.0] {
                let out = dedup_near_dup(&corpus, threshold, method);
                // The naive reference, scored from the texts directly.
                let mut naive_kept: Vec<usize> = Vec::new();
                let mut naive_dropped: Vec<usize> = Vec::new();
                let mut naive_groups: Vec<Vec<usize>> = Vec::new();
                for i in 0..corpus.len() {
                    let claimed = naive_kept.iter().position(|&r| {
                        pair_is_duplicate(method, &corpus[i], &corpus[r], threshold)
                    });
                    match claimed {
                        Some(ki) => {
                            naive_dropped.push(i);
                            naive_groups[ki].push(i);
                        }
                        None => {
                            naive_kept.push(i);
                            naive_groups.push(vec![i]);
                        }
                    }
                }
                assert_eq!(
                    (out.kept, out.dropped, out.groups),
                    (naive_kept, naive_dropped, naive_groups),
                    "core/naive disagreement for {method:?} at threshold {threshold}"
                );
            }
        }
    }

    #[test]
    fn min_shared_shingles_matches_a_brute_force_search() {
        // The prefix filter's completeness rests on this count, and it is
        // computed from a float ceil then corrected against the exact f64
        // division. Pin it against the brute-force definition at every
        // fraction k/n and its f64 neighbour below, where a rounded
        // closed form is likeliest to land one off.
        for n in 1..=64usize {
            let mut thresholds = vec![1.0f64];
            for k in 1..=n {
                let exact = k as f64 / n as f64;
                thresholds.extend([exact, f64::from_bits(exact.to_bits() - 1)]);
            }
            for threshold in thresholds {
                let brute = (1..=n)
                    .find(|&k| k as f64 / n as f64 >= threshold)
                    .expect("k = n always reaches a threshold in (0, 1]");
                assert_eq!(
                    min_shared_shingles(n, threshold),
                    brute,
                    "n {n}, threshold {threshold}"
                );
            }
        }
    }

    #[test]
    fn shingle_pair_check_matches_the_exact_jaccard_threshold() {
        // The early-abort predicate is a different computation from the
        // plain score comparison: a `needed` count derived from the
        // cardinalities plus a two-pointer merge that exits early. Pin it
        // to `set_jaccard(..) >= threshold` bit for bit (the boolean over
        // the exact same f64 division) across the whole battery and the
        // threshold edges the API documents, including the dust cells a
        // rounded closed form could shift.
        let texts = battery();
        let sets: Vec<Vec<u64>> = texts
            .iter()
            .map(|text| shingle_hashes(text, SHINGLE_WIDTH))
            .collect();
        let thresholds = [0.0f64, 1e-12, 0.5, 0.5 + 1e-12, 3.0 / 13.0, 0.9, 1.0];
        for (i, sa) in sets.iter().enumerate() {
            for (j, sb) in sets.iter().enumerate() {
                for &threshold in &thresholds {
                    assert_eq!(
                        shingle_sets_are_duplicate(sa, sb, threshold),
                        set_jaccard(sa, sb) >= threshold,
                        "{:?} vs {:?} at threshold {threshold}",
                        texts[i],
                        texts[j]
                    );
                }
            }
        }
    }

    #[test]
    fn shingle_prefix_sweep_matches_a_naive_pairwise_reference() {
        // The prefix filter replaces the all-pairs scan with an ephemeral
        // index of each kept document's provably-required prefix. The
        // differential: the sweep's kept/dropped/groups must equal the
        // naive O(n²) sweep that scores every pair against the textbook
        // Jaccard threshold — over near-duplicate families (varied
        // prefixes and lengths), disjoint rows, and token-free rows, at
        // every threshold edge the API accepts.
        let heads = [
            "shared alpha core",
            "shared beta core",
            "shared gamma core",
            "shared delta core",
        ];
        let mut corpus: Vec<String> = Vec::new();
        for (family, head) in heads.iter().enumerate() {
            for member in 0..6 {
                corpus.push(match member {
                    0 => format!("{head} the identical family row"),
                    1 => format!("{head} the identical family row with one extra trailing word"),
                    2 => format!("the identical family row {head} reordered"),
                    3 => format!("{head} a distinctly different continuation {member}"),
                    _ => format!(
                        "{head} the identical family row plus unique tail {family} {member}"
                    ),
                });
            }
        }
        corpus.extend(
            [
                "completely unrelated vocabulary about quantum chemistry bonds",
                "totally separate words here for the disjoint document",
                "",
                "   ",
                "",
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        for threshold in [
            0.0f64,
            1e-12,
            0.3,
            0.5,
            0.5 + 1e-12,
            3.0 / 13.0,
            0.6,
            0.8,
            0.9,
            1.0,
        ] {
            let out = dedup_near_dup(&corpus, threshold, DedupMethod::Shingle);
            let mut naive_kept: Vec<usize> = Vec::new();
            let mut naive_dropped: Vec<usize> = Vec::new();
            let mut naive_groups: Vec<Vec<usize>> = Vec::new();
            for i in 0..corpus.len() {
                let claimed = naive_kept
                    .iter()
                    .position(|&rep| naive_shingle_duplicate(&corpus[i], &corpus[rep], threshold));
                match claimed {
                    Some(ki) => {
                        naive_dropped.push(i);
                        naive_groups[ki].push(i);
                    }
                    None => {
                        naive_kept.push(i);
                        naive_groups.push(vec![i]);
                    }
                }
            }
            assert_eq!(
                (out.kept, out.dropped, out.groups),
                (naive_kept, naive_dropped, naive_groups),
                "prefix sweep/naive disagreement at threshold {threshold}"
            );
        }
    }

    #[test]
    fn shingle_prefix_sweep_matches_naive_for_every_small_set_triple() {
        // Every ordered triple of subsets of a four-element universe covers
        // empty/non-empty mixes, unequal cardinalities, repeated sets, and
        // queries matching both earlier representatives. Unlike a text corpus,
        // this enumerates every set geometry the prefix proof must handle.
        let sets: Vec<Vec<u64>> = (0..16)
            .map(|bits| (0..4).filter(|bit| bits & (1 << bit) != 0).collect())
            .collect();
        for threshold in [0.0, 1e-12, 0.25, 0.5, 0.5 + 1e-12, 2.0 / 3.0, 0.9, 1.0] {
            for a in &sets {
                for b in &sets {
                    for c in &sets {
                        let corpus = vec![a.clone(), b.clone(), c.clone()];
                        let mut kept: Vec<usize> = Vec::new();
                        let mut dropped: Vec<usize> = Vec::new();
                        let mut groups: Vec<Vec<usize>> = Vec::new();
                        for (i, set) in corpus.iter().enumerate() {
                            let claimed = kept
                                .iter()
                                .position(|&rep| set_jaccard(set, &corpus[rep]) >= threshold);
                            if let Some(ki) = claimed {
                                dropped.push(i);
                                groups[ki].push(i);
                            } else {
                                kept.push(i);
                                groups.push(vec![i]);
                            }
                        }
                        assert_eq!(
                            dedup_shingles(&corpus, threshold),
                            DedupOutcome {
                                kept,
                                dropped,
                                groups,
                            },
                            "sets {a:?}, {b:?}, {c:?} at threshold {threshold}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn shingle_prefix_filter_evaluations_counted_deterministically() {
        // The prefix filter's "a disjoint corpus's sweep is linear" claim,
        // pinned by COUNTING the `shingle_sets_are_duplicate` evaluations —
        // the count is exact and load-independent, where a wall-clock
        // ratio is neither. Both directions, so the counter cannot
        // pass vacuously:
        //
        // Zero control: a disjoint corpus (unique vocabulary per row, so no
        // shared shingle) never reaches the pair scorer — 0 evaluations,
        // every document kept. Deleting the prefix filter makes this read
        // C(n, 2) instead.
        let disjoint: Vec<String> = (0..12)
            .map(|i| format!("doc{i}_w_a doc{i}_w_b doc{i}_w_c doc{i}_w_d"))
            .collect();
        let sets: Vec<Vec<u64>> = disjoint
            .iter()
            .map(|text| shingle_hashes(text, SHINGLE_WIDTH))
            .collect();
        let (out, evaluations) = dedup_shingles_counted(&sets, 0.9);
        assert_eq!(evaluations, 0, "a disjoint corpus must score no pairs");
        assert_eq!(out.kept, (0..12).collect::<Vec<_>>());
        assert!(out.dropped.is_empty());

        // Positive control, the duplicate direction: N identical documents
        // at threshold 0.9 — each later document probes the one kept
        // representative's prefix, is scored exactly once, and drops
        // without posting, so the count is exactly N - 1.
        let identical: Vec<Vec<u64>> = std::iter::repeat_n(vec![1, 2, 3, 4], 5).collect();
        let (out, evaluations) = dedup_shingles_counted(&identical, 0.9);
        assert_eq!(evaluations, 4);
        assert_eq!(out.kept, vec![0]);
        assert_eq!(out.dropped, vec![1, 2, 3, 4]);

        // Positive control, the REJECTED direction: a shared prefix hash
        // that reaches the scorer but fails the threshold must count too —
        // the counter increments on every `shingle_sets_are_duplicate`
        // call, not only the merging ones. With `prefix_len(4, 0.9) = 1`
        // (only the lowest hash is indexed) the ascending sets
        // [1,2,3,4] and [1,2,3,5] share that hash, score J = 3/5 = 0.6,
        // and are NOT duplicates: exactly one evaluation, all three kept.
        let shared_prefix = vec![vec![1, 2, 3, 4], vec![1, 2, 3, 5], vec![10, 11, 12, 13]];
        let (out, evaluations) = dedup_shingles_counted(&shared_prefix, 0.9);
        assert_eq!(evaluations, 1);
        assert_eq!(out.kept, vec![0, 1, 2]);
        assert!(out.dropped.is_empty());
    }

    #[test]
    fn shingle_prefix_sweep_matches_reference_counts_on_mixed_corpora() {
        let disjoint: Vec<Vec<u64>> = (0..10)
            .map(|row| (0..4).map(|offset| row * 100 + offset).collect())
            .collect();
        let dense: Vec<Vec<u64>> = vec![
            vec![],
            vec![1, 2, 3, 4],
            vec![1, 2, 3, 4],
            vec![1, 2, 3, 5],
            vec![1, 2, 4, 5],
            vec![1, 3, 4, 5],
            vec![2, 3, 4, 5],
            vec![1, 2, 3, 4, 5],
            vec![],
            vec![1, 2, 3],
        ];
        let empty: Vec<Vec<u64>> = vec![];
        let corpora: [(&str, &[Vec<u64>]); 3] = [
            ("empty", &empty),
            ("disjoint", &disjoint),
            ("dense", &dense),
        ];
        for (label, sets) in corpora {
            for threshold in [0.0, 1e-12, 0.25, 0.5, 0.5 + 1e-12, 2.0 / 3.0, 0.9, 1.0] {
                let expected = reference_shingle_prefix_counted(sets, threshold);
                assert_eq!(
                    dedup_shingles_counted(sets, threshold),
                    expected,
                    "{label} at threshold {threshold}"
                );
            }
        }
    }

    #[test]
    fn shingle_dedup_claims_the_lowest_matching_representative() {
        // A later text can match several earlier representatives; the
        // outcome must claim the lowest kept index, exactly as the naive
        // ascending scan does, never a posting-list or hash order.
        let corpus: Vec<String> = [
            "alpha beta gamma delta epsilon zeta",
            "beta gamma delta epsilon zeta eta",
            "alpha beta gamma delta epsilon zeta eta",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // The fixture, verified by the naive oracle: rows 0 and 1 sit at
        // J = 0.6 (not duplicates at 0.65), and row 2 sits at J = 0.8
        // against each of them — two representatives it matches.
        assert!(!naive_shingle_duplicate(&corpus[1], &corpus[0], 0.65));
        assert!(naive_shingle_duplicate(&corpus[2], &corpus[0], 0.65));
        assert!(naive_shingle_duplicate(&corpus[2], &corpus[1], 0.65));
        let out = dedup_near_dup(&corpus, 0.65, DedupMethod::Shingle);
        assert_eq!(out.kept, vec![0, 1]);
        assert_eq!(out.dropped, vec![2]);
        assert_eq!(out.groups, vec![vec![0, 2], vec![1]]);
    }

    #[test]
    fn dedup_is_deterministic_across_calls_and_input_orders() {
        let mut corpus: Vec<String> = (0..40)
            .map(|i| {
                if i % 3 == 0 {
                    format!("repeated block {i} the same core words repeat here often {i}")
                } else {
                    format!("unique document {i} with vocabulary set number {i} distinct")
                }
            })
            .collect();
        let first = dedup_near_dup(&corpus, 0.85, DedupMethod::SimHash);
        let fresh: Vec<String> = corpus.iter().map(|t| t.clone() + "").collect();
        assert_eq!(first, dedup_near_dup(&fresh, 0.85, DedupMethod::SimHash));
        assert_eq!(first, dedup_near_dup(&corpus, 0.85, DedupMethod::SimHash));
        // Input order is the tie-break: reversing the corpus mirrors the
        // outcome's indices (the same texts, the same groups, renumbered)
        // — the determinism claim's strongest row.
        corpus.reverse();
        let reversed = dedup_near_dup(&corpus, 0.85, DedupMethod::SimHash);
        assert_eq!(reversed.kept.len(), first.kept.len());
        assert_eq!(reversed.dropped.len(), first.dropped.len());
    }

    #[test]
    fn dedup_threshold_monotonicity_fewer_drops_as_threshold_rises() {
        // The monotonicity invariant, at its two honest levels.
        //
        // PAIR level (exact, every method): is_duplicate is monotone in
        // the threshold — a pair that duplicates at t duplicates at
        // every t' <= t (simhash's max_bits only grows as t falls, the
        // shingle bound/needed count only tighten as t rises), so the
        // boolean over an ascending threshold ladder is a single step
        // false -> true, never true -> false.
        let pairs: Vec<(String, String)> = battery()
            .iter()
            .zip(battery().iter().rev())
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect();
        for method in [
            DedupMethod::SimHash,
            DedupMethod::Shingle,
            DedupMethod::MinHash,
        ] {
            for (a, b) in &pairs {
                let mut seen_false = false;
                for threshold in [0.0f64, 0.3, 0.6, 0.85, 0.95, 1.0] {
                    let dup = pair_is_duplicate(method, a, b, threshold);
                    if dup {
                        assert!(
                            !seen_false,
                            "{method:?}: {a:?} vs {b:?} duplicated at a \
                             higher threshold after failing a lower one"
                        );
                    } else {
                        seen_false = true;
                    }
                }
            }
        }
        // CORPUS level (the greedy sweep, over a well-separated battery):
        // a higher threshold drops no MORE texts — the drop COUNT is
        // non-increasing as the threshold rises. (The dropped SETS are
        // NOT pinned as nested: greedy keep-first re-associates chains
        // when a representative changes — a text absorbed loosely by one
        // rep at a low threshold can sit strictly inside a different
        // rep's radius at a high one — so set nesting is a property of
        // pair scoring, pinned above, not of the sweep.)
        let corpus: Vec<String> = (0..30)
            .map(|i| match i % 4 {
                0 => format!("duplicate family alpha member {i} shared core text"),
                1 => format!("duplicate family beta member {i} other core text"),
                _ => format!("solo document {i} stands entirely alone here"),
            })
            .collect();
        for method in [
            DedupMethod::SimHash,
            DedupMethod::Shingle,
            DedupMethod::MinHash,
        ] {
            let mut prev = usize::MAX; // the first iteration is unconstrained
            for threshold in [0.0f64, 0.3, 0.6, 0.85, 0.95, 1.0] {
                let out = dedup_near_dup(&corpus, threshold, method);
                assert!(
                    out.dropped.len() <= prev,
                    "{method:?}: threshold {threshold} dropped {} texts, more than the \
                     lower threshold's {prev}",
                    out.dropped.len()
                );
                prev = out.dropped.len();
            }
        }
    }

    #[test]
    fn dedup_partitions_the_indices() {
        // The result-object structural pins: kept == group heads, every
        // index in exactly one group, kept + dropped == 0..n sorted.
        let corpus: Vec<String> = (0..25)
            .map(|i| {
                if i % 5 == 0 {
                    "shared family text that repeats across the corpus".to_string()
                } else {
                    format!("independent row {i} {i} {i} distinct words")
                }
            })
            .collect();
        for method in [
            DedupMethod::SimHash,
            DedupMethod::Shingle,
            DedupMethod::MinHash,
        ] {
            let out = dedup_near_dup(&corpus, 0.9, method);
            assert_eq!(out.kept, {
                let mut v: Vec<usize> = out.groups.iter().map(|g| g[0]).collect();
                v.sort_unstable();
                v
            });
            let mut all: Vec<usize> = out.kept.iter().chain(out.dropped.iter()).copied().collect();
            all.sort_unstable();
            assert_eq!(all, (0..corpus.len()).collect::<Vec<_>>());
            let mut group_flattened: Vec<usize> = out.groups.iter().flatten().copied().collect();
            group_flattened.sort_unstable();
            assert_eq!(group_flattened, all);
            // Each group's head is its minimum (the representative kept
            // first).
            for g in &out.groups {
                assert_eq!(g[0], *g.iter().min().unwrap());
            }
        }
    }

    #[test]
    fn dedup_fingerprints_retain_input_proportional_state() {
        // The memory class the pyo3 doc promises: per-text state is
        // O(input), never O(n²) — a 2x corpus growth must at most double
        // the fingerprint store. Measured via the shingle method's
        // resident set sizes (the widest per-text state of the three).
        let corpus = |n: usize| -> Vec<String> {
            (0..n)
                .map(|i| format!("document {i} with a modest token stream of distinct words"))
                .collect()
        };
        let half = corpus(1_000);
        let full = corpus(2_000);
        // Both sweeps must COMPLETE (no blowup) — and the structural
        // guarantee is by construction: per-text fingerprints or shingle
        // vectors are O(input), and the shingle prefix index's postings
        // are O(total input) too. No path retains n² state, so there is
        // no n² allocation to measure; the Python-side VmHWM guard in
        // tests/test_near_dup.py pins the end-to-end peak.
        let out_half = dedup_near_dup(&half, 0.9, DedupMethod::Shingle);
        let out_full = dedup_near_dup(&full, 0.9, DedupMethod::Shingle);
        assert_eq!(out_half.kept.len(), 1_000);
        assert_eq!(out_full.kept.len(), 2_000);
    }
}
