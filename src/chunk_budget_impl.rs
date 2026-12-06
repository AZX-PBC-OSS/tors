//! Token-budget chunking: the pure-Rust cores of `tors.chunk_to_budget`
//! and `tors.chunk_to_offsets`, the chunking family's measured-budget
//! member. Where [`crate::chunk_impl::chunk_text`] budgets in codepoints
//! (a token proxy), this family budgets in the caller's own tokens: a
//! `max_tokens` measured by a caller-provided counter (`chunk_to_budget`)
//! or by pre-computed token offsets (`chunk_to_offsets`), the two shapes
//! an LLM context-window packer needs. The counter callable is the
//! measured exception to the stateless doctrine (the
//! `CompiledLemmaDict`-style caller-supplied-function lane: the packing
//! itself is native, the token measurement is whatever the caller's
//! tokenizer says), and the precomputed-offsets spelling is the fully
//! GIL-free twin for hot paths.
//!
//! Prior art, and what is borrowed from each: semchunk
//! (<https://github.com/isaacus-dev/semchunk>) packs whole semantic units
//! (sentences, falling back to words) greedily under a token budget
//! measured by a tokenizer callable, the same segment-then-pack shape
//! implemented here, with tors's own UAX #29 segmenters in place of
//! semchunk's regex split. LangChain's text splitters and LlamaIndex's
//! `SentenceSplitter` popularized the token-budget-with-overlap shape
//! this family ships (`overlap` repeating trailing context into the next
//! chunk). The study at <https://arxiv.org/abs/2410.13070> ("Is Semantic
//! Chunking Worth the Computational Cost?", Qu/Tu/Bao 2024) found the
//! expensive semantic-chunking variants not consistently worth their
//! cost over simpler splitters: the reason this surface ships the
//! cheap mechanical contract (boundary-safe packing under an exact
//! token budget) and, like every chunker here, makes no
//! retrieval-quality promise (docs/design.md's own limitation).
//!
//! # The packing rule
//!
//! Segments are UAX #29 sentences ([`crate::segmentation_impl::sentence_bounds`]);
//! a sentence whose own measured count exceeds `max_tokens` is re-cut
//! at UAX #29 word boundaries (each word segment packed the same way),
//! and a single word segment still wider than the whole budget goes out
//! whole as an oversized chunk: a covering chunker cannot drop or
//! split below its own finest boundary, the same
//! correctness-over-the-budget stance [`crate::chunk_impl::chunk_text`]
//! takes for an oversized grapheme cluster. Segments tile
//! `[0, codepoint_len)` exactly, so chunk starts always exist and every
//! codepoint lands in (or under) some chunk.
//!
//! Greedy packing measures the CANDIDATE CHUNK (`text[start..end]` as
//! it would be emitted), not a sum of per-segment counts: token counts
//! are not additive across boundaries (a BPE-style tokenizer merges
//! across spaces; any counter may be non-monotone), and the one
//! invariant that must hold for every counter is per-chunk: each
//! emitted chunk measures `<= max_tokens` by the same measurement the
//! packing used. To keep both callback invocations and measured bytes
//! linear even under high overlap (`overlap = max_tokens - 1`) or long
//! unterminated sentences (`overlap = 0`), extension jumps from the
//! previous overlap measurement (or a cached/density estimate) and
//! brackets the exact cut via exponential search plus binary search,
//! keeping total packing work `O(segments)`.
//!
//! Sentence counts are measured once up front and cached (reused for
//! the chunk's forced-first measurement and the overlap walk-back's
//! last-segment step). A non-whitespace sentence measuring 0 tokens is
//! rejected (`BudgetError::Invalid`), as is a non-empty text where every
//! sentence measures 0 tokens (such as whitespace-only text under a
//! word-count counter). Whitespace-only sentences (such as blank lines
//! separating Markdown paragraphs, which UAX #29 emits as standalone
//! sentences) may legitimately measure 0 tokens under word counters and
//! ride along inside adjacent chunks without failing.
//!
//! # Overlap
//!
//! After a chunk closes, the next chunk starts at the trailing segment
//! boundary whose cumulative span to the closed chunk's end measures at
//! least `overlap_tokens` tokens (the walk goes back from the last
//! segment; the first boundary that reaches the requested overlap wins,
//! so the repeated context is the shortest the counter certifies). The
//! overlap is declined for a transition (the next chunk starts at the
//! closed chunk's end, zero overlap) when it cannot buy new context,
//! never stall or emit a contained chunk: the walk only accepts
//! positions strictly inside the chunk (never before its own start),
//! and a chosen position whose own re-cut re-embeds the predecessor's
//! tail (ends at or before its end, possible with non-monotone or
//! tightly-budgeted counters) is discarded and re-cut from the
//! zero-overlap position. Forward progress is unconditional: every
//! accepted chunk starts strictly after its predecessor's start and
//! ends strictly after its predecessor's end, so the chunk count is
//! bounded by the codepoint count (pinned by tests both here and in
//! Python, Hypothesis included).
//!
//! # The two spellings
//!
//! [`chunk_to_budget`] takes the measurement as a closure over a
//! `&str` span. Its native half (`prepare`) is split from its
//! measuring half (`pack`) so a binding can run the O(text) grid and
//! segmentation under one GIL release and then measure back-to-back
//! (see `src/py/chunk_budget.rs`); the public spelling pairs them with
//! [`segmentation_impl::word_bounds`] for the oversized-sentence re-cut.
//! [`chunk_to_offsets`] takes pre-computed token spans
//! `(start, end)` codepoint pairs (sorted, non-overlapping; gaps
//! allowed: untokenized text such as whitespace between tokens simply
//! measures 0) and measures a span's token count as the number of
//! spans fully contained in it: additive, exact, allocation-free, and
//! callable with no Python at all, which is what makes the
//! `chunk_to_offsets` binding a single end-to-end `py.detach`.

use crate::segmentation_impl;

/// Why a packing call failed: the caller's counter raised (Python; the
/// binding re-raises the captured exception) or a measured count
/// violated the contract (a `ValueError` message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetError {
    /// The caller's token counter raised. The binding holds the
    /// original `PyErr` alongside and re-raises it; this arm only
    /// tells the two failure classes apart.
    Raised,
    /// A contract violation with its `ValueError` message.
    Invalid(String),
    /// A contract violation with its `TypeError` message (the
    /// counter's return is not an int).
    WrongType(String),
}

impl BudgetError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        BudgetError::Invalid(message.into())
    }
}

/// The codepoint→byte grid's offset width: `pack`'s grid (below) stores
/// byte offsets as `u32`, so text beyond `u32::MAX` bytes would silently
/// truncate them. The Python bindings and the shared packing core refuse such
/// text through this predicate, factored out so the unit test below can pin
/// the boundary with a synthetic value, no 4 GiB allocation.
pub(crate) fn grid_overflow(text_bytes: u64) -> bool {
    text_bytes > u32::MAX as u64
}

/// Fail before segmentation or grid construction on every caller, including
/// the public Python-free Rust surface. The bindings keep their earlier guard
/// so they can reject before doing other argument work; this shared check is
/// what protects direct Rust callers.
fn validate_grid_size(text_bytes: u64) -> Result<(), BudgetError> {
    if grid_overflow(text_bytes) {
        return Err(BudgetError::invalid(format!(
            "text is {text_bytes} bytes, beyond the {}-byte offset grid \
             token-budget chunking resolves spans through; \
             split the text and pack the pieces",
            u32::MAX
        )));
    }
    Ok(())
}

/// Codepoint→byte slice resolver shared by both packing cores. Pure-ASCII
/// text skips the grid entirely (bytes equal codepoints); non-ASCII text
/// stores one `u32` byte offset per codepoint plus the trailing length.
struct TextSlices<'a> {
    text: &'a str,
    grid: Option<Vec<u32>>,
}

impl<'a> TextSlices<'a> {
    fn new(text: &'a str) -> Self {
        let grid = if text.is_ascii() {
            None
        } else {
            Some(
                text.char_indices()
                    .map(|(byte, _)| byte as u32)
                    .chain([text.len() as u32])
                    .collect(),
            )
        };
        Self { text, grid }
    }

    fn slice(&self, s: usize, e: usize) -> &'a str {
        match &self.grid {
            None => &self.text[s..e],
            Some(grid) => &self.text[grid[s] as usize..grid[e] as usize],
        }
    }

    /// The text's codepoint length, O(1): the grid already carries one byte
    /// offset per codepoint, and pure-ASCII text measures its own byte
    /// length, so packing reads the answer instead of paying a second
    /// O(text) scan.
    fn codepoint_len(&self) -> usize {
        match &self.grid {
            None => self.text.len(),
            Some(grid) => grid.len() - 1,
        }
    }
}

/// The O(text) native half of [`chunk_to_budget`], materialized once so a
/// binding can run it under one GIL release: the codepoint→byte grid and
/// the UAX #29 sentence segmentation, neither of which touches the
/// caller's counter. Direct Rust callers go through [`chunk_to_budget`],
/// which pairs it with [`pack`] in one call.
pub(crate) struct PreparedPacking<'a> {
    slices: TextSlices<'a>,
    sentences: Vec<(usize, usize)>,
}

/// One packing segment for [`chunk_to_budget`]: a UAX #29 sentence that fits
/// the budget individually (`cached` holds its phase-A count), or one of the
/// word-boundary segments an oversized sentence was re-cut into (`cached: None`).
/// Offsets are stored as `u32` (already enforced by [`validate_grid_size`]) and
/// oversized-sentence density records live in a separate [`OversizedSentenceRun`]
/// side table (one entry per oversized sentence, not per word) so `BudgetSeg`
/// stays 24 bytes.
struct BudgetSeg {
    start: u32,
    end: u32,
    cached: Option<u64>,
}

impl BudgetSeg {
    #[inline]
    fn start(&self) -> usize {
        self.start as usize
    }

    #[inline]
    fn end(&self) -> usize {
        self.end as usize
    }
}

/// Word-density metadata for one oversized UAX #29 sentence whose word
/// segments occupy `first_seg..=last_seg` in `segs`, allowing chunk extension
/// to jump directly near the budget boundary in O(1) probes without inflating
/// every [`BudgetSeg`].
struct OversizedSentenceRun {
    first_seg: usize,
    last_seg: usize,
    word_count: usize,
    token_count: u64,
}

/// Cached measurement from the just-completed overlap walk so the next chunk
/// starts extension directly at `prev_last` with zero redundant prefix calls.
struct OverlapHint {
    next_si: usize,
    prev_last: usize,
    measured_count: u64,
}

/// One packing segment for [`chunk_to_offsets`] with precomputed monotonic
/// token-span indices (`left_tok` = first token with `span.0 >= start`,
/// `right_tok` = count of tokens with `span.1 <= end`), so any segment range
/// `segs[a..=b]` measures its contained tokens in O(1).
struct OffsetSeg {
    start: usize,
    end: usize,
    left_tok: usize,
    right_tok: usize,
}

/// Run [`chunk_to_budget`]'s native half: the codepoint→byte grid and the
/// UAX #29 sentence segmentation. Pure native work, so a binding can call
/// it under a single GIL release before measuring anything.
pub(crate) fn prepare(text: &str) -> Result<PreparedPacking<'_>, BudgetError> {
    validate_grid_size(text.len() as u64)?;
    Ok(PreparedPacking {
        slices: TextSlices::new(text),
        sentences: segmentation_impl::sentence_bounds(text),
    })
}

/// Callback-spelling packing core: `count` measures one candidate
/// `&str` span of `text`. Non-whitespace sentence counts of 0 (and
/// non-empty text where every sentence measures 0) are rejected;
/// whitespace-only blank-line sentences and sub-sentence whitespace runs
/// may measure 0. See the module docs for the packing rule and the GIL
/// contract the Python binding layers on top.
pub fn chunk_to_budget(
    text: &str,
    max_tokens: u64,
    overlap_tokens: u64,
    count: impl FnMut(&str) -> Result<u64, BudgetError>,
) -> Result<Vec<(usize, usize)>, BudgetError> {
    let prepared = prepare(text)?;
    pack(
        &prepared,
        max_tokens,
        overlap_tokens,
        count,
        segmentation_impl::word_bounds,
    )
}

/// [`chunk_to_budget`]'s measuring half: packs the prepared native input
/// through `count`, re-cutting each oversized sentence with `word_bounds`.
/// The hook exists so a binding can choose the GIL treatment of each
/// re-cut (see `src/py/chunk_budget.rs`); the public spelling passes
/// [`segmentation_impl::word_bounds`] straight through.
pub(crate) fn pack(
    prepared: &PreparedPacking<'_>,
    max_tokens: u64,
    overlap_tokens: u64,
    mut count: impl FnMut(&str) -> Result<u64, BudgetError>,
    mut word_bounds: impl FnMut(&str) -> Vec<(usize, usize)>,
) -> Result<Vec<(usize, usize)>, BudgetError> {
    let slices = &prepared.slices;
    let text = slices.text;
    if text.is_empty() {
        return Ok(Vec::new());
    }

    // Phase A: sentence segments with cached counts; an oversized
    // sentence is re-cut at word boundaries in place (its word
    // segments replace it in the packing list). One measurement per
    // sentence, paid exactly once.
    let mut segs: Vec<BudgetSeg> = Vec::new();
    let mut oversized_runs: Vec<OversizedSentenceRun> = Vec::new();
    let mut any_positive = false;
    let mut first_zero_sentence: Option<(usize, usize)> = None;
    for &(s, e) in &prepared.sentences {
        let sent = slices.slice(s, e);
        let sent_count = count(sent)?;
        if sent_count == 0 {
            if !sent.chars().all(char::is_whitespace) {
                return Err(BudgetError::invalid(format!(
                    "token_counter returned 0 for a non-empty sentence (codepoints {s}..{e}): \
                     every non-whitespace sentence must measure at least one token"
                )));
            }
            first_zero_sentence.get_or_insert((s, e));
        } else {
            any_positive = true;
        }
        if sent_count > max_tokens {
            let words = word_bounds(sent);
            let word_count = words.len();
            if word_count > 0 {
                let first_seg = segs.len();
                let last_seg = first_seg + word_count - 1;
                oversized_runs.push(OversizedSentenceRun {
                    first_seg,
                    last_seg,
                    word_count,
                    token_count: sent_count,
                });
                segs.reserve(word_count);
                for (ws, we) in words {
                    segs.push(BudgetSeg {
                        start: (s + ws) as u32,
                        end: (s + we) as u32,
                        cached: None,
                    });
                }
            }
        } else {
            segs.push(BudgetSeg {
                start: s as u32,
                end: e as u32,
                cached: Some(sent_count),
            });
        }
    }
    if !any_positive {
        let (s, e) = first_zero_sentence.unwrap_or((0, slices.codepoint_len()));
        return Err(BudgetError::invalid(format!(
            "token_counter returned 0 for a non-empty sentence (codepoints {s}..{e}): \
             at least one sentence must measure at least one token"
        )));
    }

    let total = slices.codepoint_len();
    let mut chunks: Vec<(usize, usize)> = Vec::new();
    let mut si = 0usize;
    let mut fallback_si = 0usize;
    let mut prev_end = 0usize;
    let mut overlap_hint: Option<OverlapHint> = None;

    while si < segs.len() {
        let start = segs[si].start();
        let mut lo = si;
        let lo_count = if let Some(hint) = overlap_hint.take()
            && hint.next_si == si
            && hint.prev_last >= si
            && hint.measured_count <= max_tokens
        {
            lo = hint.prev_last;
            hint.measured_count
        } else {
            match segs[si].cached {
                Some(c) => c,
                None => count(slices.slice(start, segs[si].end()))?,
            }
        };

        if lo_count <= max_tokens && lo + 1 < segs.len() {
            let mut hi: Option<usize> = None;
            // Initial estimate: accumulate cached sentence counts or jump
            // inside an oversized sentence via its measured word density so
            // both sentence-level and word-fallback packing stay O(1) probes
            // and O(text) bytes per chunk.
            let est = if segs[lo].cached.is_some() {
                let mut sum = lo_count;
                let mut idx = lo;
                while idx + 1 < segs.len() {
                    match segs[idx + 1].cached {
                        Some(c) if sum.saturating_add(c) <= max_tokens => {
                            sum += c;
                            idx += 1;
                        }
                        _ => break,
                    }
                }
                idx
            } else {
                let run_idx = oversized_runs.partition_point(|r| r.last_seg < lo);
                if let Some(run) = oversized_runs.get(run_idx)
                    && lo >= run.first_seg
                    && lo < run.last_seg
                    && run.token_count > 0
                {
                    let rem = max_tokens.saturating_sub(lo_count);
                    if rem > 0 {
                        let jump = ((rem as u128 * run.word_count as u128)
                            / run.token_count as u128) as usize;
                        lo.saturating_add(jump).min(run.last_seg)
                    } else {
                        lo
                    }
                } else {
                    lo
                }
            };

            if est > lo {
                let c = count(slices.slice(start, segs[est].end()))?;
                if c > max_tokens {
                    hi = Some(est);
                } else {
                    lo = est;
                }
            }

            // Exponential search forward from `lo` until the budget is exceeded
            // or the final segment is reached.
            if hi.is_none() {
                let mut step = 1usize;
                while lo + 1 < segs.len() {
                    let cand = lo.saturating_add(step).min(segs.len() - 1);
                    if count(slices.slice(start, segs[cand].end()))? > max_tokens {
                        hi = Some(cand);
                        break;
                    }
                    lo = cand;
                    if lo + 1 == segs.len() {
                        break;
                    }
                    step = step.saturating_mul(2);
                }
            }

            // Binary search inside `(lo, hi)` to pin the exact last segment
            // whose candidate chunk fits `<= max_tokens`.
            if let Some(mut hi) = hi {
                while lo + 1 < hi {
                    let mid = lo + (hi - lo) / 2;
                    if count(slices.slice(start, segs[mid].end()))? <= max_tokens {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
            }
        }

        let last = lo;
        let end = segs[last].end();
        if !chunks.is_empty() && end <= prev_end {
            // The overlap walk chose a start whose re-cut fails to advance
            // past the predecessor: decline overlap for this transition and
            // re-cut from the zero-overlap position.
            si = fallback_si;
            overlap_hint = None;
            continue;
        }
        chunks.push((start, end));
        prev_end = end;
        if end >= total {
            break;
        }

        // Choose the next chunk's start: the largest `j` in `si + 1..=last`
        // whose trailing span `segs[j].start()..end` measures `>= overlap_tokens`
        // (and `<= max_tokens`). Gallop forward from `si + 1` for high overlap
        // (distance equals stride, telescoping to O(segments) across the call)
        // and backward from `last` for low/medium overlap.
        let mut next = last + 1;
        if overlap_tokens > 0 && last > si {
            let mut measure_suffix = |j: usize| -> Result<u64, BudgetError> {
                if j == last
                    && let Some(c) = segs[j].cached
                {
                    return Ok(c);
                }
                count(slices.slice(segs[j].start(), end))
            };
            if overlap_tokens.saturating_mul(2) > max_tokens {
                if let Some(c) = segs[last].cached
                    && c >= overlap_tokens
                {
                    if c <= max_tokens {
                        next = last;
                        overlap_hint = Some(OverlapHint {
                            next_si: last,
                            prev_last: last,
                            measured_count: c,
                        });
                    }
                } else {
                    let mut lo_j = si + 1;
                    let mut lo_c = measure_suffix(lo_j)?;
                    if lo_c >= overlap_tokens {
                        let mut hi_j: Option<usize> = None;
                        let mut step = 1usize;
                        while lo_j < last {
                            let cand = lo_j.saturating_add(step).min(last);
                            let c = measure_suffix(cand)?;
                            if c < overlap_tokens {
                                hi_j = Some(cand);
                                break;
                            }
                            lo_j = cand;
                            lo_c = c;
                            if lo_j == last {
                                break;
                            }
                            step = step.saturating_mul(2);
                        }
                        if let Some(mut hi_j) = hi_j {
                            while lo_j + 1 < hi_j {
                                let mid = lo_j + (hi_j - lo_j) / 2;
                                let c = measure_suffix(mid)?;
                                if c >= overlap_tokens {
                                    lo_j = mid;
                                    lo_c = c;
                                } else {
                                    hi_j = mid;
                                }
                            }
                        }
                        if lo_c <= max_tokens {
                            next = lo_j;
                            overlap_hint = Some(OverlapHint {
                                next_si: lo_j,
                                prev_last: last,
                                measured_count: lo_c,
                            });
                        }
                    }
                }
            } else {
                let last_c = measure_suffix(last)?;
                if last_c >= overlap_tokens {
                    if last_c <= max_tokens {
                        next = last;
                        overlap_hint = Some(OverlapHint {
                            next_si: last,
                            prev_last: last,
                            measured_count: last_c,
                        });
                    }
                } else if si + 1 < last {
                    let mut hi_j = last;
                    let mut lo_pair: Option<(usize, u64)> = None;
                    let mut step = 1usize;
                    loop {
                        let cand = hi_j.saturating_sub(step).max(si + 1);
                        let c = measure_suffix(cand)?;
                        if c >= overlap_tokens {
                            lo_pair = Some((cand, c));
                            break;
                        }
                        hi_j = cand;
                        if cand == si + 1 {
                            break;
                        }
                        step = step.saturating_mul(2);
                    }
                    if let Some((mut lo_j, mut lo_c)) = lo_pair {
                        while lo_j + 1 < hi_j {
                            let mid = lo_j + (hi_j - lo_j) / 2;
                            let c = measure_suffix(mid)?;
                            if c >= overlap_tokens {
                                lo_j = mid;
                                lo_c = c;
                            } else {
                                hi_j = mid;
                            }
                        }
                        if lo_c <= max_tokens {
                            next = lo_j;
                            overlap_hint = Some(OverlapHint {
                                next_si: lo_j,
                                prev_last: last,
                                measured_count: lo_c,
                            });
                        }
                    }
                }
            }
        }
        fallback_si = last + 1;
        si = next;
    }
    Ok(chunks)
}

/// Precomputed-offsets packing core: `token_spans` are the tokens'
/// `(start, end)` codepoint spans in `text`, sorted and non-overlapping
/// (gaps allowed); a span's token count is the number of token spans
/// fully contained in it. Precomputes monotonic segment token indices in
/// one linear sweep and packs with two monotonic pointers, keeping the
/// entire pass strictly O(text + tokens) even under maximal overlap.
/// Infallible for sorted input; the binding validates sortedness before
/// detaching.
pub fn chunk_to_offsets(
    text: &str,
    token_spans: &[(usize, usize)],
    max_tokens: u64,
    overlap_tokens: u64,
) -> Result<Vec<(usize, usize)>, BudgetError> {
    validate_grid_size(text.len() as u64)?;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let slices = TextSlices::new(text);

    // Phase A: linear sweep assigning each sentence (or word-fallback segment)
    // its exact `(left_tok, right_tok)` indices into `token_spans`.
    let mut segs: Vec<OffsetSeg> = Vec::new();
    let mut l_idx = 0usize;
    let mut r_at_s = 0usize;
    for (s, e) in segmentation_impl::sentence_bounds(text) {
        while l_idx < token_spans.len() && token_spans[l_idx].0 < s {
            l_idx += 1;
        }
        let mut r_at_e = r_at_s;
        while r_at_e < token_spans.len() && token_spans[r_at_e].1 <= e {
            r_at_e += 1;
        }
        let count = r_at_e.saturating_sub(l_idx) as u64;
        if count > max_tokens {
            let mut wl = l_idx;
            let mut wr = r_at_s;
            for (ws, we) in segmentation_impl::word_bounds(slices.slice(s, e)) {
                let seg_s = s + ws;
                let seg_e = s + we;
                while wl < token_spans.len() && token_spans[wl].0 < seg_s {
                    wl += 1;
                }
                while wr < token_spans.len() && token_spans[wr].1 <= seg_e {
                    wr += 1;
                }
                debug_assert_eq!(wl, token_spans.partition_point(|span| span.0 < seg_s));
                debug_assert_eq!(wr, token_spans.partition_point(|span| span.1 <= seg_e));
                segs.push(OffsetSeg {
                    start: seg_s,
                    end: seg_e,
                    left_tok: wl,
                    right_tok: wr,
                });
            }
            l_idx = wl;
        } else {
            debug_assert_eq!(l_idx, token_spans.partition_point(|span| span.0 < s));
            debug_assert_eq!(r_at_e, token_spans.partition_point(|span| span.1 <= e));
            segs.push(OffsetSeg {
                start: s,
                end: e,
                left_tok: l_idx,
                right_tok: r_at_e,
            });
        }
        r_at_s = r_at_e;
    }

    // Phase B: strictly linear two-pointer packing. Both `last_ptr` (chunk end)
    // and `overlap_ptr` (overlap start) advance monotonically across all chunks.
    let total = slices.codepoint_len();
    let mut chunks: Vec<(usize, usize)> = Vec::new();
    let mut si = 0usize;
    let mut fallback_si = 0usize;
    let mut prev_end = 0usize;
    let mut last_ptr = 0usize;
    let mut overlap_ptr = 0usize;

    while si < segs.len() {
        let start = segs[si].start;
        let base = segs[si].left_tok;
        let first_count = segs[si].right_tok.saturating_sub(base) as u64;
        let last = if first_count <= max_tokens {
            if last_ptr < si {
                last_ptr = si;
            }
            while last_ptr + 1 < segs.len()
                && (segs[last_ptr + 1].right_tok.saturating_sub(base) as u64) <= max_tokens
            {
                last_ptr += 1;
            }
            last_ptr
        } else {
            si
        };
        let end = segs[last].end;
        if !chunks.is_empty() && end <= prev_end {
            si = fallback_si;
            continue;
        }
        chunks.push((start, end));
        prev_end = end;
        if end >= total {
            break;
        }

        let mut next = last + 1;
        if overlap_tokens > 0 && last > si {
            let top = segs[last].right_tok as u64;
            if top >= overlap_tokens {
                let target = (top - overlap_tokens) as usize;
                while overlap_ptr < last && segs[overlap_ptr + 1].left_tok <= target {
                    overlap_ptr += 1;
                }
                if overlap_ptr > si {
                    let count = segs[last]
                        .right_tok
                        .saturating_sub(segs[overlap_ptr].left_tok)
                        as u64;
                    if count <= max_tokens {
                        next = overlap_ptr;
                    }
                }
            }
        }
        fallback_si = last + 1;
        si = next;
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_segmentation::UnicodeSegmentation;

    /// A split-based counter: `span.split_whitespace().count()`, the
    /// word-count token proxy the Python tests also use (no third-party
    /// tokenizer needed).
    fn words(span: &str) -> Result<u64, BudgetError> {
        Ok(span.split_whitespace().count() as u64)
    }

    #[test]
    fn grid_size_validation_accepts_limit_and_rejects_overflow() {
        // The synthetic-bound test for the shared Rust/Python text guard: the
        // codepoint→byte grid's u32 offset width, pinned at the boundary
        // without allocating a 4 GiB string.
        assert!(!grid_overflow(u32::MAX as u64));
        assert!(grid_overflow(u32::MAX as u64 + 1));
        assert!(validate_grid_size(u32::MAX as u64).is_ok());
        let err = validate_grid_size(u32::MAX as u64 + 1).unwrap_err();
        assert_eq!(
            err,
            BudgetError::Invalid(format!(
                "text is {} bytes, beyond the {}-byte offset grid \
                 token-budget chunking resolves spans through; \
                 split the text and pack the pieces",
                u32::MAX as u64 + 1,
                u32::MAX
            ))
        );
    }

    #[test]
    fn text_fitting_the_budget_is_one_chunk() {
        let text = "One. Two. Three.";
        let chunks = chunk_to_budget(text, 10, 0, words).unwrap();
        assert_eq!(chunks, [(0, 16)]);
    }

    #[test]
    fn empty_text_yields_no_chunks() {
        assert_eq!(
            chunk_to_budget("", 5, 0, words).unwrap(),
            Vec::<(usize, usize)>::new()
        );
        assert_eq!(
            chunk_to_offsets("", &[(0, 1)], 5, 0).unwrap(),
            Vec::<(usize, usize)>::new()
        );
    }

    #[test]
    fn sentence_cuts_pack_greedily_under_the_budget() {
        // sentence_bounds("One. Two. Three.") ends: 5, 10, 16 (each
        // sentence's trailing space rides it). Counts: 1, 2, 2 words;
        // budget 2 packs [One.] with [Two.] (2), then [Three.].
        let text = "One. Two. Three.";
        let chunks = chunk_to_budget(text, 2, 0, words).unwrap();
        assert_eq!(chunks, [(0, 10), (10, 16)]);
        let slice = |&(a, b): &(usize, usize)| &text[a..b];
        // Each sentence's trailing space rides its own chunk's tail
        // (this packer does not trim; the budget measured the text as
        // it is).
        assert_eq!(slice(&chunks[0]), "One. Two. ");
        assert_eq!(slice(&chunks[1]), "Three.");
    }

    #[test]
    fn an_oversized_sentence_falls_back_to_word_boundaries() {
        // One 30-codepoint terminator-free "sentence" of 6 words:
        // budget 2 (2 words per chunk) must cut it at word boundaries,
        // not emit one oversized chunk.
        let text = "aa bb cc dd ee ff";
        let chunks = chunk_to_budget(text, 2, 0, words).unwrap();
        assert_eq!(chunks, [(0, 6), (6, 12), (12, 17)]);
        assert_eq!(&text[0..6], "aa bb ");
    }

    #[test]
    fn a_single_word_wider_than_the_budget_goes_out_whole() {
        // "aaaa" (1 word, 4 codepoints): the word-fallback's finest
        // boundary can't split it; budget 1 packs it whole as the
        // documented oversized exception.
        let text = "aaaa bb";
        let chunks = chunk_to_budget(text, 1, 0, words).unwrap();
        // The space between the words rides chunk 1's tail (measured
        // free at 1 word); "bb" is chunk 2.
        assert_eq!(chunks, [(0, 5), (5, 7)]);
        assert_eq!(&text[0..5], "aaaa ");
        assert_eq!(&text[5..7], "bb");
    }

    #[test]
    fn a_zero_sentence_count_is_rejected() {
        let err = chunk_to_budget("hello world", 5, 0, |_| Ok(0)).unwrap_err();
        assert!(
            matches!(err, BudgetError::Invalid(ref m) if m.contains("returned 0")),
            "{err:?}"
        );
    }

    #[test]
    fn a_raised_error_propagates() {
        let err = chunk_to_budget("hello", 5, 0, |_| Err(BudgetError::Raised)).unwrap_err();
        assert_eq!(err, BudgetError::Raised);
    }

    #[test]
    fn a_non_monotone_counter_terminates_and_keeps_chunks_in_bounds() {
        // The adversarial shape: counts keyed to the span's first
        // character, unrelated to its length. Progress is anchored to
        // codepoint offsets, never to counts, so this terminates with
        // in-bounds, strictly-advancing, covering chunks.
        let text = format!("{} {}", "a".repeat(200), "b".repeat(200));
        let flare = |span: &str| -> Result<u64, BudgetError> {
            Ok(match span.as_bytes().first() {
                Some(&b'a') => 50,
                Some(&b'b') => 1,
                _ => 1,
            })
        };
        let chunks = chunk_to_budget(&text, 60, 0, flare).unwrap();
        assert!(!chunks.is_empty());
        let mut prev_start = 0usize;
        for &(start, end) in &chunks {
            assert!(start >= prev_start);
            assert!(end > start);
            assert!(end <= text.len());
            prev_start = start;
        }
        assert_eq!(chunks.last().unwrap().1, text.len());
    }

    #[test]
    fn offsets_variant_counts_contained_spans() {
        // Token spans for "ab cd ef" (whitespace untokenized: gaps):
        // (0,2), (3,5), (6,8). Budget 2 tokens packs all of it (3
        // tokens? No: 3 > 2): [ab cd] (2 tokens) then [ef].
        let text = "ab cd ef";
        let spans = [(0, 2), (3, 5), (6, 8)];
        let chunks = chunk_to_offsets(text, &spans, 2, 0).unwrap();
        assert_eq!(chunks, [(0, 6), (6, 8)]);
        assert_eq!(&text[0..6], "ab cd ");
        assert_eq!(&text[6..8], "ef");
    }

    #[test]
    fn offsets_variant_tolerates_straddling_and_untokenized_text() {
        // A token span straddling a would-be chunk boundary is never
        // counted on either side of the cut; wholly-untokenized text
        // measures 0 and still makes progress (offsets, not counts,
        // anchor the walk).
        let text = "abcd";
        let spans = [(0, 4)]; // one token covering everything
        let chunks = chunk_to_offsets(text, &spans, 1, 0).unwrap();
        // The single token can't fit any strict sub-budget: it goes out
        // whole (its containing chunk is the whole text).
        assert_eq!(chunks, [(0, 4)]);
        let chunks = chunk_to_offsets("   ", &[], 1, 0).unwrap();
        assert_eq!(chunks, [(0, 3)]);
    }

    #[test]
    fn overlap_repeats_trailing_context() {
        // 6 sentences of 2 words each ("One Two." ...): budget 2 packs
        // one sentence per chunk; overlap 1 token must start the next
        // chunk at the last sentence boundary (1 repeated token).
        let text = "aa bb. cc dd. ee ff.";
        let chunks = chunk_to_budget(text, 2, 1, words).unwrap();
        assert!(chunks.len() >= 2, "{chunks:?}");
        for window in chunks.windows(2) {
            let (prev_start, prev_end) = window[0];
            let (next_start, _) = window[1];
            assert!(next_start > prev_start, "no forward progress: {chunks:?}");
            if next_start < prev_end {
                // The repeated context must actually match on both sides.
                assert!(!text[next_start..prev_end].trim().is_empty());
            }
        }
    }

    #[test]
    fn overlap_never_produces_a_chunk_contained_in_its_predecessor() {
        // The same-text-twice shape for the budget packer: a chunk shorter than the
        // requested overlap (or a re-cut that lands inside the
        // predecessor) degrades to zero overlap for that transition
        // rather than emit the same span twice.
        let text = "aa bb. cc dd. ee ff.";
        for budget in 1..=4 {
            for overlap in 1..budget {
                let chunks = chunk_to_budget(text, budget, overlap, words).unwrap();
                let mut prev: Option<(usize, usize)> = None;
                for &(start, end) in &chunks {
                    assert!(end > start);
                    if let Some((ps, pe)) = prev {
                        assert!(start > ps, "starts must advance: {chunks:?}");
                        assert!(end > pe, "ends must advance: {chunks:?}");
                        assert!((start, end) != (ps + 1, pe), "contained chunk: {chunks:?}");
                    }
                    prev = Some((start, end));
                }
                assert_eq!(prev.unwrap().1, text.len(), "must cover to the end");
            }
        }
    }

    #[test]
    fn chunk_count_is_bounded_by_the_codepoint_count() {
        // The forward-progress guarantee as a hard bound, the
        // chunk_text_overlapping pin's twin.
        let text = format!("{} {}", "a".repeat(500), "b".repeat(500));
        let total = text.chars().count();
        for budget in [1usize, 2, 5, 50] {
            for overlap in 0..budget {
                let chunks = chunk_to_budget(&text, budget as u64, overlap as u64, words).unwrap();
                assert!(
                    chunks.len() <= total,
                    "chunk count {} exceeded codepoint count {total}",
                    chunks.len()
                );
            }
        }
    }

    #[test]
    fn offsets_variant_overlap_walks_back_by_contained_tokens() {
        let text = "aa bb cc dd ee";
        let spans = [(0, 2), (3, 5), (6, 8), (9, 11), (12, 14)];
        // Budget 2 tokens = 1 token per chunk with overlap 1: each next
        // chunk re-includes exactly one trailing token.
        let chunks = chunk_to_offsets(text, &spans, 2, 1).unwrap();
        assert!(chunks.len() >= 2, "{chunks:?}");
        for window in chunks.windows(2) {
            let (next_start, prev_end) = (window[1].0, window[0].1);
            assert!(next_start < prev_end, "no actual overlap: {chunks:?}");
            // The shared region holds at least one whole token span.
            let shared = spans
                .iter()
                .filter(|&&(s, e)| s >= next_start && e <= prev_end)
                .count();
            assert!(shared >= 1, "{chunks:?}");
        }
    }

    /// The full contract over one (text, budget, overlap) case: chunks
    /// non-empty, in bounds, starts and ends strictly advancing, first
    /// start 0, last end the codepoint length, and (zero-overlap) a
    /// contiguous covering partition that joins back to the input.
    fn assert_contract(text: &str, budget: u64, overlap: u64, count: impl Fn(&str) -> u64) {
        let grid: Vec<usize> = text
            .char_indices()
            .map(|(byte, _)| byte)
            .chain([text.len()])
            .collect();
        let slice_cp = |a: usize, b: usize| &text[grid[a]..grid[b]];
        let chunks = match chunk_to_budget(text, budget, overlap, |span| {
            Ok::<u64, BudgetError>(count(span))
        }) {
            // The documented zero-sentence contract: a sentence
            // measuring 0 tokens (a whitespace-only sentence under the
            // word counter) raises before anything is packed.
            Err(BudgetError::Invalid(message)) => {
                assert!(
                    message.contains("returned 0"),
                    "unexpected packing error for {text:?}/{budget}/{overlap}: {message}"
                );
                // The error fires on the first measured sentence, so
                // that sentence must be the 0-count one.
                let (first_start, first_end) = segmentation_impl::sentence_bounds(text)[0];
                assert_eq!(
                    count(slice_cp(first_start, first_end)),
                    0,
                    "0-count error for text whose first sentence measures tokens: {text:?}"
                );
                return;
            }
            Err(err) => panic!("unexpected packing error for {text:?}: {err:?}"),
            Ok(chunks) => chunks,
        };
        if text.is_empty() {
            assert_eq!(chunks, Vec::<(usize, usize)>::new());
            return;
        }
        assert!(!chunks.is_empty());
        let mut prev_start = 0usize;
        let mut prev_end = 0usize;
        for (i, &(start, end)) in chunks.iter().enumerate() {
            assert!(end > start, "empty chunk: {chunks:?}");
            assert!(end <= text.chars().count(), "out of bounds: {chunks:?}");
            if i == 0 {
                assert_eq!(start, 0);
            } else {
                assert!(start > prev_start, "starts must advance: {chunks:?}");
                assert!(end > prev_end, "ends must advance: {chunks:?}");
                if overlap == 0 {
                    assert_eq!(start, prev_end, "zero-overlap must be contiguous");
                }
            }
            // Every chunk individually fits the budget with the same
            // counter, except the documented single-oversized-segment
            // exception (the chunk is exactly one segment).
            if count(slice_cp(start, end)) > budget {
                // A single segment: word-level granularity means the
                // chunk contains no boundary to cut at that the packer
                // didn't already try; assert it is one unsplittable
                // unit (no interior word boundary).
                let interior_words = slice_cp(start, end).split_word_bound_indices().count();
                assert_eq!(
                    interior_words, 1,
                    "budget exceeded without the single-segment exception: {chunks:?} text={text:?}"
                );
            }
            prev_start = start;
            prev_end = end;
        }
        assert_eq!(prev_end, text.chars().count(), "must cover to the end");
        if overlap == 0 {
            let joined: String = chunks
                .iter()
                .map(|&(a, b)| slice_cp(a, b))
                .collect::<Vec<_>>()
                .join("");
            assert_eq!(joined, text, "zero-overlap join-back broke: {chunks:?}");
        }
    }

    #[test]
    fn properties_hold_over_the_exhaustive_small_alphabet() {
        // Every string over {a, space, .} up to length 5 x budgets
        // 1..=3 x overlap 0..=2: the alphabet puts whitespace runs and
        // sentence terminators (the word-fallback and overlap paths)
        // inside the exhaustive space.
        let alphabet = ['a', ' ', '.'];
        let mut texts = vec![String::new()];
        for _ in 0..5 {
            let mut frontier = Vec::new();
            for text in &texts {
                for &c in &alphabet {
                    let mut next = text.clone();
                    next.push(c);
                    frontier.push(next);
                }
            }
            texts.extend(frontier);
        }
        for text in &texts {
            for budget in 1..=3u64 {
                for overlap in 0..=2u64.min(budget - 1) {
                    assert_contract(text, budget, overlap, |span| {
                        span.split_whitespace().count() as u64
                    });
                }
            }
        }
    }

    #[test]
    fn properties_hold_on_a_mixed_battery() {
        // Non-ASCII rows (CJK, emoji ZWJ, combining marks): offsets are
        // codepoints, and the round-trip text[start:end] == chunk must
        // hold through multibyte characters (a byte-slice of a
        // codepoint offset would panic or land mid-character; the
        // char-grid slicing here is the Python str[a:b] equivalent the
        // contract promises).
        let cases = [
            "hello world",
            "One. Two. Three.",
            "caf\u{e9} \u{6771}\u{4eac}\u{3002} \u{5927}\u{962a}\u{3002}",
            "\u{1f469}\u{200d}\u{1f52c} says hi. \u{1100}\u{1161}\u{11a8}!",
            "a\u{0301}b. \u{0e01}\u{0e33}\u{0e19}\u{0e14}.",
            "aaaa    bbbb",
            "  leading and trailing  ",
        ];
        let slice_cp = |text: &str, a: usize, b: usize| {
            text.chars()
                .enumerate()
                .filter(|(i, _)| *i >= a && *i < b)
                .map(|(_, c)| c)
                .collect::<String>()
        };
        for case in &cases {
            let cp = |span: &str| span.chars().count() as u64;
            for budget in 1..=4u64 {
                for overlap in 0..budget {
                    assert_contract(case, budget, overlap, |span| {
                        span.split_whitespace().count() as u64
                    });
                    assert_contract(case, budget, overlap, cp);
                    // Round-trip: each chunk slice is exactly the
                    // codepoints between its offsets (char-grid slicing,
                    // the str[a:b] equivalent).
                    let chunks =
                        chunk_to_budget(case, budget, overlap, |span: &str| Ok(cp(span))).unwrap();
                    for &(a, b) in &chunks {
                        assert!(!slice_cp(case, a, b).is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn high_overlap_callback_count_scales_linearly() {
        let measure_calls = |n: usize, unit: &str| -> (usize, usize) {
            let text = vec![unit; n].join(" ");
            let budget = (n / 2).max(2) as u64;
            let overlap = budget - 1;
            let mut calls = 0usize;
            let chunks = chunk_to_budget(&text, budget, overlap, |span| {
                calls += 1;
                words(span)
            })
            .unwrap();
            assert!(!chunks.is_empty());
            assert_eq!(chunks[0].0, 0);
            assert_eq!(chunks.last().unwrap().1, text.chars().count());
            for window in chunks.windows(2) {
                assert!(window[1].0 > window[0].0);
                assert!(window[1].1 > window[0].1);
            }
            (chunks.len(), calls)
        };

        // Both word-fallback ("s." lowercase stays one UAX #29 sentence) and
        // sentence-level ("One." breaks per sentence) stay O(segments).
        for unit in ["s.", "One."] {
            let (_chunks_small, calls_small) = measure_calls(100, unit);
            let (_chunks_large, calls_large) = measure_calls(400, unit);
            let ratio = calls_large as f64 / calls_small as f64;
            assert!(
                calls_large <= 8 * 400,
                "unit={unit:?}: {calls_large} calls for 400 units exceeds linear bound"
            );
            assert!(
                ratio <= 6.0,
                "unit={unit:?}: 4x text grew calls {ratio:.2}x ({calls_small} -> {calls_large})"
            );
        }
    }

    #[test]
    fn zero_overlap_long_sentence_callback_payload_scales_linearly() {
        let measure_payload = |n: usize| -> (usize, usize, usize) {
            let text = vec!["w"; n].join(" ");
            let budget = (n - 1) as u64;
            let mut payload_bytes = 0usize;
            let chunks = chunk_to_budget(&text, budget, 0, |span| {
                payload_bytes += span.len();
                words(span)
            })
            .unwrap();
            assert_eq!(chunks.len(), 2);
            assert_eq!(
                chunks
                    .iter()
                    .map(|&(a, b)| &text[a..b])
                    .collect::<Vec<_>>()
                    .join(""),
                text
            );
            (text.len(), chunks.len(), payload_bytes)
        };

        let (len_small, _, payload_small) = measure_payload(400);
        let (len_large, _, payload_large) = measure_payload(1600);
        assert!(
            payload_small <= 12 * len_small,
            "n=400 measured {payload_small} bytes for {len_small}-byte text"
        );
        assert!(
            payload_large <= 12 * len_large,
            "n=1600 measured {payload_large} bytes for {len_large}-byte text"
        );
        let ratio = payload_large as f64 / payload_small as f64;
        assert!(
            ratio <= 6.0,
            "4x text grew callback payload {ratio:.2}x ({payload_small} -> {payload_large})"
        );
    }

    #[test]
    fn multi_paragraph_blank_lines_pack_with_word_counter_while_all_zero_still_rejects() {
        let cases = [
            "Paragraph one.\n\nParagraph two.",
            "Paragraph one. Paragraph two.\n\n",
            "\n\n# Heading\n\nFirst paragraph.\n\n\nSecond paragraph.\n\n",
            "a.  \n\n b. \tc.",
        ];
        for text in cases {
            for budget in [1u64, 2, 4, 10] {
                for overlap in 0..budget {
                    assert_contract(text, budget, overlap, |span| {
                        span.split_whitespace().count() as u64
                    });
                    let chunks = chunk_to_budget(text, budget, overlap, words).unwrap();
                    assert!(!chunks.is_empty());
                }
            }
        }
        // Whitespace-only text (no sentence has positive tokens) and a counter
        // returning 0 on real text must still be rejected.
        for rejected in ["   ", "\n\n", "  \t\n\n  "] {
            let err = chunk_to_budget(rejected, 5, 0, words).unwrap_err();
            assert!(
                matches!(err, BudgetError::Invalid(ref m) if m.contains("returned 0")),
                "expected zero-token error for {rejected:?}, got {err:?}"
            );
        }
        let err = chunk_to_budget("Paragraph one.\n\nParagraph two.", 5, 0, |_| Ok(0)).unwrap_err();
        assert!(
            matches!(err, BudgetError::Invalid(ref m) if m.contains("returned 0")),
            "{err:?}"
        );
    }

    #[test]
    fn offsets_two_pointer_matches_callback_oracle_across_overlaps() {
        let texts = [
            "One. Two. Three. Four. Five.",
            "Paragraph one.\n\nParagraph two.\n\nParagraph three.",
            "a b c d e f g h i j k l",
            "caf\u{e9} \u{6771}\u{4eac}\u{3002}\n\n\u{5927}\u{962a}\u{3002}",
            &vec!["s."; 60].join(" "),
        ];
        for text in texts {
            let slices = TextSlices::new(text);
            let spans: Vec<(usize, usize)> = segmentation_impl::word_bounds(text)
                .into_iter()
                .filter(|&(a, b)| !slices.slice(a, b).trim().is_empty())
                .collect();
            for budget in [1u64, 2, 5, 20, 30] {
                for overlap in [0, 1, budget / 2, budget - 1] {
                    if overlap >= budget {
                        continue;
                    }
                    let via_offsets = chunk_to_offsets(text, &spans, budget, overlap).unwrap();
                    let via_budget = chunk_to_budget(text, budget, overlap, |span| {
                        Ok(segmentation_impl::word_bounds(span)
                            .into_iter()
                            .filter(|&(a, b)| {
                                let s = span.char_indices().nth(a).map_or(span.len(), |(i, _)| i);
                                let e = span.char_indices().nth(b).map_or(span.len(), |(i, _)| i);
                                !span[s..e].trim().is_empty()
                            })
                            .count() as u64)
                    })
                    .unwrap();
                    assert_eq!(
                        via_offsets, via_budget,
                        "mismatch on {text:?} budget={budget} overlap={overlap}"
                    );
                }
            }
        }
    }

    #[test]
    fn budget_seg_stays_compact() {
        assert!(
            std::mem::size_of::<BudgetSeg>() <= 32,
            "BudgetSeg grew to {} bytes",
            std::mem::size_of::<BudgetSeg>()
        );
        assert_eq!(std::mem::size_of::<BudgetSeg>(), 24);
    }

    #[test]
    fn interleaved_oversized_and_fitting_sentences_pack_with_offsets_parity() {
        let oversized_a = vec!["alpha"; 35].join(" ");
        let oversized_b = vec!["beta"; 40].join(" ");
        let text = format!("Short one. {oversized_a}.\n\nMiddle fit.\n\n{oversized_b}. Tail.");
        let slices = TextSlices::new(&text);
        let spans: Vec<(usize, usize)> = segmentation_impl::word_bounds(&text)
            .into_iter()
            .filter(|&(a, b)| !slices.slice(a, b).trim().is_empty())
            .collect();
        for budget in [5u64, 12, 20] {
            for overlap in [0u64, 2, budget - 1] {
                let via_offsets = chunk_to_offsets(&text, &spans, budget, overlap).unwrap();
                let via_budget = chunk_to_budget(&text, budget, overlap, |span| {
                    Ok(segmentation_impl::word_bounds(span)
                        .into_iter()
                        .filter(|&(a, b)| {
                            let s = span.char_indices().nth(a).map_or(span.len(), |(i, _)| i);
                            let e = span.char_indices().nth(b).map_or(span.len(), |(i, _)| i);
                            !span[s..e].trim().is_empty()
                        })
                        .count() as u64)
                })
                .unwrap();
                assert_eq!(
                    via_offsets, via_budget,
                    "interleaved oversized parity mismatch for budget={budget} overlap={overlap}"
                );
            }
        }
    }
}
