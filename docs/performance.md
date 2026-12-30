# Performance

Every measurement below names its workload, and derived memory envelopes name
their inputs. The ledgers are `tests/page_furniture_alloc_scaling.rs`,
`tests/grounding_alloc_scaling.rs`, `tests/gfm_strip_alloc_scaling.rs`,
`tests/chunk_truncate_alloc_scaling.rs`, `tests/text_utils_alloc_scaling.rs`,
`tests/redaction_alloc_scaling.rs`, `tests/scrub_folded_scaling.rs`,
`tests/test_documents_page_furniture.py`, `tests/test_gil_release.py`,
`tests/test_performance.py`, `tests/test_scaling_pins.py`,
`tests/test_scrub_folded_scaling.py`, and the bench scripts in `tools/`
(corpus construction and methodology included there).

## GIL release

`tors.finalize` over 12 MiB of prose in a background thread holds the asyncio
event loop's worst heartbeat gap to 10-14 ms; the pure-Python pipeline
(`unicodedata.normalize` + `str.replace` + `re.sub` + `hashlib.sha256`) holds
it for 92-108 ms, ~6-12x worse. At 32 MiB: 16-21 ms vs 250-272 ms. Nearly
every function holds the same discipline: one `py.detach` around the whole
native pass, only the argument borrow and the return marshalling under the
GIL. The two documented exceptions are `utf8_byte_len` (deliberately
un-detached: its whole body is the borrow, and a detach bracketing no work
starves a co-resident loop's heartbeat) and `chunk_to_budget` (its O(text)
native half detaches, then the caller's Python `token_counter` runs under
the GIL with a periodic detached yield; `chunk_to_offsets` is its GIL-free
twin).
`minhash_signature`'s marshalling is bounded by contract (`num_perm` ints,
≤ 1024): 11 ms worst gaps over ~460 ms walls at 12 MiB, the ping floor plus
that bounded list, with no streaming twin warranted. The report span/sentence
dict lists (`CompiledRedactor` spans, `scrub_pii_report` / `scrub_secrets_report`
spans, `ground_sentences` / `grounding_report` sentences) share the chunked
marshalling too, and PII/secret span names stay static `&'static str` end to
end, with no per-span owned `String` allocations.

One measured nuance: when the native pass is very fast, the O(output)
return-marshalling residue is a structurally larger fraction of the wall, and
those cells carry bespoke ratio budgets derived from their bands —
`b64_encode_bytes` (output 4/3x input, budget 0.80), the quick-check-skipped
`finalize` cells (wall shrank ~3x, budget 0.60), and `scrub_pii` (the double
scan completes 12 MiB of contact-dense text in ~36-40 ms while marshalling
its ~11.8 MiB result costs ~12 ms: worst gaps ~12 ms, ratio ~0.33, budget
0.60). A detach regression still fails every one of these at ratio ~1.0.

## Fast paths

Already-normalized 12 MiB text returns the original object after a SIMD
sentinel scan, skipping the full pipeline: 2.4-7.7 ms where a full pass costs
100+ ms (16-43x: normalize 123.0 ms → 2.89 ms, finalize 126.3 ms → 7.72 ms,
min-of-5 build vs build).

## GFM inline stripping

`gfm_strip_impl`'s inline stages borrow the line through `Cow` when a stage
has nothing to change, and a markup-free line (no backtick, backslash, link
or image opener, emphasis marker, or autolink bracket) skips the char
collection and escape table in `strip_emphasis_and_links_at_depth` as well as
the backtick pass in `lift_code_spans`. `tests/gfm_strip_alloc_scaling.rs`
pins this with thread-local allocation accounting on ASCII and multibyte
entity-free prose across 32 to 128 lines on both unescape lanes: the
allocation call count is unchanged and the only added bytes are the final
output copy, one copy for the pinned document rather than one per line and
per stage.

## Redaction folding

`tests/scrub_folded_scaling.rs` bounds folded redaction with thread-local
allocation accounting: zero-allocation no-edit paths and linear allocation
growth across a 200 to 3200 repeat ladder for repeated auth headers, the
cookie/auth wrapper shapes, serialized header arrays, and quoted auth lists.
`tests/test_scrub_folded_scaling.py` measures the same shapes through
raw `scrub_log_text` and `CompiledRedactor.scrub`/`scrub_folded` with
equal-span thread CPU and rejects any doubling above `3.0x` growth.

## Page furniture

`detect_page_furniture` reports store expected-line text in packed buffers
instead of one heap object per matched line. The deterministic allocation
test (`tests/page_furniture_alloc_scaling.rs`) measures the heap allocations
retained while a report is held, using 16 repeated exact headers plus 16
page-varying numeric footers per page (`header_lines = footer_lines = 16`,
32 matched lines per page): the report holds **101 heap allocations** at both
32,000 and 128,000 matched lines, and **15,740,002 bytes** at 128,000 matched
lines, while the same-shape all-unique fixture retains 0 lines and 0 bytes.
The report's buffers are the matched lines (64 bytes each), their text spans
(16 bytes each), their terminators (1 byte each), the concatenated matched
text (one copy, bounded by the input page text), and the pattern buffers.
Before this repack the same fixture retained one heap `String` per matched
line (at least 128,000 allocations at 128,000 matched lines) plus a
per-line survivor vector during assembly.

The bound follows from the accepted page and slot limits: at most 200,000
pages with 16 header and 16 footer slots give at most 6.4 million matched
lines, or about 520 MB (roughly 495 MiB) of line, span, and terminator
metadata plus the matched text bytes and per-pattern records (including page
lists); the default 3 plus 3 slots over 200,000 pages are about 100 MB
(roughly 93 MiB) plus text and pattern records. There is no separate line cap
or truncation (`strip` needs the complete exact match set to fail closed).

Peak-RSS ledger on the macOS arm64 dev host (`/usr/bin/time -l` peak RSS and
peak memory footprint, release build, 20,000-page fixture with 32 matched
lines per page, 640,000 matched lines, 17.3 MB of page text):

| workload | peak RSS before | peak RSS after | peak memory footprint before | peak memory footprint after |
|---|---|---|---|---|
| detection + strip | 342.6 MB (326.8 MiB) | 328.3 MB (313.1 MiB) | 260.4 MB | 229.6 MB |
| detection only | not separately recorded | 233.9 MB (223.0 MiB) | not separately recorded | 220.4 MB |

Discovery-phase candidate normalisation and `strip`'s selected-line vector
dominate peak RSS at this size, so the peak delta is smaller than the report
storage reduction; the retained-allocation count above is the direct
per-line-allocation evidence. On Linux,
`tests/test_documents_page_furniture.py::test_peak_rss_for_detection_and_conversion_stays_under_the_ceiling`
measures a disposable child over a same-shape 20,000-page (640,000 matched
line) fixture through detection plus Python report conversion and bounds its
procfs `VmHWM` under 300 MiB; off procfs that bound skips after the
behavioural assertions run. No wall-clock threshold is asserted.

The Python binding holds the packed core report directly and builds
short-lived shared pattern leaves only when `patterns` is accessed, so
converting a report retains no duplicate pattern storage and adds no per-line
wrapper allocations. On Linux,
`tests/test_documents_page_furniture.py::test_retained_report_rss_stays_within_packed_envelope_across_line_counts`
runs disposable children at 524,288 and 1,048,576 matched lines (16 header and
16 footer slots over 16,384 and 32,768 pages, sharing one digit-free page
string) and bounds the child's retained `VmRSS` growth while the report is held
after dropping the input pages: under 75 MiB at the small scale, under 140 MiB
at the large scale, under 75 MiB incremental growth across the additional
524,288 lines, and under 200 MiB conversion-inclusive peak growth at the large
scale. These bounds separate the packed report storage from per-line shared
wrapper mirrors; off procfs they skip after the behavioural assertions run.

## Fuzzy token alignment

`fuzzy_align_tokens` maintains structural bounds by construction; these are
algorithmic properties rather than wall-clock measurements:

- Exact contiguous occurrences normally take the `O(n + m)` leftmost-match fast
  path over interned token ids, and that path emits its match operations directly
  without building a traceback matrix.
- Otherwise the semi-global Sellers DP evaluates `O(m * n)` token-DP cells for a
  query of `m` tokens and a haystack of `n` tokens, with `O(m)` rolling
  two-column DP state independent of haystack length. When
  `token_threshold = 1.0`, pattern preparation and character inspection are
  skipped completely. Otherwise, two `O(1)` prefilters (length ratio and allowed
  edit distance) reject most pairs before running character-distance work; pairs
  that reach character distance use `O(haystack token chars)` Myers bit-vectors
  directly over `&str` when the **query token** has at most 64 characters and
  `O(token chars * max_dist)` banded DP for longer query tokens, with distinct
  candidate pairs memoized in an optional flat per-call table (up to 65,536
  `u32` entries / 256 KiB) when token repetition warrants it. All costs are
  exact fixed-point integers.
- Transient per-call memory holds the `O(m + n)` interned token id vectors
  (`usize` per token), the `O(m)` rolling DP columns, and when
  `token_threshold < 1.0`, one deduplicated `PreparedPattern` per unique query
  token (its characters plus, for the 1..=64-character Myers range, a
  128-entry `u64` ASCII lookup table of about 1 KiB or a sparse non-ASCII
  fallback), the optional up-to-256 KiB flat pair table, and a lazy
  per-column `Vec<char>` (4 bytes per character) only when a query token
  exceeds 64 characters and enters banded DP.
- The opt-in Stage 2 traceback is bounded by `MAX_TRACE_CELLS = 4_194_304` cells
  (4 MiB) for the selected span. That span is at most `2m - 1` tokens, so the
  matrix grows with query length only, never haystack length; a request above
  the cap is refused before allocation with `ValueError` and
  `.kind == "traceback_limit_exceeded"`, while `include_ops=False` keeps the
  linear-memory path.
- `deadline_ms` is cooperative across the call: checks run during preparation
  (interning and query pattern construction), during the exact-match scan, every
  65,536 DP/character work units across Stage 1, Stage 2, and the traceback
  walk, every 1,024 characters inside Myers for long haystack tokens, inside
  banded character-distance rows, and at the return gates. Expiry discards
  partial work and raises `TimeoutError`.

`benches/fuzzy_align.rs` is the Criterion target for the core: the exact-match
fast path, a fuzzy OCR-typo query over 500-token and 2,000-token haystacks, an
`include_ops=True` twin at 2,000 tokens, an unmatched no-match sweep, the strict
`token_threshold = 1.0` comparison, a 6,000-token `deadline_ms = Some(60_000.0)`
cell paired with its unbounded 6,000-token twin (crossing the 65,536-work-unit
periodic check cadence), and two 8-token 2,000-token vocabulary-reuse cells
(`fuzzy_repeated_vocab` cycling a 7-word filler set and `fuzzy_varied_vocab`
over varied document-like prose). The GIL-release heartbeat cell lives in
`tests/test_gil_release.py`, and the fixed-query-length linear haystack scaling
pin lives in `tests/test_scaling_pins.py`.

## Against the real alternatives

Where no stdlib equivalent exists, the comparison is against what you would
otherwise use:

- `diff_opcodes`, 256 KiB of mutated prose: ~4 ms vs `difflib`'s ~3 s (~750x).
- `diff_opcodes_lines`, 12 MiB near-identical pair: 1.9-2.6 ms and 5
  opcodes, where the char-level spelling emits 235 opcodes over 76-88 ms.
- `get_close_matches`, 13,900 candidates: ~65-72 ms vs `difflib`'s ~3.4 s
  (~50x).
- `utf8_is_valid`: up to ~95 GiB/s at 12 MiB, memory-bound above L3 cache;
  the stdlib's only spelling is decode-and-catch.
- `find_patterns`: `pyahocorasick` holds the GIL for its entire scan (no
  `ALLOW_THREADS` anywhere in its scan iterator); `tors` releases it.
- `CompiledRegex`: on the backtracking ReDoS shape `(a+)+b` over 100k–400k
  `a`s with no `b`, the Rust NFA engine answers `False` in linear time (pinned
  in `tests/test_scaling_pins.py::TestCompiledRegexScaling`, alongside linear
  scaling on match-dense `replace_all` inputs), whereas Python's `re`
  backtracks exponentially on the same pattern. Pattern compilation and every
  scan (`is_match`, `search`, `find_spans`, `replace_all`) release the GIL
  (pinned in `tests/test_gil_release.py`).
- `scrub_pii`, contact-dense prose (~119k matches at 12 MiB): ~5.5x faster
  than the quoted chain it ports (two `re.sub` passes, one Python callback
  per match — 0.003 ms vs 0.019 ms at 1 KiB, 0.386 ms vs 2.140 ms at
  100 KiB; the callback count dominates, so the ratio is load-stable), and
  contact-free text costs two memchr probes and the identity return
  (~0.088 ms at 100 KiB).
- `minhash_signature`, `num_perm=128`, vs the pure-Python MinHash loop it
  replaces (the same tokens, shingles, XXH64, and permutation arithmetic
  in Python): 0.02 ms vs 3.4 ms at 1 KiB (~170x), 1.6 ms vs 281 ms at
  100 KiB (~175x), 17.7 ms vs 2.89 s at 1 MiB (~163x). The sweep is
  O(distinct shingles × num_perm) after the dedup-first pass: the prose
  corpus rides a handful of distinct shingles, so 1 MiB costs ~17 ms at
  `num_perm=512` exactly as at the default, and 1 KiB costs ~0.04 ms even
  at 512 (pre-dedup this row read 0.03/3.6/38.2 ms with ~100 ms at 1 MiB
  under 512: the sweep, not the tokenize, dominated there). The hashing
  pass itself is O(tokens × shingle_size) — every step re-hashes the
  whole live window — so wide windows scale with the width: 100 KiB at
  shingle 3/64/256 costs ~2/~9/~32 ms (dev box, macOS/arm64, release,
  min-of-2). The worst case the caller-size bound is calibrated on is
  the distinct-rich corpus (every token unique: the
  `minhash_signature_distinct` bench row, k=128/1024, and the Python
  worst-case cell): 1 MiB costs ~104 ms at k=128 and ~226 ms at k=1024
  (criterion medians, 10 samples, same dev box) — ~100M affine ops with
  no `deadline_ms` on the call, hence the bound-the-input-first lever
  api.md documents. Resident window memory is O(min(tokens,
  shingle_size)), and widths past 1024 tokens over a short stream never
  materialize at all (retention-free count first: ~13.5 MB at width 10⁹
  peaks ~30 MB, not the ~145 MB the retaining shape held).
- `first_invalid_charset`: a 1000-item identifier batch validates in ~14 µs
  against ~97 µs for the per-item anchored-regex loop (~7x), and the
  batch-only shape is the point — a per-item tors call (~0.25 µs) loses to
  one compiled regex match (~0.08 µs), so only the one-detach batch wins.
- `find_unescaped`/`contains_unescaped`: the escape-parity scan answers "is
  this `\u0000` a real NUL or the literal text?" straight from raw serialized
  JSON in one detached pass — ≈0.26 ms at 12 MiB with no occurrence
  and ≈0.70 ms over a 72,520-rejected-hit false-positive corpus (box- and
  load-dependent; the wall cells in tests/test_unescaped_scan.py, same
  order as the inline band in tests/test_gil_release.py), where the
  hand-rolled find-and-count-backslashes loop it replaces takes 13 ms (and
  the confirm-by-re-parse guard the algorithm was lifted from pays a full
  parse plus a recursive walk per prefilter hit).
- `utf8_byte_len`: `len(s.encode("utf-8"))` allocates the full `bytes`
  object just to count it; `tors` reads the count off the borrowed UTF-8
  view — flat ~0.1 µs from 1 KiB to 12 MiB on ASCII (compact ASCII is its
  own UTF-8, a zero-copy alias; the expression pays ~0.9 µs at 64 KiB, the
  64 KiB result-cap size, and ~180 µs at 12 MiB) and ~0.1 µs on repeat calls
  over a cached non-ASCII object, where even the warm expression pays a full
  copy out of the same cache (~196 µs at 12 MiB). The honest lanes,
  recorded: a fresh non-ASCII object's first call — the cold-cache case — is
  encode-parity (the cache materialization IS an encode — the encoder pass
  plus a malloc plus a second memcpy, ~4.7 ms at 12 MiB against a cold
  encode's ~4.9 ms), 1 KiB is a dead heat (pure call overhead on both
  sides), and the cache sharing with `encode` is one-directional: the
  str-in borrow fills the cache — `encode` then reads it, a ~184 µs copy at
  12 MiB instead of ~4.9 ms — but a prior `encode` fills nothing, so the
  first `utf8_byte_len` after an encode still pays the full materialization
  (measured ~3.8-4.8 ms at 12 MiB; observed on CPython 3.12 here, expected
  from the sources on 3.12–3.14 — see `docs/cache-proof.md` for the
  per-version `Objects/unicodeobject.c` links. Semantic pins are the
  contract; timing is not). That first-call
  materialization is the function's one GIL-held O(n) pass (~5 ms at
  12 MiB, under the heartbeat interval); the full lane table is in
  `tests/test_performance.py` (both sharing directions re-measured
  in-process), the criterion core-vs-copy group in
  `benches/search.rs` (`core` ~0.5 ns flat against the `memcpy_floor`'s
  ~65 GiB/s bench artifact on the calibration box).
- `utf16_byte_len`: the interop twin — `len(s.encode("utf-16-le"))`
  allocates and encodes the full 2n `bytes` object just to count it;
  `tors` derives the count from the borrowed UTF-8 view (2 bytes per
  codepoint plus 2 more per astral codepoint, both counts byte classes)
  with no allocation. CROSS-ARCH, stated: pure-ASCII text takes a
  portably-SIMD `is_ascii` fast path (`2 * len`) that wins outright on
  every target; non-ASCII text runs the chunked counting loop, a bench
  artifact that auto-vectorizes on arm64 NEON (~30 GB/s there:
  ~2.2 µs at 64 KiB against the expression's ~9-10 µs, ~34 µs at 1 MiB
  against ~145 µs) but NOT on SSE2-baseline x86-64 (the CI runners
  measured it 2.2-2.5x SLOWER than the expression there — the value on
  that target is the zero-allocation and the GIL release, not the wall
  win; the wall cells assert the cross-arch no-catastrophe bound).
  The one lane the expression wins, recorded: a fresh non-ASCII
  object's first call pays the borrow's UTF-8-cache materialization
  (the utf8 twin's cold class) before the scan, while the utf-16
  expression never touches UTF-8 — 376 µs against 146 µs at 1 MiB, the
  trade buying every later call at 4-5x and no 2n allocation per call;
  one-shot counts of fresh non-ASCII strings are not the recommended
  lane. The lane table is in `tests/test_performance.py` (including the
  fresh-object end-to-end bench), the criterion group in
  `benches/search.rs` (the chunked scan against the `rust_utf16_shape`
  baseline; the utf8 group races `core` against the `memcpy_floor`).
- The diffing and fuzzy functions bound their superlinear worst cases with
  `deadline_ms`: a character-level permutation grows ~n² under Myers (50k
  chars 0.32 s, 1M chars 183.6 s unbounded); the deadline turns that into a
  `TimeoutError`.
- `rank_fuse` vs `ranx`'s RRF fusion (`ranx.fusion.rrf`, 0.3.21): the same
  8 ranked lists (2,000 and 20,000 cheap-to-hash ids per list, ~60% pool
  overlap, rankings that disagree in membership and order) fuse to the same
  answer, checked both directions: the top-50 fused ordering overlaps ranx's
  100%, and the RRF scores recompute in plain Python from the same lists to
  a 3.5e-18 max delta. Walls: ~0.3 ms vs ~6-8 ms at 8x2k (~20x), ~4 ms vs
  ~60-127 ms at 8x20k (~15x).
- `ndcg_at_k` vs `sklearn.metrics.ndcg_score` (1.9) and `ranx.evaluate`
  (`ndcg@10`): one fixed-seed 10k ranking, 1,000 relevant ids, two parked
  inside the top 10 so the metric reads a partial value: all three read the
  same 0.1834, ~0.4-0.7 ms vs sklearn's ~1.0 ms (~2x) and ranx's ~2.6-5 ms
  (~5x). ranx models each ranked list as one Run (one retrieval system),
  sklearn wants dense label/score arrays over the whole label set: the
  input plumbing is the comparison's honest part, not a detail.
- `chunk_to_offsets` vs `semchunk.chunk` (4.1.1, `offsets=True`): the same
  1 MiB prose, 200-token budget, overlap 20, the same whitespace token
  counter (pre-computed spans on the tors side): ~22 ms vs ~42-44 ms
  (~1.9x). Different contracts by design (semchunk sentence-aligns its
  windows, `chunk_to_offsets` packs the given spans exactly), so the
  agreement check is the shared invariant only: both outputs tile the
  text within budget.
- `ground_sentences` / `highlight` vs `rouge_score` (0.1.2): scoring a
  100 KiB document's 1,251 sentences against one query: one
  `ground_sentences` call ~5.7-6.3 ms, one `highlight` ~5.2-5.5 ms, the
  per-pair `RougeScorer.score` loop ~25-28 ms (~4-5x). The metrics differ
  by design (ROUGE-1/ROUGE-L there, the ROUGE-W-shaped F1 here), so the
  agreement check is the toy pair class: identical token sequences score
  1.0 and disjoint ones 0.0 on all three surfaces.
- `shingle_jaccard` vs the naive pure-Python spelling (the same UAX #29
  tokens via `word_bounds`, lowercase + NFC fold, width-3 shingle tuples,
  set Jaccard; Python's stdlib has no word segmenter, so the baseline
  borrows only the segmentation): 100 KiB pairs read the same 0.692308
  value, ~9 ms vs ~15 ms (~1.7x).

The five races live in `tools/bench_sota.py` (same inputs both sides,
min-of-N walls, the agreement check asserted before a number prints, box
ambient loads 1-31 across runs, the `ground_sentences` 6.25 ms high end
recomputed at the top of that range: transcribe the minima, the ratios
are the stable quantity).

## One-shot hashing vs hashlib, honestly measured

The hashing surface (`md5_hex`/`sha1_hex`/`sha256_hex`/`sha512_hex`/
`hmac_sha256_hex`, each with a raw-digest `_digest` twin) is the one tors
family where the stdlib alternative is
C-native and fast, so the honest tables, measured (Apple Silicon, ambient
load ~8-10, min-of-3 after warmup, prose corpus bytes; the ledger cells are
`tests/test_performance.py`'s). `md5_hex` and `sha1_hex` are
checksum/legacy-interop primitives only, never security: both are broken
for security since the 2000s (practical md5 collisions date to 2004,
sha1's first public collision to 2017) — their cells below are the
Content-MD5/ETag/quick-compare jobs, never signatures, certificates, or
passwords. The `_digest` spellings are each `_hex` twin's computation
minus the hex tail (same digest, the O(digest-size) hex formatting and
its marshalling dropped for one fixed-size bytes return), so the tables
below cover them unchanged — no separate cells.

- Raw digest throughput, tors vs `hashlib` (OpenSSL, hardware SHA
  extensions): **hashlib wins or ties every engine-dominated cell** —
  sha256 12 MiB ~4-5 ms vs ~4 ms (ratio ~1.1-1.2x), sha1 4.2-4.4 vs
  3.7-4.2 (~1.06-1.11), md5 ~15.0 vs ~14.5 (~1.03), sha512 ~7.2 vs ~7.4
  (~0.98). Absolute figures move run to run (box, ambient load ~8-10,
  min-of-3 after warmup); the load-stable statement is the band, not
  any single pair. Recorded, asserted
  nowhere: at these sizes the surface's value is the parity digest, the
  str convenience, and the GIL uniformity, not throughput.
- Short-str hashing (the cache-key/ETag/request-ID spelling, where
  `hashlib` makes you encode first): **tors wins ~2x on ASCII str** —
  `sha256_hex(s)` at 0.40-0.54 of `hashlib.sha256(s.encode("utf-8"))
  .hexdigest()` (0.17 µs vs 0.33 µs at 128 B; 0.28 vs 0.52 at 512 B),
  asserted in the wall cells. ASCII is the zero-copy lane (pyo3's
  `to_str` borrow); non-ASCII str pays the one-time O(input) UTF-8
  materialization on the first call, so the win narrows there — the
  wall cells pin the ASCII band and record a non-ASCII micro-cell
  alongside it.
- HMAC at request-signature sizes: **tors wins ~3x against even the
  stdlib's fastest spelling** — 0.29 µs vs `hmac.digest(key, data,
  "sha256").hex()`'s 0.92 µs (ratio ~0.31; the idiomatic `hmac.new(...)
  .hexdigest()` costs 1.12 µs), asserted.
- GIL: tors releases the GIL for the whole digest (hex formatting
  included) at every size; `hashlib` releases it for updates of 2048+
  bytes (the `_hashopenssl` threshold), so at multi-MiB sizes the stdlib
  is loop-friendly too — worst heartbeat gaps at the ~10 ms ping floor
  for both at 12 MiB and 96 MiB (measured in `tests/test_gil_release.py`,
  recorded, not asserted as a stdlib failure). The tors difference is
  uniformity (no 2048-byte threshold, no held hex tail) plus the
  µs-scale short-call wins above; a 12 MiB digest walls at 4-8 ms on the
  calibration hardware, under the ping floor itself.

## Chunking

Chunking costs the segmentation walks it actually consults, not per-codepoint
bookkeeping or levels it never reaches. Measured on 12 MiB of prose
(`tools/bench_chunking.py`, `tests/test_performance.py`):

- `chunk_hierarchical`, default hierarchy: a whole-document budget consults
  no level at all and costs ~0.1 ms whatever the hierarchy (formerly ~340 ms:
  the walks were built before any window asked). A 2000-codepoint budget
  whose windows are all served by the paragraph level costs ~1.2 ms
  (formerly ~350 ms: the eager build paid the sentence and word walks no
  window consulted). Budgets that genuinely descend pay the walks they use:
  ~190 ms at a 600-codepoint budget (paragraph plus sentence), ~400 ms at
  100 (all four levels of the default hierarchy — heading, paragraph,
  sentence, and word; heading is gated on `#` bytes and skipped when absent
  — plus a denser chunk loop).
- A custom hierarchy that never matches, under a whole-document budget, is
  one codepoint count and nothing else: no window consults a level, so not
  even the literal's scan runs.
- Duplicate separators are deduped at slot construction, so `[None] * 100`
  costs what `[None]` does (~0.75 ms of thread CPU at a 2000-codepoint
  budget over 6 MiB of prose, the paragraph walk alone) and `[" "] * 100`
  what `[" "]` does (~9 ms wall). Before that fix the
  per-duplicate spelling was an unbounded, caller-controlled cost
  (`[None] * 100` measured 17.2 s and +3,120 MiB peak RSS; `[" "] * 100`
  790 ms and +1,560 MiB), and between the dedup and the lazy levels a
  single-chunk budget over 6 MiB still spent ~176 ms building levels that
  supplied zero cuts.
- `chunk_markdown` streams top-level Markdown blocks directly into the packer
  without materializing an intermediate block vector, emits chunks into a
  single vector with interned section paths, keeps codepoint offsets directly
  on the Python path (avoiding a codepoint-to-byte-to-codepoint round-trip),
  and caches ASCII classification and UAX #29 segmentation lazily for the
  active prose block, so high overlap (`overlap = max_chars - 1`) stays
  `O(N + C)` instead of copying chunk text.
- The unconditional `Vec<char>` + grapheme-boundary `HashSet` the chunkers
  used to build up front is gone, replaced by a lazily-built
  one-bit-per-codepoint bitmap (two SIMD scans on pure-ASCII text), and
  `chunk_by_words`/`chunk_by_sentences` stream their segments through the
  windowing state machine in one pass instead of materializing a bounds
  list first (pure-ASCII text skips the grapheme bitmap entirely):
  `chunk_by_words` over 12 MiB went from ~1.9 s and ~500 MiB transient to
  ~160 ms and ~90 MiB, and to ~52 ms and ~2 MiB once the walk streamed.
- `chunk_text` and `chunk_text_overlapping` cut on the shared compact
  `GraphemeIndex` bitmap (ASCII all-ones with CRLF LF bits cleared) and a
  streaming whitespace tracker advanced over monotonically increasing cuts,
  instead of two per-cluster `Vec<usize>` arrays (about 16 bytes per
  codepoint). The hard-cut fallback is the single `GraphemeIndex::hard_cut`
  implementation. `truncate_to_bounds` and `truncate_to_bytes` bound their
  grapheme-boundary walks to the prefix without parallel `Vec<usize>` offset
  grids, using a byte GB3 shortcut when the probe through the budget is pure
  ASCII and a zero-allocation forward boundary cursor otherwise. Word
  segmentation reads at most two non-WB4 codepoints of right context rather
  than scanning a giant word to the document's end. Sentence segmentation
  scans only a slice extending one char past the last in-budget
  cluster boundary; SB8's right-context resolution may look further only when
  a candidate terminator break's lookahead crosses that slice, stopping at
  the first SB8-significant character, so an unterminated lowercase tail
  resolves inside the bounded prefix. `truncate_to_grapheme_bounds`
  and `truncate_ellipsis` share the ASCII shortcut in
  `last_grapheme_byte_within`. `tests/chunk_truncate_alloc_scaling.rs` pins
  near-full ASCII chunking and truncation under 2 bytes per input byte on
  a 1 MiB fixture (versus the former 16-byte-per-codepoint grid), and pins
  equal allocation for a 64-codepoint budget over 4 KiB and 2 MiB ASCII
  inputs so small-budget truncation allocation stays independent of the
  unread tail.

The line and paragraph twins are byte-level scans: `memchr2` hops between
break bytes behind an 8-byte inline density window (dense break runs never
pay a hop), with a per-codepoint fallback for non-ASCII segments and ASCII
certification batched as one 4 KiB stride per ~50 segments. That structure
trades a small constant against the simpler whole-text `is_ascii` gate on
pure-ASCII densities and wins big on the shapes the gate leaves unguarded
(the gate has no density guard, and one non-ASCII byte forfeits an entire
document to the per-codepoint decoder):

| input (12 MiB) | `is_ascii`-gated scan | windowed scan |
|---|---|---|
| `chunk_by_lines`, prose | ~0.4 ms | ~0.45 ms |
| `chunk_by_lines`, log corpus (~80 B/line) | ~1.2-1.3 ms | ~2.2 ms |
| `chunk_by_paragraphs`, log corpus | ~1.3 ms | ~1.5 ms |
| `chunk_by_lines`, break soup (break unit every ~2.5 B) | ~42 ms | ~10 ms |
| `chunk_by_paragraphs`, break soup | ~54 ms | ~22 ms |
| `chunk_by_lines`, one non-ASCII byte anywhere | ~7.6 ms | ~0.46 ms (~16x) |
| `chunk_by_lines`, CJK-dense (every segment non-ASCII) | ~20 ms | ~21 ms |
| `chunk_by_paragraphs`, CJK-dense | ~9 ms | ~12 ms |

Outputs are differential-pinned identical across every one of these shapes;
the wall contracts gate in `tests/test_performance.py`.

## Random generation

Measured on the dev box (Apple Silicon, quiet; min-of-25 after warm-up,
`tests/test_performance.py`'s microsecond cells; criterion's
`benches/random.rs` for the bench-side rows):

- The length-first refactor moved `random_hex`/`random_b64url` onto the
  char-sampling engine (`random_string`/`random_b62`'s own), and the
  honest consequence is a measured engine-class change, not a tuning: the
  engine draws one u64 (8 stream bytes) per output character where the
  old byte-fill+encode spellings consumed 0.5–0.75 bytes per character.
  The new spellings' walls are b62-identical (criterion: hex 4.2µs for a
  32-char key where b62 takes 4.4µs for a 22-char id; 4.25ms vs 2.13ms at
  the 64 KiB-class rungs) and sit ~3.5x over the stdlib byte-fill+encode
  expressions at real token sizes (4.3µs vs 1.2µs for a 32-char hex key —
  both sides one syscall from the floor) and ~8–15x at bulk sizes
  (131072-char hex 4.1ms vs `secrets.token_hex(65536)` 268µs; 87382-char
  b64url 2.7ms vs `secrets.token_urlsafe(65536)` 339µs). tors no longer
  wins these wall races and the ledger says so instead of thresholding
  around it: the measured value of the tors spelling is the GIL release
  (the generation cell in `tests/test_gil_release.py`: a 2 MiB hex draw
  holds the loop's worst heartbeat gap to ~11ms, the ping floor), the
  seeded determinism, and the uniform-per-character contract itself —
  every position unconstrained at any length, which the byte-fill
  spellings could not offer (odd hex lengths, non-multiple-of-4 b64url
  lengths, unconstrained final characters). At token sizes the call is
  still microseconds; at bulk encodable-material sizes, the stdlib
  byte-fill expressions are the faster tool and nothing here pretends
  otherwise.
- The size ladder (criterion, characters emitted): `random_hex` ~4.2µs at
  32–128 chars (the syscall floor), 16.8µs at 512, 66.6µs at 2048, 4.25ms
  at 131072; `random_b64url` 4.6µs at 22, 14.8µs at 342, 46.1µs at 1366,
  2.96ms at 87382; `random_b62` (the same engine, length-first all along)
  4.4µs for a 22-char id, 33.8µs at 1 KiB, 2.13ms at 64 KiB chars —
  reconfirmed unchanged by the refactor.
- `uuid4` full path (fresh `SysRng` fill + builder + format) vs the uuid
  crate's own `Uuid::new_v4()`: ~parity, 1.03µs vs 1.01µs — the byte path
  the refactor did not touch — and that comparator is itself
  getrandom-per-call in uuid 1.26 (verified in its source; the
  thread-cached engine is the separate opt-in `fast-rng` feature), so the
  pair measures tors's wrapper tax over the crate's equivalent: zero.
- `uuid7`: 0.89µs (re-confirmed 0.9–1.0µs by the wall cells; the recorded
  band is 0.79–0.9µs). Against `uuid_utils` (the Rust-extension
  incumbent, measured in a throwaway venv on the same box and interpreter,
  3.14.7): `uuid_utils.uuid7` (native object return, process-local
  counter engine) 0.04µs and `uuid_utils.compat.uuid7` (str return) 0.21µs
  — 4-20x faster than tors, bought with exactly the statefulness tors
  declines: a process-local monotonic counter (no syscall per call) where
  tors draws fresh OS entropy per call for the family's fork-safety
  contract. A strictly-monotonic counter is also a different uniqueness
  promise (see docs/api.md's uuid7 boundary note); pick the product
  promise, not just the number.

## Object content hashing

`content_hash` vs the full stdlib spelling
(`sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()`)
is a measured dead heat at every scale over the records corpus
(`tests/test_performance.py`, min-of-N):

| size | tors | stdlib | ratio |
|---|---|---|---|
| 64 KiB | 0.20ms | 0.21ms | 0.97 |
| 1 MiB | 3.38ms | 3.37ms | 1.00 |
| 12 MiB | 41.87ms | 41.79ms | 1.00 |

Both sides do equivalent work (CPython's C encoder builds the canonical
string in one GIL-held pass, then pays `str.encode` and a released-GIL
`sha256`; tors pays a GIL-held walk into an owned tree plus a detached
emit-and-hash), so no wall win is asserted anywhere on this surface. The
value is the GIL release — the stdlib holds the loop for `json.dumps` +
`str.encode`, inline ratio 1.00-1.02 in every sample against tors's
0.45-0.60 at 12 MiB (`tests/test_gil_release.py`) — and the byte-exact
parity contract. The detached half (emission + SHA-256) benches at
~870 MiB/s on the records corpus and ~786 MiB/s on an escape-heavy
every-codepoint corpus (`benches/canon.rs`): the full `ensure_ascii`
escape table costs ~10% over raw-run copying.

## List returns have a cost at scale

The list-returning functions marshal one tuple per item under the GIL, and
most of them still do it in one uninterrupted pass: `sentence_bounds` (the
sparser list returns' measured stand-in at 170,037 sentences over the same
12 MiB prose, ~1/22nd the word segment count), `find_patterns` (worst gaps
171.0-174.7 ms of 214-224 ms walls at 1.28M matches, ratio 0.76-0.80),
`diff_opcodes`, and most of the chunking family's list APIs. The `_iter` twins
(`word_bounds_iter`, `find_patterns_iter`, `chunk_text_iter`, and friends)
exist for the retention that costs: the same sequence, streamed, each
`__next__` holding the GIL for one tuple without retaining a Python tuple list.

`word_bounds`, `grapheme_bounds`, `chunk_markdown`, the report span/sentence
dict lists (`CompiledRedactor.find_spans` / `find_spans_folded` /
`scrub_report`, `scrub_pii_report`, `scrub_secrets_report`, `highlight`,
`ground_sentences`, `grounding_report`), and the fold-family marshalling share
the chunked marshalling instead: large lists are built in chunks that
periodically release the GIL (roughly every 7 ms), keeping a concurrent event
loop responsive while the list is constructed (pinned in
`tests/test_gil_release.py`). PII and secret report span names are static
`&'static str` values, so those spans pay no owned `String` allocation per
span.
The O(spans) tuple
construction itself does not get cheaper (`word_bounds` on 12 MiB of prose
still produces 3.67M spans), and one GIL-held cost remains that no chunking
can spread, belonging to the caller rather than the call: CPython frees a
dropped multi-million-span list in a single GIL-held pass whichever thread
drops it. When teardown pauses or peak memory matter for the bounds reporters,
use their `_iter` twin, which never builds the list. The iterator computes the
native bounds vector eagerly at construction in one GIL-released pass and keeps
it at 16 bytes per span, avoiding the list API's Python tuple memory and list
construction. An arbitrary chunk boundary is not a fresh UAX #29 text
start; resuming there would require lookback context.

The whole-ASCII fast path in the Rust core (a per-byte GB3 boundary check
instead of the general Unicode walk) is a core-pass optimization only.
`benches/text.rs` tracks end-to-end Rust-core throughput on `prose`,
`decomposed`, and `crlf` inputs; at the Python boundary, O(spans) tuple
construction dominates the native pass by an order of magnitude, so the ASCII
shortcut does not noticeably move Python-visible wall time.

## Snippet grounding (`highlight`)

`highlight`'s wall is linear in the chunk (tokenization + the anchor walk
dominate; the ROUGE-W DP is capped at 64 candidates with query-bounded
rows), so the numbers that matter are the shapes a search surface calls:
a 60-token query against chunks of 500 / 2k / 10k tokens (criterion,
`benches/grounding.rs`, Linux dev box, 100 samples; the ratio gates are
`tests/test_grounding_performance.py`):

| chunk (tokens) | Latin | CJK |
|---|---|---|
| 500 | ~0.38 ms | ~0.36 ms |
| 2 000 | ~1.2 ms | ~0.64 ms |
| 10 000 | ~5.4 ms | ~2.6 ms |

Two reference points on the same box: a no-overlap query (zero anchors —
the tokenization floor, no DP) at 2k tokens is ~0.9 ms, and the dense
adversarial cell (every token an anchor, 7k tokens) is ~4.1 ms — the
candidate cap holds the selection's cost independent of match density.
CJK's per-character tokens cost less than Latin words at the same nominal
token count (single-codepoint tokens, no fold branching) despite ~3x the
UTF-8 bytes. A 2k-token chunk — the per-hit shape a RAG search calls —
sits at the ~1 ms thread-hop boundary, which is why `tors.aio.highlight`
exists.

`tests/grounding_alloc_scaling.rs` pins the bounded-work guarantees with
thread-local allocation accounting: tokenization makes no further allocations
past `MAX_TEXT_TOKENS` and `MAX_QUERY_TOKENS` for Latin and CJK inputs, fuzzy
window matching does not materialize a `DiffOp` vector per window, and the
grounding report's optional query path reuses the prepared text and sentence
spans without a second tokenization.

The allocation ledger cannot distinguish stopping from scanning a tail that
produces no tokens: tokenization yields borrowed slices and the per-segment
scans allocate nothing, so a regression that keeps walking the unread tail
while suppressing emission and folding would keep the same allocation counts.
Complementary thread-CPU scaling cells in `tests/test_scaling_pins.py` cover
that gap. For both Latin and CJK they compare inputs at roughly 2x and 64x
`MAX_TEXT_TOKENS` (through a non-matching `highlight`, before lazy sentence
segmentation) and queries at roughly 2x and 64x `MAX_QUERY_TOKENS` (through
`ground_sentences`), with a 3.0x gate: capped work measures 0.92-1.05x across
ten pairs, while walking the unread tail measures ~12-13x for Latin and
~23-26x for CJK. `tests/test_ground_sentences.py` also pins a ~10 MiB Latin
query against a tiny query through `ground_sentences`.
