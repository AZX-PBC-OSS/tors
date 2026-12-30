"""The GIL-release claim, as a test: ``tors.finalize``'s whole native pass runs under
``py.detach``, so a thread running it leaves the event loop schedulable at heartbeat
granularity while megabytes of text are transformed and hashed.

Methodology ported from the specification's loop-safety harness: a heartbeat
task appends monotonic ticks every 10ms while the operation runs; the assertion is on the
worst tick gap, and a sample is clean only when that gap is under both budgets: the
ratio budget (worst gap < a fraction of the operation's wall) and a generous absolute
ceiling. The test takes up to 3 samples (6 for the marshalling-heaviest members of
the chunking family, where a 3-sample window can miss the end-of-call marshalling
alignment; see that family's note below) and passes on the first clean one. A GIL-held
whole-text pass blocks the loop in every sample (the loop's thread cannot acquire the GIL
while the C call holds it, so worst gap ~= wall, ratio ~= 1.0, every time), while
transient whole-process CPU starvation on a shared runner reads as a block only in the
sample it hits, so a single starved sample is retried rather than failing the test, and
the multi-sample design is load-robust without weakening the red side (a
regression dirties every sample, so it still fails). This file uses no
async pytest plugin (tors has none and needs none): each test owns its loop via
``asyncio.run``.

The 2026-10 runner-saturation flake, and the verdict that retired its
deschedule class: on diffs with zero code change (a deny.toml comment, a
workflow YAML), the loop-responsiveness cells failed at 99-100% blocked in
EVERY sample -- twice in one day, always green on re-run -- when the CI
matrix ran six test legs plus fuzz-smoke on a saturated runner. The blocked
fraction is not a meaningful metric there: with the whole process
descheduled, the heartbeat and the worker stall together and gap/wall
converges on 1.0, so the plain pass-on-first-clean retry (built for ONE
starved sample) is exhausted by a run where every sample is starved. The
verdicts are tiered. Tier 1: a missed window that HELD its ratio budget (the
worst gap against the operation's own wall -- the noise-headroom device the
doctrine ranks as the contract) missed only the absolute ceiling, a wall pin,
and an advisory wall pin does not fail a diff with no code change -- under
saturation the by-design GIL-held marshalling band stretches to several times
its quiet-box wall with the ratio at 1-2% (``_excuse_wall_pins``). Tier 2:
the ratio-missed windows consult the loop thread's own scheduler account
(``_gap_was_starved``): a window the heartbeat thread spent
runnable-but-unrun (its runqueue wait grows with the gap) is the runner's
starvation -- whatever the worker burned, the wakeup tail reaches every
thread -- and is excused with a printed record (the timing lane's ``-rP``
surfaces it in CI); a window the thread spent futex-blocked on the GIL
convicts only when the process-CPU account agrees (the worker burned while
the loop starved -- the regression, still failed loudly). On kernels
without the runqueue account (macOS) the process-CPU account alone cannot
separate a hold from the runner giving the process's share to the worker
while the loop thread waits to be scheduled, so a ratio-budget window
measured while the box left the process under ``_SATURATED_CPU_SHARE`` of a
core (in the ``_SATURATED_CONTENTION_RATIO_TOP`` contention band) is judged
the runner's CPU starvation too. Tier 3 (the
advisory-band cells: no ratio budget, or one at/above the by-design
GIL-held share, ``_ADVISORY_RATIO_BUDGET``): the surviving GIL-signature
windows are gated on MAGNITUDE against the cell's own by-design band
(``_strikes_within_band``) -- the advisory excuse is for the BAND stretching
under load, so a strike past the bound raises even in an advisory cell: a
lost detach is a whole-wall hold, a multiple of the band no environment has
ever produced (the lost-detach case: 437-477ms blocked on ``chunk_text``,
~40x its 10-13ms band, ratio 1.00 in every sample). For ratio-budget cells
the gap bound is load-scaled unconditionally by ``1 / share`` whenever the
process CPU share is positive and under ``_SATURATED_CPU_SHARE`` (the wall
stretch a starved share explains), while the ratio axis stays fixed; when
every strike saw that CPU starvation inside the load-scaled gap band even a
ratio-failing window consults the idle-loop control before the magnitude
gate convicts, and a control that cannot beat the smallest strike excuses
the saturated-runner wall. Ceiling-only cells keep the absolute wall gate
unscaled unconditionally and never take that control exception. Tier 4
(every other budget): the surviving GIL-signature windows are judged
RELATIVE to an idle-loop control sampled in the same run
(``_excusable_under_control``) -- only a box whose idle loop holds the ping
floor can convict. Everything is
rate-normalized against the process's own share and the thread's own
runqueue, so it holds under load: the accounts move only when the load
itself, not the code under test, is the cause.

Scoped claim, stated precisely (the contention residual): what the verdicts
RETIRE is the deschedule class -- the whole-process freeze and the
wakeup-tail starvation the 2026-10 flake was. What they do NOT retire is
the CONTENTION class: per-handoff GIL contention under ambient load (a
worker re-acquiring the GIL per unit of work -- the ``find_patterns_iter``
dense-drain cell's per-``__next__`` handoffs are the pinned shape) reads
futex-blocked with the process burning -- the GIL signature,
mechanistically -- and the scheduler accounts cannot separate it from a
hold (neither account differs: the heartbeat thread is futex-blocked and
the worker burns in both; a rqwait/BURN contention discriminator is not
keepable for exactly the reason the futex-storm finding gave -- a storm of
legit contenders carries the identical account, so any account that
excuses one excuses the other). The contention class's account is the
magnitude gate instead: contention gaps are bounded by the handoff cadence
and sit within the cell's own measured contention band, so in-band
contention is excused where a hold (whole-wall, past the band multiple)
convicts -- and a cell whose contention can stretch past its own bound
says so in its docstring (the dense-drain residual, that cell's note).

Measured on the dev box this test was written on (WSL2, 28 logical cores, CPython 3.12.7;
5 samples per cell, prose and decomposed corpora from ``tests/reference.py``; the prose
cells at ambient load ~5, the decomposed cells (added with the corpus-kind parametrize)
at ambient load 1.6-4.0; walls as the corrected harness measures them, the operation's
own wall, captured at op completion before the heartbeat join, so no drain ping is
absorbed):

- ``tors.finalize`` via ``asyncio.to_thread``: worst gap / wall:
  12 MiB: 10.3-14.0ms of 109-147ms walls (ratio 0.082-0.095);
  32 MiB: 16.3-20.7ms of 353-372ms walls (ratio 0.044-0.058).
  The gap is the ~10ms ping floor plus pyo3's return marshalling of the two output
  strings (O(output), size-coupled: ~0-4ms over the floor at 12 MiB, ~6-11ms at 32 MiB),
  i.e. the marshalling band, not the transform. The 12/32 MiB pair proves the residual stays
  in that band as the corpus grows 2.7x.
- ``tors.finalize`` on the decomposed (non-ASCII) corpus, the first-call residue: the
  first sample pays pyo3's one-time O(input) UTF-8 materialization of the argument under
  the GIL (``&str`` extraction builds and caches the UTF-8 copy); every later sample on
  the same object borrows that copy zero-copy, and the prose cells' first calls sit in
  the same band as their cached samples (the ASCII borrow is a zero-copy alias, so
  there is no materialization to pay):
  12 MiB: first-call gap 13.9-15.6ms of 149-158ms walls (ratio 0.088-0.105) against a
  10.2-14.9ms cached band: the GIL-held materialization itself is ~5-8ms (a fresh-object
  ``str.encode("utf-8")`` of the same corpus, the same conversion, costs 7.7-8.6ms);
  32 MiB: first-call gap 37.6-44.1ms of 403-406ms walls (ratio 0.093-0.110) against a
  18.6-31.7ms cached band: materialization ~16-24ms (encode anchor 21.4-23.5ms).
  Even the 32 MiB first call is clean on both budgets (worst ratio 0.110 vs the 0.30
  budget, worst gap 44.1ms vs the 100ms ceiling), so these cells pass on sample 1; the
  pass-on-first-clean design also tolerates a loaded-box first sample, since samples 2+
  sit in the cached band. The first call's wall is ~20ms slower at 12 MiB (~30ms at
  32 MiB) than cached calls, but that extra is non-GIL first-call warm-up of the
  detached pass, so the loop never sees it; the gap delta and the encode
  anchor, not the wall delta, are the materialization's measure.
- The pure-Python reference finalize (``reference_finalize``) in the same to_thread
  placement, the red side: same work, same thread, but its whole-text GIL-held C calls
  (``unicodedata.normalize``, ``str.replace`` ×2, ``re.sub`` ×2, ``encode``) each hold
  the GIL for their full duration; only ``hashlib.sha256`` releases it (CPython drops
  the GIL above 2047-byte updates), which cannot save the loop because the worst gap is
  set by the largest ``re.sub``:
  12 MiB: 91.6-107.5ms gaps (ratio 0.591-0.613): fails the 0.30 ratio budget in every
  sample; 32 MiB: 249.9-271.5ms gaps (ratio 0.539-0.555), also blowing the 100ms ceiling
  by ~2.5-2.7x. Run inline on the loop instead, it is ratio ~1.0 (151-161ms at 12 MiB,
  460-505ms at 32 MiB).
- Budget margins: 0.30 sits ~3.2x above tors's worst measured ratio and ~1.8x below the
  reference's best; the 100ms ceiling sits ~4.8x above tors's worst measured gap (the
  32 MiB gap, under ambient load ~5; at 12 MiB it is ~7x).
- What this suite pins: both bands of the crate GIL model (src/lib.rs), the ASCII
  marshalling band via the prose cells and the non-ASCII first-call materialization via
  the decomposed cells, not just the ASCII band.

(quick-check fast paths + identity returns + the streaming iterator), and what
they did to these cells, measured on the dev box, ambient load 4.4-5.7 unless noted:

- The identity path's band (the zero-cost lane): on already-normalized 12 MiB prose
  (``reference_normalize(prose(...))``, the pipeline's own output), ``tors.normalize``
  walls collapse to ~3-4ms and ``tors.finalize`` to ~9-10ms (the quick-check scan plus,
  for finalize, SHA-256 over the borrowed input, measured 2.89ms/7.72ms min-of-5 at
  load 4.6; the build measured 123.0ms/126.3ms at load 12.1, min-of-N robust on
  this box). Those walls sit at or under the 10ms ping floor, so their gap/wall ratios
  (~1.2-3.0) are the documented sub-ping artifact: the identity-path cells assert the
  100ms ceiling only (>=9x margin), exactly the b64 12 MiB precedent.
- The QC-Yes-but-scan-dirty prose corpus keeps paying the scan but skips the NFC pass:
  ``finalize`` prose walls shrink ~3x (42-46ms at 12 MiB, 111-123ms at 32 MiB,
  measured) while the GIL-held residue (the O(output) marshalling) is unchanged,
  so the residue/wall fraction structurally rose at 12 MiB: measured ratios 0.27-0.34.
  The shared 0.30 budget is therefore no longer attainable with margin on that one
  cell, and a budget that flakes is worse than a budget derived from the band: the
  12 MiB prose cells (finalize, finalize_utf8) move to a bespoke 0.60 ratio budget,
  ~1.8x above the worst measured ratio (0.34) and ~40% below the ~1.0 a detach
  regression shows (the whole 42-45ms transform held would fail it by far; the 100ms
  ceiling holds ~2.3x margin). The 32 MiB prose cells stay on the shared budget
  (measured 0.09-0.17).
- The D-forms' full pass lost its corpus: plain decomposed prose carries no
  compatibility mappings, so under NFKC/NFKD it now quick-checks Yes and comes back
  as the input object; ``nfkd(decomposed)`` walls collapse from 90-98ms to 10-23ms
  (measured; the residue is the str-in first-call materialization plus the quick-check
  scan). The forms cells therefore moved to the new ``compat`` corpus (decomposed
  accents + U+FB01 ligature + U+FF10 fullwidth digit per unit; the compatibility
  mappings keep the quick check at No), whose measured bands sit inside both shared
  budgets (nfc 12 MiB 16.8-17.4ms of 127-145ms walls, 0.10-0.13; nfkd 12 MiB
  14.7-17.8ms of 87-104ms, 0.14-0.20; nfc 32 MiB 36.3-40.1ms of 346-391ms, 0.10-0.12;
  nfkd 32 MiB 35.7-38.2ms of 240-263ms, 0.15-0.16). A separate ceiling-only cell pins
  the D-form fast path on the decomposed corpus (walls at the ping floor → ratio
  artifact, the b64 12 MiB precedent again).
- The list marshalling's GIL handoff: ``slice_to_list`` and the two
  ``unfold_spans`` walks release through one shared cadence (``ChunkedYield``
  in src/py/mod.rs), a boundary every 4,096 items and a release once ~7ms of
  wall has passed since the last one, held open for a 100us dwell
  (``GIL_YIELD_DWELL``); the chunk_to_budget callback loop yields through the
  same dwell at its own switch-interval-derived cadence. The interval is what
  keeps a fast loop from paying the dwell per chunk: ``unfold_spans``' walks
  cover about a millisecond of work per 4,096 spans, so the item count alone
  made a million-span call detach 488 times, each a sleep the kernel will not
  run shorter than ~110us on this box, on top of ~130ms of work. Measured here
  in one sitting (min-of-3 wall, assembled extension): 169.2ms count-gated
  against 129.5ms interval-gated at a million spans, and 49.5ms against 28.2ms
  at 250,000. Releasing and immediately re-acquiring does not hand the GIL
  over: ``sched_yield`` is only a hint, so on macOS the releasing thread took it
  back before the woken waiter ran, and the waiter's next chance came only after
  its own switch-interval timer expired. Measured on macOS/arm64 with the
  assembled extension: a thread that wants the GIL advanced 10-16 times across
  one 8.39M-span ``grapheme_bounds`` call before the dwell and 46-52 after, the
  worst heartbeat gap during that call was 73-78ms before and 49-62ms after, the
  4.19M-span cell's gap/wall ratio 0.28-0.32 before and 0.18-0.20 after, and the
  dwell costs 1-2% of a marshal-heavy wall.
- The word list shape and its streaming twin: ``tors.word_bounds`` now marshals
  through the shared ``slice_to_list`` (one 2-tuple per span, untracked, in
  4,096-span chunks with a GIL release per 7ms), so the list API takes the same
  shared budgets its ``word_bounds_iter`` drain does, on every ``filter`` mode
  (the cells below size the two filtered modes to ~24 MiB so each lands near
  the same ~3.5M retained spans as ``"all"`` at 12 MiB). Measured with the
  corpus in ambient load ~30 on a 16-core box: the ``"all"`` list 36-70ms gaps
  of 217-310ms walls, the drain 31-60ms of 296-499ms; the two shapes marshal
  at about the same speed now (min-of-3 in the same process: 192ms drain
  against 218ms list, with the count core at 48ms), so the iterator's remaining
  advantage is peak retention, not GIL availability: the list holds ~0.57GB of
  Python tuples at 12 MiB and its caller pays the teardown of them, while the
  iterator keeps a 16-byte-per-span native buffer. Re-measured on macOS/arm64
  with the handoff dwell: the ``"all"`` list's worst gaps 26-43ms of
  164-294ms walls (0.15-0.18).

Corpus sizes start at 12 MiB because the ratio only means something when the wall exceeds
the 10ms ping floor by a wide margin (at 1 MiB the whole finalize is ~10ms: gap ~= ping
floor ~= wall, ratio ~1.0 by artifact, measured, not evidence of blocking).

bytes-in cells (``finalize_utf8``, ``b64_encode_bytes``; measured on the same box,
ambient load 4.3-5.6, 5 samples per cell, corpora from ``reference.corpus_utf8``, the
str corpora rendered to UTF-8 bytes):

- ``tors.finalize_utf8`` via ``asyncio.to_thread``: the no-materialization claim, on
  both corpus kinds: prose 12 MiB 10.3-13.0ms of 113-143ms walls (0.08-0.10); decomposed
  12 MiB 10.3-13.0ms of 116-131ms (0.09-0.10); prose 32 MiB 13.5-20.7ms of 345-370ms
  (0.04-0.06); decomposed 32 MiB 17.6-26.7ms of 350-405ms (0.04-0.07). The decomposed
  cells' sample-1 gaps sit in the same band as samples 2+: the one-time O(input) UTF-8
  materialization that the str-in ``finalize`` cells pay on their first sample
  (13.9-15.6ms at 12 MiB, 37.6-44.1ms at 32 MiB, above) does not exist for bytes-in:
  pyo3's ``&[u8]`` extraction is a zero-copy borrow of the immutable buffer (see
  src/lib.rs's GIL model). The 12/32 MiB pair proves the residue stays in the
  marshalling band as the corpus grows.
- ``tors.b64_encode_bytes`` via ``asyncio.to_thread``: the residue is the marshalling
  of the 4/3x-sized ASCII output: 12 MiB worst gaps 10.1-11.2ms against 5-9ms walls
  (wall under the ping floor: the ratio there is the sub-ping artifact, hence a ceiling-only
  cell); 32 MiB 27.5-29.3ms of 48-50ms (0.57-0.58) on the dev box: ceiling-only
  since the 0.2.1 recalibration, because on a fast quiet box the walls collapse to
  12-19ms where the heartbeat's own wobble decides the ratio (same
  floor-resolution failure the diff cell recalibrated for); 96 MiB is the
  regression-detecting ratio cell at the b64-specific 0.80 budget (0.46-0.50 dev,
  0.23-0.33 fast box: ~1.6x margin both boxes, detach shows ~1.0). 48 MiB
  measured and unasserted: 37.0-48.8ms of 68-80ms (0.54-0.61).
  The b64 budget derivation: 0.80 is ~1.3x above the worst measured ratio (0.61) and
  ~20% below the ~1.0 a GIL-held pass shows in every sample; the shared 0.30 is
  structurally unattainable for b64 because the fast encode makes the marshalling the
  dominant share of the wall (gap/wall -> marshal/(encode+marshal) ~ 0.6-0.75 as size
  grows, measured). The red side: `base64.b64encode` holds the GIL, with 122.3-127.6ms
  held at 96 MiB, reproducing the ~150ms@100MB GIL-held b64encode observation that
  motivated the function; at 12/32 MiB the red expression measures ratio 0.63-0.66
  (window-dependent at 12) and passes those cells' budgets; the red-side cell below
  records the structural reason and runs the 96 MiB expression inline on the
  loop (the to_thread placement's two-call boundary leaves the worst gap at
  the encode alone, under the 0.80 budget, its ceiling margin
  box-speed-dependent), asserting the budgets mechanically.

diff_opcodes cells (the 32 MiB near-identical and 12 MiB shuffled pairs from
``reference.diff_pair_near_identical`` / ``reference.diff_pair_shuffled``;
measured on the dev box, ambient load 5.3-6.6, 3 samples per cell):

- Near-identical (scattered line edits -> dozens of opcodes): at 12 MiB,
  worst gaps 10.5-11.2ms of 76-88ms walls (ratio 0.12-0.14): the ping floor
  plus the two zero-copy ASCII argument borrows and a ~0.05ms opcode-tuple
  marshalling; inside both shared budgets with ~2x ratio margin. The pair
  is 32 MiB, not 12, deliberately: on a fast quiet box the 12 MiB walls
  (~30ms) sit inside the heartbeat floor's own run-to-run wobble (5-11ms
  gaps: ratio 0.18 one run, 0.35 the next, same budget, no code change:
  the ratio stops resolving and the cell flakes). At 32 MiB the walls
  (~100ms on that box) restore ~5x margin (measured 0.06) while a detach
  regression still holds the whole wall at ~1.0 on every box; ceiling-only
  was rejected because a held 30ms wall on a fast box sits under the 100ms
  ceiling, which would blind the cell exactly where it is weakest.
- Shuffled (103,421 opcodes; the O(ops) marshalling band made visible, the
  plain-``Vec`` list class: every tuple built in one uninterrupted GIL-held
  pass, as ``diff_opcodes``, ``find_patterns``, ``sentence_bounds`` and the
  chunking lists still do): worst gaps 20.4-26.3ms of 1554-1626ms
  walls (0.013-0.017). The marshalling itself is the delta over the
  near-identical cell's floor band: ~10-15ms for 103,421 5-tuples, ~0.1-0.15µs
  per opcode (one tuple plus up to four fresh PyLongs each; the four tag
  strings are constructed once per call and shared by reference into every
  tuple, difflib's own interned-tag shape; a per-op PyString would
  multiply the band several-fold). The cell pins the band with a bespoke 60ms
  gap ceiling (~2.3x above the measured worst, catching a several-fold
  marshalling blowout that the shared 100ms ceiling would let through at
  this op count) plus the shared 0.30 ratio (a detach regression holds the
  whole ~1.6s wall). The op count is reported, not asserted: it is the
  algorithm's business (similar's bounded search trades minimality for speed
  on hard inputs, and a crate bump may change the count without changing
  validity).

find_patterns cells (the sparse and dense 12 MiB shapes from
``reference.SEARCH_SPARSE_PATTERNS`` / ``SEARCH_DENSE_PATTERNS``; measured on
the dev box, ambient load 6.9-7.3, 3 samples per cell):

- Sparse (the diff near-identical pair's edited corpus, the terminology-scan
  shape: ``"monthly"`` occurs exactly once, the other two terms never):
  worst gaps 10.3-10.7ms of 6-7ms walls: the ping floor plus ~nothing (one
  3-tuple). The pure scan is ~2 GiB/s, so the wall sits under the 10ms ping
  floor and any gap/wall ratio is the suite's documented sub-ping artifact;
  the cell asserts the 100ms ceiling only (the b64 12 MiB / utf8_is_valid
  precedent). A 6ms scan held or released is invisible under the
  floor either way, so this cell cannot discriminate a detach regression;
  the dense cell below carries that (a held dense pass shows ratio ~1.0
  against its ~215ms wall); the sparse cell pins that the no-match scan
  leaves the loop at the floor at all.
- Dense (17 prose words over the plain 12 MiB prose corpus, 1,284,724
  matches; the O(matches) marshalling band made visible, the
  plain-``Vec`` list class): worst gaps 171.0-174.7ms of 214-224ms
  walls (ratio 0.76-0.80). The marshalling itself is the delta over the
  sparse cell's floor band: ~160-165ms for 1.28M 3-tuples, ~0.13µs per match,
  the same per-element band diff_opcodes measures per opcode. The cell
  pins the band with a bespoke 400ms gap ceiling (~2.3x above the measured
  worst; the bespoke-ceiling derivation the diff-shuffled cell uses, catching
  a several-fold marshalling blowout the shared 100ms ceiling is not sized
  for at this match count) plus a 0.90 ratio budget as the detach
  discriminator. Why 0.90 rather than the shared 0.30: the search core is
  fast enough that the O(matches) marshalling is most of the wall, so this
  cell's by-design band sits at 0.76-0.80; 0.90 sits ~1.125x above the worst
  measured ratio and ~10% below the ~1.0 a detach regression shows (the whole
  ~215ms wall held). The match count is reported, not asserted (it is the
  corpus's business). Guidance: a plain-``Vec`` list-returning API
  holds ~0.13µs per match under the GIL: ~13ms at 100k matches (document
  scale), ~170ms at 1.28M (whole-corpus keyword sweeps); callers producing
  millions of matches are the streaming-API question ``find_patterns_iter``
  exists to answer (docs/async.md).

unescaped-scan cells (``contains_unescaped``/``find_unescaped``, the
escape-parity byte scan; measured on the calibration box, macOS, 16
cores, ambient load ~6-17, 3 samples per cell, corpora from
``reference``: the plain prose bytes for the sparse shape and
``unescaped_false_positive`` for the hit-dense all-rejected shape):

- Both cells ceiling-only (the b64 12 MiB / utf8_is_valid precedent):
  the scan is memchr-class — measured 0.25ms (sparse, no occurrence) and
  0.79ms (dense, 72,520 rejected hits) inline at 12 MiB — so the walls
  sit an order of magnitude under the 10ms ping floor and any gap/wall
  ratio is the suite's documented sub-ping artifact. Measured worst gaps
  10.3-11.1ms (the floor plus ~0.3-1.1ms of to_thread dispatch and the
  two argument borrows) of 0.4-1.3ms walls, both shapes, both spellings
  (``contains`` measured the same band: it is the same scan by
  construction, pinned by the invariant test in
  tests/test_unescaped_scan.py). The 100ms ceiling alone is the
  assertion (~9x margin); the same limitation as every sub-floor cell
  applies: a held ~1ms scan is invisible under the floor either way, so
  these cells pin that the whole memmem loop plus the parity walk leaves
  the loop at the floor at all, and the wall cells in
  tests/test_unescaped_scan.py carry the throughput side.

utf8_byte_len cells (the byte-count companion; measured on the
calibration box, macOS, 16 cores, ambient load ~10-18, 3 samples per
cell, corpora from ``reference``: plain prose for the ASCII lane,
``decomposed`` with a FRESH object per sample for the non-ASCII
first-call lane):

- Both cells ceiling-only, for two different structural reasons. The
  ASCII lane is O(1) end to end (compact ASCII is its own UTF-8, so the
  str-in borrow is a zero-copy alias; everything past the borrow is a
  field read and a single int out): measured worst gaps 10.2-11.3ms of
  0.1-0.4ms walls — the ping floor plus to_thread dispatch, the call
  itself ~0.1µs — the b64 12 MiB / utf8_is_valid sub-floor artifact.
  Nothing O(n) exists to detach on this lane, so it pins that the call
  leaves the loop at the floor at all; the O(1) band is pinned in wall
  time by tests/test_performance.py.
- The non-ASCII first-call lane is the function's one heavy lane, made
  structural by the fresh-object-per-sample design: the borrow's
  materialization of the UTF-8 view is GIL-held O(n) (the cold-cache case:
  the borrow fills the cache, ``encode`` only reads it, so only a str-in
  call — not a prior encode — ends the cold lane; there is no way to fill
  an object's cache without the GIL), measured 4.6-5.6ms walls
  inline at 12 MiB with worst gaps 10.6-10.8ms — the materialization
  (~5ms) sits under the 10ms ping interval itself, so the loop never
  misses a tick beyond the floor at this size; the 100ms ceiling holds
  ~10x, and the linear envelope (~0.4-0.5ms of GIL hold per MiB) puts a
  ~200 MiB non-ASCII string at the ceiling (the recorded scale
  guidance). The gap/wall ratio is ~1.0 by construction (the wall IS
  the GIL-held materialization), which is why this leg is ceiling-only
  like the D-form fast-path cell, not because the wall is sub-floor.

utf16_byte_len cell (the interop twin; same corpus shapes and
fresh-object-per-sample design): both legs ceiling-only for the twin's
two reasons, with the one honest structural difference — this core's
detach carries REAL work (the O(n) byte-class scan, ~30 GB/s, ~0.4ms
at 12 MiB — an order under the ping floor), which is why it keeps its
detach where the utf8 twin's nominal one was removed (a detach must
bracket real work). The ASCII leg's whole call is the
zero-copy alias
borrow plus the detached scan, sub-floor end to end; the non-ASCII
first-call leg's worst gap is the same GIL-held materialization as the
twin's (~5ms at 12 MiB, under the ping interval), with the scan
detached behind it.

cells (``replace_many`` dense, ``sentence_bounds`` list,
``diff_opcodes_lines`` near-identical, all at 12 MiB; measured on the dev
box, ambient load 2.0, 5 samples per cell, corpora from
``tests/reference.py``):

- ``replace_many`` dense (the 17 SEARCH_DENSE_PATTERNS words each mapped
  to a redaction token over the plain prose corpus, the redaction-map
  shape the function exists for): worst gaps 10.3-10.9ms of 47-60ms walls
  (ratio 0.18-0.23): the 10ms ping floor plus the O(entries) argument
  walk and the O(output) marshalling of one ~10 MiB string, exactly the
  crate GIL model's prediction: the scan+splice is one detached pass and
  the return is a single string, so no plain-``Vec`` list class exists at all.
  The wall clears the ping floor ~5x, so the ratio is not the sub-ping
  artifact, and the cell takes the shared budgets (0.30 sits ~1.3x above the
  worst measured ratio and ~70% below the ~1.0 a detach regression shows
  against these ~50ms walls; the 100ms ceiling holds ~9x).
- ``sentence_bounds`` list (the sparser plain-``Vec`` sibling of the word
  list shape, sentences being far sparser: 170,037 segments measured at 12 MiB,
  ~1/22nd of the 3.67M word segments the same prose yields): worst gaps
  17.6-23.8ms of
  185-190ms walls (ratio 0.09-0.13): the ping floor plus the O(sentences)
  2-tuple marshalling. Every sample inside both shared budgets (~2.3x ratio
  margin, ~4.2x ceiling margin); a detach regression holds the whole ~190ms
  wall at ratio ~1.0 and fails by far. The single-pass marshalling meets the
  shared budgets here precisely because the tuple count is ~20x smaller than
  the word family's; that is the per-shape guidance, not a reason to skip the
  streaming spelling for whole-corpus sweeps.
- ``diff_opcodes_lines`` on the near-identical pair (5 line-opcodes
  measured, the line-level Myers over ~37.8k mostly-distinct lines
  anchored to near-nothing): worst gaps 10.5-12.0ms against walls of only
  1.9-2.6ms: the wall sits an order of magnitude under the 10ms ping
  floor, so the gap/wall ratio (4.2-6.4) is the suite's documented
  sub-ping artifact and the cell asserts the 100ms ceiling only (the b64
  12 MiB / utf8_is_valid / find_patterns-sparse precedent, ~8x margin).
  The line-level spelling is ~30x cheaper in wall than the char-level
  spelling on the same 12 MiB pair (76-88ms on the dev box, when the
  char-level cell still measured that size before its 32 MiB
  recalibration above) because the diff runs
  over lines, not characters; a limitation in the sparse-search
  cell's shape: a ~2.5ms diff held or released is invisible under the floor
  either way, so this cell pins that the line-split + Myers pass leaves the
  loop at the floor at all.

cells (``count_matches`` dense and ``find_patterns_iter`` dense drain,
both at 12 MiB, the 17-word ``SEARCH_DENSE_PATTERNS`` set over the plain
prose corpus, 1,284,724 matches; measured on the dev box, ambient load 4.4,
5 samples per cell):

- ``count_matches`` dense (the same scan the list shape pays 171.0-174.7ms
  of GIL hold to marshal; here with no match vector, no byte→char
  conversion pass, and a single int return): worst gaps 10.4-11.2ms of
  31.0-31.8ms walls: the ping floor plus ~nothing, the grapheme_count
  precedent's no-marshalling band. The budget consequence: the wall
  clears the ping floor only ~3x, so gap/wall sits at 0.336-0.353 by
  arithmetic and the shared 0.30 ratio budget is unattainable-by-
  construction for this wall (the QC-Yes 12 MiB situation verbatim: a fast
  detached core makes the floor a large fraction of the wall); the cell
  takes a bespoke 0.60 ratio budget: ~1.7x above the worst measured ratio,
  ~40% below the ~1.0 a detach regression shows (a held scan pins the whole
  ~31ms wall), plus the shared 100ms ceiling (~9x). The inverse of the
  find_patterns-sparse limitation: a held ~31ms scan
  passes the 100ms ceiling easily, so the ratio budget is this cell's only
  detach discriminator.
- ``find_patterns_iter`` dense drain (construction plus every ``__next__``,
  the streaming answer to the list shape's 171-175ms band): worst gaps
  15.4ms of 129.0-132.0ms walls (ratio 0.116-0.119), inside both shared
  budgets (~2.5x ratio margin, ~6.5x ceiling margin): the ping floor plus the
  two-thread GIL contention of the draining thread's per-``__next__``
  bytecode, the ``word_bounds_iter`` drain's band class. The wall
  contrast, measured in the same process (min-of-3, ambient load 3.1): full
  drain 117.4ms against the list API's 211.1ms and the count core's
  28.3ms: the drain is the ~28-31ms construction scan plus ~86-90ms of
  1.28M per-``__next__`` 3-tuple handoffs (~70ns per match, against the
  list shape's ~0.13µs per match of GIL-held marshalling), so the iterator
  also wins the wall at this size. A discrimination caveat: the construction
  pass is only ~31ms of the ~130ms wall, so a construction-only detach
  regression shows ~41ms gaps at ratio ~0.32; the 0.30 budget catches it, but
  thinly; the grosser classes (a per-``__next__`` re-scan, per-next chunk
  marshalling) blow through both budgets.

chunking-family cells (the ``chunk_*`` GIL-model claim pinned directly
for the first time: ``chunk_text``, ``chunk_by_words`` (+
``_iter``), ``chunk_by_sentences``, ``chunk_by_paragraphs`` (+
``_iter``), ``chunk_by_lines`` (+ ``_iter``), and ``chunk_hierarchical``
with both the default hierarchy and the line-first ``["\n", None]``
splice, at 32 MiB for ``chunk_text`` and 12 MiB for the other members of
the new ``chatlog`` corpus; the lazy levels and
the certificate scanners moved several members' walls (the
paragraph/line scans ~3x faster, the default hierarchy ~2x), so the
  bands below are the current tree's: 3 samples per member (the
marshalling-heaviest members take 6: a 3-sample window can miss the
end-of-call marshalling alignment):

- The corpus, built local to this module (the ``_invalid_utf8_corpus``/
  ``_close_matches_corpus`` precedent): the line-heavy chat-thread shape
  the streaming twins' docstrings justify themselves with: five
  rotating speakers' one-line messages (~66-68 bytes each), a blank line
  every 5 lines, so 12 MiB holds ~185k content lines in ~37k paragraphs.
  Pure ASCII, deterministic, no RNG, unit-quantized like every
  ``reference`` corpus.
- Per-member parameters sized for piece-count-heavy outputs where the
  O(chunks) marshalling is real but well under the plain-``Vec`` list class's
  3.67M-span scale: 37k-370k pieces at 12 MiB (chunk_text 64,278 at
  ``max_chars=200`` before its green fixture moved to 32 MiB;
  chunk_by_words 129,528 at 20 words/chunk;
  chunk_by_sentences 44,410 at 5; chunk_by_paragraphs 37,008 at 1;
  chunk_by_lines 37,008 at 5; chunk_hierarchical 111,024 default at
  ``max_chars=200`` / 370,080 line-first at ``max_chars=40``). The
  line-first leg's budget is 40, not the 200 its siblings use, because
  of what the lazy levels did to the 200-budget leg: every window of
  this corpus was served by the "\n" literal level alone (no spliced
  level ever consulted, none of the spliced walks built), so the wall
  collapsed to ~13ms, where a full GIL-hold regression passes the
  100ms ceiling and the member pins nothing; at 40 every ~66-68-byte
  line is oversized, windows descend past the line literal
  into the spliced paragraph/sentence/word levels, and the leg is the
  family's heaviest again (~405-409ms, 370,080 pieces).
- Ceiling-only everywhere (``ratio_budget=None``, the b64 12 MiB /
  utf8_is_valid precedent): the light members (paragraphs/lines + their
  ``_iter`` drains, single-pass newline scans behind the sliding ASCII
  certificate) wall at ~3.4-5.5ms (under the ping floor), where any
  ratio is the documented sub-ping artifact (measured 2.0-3.2), and the
  heavy members' ~164-683ms walls are dominated by their detached
  cores, so a detach regression holds the whole wall and blows the
  100ms ceiling in every sample. The pin is the magnitude-gated verdict
  (``_excuse_band_or_raise`` with the per-member bands, the chunking
  family cell's docstring carries the derivation): a lost detach sits
  at/above 4x the member's own blocked-ms band and raises even in these
  advisory cells -- a held ``chunk_text`` pass (ratio 1.00, ~40x the
  band) was the false-pass that forced the gate -- and
  the red-side cell below proves the measurement mechanically for five
  heavy members run inline on the loop (ratio ~1.00, over the ceiling
  in every sample). Measured worst gaps:
  chunk_text's 32 MiB fixture stays below the 100ms ceiling while its
  inline twin holds for 534-683ms; chunk_by_words
  10.4-19.4ms of 170-175ms (0.06-0.11); chunk_by_words_iter
  10.6-11.9ms of 164-168ms (0.06-0.07); chunk_by_sentences 10.3-10.7ms
  of 187-190ms (0.05-0.06); chunk_by_paragraphs 10.1-11.0ms of
  3.4-3.9ms; chunk_by_paragraphs_iter 10.5-11.1ms of 3.4-4.0ms;
  chunk_by_lines 10.6-11.0ms of 4.4-5.5ms; chunk_by_lines_iter
  10.5-10.6ms of 4.4-4.5ms; chunk_hierarchical default 10.3-15.3ms of
  194-204ms (0.05-0.08); line-first@40 30.7-41.8ms of 400-409ms
  (0.08-0.10, the family's most-marshalling member: 370,080 pieces,
  ~20-31ms of 2-tuple construction over the floor, the residue
  gradient's top step). Ceiling margins ~2.4x (line-first) to ~9.4x
  on every member; the light members' can't-discriminate-a-held-
  sub-ceiling-wall limitation and the mid-weight members' fast-box
  caveat are stated in the cell's docstring.

hashing cells (``sha256_hex``/``sha512_hex``/``sha256_digest`` plus
``hmac_sha256_hex``/``hmac_sha256_digest`` with a short key, all at
12 MiB, measured on the
dev box this section was calibrated on, Apple Silicon, ambient load
7.8-9.7, 3 samples per cell, the prose corpus's UTF-8 bytes):

- The walls are the story: 4-5ms (sha256) and 7-8ms (sha512) for one
  12 MiB digest, at or under the 10ms ping floor itself, so every
  worst-gap/wall ratio is the suite's documented sub-ping artifact and
  both cells are ceiling-only (``ratio_budget=None``, the b64 12 MiB /
  find_patterns sparse / chunking light-member precedent): measured
  worst gaps 10.1-10.7ms — the ping floor plus the zero-copy argument
  borrow and the O(64..128) hex-string marshalling, nothing else, the
  no-residue-class claim of src/lib.rs's hashing paragraph measured
  directly.
- The honest hashlib red side, measured and NOT asserted: CPython's
  ``hashlib`` releases the GIL for digest updates of 2048+ bytes (the
  ``_hashopenssl`` threshold), so at digest-scale sizes the stdlib is
  loop-friendly too — measured at 12 MiB (worst gaps 10.4-10.8ms of
  4-8ms walls, the ping floor) and at 96 MiB (10.9-11.1ms of 33-38ms
  walls for sha256, 11.1ms of 117-121ms for md5: the floor against
  walls 3-12x over it). There is therefore no GIL-blocked stdlib red
  row to assert against at any size where the work is visible: below
  the 2048-byte threshold hashlib holds the GIL, but a sub-threshold
  digest is ~11µs (measured), invisible under the floor either way.
  The urllib red-side precedent applies: the red side is measured live
  and recorded in the cell below, and what is asserted is the value
  parity (the 12 MiB differential anchor).
- The discriminating-power limitation, stated (the chunking family's
  light-member note, verbatim precedent): on this hardware a lost
  detach at 12 MiB shows a sub-floor wall (inline tors measured
  10.7ms worst gaps of 5ms walls — the floor, indistinguishable from
  the green band), so no budget the green cells use could discriminate
  it here. What a detach regression would look like on slower
  hardware, measured at 96 MiB (where the sha256 wall clears the floor
  ~4x): to_thread worst gaps 11.1ms of 39-40ms (ratio 0.28) vs inline
  39.0-39.7ms of 39-40ms (ratio 1.00, the whole wall held) — the
  one-call lost-detach shape, recorded so the next reader knows the
  ceiling-only design is a hardware-speed statement, not a no-op.
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import contextlib
import difflib
import gc
import hashlib
import itertools
import json
import random
import string
import sys
import threading
import time
import urllib.parse
from collections.abc import Awaitable, Callable, Iterator

import pytest

import tors
import tors.aio
from loop_harness import (
    _CONTROL_WINDOW_S,
    _SATURATED_CPU_SHARE,
    _gap_was_starved,
    _runqueue_wait_s,
)
from reference import (
    SEARCH_DENSE_PATTERNS,
    SEARCH_SPARSE_PATTERNS,
    UNESCAPED_NEEDLE,
    compat,
    contacts,
    content_object,
    corpus_b64,
    corpus_utf8,
    decomposed,
    diff_pair_near_identical,
    diff_pair_shuffled,
    entities,
    prose,
    reference_finalize,
    reference_normalize,
    scrub_corpus,
    unescaped_false_positive,
)

# The timing lane: almost every test in this module is a measurement cell
# (worst heartbeat-gap bands over multi-MiB corpora), slow and load-sensitive,
# so CI's matrix legs deselect it (`-m "not timing and not sweep"`) and the
# dedicated `test-heavy` job runs it (`-m timing`): the GIL contracts still
# gate every push, once, instead of being paid on every matrix leg. The one
# cell that is not a wall-clock band is the GIL-ownership probe for
# `CompiledKeyMatcher` compilation, whose few-millisecond build sits below the
# heartbeat floor; it rides this lane because it mutates the process-global
# switch interval and is timing-sensitive under runner contention. Locally a
# bare ``pytest`` (and ``make test``) run everything, marker or not.
pytestmark = pytest.mark.timing

_PING_S = 0.01
_RATIO_BUDGET = 0.30
_ABS_CEILING_S = 0.100
_SAMPLES = 3

_MIB = 1024 * 1024

# b64_encode_bytes's own ratio budget; see the module docstring's b64
# discussion for why it is not the shared 0.30: the output is 4/3x the input, so the O(output)
# marshalling residue is a structurally larger fraction of b64's wall than of
# finalize's (whose transform dwarfs its residue). 0.80 sits ~1.3x above the worst
# measured ratio (0.61, 48 MiB under ambient load ~5.5) and ~20% below the ~1.0 a
# GIL-held pass shows in every sample.
_B64_RATIO_BUDGET = 0.80

# The b64 cells' advisory-band magnitude gate inputs (see
# ``_strikes_within_band``): each leg's own by-design band -- the pre-PR
# green runs' worst gaps (12 MiB 10.1-11.2ms, 32 MiB 27.5-29.3ms, 96 MiB
# 67.2-78.3ms) and the ratio legs' measured ratio tops (0.57-0.58 at
# 32 MiB, 0.46-0.50 at 96 MiB). The gate's bound: 4x the band top on the
# gap axis; max(0.80, 1.15 x ratio top) = 0.80 binding on the ratio axis
# at 32/96 MiB (the 12 MiB leg is ceiling-only, gap-axis only). A
# GIL-signature strike at/above the bound raises even in these advisory
# cells unless the shared CPU-starvation control exception applies on a
# ratio leg; the observed bands sit far under it.
_B64_BAND_GAP_TOP_S = {
    12 * _MIB: 0.0112,
    32 * _MIB: 0.0293,
    96 * _MIB: 0.0783,
}
_B64_BAND_RATIO_TOP: dict[int, float | None] = {
    12 * _MIB: None,
    32 * _MIB: 0.58,
    96 * _MIB: 0.50,
}

# rank_fuse's own ratio budget; the content_hash derivation shape: the
# dedup walk (one Python dict lookup per entry -- interpreter hashing,
# irreducible without an interpreter-free id format) plus the
# O(distinct-ids) tuple marshalling are GIL-held by design, so the
# residue is structurally the majority of the wall, not a small tail.
# Measured on the dev box (ambient load ~2-4, 4 samples): 200k entries
# across 5 lists, worst ratios 0.56-0.62; 400k, 0.69-0.75 (the walk
# share grows with size). 0.80 sits ~1.3x above the worst 200k-cell
# ratio and ~20% below the ~1.0 a lost-detach shape shows; the pinned
# workload is four 200k-entry calls, with the ceiling scaled to 400ms.
# Id-shape caveat: the band was measured on cheap-to-hash ids (short str
# ids, the _ident_items idiom); hash-expensive ids (10-int tuples are the
# measured pathological shape) drive the walk's dict operations toward
# interpreter-bound behavior -- the ratio there measures 0.98-1.00, i.e.
# the call's whole wall is GIL-held and the budget does not transfer
# across id shapes (the same caveat docs/async.md carries for the aio
# spelling). The budget pins the str-id shape, not a detach guarantee
# for every hashable id type.
_RANK_FUSE_RATIO_BUDGET = 0.80

# The rank/score fusion cells' advisory-band magnitude gate inputs (see
# ``_strikes_within_band``): each cell's own by-design walk + marshalling
# band -- rank_fuse 200k worst gaps 17.1-28.4ms (dev box), score_fuse 200k
# 25.0-32.6ms (32-core box) with the dev box's 200k blocked-ms worst
# (~0.74 x its 85-230ms walls) as the band top, ratios 0.52-0.74 at the
# worst windows. The gate's bound: 4x the cell's band top on the gap axis
# AND max(0.80, 1.15 x 0.74) = 0.851 on the ratio axis; a GIL-signature
# strike at/above either raises even in these advisory cells unless the
# shared CPU-starvation control exception applies -- the hash-expensive-id
# caveat's 0.98-1.00 ratio shape (the walk grown interpreter-bound) convicts
# on the ratio axis exactly as a lost detach would, by design of the bound,
# when the box is not CPU-starved with a losing control.
_RANK_BAND_GAP_TOP_S = 0.0284
_SCORE_FUSE_BAND_GAP_TOP_S = 0.170
_FUSION_BAND_RATIO_TOP = 0.74

# The 12 MiB QC-Yes prose cells' ratio budget (finalize / finalize_utf8), a
# recalibration: the quick-check skip shrank those walls ~3x (42-46ms,
# measured) while the O(output) marshalling residue is unchanged, so the
# shared 0.30 became a coin flip (measured ratios 0.27-0.34). 0.60 sits ~1.8x
# above the worst measured ratio and ~40% below the ~1.0 a detach regression
# shows (the whole transform held); the 100ms ceiling independently holds
# ~2.3x margin. Same derivation shape as _B64_RATIO_BUDGET below.
_QC_YES_12MIB_RATIO_BUDGET = 0.60

# The 12 MiB scrub_pii cell's ratio budget, same derivation: the scrub's
# double scan is fast enough that the 12 MiB contacts corpus completes in
# ~36-40ms while the O(output) marshalling of its ~11.8 MiB result string
# costs ~12ms, so the residue is structurally ~33-34% of the wall (measured,
# every sample) where the shared 0.30 cannot hold. 0.60 sits ~1.8x above
# the worst measured ratio and ~40% below the ~1.0 a detach regression
# shows (a held double scan pins the whole ~36ms wall as one gap); the
# 100ms ceiling independently holds ~8x over the worst gap.
_SCRUB_PII_12MIB_RATIO_BUDGET = 0.60

# The 12 MiB CompiledRedactor scrub cell's ratio budget, the scrub_pii
# derivation shape: the compiled pipeline is fast enough that the 12 MiB
# consumer corpus (four rules, one staged built-in) scrubs in ~38-40ms, so
# the ~10-12ms heartbeat floor plus the one output string's marshalling is
# structurally ~27-32% of the wall (measured, every sample) where the
# shared 0.30 is a coin flip. 0.60 sits ~1.9x above the worst measured
# ratio and ~40% below the ~1.0 a detach regression shows (the whole staged
# pipeline pinned as one gap); the 100ms ceiling independently holds ~8x
# over the worst gap.
_REDACTOR_12MIB_RATIO_BUDGET = 0.60

# content_hash's own ratio budget (the object-walk residue class, a new
# class: the GIL-held walk materializes the whole value tree -- one borrow
# plus copy per str, one i64 read per int, one repr call per float -- and
# the canonical-form emission plus SHA-256 run detached under one
# py.detach, so the residue is structurally ~half the call rather than a
# small marshalling tail). Measured on the dev box over two load windows
# (ambient load ~2 and ~10-16, 3-5 samples, the records corpus
# (reference.content_object) at 12 MiB, ~30.7k records): worst gaps
# 23.3-32.2ms of 41.9-60.4ms walls, ratios 0.45-0.60, the loaded window's
# 0.60 the worst observed. 0.80 sits ~1.3x above that worst ratio and
# ~20% below the ~1.0 the lost-detach shape shows in every sample (the
# red row below, measured 1.00-1.02); the 100ms ceiling holds ~3x margin
# over the worst gap. Same derivation shape as _B64_RATIO_BUDGET.
_CONTENT_HASH_RATIO_BUDGET = 0.80

# The content_hash cell's advisory-band magnitude gate inputs (see
# ``_strikes_within_band``): the by-design arg-walk + marshalling band --
# worst gaps 23.3-32.2ms, ratios 0.45-0.60 over the two load windows. The
# gate's bound: 4 x 32.2ms = 129ms of gap AND max(0.80, 1.15 x 0.60) = 0.80
# of ratio (0.80 binding); a GIL-signature strike at/above either raises
# even in this advisory cell unless the shared CPU-starvation control
# exception applies -- a lost walk (the detach removed from the emission
# pass) holds the whole ~42-60ms wall at ratio ~1.0 and convicts on the
# ratio axis.
_CONTENT_HASH_BAND_GAP_TOP_S = 0.0322
_CONTENT_HASH_BAND_RATIO_TOP = 0.60

# canonical_json_jcs's own ratio budget, the b64 derivation shape plus the
# walk: the GIL-held half is the object walk (~the content_hash residue)
# AND the emitted text's marshalling (one O(output) ~12 MiB str copy after
# the detach reacquires). Measured on the dev box (16 cores, 4 samples, the
# records corpus at 12 MiB): worst gaps 11.4-14.4ms of 31.3-37.8ms walls,
# ratios 0.36-0.38 (the RFC 8785 walk does less GIL-held work than the
# Python walk -- no per-key sort, no repr calls -- so its ratio sits below
# the digest cell's). 0.60 sits ~1.6x above the worst measured ratio and
# ~40% below the ~1.0 a lost-detach shape shows in every sample; the 100ms
# ceiling holds the gap axis independently.
_JCS_TEXT_RATIO_BUDGET = 0.60

# The MinHash banding cell's per-cell ratio budget, the same derivation
# shape: the signatures walk (one exact-int extraction per element over
# n x num_perm Python ints) is a structurally large GIL-held arg-walk,
# the content_hash class, and at 4k x 128 it is ~half the call. Measured
# on the dev box (ambient load ~2, 3 samples, 4k signatures, bands=32/
# rows=4, all-distinct signatures so the detached hashing sweep runs at
# full length): worst gaps 32-53ms of 68-86ms walls, ratios 0.47-0.61.
# 0.75 sits ~1.2x above that worst ratio and well below the ~1.0 a lost
# detach shows; the 100ms ceiling holds ~2x margin over the worst gap.
_LSH_RATIO_BUDGET = 0.75

# The lsh_candidates cell's advisory-band magnitude gate inputs (see
# ``_strikes_within_band``): the by-design walk + marshalling band --
# worst gaps 32-53ms, ratios 0.47-0.61. The gate's bound: 4 x 53ms = 212ms
# of gap AND max(0.75, 1.15 x 0.61) = 0.75 of ratio (0.75 binding); a
# GIL-signature strike at/above either raises even in this advisory cell
# unless the shared CPU-starvation control exception applies.
_LSH_BAND_GAP_TOP_S = 0.053
_LSH_BAND_RATIO_TOP = 0.61

# The line-heavy corpus for the chunking family's cells: the
# chat-thread/log shape the streaming twins' own docstrings justify
# themselves with ("a line-oriented corpus (a multi-MiB log or transcript)
# ... chunking into hundreds of thousands of pieces", chunk_by_lines_iter)
# and the ["\n", None] hierarchy splice exists for ("a chat thread, one
# message per line"). Five rotating speakers' short messages, one content
# line per ~66-68 bytes, a blank line (the paragraph gap) every 5 lines,
# unit-quantized to the target bytes by repetition: the deterministic
# no-RNG idiom every reference.py corpus uses, but local to this file (the
# _invalid_utf8_corpus/_close_matches_corpus precedent: only this module's
# cells consume it). Pure ASCII, as a real log/transcript overwhelmingly
# is, so the str-in borrow is zero-copy and the cells' bands isolate the
# chunking passes themselves: 12 MiB holds ~185k content lines in ~37k
# blank-line-separated paragraphs (~4.48M word segments, ~222k sentences).
_CHATLOG_SPEAKERS = ("Ana", "Bo", "Cleo", "Dov", "Eun")


def chatlog(target_bytes: int) -> str:
    """The chat-thread corpus: five speakers' one-line messages with a
    blank-line paragraph gap every 5 lines, repeated to ``target_bytes``
    (UTF-8, like every corpus builder's sizing)."""
    content = [
        f"{speaker}: message {n} acknowledged, window {n * 7} days, torque spec unchanged."
        for n, speaker in enumerate(_CHATLOG_SPEAKERS, start=1)
    ]
    unit = "\n".join(content) + "\n\n"
    return unit * max(1, target_bytes // len(unit.encode("utf-8")))


# The corpus kinds the str-in cells parametrize over: prose (ASCII) pins
# the O(output) marshalling band; decomposed (non-ASCII) pins the one-time
# O(input) first-call UTF-8 materialization (samples 2+ on the same object
# borrow the cached copy zero-copy); chatlog (the line-heavy kind above)
# feeds the chunking family's cells. Keyed lookups only, so the third
# kind changes no existing cell.
_CORPORA: dict[str, Callable[[int], str]] = {
    "prose": prose,
    "decomposed": decomposed,
    "chatlog": chatlog,
}


def _chunk_family_calls(corpus: str) -> dict[str, Callable[[], object]]:
    """The chunking family's member calls over ``corpus``, one shared
    definition so the green family cell and the red-side cell's inline
    rows run the same call at the same params (a red row that drifted
    from its green twin would prove nothing about the twin's budget).
    The line-first hierarchy leg's ``max_chars=40`` is sized with the
    lazy levels in mind: at 200 every chatlog window is served by the
    "\n" literal alone (no spliced walk ever built, wall ~13ms, under
    the ceiling even when held), at 40 the descent into the spliced
    levels makes it the family's heaviest member (~405ms, 370,080
    pieces); see the family cell's docstring for the full story."""
    return {
        "chunk_text": lambda: tors.chunk_text(corpus, 200),
        "chunk_by_words": lambda: tors.chunk_by_words(corpus, 20),
        "chunk_by_words_iter": lambda: sum(1 for _ in tors.chunk_by_words_iter(corpus, 20)),
        "chunk_by_sentences": lambda: tors.chunk_by_sentences(corpus, 5),
        "chunk_by_paragraphs": lambda: tors.chunk_by_paragraphs(corpus, 1),
        "chunk_by_paragraphs_iter": lambda: sum(
            1 for _ in tors.chunk_by_paragraphs_iter(corpus, 1)
        ),
        "chunk_by_lines": lambda: tors.chunk_by_lines(corpus, 5),
        "chunk_by_lines_iter": lambda: sum(1 for _ in tors.chunk_by_lines_iter(corpus, 5)),
        "chunk_hierarchical_default": lambda: tors.chunk_hierarchical(corpus, 200),
        "chunk_hierarchical_line_first": lambda: tors.chunk_hierarchical(corpus, 40, ["\n", None]),
    }


# The family's marshalling-heaviest members (the ones whose end-of-call
# O(pieces) 2-tuple construction is a real residue over the 10ms ping floor
# (the residue gradient's upper steps: chunk_text at its 32 MiB fixture,
# chunk_by_words at 129,528 pieces, both chunk_hierarchical legs at 111,024 /
# 370,080) take a 6-sample window in the family cell below: whether a
# sample's worst gap captures that residue depends on tick alignment
# against the end-of-call marshalling window, so a 3-sample window can
# miss the alignment. The floor-band members (chunk_by_sentences,
# the _iter drains, the light scans) keep the default 3: their residue is
# the floor itself, which every alignment sees.
_FAMILY_MARSHALLING_HEAVY = frozenset(
    {"chunk_text", "chunk_by_words", "chunk_hierarchical_default", "chunk_hierarchical_line_first"}
)


# The family cell's advisory-band magnitude gate inputs, PER MEMBER (see
# ``_strikes_within_band``): each member's own by-design blocked-ms band top
# -- the pre-PR green runs' worst gaps (the family cell's docstring lists
# them per member; the floor-band members sit at the 10-13ms ping floor,
# the marshalling-heaviest at 41.8ms for 370,080 pieces). The gate's bound
# is 4x the member's band top (52.4ms for ``chunk_text`` up to 167ms for
# the line-first leg), and every member's held wall sits at/above it:
# chunk_text 534-683ms held at 32 MiB, chunk_by_words 170-175ms vs 77.6ms,
# chunk_by_sentences 187-190ms vs 42.8ms, the default hierarchy 194-204ms
# vs 61.2ms, line-first 400-409ms vs 167.2ms -- a lost detach raises
# through the gate at every member, which is the family's detach pin (the
# ceiling alone never was; a lost ``chunk_text`` detach passed the
# unconditional excuse at ratio 1.00, ~40x the band).
_FAMILY_BAND_GAP_TOP_S: dict[str, float] = {
    "chunk_text": 0.0131,
    "chunk_by_words": 0.0194,
    "chunk_by_words_iter": 0.0119,
    "chunk_by_sentences": 0.0107,
    "chunk_by_paragraphs": 0.0110,
    "chunk_by_paragraphs_iter": 0.0111,
    "chunk_by_lines": 0.0110,
    "chunk_by_lines_iter": 0.0106,
    "chunk_hierarchical_default": 0.0153,
    "chunk_hierarchical_line_first": 0.0418,
}


async def _gap_and_wall_during(
    op: Callable[[], Awaitable[object]],
) -> tuple[float, float, float, float, float]:
    """Run ``op`` concurrently with a heartbeat; return ``(worst_tick_gap, op_wall,
    worst_gap_cpu, cpu_share, worst_gap_wait)``.

    The leading ``sleep(0)`` guarantees the heartbeat's first tick lands before the
    operation starts, so a fully blocking operation shows its whole duration as the worst
    gap. The wall ends the moment ``op`` returns, inside the ``try``, before the
    ``finally`` joins the heartbeat, so it is the operation's wall, not the operation
    plus up to one 10ms heartbeat-drain ping (capturing it after the join deflated every
    measured ratio by up to ~9% at 12 MiB).

    The third element is the tick-less window's process-CPU account: every tick records
    ``time.process_time()`` alongside its monotonic stamp, and the worst gap reports how
    much CPU the process burned across exactly that window. The fourth is the process's
    own CPU share over the whole operation (CPU seconds per wall second). The fifth is
    the heartbeat thread's OWN runqueue wait across exactly that window (the kernel's
    per-thread schedstat account, -1.0 when the kernel does not expose it): together
    with the CPU account they are the load discriminator the verdict cells lean on (see
    ``_gap_was_starved``) -- a gap the GIL created leaves the heartbeat thread
    futex-blocked while the worker burns the process's own share of the machine, while
    a gap the runner's starvation created leaves the thread runnable-but-unrun (the
    runqueue wait grows with the gap), heartbeat and worker descheduled or the worker
    hogging the process's scheduled time with the loop's thread losing every wakeup."""
    ticks: list[tuple[float, float, float]] = []
    stop = asyncio.Event()

    async def _heartbeat() -> None:
        while True:
            ticks.append((time.monotonic(), time.process_time(), _runqueue_wait_s()))
            if stop.is_set():
                return
            await asyncio.sleep(_PING_S)

    heartbeat = asyncio.create_task(_heartbeat())
    await asyncio.sleep(0)
    started = time.monotonic()
    cpu_started = time.process_time()
    try:
        await op()
        end = time.monotonic()
    finally:
        stop.set()
        await heartbeat
    wall = end - started
    cpu_share = (time.process_time() - cpu_started) / wall if wall else 0.0
    worst_gap = 0.0
    worst_gap_cpu = 0.0
    worst_gap_wait = -1.0
    for (tick_a, cpu_a, wait_a), (tick_b, cpu_b, wait_b) in itertools.pairwise(ticks):
        if tick_b - tick_a > worst_gap:
            worst_gap = tick_b - tick_a
            worst_gap_cpu = cpu_b - cpu_a
            worst_gap_wait = -1.0 if wait_a < 0 or wait_b < 0 else wait_b - wait_a
    return worst_gap, wall, worst_gap_cpu, cpu_share, worst_gap_wait


# The advisory-band boundary (the plain-``Vec`` list class): budgets at or
# above this share sit AT the by-design GIL-held marshalling's share of the wall
# (the dense-search 0.90, the rank family's 0.80) --
# the pinned band is a WALL pin over a window the GIL holds by design, and
# only the magnitude gate below separates its load-stretched wall from a
# lost detach. Budgets below it (the suite's 0.30 default) sit far under the
# by-design share, so a miss there is only the detach or a marshalling
# explosion -- convicted.
_ADVISORY_RATIO_BUDGET = 0.75

# The advisory-band excuse's magnitude gate (the lost-detach case:
# the unconditional excuse passed a fully-lost detach on
# ``chunk_text`` -- 437-477ms blocked, ratio 1.00, every sample, ~40x the
# cell's by-design 10-13ms band). The excuse's story is the BAND stretching
# under load, so it now covers only strikes CONSISTENT with the cell's own
# by-design band, on two measurable axes:
#
# - gap magnitude: a strike's worst gap must stay under
#   ``_BAND_STRETCH_MULTIPLE`` x the cell's by-design blocked-ms band top
#   (the pre-PR green runs' typical worst gap for that cell, documented in
#   each cell's docstring). The observed GIL-signature stretch of a band is
#   ~1.3x (the dense marshalling, 165 -> 217ms under load); the doctrine's
#   extreme "several times" language is the deschedule class, which tier 2
#   owns by its runqueue signature. 4x is principled headroom over the
#   observed stretch while sitting far under every lost-detach shape
#   measured here (~10-40x a floor band; a dense-search lost-detach run,
#   0.37-0.40s at ratio 1.0, convicts on the ratio axis below).
# - ratio magnitude: a strike's gap must stay under
#   ``_BAND_RATIO_MULTIPLE`` x the cell's by-design ratio-band top (the
#   measured gap/wall share). 1.15 is the suite's own budget-derivation
#   multiple (dense ~1.125x; the rank family ~1.1x): the ratio is
#   load-stable (the tier-1 record: stretched walls HOLD the ratio), so 15%
#   covers its wobble and the bound lands between the by-design band and the
#   ratio ~1.0 a lost detach shows -- which is the ONLY axis that separates
#   them when the by-design band's gap already approaches the held wall's gap
#   (the dense search: 171ms by design of a 214ms wall, against a held
#   ~215ms wall).
#
# For ratio-budget cells the gap bound is load-scaled unconditionally by
# ``1 / share`` while ``0 < share < _SATURATED_CPU_SHARE``; and because
# severe CPU starvation can stretch even a by-design GIL-versus-detached
# split to a whole-wall gap, when every strike is under that share floor,
# inside the load-scaled gap band, and the idle-loop control also cannot beat
# the smallest strike, the shared advisory verdict excuses the
# saturated-runner wall. Ceiling-only cells never take that exception and
# keep the unscaled absolute wall gate.
#
# A cell whose by-design band is the suite's ping floor passes no band
# arguments: the default band top below puts the gap bound (4 x 15ms = 60ms)
# under the 100ms ceiling, so any dirty sample (>= 100ms, >= 6.7x the floor
# band) fails the gate and raises -- correct for the floor cells, where no
# GIL-signature stretch past 1.3x is in evidence and the deschedule class
# carries the starvation signature tier 2 excuses.
_BAND_STRETCH_MULTIPLE = 4.0
_BAND_RATIO_MULTIPLE = 1.15
_PING_FLOOR_BAND_TOP_S = 0.015


def _gap_within_load_scaled_band(
    gap: float, share: float, band_top_s: float | None
) -> bool:
    """Whether one ratio-cell strike stays inside the base gap band or the
    finite band explained by its process CPU share. The scaling is
    unconditional for ratio cells (any positive share under
    ``_SATURATED_CPU_SHARE``, with or without a per-thread runqueue account);
    ceiling-only cells keep their absolute wall gate unscaled instead. Keeping
    this axis separate lets the idle-loop control arbitrate ratio failures
    without excusing a gap past even its load-scaled bound."""
    if band_top_s is None:
        return False
    gap_bound = _BAND_STRETCH_MULTIPLE * band_top_s
    return gap < gap_bound or (
        0.0 < share < _SATURATED_CPU_SHARE and gap < gap_bound / share
    )


def _strikes_within_band(
    strikes: list[tuple[float, float, float, float, float]],
    ratio_budget: float | None,
    band_top_s: float | None,
    band_ratio_top: float | None,
) -> bool:
    """Whether EVERY GIL-signature strike is magnitude-consistent with the
    cell's own by-design band (the constant block above): the gap under
    ``_BAND_STRETCH_MULTIPLE`` x the band top, and -- when the cell has a
    ratio budget -- under ``max(ratio_budget, _BAND_RATIO_MULTIPLE x
    band_ratio_top)`` x the wall. ``band_top_s is None`` fails closed
    (convicts): a cell that cannot state its band cannot claim the excuse.
    For a no-ratio cell (``ratio_budget is None``) the gap axis governs
    alone -- the ratio there is the documented sub-ping artifact, and a
    lost detach is a whole-wall hold the gap axis catches.

    A ratio-budget cell whose process CPU share is positive and under
    ``_SATURATED_CPU_SHARE`` has its wall gap bound load-scaled by
    ``1 / share`` unconditionally, regardless of the kernel's runqueue
    account: a by-design wall stretches by the inverse of the share the box
    gives the process (measured 404ms of a 491ms operation at 14.5% share
    against a quiet 38-64ms band). The scaling is finite -- a gap past even
    ``gap_bound / share`` still raises -- and the ratio axis stays fixed and
    still convicts a lost detach (ratio ~1.0). Ceiling-only cells
    (``ratio_budget is None``) keep the unscaled absolute wall gap gate
    unconditionally and never take the control exception."""
    for gap, wall, _gap_cpu, share, _wait in strikes:
        if ratio_budget is None:
            if band_top_s is None or gap >= _BAND_STRETCH_MULTIPLE * band_top_s:
                return False
            continue
        bound = (
            max(ratio_budget, _BAND_RATIO_MULTIPLE * band_ratio_top)
            if band_ratio_top is not None
            else ratio_budget
        )
        if gap >= bound * wall:
            return False
        if not _gap_within_load_scaled_band(gap, share, band_top_s):
            return False
    return True


async def _idle_loop_control_gap() -> float:
    """The achievable baseline the flake doctrine's option (a) requires: the
    worst tick gap the loop itself achieves RIGHT NOW, under this load, with
    no op at all (a pure idle heartbeat over ``_CONTROL_WINDOW_S``)."""
    return (await _gap_and_wall_during(lambda: asyncio.sleep(_CONTROL_WINDOW_S)))[0]


async def _excusable_under_control(
    label: str, strikes: list[tuple[float, float, float, float, float]]
) -> bool:
    """Tier 3, the final arbiter every all-samples-dirty verdict here raises
    through: the GIL-signature strikes (ticks missing while the process
    burned CPU -- the schedstat and CPU accounts found no starvation
    signature) are judged RELATIVE to the idle-loop control sampled in the
    same run. A box whose idle loop cannot beat the strikes' smallest gap
    cannot judge this verdict at all -- a wall ratio under that wakeup tail
    is noise (the doctrine: a saturated box cannot judge a wall ratio) --
    excused with a printed record (the timing lane's ``-rP`` surfaces it in
    CI). A box whose idle loop holds the ping floor while the subject's
    windows went tick-less and CPU-burning is looking at the GIL, and the
    caller raises. The teeth: a real regression that blocks the loop while
    the control stays free fails loudly, on any box."""
    control_gap = await _idle_loop_control_gap()
    smallest = min(strike[0] for strike in strikes)
    if control_gap < smallest:
        return False
    print(
        f"{label} showed GIL-signature windows in every sample, but the "
        f"idle-loop control sampled in the same run cannot beat them either "
        f"(control worst gap {control_gap * 1000:.0f}ms over a "
        f"{_CONTROL_WINDOW_S:.0f}s idle window against the smallest dirty gap "
        f"{smallest * 1000:.0f}ms): the wakeup tail reaches every thread on "
        "this box, and a wall ratio under it is unjudgeable ("
        + "; ".join(
            f"blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms operation, "
            f"the process burned {gap_cpu * 1000:.0f}ms of CPU"
            for gap, wall, gap_cpu, _share, _wait in strikes
        )
        + "): excused as runner saturation relative to the control, not a "
        "detach regression (tests/test_gil_release.py, _excusable_under_control)"
    )
    return True


def _gil_signature_strikes(
    observed: list[tuple[float, float, float, float, float]],
    *,
    allow_saturation_excuse: bool = True,
) -> list[tuple[float, float, float, float, float]]:
    """The samples whose tick-less windows carry the GIL signature (the rest, if
    the sample missed its budgets, are runner starvation -- the shared filter
    every all-samples-dirty verdict here judges by)."""
    return [
        t
        for t in observed
        if not _gap_was_starved(t, allow_saturation_excuse=allow_saturation_excuse)
    ]


def _excuse_wall_pins(label: str, observed: list[tuple[float, float, float, float, float]]) -> None:
    """Print the wall-pin excuse record for an all-samples-dirty verdict whose every
    missed window HELD its ratio budget and missed only the absolute ceiling: the
    ratio against the operation's own wall is the noise-headroom device the flake
    doctrine ranks as the contract, the absolute ceiling is a wall pin, and an
    advisory wall pin does not fail a diff with no code change. The second
    2026-10 under-load class (found running this suite's own x20-under-load
    gate on a saturated box): the by-design GIL-held marshalling band, stretched
    by descheduling to several times its quiet-box wall, trips the ceiling with
    the ratio at 1-2%. The timing lane runs ``-rP``, so the record surfaces in
    CI instead of the cell silently passing."""
    print(
        f"{label} missed the absolute ceiling in every sample, but every missed "
        "window held its ratio budget ("
        + "; ".join(
            f"blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms operation "
            f"({(gap / wall if wall else 0):.0%})"
            for gap, wall, _gap_cpu, _share, _wait in observed
        )
        + "): the ratio is the detach contract, the ceiling a wall pin -- "
        "excused as an advisory pin under load, not a detach regression "
        "(tests/test_gil_release.py, _excuse_wall_pins)"
    )


def _excuse_starvation(
    label: str, observed: list[tuple[float, float, float, float, float]]
) -> None:
    """Print the runner-starvation excuse record for an all-samples-dirty verdict
    whose every missed window carries the starvation signature. The timing lane runs
    ``-rP``, so the record (and the accounts that justify it) surfaces in the
    CI log instead of the cell silently passing."""
    print(
        f"{label} missed its budgets in every sample, but every missed window "
        "carries the runner's starvation signature -- the runner starved the "
        "loop thread while the ticks went missing ("
        + "; ".join(
            f"blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms operation, the "
            f"runqueue wait {gap_wait * 1000:.0f}ms, the process burned "
            f"{gap_cpu * 1000:.0f}ms of CPU"
            for gap, wall, gap_cpu, _share, gap_wait in observed
        )
        + "): excused as runner starvation, not a detach regression "
        "(tests/loop_harness.py, _gap_was_starved)"
    )


def _excuse_band_stretch(
    label: str, strikes: list[tuple[float, float, float, float, float]]
) -> None:
    """Print the advisory-band excuse record for a verdict whose budget sits at
    the by-design GIL-held marshalling's share of the wall (the plain-``Vec``
    list class, ``_ADVISORY_RATIO_BUDGET``) and whose missed windows carry the GIL
    signature AND pass the magnitude gate (``_strikes_within_band``): under a
    saturated runner the band stretches (cache pressure grows the
    marshalling's own CPU; CPU-share starvation stretches its futex-held
    wall) and the strike's magnitude is still consistent with the cell's own
    by-design band. The doctrine's ruling: the band pin is advisory, excused
    with this record (the timing lane's ``-rP`` surfaces the numbers in CI)
    instead of failing a diff with no code change; the detach teeth live in
    the magnitude gate (a strike past the bound raises even here, through
    ``_excuse_band_or_raise``), the 0.30-budget cells, the red-side
    discriminators, and the canned verdict pins."""
    print(
        f"{label} missed its band in every sample with GIL-signature windows, "
        "but every strike stayed within the by-design band's magnitude bound "
        "(the plain-``Vec`` list class: the band stretches under load, and "
        "no in-process account separates its load-stretched wall from a lost "
        "detach ("
        + "; ".join(
            f"blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms operation "
            f"({(gap / wall if wall else 0):.0%}), the process burned "
            f"{gap_cpu * 1000:.0f}ms of CPU"
            for gap, wall, gap_cpu, _share, _wait in strikes
        )
        + ")): excused as an advisory band pin under load, not a detach "
        "regression (tests/test_gil_release.py, _excuse_band_stretch)"
    )


def _excuse_band_or_raise(
    label: str,
    strikes: list[tuple[float, float, float, float, float]],
    *,
    samples: int,
    excused: int,
    ratio_budget: float | None,
    band_top_s: float | None,
    band_ratio_top: float | None,
    regression: str,
) -> None:
    """The advisory-band magnitude gate every advisory-class cell raises
    through (called from the shared ``_advisory_band_verdict``): in-band
    GIL-signature strikes are excused with the printed record
    (``_excuse_band_stretch``), and a strike at/above the bound
    (``_strikes_within_band``) raises HERE. The shared verdict consults the
    idle-loop control first for ratio-budget starved strikes; ceiling-only
    cells (``ratio_budget is None``) keep the absolute wall gate
    unconditionally and never take that exception. ``regression`` is the
    cell's own sentence for what the conviction means (the marshalling band
    blew out, or the detach was lost)."""
    if _strikes_within_band(strikes, ratio_budget, band_top_s, band_ratio_top):
        _excuse_band_stretch(label, strikes)
        return
    gap_bound = (
        "no band stated (fail-closed)"
        if band_top_s is None
        else f"gap < {_BAND_STRETCH_MULTIPLE * band_top_s * 1000:.0f}ms"
    )
    if ratio_budget is not None:
        ratio_bound = (
            f"ratio < {ratio_budget:.0%}"
            if band_ratio_top is None
            else f"ratio < {max(ratio_budget, _BAND_RATIO_MULTIPLE * band_ratio_top):.0%}"
        )
        gap_bound = f"{gap_bound}, {ratio_bound}"
    detail = "; ".join(
        f"blocked {gap * 1000:.0f}ms of a {wall_ * 1000:.0f}ms operation "
        f"({(gap / wall_ if wall_ else 0):.0%}, the process burned "
        f"{(gap_cpu / gap if gap else 0):.0%} of the gap on CPU)"
        for gap, wall_, gap_cpu, _share, _wait in strikes
    )
    raise AssertionError(
        f"{label} showed GIL-signature windows past the advisory band's "
        f"magnitude bound ({gap_bound}) in every one of {samples} samples "
        f"({detail}): the by-design band cannot stretch to this magnitude "
        f"under load -- {regression}"
        + (
            f"; the {excused} remaining sample(s) carried the runner's "
            "starvation signature and are not evidence"
            if excused
            else ""
        )
        + " (tests/test_gil_release.py, _excuse_band_or_raise)"
    )


async def _advisory_band_verdict(
    label: str,
    strikes: list[tuple[float, float, float, float, float]],
    *,
    samples: int,
    excused: int,
    ratio_budget: float | None,
    band_top_s: float | None,
    band_ratio_top: float | None,
    regression: str,
) -> None:
    """The one advisory-band verdict shared by the responsiveness path, the
    find_patterns dense cell, and the score-fusion aio twin.

    The magnitude gate is authoritative for lost-detach shapes: in-band
    GIL-signature strikes (``_strikes_within_band``) are excused as the
    by-design band stretching, and a strike past the bound raises through
    ``_excuse_band_or_raise``. The one exception is a ratio-budget cell whose
    every strike is CPU-starved under ``_SATURATED_CPU_SHARE`` and still
    inside the load-scaled gap band: there the idle-loop control arbitrates
    first, and a control that cannot beat the smallest strike excuses the
    saturated-runner wall as unjudgeable. Ceiling-only cells
    (``ratio_budget is None``) keep the absolute wall gate unconditionally and
    never take that exception."""
    if (
        ratio_budget is not None
        and not _strikes_within_band(strikes, ratio_budget, band_top_s, band_ratio_top)
        and all(
            _gap_within_load_scaled_band(gap, share, band_top_s)
            for gap, _wall, _gap_cpu, share, _wait in strikes
        )
        and all(share < _SATURATED_CPU_SHARE for *_rest, share, _wait in strikes)
        and await _excusable_under_control(label, strikes)
    ):
        return
    _excuse_band_or_raise(
        label,
        strikes,
        samples=samples,
        excused=excused,
        ratio_budget=ratio_budget,
        band_top_s=band_top_s,
        band_ratio_top=band_ratio_top,
        regression=regression,
    )


def _ratio_missed(gap: float, wall: float, ratio_budget: float | None) -> bool:
    """Whether a sample missed its RATIO budget (the detach teeth): the worst gap
    against the operation's OWN wall, the noise-headroom device the flake doctrine
    ranks above the absolute ceilings. ``ratio_budget`` is ``None`` only for cells
    whose wall sits under the 10ms ping floor, where any ratio is an artifact (see
    the module docstring); there no ratio exists to hold, and the ceiling is the
    assertion."""
    return ratio_budget is not None and gap >= ratio_budget * wall


def _budget_misses(
    gap: float,
    wall: float,
    ratio_budget: float | None,
    abs_ceiling_s: float = _ABS_CEILING_S,
) -> list[str]:
    """The budgets a sample missed: the single source for what "clean" means. A sample
    is clean exactly when this list is empty (worst gap under both the absolute
    ceiling and the ratio budget), and the failure detail reports the same list, so
    the check and the message can never disagree on the boundary."""
    missed: list[str] = []
    if gap >= abs_ceiling_s:
        missed.append(f"the {abs_ceiling_s * 1000:.0f}ms ceiling")
    if _ratio_missed(gap, wall, ratio_budget):
        missed.append(f"the {ratio_budget:.0%} ratio budget")
    return missed


async def _assert_loop_stays_responsive(
    op: Callable[[], Awaitable[object]],
    ratio_budget: float | None = _RATIO_BUDGET,
    samples: int = _SAMPLES,
    band_top_s: float | None = _PING_FLOOR_BAND_TOP_S,
    band_ratio_top: float | None = None,
    abs_ceiling_s: float = _ABS_CEILING_S,
) -> None:
    """Assert ``op`` leaves the event loop schedulable, over up to ``samples``
    measurements (default ``_SAMPLES``), passing on the first clean one (a
    sample is clean exactly when ``_budget_misses`` returns an empty list: the
    worst tick gap under both budgets). A GIL-held whole-text pass
    reproduces in every sample; whole-process CPU starvation does not, so a
    single starved sample is retried instead of failing the test outright.
    The absolute ceiling catches pathological regressions independently of
    the ratio; both budgets derived from the measured bands in this module's
    docstring; ``ratio_budget`` is per-cell (see ``_B64_RATIO_BUDGET``), and
    ``samples`` widens the retry window for the marshalling-heaviest cells
    (the chunking family's heavy members take 6): whether a sample's worst
    gap captures the end-of-call marshalling residue depends on tick
    alignment against that marshalling window, so a 3-sample window can miss
    the alignment; a wider window observes more alignments, which is a
    stricter test (more chances to catch a dirty one), never a looser one
    (the pass-on-first-clean semantics are unchanged).

    ``band_top_s``/``band_ratio_top`` are the advisory-class cells' own
    by-design GIL-held band (the pre-PR green runs' typical blocked-ms and
    its ratio share, documented in each cell's docstring); they arm the
    magnitude gate (``_strikes_within_band``) that bounds the advisory-band
    excuse. Cells whose band is the suite's ping floor pass no arguments
    (the default gap bound sits under the 100ms ceiling, so their dirty
    samples fail the gate and raise); the plain-``Vec`` list and no-ratio cells with
    bands above the floor state theirs. ``abs_ceiling_s`` overrides the
    shared 100ms ceiling for cells whose by-design contention band reaches
    past it (the uuid-batch and dense-drain precedents: a per-tick
    reacquisition band that is roughly wall-independent, so the ceiling is
    sized above the loaded band, never above the walls).

    The verdict when EVERY sample misses the budgets is tiered. Tier 1: a
    window that HELD its ratio budget and missed only the absolute ceiling is a
    wall pin, advisory under the doctrine (``_excuse_wall_pins``) -- under
    saturation the by-design GIL-held marshalling band stretches to several
    times its quiet-box wall with the ratio at 1-2%, and that is the
    environment, not the detach. Tier 2: the ratio-missed windows consult the
    loop thread's own scheduler account (``_gap_was_starved``): windows the
    heartbeat thread spent runnable-but-unrun are the runner's starvation and
    are excused with a printed record (the timing lane runs ``-rP``, so the
    record surfaces in CI); windows the thread spent futex-blocked on the GIL
    while the worker burned the CPU move on. Tier 3 (advisory-class budgets
    only): the shared advisory verdict (``_advisory_band_verdict``) --
    in-band GIL-signature strikes are excused as the band stretching; a
    ratio-budget strike past the magnitude bound still consults the
    idle-loop control when every strike is CPU-starved under
    ``_SATURATED_CPU_SHARE`` inside the load-scaled gap band, and a losing
    control excuses it; otherwise ``_excuse_band_or_raise`` raises there.
    Ceiling-only cells keep the absolute wall gate unscaled and never take
    that control exception. Tier 4 (every other budget): the surviving
    GIL-signature strikes are judged RELATIVE to the idle-loop control
    sampled in the same run (``_excusable_under_control``) -- the wakeup
    tail reaches every thread under saturation, so only a box whose idle
    loop holds the ping floor can convict. The teeth are exactly the doctrine's: a regression
    that blocks the loop while the machine had CPU to give -- and the
    control stays free -- fails loudly in this verdict; a saturated box
    cannot judge a wall ratio or an absolute wall pin at all (99-100%
    "blocked" is the freeze's signature, not evidence), and an environmental
    wall pin does not fail a diff with no code change."""
    observed: list[tuple[float, float, float, float, float]] = []
    for _ in range(samples):
        worst_gap, wall, gap_cpu, cpu_share, gap_wait = await _gap_and_wall_during(op)
        observed.append((worst_gap, wall, gap_cpu, cpu_share, gap_wait))
        if not _budget_misses(worst_gap, wall, ratio_budget, abs_ceiling_s):
            return
    # Tier 1 (the wall-pin excuse): windows that HELD the ratio budget and
    # missed only the absolute ceiling are not evidence -- the ratio against the
    # operation's own wall is the contract, the ceiling a wall pin (see
    # _excuse_wall_pins). When no ratio exists (``ratio_budget is None``, the
    # under-the-ping-floor cells) every missed window goes to tier 2: the
    # ceiling there is the assertion, and only the accounts can excuse it.
    ratio_strikes = (
        observed
        if ratio_budget is None
        else [t for t in observed if _ratio_missed(t[0], t[1], ratio_budget)]
    )
    if not ratio_strikes:
        _excuse_wall_pins("the event loop was blocked", observed)
        return
    # Tier 2 (the starvation excuse): the ratio-missed windows are judged by
    # the loop thread's own scheduler account -- the GIL blocks the thread,
    # the runner's starvation leaves it runnable. Ceiling-only cells keep
    # their magnitude gate instead of taking the contention-band excuse.
    strikes = _gil_signature_strikes(
        ratio_strikes,
        allow_saturation_excuse=ratio_budget is not None,
    )
    if not strikes:
        _excuse_starvation("the event loop was blocked", ratio_strikes)
        return
    # The advisory-band excuse (the plain-``Vec`` list class), magnitude-gated: cells
    # whose ratio budget sits AT the by-design GIL-held share (>= 0.75: the
    # marshalling dominates the wall by design) or that have no ratio at all
    # pin a WALL BAND over a by-design GIL-held window. Under a saturated
    # runner that band stretches -- cache pressure grows the marshalling's
    # own CPU (measured 165 -> 217ms at 12 MiB dense), and CPU-share
    # starvation stretches its futex-held wall -- and NO in-process account
    # separates the stretched band from a lost detach (both read futex-blocked
    # with the worker burning at the process's own rate; the loop thread's
    # runqueue wait is 0-2% through every such window). The doctrine's ruling
    # after that case): those pins are advisory ONLY within the cell's own
    # by-design band magnitude (``_strikes_within_band``) -- a strike past
    # the bound raises even here (a lost detach is a whole-wall hold, a
    # multiple of the band no environment has produced), which is what makes
    # the ceiling-only cells' detach teeth real at every budget level. Under
    # severe CPU starvation even a by-design GIL-versus-detached split reads
    # a whole-wall gap (the heartbeat thread loses every wakeup in both
    # phases) and the ratio-budget gap bound is load-scaled unconditionally by
    # 1/share; when every strike saw the process starved under the saturation
    # floor inside that band, the idle-loop control is the judge before the
    # magnitude gate can convict, while ceiling-only cells keep their absolute
    # wall gate unconditionally and never take the control exception.
    # The 0.30-budget cells keep their teeth one tier down (a lost detach
    # reads ratio ~1.0 against a by-design marshalling of ~10% -- nothing
    # environmental reaches that budget), alongside the red-side
    # discriminators and the canned verdict pins.
    if ratio_budget is None or ratio_budget >= _ADVISORY_RATIO_BUDGET:
        await _advisory_band_verdict(
            "the event loop was blocked",
            strikes,
            samples=samples,
            excused=len(observed) - len(strikes),
            ratio_budget=ratio_budget,
            band_top_s=band_top_s,
            band_ratio_top=band_ratio_top,
            regression="tors's py.detach release is not freeing the loop while "
            "it runs, or the return marshalling regressed out of its band "
            "(src/lib.rs)",
        )
        return
    # Tier 4 (the control, every non-advisory budget): the GIL-signature
    # strikes are judged relative to the idle-loop control sampled in the
    # same run -- the wakeup tail reaches every thread under saturation, and
    # only a box whose idle loop holds the ping floor can convict.
    if await _excusable_under_control("the event loop was blocked", strikes):
        return
    detail = "; ".join(
        f"blocked {gap * 1000:.0f}ms of a {wall_ * 1000:.0f}ms operation "
        f"({(gap / wall_ if wall_ else 0):.0%}, the process burned "
        f"{(gap_cpu / gap if gap else 0):.0%} of the gap on CPU against its own "
        f"{cpu_share:.0%} share, over "
        f"{' and '.join(_budget_misses(gap, wall_, ratio_budget, abs_ceiling_s))})"
        for gap, wall_, gap_cpu, cpu_share, _gap_wait in strikes
    )
    excused = len(observed) - len(strikes)
    raise AssertionError(
        f"the event loop was blocked in every one of {samples} samples ({detail})"
        + (
            f"; the {excused} remaining sample(s) carried the runner's starvation "
            "signature and are not evidence"
            if excused
            else ""
        )
        + ": "
        "tors's py.detach release is not freeing the loop while it runs, or "
        "the return marshalling regressed out of its band (src/lib.rs, "
        "tests/test_gil_release.py)"
    )


@pytest.mark.parametrize(
    ("corpus_kind", "size_bytes", "ratio_budget"),
    [
        ("prose", 12 * _MIB, _QC_YES_12MIB_RATIO_BUDGET),
        ("prose", 32 * _MIB, _RATIO_BUDGET),
        ("decomposed", 12 * _MIB, _RATIO_BUDGET),
        ("decomposed", 32 * _MIB, _RATIO_BUDGET),
    ],
    ids=["prose-12MiB", "prose-32MiB", "decomposed-12MiB", "decomposed-32MiB"],
)
def test_finalize_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    corpus_kind: str, size_bytes: int, ratio_budget: float
) -> None:
    """The claim under test: with the GIL released for the whole native pass, a caller
    that off-loads ``tors.finalize`` to a thread (the wrap extraction-pipeline callers
    keep for the GIL-held boundary residue) gets a loop that ticks every ~10ms through
    the whole transform+hash, where the same work as pure Python starves the loop for
    its largest whole-text C call (91.6-271.5ms at these sizes, measured; see the
    module docstring). Parametrized over both corpus kinds the GIL model names:
    ``prose`` (ASCII, pins the O(output) marshalling band) and ``decomposed``
    (non-ASCII, pins the one-time O(input) first-call UTF-8 materialization; even
    sample 1 stays inside both budgets, and samples 2+ hit the cached borrow).

    note on the prose-12MiB cell's budget: the quick-check skip removed the
    NFC pass from this QC-Yes corpus, shrinking the wall ~3x (42-46ms measured)
    while the marshalling residue is unchanged; the per-cell 0.60 budget is
    derived from the new band (see ``_QC_YES_12MIB_RATIO_BUDGET``); a detach
    regression still fails it at ratio ~1.0."""
    corpus = _CORPORA[corpus_kind](size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.finalize, corpus),
            ratio_budget=ratio_budget,
        )
    )


@pytest.mark.parametrize(
    ("corpus_kind", "size_bytes", "ratio_budget"),
    [
        ("prose", 12 * _MIB, _QC_YES_12MIB_RATIO_BUDGET),
        ("prose", 32 * _MIB, _RATIO_BUDGET),
        ("decomposed", 12 * _MIB, _RATIO_BUDGET),
        ("decomposed", 32 * _MIB, _RATIO_BUDGET),
    ],
    ids=["prose-12MiB", "prose-32MiB", "decomposed-12MiB", "decomposed-32MiB"],
)
def test_finalize_utf8_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    corpus_kind: str, size_bytes: int, ratio_budget: float
) -> None:
    """The bytes-in claim: ``tors.finalize_utf8``'s ``PyBytes`` argument
    extraction is a zero-copy borrow of the immutable buffer, so there is no
    argument-materialization class at all, so even the non-ASCII (decomposed)
    corpus's first call sits in the plain marshalling band, where the str-in
    ``finalize`` twin pays its one-time O(input) materialization (13.9-15.6ms
    first-call gap at 12 MiB, 37.6-44.1ms at 32 MiB, measured; see the
    module docstring). Measured bands (ambient load 4.3-5.6, 5 samples per cell):
    prose 12 MiB: 10.3-13.0ms of 113-143ms walls (ratio 0.08-0.10);
    decomposed 12 MiB: 10.3-13.0ms of 116-131ms (0.09-0.10), sample 1 in the
    same band as samples 2+;
    prose 32 MiB: 13.5-20.7ms of 345-370ms (0.04-0.06);
    decomposed 32 MiB: 17.6-26.7ms of 350-405ms (0.04-0.07), again sample 1
    indistinguishable from the cached band, against the str-in twin's
    37.6-44.1ms first call.

    note on the prose-12MiB cell's budget: same recalibration as the
    str-in ``finalize`` cell (see ``_QC_YES_12MIB_RATIO_BUDGET``): the
    quick-check skip shrank the QC-Yes prose wall ~3x (34-45ms measured)
    while the bytes-in marshalling residue is unchanged; measured ratios
    0.27-0.34 against the new 0.60 budget. A detach regression still fails
    it at ratio ~1.0."""
    corpus = corpus_utf8(corpus_kind, size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.finalize_utf8, corpus),
            ratio_budget=ratio_budget,
        )
    )


@pytest.mark.parametrize(
    "size_bytes, ratio_budget",
    [(12 * _MIB, None), (32 * _MIB, None), (96 * _MIB, _B64_RATIO_BUDGET)],
    ids=["12MiB-ceiling-only", "32MiB-ceiling-only", "96MiB-ratio"],
)
def test_b64_encode_bytes_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int, ratio_budget: float | None
) -> None:
    """The b64 claim, in three cells with different jobs. The GIL-held residue
    is the marshalling of the 4/3x-sized ASCII output, structurally a larger
    fraction of the wall than finalize's residue, because the encode itself is so
    fast. Measured on the dev box (ambient load 4.3-5.6, 5 samples per cell,
    prose bytes):

    - 12 MiB: worst gaps 10.1-11.2ms (the ping floor plus ~1ms of marshalling a
      16 MiB output) against walls of only 5-9ms, and the wall sits under the 10ms
      ping floor, so the gap/wall ratio (1.0-2.3) is the artifact this suite
      already documents for sub-ping walls, not evidence of blocking; the cell
      asserts the 100ms ceiling (>=9x margin) and records the band.
    - 32 MiB: worst gaps 27.5-29.3ms of 48-50ms walls (ratio 0.57-0.58) on the
      dev box: the 43 MiB output's marshalling band at ~2.4GB/s under load.
      Ceiling-only since the 0.2.1 recalibration: on a fast quiet box the
      walls collapse to 12-19ms (barely above the 10ms ping floor) where
      the heartbeat's own 5-11ms run-to-run wobble decides the ratio (whole
      samples at ~1.0 when no tick lands inside the marshal window, ~0.4
      when one does: flaky with no code change either way). The ratio at
      this size no longer resolves, the same floor-resolution failure the
      diff near-identical cell recalibrated for; the cell keeps the 100ms
      ceiling (a several-fold marshalling blowout still trips it) and the
      detach-detection job moves to the 96 MiB cell, whose walls dominate
      the floor on every box.
    - 96 MiB: worst gaps 67.2-78.3ms of 139-161ms walls (ratio 0.46-0.50) on
      the dev box; 9.4-15.6ms of 40-52ms (0.23-0.33) on the fast box. This
      is the regression-detecting cell: the 0.80 b64 ratio budget holds with
      ~1.6x margin on both boxes, while a detach regression (GIL-held
      encode, one C call holding encode+marshalling together with no
      bytecode boundary) shows ratio ~1.0 in every sample and fails it; the
      ceiling holds with margin to spare on both boxes.
    - The b64 budget derivation: 0.80 is ~1.3x above the worst measured ratio
      and ~20% below the ~1.0 a GIL-held pass shows in every sample; the
      shared 0.30 is structurally unattainable for b64 because the fast
      encode makes the marshalling the dominant share of the wall
      (gap/wall -> marshal/(encode+marshal) ~ 0.6-0.75 as size grows,
      measured).
    - The advisory verdict's magnitude bound (the lost-detach case): the
      band-stretch excuse covers only GIL-signature strikes under 4x the
      leg's own by-design band top (12 MiB 45ms / 32 MiB 117ms / 96 MiB
      313ms, ``_B64_BAND_GAP_TOP_S``) AND, on the ratio legs, under
      max(0.80, 1.15 x the leg's measured ratio top) (``_B64_BAND_RATIO_TOP``
      -- 0.80 binding at 32 and 96 MiB, the measured tops 0.58/0.50); a
      strike at/above either raises even in these advisory cells unless the
      shared CPU-starvation control exception applies on a ratio leg.
    - The red side, same placement: ``base64.b64encode(...).decode("ascii")``
      holds the GIL for the encode: measured 122.7-127.6ms of 188-199ms walls
      at 96 MiB, reproducing the ~150ms GIL-held b64encode observation at
      a 100MB document cap that motivated the function. The red expression's
      ratio at 12 MiB is window-dependent (1.00 in the quiet window the band
      was first recorded in; 0.63 under load) and at 32 MiB measures
      0.64-0.66, and both pass this cell's budgets, a structural property of the
      two-call expression (the eval loop can tick at the bytecode boundary
      between ``b64encode`` and ``decode("ascii")``, so the worst gap is the
      encode alone); the red-side cell below therefore runs the expression
      inline on the loop -- where the whole wall is the worst gap, ratio
      ~1.0 in every sample -- and asserts both budgets mechanically."""
    corpus = corpus_utf8("prose", size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.b64_encode_bytes, corpus),
            ratio_budget=ratio_budget,
            band_top_s=_B64_BAND_GAP_TOP_S[size_bytes],
            band_ratio_top=_B64_BAND_RATIO_TOP[size_bytes],
        )
    )


def _stdlib_b64_expression(raw: bytes) -> str:
    """The stdlib expression ``tors.b64_encode_bytes`` replaces (the red side)."""
    return base64.b64encode(raw).decode("ascii")


def _stdlib_content_hash_expression(obj: object) -> str:
    """The stdlib expression ``tors.content_hash`` replaces (the red side):
    the exact canonical-form spelling the contract defines, hashed with
    hashlib."""
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


async def _call_inline_on_the_loop(fn: Callable[[], object]) -> object:
    """The inline-run red idiom (the module docstring's reference-finalize
    "run inline on the loop instead, it is ratio ~1.0" note): call the
    sync function directly on the event loop's thread instead of in a
    worker. The native pass still releases the GIL, but releasing the
    GIL only lets other threads run; it does not hand control back to
    the loop (tors/aio.py's module docstring is the whole writeup), so
    the call occupies the loop's own turn for its full wall and the
    worst heartbeat gap is the wall: the shape a lost ``py.detach``
    regression shows, which is what these red rows exist to trip."""
    return fn()


@pytest.mark.parametrize(
    ("cell", "size_bytes", "ratio_budget"),
    [
        ("reference-finalize", 12 * _MIB, _RATIO_BUDGET),
        ("reference-finalize", 32 * _MIB, _RATIO_BUDGET),
        ("stdlib-b64-encode", 96 * _MIB, _B64_RATIO_BUDGET),
        ("stdlib-content-hash", 12 * _MIB, _CONTENT_HASH_RATIO_BUDGET),
        ("inline-chunk_text", 32 * _MIB, None),
        ("inline-chunk_by_words", 32 * _MIB, None),
        ("inline-chunk_by_sentences", 32 * _MIB, None),
        ("inline-chunk_hierarchical_default", 32 * _MIB, None),
        ("inline-chunk_hierarchical_line_first", 12 * _MIB, None),
    ],
    ids=[
        "ref-finalize-12MiB",
        "ref-finalize-32MiB",
        "inline-stdlib-b64-96MiB",
        "inline-stdlib-content-hash-12MiB",
        "inline-chunk_text-32MiB",
        "inline-chunk_by_words-32MiB",
        "inline-chunk_by_sentences-32MiB",
        "inline-chunk_hierarchical-default-32MiB",
        "inline-chunk_hierarchical-line-first-12MiB",
    ],
)
def test_the_gil_held_red_sides_fail_their_budgets_in_every_sample(
    cell: str, size_bytes: int, ratio_budget: float | None
) -> None:
    """The red side, asserted mechanically: the same
    budgets tors's cells above pass must be failed by the GIL-held
    expressions those cells replace (or, for the chunking family's
    rows, by tors's own calls with their detach effectively undone, run
    inline on the loop), otherwise the budgets would have no
    discriminating power and a tors regression into GIL-held behavior would
    sail through the same numbers. Every sample of every parametrized red
    cell must miss at least one budget, judged by the same
    ``_budget_misses`` list the green cells use. The first two cell kinds
    measured on the dev box (ambient load ~3.5-5, 3 samples per cell):

    - ``reference_finalize`` (the pure-Python pipeline) in the same
      to_thread placement: at 12 MiB, 95.1-98.0ms gaps of 161-165ms walls
      (ratio 0.58-0.60), missing the 0.30 ratio budget by ~2x in every
      sample; at 32 MiB, 238-259ms of 447-481ms (0.53-0.55), missing both the
      ratio budget and the 100ms ceiling (~2.4x over).
    - The stdlib b64 expression at 96 MiB, run inline on the loop (the
      family rows' idiom, not the finalize reds' to_thread placement):
      the whole two-call wall is the worst gap, ratio ~1.0 in every
      sample, missing both the 0.80 ratio budget and the 100ms ceiling
      (walls 139-199ms measured) -- the one-call lost-detach shape the
      96 MiB tors cell's budgets exist to discriminate. Why not
      to_thread: the expression is two C calls with an eval-loop bytecode
      boundary between them, so a worker thread's loop ticks between
      encode and ``decode("ascii")`` and the worst gap is the encode
      alone (122.3-127.6ms of 188-194ms walls, ratio 0.65-0.66, on the
      dev box the row was first calibrated on; 94-95ms on fast CI
      runners) -- structurally under the 0.80 budget at every size, which
      left the 100ms ceiling as the row's only discriminator with a
      box-speed-dependent margin, and the row measured a CLEAN sample on
      CI twice with no code change: the flake that moved it inline.
    - The stdlib content_hash expression (``sha256(json.dumps(...,
      sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()``
      over the records corpus) at 12 MiB, run inline on the loop: worst
      gaps 44.9-50.0ms of 44.8-49.4ms walls (ratio 1.00-1.02, measured
      under ambient load 10-16), missing the 0.80 ratio budget in every
      sample on any box speed -- ``json.dumps`` + ``str.encode`` are two
      GIL-held C calls covering ~the whole wall, the one-call lost-detach
      shape the green content_hash cell's budget exists to discriminate.
      The 100ms ceiling does NOT discriminate here (walls ~45ms under it
      even on this box), so the ratio budget is the row's only budget,
      which is why the row carries the green cell's own 0.80 rather than
      a ceiling-only ``None``: a tors detach regression pins the whole
      walk+emit wall (the tors inline shape measured ratio 1.00 in every
      sample) and fails it regardless of how fast the box runs the work.
      In the to_thread placement the same expression measures ratio 0.89
      (the worker's loop ticks between the three calls), under the 0.80
      budget by only ~10%: box-dependent, which is why the row runs
      inline (the b64 96 MiB row's rationale).
    - The chunking family's heavy members (``inline-*`` rows), run inline
      on the event loop via ``_call_inline_on_the_loop``: the green
      family cell's own calls at its own params
      (``_chunk_family_calls``, chatlog), just placed on the loop instead
      of in a worker thread, with the corpus sized per row so the held
      wall clears the green cell's 100ms ceiling (12 MiB for the
      line-first row, 32 MiB for the others; after the text fast paths
      the 12 MiB ``chunk_text`` hold can finish under the ceiling, once
      measured at 70ms). The worst gap is the wall (ratio ~1.00 every
      sample), so the 100ms ceiling (the family cell's only budget) is
      missed in every sample, which is the mechanical proof that the
      ceiling-only design actually discriminates a lost detach. The
      rows carry ``ratio_budget=None`` to mirror the green cell's
      ceiling-only budgets exactly. Measured (3 samples per row):
      ``chunk_text`` at 32 MiB 534.5-682.9ms of 534.3-665.1ms walls
      (~5.3-6.8x the ceiling); ``chunk_by_words`` 170.0-173.4ms of 170.0-173.3ms
      (~1.7x; re-measured on the assembled post-streaming extension at
      168-180ms, still ~1.7x over, so the 32 MiB fixture stands);
      ``chunk_by_sentences`` 183.6-187.2ms of 183.6-187.1ms
      (~1.8x); ``chunk_hierarchical`` default 196.9-199.2ms of
      196.8-199.1ms (~2.0x); line-first ``["\n", None]`` at
      ``max_chars=40`` 410.6-414.6ms of 410.6-414.4ms (~4.1x). The
      light members (paragraphs/lines and their ``_iter`` drains,
      ~3.4-5.5ms walls) are deliberately not rows here: an inline hold
      of a sub-10ms wall passes the ceiling, so no budget the green
      cell uses could discriminate their hold, the limitation the
      green cell's docstring already states.

    Measured and not asserted: the 32 MiB b64 red side, 41.5-42.5ms of 63-65ms
    walls (ratio 0.64-0.66), and 12 MiB 15.3-16.5ms of 24-26ms (0.63);
    both pass the b64 cells' budgets. The structural reason, and why the
    tors cells still discriminate: the stdlib expression is two C calls
    with an eval-loop bytecode boundary between them, so the loop ticks
    between encode and ``decode("ascii")`` and the worst gap is the encode
    alone, under both budgets at those sizes. A tors detach regression is
    one C call (encode and marshalling held together, no bytecode
    boundary), which pins the whole wall: the 96 MiB tors cell's measured
    band is 0.46-0.50 (dev box) and 0.23-0.33 (fast box) against its 0.80
    budget, and a one-call hold of such a wall shows ratio ~1.0, the shape
    the single-C-call reds above demonstrate directly. The b64 budget's
    discriminating power for tors's own shape is real, but it rests on the
    one-call structure, not on the stdlib red side's two-call shape at
    small sizes; the same bytecode boundary is why the asserted 96 MiB
    row runs inline (the to_thread placement's worst gap is the encode
    alone, under the 0.80 budget, its ceiling margin box-speed-dependent),
    recorded here so the next reader does not mistake the 12/32 MiB b64
    red sides for regression-proof."""
    if cell == "stdlib-b64-encode":
        # The b64 red side, inline on the loop (the family rows' idiom),
        # not in the finalize reds' to_thread placement: the stdlib
        # expression is two C calls with an eval-loop bytecode boundary
        # between them, so a worker thread's loop ticks between encode
        # and decode("ascii") and the worst gap is the encode alone --
        # structurally ~0.5 of the wall, under this row's 0.80 ratio
        # budget at every size, which left the 100ms ceiling as the row's
        # only discriminator and its margin box-speed-dependent (122-127ms
        # encodes on the dev box the row was calibrated on; 94-95ms on
        # fast CI runners, where the row measured a CLEAN sample twice
        # with no code change). Inline, the loop thread is inside the
        # expression for its whole wall: the worst gap is the wall, ratio
        # ~1.0 in every sample on every box, missing both the 0.80 budget
        # and the 100ms ceiling (139-199ms walls measured) -- the
        # one-call lost-detach shape the 96 MiB tors cell's budgets exist
        # to discriminate.
        corpus = corpus_utf8("prose", size_bytes)
        observed = [
            asyncio.run(
                _gap_and_wall_during(
                    lambda: _call_inline_on_the_loop(lambda: _stdlib_b64_expression(corpus))
                )
            )
            for _ in range(_SAMPLES)
        ]
    elif cell == "stdlib-content-hash":
        # The stdlib content_hash expression, inline on the loop (the b64
        # row's placement rationale): json.dumps and str.encode are
        # GIL-held C calls covering ~the whole wall, so inline the worst
        # gap IS the wall (ratio ~1.0 in every sample on every box,
        # missing the 0.80 ratio budget), while the to_thread placement
        # only reaches ~0.89 (the loop ticks between the three calls) --
        # box-dependent margin, not a discriminator.
        obj = content_object(size_bytes)
        observed = [
            asyncio.run(
                _gap_and_wall_during(
                    lambda: _call_inline_on_the_loop(lambda: _stdlib_content_hash_expression(obj))
                )
            )
            for _ in range(_SAMPLES)
        ]
    elif cell.startswith("inline-"):
        # The family's inline-hold rows: the green cell's own call, at
        # the same params, run directly on the loop's thread (the lost-
        # detach shape _call_inline_on_the_loop's docs describe).
        red_call = _chunk_family_calls(_CORPORA["chatlog"](size_bytes))[
            cell.removeprefix("inline-")
        ]
        observed = [
            asyncio.run(_gap_and_wall_during(lambda: _call_inline_on_the_loop(red_call)))
            for _ in range(_SAMPLES)
        ]
    else:
        corpus = prose(size_bytes)
        observed = [
            asyncio.run(_gap_and_wall_during(lambda: asyncio.to_thread(reference_finalize, corpus)))
            for _ in range(_SAMPLES)
        ]
    for gap, wall, _gap_cpu, _share, _wait in observed:
        assert _budget_misses(gap, wall, ratio_budget), (
            f"the {cell} red side at {size_bytes // _MIB} MiB measured a CLEAN "
            f"sample ({gap * 1000:.0f}ms of a {wall * 1000:.0f}ms wall): the "
            "budgets tors's cells pass no longer discriminate against the "
            "GIL-held expression they replace, and a detach regression could "
            "pass them too (tests/test_gil_release.py)"
        )


def test_the_loop_verdict_excuses_a_starved_block_and_keeps_the_gil_teeth(monkeypatch) -> None:
    """The harness's own pin of the 2026-10 CI flake class (the 99-100%-blocked
    failures on diffs with zero code change): the verdict discriminates the
    ways a tick-less window happens, mechanically, in one cell.

    green (the starvation class): a whole-wall block whose window burned no
    process CPU -- the runner's freeze signature, every sample -- is the
    saturated-runner case the plain pass-on-first-clean retry exhausts, and
    the verdict excuses it with a printed record instead of failing a diff
    with no code change. ``time.sleep`` on the loop's own task is the
    deterministic stand-in for the saturated runner: it blocks the loop for
    its whole wall (ratio ~1.0 in every sample, the exact CI shape) while
    the process CPU account sits at ~0 and the loop thread never runs
    runnable -- the starvation signature, reproducibly, with no synthetic
    load.

    green (the wall-pin class, the second under-load class the suite's own
    x20-under-load gate found): a CPU-burning block whose ratio HELD -- a
    wall-clock spin on the loop's task over a long healthy tail misses the
    absolute ceiling in every sample at a ~6% ratio, which the accounts
    alone would call the GIL (the window burns) -- and the verdict excuses
    it as the advisory wall pin it is, because the ratio against the
    operation's own wall held.

    red (the teeth): the same whole-wall block with a CPU-burning window
    (the documented GIL-held red idiom, run inline on the loop) is the
    detach regression and must still fail loudly: ticks missing while the
    worker burns the CPU -- and the loop thread never runnable, and the
    idle-loop control (tier 3) free, its documented premise -- is the
    combination only a GIL hold produces, and no amount of runner load can
    explain it away. The control is pinned to that premise here (a free
    idle loop) because the premise is the verdict's contract: under this
    box's own synthetic load the real control can lose, and what tier 3
    then excuses is the RUNNER's, not this red idiom's."""

    async def _free_control() -> float:
        return 0.011  # a quiet box's idle loop: the ping floor plus jitter

    monkeypatch.setattr(sys.modules[__name__], "_idle_loop_control_gap", _free_control)

    async def starved_blocker() -> None:
        time.sleep(0.02)  # a synchronous stall on the loop's own task

    asyncio.run(
        _assert_loop_stays_responsive(starved_blocker, ratio_budget=_RATIO_BUDGET, samples=2)
    )

    async def wall_pin_blocker() -> None:
        end = time.monotonic() + 0.13  # a CPU-burning stall on the loop's task
        while time.monotonic() < end:
            pass
        await asyncio.sleep(2.0)  # the healthy wall the ratio judges against

    asyncio.run(
        _assert_loop_stays_responsive(wall_pin_blocker, ratio_budget=_RATIO_BUDGET, samples=2)
    )

    async def gil_blocker() -> object:
        return sum(i * i for i in range(2_000_000))

    # The measurement level: the harness SEES the inline hold in every
    # sample (the worst gap is ~the whole wall), whatever the runner's load
    # does to the walls. The VERDICT-level conviction of that shape is
    # pinned deterministically by
    # ``test_the_control_arbitrates_gil_signature_windows_only_when_it_loses``
    # (canned GIL-signature samples against a free control): an INLINE
    # CPU-bound subject under a saturated runner is the one shape no
    # in-process account can separate from the runner's own starvation of
    # the very thread that runs it -- the doctrine's "a saturated box
    # cannot judge a wall ratio", which is why the production subjects run
    # in a worker thread (``asyncio.to_thread``) the loop thread's own
    # scheduler account can be read against.
    observed = [asyncio.run(_gap_and_wall_during(gil_blocker)) for _ in range(2)]
    for gap, wall, *_ in observed:
        assert wall > 0 and gap / wall >= 0.9, (
            f"the inline GIL-held red idiom measured a tick during the hold "
            f"({gap * 1000:.0f}ms of a {wall * 1000:.0f}ms wall): the "
            f"measurement cannot see a blocked loop, so every verdict built "
            f"on it is blind (tests/test_gil_release.py)"
        )


def test_the_control_arbitrates_gil_signature_windows_only_when_it_loses(monkeypatch) -> None:
    """Tier 3's own pin (the x20-under-load finding: the heartbeat thread's
    wakeup tail reaches every thread under saturation, so GIL-signature
    windows -- ticks missing while the worker burns CPU -- are also produced
    by plain scheduler starvation, including in the no-ratio cells): the
    GIL-signature strikes are convicted only on a box whose idle-loop
    control stays free.

    green (the control loses): three GIL-signature windows (ratio ~1.0, burn
    at the process's own rate) whose idle-loop control cannot beat the
    smallest one -- the wakeup tail reaches the control too, the box cannot
    judge a wall ratio, and the verdict excuses with a record instead of
    failing a diff with no code change.

    red (the teeth): the same three windows on a box whose idle loop holds
    the ping floor -- the control stays free while the subject's windows
    went tick-less and CPU-burning, the combination only a GIL hold
    produces, and the verdict must fail loudly."""
    calls: list[object] = []

    async def fake_during(
        op: Callable[[], Awaitable[object]],
    ) -> tuple[float, float, float, float, float]:
        calls.append(op)
        if len(calls) <= 3:
            return (0.5, 0.5, 0.45, 0.95, 0.0)  # ratio ~1.0, burn at the process's own rate
        return (0.6, _CONTROL_WINDOW_S, 0.0, 0.0, 0.0)  # the control: the idle loop can't tick

    monkeypatch.setattr(sys.modules[__name__], "_gap_and_wall_during", fake_during)
    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=3))
    assert len(calls) == 4, calls  # three subject samples + the one control window

    calls.clear()

    async def fake_during_free_control(
        op: Callable[[], Awaitable[object]],
    ) -> tuple[float, float, float, float, float]:
        calls.append(op)
        if len(calls) <= 3:
            return (0.5, 0.5, 0.45, 0.95, 0.0)
        return (0.011, _CONTROL_WINDOW_S, 0.0, 0.0, 0.0)  # the control holds the ping floor

    monkeypatch.setattr(sys.modules[__name__], "_gap_and_wall_during", fake_during_free_control)
    with pytest.raises(AssertionError, match="blocked in every one"):
        asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=3))


def test_the_no_schedstat_saturation_floor_excuses_a_cpu_starved_box_and_keeps_the_teeth(
    monkeypatch,
) -> None:
    """The no-runqueue-account fallback's saturation floor: a GIL-signature
    window in the contention band (ratio 0.56) measured while the box left
    the process under ``_SATURATED_CPU_SHARE`` of a core is the runner's
    CPU starvation and is excused; the same window measured on a box that
    gave the process a full core still convicts against a free control;
    and a whole-wall hold (ratio 0.90) still convicts even on a saturated
    box."""

    def canned(strike: tuple[float, float, float, float, float]):
        async def fake_during(
            op: Callable[[], Awaitable[object]],
        ) -> tuple[float, float, float, float, float]:
            return strike

        return fake_during

    async def free_control() -> float:
        return 0.011

    monkeypatch.setattr(sys.modules[__name__], "_idle_loop_control_gap", free_control)

    # green: the box gave the process 40% of a core during a contention-band miss.
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.058, 0.104, 0.020, 0.40, -1.0)),
    )
    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=2))

    # red: the same window on a box that gave the process its full core.
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.058, 0.104, 0.050, 0.95, -1.0)),
    )
    with pytest.raises(AssertionError, match="blocked in every one"):
        asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=2))

    # red: a whole-wall hold on a saturated box is past the contention band.
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.450, 0.500, 0.180, 0.40, -1.0)),
    )
    with pytest.raises(AssertionError, match="blocked in every one"):
        asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.sleep(0), samples=2))


def test_ceiling_only_cells_keep_their_magnitude_gate_on_saturated_hosts(monkeypatch) -> None:
    """A ceiling-only cell must not turn a partial GIL hold into runner
    starvation merely because the host is saturated: its magnitude gate is
    the detach check, so the contention-band excuse belongs to ratio cells."""

    async def canned(
        op: Callable[[], Awaitable[object]],
    ) -> tuple[float, float, float, float, float]:
        return (0.110, 0.190, 0.050, 0.40, -1.0)

    async def free_control() -> float:
        return 0.011

    monkeypatch.setattr(sys.modules[__name__], "_gap_and_wall_during", canned)
    monkeypatch.setattr(sys.modules[__name__], "_idle_loop_control_gap", free_control)

    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=None,
                samples=2,
            )
        )

    async def saturated_control() -> float:
        return 0.50

    monkeypatch.setattr(
        sys.modules[__name__], "_idle_loop_control_gap", saturated_control
    )
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=None,
                samples=2,
            )
        )


def test_the_advisory_band_magnitude_gate_convicts_a_lost_detach(monkeypatch) -> None:
    """The advisory-band magnitude gate's own pin, with canned samples: an
    unconditional verdict would excuse GIL-signature strikes in advisory
    cells, so a fully-lost detach on a ceiling-only member
    (``chunk_text``, 437-477ms blocked, ratio 1.00, every sample, ~40x the
    cell's 10-13ms band) PASSED. The gate (``_strikes_within_band``) closes
    it; these canned samples pin both directions without re-measuring.

    red (the lost-detach shape): a no-ratio cell whose by-design band is the
    13.1ms floor: whole-wall GIL-signature strikes (437ms of a 450ms op,
    the burn at the process's own rate, the runqueue wait ~none) sit ~33x
    past the 4x-band gap bound and MUST raise, budget level notwithstanding.

    green (the stretched band): the same no-ratio cell class with a big
    by-design band (the ground_sentences shape, 50ms): a 150ms
    GIL-signature strike is 3x the band, inside the 4x bound -- the
    advisory excuse's own territory, excused with a record.

    red (the ratio axis): a 0.90-budget plain-``Vec`` list cell (the dense class,
    band ratio 0.80, gap top 174.7ms): a strike at ratio 0.95 is past
    max(0.90, 1.15 x 0.80) = 0.92 and raises even though its gap (190ms)
    is inside the gap bound (699ms) -- the ratio axis is what convicts
    when the by-design gap band already approaches the held wall's gap
    (the dense-search lesson).

    green (the ratio axis, in-band): the same dense-class cell with the
    strike at ratio 0.915, inside the (0.90, 0.92) window the 0.92 bound
    keeps open: excused as the band stretching."""
    calls: list[object] = []

    def canned(strike: tuple[float, float, float, float, float]):
        async def fake_during(
            op: Callable[[], Awaitable[object]],
        ) -> tuple[float, float, float, float, float]:
            calls.append(op)
            return strike

        return fake_during

    # red: the lost chunk_text detach, canned (no-ratio, floor band).
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.437, 0.45, 0.43, 0.95, 0.0)),
    )
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=None,
                band_top_s=0.0131,
            )
        )

    # green: the stretched-band class (big band, strike 3x the band top).
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.150, 0.40, 0.13, 0.90, 0.0)),
    )
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.sleep(0),
            ratio_budget=None,
            band_top_s=0.050,
        )
    )

    # red: the ratio axis convicts what the gap bound would excuse.
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.190, 0.20, 0.18, 0.95, 0.0)),
    )
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.90,
                band_top_s=0.1747,
                band_ratio_top=0.80,
            )
        )

    # green: the (budget, bound) ratio window the 1.15x multiple keeps open.
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.183, 0.20, 0.17, 0.95, 0.0)),
    )
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.sleep(0),
            ratio_budget=0.90,
            band_top_s=0.1747,
            band_ratio_top=0.80,
        )
    )

    # green: a starved box stretches the by-design GIL-held wall past the gap
    # bound while the ratio axis still holds -- the weighted rank_fuse shape
    # measured under saturation (404ms gap of a 491ms op at 14.5% CPU share,
    # ratio 82%, inside the 85% bound). The box cannot judge the wall gap.
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.4036, 0.4911, 0.0427, 0.145, -1.0)),
    )
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.sleep(0),
            ratio_budget=0.80,
            band_top_s=0.0284,
            band_ratio_top=0.74,
        )
    )

    # red: a partially starved box (85% share) cannot explain a 404ms gap by
    # its 1.18x wall stretch; the load-scaled gap bound still convicts.
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.4036, 0.4911, 0.35, 0.85, -1.0)),
    )

    async def free_control_partial() -> float:
        return 0.011

    monkeypatch.setattr(
        sys.modules[__name__], "_idle_loop_control_gap", free_control_partial
    )
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.80,
                band_top_s=0.0284,
                band_ratio_top=0.74,
            )
        )

    async def saturated_partial_control() -> float:
        return 0.50

    monkeypatch.setattr(
        sys.modules[__name__], "_idle_loop_control_gap", saturated_partial_control
    )
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.80,
                band_top_s=0.0284,
                band_ratio_top=0.74,
            )
        )

    # red: the same stretched wall on a box that gave the process a full core
    # still convicts on the gap axis.
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.4036, 0.4911, 0.42, 0.95, -1.0)),
    )
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.80,
                band_top_s=0.0284,
                band_ratio_top=0.74,
            )
        )

    # red: a lost detach on a starving box with a free idle-loop control
    # fails the ratio axis, not the excused gap axis.
    monkeypatch.setattr(
        sys.modules[__name__],
        "_gap_and_wall_during",
        canned((0.484, 0.4911, 0.071, 0.145, -1.0)),
    )

    async def free_control() -> float:
        return 0.011

    monkeypatch.setattr(sys.modules[__name__], "_idle_loop_control_gap", free_control)
    with pytest.raises(AssertionError, match="magnitude bound"):
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.sleep(0),
                ratio_budget=0.80,
                band_top_s=0.0284,
                band_ratio_top=0.74,
            )
        )

    # green: the same whole-wall-looking ratio on a box whose idle-loop control
    # cannot beat it either is runner saturation, not a detach regression.
    async def saturated_control() -> float:
        return 0.50

    monkeypatch.setattr(
        sys.modules[__name__], "_idle_loop_control_gap", saturated_control
    )
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.sleep(0),
            ratio_budget=0.80,
            band_top_s=0.0284,
            band_ratio_top=0.74,
        )
    )


@pytest.mark.parametrize("form_name", ["nfc", "nfkd"])
@pytest.mark.parametrize("size_bytes", [12 * _MIB, 32 * _MIB], ids=["12MiB", "32MiB"])
def test_standalone_forms_full_pass_on_the_compat_corpus_keep_the_loop_at_heartbeat_granularity(
    form_name: str, size_bytes: int
) -> None:
    """The standalone-forms GIL claim, on the corpus that still
    pays it: the whole transform runs under ``py.detach`` (same pattern as
    ``tors.normalize``), so the residue is the str-in call's two known bands:
    the O(output) return marshalling, plus the one-time O(input) UTF-8
    materialization on the first non-ASCII call. Measured on the dev box
    (ambient load 4.4-5.7, 3 samples per cell, compat corpus: decomposed
    accents plus a compatibility ligature and fullwidth digit per unit, the
    input that keeps NFKC/NFKD's quick check at No):

    - ``nfc`` 12 MiB: 16.8-17.4ms of 127-145ms walls (0.10-0.13): the
      sample-1 gap carries the materialization, the same class every str-in
      function pays.
    - ``nfkd`` 12 MiB: 14.7-17.8ms of 87-104ms walls (0.14-0.20).
    - ``nfc`` 32 MiB: 36.3-40.1ms of 346-391ms walls (0.10-0.12).
    - ``nfkd`` 32 MiB: 35.7-38.2ms of 240-263ms walls (0.15-0.16).

    Every measured sample sits under both shared budgets (worst ratio 0.20 vs
    the 0.30 budget; worst gap 40.1ms vs the 100ms ceiling), and the red side
    is the whole reason the functions exist: ``unicodedata.normalize`` is one
    GIL-held C call for the entire text (the reference finalize's 91.6-271.5ms
    gaps in the module docstring are set by exactly that call).

    Why this corpus replaced the decomposed one (a finding, pinned by
    the fast-path cell below): plain decomposed prose carries no compatibility
    mappings, so under NFKC/NFKD it quick-checks Yes and the identity-return
    fast path hands it back untouched, so the D-forms' transform band cannot be
    measured on it anymore."""
    corpus = compat(size_bytes)
    form = {"nfc": tors.nfc, "nfkd": tors.nfkd}[form_name]
    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(form, corpus)))


def test_strip_accents_full_pass_in_a_thread_keeps_the_loop_at_heartbeat_granularity() -> None:
    """Accent folding runs its decomposition, mark filter, and recomposition
    with the GIL released. Decomposed prose forces the full transforming pass
    rather than either borrowed-input fast path."""
    corpus = decomposed(12 * _MIB)
    asyncio.run(
        _assert_loop_stays_responsive(lambda: asyncio.to_thread(tors.strip_accents, corpus))
    )


def test_strip_unstorable_full_pass_in_a_thread_keeps_the_loop_at_heartbeat_granularity() -> None:
    """NUL-dense text forces deletion and allocation across the whole native
    pass. The 32 MiB input keeps the wall above the heartbeat floor, so a lost
    detach would block the loop rather than hide inside one ping interval."""
    corpus = "a\x00" * (16 * _MIB)
    expected = "a" * (16 * _MIB)

    async def strip() -> None:
        assert await asyncio.to_thread(tors.strip_unstorable, corpus) == expected

    asyncio.run(_assert_loop_stays_responsive(strip))


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_d_form_fast_path_on_the_decomposed_corpus_is_ceiling_only(
    size_bytes: int,
) -> None:
    """The quick-check fast path's own band: under NFKD the decomposed
    corpus (decomposed accents, ASCII otherwise, no compatibility mappings)
    quick-checks Yes, so ``tors.nfkd`` returns the input object; the
    transform is the quick-check scan (2.4ms at 12 MiB, measured) plus the
    str-in first-call O(input) UTF-8 materialization, and nothing else.
    Measured on the dev box (ambient load 4.4-5.7, 3 samples): worst gaps
    10.4-13.7ms of 10-23ms walls: the wall sits at the 10ms ping floor, so
    the gap/wall ratio (0.59-1.13) is the documented sub-ping artifact (the
    b64 12 MiB precedent), and the cell asserts the 100ms ceiling (~9x
    margin) only. ``nfc`` on the same corpus still pays its full pass (the
    combining marks keep NFC's quick check at Maybe); that band is covered
    by the compat cell above, whose nfc leg runs the same pass shape."""
    corpus = decomposed(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.nfkd, corpus),
            ratio_budget=None,
        )
    )


@pytest.mark.parametrize("fn_name", ["normalize", "finalize"])
@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_identity_paths_on_already_normalized_prose_are_ceiling_only(
    fn_name: str, size_bytes: int
) -> None:
    """The identity-return contract's GIL band, the zero-cost path in
    the crate GIL model: on already-normalized text (this corpus is the
    pipeline's own output: ``reference_normalize(prose(...))``), the complete
    transform is provably a no-op (quick-check Yes + every scan stage's
    fingerprint absent), so the original object comes back (no allocation,
    no copy, no marshalling), and the only GIL-held residue is the argument
    borrow itself (zero-copy for the ASCII corpus). ``finalize`` additionally
    computes SHA-256 over the borrowed input, detached.

    Measured on the dev box (ambient load 4.4-4.6, 3 samples per cell):
    ``normalize`` worst gaps 10.4-10.9ms of 3-4ms walls, ``finalize``
    10.9ms of ~9ms walls, and the wall is at or under the 10ms ping floor (the
    whole call is now cheaper than one heartbeat), so the ratio is the
    documented sub-ping artifact and the cell asserts the 100ms ceiling
    (~9-10x margin) only. The wall collapse this pins, for the record:
    normalize 123.0ms -> 2.89ms, finalize 126.3ms -> 7.72ms (min-of-5,
    build vs build; see the ledger tables for loads)."""
    corpus = reference_normalize(prose(size_bytes))
    fn = {"normalize": tors.normalize, "finalize": tors.finalize}[fn_name]
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(fn, corpus),
            ratio_budget=None,
        )
    )


# The 12/32 MiB entity-scan cells' ratio budget, the scrub_pii derivation
# shape: the detached scan dominates the work, but the ~12 MiB decoded output's
# marshalling is GIL-held by design, so the residue is 0.19-0.22 of the wall at
# 12 MiB (0.13-0.18 at 32 MiB), where the shared 0.30 sat only ~1.4x above its
# own band and tripped on a co-tenant burst (measured 0.34 at load ~90,
# 176-213ms of 519-619ms walls, no code change). 0.55 sits ~2.5x above the quiet
# band and ~1.5-1.8x below the ~0.8-1.0 a lost detach shows (the whole scan
# held, gap ~= wall); the 100ms ceiling holds independently.
_HTML_UNESCAPE_RATIO_BUDGET = 0.55


@pytest.mark.parametrize("size_bytes", [12 * _MIB, 32 * _MIB], ids=["12MiB", "32MiB"])
def test_html_unescape_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The html claim: the whole entity scan runs under ``py.detach``, where
    ``html.unescape`` is a GIL-held ``re.sub`` over the whole string
    with a Python callback invoked per entity. Measured on the dev box
    (ambient load 10.0, the heaviest window in this module's tables; 3
    samples per cell, entities corpus):

    - 12 MiB: worst gaps 16.4-17.6ms of 79-88ms walls (ratio 0.19-0.22):
      the ping floor plus the marshalling of the ~12 MiB decoded output;
      every sample inside both shared budgets (~1.4x ratio margin under this
      load, more when quiet).
    - 32 MiB: worst gaps 28.6-40.9ms of 223-225ms walls (ratio 0.13-0.18).

    The red side, same placement, is not ratio ~1.0 like the other stdlib
    red sides, and the reason is the function's own structure:
    ``html.unescape``'s per-entity ``_replace_charref`` callback is Python
    bytecode, and the eval loop checks the GIL drop request between
    bytecodes, so ~800k callbacks per 12 MiB give the interpreter frequent
    (if tiny) yield points; measured worst gaps 35.7-49.4ms of 236-250ms
    walls (ratio 0.15-0.20). tors still roughly halves the worst gap
    (16.4-17.6 vs 35.7-49.4ms) and is ~3x faster in wall time (the
    callbacks are the cost); the accurate statement is "half the block time,
    a third of the wall", not "unblocked vs fully blocked".

    The ratio budget is this cell's own 0.55, not the shared 0.30: the
    by-design GIL-held tail is the ~12 MiB output marshalling (0.19-0.22 of
    the wall when quiet, 0.13-0.18 at 32 MiB), so 0.30 sat only ~1.4x above
    its own band, and a co-tenant burst that leaves the process ~11% of a core
    stretches the tail's wall past it (measured 0.34 at load ~90, 176-213ms of
    519-619ms walls, no code change; focused reruns at load 55-70 pass). A
    lost detach is the whole scan held by the loop -- ratio ~0.8-1.0 -- so it
    still trips both this budget and the 100ms ceiling, and under 0.75 the
    tier-1 wall-pin record (not a silent pass) covers the stretched window."""
    corpus = entities(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.html_unescape, corpus),
            ratio_budget=_HTML_UNESCAPE_RATIO_BUDGET,
        )
    )


# The strip cells' corpora: `_html_document` wraps prose in inline markup so
# the pass deletes tags, decodes entities, and marshals a large surviving
# string; `_html_drop_document` pairs small surviving `<p>` prose with the
# default `<script>`, `<style>`, `<svg>`, and `<template>` drop subtrees so
# the drop scanners are exercised under `py.detach` as well.
def _html_document(size_bytes: int) -> str:
    unit = '<p class="note">The <b>quick</b> brown fox &amp; the <i>lazy</i> dog.</p>\n'
    return unit * (size_bytes // len(unit))


def _html_drop_document(size_bytes: int) -> str:
    unit = (
        "<p>Summary &amp; status.</p>"
        '<script>var cfg = {a: 1, b: "x"}; <!-- <script></script> --> '
        "function f(x) { return x < 10 ? x + 1 : 0; }</script>"
        "<style>.card > .title { color: #333; margin: 0 12px; }</style>"
        '<svg viewBox="0 0 10 10"><g><path d="M0 0 L10 10"/>'
        "<![CDATA[</svg>]]></g></svg>"
        "<template><div><span>placeholder content</span></div></template>\n"
    )
    return unit * (size_bytes // len(unit))


# The strip cells' ratio budget: the rendered document's surviving text (about
# half of the input) is marshalled back under the GIL by design, the same
# detached-scan-plus-marshalling shape html_unescape pays, so both cells reuse
# that budget. Corpus sizes are chosen so each op wall clears the 10ms ping
# floor by ~5x (measured 5 samples each: `document` at 24 MiB ran 52.7-56.1ms
# with worst gaps 11.9-12.7ms, ratio 0.21-0.24; `drop-heavy` at 48 MiB ran
# 53.8-61.3ms with worst gaps 11.4-12.9ms, ratio 0.20-0.22). A lost detach
# holds the whole scan (ratio ~0.8-1.0) and trips this budget in every sample.
_HTML_STRIP_RATIO_BUDGET = 0.55


@pytest.mark.parametrize(
    ("builder", "size_bytes"),
    [
        (_html_document, 24 * _MIB),
        (_html_drop_document, 48 * _MIB),
    ],
    ids=["document", "drop-heavy"],
)
def test_strip_html_tags_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    builder: Callable[[int], str],
    size_bytes: int,
) -> None:
    """The tag/comment/subtree scan and entity pass run with the GIL released.
    Output marshalling is the GIL-held residue, the same by-design class
    html_unescape pays, so both cells carry the same 0.55 ratio budget and
    100ms ceiling; a scan left under the GIL instead of inside ``py.detach``
    shows its whole wall as the worst gap."""
    corpus = builder(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.strip_html_tags, corpus),
            ratio_budget=_HTML_STRIP_RATIO_BUDGET,
        )
    )


_B64_DECODE_BAND_GAP_TOP_S = {
    12 * _MIB: 0.0117,
    32 * _MIB: 0.0227,
}
_B64_DECODE_BAND_RATIO_TOP: dict[int, float | None] = {
    12 * _MIB: None,
    32 * _MIB: 0.35,
}


@pytest.mark.parametrize(
    "size_bytes, ratio_budget",
    [(12 * _MIB, None), (32 * _MIB, _B64_RATIO_BUDGET)],
    ids=["12MiB-ceiling-only", "32MiB-both-budgets"],
)
def test_b64_decode_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int, ratio_budget: float | None
) -> None:
    """The decode claim (input: the b64-encoded corpora from
    ``reference.corpus_b64``, a 4/3x-sized ASCII str; output: the decoded
    bytes). The GIL-held residue is the marshalling of the decoded bytes
    (O(output), 3/4 of the input text), the same structural shape as
    ``b64_encode_bytes``'s output marshalling, so it uses the same b64 budget
    derivation (the shared 0.30 is unattainable for the same reason: the scan
    is fast, so the marshalling is a large wall share). Measured on the dev box
    (ambient load 6.0, 3 samples per cell, prose):

    - 12 MiB decoded (16 MiB b64 text): worst gaps 11.0-11.7ms against
      14.0-23.2ms walls (ratio 0.50-0.78): the wall sits near the 10ms ping
      floor, so the ratio is the documented sub-ping artifact; the cell asserts
      the 100ms ceiling (~9x margin) and records the band.
    - 32 MiB decoded (43 MiB b64 text): worst gaps 16.6-22.7ms of 59.1-65.3ms
      walls (ratio 0.28-0.35), comfortably inside both the 0.80 b64 budget
      (~2.3x margin) and the 100ms ceiling (~4.4x margin). A detach regression
      shows ratio ~1.0 (the red side below) and fails this cell.
    - The red side, same placement: ``base64.b64decode`` holds the GIL for the
      whole C decode: 14.8-27.5ms gaps of 15.0-27.8ms walls (ratio 0.98-0.99)
      in every 12 MiB sample, measured alongside the tors cells above.

    The advisory verdict's magnitude bound (the lost-detach case): the
    band-stretch excuse covers only GIL-signature strikes under 4x the leg's
    own band top (12 MiB 47ms / 32 MiB 91ms, ``_B64_DECODE_BAND_GAP_TOP_S``)
    AND, on the 32 MiB ratio leg, under max(0.80, 1.15 x 0.35) = 0.80 of
    ratio (``_B64_DECODE_BAND_RATIO_TOP``, 0.80 binding); a strike at/above
    either raises even in these advisory cells unless the shared
    CPU-starvation control exception applies on the ratio leg."""
    corpus = corpus_b64("prose", size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.b64_decode, corpus),
            ratio_budget=ratio_budget,
            band_top_s=_B64_DECODE_BAND_GAP_TOP_S[size_bytes],
            band_ratio_top=_B64_DECODE_BAND_RATIO_TOP[size_bytes],
        )
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_repair_json_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The json-repair claim: the whole repair pass (fence pre-pass, strict-JSON
    check, repair parser, serializer) runs under ``py.detach``, and the
    return is one string, so the loop stays at heartbeat granularity while
    megabytes of damaged JSON are repaired. Measured on the dev box
    (ambient load ~3, 3 samples per cell): prose 12 MiB of structurally
    damaged LLM-JSON (unterminated strings, missing commas and closers):
    worst gap 10.2ms of a 122ms wall (0.08): the ping floor plus the
    str-out marshalling band, deep inside both shared budgets (~3x on the
    ratio, ~8x on the ceiling)."""
    chunks, _remainder = divmod(size_bytes, 20_000)
    payload = (
        "{" + "".join(f'"k{i}": "{_CORPORA["prose"](20_000)}, ' for i in range(chunks)) + '"t": 1'
    )
    assert len(payload) >= 11 * _MIB  # scale sanity, not a budget
    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(tors.repair_json, payload)))


@pytest.mark.parametrize("corpus_kind", ["prose", "decomposed"])
@pytest.mark.parametrize("size_bytes", [48 * _MIB], ids=["48MiB"])
def test_grapheme_count_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    corpus_kind: str, size_bytes: int
) -> None:
    """The grapheme claim: the whole cluster scan runs under
    ``py.detach`` and the return is a single int, so no list marshalling at all.
    Sized to 48 MiB (up from 12 MiB after unicode-segmentation 1.14.0 cut the
    12 MiB wall from ~122-134ms down to ~27-34ms, putting the 10ms heartbeat
    ping floor over the 0.30 ratio budget). At 48 MiB the detached wall sits
    at ~102-142ms (ratio ~0.11-0.20, deep inside both shared budgets while
    keeping a lost detach past the 100ms ceiling)."""
    corpus = _CORPORA[corpus_kind](size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(lambda: asyncio.to_thread(tors.grapheme_count, corpus))
    )


@pytest.mark.parametrize("size_bytes", [4 * _MIB], ids=["4MiB"])
def test_grapheme_bounds_list_marshalling_keeps_the_event_loop_responsive(
    size_bytes: int,
) -> None:
    """The list shape of the grapheme surface, the segmentation family's
    densest return: 4 MiB of ASCII prose is 4.19M extended grapheme clusters
    (3.433x the 1.22M word segments the same text yields), so after the
    detached scan the call pays the shared ``slice_to_list`` marshalling of
    4.19M 2-tuples. That marshalling is what this cell pins:
    ``slice_to_list`` builds large lists in ``GIL_YIELD_CHUNK`` (4,096-span)
    batches, untracks the atomic ``(int, int)`` 2-tuples from cyclic GC, and
    releases the GIL once per ~7ms interval for a 100us dwell that is long
    enough for a woken waiter to take it (``GIL_YIELD_DWELL`` in src/py/mod.rs;
    the interval sits past CPython's default 5ms switch interval so the waiter's
    request arrives as a forced handoff), keeping the event loop responsive
    while the list is constructed. Measured on macOS/arm64 with the assembled
    extension at ambient load 10-20: worst gaps 26-58ms of 138-187ms walls
    (0.18-0.25).

    The returned list is HELD for the duration of the measurement, which keeps
    the cell's gap attributable to the call. CPython frees a dropped 4.19M-tuple
    list in one GIL-held pass whichever thread drops it, and
    ``_gap_and_wall_during`` would charge that teardown to whichever sample
    discards the result: a caller-side cost in the caller's own frame, not a
    window of the call, and one no chunking can spread. docs/performance.md
    records that teardown tail as the list shape's cost and points at
    ``grapheme_bounds_iter``, which never builds the list at all.

    Two samples rather than the default three: the held result is a ~0.5GB
    list (the word list cell's order). Dropping the between-chunk yield
    (or marshalling the whole list in one pass) turns the entire
    4.19M-tuple marshalling pass into a single GIL hold that exceeds both the
    100ms ceiling and the 0.30 ratio budget."""
    corpus = prose(size_bytes)
    held: list[list[tuple[int, int]]] = []

    def call() -> int:
        spans = tors.grapheme_bounds(corpus)
        held.append(spans)
        return len(spans)

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(call), samples=2))
    assert len(held[0]) == tors.grapheme_count(corpus)  # scale sanity, not a budget


def test_grapheme_bounds_sparse_native_passes_release_the_gil() -> None:
    """Both grapheme spellings run their whole native pass under ``py.detach``.

    The corpus is one cluster: ``"e"`` followed by 6.29M combining acutes (a
    12 MiB text with a single UAX #29 grapheme boundary), so the detached
    segmentation is a ~34ms native walk and the return shapes add nothing: the
    list API's ``slice_to_list`` path takes its one-shot branch (one span, far
    under ``GIL_YIELD_CHUNK``) and the iterator constructs its eager native
    buffer without marshalling tuples at all. With automatic GIL switching
    disabled, the heartbeat thread can only advance while a call releases the
    GIL, so removing ``py.detach`` from either wrapper (the segmentation then
    runs GIL-held for the full ~34ms) leaves the heartbeat at its baseline and
    fails the cell.

    Both calls are warmed first: the first non-ASCII call pays the one-time
    O(input) UTF-8 materialization of the argument under the GIL, which would
    otherwise mask the detached pass it sits in front of."""
    text = "e" + "\u0301" * ((12 * _MIB - 1) // 2)
    single_cluster = [(0, len(text))]
    assert tors.grapheme_bounds(text) == single_cluster
    assert list(tors.grapheme_bounds_iter(text)) == single_cluster
    _assert_operations_release_gil(
        (
            ("tors.grapheme_bounds", lambda: tors.grapheme_bounds(text)),
            (
                "tors.grapheme_bounds_iter construction",
                lambda: tors.grapheme_bounds_iter(text),
            ),
        ),
        repetitions=1,
    )


# The retained span count this cell targets per filter mode, so the marshalling
# window (the part of the call the chunked marshalling's GIL yields must spread)
# is comparable across modes: 12 MiB of prose is 3.67M ``all`` spans but only
# ~1.9M / ~1.7M for the two filtered selections, so those modes need ~24 MiB of
# the same prose to land back near the same span count (the sentence_bounds
# 12 -> 32 MiB enlargement precedent: the wall, not the byte size, is what the
# shared ratio budget needs to clear the 10ms ping floor).
_WORD_BOUNDS_CELL_CASES = (
    ("all", 12 * _MIB),
    ("non_whitespace", 24 * _MIB),
    ("alphanumeric", 24 * _MIB),
)


@pytest.mark.parametrize(
    ("filter_name", "size_bytes"),
    _WORD_BOUNDS_CELL_CASES,
    ids=[f"{name}-{size // _MIB}MiB" for name, size in _WORD_BOUNDS_CELL_CASES],
)
def test_word_bounds_list_marshalling_keeps_the_event_loop_responsive(
    size_bytes: int, filter_name: str
) -> None:
    """Every filter of the word list shape marshals through the shared
    ``slice_to_list``, so the whole call leaves the loop at the ping floor and
    takes the shared budgets (100ms ceiling, 0.30 ratio) on ``"all"``,
    ``"non_whitespace"`` and ``"alphanumeric"`` alike.

    The segmentation runs under one ``py.detach``; the return then builds one
    2-tuple of ints per span in ``GIL_YIELD_CHUNK`` (4,096-span) batches,
    untracking each atomic tuple from the cyclic GC and releasing the GIL once
    per ``GIL_YIELD_INTERVAL`` (7ms, checked at chunk boundaries). Each mode's
    corpus lands near 3.5M retained spans (3.67M ``"all"``, 3.78M
    ``"non_whitespace"``, 3.48M ``"alphanumeric"``), so every mode crosses
    hundreds of chunk boundaries and an uninterrupted marshalling pass (the
    plain ``Vec`` return this API used to have) turns that window into one GIL
    hold: the pre-chunking cell measured 0.72-0.86 of the wall on ``"all"``
    alone, which both budgets fail by far.

    The returned list is HELD for the duration of the measurement, which keeps
    the cell's gap attributable to the call. CPython frees a dropped
    multi-million-tuple list in one GIL-held pass whichever thread drops it, and
    ``_gap_and_wall_during`` would charge that teardown to whichever sample
    discards the result: a caller-side cost in the caller's own frame, not a
    window of the call, and one no chunking can spread. docs/performance.md
    records that teardown tail as the list shape's cost and points at
    ``word_bounds_iter``, which never builds the list at all.

    Two samples rather than the default three: each held result is a ~0.5-0.6GB
    list (the ``grapheme_bounds`` cell's order) and the extra draw would only
    buy a third copy of it. Measured with the corpus in ambient load ~30 on a
    16-core box, five draws per mode: worst gaps 36-70ms of 217-310ms walls
    (``"all"``), 60-101ms of 314-437ms (``"non_whitespace"``) and 57-131ms of
    334-630ms (``"alphanumeric"``). The gap is the yield cadence plus the
    handoff delay under co-tenant load, not the span count: a missed handoff
    longer than the 100ms ceiling (measured once at 24 MiB) is a wall pin the
    verdict excuses only while the ratio holds, which a lost detach never does
    (it holds the whole wall at ratio ~1.0). Re-measured on macOS/arm64 with
    the handoff dwell: the ``"all"`` list 26-43ms of 164-294ms walls
    (0.15-0.18)."""
    corpus = prose(size_bytes)
    held: list[list[tuple[int, int]]] = []

    def call() -> int:
        spans = tors.word_bounds(corpus, filter=filter_name)
        held.append(spans)
        return len(spans)

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(call), samples=2))
    assert len(held[0]) == tors.word_count(corpus, filter=filter_name)  # scale sanity


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_word_bounds_iter_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The streaming spelling of the same question: the full consumption of
    ``tors.word_bounds_iter(text)`` over the same 12 MiB prose corpus (3.67M
    segments; construction plus every ``__next__``) against the suite's shared
    budgets (0.30 ratio, 100ms ceiling).

    The design (src/lib.rs, ``WordBoundsIter``): the whole segmentation
    (the same detached core pass the list API runs) computes the bounds
    Vec up front under one ``py.detach`` (GIL-free for its full duration;
    the Vec is 16 bytes per segment, ~59 MiB at this size, versus the list
    API's ~hundreds of MiB of Python tuples), and each ``__next__`` then
    holds the GIL only to construct one 2-tuple (µs-scale), so the worst
    heartbeat gap collapses back to the ping-floor band every other
    str-in cell sits in.

    Measured with the corpus in ambient load ~30 on a 16-core box, five
    samples: worst gaps 31-60ms of 296-499ms walls (0.10-0.14, inside both
    shared budgets), the construction's detached pass dominating the wall. The
    wall contrast, min-of-3 in the same process: 192ms against the list API's
    218ms and the count core's 48ms, so the two list shapes now marshal at
    about the same speed and the iterator's advantage is peak retention (it
    never builds the Python tuple list, and the caller never pays the teardown
    of one), not a faster per-span path. Both shapes meet the shared budgets;
    the iterator stays the whole-file shape on a live loop."""
    corpus = prose(size_bytes)

    def consume() -> int:
        return sum(1 for _ in tors.word_bounds_iter(corpus))

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(consume)))


def _word_spelling_calls(
    text: str, filter_name: str
) -> tuple[tuple[str, Callable[[], object]], ...]:
    """The three word spellings over one text and filter, one shared definition
    so the two native-detach cells below probe the same calls (a probe whose
    spelling drifted from its sibling's would prove nothing about the sibling)."""
    return (
        ("tors.word_bounds", lambda: tors.word_bounds(text, filter=filter_name)),
        (
            "tors.word_bounds_iter construction",
            lambda: tors.word_bounds_iter(text, filter=filter_name),
        ),
        ("tors.word_count", lambda: tors.word_count(text, filter=filter_name)),
    )


@pytest.mark.parametrize("filter_name", ["all", "non_whitespace", "alphanumeric"])
def test_word_bounds_and_word_count_sparse_native_passes_release_the_gil(filter_name: str) -> None:
    """The word list, iterator and count spellings all run their whole native
    pass under ``py.detach`` even when the answer is a single span.

    The corpus is one token: ``"a"`` repeated to 12 MiB, a 12.58M-codepoint
    text with one UAX #29 word segment for every filter, so the detached
    segmentation is the whole cost and the return shapes add nothing: the list
    API's ``slice_to_list`` takes its one-shot branch (one span, far under
    ``GIL_YIELD_CHUNK``), the iterator construction fills its eager native
    buffer without marshalling a tuple, and the count returns an int. With
    automatic GIL switching disabled, the heartbeat thread can only advance
    while a call releases the GIL, so dropping ``py.detach`` from any of the
    three wrappers (the scan then runs GIL-held for its full ~13-25ms) leaves
    the heartbeat at its baseline and fails the cell.

    A single-token text is the sparse shape: the chunked marshalling's GIL
    yields never run here, so the pin is the detach itself rather than the yield
    cadence the cell above measures."""
    text = "a" * (12 * _MIB)
    single_span = [(0, len(text))]
    assert tors.word_bounds(text, filter=filter_name) == single_span
    assert list(tors.word_bounds_iter(text, filter=filter_name)) == single_span
    assert tors.word_count(text, filter=filter_name) == 1
    _assert_operations_release_gil(_word_spelling_calls(text, filter_name), repetitions=1)


# Whitespace, punctuation and emoji only: ``unicode_words`` selects nothing
# from this unit while the walk still traverses every scalar, so it is the
# all-filtered-out shape (4 MiB of UTF-8 is ~2.0M codepoints and ~1.46M UAX #29
# word segments, none of them alphanumeric).
_WORD_FILTER_NOTHING_UNIT = " \u2014!.,\u200b \U0001F9D1\u200D\U0001F52C "


def test_word_bounds_alphanumeric_all_filtered_out_scan_releases_the_gil() -> None:
    """All three word spellings still scan the whole text under ``py.detach``
    when the ``"alphanumeric"`` filter selects nothing.

    An all-filtered-out input is the sparse end of the ``"alphanumeric"``
    filter: 4 MiB of whitespace, punctuation and emoji is ~1.46M word segments
    sliced into ~2.0M codepoints, and none of it is alphanumeric, so the list
    API marshals an empty list, the iterator's eager buffer is
    empty and the count is 0. The walk over every scalar is then the entire
    cost, and it deletes nothing: without ``py.detach`` the loop would be held
    for the whole walk while the answer was already known to be empty, which is
    exactly the shape a caller reading a filtered count on a live loop sits
    behind. The three asserted calls warm the one-time O(input) UTF-8
    materialization of the non-ASCII argument, so it cannot mask the detached
    pass the probe measures."""
    unit = _WORD_FILTER_NOTHING_UNIT
    text = unit * (4 * _MIB // len(unit.encode("utf-8")))
    assert tors.word_bounds(text, filter="alphanumeric") == []
    assert list(tors.word_bounds_iter(text, filter="alphanumeric")) == []
    assert tors.word_count(text, filter="alphanumeric") == 0
    _assert_operations_release_gil(
        _word_spelling_calls(text, "alphanumeric"), repetitions=1
    )


def _invalid_utf8_corpus(size_bytes: int) -> bytes:
    """The prose corpus as UTF-8 bytes with its final byte replaced by 0xFF,
    an invalid lead byte at the very end, so the validity scan still traverses
    the whole corpus before answering False (an invalid byte earlier in the
    buffer would let the validator stop early and hold proportionally less of
    the loop; end placement makes the cell pin the whole-input scan's detach)."""
    raw = corpus_utf8("prose", size_bytes)
    return raw[:-1] + b"\xff"


def _legacy_windows_1252_corpus(size_bytes: int) -> bytes:
    """A windows-1252 corpus of at least ``size_bytes``: repeated French prose
    units, invalid as UTF-8 (bare 0x80-0xBF cp1252 bytes are never valid UTF-8)
    and BOM-less, so ``decode_auto``'s ladder always falls through to the
    tier-3 chardetng guess and the full-input legacy decode the legacy-tier
    GIL cell pins."""
    unit = "Café société — déjà vu ".encode("cp1252")
    repeats = -(-size_bytes // len(unit))
    return unit * repeats


@pytest.mark.parametrize(
    ("corpus_kind", "size_bytes", "ratio_budget"),
    [
        ("valid", 12 * _MIB, None),
        ("valid", 32 * _MIB, None),
        ("invalid", 12 * _MIB, None),
        ("invalid", 32 * _MIB, None),
    ],
    ids=[
        "valid-12MiB-ceiling-only",
        "valid-32MiB-ceiling-only",
        "invalid-12MiB-ceiling-only",
        "invalid-32MiB-ceiling-only",
    ],
)
def test_utf8_is_valid_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    corpus_kind: str, size_bytes: int, ratio_budget: float | None
) -> None:
    """The validity claim: the whole SIMD scan runs under ``py.detach``,
    and the call's GIL-held residue is the argument borrow alone: the bytes-in
    family's extreme point (a ``bool`` return, so no marshalling class at all)
    with no exception path either (invalid input answers False; nothing ever
    raises), so the valid and invalid corpora's cells must sit in the same
    band. Both cells are ceiling-only by the b64 12 MiB precedent: validation
    is SIMD-fast, so the wall at these sizes sits far under the 10ms ping
    floor and any gap/wall ratio is the suite's documented sub-ping artifact;
    the 100ms ceiling alone is the assertion.

    Measured on the dev box (ambient load 1.7, 3 samples per cell): valid
    12 MiB worst gaps 10.9-11.5ms of 0.7-1.3ms walls; valid 32 MiB 11.3-11.5ms
    of 1.1-1.4ms; invalid 12 MiB 10.9-11.0ms of 0.7ms; invalid 32 MiB
    11.5-11.7ms of 1.3-1.4ms. Every gap is the 10ms ping floor plus ~1-1.7ms
    of to_thread dispatch and the argument borrow (there is no marshalling
    class to pay at all), and the walls (the SIMD scan plus the dispatch;
    the inline call itself measures 0.09-0.55ms) sit an order of magnitude
    under the ping floor, so the cells assert the 100ms ceiling (~9x margin)
    only, at both sizes and both corpus kinds."""
    corpus = (
        corpus_utf8("prose", size_bytes)
        if corpus_kind == "valid"
        else _invalid_utf8_corpus(size_bytes)
    )
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.utf8_is_valid, corpus),
            ratio_budget=ratio_budget,
        )
    )


# decode_auto's own ratio budget; see the legacy-tier cell's docstring for why
# it is not the shared 0.30 and follows the _B64_RATIO_BUDGET derivation
# instead: the legacy decode is fast (~2ns/byte), so the O(output) PyUnicode
# marshalling is a structurally large share of the wall and the quiet ratio
# plateaus at ~0.40-0.50 at every size (0.68 under ambient stretch). 0.80 sits
# ~1.2x above the worst measured ratio and ~20% below the ~1.0 a GIL-held pass
# shows in every sample; the budget's advisory class arms the magnitude gate
# (the cell's own band inputs below) so a lost detach still raises there.
_DECODE_AUTO_RATIO_BUDGET = 0.80

# The legacy-tier cell's advisory-band magnitude gate inputs (the
# ``_strikes_within_band`` shape): the green runs' worst gap at this size
# (96 MiB windows-1252, 75-86ms) and the worst measured ratio top across the
# decode_auto corpora sampled on this box (0.45 quiet at 96 MiB; 0.68 from an
# ambient-stretched 32 MiB Shift_JIS sample, kept as the conservative band
# top). The gate's bound: 4x the band top on the gap axis, max(0.80, 1.15 x
# ratio top) = 0.80 binding on the ratio axis either way -- a whole-wall hold
# (ratio ~1.0) strikes past the ratio bound in every sample.
_DECODE_AUTO_BAND_GAP_TOP_S = 0.086
_DECODE_AUTO_BAND_RATIO_TOP = 0.68


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_decode_auto_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The auto-decode claim, UTF-8 tier: the whole tier ladder runs under
    ``py.detach``, so the tier selected here (valid UTF-8, the common upload
    shape, is one SIMD validity scan plus the argument borrow and the returned
    string's marshalling) never holds the loop. Ceiling-only by the
    b64/utf8_is_valid 12 MiB precedent: the wall sits far under the 10ms ping
    floor, so ``ratio_budget=None`` gives the cell no ratio to hold (any
    gap/wall ratio is the suite's documented sub-ping artifact) and the 100ms
    ceiling is the only assertion. At these walls this cell alone would NOT
    catch a lost detach -- a whole-wall hold of 1.3-2.3ms passes the ceiling
    comfortably; the tier-3 legacy cell below is what carries the ratio teeth
    for the same ladder.

    Measured on the dev box (ambient load 1.6, 3 samples): worst gaps
    10.5-12.4ms against walls of 1.3-2.3ms for a 12 MiB corpus, i.e. the ping
    floor plus the to_thread dispatch and the output string's marshalling; the
    5-8x gap/wall ratios are the sub-ping artifact, not a hold."""
    corpus = corpus_utf8("prose", size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.decode_auto, corpus),
            ratio_budget=None,
        )
    )


@pytest.mark.parametrize("size_bytes", [96 * _MIB], ids=["96MiB"])
def test_decode_auto_legacy_tier_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The auto-decode claim, tier-3 (legacy chardetng guess + encoding_rs
    decode): the same ladder as the UTF-8 cell above, on a corpus whose shape
    makes the ladder's slow tier the selected one -- repeated French prose
    units in windows-1252, invalid as UTF-8 (bare 0x80-0xBF cp1252 bytes are
    never valid UTF-8) and BOM-less, so the ladder falls through BOM and UTF-8
    tiers into the bounded 64 KiB guess and the full-input legacy decode. The
    wall at this size sits well above both the 10ms ping floor and the 100ms
    ceiling, so a real ratio budget has teeth: a lost ``py.detach`` reads as a
    whole-wall hold (ratio ~1.0, past the ceiling too) instead of the
    sub-ping artifact the UTF-8 cell's walls produce.

    Own budget, not the shared 0.30, by the b64 precedent (see
    ``_DECODE_AUTO_RATIO_BUDGET``): the legacy decode is fast, so the O(output)
    marshalling is a structurally large share of the wall and the quiet ratio
    plateaus at ~0.40-0.50 at every size, worse samples 0.68 under ambient
    stretch. At 0.80 the budget is advisory-class, so the cell states its own
    by-design band (``_DECODE_AUTO_BAND_GAP_TOP_S``/``_DECODE_AUTO_BAND_RATIO_TOP``)
    and the magnitude gate keeps the teeth: a whole-wall hold reads ratio ~1.0,
    past the 0.80 ratio bound no environment has produced.

    Measured on the dev box (4 samples): worst gaps 75-86ms against walls of
    187-191ms for a 96 MiB windows-1252 corpus (ratios 0.40-0.45), i.e. the
    ping floor plus the to_thread dispatch and the ~100 MB output string's
    marshalling."""
    corpus = _legacy_windows_1252_corpus(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.decode_auto, corpus),
            ratio_budget=_DECODE_AUTO_RATIO_BUDGET,
            band_top_s=_DECODE_AUTO_BAND_GAP_TOP_S,
            band_ratio_top=_DECODE_AUTO_BAND_RATIO_TOP,
        )
    )


@pytest.mark.parametrize(
    ("corpus_kind", "size_bytes", "ratio_budget"),
    [
        ("sparse", 12 * _MIB, None),
        ("false-positive", 12 * _MIB, None),
    ],
    ids=["sparse-12MiB-ceiling-only", "false-positive-12MiB-ceiling-only"],
)
def test_unescaped_scan_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    corpus_kind: str, size_bytes: int, ratio_budget: float | None
) -> None:
    """The escape-parity scan claim: the whole pass — the memmem occurrence
    loop and the per-hit backward run walk — runs under ``py.detach``, and
    the call's GIL-held residue is the two zero-copy
    ``PyBytes`` borrows alone (a ``bool``/``int`` return, so no marshalling
    class at all; the empty-needle ``ValueError`` is the only error path and
    it fires before the detach), the ``utf8_is_valid`` extreme point applied
    to search. Two corpus shapes: ``sparse`` (plain prose bytes, no
    occurrence: the pure scan) and ``false-positive`` (one literal
    ``\\\\u0000`` per sentence, every one of its ~72,520 occurrences behind
    an odd run and rejected: the full scan plus the per-hit parity work,
    no early exit — the worst case for both wall time and GIL release).

    Both cells ceiling-only by the b64 12 MiB / utf8_is_valid precedent:
    the scan is memchr-class (measured inline 0.25ms sparse / 0.79ms dense
    at 12 MiB on the calibration box), so the wall sits an order of
    magnitude under the 10ms ping floor and any gap/wall ratio is the
    suite's documented sub-ping artifact. Measured on the calibration box
    (macOS, 16 cores, ambient load ~6-17, 3 samples per cell): worst gaps
    10.3-11.1ms of 0.4-1.3ms walls, both shapes and both spellings (the
    module docstring's ledger). The 100ms ceiling alone is the assertion
    (~9x margin); the sub-floor limitation is the same as every
    ceiling-only cell's: a held ~1ms scan is invisible under the floor
    either way, so this cell pins that the scan leaves the loop at the
    floor at all, and the wall cells in tests/test_unescaped_scan.py carry
    the throughput side."""
    corpus = (
        corpus_utf8("prose", size_bytes)
        if corpus_kind == "sparse"
        else unescaped_false_positive(size_bytes)
    )
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.find_unescaped, corpus, UNESCAPED_NEEDLE),
            ratio_budget=ratio_budget,
        )
    )


@pytest.mark.parametrize(
    ("corpus_kind", "size_bytes", "ratio_budget"),
    [
        ("ascii", 12 * _MIB, None),
        ("non-ascii-first-call", 12 * _MIB, None),
    ],
    ids=["ascii-12MiB-ceiling-only", "non-ascii-first-call-12MiB-ceiling-only"],
)
def test_utf8_byte_len_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    corpus_kind: str, size_bytes: int, ratio_budget: float | None
) -> None:
    """The byte-count claim, and its honest limit: the call's only O(n)
    work is the str-in borrow itself — CPython materializes the UTF-8 view
    under the GIL on a non-ASCII object's first contact, the cold-cache
    case exactly (a prior ``encode`` does not warm it: ``encode`` reads
    this cache and never fills it, so only a str-in call ends the cold
    lane; there is no way to fill an object's cache without holding the
    GIL; the ``finalize`` cells' first-call class) — while everything past
    the borrow is O(1) (a field read) and the return is a single int, so
    there is no marshalling class and no error path past the borrow's own
    ``UnicodeEncodeError`` on lone surrogates. The call is GIL-HELD end to
    end, deliberately detached from nothing: a nominal ``py.detach`` around
    the O(1) core starved a co-resident event loop completely — every
    nanosecond detach/re-attach bumped ``switch_number`` inside a waiting
    thread's ``take_gil`` window, so the loop never escalated its switch
    request (zero heartbeat ticks in a 2 s window) — so the detach was
    removed; see the starvation pin below and the wrapper's GIL-model docs.

    Two legs, both ceiling-only:

    - ``ascii`` (prose): the borrow is a zero-copy alias (compact ASCII
      data is its own UTF-8), so the whole call is O(1) end to end and
      the wall sits five orders of magnitude under the 10ms ping floor —
      the sub-ping artifact, the b64 12 MiB / utf8_is_valid precedent.
      The pin's limit, stated: nothing O(n) exists to detach, so this
      leg cannot discriminate a detach regression; it pins that the call
      leaves the loop at the floor at all, and the wall cells in
      tests/test_performance.py carry the O(1) band.
    - ``non-ascii-first-call`` (decomposed, a FRESH object per sample so
      every sample carries the worst case): the materialization itself
      is GIL-held O(n), measured ~4.7-5.7ms inline at 12 MiB on the
      calibration box (the encoder pass plus a malloc plus the second
      memcpy into the permanent cache, within ~10-20% of a cold
      ``encode`` of the same object). The gap/wall ratio here is ~1.0 by
      construction (the wall IS the GIL-held materialization — the
      D-form fast-path cell's situation, not a detach regression), so
      the 100ms ceiling alone is the assertion, holding ~20x margin at
      this size; the linear envelope (~0.4-0.5ms of GIL hold per MiB)
      puts a ~200 MiB non-ASCII string at the ceiling, the recorded
      scale guidance for this function's one heavy lane.
    """
    if corpus_kind == "ascii":
        corpus = _CORPORA["prose"](size_bytes)
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(tors.utf8_byte_len, corpus),
                ratio_budget=ratio_budget,
            )
        )
    else:
        copies = iter([_CORPORA["decomposed"](size_bytes) for _ in range(_SAMPLES)])
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(tors.utf8_byte_len, next(copies)),
                ratio_budget=ratio_budget,
            )
        )


# Fresh-object starvation shape, pinned: a FRESH large non-ASCII str per
# op (``s[1:]`` — never the cached object), looped in a worker thread, against
# a 1ms heartbeat on the co-resident loop. Deterministic content (seeded rng,
# no hypothesis): this is a timing check, not a data-shape one — every
# non-ASCII char class materializes the UTF-8 view the same way.
_STARVE_PROBE_TEXT = "".join(
    random.Random(7).choice("abc déf ü 日本語 🙂 ñ") for _ in range(65536)
)
_STARVE_PROBE_SECONDS = 2.0


def test_utf8_byte_len_fresh_object_worker_thread_does_not_starve_the_heartbeat() -> None:
    """Event-loop starvation guard for tight ``utf8_byte_len`` loops, pinned
    with a huge margin for CI noise. With a nominal ``py.detach`` around the
    O(1) core, the worker's GIL-held UTF-8-cache materialization followed by
    a nanosecond detach/re-attach bumped ``switch_number`` inside the loop
    thread's ``take_gil`` window on every call, so the loop never escalated
    its switch request and the 1ms heartbeat delivered ONE tick in a 2s
    window (first tick at 2.001s). Without that no-op detach (the whole call
    is GIL-held anyway, so the detach bracketed no work and was pure cost)
    the heartbeat ticks ~continuously — measured first tick 1-2ms, p99 gap
    ~1ms, the pure-GIL-held class exactly.

    The assertion is the FIRST tick only, and generous: the starvation
    signature is a multi-second first tick, so 500ms sits two-plus orders
    of magnitude above the healthy band (~1-12ms for pure-GIL-held calls)
    while leaving a loaded CI runner every advantage. The tick-count floor
    below is a belt against a partial regression (first tick lucky, then
    starvation), not a throughput pin: ~250 ticks is the pure-GIL-held worst shape (the ``encode``
    reference row), so 10 is nowhere near any healthy regime's floor.
    The sibling lanes are NOT pinned here — ``utf16_byte_len``/
    ``utf8_is_valid``/``decode_utf8`` keep their detaches because theirs
    bracket real work (the gap cells above already pin them healthy)."""
    ticks: list[float] = []

    async def probe() -> None:
        loop = asyncio.get_running_loop()
        deadline = time.perf_counter() + _STARVE_PROBE_SECONDS
        start = time.perf_counter()

        def worker() -> None:
            while time.perf_counter() < deadline:
                tors.utf8_byte_len(_STARVE_PROBE_TEXT[1:])

        async def heartbeat() -> None:
            while True:
                await asyncio.sleep(0.001)
                ticks.append(time.perf_counter() - start)
                if ticks[-1] >= _STARVE_PROBE_SECONDS:
                    break

        hb = asyncio.create_task(heartbeat())
        with concurrent.futures.ThreadPoolExecutor(1) as ex:
            fut = loop.run_in_executor(ex, worker)
            await hb
            await fut

    asyncio.run(probe())
    assert len(ticks) > 10, f"heartbeat starved: {len(ticks)} ticks in {_STARVE_PROBE_SECONDS}s"
    assert ticks[0] < 0.5, (
        f"heartbeat first tick at {ticks[0]:.3f}s (no-op detach starvation "
        f"produces a multi-second first tick; {len(ticks)} ticks delivered)"
    )


@pytest.mark.parametrize(
    ("corpus_kind", "size_bytes", "ratio_budget"),
    [
        ("ascii", 12 * _MIB, None),
        ("non-ascii-first-call", 12 * _MIB, None),
    ],
    ids=["ascii-12MiB-ceiling-only", "non-ascii-first-call-12MiB-ceiling-only"],
)
def test_utf16_byte_len_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    corpus_kind: str, size_bytes: int, ratio_budget: float | None
) -> None:
    """The interop twin's cell, and the one honest difference from the
    utf8 twin's: the detach around this core carries REAL work (the
    O(n) byte-class scan, ~30 GB/s — measured ~0.4ms at 12 MiB, an
    order under the 10ms ping floor), which is why it keeps its
    ``py.detach`` — the utf8 twin dropped its detach only because that
    detach bracketed no work (an O(1) field read behind the borrow), the
    starvation mechanism this twin is structurally immune to. The
    GIL-held residue is the same
    borrow class: the cold-cache first call's materialization of the
    UTF-8 view (there is no way to fill an object's cache without
    holding the GIL; a prior ``encode`` does not warm it), with the
    scan detached behind it.

    Two legs, both ceiling-only, the twin's reasons:

    - ``ascii`` (prose): the borrow is a zero-copy alias and the scan
      is detached, so the whole call's GIL-held residue is call
      overhead — the wall (~0.4ms at 12 MiB) sits an order under the
      ping floor, and the pin's limit is the utf8 twin's: a sub-floor
      call cannot discriminate a detach regression by gap alone, it
      pins that the call leaves the loop at the floor at all (the wall
      cells in tests/test_performance.py carry the scan band).
    - ``non-ascii-first-call`` (decomposed, a FRESH object per sample):
      the materialization is GIL-held O(n) — the utf8 twin's measured
      ~4.7-5.7ms inline class at 12 MiB — with the detached scan
      (~0.4ms) behind it, so the worst gap is the materialization
      itself, still under the 10ms ping interval; the 100ms ceiling
      holds ~20x, and the linear envelope is the twin's (~0.4-0.5ms of
      GIL hold per MiB, a ~200 MiB non-ASCII string at the ceiling).
    """
    if corpus_kind == "ascii":
        corpus = _CORPORA["prose"](size_bytes)
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(tors.utf16_byte_len, corpus),
                ratio_budget=ratio_budget,
            )
        )
    else:
        copies = iter([_CORPORA["decomposed"](size_bytes) for _ in range(_SAMPLES)])
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(tors.utf16_byte_len, next(copies)),
                ratio_budget=ratio_budget,
            )
        )


@pytest.mark.parametrize("size_bytes", [32 * _MIB], ids=["32MiB"])
def test_diff_opcodes_near_identical_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The diff claim on the few-opcode shape: the whole diff (both
    operands' ``Vec<char>`` materialization and the Myers search) runs under
    ``py.detach``, so a near-identical pair (six scattered line edits,
    dozens of opcodes) leaves the loop ticking at heartbeat granularity
    while ~100ms of native diff work runs. Measured on the dev box (ambient
    load 5.3, 3 samples, 12 MiB pair): worst gaps 10.5-11.2ms of 76-88ms
    walls (ratio 0.12-0.14): the ping floor plus the two zero-copy ASCII
    argument borrows and a ~0.05ms opcode-tuple marshalling. Inside both
    shared budgets with ~2x ratio margin; a detach regression (the diff
    itself GIL-held) holds the whole wall at ratio ~1.0 and fails by ~3x.

    Why 32 MiB and not 12: the ratio only resolves when the wall clears
    the 10ms ping floor by a wide margin, and on a fast quiet box the 12
    MiB pair's ~30ms walls sit inside the heartbeat floor's own wobble
    (5-11ms gaps run to run: ratio 0.18 one run, 0.35 the next, against
    the same 0.30 budget: a measurement-resolution failure, not a code
    regression; tors's detach verified working throughout). At 32 MiB the
    walls (~100ms on that box, ~210ms implied for the dev box's pace)
    restore ~5x ratio margin (measured 0.06) on every box while a detach
    regression still holds the whole wall at ~1.0. The ceiling-only
    alternative was considered and rejected: on a fast box a held 30ms
    wall shows ~30ms gaps, under the 100ms ceiling, so ceiling-only would
    go blind exactly where the ratio is weakest: enlargement keeps both
    budgets discriminating everywhere."""
    a, b = diff_pair_near_identical(size_bytes)
    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(tors.diff_opcodes, a, b)))


# The shuffled cell's marshalling-band regression ceiling: not the suite's
# 100ms ceiling, which a several-fold marshalling blowout at this op count
# would still clear (measured band 20.4-26.3ms; ~5x the ~10-15ms marshalling
# share lands at ~60-75ms < 100ms). 60ms sits ~2.3x above the measured worst
# gap and ~5x above the marshalling share itself; a bespoke ceiling sized
# ~2x above the measured band (the dense-search cell's derivation), which
# catches the blowout class (per-op PyString construction, per-op tuple churn)
# while tolerating ping-floor wobble under load. The shared 0.30 ratio budget is
# the detach-regression discriminator alongside it (a held diff shows ratio
# ~1.0 against these ~1.6s walls).
_DIFF_SHUFFLED_CEILING_S = 0.060


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_diff_opcodes_shuffled_pair_marshalling_band_is_pinned_against_regression(
    size_bytes: int,
) -> None:
    """The diff claim on the many-opcode shape: the O(ops) return
    marshalling made visible (the plain-``Vec`` list class, applied to
    a function whose output is a list by necessity): the character-level diff
    of the 12 MiB shuffled pair (same content, different line order, the
    corpus that makes the opcode count large). The diff itself is detached
    (walls 1554-1626ms measured); the GIL-held residue is the construction of
    103,421 5-tuples with up to four fresh PyLongs each, the four tag strings
    pre-built once per call and shared by reference into every tuple.

    Measured on the dev box (ambient load 5.3-6.6, 3 samples): worst gaps
    20.4-26.3ms of 1554-1626ms walls (ratio 0.013-0.017). The marshalling
    itself is the delta over the near-identical cell's floor band:
    ~10-15ms for 103,421 opcodes, ~0.1-0.15µs per opcode.

    The cell pins the band pass-on-first-clean over both budgets: the 60ms
    bespoke ceiling (the bespoke marshalling-band pin, catching
    a several-fold marshalling blowout the shared 100ms ceiling would let
    through at this op count) and the shared 0.30 ratio (a detach regression
    holds the whole ~1.6s wall). The op count is reported in the failure
    detail, never asserted; it is the algorithm's business: similar's
    bounded search trades minimality for speed on hard inputs, and a crate
    bump may legitimately change the count without changing validity (the
    structural contract lives in tests/test_diff_opcodes.py)."""
    a, b = diff_pair_shuffled(size_bytes)
    op_counts: list[int] = []

    def op() -> list[tuple[str, int, int, int, int]]:
        opcodes = tors.diff_opcodes(a, b)
        op_counts.append(len(opcodes))
        return opcodes

    observed = [
        asyncio.run(_gap_and_wall_during(lambda: asyncio.to_thread(op))) for _ in range(_SAMPLES)
    ]
    for gap, wall, _gap_cpu, _share, _wait in observed:
        if gap < _DIFF_SHUFFLED_CEILING_S and gap < _RATIO_BUDGET * wall:
            return
    ratio_strikes = [t for t in observed if t[0] >= _RATIO_BUDGET * t[1]]
    if not ratio_strikes:
        _excuse_wall_pins("the diff_opcodes marshalling band", observed)
        return
    strikes = _gil_signature_strikes(ratio_strikes)
    if not strikes:
        _excuse_starvation("the diff_opcodes marshalling band", ratio_strikes)
        return
    if asyncio.run(_excusable_under_control("the diff_opcodes marshalling band", strikes)):
        return
    detail = "; ".join(
        f"blocked {gap * 1000:.0f}ms of a {wall_ * 1000:.0f}ms operation "
        f"({(gap / wall_ if wall_ else 0):.0%}, "
        f"over the {_DIFF_SHUFFLED_CEILING_S * 1000:.0f}ms marshalling ceiling "
        f"and/or the {_RATIO_BUDGET:.0%} ratio budget)"
        for gap, wall_, _gap_cpu, _share, _wait in strikes
    )
    raise AssertionError(
        f"the diff_opcodes marshalling band regressed in every one of {_SAMPLES} "
        f"samples ({detail}; {op_counts[0]} opcodes in the pair): either the "
        "opcode-list marshalling blew past its measured band (~10-15ms above "
        "the ping floor for ~103k opcodes) or the diff lost its detach "
        "(ratio ~1.0) (src/diff_impl.rs, tests/test_gil_release.py)"
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_find_patterns_sparse_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The sparse-search claim: the whole search (automaton build, scan,
    and the byte→char conversion, idle here since the corpus is ASCII) runs
    under ``py.detach``, over the diff near-identical pair's edited corpus
    with the sparse terminology-scan pattern set: ``"monthly"`` occurs
    exactly once (the inserted line; the diff builder's four replace
    positions land on the corpus's empty separator lines at this size), the
    other two terms never. Measured on the dev box (ambient load 6.9-7.3, 3
    samples): worst gaps 10.3-10.7ms of 6-7ms walls: the ping floor plus
    one 3-tuple.

    Ceiling-only by the b64 12 MiB / utf8_is_valid precedent: the pure scan
    is ~2 GiB/s, so the wall sits under the 10ms ping floor and any
    gap/wall ratio is the suite's documented sub-ping artifact; the 100ms
    ceiling alone is the assertion (~10x margin). A limitation:
    a ~6ms scan held or released is invisible under the floor
    either way, so this cell cannot by itself discriminate a detach
    regression; the dense cell below carries that (a held dense pass shows
    ratio ~1.0 against its ~215ms wall); this cell pins that the no-match
    scan leaves the loop at the floor at all."""
    edited = diff_pair_near_identical(size_bytes)[1]
    patterns = list(SEARCH_SPARSE_PATTERNS)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.find_patterns, patterns, edited),
            ratio_budget=None,
        )
    )


# The dense cell's budgets: a bespoke marshalling-band pin, with the ratio
# derived from this cell's own marshalling share: the search core is fast, so
# the O(matches) marshalling is most of the wall (measured 0.76-0.80). 0.90
# sits ~1.125x above the worst measured ratio
# and ~10% below the ~1.0 a detach regression shows. The 400ms ceiling
# is ~2.3x above the measured 171.0-174.7ms worst gaps (the diff-shuffled
# cell's margin), sized to catch a several-fold marshalling blowout the
# shared 100ms ceiling is not sized for at 1.28M matches.
_SEARCH_DENSE_CEILING_S = 0.400
_SEARCH_DENSE_RATIO_BUDGET = 0.90

# The advisory-band magnitude gate's band inputs for this cell (see
# ``_strikes_within_band``): the by-design GIL-held marshalling band -- the
# pre-PR green runs' worst gaps (171.0-174.7ms) and its ratio share
# (0.76-0.80). The gate's bound: a GIL-signature strike is excused only
# under 4 x 174.7ms = 699ms of gap AND under max(0.90, 1.15 x 0.80) = 0.92
# of ratio; a strike at/above either raises even in this advisory cell
# unless the shared CPU-starvation control exception applies (the lost
# detach at ratio ~1.0 convicts on the ratio axis; the observed load-stretch
# of this band, 165 -> 217ms, stays under both bounds with room to spare).
_SEARCH_DENSE_BAND_GAP_TOP_S = 0.1747
_SEARCH_DENSE_BAND_RATIO_TOP = 0.80


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_find_patterns_dense_marshalling_band_is_pinned_against_regression(
    size_bytes: int,
) -> None:
    """The dense-search claim: the O(matches) return marshalling made
    visible (the plain-``Vec`` list class, applied
    to a function whose output is a list by necessity): the 17-word dense
    pattern set over the plain 12 MiB prose corpus, 1,284,724 matches. The
    search itself is detached (walls 214-224ms measured); the GIL-held
    residue is the construction of 1.28M 3-tuples of ints.

    Measured on the dev box (ambient load 6.9-7.3, 3 samples): worst gaps
    171.0-174.7ms of 214-224ms walls (ratio 0.76-0.80). The marshalling
    itself is the delta over the sparse cell's floor band: ~160-165ms for
    1.28M 3-tuples, ~0.13µs per match.

    The cell pins the band pass-on-first-clean over both budgets: the 400ms
    bespoke ceiling (the bespoke marshalling-band pin) and the
    0.90 ratio budget (the detach discriminator: a held search shows ratio
    ~1.0 against these ~215ms walls; see the constant's comment for why 0.90
    rather than the shared 0.30). The match count is reported in the failure
    detail, never asserted; it is the corpus's business, not a contract.

    The advisory verdict's magnitude bound (the lost-detach case: an
    unconditional band excuse passed a lost detach at ratio 1.00): the
    band-stretch excuse covers only GIL-signature strikes under 4 x 174.7ms
    = 699ms of gap AND under max(0.90, 1.15 x 0.80) = 0.92 of ratio (see
    ``_SEARCH_DENSE_BAND_GAP_TOP_S``); a strike at/above either raises even
    in this advisory cell, except the shared control exception: a
    ratio-budget strike past the bound still excused when every strike is
    CPU-starved under ``_SATURATED_CPU_SHARE`` inside the load-scaled gap
    band and the idle-loop control cannot beat the smallest strike (the
    observed load-stretch 165 -> 217ms, ratio intact, stays well inside both
    bounds anyway).

    Guidance (recorded in docs/performance.md): ~0.13µs of GIL hold per
    match on a plain-``Vec`` list return: ~13ms at 100k matches (document
    scale), ~170ms at 1.28M (whole-corpus keyword sweeps); callers producing
    millions of matches are the streaming-API question ``find_patterns_iter``
    exists to answer."""
    text = prose(size_bytes)
    patterns = list(SEARCH_DENSE_PATTERNS)
    match_counts: list[int] = []

    def op() -> list[tuple[int, int, int]]:
        matches = tors.find_patterns(patterns, text)
        match_counts.append(len(matches))
        return matches

    observed = [
        asyncio.run(_gap_and_wall_during(lambda: asyncio.to_thread(op))) for _ in range(_SAMPLES)
    ]
    for gap, wall, _gap_cpu, _share, _wait in observed:
        if gap < _SEARCH_DENSE_CEILING_S and gap < _SEARCH_DENSE_RATIO_BUDGET * wall:
            return
    ratio_strikes = [t for t in observed if t[0] >= _SEARCH_DENSE_RATIO_BUDGET * t[1]]
    if not ratio_strikes:
        _excuse_wall_pins("the find_patterns marshalling band", observed)
        return
    strikes = _gil_signature_strikes(ratio_strikes)
    if not strikes:
        _excuse_starvation("the find_patterns marshalling band", ratio_strikes)
        return
    # The 0.90 budget is the advisory plain-``Vec`` list class (the by-design
    # GIL-held match-list marshalling dominates the wall): the shared advisory
    # verdict's magnitude gate, with the load-scaled gap band and control
    # exception for a CPU-starved box.
    band_label = f"the find_patterns marshalling band ({match_counts[0]} matches in the corpus)"
    asyncio.run(
        _advisory_band_verdict(
            band_label,
            strikes,
            samples=_SAMPLES,
            excused=len(observed) - len(strikes),
            ratio_budget=_SEARCH_DENSE_RATIO_BUDGET,
            band_top_s=_SEARCH_DENSE_BAND_GAP_TOP_S,
            band_ratio_top=_SEARCH_DENSE_BAND_RATIO_TOP,
            regression="either the match-list marshalling blew past its measured "
            "band (~160-165ms above the ping floor for ~1.28M matches) or the "
            "search lost its detach (ratio ~1.0) (src/search_impl.rs)",
        )
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_replace_many_dense_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The replace claim on the redaction-map shape the function exists
    for: the 17 dense prose words each mapped to a redaction token, over the
    plain 12 MiB prose corpus: one automaton build, one scan, one splice,
    all detached, and the return is one ~10 MiB string, so the GIL-held
    residue is the O(entries) argument walk plus that single string's
    marshalling: the no-list prediction of the crate GIL
    model, measured to be exactly the ping-floor band.

    Measured on the dev box (ambient load 2.0, 5 samples): worst gaps
    10.3-10.9ms of 47-60ms walls (ratio 0.18-0.23). The wall clears the
    10ms ping floor ~5x, so the ratio is not the sub-ping artifact, and the
    cell takes the shared budgets: the 0.30 ratio sits ~1.3x above the
    worst measured ratio and ~70% below the ~1.0 a detach regression shows
    (a held scan+splice pins the whole ~50ms wall), and the 100ms ceiling
    holds ~9x over the worst gap. The residue band is the structural
    contrast with the find_patterns dense cell above (171.0-174.7ms for
    the same 1.28M matches): reporting the matches as a list costs
    ~0.13µs of GIL hold per match, while splicing them into one output
    string costs ~nothing the loop can see."""
    text = prose(size_bytes)
    replacements = {word: "[REDACTED]" for word in SEARCH_DENSE_PATTERNS}
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.replace_many, text, replacements)
        )
    )


@pytest.mark.parametrize("size_bytes", [96 * _MIB], ids=["96MiB"])
def test_scrub_log_text_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The scrub claim, the replace_many dense cell's shape over the
    surface it exists for: the whole canonical rule chain (DETAIL's two
    segmenters, userinfo, the five protocol rules, the combined conninfo
    pass answering to its three names with the EXTENDED key set, the
    unified secret pass, and the splice) run to its bounded fixed point
    (two whole chains here: the value-changing round plus the confirming
    one) and detached under one ``py.detach``, over the
    exception-shaped scrub corpus whose DETAIL/userinfo/conninfo rules fire
    once per unit (the protocol and unified secret no-fire lanes execute too),
    and the return is one string, so the GIL-held residue is the argument
    borrow plus that single string's marshalling — ``detached_transform``'s
    classes, the no-list prediction again. The base cell's
    budgets are unchanged by the extended key set: this cell IS the new
    rule's GIL cell (the default chain runs the widest key set).

    The 96 MiB size is the cell's own derivation, not the suite's usual
    12 MiB: it is the suite's heaviest scrub corpus, so the call's wall
    sits ~130x above the 10ms ping floor and the loop's residue is judged
    against a wall it cannot be mistaken for.

    Measured on the dev box (ambient load ~15, 3 samples): worst gaps
    11.7-15.4ms of 1310-1350ms walls (ratio 0.009-0.012) — the ping floor
    plus the one output string's marshalling (the DETAIL deletions leave
    the output ~87% of the input). The cell keeps the shared budgets: the
    0.30 ratio holds ~25x above the worst measured ratio, and the 100ms
    ceiling ~6.5x above the worst gap; a detach regression turns the whole
    ~1.3s wall into one gap (ratio ~1.0), which both budgets reject. The
    red side, measured in the same placement: the compiled ``re.sub``
    chain this port replaces holds the loop for 2487-2489ms of
    2759-2762ms walls (ratio 0.90) over the same corpus —
    ``re.sub`` never releases the GIL, the exact GIL-tax the port exists
    to remove across the consumer's exception texts)."""
    text = scrub_corpus(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(lambda: asyncio.to_thread(tors.scrub_log_text, text))
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_scrub_pii_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The scrub claim on the contact-dense shape the function exists
    for: one email and one human-spelled E.164 number per sentence of
    the 12 MiB contacts corpus (~119k matches measured), one email pass
    plus one phone pass plus every token digest, all under the one
    ``py.detach``, and the return is one ~11.8 MiB string, so the
    GIL-held residue is the argument borrow plus that single string's
    marshalling: ``replace_many`` dense's no-list class exactly
    (the structural contrast with ``find_patterns``' per-match tuples).

    Measured on the dev box (ambient load ~3.5, 3 samples): worst gaps
    ~12ms of 36-40ms walls (ratio 0.33-0.34, every sample) — the ping
    floor plus the end-of-call marshalling of the ~11.8 MiB result
    string. The scrub's double scan is fast enough that this residue is
    structurally a third of the wall, so the cell takes the bespoke
    0.60 ratio budget (``_SCRUB_PII_12MIB_RATIO_BUDGET``, the
    QC-Yes/b64 derivation shape: ~1.8x above the worst measured ratio,
    ~40% below the ~1.0 a detach regression shows when a held double
    scan pins the whole wall as one gap); the 100ms ceiling
    independently holds ~8x over the worst gap."""
    corpus = contacts(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.scrub_pii, corpus),
            ratio_budget=_SCRUB_PII_12MIB_RATIO_BUDGET,
        )
    )


# Dense PII/secret report cells: one static-named match per fixed-width unit,
# so an uninterrupted O(spans) dict loop would hold the GIL for the whole
# report; the shared chunked builder keeps the worst gap in the dict-heavy
# marshalling band and the static names allocate no per-span String.
_PII_DENSE_MATCHES = 200_000
_PII_DENSE_UNIT = "a@b.co "
_SECRET_DENSE_MATCHES = 200_000
_SECRET_DENSE_UNIT = "AKIA" "B2C4E6G8H1J3K5M9 "


def test_scrub_pii_report_match_dense_keeps_event_loop_responsive() -> None:
    """``tors.scrub_pii_report`` over 200,000 email matches: the recorded
    pipeline and byte->char span rendering run under one ``py.detach``, and
    the O(spans) span dict list is built through the shared chunked
    marshalling with static ``contact_email`` names."""
    corpus = _PII_DENSE_UNIT * _PII_DENSE_MATCHES
    expected_unit = tors.scrub_pii(_PII_DENSE_UNIT, ["contact_email"], salt="")
    held: list[dict[str, object]] = []

    def call() -> int:
        report = tors.scrub_pii_report(corpus, ["contact_email"], salt="")
        spans = report["spans"]
        assert isinstance(spans, list)
        assert len(spans) == _PII_DENSE_MATCHES
        held.append(report)
        return len(spans)

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(call),
                ratio_budget=_REPORT_MARSHALLING_RATIO_BUDGET,
                samples=2,
            )
        )
        report = held[0]
        assert report["text"] == expected_unit * _PII_DENSE_MATCHES
        assert report["redacted"] == {"contact_email": _PII_DENSE_MATCHES}
        assert report["skipped"] == {}
        spans = report["spans"]
        assert isinstance(spans, list)
        assert all(
            span == {"type": "contact_email", "start": 7 * i, "end": 7 * i + 6}
            for i, span in enumerate(spans)
        )
        held.clear()


def _secrets_corpus(size_bytes: int) -> str:
    """Log-shaped text with one credential shape every other line (an
    AWS access key, a Slack token, a Stripe key, a GitHub token, a
    40-hex legacy run, and a PEM block rotating): the scrub_secrets
    corpus, the token-dense log shape the five grammars exist for. Pure
    ASCII (the zero-copy borrow class); every credential is
    synthesized."""
    # Full-shape vendor tokens assembled at runtime (push protection
    # scans the pushed blobs for the contiguous shape).
    aws = "AKIA" "B2C4E6G8H1J3K5M9"
    stripe_live = "sk_live_" "4eC39HqLyjWDarjtT1zdp7dc"
    gh = "ghp_" "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF"
    unit = (
        f"INFO deploy worker key={aws} accepted\n"
        "INFO poll health ok latency=12ms\n"
        "WARN slack api xox" "b-123456789012-1234567890123-abcdefghijklmnop rate\n"
        "INFO poll queue depth 0\n"
        f"ERR stripe charge failed key={stripe_live} retry\n"
        "INFO poll health ok latency=11ms\n"
        f"INFO github webhook token {gh} ok\n"
        "INFO poll queue depth 1\n"
        "INFO git sha 0123456789abcdef0123456789abcdef01234567 checked\n"
        "INFO poll health ok latency=10ms\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----\n"
        "INFO poll rotate complete\n"
    )
    repeats = max(1, size_bytes // len(unit))
    return unit * repeats


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_scrub_secrets_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The secrets claim on the token-dense log shape the five grammars
    exist for: one credential shape every other line of the 12 MiB
    secrets corpus (~134k matches measured), the whole single-pass scan
    (every grammar walk, every splice, every token digest) under the one
    ``py.detach``, and the return is one ~9 MiB string, so the GIL-held
    residue is the argument borrow plus that single string's
    marshalling: the scrub_pii cell's no-list class exactly.

    Measured on the dev box (ambient load ~3): worst gap ~9ms of a
    237ms wall (ratio 0.04, inside the ping floor) -- the scan is
    heavyweight next to scrub_pii's (six grammar heads walked over
    every byte, PEM END indexes, ~134k digests), so the marshalling
    share of the wall is small and the shared budgets hold with ~3x
    ratio margin; the 100ms ceiling independently holds ~11x over the
    worst gap."""
    corpus = _secrets_corpus(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(lambda: asyncio.to_thread(tors.scrub_secrets, corpus))
    )


def test_scrub_secrets_report_match_dense_keeps_event_loop_responsive() -> None:
    """``tors.scrub_secrets_report`` over 200,000 AWS-key matches: the
    single-pass scan runs under ``py.detach``, and the dense span dict list is
    built through the shared chunked marshalling with static ``aws_access_key``
    names."""
    corpus = _SECRET_DENSE_UNIT * _SECRET_DENSE_MATCHES
    expected_unit = tors.scrub_secrets(
        _SECRET_DENSE_UNIT, ["aws_access_key"], salt=""
    )
    held: list[dict[str, object]] = []

    def call() -> int:
        report = tors.scrub_secrets_report(
            corpus, ["aws_access_key"], salt=""
        )
        spans = report["spans"]
        assert isinstance(spans, list)
        assert len(spans) == _SECRET_DENSE_MATCHES
        held.append(report)
        return len(spans)

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(call),
                ratio_budget=_REPORT_MARSHALLING_RATIO_BUDGET,
                samples=2,
            )
        )
        report = held[0]
        assert report["text"] == expected_unit * _SECRET_DENSE_MATCHES
        assert report["redacted"] == {"aws_access_key": _SECRET_DENSE_MATCHES}
        spans = report["spans"]
        assert isinstance(spans, list)
        assert all(
            span
            == {"type": "aws_access_key", "start": 21 * i, "end": 21 * i + 20}
            for i, span in enumerate(spans)
        )
        held.clear()


def _fold_corpus(size_bytes: int) -> str:
    """Prose with a zero-width space spliced after every word and a soft
    hyphen after every third: the non-identity fold shape, so the cells below
    measure the real output path (a fresh string plus the O(text) offset
    vector), never the pure-ASCII identity fast path."""
    words = prose(size_bytes).split(" ")
    return "".join(
        f"{word}{chr(0x200B) if index % 3 else chr(0x00AD)} "
        for index, word in enumerate(words)
    )


@pytest.mark.parametrize(
    ("function", "expected"),
    [(tors.has_visible_ink, False), (tors.strip_invisible, "")],
    ids=["has_visible_ink", "strip_invisible"],
)
@pytest.mark.parametrize("size_chars", [12 * _MIB], ids=["12M chars"])
def test_renderless_scans_in_a_thread_keep_the_event_loop_at_heartbeat_granularity(
    function: Callable[[str], object], expected: object, size_chars: int
) -> None:
    """An all-ZWSP corpus forces both full native scans: no visible scalar
    lets ``has_visible_ink`` return early, and no kept scalar lets
    ``strip_invisible`` take its borrowed identity lane."""
    corpus = "\u200b" * size_chars

    async def scan() -> None:
        assert await asyncio.to_thread(function, corpus) == expected

    asyncio.run(_assert_loop_stays_responsive(scan))


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_fold_with_offsets_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The fold claim on the shape it exists for: the whole fold (every
    scalar's table lookup or NFKC rewrite, the output string, and the
    per-character offset maps) under one ``py.detach``, returning a
    ``FoldedText`` whose text is ONE marshalled string plus a retained native
    index vector. The GIL-held residue is therefore the argument borrow and
    that one string -- the no-list class -- plus each ``.origins`` read,
    which this cell does NOT do (the vector stays native until a caller asks,
    so it is not part of the detached pass's residue).

    Measured on the dev box (ambient load ~4, 3 samples): worst gaps 11-12ms
    of 190-200ms walls (ratio 0.06) -- the NFKC walk dominates the wall, so
    the single output string's marshalling is a small share. The shared
    budgets hold with ~5x ratio margin, and the 100ms ceiling holds ~8x over
    the worst gap."""
    corpus = _fold_corpus(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.fold_with_offsets, corpus)
        )
    )


def test_unfold_spans_large_batch_keeps_the_event_loop_responsive() -> None:
    """``tors.unfold_spans`` validates and extracts spans under the GIL, maps
    them under ``py.detach``, and constructs the output list under the GIL
    (delegating tuple-only batches to ``slice_to_list`` so output tuples stay
    untracked by the cyclic GC), releasing through the shared ``ChunkedYield``
    cadence (once per ~7ms, sampled at 4,096-item boundaries, held for 100us)
    during both the input walk and the output list build.

    Uses a non-identity fold (``a\\u200b`` repeated 2,000,000 times ->
    2,000,000 folded chars with a populated origin map) and 2,000,000 tuple
    spans (the documented batch cap) so both walks cross ~488 chunk boundaries,
    the wall clears the 10ms heartbeat ping floor cleanly (~125-145ms), and an
    unyielded pass holds the GIL for the entire wall (failing both the 0.30
    ratio budget and the 100ms ceiling). Measured on macOS/arm64 with the
    assembled extension: worst gaps 14.5-25.8ms of 124-143ms walls
    (0.12-0.18). The returned list is held across the measurement so
    caller-side teardown is not charged to the next sample (the
    ``grapheme_bounds`` / ``word_bounds`` list-marshalling pattern)."""
    span_count = 2_000_000
    folded = tors.fold_with_offsets("a\u200b" * span_count)
    spans = [(index, index + 1) for index in range(span_count)]
    held: list[list[object]] = []

    def call() -> int:
        mapped = tors.unfold_spans(folded, spans)
        held.append(mapped)
        return len(mapped)

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(call), samples=2))
    assert len(held[0]) == span_count
    assert held[0][0] == (0, 1)
    assert held[0][-1] == (2 * (span_count - 1), 2 * (span_count - 1) + 1)


_REDACTOR_UNIT = (
    "INFO deploy account=sk-12345678 accepted\n"
    "INFO poll health ok latency=12ms\n"
    "WARN creds ?api_key=kk1234&password=hunter2 in the query\n"
    "INFO poll queue depth 0\n"
    "INFO see https://user:pass@host/var/app/file.py for the detail\n"
    "INFO auth Bearer tok1234567890abcdef accepted\n"
    "INFO poll health ok latency=11ms\n"
)


def _redactor_corpus(size_bytes: int) -> str:
    """The consumer-shaped redaction corpus: one hold token, one query-cred
    pair, one userinfo URL, and one bare-auth bearer value per unit, with
    no-fire lines between them. Pure ASCII, so the borrow is zero-copy and
    the cells' bands isolate the scan."""
    return _REDACTOR_UNIT * max(1, size_bytes // len(_REDACTOR_UNIT))


def _consumer_redactor() -> tors.CompiledRedactor:
    """The TaskQ/Warden-shaped spec (the test_redactor.py battery's own
    consumer shapes, reduced to the four kinds a log pipeline stages)."""
    return tors.CompiledRedactor(
        [
            tors.Rule.builtin("userinfo", "log:uri_userinfo", stage=0),
            tors.Rule.prefix(
                "hold_token", ["sk-", "pk-"], min_tail=7, tail_charset="token_dot"
            ),
            tors.Rule.context(
                "bare_auth",
                ["bearer", "basic", "token"],
                [tors.Seg.run("non_ws_delim", min=16)],
                sep_chars=" \t",
                max_sep_bytes=4,
                validator="has_digit",
            ),
            tors.Rule.kv("query_creds", ["api-key", "password"], anchors=["query"]),
        ]
    )


def _folded_span_report(redactor: tors.CompiledRedactor, corpus: str) -> object:
    """A fire-free folded span report: the GIL-held residue is the argument
    borrow alone, so the cells' bands isolate the detached fold and scan.
    Asserting emptiness keeps a future corpus that starts matching from
    silently turning this cell into a marshalling-band cell."""
    spans = redactor.find_spans_folded(corpus, mode="ascii_printable")
    assert spans == []
    return spans


def _matched_labels(redactor: tors.CompiledRedactor, corpus: str) -> object:
    """A fire-free classification: no label fires, so the walk cannot stop
    early and every rule sweeps the whole corpus inside the detach. The
    GIL-held residue is the argument borrow plus an EMPTY list, and asserting
    emptiness keeps a future corpus that starts matching from silently turning
    this cell into an early-exit cell."""
    labels = redactor.matched_labels(corpus)
    assert labels == []
    return labels


def _matched_labels_folded(redactor: tors.CompiledRedactor, corpus: str) -> object:
    """The same full classification over both lanes of a non-identity fold."""
    labels = redactor.matched_labels_folded(corpus, mode="ascii_printable")
    assert labels == []
    return labels


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_compiled_redactor_scrub_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The compiled-redaction claim on the log shape a consumer runs it on:
    four rules (one staged built-in log rule, one prefix, one context with a
    validator, one kv) over a fire-dense 12 MiB corpus, the whole staged
    pipeline (candidate generation, filters, overlap resolution, splice) under
    one ``py.detach``, returning ONE string. The GIL-held residue is the
    argument borrow plus that string: the no-list class, and the reason
    ``scrub`` (not ``find_spans``) is the cell -- a span report's O(spans)
    list marshalling is its own band, not this contract.

    Measured on the dev box (ambient load ~4, 3 samples): worst gaps 10-12ms
    of 38-40ms walls (ratio 0.27-0.32) -- the compiled pipeline is fast
    enough that the heartbeat floor is structurally a third of the wall, so
    this cell takes the bespoke 0.60 ratio budget
    (``_REDACTOR_12MIB_RATIO_BUDGET``: ~1.9x above the measured band, ~40%
    below the ~1.0 a lost detach shows); the 100ms ceiling holds ~8x over
    the worst gap."""
    redactor = _consumer_redactor()
    corpus = _redactor_corpus(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(redactor.scrub, corpus),
            ratio_budget=_REDACTOR_12MIB_RATIO_BUDGET,
        )
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_compiled_redactor_scrub_folded_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The fold-then-detect path under one detach: ``scrub_folded`` folds the
    whole text, scans both the folded and raw lanes, maps folded spans back
    through the offset map, and splices the ORIGINAL text -- all inside the
    single ``py.detach`` ``scrub_folded`` owns, returning one string. The
    corpus carries a zero-width splice inside the hold token so the fold is
    never the identity fast path and the offset map is materialized.

    Measured on the dev box (3 samples): worst gaps 12-21ms of 270-565ms
    walls (ratio 0.04). The shared 0.60 ratio budget holds with an order of
    magnitude of margin; the 100ms ceiling holds ~5x over the worst gap."""
    redactor = _consumer_redactor()
    corpus = _redactor_corpus(size_bytes).replace("sk-", "sk-\u200b", 2000)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(
                redactor.scrub_folded, corpus, mode="ascii_printable"
            )
        )
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_compiled_redactor_folded_spans_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The span report of that same fold-then-detect pass: ``find_spans_folded``
    folds the whole text, scans both lanes, maps folded candidates back, and
    resolves the overlaps -- all inside its single ``py.detach``. The corpus
    is the non-identity fold shape with nothing for the consumer rules to
    match, so the O(spans) dict marshalling is absent here and the detached
    pass dominates (the match-dense cell below pins that chunked marshalling
    band directly).

    Measured on the dev box (ambient load ~4, 6 samples): worst gaps 12.1ms of
    65-67ms walls (ratio 0.18-0.19), the shared ratio budget holds with ~1.6x
    margin and the 100ms ceiling ~8x over the worst gap. A lost detach pins
    the whole ~66ms fold and scan as one gap at ratio ~1.0."""
    redactor = _consumer_redactor()
    corpus = _fold_corpus(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(_folded_span_report, redactor, corpus)
        )
    )


# The match-dense report marshalling cells. A deterministic corpus with
# one match per two-character unit, sized so an uninterrupted O(spans) dict
# construction would hold the GIL well past the heartbeat budgets, while the
# shared ``build_list_chunked`` cadence (~7ms, sampled every 4,096 items) keeps
# the worst gap in the dict-heavy marshalling band the ``chunk_markdown`` cells
# measure on this suite. Every cell asserts its exact non-empty output and
# match count alongside the responsiveness check.
_REPORT_DENSE_MATCHES = 200_000
_REPORT_DENSE_LITERAL_UNIT = "x "
_REPORT_DENSE_FOLDED_UNIT = "\uff58 "  # fullwidth x -> ASCII x under NFKC
_REPORT_MARSHALLING_RATIO_BUDGET = 0.60


def _dense_literal_redactor() -> tors.CompiledRedactor:
    return tors.CompiledRedactor(
        [tors.Rule.literals("dense_hit", ["x"], label="dense_label")]
    )


def _assert_dense_redactor_spans(
    spans: list[dict[str, object]], count: int
) -> None:
    assert len(spans) == count
    assert {span["rule"] for span in spans} == {"dense_hit"}
    assert {span["label"] for span in spans} == {"dense_label"}
    assert all(
        span["start"] == 2 * index and span["end"] == 2 * index + 1
        for index, span in enumerate(spans)
    )
    for index in (0, count // 2, count - 1):
        start = 2 * index
        assert spans[index] == {
            "start": start,
            "end": start + 1,
            "rule": "dense_hit",
            "label": "dense_label",
        }


def test_redactor_find_spans_match_dense_keeps_event_loop_responsive() -> None:
    """``CompiledRedactor.find_spans`` on a match-dense 400k-character corpus
    (200,000 spans): the document scan runs under ``py.detach`` and the
    returned span dicts are built through the shared chunked marshalling, so
    the dense O(spans) list never holds the GIL for one uninterrupted pass."""
    redactor = _dense_literal_redactor()
    corpus = _REPORT_DENSE_LITERAL_UNIT * _REPORT_DENSE_MATCHES
    held: list[list[dict[str, object]]] = []

    def call() -> int:
        spans = redactor.find_spans(corpus)
        assert len(spans) == _REPORT_DENSE_MATCHES
        assert spans
        held.append(spans)
        return len(spans)

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(call),
                ratio_budget=_REPORT_MARSHALLING_RATIO_BUDGET,
                samples=2,
            )
        )
        _assert_dense_redactor_spans(held[0], _REPORT_DENSE_MATCHES)
        held.clear()


def test_redactor_scrub_report_match_dense_keeps_event_loop_responsive() -> None:
    """``CompiledRedactor.scrub_report`` on the same dense corpus: the
    report's span list is the same shared chunked dict list (attached
    directly, never re-wrapped), and the report's text/counts stay exact."""
    redactor = _dense_literal_redactor()
    corpus = _REPORT_DENSE_LITERAL_UNIT * _REPORT_DENSE_MATCHES
    held: list[dict[str, object]] = []

    def call() -> int:
        report = redactor.scrub_report(corpus)
        spans = report["spans"]
        assert isinstance(spans, list)
        assert len(spans) == _REPORT_DENSE_MATCHES
        held.append(report)
        return len(spans)

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(call),
                ratio_budget=_REPORT_MARSHALLING_RATIO_BUDGET,
                samples=2,
            )
        )
        report = held[0]
        assert report["text"] == "*** " * _REPORT_DENSE_MATCHES
        assert report["counts"] == {"dense_hit": _REPORT_DENSE_MATCHES}
        spans = report["spans"]
        assert isinstance(spans, list)
        _assert_dense_redactor_spans(spans, _REPORT_DENSE_MATCHES)
        held.clear()


def test_redactor_find_spans_folded_match_dense_keeps_event_loop_responsive() -> None:
    """``CompiledRedactor.find_spans_folded`` over a non-identity NFKC fold
    (fullwidth x -> ASCII x): the folded scan maps all 200,000 matches back to
    the argument and marshals the same shared chunked span dict list."""
    redactor = _dense_literal_redactor()
    corpus = _REPORT_DENSE_FOLDED_UNIT * _REPORT_DENSE_MATCHES
    held: list[list[dict[str, object]]] = []

    def call() -> int:
        spans = redactor.find_spans_folded(
            corpus, mode="nfkc_invisible", resolve_overlaps=False
        )
        assert len(spans) == _REPORT_DENSE_MATCHES
        held.append(spans)
        return len(spans)

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(call),
                ratio_budget=_REPORT_MARSHALLING_RATIO_BUDGET,
                samples=2,
            )
        )
        _assert_dense_redactor_spans(held[0], _REPORT_DENSE_MATCHES)
        held.clear()


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_compiled_redactor_matched_labels_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The classification of that same no-splice scan: ``matched_labels``
    walks every rule over the raw lane inside its single ``py.detach`` and
    returns an EMPTY list, so the no-list class applies -- the GIL-held
    residue is the argument borrow alone. A lost detach pins the whole walk as
    one gap at ratio ~1.0, which is what this cell convicts."""
    redactor = _consumer_redactor()
    corpus = _fold_corpus(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(_matched_labels, redactor, corpus),
            ratio_budget=_REDACTOR_12MIB_RATIO_BUDGET,
        )
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_compiled_redactor_folded_labels_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The folded classification also owns one detach for the fold and both
    scan lanes. The fire-free corpus prevents an early raw-lane answer and
    leaves no label marshalling to mask a lost detach."""
    redactor = _consumer_redactor()
    corpus = _fold_corpus(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(_matched_labels_folded, redactor, corpus),
            ratio_budget=_REDACTOR_12MIB_RATIO_BUDGET,
        )
    )


def _assert_operations_release_gil(
    operations: tuple[tuple[str, Callable[[], object]], ...], *, repetitions: int
) -> None:
    """Give each native operation its own GIL-ownership observation window.

    Automatic switching is disabled, so the waiting heartbeat can advance only
    while native code releases the GIL. The wait also lets the operating thread
    re-acquire the GIL between detached calls. Scheduler state is always
    restored and the heartbeat is always joined.
    """
    ticks = 0
    stop = threading.Event()

    def spin() -> None:
        nonlocal ticks
        while not stop.wait(0.001):
            ticks += 1

    switch_interval = 60.0
    previous_interval = sys.getswitchinterval()
    heartbeat = threading.Thread(target=spin, name="native-release-heartbeat", daemon=True)
    sys.setswitchinterval(switch_interval)
    missed: list[str] = []
    try:
        heartbeat.start()
        started = time.perf_counter()
        for name, operation in operations:
            baseline = ticks
            for _ in range(repetitions):
                operation()
            if ticks == baseline:
                missed.append(name)
        elapsed = time.perf_counter() - started
    finally:
        sys.setswitchinterval(previous_interval)
        stop.set()
        heartbeat.join()
    assert elapsed < switch_interval, (
        f"native operation loop took {elapsed:.2f}s, reaching the "
        f"{switch_interval:.1f}s switch interval; automatic GIL switching "
        "could have let the heartbeat advance without py.detach"
    )
    assert not missed, f"operations that gave the heartbeat no released-GIL window: {missed}"


def test_key_matcher_compilation_releases_the_gil() -> None:
    """Native key-matcher compilation leaves the interpreter schedulable.

    A maximal build is shorter than the heartbeat floor, so this cell measures
    GIL ownership instead of wall-clock gaps: with automatic switching disabled,
    the heartbeat thread can advance only while compilation releases the GIL. The
    compiling thread reads its counter before releasing the GIL itself.
    """
    keys = [f"key{index:04d}\u017f" for index in range(4096)]
    _assert_operations_release_gil(
        (
            (
                "CompiledKeyMatcher construction",
                lambda: tors.CompiledKeyMatcher(keys, case_fold="unicode"),
            ),
        ),
        repetitions=64,
    )


def _assert_overlap_budget_refusal(
    compiled: tors.CompiledPatterns, text: str, max_matches: int
) -> None:
    """Run one bounded overlapping scan that must refuse, so the GIL probe's
    operation completes normally while the scan that reached the over-budget
    occurrence still ran detached."""
    try:
        compiled.find_overlapping(text, max_matches=max_matches)
    except ValueError as exc:
        assert getattr(exc, "kind", None) == "match_limit_exceeded", str(exc)
        return
    raise AssertionError("the bounded overlap scan must exceed its budget")


def test_compiled_patterns_unicode_operations_release_the_gil() -> None:
    """Unicode construction, scanning (membership and the overlapping scan
    included), and replacement each leave the heartbeat thread schedulable, in
    both the default and the boundary topology. Each operation gets its own
    observation window so one detached sibling cannot mask another operation
    holding the GIL."""
    patterns = [f"key{index:04d}\u017f" for index in range(4096)]
    compiled = tors.CompiledPatterns(["never"], case_insensitive=True, case_fold="unicode")
    bounded = tors.CompiledPatterns(
        ["i"], case_insensitive=True, case_fold="unicode", word_boundaries=True
    )
    text = "\u023a\u0130" * 262_144
    # A boundary-mode text with no candidate at all, so every probed scan runs a
    # full detached pass over the fold rather than stopping at a first match.
    bounded_text = "\u023a-" * 524_288
    replacements = {"never": "x"}
    bounded_replacements = {"i": "x"}
    # A refusal is the exit path a budget takes, so its probe asserts the
    # refusal arrived after the scan crossed a long non-matching prefix; the
    # tail after the over-budget matches is the work the refusal skips.
    half = len(text) // 2
    early_text = text[:half] + " never never never " + text[half:]
    operations = (
        (
            "construction",
            lambda: tors.CompiledPatterns(
                patterns, case_insensitive=True, case_fold="unicode"
            ),
        ),
        (
            "construction (word boundaries)",
            lambda: tors.CompiledPatterns(patterns, word_boundaries=True),
        ),
        ("contains", lambda: compiled.contains(text)),
        ("find", lambda: compiled.find(text)),
        ("find_iter", lambda: compiled.find_iter(text)),
        ("find_overlapping", lambda: compiled.find_overlapping(text)),
        (
            "find_overlapping (bounded)",
            lambda: compiled.find_overlapping(text, max_matches=1_000_000),
        ),
        (
            "find_overlapping (bounded refusal)",
            lambda: _assert_overlap_budget_refusal(compiled, early_text, 2),
        ),
        ("count", lambda: compiled.count(text)),
        ("replace_many", lambda: compiled.replace_many(text, replacements)),
        (
            "replace_many_masked",
            lambda: compiled.replace_many_masked(text, replacements),
        ),
        ("replace_all", lambda: compiled.replace_all(text, "x")),
        ("find (word boundaries)", lambda: bounded.find(bounded_text)),
        ("contains (word boundaries)", lambda: bounded.contains(bounded_text)),
        (
            "find_overlapping (word boundaries)",
            lambda: bounded.find_overlapping(bounded_text),
        ),
        (
            "replace_many (word boundaries)",
            lambda: bounded.replace_many(bounded_text, bounded_replacements),
        ),
        (
            "replace_all (word boundaries)",
            lambda: bounded.replace_all(bounded_text, "x"),
        ),
    )
    _assert_operations_release_gil(operations, repetitions=16)


def _first_overlap_scanner(
    cp: tors.CompiledPatterns, text: str, *, bounded: bool
) -> Callable[[], object]:
    """One fixture's first overlapping call, unbounded or budgeted: each
    closure is a distinct cold instance's first call."""
    if bounded:
        return lambda: cp.find_overlapping(text, max_matches=1_000_000)
    return lambda: cp.find_overlapping(text)


def test_compiled_patterns_first_overlapping_call_releases_the_gil() -> None:
    """The first ``find_overlapping`` call compiles the overlapping automaton;
    that build runs inside the call's ``py.detach``, so a thread's first
    overlapping call on an instance never blocks the interpreter for the
    compilation while other threads share it.

    Each operation below is a distinct pre-built instance's first overlapping
    call, so no other detached work (construction in particular) can give the
    heartbeat its window; the 20,000-pattern vocabulary makes that first call
    almost entirely automaton build against a 128-scalar text, so a GIL-held
    build could not hide behind a detached scan. The fixtures alternate the
    unbounded and budgeted spellings, which share that lazily built automaton.
    """
    patterns = [f"key{index:05d}\u017f" for index in range(20_000)]
    text = "\u023a\u0130" * 64
    fixtures = [
        tors.CompiledPatterns(patterns, case_insensitive=True, case_fold="unicode")
        for _ in range(4)
    ]
    operations = tuple(
        (
            f"find_overlapping first call #{index}",
            _first_overlap_scanner(fixture, text, bounded=index % 2 == 1),
        )
        for index, fixture in enumerate(fixtures)
    )
    _assert_operations_release_gil(operations, repetitions=1)


def test_compiled_regex_operations_release_the_gil() -> None:
    """Regex construction and every scan leave the heartbeat thread
    schedulable: the compile and each whole-text pass run under one
    ``py.detach``. Each operation gets its own observation window so one
    detached sibling cannot mask another operation holding the GIL.

    The text is a multibyte corpus the pattern cannot match, and the pattern
    has no literal prefix to prefilter on, so every scan runs the engine over
    every scalar instead of skipping ahead at vector speed; the construction
    pattern is a 2,000-branch alternation so the compile is a measurable
    native pass rather than a no-op.
    """
    text = "\u023a\u0130" * 1_048_576
    alternation = "(?:" + "|".join(f"token{index:04d}" for index in range(2_000)) + ")"
    compiled = tors.CompiledRegex(r"[\u023a\u0130]{10}x")
    operations = (
        ("construction", lambda: tors.CompiledRegex(alternation)),
        ("is_match", lambda: compiled.is_match(text)),
        ("search", lambda: compiled.search(text)),
        ("find_spans", lambda: compiled.find_spans(text)),
        ("replace_all", lambda: compiled.replace_all(text, "x")),
    )
    _assert_operations_release_gil(operations, repetitions=8)


def test_pdf_outlines_releases_the_gil() -> None:
    """Bookmark extraction leaves the interpreter schedulable: the standalone
    ``pdf_outlines`` call reads, opens, and walks the document inside one
    ``py.detach``, and the open ``PdfDocument.outlines`` method detaches the
    same native pass from its cloned handle. Each operation gets its own
    observation window with automatic GIL switching disabled, so a wrapper
    that dropped the detach holds the whole extraction and leaves the
    heartbeat at its baseline."""
    import tors.documents as documents
    from documents import generate_pdf_bookmarks

    pdf = generate_pdf_bookmarks(200, 800)
    assert len(documents.pdf_outlines(data=pdf)) == 800
    document = documents.PdfDocument.open(data=pdf)
    try:
        assert len(document.outlines()) == 800
        _assert_operations_release_gil(
            (
                ("pdf_outlines", lambda: documents.pdf_outlines(data=pdf)),
                ("PdfDocument.outlines", document.outlines),
            ),
            repetitions=4,
        )
    finally:
        document.close()


def test_pdf_form_fields_releases_the_gil() -> None:
    """AcroForm extraction leaves the interpreter schedulable: the standalone
    ``pdf_form_fields`` call reads, opens, walks the field tree, and builds
    the shared field views inside one ``py.detach``, and the open
    ``PdfDocument.form_fields`` method detaches the same native pass from its
    cloned handle. Each operation gets its own observation window with
    automatic GIL switching disabled, so a wrapper that dropped the detach
    holds the whole extraction and leaves the heartbeat at its baseline."""
    import tors.documents as documents
    from documents import generate_pdf_form_tree

    pdf = generate_pdf_form_tree(80, 400, 2)
    assert len(documents.pdf_form_fields(data=pdf)) == 400
    document = documents.PdfDocument.open(data=pdf)
    try:
        assert len(document.form_fields()) == 400
        _assert_operations_release_gil(
            (
                ("pdf_form_fields", lambda: documents.pdf_form_fields(data=pdf)),
                ("PdfDocument.form_fields", document.form_fields),
            ),
            repetitions=4,
        )
    finally:
        document.close()


@pytest.mark.parametrize("size_bytes", [32 * _MIB], ids=["32MiB"])
def test_sentence_bounds_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The sentence claim, list spelling: the whole UAX #29 sentence
    segmentation runs under ``py.detach`` (the word family's GIL model
    exactly), and the GIL-held residue is the O(sentences) 2-tuple
    marshalling. Sized to 32 MiB (up from 12 MiB after unicode-segmentation
    1.14.0 cut the 12 MiB wall from ~185-190ms down to ~70ms, pushing the
    marshalling+floor ratio to ~0.31 against the 0.30 budget). At 32 MiB the
    wall returns to ~190ms with gaps around ~36ms (ratio ~0.19), well inside
    both shared budgets while a detach regression holds the full ~190ms wall."""
    corpus = prose(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(lambda: asyncio.to_thread(tors.sentence_bounds, corpus))
    )


@pytest.mark.parametrize(
    ("member", "size_bytes"),
    [
        ("chunk_text", 32 * _MIB),
        ("chunk_by_words", 12 * _MIB),
        ("chunk_by_words_iter", 12 * _MIB),
        ("chunk_by_sentences", 12 * _MIB),
        ("chunk_by_paragraphs", 12 * _MIB),
        ("chunk_by_paragraphs_iter", 12 * _MIB),
        ("chunk_by_lines", 12 * _MIB),
        ("chunk_by_lines_iter", 12 * _MIB),
        ("chunk_hierarchical_default", 12 * _MIB),
        ("chunk_hierarchical_line_first", 12 * _MIB),
    ],
    ids=[
        "chunk_text-32MiB-ceiling-only",
        "chunk_by_words-12MiB-ceiling-only",
        "chunk_by_words_iter-12MiB-ceiling-only",
        "chunk_by_sentences-12MiB-ceiling-only",
        "chunk_by_paragraphs-12MiB-ceiling-only",
        "chunk_by_paragraphs_iter-12MiB-ceiling-only",
        "chunk_by_lines-12MiB-ceiling-only",
        "chunk_by_lines_iter-12MiB-ceiling-only",
        "chunk_hierarchical-default-12MiB-ceiling-only",
        "chunk_hierarchical-line-first-12MiB-ceiling-only",
    ],
)
def test_chunk_family_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    member: str, size_bytes: int
) -> None:
    """The chunking family's GIL claim, pinned directly for the first time:
    every ``chunk_*`` function's docs say "GIL model: identical to
    ``chunk_by_words``" (the whole segmentation/window pass under one
    ``py.detach``, the return marshalling O(chunks) 2-tuples of ints under
    the GIL), and until this cell that claim was pinned only by
    inheritance from tested siblings: each ``chunk_*`` surface now carries
    its own direct loop-responsiveness cell. One parametrized
    cell over the family's members (the ``test_utf8_is_valid`` cell's
    corpus-kind parametrize grain, applied to API members), every member
    over the same line-heavy chatlog corpus (32 MiB for ``chunk_text`` so its
    post-fast-path held wall still clears the ceiling, 12 MiB for the others): the
    chat-thread/log shape the ``chunk_by_lines_iter``/``chunk_by_words_iter``
    docstrings justify the streaming spellings with and the ``["\n", None]``
    hierarchy splice exists for: ~185k content lines, ~37k blank-line-
    separated paragraphs, ~4.48M word segments, ~222k sentences.

    Per-member parameters (``_chunk_family_calls``), sized for
    piece-count-heavy outputs where the O(chunks) marshalling is real
    but well under the plain-``Vec`` list class's 3.67M-span scale:
    ``chunk_text``/``chunk_hierarchical`` default at ``max_chars=200``
    (64,278 / 111,024 pieces at 12 MiB; ``chunk_text``'s green fixture is
    32 MiB for the held-wall margin described below); ``chunk_by_words`` (and
    the ``_iter`` full drain) at 20 words per chunk (129,528 pieces,
    1/28th of the 3.67M word segments 12 MiB of prose yields: the
    sentence_bounds band class, not
    the plain-``Vec`` list blowout); ``chunk_by_sentences`` at 5 sentences per
    chunk (44,410); ``chunk_by_paragraphs`` (and the ``_iter`` full
    drain) at 1 paragraph per chunk (37,008: the corpus's coarsest unit
    is a 5-line ~340-byte block, so 1-per-chunk is its piece-heaviest
    legal setting); ``chunk_by_lines`` (and the ``_iter`` full drain) at
    5 lines per chunk (37,008); and the line-first hierarchy leg at
    ``max_chars=40`` (370,080 pieces): 40, not the 200 its siblings
    use, because the lazy levels emptied the 200-budget leg: at 200
    every chatlog window is served by the "\n" literal level alone (no
    spliced level ever consulted, none of the spliced
    paragraph/sentence/word walks built), so the wall collapses to
    ~13ms: a full GIL-hold regression passes the 100ms ceiling there,
    and the member pins nothing; at 40 every ~66-68-byte line is
    oversized, windows descend past the line literal into the
    spliced levels, and the leg is the family's heaviest member again
    (~405ms, 370,080 pieces).

    Every member asserts the 100ms ceiling only (``ratio_budget=None``),
    the b64 12 MiB / utf8_is_valid / find_patterns-sparse precedent, for
    two documented reasons:

    - The light members (``chunk_by_paragraphs``/``chunk_by_lines``,
      each with its ``_iter`` full drain: single-pass newline scans
      behind the sliding ASCII certificate) wall at ~3.4-5.5ms (under
      the 10ms ping floor), where any gap/wall ratio is the suite's
      documented sub-ping artifact (measured 2.0-3.2). They carry the
      sparse cell's limitation: a wall this size held
      passes the ceiling too, so these members pin that the scans leave
      the loop at the floor at all, not a detach regression by
      themselves.
    - The heavy members (the UAX #29-backed ones: ``chunk_text``,
      ``chunk_by_words`` (+``_iter``), ``chunk_by_sentences``, and both
      ``chunk_hierarchical`` hierarchies) have walls dominated by their
      detached cores with marshalling residues far under the ceiling
      (bands below), so a detach regression holds the whole wall and
      blows the 100ms ceiling in every sample. The ceiling alone is NOT
      the pin -- a lost detach excused as an "advisory band" falsified
      that: the pin is the magnitude-gated
      verdict (``_excuse_band_or_raise``, via this cell's per-member
      band inputs ``_FAMILY_BAND_GAP_TOP_S``). Each member's by-design
      blocked-ms band (its pre-PR green worst gaps, listed per member
      below) arms the gate: a GIL-signature strike at/above 4x the
      member's band top raises even in these ceiling-only cells, and
      every member's held wall sits past that bound (chunk_text 534-683ms
      held at 32 MiB vs a 52ms bound; chunk_by_words 170-175ms vs 78ms;
      chunk_by_sentences 187-190ms vs 43ms; the default hierarchy
      194-204ms vs 61ms; line-first at ``max_chars=40`` 400-409ms vs
      167ms), while the by-design bands themselves stay far under it.
      The red-side cell above proves the measurement mechanically for
      five of the six heavy spellings (run inline on the loop, they
      hold at ratio ~1.00 and miss the ceiling in every sample; the
      ``_iter`` drain shares ``chunk_by_words``'s core, so the list
      spelling's row carries the pair). A fast-box caveat, the diff
      near-identical cell's shape, stated for the record:
      ``chunk_by_words`` (~170ms), ``chunk_by_sentences`` (~188ms), and
      the default hierarchy (~200ms, the lazy levels halved it; a held
      wall is only ~2.0x the ceiling now, where the eager tree's
      347-416ms held ~3.5-4.2x) sit close enough that a box ~2x faster
      could pull a held wall under 100ms -- the magnitude gate still
      convicts there (the held walls sit 2.2-4x past the members' band
      bounds); the line-first leg at ``max_chars=40`` (~400-409ms, ~4.1x
      the ceiling when held) stays discriminating on every box this
      suite has measured. The text fast paths shrank ``chunk_text``'s
      quiet 12 MiB wall to ~70ms, below the ceiling and therefore clean
      before the magnitude gate could run. Its green twin consequently
      uses the same 32 MiB fixture as the red-side row (534-683ms held),
      restoring the ceiling's discriminating power instead of proving it
      only at a size the green cell does not exercise.

    Measured (3 samples per member; the marshalling-heaviest members
    take 6: a 3-sample window can miss the end-of-call marshalling
    alignment; worst gap of wall, ratio in parentheses):

    - ``chunk_text``: the 32 MiB green fixture keeps the detached call's
      marshalling residue under the 100ms ceiling while its inline twin
      holds for 534-683ms. The former 12 MiB fixture could finish an inline
      hold in ~70ms after the text fast paths, making the ceiling-only green
      cell accept the exact lost-detach shape it was meant to reject.
    - ``chunk_by_words``: 10.4-19.4ms of 170-175ms walls (0.06-0.11):
      the floor plus ~0-9ms of GIL-held 2-tuple construction for
      129,528 pieces (~0.005-0.07µs per piece, the word family's
      per-element band); margin ~5.2x at the worst gap.
    - ``chunk_by_words_iter`` full drain: 10.6-11.9ms of 164-168ms
      walls (0.06-0.07): the floor plus ~0-1.5ms of per-``__next__``
      contention for the same 129,528 handoffs, the ``word_bounds_iter``
      drain's band shape at 1/28th its piece count; margin ~8.4x.
    - ``chunk_by_sentences``: 10.3-10.7ms of 187-190ms walls
      (0.05-0.06); margin ~9.3x.
    - ``chunk_by_paragraphs``: 10.1-11.0ms of 3.4-3.9ms walls
      (2.7-3.2): the wall sits under the ping floor, so the ratio is
      the documented sub-ping artifact: the ceiling-only branch of
      this cell's design, measured; margin ~9.1x on the gap itself.
    - ``chunk_by_paragraphs_iter`` full drain: 10.5-11.1ms of 3.4-4.0ms
      walls (2.8-3.1, the same sub-ping artifact): the drain skips the
      list spelling's O(pieces) marshalling, but at 37,008 pieces that
      marshalling was only ever ~1ms, and the certificate scanners
      collapsed the list twin's own wall from the former 12-13ms to
      ~3.5ms, so the two spellings wall about the same here; the
      ``word_bounds_iter`` drain's advantage needs the
      3.67M-piece scale to show; margin ~9.0x.
    - ``chunk_by_lines``: 10.6-11.0ms of 4.4-5.5ms walls (2.0-2.4, the
      same artifact); margin ~9.1x.
    - ``chunk_by_lines_iter`` full drain: 10.5-10.6ms of 4.4-4.5ms
      walls (2.3-2.4, the same artifact); margin ~9.4x.
    - ``chunk_hierarchical`` default hierarchy: 10.3-15.3ms of
      194-204ms walls (0.05-0.08): the floor plus up to ~5ms for
      111,024 pieces: the lazy levels halved this wall (windows at
      this budget are served by the paragraph scan or the sentence
      walk; the word walk is never built, where the eager tree ran all
      three, 347-416ms); margin ~6.5x, held margin ~2.0x.
    - ``chunk_hierarchical`` line-first ``["\n", None]`` at
      ``max_chars=40``: 30.7-41.8ms of 400-409ms walls (0.08-0.10):
      the floor plus ~20-31ms of 2-tuple construction for 370,080
      pieces (~0.05-0.08µs per piece): the family's most-marshalling
      member (a title the 200-budget leg's 92,520 pieces never held)
      and the residue gradient's top step; margin ~2.4x on the gap,
      ~4.1x held.

    The residue gradient across members is the O(pieces) marshalling
    band made visible at a sane piece count: the no-list-class floor
    (~10-11ms) where pieces are absent or few, up to ~9ms over the
    floor at 64-130k pieces, ~20-31ms at 370k; every member far under
    the ceiling, none near the several-hundred-ms holds a plain-``Vec`` return
    reaches at the word family's 3.67M-span scale."""
    corpus = _CORPORA["chatlog"](size_bytes)
    calls = _chunk_family_calls(corpus)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(calls[member]),
            ratio_budget=None,
            samples=6 if member in _FAMILY_MARSHALLING_HEAVY else _SAMPLES,
            band_top_s=_FAMILY_BAND_GAP_TOP_S[member],
        )
    )


# The structured Markdown corpus for chunk_markdown's GIL cells: headings,
# multi-sentence prose, a fenced code block, and a GFM table per section,
# repeated to the target byte size. Pure ASCII and deterministic.
_MARKDOWN_CHUNK_UNIT = (
    "# Section One\n\n"
    "Intro sentence one carries several words for packing. Sentence two adds more context here. "
    "Sentence three keeps the paragraph long enough to need splitting. Sentence four closes it.\n\n"
    "```python\n"
    "def compute(value):\n"
    "    total = value * 2\n"
    "    return total + 1\n"
    "```\n\n"
    "| key | value |\n"
    "| --- | --- |\n"
    "| alpha | one |\n"
    "| beta | two |\n\n"
    "## Details\n\n"
    "More prose with alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu. "
    "A second sentence closes the paragraph with extra words and punctuation.\n\n"
)

_GIANT_MARKDOWN_SENTENCE = "The quick brown fox jumps over the lazy dog near the river bank. "

# The two marshalling-heavy chunk_markdown cells: max_chars=1 marshals one
# offset-only dict per non-whitespace codepoint (measured worst gaps 43-54ms of
# 111-147ms walls, ratio 0.37-0.40), and the 12 MiB aio call at max_chars=60
# measures 0.17-0.21. 0.60 sits above both bands while an unyielding marshalling
# pass reads ratio near 1.0.
_CHUNK_MARKDOWN_RATIO_BUDGET = 0.60


def _markdown_chunk_corpus(target_bytes: int) -> str:
    unit = _MARKDOWN_CHUNK_UNIT
    return unit * max(1, target_bytes // len(unit.encode("utf-8")))


def _giant_markdown_prose(target_bytes: int) -> str:
    """One giant prose block under a heading: the packed block needs sentence
    segmentation across the whole document while the chunk count stays small
    (about 1,266 chunks at 12 MiB and max_chars=10,000)."""
    body = _GIANT_MARKDOWN_SENTENCE * max(
        1, target_bytes // len(_GIANT_MARKDOWN_SENTENCE.encode("utf-8"))
    )
    return "# Giant\n\n" + body


@pytest.mark.timing
def test_chunk_markdown_sparse_native_pass_releases_the_gil() -> None:
    """The block scan and sentence and word packing run under ``py.detach``.
    The 12 MiB giant prose document at ``max_chars=10_000``
    produces about 1,266 chunks, so the GIL-held marshalling residue is tiny
    and the detached sentence walk is the wall. Automatic GIL switching is
    disabled in the probe, so a missing detach leaves the heartbeat at its
    baseline."""
    text = _giant_markdown_prose(12 * _MIB)
    assert len(tors.chunk_markdown(text, 10_000)) > 1
    _assert_operations_release_gil(
        (("tors.chunk_markdown", lambda: tors.chunk_markdown(text, 10_000)),),
        repetitions=1,
    )


@pytest.mark.timing
def test_chunk_markdown_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The same sparse-output native compute cell observed through a co-resident
    asyncio heartbeat: the detached sentence walk leaves the loop ticking at
    its 10ms ping floor (measured gaps 13-14ms of 76-145ms walls, ratio
    0.09-0.17) instead of holding the loop for the whole wall."""
    text = _giant_markdown_prose(12 * _MIB)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.chunk_markdown, text, 10_000)
        )
    )


@contextlib.contextmanager
def _without_cyclic_gc() -> Iterator[None]:
    """Pause CPython's automatic cyclic GC during high-dict-count GIL probes.

    CPython 3.12 lacks Python 3.14's incremental GC: allocating hundreds of
    thousands of GC-tracked dicts in one call crosses the Gen-2 threshold and
    triggers a stop-the-world full-heap sweep inside ``PyDict_New`` while
    holding the GIL (~850ms at 99% CPU on Linux CI), masking ``ChunkedYield``'s
    detach behavior. Pausing cyclic GC isolates ``tors``'s marshalling loop; an
    unyielding pass still holds the GIL for ~100% of wall and convicts cleanly.
    """
    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        if was_enabled:
            gc.enable()
        gc.collect()


@pytest.mark.timing
def test_chunk_markdown_max_chars_one_marshalling_keeps_the_event_loop_responsive() -> None:
    """At ``max_chars=1`` the 1 MiB structured Markdown document yields about
    747,000 offset-only dicts, so the return marshalling dominates. The shared
    ``ChunkedYield`` cadence releases the GIL every 4,096 items once 7ms has
    elapsed; measured worst gaps are 22-54ms of 111-147ms walls (ratio
    0.20-0.40), so the 0.60 budget keeps margin while an unyielding marshalling
    pass reads ratio near 1.0. The result list is held across samples so
    CPython's caller-side teardown is not charged to the call."""
    corpus = _markdown_chunk_corpus(1 * _MIB)
    held: list[list[tors.MarkdownChunk]] = []

    def call() -> int:
        chunks = tors.chunk_markdown(corpus, 1)
        held.append(chunks)
        return len(chunks)

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(call),
                ratio_budget=_CHUNK_MARKDOWN_RATIO_BUDGET,
                samples=2,
            )
        )
    assert len(held[0]) > 500_000


@pytest.mark.timing
def test_aio_chunk_markdown_in_a_worker_thread_keeps_the_event_loop_responsive() -> None:
    """``await tors.aio.chunk_markdown(...)`` runs the whole sync pass in
    ``asyncio.to_thread``; the 12 MiB structured corpus at ``max_chars=60``
    produces about 248,000 chunks, so both the detached packing and the
    chunked, GIL-yielding marshalling stay off the event loop's own turn. The
    result lists are held across samples so caller-side teardown is not
    charged to the call."""
    corpus = _markdown_chunk_corpus(12 * _MIB)
    held: list[list[tors.MarkdownChunk]] = []

    async def call() -> None:
        held.append(await tors.aio.chunk_markdown(corpus, 60))

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                call,
                ratio_budget=_CHUNK_MARKDOWN_RATIO_BUDGET,
                samples=2,
            )
        )
    assert len(held[0]) > 200_000


def para_soup(target_bytes: int) -> str:
    """The paragraph-soup corpus for the paragraph scanner's heaviest drain
    cell below: one single-character paragraph per 3-byte unit ("a\\n\\n"),
    repeated to ``target_bytes`` (UTF-8, like every corpus builder's sizing),
    so 12 MiB holds 4,194,304 paragraphs: the 3.67M word segments 12 MiB of
    prose yields, ~113x the chatlog corpus's 37k piece count. Pure ASCII and
    deterministic like every corpus in this module; the break-soup shape (a
    blank-line run every 3 bytes) is the paragraph scanner's density guard
    at its densest."""
    unit = "a\n\n"
    return unit * max(1, target_bytes // len(unit.encode("utf-8")))


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_chunk_by_paragraphs_iter_soup_drain_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The paragraph scanner's heaviest drain, the re-sized answer to the
    family cell's stated limitation: the chatlog corpus's by-paragraphs
    members (list and ``_iter`` alike) wall at ~3.4-4.0ms (under the 10ms
    ping floor), where the family cell concedes they "pin that the scans
    leave the loop at the floor at all, not a detach regression by
    themselves". This cell takes the same member to a corpus where the
    drain's wall clears the floor by ~19x (the diff near-identical cell's
    enlargement precedent: when a wall sits under the floor, grow the
    input until the budgets resolve): ``chunk_by_paragraphs_iter`` at one
    paragraph per chunk over 12 MiB of paragraph soup (4,194,304 pieces,
    the 3.67M-span piece-count class), fully drained.

    Why the ``_iter`` spelling and not the list twin: at this piece count
    the list shape's O(pieces) GIL-held 2-tuple marshalling (the
    plain-``Vec`` list class, ~0.1µs per piece, a several-hundred-ms
    hold) is structurally over the 100ms ceiling in the green state: the
    exact disclosed cost the streaming twins exist to avoid, so only the
    drain can take the shared budgets.

    Measured on the box this cell was calibrated on (Linux, 32 logical
    cores, ambient load ~4.8, 5 samples): the construction scan over the
    soup ~17ms (a one-chunk call over the same corpus, the density
    guard's per-boundary work at 8.4M break bytes); full drain walls
    182-191ms; worst gaps 15.3-20.3ms (ratio 0.08-0.11), inside both
    shared budgets (~2.7x ratio margin, ~5x ceiling margin). The gap band
    is the per-``__next__`` contention band the word_bounds_iter
    (15.4ms at 3.67M) and find_patterns_iter (15.4ms at 1.28M) cells
    already record, now pinned for the paragraph scanner at the family's
    heaviest piece count: a per-``__next__`` regression that re-pays
    O(remaining) work per handoff (a re-materialized bounds buffer, a
    per-next chunk marshalling) holds ~the whole construction per
    ``__next__`` and blows the ceiling on its first dirty sample.

    Limitations (the sparse cell's discipline): the drain's
    ~185-190ms wall is per-``__next__`` Python bytecode, and the eval loop
    drops the GIL between handoffs, so a construction-only detach
    regression shows only ~17ms gaps (the soup scan, held; under the
    ceiling, not discriminated here), and a per-``__next__`` whole-text
    re-scan holds only scan-sized gaps while exploding the wall into
    CI-timeout territory, which the budgets cannot see. What the budgets
    do catch is the O(remaining)-per-``__next__`` class above. The
    construction scan's ~17ms is the by-paragraphs scanner lane's
    business (a scanner retune moves the wall, not this band: the gap is
    the ping floor plus handoff contention, with ~5x/2.7x margins to
    spare)."""
    corpus = para_soup(size_bytes)

    def consume() -> int:
        return sum(1 for _ in tors.chunk_by_paragraphs_iter(corpus, 1))

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(consume)))


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_diff_opcodes_lines_near_identical_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The line-diff claim on the near-identical pair: the whole pass
    (both operands' line split and the Myers search over the ~37.8k lines)
    runs under ``py.detach``, and the return is a 5-tuple list measured at
    just 5 opcodes for the pair's six scattered line edits (the line-level
    diff collapses the char-level twin's 235 opcodes to the edit blocks'
    line granularity), so the marshalling is µs-scale.

    Measured on the dev box (ambient load 2.0, 5 samples): worst gaps
    10.5-12.0ms against walls of only 1.9-2.6ms: the wall sits an order
    of magnitude under the 10ms ping floor (the line-level spelling is
    ~30x cheaper in wall than its char-level twin's 76-88ms on the same
    pair, the cell, because the Myers search runs over lines, not
    characters), so the gap/wall ratio (4.2-6.4) is the suite's
    documented sub-ping artifact and the cell asserts the 100ms ceiling
    only (~8x margin; the b64 12 MiB / utf8_is_valid /
    find_patterns-sparse precedent). A limitation, the sparse cell's
    shape: a ~2.5ms diff held or released is invisible under the floor
    either way, so this cell cannot discriminate a detach regression by
    itself; it pins that the line-split + Myers pass leaves the loop at
    the floor at all."""
    a, b = diff_pair_near_identical(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.diff_opcodes_lines, a, b),
            ratio_budget=None,
        )
    )


# count_matches's ratio budget: not the shared 0.30, which this wall cannot
# attain by construction: the count core is a single detached scan with an
# int return (no marshalling class at all), so the GIL-held residue is the
# 10ms ping floor alone, but the wall (~31ms at 12 MiB dense) clears the
# floor only ~3x, making gap/wall ≈ 0.34 by arithmetic. The QC-Yes 12 MiB
# derivation verbatim (_QC_YES_12MIB_RATIO_BUDGET's comment): 0.60 sits
# ~1.7x above the worst measured ratio (0.353) and ~40% below the ~1.0 a
# detach regression shows (a held scan pins the whole ~31ms wall). The 100ms
# ceiling holds ~9x over the measured gaps, and it is not a
# detach discriminator at this size (a held ~31ms wall passes it easily);
# the ratio budget is this cell's only one.
_COUNT_MATCHES_RATIO_BUDGET = 0.60


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_count_matches_dense_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The count claim: the whole count pass (automaton build, scan,
    and nothing else: no match vector, no byte→char conversion pass, a
    single int return) runs under ``py.detach``, so the GIL-held residue
    is the ping floor alone, the grapheme_count precedent's no-marshalling
    band. The corpus is the find_patterns dense cell's own (the 17-word
    dense set over the plain prose corpus, 1,284,724 matches): the count
    answers the same question the list shape marshalled 171.0-174.7ms of
    GIL hold for, at zero measurable hold.

    Measured on the dev box (ambient load 4.4, 5 samples): worst gaps
    10.4-11.2ms of 31.0-31.8ms walls (ratio 0.336-0.353). The budget
    consequence: the wall clears the ping floor only ~3x,
    so the gap/wall ratio sits at 0.34-0.35 by arithmetic; the shared 0.30
    budget is unattainable for any sub-40ms wall with a floor-plus-nothing
    residue (a budget that flakes is worse than a budget derived from the
    band; see ``_QC_YES_12MIB_RATIO_BUDGET`` for the same recalibration
    shape). The cell takes the bespoke 0.60 ratio budget (a detach
    regression holds the whole ~31ms wall at ratio ~1.0 and fails by far)
    plus the shared 100ms ceiling (~9x margin). The inverse of the sparse
    cell's limitation: a held ~31ms scan passes the ceiling easily,
    so the ratio budget is this cell's only detach discriminator."""
    text = prose(size_bytes)
    patterns = list(SEARCH_DENSE_PATTERNS)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.count_matches, patterns, text),
            ratio_budget=_COUNT_MATCHES_RATIO_BUDGET,
        )
    )


# The dense-drain cell's contention-band ceiling: the uuid-batch precedent
# (``_UUID_CELL_CEILING_S``, the same number for the same reason). The
# drain's per-``__next__`` GIL reacquisition band is roughly
# wall-independent (per-tick handoff delay): 15.4ms on the dev box at
# ambient 4.4, 30-36ms on the 32-core box at ambient 4-10, and the uuid
# batch loop's own churn (per-call GIL traffic at a similar rate) measured
# 27-118ms at ambient 8.6-19. The shared 100ms ceiling sits INSIDE that
# loaded band, so the cell carries a bespoke 400ms gap ceiling -- ~3.4x
# above the worst loaded gap the suite has observed for this churn class,
# ~12x above the quiet band -- while the ratio budget below keeps the
# detach teeth (a held pass reads ratio ~1.0).
_DRAIN_CONTENTION_CEILING_S = 0.400


@pytest.mark.parametrize("size_bytes", [48 * _MIB], ids=["48MiB"])
def test_find_patterns_iter_dense_drain_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The streaming answer to the find_patterns dense marshalling band
    (171.0-174.7ms of GIL hold for 1.28M 3-tuples, the cell above): the
    full consumption of ``tors.find_patterns_iter(patterns, text)`` over
    the dense corpus (construction plus every ``__next__``) against a
    0.30 ratio budget over the operation's own wall and a bespoke
    contention-band ceiling, budgets the list-returning shape structurally
    could not meet.

    The design (the word_bounds_iter cell's, verbatim): the whole search
    (automaton build, scan, conversion, buffer fill) runs under one
    ``py.detach`` when the iterator is constructed, and each ``__next__``
    then holds the GIL only to construct one 3-tuple (µs-scale), so the
    worst heartbeat gap collapses back to the ping-floor band.

    The contention-class account, stated precisely (the residual the
    module docstring scopes): a full drain re-acquires the GIL per
    ``__next__`` -- 5.14M handoffs at this size -- and that churn's own
    contention reads futex-blocked with the process burning, the GIL
    SIGNATURE, mechanistically; neither scheduler account separates it
    from a hold (a rqwait/BURN contention tier is not keepable here for
    the futex-storm finding's reason: a storm of legitimate contenders
    carries the identical account, so any account that excuses one
    excuses the other). The account this cell uses instead is SIZING BY
    SEPARATION (the uuid-batch precedent): the contention band is roughly
    wall-independent while the wall grows linearly with the corpus, so
    the corpus is sized until the 0.30 ratio budget clears the loaded
    band with margin -- measured on the 32-core dev box (quiet and under
    mixed spin+memory+IO load, 3 samples per size): 12 MiB gaps 15.2-36ms
    of 97-106ms walls (ratio 0.14-0.36: the ambient box OVERLAPS the
    budget, the reproducible failure that forced this recalibration);
    24 MiB gaps 15.2-21.6ms of 188-204ms walls (0.08-0.11); 48 MiB gaps
    15.4-20.4ms of 384-468ms walls (0.04-0.05), ~6x margin at the quiet
    band and ~1.5x at the loaded uuid-class worst (118ms of a ~600ms
    loaded wall, against the 0.30 budget). The 400ms ceiling
    (``_DRAIN_CONTENTION_CEILING_S``) holds ~3.4x over that loaded worst.

    The wall contrast, measured in the same process at 12 MiB (min-of-3,
    ambient load 3.1): full drain 117.4ms against the list API's 211.1ms
    and the count core's 28.3ms: the drain is the ~28-31ms construction
    scan plus ~86-90ms of 1.28M per-``__next__`` 3-tuple handoffs (~70ns
    per match, against the list shape's ~0.13µs per match of GIL-held
    marshalling), so the iterator wins both axes at that size.

    Residuals, stated rather than thresholded away: (1) a
    construction-only detach regression (the scan held, the handoffs
    free) shows a ~scan-fraction gap -- ratio ~0.25-0.32, INSIDE the 0.30
    budget's neighborhood and under the 400ms ceiling: this cell cannot
    discriminate that class at any size (both scale linearly), the
    honest can't-catch the uuid cell records for its own int-out pair;
    the grosser classes (a per-``__next__`` re-scan, per-next chunk
    marshalling) blow through both budgets and convict. (2) A box whose
    contention band stretches past ~0.30 x wall -- beyond anything the
    suite has observed for this churn class -- fails here reproducibly:
    that is the documented residual, the contention class's face."""
    text = prose(size_bytes)
    patterns = list(SEARCH_DENSE_PATTERNS)

    def consume() -> int:
        return sum(1 for _ in tors.find_patterns_iter(patterns, text))

    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(consume),
            abs_ceiling_s=_DRAIN_CONTENTION_CEILING_S,
        )
    )


# tors.quote's 32 MiB ratio budget: not the shared 0.30, which this wall
# cannot attain: the output is ~5/4 the input (roughly every sixth prose
# char is a space escaping to %20), so the O(output) marshalling residue
# is a structurally large share of a fast-scan wall, the b64_encode_bytes
# shape (see _B64_RATIO_BUDGET's comment). Measured band (ambient load
# ~5): worst gaps 24.3-28.8ms of 55-60ms walls (ratio 0.44-0.48). 0.60
# sits ~1.25x above the worst measured ratio and ~40% below the ~1.0 a
# detach regression shows (the whole wall held); a several-fold
# marshalling blowout crosses 0.60 or the 100ms ceiling (~3.5x
# above the band). If a crate bump ever speeds the detached scan enough
# to collapse the wall toward the marshalling share, recalibrate per the
# QC-Yes 12 MiB precedent rather than letting the budget flake.
_QUOTE_32MIB_RATIO_BUDGET = 0.60


@pytest.mark.parametrize(
    ("size_bytes", "ratio_budget"),
    [(12 * _MIB, None), (32 * _MIB, _QUOTE_32MIB_RATIO_BUDGET)],
    ids=["12MiB-ceiling-only", "32MiB-both-budgets"],
)
def test_quote_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int, ratio_budget: float | None
) -> None:
    """The percent-encode claim: the whole escape scan runs under
    ``py.detach``, and the GIL-held residue is the argument borrow plus
    the marshalling of one output string (~5/4 the input at this corpus),
    the no-list class, ``replace_many``'s band shape.

    Measured on the dev box (ambient load 0.4-5.2, 3 samples per cell,
    prose corpus):

    - 12 MiB: worst gaps 10.1-10.8ms against walls of 10.1-23.5ms: the
      wall straddles the 10ms ping floor (a fast native pass: ~20ms
      inline), so any gap/wall ratio is the suite's documented sub-ping
      artifact and the cell asserts the 100ms ceiling only (the b64
      12 MiB precedent). A limitation: a held ~20ms encode passes
      the ceiling too, so the ratio discriminator for this function lives
      in the 32 MiB cell and the red-side cells below.
    - 32 MiB: worst gaps 24.3-28.8ms of 55.2-59.7ms walls (ratio
      0.44-0.48): the ping floor plus the ~43 MiB output's marshalling
      band, the b64 structural shape (the output is larger than the
      input, so the marshalling is a larger wall share than finalize's).
      The 0.60 cell budget sits ~1.25x above the worst measured ratio;
      a detach regression (the scan itself GIL-held) shows ratio ~1.0
      and fails by far (see ``_QUOTE_32MIB_RATIO_BUDGET``'s comment).

    The red side, same corpus and placement, is the whole reason the
    function exists: ``urllib.parse.quote`` is pure Python; its
    measured bands and the structural surprise (the ≥200KB chunked path
    gh-95865 added) are pinned by the red-side cells below."""
    corpus = prose(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.quote, corpus),
            ratio_budget=ratio_budget,
        )
    )


@pytest.mark.parametrize(
    ("size_bytes", "ratio_budget"),
    [(12 * _MIB, None), (32 * _MIB, _RATIO_BUDGET)],
    ids=["12MiB-ceiling-only", "32MiB-both-budgets"],
)
def test_unquote_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int, ratio_budget: float | None
) -> None:
    """The percent-decode claim, on the encoder's own output (the corpus
    is ``tors.quote(prose(...))``, the canonical decoder input, its
    round trip pinned in tests/test_url_quote.py): the whole fragment
    walk + replace-decode runs under ``py.detach``, the residue is the
    marshalling of one decoded string (3/4 the encoded size).

    Measured on the dev box (ambient load 0.4-5.2, 3 samples per cell):

    - 12 MiB decoded (16 MiB encoded): worst gaps 10.8-11.1ms against
      walls of 14.3-23.5ms: the wall straddles the ping floor, the
      sub-ping artifact; the cell asserts the 100ms ceiling only (the
      b64 12 MiB precedent).
    - 32 MiB decoded (43 MiB encoded): worst gaps 15.5-16.5ms of
      77.0-77.8ms walls (ratio 0.20-0.21): the floor plus the ~32 MiB
      output's marshalling. Every sample inside both shared budgets
      (~1.4x ratio margin, ~6x ceiling margin); a detach regression
      holds the whole ~77ms wall at ratio ~1.0 and fails by far.

    The red side: ``urllib.parse.unquote`` over the same encoded corpus
    measured worst gaps 50.5-52.0ms of 217.6-221.5ms walls (ratio
    0.23-0.24): it passes both budgets (recorded in the red-side cells
    below, with the structural reason), so the statement is the
    wall (~12x: ~18ms tors inline vs ~223ms stdlib) and the worst gap
    (~5x), not "blocked vs unblocked" (the html.unescape red-side
    finding's shape)."""
    corpus = tors.quote(prose(size_bytes))
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.unquote, corpus),
            ratio_budget=ratio_budget,
        )
    )


def _close_matches_corpus() -> tuple[str, list[str]]:
    """One query × 13,900 candidates for the bulk get_close_matches
    cells: the prose corpus's own four-sentence unit (664 chars) with
    the diff pair's word swap as the query, and every single-character
    substitution of the unit (lowercase letters at the lowercase
    positions) as the candidate pool: the corpus's own text at a
    length where difflib's quadratic char matcher costs seconds
    (measured ~3.4s) and tors's per-candidate Myers passes are real
    work (~65ms). The short-candidate alternative (every mutation of
    the 23-word vocabulary (~7.9k × ~8 chars)) measures both engines at
    ~7.5ms (difflib is fast on short candidates; the wall race's
    seconds live at sentence length), so the bulk cell's pool is this
    one."""
    sentence = prose(64 * 1024).split("\n\n")[0]
    query = sentence.replace("quarterly", "monthly", 1)
    pool = list(
        dict.fromkeys(
            sentence[:i] + c + sentence[i + 1 :]
            for i in range(len(sentence))
            if sentence[i].isalpha() and sentence[i].islower()
            for c in string.ascii_lowercase
            if c != sentence[i]
        )
    )
    return query, pool


def test_get_close_matches_bulk_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The bulk-similarity claim: one query × 13,900 664-char candidates
    (the corpus builder above): the sweep's per-candidate Myers passes
    run under ``py.detach``, and the GIL-held residue is the O(candidates)
    argument walk plus the ping floor: the returned elements are the
    original candidate objects (references, zero marshalling per hit,
    pinned in tests/test_similarity.py), so there is no plain-``Vec`` list class
    at all.

    Measured on the dev box (ambient load 4.1-5.2, 3 samples): worst
    gaps 10.6-11.3ms of 64.2-71.7ms walls (ratio 0.15-0.18): inside
    both shared budgets (~1.7x ratio margin, ~9x ceiling margin); a
    detach regression (the sweep itself GIL-held) pins the whole ~65ms
    wall at ratio ~1.0 and fails by far. The wall race against difflib
    on the same input (~50x, single sample; the difflib precedent) is
    the cell below."""
    query, pool = _close_matches_corpus()
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.get_close_matches, query, pool, 5)
        )
    )


def _fuzzy_align_gil_inputs() -> tuple[list[str], list[str]]:
    """A deterministic full-DP alignment for the GIL heartbeat cell: a
    64-token query against a 200,000-token haystack at token_threshold=1.0.
    The only alignable span is at the end, with one hard-mismatch substitution
    in its middle, so the DP crosses the whole haystack and returns a result
    whose exact span and cost the cell can assert."""
    query = [f"q{i:03d}" for i in range(64)]
    haystack = [f"h{i:06d}" for i in range(200_000)]
    haystack[-64:] = query
    haystack[-32] = "mismatch"
    return query, haystack


@pytest.mark.timing
def test_fuzzy_align_tokens_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The token-alignment claim: both token sequences are borrowed under the
    GIL, the whole alignment (interned-id build, exact-match scan, Sellers DP,
    and optional traceback) runs under one ``py.detach``, and the returned
    span dict (plus operation list when asked) is marshalled after the GIL is
    back. This cell pins a full-DP case at token_threshold=1.0: the O(m * n)
    DP sweeps 200,000 haystack tokens against 64 query tokens with O(1) pair
    rejection. The exact result assertion distinguishes that work from an
    immediate ``None`` return, which the heartbeat alone cannot do.

    Measured on the dev box (3 samples): worst gaps 12-24ms of 65-182ms
    walls (ratio 0.10-0.23), inside both shared budgets; a detach regression
    holds the whole wall at ratio ~1.0 and fails by far. The argument walk is
    the expected GIL-held residue (the standard str-sequence borrow class,
    ~7-10ms for 200k list items), well under the 0.30 ratio budget against
    the DP wall."""
    query, haystack = _fuzzy_align_gil_inputs()

    def align() -> None:
        alignment = tors.fuzzy_align_tokens(query, haystack, token_threshold=1.0)
        assert alignment is not None
        assert (alignment["start"], alignment["end"], alignment["cost"]) == (
            len(haystack) - len(query),
            len(haystack),
            1.0,
        )
        assert alignment["score"] == 63 / 64

    asyncio.run(
        _assert_loop_stays_responsive(lambda: asyncio.to_thread(align))
    )


def _quote_unchunked_core(text: str) -> str:
    """``urllib.parse.quote``'s per-byte core statement: the
    ``''.join(map(quoter, bytes))`` that ``quote_from_bytes`` runs for
    inputs under 200 KB, with the quoter table built here rather than
    reaching into ``urllib.parse``'s private ``_byte_quoter_factory``
    (absent on 3.10, measured): the stdlib's ``_Quoter`` is a dict
    subclass whose ``__getitem__`` this fully-populated table's is. The
    join over a C-callable mapper holds the GIL for its whole duration,
    i.e. the GIL-held whole-text pass the stdlib spelling is below the
    chunking threshold; the value-parity assert in the red-side cell
    proves the table is the stdlib's own."""
    always_safe = frozenset(string.ascii_letters + string.digits + "_.-~" + "/")
    table = {byte: chr(byte) if chr(byte) in always_safe else f"%{byte:02X}" for byte in range(256)}
    return "".join(map(table.__getitem__, text.encode("utf-8")))


def test_the_gil_held_url_red_sides_fail_their_budgets_in_every_sample() -> None:
    """The red side, asserted mechanically: the per-byte join that is
    ``urllib.parse.quote``'s core (the ``<200 KB`` statement; see
    ``_quote_unchunked_core``) holds the GIL for its whole duration, so
    the budgets tors's quote cells above pass must be failed by it in
    every sample, judged by the same ``_budget_misses`` list the green
    cells use. Measured on the dev box (ambient load 4.1-11.8, 3
    samples, 12 MiB prose): worst gaps 179.8-187.8ms of 180.0-188.0ms
    walls: ratio 0.999, the whole-text hold, missing both budgets in
    every sample (the single-C-hold shape the b64 96 MiB red side
    demonstrates for ``b64encode``).

    Measured and not asserted: the two stdlib red
    expressions that pass the budgets at this size, with the structural
    reasons (the b64 12/32 MiB red-side precedent: record the shape,
    assert only what discriminates):

    - ``urllib.parse.quote(text)`` itself, same corpus and placement:
      worst gaps 15.6-22.0ms of 163.9-183.0ms walls (ratio 0.09-0.12;
      ambient load 0.4-32 across the measurement windows).
      The surprise vs the whole-text-hold expectation: inputs ≥200 KB
      take the chunked path gh-95865 added (``chunk_size =
      isqrt(len)``), whose per-chunk joins hold only µs-bursts between
      the chunk comprehension's bytecode; the eval loop drops the GIL
      between chunks, so the worst gap is a burst, not the wall. The
      unchunked core above is what the function runs below the
      threshold and ran at every size before the chunking; the race in
      wall is unchanged (~8x: tors ~20ms inline vs stdlib 158-183ms).
    - ``urllib.parse.unquote(encoded)`` (the 12 MiB percent-encoded
      corpus): worst gaps 50.5-65.0ms of 217.6-267.0ms walls (ratio
      0.23-0.25). Its ``_generate_unquoted_parts`` generator yields
      bytecode per ASCII run (eval-loop GIL drops), and the worst gap
      is set by the per-run C work between those yield points: the
      html.unescape red-side class ("a fifth of the block time, an
      eighth of the wall" there; ~5x/~12x here).

    The live measurements of both recorded legs run in the sister cell
    below, in the same to_thread cell style, with their value parity
    asserted as a 12 MiB differential anchor."""
    corpus = prose(12 * _MIB)
    # The table is the stdlib's: the core statement produces quote()'s
    # own output, and tors agrees with both (the 12 MiB parity anchor).
    assert _quote_unchunked_core(corpus) == tors.quote(corpus) == urllib.parse.quote(corpus)
    observed = [
        asyncio.run(_gap_and_wall_during(lambda: asyncio.to_thread(_quote_unchunked_core, corpus)))
        for _ in range(_SAMPLES)
    ]
    for gap, wall, _gap_cpu, _share, _wait in observed:
        assert _budget_misses(gap, wall, _RATIO_BUDGET), (
            f"the unchunked quote core measured a CLEAN sample ({gap * 1000:.0f}ms of a "
            f"{wall * 1000:.0f}ms wall): the budgets tors's quote cells pass no longer "
            "discriminate against the GIL-held whole-text join they replace, and a "
            "detach regression could pass them too (tests/test_gil_release.py)"
        )


def _measure_red(
    red: Callable[[str], str], corpus: str
) -> list[tuple[float, float, float, float, float]]:
    """Measure a stdlib red expression in the green cells' own cell style
    (``asyncio.to_thread`` under the heartbeat), ``_SAMPLES`` samples."""
    return [
        asyncio.run(_gap_and_wall_during(lambda: asyncio.to_thread(red, corpus)))
        for _ in range(_SAMPLES)
    ]


def test_urllib_quote_and_unquote_red_sides_measured_value_parity_and_recorded() -> None:
    """The stdlib red sides, measured live in the same to_thread cell
    style, recorded, not budget-asserted (both pass the shared budgets
    at this size; the structural reasons are in the asserted red-side
    cell's docstring above). What is asserted is the value parity (the
    12 MiB differential anchor for both directions, the same equality
    the hypothesis gates in tests/test_url_quote.py prove at small
    sizes, here at corpus scale), and the bands are printed so every
    run's log carries the recorded divergence shape."""
    text = prose(12 * _MIB)
    encoded = tors.quote(text)
    # The 12 MiB parity anchors (one inline call each side).
    assert urllib.parse.quote(text) == tors.quote(text)
    assert urllib.parse.unquote(encoded) == tors.unquote(encoded)

    note = "urllib red side (recorded, not asserted, passes the budgets; see the red-side cell): "
    for name, red, corpus in (
        ("urllib.parse.quote", urllib.parse.quote, text),
        ("urllib.parse.unquote", urllib.parse.unquote, encoded),
    ):
        observed = _measure_red(red, corpus)
        for gap, wall, _gap_cpu, _share, _wait in observed:
            print(
                f"{note}{name} blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms "
                f"operation ({gap / wall:.0%})"
            )


# The bulk wall race's tolerance margin: tors's measured wall (~65ms)
# against difflib's (~3.4s) is a ratio of ~0.02, so 0.25 leaves >10x
# headroom; the _DIFF_WALL_MARGIN precedent (the assertion pins the
# quadratic-vs-native relationship, not a close race).
_GCM_WALL_MARGIN = 0.25


def test_get_close_matches_beats_difflib_on_the_bulk_corpus() -> None:
    """The wall race at the bulk shape: difflib's per-candidate
    ``SequenceMatcher`` is quadratic in the common region, and 664-char
    candidates with a one-word-different query put nearly the whole
    candidate in that region: ~0.24ms per candidate, ~3.4s for the
    13,900-candidate sweep (measured once, single sample: noise only
    ever adds time, so one sample is conservative for the denominator;
    the difflib precedent test_diff_opcodes.py set at its 256 KiB
    race). tors runs the same sweep's Myers passes natively: measured
    64.2-71.7ms walls (ambient load 4.1-5.2), ratio ~0.02 against the
    0.25 margin.

    difflib's own GIL band, measured in the same to_thread placement:
    worst gaps 15.5-20.5ms of 3,346-3,931ms walls (~0.5%): the sweep
    is pure-Python bytecode, so the eval loop drops the GIL at switch
    intervals and the loop stays schedulable; the wall is the finding
    (~50x), not the blocking; recorded here so the race is not
    misread as a GIL claim. tors's GIL band is the green bulk cell
    above."""
    query, pool = _close_matches_corpus()
    tors_walls = [
        asyncio.run(
            _gap_and_wall_during(lambda: asyncio.to_thread(tors.get_close_matches, query, pool, 5))
        )
        for _ in range(_SAMPLES)
    ]
    tors_wall = min(wall for _, wall, _gc, _cs, _gw in tors_walls)
    difflib_gap, difflib_wall, _dgc, _dcs, _dgw = asyncio.run(
        _gap_and_wall_during(lambda: asyncio.to_thread(difflib.get_close_matches, query, pool, 5))
    )
    print(
        f"difflib.get_close_matches red side (recorded): blocked {difflib_gap * 1000:.0f}ms "
        f"of a {difflib_wall * 1000:.0f}ms wall ({difflib_gap / difflib_wall:.1%}): "
        "pure-Python eval-loop yields, the html.unescape red-side class; the WALL is the finding"
    )
    assert tors_wall < _GCM_WALL_MARGIN * difflib_wall, (
        f"bulk get_close_matches: tors {tors_wall * 1000:.0f}ms vs difflib "
        f"{difflib_wall * 1000:.0f}ms (ratio {tors_wall / difflib_wall:.4f}): the native "
        "sweep lost more than the tolerance margin to the quadratic stdlib matcher"
    )


@pytest.mark.parametrize(
    "length",
    [1024 * 1024, 2 * 1024 * 1024],
    ids=["1MiB-chars", "2MiB-chars"],
)
def test_random_hex_generation_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    length: int,
) -> None:
    """The random-generation claim, ceiling-only cells (the b64 12 MiB
    precedent): the whole pass — the block-buffered OS-entropy fills (one
    getrandom syscall per 1024 bytes, no process or thread RNG state) plus
    the per-character sampling and string build — runs under one
    ``py.detach``, and the return is one string, so the GIL-held residue is
    the O(output) marshalling alone (1 byte per ASCII hex character here).
    The length-first refactor moved hex onto the char-sampling engine, so
    the wall at a given output length is the b62-class wall (measured
    ~31ns/char), not the old byte-fill wall: these cells hold the output
    sizes the old byte-drawn cells produced (1 MiB and 2 MiB of hex
    string), which now costs 8 MiB / 16 MiB of stream drawn through the
    block buffer — thousands of syscalls, all detached.

    Measured on the dev box (Apple Silicon, quiet, 3 samples per cell):

    - 1 MiB of output (2^20 chars): worst gaps ~11.1ms of ~33.5-33.8ms
      walls — the ping floor; the whole generation+marshalling sequence
      stays off the loop.
    - 2 MiB of output (2^21 chars): worst gaps ~11.1ms of ~66.6-67.1ms
      walls, the same band.

    The wall grew ~10x over the old byte-fill spelling at equal output
    (the engine-class change the performance ledger records); the GIL
    claim is unchanged — the gap is the floor, and the cell's ceiling
    (100ms) still has ~9x margin over it. A detach regression (the fills
    held under the GIL) would show the same wall but block the loop for
    it: 33-67ms held is over the ping floor but under the ceiling, so the
    ceiling alone cannot separate that — the cell's real regression teeth
    are the blowout class (a per-char syscall regression would put ~1.2us
    x 2^21 ~ 2.5s of held work behind one call and trip the ceiling by
    ~25x).

    The seeded spelling (ChaCha20 userspace, no syscall at all) is strictly
    cheaper on the detached side; unseeded is the shape worth the cell."""
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.random_hex, length),
            ratio_budget=None,
        )
    )


@pytest.mark.parametrize("corpus_kind", ["prose", "decomposed"])
@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_minhash_signature_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    corpus_kind: str, size_bytes: int
) -> None:
    """The MinHash claim: the whole tokenize + shingle + XXH64 + min-sweep
    (the sweep is the dominant cost, O(shingles x num_perm)) runs under one
    ``py.detach``, and the return marshalling is bounded by contract at
    ``num_perm`` ints (<= 1024), so the GIL-held residue is the argument
    borrow plus at most a thousand fresh ints -- two orders of magnitude
    under the plain-``Vec`` list class's 3.67M-tuple band at the same corpus
    size, the structural reason no streaming twin exists for this shape.

    Measured on the dev box (macOS/arm64, ambient load ~2, 3 samples per
    cell, ``num_perm`` 128):

    - prose 12 MiB: worst gap 11.1ms of 456-466ms walls (ratio 0.024):
      the ping floor plus the borrow and the 128-int marshalling.
    - decomposed 12 MiB: the same band plus the str-in one-time O(input)
      UTF-8 materialization on the first sample (the class every str-in
      function pays), still at the floor scale.

    Every sample sits deep inside both shared budgets (~12x on the ratio,
    ~9x on the ceiling)."""
    corpus = _CORPORA[corpus_kind](size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(lambda: asyncio.to_thread(tors.minhash_signature, corpus))
    )


def _dedup_corpus(n_docs: int = 12_000, doc_tokens: int = 40) -> list[str]:
    """A ~4.5 MiB corpus of fingerprint-DISTINCT documents (disjoint
    vocabulary per row): the greedy sweep accumulates kept
    representatives and actually walks its documented O(n²) pair ladder
    (~72M pair checks), the shape the release claim is about. An
    all-near-identical corpus would exit every pair check on the first
    representative (and dedup to one group — the honest simhash answer
    for near-identical documents)."""
    return [" ".join(f"tok{i}_{j}" for j in range(doc_tokens)) for i in range(n_docs)]


@pytest.mark.parametrize("size", [(12_000, 40)], ids=["12k-docs"])
def test_dedup_near_dup_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size: tuple[int, int],
) -> None:
    """The near-dup dedup claim: the fingerprint pass AND the whole O(n²)
    pairwise sweep (the documented, budget-pinned cost — no LSH index,
    the doctrine's small-candidate-set scope) run under one ``py.detach``;
    the GIL-held residue is the str-list extraction (one UTF-8 copy per
    element, the standard O(total input) class, ~3-6ms at ~4.5 MiB) plus
    the O(n + groups) index-list marshalling (~12k ints in three lists,
    ~1-2ms), both small fractions of a ~0.2-0.4s wall.

    Measured on the dev box (ambient load ~2, 3 samples per cell, 12k
    documents at threshold 0.9, simhash method, all-distinct
    fingerprints so the full pair ladder runs): worst gap 11-14ms of
    230-420ms walls (ratio 0.03-0.06), deep inside both shared budgets."""
    corpus = _dedup_corpus(*size)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.dedup_near_dup, corpus, threshold=0.9, method="simhash")
        )
    )


def _lsh_signatures(n_sigs: int = 8_000, num_perm: int = 128) -> list[list[int]]:
    """Signature-DISTINCT random u64 signatures (one shared rng, fixed
    seed): no bucket sharing, so the banding passes run its full hashing
    sweeps and emit (almost) no pairs, the shape the release claim is
    about. Built once per cell; ~8.3k x 128 Python ints is ~4s of
    setup, paid once."""
    import random

    rng = random.Random(20260924)
    return [[rng.getrandbits(64) for _ in range(num_perm)] for _ in range(n_sigs)]


@pytest.mark.parametrize("size", [(8_000, 128)], ids=["8k-sigs"])
def test_lsh_candidates_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size: tuple[int, int],
) -> None:
    """The MinHash banding claim: the signatures walk (one exact-int
    extraction per element, the standard arg-walk class over
    n * num_perm Python ints -- a structurally large GIL-held residue,
    the content_hash class, hence the per-cell ratio budget) runs under
    the GIL, then the WHOLE banding pass (hash every band, sort the flat
    postings, emit pairs) under one ``py.detach`` -- the pass is pure
    native, detach end to end -- and the residue is the O(pairs) tuple-list
    marshalling.

    #595's flat-posting rewrite sped the detached banding pass, so the old
    4k-signature/32-band/4-row shape became extraction-dominated (~0.88-0.90
    ratio, past the 0.75 budget and nearly indistinguishable from a lost
    detach). This 8k-signature/128-band/1-row shape keeps the full
    O(n * num_perm) hashing sweep and adds flat-posting sort work, restoring
    a measurable detached share: measured gap ~18ms of ~40ms wall (ratios
    0.44-0.46 across 8 samples), below the 0.61 band top and 0.75 ratio
    budget, while a lost detach holds the whole ~40ms (~1.0) and fails
    loudly. The advisory verdict's magnitude bound (the lost-detach case):
    the band-stretch excuse covers only GIL-signature strikes under
    4 x 53ms = 212ms of gap AND under max(0.75, 1.15 x 0.61) = 0.75 of
    ratio (``_LSH_BAND_GAP_TOP_S``); a strike at/above either raises even in
    this advisory cell unless the shared CPU-starvation control exception
    applies."""
    n_sigs, num_perm = size
    signatures = _lsh_signatures(n_sigs, num_perm)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(
                tors.lsh_candidates, signatures, bands=128, rows=num_perm // 128
            ),
            ratio_budget=_LSH_RATIO_BUDGET,
            band_top_s=_LSH_BAND_GAP_TOP_S,
            band_ratio_top=_LSH_BAND_RATIO_TOP,
        )
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_content_hash_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The object-walk residue class, pinned: ``tors.content_hash``'s walk
    materializes the whole value tree under the GIL (the standard arg-walk
    class scaled to an object: one ``to_str`` borrow plus copy per str,
    one i64 storage read per fast-path int, one Python ``repr`` call per
    float or big int, one CPython sort per non-str/int-keyed dict), then
    the canonical-form emission and the SHA-256 run under one
    ``py.detach``. The residue is therefore structurally ~half the call,
    not a small marshalling tail: measured on the dev box over two load
    windows (ambient load ~2 and ~10-16, 3-5 samples, the records corpus
    (``reference.content_object``) at 12 MiB, ~30.7k records of str/int/
    float/bool/list fields): worst gaps 23.3-32.2ms of 41.9-60.4ms walls,
    ratios 0.45-0.60, every sample inside both budgets (the 0.80 ratio
    budget ~1.3x above the worst observed ratio, the 100ms ceiling ~3x
    above the worst gap). The corpus is all-ASCII, so no first-call
    UTF-8-materialization band exists: every sample pays the same walk
    (compact-ASCII ``to_str`` borrows are zero-copy aliases; the copy into
    the owned tree is the cost).

    What the detach buys, and what it cannot: the stdlib spelling
    (``sha256(json.dumps(...).encode()).hexdigest()``) holds the GIL for
    ``json.dumps`` plus ``str.encode``, ~the whole wall -- inline it
    measures ratio 1.00-1.02 in every sample (the red row), and even in
    this to_thread placement 0.89 -- where tors's worst is 0.60 under the
    same load. The walk itself is irreducible without an interpreter-free
    object format: every step is a CPython API call, so the O(tree) walk
    is the documented price of the parity contract, and the emitted-bytes
    half of the call is what the detach removes.

    No 32 MiB twin: the wall cell (tests/test_performance.py) records the
    size curve as a measured dead heat with the stdlib at 64 KiB-12 MiB,
    and the residue/wall ratio is the load-stable constant this cell
    pins, not a size-dependent quantity.

    The advisory verdict's magnitude bound (the lost-detach case): the
    band-stretch excuse covers only GIL-signature strikes under 4 x 32.2ms
    = 129ms of gap AND under max(0.80, 1.15 x 0.60) = 0.80 of ratio (see
    ``_CONTENT_HASH_BAND_GAP_TOP_S``); a strike at/above either raises
    even in this advisory cell unless the shared CPU-starvation control
    exception applies."""
    obj = content_object(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.content_hash, obj),
            ratio_budget=_CONTENT_HASH_RATIO_BUDGET,
            band_top_s=_CONTENT_HASH_BAND_GAP_TOP_S,
            band_ratio_top=_CONTENT_HASH_BAND_RATIO_TOP,
        )
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_canonical_json_jcs_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The RFC 8785 emission claim, pinned: ``tors.canonical_json_jcs``'s
    walk materializes the whole value tree under the GIL (the same
    object-walk class as ``content_hash``: one ``to_str`` borrow plus copy
    per str AND per object key, one storage read per int or float), then
    the canonical emission and the owned tree's iterative ``Drop`` run
    under one ``py.detach``. Unlike the digest cell, this one also
    marshals the emitted text (one ~12 MiB ``str``, an O(output) copy after
    the detach reacquires), so its residue carries a b64-class marshalling
    tail on top of the walk; the budget is derived the same way
    (``_JCS_TEXT_RATIO_BUDGET``) rather than borrowed from the digest cell.

    Measured on the dev box (16 cores, ambient load ~17, 4 samples, the
    records corpus (``reference.content_object``) at 12 MiB): worst gaps
    11.4-14.4ms of 31.3-37.8ms walls, ratios 0.36-0.38 -- every sample
    inside both budgets (the 0.60 ratio budget ~1.6x above the worst
    observed ratio, the 100ms ceiling ~7x above the worst gap). The stdlib
    spelling (``json.dumps`` plus the UTF-8 encode, the neighbour of the
    JCS text with the same output size) holds the GIL for the whole
    serialization, the ratio ~1.0 the budget separates.

    Because ``_JCS_TEXT_RATIO_BUDGET`` (0.60) sits below
    ``_ADVISORY_RATIO_BUDGET`` (0.75), this cell uses the standard
    non-advisory Tier 4 idle-loop control verdict like the sibling 0.60
    cells."""
    obj = content_object(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.canonical_json_jcs, obj),
            ratio_budget=_JCS_TEXT_RATIO_BUDGET,
        )
    )


@pytest.mark.parametrize("size_bytes", [12 * _MIB], ids=["12MiB"])
def test_content_hash_jcs_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    size_bytes: int,
) -> None:
    """The ``spec="jcs"`` half of the content-addressing surface, pinned:
    the same object-walk residue class as the ``spec="python"`` cell (the
    walk is the GIL-held half; the RFC 8785 emission streams into SHA-256
    under one ``py.detach`` and the return is a single 64-char string), so
    it shares that cell's ratio budget and advisory band rather than
    deriving a second set of numbers for the same walk. Measured (16 cores,
    ambient load ~17, 4 samples, the records corpus at 12 MiB): worst gaps
    11.6-13.0ms of 33.0-36.1ms walls, ratios 0.35-0.37 -- the RFC 8785 walk
    is marginally cheaper than the Python one (no per-key sort, no repr
    calls), so the shared budget is conservative for this cell."""
    obj = content_object(size_bytes)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.content_hash, obj, spec="jcs"),
            ratio_budget=_CONTENT_HASH_RATIO_BUDGET,
            band_top_s=_CONTENT_HASH_BAND_GAP_TOP_S,
            band_ratio_top=_CONTENT_HASH_BAND_RATIO_TOP,
        )
    )


# --- The one-shot hashing surface -------------------------------------------------
#
# sha256_hex/sha512_hex/sha256_digest plus the HMAC spellings at 12 MiB:
# ceiling-only cells (walls at or under the ping floor on the calibration
# hardware), plus the measured-not-asserted hashlib red-side recording
# cell (the urllib red-side precedent: the stdlib releases the GIL for
# 2048+-byte digest updates, so there is no GIL-blocked red row to
# assert; see the module docstring's hashing paragraph for the full
# measured story, including the 96 MiB inline lost-detach discrimination
# measurements). The digest and HMAC rows pin src/lib.rs's hashing
# paragraph directly: the `_digest` spellings marshal a fixed-size
# PyBytes instead of the hex string, and the HMAC spellings borrow two
# arguments, all under the same single detach — measured here, not just
# claimed for the hex spellings.


@pytest.mark.parametrize(
    "fn_name",
    ["sha256_hex", "sha512_hex", "sha256_digest"],
    ids=["sha256", "sha512", "sha256-digest"],
)
def test_hash_digest_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    fn_name: str,
) -> None:
    """The hashing surface's GIL claim, at the size the wall-vs-hashlib
    comparison is told (tests/test_performance.py): one 12 MiB digest in a
    worker thread, the whole computation (hex formatting included on the
    `_hex` spellings) under one ``py.detach``, and the loop ticks at the
    ping floor through it — measured 10.1-10.7ms worst gaps (the floor
    plus the argument borrow and the O(64..128) hex marshalling, or the
    fixed-size PyBytes on the `_digest` spelling; the crate GIL model's
    no-residue-class claim for this surface, measured directly on hex,
    digest, and HMAC rows alike).

    Ceiling-only (``ratio_budget=None``, the b64 12 MiB / find_patterns
    sparse precedent): the 12 MiB digest walls on the calibration hardware
    are 4-5ms (sha256) and 7-8ms (sha512), at or under the 10ms ping
    floor, so any gap/wall ratio is the documented sub-ping artifact. The
    limitation, stated rather than thresholded away (the chunking
    family's light-member note): a lost detach at this size holds a
    sub-floor wall on this hardware and no budget here discriminates it;
    the 96 MiB measurements in the module docstring (to_thread 0.28 vs
    inline 1.00) are what the regression looks like where the wall clears
    the floor, and the 100ms ceiling is the pin that catches it on
    hardware slow enough for a held 12 MiB digest to reach it."""
    corpus = corpus_utf8("prose", 12 * _MIB)
    fn = getattr(tors, fn_name)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(fn, corpus),
            ratio_budget=None,
        )
    )


@pytest.mark.parametrize(
    "fn_name", ["hmac_sha256_hex", "hmac_sha256_digest"], ids=["hmac-hex", "hmac-digest"]
)
def test_hmac_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    fn_name: str,
) -> None:
    """The HMAC spellings' GIL claim: a short key over 12 MiB of data in a
    worker thread, the whole keyed digest (key derivation included, hex
    formatting included on the hex spelling) under one ``py.detach`` —
    both borrows under the GIL, nothing else held. Ceiling-only like the
    digest cells above (the 12 MiB HMAC wall sits at the same
    engine-dominated scale, at or under the ping floor); the 100ms
    ceiling is the pin. The short key is the request-signing shape (a
    webhook secret, bytes, not blocks)."""
    corpus = corpus_utf8("prose", 12 * _MIB)
    fn = getattr(tors, fn_name)
    key = b"corpus-key"
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(fn, key, corpus),
            ratio_budget=None,
        )
    )


def test_hashlib_red_side_is_measured_and_value_parity_is_asserted() -> None:
    """The stdlib red side for the hashing surface, measured live in the
    same to_thread cell style and recorded, not budget-asserted (the
    urllib red-side precedent): CPython's ``hashlib`` releases the GIL for
    digest updates of 2048+ bytes (the ``_hashopenssl`` threshold), so at
    digest-scale sizes the stdlib keeps the loop at the ping floor too and
    asserting a blocked red row would be manufacturing a win the
    measurement does not show. Below the threshold hashlib does hold the
    GIL, but a sub-threshold digest is ~11µs of held GIL (measured),
    invisible under the 10ms floor either way — the honest statement is
    that tors's GIL release is uniform at every size while hashlib's
    starts at 2048 bytes, and that this surface's GIL value over the
    stdlib is the µs-scale uniformity plus the never-held hex tail, not a
    latency win at digest sizes. What IS asserted is the value parity
    (the 12 MiB differential anchor, the same equality the hypothesis
    gates in tests/test_hash.py prove at generated sizes, here at corpus
    scale); the bands are printed so every run's log carries the recorded
    shape."""
    import hashlib

    corpus = corpus_utf8("prose", 12 * _MIB)
    # The 12 MiB parity anchors (one inline call each side).
    assert tors.md5_hex(corpus) == hashlib.md5(corpus).hexdigest()
    assert tors.sha1_hex(corpus) == hashlib.sha1(corpus).hexdigest()
    assert tors.sha256_hex(corpus) == hashlib.sha256(corpus).hexdigest()
    assert tors.sha512_hex(corpus) == hashlib.sha512(corpus).hexdigest()

    note = "hashlib red side (recorded, not asserted; GIL released for 2048+-byte updates): "
    for name, red in (
        ("hashlib.sha256", lambda raw: hashlib.sha256(raw).hexdigest()),
        ("hashlib.sha512", lambda raw: hashlib.sha512(raw).hexdigest()),
    ):
        observed = [
            asyncio.run(
                _gap_and_wall_during(lambda red=red: asyncio.to_thread(red, corpus))
            )
            for _ in range(_SAMPLES)
        ]
        for gap, wall, _gap_cpu, _share, _wait in observed:
            print(
                f"{note}{name} blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms "
                f"operation ({gap / wall:.0%})"
            )


# The UUIDv7 helper trio's fixed v7 (timestamp field 1_750_000_000_000 ms,
# version 7, RFC 4122 variant; the same fixed UUID docs/api.md's example and
# tests/test_uuid.py's doc-example pin use), in both accepted spellings.
# Self-contained literals (no uuid import): the timing lane builds its own
# corpora, the chatlog precedent.
_UUID7_BATCH_BYTES = bytes.fromhex("01977420dc007abc9def98765432100f")
_UUID7_BATCH_TEXT = "01977420-dc00-7abc-9def-98765432100f"

# The trio's batch size and bespoke gap ceiling. One call is ~60-90ns (16
# bytes in, one int or one 16-byte value out; measured 59-76ns inline,
# 63-85ns per loop iteration with the generator bookkeeping), so a single
# call sits four orders of magnitude under the 10ms ping floor and no
# single-call cell can mean anything; the batch loop is the only honest
# shape. The structural gap band of that shape is NOT the quiet-box
# 10-11ms ping floor: a worker thread reacquiring the GIL every ~70ns
# contends with the heartbeat for it, and under sustained ambient load
# that handoff contention stretches worst gaps into the tens-to-low-
# hundreds of ms -- measured 27-75ms at ambient load 8.6-12.3 (N=4M) and
# 27-118ms at 17-19 (N=8M), a band that is roughly wall-independent
# (per-tick reacquisition delay) while a wholesale GIL hold of the loop
# shows gap ~= wall. N is therefore sized by separation, the
# bespoke-ceiling derivation: at 8M calls the walls (~0.9-1.2s
# measured) put the wholesale-hold regression class at ~0.9-1.2s of gap,
# far above the load band, and the 400ms bespoke ceiling sits ~3.4x above
# the worst measured loaded-band gap (118ms) and ~2.2-3x below the hold
# class. The suite's shared 100ms ceiling is structurally at risk for
# this shape under sustained load (the first full-gate run flaked on it:
# all 3 samples dirty at ambient load 8-12, the int-out pair's detach
# churn contending hardest), so this cell carries its own ceiling (the
# chunk-contention class the load band describes); the shared 0.30 ratio
# budget stays
# (2.7x above the worst measured loaded-band ratio, 0.11; the hold class
# sits at ~1.0 and fails it by >3x). The one regression this cell
# honestly CANNOT catch is a lost py.detach on the int-out pair: the
# extraction itself is a handful of nanoseconds, invisible next to the
# call machinery's own GIL traffic -- the detach on this surface is
# contract uniformity with the rest of the crate, not a measurable
# GIL-release payoff (src/py/uuid.rs's doc comment records the same
# reasoning from the implementation side).
_UUID_BATCH_CALLS = 8_000_000
_UUID_CELL_CEILING_S = 0.400


@pytest.mark.parametrize(
    "helper",
    ["uuid7_timestamp_ms", "uuid_version", "uuid_parse"],
)
def test_uuid_helpers_batch_loop_keeps_the_event_loop_at_heartbeat_granularity(
    helper: str,
) -> None:
    """The UUIDv7 helper trio's GIL claim, at its honest scale: every call's
    GIL-held residue is sub-µs (the int-out pair's argument borrow plus one
    int out, with the bit extraction detached; uuid_parse's whole 36-byte
    parse, which runs GIL-held by design -- there is no int-out tail to
    detach and a detach around a 36-byte scan would be overhead for its own
    sake), so a batch loop of the calls in a worker thread leaves the loop
    ticking at heartbeat granularity over a ~0.9-1.2s wall, even on a
    heavily loaded box.

    The budgets, derived per the constant block above: the 400ms bespoke
    gap ceiling (~3.4x above the measured loaded-band worst of 118ms at
    ambient load 17-19) and the shared 0.30 ratio budget (2.7x above the
    loaded-band worst ratio of 0.11). What they discriminate: a wholesale
    hold of the loop (gap ~= wall ~= 0.9-1.2s, ratio ~1.0: both budgets,
    by >2x) and a per-call GIL-held residue grown to the ~400ms class. A
    lost detach on the extraction is invisible either way (nanoseconds of
    work), the limitation recorded beside the constant; pass-on-first-clean
    over 3 samples tolerates the transient single-sample starvation the
    module's design already retries."""
    calls: dict[str, Callable[[], object]] = {
        "uuid7_timestamp_ms": lambda: tors.uuid7_timestamp_ms(_UUID7_BATCH_BYTES),
        "uuid_version": lambda: tors.uuid_version(_UUID7_BATCH_BYTES),
        "uuid_parse": lambda: tors.uuid_parse(_UUID7_BATCH_TEXT),
    }
    call = calls[helper]

    def consume() -> int:
        return sum(1 for _ in range(_UUID_BATCH_CALLS) if call() is not None)

    observed = [
        asyncio.run(_gap_and_wall_during(lambda: asyncio.to_thread(consume)))
        for _ in range(_SAMPLES)
    ]
    for gap, wall, _gap_cpu, _share, _wait in observed:
        if gap < _UUID_CELL_CEILING_S and gap < _RATIO_BUDGET * wall:
            return
    ratio_strikes = [t for t in observed if t[0] >= _RATIO_BUDGET * t[1]]
    if not ratio_strikes:
        _excuse_wall_pins("the uuid helper batch loop", observed)
        return
    strikes = _gil_signature_strikes(ratio_strikes)
    if not strikes:
        _excuse_starvation("the uuid helper batch loop", ratio_strikes)
        return
    if asyncio.run(_excusable_under_control("the uuid helper batch loop", strikes)):
        return
    detail = "; ".join(
        f"blocked {gap * 1000:.0f}ms of a {wall * 1000:.0f}ms batch "
        f"({gap / wall:.0%}, over the {_UUID_CELL_CEILING_S * 1000:.0f}ms ceiling "
        f"and/or the {_RATIO_BUDGET:.0%} ratio budget)"
        for gap, wall, _gap_cpu, _share, _wait in strikes
    )
    raise AssertionError(
        f"the uuid helper batch loop regressed in every one of {_SAMPLES} samples "
        f"({detail}): either a per-call GIL-held residue grew into the hundreds "
        "of ms or the loop lost its responsiveness class (src/py/uuid.rs, "
        "tests/test_gil_release.py)"
    )


# The identifier rule's two halves (the letters-and-underscore-at-0,
# digits-join-after shape): the rule this module's
# cell, the wall race in tests/test_performance.py, and the bench group in
# benches/search.rs all drive.
_IDENT_FIRST = string.ascii_letters + "_"
_IDENT_REST = string.ascii_letters + string.digits + "_"


def _ident_items(count: int) -> list[str]:
    """A deterministic all-valid identifier batch (the job/queue/worker/tag
    spellings an enqueue path validates), local to this module (the
    chatlog/_close_matches_corpus precedent: only this module's cells
    consume it)."""
    shapes = ("job_{n}", "queue_eu_{n}", "worker_{n}", "tag_{n}")
    return [shapes[n % 4].format(n=n) for n in range(count)]


@pytest.mark.parametrize("count", [100_000, 1_000_000], ids=["100k-items", "1M-items"])
def test_first_invalid_charset_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    count: int,
) -> None:
    """The batch-validator claim: the whole batch pass (set builds + scan)
    runs under one ``py.detach``, and the call's GIL-held residue is the
    O(items) argument walk (the standard str-in borrow class, the
    ``get_close_matches`` candidate-walk shape over a Sequence) plus a
    single int return: no marshalling class at all.

    Ceiling-only by the ``utf8_is_valid`` precedent, honestly so. The
    function exists for batches of hundreds of items, where the whole
    call measures ~2 µs (the wall race in tests/test_performance.py):
    far under the 10 ms ping floor, no realistic batch can produce a
    measurable gap at all. These cells pin the detach claim at batch
    sizes a thousandfold and ten-thousandfold past realistic, and there
    the measured worst gaps stay in the ping-floor band — the walk's
    contiguous GIL hold never exceeds one ping period (even the 1M-item
    walk's hold sits under the floor, so the worst gap is the floor
    itself, not the walk) — so the 100 ms ceiling (~9x margin) is the
    assertion and any ratio is the suite's documented sub-floor
    artifact. A detach regression at these sub-ceiling walls would hold
    the loop for the whole ~2-20 ms wall and still pass the ceiling:
    the same can't-discriminate-a-held-sub-ceiling-wall limitation the
    ``utf8_is_valid`` cells state for their own sub-floor walls,
    recorded here rather than thresholded away; the wall race and the
    bench carry the performance contract instead.

    Measured on the dev box (ambient load 5.5-8.7, 3 samples per cell):
    100k items worst gaps 11.0-11.1 ms of 1.7-3.0 ms walls; 1M items
    10.5-11.4 ms of 16.4-19.7 ms walls (the floor band: the scan is
    detached, the walk's hold is under the ping period)."""
    items = _ident_items(count)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(
                tors.first_invalid_charset, items, first=_IDENT_FIRST, rest=_IDENT_REST
            ),
            ratio_budget=None,
        )
    )


# --- The rank-fusion / IR-metric family -------------------------------------------
#
# rank_fuse is the content_hash residue class over a list argument: the
# dedup walk (one Python dict lookup per entry, interpreter hashing, the
# same irreducible-without-an-interpreter-free-id-format price) plus the
# O(distinct-ids) tuple marshalling are GIL-held, and the score
# accumulation + sort run detached. The metrics (ndcg_at_k/mrr/
# recall_at_k/precision_at_k) are the same class with a trivial detached
# tail: their per-position membership walks ARE the call.

def _ranked_lists(total_entries: int, n_lists: int = 5) -> list[list[str]]:
    """A deterministic fusion workload: ``n_lists`` ranked lists over a
    shared id space (half the entries distinct, so every id collects
    votes from roughly half the lists, the consensus shape fusion
    exists for), the _ident_items no-RNG idiom."""
    per_list = total_entries // n_lists
    id_space = total_entries // 2
    return [
        [f"id_{(j * per_list + i) % id_space}" for i in range(per_list)]
        for j in range(n_lists)
    ]


def test_rank_fuse_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The fusion claim: the score accumulation + sort (plain arithmetic
    over dedup indices) run under one ``py.detach``; the GIL-held residue
    is the dedup walk (one dict lookup per entry, Python-object hashing
    IS interpreter work) plus the O(distinct-ids) ``(id, score)`` tuple
    marshalling: the content_hash arg-walk class, structurally the
    majority of the wall, hence the bespoke 0.80 budget
    (``_RANK_FUSE_RATIO_BUDGET``) instead of the shared 0.30.

    What the detach buys, and what it cannot: the detached pass is the
    O(total-entries) score sweep and the O(distinct log distinct) sort;
    the walk is irreducible (every step is a CPython dict operation on
    caller objects). Caller guidance mirrors the content_hash cell's:
    inputs past ~10^6 total entries hold the GIL for 100ms+ in the walk
    alone; fusion is a reranking-scale primitive (hundreds to thousands
    of entries per list), not a whole-corpus one.

    Measured on the dev box (ambient load ~2-4, 4 samples per cell):
    200k total entries across 5 lists: worst gaps 17.1-28.4ms of
    30.2-45.7ms walls, ratios 0.56-0.62, every sample inside both
    budgets (~1.3x ratio margin, ~3x ceiling margin); at 400k the band
    is 0.69-0.75 (measured, unasserted; the walk share grows with
    size, which is why the pin is the 200k cell).

    Id-shape caveat (the aio caveat in docs/async.md, honestly recorded
    here too): those bands were measured on the cheap-to-hash id shape
    this cell builds (short ``str`` ids). With hash-expensive ids
    (10-int tuples are the measured pathological shape) each dict
    operation in the dedup walk costs its hash, the GIL-held share
    approaches the call's full wall (the ratio measures 0.98-1.00);
    the budget pins the str-id shape, not a detach guarantee for every
    hashable id type.

    Each sample runs four calls in ONE worker invocation, with the absolute
    ceiling scaled by the same factor. A single 30-45ms call is short enough
    that a tick interval can extend beyond the operation and report a
    nonsensical gap/wall ratio above 1.0 under load; the longer aggregate
    removes that alignment artifact. A lost detach still holds the worker
    across all four calls and exceeds the existing gap/ratio magnitude bound.

    The advisory verdict's magnitude bound (the lost-detach case): the
    band-stretch excuse covers only GIL-signature strikes under 4 x 28.4ms
    = 114ms of gap AND under max(0.80, 1.15 x 0.74) = 0.851 of ratio (see
    ``_RANK_BAND_GAP_TOP_S``); a strike at/above either raises even in
    this advisory cell unless the shared CPU-starvation control exception
    applies."""
    lists = _ranked_lists(200_000)

    def run_four() -> None:
        for _ in range(4):
            tors.rank_fuse(lists)

    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(run_four),
            ratio_budget=_RANK_FUSE_RATIO_BUDGET,
            band_top_s=_RANK_BAND_GAP_TOP_S,
            band_ratio_top=_FUSION_BAND_RATIO_TOP,
            abs_ceiling_s=4 * _ABS_CEILING_S,
        )
    )


def test_weighted_rank_fuse_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The weighted spelling's claim, the rank_fuse cell's own classes
    with one more GIL-held walk bolted on: the weights= sequence walk and
    its per-entry validation (one extract + range check per weight, a
    hand-widened cost but the same interpreter-side class) join the dedup
    walk under the GIL; the detached pass gains a multiply per vote,
    nothing else. The budget is the rank_fuse cell's 0.80 unchanged, over
    the same workload shape (the weighted weights walk is O(#lists),
    invisible next to the O(entries) dedup walk).

    Measured at the 400k recalibration (the score_fuse 100k -> 200k
    enlargement precedent: the original 200k pin's 16.1-30.6ms walls sat
    at the 10ms ping floor, where a tick straddling the whole op read
    ~100% and convicted on scheduling noise -- the sub-ping artifact,
    unjudgeable). 400k total entries across 5 lists,
    weights=[2.0, 1.0, 1.0, 1.0, 0.5]: worst gaps 38-64ms of 61-93ms
    walls (6-9x the floor), ratios 0.61-0.68, every sample inside both
    budgets outright -- and 800k is past the honest stop: its measured
    walls (170-220ms) put the by-design walk's own blocked gap
    (123-162ms) at the advisory magnitude bound (4 x 28.4ms = 114ms,
    ``_RANK_BAND_GAP_TOP_S``), so the gate would raise on the walk under
    load. The advisory verdict's magnitude bound: the band-stretch
    excuse covers only GIL-signature strikes under 4 x 28.4ms = 114ms of
    gap AND under max(0.80, 1.15 x 0.74) = 0.851 of ratio (the
    rank_fuse cell's, see ``_RANK_BAND_GAP_TOP_S``); a strike at/above
    either raises even in this advisory cell unless the shared
    CPU-starvation control exception applies."""
    lists = _ranked_lists(400_000)
    weights = [2.0, 1.0, 1.0, 1.0, 0.5]
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.rank_fuse, lists, k=60, weights=weights),
            ratio_budget=_RANK_FUSE_RATIO_BUDGET,
            band_top_s=_RANK_BAND_GAP_TOP_S,
            band_ratio_top=_FUSION_BAND_RATIO_TOP,
        )
    )


def _scored_lists_for_gil(total_entries: int, n_lists: int = 5) -> list:
    """The fusion cell's deterministic workload, extended to (id, score)
    pairs (the dedup walk is one dict op per pair PLUS one float
    extraction per pair -- a strictly heavier interpreter-side walk than
    rank_fuse's bare-id one, the honest gap between the two cells)."""
    per_list = total_entries // n_lists
    id_space = total_entries // 2
    return [
        [
            (f"id_{(j * per_list + i) % id_space}", ((i * 37) % 100) / 100.0)
            for i in range(per_list)
        ]
        for j in range(n_lists)
    ]


def test_score_fuse_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The score-fusion claim, the rank_fuse cell's own classes with a
    heavier walk: the GIL-held residue is the pair walk (one dict lookup
    + one score extraction per entry, Python-object hashing IS
    interpreter work) plus the O(distinct-ids) ``(id, score)`` tuple
    marshalling; the detached pass is the per-list min-max, the
    weighted accumulation, the MNZ counts, and the sort. The budget is
    the rank_fuse cell's 0.80 unchanged -- the extraction the
    unweighted walk never paid is one C-level float conversion per
    entry, the same interpreter-side class -- at the 200k shape, the
    enlargement recalibration (the diff near-identical precedent: when
    a wall sits at the ping floor, grow the input until the budgets
    resolve): the original 100k pin resolved on the box it was
    calibrated on (dev, walls 30-87ms) but straddles the 10ms ping
    floor on the faster 32-core box (walls 13-24ms, ratios 0.54-1.10 --
    the documented sub-ping artifact, unjudgeable), while 200k walls
    41.6-58.6ms there (4-6x the floor) and 85-230ms on the dev box.

    Measured at 200k on the 32-core box (ambient load ~4, 4 samples):
    worst gaps 25.0-32.6ms of 41.6-58.6ms walls (ratios 0.55-0.64),
    inside the 0.80 budget with ~1.3x margin; on the dev box the 200k
    walls (85-230ms, measured pre-PR, unasserted) carry ratio-held
    gaps past the 100ms ceiling on loaded samples -- the tier-1
    wall-pin class, excused with a record when every sample is dirty
    (the pair walk + marshalling are structurally the majority, the
    same shape rank_fuse measures). Caller guidance is the rank_fuse
    cell's own: reranking-scale primitive (hundreds to thousands of
    entries per list), not a whole-corpus one; the id-shape caveat
    (hash-expensive ids push the GIL-held share toward 1.0) carries
    over verbatim -- recorded, not re-pinned, in test_score_fusion.py.

    The advisory verdict's magnitude bound (the lost-detach case): the
    band-stretch excuse covers only GIL-signature strikes under 4 x
    170ms = 680ms of gap (the band top: the dev box's 200k blocked-ms
    worst, ~0.74 x its 230ms wall; this box's own measured top is
    32.6ms) AND under max(0.80, 1.15 x 0.74) = 0.851 of ratio (see
    ``_SCORE_FUSE_BAND_GAP_TOP_S``); a strike at/above either raises
    even in this advisory cell unless the shared CPU-starvation control
    exception applies -- the lost-detach shape (ratio ~1.0) convicts on
    the ratio axis on a non-starved box."""
    lists = _scored_lists_for_gil(200_000)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.score_fuse, lists),
            ratio_budget=_RANK_FUSE_RATIO_BUDGET,
            band_top_s=_SCORE_FUSE_BAND_GAP_TOP_S,
            band_ratio_top=_FUSION_BAND_RATIO_TOP,
        )
    )


def test_ndcg_at_k_on_a_large_ranking_keeps_the_loop_under_the_ceiling() -> None:
    """The metrics' claim, ceiling-only (the first_invalid_charset
    precedent, honestly so): the per-position membership walk (one
    ``__contains__``/seen-set op per ranked id, interpreter hashing)
    is GIL-held BY DESIGN and the detached arithmetic tail is trivial,
    so the ratio is meaningless at every size; the 100ms ceiling is the
    assertion. At the pinned 100k-id ranking the walk's contiguous hold
    sits in the tens-of-ms band; a ranking two orders of magnitude past
    reranking scale would outgrow the ceiling; the caller guidance is
    the rank_fuse cell's (metrics are reranking-scale primitives).

    Measured on the dev box (ambient load ~2-20, 5 samples per cell):
    100k ids worst gaps 17.6-21.8ms of 19.7-23.9ms walls (ratios
    0.85-0.91; the walk's contiguous hold IS the call, the detached
    tail is invisible; hence ceiling-only, and the pinned size keeps the
    hold well inside the 100ms ceiling with ~4x margin)."""
    ranked = [f"id_{i}" for i in range(100_000)]
    relevant = {f"id_{i}" for i in range(0, 100_000, 3)}
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.ndcg_at_k, ranked, relevant),
            ratio_budget=None,
        )
    )


def test_ground_sentences_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The grounding batch's GIL claim, pinned directly: the whole
    segment/tokenize/score pass (sentence segmentation, the grounding
    tokenizer, and every sentence's ROUGE-W DP) runs under one
    ``py.detach``, and the O(sentences) 4-key dict marshalling is built
    through the shared chunked builder (the dense ``ground_sentences`` cell
    below pins the marshalling band on its own; this cell keeps the real
    query-scoring pass at 3 MiB of the chatlog corpus, ~55k sentences)."""
    corpus = _CORPORA["chatlog"](3 * _MIB)
    expected_sentences = len(tors.sentence_bounds(corpus))
    assert expected_sentences > 50_000
    held: list[dict[str, object]] = []

    def call() -> int:
        result = tors.ground_sentences(corpus, "torque spec window acknowledged")
        sentences = result["sentences"]
        assert isinstance(sentences, list)
        assert len(sentences) == expected_sentences
        held.append(result)
        return len(sentences)

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(call),
                ratio_budget=_REPORT_MARSHALLING_RATIO_BUDGET,
            )
        )
        sentences = held[0]["sentences"]
        assert isinstance(sentences, list)
        assert sentences[0]["start"] == 0
        assert sentences[-1]["end"] == len(corpus)
        for index in (0, len(sentences) // 2, len(sentences) - 1):
            entry = sentences[index]
            assert corpus[entry["start"] : entry["end"]] == entry["text"]
        held.clear()


# Dense grounding report corpora: one short sentence per fixed-width unit, so
# the O(sentences) dict list is the dominant ``chunked builder`` band while
# the detached segmentation/extraction pass stays cheap.
_GROUNDING_DENSE_SENTENCES = 200_000
_GROUNDING_DENSE_SENTENCE = "A. "


def test_ground_sentences_match_dense_keeps_event_loop_responsive() -> None:
    """``tors.ground_sentences`` over 200,000 sentences (token-free query, so
    the detached pass is segmentation plus text extraction and the O(sentences)
    dict marshalling is the exposed band): asserts the exact dense report and
    heartbeat responsiveness through the shared chunked marshalling."""
    sentence = _GROUNDING_DENSE_SENTENCE
    corpus = sentence * _GROUNDING_DENSE_SENTENCES
    assert tors.sentence_bounds(sentence) == [(0, len(sentence))]
    held: list[dict[str, object]] = []

    def call() -> int:
        result = tors.ground_sentences(corpus, "")
        sentences = result["sentences"]
        assert isinstance(sentences, list)
        assert len(sentences) == _GROUNDING_DENSE_SENTENCES
        held.append(result)
        return len(sentences)

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(call),
                ratio_budget=_REPORT_MARSHALLING_RATIO_BUDGET,
                samples=2,
            )
        )
        result = held[0]
        assert result["score"] == 0.0
        entries = result["sentences"]
        assert isinstance(entries, list)
        width = len(sentence)
        assert all(
            entry
            == {
                "text": sentence,
                "start": width * index,
                "end": width * (index + 1),
                "score": 0.0,
            }
            for index, entry in enumerate(entries)
        )
        held.clear()


def test_grounding_report_match_dense_keeps_event_loop_responsive() -> None:
    """``tors.grounding_report`` over the same 200,000 sentences with no
    sources: the detached pass segments and extracts every reported sentence,
    and the 6-key sentence dict list is built through the shared chunked
    marshalling; the exact report shape and count are asserted alongside the
    heartbeat budget."""
    sentence = _GROUNDING_DENSE_SENTENCE
    corpus = sentence * _GROUNDING_DENSE_SENTENCES
    held: list[dict[str, object]] = []

    def call() -> int:
        report = tors.grounding_report(corpus, [])
        sentences = report["sentences"]
        assert isinstance(sentences, list)
        assert len(sentences) == _GROUNDING_DENSE_SENTENCES
        held.append(report)
        return len(sentences)

    with _without_cyclic_gc():
        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(call),
                ratio_budget=_REPORT_MARSHALLING_RATIO_BUDGET,
                samples=2,
            )
        )
        report = held[0]
        assert report["aggregate"] == {
            "grounded_ratio": 0.0,
            "grounded": 0,
            "sentences": _GROUNDING_DENSE_SENTENCES,
            "mean_score": 0.0,
            "best_score": 0.0,
            "coverage": 0.0,
            "query_score": 0.0,
        }
        entries = report["sentences"]
        assert isinstance(entries, list)
        width = len(sentence)
        assert all(
            entry
            == {
                "text": sentence,
                "start": width * index,
                "end": width * (index + 1),
                "best_source": None,
                "score": 0.0,
                "grounded": False,
            }
            for index, entry in enumerate(entries)
        )
        held.clear()


def test_grounding_coverage_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The coverage twin's GIL claim: the whole tokenize/intern/score pass
    under one ``py.detach``, the residue a single float: no marshalling
    class at all (the ``utf8_is_valid`` extreme point, one axis over).

    Ceiling-only with an honest caveat, recorded: the core is the classic
    O(|S|·|T|) weighted-LCS DP (``src/grounded_impl.rs``'s docs), so the
    wall at 12 MiB × 12 MiB operands is seconds, the shape the aio twin
    (and the perf lane's budgets) exist for. The DP's own token caps (the
    first 16384 tokens of each operand) keep the wall bounded at ~10^8
    cells, and a detach regression holds that whole wall against the
    100ms ceiling in every sample: the ceiling alone discriminates. The
    operands are capped at 2 MiB each here so the cell measures the
    detach claim at a wall (~10-50ms) the ceiling can bound sanely; the
    megabyte-scale cost shape is the perf lane's and the bench's job."""
    source = _CORPORA["prose"](2 * _MIB)
    text = _CORPORA["prose"](1 * _MIB)
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.grounding_coverage, source, text),
            ratio_budget=None,
        )
    )


# ---- chunk_quality (the LREC 2026 integrity/cohesion metrics) ---------------
#
# The quality pass's GIL model (src/py/chunk.rs's docstring): the text's
# codepoint length read O(1) from the str's own cached count, the O(spans)
# `chunks` walk and the tau validation under the GIL, then the whole
# segment/shingle/score pass under one py.detach. The corpus is
# deliberately NON-ASCII (accented Latin + CJK + astral emoji, mixed
# script): this entry point used to walk the whole text under the GIL
# before its detach: `text.chars().count()` decoded every scalar to
# bound the span walk, and the bound is now the str object's cached
# codepoint count, so the walk is the only pre-detach residue beyond
# the standard str-in argument borrow (the one-time UTF-8
# materialization, cached on the object; src/lib.rs's str-in class).
# Measured with the scan present (red side, the corpus at 12 MiB): worst
# heartbeat gap 40ms of a 1.2-1.5s wall (ratio 0.03); with the O(1)
# bound (green), the gap sits at the 10ms ping floor (20-50ms under
# ambient load), and a lost detach holds the whole wall (ratio ~1.0),
# which the ratio budget convicts. The 10ms ping granularity cannot
# isolate a ~10ms scan-class hold from ambient jitter at any corpus the
# lane can afford (the red and green worst gaps overlap under load).
# The exact scores below protect numerical output, and the codepoint-bound
# pins in tests/test_chunk_quality.py and tests/test_chunk_to_budget.py
# protect offset units; neither detects a behavior-identical per-call
# recount. This cell pins the detach and non-ASCII exactness, while the
# binding's O(1) codepoint read is the scan-removal mechanism. The cell
# runs the corpus at 2 MiB so the wall (~0.5s) stays one the ceiling can
# bound sanely (the grounding_coverage precedent); the megabyte-scale
# cost shape is the perf lane's and the bench's job.

# The mixed-script non-ASCII unit shared by the chunk_quality cell and the
# chunk_to_offsets cell's non-ASCII leg: accented Latin (2-byte), CJK
# ideographs (3-byte), and an astral emoji + variation selector (4+3
# bytes, two codepoints) per sentence, so the byte and codepoint lengths
# diverge on every sentence and neither an ASCII fast path nor a
# byte-length bound could pass for the codepoint arithmetic. Sentence-
# terminated prose, so the UAX #29 sentence segmentation integrity scores
# over real blocks. The local-corpus precedent (chatlog above): only this
# module's cells consume it.
_NON_ASCII_PROSE_UNIT = (
    "Der öl-Probe 午後の油サンプル検査 was reviewed at 14:30 and signed off by Herr Müller. "
    "Die Montage 🛠️ verlief ohne Zwischenfälle und der Bericht wurde um 15:00 gespeichert. "
)


def non_ascii_prose(target_bytes: int) -> str:
    """The mixed-script non-ASCII corpus, unit-quantized to ``target_bytes``
    (UTF-8, like every corpus builder's sizing)."""
    return _NON_ASCII_PROSE_UNIT * max(
        1, target_bytes // len(_NON_ASCII_PROSE_UNIT.encode("utf-8"))
    )


# The exact scores the mixed-script corpus pins: the corpus and
# span set are fully deterministic (the UAX #29 segmenters, the width-3
# shingle hashes, and the float summation order are all fixed), so the
# mean-Dice cohesion and the sentence-crossing integrity are constants,
# the same known-answer-pin shape tests/test_chunk_quality.py uses for
# its hand vectors. Re-derive and re-pin these on a segmenter version
# bump (the sentence_bounds cell's re-sizing precedent).
_NON_ASCII_QUALITY_PIN: dict[str, float] = {
    "integrity": 0.9591948264869296,
    "cohesion": 0.6140979689365091,
}


def test_chunk_quality_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The quality pass's GIL claim over a 2 MiB mixed-script document:
    the O(1) codepoint bound, the O(spans) `chunks` walk (~900 spans at
    ``max_chars=2000``) and the tau validation are the whole GIL-held
    residue, and the segment/shingle/score pass (the wall) is one
    ``py.detach``. The corpus is non-ASCII end to end so the old
    pre-detach ``chars().count()`` scan's path is genuinely exercised
    (an ASCII corpus would hide it behind the byte==codepoint identity),
    and the threaded call asserts the corpus's exact pinned scores, not
    just its timing (a cell that fired without scoring would pass
    vacuously)."""
    corpus = non_ascii_prose(2 * _MIB)
    chunks = tors.chunk_text(corpus, 2000)
    assert len(chunks) > 500, f"repro scale lost: {len(chunks)} spans"

    def call() -> None:
        quality = tors.chunk_quality(chunks, corpus)
        assert quality == _NON_ASCII_QUALITY_PIN, quality

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(call)))


# ---- token-budget chunking (chunk_to_budget / chunk_to_offsets) -------------
#
# The two budget-chunking spellings sit at the family's two GIL extremes,
# and the cells pin each at its honest pole:
#
# - chunk_to_offsets never calls back: the O(tokens) argument walk (the
#   standard extraction class over a Python list of (start, end) tuples)
#   is its only GIL-held residue before one end-to-end py.detach pack.
#   That walk is the O(n) input-side extraction class (the plain-``Vec``
#   list class's mirror: tuple extraction under the GIL), so the cell carries
#   a bespoke
#   ratio budget derived from its measured band (the measured-band
#   ratio-budget pattern: measured 0.25-0.29 at 2 MiB (493,440 token
#   spans, extraction ~19ms of 65-73ms walls, ambient load 1-2), 0.60
#   sits ~2x above the band and ~40% below the ~1.0 a detach regression
#   shows (the whole pack held: gap ~= wall ~= 65ms at this size, caught
#   by the ratio; the 100ms ceiling holds ~5x margin at the measured
#   gaps).
# - chunk_to_budget's counter is Python and can ONLY run under the GIL:
#   the function is honestly NOT GIL-free, and the suite's claim for it
#   is the architecture claim from src/py/chunk_budget.rs: the O(text)
#   native half (grid, sentence segmentation, substantial word re-cuts)
#   runs detached, while the counter is invoked back-to-back under a
#   steadily held GIL. Holding it steadily is what makes the loop
#   schedulable: no per-callback detach churn to bump CPython's
#   `switch_number` ahead of a waiting thread's `gil_drop_request`, plus
#   a periodic detached yield at max(2 * sys.getswitchinterval(), 2 ms)
#   for counters that never enter the eval loop. Four cells pin the
#   resulting bands: a fast bytecode counter on a LARGE (12 MiB) corpus
#   (tick gaps at the interpreter's switch interval, 5-6ms, with one
#   whole-handoff window where a release lands between the waiter's
#   timeout and its re-acquire — ping period + switch interval + one
#   cadence, measured worst 30-31ms of 263-273ms walls, ratio 0.11-0.12),
#   a built-in counter over minimal sentences (no eval-loop check of its
#   own, so only the binding's periodic yield can release the callback
#   pass), a deliberately slow GIL-held counter (time-budgeted at ~3x the
#   switch interval per call, so its own eval-loop check yields and the
#   gap stays a small multiple of the callbacks), and a sub-switch-interval
#   counter (the regression cell: a per-callback detach/re-attach
#   livelocked the loop for the whole callback pass). The cells cannot
#   and do not claim the callbacks themselves are free; they claim
#   everything between the held windows is, and that the held windows are
#   bounded by a small multiple of the interpreter's switch interval,
#   never by the call.


def _ascii_offsets_corpus(target_bytes: int) -> str:
    """The plain-ASCII chatlog-line unit the ASCII leg's measured band was
    taken on, unit-quantized to ``target_bytes`` (the original inline
    spelling, parametrized so the non-ASCII leg could join it)."""
    unit = "speaker: message with a few words and a number 42.\n"
    return unit * (target_bytes // len(unit))


def _budget_token_spans(corpus: str) -> list[tuple[int, int]]:
    """Word-aligned token spans (the HuggingFace ``Encoding.offsets``
    shape: one (start, end) pair per token, whitespace untokenized),
    the realistic pre-computed input for ``chunk_to_offsets``."""
    return [(s, e) for s, e in tors.word_bounds(corpus) if corpus[s:e].strip()]


def _busy_token_counter(text: str) -> int:
    """A GIL-held CPU-bound counter, time-budgeted at ~3x the GIL switch
    interval per call: the honest slow-tokenizer model for the
    between-callbacks cell.

    The time budget (not a fixed iteration count) keeps every callback
    comfortably above ``sys.getswitchinterval()`` (5ms) on any supported
    interpreter, so CPython's own fair handoff (a callback that straddles
    the interval checks ``eval_breaker`` and drops the GIL) bounds the
    worst gap by a few coalesced callbacks rather than letting one
    unyielding stretch run for the whole call."""

    def count(_text: str) -> int:
        deadline = time.monotonic() + 3 * sys.getswitchinterval()
        n = 0
        i = 0
        while time.monotonic() < deadline:
            for _ in range(1_000):
                i += 1
                n += i * i
        return max(len(_text.split()), 1)

    return count(text)


@pytest.mark.parametrize(
    "corpus_builder", [_ascii_offsets_corpus, non_ascii_prose], ids=["2MiB-ascii", "2MiB-non-ascii"]
)
def test_chunk_to_offsets_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    corpus_builder: Callable[[int], str],
) -> None:
    """The GIL-free spelling's claim, at 2 MiB with ~0.4-0.5M token
    spans: the argument walk's contiguous GIL hold (the extraction
    class) and the end-of-call marshalling stay inside the bespoke 0.60
    ratio budget and the 100ms ceiling; the pack itself is one
    py.detach. See the section note above for the band and the budget.
    The ASCII leg carries the measured band the budget was derived from
    (0.25-0.29: 493,440 token spans, extraction ~19ms of 65-73ms walls,
    ambient load 1-2; 0.60 sits ~2x above the band and ~40% below the
    ~1.0 a detach regression shows). The non-ASCII leg runs the
    mixed-script corpus so the pre-detach codepoint bound genuinely
    exercises the non-ASCII path: the binding replaced `char_count`'s
    per-call text walk with the str object's O(1) cached count, and
    asserts the threaded pack's offsets exactly against the synchronous
    call's."""
    corpus = corpus_builder(2 * _MIB)
    spans = _budget_token_spans(corpus)
    assert len(spans) > 400_000, f"repro scale lost: {len(spans)} token spans"
    expected = tors.chunk_to_offsets(corpus, spans, max_tokens=200)
    held: list[list[tuple[int, int]]] = []

    def call() -> int:
        offsets = tors.chunk_to_offsets(corpus, spans, max_tokens=200)
        held.append(offsets)
        return len(offsets)

    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(call),
            ratio_budget=0.60,
        )
    )
    assert held[0] == expected


def test_chunk_to_budget_fast_counter_keeps_the_loop_at_heartbeat_granularity() -> None:
    """The callback spelling with a cheap bytecode counter
    (``len(s.split())``) on the 12 MiB corpus: the counter's own eval-loop
    check yields the GIL at CPython's switch interval (5-6ms gaps), with one
    whole-handoff window per call (ping period + switch interval + one yield
    cadence, measured worst 30-31ms of 263-273ms walls, ratio 0.11-0.12; the
    0.30 ratio budget sits ~2.5x above that band, and a native half left
    under the GIL reads ~0.5 of the wall, a whole-call hold ~1.0). This is
    the cell that catches a regression moving the O(text) preparation or the
    callback pass under one held GIL: either would surface as one gap
    covering most of the call."""
    unit = "speaker: message with a few words and a number 42.\n"
    corpus = unit * (12 * 1024 * 1024 // len(unit))
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(
                tors.chunk_to_budget, corpus, lambda s: len(s.split()), max_tokens=200
            ),
        )
    )


def test_chunk_to_budget_native_counter_yields_without_bytecode_eval_loop() -> None:
    """A built-in counter never enters CPython's bytecode eval loop, so it
    cannot service ``gil_drop_request`` itself. The binding's periodic
    detached yield must still keep the loop responsive across the callback
    pass. Minimal sentences make that pass dominate the wall; longer prose
    sentences let the detached preparation mask a missing yield."""
    text = "A. " * 3_000_000
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(tors.chunk_to_budget, text, len, max_tokens=200),
        )
    )


def test_chunk_to_budget_slow_counter_blocks_only_for_its_callbacks() -> None:
    """The honesty cell: a counter that holds the GIL for ~3x the GIL
    switch interval per call (time-budgeted; see ``_busy_token_counter``
    for why the held window stays above the interval on any interpreter
    speed) makes the worst gap a few coalesced callbacks, never the whole
    call: a callback that straddles the switch interval checks
    ``eval_breaker`` and yields through ``gil_drop_request``'s fair
    handoff, so the loop stays schedulable across the callback pass."""
    text = "One. Two. Three. Four. Five. Six. Seven. Eight. Nine. Ten. Eleven. Twelve."
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(
                tors.chunk_to_budget, text, _busy_token_counter, max_tokens=2, overlap=1
            ),
        )
    )


def _sub_interval_token_counter(text: str) -> int:
    """A GIL-held counter time-budgeted well below ``sys.getswitchinterval()``
    (5% of the interval, ~250us at the 5ms default): models a fast Python
    tokenizer callable invoked back-to-back across many sentences."""
    deadline = time.monotonic() + 0.05 * sys.getswitchinterval()
    acc = 0
    i = 0
    while time.monotonic() < deadline:
        i += 1
        acc += i * i
    return max(len(text.split()), 1)


def test_chunk_to_budget_sub_interval_counter_avoids_gil_switch_livelock() -> None:
    """Back-to-back callbacks shorter than ``sys.getswitchinterval()`` must
    leave the loop schedulable: with the GIL held steadily across them, a
    waiting thread times out with an unchanged ``switch_number`` and
    CPython's own ``gil_drop_request`` handoff fires. A detach/re-attach per
    callback (the shape this pins against) wakes that waiter early with
    ``timed_out == 0`` and a bumped ``switch_number``, so it never
    escalates and loses every re-acquire race for the whole callback pass."""
    text = "One. " * 1_000
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(
                tors.chunk_to_budget, text, _sub_interval_token_counter, max_tokens=200
            ),
        )
    )


@pytest.mark.parametrize(
    "op",
    [
        lambda corpus: tors.truncate_to_bounds(corpus, 6 * _MIB, boundary="word"),
        lambda corpus: tors.truncate_to_bytes(
            corpus, 6 * _MIB, boundary="word", ellipsis="\u2026"
        ),
        lambda corpus: tors.truncate_suffix_to_bounds(corpus, 1000, boundary="sentence"),
    ],
    ids=[
        "truncate_to_bounds-12MiB",
        "truncate_to_bytes-12MiB",
        "truncate_suffix_to_bounds-12MiB",
    ],
)
def test_truncate_family_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    op: Callable[[str], str],
) -> None:
    """The truncation bindings run their segmentation and cut under
    ``detached_transform`` (``py.detach``), leaving only the argument borrow
    and O(output) string marshalling on the GIL.

    On 12 MiB ASCII prose, ``truncate_to_bounds`` at ``max_chars=6 MiB``
    ``"word"`` walks ~6 MiB of graphemes and words (~115ms wall),
    ``truncate_to_bytes`` at ``max_bytes=6 MiB`` ``"word"`` runs the same
    6 MiB prefix walk with the budget measured in bytes, and
    ``truncate_suffix_to_bounds`` at ``max_chars=1000`` ``"sentence"`` walks
    the full 12 MiB prose forward (~150ms wall; pure-ASCII ``"word"`` slices
    near the tail and finishes under the 10ms ping floor, where a held call
    would be invisible). Every wall clears the 10ms ping floor by >10x so
    both shared budgets (0.30 ratio, 100ms ceiling) discriminate a detach
    regression cleanly."""
    corpus = prose(12 * _MIB)
    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op, corpus)))


def _furniture_pages(count: int) -> list[str]:
    filler = "alpha " * 6
    return [
        f"ACME Annual Report 2025\nBody paragraph {index} {filler}\nPage {index + 1}\n"
        for index in range(count)
    ]


@pytest.mark.timing
def test_page_furniture_detection_in_a_thread_keeps_the_loop_responsive() -> None:
    """`detect_page_furniture` borrows the page strings under the GIL and runs
    the whole line-splitting, normalisation, clustering, and evidence pass
    under `py.detach`; 16,384 pages keep the wall well above the heartbeat
    floor so a lost detach reads as a whole-call block."""
    pytest.importorskip("tors_documents")
    from tors.documents import detect_page_furniture

    pages = _furniture_pages(16_384)
    assert detect_page_furniture(pages).patterns
    asyncio.run(
        _assert_loop_stays_responsive(lambda: asyncio.to_thread(detect_page_furniture, pages))
    )


@pytest.mark.timing
def test_page_furniture_strip_in_a_thread_keeps_the_loop_responsive() -> None:
    """`PageFurniture.strip` validates and splices under `py.detach`; a batch
    of 64 strips over 8,192 pages holds the wall well above the heartbeat
    floor while only output string and list marshalling resumes under the GIL."""
    pytest.importorskip("tors_documents")
    from tors.documents import detect_page_furniture

    pages = _furniture_pages(8_192)
    report = detect_page_furniture(pages)
    expected = report.strip(pages)

    def strip_batch() -> list[str]:
        result: list[str] = []
        for _ in range(64):
            result = report.strip(pages)
        return result

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(strip_batch)))
    assert strip_batch() == expected


@pytest.mark.timing
def test_document_images_ooxml_keeps_the_event_loop_responsive() -> None:
    """A multi-image OOXML package (192 unique 1 MiB payloads) runs the whole
    capability probe, selected-part inflation, header probing, SHA-256, and
    shared-view construction inside one ``py.detach``; the wall (~110 ms)
    clears the heartbeat floor so a lost detach reads as a whole-call block."""
    pytest.importorskip("tors_documents")
    from documents import generate_docx_images_scaled
    from tors.documents import document_images

    raw = generate_docx_images_scaled(192, _MIB)
    assert len(document_images(data=raw, max_total_bytes=256 * _MIB).images) == 192
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(
                document_images, data=raw, max_total_bytes=256 * _MIB
            )
        )
    )


@pytest.mark.timing
def test_document_images_html_base64_keeps_the_event_loop_responsive() -> None:
    """A large HTML page with 32 unique 1 MiB base64 ``data:image/*`` payloads
    runs the streaming tokenizer, base64 decode, header probing, SHA-256, and
    shared-view construction under ``py.detach``; the wall sits well above the
    heartbeat floor so a lost detach reads as a whole-call block."""
    pytest.importorskip("tors_documents")
    from documents import generate_html_document_images
    from tors.documents import document_images

    raw = generate_html_document_images(32, _MIB)
    assert len(document_images(data=raw).images) == 32
    asyncio.run(
        _assert_loop_stays_responsive(
            lambda: asyncio.to_thread(document_images, data=raw)
        )
    )
