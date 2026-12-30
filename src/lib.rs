//! Fast, GIL-free text normalization for Python, backed by Rust.
//!
//! The pure-Rust paths live in `normalize_impl` (the v0.1 transform),
//! `finalize_impl` (the transform plus its SHA-256 tail, and its bytes-in
//! flavors), `decode_impl` (CPython-parity UTF-8 decoding of raw bytes),
//! `b64_impl` (RFC 4648 standard and URL-safe base64, both directions), `forms_impl`
//! (the v0.3 standalone normalization forms), `html_impl` + `html_table`
//! (CPython-parity HTML entity unescaping over generated tables),
//! `segmentation_impl` (UAX #29 grapheme/word segmentation),
//! `utf8_impl` (SIMD UTF-8 validity), `diff_impl` (character-level
//! opcode diffs in difflib's shape), `search_impl` (leftmost-longest
//! multi-pattern search), `regex_impl` (one caller-supplied pattern compiled
//! through the `regex` crate: linear-time, ReDoS-proof matching and literal
//! replacement), `scan_impl` (escape-parity byte scan),
//! `truncate_impl` (boundary-safe and
//! ellipsis-marked truncation), `controls_impl` (control-run scrub in
//! two modes: the adopted C0/DEL contract and the maximal non-printable
//! collapse), `charset_impl` (batch codepoint-set validation for
//! identifier-style rules), `scrub_impl` (named-rule log scrubbing),
//! `fold_impl` (evasion-resistant character folding with an offset map
//! back to the source text),
//! `hash_impl` (the one-shot
//! md5/sha1/sha256/sha512/hmac hashing surface), `random_impl`
//! (the random-generation family: random
//! strings over any alphabet, hex/b62/b64url tokens and keys, UUIDv4/v7),
//! `pii_impl` (contact-material scrub, the
//! telemetry-safety port), `fuzzy_impl` (character-level fuzzy metrics and the
//! prepared distance helper), `fuzzy_align_impl` (semi-global fuzzy token
//! alignment), `grounding_impl` (snippet-provenance
//! grounding: ROUGE-L span alignment for search-result highlighting, the
//! `ground_sentences` per-sentence batch, and the `grounding_coverage`
//! utilization twin living beside the `grounded_impl` verdict it twins),
//! `rank_fusion_impl` (reciprocal rank fusion and the IR ranking
//! metrics over id space), `score_fusion_impl` (score-based fusion
//! over (id, score) pairs: CombMNZ, Borda, and the linear-retriever
//! sum, the score-space sibling of `rank_fuse`), and
//! `json_valid_impl` (the RFC 8259 validity gate: orjson's acceptance
//! set, no object tree); they are public so the criterion benches (benches/normalize.rs, benches/bytes.rs,
//! benches/text.rs, benches/utf8.rs, benches/diff.rs, benches/search.rs,
//! benches/rank_fusion.rs)
//! drive them directly:
//! the pyo3 wrappers in this file only add the argument borrow and return
//! marshalling, which the Python-side tests measure separately.
//!
//! # GIL model
//!
//! The wrappers release the GIL for the whole native pass via `py.detach` (pyo3 0.26's
//! rename of `allow_threads`), the point of `tors`: Python's `re`/`str` methods never
//! release the GIL regardless of input size, so this is one native pass instead of a
//! GIL-hold-bounding chunked walk. The GIL-held residue of a call is only the argument
//! extraction plus the return marshalling of the output `String`s (O(output)), and the
//! argument borrow itself is a zero-copy alias for ASCII or already-cached inputs; on
//! the first non-ASCII call it is instead a one-time O(input) UTF-8 materialization
//! under the GIL (`&str` extraction builds and caches the UTF-8 copy of the input);
//! measured ~5-8ms at 12 MiB and ~16-24ms at 32 MiB (decomposed corpus; a
//! fresh-object `str.encode("utf-8")` of the same corpus, the same conversion, costs
//! 7.7-8.6 / 21.4-23.5ms). Callers that care keep a `to_thread` wrap.
//! `tests/test_gil_release.py` pins both bands, the marshalling band on ASCII
//! corpora and the first-call materialization on decomposed ones; and
//! docs/performance.md records their measured sizes.
//!
//! The v0.2 bytes-in functions (`decode_utf8`, `finalize_utf8`, `b64_encode_bytes`)
//! have no argument-materialization class at all: pyo3's `&[u8]` extraction is
//! `cast::<PyBytes>()?.as_bytes()`, a zero-copy borrow of the immutable bytes
//! buffer, for every input, ASCII or not. The only GIL-held residue of a
//! bytes-in call is the return marshalling (O(output)); the one exception is
//! the strict-decode error path, which additionally constructs the
//! `UnicodeDecodeError` (its `.object` is a copy of the input, the same value
//! CPython's own decoder sets there). The bytes-in cells of
//! `tests/test_gil_release.py` pin this band, including the decomposed corpus
//! whose str-in twin pays the first-call materialization.
//!
//! `decode_auto` is in the same bytes-in class: the whole tier ladder (BOM
//! sniff, SIMD UTF-8 scan, bounded heuristic guess plus its decode) runs under
//! one `py.detach`, and the call's GIL-held residue is the return marshalling
//! (one `PyString`, or a 2-tuple when `return_encoding=True`) plus the
//! `UnicodeDecodeError` construction on the strict error path, after the
//! detached pass has already failed. A strict failure is the only path that
//! copies the input into the exception's `.object`.
//!
//! `utf8_is_valid` (the v0.5 bytes-in addition) is that family's extreme
//! point: the return is a single `bool`, so there is no marshalling class at
//! all, and no exception path either (the boolean is the answer; nothing
//! raises, valid input and invalid input alike), which makes the argument
//! borrow alone the call's entire GIL-held residue, on both paths.
//!
//! The v0.3 surface adds residue classes of its own, all measured and pinned
//! by the same suite. The complete inventory of O(input) GIL-held scans
//! outside `py.detach` on the success path, reconciled to the v0.4 tree (the
//! v0.2/v0.3 list's M6; v0.4 moved or converted some): (1) the argument
//! borrow above, paid by every str-in function, and (2) `b64_decode`'s
//! `s.is_ascii()`, a whole-string byte scan before the detach, measured
//! 1.3µs at 16 MiB and 6.2µs at 43 MiB of b64 text (the 32 MiB-decoded
//! cell's input), three orders of magnitude under the 10ms ping floor;
//! negligible, but named here because it is the only such scan besides the
//! borrow. (The html `&` sentinel scan does not belong on this list: the
//! `detached_transform` restructure moved the memchr bail inside the
//! detach.) The str-in functions (`nfc`/`nfd`/`nfkc`/`nfkd`,
//! `strip_accents`, `html_unescape`) pay the v0.1 classes (zero-copy ASCII
//! borrow or the one-time O(input) UTF-8 materialization; O(output) return
//! marshalling);
//! `html_unescape`'s zero-`&` fast path returns the input `PyString` itself
//! (CPython's own `return s`), not a marshalled copy. `strip_html_tags` is the
//! same str-in class: the tag/comment/subtree scan, the entity pass, and the
//! optional whitespace collapse run in one detached pass, and the input object
//! comes back whenever the three stages leave it byte-identical (plain prose,
//! literal-`<` prose, an unmatched `<tag` tail, non-decoding `&`). `b64_decode` is str-in
//! (ASCII-only, so the borrow of accepted input is always zero-copy; a
//! non-ASCII input pays the extraction's one-time materialization before
//! `is_ascii` rejects it, an error-path cost, paid once per object) with an
//! O(decoded-bytes) bytes return, plus an error path that imports `binascii`
//! and constructs the real `binascii.Error` under the GIL: raise-time only.
//! `grapheme_count` returns a single int (no marshalling class at all), but
//! `word_bounds` returns the full bounds list: its GIL-held residue is
//! O(number-of-segments) tuple construction (3.67M segments at 12 MiB
//! prose), marshalled through the shared GIL-yielding `slice_to_list`
//! helper, which releases the GIL roughly every 7 ms on large lists (the
//! `grapheme_bounds` precedent, pinned by `tests/test_gil_release.py`). The
//! one cost no chunking can spread is CPython's caller-side teardown of a
//! dropped multi-million-span list, which is what `word_bounds_iter`
//! avoids.
//!
//! The v0.4 surface adds the zero-cost identity path and the streaming twin
//! of `word_bounds`, both measured and pinned. Every
//! normalization entry (`normalize`, `finalize`, `finalize_utf8`, the four
//! forms, `html_unescape`) consults the quick-check property data (the same
//! data CPython's `unicodedata.normalize` fast path uses) plus, for the
//! pipeline, SIMD sentinel scans of each scan stage's fingerprint; when the
//! whole transform is provably a no-op the original input object is returned:
//! zero allocation, zero copy, zero marshalling (CPython's
//! `unicode_result_unchanged` idiom), and `finalize` computes its digest
//! straight from the borrowed input buffer. A post-pass output==input
//! comparison completes the contract (`f(s) is s` exactly when `f(s) == s`).
//! On such inputs the GIL-held residue reduces to the argument borrow alone:
//! measured 2.89ms walls for `normalize` at 12 MiB of already-normalized
//! prose (123.0ms on the v0.3 build), 7.72ms for `finalize` (126.3ms), the
//! whole call cheaper than one 10ms heartbeat. `word_bounds_iter` fills its
//! bounds buffer under one detach at construction (the same detached core
//! pass as the list API) and each `__next__` holds the GIL for a single
//! 2-tuple: worst gap 15.4ms over a 327-358ms full drain at 12 MiB (0.04-0.05),
//! inside the suite's shared budgets, while retaining only the tuple being
//! yielded instead of the list shape's 3.67M tuples at the same corpus size.
//! The QC-Yes-but-scan-dirty corpora keep their marshalling band
//! but lose the NFC pass from the wall (prose `finalize` 12 MiB:
//! ~110-147ms -> 42-46ms), which is why the 12 MiB prose GIL cells carry a
//! recalibrated 0.60 ratio budget derived from the new band (the residue did
//! not grow; the denominator shrank).
//!
//! The v0.6 surface (`diff_opcodes`) adds its own marshalling class, the
//! plain-`Vec` list-return family applied to a function whose output is a
//! list by necessity: the return is one 5-tuple per opcode, constructed under
//! the GIL, O(ops), with up to four fresh `PyLong`s each and the four tag
//! strings (`"equal"`/`"replace"`/`"delete"`/`"insert"`) built once per call
//! and shared by reference into every tuple (difflib's own interned-tag
//! shape; constructing a `PyString` per op would multiply the band
//! several-fold). Measured at 12 MiB (ambient load 5.3-6.6, pinned by
//! `tests/test_gil_release.py`): the near-identical pair (235 opcodes) sits
//! at the ping floor, worst gaps 10.5-11.2ms of 76-88ms walls, while the
//! shuffled pair (103,421 opcodes) shows the band itself: worst gaps
//! 20.4-26.3ms of 1554-1626ms walls, the ~10-15ms delta over the floor being
//! the tuple construction, ~0.1-0.15µs per opcode. The argument side pays the
//! standard str-in classes twice (one borrow per operand: zero-copy for
//! ASCII/cached inputs, the one-time O(input) UTF-8 materialization on the
//! first non-ASCII call), and the whole diff (both operands' `Vec<char>`
//! materialization and the Myers search) runs under `py.detach`. The
//! `deadline_ms` parameter (v0.6.1) changes none of that: the budget is
//! checked in plain Rust inside the detached pass, and the `TimeoutError`
//! on expiry is constructed after the GIL is reacquired; nothing raises
//! from inside the detached region.
//!
//! The v0.7 surface (`find_patterns`) adds the same list-shape marshalling
//! class with a GIL-held argument walk of its own: the pattern list is
//! walked once under the GIL, borrowing each entry's UTF-8 zero-copy (the
//! standard str-in borrow class, O(patterns) handles; the one-time O(input)
//! materialization applies per non-ASCII pattern object on first call), then
//! the whole search (automaton build, scan, and the byte→char offset
//! conversion; an `is_ascii` fast path skips the conversion for ASCII text)
//! runs under one `py.detach`, and the return marshalling constructs one
//! 3-tuple of ints per match, O(matches), measured ~0.13µs per match. The
//! sparse 12 MiB cell (a terminology scan with one occurrence) sits at the
//! ping floor over a ~6ms scan, walls under the 10ms ping floor, so that
//! cell is ceiling-only (the b64/utf8_is_valid precedent); while the dense
//! 17-word cell (1,284,724 matches over 12 MiB prose) shows the band itself:
//! worst gaps 171.0-174.7ms of 214-224ms walls (ratio 0.76-0.80: the
//! marshalling is structurally the dominant share of a search call at
//! whole-corpus match counts, because the search core is ~3.5x faster than
//! segmentation), pinned by a bespoke 400ms ceiling and a 0.90 ratio budget
//! in `tests/test_gil_release.py`; docs/performance.md records
//! the caller guidance (~13ms held at 100k matches, ~170ms at 1.28M).
//!
//! The v0.8 surface (`replace_many`, `sentence_bounds`/`sentence_bounds_iter`,
//! `diff_opcodes_lines`) adds no new residue class. `replace_many` is the
//! `find_patterns` argument shape over a dict: one GIL-held walk borrowing
//! each key and value (the standard str-in borrow class, O(entries) handles),
//! then automaton build (for multi-key maps; single-distinct-key maps skip
//! the automaton) + scan + splice under one `py.detach`, then either
//! the identity return (no key matched, or the net effect is the identity:
//! the original object, zero marshalling) or the O(output) string
//! marshalling. `sentence_bounds` shares the `word_bounds` pair's detached
//! core and list/iterator shape: either the list API's O(sentences) tuple
//! marshalling
//! (sentences are far sparser than words: measured 170,037 sentences
//! against 3.67M word segments over the same 12 MiB prose, ~1/22nd the
//! tuple count, so the plain `Vec` construction stays inside the shared
//! GIL budgets without `slice_to_list`'s chunked yielding, the shape
//! `word_bounds` itself now marshals through) or the streaming iterator's
//! one-detach buffer with a single 2-tuple per `__next__`. `diff_opcodes_lines` is the
//! `diff_opcodes` marshalling applied to line indices, O(line-opcodes),
//! a count far below its char-level twin's on the same corpus, with the
//! same `deadline_ms` machinery (the budget check in plain Rust inside the
//! detached pass; the `TimeoutError` constructed after the GIL is
//! reacquired; an enormous-but-finite budget saturates to unbounded instead
//! of panicking, per `deadline_impl::budget_from_ms`).
//!
//! The v0.9 surface (`word_count`, `sentence_count`, `count_matches`,
//! `find_patterns_iter`) adds no residue class at all: the three counts are
//! `grapheme_count`'s extreme point (a single int return, no marshalling
//! class, and the cores allocate nothing where the list APIs materialize
//! the full vector; counting is the common question, and O(1) memory is the
//! answer), and `find_patterns_iter` is the `word_bounds_iter` design over
//! matches: the whole search (walk of the pattern list, automaton build,
//! scan) under one `py.detach` at construction filling an internal buffer,
//! then one 3-tuple of ints per `__next__` (µs-scale), the streaming answer
//! to the O(matches) list-marshalling caveat the v0.7 section records.
//!
//! The percent-encoding, similarity, fuzzy-metric, and masked-replace
//! surfaces (`quote`/`quote_plus`/`unquote`/
//! `unquote_plus`, `similarity_ratio`/`get_close_matches`,
//! `levenshtein`/`jaro`/`jaro_winkler`, `replace_many_masked`) adds two
//! residue shapes, both reusing shapes established earlier in this file.
//! The percent-encoding quartet is
//! the `detached_transform` classes over `url_impl`'s `Cow` cores (whole
//! scan under `py.detach`; the identity lane returns the original object
//! when nothing encodes/decodes; O(output) marshalling otherwise); the
//! stdlib's own spellings are pure Python and GIL-held whole-text.
//! `similarity_ratio` is the diff classes (two str-in borrows, the Myers
//! search under `py.detach`, a single float out); `get_close_matches`
//! walks any candidate `Iterable[str]` under the GIL (direct-slot walk
//! for exact `list`/`tuple`, bounded iterator pull for other iterables,
//! validating UTF-8 per element and pinning strong `PyString` handles
//! across `py.detach` — the standard borrow class) and returns references
//! to the original candidate str objects: zero marshalling, difflib's own
//! shape. The three fuzzy metrics are O(n·m)
//! DP/Jaro passes under `py.detach` with a per-row/phase deadline check
//! (the `deadline_ms` DoS discipline: the uninterruptible-`strsim` route
//! could not meet it, which is why the formulas live in this crate with
//! `strsim` as the dev-side differential oracle) and single int/float
//! returns. `replace_many_masked` is `replace_many`'s classes exactly (one
//! GIL-held dict walk, the scan+splice under one detach, one string out).
//!
//! The fuzzy token-alignment core (`fuzzy_align_impl`, exposed as
//! `tors.fuzzy_align_tokens` and `tors.aio.fuzzy_align_tokens`) is a sibling
//! of those three metrics: it locates the haystack token span that best
//! matches a query token sequence through a semi-global Sellers DP with an
//! O(m) rolling column pair, an O(n + m) leftmost exact-match fast path, and an
//! opt-in bounded global traceback for the operation list. It runs entirely in
//! plain Rust over borrowed token slices with the same cooperative
//! `deadline_ms` discipline, and its thresholded character distance reuses the
//! prepared Myers helper factored out of `fuzzy_impl`. The Python binding
//! borrows both token sequences under the GIL, runs the whole alignment
//! (including the optional traceback) under one `py.detach`, and marshals the
//! returned span dict plus the O(operations) `TokenAlignmentOp` dicts through
//! the shared chunked `slice_to_list` helper; a traceback request past the
//! cell cap fails closed with a `ValueError` carrying
//! `.kind == "traceback_limit_exceeded"`.
//!
//! The JSON repair surface (`repair_json`/`repair_json_loads`/
//! `repair_json_diagnostics`) runs the whole repair detached: the strict
//! fast path, the repair parser, the schema alignment, and the validator
//! compile+check, so a malformed multi-megabyte model dump never holds the
//! GIL. The GIL-held residue is the `schema=` argument walk (O(schema)
//! handles; each dict/list entry pays the standard str-in borrow class)
//! and the return marshalling: the O(output) string for `repair_json`, the
//! O(result) object-tree construction for the loads/diagnostics spellings
//! (the O(items)-construction class, uninterrupted: this tree is built
//! directly, not through the chunked `slice_to_list` helper), plus
//! O(diagnostics) small dicts for the diagnostics flavor.
//!
//! The contact-scrub surface (`scrub_pii`, the telemetry-safety port)
//! adds no residue class: `detached_transform`'s shape over a three-rule
//! pass — the text borrow plus the `rules=`/`salt=` validation under the
//! GIL, then the whole scan (the keys, email, and phone matchers, every
//! splice, every token digest — the keys pass rides the same single
//! detach) under one `py.detach`, then either the
//! identity return (no active rule matched) or the O(output) string
//! marshalling, pinned by `tests/test_gil_release.py` (worst gaps
//! ~12ms of 36-40ms walls at 12 MiB of contact-dense text: the
//! marshalling of a fast wall, the b64/QC-Yes budget shape).
//!
//! The report surfaces (`scrub_pii_report`, `scrub_secrets_report`,
//! `CompiledRedactor.find_spans` / `find_spans_folded` / `scrub_report`,
//! `highlight`, `ground_sentences`, `grounding_report`) add no new residue
//! class: after each detached scan/score pass, their O(spans) / O(sentences)
//! dict lists are marshalled through the shared GIL-yielding
//! `build_list_chunked` helper (the same ~7ms / 4,096-item cadence as
//! `slice_to_list`), so a match-dense report leaves a co-resident event loop
//! schedulable instead of holding the GIL for the whole list build. PII and
//! secret span names travel end to end as static `&'static str` values (no
//! owned `String` allocation per span). `tests/test_gil_release.py` pins the
//! match-dense report cells.
//!
//! The random-generation surface (`random_string`/`random_hex`/
//! `random_b62`/`random_b64url`/`uuid4`/`uuid7` and the uuids' bytes
//! spellings `uuid4_bytes`/`uuid7_bytes`, `random_impl`) adds a new
//! axis rather than a new residue class: entropy. The default spelling has
//! no input to borrow at all — the argument validation is the whole
//! GIL-held prelude, and the entire draw (a fresh per-call OS fill via
//! `rand`'s `SysRng`, no process or thread RNG state, hence fork-safe,
//! `secrets`' own per-call semantics) plus the formatting run under one
//! `py.detach`, with the O(output) string marshalling as the only other
//! residue. The unseeded calls are the crate's fastest native passes
//! (syscall + sampling or SIMD formatting, microseconds at real token/key
//! sizes), so the GIL residue is a larger fraction of a smaller wall — the
//! generation cell in `tests/test_gil_release.py` is therefore ceiling-only
//! (the b64 12 MiB precedent: a sub-ping-floor wall makes the ratio an
//! artifact). The seeded spelling is the deterministic twin (ChaCha20 via
//! `seed_from_u64`): a pure function of (seed, arguments), fully
//! predictable from the seed, never safe for secrets — the contract every
//! surface of the family carries, pinned by `tests/test_random.py`. The
//! family is length-first (the four token spellings take the output length
//! directly) over one char-sampling engine (`random_string`, with
//! `random_hex`/`random_b62`/`random_b64url` delegating to it over their
//! fixed alphabets) that buffers its u64
//! draws one 1024-byte block per OS fill (one syscall per 128 draws rather
//! than one per draw); the buffering changes cost, never the word
//! sequence, so seeded output is identical either way (the engine spec in
//! `random_impl`'s docs). No `aio` twins: fast CPU/syscall calls, not the
//! detached-transform input class (docs/async.md).
//!
//! The MinHash surface (`minhash_signature`, `minhash_jaccard`,
//! `weighted_minhash_signature`, `minhash_weighted_jaccard`) adds one
//! list-returning shape
//! with a structurally bounded marshalling class: the argument borrow plus
//! the bounds validation and the seed reduction (one `__index__` call and
//! the mask, no instance-dunder dispatch) under the GIL, the whole
//! tokenize + shingle + XXH64 + min-sweep under one `py.detach` (the sweep
//! is the dominant cost, O(distinct shingles * num_perm) after the
//! dedup-first pass), then the `num_perm`-element int-list marshalling
//! after — at most 1024 fresh `PyLong`s, two orders of magnitude under the
//! word_bounds list's 3.67M tuples at the same corpus size, so no streaming
//! twin is warranted (the list is the answer, and it is small by
//! contract). Resident memory past the answer is the live
//! `shingle_size`-deep token window plus the distinct-hash set plus the
//! coefficients — O(tokens) hashing with O(distinct + num_perm) retained,
//! the token list streamed, never materialized (docs/api.md carries the
//! measured bands and the caller-side input-size guidance; there is no
//! `deadline_ms` here, the cost shape is linear, not superlinear).
//!
//! The near-duplicate comparison surface (`simhash_distance`/
//! `shingle_jaccard`/`shingle_dice`/`dedup_near_dup`, `near_dup_impl`)
//! adds the batch-corpus shapes on top of the similarity primitives:
//! `simhash_distance` is the zero-detach extreme point (uuid_parse's
//! class — the whole work is one xor-and-popcount over two borrowed
//! ints, strictly less than the extraction that precedes it), the pair
//! similarities are two str-in borrows plus one detached tokenize +
//! shingle + set pass with a float out, and `dedup_near_dup` is the
//! corpus shape (one O(total-input) str-sequence walk — handles pinned,
//! UTF-8 borrowed, no corpus copy — and the threshold/method validation
//! under the GIL, the per-text preparation
//! pass AND the sweep (all pairs for simhash/minhash, exact
//! prefix-filtered candidates for shingle) under one `py.detach`, then
//! the O(n + groups) index-list marshalling — the int-list class at
//! corpus scale). No persistent index: the shingle call's exact prefix
//! posting map is built and dropped per call, and the worst-case O(n²)
//! pair sweep is the documented, budget-pinned cost (docs/design.md's
//! small-candidate-set scope), not a residue class to explain away.
//!
//! The MinHash banding surface (`lsh_candidates`/`lsh_probability`/
//! `lsh_threshold`, `lsh_impl`) is the candidate generator beside those
//! two: `lsh_candidates` is the corpus shape over SIGNATURES (one
//! O(n·num_perm) int-element walk under the GIL, the whole banding pass
//! under one `py.detach` — hash every band, bucket it, emit only pairs
//! that share a bucket — then the O(pairs) tuple-list marshalling), and
//! the two formulas are pure float arithmetic over two ints, the
//! zero-detach `simhash_distance` class with no `aio` twin. No
//! persistent table exists on either path: one pass, output-sensitive
//! memory.
//!
//! The object content-addressing surface (`content_hash`) adds a residue
//! class of its own, the arg-walk class scaled to a whole object tree:
//! the walk that materializes the canonical form's owned value tree runs
//! under the GIL (one `to_str` borrow plus copy per str — the standard
//! str-in class per string object, first-call UTF-8 materialization
//! included; one i64 storage read per fast-path int; one Python `repr`
//! call per float or big int; one CPython `list.sort` per dict whose keys
//! are not all-str or all-int — the exotic-key shapes, where delegation
//! to the interpreter's own timsort is what buys byte-exact json.dumps
//! parity, NaN keys and exact int/float cross-comparisons included), and
//! then the canonical-form emission plus the SHA-256 run under one
//! `py.detach`, streaming into the hasher with no intermediate buffer.
//! The walk is iterative (an explicit frame stack), so tree depth costs
//! heap, never the call stack: any nesting the interpreter can build
//! hashes clean, where `json.dumps` itself `RecursionError`s at a
//! version-dependent depth — a documented divergence lane, the accepted
//! superset. `tests/test_gil_release.py`'s content_hash cell pins the
//! walk's band at 12 MiB of the records corpus; the return is a single
//! 64-char hex string, so there is no marshalling class to speak of.
//!
//! The RFC 8785 surface (`canonical_json_jcs`, and `content_hash`'s
//! `spec="jcs"` spelling) is the same residue class over its own value
//! tree (`jcs_impl::JcsValue`): the walk under the GIL (one borrow plus
//! copy per str and per object key, one storage read per int or float,
//! and a dict subclass's `.items()` pulled to completion), then the
//! RFC 8785 emission or the streaming SHA-256 plus the owned tree's
//! iterative `Drop` under one `py.detach`. The walk and emitter are both
//! iterative, so tree depth costs heap on either side; the per-surface
//! refusal rules and the shared walk ceilings live in `src/py/jcs.rs` and
//! `src/py/object_walk.rs`.
//!
//! The one-shot hashing surface (`md5_hex`/`sha1_hex`/`sha256_hex`/
//! `sha512_hex`/`hmac_sha256_hex` and their raw-digest twins
//! `md5_digest`/`sha1_digest`/`sha256_digest`/`sha512_digest`/
//! `hmac_sha256_digest`) adds no residue class at all: each argument
//! pays the standard str-in borrow class (zero-copy for
//! ASCII/cached str inputs, the one-time O(input) UTF-8 materialization on
//! the first non-ASCII call — on the two-argument HMAC spellings that cost
//! applies per str argument, so two non-ASCII str inputs pay two
//! materializations; the measured HMAC wall cells use bytes, equivalently
//! the ASCII zero-copy lane) or the zero-copy immutable `PyBytes` borrow
//! (the bytes-in family: no materialization class exists for bytes, and
//! exactly-`bytes` is the doctrine — a `bytearray`/`memoryview` is a
//! TypeError rather than a copy the detached read would race; callers
//! holding one wrap it first, `tors.sha256_hex(bytes(buf))`, then hash),
//! then the
//! whole digest computation runs under one `py.detach` — the hex
//! spellings include the O(digest-size) hex formatting inside it, the
//! digest spellings return the raw bytes — and the residue reduces to
//! marshalling one short `String` (O(32..128), fixed by algorithm) or
//! one fixed-size `PyBytes` (the `b64_decode` bytes-return class,
//! 16/20/32/64 bytes), three orders of magnitude under the
//! 10ms ping floor at every input size. `md5_*`/`sha1_*` (either
//! spelling) are checksum/legacy-interop only, never security (see
//! `hash_impl`'s scope section). `hmac_sha256_hex` and
//! `hmac_sha256_digest` borrow two
//! arguments under the GIL and run the keyed digest (key derivation
//! included) under the same single detach. The honest hashlib
//! comparison, measured: CPython's own `hashlib` releases the GIL for
//! updates of 2048+ bytes (the `_hashlib` threshold), so at multi-MiB
//! sizes the stdlib is also loop-friendly and tors's GIL release is not a
//! latency win there; below that threshold (the webhook/request-signing
//! sizes this surface exists for) `hashlib` holds the GIL, but a
//! sub-2048-byte digest is microseconds, immaterial to loop latency
//! either way. The GIL cells in `tests/test_gil_release.py` pin the
//! ceiling-only band (12 MiB digest walls sit at the tens-of-ms scale,
//! the b64 12 MiB precedent) and record the measured hashlib red side
//! rather than asserting one it does not have.
//!
//! The charset-validation surface (`first_invalid_charset` and its
//! offender-detail spelling `first_invalid_offender`, two projections of
//! the one core scan) is `count_matches`' extreme point over a batch
//! argument: one GIL-held walk of the items sequence (the standard str-in
//! borrow class, O(items) handles — the `_borrow::borrow_str_list`
//! collect-handles-then-borrow shape, over any `Sequence`), then the set
//! builds and the whole batch
//! scan under one `py.detach`, then a single int return (the offender
//! spelling: one small tuple, built only when an offender is found) — no
//! marshalling class at all. At the batch sizes that motivate the
//! functions (hundreds of items, the bulk pre-flight / tag-batch shape)
//! the whole call sits far under the 10ms ping floor, so the GIL cell is
//! ceiling-only (the `utf8_is_valid` class), pinned in
//! tests/test_gil_release.py.
//!
//! The scrub surface (`scrub_impl::scrub_log_text`, the `tors.scrub_log_text`
//! named-rule scrubber) adds no residue class: it is
//! `detached_transform`'s shape over a multi-pass core. The argument
//! borrow plus the O(rules) name walk (the standard str-in borrow class)
//! and the ValueError construction on a bad name
//! run under the GIL; then the whole call — DETAIL's two
//! segmenters, userinfo, the five protocol rules, the combined conninfo
//! pass, the unified secret pass, and the splice, repeated over bounded
//! rounds until the value stops changing (capped, with a value still
//! changing at the cap failing closed to `***`) — runs under one
//! `py.detach`; the residue is the single output string's
//! marshalling on the fired lane, and nothing at all on the identity lane
//! (no rule fired in any round: the original object comes back). The surface it
//! replaces is the worst GIL-tax offender in its consumer's error path
//! (`re.sub` never releases the GIL; the consumer's compiled-regex chain
//! runs once per text across `str(exc)`/`repr(exc)`/rendered
//! traceback/span attributes, all on the event loop), which is the whole
//! case for the port: measured bands in `tests/test_gil_release.py` and
//! `tests/test_performance.py`.
//!
//! The evasion-resistant folding surface (`has_visible_ink`,
//! `strip_invisible`, `fold_with_offsets`, `unfold_spans`, `fold_impl`)
//! adds no residue class: `has_visible_ink` is a single `bool` return with
//! no marshalling at all; `strip_invisible` is `detached_transform`'s shape
//! over the table predicate (the whole strip under one `py.detach`, the
//! original object back on the identity lane, one O(output) string
//! otherwise); `fold_with_offsets` runs the whole fold under one `detach`
//! and marshals one string (or reuses the original), storing the requested
//! O(output) index vector on `FoldedText`. Reading `.origins` marshals that
//! vector into a fresh Python list through the shared chunked `slice_to_list`
//! helper, keeping the frozen object's internal map immutable;
//! `unfold_spans` is an O(spans) walk with no O(input) work, releasing the
//! GIL once per ~7ms in its argument and output walks; its residue is
//! the size of its argument. The pure-ASCII fast path
//! in the fold reuses the argument as `.text` (and the no-drop identity in
//! the strip returns the argument itself): zero text allocation and zero
//! string marshalling.
//!
//! The escape-parity scan surface (`contains_unescaped`/`find_unescaped`)
//! adds no residue class at all: it is `utf8_is_valid`'s extreme point
//! applied to search — two zero-copy `PyBytes` borrows (the haystack and
//! the needle), the whole memmem occurrence loop plus the parity walk
//! under one `py.detach`, and a `bool`/`int` return, so there is no
//! marshalling class and no error path past the empty-needle `ValueError`
//! (raised under the GIL, before the detach). The whole pass at 12 MiB
//! sits well under the 10 ms heartbeat floor (memchr-class throughput),
//! so both corpus shapes' heartbeat cells are ceiling-only, the
//! b64/utf8_is_valid budget class. Its companion
//! (`utf8_byte_len`, same binding module) is the one surface whose
//! GIL-held residue IS its work on a first non-ASCII call: the standard
//! str-in borrow materializes and caches the UTF-8 view under the GIL
//! (O(n), the `finalize` first-call class; ASCII is a zero-copy alias and
//! repeat calls O(1), strictly better than `len(s.encode())`'s
//! re-copy-every-call), and it deliberately does not call `py.detach`
//! around the O(1) `len()` field read (a zero-work detach can starve a
//! co-resident event loop). A single
//! `int` return, no marshalling class, no error path past the borrow's
//! own `UnicodeEncodeError` on lone surrogates (CPython's error,
//! `encode`'s exact parity). `utf16_byte_len` (the interop twin, same
//! module, the "len() to bytes" pair) shares the borrow class exactly —
//! same cache, same cold-first-call materialization — with one honest
//! difference on each side of the detach: its core is an O(n) byte-class
//! scan, so the detach carries real (still memchr-class, sub-floor at
//! 12 MiB) work rather than the twin's nominal field read, and its
//! surrogate lane is the same borrow error but PARITY with the replaced
//! expression rather than the utf-8 twin's parity with `encode` — the
//! strict `encode("utf-16-le")` refuses lone surrogates too ("surrogates
//! not allowed"), so both twins refuse exactly the strings their
//! replaced expressions refuse; the utf-16 expression's error carries
//! its own codec label where the borrow's says utf-8, and the stdlib's
//! `surrogatepass` acceptance mode is the one path tors does not offer.

//! The token-budget chunking surface (`chunk_to_budget`/`chunk_to_offsets`,
//! `chunk_budget_impl`) adds a residue axis no other surface has: a
//! Python callable inside the native pass. `chunk_to_budget` runs its
//! O(text) native half (the codepoint grid, the UAX #29 sentence
//! segmentation, and each substantial oversized-sentence word re-cut)
//! under `py.detach`, then invokes the caller's counter back-to-back
//! under a steadily held GIL: honestly documented as NOT GIL-free (a slow
//! counter dominates the call and holds the GIL for its duration,
//! exactly as it would in pure Python). Holding it steadily is what
//! keeps an event loop schedulable: a detach per callback increments
//! CPython's `switch_number` faster than a waiting thread can escalate to
//! `gil_drop_request`, while steady holding lets that fair handoff work
//! for bytecode counters, and a periodic detached yield (100us dwell via
//! `yield_gil`) at `max(2 * sys.getswitchinterval(), 2 ms)` covers counters
//! (builtins like `len`) that never enter the eval loop. `chunk_to_offsets` is the
//! GIL-free twin: the O(tokens) argument walk under the GIL, then the
//! whole pack (segmentation, budget cuts, overlap walk-backs) detached
//! end to end, with the family's usual O(chunks) marshalling after.

//! The grapheme-bounds surface (`grapheme_bounds`/`grapheme_bounds_iter`)
//! adds no residue class: it is the `word_bounds` list/iterator pair applied
//! to the extended grapheme clusters, with one detached core pass, the shared
//! GIL-yielding `slice_to_list` marshalling shared with
//! `CompiledRegex.find_spans`, `FoldedText`, and `word_bounds` itself, and
//! the shared `EagerIter` streaming answer. The sentence bounds list API
//! keeps its plain `Vec` return: sentences are far sparser than words or
//! clusters, so its uninterrupted construction stays inside the shared
//! budgets. Clusters are
//! denser than word segments on the same text, so the list shape's
//! O(clusters) tuple construction is the larger of the two, and
//! `grapheme_bounds_iter` is the streaming answer.

//! # Cargo features
//!
//! The crate publishes one additive feature graph (`Cargo.toml`'s
//! `[features]`), so a pure-Rust consumer can take just the surface it
//! needs. Every feature enables only the `*_impl` modules it names and the
//! optional dependencies those modules use; `full` is their union.
//!
//! - `full` — the whole pure-Rust library (every module below except the
//!   `python` binding layer and the `documents` engines): the union of every
//!   base surface feature below. This is what `tors-core` publishes to
//!   crates.io (`publish.yml` verifies with
//!   `--no-default-features --features full`) and the base of the default
//!   Python build.
//! - `redaction` + `utf16` — the lean WASM-safe graph: every module gated on
//!   `redaction` below (the redaction family, the folding core's table-only
//!   modes and range tables, the control-run scrub, the declarative redaction
//!   engine) plus the UTF-16 interop cores, on
//!   `memchr`/`anstyle-parse`/`sha2`/`const-hex`/`aho-corasick` and `std`.
//!   It pulls no `pyo3`, no OS randomness, no regex engine, no `unicode-normalization`,
//!   no clock, and no document engine; `make lint`/`ci.yml` pin that with a
//!   `cargo tree` check over the library graph.
//! - `fold`: the folding core (`fold_impl`, `fold_table`, `casefold_table`):
//!   the table-only modes are pure table work, and the NFKC modes add the
//!   held `unicode-normalization` tables. Standalone `fold` compiles the whole
//!   folding API with only `unicode-normalization` (and its transitives); it
//!   is part of `full` and `tors-wasm`, never part of the lean
//!   `redaction,utf16` graph.
//! - `utf16`: the UTF-16 interop cores (`utf16_impl`): std only.
//! - `encoding`: base64, charset validation, encoding detection/decoding,
//!   UTF-8/UTF-16/UTF-32 codecs, and percent-encoding (`b64_impl`,
//!   `charset_impl`, `encoding_impl`, `decode_impl`, `url_impl`, `utf*_impl`).
//! - `search`: multi-pattern search and the escape/length scanners
//!   (`search_impl`, `scan_impl`); `regex` adds the compiled-regex core
//!   (`regex_impl`) on top.
//! - `phonetic`: the phonetic encoders (`phonetic_impl`) via `rphonetic`,
//!   which transitively pulls `regex` (the crate's Beider-Morse dependency).
//! - `random`: random generation and UUID parsing/building (`random_impl`,
//!   `uuid_impl`).
//! - `hashing`: one-shot digests/HMAC and Merkle integrity (`hash_impl`,
//!   `merkle_impl`).
//! - `json`: JSON validity, repair, schema-guided validation, and canonical
//!   JSON/JCS forms (`json_valid_impl`, `json_repair`, `json_schema_impl`,
//!   `canon_impl`, `jcs_impl`); it builds on `fuzzy` for suggestion metrics.
//! - `diff`, `fuzzy`, `grounding`: diff opcodes, the fuzzy metrics and token
//!   alignment, and grounding/coverage scoring (`diff_impl`, `fuzzy_impl`,
//!   `fuzzy_align_impl`, `grounded_impl`, `grounding_impl`).
//! - `normalize`: the normalization/finalize pipeline, Unicode forms, and the
//!   HTML text surface (`normalize_impl`, `finalize_impl`, `forms_impl`,
//!   `html_impl`, `html_table`).
//! - `chunk`: grapheme/word/sentence segmentation, truncation, fence and
//!   Markdown block parsing, and the chunkers including FastCDC
//!   (`segmentation_impl`, `truncate_impl`, `chunk_*`, `fence_impl`,
//!   `markdown_blocks_impl`).
//! - `retrieval`: tokenization, stemming, TF-IDF/BM25, rank/score fusion,
//!   MinHash/LSH/SimHash near-duplicate detection, and pipelines
//!   (`tokenize_impl`, `forms_impl`, `tfidf_impl`, `bm25_impl`,
//!   `rank_fusion_impl`, `score_fusion_impl`, `minhash_impl`, `lsh_impl`,
//!   `simhash_impl`, `near_dup_impl`, `pipeline_impl`).
//! - `chunk-quality`: the intrinsic chunk-quality metrics over chunk spans
//!   (`chunk_quality_impl`); it builds on `grounding` and `retrieval`.
//! - `documents`: the document-format extraction cores plus their engines.
//! - `pdf-render-tests`: test-only opt-in adding pdf_oxide's renderer for the
//!   render-anchored `pdf_impl` oracles; implies `documents` and is absent from
//!   the shipped wheels.
//! - `python` — the pyo3 binding layer; `extension-module` adds maturin's
//!   extension-module build on top (the default set is
//!   `full` + `extension-module`).
//!
//! Shared modules used by more than one surface (`decode_impl`, `forms_impl`,
//! `encoding_impl`, `html_impl`, `html_table`, `utf8_impl`, `utf16_impl`,
//! `utf32_impl`, `fence_impl`, `segmentation_impl`, `truncate_impl`, plus the
//! crate-private `char_class_impl`, `deadline_impl`, `matching_fold_impl`,
//! `fusion_table`, and `json_shared_impl` helpers) are enabled by each feature
//! whose modules use them, so every feature above builds standalone and pulls
//! only its own dependency cluster.
//! The `documents` surface shares `decode_impl`, `encoding_impl`, `html_impl`,
//! `html_table`, `utf8_impl`, `utf16_impl`, and `utf32_impl`.
//!
//! With no features at all (`cargo check --no-default-features`, the base-graph
//! check in CI's MSRV job) this is an empty library: every module is gated, so
//! that configuration proves the manifest carries no always-on dependency and
//! nothing else. Test lanes name the surface they mean
//! (`--features full,python`, `--features full,documents`,
//! `--features full,documents,pdf-render-tests`, the lean
//! `--features redaction,utf16`, or standalone `--features fold`).

// Crate-private helpers shared by the per-surface features below:
// CPython-exact word/space classification and whitespace collapsing
// (`char_class_impl`), the wall-clock deadline arithmetic (`deadline_impl`),
// the matching-form fold shared by grounding and near-dup
// (`matching_fold_impl`), the dense fusion table shared by rank and
// score fusion (`fusion_table`), and the iterative teardown and decimal
// i64 spelling shared by the two canonical JSON emitters
// (`json_shared_impl`). Enabling any surface that needs a helper compiles it
// without pulling another surface's optional dependencies.
#[cfg(any(
    feature = "fold",
    feature = "redaction",
    feature = "search",
    feature = "normalize",
    feature = "chunk",
    feature = "fuzzy",
    feature = "json",
    feature = "retrieval"
))]
mod char_class_impl;
#[cfg(any(
    feature = "diff",
    feature = "fuzzy",
    feature = "grounding",
    feature = "json"
))]
mod deadline_impl;
// Grounding and retrieval already carry `unicode-normalization`, so the shared
// fold widens no standalone dependency cluster.
#[cfg(any(feature = "grounding", feature = "retrieval"))]
mod matching_fold_impl;
// Rank fusion and score fusion already sit behind `retrieval`, so the shared
// dense table widens no standalone dependency cluster.
#[cfg(feature = "retrieval")]
mod fusion_table;
// The two JSON canonical emitters both sit behind `json`, so their shared
// teardown and i64 decimal writer widen no standalone dependency cluster.
#[cfg(feature = "json")]
mod json_shared_impl;

#[cfg(feature = "encoding")]
pub mod b64_impl;
#[cfg(feature = "retrieval")]
pub mod bm25_impl;
#[cfg(feature = "json")]
pub mod canon_impl;
#[cfg(feature = "encoding")]
pub mod charset_impl;
#[cfg(feature = "chunk")]
pub mod chunk_budget_impl;
#[cfg(feature = "chunk")]
pub mod chunk_by_segment_impl;
#[cfg(feature = "chunk")]
pub mod chunk_hierarchical_impl;
#[cfg(feature = "chunk")]
pub mod chunk_impl;
#[cfg(feature = "chunk")]
pub mod chunk_markdown_impl;
#[cfg(feature = "chunk-quality")]
pub mod chunk_quality_impl;
#[cfg(any(feature = "encoding", feature = "normalize", feature = "documents"))]
pub mod decode_impl;
#[cfg(feature = "diff")]
pub mod diff_impl;
#[cfg(any(feature = "encoding", feature = "documents"))]
pub mod encoding_impl;
#[cfg(any(feature = "chunk", feature = "json"))]
pub mod fence_impl;
#[cfg(feature = "normalize")]
pub mod finalize_impl;
#[cfg(any(feature = "normalize", feature = "retrieval"))]
pub mod forms_impl;
#[cfg(feature = "fuzzy")]
pub mod fuzzy_align_impl;
#[cfg(feature = "fuzzy")]
pub mod fuzzy_impl;
#[cfg(feature = "grounding")]
pub mod grounded_impl;
#[cfg(feature = "grounding")]
pub mod grounding_impl;
#[cfg(feature = "hashing")]
pub mod hash_impl;
// Shared by the two surfaces that unescape HTML: the `normalize` HTML text
// surface and `gfm_strip_impl`'s entity pass (documents). `html_table` is its
// generated data file, so it rides along with it.
#[cfg(any(feature = "normalize", feature = "documents"))]
pub mod html_impl;
#[cfg(any(feature = "normalize", feature = "documents"))]
pub mod html_table;
// RFC 8785 (JSON Canonicalization Scheme): the canonical UTF-8 form and its
// SHA-256, over its own value tree. Behind `json` because `ryu-js` (the
// ECMA-262 number serializer) is owned by that surface; the lean
// `redaction,utf16` graph and tors-wasm stay free of it.
#[cfg(feature = "json")]
pub mod jcs_impl;
#[cfg(feature = "json")]
pub mod json_repair;
#[cfg(feature = "json")]
pub mod json_schema_impl;
#[cfg(feature = "json")]
pub mod json_valid_impl;
#[cfg(feature = "retrieval")]
pub mod lsh_impl;
// The shared top-level Markdown block grammar behind `chunk_markdown_impl` and
// `chunk_hierarchical_impl`'s heading level: crate-private, no Python surface.
#[cfg(feature = "chunk")]
pub(crate) mod markdown_blocks_impl;
#[cfg(feature = "hashing")]
pub mod merkle_impl;
#[cfg(feature = "retrieval")]
pub mod minhash_impl;
#[cfg(feature = "retrieval")]
pub mod near_dup_impl;
#[cfg(feature = "normalize")]
pub mod normalize_impl;
#[cfg(feature = "phonetic")]
pub mod phonetic_impl;
// The redaction family (lean WASM-safe graph): contact material and key
// families, vendor secret grammars, and named-rule log scrubbing. `scrub_impl`
// splices `secret_impl`'s matches and `secret_impl` shares `pii_impl`'s
// canonical grammars and token digest, so the three move together.
#[cfg(feature = "redaction")]
pub mod pii_impl;
// The evasion-resistant folding core: the table-only modes (`minimal`,
// `default_ignorable`, `renderless`, `ascii_printable`) are pure table work
// with no dependency of their own, so they ride on `redaction` (the lean
// WASM-safe graph must ship them) and on standalone `fold`; the NFKC modes
// need the UCD normalization tables and are compiled only under `fold`.
#[cfg(any(feature = "redaction", feature = "fold"))]
pub mod fold_impl;
// The generated Unicode 16.0.0 printable-scalar and letters-and-digits tables
// the folding core reads.
#[cfg(any(feature = "redaction", feature = "fold"))]
pub mod fold_table;
// Control-run scrub (`strip_controls`): `std` plus `fold_impl::is_printable`,
// the printability oracle above, `memchr` for the ANSI introducer scan, and
// `anstyle-parse`'s ECMA-48 transition table for `strip_ansi`. All three ride
// on `redaction`, so the lean WASM-safe graph ships it alongside the fold it
// leans on (`full` includes `redaction`, so the full surface keeps it too).
#[cfg(feature = "redaction")]
pub mod controls_impl;
// The documents surface is feature-gated (`documents`): its engines and
// HTML/URL parsers (pdf_oxide, anydoc, office_oxide, html-to-markdown-rs,
// html5ever, legible, url) are optional deps
// so the base build and the base PyPI wheel stay lean, and its pyo3
// wrappers live in the separate `tors-documents` crate (the
// `tors[documents]` payload wheel): the extraction cores stay here,
// behind the feature, as the single source of truth for Rust consumers
// too. See each module's docs for the engine choices and their
// measurements.
#[cfg(feature = "documents")]
pub mod documents_impl;
#[cfg(feature = "documents")]
pub mod gfm_strip_impl;
#[cfg(feature = "documents")]
pub mod msg_impl;
#[cfg(feature = "documents")]
pub mod pdf_impl;
// Crate-private PDF object-graph traversal and text-string decoding shared by
// the PDF inspection surfaces, plus the outline and form walkers themselves.
#[cfg(feature = "documents")]
pub(crate) mod pdf_forms_impl;
#[cfg(feature = "documents")]
pub(crate) mod pdf_object_graph;
#[cfg(feature = "documents")]
pub(crate) mod pdf_outlines_impl;
// The engine-decoupled half of the PDF surfaces: word-shape text-quality
// evidence, the invisible-text OCR policy, and structural/visual text layout,
// over plain word strings, ratios, and normalized geometry, so no `pdf_oxide`
// type crosses into it.
#[cfg(feature = "documents")]
pub(crate) mod pdf_page_analysis_impl;
// The three crate-private leaves under the documents surface: they depend on no
// document type (only std, memchr, encoding_rs, chardetng, and flate2), so the
// MSG engine can read bounded input and decode HTML bytes without the documents
// module, which is what keeps the two modules acyclic.
#[cfg(feature = "documents")]
pub(crate) mod bounded_io;
#[cfg(feature = "documents")]
pub(crate) mod html_encoding;
#[cfg(feature = "retrieval")]
pub mod pipeline_impl;
#[cfg(feature = "random")]
pub mod random_impl;
#[cfg(feature = "retrieval")]
pub mod rank_fusion_impl;
#[cfg(feature = "documents")]
mod xlsx_temporal;
#[cfg(feature = "documents")]
pub(crate) mod zip_audit;
// The generated Unicode 17.0.0 simple and full case-folding tables shared by
// `fold_impl`, `key_matcher_impl`, and `search_impl`: pure data and lookups, so
// they ride on `redaction`, `fold`, and `search` without a dependency of
// their own.
#[cfg(any(feature = "redaction", feature = "fold", feature = "search"))]
mod casefold_table;
// The refusal type the redaction engine and its key matcher both return,
// re-exported through `redactor_impl` so the public path stays one module.
#[cfg(feature = "redaction")]
mod redactor_error;
// The input-limit machinery the redaction engine and the standalone scrubbers
// share: one overflow policy (re-exported through `redactor_impl`) and the
// scalar-count cap both layers enforce, so the engines cannot drift apart.
#[cfg(feature = "redaction")]
mod limit_impl;
// The sensitive-key matcher behind `tors.CompiledKeyMatcher`, re-exported
// through `redactor_impl`: one aho-corasick automaton over canonicalized
// keys, so it rides on `redaction` and compiles in the lean WASM-safe graph.
#[cfg(feature = "redaction")]
mod key_matcher_impl;
// The declarative redaction engine (`tors.CompiledRedactor`), which
// re-exports the key matcher and refusal types above: built on the redaction
// family's already-direct `aho-corasick`/`memchr` deps and its validators, so
// it rides on `redaction` and compiles in the lean WASM-safe graph too.
#[cfg(feature = "redaction")]
pub mod redactor_impl;
// The `tors.CompiledRegex` core: one caller-supplied pattern compiled through
// the `regex` crate (owned by the `regex` feature), with this surface's
// pattern/size ceilings, `O(m * n)` searches, and bounded match lists and
// replace output. Never reachable from the lean `redaction,utf16` graph or
// from `tors-wasm` (both pin `regex` out).
#[cfg(feature = "regex")]
pub mod regex_impl;
#[cfg(feature = "search")]
pub mod scan_impl;
#[cfg(feature = "retrieval")]
pub mod score_fusion_impl;
#[cfg(feature = "redaction")]
pub mod scrub_impl;
// The known HTTP authentication scheme table consulted by every auth-header
// lane for membership and prefix recognition, including default `auth_headers`
// ambiguity decisions, and used by `auth_headers_extended` and
// `auth_headers_strict` as the known-scheme set that selects their per-scheme
// value grammar. A scheme in this table keeps its scheme prefix in every
// non-strict lane; an unknown candidate outside it that the opaque arm also
// claims fails closed across the whole value. Re-exported at the crate root so
// a Rust consumer can test known-scheme membership exactly the way the scanner
// does without importing the module that owns it. The module path stays the
// definition; this is the stable top-level spelling.
#[cfg(feature = "redaction")]
pub use scrub_impl::AUTH_HEADER_SCHEMES;
#[cfg(feature = "search")]
pub mod search_impl;
#[cfg(feature = "redaction")]
pub mod secret_impl;
#[cfg(any(feature = "chunk", feature = "grounding", feature = "retrieval"))]
pub mod segmentation_impl;
#[cfg(feature = "retrieval")]
pub mod simhash_impl;
#[cfg(feature = "retrieval")]
pub mod tfidf_impl;
#[cfg(feature = "retrieval")]
pub mod tokenize_impl;
#[cfg(feature = "chunk")]
pub mod truncate_impl;
#[cfg(feature = "encoding")]
pub mod url_impl;
// The zero-regex URL scanner behind the redactor's `url` rule: `std` and
// `memchr` only, so it rides on `redaction` and compiles in the lean
// WASM-safe graph. `url_impl` is the percent-encoding surface and belongs to
// the `encoding` feature.
#[cfg(feature = "redaction")]
pub mod url_scan_impl;
#[cfg(any(feature = "utf16", feature = "documents"))]
pub mod utf16_impl;
#[cfg(any(feature = "encoding", feature = "documents"))]
pub mod utf32_impl;
#[cfg(any(feature = "encoding", feature = "documents"))]
pub mod utf8_impl;
#[cfg(feature = "random")]
pub mod uuid_impl;

#[cfg(feature = "python")]
use std::borrow::Cow;

#[cfg(feature = "python")]
use pyo3::exceptions::PyValueError;
#[cfg(feature = "python")]
use pyo3::prelude::*;
#[cfg(feature = "python")]
use pyo3::types::PyString;
#[cfg(feature = "python")]
use pyo3::{Py, PyAny};

/// The str-in identity-return wrapper shape shared by `tors.normalize`, the
/// four standalone forms, `tors.strip_accents`, and `tors.html_unescape`
/// (v0.4): borrow the
/// argument's UTF-8 under the GIL (`to_str`: a zero-copy alias for
/// ASCII/cached inputs, the one-time O(input) materialization on the first
/// non-ASCII call), run the transform detached, and on the identity path
/// return the original `PyString` object, CPython's own
/// `unicode_result_unchanged` idiom (`unicodedata.normalize`'s
/// `is_normalized` fast path returns the input, `html.unescape`'s
/// no-`&` path returns the input), zero allocation, zero copy, zero
/// marshalling. Otherwise marshal the transformed output (O(output)).
#[cfg(feature = "python")]
pub(crate) fn detached_transform(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    transform: impl for<'a> Fn(&'a str) -> Cow<'a, str> + Send + Sync,
) -> PyResult<Py<PyAny>> {
    let s = text.to_str()?;
    let (identity, out) = py.detach(|| match transform(s) {
        Cow::Owned(out) => (false, out),
        Cow::Borrowed(_) => (true, String::new()),
    });
    if identity {
        Ok(text.into_any().unbind())
    } else {
        Ok(out.into_pyobject(py)?.into_any().unbind())
    }
}

#[cfg(feature = "python")]
pub mod py;

// The binding modules' free functions and pyclasses, re-exported into the
// crate root the `#[pymodule]` below registers them from. All of it is
// `python`-gated with the layer itself.
#[cfg(feature = "python")]
use py::{
    bm25::*, canon::*, charset::*, chunk::*, chunk_budget::*, codec::*,
    compiled_patterns::CompiledPatterns, diff::*, encoding::*, fence::*, fold::*, forms::*,
    fuzzy::*, fuzzy_align::*, grounded::*, grounding::*, hash::*, html::*, jcs::*, json_repair::*,
    json_valid::*, lemma_dict::CompiledLemmaDict, lsh::*, merkle::*, minhash::*, near_dup::*,
    normalize::*, phonetic::*, pii::*, pipeline::*, random::*, rank_fusion::*, redactor::*,
    regex::CompiledRegex, scan::*, score_fusion::*, scrub::*, search::*, secret::*,
    segmentation::*, simhash::*, tfidf::*, truncate::*, url::*, uuid::*,
};

/// The shared core of every `*_iter` streaming iterator (the
/// segmentation, find_patterns, and chunking families'): the input kept
/// alive for the iterator's life, the full item sequence computed under
/// one detach at construction, and a cursor. Generic over the item
/// (`Copy`: a 2-tuple of bounds or a 3-tuple of a match) so the
/// `#[pyclass`] wrappers are thin and a future `*_iter` surface is one
/// pyclass away (the class name is per-struct in pyo3; the logic is
/// this one struct, DRY).
#[cfg(feature = "python")]
pub(crate) struct EagerIter<T> {
    /// The input, kept alive for the iterator's life (its cached UTF-8 view
    /// with it), held for the drop side effect, never read after
    /// construction; the items are computed once, up front.
    _text: Py<PyString>,
    /// The full item sequence, computed under one detach at construction.
    items: Vec<T>,
    /// The index of the next item to yield.
    cursor: usize,
}

#[cfg(feature = "python")]
impl<T: Copy> EagerIter<T> {
    pub(crate) fn new(py: Python<'_>, text: Bound<'_, PyString>, items: Vec<T>) -> Self {
        EagerIter {
            _text: text.as_unbound().clone_ref(py),
            items,
            cursor: 0,
        }
    }

    pub(crate) fn next(&mut self) -> Option<T> {
        let next = self.items.get(self.cursor).copied();
        if next.is_some() {
            self.cursor += 1;
        }
        next
    }

    pub(crate) fn remaining(&self) -> usize {
        self.items.len() - self.cursor
    }
}

/// The `deadline_ms` validation shared by both diff spellings: `None` (the
/// unbounded spelling) or a positive finite number of milliseconds. An
/// enormous-but-finite value is legal: the core saturates any `Duration`
/// overflow to unbounded (`deadline_impl::budget_from_ms`) instead of panicking
/// in `Duration::from_secs_f64`.
#[cfg(feature = "python")]
pub(crate) fn validate_deadline_ms(deadline_ms: Option<f64>) -> PyResult<()> {
    if let Some(ms) = deadline_ms
        && !(ms.is_finite() && ms > 0.0)
    {
        return Err(PyValueError::new_err(
            "deadline_ms must be a positive finite number of milliseconds",
        ));
    }
    Ok(())
}

/// The `boundary=` parameter's two accepted spellings for
/// `truncate_to_bounds`: the same closed-set-of-strings convention as
/// `errors=`/`unicodedata.normalize`'s form argument.
#[cfg(feature = "python")]
pub(crate) fn parse_boundary(boundary: &str) -> PyResult<truncate_impl::Boundary> {
    match boundary {
        "word" => Ok(truncate_impl::Boundary::Word),
        "sentence" => Ok(truncate_impl::Boundary::Sentence),
        _ => Err(PyValueError::new_err(format!(
            "boundary must be one of ('word', 'sentence'), not {boundary:?}"
        ))),
    }
}

#[cfg(feature = "python")]
#[pymodule]
fn _tors(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(normalize, m)?)?;
    m.add_function(wrap_pyfunction!(finalize, m)?)?;
    m.add_function(wrap_pyfunction!(nfc, m)?)?;
    m.add_function(wrap_pyfunction!(nfd, m)?)?;
    m.add_function(wrap_pyfunction!(nfkc, m)?)?;
    m.add_function(wrap_pyfunction!(nfkd, m)?)?;
    m.add_function(wrap_pyfunction!(strip_accents, m)?)?;
    m.add_function(wrap_pyfunction!(html_unescape, m)?)?;
    m.add_function(wrap_pyfunction!(strip_html_tags, m)?)?;
    m.add_function(wrap_pyfunction!(grapheme_count, m)?)?;
    m.add_function(wrap_pyfunction!(grapheme_bounds, m)?)?;
    m.add_function(wrap_pyfunction!(grapheme_bounds_iter, m)?)?;
    m.add_function(wrap_pyfunction!(word_bounds, m)?)?;
    m.add_function(wrap_pyfunction!(word_bounds_iter, m)?)?;
    m.add_function(wrap_pyfunction!(decode_utf8, m)?)?;
    m.add_function(wrap_pyfunction!(finalize_utf8, m)?)?;
    m.add_function(wrap_pyfunction!(b64_encode_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(b64_decode, m)?)?;
    m.add_function(wrap_pyfunction!(utf8_is_valid, m)?)?;
    m.add_function(wrap_pyfunction!(decode_utf16, m)?)?;
    m.add_function(wrap_pyfunction!(utf16_is_valid, m)?)?;
    m.add_function(wrap_pyfunction!(json_is_valid, m)?)?;
    m.add_function(wrap_pyfunction!(contains_unescaped, m)?)?;
    m.add_function(wrap_pyfunction!(find_unescaped, m)?)?;
    m.add_function(wrap_pyfunction!(utf8_byte_len, m)?)?;
    m.add_function(wrap_pyfunction!(utf16_byte_len, m)?)?;
    m.add_function(wrap_pyfunction!(detect_encoding, m)?)?;
    m.add_function(wrap_pyfunction!(decode_auto, m)?)?;
    m.add_function(wrap_pyfunction!(diff_opcodes, m)?)?;
    m.add_function(wrap_pyfunction!(diff_opcodes_lines, m)?)?;
    m.add_function(wrap_pyfunction!(find_patterns, m)?)?;
    m.add_function(wrap_pyfunction!(find_patterns_iter, m)?)?;
    m.add_function(wrap_pyfunction!(count_matches, m)?)?;
    m.add_function(wrap_pyfunction!(replace_many, m)?)?;
    m.add_function(wrap_pyfunction!(sentence_bounds, m)?)?;
    m.add_function(wrap_pyfunction!(sentence_bounds_iter, m)?)?;
    m.add_function(wrap_pyfunction!(sentence_count, m)?)?;
    m.add_function(wrap_pyfunction!(word_count, m)?)?;
    m.add_function(wrap_pyfunction!(extract_code_blocks, m)?)?;
    m.add_function(wrap_pyfunction!(strip_code_fences, m)?)?;
    m.add_function(wrap_pyfunction!(dedent, m)?)?;
    m.add_function(wrap_pyfunction!(repair_json, m)?)?;
    m.add_function(wrap_pyfunction!(repair_json_loads, m)?)?;
    m.add_function(wrap_pyfunction!(repair_json_diagnostics, m)?)?;
    m.add_function(wrap_pyfunction!(truncate_to_bounds, m)?)?;
    m.add_function(wrap_pyfunction!(truncate_to_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(truncate_suffix_to_bounds, m)?)?;
    m.add_function(wrap_pyfunction!(truncate_ellipsis, m)?)?;
    m.add_function(wrap_pyfunction!(strip_controls, m)?)?;
    m.add_function(wrap_pyfunction!(strip_unstorable, m)?)?;
    m.add_function(wrap_pyfunction!(scrub_log_text, m)?)?;
    m.add_function(wrap_pyfunction!(scrub_pii, m)?)?;
    m.add_function(wrap_pyfunction!(scrub_pii_report, m)?)?;
    m.add_function(wrap_pyfunction!(scrub_secrets, m)?)?;
    m.add_function(wrap_pyfunction!(scrub_secrets_report, m)?)?;
    m.add_function(wrap_pyfunction!(has_visible_ink, m)?)?;
    m.add_function(wrap_pyfunction!(strip_invisible, m)?)?;
    m.add_function(wrap_pyfunction!(fold_with_offsets, m)?)?;
    m.add_function(wrap_pyfunction!(unfold_spans, m)?)?;
    m.add_class::<FoldedText>()?;
    // The canonical key-family tuple, in the scanner table's order: the
    // single source is `pii_impl::KEY_FAMILY_NAMES`, so the export can
    // never drift from the scanner (and the battery pins the literal).
    m.add(
        "KEY_FAMILIES",
        pyo3::types::PyTuple::new(m.py(), pii_impl::KEY_FAMILY_NAMES)?,
    )?;
    // The `scrub_secrets` rule presets, spelled from the canonical rule
    // names so a caller can pass either the tuple or its `rules=`
    // sequence spelling and get the same selection.
    m.add(
        "SECRET_RULES_DEFAULT",
        pyo3::types::PyTuple::new(m.py(), secret_impl::SECRET_RULES_DEFAULT_NAMES)?,
    )?;
    m.add(
        "SECRET_RULES_ALL",
        pyo3::types::PyTuple::new(m.py(), secret_impl::SECRET_RULES_ALL_NAMES)?,
    )?;
    // The `scrub_log_text` rule presets, same discipline: the published
    // names, so `rules=LOG_RULES_DEFAULT` selects the default set and
    // `LOG_RULES_ALL` adds the nine opt-in lanes: truncated PEM,
    // full/passwordless userinfo, bare and strict bare bearer, bare query
    // credentials, the extended, strict, and api-key header grammars.
    m.add(
        "LOG_RULES_DEFAULT",
        pyo3::types::PyTuple::new(m.py(), scrub_impl::LOG_RULES_DEFAULT_NAMES)?,
    )?;
    m.add(
        "LOG_RULES_ALL",
        pyo3::types::PyTuple::new(m.py(), scrub_impl::LOG_RULES_ALL_NAMES)?,
    )?;
    // The known HTTP authentication scheme table consulted by every auth-header
    // lane for membership and prefix recognition, including default `auth_headers`
    // ambiguity decisions, and used by `auth_headers_extended` and
    // `auth_headers_strict` as the known-scheme set that selects their per-scheme
    // value grammar (a scheme in this table keeps its prefix in every non-strict
    // lane while ambiguous opaque-shaped unknown candidates fail closed), in the
    // scanner's own longest-first order: the single source is
    // `scrub_impl::AUTH_HEADER_SCHEMES`, so the export can never drift from the
    // scanner (and the tests pin the literal against the Rust table).
    m.add(
        "AUTH_HEADER_SCHEMES",
        pyo3::types::PyTuple::new(m.py(), scrub_impl::AUTH_HEADER_SCHEMES)?,
    )?;
    // The `scrub_pii` rule presets, the same discipline: the default set
    // (what `rules=None` selects) as the published tuple, the opt-in
    // structured set alone, and the full preset in canonical pipeline
    // order — each spelled from one literal in `pii_impl`, never
    // re-spelled here.
    m.add(
        "PII_RULES_DEFAULT",
        pyo3::types::PyTuple::new(m.py(), pii_impl::PII_RULES_DEFAULT_NAMES)?,
    )?;
    m.add(
        "PII_RULES_STRUCTURED",
        pyo3::types::PyTuple::new(m.py(), pii_impl::PII_RULES_STRUCTURED_NAMES)?,
    )?;
    m.add(
        "PII_RULES_ALL",
        pyo3::types::PyTuple::new(m.py(), pii_impl::PII_RULES_ALL_NAMES)?,
    )?;
    m.add_function(wrap_pyfunction!(is_grounded, m)?)?;
    m.add_function(wrap_pyfunction!(highlight, m)?)?;
    m.add_function(wrap_pyfunction!(ground_sentences, m)?)?;
    m.add_function(wrap_pyfunction!(grounding_coverage, m)?)?;
    m.add_function(wrap_pyfunction!(grounding_report, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_root, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_diff, m)?)?;
    m.add_function(wrap_pyfunction!(content_hash, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_json_jcs, m)?)?;
    m.add_function(wrap_pyfunction!(md5_hex, m)?)?;
    m.add_function(wrap_pyfunction!(sha1_hex, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_hex, m)?)?;
    m.add_function(wrap_pyfunction!(sha512_hex, m)?)?;
    m.add_function(wrap_pyfunction!(hmac_sha256_hex, m)?)?;
    m.add_function(wrap_pyfunction!(md5_digest, m)?)?;
    m.add_function(wrap_pyfunction!(sha1_digest, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_digest, m)?)?;
    m.add_function(wrap_pyfunction!(sha512_digest, m)?)?;
    m.add_function(wrap_pyfunction!(hmac_sha256_digest, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_cdc, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_text, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_text_iter, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_by_words, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_by_words_iter, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_by_sentences, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_by_sentences_iter, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_by_paragraphs, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_by_paragraphs_iter, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_by_lines, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_by_lines_iter, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_hierarchical, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_markdown, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_to_budget, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_to_offsets, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_overlap_cost, m)?)?;
    m.add_function(wrap_pyfunction!(chunk_quality, m)?)?;
    m.add_function(wrap_pyfunction!(simhash64, m)?)?;
    m.add_function(wrap_pyfunction!(simhash128, m)?)?;
    m.add_function(wrap_pyfunction!(simhash_distance, m)?)?;
    m.add_function(wrap_pyfunction!(shingle_jaccard, m)?)?;
    m.add_function(wrap_pyfunction!(shingle_dice, m)?)?;
    m.add_function(wrap_pyfunction!(dedup_near_dup, m)?)?;
    m.add_function(wrap_pyfunction!(minhash_signature, m)?)?;
    m.add_function(wrap_pyfunction!(minhash_jaccard, m)?)?;
    m.add_function(wrap_pyfunction!(weighted_minhash_signature, m)?)?;
    m.add_function(wrap_pyfunction!(minhash_weighted_jaccard, m)?)?;
    m.add_function(wrap_pyfunction!(lsh_candidates, m)?)?;
    m.add_function(wrap_pyfunction!(lsh_probability, m)?)?;
    m.add_function(wrap_pyfunction!(lsh_threshold, m)?)?;
    m.add_function(wrap_pyfunction!(quote, m)?)?;
    m.add_function(wrap_pyfunction!(quote_plus, m)?)?;
    m.add_function(wrap_pyfunction!(unquote, m)?)?;
    m.add_function(wrap_pyfunction!(unquote_plus, m)?)?;
    m.add_function(wrap_pyfunction!(similarity_ratio, m)?)?;
    m.add_function(wrap_pyfunction!(get_close_matches, m)?)?;
    m.add_function(wrap_pyfunction!(levenshtein, m)?)?;
    m.add_function(wrap_pyfunction!(jaro, m)?)?;
    m.add_function(wrap_pyfunction!(jaro_winkler, m)?)?;
    m.add_function(wrap_pyfunction!(fuzzy_align_tokens, m)?)?;
    m.add_function(wrap_pyfunction!(replace_many_masked, m)?)?;
    m.add_function(wrap_pyfunction!(bm25_rank, m)?)?;
    m.add_function(wrap_pyfunction!(rank_fuse, m)?)?;
    m.add_function(wrap_pyfunction!(score_fuse, m)?)?;
    m.add_function(wrap_pyfunction!(ndcg_at_k, m)?)?;
    m.add_function(wrap_pyfunction!(mrr, m)?)?;
    m.add_function(wrap_pyfunction!(recall_at_k, m)?)?;
    m.add_function(wrap_pyfunction!(precision_at_k, m)?)?;
    m.add_function(wrap_pyfunction!(tf_idf, m)?)?;
    m.add_function(wrap_pyfunction!(apply_pipeline, m)?)?;
    m.add_function(wrap_pyfunction!(soundex, m)?)?;
    m.add_function(wrap_pyfunction!(metaphone, m)?)?;
    m.add_function(wrap_pyfunction!(double_metaphone, m)?)?;
    m.add_function(wrap_pyfunction!(nysiis, m)?)?;
    m.add_function(wrap_pyfunction!(daitch_mokotoff, m)?)?;
    m.add_function(wrap_pyfunction!(refined_soundex, m)?)?;
    m.add_function(wrap_pyfunction!(first_invalid_charset, m)?)?;
    m.add_function(wrap_pyfunction!(first_invalid_offender, m)?)?;
    m.add_function(wrap_pyfunction!(random_string, m)?)?;
    m.add_function(wrap_pyfunction!(random_hex, m)?)?;
    m.add_function(wrap_pyfunction!(random_b62, m)?)?;
    m.add_function(wrap_pyfunction!(random_b64url, m)?)?;
    m.add_function(wrap_pyfunction!(uuid4, m)?)?;
    m.add_function(wrap_pyfunction!(uuid4_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(uuid7, m)?)?;
    m.add_function(wrap_pyfunction!(uuid7_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(uuid7_timestamp_ms, m)?)?;
    m.add_function(wrap_pyfunction!(uuid_version, m)?)?;
    m.add_function(wrap_pyfunction!(uuid_parse, m)?)?;
    m.add_class::<CompiledLemmaDict>()?;
    m.add_class::<CompiledPatterns>()?;
    m.add_class::<CompiledRedactor>()?;
    m.add_class::<CompiledRegex>()?;
    m.add_class::<CompiledKeyMatcher>()?;
    m.add_class::<py::json_repair::JsonRepairer>()?;
    Ok(())
}
