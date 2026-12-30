# Async use

Releasing the GIL is not the same as not blocking. A native pass called
directly from a coroutine still occupies that coroutine's own turn on the
event loop for the call's full wall-clock duration. `tors.aio` is the
pre-wired fix for the functions where that matters:

```python
import tors.aio  # the facade is its own module, imported explicitly

corpus = ["the quick brown fox jumps over the lazy dog"]
await tors.aio.tf_idf(corpus)
```

The `await tors.aio.tf_idf(corpus)` call runs the native pass in a worker
thread via `asyncio.to_thread`, and the event loop stays responsive for
the whole call.

It covers the large-input functions: the chunking family (`chunk_text`,
`chunk_by_words`, `chunk_by_sentences`, `chunk_by_paragraphs`,
`chunk_by_lines`, `chunk_cdc`, `chunk_hierarchical`, `chunk_markdown`,
`chunk_to_budget`, `chunk_to_offsets`), `tf_idf`, `bm25_rank`, the
rank-fusion family
(`rank_fuse`, `ndcg_at_k`, `mrr`, `recall_at_k`, `precision_at_k`; the
fusion/membership walks over large rankings are interpreter-side hashing, so
the worker thread buys their detached arithmetic plus the caller's
concurrency shape, and the measured GIL bands in test_gil_release.py carry
the honest residue) and its score-space sibling `score_fuse` (the same walk
class, one score extraction per entry heavier; same honest residue),
`diff_opcodes`, `diff_opcodes_lines`, `apply_pipeline`, the MinHash/LSH
family (`minhash_signature`, `weighted_minhash_signature`,
`lsh_candidates`), `highlight` (the grounding pass is linear in the chunk
with the DP capped, but a 2k-token chunk already measures ~1 ms —
thread-hop territory), the grounding pair `ground_sentences`/
`grounding_coverage` plus the grounding-report composition
`grounding_report` (linear in sentences x sources, document scale is its
home input), the chunk-quality metrics `chunk_quality` (linear in the text;
`chunk_overlap_cost` is deliberately absent, pure float arithmetic, the
random-generators' exclusion class), the `normalize`/`finalize` pipeline
pair, the object canonicalization and hashing pair
`canonical_json_jcs`/`content_hash` (both `content_hash` specs), the
`decode_auto`/`decode_utf8`/`finalize_utf8`/`decode_utf16`/
`b64_encode_bytes`/`b64_decode` byte codecs, the fuzzy-matching, near-duplicate, and
JSON-repair families (`levenshtein`/`jaro`/`jaro_winkler`,
`similarity_ratio`/`get_close_matches`, `fuzzy_align_tokens`,
`is_grounded`, `shingle_jaccard`/
`shingle_dice`/`dedup_near_dup` — the O(n²)-worst-case pair sweep the
near-dup docs pin — and the `repair_json`/`repair_json_loads`/
`repair_json_diagnostics` trio: quadratic and linear native passes whose
documented measurements reach seconds and minutes on large inputs, exactly
the calls that starve a loop un-wrapped), the truncate family
(`truncate_ellipsis`, `truncate_suffix_to_bounds`, `truncate_to_bounds`,
`truncate_to_bytes`), the search/replace family
(`find_patterns`, `count_matches`, `replace_many`, `replace_many_masked`),
the code-block family (`extract_code_blocks`, `strip_code_fences`), the
text sanitizers and HTML extraction (`strip_controls`, `strip_accents`,
`strip_unstorable`, `strip_html_tags`), the five redaction scrubbers
(`scrub_log_text`, `scrub_pii`, `scrub_secrets`, `scrub_pii_report`,
`scrub_secrets_report` — `scrub_log_text` runs its whole chain to a bounded
fixed point inside the one detached transform, failing closed to `"***"` if
the value is still changing when the round cap is reached; all five take
`max_input_chars`, with `scrub_log_text`, `scrub_pii`, and `scrub_secrets`
also taking `on_limit_exceeded`/`overflow_replacement` and the two `_report`
twins taking `max_input_chars` alone, exactly as their sync spellings do. An
oversized call still runs in the worker thread, but it is refused or answered
fail-closed before the text is borrowed or copied into Rust: the cap comes
from the `str`'s own length), the
evasion-folding pair
`strip_invisible`/`fold_with_offsets` (one detached pass that can allocate
the whole folded output, plus the O(text) offset maps beside it), the
bounds reporters `sentence_bounds` (plain list marshalling: sentences are
far sparser than words, so its O(sentences) construction sits well inside the
shared budgets; see performance.md) and `word_bounds`/`grapheme_bounds`
(large lists are built in chunks that periodically release the
GIL, keeping the loop responsive while the list is built; the
caller-side teardown of a dropped list is in performance.md),
and the O(n)
document-scale counters and SimHash fingerprinters (`word_count`,
`sentence_count`, `grapheme_count`, `simhash64`, `simhash128`). The
canonicalization pair is wrapped for its detached tail: the GIL-held walk
is one part of the wall, and the canonical-form emission plus SHA-256 run
under one `py.detach`, so on a large object tree (the existing 12 MiB
GIL measurements in `tests/test_gil_release.py`) the await keeps the loop
responsive during that detached tail. The walk still holds the GIL and can
produce heartbeat gaps, which those measurements report. A tiny dict
canonicalizes in microseconds; call the sync spelling directly there.
Thread dispatch costs on the order of
tens of microseconds: noise next to a millisecond-or-slower native pass over a
real corpus or document, real overhead next to a microsecond-scale call over a
short string. The fuzzy-metric twins (`levenshtein`/`jaro`/
`jaro_winkler`, the ranking metrics, `similarity_ratio`/
`get_close_matches`) are included for uniformity and completeness
rather than for the hop, while `fuzzy_align_tokens` evaluates `O(m * n)`
token-DP cells (plus memoized per-pair character distance when
`token_threshold < 1.0`) on its full DP path (its exact-match fast path is
`O(n + m)`), so a short token pair is a microsecond
call the hop outruns and a document-scale haystack with a multi-token query
is the shape the twin exists for; the five O(n) counter and SimHash twins
(`word_count`, `sentence_count`, `grapheme_count`, `simhash64`, `simhash128`)
are likewise included for document-scale inputs — on short strings their sync
spellings finish in sub-microsecond time where the thread hop dominates, while
at megabyte scale the detached scan justifies the hop; each one's section in
api.md states the per-call cost honestly. Exception-size guidance: prefer `scrub_log_text`'s
sync spelling for short messages/tracebacks that scrub in microseconds, well
under the hop cost. Larger exception texts can be millisecond-scale, so
choose its `aio` twin whenever the sync call would materially block the loop,
including large tracebacks and batched aggregates; at MB scale the hop is
noise next to the pass.

`strip_unstorable` is wrapped for the same input-scaling reason: it deletes
`U+0000` and lone UTF-16 surrogates in one pass, which makes a value safe for a
PostgreSQL `text`/`varchar` column or a `jsonb` string value. It is not a JSON
escaper; [the API reference](api.md#torsstrip_unstorable) has the contract in
full.

Wrapping every export would make the small, common calls slower
through this module than through the plain sync spelling, for no benefit, so
the rest of `tors` keeps exactly one spelling: call it directly from a
coroutine when the input is small enough that the whole thing finishes in
microseconds.

There is no size-based branch inside any wrapper, and there never will be: a
function that sometimes runs inline and sometimes hops to a thread depending
on its input is unpredictable from the caller's side and can silently block
the loop when the heuristic misjudges. Every function in `tors.aio` dispatches
through `asyncio.to_thread` unconditionally; the choice between the sync
spelling and `tors.aio` is the caller's, made once at the call site, not a
runtime guess. `tests/test_aio.py` pins this structurally (no branch in the
wrapper body) as well as behaviorally (a heartbeat coroutine keeps ticking
with worst gaps well under the call's own wall during a large `diff_opcodes`
await), and pins the covered set against `tors.aio._WRAPPED`: the curated
list is the contract, and the families it names are the input-scaling set
it covers — the chunking, fuzzy-matching, near-duplicate, and JSON-repair
families
(minutes-scale calls most need the thread hop), the object
canonicalization and hashing pair (`canonical_json_jcs`,
`content_hash`), the search/replace family
(`find_patterns`, `count_matches`, `replace_many`,
`replace_many_masked`), the code-block family (`extract_code_blocks`,
`strip_code_fences`), the bounds reporters (`word_bounds`,
`sentence_bounds`, `grapheme_bounds`), and the O(n) document-scale
counters/fingerprinters
(`word_count`, `sentence_count`, `grapheme_count`, `simhash64`,
`simhash128`) — the whole surface is wrapped now, so a consumer
never hand-rolls the `asyncio.to_thread` spelling for a batch call.

The streaming iterator constructors (`word_bounds_iter`,
`sentence_bounds_iter`, `grapheme_bounds_iter`, and the chunking family's own
`chunk_text_iter`/`chunk_by_words_iter`/
`chunk_by_sentences_iter`/`chunk_by_paragraphs_iter`/`chunk_by_lines_iter`)
have no async twin: an iterator is not an awaitable shape. When a `list` is
wanted off the event loop, call the already-wrapped list-returning sibling
(`await tors.aio.word_bounds(...)` or `await tors.aio.grapheme_bounds(...)`,
which use chunked GIL-yielding marshalling, or the chunking family's list
twins; `chunk_markdown` also uses chunked GIL-yielding marshalling). For
streaming consumption off the event loop without materializing a
list, run a Python-level loop over the iterator inside one
`asyncio.to_thread(...)` call, and avoid C-level drains such as `list(...)` or
`tuple(...)`, which stay in C without re-entering bytecode and hold the GIL for
the entire drain. Signatures are identical to the sync spellings, pinned by
`tests/test_aio.py`; the stub `aio.pyi` is generated by `tools/gen_aio_stub.py`.

The random-generation family (`random_string`, `random_hex`, `random_b62`,
`random_b64url`, `uuid4`, `uuid7`) has no async twin either: every generator
is a fast CPU/syscall call — a block-buffered getrandom draw plus
sampling/formatting, microseconds at real token/key sizes — not the
detached-transform input class this module exists for. A thread hop would
cost more than the call at every realistic size; call them directly from a
coroutine.

The documents payload is the other module with an async surface of its own:
`tors.documents.aio` wraps that surface's twenty-five functions (the conversion
pair, the PDF family including `pdf_outlines` and `pdf_form_fields`, the page
and structure probes, the embedded-image placement extractor
`document_images`, `html_title`/`html_extract`/`html_links`, the cross-page
running-furniture detector `detect_page_furniture`, and the two metadata
entries `sniff` and `has_macros`), each
an unconditional `asyncio.to_thread` over the typed wrapper in
`tors_documents`. The native WebVTT/SRT transcript surface (`Format.VTT`,
`Format.SRT`, `VttStructure`, `VttCue`) rides those same wrapped
`document_structure`, `to_markdown`, and `to_text` spellings, so it adds no
separate async function. The conversion and probe entries scale with document size;
for `sniff` and `has_macros`, the `path=` lane opens a file and seeks through
container metadata while the `data=` lane is a bounded in-memory pass wrapped
for surface symmetry (on small in-memory payloads the thread hop can exceed
the native pass, so call the sync spellings directly in tight in-memory
loops). It also carries the reusable PDF handle's awaitable form:
`AsyncPdfDocument`, whose `open` and fifteen engine-backed reads (including
`outlines()` and `form_fields()`) hop to a thread while `closed` and
`page_count` stay synchronous `O(1)` properties and
`security()` is the cached snapshot, plus `open_pdf(...)` as its async context
manager. The PDF family's awaitable `pdf_outlines` and `pdf_form_fields`,
and the handle's `await doc.outlines()` / `await doc.form_fields()`, follow
the same unconditional thread-hop rule. Cancelling any of these awaitables
detaches the await only; it does not interrupt the in-flight native work on
the executor thread. See [`tors.documents.aio`](api.md#torsdocumentsaio) for
the full cancellation semantics and their executor-pool cost. The furniture
detector's `strip` has no awaitable spelling (a sync in-memory pass over
strings the report was built from), so a coroutine that strips pairs the
two hops: `report = await tors.documents.aio.detect_page_furniture(pages)`,
then `await asyncio.to_thread(report.strip, pages)`.

The fold family's other two members stay sync for the mirror-image reason:
`has_visible_ink` normally answers on the first visible scalar and allocates
nothing, and `unfold_spans` is O(spans) index arithmetic over a span list the
caller already built — neither normally carries a whole-text pass for the hop
to hide. `unfold_spans` caps input batches at 2,000,000 spans (`ValueError`
past the cap), runs its span mapping detached under `py.detach`, and releases
the GIL once per ~7ms on large input and output batches so concurrent threads
stay responsive; keep inline span lists modest, or hop to a thread
(`await asyncio.to_thread(...)`) when a large span list must not occupy a
coroutine's turn on the event loop.
