"""The awaitable spellings of tors's large-input functions.

Every tors function releases the GIL for its whole native pass, but
releasing the GIL is not the same as not blocking: a native pass called
directly from a coroutine still occupies that coroutine's own turn on the
event loop for the call's full wall-clock duration (the GIL release lets
other threads make progress; it does not hand control back to the loop).
The fix is a thread hop, and this module ships it pre-wired:
``await tors.aio.tf_idf(corpus)`` runs the native pass in a worker
thread, and the event loop stays responsive for its whole duration.

Which functions, and why only these: thread dispatch through
``asyncio.to_thread`` costs on the order of tens of microseconds, noise
next to a millisecond-or-slower native pass over a real corpus or
document, real overhead next to a microsecond-scale call over a short
string. So the module's surface is the large-input functions, where
the thread-hop cost is reliably negligible: the chunking family
(``chunk_text``, ``chunk_by_words``, ``chunk_by_sentences``,
``chunk_by_paragraphs``, ``chunk_by_lines``, ``chunk_cdc``,
``chunk_hierarchical``, ``chunk_markdown``, ``chunk_to_budget``,
``chunk_to_offsets``, ``chunk_quality``), the retrieval/scoring and
fusion primitives
(``tf_idf``, ``bm25_rank``, ``rank_fuse``, ``score_fuse``,
``ndcg_at_k``, ``mrr``, ``recall_at_k``, ``precision_at_k``), the diff
engine (``diff_opcodes``, ``diff_opcodes_lines``), the batch pipeline
(``apply_pipeline``), the object canonicalization and content-addressing
pair (``canonical_json_jcs``/``content_hash``: a whole-tree walk whose cost
scales with the object's canonical form, tens of milliseconds on a
multi-MiB object), the fuzzy-matching, grounding, near-duplicate,
MinHash/LSH, and JSON-repair families
(``levenshtein``/``jaro``/``jaro_winkler``,
``similarity_ratio``/``get_close_matches``, ``fuzzy_align_tokens``, ``is_grounded``,
``highlight``, ``ground_sentences``/``grounding_coverage``/
``grounding_report``, ``shingle_jaccard``/``shingle_dice``/
``dedup_near_dup``, ``minhash_signature``/
``weighted_minhash_signature``/``lsh_candidates``, and the
``repair_json``/``repair_json_loads``/``repair_json_diagnostics`` trio:
quadratic and linear native passes whose documented measurements reach
seconds and minutes on large inputs), the input-scaling text/byte
pipeline codecs and scrubbers
(``normalize``/``finalize``,
``decode_auto``/``decode_utf8``/``finalize_utf8``/``decode_utf16``,
``b64_encode_bytes``/``b64_decode``,
``truncate_ellipsis``/``truncate_suffix_to_bounds``/``truncate_to_bounds``/
``truncate_to_bytes``,
``strip_accents``, ``strip_controls``, ``strip_unstorable``, ``strip_html_tags``,
``scrub_log_text``, ``scrub_pii``/``scrub_pii_report``,
``scrub_secrets``/``scrub_secrets_report``, the bounds reporters
``word_bounds``/``sentence_bounds``/``grapheme_bounds``, the O(n) document-scale counters
and SimHash fingerprinters ``word_count``/``sentence_count``/
``grapheme_count``/``simhash64``/``simhash128``, the search/replace
family ``find_patterns``/``count_matches``/``replace_many``/
``replace_many_masked``, the code-block family
``extract_code_blocks``/``strip_code_fences``, and the evasion-folding
pair ``strip_invisible``/``fold_with_offsets``: one detached pass over
the whole text that can allocate an output string, and for
``fold_with_offsets`` O(text) offset maps beside it); each a native
call whose cost scales with its input (``scrub_log_text``: the canonical
multi-rule scan chain + splice, repeated over bounded rounds to its fixed
point, under one ``py.detach``), e.g.
``finalize`` over a 12 MiB
document. Exception-size guidance: prefer ``scrub_log_text``'s sync
spelling for short messages/tracebacks that scrub in microseconds, well
under the hop cost. Larger exception texts can be millisecond-scale, so
choose its ``aio`` twin whenever the sync call would materially block the
loop, including large tracebacks and batched aggregates; at MB scale the
hop is noise next to the pass. The fuzzy-metric twins
(``levenshtein``/``jaro``/``jaro_winkler``, the ranking metrics,
``similarity_ratio``/``get_close_matches``) are included for uniformity
and completeness rather than for the hop: at word scale the hop costs
more than the call, at document scale it is noise, and each function's
section in docs/api.md states that per-call cost honestly. Every other
tors function keeps exactly one spelling (the sync one); call it
directly from a coroutine when the input is small. See docs/async.md
for the size guidance in full.

There is no size-based branch inside any wrapper here, and there never
will be: a function that sometimes runs inline and sometimes hops to a
thread depending on its input is unpredictable from the caller's side and
can silently block the loop when the heuristic misjudges. Every function
in this module always dispatches through ``asyncio.to_thread``,
unconditionally. The choice between the sync spelling and this module is
the caller's, made once at the call site, not a runtime guess.

The excluded shapes: the streaming iterator constructors
(``word_bounds_iter`` and siblings, including the chunking family's own
``chunk_text_iter``/``chunk_by_words_iter``/``chunk_by_sentences_iter``/
``chunk_by_paragraphs_iter``/``chunk_by_lines_iter``) are not wrapped,
because an iterator is not an awaitable shape. When a ``list`` is wanted
under asyncio, call the already-wrapped list-returning sibling
(``await tors.aio.word_bounds(...)``, ``await tors.aio.grapheme_bounds(...)``,
which use chunked GIL-yielding marshalling, or ``chunk_text`` and its
siblings). For streaming consumption off the event loop without
materializing a list, run a Python-level loop over the iterator inside one
``asyncio.to_thread(...)`` call, and avoid C-level drains such as
``list(...)`` or ``tuple(...)``, which stay in C without re-entering
bytecode and hold the GIL for the entire drain.

The same "the sync spelling is the surface" rule covers
``tors.JsonRepairer``, deliberately with no aio twin and no per-push
wrapper: a stateful streaming repairer is a sequence of O(chunk) sync
calls (one token, one line, microseconds each), so a ``to_thread`` hop
PER PUSH would cost more than the work on every call (the exact
overhead this module's size guidance exists to prevent), and the
correct async shape is the caller's own: the sync calls sit directly in
the async token loop, or the WHOLE consume loop (not each push) wraps
in one ``asyncio.to_thread`` when the stream is co-scheduled or
CPU-heavy. A whole-text async repair already exists as
``await tors.aio.repair_json(...)``.

The fold family's two predicate/array siblings stay sync-only for the
mirror-image reason: ``has_visible_ink`` normally answers on the first
visible scalar and allocates nothing, and ``unfold_spans`` is O(spans)
index arithmetic over a span list a detector already built, so neither
normally carries a whole-text pass for the hop to hide.
``strip_invisible`` and ``fold_with_offsets`` are the pair that can walk
and allocate the whole text.

The signatures are identical to the sync spellings (pinned by
tests/test_aio.py against the live functions, and the stub ``aio.pyi``
is checked against ``__init__.pyi`` by the same gate); keyword-only
parameters pass through unchanged, including ``lemma_dict`` accepting
either a plain ``dict`` or a ``tors.CompiledLemmaDict``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from functools import wraps
from typing import Any

import tors

__all__: list[str] = []

# The curated large-input subset, named explicitly rather than inferred
# from tors.__all__ by exclusion (see the module docstring for why the
# rest of tors intentionally has no async twin): the chunking family
# (including chunk_markdown and chunk_quality), the retrieval/scoring and
# fusion primitives
# (tf_idf, bm25_rank, rank_fuse, score_fuse, ndcg_at_k, mrr, recall_at_k,
# precision_at_k), the diff engine, the batch pipeline, the object
# canonicalization and content-addressing pair (canonical_json_jcs/
# content_hash: a whole-tree walk whose cost scales with the object's
# canonical form, not with a small argument), the fuzzy-matching,
# grounding (is_grounded, highlight, ground_sentences, grounding_coverage,
# grounding_report), near-duplicate and MinHash/LSH families
# (shingle_jaccard, shingle_dice, dedup_near_dup, minhash_signature,
# weighted_minhash_signature, lsh_candidates), fuzzy_align_tokens (the
# O(query * haystack) semi-global alignment pass, whose exact-match fast path
# is linear), the JSON-repair family
# (quadratic/linear native passes whose docs measure seconds-to-minutes on
# large inputs), and the input-scaling text/byte pipeline codecs and
# scrubbers (normalize/finalize, decode_auto/decode_utf8/finalize_utf8/
# decode_utf16, b64_encode_bytes/b64_decode, all four truncate spellings,
# strip_accents/strip_controls/strip_unstorable/strip_html_tags, scrub_log_text,
# scrub_pii/scrub_pii_report,
# scrub_secrets/scrub_secrets_report,
# word_bounds/sentence_bounds/grapheme_bounds, the O(n) document-scale
# counters and SimHash fingerprinters word_count/sentence_count/
# grapheme_count/simhash64/simhash128, the search/replace family
# find_patterns/count_matches/replace_many/replace_many_masked, the
# code-block family extract_code_blocks/strip_code_fences, and the
# evasion-folding pair strip_invisible/fold_with_offsets): each a native
# call whose cost scales with its input (scrub_log_text: the canonical
# multi-rule scan chain + splice, repeated over bounded rounds to its fixed
# point, under one py.detach), the 12 MiB-document shape this module exists
# for. The excluded set is the calls that finish in microseconds on their
# typical input: the normalization forms, html_unescape (an entity pass over
# a short string; strip_html_tags is wrapped because its typical input is a
# whole HTML document, whose tag/subtree scan dwarfs the hop), quote/unquote,
# the utf8/utf16 validity booleans and
# json_is_valid (whose 1 MiB ceiling scans sub-millisecond, the
# utf8_is_valid class), detect_encoding's guess, the random generators — a block-buffered
# syscall plus sampling/formatting at every realistic token/key size) stay
# sync-only: the thread hop would cost more than the call itself.
_WRAPPED = (
    "apply_pipeline",
    "b64_decode",
    "b64_encode_bytes",
    "bm25_rank",
    "canonical_json_jcs",
    "chunk_by_lines",
    "chunk_by_paragraphs",
    "chunk_by_sentences",
    "chunk_by_words",
    "chunk_cdc",
    "chunk_hierarchical",
    "chunk_markdown",
    "chunk_quality",
    "chunk_text",
    # chunk_to_budget is the one wrapped function with a Python callable
    # inside the native pass, so it is honestly NOT GIL-free: its O(text)
    # native half detaches, then the counter runs back-to-back under a
    # steadily held GIL (no per-callback detach churn), with a periodic
    # detached yield at max(2 * sys.getswitchinterval(), 2 ms) covering
    # counters that never enter the eval loop. The hop keeps that
    # GIL-held stretch off the event loop's own thread; a counter that
    # holds the GIL for one long stretch still blocks the loop for that
    # stretch, exactly as it would inline.
    "chunk_to_budget",
    "chunk_to_offsets",
    "content_hash",
    "count_matches",
    "decode_auto",
    "decode_utf16",
    "decode_utf8",
    "dedup_near_dup",
    "diff_opcodes",
    "diff_opcodes_lines",
    "extract_code_blocks",
    "finalize",
    "finalize_utf8",
    "find_patterns",
    "fold_with_offsets",
    "fuzzy_align_tokens",
    "get_close_matches",
    "grapheme_bounds",
    "grapheme_count",
    "ground_sentences",
    "grounding_coverage",
    "grounding_report",
    "highlight",
    "is_grounded",
    "jaro",
    "jaro_winkler",
    "levenshtein",
    "lsh_candidates",
    "minhash_signature",
    "mrr",
    "ndcg_at_k",
    "normalize",
    "precision_at_k",
    "rank_fuse",
    "recall_at_k",
    "repair_json",
    "repair_json_diagnostics",
    "repair_json_loads",
    "replace_many",
    "replace_many_masked",
    "score_fuse",
    "scrub_log_text",
    "scrub_pii",
    "scrub_pii_report",
    "scrub_secrets",
    "scrub_secrets_report",
    "sentence_bounds",
    "sentence_count",
    "shingle_dice",
    "shingle_jaccard",
    "simhash128",
    "simhash64",
    "similarity_ratio",
    "strip_accents",
    "strip_code_fences",
    "strip_controls",
    "strip_html_tags",
    "strip_invisible",
    "strip_unstorable",
    "tf_idf",
    "truncate_ellipsis",
    "truncate_suffix_to_bounds",
    "truncate_to_bounds",
    "truncate_to_bytes",
    "weighted_minhash_signature",
    "word_bounds",
    "word_count",
)


def _make_async(name: str, fn: Callable[..., Any]) -> Callable[..., Any]:
    # @wraps carries the sync function's name, docstring, and (through
    # __wrapped__) its signature, so inspect on the wrapper reports the
    # sync spelling's parameters exactly (pinned by tests/test_aio.py).
    @wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        return await asyncio.to_thread(fn, *args, **kwargs)

    wrapper.__qualname__ = f"tors.aio.{name}"
    return wrapper


for _name in _WRAPPED:
    _fn = getattr(tors, _name)
    globals()[_name] = _make_async(_name, _fn)
    __all__.append(_name)

__all__.sort()
del _name, _fn
