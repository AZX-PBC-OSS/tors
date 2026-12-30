# tors

Fast, GIL-free text and document operations for Python, backed by Rust:
normalization, Unicode segmentation, diffing, fuzzy and phonetic matching,
multi-pattern search and redaction, chunking, and lightweight retrieval
(TF-IDF, BM25, SimHash, Merkle integrity). An optional extra adds
cross-format document extraction (PDF, Office, Outlook `.msg`, RTF/ODF/EPUB,
CSV, WebVTT/SRT, and HTML to markdown or plain text, plus PDF outline/bookmark
and AcroForm field extraction). In the spirit of `orjson` for JSON or
`polars` for dataframes.

Full documentation lives at
[azx-pbc-oss.github.io/tors](https://azx-pbc-oss.github.io/tors/) and in
[`docs/`](docs/) in this repo: the [API reference](docs/api.md),
[Documents](docs/documents.md), [Node and Bun (WASM)](docs/wasm.md),
[Performance](docs/performance.md),
[Async use](docs/async.md), [Design and scope](docs/design.md),
[Dependencies and licensing](docs/dependencies.md), and four worked
[recipes](docs/recipe-ingest.md).

## Why

Python's `re` module and `str` methods never release the GIL, no matter how
large the input is: a multi-megabyte text transform runs as one long GIL-held
call that stalls every other thread and the asyncio event loop for its whole
duration. `tors` does the same kind of transform as a single native Rust pass,
wrapped in `py.detach` (PyO3's GIL-release call) for the entire computation,
so the GIL is free for the rest of your program while it runs.

That covers the functions with a stdlib equivalent (`normalize`'s pipeline
mirrors `unicodedata.normalize` + a few `re.sub` calls; `quote`/`unquote`
mirror `urllib.parse`; `b64_encode_bytes`/`b64_decode` mirror `base64`; the
one-shot hashing family mirrors `hashlib`/`hmac`; the random-generation
family mirrors `secrets`/`uuid`). Where
the stdlib has no equivalent at all (Unicode text segmentation: grapheme
clusters, word and sentence boundaries; leftmost-longest multi-pattern search;
edit-distance and phonetic matching; content-defined chunking; SimHash
near-duplicate detection; Merkle tree integrity; encoding detection), `tors`
supplies it over maintained Rust crates, GIL-released the same way, so async
services and threaded pipelines don't pay a blocking tax for text work.

GIL-release is not the same as free-threaded-build support: `tors` wheels
target the standard CPython ABI (`cp310-abi3`), which a free-threaded
3.13t interpreter cannot load — free-threaded support starts at 3.14t
(source build; PyO3's floor), and GIL-release is what makes that floor
irrelevant for the standard build: the GIL is already free for the rest
of your program on every CPython `tors` installs into.

## Install

`tors` requires Python 3.12 or newer.

```sh
pip install tors
```

Building from source (a Rust toolchain and [maturin](https://www.maturin.rs/)):

```sh
pip install maturin
maturin develop --release
```

The document-extraction surface is a second wheel behind an extra:
`pip install "tors[documents]"`. From a checkout,
`uv sync --locked --extra documents` builds and installs the payload wheel
from this tree. See [Documents](docs/documents.md).

The underlying Rust crate is also on crates.io, published separately as
`tors-core` (the plain `tors` name belongs to an unrelated, dormant crate).
`cargo add tors-core`, then `use tors::...` in code: `[lib] name` in
`Cargo.toml` keeps the importable crate name `tors` regardless of the
published package name.

### Cargo features

`tors-core` exposes one additive feature graph. `full` is the complete
pure-Rust library (the default base of the Python build); `python` adds the
PyO3 binding layer; `documents` adds the document-format engines; and
`redaction,utf16` is the lean WASM-safe graph. `fold` builds the folding API
standalone on `unicode-normalization`, and the per-surface features
(`encoding`, `utf16`, `search`, `regex`, `phonetic`, `random`, `hashing`,
`json`, `diff`, `fuzzy`, `grounding`, `normalize`, `chunk`, `chunk-quality`,
`retrieval`) let a Rust consumer take only the surface and dependency
cluster it needs. (`phonetic` keeps `rphonetic`, so it pulls the `regex` crate
transitively.)

### Node and Bun

The redaction, secret/PII scrubbing, and folding cores are OS-free Rust, so
they also compile to WebAssembly: `@azx-pbc/tors` (npm) gives Node (>= 22) and
Bun (>= 1.2) the same rules, digests, and error semantics as the Python
scrubbers, with UTF-16 offsets. See [Node and Bun (WASM)](docs/wasm.md).

### Pyodide / WebAssembly

The Rust cores are OS-free, so `tors` also builds for
[Pyodide](https://pyodide.org) as a PEP 783 `pyemscripten` wheel: the
abi3-py310 story carries over unchanged, so one wheel covers every Pyodide
Python >= 3.12. The `WASM` workflow builds it on every push (artifact only;
publishing to PyPI's Emscripten platform is not wired up). To build one
locally:

```sh
rustup target add wasm32-unknown-emscripten
uvx --python 3.14 --from pyodide-build pyodide build . -o dist
```

The driving interpreter matters: Python 3.14 targets Pyodide 314.x /
`pyemscripten_2026_0` with a stable Rust toolchain; driving from 3.13 pins a
Rust nightly older than this crate's MSRV. SIMD-dependent dependencies
(base64, simdutf8, memchr, aho-corasick) compile their scalar fallbacks for
wasm; the extension has been smoke-tested (import + representative calls
across every core family) in Pyodide under node.

## Quickstart

```python
import tors

tors.normalize("line one  \n\n\n\nline two\r\n")
# 'line one\n\nline two'

tors.finalize("line one  \n\n\n\nline two\r\n")
# ('line one\n\nline two', 'e986ba083c7c1a9361143d2d8ccd8477d1d5eeef8b94b67c6ad4693f8f7b942a')

tors.diff_opcodes_lines("l1\nl2\nl3\n", "l1\nX\nl3\nl4\n")
# [("equal", 0, 1, 0, 1), ("replace", 1, 2, 1, 2), ("equal", 2, 3, 2, 3),
#  ("insert", 3, 3, 3, 4)]
```

```python
thread = (
    "Ana: kickoff at nine.\n"
    "Ben: We briefed the U.S. team on the numbers. They asked for a follow-up.\n"
    "Ana: done."
)
chunks = tors.chunk_hierarchical(thread, 40, ["\n", None])
# [(0, 21), (22, 59), (59, 95), (96, 106)]

[thread[s:e] for s, e in chunks]
# ['Ana: kickoff at nine.',
#  'Ben: We briefed the U.S. team on the ',
#  'numbers. They asked for a follow-up.',
#  'Ana: done.']
```

```python
corpus = [
    "the quick brown fox jumps over the lazy dog",
    "a lazy cat sleeps all day",
    "the fox and the dog are friends",
]
tors.bm25_rank("quick fox", corpus)
# [(0, 1.3162195220480066), (2, 0.4798180901812613), (1, 0.0)]
```

All of these run against the built extension; the output above is what they
actually return.

## What's inside

147 functions, ten helper classes, and fourteen pinned constants (five
charset alphabets, the key-family tuple, the auth-header scheme table, and
seven redaction rule presets),
grouped by what they do; the `documents` extra adds twenty-five document-extraction
functions, the reusable `PdfDocument` handle, and its own helper types,
including `PdfOutlineItem`, `PdfFormWidget`, and `PdfFormField` for PDF
outline/bookmark and AcroForm field extraction, `HtmlLink` and
`HtmlLinksResult` for clickable HTML link extraction, and `DocumentImage` and
`DocumentImagesResult` for embedded image placement extraction. Full signatures, argument contracts, and
edge cases are in the [API reference](docs/api.md). The three scrubbers
(`scrub_log_text`, `scrub_pii`, `scrub_secrets`) and the two `_report` twins
take the same `max_input_chars` cap as `CompiledRedactor`, and the three scrubs
take the same `on_limit_exceeded`/`overflow_replacement` policy, so a bounded call
refuses or answers fail-closed without ever reading an oversized text.
`CompiledKeyMatcher` takes the same `max_input_chars` cap with its own
`on_limit_exceeded` words (`"throw"` refuses, `"match"` fails closed for
`is_sensitive` only), so an oversized key is answered without scanning or
borrowing it.

| family | functions |
|---|---|
| Unicode normalization & forms | `normalize`, `finalize`, `nfc`/`nfd`/`nfkc`/`nfkd`, `strip_accents`, `html_unescape`, `strip_html_tags`, `strip_controls`, `strip_unstorable` |
| Evasion-resistant folding | `has_visible_ink`, `strip_invisible`, `fold_with_offsets`, `unfold_spans`, `FoldedText` |
| Contact, credential & structured-PII scrub | `scrub_pii`(+`_report`), `KEY_FAMILIES`, `PII_RULES_DEFAULT`/`PII_RULES_STRUCTURED`/`PII_RULES_ALL` |
| Secret-token scrub | `scrub_secrets`(+`_report`), `SECRET_RULES_DEFAULT`/`SECRET_RULES_ALL` |
| Custom compiled redaction | `CompiledRedactor` (`Rule.literals` and namespace presets), `CompiledKeyMatcher`, `Rule`, `Seg`, `Replace` |
| UTF-8 / UTF-16 / UTF-32 / base64 codecs | `decode_auto`, `decode_utf8`, `finalize_utf8`, `utf8_is_valid`, `decode_utf16`, `utf16_is_valid`, `b64_encode_bytes`, `b64_decode`, `detect_encoding` |
| Hashing & request signing | `md5_hex`, `sha1_hex`, `sha256_hex`, `sha512_hex`, `hmac_sha256_hex` + raw-digest `_digest` twins (md5/sha1: checksum/legacy-interop only, broken for security since the 2000s — never signatures, certificates, or passwords) |
| Random generation (keys, tokens, ids) | `random_string`, `random_hex`, `random_b62`, `random_b64url`, `uuid4`(+`_bytes`), `uuid7`(+`_bytes`) |
| Text segmentation (UAX #29) | `grapheme_count`, `grapheme_bounds`(+`_iter`), `word_bounds`(+`_iter`), `word_count`, `sentence_bounds`(+`_iter`), `sentence_count` |
| Diffing (`difflib`-compatible) | `diff_opcodes`, `diff_opcodes_lines` |
| Fuzzy & phonetic matching | `similarity_ratio`, `get_close_matches`, `levenshtein`, `jaro`, `jaro_winkler`, `fuzzy_align_tokens`, `soundex`, `metaphone`, `double_metaphone`, `nysiis`, `daitch_mokotoff`, `refined_soundex` |
| Multi-pattern search & log redaction | `find_patterns`(+`_iter`), `count_matches`, `replace_many`, `replace_many_masked`, `scrub_log_text` (twenty named rules: the eleven high-precision defaults plus the opt-in `pem_key_truncated`, `uri_userinfo_full`, `bare_bearer`, `bare_bearer_strict`, `uri_query_creds_bare`, `auth_headers_extended`, `auth_headers_strict`, `api_key_headers`, and `uri_userinfo_passwordless` lanes), `LOG_RULES_DEFAULT`/`LOG_RULES_ALL`/`AUTH_HEADER_SCHEMES`, `CompiledPatterns` (including `CompiledPatterns.replace_all`) |
| Compiled regex (linear time, ReDoS-proof) | `CompiledRegex`: one caller-supplied pattern compiled once, with `is_match`, `search`, `find_spans`, and literal `replace_all` over Python `str` indices |
| Escape-parity byte scan | `contains_unescaped`, `find_unescaped` |
| JSON validity gate (parse-and-discard) | `json_is_valid` |
| Byte lengths without the encode copy | `utf8_byte_len`, `utf16_byte_len` |
| Batch charset validation | `first_invalid_charset`, `first_invalid_offender` (the same scan's offender detail — item index, codepoint position, character — for rejection messages), `CHARSET_B62`/`_B64URL`/`_HEX_LOWER`/`_HEX_UPPER`/`_HEX_MIXED` (pinned alphabets that pair with the validator as data) |
| Markdown / code-fence extraction | `extract_code_blocks`, `strip_code_fences`, `dedent` |
| JSON repair (json_repair port) | `repair_json`, `repair_json_loads`, `repair_json_diagnostics`, `JsonRepairer` |
| Truncation & lexical grounding | `truncate_to_bounds`, `truncate_to_bytes`, `truncate_suffix_to_bounds`, `truncate_ellipsis`, `is_grounded`, `highlight`, `ground_sentences`, `grounding_coverage`, `grounding_report` (per-sentence verdicts + aggregate, the lexical Grounded-in-Context shape) |
| URL encoding | `quote`, `quote_plus`, `unquote`, `unquote_plus` |
| Text chunking | `chunk_cdc`, `chunk_text`(+`_iter`), `chunk_by_words`/`_sentences`/`_paragraphs`/`_lines`(+`_iter`), `chunk_hierarchical`, `chunk_markdown` (section-aware Markdown into offset-only `MarkdownChunk` dicts), `chunk_to_budget`, `chunk_to_offsets`, `chunk_overlap_cost` (the 1/(1-overlap) index-inflation factor), `chunk_quality` (integrity + cohesion, the LREC 2026 adaptive-chunking metrics) |
| Rank fusion & IR metrics | `rank_fuse` (Reciprocal Rank Fusion, Cormack/Clarke/Büttcher SIGIR 2009, ranks only, never raw scores, optional per-list weights: weighted RRF), `score_fuse` (score-based fusion over (id, score) pairs: `combmnz` (Fox & Shaw TREC-2 1994, CombSUM × the containing-list count), `borda` (rank-based counts), `linear` (Elasticsearch's linear retriever); optional per-list weights, first-appearance tie-break), `ndcg_at_k` (Järvelin & Kekäläinen TOIS 2002), `mrr`, `recall_at_k`, `precision_at_k` |
| Information retrieval & integrity | `tf_idf`, `bm25_rank`, `simhash64`, `simhash128`, `minhash_signature` (classic k-permutation or SuperMinHash engine, optional b-bit compression), `minhash_jaccard`, `weighted_minhash_signature` (Consistent Weighted Sampling over token counts), `minhash_weighted_jaccard`, `merkle_root`, `merkle_diff`, `content_hash` (the stdlib-compatible or RFC 8785/JCS canonical form), `canonical_json_jcs` |
| Near-duplicate detection & dedup | `simhash_distance`, `shingle_jaccard`, `shingle_dice`, `dedup_near_dup` (greedy keep-first over small candidate sets), `lsh_candidates`/`lsh_probability`/`lsh_threshold` (stateless MinHash banding over `minhash_signature` output; no persistent LSH index) |
| UUIDv7 field operations | `uuid7_timestamp_ms`, `uuid_version`, `uuid_parse` |
| Text-processing pipelines | `apply_pipeline`, `CompiledLemmaDict` |
| Document-format extraction (`tors.documents`) | `to_markdown`, `to_text`, `html_title`, `html_extract`, `html_links`, `sniff`, `has_macros`, `pdf_extract`, `pdf_page_count`, `pdf_classify`, `pdf_link_uris`, `pdf_outlines` (bookmarks), `pdf_form_fields` (AcroForm fields and widgets), `pdf_page_labels`, `pdf_page_markdown`, `pdf_page_text`, `pdf_security`, `page_geometry`, `page_layout`, `page_tables`, `page_images`, `page_text_chars`, `document_structure`, `document_images`, `detect_page_furniture` (cross-page running headers and footers), and the reusable `PdfDocument` handle |

## Highlights

- **GIL release on every call.** 12 MiB of prose through `tors.finalize` in a
  background thread holds the event loop's worst heartbeat gap to 10-14 ms;
  the pure-Python equivalent holds it for 92-108 ms. (The one exception:
  `utf8_byte_len` deliberately does not detach — its whole body is the
  borrow, and a detach bracketing no work starves a co-resident loop's
  heartbeat; see [API reference](docs/api.md). `tors.chunk_to_budget` is the
  other shape: it calls your Python `token_counter` under the GIL between
  detached native passes, with a periodic yield at twice the interpreter's
  switch interval, so a slow counter blocks the loop for its own duration;
  `tors.chunk_to_offsets` is its GIL-free twin.) Full measured tables:
  [Performance](docs/performance.md).
- **Async where it matters.** `tors.aio` wraps exactly the large-input
  functions in `asyncio.to_thread`, unconditionally, with no size-based
  branch; everything else keeps one sync spelling. Details:
  [Async use](docs/async.md).
- **Stateless by design.** No pipeline objects, no caches, no handles to
  manage; the build-once `CompiledLemmaDict`, `CompiledPatterns`,
  `CompiledRegex`, `CompiledRedactor`/`CompiledKeyMatcher` handles, the
  single-stream `JsonRepairer`, and the reusable `PdfDocument` handle are
  the measured exceptions, and the scope cuts (no bundled lemma data, no
  search index) are decisions, not
  oversights. Details: [Design and scope](docs/design.md).
- **Permissive-only dependency tree**, machine-checked by `cargo deny` on
  every push. The full table and license accounting:
  [Dependencies and licensing](docs/dependencies.md).

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for setup, the pre-PR checklist
(tests, clippy, fmt, ruff, the license gate), fuzzing, release process, and
commit-message conventions. For security vulnerabilities, see
[`SECURITY.md`](SECURITY.md) instead of filing a public issue.
