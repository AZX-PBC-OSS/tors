//! Fast, GIL-free text, document, and retrieval operations for Python, backed
//! by Rust.
//!
//! The pure-Rust paths live in the per-surface `*_impl` modules
//! (`normalize_impl`, `finalize_impl`, `decode_impl`, `b64_impl`, `forms_impl`,
//! `segmentation_impl`, `utf8_impl`, `diff_impl`, `search_impl`, `regex_impl`,
//! `scan_impl`, `truncate_impl`, `controls_impl`, `charset_impl`, `scrub_impl`,
//! `fold_impl`, `hash_impl`, `random_impl`, `pii_impl`, `fuzzy_impl`,
//! `fuzzy_align_impl`, `grounding_impl`, `rank_fusion_impl`,
//! `score_fusion_impl`, `json_valid_impl`, `minhash_impl`, `lsh_impl`,
//! `simhash_impl`, `near_dup_impl`, and `documents_impl` for the document
//! readers). They are public so the Criterion benches drive them directly; the
//! pyo3 wrappers add the argument borrow and return marshalling.
//!
//! # GIL model
//!
//! For input-scaling native work, the Python wrappers release the GIL via
//! `py.detach` (pyo3's rename of `allow_threads`). That is the point of `tors`:
//! Python's `re` and `str` methods never release the GIL regardless of input
//! size, so each such call is one native pass instead of a GIL-hold-bounding
//! chunked walk. Wrappers with an O(1) post-borrow core deliberately stay on
//! the calling thread.
//!
//! The ordinary detached transform leaves argument borrowing and validation,
//! plus return marshalling, under the GIL. Surfaces with additional argument
//! walks or Python callbacks call them out below:
//!
//! - A str argument borrows a zero-copy UTF-8 alias for ASCII or already
//!   cached input; the first non-ASCII call materializes and caches an
//!   O(input) UTF-8 copy under the GIL.
//! - A bytes argument borrows the immutable `bytes` buffer zero-copy.
//! - The return marshalling is O(output). Surfaces whose answer is a single
//!   int, float, bool, or `None` have no marshalling class; list and dict
//!   surfaces build their Python objects under the GIL unless they use the
//!   shared GIL-yielding chunked helpers (`slice_to_list`, `build_list_chunked`)
//!   for large results. Streaming `*_iter` helpers compute their item sequence
//!   under one detach at construction and yield one small tuple per
//!   `__next__`.
//! - The bytes-in functions (`decode_utf8`, `finalize_utf8`, `b64_encode_bytes`,
//!   `utf8_is_valid`, and the bytes-in decoders) add no materialization class.
//!   Strict-decode failures construct their Python exception after the
//!   detached pass; the exception value's `.object` is a copy of the input.
//!   `b64_decode` validates that its str argument is ASCII with a whole-string
//!   linear byte scan before the detach; that scan is cheap relative to the
//!   base64 decode itself and to output marshalling. Non-ASCII input is
//!   rejected on that error path.
//! - The identity-return surfaces (`normalize`, `finalize`, the four forms,
//!   `strip_accents`, `html_unescape`, `strip_html_tags`, and the folding and
//!   redaction shortcuts) return the original Python object on their documented
//!   no-op paths.
//! - `chunk_to_budget` runs its native O(text) half under `py.detach`, then
//!   invokes the caller's token counter under the GIL with a periodic detached
//!   yield so a co-resident event loop stays schedulable; `chunk_to_offsets` is
//!   the GIL-free twin. `utf8_byte_len` deliberately runs without a detach
//!   because its post-borrow core is an O(1) field read and a detach would
//!   bracket no work. `utf16_byte_len` detaches its O(n) byte-class scan.
//! - `content_hash` and `canonical_json_jcs` walk and validate the caller's
//!   object tree under the GIL, then emit the canonical form (and stream its
//!   SHA-256) under one `py.detach`; both walks and emitters are iterative, so
//!   tree depth costs heap rather than stack.
//! - String arguments holding lone surrogates are refused at the borrow with
//!   CPython's own `UnicodeEncodeError`; the total text, redaction, and folding
//!   surfaces neutralize lone surrogates to `U+FFFD` and document their exact
//!   offset behavior.
//!
//! Measured costs, payload sizing, and the caller-side guidance for these
//! surfaces live in `docs/performance.md` and each module's own documentation.
//!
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

#[cfg(all(test, any(feature = "python", feature = "documents")))]
#[path = "../tests/support/counting_alloc.rs"]
pub(crate) mod counting_alloc;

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
/// four standalone forms, `tors.strip_accents`, and `tors.html_unescape`:
/// borrow the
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
