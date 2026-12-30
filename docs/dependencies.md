# Dependencies and licensing

The license gate is `cargo deny --all-features --locked check licenses
advisories bans sources` (`make deny`; the same four checks run in CI's lint
job and in `make lint`). The allowlist in `deny.toml` is
permissive-only: MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, plus six
documented additions, all permissive grants inside the gate's intent:

- `Apache-2.0 WITH LLVM-exception` (target-lexicon, a pyo3 build dependency:
  the LLVM-exception *removes* attribution obligations from Apache-2.0)
- `Unicode-3.0` (unicode-ident, the permissive license the Unicode Consortium
  publishes the UCD data under)
- `0BSD` (enum-iterator/enum-iterator-derive, `soundex`/`metaphone`'s
  `rphonetic` dependency's own dependencies: the BSD Zero Clause License is
  OSI-approved and public-domain-equivalent, strictly more permissive than
  plain MIT)
- `MIT-0` (borrow-or-share, a fluent-uri dependency pulled in by the
  jsonschema crate's `referencing` $ref machinery, the json_repair port's
  validation engine: MIT No Attribution is plain MIT with the attribution
  obligation removed, the same family as 0BSD; recorded in `deny.toml`)
- `CC0-1.0` (tiny-keccak, reached through html-to-markdown-rs's
  `compile-time-rng` ahash feature → const-random → const-random-macro: a
  public-domain dedication with an unconditional permissive fallback license,
  and not in the base graph)
- `NCSA` (libfuzzer-sys, `(MIT OR Apache-2.0) AND NCSA`: the AND conjunct is
  LLVM's embedded libFuzzer C++ sources under the University of
  Illinois/NCSA Open Source License — LLVM's own license, a BSD-style
  permissive grant; caught the first time the fuzz crate's own lock was
  deny-gated)

No GPL/LGPL/AGPL/MPL, no unlicensed. Dual/tri-licensed crates are consumed via
an allowed branch: notably r-efi (a getrandom dependency, dev tree only)
offers `LGPL-2.1-or-later` as one branch of `MIT OR Apache-2.0 OR
LGPL-2.1-or-later`; tors consumes it under MIT/Apache and the LGPL branch is
never elected, which is exactly what cargo-deny's SPDX expression evaluation
verifies.

## Direct dependencies

The full transitive closure is machine-checked by the gate; the dev tree
(criterion and friends) is included in the check.

Every base crate below is an optional dependency enabled by one or more cargo
features (`Cargo.toml`'s `[features]`, `src/lib.rs`'s "Cargo features"
section): `redaction` enables memchr/anstyle-parse/sha2/const-hex/aho-corasick;
`fold` enables unicode-normalization; `encoding` enables base64/chardetng/
encoding_rs/simdutf8/memchr and depends on `utf16`; `search` enables aho-corasick/
memchr and `regex` enables regex; `phonetic` enables rphonetic (which
transitively pulls regex); `random` enables
rand/rand_chacha/rand_core/uuid; `hashing` enables hmac/md-5/sha1/sha2/const-hex/
rs_merkle; `json` enables jsonschema/serde_json/jiff/regex/ryu-js/sha2/const-hex/
memchr and depends on `fuzzy`; `diff` enables memchr/similar; `grounding` enables
similar/memchr/unicode-normalization/unicode-segmentation and depends on `diff`;
`normalize` enables memchr/sha2/const-hex and depends on `fold`; `chunk` enables
fastcdc/memchr/unicode-segmentation; `retrieval` enables rust-stemmers/twox-hash/
unicode-normalization/unicode-segmentation; `chunk-quality` depends on
`grounding` and `retrieval`; `python` enables pyo3; and `documents` enables the
four third-party format engines plus the main-content extractor `legible`, the
URL resolver `url`, `html5ever`, `flate2`, `cfb`, `crc32fast`, `encoding_rs`,
`chardetng`, `simdutf8`, `sha2`, `const-hex`, `jiff`, `memchr`, `quick-xml`,
`data-url`, `imagesize`, and `unicode-properties`. `full` is the additive union
of every base surface feature, so selecting it keeps the same complete
pure-Rust graph as before. `simdutf8`, `sha2`, and `const-hex` are enabled by
both base surfaces and `documents`, adding zero new crates. That split makes
`redaction,utf16` (and `redaction,fold,utf16`, the graph the WASM binding
ships) a WASM-safe pure-Rust graph, and lets `encoding`, `random`, `search`,
and the other regex-free per-surface features build without the JSON, regex,
or Python clusters. `phonetic` excludes the JSON, Python, and document clusters
too, but keeps `rphonetic` and therefore pulls `regex` transitively. The
mapping above names each crate's enabling feature(s); the
engine and documents companion rows also name it in the `*(optional, ...)*`
marks. Every normal-dependency row is optional today. The `*(dev)*` rows
remain non-optional within the host-only test/bench dependency table.

| crate | version | license | role |
|---|---|---|---|
| pyo3 | 0.30.1 | MIT OR Apache-2.0 | the CPython extension layer (abi3-py310) |
| unicode-normalization | 0.1.25 | MIT OR Apache-2.0 | NFC/NFD/NFKC/NFKD tables (Unicode 17.0.0); HELD at 0.1.25 `--precise` in all four locks: 0.1.26 ships UCD 18.0.0's tables, which breaks tests/test_parity.py's residual budget until its `_TORS_UCD_MAJOR` moves with the bump (Cargo.toml's seal comment has the lift condition; dependabot ignores the crate on every cargo lane) |
| unicode-segmentation | 1.14.0 | MIT OR Apache-2.0 | UAX #29 extended grapheme cluster, word, and sentence tables (Unicode 18.0.0): the `grapheme_count`/`grapheme_bounds`, `word_bounds`/`word_count` (all three `filter=` modes; `"alphanumeric"` is the crate's own `unicode_words`/`unicode_word_indices` selection), and `sentence_bounds`/`sentence_count` segmenters |
| sha2 | 0.11.3 | MIT OR Apache-2.0 | finalize's and content_hash's SHA-256, the one-shot hashing surface's sha256/sha512 engines and hmac's inner hash (with the rest of the RustCrypto family below), and full canonical-name identity for WebVTT `<v>` speaker deduplication before the stored display field is capped, and `document_images`'s verified per-source SHA-256; enabled by `redaction`, `hashing`, `json`, `normalize`, and `documents`, adding zero new crates |
| ryu-js *(optional, `json`)* | 1.0.4 | Apache-2.0 OR BSL-1.0 | RFC 8785 (JCS) float serialization (`src/jcs_impl.rs`): ECMA-262 §7.1.12.1 `Number::toString` spellings, which the `ryu` crate's own algorithm does not implement, so the JCS surface adopts boa-dev's ECMAScript port of Ryu; pure Rust, `no_std`, zero required normal dependencies (only an optional `no-panic` cfg dep and dev-only test deps), a safe public `Buffer::format_finite` API (the crate's internals use `unsafe` for the multiply-shift table lookups and pointer writes, the same hot-path core upstream Ryu ships); the Apache-2.0 branch is elected, so `deny.toml`'s allowlist is unchanged (cargo-deny's SPDX expression evaluation verifies exactly that election, the same mechanism that handles memchr's `Unlicense OR MIT`); owned by `json` (part of `full`), so the lean `redaction,utf16` graph and tors-wasm stay free of it |
| const-hex | 1.20.0 | MIT OR Apache-2.0 | digest hex encoding (`finalize`/`finalize_utf8` and `merkle_root`); no longer in the random family: `random_hex` char-samples its output since the length-first refactor (see `random_impl.rs`) |
| md-5 | 0.11.0 | MIT OR Apache-2.0 | `md5_hex`'s engine (checksum/ETag/legacy-interop only, never security); already resolved in the lock as the documents tree's (pdf_oxide/lopdf) dependency before the hashing surface made it direct, so the direct edge added no new package — the aho-corasick/encoding_rs precedent |
| sha1 | 0.11.0 | MIT OR Apache-2.0 | `sha1_hex`'s engine (checksum/legacy-interop only, never security); default-features off (the digest computation needs none of the crate's std conveniences) |
| hmac | 0.13.0 | MIT OR Apache-2.0 | `hmac_sha256_hex`'s RFC 2104 HMAC construction over the sha2 engine (the request-signing primitive); default-features off; accepts keys of any length (its `KeyInit::new` cannot fail for HMAC, verified against the vendored source), pulling ctutils/cmov (digest 0.11's constant-time utilities, Apache-2.0 OR MIT) — the lock's only additions from the hashing surface, 4 packages total incl. sha1 and hmac themselves |
| base64 | 0.23.1 | MIT OR Apache-2.0 | RFC 4648 encode core (`b64_encode_bytes`'s `STANDARD`, `STANDARD_NO_PAD`, `URL_SAFE`, and `URL_SAFE_NO_PAD` engines; `b64_decode` owns its CPython-parity state machine, and those engines are also the crate-side differential oracle for `strict_padding_bits`'s RFC 4648 §3.5 trailing-bit rule); no longer in the random family — `random_b64url` char-samples its output since the length-first refactor (see `random_impl.rs`); `default-features = false`, `features = ["std"]` only (`simd-unsafe` is NOT enabled — the `general_purpose` engine never invokes the crate's SIMD kernels, so keeping it off avoids shipping unused upstream `unsafe` code) |
| memchr | 2.8.4 | Unlicense OR MIT | SIMD sentinel scans and `memmem` substring anchor walks (including the `url` rule scanner) |
| anstyle-parse *(optional, `redaction`)* | 1.0.1 | MIT OR Apache-2.0 | the ECMA-48 (Paul Williams) VT500 transition table behind `strip_controls(strip_ansi=True)`: `src/controls_impl.rs` drives `anstyle_parse::state::state_change` directly and never instantiates the allocating `Parser`, so only the table is linked; `default-features = false` leaves its byte-oriented `utf8parse` decoder out, making it a zero-transitive-dependency leaf in the lean WASM graph |
| simdutf8 | 0.1.5 | MIT OR Apache-2.0 | SIMD UTF-8 validity scan (`utf8_is_valid`, `decode_auto`'s fast path, and the shared `decode_replace` decoder the native WebVTT/SRT transcript parser reuses); owned by `encoding` and shared by `documents`, adding zero new crates |
| similar | 3.2.1 | Apache-2.0 | Myers diff engine for diff_opcodes |
| aho-corasick | 1.1.5 | Unlicense OR MIT | leftmost-longest multi-pattern search engine |
| rs_merkle | 1.5.0 | Apache-2.0 OR MIT | merkle_root's tree structure (`merkle_diff` compares chunk bytes directly and never hashes, see merkle_impl.rs; domain-separated SHA-256 Hasher supplied by tors) |
| fastcdc | 5.0.0 | MIT | chunk_cdc's FastCDC 2020 content-defined chunking |
| chardetng | 1.0.0 | Apache-2.0 OR MIT | `detect_encoding`'s guesser (the engine Firefox ships), `decode_auto`'s bounded heuristic tier, and the HTML lane's bounded fallback detector for unlabeled non-UTF-8 bytes (`encoding` and `documents`) |
| encoding_rs | 0.8.44 | (Apache-2.0 OR MIT) AND BSD-3-Clause | one crate, four consumers: the `Encoding` type chardetng's guess returns (named directly to call `.name()` on it, since chardetng does not re-export it), `decode_auto`'s tier-3 decode, the `.msg` engine's text decoding (`src/msg_impl.rs`: UTF-16LE for `PtypString`, the Windows codepage map for `PtypString8`, windows-1252 as the unassigned-id fallback), and the HTML lane's BOM sniffing, WHATWG `<meta>` charset lookup, and byte-boundary decoding (`encoding` and `documents`); already pulled in transitively by chardetng, so no new package in the tree (the BSD-3-Clause conjunct is the WHATWG Encoding Standard data files' grant, inside the gate's BSD-3 allowance) |
| rust-stemmers | 1.2.0 | MIT OR BSD-3-Clause | tf_idf's/bm25_rank's opt-in Snowball stemmer= knob (18 languages): pulls in serde/serde_derive as a non-optional dependency (an `Algorithm` enum derive, unused by tors's own call sites); recorded here because it is the one real transitive-weight addition in this table |
| rphonetic | 4.0.3 | Apache-2.0 | soundex/metaphone's phonetic-code algorithms (an Apache Commons Codec port): pulls in regex (a non-optional dependency of its Beider-Morse module, used even though tors only calls the simple encoders, so standalone `phonetic` carries `regex` transitively), enum-iterator/enum-iterator-derive (0BSD, the license-gate addition noted above), nom, serde, and thiserror; tors pre-filters every input to ASCII letters before calling into it, working around a real, verified panic in the crate's own Soundex/DoubleMetaphone encoders on ordinary accented input (see the API docs) |
| jsonschema | 0.65.0 | MIT | json_repair's schema-guided validation engine: the mature Rust JSON Schema validator (drafts 4-2020-12), maintained by a core maintainer of Python's own jsonschema; local `#/...` refs only (default-features off: its remote-$ref resolvers would pull a TLS stack); 0.64 dropped its former `fraction`/`num` transitive dependency tree |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | the JSON interchange type the validator works over; already in the tree as criterion's transitive, so the direct edge adds no new package (the aho-corasick/encoding_rs precedent) |
| regex | 1 | MIT OR Apache-2.0 | two consumers: json_repair's single-number extraction grammars (tier-3 prose/currency/percent tokens and the tier-4 separator readings), and `tors.CompiledRegex`'s caller-supplied pattern engine (`src/regex_impl.rs`: the compiled pattern, linear-time searches, the 10 MiB program and 2 MiB DFA-cache ceilings); already in the tree transitively (aho-corasick/memchr elect it via other consumers, and rphonetic's Beider-Morse module makes it a transitive dependency of standalone `phonetic`), so the direct edge adds no new package |
| jiff | 1.1.1 | MIT OR Unlicense | three consumers: json_repair's date/time normalization engine (`format: date`/`date-time`/`time`), the xlsx structure decoder's calendar authority (civil-date arithmetic and ISO-8601 duration rendering), and the `.msg` engine (`src/msg_impl.rs`: the checked 1601→1970 FILETIME tick subtraction lands in `jiff::Timestamp`, whose range is the representable-window check — why `documents` names `dep:jiff`); default-features off, std only, no TZDB backend: none of the consumers need one, and promoting the already-locked crate to `documents` added no new package |
| rand | 0.10.5 | MIT OR Apache-2.0 | the random-generation family's unseeded OS entropy source (`rand::rngs::SysRng` — rand_core 0.10's split moved the OsRng handle into rand, renamed SysRng over the `sys_rng` feature, a zero-sized handle over the getrandom crate's syscall): default-features off, `sys_rng` only — none of rand's samplers, distributions, or thread-rng machinery is used (tors owns the u64 stream consumption, Lemire's method, documented in random_impl.rs); already in the lock as the dev tree's transitive, so the direct edge adds no new package (the serde_json precedent) |
| rand_chacha | 0.10.0 | MIT OR Apache-2.0 | the seeded spelling's deterministic ChaCha20 stream (`ChaCha20Rng::seed_from_u64`, rand_core's PCG32 derivation, re-implemented by the tests' oracle); default-features off (std unneeded); already in the lock as the dev tree's transitive, so no new package; pulls ppv-lite86 (MIT OR Apache-2.0, the SSE2 backend) alongside rand_core |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | the traits the engine speaks directly (`SeedableRng::seed_from_u64`, `Rng`/`TryRng` for the two fill spellings) and the documented-stable PCG32 seed derivation the seeded pins freeze; no features (the trait surface is core); no new package (already in the tree via rand and rand_chacha) |
| twox-hash | 2.1.5 | MIT | minhash_signature's XXH64 shingle hash: the frozen-spec algorithm (the digest for a given seed and byte stream is part of the xxHash spec, not the crate's to change), which is exactly the stability the hash half of the signature's determinism contract needs (the other, version-sensitive half is the tokenizer's Unicode tables: UAX #29 segmentation via unicode-segmentation plus the Rust toolchain `std`'s `White_Space` and case-folding tables -- see api.md's determinism boundary note); default-features off with xxhash64+std only, a zero-dependency leaf that way (the crate's defaults pull `rand` for a random-builder API tors never touches); 240M downloads, releases into 2026-08 |
| uuid | 1.29.3 | Apache-2.0 OR MIT | one crate, two consumers: the field-reading trio's hex-grammar engine (uuid_parse/uuid_version/uuid7_timestamp_ms, `src/uuid_impl.rs`: parse + canonical encode, the strict-canonical layer staying tors's — the crate's parse_str deliberately accepts the loose forms tors rejects, so tors enforces byte-equality with the re-encoded canonical form) and the random-generation family's field layout and canonical formatting (tors draws its own bytes and hands them to zero-feature builders — `Builder::from_random_bytes`, `Builder::from_unix_timestamp_millis`, both feature-free, verified in the resolved source; the crate's `v4`/`v7`/`rng` features gate only its own-rng constructors, which tors never calls, and `rng` itself is getrandom-per-call in 1.29, not a thread cache); already in the lock as the documents engine tree's transitive (cfb's and pdf_oxide's dependency), so the direct edge adds no new package (the aho-corasick/serde_json precedent) — and the dev-side `v4` feature (the bench's `new_v4()` comparator) unifies only into test/bench builds |
| pdf_oxide *(optional, `documents`)* | 0.3.78 | MIT OR Apache-2.0 | the documents payload's PDF engine (two-column reading order, link annotations, headings); the library edge requests default features only, and the test-only `pdf-render-tests` feature adds `rendering` (the `pdf_impl` oracles' rasterizer, Cargo.toml's feature comment); the caret bounds the 0.x line (see Cargo.toml's own comment for the measured rationale) |
| anydoc *(optional, `documents`)* | 0.2.5 | MIT | the payload's office/text engine (doc/docx, xls/xlsx, ppt/pptx, rtf, odt/ods/odp, epub, csv) |
| office_oxide *(optional, `documents`)* | 0.1.17 | MIT OR Apache-2.0 | the payload's caller-selectable `backend="oxide"` lane; already compiled in via pdf_oxide's tree, so the direct edge adds no new package |
| html-to-markdown-rs *(optional, `documents`)* | 3.19.1 | MIT | the payload's HTML engine; default-features off (its optional HTTP/MCP stack stays out) |
| html5ever *(optional, `documents`)* | 0.40.1 | MIT OR Apache-2.0 | the HTML lane's zero-DOM tokenizer for `<title>`, clickable links, and inline `data:image/*` extraction (streaming `html5ever::tokenizer` passes driven by `TitleTokenSink` in `src/documents_impl/html/mod.rs`, the link scanner in `src/documents_impl/html/links.rs`, and `src/documents_impl/html/images.rs`: strictly O(n) in input length, immune to nesting depth); already in the lock as html-to-markdown-rs's own transitive, so the direct edge adds no new package (the aho-corasick/flate2 precedent) |
| url *(optional, `documents`)* | 2.5.9 | MIT OR Apache-2.0 | the zero-DOM link extractor's WHATWG URL resolver (`src/documents_impl/html/links.rs`): relative `<base href>` and link resolution, scheme normalization, and base-capability checks. Already locked at 2.5.9 in every documents lockfile through html-to-markdown-rs, so the direct edge adds no package; optional behind `documents` so the base wheel and WASM graphs stay free of it |
| legible *(optional, `documents`)* | 0.5.1 | Apache-2.0 | the `html_extract(..., main_content=True)` article extractor (`src/documents_impl/html/main_content.rs`), a Rust port of Mozilla's Readability.js. `default-features = false` (its optional `tracing` feature is unused), exact pin `=0.5.1` so behaviour or parser changes land deliberately, and strictly private inside the adapter: no `legible` type appears in the public API. Optional behind `documents`, so the base wheel and WASM graphs stay free of it |
| data-url *(optional, `documents`)* | 0.3.2 | MIT OR Apache-2.0 | Servo's WPT-backed WHATWG `data:` URL parser (`src/documents_impl/html/images.rs`), implementing Fetch Section 6 and WHATWG Infra forgiving-base64 (scheme/fragment handling, percent-decode before base64, padding/whitespace rules, default `text/plain;charset=US-ASCII` fallback). Zero normal transitive dependencies, pure safe Rust (MSRV 1.51), `default-features = false` with `std` only, strictly private (no `data-url` type crosses the public API). Its upstream MIME-parsing FIXME is mitigated by replaying the vendored, pinned WPT `base64.json`/`data-urls.json` cases offline in the HTML extraction test lane; optional behind `documents` so the base wheel and WASM graphs stay free of it |
| imagesize *(optional, `documents`)* | 0.15.0 | MIT | the header-only raster dimension prober (`src/documents_impl/images.rs`) for the seven features `png`/`jpeg`/`gif`/`webp`/`bmp`/`tiff`/`ico` (default features off, so `heif`/`jxl` stay out and encoded-vs-oriented dimensions stay honest). Zero normal transitive dependencies and pure safe Rust; it only reads header offsets and never decodes pixels or allocates from declared dimensions. The fixed-field correctness guards live in tors rather than upstream: BMP signed-`i32` height (and top-down legality/`i32::MIN`), RFC 6386 VP8 keyframe/chunk-length and 14-bit dimension masking, and ICO directory-length bounds. Single-maintainer note: maintained by one author, so the dependency is boxed behind the narrow private classifier seam and the BMP/VP8/ICO guards pin the contract independently. Optional behind `documents` so the base wheel and WASM graphs stay free of it |
| flate2 *(optional, `documents`)* | 1.1.11 | MIT OR Apache-2.0 | FlateDecode stream inflation for the PDF depth pre-scan's compressed `/ObjStm` and `/XRef` streams (`src/pdf_impl.rs`) and `document_images`'s selected deflated ZIP parts (`src/zip_audit.rs`); `default-features = false`, `features = ["zlib-rs"]` only; already in the lock as pdf_oxide's own decoder, so the direct edge adds no new package |
| cfb *(optional, `documents`)* | 0.14.0 | MIT | the `.msg` engine's [MS-CFB] compound-file reader (`src/msg_impl.rs`: header/FAT/MiniFAT/directory access behind the guarded open, with per-stream buffers pinned to 8 KiB); already in the lock as anydoc's own CFB reader, so the direct edge adds no new package |
| crc32fast *(optional, `documents`)* | 1.5.6 | MIT OR Apache-2.0 | the `.msg` RTF decompressor's MS-OXRTFCP CRC-32 verification (the protocol's raw reflected polynomial, seeded and complemented through the crate's `new_with_initial`/`finalize` pair) and `document_images`'s streaming central CRC-32 verification on selected ZIP parts (`src/zip_audit.rs`); already in the lock as flate2's checksum dependency, so the direct edge adds no new package |
| quick-xml *(optional, `documents`)* | 0.42.0 | MIT OR Apache-2.0 | the macro detector's OOXML metadata walk (`src/documents_impl/macros.rs`), the ODF structure reader's `content.xml`/manifest walk (`src/documents_impl/odf.rs`), and `document_images`'s strict OPC/OOXML placement walks (`src/documents_impl/xml.rs`): parts are streamed with the event reader, which reports a document type declaration and an entity only a DTD could resolve instead of expanding either, and the ODF walk additionally bounds element depth and event count; direct edge requests only `default-features = false` (Cargo feature unification with `office_oxide` and `pdf_oxide` still enables `default`, `serialize`, and `serde` in the `documents` graph); already in both locks as office_oxide's and pdf_oxide's own parser, so the direct edge adds no new package |
| unicode-properties *(optional, `documents`)* | 0.1.5 | (MIT OR Apache-2.0) AND Unicode-3.0 | Unicode `General_Category` lookup for per-page PDF word-shape mark eligibility (`src/pdf_page_analysis_impl.rs`: `Mn`/`Mc` combining marks across Latin, Cyrillic, Greek, Arabic, Hebrew, and Devanagari); direct edge requests only `default-features = false`, `features = ["general-category"]` (Cargo feature unification with `stringprep` still enables `unicode-properties`'s default `emoji` feature in the `documents` graph), zero dependencies; already in `Cargo.lock` and `tors-documents/Cargo.lock` via `stringprep`, so the direct edge adds no new package to either lockfile |
| criterion *(dev)* | 0.8.2 | Apache-2.0 OR MIT | the benchmark harness |
| strsim *(dev)* | 0.11.1 | MIT | differential oracle for levenshtein/jaro/jaro_winkler tests |
| uuid *(dev, `v4` feature)* | 1.29.3 | Apache-2.0 OR MIT | the random bench's `Uuid::new_v4()` comparator (the crate's own getrandom-per-call constructor — verified in its source; the thread-cached engine is the separate opt-in `fast-rng` feature): as a dev-dependency its features unify only into test/bench builds, never the published crate's |
| zip *(dev)* | 9.9.0 | MIT | host-only differential oracle for the ZIP container audit (`src/documents_impl/tests/zip.rs`), comparing `zip_parts` and `local_header` field-for-field against `zip::ZipArchive`; `default-features = false`, `features = ["deflate-flate2-zlib-rs"]`; already locked at 9.9.0 via `anydoc` and `office_oxide`, so this dev edge adds zero new packages |
| serde_json *(dev)* | 1.0.157 | MIT OR Apache-2.0 | offline replay of the vendored WPT `base64.json`, `data-urls.json`, and `mime-types.json` fixtures in the HTML `document_images` test lane: lets the `documents`-only test lane parse the fixtures without adding the crate to the `documents` library graph; already locked as the optional `serde_json` dependency, so `--locked` resolves the same existing package |
| base64 *(dev)* | 0.23.1 | MIT OR Apache-2.0 | the `document_images` bench's data-URL fixture encoder: the documents-only bench compiles without `full`, so this host-only dev edge reuses the already-locked optional `base64` crate instead of hand-rolling an encoder in the bench fixtures; `--locked` resolves the same existing package |
| proptest *(dev)* | 1.12.0 | MIT OR Apache-2.0 | the model-free redaction property suite (`tests/scrub_properties.rs`): host-only under `[target.'cfg(not(target_family = "wasm"))'.dev-dependencies]` with `default-features = false, features = ["std"]`, so this edge does not pull in the optional fork/timeout/bit-set machinery while `std` supplies the test runner and strategies. `rusty-fork` and `tempfile` stay out of every lock; the root lock's existing `bit-set` entry belongs to `fancy-regex`, not this edge. Proptest was already locked at 1.12.0 as `const-hex`'s optional dependency, so the root dev edge adds no new package and never enters the normal `redaction,utf16` or `tors-wasm` graphs |

### Main-content extractor, URL resolver, and the temporary duplicate parser lane

- **Dependency rationale:** `legible 0.5.1` (Apache-2.0, optional under
  `documents`, strictly private in `src/documents_impl/html/main_content.rs`)
  implements the Readability heuristic for `html_extract(..., main_content=True)`
  rather than an in-tree scorer. It has no `unsafe`, pulls no CSS selector or
  MPL-licensed parser stack, and is pinned exactly at `=0.5.1` so a behaviour
  change lands deliberately. `url 2.5.9` (MIT OR Apache-2.0, optional under
  `documents`, used by the scanner in `src/documents_impl/html/links.rs` and
  its public option type in `src/documents_impl/types.rs`) resolves `html_links`
  targets with the WHATWG URL algorithm and was already locked at
  2.5.9 through html-to-markdown-rs, so its direct edge adds no package. Neither
  crate needs a new `deny.toml` allowlist entry, and neither reaches the base
  wheel or the WASM graph because both are gated behind `documents`.
- **Temporary duplicate parser lane:** `legible 0.5.1` pulls a 9-crate
  duplicate parser lane (`html5ever 0.39.0`, `markup5ever 0.39.0`,
  `phf 0.13.1`, `phf_codegen 0.13.1`, `phf_generator 0.13.1`,
  `phf_shared 0.13.1`, `string_cache 0.9.0`, `string_cache_codegen 0.6.1`, and
  `web_atoms 0.2.6`) alongside this repository's own `html5ever 0.40.1` /
  `markup5ever 0.40.0` / `phf 0.14.0` / `string_cache 0.11.0` /
  `web_atoms 0.3.0` lane. Together with `legible 0.5.1` itself, that adds 10
  lock entries (taking the `--all-features` resolved graph from 360 to 370
  packages), and `deny.toml` sets `multiple-versions = "warn"` so the ban gate
  reports the overlap rather than denying it. The duplication is temporary:
  the lift condition is the next published `legible` release adopting
  `html5ever 0.40` and lazy output rendering (so it no longer eagerly builds
  `markdown_content`); re-pin to that release and drop the duplicate lane.
- **Zero-DOM streaming passes over `html5ever::Tokenizer`:** `html_links`,
  `PreflightState`/`PreflightSink`, and the pre-`legible` `exclude_tags` filter
  drive `html5ever::Tokenizer` directly with a shared indexed
  `ImplicitCloseStack` rather than `html5ever::TreeBuilder` or a streaming DOM
  rewriter crate (`lol-html`). Building a DOM with `TreeBuilder` would defeat
  the pre-DOM resource ceilings and double peak memory on large pages, while
  adding a separate HTML rewriter crate would introduce another parser and
  dependency tree that diverges from `html5ever`'s tokenization and HTML5
  implicit-close rules.
- **Single-maintainer risk mitigation:** the dependency is boxed behind a
  narrow private adapter (`src/documents_impl/html/main_content.rs`) with no
  leaked types, the exact `=0.5.1` pin makes upgrades deliberate, and
  `PreflightState`/`PreflightSink` bounds elements, implicit-close depth,
  headings, metas, title/heading scalars, and Markdown prefix amplification
  before `legible` allocates its DOM. The public `main_content=True` seam is
  deferrable if a reproducible extraction defect appears, without weakening
  the parser gates or falling back to a custom in-tree Readability scorer.
- **Measured wheel-size impact:** on a clean release build
  (macOS arm64, thin LTO, codegen-units 1, strip symbols), comparing the
  pre-change baseline `c5402a21` with the landed feature: the
  `tors-documents` wheel grew from 14,042,659 to 14,477,351 bytes (+434,692
  bytes, +3.10%); the stripped `.so` inside the wheel grew from 29,186,768 to
  30,294,592 bytes (+1,107,824 bytes, +3.80%); the SBOM grew from 381,640 to
  394,176 bytes (+12,536). The base `tors` wheel and WASM package are unchanged.

## Maintenance notes

- `simdutf8`'s release line has been quiet since 2024 (0.1.5) while the
  repository itself stays active: a mature, zero-dependency implementation of
  an algorithm that does not churn (UTF-8 validation), picked with that fact
  known and disclosed.
- `similar` (the same decision): Apache-2.0 only, actively maintained by
  mitsuhiko (the Flask author), and the diff engine behind insta, a crate
  with a large existing consumer base; no Python binding for it exists, so
  tors binds it directly for `diff_opcodes`.
- `aho-corasick` (the same decision): dual `Unlicense OR MIT`; the MIT branch
  is elected and recorded here (cargo-deny's SPDX expression evaluation
  verifies exactly that election, the same mechanism that handles memchr's
  `Unlicense OR MIT`). By BurntSushi, and the Aho-Corasick engine inside
  Rust's own `regex` crate: the most exercised implementation of this
  exact algorithm in the Rust ecosystem. It was already in the lock as a
  transitive dependency (criterion's regex) before find_patterns made it
  direct, so the dependency tree grew by zero packages.
- `uuid` (the adoption decision): the UUIDv7 helper surface landed
  hand-rolled first (zero new crates), and was reworked onto the crate per
  the maintainer policy of preferring maintained, compliant additions over
  hand-rolled parsing ("every line of code is a maintenance burden"). The
  split that makes the adoption worth its weight: the hex-to-bytes
  transcode and the grammar acceptance are the crate's battle-tested code
  (and it was already compiled into the documents wheel via cfb and
  pdf_oxide, so the direct edge grew the tree by zero packages), while
  tors keeps exactly the two parts no crate provides — the
  strict-canonical contract (byte-equality with the re-encoded canonical
  form: parse_str deliberately accepts the loose forms tors rejects, so
  the strictness layer is the point, not the crate's default) and the
  error-message taxonomy with first-divergent positions (the crate's
  error type exposes none). The boundary itself is pinned from both
  sides: tests/test_uuid.py's route battery and src/uuid_impl.rs's
  adoption-boundary tests call the crate directly, so a uuid 1.x grammar
  change that moved the boundary fails as a boundary move, not a silent
  acceptance or rejection shift.
- `imagesize` (the single-maintainer risk decision): the crate is MIT,
  zero-normal-dependency, pure safe Rust, and its seven razor-thin raster
  format modules each read only fixed header offsets; the alternative
  (`image` or per-format decoders) would ship pixel decoders and far more
  code to answer a header-only question. Because upstream trusts raw header
  fields in places and is maintained by one author, tors owns the fixed-field
  guards (BMP signed height with top-down legality and `i32::MIN`, VP8
  keyframe/chunk-length checks and `& 0x3FFF` masking, and ICO directory-length
  bounds) and boxes both raster and DPI probing
  behind the private `images.rs` classifier seam so a maintenance stall or
  upstream change is contained. `data-url`'s upstream MIME parser carries a
  FIXME; the HTML lane replays the pinned WPT cases offline and never
  promotes a non-`image/*` data URL.
- `ryu-js` and the JCS emitter: `ryu-js` (boa-dev's port of Ryu) implements
  ECMA-262 section 7.1.12.1 (`Number::toString`) with zero normal
  dependencies, `no_std`, and `Apache-2.0 OR BSL-1.0` (Apache-2.0 branch
  elected), whereas plain `ryu` and `zmij` use non-ECMAScript float
  formatting. Full JCS serializer crates were rejected for the emitter
  itself: `serde_json_canonicalizer` recurses on the call stack and silently
  rounds integers outside the IEEE 754 safe range; `serde_jcs` inherits Serde
  recursion and permits lossy integers; and `canon-json` does not match the
  iterative, fail-closed value-tree contract. `src/jcs_impl.rs` owns the
  iterative framing while delegating ECMA-262 number formatting to `ryu-js`,
  SHA-256 streaming to `sha2`, and hex encoding to `const_hex`.

- `url` rule scanner (`src/url_scan_impl.rs`): built directly over `memchr::memmem`
  and `std::net` with zero added crates. The closest ecosystem autolinker
  (`linkify 0.12.0`) was evaluated and rejected for redaction use: it drops
  direct `#fragment` tokens, swallows JSON escape backslashes, accepts empty
  hosts and `http://[:::]` without scheme filtering, and added roughly 30 KB
  to the isolated WASM build. The full rationale lives in `src/url_scan_impl.rs`.
- WebVTT/SRT transcript parser (`src/documents_impl/vtt.rs`): kept native in
  pure safe Rust over the existing `memchr`, `sha2`, `html_impl`, and
  `encoding_impl` modules rather than adopting a third-party subtitle crate.
  Four crates.io candidates were verified against their published manifests and
  upstream sources:
  - `subtp 0.2.0` (`MIT OR Apache-2.0`, last published 2024-02-20; `peg`,
    `thiserror`): covers both WebVTT (including `STYLE`/`REGION`/`NOTE` blocks)
    and SRT, but takes `&str` only (no BOM or legacy-encoding decoding), leaves
    cue text verbatim with no W3C WebVTT `<v>` voice/cue-markup/entity
    tokenizer and no SRT tag/ASS stripping, caps hours to `u8` (with a
    two-digit PEG rule rejecting 3+ hour digits), fails whole files on a single
    malformed cue instead of skipping blocks with diagnostics, and enforces no
    entry, text, or nesting ceilings.
  - `aspasia 0.2.1` (`0BSD`, last published 2024-06-30; `nom`, `chardetng 0.1`,
    `encoding_rs`, `encoding_rs_io`, `buildstructor`): parses WebVTT and SRT
    (plus SSA/ASS) and recognizes `STYLE`/`REGION`/`NOTE` blocks, but drops
    `NOTE` blocks in `parse_vtt`, leaves WebVTT cue text and `<v>` voices
    untokenized, strips SRT formatting with naive `delimited('<', take_until(">"), '>')`
    and `delimited('{', take_until("}"), '}')` parsers (not quote-aware and
    strips unknown tags and non-ASS braces), pulls a duplicate `chardetng 0.1`
    alongside this crate's `1.0.0`, and enforces no entry/text/nesting budgets.
  - `rsubs-lib 0.4.0` (`MIT`, published 2026-10-07; `regex`, `serde`, `time`):
    actively maintained and covers WebVTT and SRT, but takes `&str` only (UTF-8
    BOM stripping only, no UTF-16/UTF-32/CP1252 decoding), stores timestamps in
    `time::Time` (time-of-day, rejecting durations >= 24 hours), discards
    `NOTE` blocks, leaves cue text raw during parsing (its conversion helpers
    rely on ad-hoc `<v.*?>` and `<.*?>` regexes rather than W3C cue-markup
    tokenization or quote-aware SRT tag stripping), panics via `.unwrap()` on
    empty input, and enforces no resource ceilings.
  - `webvtt-parser 1.5.0` (`MIT`, published 2026-12-16; `nom`, `nom_locate`):
    actively maintained but WebVTT-only (no SRT), `&str`-only, does not parse
    `REGION` or `STYLE` blocks (`style` stays `None`), leaves cue `<v>` voices,
    markup, and entities raw, rejects inverted cues, and enforces no resource
    ceilings. (`servo-webvtt 0.9.0`, published 2026-12-10, is also WebVTT-only
    and licensed `MPL-2.0`, outside `deny.toml`'s permissive-only allowlist.)
  Reusing the native parser gives one bounded, iterative, O(N) path with
  shared BOM/legacy decoding, W3C WebVTT voice/entity tokenization, quote-aware
  SRT compatibility stripping, and `StructureBudget` accounting without adding
  any new dependency.

## Transitive closure

At the current lock state (372 `Cargo.lock` entries including tors-core
itself, i.e. 371 dependency packages incl. dev and the documents engine
tree, derived with `cargo metadata --all-features --locked` over the current
lock):
181 `MIT OR Apache-2.0`, 70 MIT (fastcdc, strsim, anydoc, imagesize, and
twox-hash among them), 29
`Apache-2.0 OR MIT` (chardetng, autocfg, uuid, and the hashing surface's
ctutils/cmov arrivals), 18 `Unicode-3.0` (the unicode-rs table crates),
8 `Unlicense OR MIT` (aho-corasick, memchr, jiff)
and 4 `Unlicense/MIT` (csv, csv-core, same-file, walkdir), 9 `MIT/Apache-2.0`
(version_check, winapi) plus 2 `Apache-2.0/MIT`
(rs_merkle, bytecount) and 1 `Apache-2.0 / MIT` (fnv), three more spellings
of the same dual grant, 9 Apache-2.0 (rphonetic, legible, among them), 6 BSD-3-Clause (the brotli
alloc-no-stdlib/alloc-stdlib pairs, both majors, and tiny-skia/
tiny-skia-path), 2 `Apache-2.0 WITH LLVM-exception
OR Apache-2.0 OR MIT` (wasip2, wit-bindgen), 3 `Zlib OR Apache-2.0 OR MIT`
(tinyvec, bytemuck), 2 `MIT OR Apache-2.0 OR Zlib` (the zune image crates)
and 2 `MIT OR Zlib OR Apache-2.0` (miniz_oxide, both
versions), 3 Zlib (foldhash, slotmap, zlib-rs: engine-tree arrivals), 2
`BSD-2-Clause OR Apache-2.0 OR MIT` (zerocopy), 2 `BSD-3-Clause OR
Apache-2.0` (moxcms, pxfm, the engines' color management), 2 `MIT OR
Apache-2.0 OR LGPL-2.1-or-later` (r-efi,
both major versions, the tri-license noted above), 2 `0BSD`
(enum-iterator/enum-iterator-derive, rphonetic's own dependencies: the
license-gate addition above), 2 `(MIT OR Apache-2.0) AND Unicode-3.0`
(unicode-ident, unicode-properties), 2 `BSD-3-Clause/MIT`
(brotli-decompressor, both versions), 2 `Apache-2.0 OR BSL-1.0`
(ryu, the csv crate's float formatter in anydoc's tree, and ryu-js, the
JCS number formatter: the Apache-2.0 branch elected on both), and 1 each of
the remaining singles:
`0BSD OR MIT OR Apache-2.0` (adler2, a miniz_oxide dependency in
the engine tree), `MIT-0` (borrow-or-share), `BSD-2-Clause` (arrayref),
`CC0-1.0 OR MIT-0 OR Apache-2.0` (constant_time_eq, zip 9's
constant-time comparison), `Apache-2.0 WITH
LLVM-exception` (target-lexicon), `(Apache-2.0 OR MIT) AND BSD-3-Clause`
(encoding_rs, a
direct dependency), `CC0-1.0` (tiny-keccak, the documents-tree addition),
`BSD-3-Clause AND MIT` (brotli), and `MIT/BSD-3-Clause`
(rust-stemmers, a fourth spelling of the same dual-grant idea). Every one
satisfies the allowlist.

The count above is the current lock state, json_repair and the documents
engine tree both in, plus the JCS surface's one new entry: `ryu-js` 1.0.4,
a zero-dependency leaf that grew the runtime closure by exactly one
package (the direct edge is owned by `json`, so the lean and WASM graphs are
unchanged). The json_repair port's four direct dependencies grew the
runtime package closure from 55 to 102 (jsonschema's draft-4-2020-12
validation tree is the addition; serde_json and regex were already in the
lock as transitives, and jiff brings one small crate, so the real addition is
jsonschema's tree). The engine tree is the next delta on top, inside the
count through the all-features gate resolution below. The hashing surface is
the smallest delta of the three: four new lock entries (sha1, hmac, and
digest 0.11's constant-time utilities ctutils/cmov), with md-5 already
resolved in the lock as the documents tree's dependency, so the direct edge
added no new package. The gate re-checks
every new entry against the allowlist on every run: the MIT-0 license it
flagged on the way in (borrow-or-share) is recorded above and in `deny.toml`.

The random-generation family's direct edges (rand, rand_chacha, rand_core,
uuid) grew the lock by ZERO packages — every one was already resolved as a
dev-tree (criterion) or engine-tree transitive, the serde_json precedent
applied four times over. What grew is the base wheel's runtime closure, by
exactly five crates (rand, rand_core, rand_chacha, ppv-lite86, uuid;
getrandom 0.3 was already in the base runtime graph via jsonschema's ahash),
all of them `MIT OR Apache-2.0`/`Apache-2.0 OR MIT` and all already
license-gated in their dev/engine positions.

The `documents` engines and their documents-exclusive companions (`pdf_oxide`,
`anydoc`, `office_oxide`, `html-to-markdown-rs`, `html5ever`, `legible`,
`url`, `data-url`, `imagesize`, `flate2`, `cfb`, and `crc32fast`) are the
same story one feature later: gated only under `documents` (default OFF), so they are absent from
the base wheel's build and present in the payload's (shared crates that
base features also enable, such as `memchr`, `chardetng`, `encoding_rs`, and
`jiff`, already ride the base wheel).

## Gate coverage

`make deny` and CI's cargo-deny step run at the repo root and cover the full
engine tree: `deny.toml`'s `[graph] all-features = true` resolves every cargo
feature of the workspace into the checked graph, `documents` included. The
root lock's 372 entries carry
pdf_oxide/anydoc/office_oxide/html-to-markdown-rs/html5ever/url/legible/data-url/imagesize/flate2/cfb/crc32fast
and their transitive trees, resolution is metadata-only (nothing links), and
the check passes over all of them.

The payload-manifest invocation (`cargo deny --all-features --locked
--manifest-path tors-documents/Cargo.toml check licenses advisories bans sources`) also
passes at the current lock state, and it is not a redundant subset check: the payload
resolves its own independent `tors-documents/Cargo.lock` whose package set
carries crates and versions the root lock never resolves (measured:
payload-only names, plus version-skewed pairs), so both lockfiles are gated
(`deny.toml`'s `[graph]` comment records the same).

The fuzz crate resolves a THIRD independent lock (`fuzz/Cargo.lock`,
fuzz/Cargo.toml's header), gated by its own pass, `cargo deny --all-features --locked
--manifest-path fuzz/Cargo.toml check licenses advisories bans sources`, in the
same lint job and in `make deny`: the libFuzzer tree's advisories gate like
every other lock's (that lock is never version-synced by
release-lock-sync.yml, which is exactly why it needs its own advisory
pass). First pass over that lock caught two real entries: the `NCSA`
allowlist addition above, and the fuzz crate itself declaring no `license`
field (now `MIT`, the repo's own).

The WASM crate resolves a FOURTH independent lock (`tors-wasm/Cargo.lock`,
tors-wasm/Cargo.toml's header), gated by its own pass in the same lint job
and in `make deny`: it resolves the `redaction,fold,utf16` graph the
`@azx-pbc/tors` binding ships, and release-lock-sync.yml keeps its version
field fresh. That shipped graph is four direct dependencies — `tors-core`
(path dependency, `default-features = false`, features `redaction,fold,utf16`),
`serde`, `serde_json`, and `wasm-bindgen` — and the active normal dependency
tree (`cargo tree --manifest-path tors-wasm/Cargo.toml -e normal`) resolves
`unicode-normalization` 0.1.25 (the held UCD 17.0.0 pin, elected by `fold`)
and its `tinyvec` dependency, and zero forbidden crates: no pyo3, rand,
getrandom, regex, jiff, jsonschema, or document engines ride along. (The
committed lock does
carry `proptest`, `rand`, and `getrandom`: Cargo records a resolved package's
optional dependencies whether or not an enabled feature elects them, and
`const-hex` — a `tors-core` normal dependency — declares `proptest` optional
behind its own `__fuzzing` feature, which nothing here enables, so no build
graph here elects the three. The gate's SPDX evaluation covers them all the
same.)
The root manifest's own `proptest` edge is a host-only
dev-dependency under `[target.'cfg(not(target_family = "wasm"))'.dev-dependencies]`
for `tests/scrub_properties.rs`, so it never enters the wasm crate's
dependency tree or the lean `redaction,utf16` normal graph; `--locked` resolves
the same already-locked 1.12.0 package. The npm package itself is
zero-runtime-dependency TypeScript over that one compiled module
(`@azx-pbc/tors`, documented in [Node and Bun (WASM)](wasm.md)).

Two documents-tree entries the engine tree forced into `deny.toml`:
`CC0-1.0` is allowlisted (`tiny-keccak` 2.0.2, public-domain-equivalent,
pulled by html-to-markdown-rs's `compile-time-rng` ahash feature; it is not
in the base graph), and RUSTSEC-2026-0192 (`ttf-parser` unmaintained, an
unconditional transitive of both pdf_oxide's and anydoc's PDF stacks) is
ignored with its reason recorded in `deny.toml`. The 2026 deps refresh added
two more unmaintained-informational ignores for the same engine tree:
RUSTSEC-2026-0444 (`astral-tl`, html-to-markdown-rs's tokenizer — no safe
upgrade under MSRV 1.90) and RUSTSEC-2026-0543 (`chrono`, unconditional
via pdf_oxide and anydoc's lopdf → pdf-inspector), while the zip-8.x
ignores were lifted (`anydoc 0.2.5` moved the tree to zip 9.9.0, clearing
all four zip advisories; the url 2.5.9 and aes 0.9.4 bumps cleared two
more).
