# Changelog

## [0.31.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.30.1...v0.31.0) (2027-01-02)


### ⚠ BREAKING CHANGES

* **encoding:** the published Rust API changes three items. `rank_fusion_impl::rank_fuse` no longer takes the redundant `n_docs` parameter and derives its table width from the data. `near_dup_impl::fold_text` is removed; callers can use the public near-dup surfaces or normalize the same way with `forms_impl` and `segmentation_impl`. `canon_impl::canonical_bytes` is no longer public and stays test-only; `jcs_impl::canonical_bytes`, the Python API, and runtime behavior are unchanged.
* **scrub:** The documented `Authorization: CustomSchemeSignature ***` scheme-preservation behavior is withdrawn for ambiguous opaque-shaped unknown schemes, which now fail closed as a whole value. Fused `log:all` allowlists for unknown-scheme auth parameters now fall back to the non-strict credential-only span. Malformed escaped-wrapper known-scheme frames and glued adjacent-wrapper known-scheme frames in standalone extended now mask according to the shared frame ownership, and strict punctuation outputs for the reconciled escaped and glued frame classes change as documented in SECURITY.md, docs/api.md, and docs/wasm.md. Canonical plain and key-quoted frames and strict and LOG_RULES_ALL canonical frame outputs remain unchanged.

### Features

* **documents:** expose declared XLSX tab order and kinds in XlsxStructure.tabs ([#575](https://github.com/AZX-PBC-OSS/tors/issues/575)) ([6589505](https://github.com/AZX-PBC-OSS/tors/commit/6589505bfeb0f00331814cc94cb2532fddd61f43))


### Bug Fixes

* **documents:** stop duplicating furniture patterns and correct probe docs ([08a436a](https://github.com/AZX-PBC-OSS/tors/commit/08a436a517a4a6f9a87f4f35b96c7ec3b5eefdbe))
* **scrub:** close strict query-spelled and folded-header scrub regressions ([128d893](https://github.com/AZX-PBC-OSS/tors/commit/128d893f54a4b418b78896f5c28d78c15e09b1e1))
* **scrub:** mask unknown-scheme Authorization credentials in non-strict headers ([023a45a](https://github.com/AZX-PBC-OSS/tors/commit/023a45a48a8cd69245010ebaf21fdd2ba4e7a6d1)), refs [#585](https://github.com/AZX-PBC-OSS/tors/issues/585)


### Performance Improvements

* **documents:** remove repeated document passes and deep clones from office and text extractors ([ab0e5f0](https://github.com/AZX-PBC-OSS/tors/commit/ab0e5f03df2b4f3e8e6836861b55e19af01c945a))
* **encoding:** fix double hashing and posting-list allocation churn in encoding and index engines ([ea2a21b](https://github.com/AZX-PBC-OSS/tors/commit/ea2a21ba0769195757aa926961ce43846b5cfc48))
* **json:** fix schema validator cache misses and hot-path copies and scans ([f603b6e](https://github.com/AZX-PBC-OSS/tors/commit/f603b6e605d7cff0af6891eb650fd50e8021bf27)), refs [#588](https://github.com/AZX-PBC-OSS/tors/issues/588)
* **pdf:** avoid extra span extraction and high-memory image cloning in page and table analysis ([07c99b2](https://github.com/AZX-PBC-OSS/tors/commit/07c99b24dd6af8d051b11ba2bc94ebac7860deb3))
* **redaction:** stop discarding full PII reports and remove hot-path clones and rescans ([c8399cc](https://github.com/AZX-PBC-OSS/tors/commit/c8399ccd86373419b761bf38aa4b4dfe68a4a150))
* **text:** add ASCII fast paths and remove eager allocations in grounding, folding, chunking, and truncation ([67e9c01](https://github.com/AZX-PBC-OSS/tors/commit/67e9c013f7c6bd3118d0d516a84087240a5f6ece))
* **wasm,python:** stop JSON round-trips and GIL-held marshalling in fold and report paths ([1c0b197](https://github.com/AZX-PBC-OSS/tors/commit/1c0b197cc7cab1d8f806751fc6aa9159e999c15f))
* **zip:** bound zip_audit directory memo memory and deduplicate ZIP reader paths ([d70cc02](https://github.com/AZX-PBC-OSS/tors/commit/d70cc0253f5aebf66a94044afb13af8fcfe91232)), refs [#587](https://github.com/AZX-PBC-OSS/tors/issues/587)


### Documentation

* **schema:** correct format-assertion and dependency-graph prose ([6089c35](https://github.com/AZX-PBC-OSS/tors/commit/6089c3515f23aae28aeefb2439b1fd334ce5c863)), refs [#618](https://github.com/AZX-PBC-OSS/tors/issues/618)


### Miscellaneous Chores

* **ci:** gate crates.io publish on version lockstep and align local lint with CI ([209e9a3](https://github.com/AZX-PBC-OSS/tors/commit/209e9a3d9183f60605507ff08992560a42d4fb20))
* **deps-ci:** bump the github-actions group across 1 directory with 4 updates ([6b62df3](https://github.com/AZX-PBC-OSS/tors/commit/6b62df33730209622f2e85cb5124c397ebbb59eb))
* **deps-js:** bump typescript from 7.0.2 to 7.1.2 in tors-wasm/js ([b01f275](https://github.com/AZX-PBC-OSS/tors/commit/b01f2751aeaad556de6c8b71149fdf873961f2dd))
* **deps-py:** bump maturin from 1.17.1 to 1.17.3 in the python-minor-patch group ([2537e95](https://github.com/AZX-PBC-OSS/tors/commit/2537e955a815d1816c3c0b4d2ba5869008c005ec))
* **deps-py:** bump the python-minor-patch group across 1 directory with 6 updates ([8118855](https://github.com/AZX-PBC-OSS/tors/commit/81188551ba9feea92eb20e0eab8cf9663c4bc648))
* **deps-rust:** bump jsonschema to 0.68 and refresh payload locks ([26fd29c](https://github.com/AZX-PBC-OSS/tors/commit/26fd29c10d0f1f5aca8e6254a70c1636f64f593f))
* **deps-rust:** bump rust-stemmers to 2.0 and quick-xml to 0.43 ([f8a323a](https://github.com/AZX-PBC-OSS/tors/commit/f8a323a79a63650ea6d5935d96080794f0bad137))
* **deps-rust:** bump the rust-minor-patch group across 1 directory with 6 updates ([dcff68b](https://github.com/AZX-PBC-OSS/tors/commit/dcff68b683ab2f51723221e23dccad15046b2006))
* **deps-rust:** bump wasm-bindgen from 0.2.130 to 0.2.131 in /tors-wasm ([792117d](https://github.com/AZX-PBC-OSS/tors/commit/792117d1d6b66dc1fa81227ad2746b50bfc570c5))
* **lint:** make make lint cover every CI clippy lane ([720e7ef](https://github.com/AZX-PBC-OSS/tors/commit/720e7ef7e995ae81d85e8e4a0cef1e4b1d3a9372)), refs [#611](https://github.com/AZX-PBC-OSS/tors/issues/611)

## [0.30.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.30.0...v0.30.1) (2026-12-27)


### Performance Improvements

* **documents:** pack page-furniture expectations and share report across bindings ([#573](https://github.com/AZX-PBC-OSS/tors/issues/573)) ([577abf2](https://github.com/AZX-PBC-OSS/tors/commit/577abf21959b40a7c982281943f6efe90c62fd79))

## [0.30.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.29.0...v0.30.0) (2026-12-27)


### ⚠ BREAKING CHANGES

* **scrub:** bound URI-query, wrapper, and correlation-tail auth scrubbing ([#565](https://github.com/AZX-PBC-OSS/tors/issues/565))
* **scrub:** Redaction output tightens across `LOG_RULES_DEFAULT`/`log:default` and `LOG_RULES_ALL`/`log:all`, and across affected individual scrub lanes. Quoted and mixed comma-separated strict header lists, comma-joined quoted cookies, and serialized multi-value header arrays now mask as credential material, and strict auth and cookie lanes fail closed over serialized or already-redacted prefixes and malformed tails instead of preserving a quoted remainder. No public Rust, Python, or JS/WASM API, `LogRule`, or preset membership changes.
* **scrub:** Strict log scrubbing now masks a wider set of values on purpose: colon-glued initial `&<k>=<v>` tails, unmatched leading closers before `<k>=<v>` (including closer-led `"" <field>`), known-scheme leading `, <bare>` lists, wrapper-quoted glued `""` values, closer-led and preserved-prefix `"" <bare>` shapes, empty initial `;` values with no fabricated fields, and trailing tokens after quoted unknown-scheme comma lists. No public Rust, Python, or WASM/JS API, rule, or preset membership changed.

### Features

* **documents:** add bounded OOXML and HTML data-URI document_images extraction ([#545](https://github.com/AZX-PBC-OSS/tors/issues/545)) ([c39c13f](https://github.com/AZX-PBC-OSS/tors/commit/c39c13fab1ee337529cbfe772df14c89403264ea))


### Bug Fixes

* **scrub,documents:** harden credential parsing and resource bounds ([6f3fd24](https://github.com/AZX-PBC-OSS/tors/commit/6f3fd2428be9131cf069b76d0287fe7811907a21))
* **scrub:** bound strict-tail and whitespace memos for linear scrubbing ([efc9a7f](https://github.com/AZX-PBC-OSS/tors/commit/efc9a7fe4a511ad7a2374e67034919b3bfe91340))
* **scrub:** bound URI-query, wrapper, and correlation-tail auth scrubbing ([#565](https://github.com/AZX-PBC-OSS/tors/issues/565)) ([f7ffba9](https://github.com/AZX-PBC-OSS/tors/commit/f7ffba9e03c041a944369fb46772aa93f7e1378b))
* **scrub:** close punctuation-led strict auth and quoted unknown-scheme list leaks ([#561](https://github.com/AZX-PBC-OSS/tors/issues/561)) ([9d62055](https://github.com/AZX-PBC-OSS/tors/commit/9d620553b024f7ecf263cc346c9b5af71423877a))
* **scrub:** keep rejected leading-1 bridged groups unspent for phone-only idempotence ([#572](https://github.com/AZX-PBC-OSS/tors/issues/572)) ([f9ad6bc](https://github.com/AZX-PBC-OSS/tors/commit/f9ad6bc5e9298cd1e7a90bb5c80476f83f7077f7))
* **scrub:** scrub quoted, mixed, and serialized header lists ([#563](https://github.com/AZX-PBC-OSS/tors/issues/563)) ([c1da5bc](https://github.com/AZX-PBC-OSS/tors/commit/c1da5bcb4d2ecc56c673885c94aec3f68c46ae5c))

## [0.29.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.28.0...v0.29.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* **scrub:** close nested-scheme, owner-handoff, and strict-subsumption redaction leaks ([#551](https://github.com/AZX-PBC-OSS/tors/issues/551))
* **documents:** prioritize transcript sniffing over offset PDF scan and mark Kind non_exhaustive ([#550](https://github.com/AZX-PBC-OSS/tors/issues/550))
* **documents:** `tors::documents_impl::Kind` is marked `#[non_exhaustive]`, so downstream Rust matches on `Kind` must include a wildcard arm alongside handling the new `Vtt` and `Srt` variants.
* **scrub:** api_key_headers and auth_headers_strict no longer delegate nested Authorization/Proxy-Authorization anchors through the legacy auth_headers lane; nested auth headers are masked only when auth_headers_strict itself is active. Unowned or partial-owner reserved anchors fail closed to *** instead of being preserved.
* **scrub:** auth_headers_strict, api_key_headers, and the all log preset now preserve owner-valid header and parameter anchors at value start and preserve PEM private-key headers inside credential values for their owning lanes, while standalone auth_headers and auth_headers_extended keep masking non-anchor values; separately composed builtins in CompiledRedactor now share ownership instead of overwriting each other's anchors.
* **redactor:** Same-stage overlap resolution in CompiledRedactor now preserves the ranked winner's frame and value extent when every overlapping candidate is a non-empty same-value Rule.context (redact_target="value") or exact-value capture-targeting Rule.kv alternative (so a higher-priority shorter context value rule leaves a lower-priority longer alternative's tail outside the edit), while non-alternative overlaps whose losing redaction window falls outside the winner's capture (including empty-capture winners) and two-ended containment leaks now fail closed to whole-union redaction.
* **documents:** Adds Kind::Vtt, Kind::Srt, Engine::Vtt, and StructurePayload::Vtt(VttStructure) variants in tors-core (documents feature), plus Format.VTT, Format.SRT, VttStructure, and VttCue in tors.documents / tors_documents. Exhaustive matches on those enums or structure payload unions must handle the new transcript variants.

### Features

* **documents:** add cross-page running furniture detection detect_page_furniture ([#524](https://github.com/AZX-PBC-OSS/tors/issues/524)) ([e82e4b4](https://github.com/AZX-PBC-OSS/tors/commit/e82e4b473e9e4ee9b24d648770e38759f119b89f))
* **documents:** add main_content article extraction and zero-DOM html_links ([#537](https://github.com/AZX-PBC-OSS/tors/issues/537)) ([3e7b066](https://github.com/AZX-PBC-OSS/tors/commit/3e7b06607ecf504ac000d53487ad9de9dbdba517))
* **documents:** add native WebVTT and SRT transcript parsing ([#535](https://github.com/AZX-PBC-OSS/tors/issues/535)) ([a1b68a0](https://github.com/AZX-PBC-OSS/tors/commit/a1b68a04b7f44e1155acd1fa1bb3cca02f52a147))
* **documents:** add pdf_outlines and pdf_form_fields AcroForm extraction ([#527](https://github.com/AZX-PBC-OSS/tors/issues/527)) ([8e84ec8](https://github.com/AZX-PBC-OSS/tors/commit/8e84ec869e3b90d7a6a42f37494ea6e5ffe2030a))


### Bug Fixes

* **documents:** prioritize transcript sniffing over offset PDF scan and mark Kind non_exhaustive ([#550](https://github.com/AZX-PBC-OSS/tors/issues/550)) ([50415bc](https://github.com/AZX-PBC-OSS/tors/commit/50415bc621296a562a4efc5233cc6d234ab24c4e))
* **fuzz:** keep tors-core debug assertions under -O and update security and dependency docs ([#552](https://github.com/AZX-PBC-OSS/tors/issues/552)) ([b59bd3b](https://github.com/AZX-PBC-OSS/tors/commit/b59bd3bfce20c4831259836d4668b145dc9bbab0))
* **html:** harden excluded-tag framing, synthesized element ceilings, and HTML5 end-tag recovery ([#548](https://github.com/AZX-PBC-OSS/tors/issues/548)) ([69791c8](https://github.com/AZX-PBC-OSS/tors/commit/69791c802ad3f0b1681630ae92e8cb122e2ca793))
* **redactor:** preserve raw-shadow obligations across multi-stage folded scans ([#549](https://github.com/AZX-PBC-OSS/tors/issues/549)) ([e1dbbc2](https://github.com/AZX-PBC-OSS/tors/commit/e1dbbc20e209bee48765fa3c8e97ed4f1edcde72))
* **redactor:** preserve value-targeted frames for same-value overlaps ([#538](https://github.com/AZX-PBC-OSS/tors/issues/538)) ([8751e13](https://github.com/AZX-PBC-OSS/tors/commit/8751e136c888058dcbe5a0c23612644be4fae466))
* **scrub:** close nested-scheme, owner-handoff, and strict-subsumption redaction leaks ([#551](https://github.com/AZX-PBC-OSS/tors/issues/551)) ([c8c5e6d](https://github.com/AZX-PBC-OSS/tors/commit/c8c5e6dd660eeeb95baf61f7ca960a80582cd693))
* **scrub:** enforce complete owner coverage at anchor handoffs and fail closed on malformed tails ([#546](https://github.com/AZX-PBC-OSS/tors/issues/546)) ([552c90f](https://github.com/AZX-PBC-OSS/tors/commit/552c90f8c1543f741cb5b6346925f32e02b88b18))
* **scrub:** preserve active-owner anchors and enforce strict auth-header subsumption ([#539](https://github.com/AZX-PBC-OSS/tors/issues/539)) ([1e3093d](https://github.com/AZX-PBC-OSS/tors/commit/1e3093d0bea7531ed1525de90ad3cf3efb4e46e1))

## [0.28.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.27.0...v0.28.0) (2026-12-18)


### ⚠ BREAKING CHANGES

* **scrub,documents:** (1) Introduced in commit 0e8b595d ([#511](https://github.com/AZX-PBC-OSS/tors/issues/511)): tors::redactor_impl::RedactorErrorKind adds RoundLimitExceeded and is marked #[non_exhaustive], so downstream Rust exhaustive matches must handle the new variant or add a wildcard arm (Python and WASM/JS APIs are unchanged). (2) Introduced in this commit: auth_headers, auth_headers_extended, auth_headers_strict, api_key_headers, bare_bearer, bare_bearer_strict, and the default/all log presets now preserve a valid PEM private-key header (-----BEGIN PRIVATE KEY----- or -----BEGIN <words> PRIVATE KEY[ BLOCK]-----) at the start of a credential value for secret_tokens instead of overwriting the header and leaving the PEM body readable; auth_headers_strict, api_key_headers, and the all log preset also preserve owner-valid header and parameter anchors (such as Cookie:/Set-Cookie: with an RFC 6265 <cookie-name>= pair, x-api-key:, and OAuth/API-key parameters with non-empty values) at value start for their owning lanes while failing closed on owner-declined payloads. (3) Introduced in commit 23a0ccff (#508): ColumnLayout.crossing_ratio now includes table bands and minor orientation frames in addition to crossing rows, and single-column ColumnLayout.left_line_count now counts emitted visual lines including rebuilt table records and minor frames.
* **scrub:** The opt-in `bare_bearer` and `bare_bearer_strict` log-scrubbing rules (and the `"all"` / `log:all` presets that include them) now mask bare `Bearer` credentials terminated by `!`, `?`, `#`, `&`, `|`, exact literal escaped whitespace (`\n`, `\r`, `\t`), or a trailing `:` before whitespace, escaped whitespace, or end of input (outside reserved header and OAuth anchor names). Inputs that previously left those credentials unmasked now mask the token to `***` (or the configured replacement). `LOG_RULES_DEFAULT`, `auth_headers`, and `auth_headers_strict` are unchanged.
* **scrub:** auth_headers_strict now fails closed on bare unknown-scheme Authorization values instead of treating them as non-credential prose. Authorization: opaque_tok status=500 and Authorization: opaque_tok status=200 mask whole to Authorization: ***, where earlier releases returned Authorization: *** status=500. Authorization: CustomScheme k1, k2 and Authorization: CustomScheme k1, status=200 mask whole, where earlier releases returned Authorization: ***, k2 and Authorization: ***, status=200. Authorization: ,, no longer fabricates ***: a comma-only value is left unchanged, where earlier releases returned Authorization: ***,. Glued empty or padding-only name=/name== candidates after spaces also fail closed (Authorization: ) abc==, Authorization: &abc==, Authorization: Bearer "unclosed abc==, and x-api-key: prefix abc== mask whole rather than terminating the value in the clear) in both auth_headers_strict and api_key_headers. Trailing whitespace-delimited logfmt fields, recognized header/PEM anchors, query fields, and outer closers keep their own lane. LOG_RULES_DEFAULT, auth_headers, auth_headers_extended, AUTH_HEADER_SCHEMES, the known-scheme single-credential boundary (Authorization: Bearer k1, k2 -> Authorization: Bearer ***, k2), and all public API signatures are unchanged.

### Features

* **canon:** add RFC 8785 JCS canonical_json_jcs and content_hash(spec="jcs") ([#514](https://github.com/AZX-PBC-OSS/tors/issues/514)) ([65b0b61](https://github.com/AZX-PBC-OSS/tors/commit/65b0b61ec47c09548ec9e99cb30f5bdfa5fe1a83))
* **chunk:** add section-aware Markdown chunking chunk_markdown ([#520](https://github.com/AZX-PBC-OSS/tors/issues/520)) ([c5402a2](https://github.com/AZX-PBC-OSS/tors/commit/c5402a2122f24643c4cfd794af1ec167c925803e))
* **documents:** add multi-table reading order and rotated-page visual frames ([#508](https://github.com/AZX-PBC-OSS/tors/issues/508)) ([23a0ccf](https://github.com/AZX-PBC-OSS/tors/commit/23a0ccffba66f4d644c67cfc187198cacb26ccfd))
* **fuzzy:** add semi-global fuzzy token alignment fuzzy_align_tokens ([#519](https://github.com/AZX-PBC-OSS/tors/issues/519)) ([1682124](https://github.com/AZX-PBC-OSS/tors/commit/16821244163e744ab9413da3b0689323fa944c7d))
* **redactor:** add bounded max_rounds convergence and zero-regex Rule.url ([#511](https://github.com/AZX-PBC-OSS/tors/issues/511)) ([0e8b595](https://github.com/AZX-PBC-OSS/tors/commit/0e8b595d6227aaef601c286f4f7716888bd1b26c))
* **text:** add real-word filter to word_bounds, word_bounds_iter, and word_count ([#506](https://github.com/AZX-PBC-OSS/tors/issues/506)) ([cac5ff1](https://github.com/AZX-PBC-OSS/tors/commit/cac5ff19cd09bcce561a8482f076eb877e19c28c))


### Bug Fixes

* **scrub,documents:** harden strict log-scrubbing anchor preservation and PDF layout detection ([#521](https://github.com/AZX-PBC-OSS/tors/issues/521)) ([40c9070](https://github.com/AZX-PBC-OSS/tors/commit/40c9070ccb65ed771900b912df6affd1883a4444))
* **scrub:** fail closed on auth_headers_strict unknown-scheme credentials and padded token68 ([#510](https://github.com/AZX-PBC-OSS/tors/issues/510)) ([91a4a95](https://github.com/AZX-PBC-OSS/tors/commit/91a4a95f952ea55285b8d924ff71b27f385af379))
* **scrub:** recognize punctuation delimiters after bare_bearer and bare_bearer_strict credentials ([#513](https://github.com/AZX-PBC-OSS/tors/issues/513)) ([c5514c6](https://github.com/AZX-PBC-OSS/tors/commit/c5514c6abfae874b236f2cd92dffd5e46419e562))


### Performance Improvements

* **text,py:** stream word/sentence chunking and optimize GC-safe slice_to_list ([#512](https://github.com/AZX-PBC-OSS/tors/issues/512)) ([1ef86d7](https://github.com/AZX-PBC-OSS/tors/commit/1ef86d7d8cc5deda86dbfe6b0738612bdc7301dc))

## [0.27.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.26.0...v0.27.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* **scrub:** `AUTH_HEADER_SCHEMES` now includes `"Hawk"` (19 schemes total, up from 18), so `Hawk` authorization headers (including single-parameter forms like `Authorization: Hawk mac=...`) are masked as known schemes by `auth_headers_extended`, `auth_headers_strict`, and `LOG_RULES_ALL`/`"all"`. In addition, bare known-scheme credentials in `auth_headers_strict` now stop at the RFC 9110 single-credential boundary (preserving trailing diagnostic prose after a single token, closed quoted credential, or `#auth-param` list, including after already-masked `***` or correlation tokens) while failing closed on unclosed quotes, closer-led values, glued non-boundary tails, and non-space separators such as tabs or unanchored ampersands. Top-level unknown-scheme headers, scheme-less values, quoted header frames, `api_key_headers`, `LOG_RULES_DEFAULT`, and all public signatures are unchanged.
* **scrub:** Bare `api_key_headers` values now mask across RFC 9110 comma-OWS list separators, including empty elements and `=`/`==`-padding-shaped elements, instead of stopping at the first comma followed by whitespace. Explicit `api_key_headers` and `LOG_RULES_ALL`/`"all"` output therefore changes: later credential elements and ordinary prose after an explicit header separator mask, leading `***`/valid correlation-token chains can traverse empty elements without destroying later redacted values, and comma-only empty values stay unchanged. Trailing whitespace-delimited logfmt fields, recognized header/PEM anchors, query fields, and outer closers remain outside the mask. A comma classified as record punctuation retains the existing `0.26.0` span geometry, including consumption of pre-comma OWS for an ordinary unredacted value. Glued empty or padding-shaped `name=` candidates after comma-OWS fail closed; spaced `name = value` remains a field. `LOG_RULES_DEFAULT`, all public signatures, and `auth_headers_strict` are unchanged. Nonempty generic `name=value` fields, non-OWS whitespace, and separately quoted or closer-led suffixes remain disclosed lexical boundaries.
* **documents:** `tors::pdf_impl::PagesError` and `tors::documents_impl::DocumentError` each add a `PageLimitExceeded { count: usize, limit: usize }` variant and are now marked `#[non_exhaustive]`, so downstream Rust matches on either enum must handle the new variant or include a wildcard arm. The Python API remains source-compatible.

### Features

* **documents:** attach .kind = "encrypted" on direct PDF lane ValueError ([#494](https://github.com/AZX-PBC-OSS/tors/issues/494)) ([51f73d2](https://github.com/AZX-PBC-OSS/tors/commit/51f73d2f052dc90cd2af8d93c6b710359c0b6c3f))
* **documents:** tag max_pages ceiling refusals with .kind = "page_limit_exceeded" ([#499](https://github.com/AZX-PBC-OSS/tors/issues/499)) ([5eab96f](https://github.com/AZX-PBC-OSS/tors/commit/5eab96f4fa8c0308d359ded55a6724d63509693a)), closes [#493](https://github.com/AZX-PBC-OSS/tors/issues/493)
* **scrub:** add Hawk auth scheme and preserve known-scheme log context ([#503](https://github.com/AZX-PBC-OSS/tors/issues/503)) ([191ce84](https://github.com/AZX-PBC-OSS/tors/commit/191ce8446ec23663782c66b241585251bc9b50c0)), closes [#495](https://github.com/AZX-PBC-OSS/tors/issues/495) [#496](https://github.com/AZX-PBC-OSS/tors/issues/496)
* **text:** add grapheme_bounds and grapheme_bounds_iter for UAX [#29](https://github.com/AZX-PBC-OSS/tors/issues/29) extended grapheme spans ([#501](https://github.com/AZX-PBC-OSS/tors/issues/501)) ([1a94560](https://github.com/AZX-PBC-OSS/tors/commit/1a945600a1a90f147933650179e7ee17ca676c6f))


### Bug Fixes

* **documents:** stop PptxTable from double-counting gridSpan and hMerge cells ([#498](https://github.com/AZX-PBC-OSS/tors/issues/498)) ([9f889c9](https://github.com/AZX-PBC-OSS/tors/commit/9f889c93ca363ade6c37afdd054d116eb35de4de))
* **scrub:** mask comma-OWS multi-value lists in api_key_headers ([#502](https://github.com/AZX-PBC-OSS/tors/issues/502)) ([9ce7a98](https://github.com/AZX-PBC-OSS/tors/commit/9ce7a9873f0721429f189eb422590d0e3ee1627f)), closes [#500](https://github.com/AZX-PBC-OSS/tors/issues/500)


### Documentation

* **scrub:** sync auth_headers_strict boundary disclosures and runtime docstrings ([#504](https://github.com/AZX-PBC-OSS/tors/issues/504)) ([65ca60c](https://github.com/AZX-PBC-OSS/tors/commit/65ca60cedb068a5301fe351a31bdd6e7462a75db))

## [0.26.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.25.0...v0.26.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* **scrub:** `presigned_url_sigs` now masks raw standard base64 `+`, `/`, and interior or trailing `=` characters in presigned URL signature and session-token values (for example `X-Amz-Security-Token`, `X-Goog-Signature`) instead of stopping at the first unencoded base64 character; a leading `=` is rejected so equality comparisons like `if sig==1:` stay untouched.
* **wasm:** In `@azx-pbc/tors`, unknown option keys passed to `Rule.*` or `Seg.*` builders now throw `TorsError("invalid_spec")`, and unknown keys passed to `CompiledRedactor.matchedLabelsFolded` or `findSpansFolded` now throw `TorsError("invalid_argument")` instead of being ignored.
* **documents:** ODF packages (odt, ods, odp) now resolve to structured payloads (OdtStructure, OdsStructure, OdpStructure) on document_structure(..., backend="auto") instead of reporting no structure support.
* **scrub:** The URI userinfo authority scanner now recognizes a first-colon canonical port (1..=65535 with no leading zero) followed immediately by `&`, `;`, or `,` and an ASCII `key=` field as the end of a bare origin rather than part of a password. Bare ported origins (`url=https://example.test:8080&email=ada@example.test`) and ported passwordless authorities (`https://token@host:8080&email=ada@example.test`) now preserve the following log field instead of masking through its trailing `@`; percent-encode `&`, `;`, or `,` (`%26`, `%3B`, `%2C`) in unframed numeric port-shaped passwords or email-shaped usernames before a canonical port to retain password masking. Fail-closed behavior is retained for escaped `DETAIL:` markers, ported passworded DSNs without a path terminator, passwords with an internal `@` before `:port&key=`, and compact single-quoted Python repr strings.
* **documents:** The shared pre-open ZIP container audit tightens container acceptance across both office lanes: (1) the `office_oxide` single-part decompressed size ceiling is lowered from 512 MiB to 128 MiB; (2) the `office_oxide` inflate-ratio check floor is lowered from 64 MiB to 16 MiB; (3) uniform entry-count (100,000 entries), inflate-ratio (1,000x above the 16 MiB floor), strong-encryption, and local/central file header consistency guards now run before both `anydoc` and `office_oxide` parse ZIP-backed containers.
* **fold:** tors.unfold_spans on a FoldedText produced with with_offsets=False that changed the text now raises ValueError with .kind == "refused" instead of passing spans through unmapped (previously documented as an unmapped pass-through). Identity folds and 1:1 neutralized-surrogate copies continue to pass spans through unchanged; callers mapping spans from non-identity folds must request offsets (with_offsets=True, the default).
* **scrub:** `pub enum LogRule` adds three variants (`AuthHeadersStrict`, `BareBearerStrict`, `ApiKeyHeaders`) and is now marked `#[non_exhaustive]`, so downstream Rust matches on `LogRule` must handle the new variants or include a wildcard arm. `LOG_RULES_ALL_NAMES` changes type from `[&str; 17]` to `&[&str]` and `LogRule::ALL` changes type from `[LogRule; 17]` to `&[LogRule]`. In addition, `LOG_RULES_ALL` and the `"all"` preset expand from 17 to 20 rules (adding `auth_headers_strict`, `bare_bearer_strict`, and `api_key_headers`), while `LOG_RULES_DEFAULT` (11 rules) and `rules=None` remain unchanged.

### Features

* **base64:** add strict_padding_bits to b64_decode for RFC 4648 3.5 trailing bits ([#475](https://github.com/AZX-PBC-OSS/tors/issues/475)) ([19cc63d](https://github.com/AZX-PBC-OSS/tors/commit/19cc63d24dd55882d8f1a0c3db5cc1d6f69be56c))
* **base64:** support URL-safe and unpadded base64 encoding and decoding ([#451](https://github.com/AZX-PBC-OSS/tors/issues/451)) ([1419d07](https://github.com/AZX-PBC-OSS/tors/commit/1419d07f333c66d11b32a4f5a8e8373b777ffd8d))
* **documents:** add max_pages ceiling to pdf_link_uris and PdfDocument.link_uris ([#479](https://github.com/AZX-PBC-OSS/tors/issues/479)) ([0ecaeb7](https://github.com/AZX-PBC-OSS/tors/commit/0ecaeb72889fe5317f5533998b146d6928a8e44e))
* **documents:** add max_pages pre-inspection ceiling to pdf_classify, page_layout, and page_geometry ([#448](https://github.com/AZX-PBC-OSS/tors/issues/448)) ([cca0388](https://github.com/AZX-PBC-OSS/tors/commit/cca03889c792388754b594967196937328bce85e))
* **documents:** add reusable PdfDocument handle for sync and aio pipelines ([#458](https://github.com/AZX-PBC-OSS/tors/issues/458)) ([4f04525](https://github.com/AZX-PBC-OSS/tors/commit/4f04525ef709dbac4f720a659c47c9878a2989ab))
* **documents:** add streaming ODF structure for ODT, ODS, and ODP ([#487](https://github.com/AZX-PBC-OSS/tors/issues/487)) ([07da06b](https://github.com/AZX-PBC-OSS/tors/commit/07da06b08e21ac62a18272344ba86106082ad8bf))
* **documents:** unify ZIP container audit, shared StructureBudget, DOCX completion, and PptxStructure ([#485](https://github.com/AZX-PBC-OSS/tors/issues/485)) ([e159289](https://github.com/AZX-PBC-OSS/tors/commit/e15928970de0f96da951b88483c1276d85182605))
* **encoding:** add decode_auto with tiered BOM, UTF-8, and heuristic decoding ([#452](https://github.com/AZX-PBC-OSS/tors/issues/452)) ([737a2c0](https://github.com/AZX-PBC-OSS/tors/commit/737a2c00f54821b4ce88926a63ffbe9de9daf21a))
* **fold:** add search and canonical folding stages, origin_ends, and error kinds to fold_with_offsets ([#483](https://github.com/AZX-PBC-OSS/tors/issues/483)) ([bb02c8a](https://github.com/AZX-PBC-OSS/tors/commit/bb02c8a6bdc4b7554d8e3e22a555a73bd1d9d2e1))
* **html:** add optional tag_separator parameter to strip_html_tags ([#449](https://github.com/AZX-PBC-OSS/tors/issues/449)) ([2e9cd1e](https://github.com/AZX-PBC-OSS/tors/commit/2e9cd1ee222b6722d7b0a93ddf0c2630e495e110))
* **json:** guarantee repair_json_loads totality, nesting bounds, deadline metering, and O(N) CharBuffer ([#454](https://github.com/AZX-PBC-OSS/tors/issues/454)) ([f407232](https://github.com/AZX-PBC-OSS/tors/commit/f407232417451ba5940d7f1ed4c7d7714e6d47c5))
* **key-matcher:** allow separator_equivalence in exact mode ([#481](https://github.com/AZX-PBC-OSS/tors/issues/481)) ([51bb034](https://github.com/AZX-PBC-OSS/tors/commit/51bb0342ed20150f6cfbf8013967c7ff916010e4))
* **key-matcher:** cap query input with max_input_chars and a fail-closed on_limit_exceeded ([#472](https://github.com/AZX-PBC-OSS/tors/issues/472)) ([941618d](https://github.com/AZX-PBC-OSS/tors/commit/941618dd4211d1fca3c1e28608ab10a89093521c))
* **patterns:** add max_matches budget to CompiledPatterns.find_overlapping ([#474](https://github.com/AZX-PBC-OSS/tors/issues/474)) ([96493bc](https://github.com/AZX-PBC-OSS/tors/commit/96493bc9a9d21f27aec8f439197110c889cdf3f9))
* **redactor:** add literal rules, namespace presets, and builtin allowlist exemptions ([#450](https://github.com/AZX-PBC-OSS/tors/issues/450)) ([b86a466](https://github.com/AZX-PBC-OSS/tors/commit/b86a4662eb045315a8d2487d11f052d6a104ecf4))
* **redactor:** add single-pass matched_labels and matched_labels_folded to CompiledRedactor ([#453](https://github.com/AZX-PBC-OSS/tors/issues/453)) ([b504249](https://github.com/AZX-PBC-OSS/tors/commit/b50424950e34d0665210a03cb0c571fb73d45aa5))
* **regex:** add CompiledRegex for linear-time matching of caller-supplied patterns ([#470](https://github.com/AZX-PBC-OSS/tors/issues/470)) ([d1d4390](https://github.com/AZX-PBC-OSS/tors/commit/d1d439028866c55fa65ecdac6c0360d2fced407b))
* **scrub:** add AUTH_HEADER_SCHEMES export, auth_headers_strict, bare_bearer_strict, and api_key_headers rules ([#480](https://github.com/AZX-PBC-OSS/tors/issues/480)) ([fa95e7c](https://github.com/AZX-PBC-OSS/tors/commit/fa95e7cd536d6d7d772b14ec652f449a48f12f04))
* **scrub:** add wa- minted gateway tokens and a urlsafe guard on the w-/wa- tail bands ([#484](https://github.com/AZX-PBC-OSS/tors/issues/484)) ([33d069d](https://github.com/AZX-PBC-OSS/tors/commit/33d069df16914600da799db02c59483ef0f81c07))
* **text:** add strip_accents, strip_unstorable, and strip_controls ANSI and replacement modes ([#446](https://github.com/AZX-PBC-OSS/tors/issues/446)) ([4d7902d](https://github.com/AZX-PBC-OSS/tors/commit/4d7902d138cd2b4ee930af05db4e6cb01705048c))


### Bug Fixes

* **documents:** keep running-chrome artifact stamps in geometric reading order ([#473](https://github.com/AZX-PBC-OSS/tors/issues/473)) ([336d60b](https://github.com/AZX-PBC-OSS/tors/commit/336d60b6374e437fdc7054a6387ea446ac422420))
* **scrub:** mask raw base64 presigned credentials and tighten pre-release checks ([#489](https://github.com/AZX-PBC-OSS/tors/issues/489)) ([fa4f7f5](https://github.com/AZX-PBC-OSS/tors/commit/fa4f7f50777605e06649d22e5fa10e9ad65fe795))
* **scrub:** preserve scrub_secrets tokens, conninfo mask punctuation, proxy_authorization headers, and stage-ordering docs ([#471](https://github.com/AZX-PBC-OSS/tors/issues/471)) ([a5d8446](https://github.com/AZX-PBC-OSS/tors/commit/a5d8446d7d8b4918223ef99d928075115d9f6e0a))
* **scrub:** stop bare ported URLs at glued log fields ([#486](https://github.com/AZX-PBC-OSS/tors/issues/486)) ([19c0bf5](https://github.com/AZX-PBC-OSS/tors/commit/19c0bf5eadee1cabbb5677e59af5e90af39c9eca))


### Miscellaneous Chores

* **deps:** refresh aged Rust, Python, Node, and workflow dependencies ([#488](https://github.com/AZX-PBC-OSS/tors/issues/488)) ([b483cee](https://github.com/AZX-PBC-OSS/tors/commit/b483cee0cad62e856aea4dd0cd4b6ff4e27486c7))

## [0.25.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.24.0...v0.25.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **scrub:** URI userinfo scanners now stop at RFC-illegal framing characters (" < > { } [ ]) unconditionally and treat unencoded log sub-delimiters (& ; , ' ( )) before the first colon as authority boundaries. Bare URLs followed by query, semicolon, JSON, or repr fields (including timestamped logs) are no longer swallowed into a later email's @, leaving downstream contact-email redaction intact. Passwords after : continue to mask all RFC sub-delims and unencoded @ whole; pre-colon delimiters in usernames must be percent-encoded, and unquoted colon-bearing log tails retain existing fail-closed behavior.
* **documents:** tors.documents path-taking functions now reject bare bytes, bytearray, and memoryview values in the path= parameter with TypeError (directing callers to pass data=... for raw bytes), matching sniff(path=...) and has_macros(path=...) uniformly. os.PathLike objects returning bytes continue to be accepted.
* **documents:** page_images, page_layout, and pdf_classify now fail closed with ValueError (PdfError::InvalidPdf) when an unencrypted PDF page or multi-page call exceeds Form XObject expansion or image-handle ceilings (or when an encrypted page exceeds the page-level Form Do or direct image-handle ceiling), rather than silently returning images: [] on page_images or expanding unbounded Form XObject DAGs. Callers processing multi-page PDFs can isolate healthy pages using pages=[i] and skip over-budget pages.
* **scrub:** LogRule adds UriQueryCredsBare, AuthHeadersExtended, and UriUserinfoPasswordless; RuleSet widens to u32; LOG_RULES_ALL expands from 14 to 17 rules across Python, Rust, and TypeScript (@azx-pbc/tors). Callers passing rules="all" or LOG_RULES_ALL activate the three new rules, and Rust callers exhaustively matching LogRule must handle the new variants. LOG_RULES_DEFAULT and rules="default" are unchanged.
* **documents:** Corrupt or missing streams on selected string-typed PR_HTML (0x1013001F or 0x1013001E) now fail document conversion with ValueError instead of silently falling back to RTF or plain text. Callers needing partial degradation can inspect MsgStructure.
* **redactor:** Pre-1.0 Rust struct and enum additions: RuleSpec adds `pub allow_case_insensitive: bool`, and `RuleSpecKind::Kv` adds `split_camel_case: bool`, `separator_equivalence: bool`, and `case_fold: KeyCaseFold`. Rust callers constructing or exhaustively matching these types must include the new fields. Existing Python, JSON, and JS callers using defaults have no behavioral change.

### Features

* **documents:** add layout=paragraphs paragraph restoration to pdf text extraction ([#427](https://github.com/AZX-PBC-OSS/tors/issues/427)) ([448416d](https://github.com/AZX-PBC-OSS/tors/commit/448416d4eb99fcd884716790f203f62bda780dc9)), closes [#368](https://github.com/AZX-PBC-OSS/tors/issues/368)
* **documents:** add max_pages ceiling to pdf extractors and pages= selection to pdf_classify ([#421](https://github.com/AZX-PBC-OSS/tors/issues/421)) ([43772c5](https://github.com/AZX-PBC-OSS/tors/commit/43772c5a59d551c1fe1417cd37734f7f00597c13)), closes [#388](https://github.com/AZX-PBC-OSS/tors/issues/388) [#391](https://github.com/AZX-PBC-OSS/tors/issues/391)
* **documents:** add pdf column layout analysis and ocr quality signals ([#405](https://github.com/AZX-PBC-OSS/tors/issues/405)) ([2ee268d](https://github.com/AZX-PBC-OSS/tors/commit/2ee268db3731f14cfbde23cfaa97641f69c091c4))
* **documents:** add seekable sniff(path=...) and fail-closed has_macros ([#378](https://github.com/AZX-PBC-OSS/tors/issues/378)) ([#441](https://github.com/AZX-PBC-OSS/tors/issues/441)) ([778ff2e](https://github.com/AZX-PBC-OSS/tors/commit/778ff2e631b8157d434442b7c80562f27975a921))
* **html:** add strip_html_tags to base tors and tors.aio ([#418](https://github.com/AZX-PBC-OSS/tors/issues/418)) ([84efbc0](https://github.com/AZX-PBC-OSS/tors/commit/84efbc0a40177ed3084fd2bc3a608add2fc41319)), closes [#392](https://github.com/AZX-PBC-OSS/tors/issues/392)
* **redactor:** add rule allowlists, kv key-matching parity, Literal aliases, and key matcher len/repr ([#426](https://github.com/AZX-PBC-OSS/tors/issues/426)) ([57b988c](https://github.com/AZX-PBC-OSS/tors/commit/57b988c3643f90ca54922223020db2d160d1b9fd)), closes [#381](https://github.com/AZX-PBC-OSS/tors/issues/381) [#382](https://github.com/AZX-PBC-OSS/tors/issues/382) [#400](https://github.com/AZX-PBC-OSS/tors/issues/400) [#401](https://github.com/AZX-PBC-OSS/tors/issues/401)
* **scrub:** add max_input_chars limits to the standalone scrubbers ([#422](https://github.com/AZX-PBC-OSS/tors/issues/422)) ([08b9446](https://github.com/AZX-PBC-OSS/tors/commit/08b944626f442c7a2b28a31f1e842ffa73d5dc77)), closes [#385](https://github.com/AZX-PBC-OSS/tors/issues/385)
* **scrub:** add uri_query_creds_bare, auth_headers_extended, and uri_userinfo_passwordless ([#384](https://github.com/AZX-PBC-OSS/tors/issues/384), [#386](https://github.com/AZX-PBC-OSS/tors/issues/386), [#395](https://github.com/AZX-PBC-OSS/tors/issues/395)) ([#439](https://github.com/AZX-PBC-OSS/tors/issues/439)) ([351f125](https://github.com/AZX-PBC-OSS/tors/commit/351f125369b3010bb21eb6d2a0cff3a75f016928))
* **search:** add CompiledPatterns case-folding, word boundaries, contains, and find_overlapping ([#403](https://github.com/AZX-PBC-OSS/tors/issues/403)) ([f90299f](https://github.com/AZX-PBC-OSS/tors/commit/f90299f6b2298b44522417bd7fba5771da5094ce))
* **truncate:** add truncate_to_bytes for byte-budget truncation ([#424](https://github.com/AZX-PBC-OSS/tors/issues/424)) ([c8b8254](https://github.com/AZX-PBC-OSS/tors/commit/c8b8254269bb9c7f510961eded1586ee8b21d0af)), closes [#339](https://github.com/AZX-PBC-OSS/tors/issues/339)


### Bug Fixes

* **documents:** normalize implicit xlsx cell rows to 0-based coordinates ([#419](https://github.com/AZX-PBC-OSS/tors/issues/419)) ([abcb5ed](https://github.com/AZX-PBC-OSS/tors/commit/abcb5edb494047c124dfffde389b8cff619675cd)), closes [#407](https://github.com/AZX-PBC-OSS/tors/issues/407)
* **documents:** read spec-ordered property tags in Outlook .msg reader ([#442](https://github.com/AZX-PBC-OSS/tors/issues/442)) ([96bb516](https://github.com/AZX-PBC-OSS/tors/commit/96bb516902d9795476ee2f552c6ebae83c7063f4))
* **documents:** read string-typed PidTagBodyHtml in Outlook .msg reader ([#434](https://github.com/AZX-PBC-OSS/tors/issues/434)) ([#438](https://github.com/AZX-PBC-OSS/tors/issues/438)) ([4df7351](https://github.com/AZX-PBC-OSS/tors/commit/4df73516e7ad2be9370e78095422ffdee2c2368c))
* **documents:** recover textless empty pages via drawn raster boxes and guard Form XObject expansion ([#428](https://github.com/AZX-PBC-OSS/tors/issues/428), [#436](https://github.com/AZX-PBC-OSS/tors/issues/436)) ([#440](https://github.com/AZX-PBC-OSS/tors/issues/440)) ([1c5ee5a](https://github.com/AZX-PBC-OSS/tors/commit/1c5ee5a0a84734a8c5eb60e3ac259810dbce764f))
* **pdf:** promote short clean text pages misclassified as scans ([#412](https://github.com/AZX-PBC-OSS/tors/issues/412)) ([e101f60](https://github.com/AZX-PBC-OSS/tors/commit/e101f602a34ee0b884aedc06bc5e968357009b00)), closes [#396](https://github.com/AZX-PBC-OSS/tors/issues/396)
* **pii:** require domestic contact_phone separator strictly between digits ([#406](https://github.com/AZX-PBC-OSS/tors/issues/406)) ([d7e84a5](https://github.com/AZX-PBC-OSS/tors/commit/d7e84a505b2f394c23ea32b460c2437e9703dbc1))
* **redaction:** validate folded-lane candidates on their folded capture ([#420](https://github.com/AZX-PBC-OSS/tors/issues/420)) ([9744712](https://github.com/AZX-PBC-OSS/tors/commit/9744712057291822e9f46332427dfc941e1b4408)), closes [#411](https://github.com/AZX-PBC-OSS/tors/issues/411)
* **redactor:** make kv suffix matching linear and address pre-release audit findings ([#445](https://github.com/AZX-PBC-OSS/tors/issues/445)) ([fb2b6f9](https://github.com/AZX-PBC-OSS/tors/commit/fb2b6f93758a1f0b699bb65403eec5686831550b))
* **scrub:** preserve assignment anchors in bare_bearer and add scrub_log_text string presets ([#408](https://github.com/AZX-PBC-OSS/tors/issues/408)) ([7a40297](https://github.com/AZX-PBC-OSS/tors/commit/7a4029751094ed71dce0f6946a7d7c0552af784d))
* **scrub:** prevent uri userinfo scanners from swallowing log delimiters into email domains ([#429](https://github.com/AZX-PBC-OSS/tors/issues/429)) ([#443](https://github.com/AZX-PBC-OSS/tors/issues/443)) ([2583cf9](https://github.com/AZX-PBC-OSS/tors/commit/2583cf9716988a01ed5bbc2e56722a3e25f3979d))

## [0.24.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.23.4...v0.24.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **redactor:** `CompiledRedactor::contains` (Rust) and `WasmRedactor::contains` (WASM) now return a fallible `Result<bool, ...>` instead of `bool` so `max_input_chars` overflow is surfaced uniformly under the default `"throw"` policy. In `@azx-pbc/tors`, `CompiledRedactor.findSpans(text, resolveOverlaps)` now validates `resolveOverlaps` strictly as a boolean (`invalid_argument` on non-boolean values such as `null` or strings instead of implicit coercion).
* **scrub:** `LOG_RULES_ALL` and `rules="all"` in `scrub_log_text` (Rust, Python, and `@azx-pbc/tors`) now include the opt-in `uri_userinfo_full` and `bare_bearer` rules (`12` -> `14` rules). `LOG_RULES_DEFAULT` and default `scrub_log_text(text)` behavior are unchanged.
* **secrets:** pii:api_keys and secret:* scanners now redact unambiguous vendor-prefixed secrets immediately preceded by '-' (e.g. foo-ghp_..., prefix-AKIA..., id-xoxb-...).
* **pii:** pii:credit_card no longer matches card-digit runs directly glued to ASCII alphanumeric characters (e.g. VISA4111..., ...1111exp, hex commit SHAs).
* **scrub:** scrub_log_text() / scrubLogText() now redact Cookie: and Set-Cookie: headers by default and mask aws_secret_access_key= in the shared uri_query_creds / conninfo rules; Rust tors_core::scrub_impl::LogRule adds the CookieHeaders variant.
* **documents:** `pdf_classify` now raises `ValueError` (or `OSError` on I/O errors) when `pdf_oxide` surfaces a per-page classification error instead of silently reporting `"empty"`, and Rust `tors_core::pdf_impl::Classification` now carries a public `pages: Vec<PageClassification>` field.
* **documents:** `page_layout` now raises `ValueError` (or `OSError` on I/O errors) when `pdf_oxide` surfaces a page-tree, page-box, content, or resource error on any selected page instead of returning a blank entry. Callers that need healthy pages from a partially damaged PDF can retry per page with `pages=[i]`.
* **documents:** `Backend`, `Format`, and `PageKind` now inherit from `enum.StrEnum`, so `str(member)` and `f"{member}"` return the member value (e.g. `"docx"`) instead of `"Format.DOCX"`.

### Features

* **documents:** add bounded Outlook .msg extraction and structure support ([#319](https://github.com/AZX-PBC-OSS/tors/issues/319)) ([3f96c04](https://github.com/AZX-PBC-OSS/tors/commit/3f96c0442fb5f8674ca9c5fbd23ee624b118d3b1))
* **documents:** add standalone pdf_page_text and aio twin ([#352](https://github.com/AZX-PBC-OSS/tors/issues/352)) ([f95e059](https://github.com/AZX-PBC-OSS/tors/commit/f95e059e686c53cb0d8c87a2aad72d8da24b28dc)), closes [#336](https://github.com/AZX-PBC-OSS/tors/issues/336)
* **documents:** decode Excel numFmt temporal cells and bound XlsxStructure cell text ([#316](https://github.com/AZX-PBC-OSS/tors/issues/316)) ([7acfec3](https://github.com/AZX-PBC-OSS/tors/commit/7acfec3529b02c4be195546824d111c9cd7ea615))
* **documents:** expose single-open per-page PDF Markdown (pdf_page_markdown) ([#312](https://github.com/AZX-PBC-OSS/tors/issues/312)) ([2fc1948](https://github.com/AZX-PBC-OSS/tors/commit/2fc1948007998c24d2026be3a6ebb7561dc10072))
* **eval:** support duplicates="preserve_positions" across IR metrics ([#349](https://github.com/AZX-PBC-OSS/tors/issues/349)) ([2c51da7](https://github.com/AZX-PBC-OSS/tors/commit/2c51da72b2e90d2cc20789a0fdac444f43e36817)), closes [#320](https://github.com/AZX-PBC-OSS/tors/issues/320)
* **redaction:** add optional Unicode simple casefolding (case_fold="unicode") to CompiledKeyMatcher ([#365](https://github.com/AZX-PBC-OSS/tors/issues/365)) ([1746235](https://github.com/AZX-PBC-OSS/tors/commit/1746235e9175d8f2150e810fa4df687bd14293f8))
* **redaction:** add split_camel_case, separator_equivalence, and Aho-Corasick to CompiledKeyMatcher ([#356](https://github.com/AZX-PBC-OSS/tors/issues/356)) ([73a1fa4](https://github.com/AZX-PBC-OSS/tors/commit/73a1fa42bf25a9f802037bea220f2199d63079d6)), closes [#331](https://github.com/AZX-PBC-OSS/tors/issues/331) [#332](https://github.com/AZX-PBC-OSS/tors/issues/332)
* **redactor:** add max_input_chars, fail-closed overflow mode, and find_spans_folded ([#359](https://github.com/AZX-PBC-OSS/tors/issues/359)) ([fa5155c](https://github.com/AZX-PBC-OSS/tors/commit/fa5155c2dc59f12c1958b210e291d3efd1a0c29a)), closes [#334](https://github.com/AZX-PBC-OSS/tors/issues/334) [#338](https://github.com/AZX-PBC-OSS/tors/issues/338)
* **scrub:** add cookie_headers default rule and promote aws_secret_access_key ([#329](https://github.com/AZX-PBC-OSS/tors/issues/329)) ([09c9c23](https://github.com/AZX-PBC-OSS/tors/commit/09c9c234f843332456a51423845009bc4fafcd6a))
* **scrub:** add opt-in uri_userinfo_full and bare_bearer log rules ([#358](https://github.com/AZX-PBC-OSS/tors/issues/358)) ([7d10022](https://github.com/AZX-PBC-OSS/tors/commit/7d10022f3c9c99ac35d80f4e8ff8ce86ba13ccb6)), closes [#330](https://github.com/AZX-PBC-OSS/tors/issues/330) [#333](https://github.com/AZX-PBC-OSS/tors/issues/333)
* **secrets:** allow hyphen left boundary before unambiguous secret prefixes ([#348](https://github.com/AZX-PBC-OSS/tors/issues/348)) ([dc48463](https://github.com/AZX-PBC-OSS/tors/commit/dc48463e854dfa177dddf1e6213e38a4636bdb71)), closes [#324](https://github.com/AZX-PBC-OSS/tors/issues/324)
* **text:** add grapheme-safe suffix truncation (truncate_suffix_to_bounds) ([#350](https://github.com/AZX-PBC-OSS/tors/issues/350)) ([51ad8f2](https://github.com/AZX-PBC-OSS/tors/commit/51ad8f2ac4a54316d518f88db93ea774ece7917c)), closes [#321](https://github.com/AZX-PBC-OSS/tors/issues/321)
* **text:** add whitespace-preserving nfkc_default_ignorable fold mode ([#351](https://github.com/AZX-PBC-OSS/tors/issues/351)) ([d4581ec](https://github.com/AZX-PBC-OSS/tors/commit/d4581ecff0bf4df1ce816cb1a7cef270b7247f0e)), closes [#323](https://github.com/AZX-PBC-OSS/tors/issues/323)


### Bug Fixes

* **documents:** decode HTML bytes via BOM, WHATWG meta prescan, UTF-8, and bounded chardetng ([#327](https://github.com/AZX-PBC-OSS/tors/issues/327)) ([c0e1499](https://github.com/AZX-PBC-OSS/tors/commit/c0e149938bf8ab471db5e6a6c7f4884891e05bed))
* **documents:** fail closed on PDF page_layout engine errors ([#326](https://github.com/AZX-PBC-OSS/tors/issues/326)) ([717aef7](https://github.com/AZX-PBC-OSS/tors/commit/717aef7882ca0b5a3e926b80f2b4048454d5d1b8))
* **documents:** fail closed on pdf_classify page errors and expose per-page evidence ([#328](https://github.com/AZX-PBC-OSS/tors/issues/328)) ([dd6bc5f](https://github.com/AZX-PBC-OSS/tors/commit/dd6bc5f8d71440890b826801476a12c1397fbe5f))
* **documents:** harden sniff bounds, metered-lane precedence, and bounded reads ([#346](https://github.com/AZX-PBC-OSS/tors/issues/346)) ([9e41c8d](https://github.com/AZX-PBC-OSS/tors/commit/9e41c8d74428f5239207fe96f081842e71e986a3))
* **documents:** migrate Backend, Format, and PageKind to StrEnum ([#325](https://github.com/AZX-PBC-OSS/tors/issues/325)) ([ced1f14](https://github.com/AZX-PBC-OSS/tors/commit/ced1f14c72a88daf0db3ffc0b64c9ae021fe42b5))
* **pii:** enforce non-alphanumeric boundaries on credit_card ([#347](https://github.com/AZX-PBC-OSS/tors/issues/347)) ([989bb85](https://github.com/AZX-PBC-OSS/tors/commit/989bb85eb57d8558fb669a2e4e8d6eed48891d96)), closes [#322](https://github.com/AZX-PBC-OSS/tors/issues/322)
* pre-release MSG HTML decoding, Arc views, scaling/cap test hardening, and strict Pyright scope ([#372](https://github.com/AZX-PBC-OSS/tors/issues/372)) ([892651d](https://github.com/AZX-PBC-OSS/tors/commit/892651d0c9698db63030d4cc4e3b0722d330f7c5))
* **redaction:** canonicalize uri_userinfo before pg_detail_lines, support email usernames, and drop literal U+FFFD in nfkc_renderless ([#318](https://github.com/AZX-PBC-OSS/tors/issues/318)) ([1a1b243](https://github.com/AZX-PBC-OSS/tors/commit/1a1b2437e06dce57a1516f4cf35c7acfc3bdcfd1))
* **tests:** remove brittle wall-clock test and dead scratchpad in gfm_strip_impl ([#313](https://github.com/AZX-PBC-OSS/tors/issues/313)) ([8acb20a](https://github.com/AZX-PBC-OSS/tors/commit/8acb20a0d205bc4379c9714e44d73787b9f66eb6))
* **typing,toolchain:** pin Python 3.14.10 with CI UV_PYTHON, covariant JSONValue, generic rank_fuse/IR, and single-source _types ([#317](https://github.com/AZX-PBC-OSS/tors/issues/317)) ([89581e6](https://github.com/AZX-PBC-OSS/tors/commit/89581e619a83f3617586ea02b183636783a09f97))


### Performance Improvements

* **core:** eliminate quadratic core/JSON/redactor paths and harden PyO3 boundaries ([#369](https://github.com/AZX-PBC-OSS/tors/issues/369)) ([f8f09ac](https://github.com/AZX-PBC-OSS/tors/commit/f8f09acac10680143e4096c11a502c5a0df53324))
* **documents:** eliminate quadratic documents/PDF paths and harden memory bounds ([#371](https://github.com/AZX-PBC-OSS/tors/issues/371)) ([45593c6](https://github.com/AZX-PBC-OSS/tors/commit/45593c61946d43b3bff898bd2195428bae8503ee))
* **pdf:** interleave extract_text and to_markdown per page in pdf_extract ([#315](https://github.com/AZX-PBC-OSS/tors/issues/315)) ([0935ebf](https://github.com/AZX-PBC-OSS/tors/commit/0935ebf1c66e9a1381fe1d66196841b261e3ea9f))


### Documentation

* sync documentation, stubs, and docstrings to v0.24.0 behavior ([#370](https://github.com/AZX-PBC-OSS/tors/issues/370)) ([5d8eea4](https://github.com/AZX-PBC-OSS/tors/commit/5d8eea42941e205385e1d85d84d4161b0a0634c8))


### Miscellaneous Chores

* **deps:** resolve serde 1.0.228 across Cargo lockfiles after 1.0.229 yank ([#335](https://github.com/AZX-PBC-OSS/tors/issues/335)) ([ed43f4a](https://github.com/AZX-PBC-OSS/tors/commit/ed43f4a06c0b75f50ae240080374cd161f665210))
* v0.24 hygiene, Axis 4 typing pins, aged deps refresh, and timing-lane hardening ([#361](https://github.com/AZX-PBC-OSS/tors/issues/361)) ([6ce6d40](https://github.com/AZX-PBC-OSS/tors/commit/6ce6d405a5a3f02a12d650dbf6690b71c0ba2b2f))

## [0.23.4](https://github.com/AZX-PBC-OSS/tors/compare/v0.23.3...v0.23.4) (2026-12-07)


### Bug Fixes

* **deps:** bump serde_json to 1.0.157 (RUSTSEC-2026-0649/0650) and enforce lock/cooldown gates ([#310](https://github.com/AZX-PBC-OSS/tors/issues/310)) ([2fb9ba5](https://github.com/AZX-PBC-OSS/tors/commit/2fb9ba555949c1b1e4ddb4c3345a5048f5c2d46d))

## [0.23.3](https://github.com/AZX-PBC-OSS/tors/compare/v0.23.2...v0.23.3) (2026-12-07)


### Bug Fixes

* **fuzzy:** accept any Iterable[str] in get_close_matches ([#309](https://github.com/AZX-PBC-OSS/tors/issues/309)) ([bba8eb4](https://github.com/AZX-PBC-OSS/tors/commit/bba8eb415b708c9f095b0eb1a8ef18a7bd176059))


### Miscellaneous Chores

* **deps-js:** bump typescript from 5.9.3 to 7.0.2 in /tors-wasm/js ([#301](https://github.com/AZX-PBC-OSS/tors/issues/301)) ([0e96fc9](https://github.com/AZX-PBC-OSS/tors/commit/0e96fc9b230693729d76210b4e86462be16be2ce))

## [0.23.2](https://github.com/AZX-PBC-OSS/tors/compare/v0.23.1...v0.23.2) (2026-12-06)


### Bug Fixes

* **pii,docs,fuzz:** exclude canonical UUIDs from credit_card/iban, fix domestic phone space-bridging, expand fuzz coverage, and tighten stubs/CI ([#299](https://github.com/AZX-PBC-OSS/tors/issues/299)) ([9e7dda1](https://github.com/AZX-PBC-OSS/tors/commit/9e7dda152bd1c12adda424dc88698daad1ac5d58))

## [0.23.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.23.0...v0.23.1) (2026-12-06)


### Bug Fixes

* **grounding:** never shrink a matched run to a sentence that splits a word ([#295](https://github.com/AZX-PBC-OSS/tors/issues/295)) ([c272766](https://github.com/AZX-PBC-OSS/tors/commit/c2727669556d5144931385abfba6375a0d68181d))
* monotonic folded redaction, steady chunk_to_budget GIL, missing-brace JSON repair, and MinHash determinism ([#296](https://github.com/AZX-PBC-OSS/tors/issues/296)) ([1b78874](https://github.com/AZX-PBC-OSS/tors/commit/1b78874ce7dcb0edb2fd635705c9cbeb2b81b705))
* **redaction:** stop contact_phone domestic scanner from matching canonical UUIDs ([#288](https://github.com/AZX-PBC-OSS/tors/issues/288)) ([80b7ba5](https://github.com/AZX-PBC-OSS/tors/commit/80b7ba554ac672721d29a8e7c3c62377e13e92cf))


### Performance Improvements

* **near-dup,grounding:** exact prefix filter for shingle dedup and precomputed DP shape table ([#293](https://github.com/AZX-PBC-OSS/tors/issues/293)) ([41dd863](https://github.com/AZX-PBC-OSS/tors/commit/41dd863ad9ab63fc056238c6c77bcb6348e6c686))

## [0.23.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.22.1...v0.23.0) (2026-12-04)


### Features

* comprehensive hardening across documents, redaction, chunking, schema repair, FFI, and WASM ([#285](https://github.com/AZX-PBC-OSS/tors/issues/285)) ([f01ba34](https://github.com/AZX-PBC-OSS/tors/commit/f01ba345453c02e7e3f53f5050cff40f601cd664))

## [0.22.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.22.0...v0.22.1) (2026-12-04)


### Miscellaneous Chores

* **deps:** update rust, python, and github actions dependencies ([#268](https://github.com/AZX-PBC-OSS/tors/issues/268)) ([aca936d](https://github.com/AZX-PBC-OSS/tors/commit/aca936d38aef0fd6ba0b63ee893a53d98ee50472))

## [0.22.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.21.0...v0.22.0) (2026-12-04)


### Features

* **redaction:** surrogate-total FFI, contains_folded, nfkc_renderless, nonprintable strip_controls, and WASM parity ([#267](https://github.com/AZX-PBC-OSS/tors/issues/267)) ([d7fd734](https://github.com/AZX-PBC-OSS/tors/commit/d7fd734cf6552651b5158374136bad444f07730c))


### Bug Fixes

* **redaction:** evaluate kv anchors at the enclosing key token start ([#265](https://github.com/AZX-PBC-OSS/tors/issues/265)) ([d4779d4](https://github.com/AZX-PBC-OSS/tors/commit/d4779d4346cf13f7313515c867ce220cb10b6cb6))

## [0.21.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.20.0...v0.21.0) (2026-12-03)


### Features

* **redaction:** run scrub_log_text to a bounded fixed point in one call ([#263](https://github.com/AZX-PBC-OSS/tors/issues/263)) ([4d579f2](https://github.com/AZX-PBC-OSS/tors/commit/4d579f29979b73802a00b9ee5883be539ac94bbc))


### Miscellaneous Chores

* **python:** require 3.12+ and trim CI to 3.12/3.13/3.14 ([#261](https://github.com/AZX-PBC-OSS/tors/issues/261)) ([624930e](https://github.com/AZX-PBC-OSS/tors/commit/624930ed9b9e08fadbe928abb5738981349bbda6))

## [0.20.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.19.1...v0.20.0) (2026-12-03)


### Features

* **tors-wasm:** add lean Node/Bun TypeScript WASM package (@azx-pbc/tors) ([#257](https://github.com/AZX-PBC-OSS/tors/issues/257)) ([614a8f1](https://github.com/AZX-PBC-OSS/tors/commit/614a8f1ae162474304c07e0e7f6e311c36da403f))


### Bug Fixes

* **redaction:** escape-aware oauth_tokens, extended query creds, and quote-preserving O(n) Rule.kv ([#259](https://github.com/AZX-PBC-OSS/tors/issues/259)) ([4524d9b](https://github.com/AZX-PBC-OSS/tors/commit/4524d9b1bf3058bd3512d44315a24c9181eaad59))

## [0.19.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.19.0...v0.19.1) (2026-12-03)


### Bug Fixes

* **redaction:** guard standalone auth_headers schemes with length and digit checks ([#255](https://github.com/AZX-PBC-OSS/tors/issues/255)) ([08dff7b](https://github.com/AZX-PBC-OSS/tors/commit/08dff7b8a9faf34d322f84272048856a7c56a1bf))

## [0.19.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.18.1...v0.19.0) (2026-12-02)


### Features

* **documents:** add HTML exclude_tags, html5ever html_title, and single-pass html_extract ([#253](https://github.com/AZX-PBC-OSS/tors/issues/253)) ([f12dc2e](https://github.com/AZX-PBC-OSS/tors/commit/f12dc2ef3d5b90c0199e3fe6db7954bafa7b49af))
* **redaction:** add WASM-ready feature graph, vendor/protocol/PII redaction, folding, and CompiledRedactor ([#254](https://github.com/AZX-PBC-OSS/tors/issues/254)) ([a2198e3](https://github.com/AZX-PBC-OSS/tors/commit/a2198e3f82fdc5cb1a88c4becbf40eee2a44621a))


### Miscellaneous Chores

* **build:** harden Rust DX, release profile, supply-chain, and lint gates ([#252](https://github.com/AZX-PBC-OSS/tors/issues/252)) ([64b10f9](https://github.com/AZX-PBC-OSS/tors/commit/64b10f947c7fc72526ba864326db84e1ef933bcd))
* **deps-rust:** bump jsonschema ([#238](https://github.com/AZX-PBC-OSS/tors/issues/238)) ([e8eb2cf](https://github.com/AZX-PBC-OSS/tors/commit/e8eb2cfaaa843bed45dbe8d7576112f2ec133963))
* **deps:** refresh Rust and Python lockfiles and resync UCD 17 word-demote table ([#249](https://github.com/AZX-PBC-OSS/tors/issues/249)) ([1f294d0](https://github.com/AZX-PBC-OSS/tors/commit/1f294d08591b08935cf313505b1d65e22e259c0d))

## [0.18.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.18.0...v0.18.1) (2026-10-30)


### Miscellaneous Chores

* **deps-rust:** the pyo3 0.30 migration ([#234](https://github.com/AZX-PBC-OSS/tors/issues/234)) ([cfa6c22](https://github.com/AZX-PBC-OSS/tors/commit/cfa6c221bf2c2269eaf97ae7cc94d792828e72a1))

## [0.18.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.17.1...v0.18.0) (2026-10-30)


### Features

* **documents:** the document_structure surface ([#209](https://github.com/AZX-PBC-OSS/tors/issues/209) [#210](https://github.com/AZX-PBC-OSS/tors/issues/210) [#211](https://github.com/AZX-PBC-OSS/tors/issues/211)) ([1fb2e67](https://github.com/AZX-PBC-OSS/tors/commit/1fb2e67c741e1b2468e14d305da01872a1984a0f))
* **documents:** the page_geometry and page_layout surfaces ([#203](https://github.com/AZX-PBC-OSS/tors/issues/203)) ([a058030](https://github.com/AZX-PBC-OSS/tors/commit/a058030a3d40a9fc906241d7d0ec6a92ae675816))
* **documents:** the page_images and page_text_chars surfaces ([#205](https://github.com/AZX-PBC-OSS/tors/issues/205) [#206](https://github.com/AZX-PBC-OSS/tors/issues/206)) ([17bcce0](https://github.com/AZX-PBC-OSS/tors/commit/17bcce0650a41f9205b1393ba7fed2a21e758270))
* **documents:** the page-tables surface ([#204](https://github.com/AZX-PBC-OSS/tors/issues/204)) ([19d07c5](https://github.com/AZX-PBC-OSS/tors/commit/19d07c5abefa6eea8ca9a21da473b0d3e72d3631))
* **documents:** the pdf_page_labels and pdf_security surfaces ([#207](https://github.com/AZX-PBC-OSS/tors/issues/207) [#208](https://github.com/AZX-PBC-OSS/tors/issues/208)) ([64a0fea](https://github.com/AZX-PBC-OSS/tors/commit/64a0feacaf9b6353a70bba9614c15aa5235bbfc3))


### Bug Fixes

* **chunk:** the chunk_quality surface at document scale ([#226](https://github.com/AZX-PBC-OSS/tors/issues/226)) ([82c86d8](https://github.com/AZX-PBC-OSS/tors/commit/82c86d851a31d2f415cae2cecbbf8fb221ff2b8a))
* **documents:** the bounds and precedence fixes from the release review ([#230](https://github.com/AZX-PBC-OSS/tors/issues/230)) ([c46b137](https://github.com/AZX-PBC-OSS/tors/commit/c46b137775538e9fd46049e5b36cd3f7c769cdb7))
* **json:** streaming rewind split, schema date validity gate, sentinel message ([#229](https://github.com/AZX-PBC-OSS/tors/issues/229)) ([82e3ce5](https://github.com/AZX-PBC-OSS/tors/commit/82e3ce51797575636babf51189973991a61f556e))
* **security:** the redaction posture batch ([#232](https://github.com/AZX-PBC-OSS/tors/issues/232)) ([286df3a](https://github.com/AZX-PBC-OSS/tors/commit/286df3a8f6e047fad9df15f5f6d9007638fb9c33))
* **text:** search + similarity core fixes ([#228](https://github.com/AZX-PBC-OSS/tors/issues/228)) ([96b478a](https://github.com/AZX-PBC-OSS/tors/commit/96b478a8344aab671a23e1d7436d191e23dfa9a7))


### Documentation

* **documents:** the evidence-grounded extraction recipe ([#212](https://github.com/AZX-PBC-OSS/tors/issues/212)) ([8ea29f8](https://github.com/AZX-PBC-OSS/tors/commit/8ea29f899f87bcd8554a76f350a3d3b296cc3226))


### Miscellaneous Chores

* **ci:** the release-readiness batch - the msrv gate, the fuzz-lock deny pass, and the no-App release fallbacks ([#227](https://github.com/AZX-PBC-OSS/tors/issues/227)) ([5cd32d0](https://github.com/AZX-PBC-OSS/tors/commit/5cd32d0131969c457b320c91e2f82d3e1b09d95b))
* **deps-ci:** bump Swatinem/rust-cache in the github-actions group ([#217](https://github.com/AZX-PBC-OSS/tors/issues/217)) ([18e1c57](https://github.com/AZX-PBC-OSS/tors/commit/18e1c5783e9d61e55aa3c99daddbe99d32dd47e4))
* **deps-py:** bump the python-minor-patch group ([#218](https://github.com/AZX-PBC-OSS/tors/issues/218)) ([3aa6966](https://github.com/AZX-PBC-OSS/tors/commit/3aa696692b43b4922f2d61a3be0d3c1cb6309d6f))
* **deps-rust:** bump jsonschema from 0.58.6 to 0.60.1 ([#231](https://github.com/AZX-PBC-OSS/tors/issues/231)) ([41dfbfd](https://github.com/AZX-PBC-OSS/tors/commit/41dfbfd634cb4e9525f30be94d8ceead05b6db0c))
* **deps:** rev the rust, actions, and python dependency trees ([#215](https://github.com/AZX-PBC-OSS/tors/issues/215)) ([c6819a7](https://github.com/AZX-PBC-OSS/tors/commit/c6819a7755bbdf0036bd8f62b3b5d11f5737f6ce))

## [0.17.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.17.0...v0.17.1) (2026-10-19)


### Bug Fixes

* **json-repair:** the streaming escape resolution matches the engine's lanes ([#192](https://github.com/AZX-PBC-OSS/tors/issues/192)) ([63df387](https://github.com/AZX-PBC-OSS/tors/commit/63df38729244719d20816ddfd59b854bf46a112a))

## [0.17.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.16.0...v0.17.0) (2026-10-07)


### Features

* **json-repair:** add the stateful streaming repairer (tors.JsonRepairer) ([#175](https://github.com/AZX-PBC-OSS/tors/issues/175)) ([a98d783](https://github.com/AZX-PBC-OSS/tors/commit/a98d78373b6400277f854f877ecf11770652ebec))

## [0.16.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.15.1...v0.16.0) (2026-10-07)


### Features

* **chunk,grounding:** the chunk-quality evaluation surface and the grounding-report composition ([#173](https://github.com/AZX-PBC-OSS/tors/issues/173)) ([a0a4518](https://github.com/AZX-PBC-OSS/tors/commit/a0a451865a5ee3c5dca643f5054fa1a3784dd3d3))
* **fusion:** score_fuse -- the score-based fusion siblings (combmnz, borda, linear) ([#174](https://github.com/AZX-PBC-OSS/tors/issues/174)) ([1cc182c](https://github.com/AZX-PBC-OSS/tors/commit/1cc182cf9c09846302a9e3714982cf2e90139a78))
* **minhash:** superminhash engine, b-bit compression, and consistent weighted sampling ([#176](https://github.com/AZX-PBC-OSS/tors/issues/176)) ([52a97e4](https://github.com/AZX-PBC-OSS/tors/commit/52a97e4921435ac41c4a1f6907604d6206a58a6d))


### Bug Fixes

* **docs,parser:** the orchestrator-review's fix-forward ([#179](https://github.com/AZX-PBC-OSS/tors/issues/179)) ([2437d6c](https://github.com/AZX-PBC-OSS/tors/commit/2437d6c558a6584828374d6e32ba17996ad4f23b))
* **docs:** the retro-review's table repair — the [#176](https://github.com/AZX-PBC-OSS/tors/issues/176) merge resolution's blank line split the README feature table ([#182](https://github.com/AZX-PBC-OSS/tors/issues/182)) ([d0a4c31](https://github.com/AZX-PBC-OSS/tors/commit/d0a4c31d73023364df509f983d4d88448e5a789c))


### Performance Improvements

* **lsh:** the candidate dedup's per-band sort + linear merge ([#180](https://github.com/AZX-PBC-OSS/tors/issues/180)) ([15d51a5](https://github.com/AZX-PBC-OSS/tors/commit/15d51a55623d7792c315df8e60381b97f28cafbe))


### Documentation

* **aio:** state the actual wrapping policy instead of the blanket sync-only rule ([#181](https://github.com/AZX-PBC-OSS/tors/issues/181)) ([528a181](https://github.com/AZX-PBC-OSS/tors/commit/528a18168ba7c16f1e9b7a7d8a87518d686e83df))

## [0.15.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.15.0...v0.15.1) (2026-09-26)


### Bug Fixes

* **docs:** remove the assembled fragments from the docs tree, gate the docs build on PRs ([#163](https://github.com/AZX-PBC-OSS/tors/issues/163)) ([73a6671](https://github.com/AZX-PBC-OSS/tors/commit/73a667106fc83612060afb9a39e49324b73f8eb7))

## [0.15.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.14.0...v0.15.0) (2026-09-26)


### Features

* **ranking,scrub:** weighted rank fusion + extended credential param names ([#159](https://github.com/AZX-PBC-OSS/tors/issues/159)) ([a6e6828](https://github.com/AZX-PBC-OSS/tors/commit/a6e6828b56eb7f113d48bcbc9a6cc445faffe760))


### Documentation

* **api:** every exported name documented, every aio twin stated, every example executed ([#162](https://github.com/AZX-PBC-OSS/tors/issues/162)) ([70587ac](https://github.com/AZX-PBC-OSS/tors/commit/70587acb1b8d0a68c036d3dbfae3e0c7e03b3bcf))

## [0.14.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.13.0...v0.14.0) (2026-09-25)


### Features

* **scrub:** secret-token redaction grammars ([#157](https://github.com/AZX-PBC-OSS/tors/issues/157)) ([cb913e9](https://github.com/AZX-PBC-OSS/tors/commit/cb913e96b988fd6eb59ac15ee72383e2833aa13c))

## [0.13.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.12.0...v0.13.0) (2026-09-25)


### Features

* **lsh:** minhash banding candidate pairs ([#154](https://github.com/AZX-PBC-OSS/tors/issues/154)) ([8e818cf](https://github.com/AZX-PBC-OSS/tors/commit/8e818cfbcc855e95db645a5cce6fd97d3aad7faf))

## [0.12.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.11.0...v0.12.0) (2026-09-25)


### Features

* **chunking:** token-budget chunking with overlap ([#151](https://github.com/AZX-PBC-OSS/tors/issues/151)) ([b1e31a9](https://github.com/AZX-PBC-OSS/tors/commit/b1e31a9f8ab216d7ca5bd4d900ea669ee272e236))
* **grounding:** sentence-level grounding batch + source coverage ([#150](https://github.com/AZX-PBC-OSS/tors/issues/150)) ([eb0113c](https://github.com/AZX-PBC-OSS/tors/commit/eb0113ce63cfeb212b1d538b4df8bd7633fb418d))
* **similarity:** near-duplicate detection and dedup helpers ([#149](https://github.com/AZX-PBC-OSS/tors/issues/149)) ([754aab3](https://github.com/AZX-PBC-OSS/tors/commit/754aab33ee006bcb53850395a820921d3ecb1c54))

## [0.11.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.10.1...v0.11.0) (2026-09-24)


### Features

* **grounding:** rouge-w snippet highlighting with uax [#29](https://github.com/AZX-PBC-OSS/tors/issues/29) tokenization ([#146](https://github.com/AZX-PBC-OSS/tors/issues/146)) ([99c70a0](https://github.com/AZX-PBC-OSS/tors/commit/99c70a0be8baf25d188cf009c9a5ae5e02d8d98c))


### Bug Fixes

* **ci:** pin pyodide-build in the wasm lane ([#145](https://github.com/AZX-PBC-OSS/tors/issues/145)) ([c414c15](https://github.com/AZX-PBC-OSS/tors/commit/c414c1528aca848c89722f9f8b9cd17919d3b05e))

## [0.10.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.10.0...v0.10.1) (2026-09-21)


### Bug Fixes

* **grounded:** content-dedup the refinement candidates — a repetitive source cannot starve a near match ([#143](https://github.com/AZX-PBC-OSS/tors/issues/143)) ([7ccccdf](https://github.com/AZX-PBC-OSS/tors/commit/7ccccdf1f084e94d64cb3b06b00ad3689298f169))

## [0.10.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.9.0...v0.10.0) (2026-09-20)


### Features

* **py:** the typed surface stops lying about shapes ([#138](https://github.com/AZX-PBC-OSS/tors/issues/138)) ([95a8c32](https://github.com/AZX-PBC-OSS/tors/commit/95a8c32f8f17632f4b6448529c457b46302b2f44))

## [0.9.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.8.0...v0.9.0) (2026-09-20)


### Features

* **aio:** the search/replace and code-block families' async twins ([e9c8ff5](https://github.com/AZX-PBC-OSS/tors/commit/e9c8ff504399f514d1286aa3979d75ab436f71ba))


### Bug Fixes

* **hardening:** the red-team round's findings, closed at their roots ([83c650b](https://github.com/AZX-PBC-OSS/tors/commit/83c650bcc15b7c62a60aadc294e1dfc995eddb24))

## [0.8.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.7.0...v0.8.0) (2026-09-19)


### Features

* **chunk:** the structure-aware markdown chunking — the heading level, bounding, fence-inert, zero-build preserved ([#124](https://github.com/AZX-PBC-OSS/tors/issues/124)) ([718b941](https://github.com/AZX-PBC-OSS/tors/commit/718b9412735565ad788c349de4f0b99412e92d09))
* **aio:** word_bounds/sentence_bounds async twins, and the docs' truth corrections ([#133](https://github.com/AZX-PBC-OSS/tors/issues/133)) ([cc26514](https://github.com/AZX-PBC-OSS/tors/commit/cc265148ad73058d79b4f07a138fbd55b5688d9f))


### Bug Fixes

* the tracker sweep, red-teamed, self-contained, and smoke-clean ([#118](https://github.com/AZX-PBC-OSS/tors/issues/118)) ([2312172](https://github.com/AZX-PBC-OSS/tors/commit/23121729b177edbba84690108b3fb1d1d404b2b8))
* **schema:** the constrained bigint gate refuses the schema instead of validating lossily ([#122](https://github.com/AZX-PBC-OSS/tors/issues/122)) ([a6ca0dc](https://github.com/AZX-PBC-OSS/tors/commit/a6ca0dc6e73ad58f698426737975d18d2bf9f5c1))
* **py:** the adoption seams — the free-threading keyword drops, __version__ ships on the runtime and typed surfaces ([#121](https://github.com/AZX-PBC-OSS/tors/issues/121)) ([4d3df23](https://github.com/AZX-PBC-OSS/tors/commit/4d3df234a5c2671efe959a2a87cb79cbb1f0c6d5))


### Performance Improvements

* **pii, search, repair:** bucketed key families, id-indexed masked splice, integer address probes ([#109](https://github.com/AZX-PBC-OSS/tors/issues/109)) ([431eda8](https://github.com/AZX-PBC-OSS/tors/commit/431eda8b1633abaead121b1c257baa17262c49e7))

## [0.7.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.6.1...v0.7.0) (2026-09-17)


### Features

* add the uuid7 helper trio (uuid7_timestamp_ms, uuid_version, uuid_parse) ([e99f10a](https://github.com/AZX-PBC-OSS/tors/commit/e99f10a3f720897f803164c5f88367dcf4f5e491))
* **canon:** criterion bench at an object-size ladder ([e8f52fc](https://github.com/AZX-PBC-OSS/tors/commit/e8f52fc2c4f344eb4ffc8b047bff4fe1be844252))
* **canon:** fuzz target over adversarial value trees, wired into the run lists ([1e52d65](https://github.com/AZX-PBC-OSS/tors/commit/1e52d65caa866c0aa71afac30c1edf1e5ed3471f))
* **canon:** GIL heartbeat and wall cells with measured budgets ([b11fcf4](https://github.com/AZX-PBC-OSS/tors/commit/b11fcf489c52e83489ba8bcb6f54c7a65d635b2c))
* **canon:** tors.content_hash — the json.dumps-compatible object content hash ([94b4f04](https://github.com/AZX-PBC-OSS/tors/commit/94b4f04b2503da98d03eca447d5ed0b4c7e75b67))
* **charset:** first_invalid_offender, the offender detail for rejection UX ([b44c1af](https://github.com/AZX-PBC-OSS/tors/commit/b44c1af4ea6be5ceab35a6a483caf5b46d0492e9))
* **charset:** pinned common-alphabet constants (B62/B64URL/HEX) answering the validator-scope question ([6fb1100](https://github.com/AZX-PBC-OSS/tors/commit/6fb1100ce71b3fa4f7cbd48d8defebc5e304ba70))
* first_invalid_charset — batch codepoint-set validator, one detach per batch ([#53](https://github.com/AZX-PBC-OSS/tors/issues/53)) ([77a90a4](https://github.com/AZX-PBC-OSS/tors/commit/77a90a41758f56737f09a5de1e3149451fada31e))
* **hash:** digest-bytes spellings for the raw-digest call sites ([67ac84d](https://github.com/AZX-PBC-OSS/tors/commit/67ac84d632c2014fcfad289b432944fc4db907e0))
* **minhash:** docs -- api reference, family row and count, scope cut, perf rows, license table ([25dcca3](https://github.com/AZX-PBC-OSS/tors/commit/25dcca33081d1fb55d3cd839e128524406acde68))
* **minhash:** fuzz target, wired into all three run lists ([7a08ae3](https://github.com/AZX-PBC-OSS/tors/commit/7a08ae3de70400230cd91fe25687967570b972c5))
* **minhash:** GIL heartbeat and wall-time cells, plus the criterion bench ([7ef1bba](https://github.com/AZX-PBC-OSS/tors/commit/7ef1bba57528eaf28aba296d88b05ac9e50441f1))
* **minhash:** MinHash signatures for near-dup recall, oracle-pinned (issue [#62](https://github.com/AZX-PBC-OSS/tors/issues/62)) ([d456109](https://github.com/AZX-PBC-OSS/tors/commit/d45610927affa05de89edb7a39c7df01ab2177b2))
* one-shot hashing surface: md5/sha1/sha256/sha512 digets + hmac-sha256 request signing ([131273c](https://github.com/AZX-PBC-OSS/tors/commit/131273c1a0544cb26b789a6860946cf9be797806))
* **pii:** add the pii fuzz target and criterion bench ([8166c9e](https://github.com/AZX-PBC-OSS/tors/commit/8166c9eec4fa4c80aeb429ee94439176c80bbfe1))
* **pii:** domestic NANP shapes for contact_phone ([282d7e3](https://github.com/AZX-PBC-OSS/tors/commit/282d7e3c1f0ab6602d057e7a9e037785d5b21410))
* **pii:** per-family key selection, five new families, scrub_pii_report ([c8ed006](https://github.com/AZX-PBC-OSS/tors/commit/c8ed006cdfef629480d17027103f1bd006f54d2b))
* **pii:** pin the GIL and wall cells, document the scrub surface ([e8891b7](https://github.com/AZX-PBC-OSS/tors/commit/e8891b77686aa7e97e1b512f9ba4d7d701a5bd57))
* **pii:** port the contact-material scrub as tors.scrub_pii ([d618fa2](https://github.com/AZX-PBC-OSS/tors/commit/d618fa27f2196d8f219df3ae0e87cff77239e821))
* **pii:** the api_keys rule — scanner, per-rule salt split, binding ([bd92b1e](https://github.com/AZX-PBC-OSS/tors/commit/bd92b1e73ade314d2fb65d5458b7146e27cbac51))
* **pii:** wire the aio twin ([59ad804](https://github.com/AZX-PBC-OSS/tors/commit/59ad80469b347eb17e7cc92634b0e527aca4c493))
* **random:** add the random-generation family (strings, hex, b62, b64url, uuid4, uuid7) ([0f6ee65](https://github.com/AZX-PBC-OSS/tors/commit/0f6ee6555f3dd6146603afe227325e1ec96048e4))
* **random:** uuid4_bytes and uuid7_bytes ([11c677d](https://github.com/AZX-PBC-OSS/tors/commit/11c677dc066fe8c76600e71ce462ab639db851b8))
* **scan:** escape-parity byte scan core + contains_unescaped/find_unescaped binding (issue [#50](https://github.com/AZX-PBC-OSS/tors/issues/50)) ([fae7ee8](https://github.com/AZX-PBC-OSS/tors/commit/fae7ee8f5e98e7101ed91f9b1ed1334efd1733b8))
* **scan:** utf16_byte_len core + binding + export (issue [#52](https://github.com/AZX-PBC-OSS/tors/issues/52)) ([b969455](https://github.com/AZX-PBC-OSS/tors/commit/b9694559ffaae303c173c5f95b8604f259574cf5))
* **scan:** utf8_byte_len core + binding + export (issue [#52](https://github.com/AZX-PBC-OSS/tors/issues/52)) ([2f01930](https://github.com/AZX-PBC-OSS/tors/commit/2f01930ae90eff92a398c2006b4858088ad1a026))
* scrub_log_text, the named-rule log-scrub grammar ([6257031](https://github.com/AZX-PBC-OSS/tors/commit/62570310f80576fe2d519e4281f504a37062fbae))
* the api_keys rule for scrub_pii, format-anchored credential scrubbing ([e44c994](https://github.com/AZX-PBC-OSS/tors/commit/e44c994b92b37b48a2a132fa16df2e43f3914993))


### Bug Fixes

* address red-team findings on minhash_signature - injective framing, dedup sweep, index-based seed, streamed tokens ([3dca85e](https://github.com/AZX-PBC-OSS/tors/commit/3dca85e1d738d43a37ea68eec625fb642b8ed9dc))
* address red-team on content_hash - depth caps, iter bounds, mixed nesting docs, drop-in-detach ([c918249](https://github.com/AZX-PBC-OSS/tors/commit/c9182491eb12b6b3e537cd2ca54e516b06e11b4f))
* address red-team on first_invalid_charset - delink uuid_parse, normalize docs, bands ([9505c10](https://github.com/AZX-PBC-OSS/tors/commit/9505c1054f1409914bf6acf38090e5a1242ab746))
* address red-team on hashing - digest fuzz/bench/GIL twins, doc bands ([71c885f](https://github.com/AZX-PBC-OSS/tors/commit/71c885f0dda46993ce3f666795fbf2055f17ab87))
* address red-team on random-generation - fork probe, bias battery, RFC anchor, docs ([981bcd0](https://github.com/AZX-PBC-OSS/tors/commit/981bcd0c0693486a2fd0a88720ce39b6959d0e7d))
* address red-team on scrub_log_text - linearize userinfo, vendored regen, exhaustive tables ([446c079](https://github.com/AZX-PBC-OSS/tors/commit/446c079e5ed5d97b8f55629a6c218125311de847))
* address red-team on scrub_pii - threat-model docs, independent Nd table, domestic guard, clean-boundary ([9e951b4](https://github.com/AZX-PBC-OSS/tors/commit/9e951b4cc5fc11972e36c4a869908ed061fb4c78))
* address red-team on unescaped scan - unbounded fuzz oracle, sweep counts, asserts ([3d721f2](https://github.com/AZX-PBC-OSS/tors/commit/3d721f2bb23d9a20947de7a276b9cff016d7027c))
* address red-team on utf8_byte_len stacked - fresh-vs-repeat, cache proof, checked arith ([b8ddefb](https://github.com/AZX-PBC-OSS/tors/commit/b8ddefbd65065f646d81f362dd40410c40c467d6))
* address red-team on uuid7 helpers - bytes footnote, future-proof found, caret pin, message pins ([0c93201](https://github.com/AZX-PBC-OSS/tors/commit/0c93201e0d315ada7f369b202788de62211eedad))
* batch of tracker bugs, bounded and pinned ([#95](https://github.com/AZX-PBC-OSS/tors/issues/95)) ([9a7793c](https://github.com/AZX-PBC-OSS/tors/commit/9a7793ca5936621b9515895e0cb93de8bc1e7693))
* **canon:** honor overridden rich comparison on subclass dict keys ([4777e5d](https://github.com/AZX-PBC-OSS/tors/commit/4777e5dd3785ddb37226f8f45de9acf752af90b9))
* **canon:** protocol iteration for subclass containers, matching json.dumps ([422e1fa](https://github.com/AZX-PBC-OSS/tors/commit/422e1fa212d0cdbdce0ac77740bdd20d052966d7))
* **canon:** widen the int/bool key-sort fast path to bool keys ([ce642af](https://github.com/AZX-PBC-OSS/tors/commit/ce642af8ffec1a0b4093878aceb6b35d2ab1edc3))
* CI - 3.10 tomllib fallback, ASan-safe fuzz huge arm ([9be9ee3](https://github.com/AZX-PBC-OSS/tors/commit/9be9ee3e1c31815ecc2f1b19f67253c7bd87173a))
* CI - box-independent huge-window memory gate ([7e38e9f](https://github.com/AZX-PBC-OSS/tors/commit/7e38e9f527bf42b32c19107b70b648fc368e0ec2))
* CI - eliminate huge-window retention ([383b86b](https://github.com/AZX-PBC-OSS/tors/commit/383b86b7eec23e48862e8eb82b7cb2e2071c289f))
* CI - eliminate huge-window retention at the source ([7302e78](https://github.com/AZX-PBC-OSS/tors/commit/7302e78dcbedb1df357bff5ed11bb4be946de01d))
* CI - fuzz crash + UCD freshness pins ([87adef8](https://github.com/AZX-PBC-OSS/tors/commit/87adef843c7fecb046480a5dcfa2154d7eb96d07))
* CI - recursion-safe boundary test construction ([369a9e5](https://github.com/AZX-PBC-OSS/tors/commit/369a9e5bac813bf0bd9bc764eb59488d98782033))
* CI - version-gate UCD toolchain pin ([b13ff21](https://github.com/AZX-PBC-OSS/tors/commit/b13ff2107a638986a1a11d021ba508f7e63fbff0))
* close NO-GO - token-breaker digest isolation, BOTH-lane guard, fuzz assert, docs ([c9631db](https://github.com/AZX-PBC-OSS/tors/commit/c9631db622ff552578fb331d8425697a64d09dd6))
* **documents:** bound the document read ([#80](https://github.com/AZX-PBC-OSS/tors/issues/80)) ([c8604c9](https://github.com/AZX-PBC-OSS/tors/commit/c8604c951a6d18b5998fc5e2192f4a524b9a2564))
* lint ([376e026](https://github.com/AZX-PBC-OSS/tors/commit/376e02643ab1f235c77ff34229cdbd3e3bba98d7))
* lint ([b1b2621](https://github.com/AZX-PBC-OSS/tors/commit/b1b262123d88462fdb6a5b24697003dc9b3d3004))
* lint - fmt/clippy/ruff ([338b4c1](https://github.com/AZX-PBC-OSS/tors/commit/338b4c1e8493c2146f051273517c03bb0ef3e993))
* lint - fmt/ruff/clippy for hashing CI ([15216ec](https://github.com/AZX-PBC-OSS/tors/commit/15216ec1fba6565448054b963e32d19ea3b7f7b8))
* lint - imports/fmt ([03ecd55](https://github.com/AZX-PBC-OSS/tors/commit/03ecd55d3b367ffa8061d38ebe13e57c48e98e44))
* **pii:** linearize the PEM mismatched-END flood ([34ad678](https://github.com/AZX-PBC-OSS/tors/commit/34ad678a73c26c11f2ba5570fc6cd82bb1b2c30d))
* **pii:** map span ends at the verbatim head boundary affinely ([6b3eb21](https://github.com/AZX-PBC-OSS/tors/commit/6b3eb21e8737a4e2d6e0e682c1dbe145b327f984))
* post-rebase lint conformance - rustfmt wrap, clippy doc-lazy-continuation in scan_impl docs, one E501 wrap (same three fixes the integration tree needed) ([5a9186b](https://github.com/AZX-PBC-OSS/tors/commit/5a9186b44ce95077abfb4dff46cdd54c0eda46c3))
* **random:** align seed to the house int-like convention ([016b7aa](https://github.com/AZX-PBC-OSS/tors/commit/016b7aa5c4ea16c3f072a60af5249e0416689615))
* **random:** catchable MemoryError on oversized lengths ([6a277eb](https://github.com/AZX-PBC-OSS/tors/commit/6a277eb15acd016f318385cdb5d05b41e17615b0))
* residual charset - grapheme/confusable/hoist docs, pins ([ba3b05b](https://github.com/AZX-PBC-OSS/tors/commit/ba3b05b6aa2b8c345e2338c668124495518817fe))
* residual content_hash - threat-fitted caps, delegated-sort bounds, protocol budget honesty ([54d0329](https://github.com/AZX-PBC-OSS/tors/commit/54d03293645ce4de70548f5c1917d1b389da1be5))
* residual hashing - checksum notes, HMAC docs, pins ([a978014](https://github.com/AZX-PBC-OSS/tors/commit/a978014b5f0489d391624c8cd488935784e5fb5c))
* residual minhash - huge-window memory, cost honesty, distinct worst-case, binding hardening ([c66731c](https://github.com/AZX-PBC-OSS/tors/commit/c66731c29baab511d6dbd51740f7b7a0ba2bdb0e))
* residual random - cargo guard, ceiling matrix, docs ([d1c536f](https://github.com/AZX-PBC-OSS/tors/commit/d1c536f5b0ceac1dc379f6203b0af09b1eb0171d))
* residual scrub_log - warning, tripwire, lemmas, policy ([9df9370](https://github.com/AZX-PBC-OSS/tors/commit/9df9370a8d8eed381a915c2dfe0c9674c21d6b06))
* residual scrub_pii - leak docs, oracle freshness, guard pins ([4048f3f](https://github.com/AZX-PBC-OSS/tors/commit/4048f3f0669649192c296035def3bf519c343f57))
* residual unescaped - budget shape, CJK row, header honesty ([d3fa063](https://github.com/AZX-PBC-OSS/tors/commit/d3fa06380bdb222d1e68a074dc9aef64db8786c0))
* residual utf8_len - fallible core, airtight detach pin, docs ([1da2d98](https://github.com/AZX-PBC-OSS/tors/commit/1da2d989f3e7c3fe16f950d3ee3a69fe6bbe94e4))
* residual uuid7 - message honesty, doc wording ([fbd1dff](https://github.com/AZX-PBC-OSS/tors/commit/fbd1dff023505bccd6d8f3b9321373988a949612))
* **scan:** satisfy clippy byte_char_slices in the crate-side sweep ([924baba](https://github.com/AZX-PBC-OSS/tors/commit/924baba28649f285bbeac6d7ef03e6767385d248))
* **scan:** the utf16 ASCII fast path and cross-arch-honest wall cells; restore the scan family-table rows ([075ed7b](https://github.com/AZX-PBC-OSS/tors/commit/075ed7b690af895fd8f1bfb2026765e659ab119a))
* **scrub:** import the oracle for the corner pin ([8d838a4](https://github.com/AZX-PBC-OSS/tors/commit/8d838a4bae945560bc507d7397214d9308dda4d7))
* **scrub:** memoize the escaped-DETAIL pass's line state, not per needle ([06eb03b](https://github.com/AZX-PBC-OSS/tors/commit/06eb03b37a519e3067f79565ffecede04698a135))
* **scrub:** the honest convergence contract — a param mask can unblock a userinfo match on pass two ([36798fe](https://github.com/AZX-PBC-OSS/tors/commit/36798fe52bae5e73d2cc584281eb3dd2ebccd3ae))
* the ten open tracker bugs, bounded, pinned, and red-teamed ([#106](https://github.com/AZX-PBC-OSS/tors/issues/106)) ([32a9c7d](https://github.com/AZX-PBC-OSS/tors/commit/32a9c7d55658986fe45cfb23bb2fa7b87bec08e1))
* **uuid:** the all-versions datetime.timezone.utc spelling (3.10 has no datetime.UTC) ([92dbed4](https://github.com/AZX-PBC-OSS/tors/commit/92dbed4fc5ae6b7332557bb90e409bbaf6e8a1b4))


### Performance Improvements

* bench the first_invalid_charset core over 1/10/100-item batches ([#53](https://github.com/AZX-PBC-OSS/tors/issues/53)) ([654a6ca](https://github.com/AZX-PBC-OSS/tors/commit/654a6ca6657068c764c044b895663a28de9d83d1))
* **scan:** unescaped_scan criterion group + bench-corpus parity pins ([fc3adc5](https://github.com/AZX-PBC-OSS/tors/commit/fc3adc5ddb9fa6a6ccd484f6a986b5ed22c9a112))
* **scan:** utf16_byte_len wall cells, heartbeat cell, bench group (issue [#52](https://github.com/AZX-PBC-OSS/tors/issues/52)) ([d80912e](https://github.com/AZX-PBC-OSS/tors/commit/d80912eaa20e986412a7309db5fbd56f1d833da4))
* **scan:** utf8_byte_len criterion group ([1e1b171](https://github.com/AZX-PBC-OSS/tors/commit/1e1b171c1f32321ccebd3d892bbcd63e95c2aa3b))


### Documentation

* **canon:** the content_hash contract spec and the family/doc rows ([9ea7bd9](https://github.com/AZX-PBC-OSS/tors/commit/9ea7bd9a4810da40ee89e8dc474d56593038be87))
* **charset:** the ==-1 port caveat for first_invalid_offender ([87ce229](https://github.com/AZX-PBC-OSS/tors/commit/87ce2299997591c7038a7f1399b1333dd7dacb52))
* **charset:** the hoist claim corrected - the borrow warms, the per-call build does not ([f0e1365](https://github.com/AZX-PBC-OSS/tors/commit/f0e1365a5750083faa5f31783f46759f2d0df649))
* count the five pinned charset constants in the README census ([4881d28](https://github.com/AZX-PBC-OSS/tors/commit/4881d28eee261a459af9717e56603f3f71dee674))
* document the uuid7 helper trio in api.md and the README family table ([296a0ec](https://github.com/AZX-PBC-OSS/tors/commit/296a0ec60ea8b36cb81b0093115b4da516a8e604))
* first_invalid_charset section, charter clause, measured bands ([#53](https://github.com/AZX-PBC-OSS/tors/issues/53)) ([410e37e](https://github.com/AZX-PBC-OSS/tors/commit/410e37e81cbd2f746b8a7b93eba5085bb5214abe))
* **hash:** the checksum-only note where the family is named ([4da9798](https://github.com/AZX-PBC-OSS/tors/commit/4da9798039cbb67568f4b0e4c92a31e706b1ce93))
* **minhash:** correct the token_count_up_to provenance - the 570-615MB reading was a getrusage fiction, not a glibc RSS peak ([93921ce](https://github.com/AZX-PBC-OSS/tors/commit/93921ce55ba49616757d87df3661a8f7a8b4409a))
* **minhash:** true injectivity invariant, version-stability boundary, bounds error classes ([9c06efb](https://github.com/AZX-PBC-OSS/tors/commit/9c06efb8fb4255f48ac10da6664efd5315adb940))
* **pii:** families table, exclusions, report section, red-team risk bullets ([c66d777](https://github.com/AZX-PBC-OSS/tors/commit/c66d7775e776d1ae13fbd46f4e229b3ac4c318c1))
* **pii:** the api_keys rule — family table, salt split, pyi ([f8b37fb](https://github.com/AZX-PBC-OSS/tors/commit/f8b37fb9f0df3b44bdee46822b85e06aa5884245))
* **pii:** the head-truncation exception, README census, order wording ([7c70ced](https://github.com/AZX-PBC-OSS/tors/commit/7c70ced4adc7672b1a7f7dbd74a6fb290512ccd6))
* **random:** correct the b64url final-char arithmetic ([89979ba](https://github.com/AZX-PBC-OSS/tors/commit/89979ba18f5888fe204007362e0bd2b9d1260e75))
* **random:** state uuid7's true timestamp horizon ([cc39311](https://github.com/AZX-PBC-OSS/tors/commit/cc39311216bd25103a292d0e1069d2c3f628bf77))
* **random:** the length-first ledger -- re-measured engine tables and the slimmed dependency story ([6495548](https://github.com/AZX-PBC-OSS/tors/commit/6495548dc53c782adbe890d09edebfa9498e6df6))
* **random:** the security contract, family sections, and measured tables ([a7e0fc8](https://github.com/AZX-PBC-OSS/tors/commit/a7e0fc87348c5f634d6acc811597ad4faac24a20))
* README family row + function count for first_invalid_charset ([c411835](https://github.com/AZX-PBC-OSS/tors/commit/c411835621c2f7f40287d26a6446cb66f9c5d849))
* **readme:** 75 functions and a family-table row for the escape-parity scan ([89d266d](https://github.com/AZX-PBC-OSS/tors/commit/89d266dcc188c23215380c5408e200da35ece365))
* **readme:** fix the stale function count for the scan family (73 -&gt; 76) ([31097bb](https://github.com/AZX-PBC-OSS/tors/commit/31097bb270ed834d6bf433ac9ef9e617d7509298))
* **scan:** api.md section + example pins + performance.md entry ([dc05b2f](https://github.com/AZX-PBC-OSS/tors/commit/dc05b2f3d9c3b601db6a7d3dd9881cf9b7236ab3))
* **scan:** correct the utf16 overflow story - unreachable for real inputs on every width ([b75108d](https://github.com/AZX-PBC-OSS/tors/commit/b75108d35d6994805f3b2fc4dfade0b635051f68))
* **scan:** polish two core doc comments ([c791c40](https://github.com/AZX-PBC-OSS/tors/commit/c791c407861ebbb857a9696b3833190f35d25e91))
* **scan:** the true cost story for the parity walk ([206b952](https://github.com/AZX-PBC-OSS/tors/commit/206b952a8543cb0f74be29275cee0517d628444e))
* **scan:** utf16_byte_len api.md section + example pins + performance.md row + README count ([922c137](https://github.com/AZX-PBC-OSS/tors/commit/922c137d9ae6279e335925e442906b93cfe71b93))
* **scan:** utf8_byte_len api.md section + example pins + performance.md entry ([3fb848f](https://github.com/AZX-PBC-OSS/tors/commit/3fb848f5f6903a764751602438ace9e809f0e6af))
* the exact head-truncation mechanism, census 105, crash artifact corrected ([f1d5241](https://github.com/AZX-PBC-OSS/tors/commit/f1d52410cd7e55f78bc1dc8b4dc0a34d86bfd6c0))
* the scrub_log_text section, scope entry, family row, example pins ([70b1a60](https://github.com/AZX-PBC-OSS/tors/commit/70b1a60d223e30182d3a1d825585dfa330618e27))
* **uuid:** record the uuid-crate adoption in api.md and the dependency records ([3598acd](https://github.com/AZX-PBC-OSS/tors/commit/3598acded982cd6cecf8c7c8ce8f43cd9990a132))

## [0.6.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.6.0...v0.6.1) (2026-09-10)


### Bug Fixes

* clear the lookahead memo at the empty-object splice too ([#39](https://github.com/AZX-PBC-OSS/tors/issues/39)) ([#42](https://github.com/AZX-PBC-OSS/tors/issues/42)) ([f735874](https://github.com/AZX-PBC-OSS/tors/commit/f735874b3ce00d026072086faba9f5576c83e861))
* publish tors-documents wheels from tors-documents/dist, not the empty root dist ([#46](https://github.com/AZX-PBC-OSS/tors/issues/46)) ([e697686](https://github.com/AZX-PBC-OSS/tors/commit/e697686b34adf9fd108ed7349d94d2b8ebe830cb))
* redact internal project codename from comment and docs ([#41](https://github.com/AZX-PBC-OSS/tors/issues/41)) ([18d2036](https://github.com/AZX-PBC-OSS/tors/commit/18d2036b3da9af73e4e1b71dd451053bba7080f8))
* score is_grounded's truncated tail window against the claim-length denominator ([#44](https://github.com/AZX-PBC-OSS/tors/issues/44)) ([27e584c](https://github.com/AZX-PBC-OSS/tors/commit/27e584cdd8d693d71b5bbf97a0717439830837bd))
* **tests:** run the stdlib-b64 red side inline on the loop, not in a thread ([#45](https://github.com/AZX-PBC-OSS/tors/issues/45)) ([cf3cd72](https://github.com/AZX-PBC-OSS/tors/commit/cf3cd726d5283ce0ce5da96c8b630e43dc1b37e4))

## [0.6.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.5.0...v0.6.0) (2026-09-10)


### ⚠ BREAKING CHANGES

* chunk_hierarchical's Rust signature separators is now Option<&[Option<&str>]> (landed in #28; restated here because #28's squash carried no footer and release-please would not surface it). Python callers are unaffected: all-literal lists behave identically.

### Features

* add chunk_by_lines and None-entry hierarchy splicing to chunk_hierarchical ([#28](https://github.com/AZX-PBC-OSS/tors/issues/28)) ([b5a7d66](https://github.com/AZX-PBC-OSS/tors/commit/b5a7d6678fb0bc9d14d1a8d349a3659a5202570d))
* document-format extraction as tors.documents (second wheel, GIL-free) ([#27](https://github.com/AZX-PBC-OSS/tors/issues/27)) ([eade003](https://github.com/AZX-PBC-OSS/tors/commit/eade003156bc705a3aa29b04b59c7cf7d44f1146))
* memchr line/paragraph scans, lazy hierarchy levels, chunk_by_paragraphs_iter, iter error precedence ([#30](https://github.com/AZX-PBC-OSS/tors/issues/30)) ([#34](https://github.com/AZX-PBC-OSS/tors/issues/34)) ([48e91bc](https://github.com/AZX-PBC-OSS/tors/commit/48e91bcd94967efcb625de1d17cf35ed9b3656bf))


### Bug Fixes

* dedup None splices, single-pass the line/paragraph scans, pin [#28](https://github.com/AZX-PBC-OSS/tors/issues/28)'s contracts ([#31](https://github.com/AZX-PBC-OSS/tors/issues/31)) ([3fd4291](https://github.com/AZX-PBC-OSS/tors/commit/3fd42915e152ed46ccd8b334013f93e1c2e2f923))


### Performance Improvements

* build levels on first consultation, memchr2 the ASCII line/paragraph scans ([#32](https://github.com/AZX-PBC-OSS/tors/issues/32)) ([e955e9b](https://github.com/AZX-PBC-OSS/tors/commit/e955e9b37fe254b37fe819983e900b11a2915a9a))


### Documentation

* improve documentation clarity ([#35](https://github.com/AZX-PBC-OSS/tors/issues/35)) ([aa4ebe8](https://github.com/AZX-PBC-OSS/tors/commit/aa4ebe8dd4ae5a305272597389a016f1662d490e))

## [0.5.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.4.1...v0.5.0) (2026-09-09)


### Features

* **repair:** add deadline_ms to bound pathological O(n²) inputs ([#21](https://github.com/AZX-PBC-OSS/tors/issues/21)) ([09a97b3](https://github.com/AZX-PBC-OSS/tors/commit/09a97b341d03cffd1a6ad6edfb5fd0aeb2b8ceb0))


### Bug Fixes

* is_grounded(fuzzy=True) rejects a verbatim substring ([#17](https://github.com/AZX-PBC-OSS/tors/issues/17)) ([1cce6d2](https://github.com/AZX-PBC-OSS/tors/commit/1cce6d28c520a0a60158e00c3532e3fc8ee1c2bc))
* repair_json O(n²) on array-close runs (part A of [#13](https://github.com/AZX-PBC-OSS/tors/issues/13)) ([#18](https://github.com/AZX-PBC-OSS/tors/issues/18)) ([c15b493](https://github.com/AZX-PBC-OSS/tors/commit/c15b4936f9a1590838945ae60bea9f3a9b5beaa5))
* repair_json SIGSEGV on comma-joined object fragments ([#19](https://github.com/AZX-PBC-OSS/tors/issues/19)) ([d9e1845](https://github.com/AZX-PBC-OSS/tors/commit/d9e184581d4e9a76361db8bf9e04d9ef846adec8))
* restore [#21](https://github.com/AZX-PBC-OSS/tors/issues/21)'s deadline_ms, silently reverted by [#24](https://github.com/AZX-PBC-OSS/tors/issues/24)'s stale-base squash ([#25](https://github.com/AZX-PBC-OSS/tors/issues/25)) ([ec494c5](https://github.com/AZX-PBC-OSS/tors/commit/ec494c5a30930c4b723c2f89ed7fd9fe25b6c8db))


### Performance Improvements

* replace the chunkers' unconditional per-char grapheme structures with a lazy bitmap ([#24](https://github.com/AZX-PBC-OSS/tors/issues/24)) ([36d4016](https://github.com/AZX-PBC-OSS/tors/commit/36d4016bbea24f9f53f688140faa42ac4eb28688))

## [0.4.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.4.0...v0.4.1) (2026-09-08)


### Documentation

* under schema= the ""-nothing-recoverable sentinel is validated, not escaped ([69946f1](https://github.com/AZX-PBC-OSS/tors/commit/69946f19538fa198e597f382d20ec3025178df68))

## [0.4.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.3.1...v0.4.0) (2026-09-08)


### Features

* port json_repair 0.63.4 — schema-guided LLM JSON repair, GIL-free ([626c589](https://github.com/AZX-PBC-OSS/tors/commit/626c589c15f1263e604a35902e07b3052d3f4971))
* port json_repair 0.63.4 — schema-guided LLM JSON repair, GIL-free ([6d2ddcd](https://github.com/AZX-PBC-OSS/tors/commit/6d2ddcdb83ad76cd434d3b110bc1aa342a62e3f3))

## [0.3.1](https://github.com/AZX-PBC-OSS/tors/compare/v0.3.0...v0.3.1) (2026-09-08)


### Bug Fixes

* keep release tags shippable despite lockfile drift ([b0bc294](https://github.com/AZX-PBC-OSS/tors/commit/b0bc294e5f663a81ad1bb817ab04a700dd9e9c3e))

## [0.3.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.2.0...v0.3.0) (2026-09-08)


### Features

* add truncate_ellipsis and strip_controls, extend tors.aio to input-scaling codecs ([9d4d824](https://github.com/AZX-PBC-OSS/tors/commit/9d4d824f03c761f86d7782f6ceeea7d7942e5a35))


### Documentation

* update install instructions now that tors/tors-core are published ([9a32133](https://github.com/AZX-PBC-OSS/tors/commit/9a32133a7d50c5099070648b1347ae11e452fbfe))

## [0.2.0](https://github.com/AZX-PBC-OSS/tors/compare/v0.1.0...v0.2.0) (2026-09-07)


### Features

* abi3 wheels, PyPI trusted publishing, release-please, dependabot ([3b6af74](https://github.com/AZX-PBC-OSS/tors/commit/3b6af744152a16d3a0c360594ff544087b016758))
* more phonetic algorithms, WASM feasibility CI, weekly deep-fuzz job, close_matches prefilter ([d159155](https://github.com/AZX-PBC-OSS/tors/commit/d1591556065c7234363f9c0ec8868c1c152197af))
* publish tors-core to crates.io alongside PyPI, harden CI permissions ([394b067](https://github.com/AZX-PBC-OSS/tors/commit/394b0679d13d2e496b3968bd3ad62f9160159afc))
* v0 - single-pass GIL-free text normalization ([124ef5d](https://github.com/AZX-PBC-OSS/tors/commit/124ef5d391fa614941dda19a38c21ae349090cd6))
* v0.1.0 feature set — text normalization, segmentation, diffing, fuzzy/phonetic matching, retrieval, chunking, and integrity primitives ([7fb43db](https://github.com/AZX-PBC-OSS/tors/commit/7fb43db1e8b6e8f563b62a65ec9c877df3b3fabd))


### Bug Fixes

* **ci:** astral-sh/setup-uv has no floating major tag, pin full v10.0.1 ([ca2069c](https://github.com/AZX-PBC-OSS/tors/commit/ca2069c3a8ecd00ef4fe8a91b015b98bf30cecc4))
* close deadline-bypass DoS gap, cut chunk/truncate to one pass, DRY the py layer ([134c07c](https://github.com/AZX-PBC-OSS/tors/commit/134c07c869114e5e0224c516315ce363484c6e7b))
* **dedent,tokenize:** adopt CPython 3.14 dedent rule, drop empty terms ([a9030dd](https://github.com/AZX-PBC-OSS/tors/commit/a9030dd874c38799bacaa14cc06b58a09b5c63e0))
* **release-please:** drop package-name so tags stay plain vX.Y.Z ([212739b](https://github.com/AZX-PBC-OSS/tors/commit/212739b3af36726a6c5f07ca2b760ac9a9cf327b))


### Documentation

* cover sync/async on every tors.aio-wrapped function, fix stale fuzz-target list ([a676062](https://github.com/AZX-PBC-OSS/tors/commit/a6760628ebde436d1701f8e8daef00da60a629af))
* mkdocs site + GitHub Pages deploy, uv.lock discipline in CI ([4cf8ad0](https://github.com/AZX-PBC-OSS/tors/commit/4cf8ad0f4420002dfc3b5e58bfed06a101cfc23c))
