# Design and scope

## Stateless by default

`tors` is a stateless library: every call does its own work from scratch, with
nothing cached or built up across calls. Every function stays simple to reason
about and safe to call from anywhere: no handle to manage, no invalidation to
think about, no stale cache.

`CompiledLemmaDict` is one narrow exception; `CompiledPatterns` (a fixed
pattern list compiled once), `CompiledRegex` (one caller-supplied regular
expression compiled once), the redaction pair `CompiledRedactor` /
`CompiledKeyMatcher` (a declarative rule spec compiled once),
`JsonRepairer` (a single-stream incremental JSON repairer), and the documents
extra's `PdfDocument` are the others. `tf_idf`, `bm25_rank`, and
`apply_pipeline` accept an optional caller-supplied `lemma_dict`: a
`word -> lemma` map. A raw `dict[str, str]` is re-materialized into a Rust
`HashMap` on every call, and for a realistic multi-thousand-entry lemma table
that cost is measured, not theoretical: roughly 1.4ms per call on a
20,000-entry map, independent of how much text the call actually processes,
which can make repeated small calls slower than the equivalent pure-Python
loop. `CompiledLemmaDict` builds that `HashMap` once and hands back an
immutable, cheaply cloned handle: the same `re.compile()` shape the stdlib
already uses for a comparable problem. It exists for this one measured cost
and does not reopen the case for a general pipeline object; `CompiledPatterns`
is its search-side twin (one automaton instead of one string list per call).
Beyond these exceptions, nothing else in this library gets a persistent handle.

The redaction pair needs its own argument because it is a rule
*spec* surface rather than a pre-built list: `CompiledRedactor` compiles a
caller's declarative rules (a marker plus a bounded tail, a bounded segment
sequence, a trigger plus a value, `key = value`, a runtime literal set, a
scheme-anchored RFC 3986 ASCII URL, and atomic built-in rules) once, and
`CompiledKeyMatcher` compiles one key set
against one matching mode. They exist for two costs a per-call surface cannot
amortize. First,
compilation is where every refusal lives — a budget overrun, a validator
the scan cannot sweep linearly, a `mask_capture` on a rule that has no
capture — so an invalid spec fails once, at build time, instead of on
every call. Second, the compiled form is what makes the strict per-stage
pipeline (candidates, allowlist/validator filter, overlap resolution, one
splice) a fixed operation for declarative rules. Bounded cold-path factors
come only from the builtin log rules' memoized anchor and multi-step handoff
chains (O(N log N)), certified tail memos' sorted-spill lookup, two verified
bare fail-closed record-suffix ranges, the shared two-slot verified prose-tail
bank (clean endpoints and negative-rejection
ranges), the cookie wrapper
line index's
sorted-spill lookup (`WrapperLineIndex` spills `plain_spans` to a sorted `Vec`
and `encoded` to a `BTreeMap`, with logarithmic lookups past inline capacity),
deferred `api_key` owner/fallback
suppression's sort/partition path, compiled strict-auth candidate-frame
canonicalization and suppression in same-stage strict/companion compositions
or allowlisted fused strict presets, conninfo's line-scoped sibling-sequence
memo (`BTreeMap` log factor), and conninfo's line container views (escape
arities `0..=8`, at most 9 `O(N)` builds per line so total view work and
retained memory stay `O(N)` with a fixed constant, plus `O(log K)` active
lookup; deeper escapes fail closed). Strict-tail banks retain four keys per
probe context; beyond that, the original tail walk is the conservative
fallback, so strictly linear time is not claimed for that saturation case.
Each stage knows its automaton and its run bounds up front. The builtin log
scrub's URI-query header boundary walk (recognized schemes and correlation
tokens stop at URI-query whitespace and record boundaries, while unknown
schemes and opaque values fail closed through a closed quote, a structural
closer, `&`, a logfmt field, or end of record) and narrow whitespace-flanked `:: <HTTP status 100..=599>` diagnostic
walk are forward-only linear scans with bounded stack state, and active-owner `[?&]api_key=` conninfo delegation
advances one monotonic cursor with one bounded owner-extent scan. Clean no-edit
fixed points that take a rule-free `Cow::Borrowed` path allocate nothing,
including these walks and unbracketed conninfo scans; companion strict+legacy
scans keep strict frames inline through eight frames and spill linearly above
that, while plain bracketed conninfo lines allocate linearly through the
line-scoped bracket index and multi-opener/nested lines additionally retain the
bounded `0..=8` line container views. A heavily nested literal set adds
per-candidate work at one position, but its horizon scanner bounds buffered
starts. A `url` rule scans in one forward `memmem("://")` walk whose failed
authority intervals stay disjoint, keeping URL detection linear with no regex
engine. Neither handle stores per-call state; they are immutable,
shareable across threads, and hold nothing from the text they have seen.
What they do not do is reopen the pattern-language question: their
vocabulary is the closed, declarative one the API reference documents (no
regex syntax, no backreferences, no lookaround — see the next section), and
a rule shape that cannot be expressed stays inexpressible rather than
growing a syntax.

`JsonRepairer`, by contrast, is the single-stream incremental JSON
repairer for LLM token streams. Unlike the compiled handles above,
`JsonRepairer` holds mutable per-stream parser state (`push`, `snapshot`,
`end`, `reset`) and is single-thread-owned like a file object. It exists
for one measured algorithmic cost: feeding a token stream chunk-by-chunk
into whole-text `repair_json` is O(n²), whereas an incremental state machine
keeps every `push` O(chunk) and total work linear across the stream.

`PdfDocument`, in the documents extra, keeps one parsed, validated, and
unlocked PDF open so a multi-operation pipeline does not repeat that
prologue for every read. The cached state is the document, its page
count, and its security snapshot; extraction and inspection guards remain
per call. Explicit `close()` and context-manager cleanup bound the
handle's lifetime, and `tors.documents.aio` carries the awaitable twin.

The random-generation family is the doctrine's strongest case, not an
exception: even its entropy source is stateless. The unseeded spelling draws
fresh bytes from the operating system's CSPRNG on every call (no cached
userspace engine, no thread-local stream), which is exactly why it is
fork-safe — a `fork()` child cannot inherit a parent's stream because there
is no stream state to inherit, `secrets`' own semantics. The seeded spelling
is a pure function of (seed, arguments): nothing carries across calls there
either. A faster thread-cached engine (what `uuid_utils`' counter and the
uuid crate's `fast-rng` feature ship) is a stateful design tors deliberately
declines for this family; see the API reference's security contract.

## Scope cuts

The cuts below are decisions, not oversights:

- **General regex in declarative vocabularies.** `find_patterns`/`replace_many`
  are leftmost-longest multi-pattern literal search, not a regex engine;
  `chunk_hierarchical`'s `separators` are literal strings (or `None`,
  splicing in the default hierarchy), not patterns; `first_invalid_charset`'s
  `first`/`rest` are the
  same principle on the validation side — plain strings of permitted
  codepoints (data, not patterns: no ranges, escapes, or classes), and the
  Unicode-category classes (`\w`) that would need property tables stay out.
  `CompiledRedactor`'s rules are the same cut on the extension axis: a
  caller can declare *which* closed shapes to look for (a marker plus a
  charset-bounded tail, a bounded segment sequence, a trigger phrase plus a
  horizontal separator plus a value, a `key = value` shape, a runtime literal
  set, a scheme-anchored RFC 3986 ASCII URL, a built-in rule), but not a pattern language: no quantifier syntax,
  alternation, backreferences, or lookaround, and a validator is one of nine
  named pure-Rust predicates rather than a callback. A shape the vocabulary cannot
  express is a new rule kind with its own pinned contract, not a new syntax.
  The pinned `CHARSET_*` constants carry that principle one step further:
  the common alphabets (base62, unpadded base64url, hex lower/upper/mixed)
  published once as module constants — lexical data, not N wrapper
  functions around the single engine — and the bundled-lemma-data cut below
  is about per-language datasets, not about naming a 16-codepoint hex
  alphabet. The same cut is why `scrub_log_text`'s rules
  are the closed set of twenty *names* in the API reference, not patterns:
  the eleven high-precision defaults plus the opt-in `pem_key_truncated`,
  `uri_userinfo_full`, `bare_bearer`, `bare_bearer_strict`,
  `uri_query_creds_bare`,
  `auth_headers_extended`, `auth_headers_strict`, `api_key_headers`, and
  `uri_userinfo_passwordless` lanes. Each rule is a
  call-site regex the
  scrub exists to implement, hand-rolled in Rust and pinned byte-identical
  to the quoted grammar, because a caller-supplied pattern language inside a
  rule declaration would reopen the regex-semantics question this cut closes.
  (`tors.CompiledRegex` is the deliberate exception, and it is a separate
  surface rather than a widening of these: a caller who genuinely needs a
  pattern gets one engine with its own pinned contract, the Rust `regex`
  crate with linear-time searches, no backreferences or lookaround, bounded
  compiled size, and fail-closed match and output limits. The declarative
  vocabularies above stay closed so a shape they cannot express remains a
  new rule kind with its own contract, not a pattern injected into config.)
  New scrubs
  arrive as new named rules with their own pinned contracts
  (`strip_controls` is the family's first member), never as parameters.
  `strip_controls`' own options are closed sets with fail-closed parsers,
  so they select a pinned contract rather than widen one: `mode` names two
  scrub sets, `strip_ansi` turns one fixed VT500 parse on or off, and
  `replacement` accepts only one space or nothing.
  The scrub family (`strip_controls`,
  `scrub_pii`) follows the same charter from the other direction: each is
  a hand-rolled scanner for one pinned grammar (a ported call-site
  contract), never a general pattern surface. `scrub_pii`'s rule set is
  the closed seven-name set — the ported contact pair (email addresses
  and `+`-led phone numbers), the api_keys credential families, and the
  four OPT-IN structured rules (`credit_card`, `us_ssn`, `iban`,
  `ipv4`: checksum/structurally validated identifiers that cannot be
  told from order numbers by shape) —
  where the contact pair is the adopted telemetry-safety module's own
  contract and the key families are their own evidence-backed closed set
  (five private consumers; a follow-up contract that landed as its own
  pinned rule, not a silent widening of the ported one), the same way C1
  controls and non-printable display sanitization landed on `strip_controls`
  as the explicit opt-in `mode="nonprintable"` rather than a silent widening
  of the default `mode="c0"` contract. The doctrine holds at the key-set scale too: the ops-standard
  credential query parameters (`sig=`, `api_key=`, `sas_token=`, ...)
  arrived as the NEW named rule `uri_query_creds_extended` (the same
  `[?&]` anchor over a wider closed key set, the shared six included,
  sources cited in the module docs), not as an `extra_keys=` parameter —
  a pinned contract a caller can widen is not pinned, and there is no
  measured re-materialization cost for a compiled handle to amortize.
  Further redaction grammars are separate follow-up contracts with
  their own pinned sources, not silent extensions of this one: the
  zero-evidence credential shapes — Slack xox, Stripe, AWS AKIA — ship
  as the `secret_tokens` grammar family (with the GitHub token classes
  and PEM block spans) under their own cited vendor sources, and
  national identifiers remain a follow-up contract.
- **A general RNG engine surface.** The random-generation family is a
  closed set of named generators — `random_string`, `random_hex`,
  `random_b62`, `random_b64url`, `uuid4`, `uuid4_bytes`, `uuid7`,
  `uuid7_bytes` — over exactly two
  entropy spellings: fresh OS CSPRNG bytes per call (the default, the
  secrets-safe one), or a seed-keyed ChaCha20 stream for reproducible
  tests and fixtures. Every token spelling is length-first (the output
  length IS the argument: "I want a base62 id 22 characters long"), with
  `random_hex`/`random_b62`/`random_b64url` all one char-sampling engine
  over their fixed alphabets. tors does not expose a PRNG handle, a
  stream/next API, or distribution samplers; `seed=` is a fixture tool,
  never an entropy source. The hard parts are maintained crates under the
  dependency policy (rand's `SysRng`, rand_chacha's stream, uuid's field
  builders); what tors owns is the glue — the block-buffered word sampler
  and Lemire's unbiased index draw.
- **Schema-aware JSON/YAML coercion.** The JSON side moved IN with the
  `repair_json` family: syntax repair of malformed JSON and schema-guided
  alignment/coercion against a JSON Schema are algorithms (a repair parser's
  heuristics plus a standard validator over caller-supplied schema data, the
  shape json_repair itself proved), not a model, so they fit this crate's
  posture. Still out, for the original reason: other schema languages,
  YAML/TOML repair, prompt-side constrained generation (the BAML-style
  problem of steering the model while it writes, rather than repairing
  after), and full JSON-Schema-language tooling. `tors` repairs and validates
  against schemas; it does not generate them.
- **A bundled lemma dictionary.** `apply_pipeline`/`tf_idf`/`bm25_rank` apply
  a caller-supplied lemma map; `tors` ships no lemma data of its own, because
  full lemmatization needs a per-language dataset or a POS-tagging model, not
  an algorithm. That is outside a text-operations library's job.
- **A persistent search index.** `bm25_rank` recomputes corpus statistics
  from scratch on every call: the right shape for reranking a small,
  already-retrieved candidate set, the wrong shape for querying a large
  corpus repeatedly. Reach for a real search engine (`tantivy`, in Rust) for
  that; `tors` does not build or expose index objects.
- **An LSH banding index.** `minhash_signature` computes one document's
  MinHash signature from scratch and keeps nothing across calls, and the
  banding companion (`lsh_candidates`, with `lsh_probability`/
  `lsh_threshold` for shape picking) is a stateless one-shot pass: one
  call takes every signature in hand and returns every candidate pair —
  no table held across calls, no insert/query surface (datasketch's
  persistent `MinHashLSH` is that incremental shape). The persistent
  banding table and candidate store a corpus-scale near-duplicate
  pipeline queries incrementally stay caller state, the same boundary
  that keeps `bm25_rank` index-free. The near-duplicate comparison layer
  (`simhash_distance`, `shingle_jaccard`/`shingle_dice`,
  `dedup_near_dup`) sits on the same side of the boundary: it scores
  PAIRS and sweeps SMALL candidate lists in one call, holding no index
  across calls — so corpus-scale recall runs `lsh_candidates` for the
  pair list and scores it downstream. `dedup_near_dup` does build an
  ephemeral exact prefix filter inside a `method="shingle"` call (a
  posting map of the prefixes the threshold provably requires) to keep
  the disjoint-corpus candidate sweep linear after per-document sorting;
  it is dropped when the call returns, is not an approximate LSH band,
  and its worst case remains the documented,
  budget-pinned O(n²) pair check.
- **A bespoke coroutine API.** Every function already releases the GIL for
  its native pass, so the async surface is one thread dispatch per call
  ([`tors.aio`](async.md)) rather than a purpose-built event-loop
  integration.
- **A general persistent pipeline object.** `apply_pipeline` re-describes and
  re-applies its steps on every call rather than compiling a reusable
  pipeline handle; see `CompiledLemmaDict` above for that measured
  exception.
- **An open-ended menu of canonical-serialization dialects.** `content_hash`
  emits exactly two canonical forms, each a fixed byte format: the
  `json.dumps`-compatible one (`spec="python"`, the default, pinned
  differentially against the stdlib itself) and the RFC 8785 (JCS) one
  (`spec="jcs"`, byte-identical with `canonical_json_jcs`, pinned against
  the RFC 8785 and Cyberphone vectors). Both are closed spellings, not
  configuration: no indent, no `ensure_ascii` knob, no custom dialects
  beyond those two fixed byte formats. A hash surface must mean one byte
  format per spec forever, or every previously-computed digest silently
  changes meaning.
- **Streaming hash objects / an open-ended digest registry.** The hashing
  surface (`md5_hex`/`sha1_hex`/`sha256_hex`/`sha512_hex`/
  `hmac_sha256_hex`, each with a raw-digest `_digest` twin) is a closed
  set of named one-shot functions, not a
  `hashlib`-style object API: tors is stateless by charter, and a
  constructor-plus-`update()` object is exactly the persistent-handle
  shape that charter cuts (`hashlib.sha256()` construction is O(1), so
  unlike `CompiledPatterns`/`CompiledLemmaDict` there is no measured
  re-materialization cost to justify one). Callers feeding a stream hash
  chunk digests and combine them (`merkle_root`, or a running HMAC chain);
  for incremental feeding `hashlib`'s object API already exists and is not
  duplicated. The algorithm set is closed for the same reason every
  surface here is: each addition is a permanent compatibility and
  maintenance commitment, and the five algorithms — two output spellings
  each, hex and raw digest bytes, the latter for the base64-signature,
  derivation-chain, and thumbprint/lock-int call sites — cover the
  request-signing and content-check jobs a text pipeline actually has
  (anything keyed to a
  newer digest is a security-primitive decision, not a text-ops one). The
  engines are the maintained RustCrypto crates (`md-5`, `sha1`, `sha2`,
  `hmac`), nothing hand-rolled — a digest implementation is the worst
  kind of code to hand-roll, every line a maintenance burden and a
  silent-corruption risk the maintained crates already carry
  primary-source test vectors against.

## Limitations

- **`md5_hex`/`md5_digest` and `sha1_hex`/`sha1_digest` are not security
  primitives.** Checksum /
  ETag / legacy-interop only: md5 has had practical collisions since 2004
  and sha1 since 2017. The security side of the hashing surface is
  `sha256`/`sha512`/`hmac_sha256`, either spelling.
- **SimHash is not cryptographic.** It is a fast, uniformly-spreading voting
  hash, not a security primitive: two unrelated documents can coincidentally
  land close together, especially on short text, and there is no universal
  "near-duplicate" distance threshold; calibrate per deployment.
- **`soundex`/`metaphone` are English/Latin-script-oriented.** Both
  pre-filter input to ASCII letters; accented and non-Latin characters are
  dropped, not encoded.
- **Chunking makes no retrieval-quality promise.** Every chunker guarantees a
  mechanical contract (correct boundaries, genuine overlap when requested);
  none of them promises a particular chunk size or strategy helps any
  downstream model.
- **Segmentation is rule-based UAX #29 only.** No dictionary segmentation for
  spaceless scripts (Thai, Khmer, Burmese, Japanese word breaks are a
  different, dictionary-based problem).
- **`tf_idf`/`bm25_rank` make no relevance claim.** Both are correctly
  implemented, well-specified ranking formulas; neither promises retrieval
  quality for any particular corpus or query.
- **Seeded random output is predictable.** `seed=` on the random-generation
  family is a reproducible-fixture tool: the output is a pure function of
  the seed, fully predictable from it, and never safe for secrets, keys, or
  tokens. The unseeded spelling (fresh OS entropy per call, fork-safe) is
  the secrets-safe one; the distinction is the family's whole security
  contract, stated on every surface.
- **`uuid7` is probabilistically unique, not monotonic.** 48 Unix
  milliseconds + 74 random bits per call: same-millisecond calls order by
  their random bits, and a backwards clock step flows straight into the
  timestamp. `uuid_utils`' strictly-monotonic counter (process-local
  state, no syscall per call) is a different product promise, not a
  missing feature.
