# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `tors`, please report it
responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, please use [GitHub Security Advisories](https://github.com/AZX-PBC-OSS/tors/security/advisories/new)
to report vulnerabilities privately.

## Response Timeline

- **Acknowledgment:** Within 48 hours
- **Initial Assessment:** Within 5 business days
- **Fix or Mitigation:** Depends on severity, typically within 30 days for high-severity issues

## Scope

This policy covers every artifact `publish.yml` ships: `tors` itself (the Rust
extension and its Python bindings), the second wheel `tors-documents` (the
`tors.documents` payload and its engines), the `@azx-pbc/tors` npm package (the
WebAssembly build), and the `tors-core` crate on crates.io, plus their CI/CD
pipeline. Vulnerabilities in third-party dependencies (PyO3,
`unicode-normalization`, the document engines and HTML/URL parsers
(`pdf_oxide`, `anydoc`, `office_oxide`, `html-to-markdown-rs`, `legible`,
`html5ever`, `url`), or others in `Cargo.lock`/`uv.lock`) should be reported to
their respective maintainers; if you're unsure who owns a dependency, report it to us
and we'll help route it.

The documented log-scrubbing grammar and compiled-redaction behavior are part
of the reviewed contract. `scrub_log_text`, `CompiledRedactor`, and the `log:*`
builtins redact by documented lexical grammars rather than full URL,
query-string, or log parsers; where a grammar cannot tell a credential from
surrounding text it discloses the residual instead of guessing. Their canonical
specification is
[docs/api.md](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md):
the log lanes, serialized multi-value header arrays, and their disclosed
residuals live under
[`tors.scrub_log_text`](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md#torsscrub_log_text)
and
[`Serialized multi-value header arrays`](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md#serialized-multi-value-header-arrays),
the secret and PII rules live under
[`tors.scrub_secrets`](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md#torsscrub_secrets)
and
[`tors.scrub_pii`](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md#torsscrub_pii),
and the compiled redactor's rules, limits, rounds, overlap resolution, and
`allow_hosts` boundaries live under
[`tors.CompiledRedactor`](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/api.md#torscompiledredactor).
Behavior those entries document (including fail-closed whole masks and per-lane
non-firing shapes) is expected behavior, not a vulnerability; under-redaction
outside the disclosed boundaries is in scope.

The Node and Bun WebAssembly API, UTF-16 offset semantics, lone-surrogate
handling, disposal, error codes, and bundling guarantees are documented in
[docs/wasm.md](https://github.com/AZX-PBC-OSS/tors/blob/main/docs/wasm.md).

When reporting, include:

- **Memory safety** in the Rust extension, especially anything reachable from
  untrusted Python-side input (`tors`'s functions take arbitrary `str`/`bytes`).
  Known upstream complexity limitation: sentence-segmentation entry points
  (`sentence_bounds`, `sentence_bounds_iter`, `sentence_count`,
  `boundary="sentence"` on `truncate_to_bounds` / `truncate_to_bytes` /
  `truncate_suffix_to_bounds`, and `chunk_markdown`'s oversized-prose splitting)
  delegate to `unicode-segmentation` (pinned at 1.14.0), inheriting its upstream
  UAX #29 SB8 quadratic scan on pathological long `Close`/`Sp` runs after `.` /
  `ATerm`; bound untrusted input sizes before calling sentence segmentation.
- **Native parsing of untrusted documents**: `tors.documents` hands five native
  third-party engines (`pdf_oxide`, `anydoc`, `office_oxide`,
  `html-to-markdown-rs`, `legible`) document bytes a caller cannot trust, runs
  zero-DOM `html5ever` and `url` passes for `html_title`, `html_links`, and the
  `html_extract(..., main_content=True)` preflight/filter, parses
  Outlook `.msg` in its own MS-OXMSG engine (`src/msg_impl.rs`), parses ODF
  packages in its own bounded streaming `quick-xml` reader
  (`src/documents_impl/odf.rs`), and parses WebVTT/SRT transcripts in its own
  native transcript parser (`src/documents_impl/vtt.rs`), so parser-level
  memory safety, hangs, and crashes are in scope on every entry point
  (`sniff`, `to_markdown`/`to_text`, `html_title`, `html_extract` (both default
  and `main_content=True`), `html_links`, `document_structure`,
  `document_images`, the PDF-only calls, and
  `page_geometry`/`page_layout`/`page_tables`/`page_images`/
  `page_text_chars`, by `path=` or `data=`). The resource-ceiling
  threat model is part of this surface: the explicit `max_bytes=` pre-read bound
  (every lane), the 32 MiB default post-read ceiling on the amplifying lanes
  (anydoc, office_oxide, html, msg, odf, and the native WebVTT/SRT transcript
  lane; the geometry surfaces' office leg
  included, on `page_geometry`, `page_layout`, `page_tables`, `page_images`, and
  `page_text_chars` alike; their
  PDF row and their other no-geometry rows carry no default ceiling, with the
  content-resolved MSG exception below), and the decompression
  caps: one shared container audit at the seam, run on both office lanes
  (`backend="anydoc"` and `backend="oxide"`) before either engine parses
  anything, refusing more than 100,000 entries, any part declared or actually
  inflating past 128 MiB, parts summing past 512 MiB, a part inflating past
  1,000x the compressed bytes it consumed above a 16 MiB floor, any part
  carrying the strong-encryption bit (`0x40`, even when both headers agree),
  a local file header that disagrees with its central-directory record on the
  file name, compression method, or encryption flag, and a declared span
  running past the end of the input. The declared sizes are checked first, then the parts
  are re-inflated under a hard bound of one byte past what the earlier parts
  left, so a lying header cannot get past it and the audit inflates at most
  one byte past the ceiling. Underneath it stand anydoc's own per-entry and
  total package limits and office_oxide's package/ratio/nesting bounds; the
  structure lane opens a package with lazy pictures, so an image part's
  bytes are not eagerly inflated and retained for a payload that reports
  metadata only. That narrower guarantee is stated honestly: it avoids the
  eager inflate-and-hold, not every read. A
  bypass, degradation, or regression of those caps is a security finding
  here, not just a bug.
  `document_images` (`src/documents_impl/images.rs`, with the OOXML/HTML
  placement walkers) never opens unreferenced archive entries and gates every
  selected part through the hardened seekable/memory ZIP readers (local-header
  match, method/encryption flags, per-part caps, inflate-ratio guard, streaming
  CRC-32, and a 512 MiB cumulative backstop), parses `.rels`/placement XML
  with a checked single-root DTD/entity-refusing driver at depth 100, and
  never fetches `TargetMode="External"` relationships, `http(s)` URLs, or
  local paths. An explicit `max_bytes` binds before ZIP directory inspection
  and every authoritative read; under the default, `path=` reads cap OOXML at
  512 MiB and HTML at 32 MiB, while caller-held `data=` is scanned as
  supplied. Auto-detected path reads inspect at most a bounded 64 KiB prefix
  for non-ZIP capability refusals. The HTML pass enforces a fail-closed
  ceiling of 4,096 simultaneously open tracked context frames (`<template>`
  and foreign-content nesting). Its header-only image probing never decodes
  pixels or allocates from declared dimensions; PNG `pHYs`/JPEG APP0 `JFIF\0`
  DPI and raster dimensions come from bounded header scans (1 MiB cap) behind
  the BMP signed-height, VP8 keyframe/chunk-length and 14-bit dimension, and
  ICO directory-length guards. Returned bytes are raw,
  unsanitized document payloads: an `image/svg+xml` payload can carry active
  script/XSS vectors if rendered unsanitized in a browser or webview. All text
  metadata (`source_path`, `location`, `section_label`, `heading`, `alt_text`,
  `caption`) is untrusted input and must not be joined onto filesystem paths
  without containment checks, injected into HTML, or treated as trusted model
  instructions. No EXIF orientation or downstream pixel cap is enforced, so a
  tiny compressed PNG can legally declare enormous pixel dimensions; renderers
  and vision pipelines must apply their own overflow-safe pixel cap.
  The ODF structure reader runs the same container audit over the ODF
  package before extracting anything, then reads only `content.xml`
  (128 MiB cap) and the optional `META-INF/manifest.xml` (2 MiB cap); it
  never opens `styles.xml`, a media part, or a URL. Its XML walk refuses a
  document type declaration, an entity only a DTD could resolve, element
  nesting past 256 levels, and more than 2,000,000 events, and a
  `<text:s text:c="…">` space run is expanded through the shared emitted-text
  budget rather than the declared repeat count. A readable
  `META-INF/manifest.xml` (within the 2 MiB manifest cap) declaring
  `manifest:encryption-data` refuses the call fail-closed (an encrypted
  package has no plaintext structure to report), while an over-cap (> 2 MiB)
  or unreadable manifest is recorded in `unreadable_parts` without inspecting
  its declarations when plaintext `content.xml` parses cleanly; a body element
  that disagrees with the resolved format is a typed refusal.
  The native WebVTT/SRT transcript lane (`src/documents_impl/vtt.rs`) is pure
  safe Rust: zero DOM, zero regexes, no recursion, and one O(N) pass over the
  metered input. It shares the 32 MiB default input ceiling (explicit
  `max_bytes=` is enforced pre-read on `path=` and pre-parse on `data=`) and
  decodes through the shared BOM-aware `decode_replace` path (UTF-8, UTF-16,
  and UTF-32 BOMs, four-byte BOMs checked before two-byte ones, bounded 64 KiB
  heuristic fallback for legacy encodings), replacing NUL with `U+FFFD` in
  both dialects. Anti-quadratic guarantees: the WebVTT tokenizer is one
  forward pass with a fixed 64-entry iterative node stack (nesting past 64
  skips only that cue with a bounded diagnostic, never recursive descent),
  `STYLE` and `REGION` blocks are skipped in O(1) auxiliary memory, and the
  SRT compatibility tokenizer carries per-line `no_closing_gt` and
  `no_closing_brace` flags so unterminated `<...` or `{\...` sequences scan
  forward at most once. `StructureBudget` charges each emitted cue, every
  distinct speaker within every emitted cue (closing the single-cue-many-voices
  object-count bypass), each `NOTE` body, a nonempty `header`, and each
  diagnostic; metadata fields cap at 32,768 Unicode scalars, prose is omitted
  whole on a budget stop, and `unreadable_parts` stops at 100 diagnostics.
  Both the dedicated `documents_vtt` raw-byte target and the extended
  `documents_nonpdf` framed dispatch target run in the committed CI fuzz loops
  over their committed seed corpora.
  The HTML extraction and link-scanning entry points (`html_extract` and
  `html_links`) carry explicit pre-DOM and output ceilings enforced fail-closed
  with `ValueError`: `html_extract` (both default and `main_content=True`)
  shares the HTML lane's 32 MiB default input ceiling on `path=` and `data=`
  (explicit `max_bytes=` binds pre-read on `path=` and pre-scan on `data=`).
  Under `main_content=True`, a zero-DOM `html5ever` preflight (and, when
  `exclude_tags=` matches a candidate tag, a bounded source-HTML subtree filter)
  runs before `legible` allocates its DOM, enforcing 200,000 elements
  (including parser-synthesized `</br>` and unmatched `</p>`), 256 HTML5
  implicit-close depth, 256 `<h1>`/`<h2>` headings, 256 `<meta>` elements,
  4,096 Unicode scalars per `<title>`, `<h1>`, or `<h2>`, 32 blockquote/list
  prefix depth, 64 MiB of Markdown prefix amplification, and a 256 MiB
  serialized filter output cap. `html_links` runs one zero-DOM `html5ever`
  tokenizer walk and resolves retained links via `url`, allowing only `http`,
  `https`, `mailto`, and `tel` in `resolved_href` (active schemes, malformed
  URLs, and truncated or over-budget fields fail closed to `None`). Under
  `max_bytes=None`, `html_links` applies the 32 MiB default read ceiling on
  `path=` while scanning caller-held `data=` as supplied (explicit `max_bytes=`
  binds pre-read on `path=` and pre-scan on `data=`), refuses nesting past
  4,096 simultaneously open element frames, and bounds retained output through
  `StructureBudget` (up to 200,000 entries, 32,768 Unicode scalars per metadata
  field, and a 64 MiB cumulative text budget). Both `html_links` and
  `html_main_content` run in the committed CI fuzz loops over their committed
  seed corpora.
  The `.msg` lane carries its own bounds, all security findings under the same
  rule: CFB access is non-recursive and guarded before `cfb` materializes the
  container (the directory chain is walked from the FAT under a 50,000-entry
  cap; `cfb`'s `Allocator::validate` and `MiniAllocator::validate` reject
  duplicate-pointee FAT and MiniFAT sector aliases on open, while chain
  walking (`Chain::new`) and open-time duplicate DIFAT/directory-sector
  checks reject cycles); every stream
  is read through a per-stream ceiling (256 KiB metadata string, 2 MiB
  property table, 16 MiB body/RTF) and a cumulative per-parse read budget of
  `min(max(4 × input, 8 MiB), 64 MiB)` capping total bytes read across streams
  as defence in depth;
  LZFu/MELA decompression is capped at 16 MiB, and LZFu's exact CRC-32 is
  verified (IEEE reflected, all-zero initial state, no final XOR) before its
  RTF is trusted; MELA is uncompressed and its protocol zero CRC is not
  checked. A bad header, LZFu CRC, truncation, or cap overflow fails closed;
  the 32 MiB input ceiling covers the lane on every entry point (conversion,
  structure, and the `format=None` geometry sniff); and attachments are
  metadata only; an attachment's `37010102` payload stream is never opened or
  read, with `size_bytes` reporting a by-value payload's container-declared
  length (`None` for every other attach method).
  `MsgAttachment.filename` is untrusted email metadata: never join it to a
  filesystem path without sanitization. `MsgStructure.body_html` is likewise
  untrusted raw email HTML: sanitize it before rendering in a browser or
  webview.
   One crash class was found here and is mitigated in-repo while its
   upstream fix ships: pdf_oxide 0.3.78's `parse_object`/`parse_array`
   recursion has no depth cap (its `max_nesting` config is dead code; a
   trailer nesting `[` arrays 10,659 deep SIGSEGV'd every PDF entry point,
   exit -11, uncatchable from Python). `pdf_impl::open()` refuses
   over-nested documents before pdf_oxide parses them: a linear raw-byte
   nesting scan (100-level cap, pdf_oxide's own intended value; array and
   dictionary nesting counted separately, with the walk's dictionary
   rescans and `Length`-gap skips charged against the scanned size, so
   overlapping dictionaries and shared whitespace runs cannot multiply its
   work), the same scan re-run over FlateDecode object-stream and
   xref-stream payloads
   after inflating them under a hard 256 MiB inflated-bytes ceiling (the
   compressed shape the raw scan cannot see, measured still SIGSEGV-ing
   pre-fix), and the pass itself on a 256 MiB-stack thread with panic
   containment, so every probed shape surfaces as the catchable
   malformed-document `ValueError`, pinned red-first in
   `tests/test_documents_pdf_crashes.py`. Upstream: issue
   yfedoseev/pdf_oxide#1474, fix commit 68da2cf8 on the release/v0.3.79
   branch, unpublished on crates.io at this writing; the in-repo layers
   stay as defense-in-depth once it publishes. One residual remains
   inherent to linear pre-scans: a document crafted with malformed stream
   boundaries (such as `>>` glued to `endstream`) can hide nested
   structure from the pre-scan walks, where the 256 MiB stack headroom
   mitigates rather than mathematically eliminates stack exhaustion.
   Deployments parsing untrusted PDFs should isolate PDF parsing in a
   dedicated worker process or sandbox alongside these seam protections.
   A second upstream `pdf_oxide 0.3.78` resource-exhaustion class is guarded at
   the same seam: both `PdfDocument::extract_images` (reached from
   `PdfDocument::classify_page` -> `gather_page_signals`) and
   `PdfDocument::page_image_handles` recurse into Form XObjects with a per-path
   cycle stack (depth 100) and no total visit or handle budget, so a
   shared-Form DAG can expand exponentially in visit count and allocated image
   data or handles. A document-scoped `DocumentFormGuard` is allocated once per
   call across `pdf_classify` (running at the top of `classify_one_page` before
   `doc.classify_page`, with Pass B/C handle reads hitting its guarded-page set
   in O(1)), `page_layout`, and `page_images` (`to_markdown` uses
   `ConversionOptions::default()` with `include_images = false`, so it does not
   invoke `extract_images`). Pages declaring no Form XObjects skip
   content-stream parsing and Form recursion after checking declared XObject
   subtypes (linear in declared XObjects). On unencrypted documents with Form
   XObjects, `DocumentFormGuard` caches compact parsed `FormSummary` metadata
   across pages (dropping raw decoded bytes immediately) and counts exact Form
   expansion via memoized DFS keyed by `(form_ref, effective_res_owner)`:
   because a Form without its own `/Resources` inherits its caller's resource
   dictionary, the same Form object can expand differently under different
   effective resource owners, so Form-owned scopes persist across pages while
   page-inherited scopes stay local to the current page and cycle-truncated or
   recursion-capped subtrees are never memoized. Per-page caps are 32,768 Form
   XObject visits and 16,384 image handles (on Form-bearing pages); per-call
   cumulative caps across all inspected pages are 262,144 Form XObject visits,
   65,536 distinct `(form_ref, effective_res_owner)` evaluations, and 32 MiB of
   decoded Form stream bytes. On unencrypted PDFs, exceeding any of these
   per-page or cumulative caps fails closed with `InvalidPdf` (`ValueError`)
   naming the 0-based page index on `pdf_classify`, `page_layout`, and
   `page_images`. On encrypted PDFs (where `pdf_oxide` does not expose Form
   stream decryption publicly), the guard never calls
   `Object::decode_stream_data()` on Form streams; it inspects the decrypted
   page content stream and bounds only page-level Form `Do` visits (32,768 per
   page, 262,144 per call) and direct inline or XObject image handles (16,384
   per page), failing closed with `InvalidPdf` (`ValueError`) when those
   page-level caps are exceeded. Nested Form-to-Form fan-out inside encrypted
   Form streams remains an upstream `pdf_oxide` residual until upstream adds an
   internal expansion budget.
   `pdf_outlines` and `pdf_form_fields` (and the handle methods `outlines()`
   and `form_fields()`) walk untrusted PDF object graphs under their own
   request-scoped budgets: at most 100 graph levels (`MAX_GRAPH_DEPTH = 100`),
   at most 200,000 examined graph nodes (`MAX_GRAPH_NODES = 200_000`), and at
   most 16 MiB of cumulative decoded UTF-8 text (`MAX_TEXT_BYTES = 16 MiB`).
   A call at a cap succeeds and one past it fails closed with a `ValueError`
   and no partial output; the 512 MiB input backstop, the 50,000-page document
   safety cap, and the 50-level page-tree cap remain in force in front of
   these walks. The cycle and DAG threat model is fail-closed: outline
   `/First`/`/Next` cycles and shared items, name-tree cycles and shared
   name-tree nodes, AcroForm `/Kids` cycles and shared field/widget nodes, and
   indirect-reference cycles all raise `ValueError` instead of looping or
   expanding. `/Dest` wins over `/A`, only local `/GoTo` actions and `/URI`
   actions resolve, remote `/GoToR` and other actions never map to a local page, and
   named-destination keys match as raw bytes rather than lossy decoded text.
   `/AcroForm /XFA` XML is never parsed and orphan page widgets not linked from
   `/AcroForm /Fields` are not synthesized; only AcroForm terminal fields and
   widgets are read. A stream-valued `/V` on a text or unknown field returns
   `None` rather than decoding the stream. A `signature` field's `True` means
   only that `/V` resolves to a non-empty dictionary: it is presence, not
   cryptographic verification, and checks no signer identity, document
   integrity, certificate chain, or trust; callers that need verification must
   use a dedicated signature verifier. `PdfFormField.__repr__` never prints
   `value` or `tooltip` (form values can carry passwords or other PII),
   reporting only a bounded name preview, the field type, whether a value is
   set, and the options and widgets counts; `.value` and `.tooltip` return the
   form data by design, so treat them as sensitive. The worker-isolation
   advice above applies to these surfaces unchanged: keep parsing untrusted
   PDFs in a dedicated worker process or sandbox.
   The `documents_markdown`
   fuzz target is built, committed, and type-checked on every PR as the
   repro/differential harness (its PDF conversions are checked against
   `pdf_impl::page_markdown`'s per-page join and `pdf_impl::extract`'s
   markdown, and its per-page text against `pdf_impl::page_text`, when
   run) but deliberately kept out of every run list (the
   Makefile's `FUZZ_TARGETS`, ci.yml's smoke loop, fuzz.yml's weekly
   matrix): a target aimed at a known-uncapped parser is a time bomb until
   0.3.79 ships, and the measured bombs are covered by the pin suite
   instead.
- **Supply chain**: the release pipeline (`publish.yml`) publishes every
  artifact through Trusted Publishing (OIDC), each publish job with its own
  identity: both wheels (`tors` and `tors-documents`) to PyPI, `@azx-pbc/tors`
  to npm with `--provenance`, and `tors-core` to crates.io (the
  `crates-io-auth-action` token exchange). There is no long-lived registry token
  to leak, but a compromised GitHub Actions dependency in that workflow's chain
  is in scope.

## Disclosure

We follow coordinated disclosure. Once a fix is released, we will publish a GitHub Security
Advisory with credit to the reporter (unless they prefer to remain anonymous).
