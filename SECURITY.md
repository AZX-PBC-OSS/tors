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
WebAssembly build), and the `tors-core` crate on crates.io — plus their CI/CD
pipeline. Vulnerabilities in third-party dependencies (PyO3,
`unicode-normalization`, the document engines (`pdf_oxide`, `anydoc`, `office_oxide`,
`html-to-markdown-rs`), or others in `Cargo.lock`/`uv.lock`) should be reported to
their respective maintainers; if you're unsure who owns a dependency, report it to us
and we'll help route it.

When reporting, include:

- **Memory safety** in the Rust extension, especially anything reachable from
  untrusted Python-side input (`tors`'s functions take arbitrary `str`/`bytes`).
  Known upstream complexity limitation: sentence-segmentation entry points
  (`sentence_bounds`, `sentence_bounds_iter`, `sentence_count`, and
  `boundary="sentence"` on `truncate_to_bounds` / `truncate_to_bytes` /
  `truncate_suffix_to_bounds`)
  delegate to `unicode-segmentation`, inheriting its upstream UAX #29 SB8
  quadratic scan on pathological long `Close`/`Sp` runs after `.` / `ATerm`;
  bound untrusted input sizes before calling sentence segmentation.
- **Native parsing of untrusted documents**: `tors.documents` hands four native
  third-party engines (`pdf_oxide`, `anydoc`, `office_oxide`,
  `html-to-markdown-rs`) document bytes a caller cannot trust, and parses
  Outlook `.msg` in its own MS-OXMSG engine (`src/msg_impl.rs`), so parser-level
  memory safety, hangs, and crashes are in scope on every entry point
  (`sniff`, `to_markdown`/`to_text`, `document_structure`, the PDF-only calls,
  and `page_geometry`/`page_layout`/`page_tables`/`page_images`/
  `page_text_chars`, by `path=` or `data=`). The resource-ceiling
  threat model is part of this surface: the explicit `max_bytes=` pre-read bound
  (every lane), the 32 MiB default post-read ceiling on the amplifying lanes
  (anydoc, office_oxide, html, msg — the geometry surfaces' office leg
  included, on `page_geometry`, `page_layout`, `page_tables`, `page_images`, and
  `page_text_chars` alike; their
  PDF row and their other no-geometry rows carry no default ceiling, with the
  content-resolved MSG exception below), and the decompression
  caps: anydoc's per-entry and total package limits;
  office_oxide's 512 MiB per-part cap plus the tors-documents seam's own
  512 MiB total-across-parts audit on the oxide lane (`backend="oxide"`),
  which refuses a container whose parts inflate past the ceiling in sum
  (declared sizes summed, then the parts re-inflated under a hard bound of
  one byte past what the earlier parts left, so a lying header cannot get
  past it and the audit inflates at most one byte past the ceiling). A
  bypass, degradation, or regression of those caps is a security finding
  here, not just a bug.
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
  metadata only — an attachment's `37010102` payload stream is never opened or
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
   the same seam: `PdfDocument::page_image_handles` recurses into Form XObjects
   with a per-path cycle stack (depth 100) and no total visit or handle budget,
   so a shared-Form DAG can expand exponentially in visit count and allocated
   image handles. Every production caller in `src/pdf_impl.rs`
   (`drawn_raster_area_ratio`, `page_has_drawn_raster`, `read_page_layout`, and
   `page_images_one`) routes through `bounded_page_image_handles`, which takes
   an O(1) fast path when a page declares no Form XObjects and otherwise counts
   the exact Form XObject expansion in O(V + E) time via memoized DFS, failing
   closed with `InvalidPdf` (`ValueError`) once a page exceeds 4,096 Form
   XObject visits or 16,384 image handles. On encrypted documents (where
   `pdf_oxide` does not expose Form stream decryption publicly), the guard
   inspects the unencrypted `/Resources -> /XObject` graph alongside the
   decrypted page content stream and bounds page-level Form `Do` calls to 4,096
   and Form resource-graph nesting depth to 8; a shallow encrypted Form graph
   with high fan-out inside encrypted Form streams remains a residual until
   upstream `pdf_oxide` adds an internal expansion budget.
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
