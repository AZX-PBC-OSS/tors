# Documents

`tors.documents` converts document formats to GitHub-Flavored Markdown or plain
text: PDF, the office and text formats (doc/docx, xls/xlsx, ppt/pptx, rtf,
odt/ods/odp, epub, csv/tsv), Outlook `.msg` messages, WebVTT and SRT
transcripts, and HTML. It also extracts PDF outlines (bookmarks) and AcroForm
terminal fields and widgets with their page placement and geometry, and
extracts bounded per-placement embedded images from XML OOXML packages and
inline HTML `data:image/*` elements (`document_images`). It answers
two metadata questions over the same containers without converting them: which
format these bytes are (`sniff`) and whether an office container carries macro
evidence (`has_macros`, fail-closed). The whole
read + sniff + convert pass runs inside `py.detach` — the capability-probing
surfaces split it into two, the pre-read probe and the authoritative read,
never holding the GIL for either (`document_images` keeps both in one
detached pass), so the GIL stays free
for the rest of your program while a large document converts. It ships as a
second wheel:

```sh
pip install tors[documents]
```

From a checkout: `uv sync --locked --extra documents`.

## Why two wheels

The extraction engines live in `tors-core` behind the cargo feature
`documents`, which is default OFF, so the base `tors` build carries none of the
engine weight; only the payload wheel compiles it. The compiled surface itself
is the payload package `tors_documents`; the base wheel ships only a typed
shim, `tors.documents`, which re-exports the payload's names when it is
installed (import through `tors.documents`: the payload's own name is the
distribution it rides on, not the API) and raises the install hint when it is
not:

```
ImportError: the documents-extraction surface ships in the tors-documents wheel: install it with `pip install tors[documents]`
```

Why the split: the base extension is 7.4 MiB; the same extension with the
documents feature compiled in (engines, extraction cores, bindings) is
30.1 MiB, 4.1x (linux x86-64, release build, symbols stripped). Users who
don't extract documents keep the lean download. One known cost of the
current build: the payload `.so` also carries the base surface's compiled
code a second time (~37.5 MiB of extensions against the ~30 MiB a single
combined wheel would weigh), an engine-lane cleanup candidate, not a cost of
the split itself.

The payload is version-locked to `tors`: the same number in both
`pyproject.toml`s and both `Cargo.toml`s, bumped together by release-please,
with the `publish` workflow asserting the lockstep before uploading.

## Example

```python
import tors.documents

fmt, markdown = tors.documents.to_markdown("report.docx")
# (Format.DOCX, "Quarterly Review Q3 2026\n\n...")

cls = tors.documents.pdf_classify("incoming.pdf")
if cls.image_only:
    route_to_ocr("incoming.pdf")  # every page is scanned (no local text under default policy; re-OCR sidecars if treat_invisible_text_as_scanned=True)
elif cls.pages_needing_ocr:  # 0-based indices of scanned / image_text / mixed pages
    ocr_pages("incoming.pdf", cls.pages_needing_ocr)

try:
    fmt, text = tors.documents.to_text("incoming.pdf", backend="anydoc")
except tors.documents.NeedsOcrError as exc:
    ocr_pages("incoming.pdf", exc.pages)  # 0-based indices, same as pages_needing_ocr
```

`pages=` selects a PDF page subset on the pdf_oxide lane only (one 0-based
page, a list, or a half-open `(start, stop)` range); the selection is deduped
into document order and a full range is byte-identical to the whole-document
conversion. A range endpoint no PDF can carry (past the 8,388,607-object
cross-reference ceiling) is refused with `ValueError` under the GIL, before
anything is built on it, preventing unbounded allocation on out-of-range
requests such as `pages=(0, 10**17)`. Any other format, or
`backend="anydoc"` on a PDF, refuses `pages=`
with `ValueError` instead of silently converting the whole document.

## The API

```python
to_markdown(path=None, data=None, format=None, backend="auto", pages=None,
            password=None, max_bytes=None, exclude_tags=None) -> tuple[Format, str]
to_text(path=None, data=None, format=None, backend="auto", pages=None,
        password=None, max_bytes=None, exclude_tags=None) -> tuple[Format, str]
sniff(data=None, *, path=None) -> Format | None
has_macros(path=None, *, data=None) -> bool
html_title(path=None, *, data=None, max_bytes=None, max_chars=None) -> str | None
html_extract(path=None, *, data=None, exclude_tags=None, max_bytes=None,
             max_title_chars=None, main_content=False) -> HtmlExtractResult
html_links(path=None, *, data=None, base_url=None, max_bytes=None,
           max_links=None) -> HtmlLinksResult
pdf_extract(path=None, data=None, password=None, backend="auto",
            max_bytes=None, layout="raw", max_pages=None) -> tuple[list[str], str]
pdf_page_count(path=None, data=None, password=None, backend="auto",
               max_bytes=None) -> int
pdf_page_labels(path=None, data=None, password=None, backend="auto",
                max_bytes=None) -> list[str | None]
pdf_page_markdown(path=None, data=None, password=None, backend="auto",
                  pages=None, max_bytes=None, max_pages=None) -> list[str]
pdf_page_text(path=None, data=None, password=None, backend="auto",
              pages=None, max_bytes=None, layout="raw",
              max_pages=None) -> list[str]
pdf_security(path=None, data=None, password=None, backend="auto",
             max_bytes=None) -> PdfSecurity
pdf_classify(path=None, data=None, password=None, backend="auto",
             max_bytes=None,
             treat_invisible_text_as_scanned=False,
             pages=None, max_pages=None) -> PdfClassification
pdf_link_uris(path=None, data=None, password=None, backend="auto",
              max_bytes=None, max_pages=None) -> list[list[str]]
pdf_outlines(path=None, data=None, password=None, backend="auto",
             max_bytes=None, max_pages=None) -> list[PdfOutlineItem]
pdf_form_fields(path=None, data=None, password=None, backend="auto",
                max_bytes=None, max_pages=None) -> list[PdfFormField]
page_geometry(path=None, data=None, format=None, password=None, backend="auto",
              max_bytes=None,
              max_pages=None) -> list[PageGeometry | None]
page_layout(path=None, data=None, format=None, password=None, backend="auto",
            pages=None, max_bytes=None,
            max_pages=None) -> list[PageLayout]
page_tables(path=None, data=None, format=None, password=None, backend="auto",
            pages=None, max_bytes=None) -> list[PageTables]
page_images(path=None, data=None, format=None, password=None, backend="auto",
            pages=None, max_bytes=None, decode=None,
            max_image_bytes=None) -> list[PageImagesData]
page_text_chars(path=None, data=None, format=None, password=None,
                backend="auto", pages=None, max_bytes=None) -> list[PageCharsData]
document_structure(path=None, data=None, format=None, backend="auto",
                   max_bytes=None, max_cell_chars=None) -> DocumentStructure
document_images(path=None, *, data=None, format=None, include_bytes=True,
                max_bytes=None, max_images=None, max_image_bytes=None,
                max_total_bytes=None) -> DocumentImagesResult
detect_page_furniture(pages, *, header_lines=3, footer_lines=3,
                      min_pages=3, min_ratio=0.5) -> PageFurniture
PdfDocument.open(path=None, data=None, password=None, backend="auto",
                 max_bytes=None) -> PdfDocument
```

The full per-function contract (signatures, the `pages=` and
format-resolution rules, the error taxonomy, the enums, `PdfClassification`,
`NeedsOcrError`, `tors.documents.aio`) is the documents section of the
[API reference](api.md#torsdocuments).

The native docstrings live in `tors-documents/src/lib.rs`, held by the
documents suites under `tests/` (`test_documents_*.py`, `test_pdf.py`).

`PdfDocument` is the reusable handle for a pipeline that reads one PDF more
than once: `open` pays the scans, parse, unlock, page-tree walk, and page
count once, then `page_count` and `security()` are cached `O(1)` reads and the
fifteen engine-backed reads match the standalone functions above (except that
handle `to_markdown` and `to_text` return `str` directly rather than
`(Format, str)` because the handle is already a PDF). A locked
PDF raises at `open` with a plain `ValueError` carrying `.kind == "encrypted"`,
so a caller can route it without matching the message or re-reading the bytes:

```python
import tors.documents

try:
    with tors.documents.PdfDocument.open(path="report.pdf") as doc:
        pages = doc.page_markdown()
except ValueError as exc:
    if getattr(exc, "kind", None) != "encrypted":
        raise
    ...  # ask for the password, then reopen with password=
```

The tag classifies the encryption gate and does not promise that a password
unlocks the document: a malformed `/Encrypt` dictionary or an unsupported
encryption revision reaches the same refusal. `pdf_security` reports whether
the document can be read under the credentials supplied to that call (with
`permissions is None` on an encrypted report flagging that no password can
unlock it in this build), not whether another password will recover it. A wrong
password is the
separate "did not unlock" `ValueError` with no `.kind`, and an absent `.kind`
means only "not classified by this gate". The nine raising standalone probes
carry the same tag; the multi-format entries (`to_markdown`, `to_text`, and the
generic `page_geometry`/`page_layout`/`page_tables`/`page_images`/
`page_text_chars` probes) do not.

A refusal from the caller's `max_pages=` ceiling is classified the same way:
a plain `ValueError` carrying `.kind == "page_limit_exceeded"`, so a caller
can tell their own page budget from every other refusal without matching the
message:

```python
import tors.documents

try:
    tors.documents.pdf_extract(path="report.pdf", max_pages=20)
except ValueError as exc:
    if getattr(exc, "kind", None) != "page_limit_exceeded":
        raise
    ...  # the document is larger than this caller is prepared to read
```

An invalid `max_pages=` value, an invalid `pages=` selection, a non-PDF
`max_pages=` applicability refusal, and the document's own 50,000-page safety
cap all stay untagged, so a raise without `.kind` is never mistaken for the
ceiling refusal.

`closed` is safe after `close()`, newly issued reads after close raise
`ValueError("PdfDocument is closed")`, and the class is a context manager.
`tors.documents.aio.AsyncPdfDocument` and
`tors.documents.aio.open_pdf` are the awaitable twin and its async context
manager, and they raise the same tagged `ValueError` at `open`.

The rules in brief:

- The document is a `path` or in-memory `data=` bytes; a `data=` call converts
  byte-identically with no temp-file roundtrip.
- `format=` names the format explicitly (extension spelling,
  case-insensitive). The container variants `docm`/`xlsm`/`ppsx` map onto
  their parents: the same OOXML packages with the content-type override naming
  the macro/show variant, resolved and sniffed as their base kinds. `tsv` is
  accepted as a name and resolves onto the csv kind; the resolved and sniffed
  name is always `"csv"`, never `"tsv"`. `xlsb` is vocabulary only: the name
  routes the Excel kind, but genuine xlsb content is BIFF12 `.bin` sheets, not
  worksheet XML, and is refused (the engines do not read it). `vtt` (alias
  `webvtt`) and `srt` name the native WebVTT and SRT transcript formats. `None`
  sniffs the format from content markers in this order: the PDF header, the
  RTF open group, OLE stream names, the ZIP package mimetype, the exact W3C
  WebVTT signature, the anchored SRT cue grammar (before CSV, because SRT
  timing lines carry commas), the HTML document marker, and a
  delimiter-agreement heuristic over the first 64 KiB UTF-8 prefix for
  signature-less CSV (transcript details are in
  [WebVTT and SRT transcripts](#webvtt-and-srt-transcripts)), with the path's
  extension as the fallback, so a mislabeled file still converts. OLE stream
  names are corroborated by the message's MAPI property table, so a legacy
  `doc`/`xls`/`ppt` container is never taken for an Outlook message. The returned
  `Format` is what the conversion actually used, and the Excel family reports
  its container honestly: `"xls"` for OLE bytes, `"xlsx"` for a ZIP package,
  regardless of what the explicit name said.
- `sniff(data=None, *, path=None)` answers the same content question
  standalone: the mislabeled-download answer. Its `data` keeps the first
  positional slot (the original spelling) and `path=` names a regular file
  whose metadata is read instead of being loaded whole; neither consults an
  extension or a name, so `sniff(path="evil.pdf")` on garbage bytes answers
  `None` exactly as `sniff(data=raw)` does. It inspects ZIP packages via
  a bounded metadata-only preflight (central directory plus capped package
  metadata streams, never inflating full document payloads) and walks OLE
  container directory/FAT chains behind the pre-open 50,000-entry directory
  guard before opening the container. `None` is not an error: it covers
  unrecognized content (including signature-less text such as non-CSV prose or
  JSON-lines), ZIP packages whose metadata exceeds the sniff caps, and OLE
  containers rejected by the pre-open directory guard. It recognizes the exact
  WebVTT signature and the anchored SRT cue witness; the transcript rules,
  including UTF-16/UTF-32 BOM handling and the 1-cue SRT plus Block-2 guard,
  are in [WebVTT and SRT transcripts](#webvtt-and-srt-transcripts).
- `has_macros(path=None, *, data=None)` answers the security question: whether
  an OOXML package, ODF package, or OLE2 compound file carries macro evidence.
  `True` for a `vbaProject.bin` part, Word's `vbaData` part, an XLM macro
  sheet, a macro content type in `[Content_Types].xml`, a macro relationship
  type in `_rels/.rels` or the three fixed OOXML main-part relationship files,
  an ODF `Basic/` or `Scripts/` entry or script/StarBasic declaration in
  `META-INF/manifest.xml`, an OLE2 `Macros`/`_VBA_PROJECT_CUR` storage, a
  corroborated `PROJECT`+`VBA` project, a Word 6.0/95 macro-text count, an
  Excel `ObProj` record or macro/VBA-module sheet, or a PowerPoint
  `VBAInfoAtom` naming a project. `False` for non-ZIP/non-OLE input, a valid
  generic ZIP or CFB container without macro evidence, or an inspected office
  container with none (including an empty `.docm`/`.xlsm`/`.pptm` or clean ODF
  document). It fails closed: a corrupt, truncated, over-cap, or
  encrypted-uninspectable ZIP or OLE2 container raises `ValueError`, never
  `False`, and positive evidence is read first so a damaged auxiliary part
  cannot hide a declared project. It reads metadata only, so a 500 MiB file
  costs metadata-sized reads.
- `pdf_extract` returns `(per_page_plain_text, whole_document_markdown)` from
  one pass over one open document; the parse is paid once for both outputs.
  An image-only page is an empty string, not an error; routing is the
  caller's decision. `layout=` orders each page's plain text and never
  touches the markdown: `"raw"` (the default) is pdf_oxide's own assembly,
  `"visual"` reads the page's detected text flows one at a time. Column,
  crossing-band, table-record, and vertical-gap boundaries become block
  breaks, so a tight gutter or a title split across runs cannot interleave
  two columns; a page declared `/Rotate 90|180|270` and a run at a cardinal
  content angle read in their own upright frame (the gutter is always
  render-space x: a half-turned reading frame's gutter is mirrored into render
  x and its two column counts swap sides, text whose reading frame is a quarter
  turn (`90`/`270`) from the display reads as one flow with
  `column_count == 1` and `gutter = None`, and a `/Rotate 90|270` page whose
  content is turned to match reads upright in display space and supports two
  columns with a render-x gutter);
  stacked blocks are read band by band, a
  wrapped table cell is rebuilt into the record it belongs to with its soft
  wraps carried into the line; and a disjoint rotated frame (an upright
  folio, a sideways margin stamp) reads as its own block: one strictly above
  the body reads before it, a margin stamp or a folio below after it.
  `"paragraphs"` adds canonical paragraph restoration on top of that order
  (heading blocks, list items and their continuations, indented first lines,
  and short lines that wrapped early, while lines of a rebuilt table record
  keep the record breaks visual mode chose and take none of the prose rules).
  Both ordered modes read a page's
  classified furniture last (a typed `/Artifact` header, footer, watermark,
  page number, or layout/background chrome, or a standalone margin page number)
  and keep a run the engine's running header/footer heuristic only guesses at
  (`Pagination(Other)`) in its
  geometric place, because that stamp also lands on ordinary body lines that
  repeat a digit-collapsed shape near the top or bottom of consecutive pages.
  They fall back to `"raw"`
  byte for byte on a page whose layout the detector
  cannot determine. A string outside `("raw", "visual", "paragraphs")` is a
  `ValueError` naming `layout`,
  raised under the GIL before anything is read or decrypted. `max_pages=` is
  a pre-extraction page ceiling: a document with more pages raises a plain
  `ValueError` (`PDF extraction count N exceeds the max_pages ceiling of M`)
  carrying `.kind == "page_limit_exceeded"`
  after the page tree is counted and strictly before any page content is read,
  so it wins even when the first page is damaged. On `pdf_page_markdown` and
  `pdf_page_text`, an explicit `pages=` selection is bounded by its normalized
  length rather than the document's total. The argument never truncates, values
  above 50,000 are accepted, and the independent 50,000-page safety cap still
  applies on all three extractors (that cap stays untagged: it is the
  document's open-time guard, not the caller's budget).
- `pdf_classify` is the text-vs-image preflight (no content conversion, no OCR,
  no page rasterization; `pdf_oxide`'s `gather_page_signals` inspects embedded
  images to compute coverage): `PdfClassification` carries `.page_count`,
  `.page_kinds` (per page: `"text"`, `"scanned"`, `"image_text"`, `"mixed"`, or
  `"empty"`; a blank page is a different thing from a scan),
  `.pages_needing_ocr` (the 0-based physical indices of `"scanned"`,
  `"image_text"`, and `"mixed"` pages, excluding blanks), `.pages` (lazy
  per-page `PageClassification` verdicts and best-effort inspection signals: `reason`,
  `text_char_count`, `text_area_ratio`, `image_area_ratio`,
  `invisible_text_ratio`, `garbled_ratio`, `vector_path_count`, returning a
  fresh list on each access; the word-shape evidence `fragmented_word_ratio`,
  `consecutive_repeat_ratio`, `mean_word_length`, `run_together_ratio`; and
  `columns`, the page's `ColumnLayout` column evidence or `None`), and the
  derived `.has_text` / `.image_only`. Short, clean, image-free text pages of
  one to seven words whose words pass the engine's own quality gate are
  reported as `text` with reason `"native_text_high_confidence"` rather than
  `scanned`: the engine's unfenced fragmented-word ratio alone does not route
  them to OCR, and this runs before `treat_invisible_text_as_scanned` and
  every derived answer while leaving the measured signals unchanged.
  `treat_invisible_text_as_scanned=True` reports a `text` page whose image
  covers at least half the page (`image_area_ratio >= 0.50`, with the page's
  drawn image boxes as the fallback when that measurement falls short) and whose text
  is at least half invisible `3 Tr` drawing (`invisible_text_ratio >= 0.50`)
  as `scanned` with reason `"text_layer_below_threshold"`, before
  `page_kinds`, `pages_needing_ocr`, `has_text`, and `image_only` are
  derived: the OCR sidecar text OCR itself wrote over a scan is not a native
  text layer. The measured signals are unchanged; image-free invisible text
  and invisible text under a small image keep their verdict.
  Encrypted documents and errors returned by `classify_page` (such as a missing
  `/MediaBox`, a corrupt/null page object, or a truncated `/Kids` tree) fail
  closed with `ValueError` (or `OSError` on I/O errors; naming the 0-based page
  index on per-page failures;
  the encryption carve-out is `pdf_security`, which reports state instead —
  below). `pdf_oxide 0.3.78`'s best-effort `gather_page_signals`
  (`extract_images(page).unwrap_or_default()` / `extract_images_filtered`)
  swallows image decode failures instead of returning an error, so an
  undecodable image contributes no measured area and `image_area_ratio` is `0.0`
  when none of the page's rasters can be decoded. A textless page the engine
  therefore calls `"empty"` whose MediaBox-clipped drawn raster box areas,
  summed over paints (including overlaps) and counting only images at least two
  pixels wide and tall, cover at least a hundredth of the page is reported as
  the scan it is (`"scanned"` with reason `"no_text_layer_present"`) and enters
  `pages_needing_ocr`, its measured signals unchanged. Genuine blank pages,
  unused image resources, sub-threshold or off-page boxes, zero-area matrices,
  and images with a pixel dimension below two stay `"empty"`. Drawn-raster
  recovery applies only to textless `"empty"` pages, so an undecodable JBIG2 or
  JPX scan stamped with clean native text (such as a page number or header)
  still classifies as `"text"` under the engine's decode-blind short-text
  heuristic. Each selected page is checked against the call-scoped Form XObject
  expansion guard before `classify_page` runs: on unencrypted PDFs, pages or
  multi-page calls exceeding the per-page or per-call nested Form XObject
  expansion or image-handle ceilings fail closed with `ValueError` naming the
  0-based page index before image extraction runs (on encrypted PDFs, the guard
  bounds only page-level Form `Do` and direct inline or XObject image counts
  without decrypting Form streams; nested encrypted Form-to-Form fan-out
  remains an upstream `pdf_oxide` residual). Errors returned by the handle or
  MediaBox reads also fail closed with page
  context; the handle API's existing best-effort degradation for skipped
  `/Contents` array members, content-operator syntax damage, and non-budget
  skipped Form XObjects still yields no boxes. `pages=` (an `int`, a list, or
  a half-open `(start, stop)` tuple) classifies only the selected 0-based
  pages, normalized into document order like `pdf_page_markdown`'s selection;
  unselected pages, damaged or over-budget ones included, are never inspected
  (retrying healthy pages with `pages=[i]` isolates them, whereas retrying an
  over-budget page alone refuses identically and skipping it avoids its
  refusal). `page_count` stays the total
  physical page count, while `pages`, `page_kinds`, `pages_needing_ocr`,
  `has_text`, and `image_only` describe only the selected pages, so a
  selection of scanned pages is `image_only` even when the document carries
  text elsewhere, and the OCR indices are physical (with gaps), not offsets
  into the subset. `max_pages=` is a pre-inspection ceiling on that normalized
  selection's length (the page count when `pages=None`): an over-limit call
  raises the plain `ValueError`, carrying `.kind == "page_limit_exceeded"`,
  before any page is classified, so it is
  refused even when the first selected page is damaged.
- `pdf_page_labels` returns the page label a reader displays, per page
  (`"i"`, `"A-1"`, `"12"`): the ISO 32000 §12.4.2 numbering tree. `None` means
  the page declares no label (no tree, or before the tree's first range) — the
  caller's fabricate-an-ordinal signal, never fabricated here; a declared label
  is always a string, including the empty one (a styleless, prefixless range
  declares it). Labels render on u64 arithmetic under the bounded-label law:
  a label whose render exceeds 4 KiB bounds out to `None` for that page, never
  truncated — the subtractive Roman render is one char per thousand of the
  value, so a legal `/St 4294967294` renders 4,294,967 chars per page, a value
  display-prohibitive by construction (decimal and alpha renders are O(log n)
  and never reach the bound); the arithmetic itself never panics or wraps.
  The same 4 KiB bound covers the range's `/P` prefix, measured in Unicode
  scalar values: a prefix past the bound bounds every page it covers out
  to `None` before the number renders; one that fits alone but not together
  with the number's render also bounds out, before the combined label is
  allocated, so a few-KB tree cannot re-emit a megabyte prefix on every page.
  Above that sits a document-wide 16 MiB ceiling on the labels' total UTF-8
  output: the label that would cross it raises
  `ValueError` for the whole call, never a partial list. Before rendering,
  the extraction seam also charges a conservative upper bound on every
  `/Nums` reference's decoded `/P` against a 16 MiB extraction ceiling,
  raising `ValueError` when that bound crosses it (repeated references to one
  shared dictionary are charged once per reference).
  Rotation and crop are irrelevant (tree data); a corrupt tree is presented as
  "no labels" (the documented masking). The encrypted door governs unchanged:
  a locked document raises, never ciphertext labels.
- `pdf_page_markdown` is the per-page sibling of `to_markdown`: one GFM
  markdown string per selected page from one open and one parse — not the
  reopen-per-page `to_markdown(..., pages=[i])` loop (a full parse paid O(pages)
  times) and not a split of the whole-document output on its `"\n---\n\n"`
  separator (unsound the moment a page's content carries a literal `---` line;
  the list joined with that separator IS `to_markdown`'s output,
  byte-for-byte). `pages=None` is every physical page in document order,
  parallel 1:1 with `pdf_page_count`/`pdf_page_labels`/`page_layout`; blank and
  scanned pages stay `""` at their own index (never omitted) and a zero-page
  PDF is `[]`. `pages=` normalizes exactly as `to_markdown`'s does: for an
  explicit list, the output is parallel to `sorted(set(pages))` — document
  order, deduplicated — never the caller's input order (an integer is a
  singleton; a tuple expands to its half-open range). Skipping a scanned page
  omits its entry; carry the normalized physical indices to map a subset back
  to the full document. Citing across surfaces: hand every call the same
  `data=raw` bytes object, so
  `pdf_page_labels`/`page_layout` align with the markdown no matter what a
  concurrent rewrite of the file on disk does.
- `pdf_page_text` is the standalone form of `pdf_extract`'s per-page plain
  text: one string per selected page from one open and one parse, for a
  caller that wants the text layer and not the whole-document markdown.
  `pages=None` is every physical page in document order (blank and scanned
  pages stay `""` at their own index; a zero-page PDF is `[]`), parallel 1:1
  with `pdf_page_count`/`pdf_page_labels`/`pdf_page_markdown`. `pages=`
  normalizes exactly as `pdf_page_markdown`'s does: for an explicit list, the
  output is parallel to `sorted(set(pages))` — document order, deduplicated —
  never the caller's input order. For the same selection and the same
  `layout=`, the list is byte-identical to `pdf_extract(..., layout=...)`'s
  `[0]` or its entries at the normalized physical indices. `layout=` is
  `pdf_extract`'s option with the same contract and the same GIL-held
  `ValueError`/`TypeError` refusals. Citing across surfaces: hand every call
  the same `data=raw` bytes object, so `pdf_page_labels`/`page_layout` align
  with the text no matter what a concurrent rewrite of the file on disk does.
- `pdf_security` is the typed encryption/permissions probe — the door's one
  documented carve-out: it REPORTS the locked state (`ValueError`-free) instead
  of failing closed. `PdfSecurity` carries `.encrypted`,
  `.unlocked_with_supplied_password` (the credentials THIS call held:
  `password=None` means the implicit empty attempt), `.permissions` (the
  declared `/P` flags, advisory per §7.6.3.2, or `None`), and
  `.owner_password_only` (the empty password authenticated). Reading rule:
  `readable = !encrypted || unlocked || owner_password_only` — never read
  `unlocked == false` as "locked" (the owner-only + wrong-password cell). Three
  states collapse into `encrypted && permissions is None` (malformed `/Encrypt`,
  unsupported `/V`/`/R`, a crypto-policy denial): "needs a password" is
  indistinguishable from "this build/policy refuses the cipher", and the report
  is identical with or without a password. It never unlocks beyond the supplied
  password (one password per call plus the open's own single implicit empty
  attempt); the fail-closed door stays every content surface's single encryption
  authority.
- `max_bytes=` is the input budget. An explicit value binds every engine lane
  before the authoritative read or copy (capability-probing surfaces may first
  sniff/read their bounded 64 KiB prefix), overriding the default in either
  direction; `None` reads `path=` under a two-phase ceiling (a bounded prefix
  picks the lane, then the rest of the file is read bounded during the read at
  the 32 MiB default ceiling on the metered/amplifying lanes: anydoc,
  office_oxide, HTML, msg, odf, and the native WebVTT/SRT transcript parser;
  the HTML converter alone holds input and
  output in memory at once, measured at ~23x input — or under `MAX_INPUT_READ`,
  the finite 512 MiB backstop, on the PDF lane), while already-resident `data=`
  bytes are checked by the core on entry against that lane's 32 MiB default
  ceiling. On the PDF-only family `None` has no lane-specific
  32 MiB policy: those calls never run a metered lane, but they still
  read bounded by the 512 MiB backstop, a memory-safety floor rather than a
  lane policy, not unbounded. What the ceiling bounds is the bytes handed
  in, never the bytes they inflate to; the inflated side is bounded one
  lane deep. Both office lanes share one container audit at the seam,
  run before either engine parses anything: 100,000 entries, 128 MiB for
  any one part, 512 MiB across all parts, and a 1,000x inflate ratio
  above a 16 MiB floor. The declared pass checks the entry count, every
  part's declared size against the per-part ceiling, their sum against
  the total ceiling, the declared ratio, and that each part's local file
  header agrees with its central-directory record on the file name, the
  compression method, and the encryption flag; a declared span running
  past the end of the input is refused rather than clamped. The actual
  pass does not trust declared sizes: the parts are re-inflated under a
  hard bound of one byte past what the earlier parts left of the total,
  through one reused 64 KiB buffer, measuring the compressed bytes
  actually consumed for the ratio. The directory walk that resolves the
  central directory carries request-local bounds independent of
  `ZipAuditLimits` and `max_bytes=`: at most 4,096 distinct `(base, delta)`
  directory states, signature-index tables of 262,144 central-directory
  offsets and 65,536 ZIP64 matches, and a cumulative central-directory
  record-walk budget. Crossing them fails closed: typed surfaces raise
  `ValueError`, and `sniff` returns `None` on both the `data=` and `path=`
  input lanes. An audit refusal is a `ValueError`; the entry-count and
  byte-ceiling refusals name their numeric ceiling, while the ratio
  refusals name the inflation-ratio limit above its floor and the
  directory-walk refusals name the cap, budget, or resolution failure that
  stopped the walk. On the anydoc lane, resource-limit refusals keep that
  engine's own `resource limit exceeded (max_entry_count | max_entry_bytes |
  max_total_bytes)` vocabulary. office_oxide's own package-wide account,
  inflate-ratio floor, nesting, and truncate-with-notice text budgets
  stand underneath it, and the structure lane opens the package under the
  same entry/part/total numbers with lazy pictures. Conversion has no
  further tors-level output-size cap; `document_structure` separately
  bounds entry counts and emitted text as described below.
- Errors: `OSError` for a missing/unreadable file (the matched subclass, e.g.
  `IsADirectoryError` on a directory, `FileNotFoundError` for a missing path);
  `ValueError` for an unknown format name, an undetectable file, an unusable
  backend/format pair, the PDF-only family's `backend="anydoc"` capability
  refusal (raised before any work runs), an invalid `pages=` selection, a
  malformed or encrypted document, an input over `max_bytes=`, a non-regular
  `path=` (FIFO/device/socket: typed, naming `path` and the kind, before the
  read), or a NUL byte inside `path=` (CPython's own `open()` convention).
  `NeedsOcrError` (a `ValueError` subclass carrying `.pages`, the 0-based
  indices needing OCR, and `.page_count`) is raised only on the anydoc PDF
  lane; the default pdf_oxide lane returns empty output for scanned pages and
  leaves the OCR decision to `pdf_classify`/`pdf_extract`.

**Detected malformed-PDF nesting crash shapes are refused at the seam before
the parser runs.** The `ValueError` for a malformed document above is the
ordinary path, and the known crash class found on it — pdf_oxide 0.3.78's
object parser recurses with no depth cap (its `ParserConfig::max_nesting` is
dead code; a trailer nesting `[` arrays 10,659 deep SIGSEGV'd every entry
point, exit -11 in ~170 ms, uncatchable from Python) — is mitigated at the
binding's own seam in three layers that run before pdf_oxide parses anything
(`src/pdf_impl.rs`'s module docs carry the full measured record): a linear
raw-byte nesting scan that honors stream `/Length` (so valid streams
containing literal `endstream` bytes are not falsely split) and treats `%`
comments as whitespace before `stream`, counts array and dictionary nesting
separately (refusal past 100 combined levels, pdf_oxide's own intended cap,
so a mismatched `<<]` cannot retire a dictionary open), and bounds two kinds
of rescan work at twice the size of each scanned buffer — the dictionary
bytes re-parsed per `>>stream` and the whitespace skipped to validate a
direct `/Length` — so neither overlapping dictionaries nor many streams
pointing their declared end into one shared run can multiply its work; the
same scan re-run over FlateDecode object-stream and xref-stream payloads
(decoding ISO 32000 `#XX` name escapes on `/Type`, `/Filter`, and `/Length`,
applying repeated FlateDecode filter chains up to 8 stages, and failing
closed on unsupported/indirect filters) after inflating them under a hard
256 MiB cumulative inflated-bytes ceiling and an 8,192 object-stream cap;
and the whole native pass on a 256 MiB-stack thread whose panic maps to the
same catchable error. One residual remains inherent to linear pre-scans: a
document crafted to lie about its stream boundaries (such as `>>` glued to
`endstream`) can hide structure from the pre-scan walks; the 256 MiB stack
headroom mitigates that shape by pushing the stack-exhaustion kill point to
~341k levels rather than mathematically eliminating it. After opening, every
PDF entry point also validates the `/Pages` tree iteratively—refusing cyclic
or duplicate `/Kids` node references, page-tree nesting past 50 levels, and
documents exceeding the 50,000-page document safety cap before allocating
per-page vectors—so malformed page trees fail consistently with `ValueError`
across all sibling surfaces (`pdf_security` still reports locked encrypted
documents without traversing their encrypted page trees). All detected
over-depth, over-ceiling, and malformed-tree shapes raise the
malformed-document `ValueError` on every entry point (pinned in
`tests/test_documents_pdf_crashes.py`, `tests/test_pdf_prescan_hostility.py`,
and `tests/test_pdf.py`). The real cap
belongs upstream (issue yfedoseev/pdf_oxide#1474, fix commit 68da2cf8,
0.3.79+); the in-repo layers stay as defense-in-depth after it ships, and
see `SECURITY.md` for coordination status and isolation guidance when
parsing untrusted PDFs.

## PDF outlines and AcroForm fields

[`pdf_outlines`](api.md#torsdocumentspdf_outlines) and
[`pdf_form_fields`](api.md#torsdocumentspdf_form_fields) are the two PDF
structure reads beside
the page-content surfaces: bookmarks and AcroForm terminal fields with their
widgets. Both are bounded iterative walks over the safe PDF object layer, both
follow the PDF family's backend, password, `max_bytes`, and `max_pages`
contract, and both return owned data that stays valid after
`PdfDocument.close()`. The handle exposes the same answers through
`PdfDocument.outlines()` and `PdfDocument.form_fields()`, and the awaitable
twins through `AsyncPdfDocument.outlines()` and `AsyncPdfDocument.form_fields()`.

### Bookmarks

`pdf_outlines` returns the document's bookmarks in flat preorder: each
`PdfOutlineItem` carries `title`, 0-based nesting `level`, the 0-based preorder
`parent` index (`None` exactly when `level == 0`, otherwise strictly less than
its own index), the resolved physical `page_index`, and `uri` for a URI
action only.

```python
import tors.documents
from tests.documents import generate_pdf_outline_guide  # run from the repository root

items = tors.documents.pdf_outlines(data=generate_pdf_outline_guide())
[(item.level, item.parent, item.title, item.page_index) for item in items]
# [(0, None, 'Overview', 0), (1, 0, 'Install', 1), (2, 1, 'Web manual', None), (0, None, 'Appendix', 1)]
```

An absent or null `/Outlines` returns `[]` without building a page index. A
non-dictionary `/Outlines`, cyclic or shared outline items, cyclic or shared
named-destination trees, and the object-graph caps fail closed with `ValueError`
and no partial list. An absent or non-string `/Title` decodes as `""` rather
than a fabricated sentinel. `/Dest` wins over `/A` when both appear; `/A /S
/GoTo` resolves `/D` locally; `/A /S /URI` populates `uri` and leaves
`page_index` `None`; every other action (`/GoToR`, `/GoToE`, `/Launch`,
`/Named`, `/JavaScript`, missing or unknown) leaves both `None`, so a remote
file target is never attributed to a local page. Named destinations resolve
through a single lazy index over catalog `/Dests` and `/Names -> /Dests` with
raw byte keys preserved, unwrapping `<< /D [...] >>` wrappers; unresolved
names and dangling page references answer `None`.

### AcroForm fields and values

`pdf_form_fields` returns the AcroForm terminal fields in document preorder.
Non-terminal grouping containers and anonymous junk dictionaries are skipped;
widgets on pages that are not linked from `/AcroForm /Fields` are not
synthesized; `/AcroForm /XFA` XML is not parsed. `/FT`, `/Ff`, and `/V` inherit
down `/Kids` with local overrides, `/T` composes by dot-join, and `/TU` and
choice `/Opt` stay local to the field that carries them. A missing or
unrecognized `/FT` maps to `"unknown"` rather than failing the document; an
absent `/Ff` inherits from its parent (defaulting to `0` at root), a present
`null` `/Ff` overrides inherited flags to `0`, and every other non-integer,
negative, or `> u32::MAX` `/Ff` value and a `/FT /Btn` carrying both the Radio
and Pushbutton bits fail closed with `ValueError`.

| field type | value rule |
|---|---|
| `"text"` | decoded `/V` string, else `None`; a stream-valued `/V` returns `None` |
| `"checkbox"` | `bool`; `/V /No` is `True`, `/Off` or empty is `False`, absent `/V` falls back to a non-`Off` widget `/AS` |
| `"radio"` | `str` or `None`; `/V /Off` or empty is `None`, absent `/V` uses the first non-`Off` widget `/AS` |
| `"push_button"` | always `None` |
| `"combo_box"` / `"list_box"` | `str`, `list[str]`, or `None` from `/V`; local `/Opt` exposes `(export, display)` pairs in source order |
| `"signature"` | `bool`: `True` when `/V` is a non-empty dictionary; presence only, never cryptographic verification |
| `"unknown"` | best-effort `str`, `bool`, or `list[str]` from `/V`, else `None` |

```python
import tors.documents
from tests.documents import generate_pdf_form_survey  # run from the repository root

fields = tors.documents.pdf_form_fields(data=generate_pdf_form_survey())
[(field.name, field.field_type, field.value) for field in fields]
# [('applicant.name', 'text', 'Ada Lovelace'),
#  ('applicant.agree', 'checkbox', True),
#  ('applicant.plan', 'combo_box', 'pro'),
#  ('applicant.contact', 'radio', 'email'),
#  ('applicant.signature', 'signature', True)]
repr(fields[0])
# PdfFormField(name="applicant.name", field_type="text", value_set=True, options=0, widgets=1)
```

`PdfFormField.__repr__` never prints `value` or `tooltip` (form values can
carry passwords or other PII): it shows a bounded `name` preview, the field
type, a `value_set` boolean, and the options and widgets counts only. Accessing
`value` or `tooltip` returns the form data by design.

### Widget placement and the render-space box

Each widget resolves its page from `/P` through a lazy page index. Only when
at least one linked widget has no resolvable `/P` does the call run one lazy
scan of page `/Annots` arrays, stopping once every widget is placed. An
unplaced widget reports `page_index = None` and `bbox = None` (never page 0)
and does not fail the document.

A placed widget's `/Rect [x1, y1, x2, y2]` is normalized to
`(min(x1, x2), min(y1, y2), |x2 - x1|, |y2 - y1|)` and transformed through the
page's render frame into render-space `(x, y, w, h)` points: bottom-left
origin, y-up, CropBox intersected with MediaBox and normalized `/Rotate`
applied, unclipped. A page with a CropBox or `/Rotate` therefore reports the
box in the displayed page frame rather than raw user space. Zero-width and
zero-height boxes, such as an invisible signature widget, are valid. `bbox` is
`None` when `/Rect` is absent or non-finite, the widget is unplaced, or the
page frame is invalid. `appearance_state` is the raw `/AS` name; `on_state` is
the active `/AS` when it is non-empty, not `"Off"`, and present in `/AP /N`,
otherwise the lexicographically smallest non-empty non-`"Off"` `/AP /N` key,
otherwise `None`.

```python
fields[0].page_index, fields[0].bbox
# (0, (72.0, 700.0, 228.0, 20.0))
fields[3].widgets[1].bbox  # page 1 declares /Rotate 90
# (100.0, 520.0, 20.0, 20.0)
```

### Refusal precedence and caps

On the standalone calls, argument validation runs first under the GIL,
before any byte of the document is read: source shape and `path=` checks,
`password=`, `backend=` (including the `backend="anydoc"` capability refusal,
raised before any work begins), then `max_bytes=` and `max_pages=` types and
bounds. The detached pass enforces the pre-read `max_bytes=` ceiling and reads
the source (`OSError` for a missing or unreadable file), opens the document
(depth scans, parse, and the fail-closed encryption door: a locked document
raises a plain `ValueError` with `.kind == "encrypted"`, and a wrong password
raises one without `.kind`), counts the page tree and enforces `max_pages=`
(`.kind == "page_limit_exceeded"`), and only then walks the outline or form
graph. Malformed graphs, cycles, shared DAG nodes, and budget breaches are
untagged `ValueError`s. On a `PdfDocument` or `AsyncPdfDocument`, calls on a
closed handle raise `ValueError("PdfDocument is closed")`.

Per-call object-graph caps are 100 graph levels, 200,000 examined graph nodes
(including every examined `/Annots`, `/Opt`, and `/AP /N` entry), and 16 MiB of
cumulative decoded text; a call at a cap succeeds and one past it fails closed
with `ValueError` and no partial output. These caps sit on top of the existing
512 MiB input backstop, the 50,000-page document safety cap, and the 50-level
page-tree cap.

Honest boundaries: XFA XML under `/AcroForm /XFA` is not parsed; a stream
`/V` on a text or unknown field returns `None`; a signature field's `True`
means only that `/V` resolves to a non-empty dictionary and is not
cryptographic verification (it checks no signer identity, document integrity,
or certificate trust); and the worker-isolation guidance in `SECURITY.md` applies to these reads as
it does to every PDF surface.

## The engine matrix

The four third-party engines plus the crate's own `.msg` reader, ODF structure
reader, and WebVTT/SRT transcript parser are routed per format family:
head-to-head measurement for the third-party families, while the crate's own
bounded readers serve `.msg` (no third-party engine in the tree reads
MS-OXMSG), ODF structure, and native WebVTT/SRT transcripts. The full
comparison lives in the `documents_impl` crate docs; the suites pinning it are
`tests/test_documents_engines.py` (the conversion matrix),
`tests/test_documents_pdf_surfaces.py` (the PDF-only family's backend lanes),
`tests/test_documents_msg.py` (the `.msg` row), and
`tests/test_documents_vtt.py` (the transcript row).
`backend="auto"` is the measured-best lane; a forced backend raises on a format
its engine cannot read, never a silent fallback:

| format family | `backend="auto"` | `backend="oxide"` | `backend="anydoc"` |
|---|---|---|---|
| pdf | pdf_oxide 0.3.78 | pdf_oxide | anydoc (pdf-inspector) |
| the PDF-only family (`pdf_extract`/`pdf_page_count`/`pdf_page_labels`/`pdf_page_markdown`/`pdf_page_text`/`pdf_security`/`pdf_classify`/`pdf_link_uris`/`pdf_outlines`/`pdf_form_fields`) | pdf_oxide | pdf_oxide | `ValueError`: a capability refusal, not a format one (see below) |
| html / htm | html-to-markdown-rs 3.19.1 | `ValueError` | `ValueError` |
| doc / docx (incl. `docm`) | anydoc 0.2.5 | office_oxide 0.1.17 | anydoc |
| xls / xlsx (incl. `xlsm`) | anydoc | office_oxide | anydoc |
| ppt / pptx (incl. `ppsx`) | anydoc | office_oxide | anydoc |
| rtf | anydoc | `ValueError` | anydoc |
| odt / ods / odp | anydoc | `ValueError` | anydoc |
| epub | anydoc | `ValueError` | anydoc |
| csv / tsv | anydoc | `ValueError` | anydoc |
| msg | the crate's own MS-OXMSG reader | `ValueError` | `ValueError` |
| vtt / srt (incl. `webvtt` alias) | the crate's native transcript parser | `ValueError` | `ValueError` |

`xlsb` is absent on purpose: the name routes the Excel kind, but genuine xlsb
content (BIFF12 `.bin` sheets, not worksheet XML) is refused by both engines
with a typed error pinned in the suite. `ppsx` resolves as `pptx` and is served
on both lanes (`anydoc` and `office_oxide`).

The PDF-only family's row is a capability refusal, not a format one:
PDF+anydoc converts (`to_markdown`/`to_text` with `backend="anydoc"`), but
anydoc's entire PDF surface is whole-document markdown:
`to_markdown(bytes)` is the one function its PDF module exposes
(~anydoc-0.2.5/src/formats/pdf.rs), and its only per-page knowledge is the
NeedsOcr refusal. The ten probe calls need exactly the surfaces it lacks:
the per-page text probe (the OCR-routing signal), the page tree, page labels,
per-page markdown, standalone per-page plain text, security/permissions
inspection, per-page classification, the `/Annots` walk, the outline bookmark
tree, and the AcroForm field tree.
`backend="anydoc"` on any of the ten is a named `ValueError` raised before
any work runs, pointing at the conversion pair.

Why this routing: pdf_oxide reads two-column layouts as separate
reading-order blocks, renders `/Link` annotations as `[text](uri)`, and
detects oversize-font headings, where anydoc's PDF engine (pdf-inspector)
interleaves columns line-by-line and drops links; html-to-markdown-rs is the
only measured HTML engine that drops `<script>`/`<style>` by construction;
anydoc renders style-based docx headings (`pStyle` → `#`) and list markers
that office_oxide drops entirely, and covers rtf/odt/epub/csv office_oxide
cannot read at all. `backend="oxide"` exists so a pipeline can diff the two
engines' output on its own corpus; office_oxide's one measured win is exact
entity text (no `&`-escaping, which anydoc does and the plain-text strip
normalizes back). The opt-in lane carries its own bounds: the 32 MiB input
ceiling (or the caller's `max_bytes=`), and the seam's container audit that
both office lanes share: 100,000 entries, 128 MiB for one part, 512 MiB
across all parts, and a 1,000x inflate ratio above a 16 MiB floor, checked
on the declared sizes first and then on the bytes the parts actually
produce (re-inflated under a hard remaining-budget bound of one byte past
what the earlier parts left, so a lying header cannot get past it). The
directory walk also carries request-local bounds independent of
`ZipAuditLimits` and `max_bytes=`: at most 4,096 distinct `(base, delta)`
directory states, signature-index tables of 262,144 central-directory
offsets and 65,536 ZIP64 matches, and a cumulative central-directory
record-walk budget. Crossing them fails closed: typed surfaces raise
`ValueError`, and `sniff` returns `None` on both the `data=` and `path=`
input lanes. office_oxide's own package/ratio/nesting bounds stand underneath, and the
structure lane opens the package under the seam's own entry, per-part, and
package numbers with lazy pictures.

No engine already in the dependency tree reads MS-OXMSG. Standalone
third-party crates exist (`msg_parser` for MS-OXMSG and `compressed-rtf` for
LZFu), but `tors` ships its own bounded CFB/MAPI reader and LZFu/MELA
decompressor so the engine directly owns its pre-open directory, per-stream,
cumulative-read, and decompression limits and the typed `MsgStructure` /
`unreadable_parts` surface without adding extra crate trees, keeping the
dependency graph minimal (`docs/dependencies.md`). Forced
third-party lanes (`backend="oxide"` / `"anydoc"`) are capability refusals,
never silent fallbacks. The transcript row is the crate's own zero-DOM,
zero-regex, non-recursive pure-Rust parser; its sniffing, extraction, budget,
and conversion contract is in [WebVTT and SRT transcripts](#webvtt-and-srt-transcripts)
below. See [Outlook messages](#outlook-messages-msg) below for the message
lane's scope and bounds.

Every probe-able cell above was verified against the committed fixtures in
`tests/engines_corpus/`, the OOXML alias containers included (`docm`/`xlsm`/
`ppsx` fixtures are [Content_Types].xml rewrites of the base generators,
converted byte-identically to their bases and pinned as such). The legacy
`doc`/`xls`/`ppt` cells are exercised against committed binary OLE fixtures
in `tests/legacy_corpus/` (`t.doc`, `book3.xls`, `deck3.ppt`), pinned by both
the crate-side tests (`src/documents_impl/tests/geometry.rs`) and the Python suite
(`tests/test_documents_page_layout.py`). The `.msg` row's conversions and refusals
run against the suite's deterministic CFB v3 message builder in
`tests/documents.py`, since no Outlook-authored sample is committed.

## Outlook messages (.msg)

A `.msg` is an Outlook message: an OLE2/[MS-CFB] compound file whose MAPI
property table carries the envelope, the body, and the recipient and
attachment metadata. It shares the OLE magic with the legacy `doc`/`xls`/`ppt`
containers and with encrypted OOXML packages, so the format is named by the
message's own `__properties_version1.0` stream (at least its 32-byte header),
never by the signature alone: `sniff` answers `Format.MSG` only for that shape,
and a legacy workbook or an `EncryptedPackage` never resolves as a message
(they keep their own answer, or `None`).

`backend="auto"` routes a message to the crate's own reader; a forced
`backend="oxide"` or `"anydoc"` is the conversion lane's `UnsupportedBackend`
refusal, and `pages=`, `password=`, and `exclude_tags=` are refused by name — a
message has no pages, no encryption door, and no HTML boilerplate filter.

`to_markdown` renders a concise GFM header block from the message's own fields,
then the body: `# <Subject>`, one bold line each for the sender, To, Cc, and
Date, a `---` rule, and only the fields the message actually has (no YAML
frontmatter, no attachments prose block). The body is the highest-priority part
present: `PR_HTML` through the HTML engine; else compressed RTF through the
bounded MS-OXRTFCP decompressor and anydoc's RTF reader; else the plain
`PR_BODY` literally (a plain body is already text, so Markdown punctuation in
it is not stripped). `PR_HTML` is read under any of its MS-OXMSG spellings: the
`PtypBinary` value first, then the `PtypString` (UTF-16LE) value, then the
`PtypString8` value, and the first present spelling owns the property. The
`PtypString` value decodes as UTF-16LE; the binary and `PtypString8` values
decode through an explicit `PidTagInternetCodepage` when present, else an
explicit `PidTagMessageCodepage`, else the HTML lane's
BOM/`<meta charset>`/UTF-8/`chardetng` decoder. A message with no body part renders the header block alone.
`to_text` renders the same header as plain text and keeps its values literal,
so `&amp;` and backslashes in an untrusted subject or display name survive
untouched.

V1 scope, disclosed rather than hidden:

- **`\fromhtml1` is not de-encapsulated.** MS-OXRTFEX stores an HTML body
  inside compressed RTF; V1 decompresses the RTF and hands it to the RTF
  reader, which preserves prose, lists, tables, and `HYPERLINK` fields. The
  structure surface reports what actually happened there:
  `body_format="rtf"` with `body_html=None`, never HTML it does not have.
- **Attachments are metadata only.** Conversion never opens an attachment
  sub-storage; `document_structure` reports each attachment's filename, MIME
  type, content id, declared payload size, and method, never its bytes. The
  declared size is a by-value attachment's: every other method keeps its
  payload elsewhere (an embedded message or OLE storage, or outside the
  container), so `size_bytes` is `None` for it. A depth-0 embedded `.msg`
  reports `method="embedded_msg"` and is not walked; recursive
  embedded-message extraction and opt-in payload bytes are deferred.
- **Named properties and calendar schemas are deferred.** The envelope, body
  parts, recipients, and attachment metadata above are the V1 surface.

**`MsgAttachment.filename` is untrusted email metadata.** The sender chooses
it, and it arrives with whatever path separators, `..` segments, control
characters, or reserved names the message carries. Never join it to a
filesystem path to save or open an attachment without sanitizing it first
(strip directory components, reject absolute and traversal forms, and confine
the result under a directory you own); it is safe as a display label, not as a
path. **`MsgStructure.body_html` is likewise untrusted raw email HTML**:
sanitize it before rendering in a browser or webview.

Resource bounds are the lane's own, enforced before and during the parse: the
32 MiB input ceiling (the metered lanes' default, overridable with
`max_bytes=`); a 50,000-entry CFB directory cap checked from the FAT before
the container is materialized; `cfb`'s `Allocator::validate` and
`MiniAllocator::validate`, which reject duplicate-pointee FAT and MiniFAT
sector aliases when opening the container, alongside chain walking
(`Chain::new`) and open-time duplicate DIFAT/directory-sector checks that
reject cycles; per-stream ceilings (256 KiB for a metadata string, 2 MiB for a
property table, 16 MiB for a body or RTF stream) and one cumulative
stream-read budget of `min(max(4 × input, 8 MiB), 64 MiB)` across the whole
parse capping total bytes read across streams as defence in depth; and a
16 MiB cap on LZFu/MELA decompression, with LZFu's exact CRC-32 verified
before its RTF is trusted (MELA is uncompressed, and the protocol's zero CRC
there is not checked). Those bounds, and the untrusted filename and HTML
guidance, are summarized in SECURITY.md. Conversion fails closed on a corrupt
selected body, an unreadable header or timestamp property, or a bound
violation with `ValueError`, never a partial document; the structure lane
reports independent metadata losses in `unreadable_parts` instead (see
[Document structure](#document-structure)). Migration note: earlier releases
only read `PtypBinary` `PR_HTML` (`0x10130102`), so a damaged or missing
string-typed `PR_HTML` (`0x1013001F` or `0x1013001E`) was ignored and
conversion fell back to RTF or plain text. Because string-typed `PR_HTML` is
now recognized and owns the property when present, such a message now fails
conversion with `ValueError`, while `document_structure` records one
`unreadable_parts` entry and degrades to the remaining body parts.
On the geometry surfaces a message is a single flow with no declared geometry:
`page_geometry` answers `[None]` and the four sibling probes answer one empty
unit (see the geometry table below). `format=None` bounds the OLE sniff at the
same 32 MiB default, while explicit `format="msg"` takes the zero-read door.
The conversion pair, `document_structure`, and the geometry probes all have
their `tors.documents.aio` twins, the same `asyncio.to_thread` discipline as
every other document call.

```python
import sys
sys.path.insert(0, "tests")
import tors.documents

from documents import generate_msg_structure

fmt, markdown = tors.documents.to_markdown(data=generate_msg_structure())
# (Format.MSG, "# Quarterly & <numbers> é\n\n**From:** Alice & Bob
#  <alice@example.com>\n\n...")
```

## WebVTT and SRT transcripts

WebVTT (`.vtt`, `Format.VTT`, also accepted as `format="webvtt"` or `.webvtt`)
and SubRip (`.srt`, `Format.SRT`) are parsed by the crate's own native
transcript parser (`src/documents_impl/vtt.rs`): pure safe Rust, zero DOM, zero
regexes, no recursion, and one O(N) pass over the metered input. Both wire
formats share one structured payload, `VttStructure` (`VttCue` entries), while
`report.format` and `Converted.format` report which wire format was parsed.

**Sniffing and explicit format.** `sniff()` and content-resolved conversion
check the WebVTT signature before the SRT witness and both before the HTML
marker and the CSV heuristic (SRT timing lines carry commas):

- **WebVTT** requires the exact W3C §6.1 signature at offset 0 (after an
  optional BOM): uppercase ASCII `WEBVTT` followed by end of input, ASCII space,
  tab, CR (including CRLF), or LF (both bare CR and CRLF line endings are
  normalized to LF). Leading whitespace, case folding, `WEBVTT\0`, `WEBVTT2`,
  and `WEBVTT_foo` are rejected. Once the signature and legal seventh character
  match, a later NUL byte in the 64 KiB sniff prefix does not veto VTT; full
  parsing replaces NUL with `U+FFFD`.
- **SRT** requires at least one anchored, complete strong cue inside the 64 KiB
  sniff prefix (or at true end of input): an ASCII-decimal index line
  (optional surrounding ASCII spaces/tabs), an immediately following canonical
  `HH:MM:SS,mmm --> HH:MM:SS,mmm` timing line (no leading whitespace; ASCII
  spaces/tabs around `-->` and before optional trailing settings), and at least
  one nonempty payload line, ending at a blank line (empty or ASCII
  spaces/tabs only) or true EOF. Leading blank lines are skipped. When the
  prefix ends inside Cue 1 it is not SRT. When another non-blank block starts
  within the prefix (Block 2), it must begin like a compatible SRT cue witness
  or be a clean prefix truncation of one; fully visible ordinary prose there
  rejects SRT. NUL and disallowed C0 control bytes anywhere in the inspected
  prefix reject SRT (tab, LF, and CR are allowed). The witness scans raw bytes
  directly when there is no BOM, so CP1252 and other legacy bytes need not be
  valid UTF-8. Sniffing checks grammar only, never timestamp ordering or `u64`
  overflow. Numberless SRT is not auto-sniffed, but parses through `.srt` or
  explicit `format="srt"`. Dot-millisecond SRT is also not auto-sniffed;
  v1 accepts only comma-millisecond timestamps, so those files are rejected
  even when named or explicitly formatted.
- **BOM interoperability.** UTF-8, UTF-16LE/BE, and UTF-32LE/BE BOMs are
  recognized for both dialects. Four-byte BOMs are checked before two-byte BOMs
  so UTF-32LE (`FF FE 00 00`) never collides with UTF-16LE (`FF FE`), and
  prefix probes decode only complete code units inside the 64 KiB prefix.
  `sniff(data=...)` and `sniff(path=...)` inspect the same 64 KiB prefix and
  distinguish true end of input from prefix truncation.
- **Explicit `format=` is authoritative and never re-sniffed.** `format="vtt"`
  (alias `"webvtt"`, leading dot and case accepted) requires the valid WebVTT
  signature and rejects SRT bytes; `format="srt"` rejects input that starts
  with a valid WebVTT signature.

**Routing.** On `backend="auto"` (the default) both formats route to the native
parser. `backend="oxide"` and `backend="anydoc"` are the conversion lane's
`UnsupportedBackend` refusal naming `use backend='auto'`. `has_macros` answers
`False` (non-ZIP, non-OLE), and the geometry probes (`page_geometry`,
`page_layout`, `page_tables`, `page_images`, `page_text_chars`) answer their
single-flow no-geometry row without running an engine. `pages=`, `password=`,
`exclude_tags=`, and `max_cell_chars=` are refused by name. The lane joins the
32 MiB default metered input ceiling (explicit `max_bytes=` binds pre-read on
`path=` and pre-parse on `data=`); on the default `data=` ceiling path, its
over-ceiling refusal names decoded text, buffered cues, and rendered output
rather than the office amplification figures (default `path=` and explicit
`max_bytes=` refusals use the standard budget refusal wording).

**Structure payload (`VttStructure` / `VttCue`).**

- `VttStructure.cues`: timed `VttCue` entries in document order, never sorted.
- `VttStructure.header`: raw WebVTT header text (signature-line trailing text
  plus pre-cue header lines, LF-normalized, excluding the `WEBVTT` token and
  separating blank lines); `None` when empty and always `None` for SRT.
- `VttStructure.notes`: WebVTT `NOTE` bodies in document order (text after
  `NOTE` and its optional space/tab or first line terminator, later lines
  preserved with LF endings); always `[]` for SRT.
- `VttStructure.unreadable_parts`: bounded `"line N: <reason>"` diagnostics for
  skipped malformed timing blocks, stray non-cue blocks, and cues skipped past
  the 64-entry nesting limit. Capped at 100.
- `VttStructure.entries_truncated` / `text_truncated`: truncation flags (below).
- `VttCue.index`: contiguous 0-based position in the emitted `cues` list after
  skipped blocks and budget truncation.
- `VttCue.cue_id`: verbatim WebVTT identifier line or SRT counter string
  (leading zeroes preserved); `None` when omitted.
- `VttCue.start_ms` / `end_ms`: exact integer milliseconds computed with
  checked `u64` arithmetic, never floating point.
- `VttCue.speakers`: distinct nonempty WebVTT `<v>` voice names in
  first-appearance order, exact-name deduplicated within the cue; always `[]`
  for SRT.
- `VttCue.speaker`: derived property returning `speakers[0]` when
  `len(speakers) == 1`, otherwise `None`. It stores nothing.
- `VttCue.text`: semantic plain cue text with dialect-appropriate markup
  stripped and internal `\n` preserved. Empty cues stay in the structure and are
  skipped during conversion.

**Timestamp recovery.** Valid timestamps parse with 2 or more ASCII hour digits,
`MM` and `SS` in `00..=59`, and exactly three millisecond digits: `MM:SS.mmm`
or `HH:MM:SS.mmm` with a dot for WebVTT; canonical `HH:MM:SS,mmm` with a comma
for SRT. Overlapping cues, equal starts, nonmonotonic starts, zero-duration
cues, and inverted cues (`end_ms < start_ms`) are preserved verbatim in
document order with no diagnostic. Malformed timing syntax (negative time,
missing fields, wrong separator, wrong fraction length, `MM >= 60`, `SS >= 60`,
invalid `-->`, or `u64` overflow) skips only that block, records a bounded
`"line N: ..."` diagnostic, and continues. Nothing is clamped to zero.

**WebVTT markup.** Cue text runs through the W3C §6.4/§6.6 tokenizer with a
fixed 64-entry iterative stack. Recognized case-sensitive tags are `c`, `i`,
`b`, `u`, `ruby`, `rt`, `v`, and `lang`; unknown tags are consumed as markup
and discarded. `<rt>` excludes its text only when it opens directly under an
active `<ruby>`, so `<ruby>base<rt>annotation</rt></ruby>` yields `"base"` and
`<rt>outside</rt>` yields `"outside"`. Bare `<` enters the tag tokenizer (`a <
b` yields `"a "`, `x<5` yields `"x"`). Inline timestamps such as
`<00:01:02.345>` are omitted and never affect `start_ms`/`end_ms`. `<v>` voice
annotations skip class suffixes, unescape HTML entities once, collapse ASCII
whitespace runs, and trim outer whitespace; `<V>` is an unknown tag and never
creates a speaker. Entity decoding runs once per data token and once per voice
annotation through the full HTML5 character-reference table, never over
concatenated text after tags were removed: `&lt;b&gt;` yields `"<b>"`,
`&amp;amp;` yields `"&amp;"`, and `&am<i></i>p;` yields `"&amp;"`. Plain
`Name:`, `Speaker:`, and `>> ALICE:` text never infers speakers. `STYLE` and
`REGION` blocks are skipped in O(1) memory with no diagnostic; cue settings
after an end timestamp are ignored cleanly; `<br>` is an unknown tag and does
not insert a newline.

**SRT markup.** SRT uses a separate compatibility tokenizer: complete
case-insensitive `b`, `i`, `u`, `s`, and `font` tags (with attributes) and
their closing tags strip; complete `<br>`, `<br/>`, and whitespace variants
become `\n`; complete same-line ASS override blocks `{\...}` strip. Unknown
tags (including `<v Alice>`), bare `<`, non-ASS braces, and HTML entities stay
literal (`Fish &amp; Chips <b>bold</b> & raw` yields `"Fish &amp; Chips bold &
raw"`). Per-line `no_closing_gt` and `no_closing_brace` flags keep unterminated
`<` or `{\` sequences linear: each scan moves forward at most once.

**Conversion.** `to_markdown` and `to_text` render directly from parsed cues
without going through the GFM strip, so spoken `*`, `_`, and `\` survive
`to_text` verbatim. Cues whose `text.trim()` is empty are skipped. A cue with
exactly one distinct speaker (`cue.speaker` is not `None`) renders
`**{name}:** {text}` in Markdown and `{name}: {text}` in plain text; a cue
with zero or multiple speakers renders `{text}` unlabelled in both. Paragraphs
join with `"\n\n"` and no trailing newline. Timestamps, headers, `NOTE`
blocks, `STYLE`, `REGION`, and cue settings are omitted. A valid zero-cue
WebVTT succeeds and renders `""`; an empty or cue-less SRT fails closed with
`ValueError("srt: no valid subtitle cues")`.

**Budget and truncation.** The shared `StructureBudget` bounds every emitted
item: each cue spends one entry plus its text and optional `cue_id` bytes,
every distinct speaker within every emitted cue spends one entry plus its bytes
(closing the single-cue-many-voices object-count bypass), each `NOTE` body, a
nonempty `header`, and each diagnostic spend one entry plus their bytes. The
200,000-entry and 64 MiB cumulative-text caps are shared. Metadata fields
(`header`, `cue_id`, each speaker name, and each diagnostic) cap at 32,768
Unicode scalars and set `text_truncated` when shortened. Prose (`VttCue.text`,
`NOTE` bodies) is never truncated mid-entry: an entry that does not fit is
omitted whole, setting `entries_truncated` (and `text_truncated` when the text
ceiling triggered). Diagnostics stop after 100 and set `entries_truncated` on
overflow.

Worked examples:

```python
import tors.documents

vtt = b"""WEBVTT Kind: captions
Language: en-US

NOTE
Weekly sync summary

00:00:01.000 --> 00:00:02.000
<v Alice>Hello &amp; welcome</v>

00:00:03.000 --> 00:00:04.000
<v Alice>Hi <v Bob>there</v></v>"""

report = tors.documents.document_structure(data=vtt)
report.format
# 'vtt'
structure = report.payload
isinstance(structure, tors.documents.VttStructure)
# True
structure.header
# 'Kind: captions\nLanguage: en-US'
structure.notes
# ['Weekly sync summary']
first, second = structure.cues
(first.index, first.start_ms, first.end_ms, first.speakers, first.text)
# (0, 1000, 2000, ['Alice'], 'Hello & welcome')
first.speaker
# 'Alice'
(second.speakers, second.speaker, second.text)
# (['Alice', 'Bob'], None, 'Hi there')
tors.documents.to_markdown(data=vtt)
# (Format.VTT, '**Alice:** Hello & welcome\n\nHi there')
tors.documents.to_text(data=vtt)
# (Format.VTT, 'Alice: Hello & welcome\n\nHi there')
```

```python
import tors.documents

srt = b"""1
00:00:01,000 --> 00:00:02,000
Fish &amp; Chips <b>bold</b> & raw

2
00:00:03,000 --> 00:00:04,000
{\\an8}Top line<br>second line"""

report = tors.documents.document_structure(data=srt)
report.format
# 'srt'
structure = report.payload
(isinstance(structure, tors.documents.VttStructure), structure.header, structure.notes)
# (True, None, [])
[(cue.index, cue.cue_id, cue.start_ms, cue.end_ms, cue.speakers, cue.text) for cue in structure.cues]
# [(0, '1', 1000, 2000, [], 'Fish &amp; Chips bold & raw'),
#  (1, '2', 3000, 4000, [], 'Top line\nsecond line')]
tors.documents.to_text(data=srt)
# (Format.SRT, 'Fish &amp; Chips bold & raw\n\nTop line\nsecond line')
```

## Page geometry and layout

`page_geometry` and `page_layout` are the two geometry probes: per unit of
the resolved format's geometry lane, the unit's declared render box — and,
PDF pages only for `page_layout`, the page's text spans, text lines (words
nested), and image boxes, all in the page's declared render space, from one
open. (`page_tables` is the third probe on the same lane: per-cell table
boxes, PDF pages only — see [below](#per-cell-table-boxes); and the two
content probes [`page_images`](#page-image-bytes) and
[`page_text_chars`](#char-level-boxes) ride the same lane: the bytes behind
the image handles, and per-character boxes from the cached span parse.) The
same source spine, refusal order, and `format=`/`password=`/`max_bytes=`
contracts as the probes above; `auto` and `oxide` are identical
on these surfaces for every format (the geometry lane is a property of the
format, not a choice), and `pages=` is PDF-only — a page index cannot name a
section, so a non-`None` selection on any other format raises the conversion
lane's own `ValueError`, never a silent whole-document answer.

`max_pages=` is the pre-inspection ceiling, and it is PDF-only on the same
grounds as `pages=`: a page index cannot name a section, slide, or
worksheet, so any other format raises
`max_pages= applies to PDF documents only, not "docx"` before its engine
runs (the no-geometry zero-read formats included; that applicability refusal
stays untagged). On a PDF the ceiling is
checked after the page tree is counted and before the first page is read, so
it is refused even when the first page is damaged, and it never truncates:
an over-limit call raises the plain
`ValueError` (`PDF extraction count N exceeds the max_pages ceiling of M`)
carrying `.kind == "page_limit_exceeded"`.
`page_layout` charges the NORMALIZED `pages=` selection's length (the
document's page count when `pages=None`), while `page_geometry` has no
`pages=` selection at all and charges the document's total page count. The
separate 50,000-page document cap still applies (untagged), and a caller
budget above it is simply not the binding limit.

Geometry routing is its own table, next to the conversion matrix above —
conversion answers "who converts best"; geometry answers "who can declare
geometry at all", and the two deliberately disagree:

| format | unit | length | `auto` / `oxide` | `anydoc` |
|---|---|---|---|---|
| pdf | page | page count | pdf_oxide | `ValueError`: the capability refusal |
| docx | section | section count | office_oxide (raw layer) | `ValueError` |
| pptx | slide | slide count | office_oxide (raw layer) | `ValueError` |
| xlsx | worksheet | worksheet count | office_oxide (count only) | `ValueError` |
| doc / xls / ppt | section | section count | office_oxide (IR count) | `ValueError` |
| html / csv / tsv / rtf / epub / odt / ods / odp / msg / vtt / srt | document | exactly 1 (`[None]`) | no engine runs | the same `[None]` with otherwise valid arguments; no capability refusal |

The worksheet count is the raw layer's kind-filtered WORKSHEETS
(`SheetKind::Worksheet | Macro`): a chartsheet or dialog tab is not a
unit — the same filter the structure surface's sheet list applies, so
`page_geometry`/`page_layout` and `document_structure` agree on the same
workbook (a chartsheet-bearing workbook reports the same worksheet count on
both surfaces).

Office sizes are honest per unit: docx sections read the RAW declared size
(twips ÷ 20 — a margins-only section is `None`, never a fabricated Letter),
pptx the raw deck-wide slide size (EMU ÷ 12700.0, `None` everywhere when
undeclared), xlsx all-`None` (a worksheet is an unbounded grid, not a page),
legacy doc/xls/ppt all-`None` at the converter's section count. `ppsx` resolves
as `pptx` and is served on both lanes (`page_geometry` included). With otherwise valid
arguments, the no-geometry row runs no engine and answers the same `[None]`
on every backend, `anydoc` included — nothing is silently fallen back, so
there is no capability refusal. The `password=` and `max_pages=` applicability
refusals above still apply. Office units always report `rotation = 0` and no
crop. `msg` under `format=None` is the
row's metering exception: its OLE sniff is bounded at 32 MiB by default on
both input lanes, while explicit `format="msg"` needs no bytes and takes the
zero-read door.

Verified edge, disclosed beside the flag (verified against pdf_oxide
0.3.78): the `rotation_degrees`
flag does NOT cover vertical writing. A WMode-1 run (tategaki — a Type0
font whose `/Encoding` CMap name ends in `-V`, e.g. `/Identity-V`, or
whose embedded CMap declares `/WMode 1` — the engine reads the writing
mode from the font on `Tf`) carries `rotation_degrees == 0.0` (the angle
is the text matrix's; the writing mode plays no part in it) while its box
is the flattened fiction at its worst: measured, a 24pt 2-glyph run at
(300, 700) reports span bbox `(300, 700, -48, 24)` — the run's vertical
advance (-24 pt per glyph) flattened onto x as a NEGATIVE width — where
the glyphs' true ink is a column at `(300, 652, 24, 72)` with zero
overlap, and the line surface re-lays the glyphs over the normalized box
and reports the REVERSED text (`"BA"` for `"AB"`, box `(252, 700, 48,
24)`). The engine's span carries `wmode == 1`, but wmode is deliberately
cut from this surface, so a consumer cannot see it here; on a /Rotate
90/270 page the run is not engine-premapped and the fiction rides the
forward map. Treat vertical-writing sources as outside the highlight-box
guarantee entirely: a highlight box for text that may be tategaki cannot
be validated by `rotation_degrees` alone.

Every box `page_layout` returns lives in the page's **declared render
space**: the visible box's (the CropBox ∩ MediaBox region a reader displays)
with the page's `/Rotate` applied — points, bottom-left origin, y-up; for
text the bottom edge is the glyph baseline and the box extends one font-size
upward (em-box; descenders may extend below). Boxes are unclipped — the page
box is the consumer's clip — and one transform owns the mapping, so no
consumer re-implements it. Three honesty laws ride on the boxes:

- **`rotation_degrees != 0` means "not a highlight box."** A run with its
  own content rotation reports the engine's flattened-extent box, and that
  box is wrong at every non-zero content rotation on any page (180°
  same-size/wrong-anchor with zero ink overlap; ±90° transposed; on a
  /Rotate 90/270 page additionally mapped, its line box degraded to a
  square). It is a flag, not an approximation footnote — and the flag has
  one verified hole: vertical writing (WMode 1, tategaki) carries
  `rotation_degrees == 0` with the flattened box at its worst (measured
  above), so tategaki sources are outside the highlight-box guarantee
  entirely.
- **`is_artifact` reports the engine's artifact stamp, from either
  provenance.** It is true for marked content the PDF declares with a typed
  `/Artifact <<…>> BDC` whose `/Type` or `/Subtype` the engine recognizes, and
  for spans the engine's running-artifact heuristics mark as pagination
  chrome (`Pagination(Other)`, which is also where an unsubtyped
  `/Artifact << /Type /Pagination >>` lands) or as standalone page numbers
  (`Pagination(PageNumber)`). A bare `/Artifact BMC` and unrecognized types
  contribute no declared stamp, but their spans can still carry a heuristic
  stamp. `is_artifact == false` is NOT evidence of body text, and
  `is_artifact == true` is not proof of furniture.
  The ordered text layouts decide for themselves: `visual` and `paragraphs`
  keep a `Pagination(Other)` run in geometric order and read every other stamped
  run last (`page_layout` keeps reporting the engine's raw value, so the two
  views disagree on exactly those runs).
- **Image boxes are never visibility-filtered.** The engine's 2 pt drop law
  is the text walk's only: an image wholly outside the visible box is still
  returned, with out-of-range coordinates. The consumer clips to the page
  box, and never reads "image present" as "image visible".

The text `page_layout` returns is its own stream, grounded per line: a
line's text is its words' texts joined with exactly one space (the engine
builds the line from its words and drops every whitespace character before
forming a word, so no word's text carries whitespace and the separator is
always one U+0020). It is a reconstruction, not a slice of the page: a wide
geometric gap yields two words and a space that was never in the content
stream, and a line break is not represented at all (lines are separate
objects). A consumer grounding extracted fields by character offsets grounds
into this stream — not into `extract_text`/`to_text` output, where the two
differ; no `concat(spans) == extract_text` invariant exists or is implied.

Reading order: each PDF entry also carries the page's structural column
evidence (`columns`: a `ColumnLayout` with its flow count, gutter corridor,
row counts, vertical overlap and crossing ratio, or `None`) and its visual
reading order (`visual_order`: a full permutation of `0..len(spans)` in which
every index appears exactly once, `None` exactly when `columns` is `None`).
`spans` and `lines` stay in the engine's own order, untouched, so
`TextChar.span_index` keeps indexing them; a consumer reads a page in visual
order by iterating `visual_order`, which is the order
`pdf_page_text(layout="visual")` renders for the same page. Classified page
furniture keeps its words but reads last, after the page's body; a run the
engine's running header/footer heuristic only guesses at (`Pagination(Other)`)
keeps its geometric place instead, since that stamp also lands on ordinary body
lines that repeat a digit-collapsed shape near the top or bottom of consecutive
pages. Both `columns` and `visual_order` are `None`
on every non-PDF row: text layout is PDF-only, and its absence there is
stated, never fabricated as a single column.

What the detector reads, and what it declines, on the PDF rows it serves:

- **Rotated pages and runs.** A page declared `/Rotate 90|180|270` and a run
  at a cardinal content angle (`0`, `90`, `180`, `270` degrees, snapped within
  half a degree) are read in the run's own upright frame, not declined. The
  `gutter` is always render-space x: on a half-turned (`180`) reading frame the
  two-column gutter is mirrored into render x and `left_line_count` /
  `right_line_count` swap sides so they keep their render-left / render-right
  meaning, while the reading order still emits the reading-left column first.
  Text whose reading frame is a quarter turn (`90`/`270`) from the display
  reads as one flow (`column_count == 1`, `gutter = None`), tables included,
  while sideways two-column prose declines rather than publishing a corridor
  along the wrong axis. A `/Rotate 90|270` page whose content is turned to
  match reads upright in display space and supports two columns with a render-x
  gutter.
- **Disjoint rotated frames.** A minor orientation frame beside the page's
  body (a folio strictly above or below it, a sideways margin stamp strictly
  left or right of it) reads as its own block in display order: a frame
  strictly above the body reads before it, a margin stamp or a folio below
  after it. A frame that overlaps the body or another frame in both x and y (a
  rotated table header, an embedded chart label), or a page with more than
  one substantial orientation frame, declines.
- **Stacked tables and wrapped cells.** A page of stacked blocks (prose,
  then a table, then a heading, then a wider table) is read band by band,
  top to bottom, each band verified on its own terms; a secondary table is
  no longer displaced by a two-column block above it. A table cell that
  wraps onto several lines is rebuilt into the record it belongs to and
  rendered with its soft wraps in the line, in both `layout="visual"` and
  `layout="paragraphs"` (where a table record's lines keep the record breaks
  visual mode chose and take none of the prose rules). On single-column pages,
  `ColumnLayout.left_line_count` counts emitted visual lines (including
  full-width headings, banner lines, rebuilt table record lines, and any minor
  orientation frame).
- **Fail-closed declines.** `None` also answers: a page rotation that is not
  a quarter turn; a non-cardinal, mirrored, or vertically written non-furniture
  run; non-finite or degenerate geometry; a page below the evidence floor; a
  dense multi-column prose grid; a table wider than sixteen columns; a
  multi-column block that no table rule verifies; and a wrapped table whose
  alignment evidence is ambiguous. Every decline falls back to `"raw"` byte
  for byte in the ordered text modes, and `columns`/`visual_order` answer
  `None` together. The public schemas are unchanged: six `ColumnLayout`
  fields, eight `PageLayout` fields, and the `TextSpan.bbox` flattened-box
  warning above still applies exactly as written.

The office-row caveat, resolved at the entry level: an office unit's
entry is its declared geometry with EMPTY `spans`/`lines`/`images` — the
same shape a blank or scanned PDF page reports —
and every entry carries its provenance: `PageLayout.format` is the
resolved format's vocabulary name (the `to_markdown` spelling — the
resolved format, not the file extension: the sniff outranks the
extension, and the alias containers resolve onto their base, so `xlsm`
bytes report `"xlsx"`). The format — not the entry's shape — tells you
why the lists are empty: a consumer holding only an entry reads
`entry.format` and knows the office case (no text surfaces) from the
blank/scanned PDF case (no text on the page).

Failure semantics differ intentionally between `page_geometry` and
`page_layout` on PDF pages: `page_geometry` keeps its best-effort per-entry
`None` on an unreadable page box, whereas `page_layout` propagates every
error `pdf_oxide` surfaces across its selected-page frame, text, and
image-handle reads and also enforces tors's call-scoped Form XObject expansion
guard, raising `ValueError` (or `OSError` on I/O errors) carrying 0-based
page-index and read-stage context instead of discarding them into blank
entries (for example, truncated or `null` page objects, `/Count > /Kids`,
missing or dangling `/MediaBox` targets, unreadable indirect `/XObject`
dictionary targets, surfaced single-stream `/Contents` errors such as broken
`/FlateDecode` or non-stream targets, or unencrypted pages/calls exceeding the
nested Form XObject expansion or image-handle ceilings; on encrypted PDFs, the
guard bounds only page-level Form `Do` and direct inline or XObject image
counts without decrypting Form streams, leaving nested encrypted Form-to-Form
fan-out as an upstream `pdf_oxide` residual). Stage labels (e.g. `(media box)`,
`(images)`) identify the failing read call rather than the damaged object, so
a broken `/Contents` stream or over-budget Form XObject expansion surfaces
under `images`. Failure is all-or-nothing across the selection while
unselected `pages=` are never inspected: retrying healthy pages with
`pages=[i]` isolates them, whereas retrying an over-budget or damaged page
alone refuses identically (skipping or dropping that page avoids its refusal).
Valid degenerate extents (`/MediaBox [0 0 0 0]`) short-circuit to
`geometry=None` with empty `spans`/`lines`/`images` before content reads run,
so content corruption on a degenerate-extent page is not reported. Beyond
tors's own Form XObject expansion guard, `page_layout` propagates only errors
that `pdf_oxide` returns: failures that `pdf_oxide` silently tolerates
internally (for example, individual broken `/Contents` array members,
element-level `/MediaBox` coercion, unreadable `/CropBox` fallback to
`/MediaBox`, dangling or non-dictionary `/Resources`/`/Font` entries falling
back to defaults or empty spans, or non-budget individual `Operator::Do`
XObject misses) are not surfaced by the engine and still return partial or
default results. Valid blank pages, scanned/image-only pages, undefined
`/Contents` indirect references (which `pdf_oxide` resolves to `null` per
ISO 32000-1 §7.3.9), and decoded content streams carrying unparseable tokens
still succeed with geometry intact and empty `spans`/`lines` (and `images` as
present).

### Per-cell table boxes

`page_tables` is the third geometry-lane surface: per unit of the same
lane, the unit's geometry plus — PDF pages only — the page's detected
tables with per-cell text and boxes, in the same declared render space as
`page_layout`, from one open. The spine, refusal order, `pages=`
semantics, and `backend=`/`password=`/`max_bytes=` contracts are
`page_layout`'s exactly; the capability table above applies to it
identically (it IS the same table), with one addition: the office rows'
`tables: []` is the per-format capability statement — the office engines'
tables carry grid and cell text but no coordinates, and "boxes sometimes"
is the worst answer — so there the entry's `format` field marks
"unsupported here", not "no tables", and `tables_refused` stays false.

| format | tables served |
|---|---|
| pdf | the spatial detector's tables, per-cell boxes in render space |
| office families | `[]` with `tables_refused: false` (capability statement; the `format` field is the marker) |
| html / csv / tsv / rtf / epub / odt / ods / odp / msg / vtt / srt | `[]` at the one `geometry=None` entry |

Three honesty laws ride on the boxes, and one flag:

- **`tables_refused` is the deliberate-decline marker.** TRUE iff the
  surface declined a page whose inputs indicate possible table content:
  the frame-incoherent `/Rotate` classes, the edge cap, or an unreadable
  path walk. Rotation 0 excludes frame incoherence. **The edge cap** (more
  table primitives than the markdown lane's own 1500-edge bail-out;
  detection skipped) and **an unreadable path walk** can occur at any
  rotation; with a non-zero rotation, TRUE means the edge cap, **frame
  incoherence**, or an unreadable path walk. Frame incoherence is the
  `/Rotate`-versus-content disagreement (notably
  /Rotate 180 with ruled tables): the detector compares text in one frame
  against rulings in another, so a ruled table vanishes there and a
  180-symmetric one comes back with every cell's text 180°-swapped. An
  unreadable path walk refuses fail-closed rather than deciding "no
  rulings" from input it could not read. FALSE for no-tables pages, for
  table-extraction failures after a readable path walk (unknowable -
  `tables: []` stays indistinguishable from a no-tables page by design), and
  on office rows
  (their marker is `format`).
- **Cell boxes are GEOMETRY, not ownership.** A cell's box is the
  engine's box for that cell; its regime is per-branch and not observable
  from the return value (intersection cells: ruling rectangles, always
  Some, empty cells included; cluster/band/text cells: span unions, None
  when empty; a vertical merge pads merged rows with None cells). An
  empty cell's box is declared grid geometry, not a claim on the text
  inside it — do NOT subtract cell bboxes from other surfaces' text (the
  engine's own assembly needs per-cell token budgets to do that safely).
  Cell boxes may lie outside the page box (ruling lines are not
  crop-filtered; the TEXT side IS, so a grid can lose enough cells to
  vanish entirely) — returned, the consumer clips; never read "cell box
  present" as "cell is visible".
- **The table set is the spatial detector's answer, not the markdown's.**
  `page_tables` builds on the public `extract_tables` (spatial-only,
  unconsolidated); `to_markdown` renders tables through a different,
  private pipeline (structure-tree-first for tagged PDFs, fragment
  consolidation, the RTL guard, the edge cap, the relaxed wide-table
  retry), so the sets can differ on ANY PDF. Replicating the private
  pipeline is an upstream ask, not a v1 goal.
- **Double-reporting is real.** `page_layout` serves `extract_spans`,
  which returns table members (the drop lives in the markdown assembly's
  consumer filter, not the core): content inside a detected table's area
  may appear in BOTH surfaces; neither de-dups the other, there is no
  identity join. Use `page_tables` for the grid and cell text, `page_layout`
  for everything else, and accept the overlap; do not subtract cell bboxes.

## Embedded image placements

`document_images` is the bounded, relationship-driven, per-placement
embedded-image extractor for XML OOXML packages (docx/docm/dotx/dotm,
pptx/pptm/ppsx/ppsm/potx/potm, xlsx/xlsm/xltx/xltm) and inline HTML
`data:image/*` elements. PDF callers use
[`page_images`](#page-image-bytes) instead: `document_images` refuses PDF with a
`ValueError` naming `page_images`.

```python
import tors.documents

result = tors.documents.document_images("report.docx", include_bytes=True)
for image in result.images:
    image.index, image.media_type, image.format, image.sha256
    image.width_px, image.height_px, image.dpi, image.size_bytes
    image.source_path, image.location, image.section, image.section_label
    image.heading, image.alt_text, image.caption
    # image.data is the raw, unsanitized payload bytes

# metadata-only cache preflight: identical metadata, counters, flags, and
# diagnostics, with data=None and zero Python image bytes allocated
meta = tors.documents.document_images("report.docx", include_bytes=False)
keys = [(image.sha256, image.size_bytes) for image in meta.images]
```

Each `DocumentImage` is one placement in reading or presentation order with
verified raw bytes (when `include_bytes=True`), SHA-256, header-probed
dimensions and isotropic DPI, structural provenance, and explicit
accessibility metadata. Repeated placements of one underlying source stay
distinct entries with distinct provenance while sharing one native payload;
the Python `.data` getter returns a fresh copy-on-access `bytes`. Check
completeness with `entries_truncated`, `bytes_truncated`, `text_truncated`,
`skipped_oversized`, and `unreadable_parts` (bounded diagnostics, capped at
100 entries and 32,768 scalars per string; never raw URLs or payload bytes).

```python
# completeness verdict on a clean extraction: read before trusting placements
(result.entries_truncated, result.bytes_truncated, result.text_truncated)
# (False, False, False)
(result.skipped_oversized, result.unreadable_parts)
# (0, [])
```

Tightening the budgets surfaces each limit independently. For example, on a
document containing three image placements whose unique PNG sources are 58
bytes each, `max_image_bytes=32` skips every placement over the per-image cap
(`skipped_oversized == 3`, `images == []`, with both truncation flags still
`False`), while `max_total_bytes=50` stops extraction at the unique-source
budget (`bytes_truncated` and `entries_truncated` both `True`).

`include_bytes=False` is **not** zero-work header-only scanning: it performs
the same bounded inflation/decoding, CRC verification, header/DPI probing, and
SHA-256 hashing into a per-source scratch buffer that is dropped after
metadata construction. Every field, counter, flag, and diagnostic is identical
to `include_bytes=True` except `data is None`, and no Python image `bytes` are
allocated.

| Format / container | Behavior |
|---|---|
| `docx`/`docm`/`dotx`/`dotm` | Serve main-body DrawingML and legacy VML placements (tables and text boxes included; headers/footers/notes/comments are out of v1 scope) |
| `pptx`/`pptm`/`ppsx`/`ppsm`/`potx`/`potm` | Serve presentation-order slides, grouped shapes in preorder; layouts/masters/notes are out of v1 scope |
| `xlsx`/`xlsm`/`xltx`/`xltm` | Serve workbook sheets -> worksheet relationships -> drawings -> media; worksheet row XML is never opened; shared drawings emit distinct placements per sheet; legacy VML and rich-value cell images are out of v1 scope |
| `html`/`htm`/`xhtml` | Serve inline `data:image/*` on `<img src>`, `<input type="image" src>`, and SVG `<image href\|xlink:href>` |
| `pdf` | Refuse with `ValueError` directing callers to `page_images` |
| `xlsb` | Refuse (`ValueError`): BIFF12 binary workbook/drawing parts have no XML placement surface |
| `odt`/`ods`/`odp` | Refuse (`ValueError`): ODF per-entry encryption metadata and inline binary data are deferred |
| `doc`/`xls`/`ppt`, encrypted OOXML (OLE CFB) | Refuse (`ValueError`): legacy binary Office and encrypted containers are not served; `document_images` takes no `password=` |
| `msg`, `rtf`, `epub`, `csv`/`tsv`, `vtt`/`srt`, unknown, interleaved OPC ZIP | Refuse (`ValueError`) |

Exact HTML coverage is limited to `<img src>`, `<input type="image" src>`,
and SVG `<image href>` / `<image xlink:href>` (`href` wins). Explicit v1
exclusions: `<object data>`, CSS `url(...)` in `<style>` or `style=""`,
`<img srcset>`, `<source srcset>`, `<video poster>`, `<embed>`, and `<link>`.
External URLs and unreferenced orphan media are never fetched or emitted. The
HTML pass tracks open-context frames only for `<template>` and foreign-content
nesting (`<svg>`/`<math>` roots and non-void HTML elements inside them), and
enforces a fail-closed ceiling of 4,096 simultaneously open context frames
(raising `ValueError` past it, while ordinary HTML elements outside those
contexts and properly closed documents stream cleanly).

Budget accounting is placement-count vs unique-source: `max_images` (default
256, clamped to 10,000) counts admitted placements; `max_image_bytes` (default
16 MiB, clamped to 128 MiB) and `max_total_bytes` (default 64 MiB, clamped to
512 MiB) are keyed by the normalized OPC member path (or exact decoded HTML
`data:` URL). A logo placed repeatedly emits several placements sharing one
`Arc<[u8]>` and charges `max_total_bytes` once, so `sum(img.size_bytes)` can
legitimately exceed `max_total_bytes` while native retained payload stays
bounded by it. Auto-detected path reads inspect at most the bounded 64 KiB
prefix for non-ZIP capability refusals; for a ZIP prefix they walk the central
directory once to resolve the kind and XLSB-workbook flag, and reuse both the
prefix and that parsed directory for extraction. If a closer-to-EOF candidate
exceeded a directory cap, extraction repeats the walk to preserve fail-closed
selected-read behavior. An explicit `max_bytes` binds before ZIP directory
inspection or any authoritative read (OOXML path default 512 MiB; HTML path
default 32 MiB; caller-held `data=` is scanned as supplied).

Security notes: returned bytes are raw, unsanitized document payloads (an SVG
can carry active script/XSS vectors if rendered unsanitized); `source_path`,
`location`, `section_label`, `heading`, `alt_text`, and `caption` are
untrusted input and must not be joined onto filesystem paths or injected into
HTML; header probing never decodes pixels and never allocates from declared
dimensions, but `width_px`/`height_px` report encoded intrinsic dimensions
without EXIF rotation or a pixel cap, so downstream renderers and vision
pipelines must apply their own overflow-safe pixel cap. No network fetch or
secondary filesystem access occurs.

## Page image bytes

`page_images` is the content seam behind `page_layout`'s image handles:
per PDF page, the page's image handles — the **unfiltered** walk
(no 8×8 gate, no max-pixels filter, paint order; never `extract_images`,
which silently drops sub-8×8 images and swallows per-image decode errors) —
with each image's evidence in the page's declared render space (the same
mapped boxes `page_layout`'s `images` carry), and — only under `decode` —
the bytes behind the handles. `pages=`/`backend=`/`password=`/`max_bytes=`
and the refusal order are `page_layout`'s exactly; office rows carry
`images: []` with `format` provenance (embedded-image placements for XML
OOXML come from [`document_images`](#embedded-image-placements); the per-format
capability statement is not a content judgment).

The decode knob (two modes): `decode=None` (the default) decodes nothing
— metadata only, every `data.kind == "not_requested"`, the cheap law.
`decode="container"` serves the CONTAINER bytes: a DCT filter anywhere →
the JPEG passthrough with **decryption included** (the raw stream bytes are
ciphertext on an unlocked encrypted PDF and are never served); a bare
`/JPXDecode` stream → its container sniffed from the stream's own bytes
(`"jp2"` for the 12-byte signature box, `"j2k_codestream"` for the SOC
marker), served only when the image is inline or the document is unencrypted,
else the typed `unsupported` error naming both causes; anything else stays
`not_requested`. `decode="pixels"` decodes to the engine's own classification
(raw samples, or the typed errors — the shipped wheel's JBIG2/JPX pixel
decode is the engine's `Unsupported` verbatim, feature-gated).

`data` is the **always-present four-way sum**
(`"not_requested" | "container" | "raw" | "error"`); every arm getter is
`None` unless `kind` names it — "no bytes" is never two different things.
A decode failure is a **visible typed entry**, siblings intact. Caps: 256
MiB per image, 512 MiB per call cumulative — the caps bind on **actual
bytes**: the chain-aware pre-decode estimate is the advisory pre-labour
check, and the same caps re-run on each decode's ACTUAL output
immediately after it, before the bytes enter the payload (one chain class
under-estimates by construction: a Flate→DCT chain is applied
innermost-first, so the container is the INFLATED stream, measured
3,898 stored bytes → 4,000,000 container bytes — caught post-decode). The
over-cap image is a typed `size_cap` entry
(`scope`/`limit_bytes`/`needed_bytes`) — refused, never truncated (a
truncated image is a wrong image with no marker); the call budget is a
budget checked at decode time, so an under-estimated chain can push the
call past it by at most one image's inflation (that entry refuses, scope
`call`; entries already served stand); `max_image_bytes=`
overrides the per-image ceiling (raising it past the engine's env-read
`PDF_OXIDE_MAX_DECOMPRESS_MB` cannot make the ENGINE decode more). The
caps bind the served bytes, not the decode's transient peak: the PDF
engine serves a decode only by borrow (no owned accessor), so serving a
decoded image copies its buffer into the payload and transiently peaks at
twice the decoded size - with the default per-image cap, up to ~768 MiB
(256 MiB already served plus the last image's 256 MiB decoded buffer and
its 256 MiB copy). Raising `max_image_bytes` can increase this peak. The
payload describes itself (`components`/`bpc` are the buffer's stride;
`pixel_format` is a display tag that can lie; `samples_are_raw` TRUE is the
common case — "nothing transformed this buffer", never "undecoded"; `ccitt`
carries all seven CCITT params, without which the packed stream cannot be
decoded at all; ICC profiles are named, not carried).

Three residual gaps the engine leaves, stated so a consumer never mistakes
a shape for completeness: an image XObject with a missing or non-positive
`/Width`·`/Height` yields NO handle at all (this surface cannot see it); a
non-budget Form-XObject subtree's error is dropped by the engine's own
`if let Ok`; a missing/unparseable `/ColorSpace` reports `DeviceRGB` with
`color_space_declared: false`. Ordinary content-stream parse or read errors
still degrade to `images: []` with geometry intact, whereas an unencrypted page
or multi-page call that exceeds the call-scoped nested Form XObject expansion
or image-handle ceilings (or an encrypted PDF whose page-level Form `Do` or
direct inline or XObject image counts exceed those ceilings without decrypting
Form streams; nested encrypted Form-to-Form fan-out remains an upstream
`pdf_oxide` residual) fails closed with `ValueError` naming the 0-based page
index and aborts the call (unselected pages outside `pages=` are never
inspected: retrying healthy pages with `pages=[i]` isolates them, whereas
retrying an over-budget page alone refuses identically and skipping that page
avoids its refusal). A caller who needs certainty about the paint count must
compare `len(images)` with the render's. Identity: `(page_index, paint_order)`
pairs with `page_layout`'s `images`: the two surfaces are separate opens over
the bytes (nothing cached across them), so a changed file between the calls
breaks the pairing; and bytes decode EVERY selected image of every selected
page (no per-image selection in v1).

Two recipes the seam exists for:

- **Content hash** (dedup/evidence): `page_images(data=pdf, decode="container")`,
  then hash each container entry's `data.bytes` with `hashlib.sha256` — the
  bytes are the file's own JPEG (no re-encode), decryption included, so the
  same scan always hashes equal across copies that re-encode nothing.
- **VLM labeling**: `page_images(data=pdf, decode="pixels")` — each raw
  entry names its own stride (`components`/`bpc`/`pixel_format`) and its
  space (`color_space`/`indexed_base`/`samples_are_raw`); a CMYK JPEG stays
  a CMYK JPEG container (the `color_space` names it — convert downstream or
  at decode time is the caller's plan, never the seam's).

## Char-level boxes

`page_text_chars` is the char-level seam behind `page_layout`'s spans:
per PDF page, the page's per-character boxes from the **cached
span parse** (`extract_spans` → `TextSpan::to_chars()` per span — never
`extract_chars`, which is raw-only and includes content the span path drops
at the crop), a flat list in reading order. The three laws that make it
trustworthy:

- **The join law:** `"".join(c.char for c in chars if c.span_index == s)`
  == `page_layout(p).spans[s].text` **exactly** (both sides iterate the
  same deterministic parse) — `span_index` + `index_in_span` is a complete
  addressing scheme: the chars with `span_index == s` and
  `index_in_span ∈ [i, j)` ground the substring `spans[s].text[i:j]`
  (code points — Python string slicing aligns). The WHOLE-span box is the
  span's own mapped box, never the char union.
- **The anchor law:** the char box is the **advance box from the
  baseline** — `y` is the baseline (the em-box law, the span surface's
  own), `h` is the font size, `w` the char's advance; descenders hang
  BELOW the box's bottom edge.
- **The honesty flags** (span-constant, pinned): `wmode` — a WMode-1
  (vertical-writing) run's char boxes are the engine's flattened fiction,
  displaced one advance LEFT of their origins and stacked along x
  (measured: the span box `(300, 700, -48, 24)` for a column of true ink
  at `(300, 652, 24, 72)`); never pretend `wmode == 1` chars are
  highlight-able. `x_measured` — `True` = the engine's measured origins
  (drift ≈ the 0.5 pt tolerance + sub-point interpolation); `False` = the
  prefix-sum/uniform arm — the TJ-kerning drift class, bounded only by
  measurement (the engine folds Tc/Tw/Tz/TJ into the widths, so measured
  drift on every probe fixture is 0.000; the analytic bound is
  `|Σ TJ adjustments before i| × font_size/1000` pt). A highlight box
  built from `x_measured: false` chars is APPROXIMATE — tighten only via
  the span box (whose own box is engine-built and kerning-correct).

On a page whose rotation the engine applied to a span, the chars are
derived from the span's unmapped box and mapped forward — the mapped
frame's glyph order runs right-to-left while `to_chars` prefix-sums
left-to-right, so the unmapped derivation is the only one that lands the
boxes where the render draws the ink (otherwise the boxes land mirrored,
~35 pt displaced).

The substring-highlight recipe: `spans = page_layout(data=pdf)[p].spans`,
`chars = page_text_chars(data=pdf)[p].chars`; find `i = spans[s].text.find(needle)`,
then the highlight box is the union of the char boxes with
`span_index == s` and `index_in_span ∈ [i, i + len(needle))` — exact on the
measured arm, approximate (per the bound above) on `x_measured: false`
chars; the whole-span box is the span's own, never the union.

## Document structure

`document_structure` is the third capability table's surface: one report
whose resolved `format` discriminates and whose `payload` is exactly one of
`DocxStructure` / `XlsxStructure` / `PptxStructure` / `OdtStructure` /
`OdsStructure` / `OdpStructure` / `HtmlStructure` /
`MsgStructure` / `VttStructure` (narrow
with `isinstance(report.payload, ...)`). It answers a different question from
everything above — not "how do I render this document" and not "where is
its content on a page", but **who can parse structure at all**: which
formats hand over a parse tree (headings, list state, table grids, cell
values, sheet bounds) as their own engines see it.

| format | structure surface | engine | note |
|---|---|---|---|
| docx (incl. `docm`) | `DocxStructure` — blocks, sections, tables, links, images, `has_macros` | office_oxide (raw layer, `as_docx`) | the ladder's convention rung is a markdown superset (below) |
| xlsx (incl. `xlsm`, ZIP) | `XlsxStructure` — sheets, declared tab order, used ranges, typed cells, formulas, merges, defined names | office_oxide (raw layer, `as_xlsx`) | hidden and macro sheets served; declared tab order exposed in `tabs`; chart/dialog tabs named in `chartsheets` |
| pptx (incl. `ppsx`) | `PptxStructure` — slides, flattened shapes, paragraphs, tables, notes, comments, picture metadata | office_oxide (raw layer, `as_pptx`) | shape geometry is `page_geometry`'s answer; image bytes never cross the surface; `ppsx` resolves as `pptx` and is served identically on both lanes |
| odt | `OdtStructure` — blocks, footnote/endnote/comment bodies, tables, links, image metadata | this crate's streaming `content.xml` reader | served on `backend="auto"` only (the reader is the crate's own, like `.msg`); extracts `content.xml`, never exposes `styles.xml` or media bytes |
| ods | `OdsStructure` — sheets, typed cell values, formulas, spans, covered cells, header rows | the same reader | `max_cell_chars` caps typed string values (including `date`/`time` strings) and formulas; trailing empty filler repeats never grow the grid |
| odp | `OdpStructure` — slides, frame blocks, speaker notes, comments | the same reader | served on `backend="auto"` only; frames carry text-box prose, never shape geometry |
| html / htm / xhtml | `HtmlStructure` — the node array (the nine kinds), link annotations, table grids | html-to-markdown-rs (the conversion lane's own parse + structure collector) | the conversion output is discarded; the surface returns structure only |
| msg | `MsgStructure` — sender, To/Cc/Bcc, envelope fields, raw body parts, metadata-only attachments | the crate's own MS-OXMSG reader | SMTP preferred over X.500; `body_html` is `None` for an MS-OXRTFEX `\fromhtml1` message (v1 does not de-encapsulate it) |
| vtt / srt (incl. `webvtt` alias) | `VttStructure`: timed cues, cue ids, exact ms timestamps, speakers, semantic text, WebVTT header and `NOTE` bodies, bounded diagnostics | the crate's native transcript parser | served on `backend="auto"` only; one payload for both wire formats, with the format on `report.format` ([details](#webvtt-and-srt-transcripts)) |
| pdf | refused | — | PDF's structure answer is already two surfaces: `page_layout` + `page_tables` |
| doc / xls / ppt | refused | — | office_oxide's converter-internal IR is not a raw layer (the converter's structure is a rendering choice) |
| rtf / epub / csv | refused | — | no parse tree anywhere; the format converts fine ("no structure surface", never "unreadable") |

The refusal families, in order: every refused format refuses on EVERY
backend with a format-level `ValueError` ("document_structure cannot serve
…") fired before the backend check, resolved from `format=`/the 64 KiB
prefix alone — a `path=` + `format="pdf"` call on a 40 MiB file answers
the refusal, never a ceiling error: no body read (the 64 KiB format probe
runs only when the name alone cannot decide). A ZIP whose outer directory
lies past that prefix is resolved from the input's own bounded tail directory
(the same bounded package-metadata preflight the sniffer
uses), so the refusal still precedes the read; only a container whose
directory does not resolve within that window defers the refusal to the
authoritative full-document read instead of trusting the suffix. The probe's own byte
budget: an explicit `format=` naming a non-Excel kind consults NO bytes
and touches NO filesystem (a chmod-000 file, a directory, or a missing
path with `format="pdf"` answers the refusal without touching the
filesystem, so its `OSError` never fires), and on `data=` the probe sniffs
the bounded 64 KiB prefix plus, for a late ZIP, the bounded tail directory
and its capped metadata parts rather than scanning the whole buffer. The content probe
runs in its own `py.detach`, and on `path=` it keeps the opened handle and
that prefix for the authoritative read — one open, one document read (a ZIP
container whose own directory lies past the prefix adds one bounded
tail-window read on the same handle) — with the
file's fstat taken after the open. The authoritative resolve on the full
bytes stays in the read's own detach. The served office
rows refuse `backend="anydoc"` as a capability (its office lane is
whole-document markdown; the raw layers are office_oxide's). odt/ods/odp
are served by this crate's own streaming reader on `backend="auto"` only:
`backend="oxide"` is conversion's `UnsupportedBackend` refusal (office_oxide
cannot read ODF), while `backend="anydoc"` is a capability refusal because
anydoc's ODF lane serves whole-document markdown only. html's and
msg's forced backends are conversion's own `UnsupportedBackend` pair,
byte-identical; vtt/srt are served by the native transcript parser on
`backend="auto"` only, with `backend="oxide"` and `backend="anydoc"`
conversion's `UnsupportedBackend` pair (and `format="webvtt"` aliases `vtt`). An
OLE container under the Excel kind refuses with the union message — it is a
legacy xls workbook OR an encrypted xlsx package, both CFB, and the seam
cannot disambiguate without a full legacy parse, so it never diagnoses one.
There is NO `password=` parameter: no served format accepts one.

The surface-wide laws:

- **Entries carry container anchors, never boxes.** No coordinates
  anywhere: a docx section index, a cell reference ("B3"), a node id —
  those are the anchors. A caller wanting office or PDF coordinates is on
  `page_geometry`/`page_tables`/`page_layout`.
- **Loss is reported, never skipped.** `DocxStructure.unreadable_parts`,
  `PptxStructure.unreadable_parts`, `PptxSlide.damage`,
  `OdtStructure.unreadable_parts`, `OdsStructure.unreadable_parts`,
  `OdpStructure.unreadable_parts`,
  `XlsxStructure.unreadable_sheets`, `XlsxStructure.unreadable_parts`,
  `VttStructure.unreadable_parts`, and
  `XlsxSheet.damage` carry the raw layers' own cannot-parse and salvage
  records (capped at `max_cell_chars` on XLSX, and at 32,768 scalar values
  per entry with a 100-entry list on DOCX/PPTX/ODF/VTT/SRT); the intact parts are served.
  `VttStructure.unreadable_parts` records skipped malformed timing blocks,
  stray non-cue blocks, and cues skipped past the 64-entry nesting limit as
  bounded `"line N: ..."` diagnostics; readable non-conformance (overlaps,
  nonmonotonic starts, zero-duration and inverted cues, duplicate WebVTT cue
  ids, missing or nonsequential SRT counters) emits no diagnostic.
  An ODF package's corrupt, unreadable, or over-cap (> 2 MiB)
  `META-INF/manifest.xml` is reported there without inspecting its declarations
  only when the plaintext `content.xml` parsed cleanly; a readable manifest
  (within the 2 MiB cap) declaring `manifest:encryption-data` refuses the call
  fail-closed rather than reporting a loss.
  In particular, when a workbook's `xl/styles.xml` is malformed and fails to
  parse, numeric date serials cannot be decoded and stay ordinary `"number"`
  cells, and `"xl/styles.xml"` is recorded in
  `XlsxStructure.unreadable_parts`. When a worksheet's XML is malformed or
  truncated part-way through, the rows before the damage are salvaged and
  `XlsxSheet.damage` records what was kept and where parsing stopped.
  `MsgStructure.unreadable_parts` does the same for a message's
  independent metadata losses (an unassigned codepage, an unrepresentable
  FILETIME, a missing value or payload stream, a recipient without a
  usable type, a non-storage root entry carrying a collection prefix, or a
  declared recipient/attachment count exceeding the storages found), capped
  at 32; a resource-safety refusal fails the msg
  call instead of truncating, and its own list caps (2,048 recipients,
  2,048 attachments) raise `entries_truncated`.
- **The structure entry cap, truncate-with-marker.** `MAX_STRUCTURE_ENTRIES`
  (200,000) bounds the DOCX/XLSX/PPTX/ODF/HTML/VTT/SRT entry lists in document order as
  ONE running budget that counts every materialized entry OBJECT: docx
  blocks, nested tables, table cells, links, images, section breaks, and
  reported footnote/endnote/comment counts; xlsx metadata entries
  (worksheets, chartsheets, tabs, unreadable sheets, unreadable parts,
  defined names, merged cells, hyperlinks, comments) AND cells; pptx slides,
  shapes, paragraphs, tables, cells, links, images, comments, notes, and
  unreadable parts; ODF blocks, tables and their cells, links, images,
  note/comment bodies, sheets, slides, and unreadable parts; html nodes AND
  the grid cells inside a table node; VTT/SRT cues, every distinct speaker
  within each emitted cue, `NOTE` bodies, a nonempty header, and diagnostics;
  every emitted entry spends 1 from
  the same 200,000-entry cap. Transcript metadata fields (`header`, `cue_id`,
  speaker names, and diagnostics) cap at 32,768 scalar values and set
  `text_truncated` when shortened; transcript prose is bounded by the
  cumulative text budget alone. The walk stops building at zero remaining:
  the kept prefix stays in document order (parents-before-children holds
  on html; a stopped table keeps its grid metadata, its kept cells
  row-major; cells inside a stopped table drop with the table; on xlsx,
  metadata is marshalled in Phase 1 before cells in Phase 2 so
  normal-sized metadata survives cell-count truncation while hostile
  metadata counts stay bounded), and `entries_truncated: true` marks the
  affected payload (and `XlsxSheet.comments_truncated: true` marks a
  sheet whose comment list stopped early). Entry-cap truncation alone
  does not set `XlsxStructure.text_truncated`. On the engine-backed rows it
  bounds payload marshalling after the parse; the ODF reader also applies the
  budget to its live text accumulators during the walk. It never refuses. The msg
  row's caps are its own (2,048 recipients, 2,048 attachments, 32
  `unreadable_parts`; see the loss law above).
- **One text budget, truncate-with-marker.** Every DOCX, XLSX, PPTX, ODF,
  and VTT/SRT (`VttStructure`) payload
  keeps its emitted UTF-8 text inside `MAX_STRUCTURE_TEXT_BYTES` (64 MiB — twice the
  default 32 MiB input ceiling) of cumulatively emitted text, and its
  bounded metadata fields (names, style ids, hrefs, anchors, tooltips, alt
  text, markers, unreadable-part names, damage notices, and the transcript
  header, cue ids, speaker names, and diagnostics) inside a
  32,768-scalar-value per-field cap. Prose — `DocxBlock.text`,
  `DocxCell.text`, `PptxParagraph.text`, `PptxCell.text`,
  `OdfBlock.text`, `OdfCell.text`, `VttCue.text` and `VttStructure.notes`
  bodies, the
  `DocxLink.text`/`PptxLink.text`/`OdfLink.text` runs they carry, and a slide
  comment's body — is bounded by
  the cumulative budget alone: a legitimate long paragraph is never chopped,
  while an entry whose text does not fit is omitted whole and sets BOTH
  `text_truncated` and `entries_truncated`. An ODF `<text:s text:c="…">`
  space run is expanded through the same budget, so a declared repeat can
  never size the accumulator. XLSX and ODS text is additionally
  bounded on the payload side. `max_cell_chars` caps every file-controlled
  variable-length XLSX text field, and each ODS typed string value (including
  `date` and `time` strings) and formula,
  in Unicode scalar values on UTF-8 codepoint boundaries with no ellipsis (`None` applies
  `DEFAULT_XLSX_CELL_CHARS`, 32,768, one above Excel's documented
  32,767-character in-cell limit; a positive `int` overrides it; on XLSX, decoded
  ISO-8601 temporal values are bounded by construction and are never cut,
  and `number_format` codes keep their own 255-scalar-value cap, whereas ODS
  `date`/`time` values are declared typed strings (`OdfCell.value` is `str`), so
  they are capped by `max_cell_chars` and set `value_truncated`). Conversion
  returns full cell text, whereas structure caps each cell field at
  `max_cell_chars` (default 32,768) with `value_truncated=True`. Covered
  fields are worksheet names (`XlsxSheet.name`), declared dimensions
  (`XlsxSheet.declared_dimension`), worksheet damage notices
  (`XlsxSheet.damage`), merged-cell range strings
  (`XlsxSheet.merged_cells`), tab names (`XlsxTab.name`), chartsheet
  names (`XlsxStructure.chartsheets`),
  unreadable-sheet names (`XlsxStructure.unreadable_sheets`),
  unreadable-part names (`XlsxStructure.unreadable_parts`), defined
  name/value/local-sheet-name fields (`XlsxDefinedName.text_truncated`),
  hyperlink cell_ref/href/anchor/tooltip fields
  (`XlsxHyperlink.text_truncated`), comment cell_ref/author/text fields
  (`XlsxComment.text_truncated`), cell string/error values
  (`XlsxCell.value_truncated`), and cell formulas
  (`XlsxCell.formula_truncated`). All file-controlled variable-length text
  across the payload (including per-cell `number_format` strings)
  additionally stays inside the shared 64 MiB budget in two phases: bounded metadata first (defined names, chartsheet
  names, unreadable-sheet names, unreadable-part names, then worksheet
  headers, merged ranges, hyperlinks, and comments, then the declared tab
  list), followed by cells in
  document order (charging value + formula + `number_format` bytes
  atomically per cell). Generated
  or static fields whose width is bounded by construction (`XlsxCell.ref`,
  computed `XlsxSheet.used_range`, `XlsxCell.type`, `XlsxSheet.state`) do
  not charge the budget. This is a logical emitted-text budget rather than
  an exact process-RSS ceiling: interned shared strings and memoized
  `number_format` strings are charged per referencing cell because Python
  getters materialize a fresh `str` on each access. Any capped field or
  budget stop sets `text_truncated: true` on the payload;
  `entries_truncated: true` is set only when entries (or an entire sheet
  whose header does not fit) are omitted (and omitting comments also sets
  `XlsxSheet.comments_truncated`), never merely because a field was
  shortened. Two-phase ordering ensures small workbook/sheet metadata
  survives cell-text fan-out while hostile metadata stays bounded. Shared
  strings are interned once per SST index, so a string repeated across
  thousands of cells costs one allocation, and the cap is applied to that
  one copy. Upstream parser loss is propagated verbatim per sheet:
  `XlsxSheet.formulas_dropped` reports formulas the parser dropped (such as
  a shared-formula master longer than Excel's 8,192-character limit and its
  followers, never incremented for local `max_cell_chars` formula capping),
  and `XlsxSheet.comments_truncated` reports upstream or local comment-list
  omission.
  A non-`None` `max_cell_chars` on a docx, pptx, odt, odp, html, msg, or
  vtt/srt row is a `ValueError`;
  the knob serves xlsx and ods and is never silently ignored. A `bool`/non-`int`
  is a `TypeError` and a non-positive value a `ValueError`; type/negative-value
  marshalling runs under the GIL, while zero is refused core-side after the
  capability check. Every option refusal precedes engine work.
- **`format=` is trusted, never re-sniffed** (the conversion lane's own
  precedence): `format="html"` on docx bytes is the html lane's own
  binary-input refusal; `format="docx"` on pdf bytes is the office leg's
  typed parse error; the fix-it is `sniff()`.
- **An explicit `max_bytes=` binds pre-read; `None` keeps the 32 MiB
  default ceiling on every served row, the native transcript lane included.** The conversion lane's ~23×
  measured HTML amplification is a LOWER bound for the structure lane
  (which also holds the node array); the office legs' amplification is
  bounded by the audit + ceiling pair every oxide lane carries.

Per-format disclosures a consumer should read before relying on the fields:

- **odt/ods/odp.** After the shared audit streams the container, the reader
  extracts only `content.xml` (128 MiB cap) and the optional
  `META-INF/manifest.xml` (2 MiB cap); it never exposes `styles.xml` or media
  bytes and never follows a URL: an image is its `xlink:href` and
  accessibility text, never bytes. The XML walk refuses a document type
  declaration, an entity only a DTD could resolve, element nesting past
  256, and more than 2,000,000 events, so a hostile part is bounded before
  it can size an allocation. A body that does not match the resolved
  format (`office:text` for odt, `office:spreadsheet` for ods,
  `office:presentation` for odp) is a typed `ValueError`. `OdfBlock.kind`
  is the raw-element vocabulary (`heading | paragraph | list | list_item |
  table | frame | group`) with no style heuristics; a list's items are
  flattened after its container, `level` is the heading outline level or
  the list's 0-based nesting depth (shared by a list container and its direct
  items), a table block's own text is `""`, and on ODT/ODP tables any cell
  hyperlinks and inline images attach to the owning `"table"` block's `links`
  and `images` lists in row-major order.
  In ODS a cell's `value` is discriminated by `office:value-type`
  (`bool | float | str | None`; a `date`/`time` value is its declared string
  rather than a decoded calendar value, so unlike XLSX decoded temporals it is
  capped by `max_cell_chars` and sets `value_truncated`), ODS sheets report
  cell values, text, and formulas only, and `max_cell_chars` caps only
  the typed string value and the formula, never the cell's prose `text`.
  A `table:covered-table-cell` is emitted with `covered=True` inside its
  span, while a trailing run of empty repeated cells or rows never spends
  the budget and never grows `rows`/`cols` (the extent is clamped at
  1,048,576). `has_macros` is deliberately absent on these payloads: the
  standalone fail-closed `has_macros()` check remains the single security
  authority, and it reads the package itself.

- **pptx shapes and links.** Shapes are flattened iteratively in preorder,
  so `parent` is always `< index` and the tree is recoverable from the flat
  list alone; group depth is bounded by the raw layer's own guard plus the
  shared entry budget, never by a second arbitrary cap. `kind` is a closed
  vocabulary (`shape | picture | group | table | graphic | connector |
  ole_object`): a graphic frame whose content is flattened text (a chart,
  a SmartArt diagram, or inline text) reports `graphic` with one plain
  paragraph per line, and an unrecognised graphic also reports `graphic`
  with no content. A paragraph is a `list_item` only when the file
  declares a bullet or auto-number on it: one that inherits its bullet from
  the placeholder reports `paragraph`, because the raw layer does not
  resolve that inheritance and guessing it would be an opinion. Merge
  continuation cells are emitted as their own cells (`h_merge`/`v_merge`
  say so). An `hMerge` continuation takes the next physical cell slot,
  normally the grid slot a preceding `gridSpan` covers, so it does not shift
  later cells or widen `cols` merely by being a continuation. A continuation
  whose file also declares a contradictory `gridSpan` can widen `cols` to its
  declared extent, keeping every cell inside the grid because `cols` is the
  widest `col + col_span` over every cell. The raw reader (office_oxide 0.1.17)
  parses only paired `<a:tc>...</a:tc>` elements and drops a self-closing
  `<a:tc/>`, so such a continuation is not emitted; the preceding
  `gridSpan` still reserves its columns, which keeps the later
  non-`h_merge` cells disjoint. A picture reports its relationship id,
  format, and any linked target; its bytes are never exposed, and lazy
  parsing avoids eagerly inflating and retaining them for this
  metadata-only payload.
- **docx headings.** The ladder is direct `w:outlineLvl` → the
  stylesheet's `basedOn` chain → the `Heading1..9` style-ID convention →
  the style-NAME convention. Parity with `backend="oxide"` markdown holds
  where heading-ness comes from `w:outlineLvl` and the depth is ≤ 6
  (pinned both ways: one agreeing case, one divergent case); the
  convention rung is a documented SUPERSET (a paragraph only the
  convention rung names a heading renders as plain text on
  `backend="oxide"`), and depths 7–9 exist only in `outline_level` while
  `level` clamps to 6. Headers/footers and text-box prose are not body
  blocks (the markdown lane renders both) — the parity claim excludes
  them. List membership reads the EFFECTIVE properties (style-carried
  `numPr` — the "List Bullet"/"List Number" styles — included); inside
  table cells the table-style LAYER is unreachable (crate-private), so
  cell-level list state misses table-style numPr. A numbered heading
  reports `kind="heading"` AND its `num_id`/`ilvl` (the numPr is
  information; `kind` alone discriminates). Table `vMerge` continue cells
  are emitted as their own cells (inside the Restart span they continue);
  a table block's own `text` is `""` (the cells carry it).
- **xlsx values.** The value is discriminated by `type`, never
  coerced: `number`/`string`/`boolean`/`error`/`empty` plus the temporal
  values `date`/`datetime`/`time`/`duration`. A numeric cell whose
  number format is a date, datetime, time, or elapsed-duration format is
  decoded in place: the date system (`date1904`) and the stylesheet's
  cell-level number formats are honoured (the cell's `<c s="...">` entry
  into `cellXfs` names its format — formats carried only on `<row s="...">`
  or `<col style="...">` without a cell `s` attribute are not inherited,
  leaving such cells ordinary `"number"` cells with
  `number_format_id=None`; an explicit `<numFmt>` code overrides the
  built-in id table's temporal ids 14–22, 45–47, and the unambiguous CJK
  locale intersection from 27–36 / 50–58 — dates 27–31, 36, 50–51, 54,
  57–58 and times 32–33 — while locale-ambiguous ids 34, 35, 52, 53, 55,
  56 stay ordinary numeric cells unless overridden by an explicit
  `<numFmt>`; a cell that applies no number format of its own —
  `numFmtId="0"` with `applyNumberFormat` false or absent — inherits its
  named `cellStyleXfs` style one level deep, never chained further; note
  that `office_oxide 0.1.17` exposes `apply_number_format` as a plain
  `bool`, collapsing absent and explicit `applyNumberFormat="0"`, so an
  explicit `applyNumberFormat="0"` paired with a non-zero `numFmtId` still
  applies that direct format id — preserving common `openpyxl` files that
  omit `applyNumberFormat` on direct non-zero ids — until upstream exposes
  tri-state `applyNumberFormat`), the value is strict ISO-8601
  (`YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SS[.fff]`, `HH:MM:SS[.fff]`, or a
  duration like `PT36H30M` / `-PT12H`; fractional seconds are
  ISO-trimmed, so 120 ms renders `.12`), and the file's own serial rides
  `raw_serial`. Calendar formats normalize by value: a date format on a
  fractional serial emits `datetime`, while a datetime format at exact
  midnight emits `date`. Time-only formats decode the fractional time of
  day even on full datetime serials (wrapping a fraction that rounds up
  to 24:00 cleanly to `00:00:00`) while preserving the full `raw_serial`.
  Provenance rides every styled cell: `number_format_id`
  and `number_format` (the effective `<numFmt>` code, canonical built-in
  or workbook-declared; a locale built-in whose canonical text is not
  carried — 27–36/50–58 — reports its `number_format_id` with
  `number_format=None`, and size omission is reported separately on
  `number_format_omitted`). A serial that is out of range for the format
  — the phantom 1900-02-29, a negative date or time, a date past
  9999-12-31, a serial past the calendar/duration magnitude guard, or a
  non-finite `<v>` — keeps its declared `type` with `value: None`
  and `raw_serial` set (non-finite values surface as the file states
  them). `t="d"` cells are re-normalized to the same strict
  ISO spelling (the raw layer's own display uses a space and drops
  milliseconds; any trailing timezone offset is stripped as wall-clock
  Excel semantics). Number-format classification is conservative: currency,
  percentage, scientific, text-placeholder, and literal-suffix codes are
  never temporal, each `positive;negative;zero` section is classified
  separately (so `0.00;[Red]yyyy-mm-dd` decodes only the negative sign),
  and comparison-conditioned formats, unmodelled era tokens (such as
  `g`/`gg`/`ggg`), and fractional seconds wider than three digits
  (`.0000`+) fall back conservatively to ordinary numeric cells rather
  than guessing. A `formatCode` past 255 scalar values is omitted
  (`number_format: None`, `XlsxStructure.number_format_omitted: true`) and
  its cells stay non-temporal. When a
  workbook's `xl/styles.xml` is malformed and fails to parse, numeric date
  serials cannot be decoded and stay ordinary `"number"` cells with
  `raw_serial=None` and `number_format_id=None`, and `"xl/styles.xml"` is
  recorded in `XlsxStructure.unreadable_parts`. All file-controlled
  variable-length text (sheet names, declared dimensions, worksheet damage
  notices, merged-cell ranges, tab names, chartsheet names, unreadable-sheet
  names, and unreadable-part names, defined names, hyperlinks, comments, cell
  string/error values, and formulas) is bounded at the per-field cap
  (32,768 scalar values by default — one above Excel's documented 32,767-
  character in-cell limit; see `max_cell_chars`), with per-item truncation
  flags (`value_truncated`, `formula_truncated`, `text_truncated`) and
  `XlsxStructure.text_truncated`; decoded ISO-8601 temporal values
  (serial-decoded and `t="d"`) are bounded by construction and are never
  cut. Formulas report resolved text (including shared-formula follower
  expansion) and cached value both, labeled (`formula` +
  `has_cached_value`), and a cached numeric result decodes through the
  same number-format path; if the parser dropped a shared formula
  (`XlsxSheet.formulas_dropped`), `formula` is `None` and
  `has_cached_value` is `False` while the cached value itself remains on
  the cell. The used range is COMPUTED
  from the parsed cells (styled-empty cells included); the declared
  `<dimension>` rides beside it for provenance, never as the source. The
  workbook's declared tab order is reported in `XlsxStructure.tabs` in
  `xl/workbook.xml` `<sheets>` order, each entry a declared name and a
  closed kind (`worksheet`, `macro`, `chart`, `dialog`, `unreadable`,
  `unknown`; unmatched, mixed-duplicate and ambiguous declarations report
  `unknown`); `tabs[i]` is the declared workbook ordinal for the emitted
  prefix. In the untruncated case `sheets` lists parsed worksheets/macros in
  the same order as their resolved tabs, except that an ambiguous
  duplicate-name group keeps its parsed sheets while all its tabs are
  `unknown`. The shared entry or text budget stops `tabs` at a prefix,
  while `sheets` and other metadata may be complete or partial depending on
  charge order.
- **vtt/srt.** One unified `VttStructure` serves both wire formats; the wire
  format is `report.format`, never a payload field. The dialect, sniffing,
  timestamp recovery, speaker, `NOTE`, and budget rules are in
  [WebVTT and SRT transcripts](#webvtt-and-srt-transcripts).
- **html.** The node kinds are the NINE the live collector emits
  (`heading`, `paragraph`, `list`, `list_item`, `table`, `image`, `code`,
  `quote`, `group`); an unreachable variant is a typed refusal, never a
  silent `kind=None`. Headings carry their `id` attributes; image nodes
  carry `attributes: None` — **declared image dimensions are NOT served**
  (the collector drops img attributes; the visitor-feature path is the
  v1.x completion). A link's enclosing section is the nearest GROUP
  ancestor (headings have no children — a heading CREATES a Group
  sibling). Nested tables: the inner grid is ALSO collected as its own
  Table node while the outer cell carries the flattened text. Malformed
  HTML and fragments behave exactly as the conversion lane's (the
  structure IS the conversion lane's parse, one parse, no second
  opinion); a fragment without a name stays unresolvable (the pinned
  `looks_like_html` policy), served only through `format="html"` or an
  `.html`-family extension.

## HTML ingestion

Web pages are the one format whose ingestion is its own surface: a fetched
page carries chrome the article does not need, a `<title>` the conversion pair
alone never surfaces, and raw bytes that are not always UTF-8.

- **Auto-encoding at the byte boundary:** every HTML entry point
  (`to_markdown`, `to_text`, `html_title`, `html_extract` (decoded once for
  both outputs), `html_links`, and `document_structure`) decodes raw bytes
  through one
  4-tier pipeline before parsing (a BOM or recognized `<meta>` outranks UTF-8
  validity, following the WHATWG Encoding Standard):

    1. **BOM sniffing** (`UTF-8`, `UTF-16LE`, `UTF-16BE`): strips the BOM and
       overrides any conflicting `<meta>` declaration (prepending a UTF-8 BOM
       forces UTF-8 on a mislabeled page). `sniff()` and content-based format
       resolution also recognize UTF-16LE/UTF-16BE BOMs over a bounded
       2,048-byte (1,024 code-unit) prefix after the BOM preceding optional
       `<?xml …?>` and `<!DOCTYPE html` / `<html` (while preserving the
       no-fragment rule).
    2. **Bounded WHATWG `<meta>` prescan** (first 1,024 bytes): parses
       `<meta charset="…">` and `<meta http-equiv="content-type" content="…; charset=…">`
       (skipping HTML comments and tag attributes), ignores WHATWG `REPLACEMENT`
       labels (such as `hz-gb-2312` / `iso-2022-kr`) as well as unknown labels
       (such as `utf-7`), and applies WHATWG HTML §13.2.3.2 remapping
       (`UTF-16` → `UTF-8`, `x-user-defined` → `windows-1252`). Because tier 2
       outranks tier 3, a valid UTF-8 `Café` page declaring
       `<meta charset="windows-1252">` decodes as `CafÃ©` unless a UTF-8 BOM
       overrides it.
    3. **Valid UTF-8 fast path**: when neither a BOM nor a recognized `<meta>`
       matched, zero-copy borrow when the full input is valid UTF-8, so
       unlabeled valid UTF-8 and ASCII inputs are never altered by heuristics.
    4. **Bounded `chardetng` fallback** (only when no BOM or recognized `<meta>`
       matched and UTF-8 validation fails): samples up to 64 KiB anchored at
       the first non-ASCII byte (catching non-ASCII text even after large ASCII
       `<head>`/`<style>` blocks) with `Utf8Detection::Allow` and
       `Iso2022JpDetection::Deny`. The selected encoding decodes lossily
       (`U+FFFD`), either whole for rendering or streamed for `html_title`; a
       wrong guess never raises.

- `exclude_tags=` on `to_markdown`/`to_text` drops every element whose tag
  name is listed, together with all of its nested descendants — the
  boilerplate filter. Entries are single tag names (ASCII letters, digits,
  or `-`, starting with a letter; lowercased, deduped); a bare `str` or a
  non-`str` entry is a `TypeError`, a CSS-selector spelling or a sequence
  past the 256-entry cap is a `ValueError`, `None` and an empty sequence
  convert unchanged, and a non-empty list on any non-HTML format is a
  `ValueError` — an argument that could only ever be ignored is an error,
  never a silently-ignored one. Tag-name validation runs before any read;
  the non-HTML refusal follows format resolution inside the detached pass,
  before engine conversion.
- `HTML_BOILERPLATE_TAGS` is the ready-made set: `("nav", "aside",
  "footer", "script", "style", "noscript")` — the chrome plus the
  inert/scripting blocks. One call turns a fetched page into its article
  text:

  ```python
  fmt, markdown = tors.documents.to_markdown(
      "page.html", exclude_tags=tors.documents.HTML_BOILERPLATE_TAGS
  )
  ```

- `html_title(path=None, *, data=None, max_bytes=None, max_chars=None)`
  is the document's own `<title>`, parsed by `html5ever`'s streaming
  tokenizer driven by a zero-DOM token sink: no tree survives the call, and
  the parser stops feeding at the chunk boundary after the title closes.
  Valid UTF-8 is scanned in place; a document the selected tier must
  transcode is decoded in an 8 KiB window as the scan consumes it, so a
  title in the head never transcodes the body. Apart from the caller's
  buffer (read in place when valid UTF-8, never copied),
  that decode window, the bounded feed chunk (an
  8 KiB slice, at most 5× grown by the `&`-escape that holds the title's
  character references for the one decode below), and one small context-stack
  frame per open `<template>`, foreign-content, or HTML-in-foreign element the
  scan passes before that early exit — for a document with no title, the whole
  document — temporary buffers are raw-title-sized, and
  `max_chars` bounds the returned string rather than those pre-truncation
  buffers. `None` means no title
  (none at all, an empty one, or one holding only whitespace/controls) —
  never an error. Fake titles in comments, `<!DOCTYPE …>` bogus comments,
  `<script>`/`<style>`/`<noscript>`/`<textarea>`/`<xmp>` raw text, and
  `<template>` subtrees never win, and the parser reads foreign content
  the way a browser's parser does: a `<title>` element inside an HTML
  integration point (`<foreignObject>`, `<mtext>`, a `text/html`
  `annotation-xml`) IS an HTML title in the document tree, and being
  first, it is the answer. What survives is
  normalized for a database column: nested markup stripped, entities
  decoded, C0 controls and DEL become spaces (no NUL survives — a NUL
  arrives as U+FFFD and is kept),
  whitespace collapsed; `max_chars=` truncates at that many code points
  (a positive `int`, validated before anything is read). Scanning runs in
  strictly O(n) time regardless of nesting depth (no DOM tree is built, and
  no start tag scans an open-element stack).
- `html_extract(path=None, *, data=None, exclude_tags=None, max_bytes=None,
  max_title_chars=None, main_content=False)` is the fused ingestion entry:
  the title and the boilerplate-stripped GFM markdown from one file read,
  one decode, and one detached native call, returned as the frozen,
  structurally-equal `HtmlExtractResult` (`.title`, `.markdown`; a bounded
  `repr`). Its markdown is the conversion pair's forced-HTML output with
  the same `exclude_tags=` and its title is `html_title`'s (the
  cross-function parity, pinned by the suite), and two ordering laws make
  the composition safe: the title is scanned from the RAW HTML before
  `exclude_tags=` applies (excluding `head`/`title` cannot erase it), and
  `.markdown` emits no YAML frontmatter while a body that legitimately
  opens with a `---` rule keeps it. `main_content=False` is the default
  and leaves the conversion output byte-identical. `main_content=True`
  selects the primary article body with the Readability heuristic
  (`legible`): the raw title is still scanned first, a non-empty
  `exclude_tags=` runs as a bounded source-HTML subtree filter before
  extraction (so excluding `h1`, `h2`, `table`, and similar tags removes
  them before the extractor rewrites headings), and a bounded zero-DOM
  preflight runs before the DOM is built. That preflight enforces
  200,000 elements, 256 HTML5 implicit-close depth, 256 `<h1>`/`<h2>`
  headings, 256 metas, 4,096 scalars per `<title>`, `<h1>`, or `<h2>`, 32
  blockquote/list prefix depth, and 64 MiB of Markdown prefix
  amplification, and the pre-`legible` exclusion filter enforces 200,000
  elements, 256 depth, and a 256 MiB serialized output ceiling; inputs past
  any ceiling fail with `ValueError`. Readability is heuristic, so a
  link-index page may still yield a body candidate instead of failing.
  There is no whole-page boilerplate fallback: when the extractor returns
  `NoBody` or `NoContent`, the call raises
  `ValueError("html main-content extraction found no readable content")`.
  If `exclude_tags=` removes the last visible body content and no
  retained media or script remains, `.markdown` is `""` and the raw title
  is still returned.
- `html_links(path=None, *, data=None, base_url=None, max_bytes=None,
  max_links=None)` extracts the clickable links from an HTML document in
  document order, duplicates preserved verbatim, as the frozen,
  structurally-equal `HtmlLinksResult` (`.links`, `.base_url`,
  `.entries_truncated`, `.text_truncated`). Only HTML-namespace `<a>` and
  `<area>` elements carrying an `href` are emitted (`<link>` and `<base>`
  are never links, and an empty `href=""` is emitted). Anchor nesting
  follows HTML5 scope rules: a nested `<a>` closes an in-scope outer anchor,
  while an outer anchor separated by a scope barrier such as `<table>` keeps
  its descendant text and resumes until the barrier closes. Each `HtmlLink`
  carries `tag` (`"a"` or `"area"`), normalized visible `text` (`<area>`
  uses its normalized `alt`), the raw tokenizer-decoded `href`, `rel`,
  and `title` (`None` when absent), and `resolved_href`. Resolution is
  WHATWG-resolved through `url` and allowed only for `http`, `https`,
  `mailto`, and `tel` targets; active schemes such as `javascript:` or
  `data:`, and relative links without a usable base, keep their raw `href`
  with `resolved_href = None`. `base_url=` is validated before any file
  read (an absolute `http` or `https` URL with a host; a malformed,
  relative, or non-HTTP(S) value raises `ValueError`). The first
  HTML-namespace `<base href>` outside a `<template>` consumes the
  document-base slot even when invalid or truncated, and retained links
  resolve after the scan so a late `<base>` applies uniformly to earlier
  links. A truncated `<base href>` sets `text_truncated` and falls back to
  the caller `base_url` (without a fallback, relative hrefs remain
  unresolved while absolute allowed-scheme hrefs can still resolve). Output
  is bounded by the shared `StructureBudget`: `max_links` defaults to and
  is capped at 200,000 entries (observing one more sets
  `entries_truncated`), metadata fields are capped at 32,768 scalars,
  anchor text shares the cumulative 64 MiB text budget, and any capped
  field or truncated `<base href>` sets `text_truncated`. A truncated raw
  `href` or an over-cap/over-budget resolved URL always leaves
  `resolved_href` as `None` (fail closed rather than resolving a prefix). Raw bytes are decoded at the
  byte boundary like the rest of the HTML lane, and under `max_bytes=None`
  the `path=` lane uses the 32 MiB default read ceiling while `data=`
  scans caller-held bytes as supplied, matching `html_title`. The pass is
  one zero-DOM streaming tokenizer walk with no DOM allocation, enforces a
  fail-closed ceiling of 4,096 simultaneously open element frames
  (`ValueError` past it, while flat and properly closed documents stream
  cleanly), and runs GIL-free.
- `max_bytes=` on every one of these bounds the INPUT SIZE, never the
  engine's peak RSS: an explicit value binds before a byte is read or
  copied. Under `None`, the conversion pair and `html_extract` apply the
  HTML lane's 32 MiB default ceiling on both input spellings (a `path=`
  read refuses pre-read; an over-ceiling `data=` call refuses before the
  scan or conversion, without copying the caller's bytes). `html_title` and
  `html_links` have the same bounded `path=` read, while on `data=` both
  scan the caller-held bytes without that default ceiling. What the ceiling
  never bounds is the conversion's amplification: the HTML converter holds
  input and output at once, ~23x input measured (a 48 MiB doctype HTML
  peaked at 1118 MiB), so budget the converting worker for the
  amplification and let `max_bytes=` bound the upload.

All four HTML helpers run GIL-free, and the async twins ride
`tors.documents.aio` (`html_title`, `html_extract`, `html_links`, plus
`exclude_tags=` on `to_markdown`/`to_text`): same signatures, same answers,
off the event loop's turn.

## Running headers and footers

Long documents repeat themselves at their edges: the running header on every
page, the "Page N" footer, the folio, the Bates stamp on a filing. Page
furniture is the collective term for these running elements repeated at page
edges: running headers, footers, page numbers, watermarks, and Bates stamps.
Extracted per-page text carries all of it, and chunking, embedding, or
retrieval then pays for every repetition. `detect_page_furniture` scans page
texts (text only, no rendering) for lines that repeat at the same physical
edge across pages and returns a frozen report to strip from.

```python
import tors.documents

pages = [
    "Quarterly Review\nBody alpha text.\nPage 1\n",
    "Quarterly Review\nBody bravo text.\nPage 2\n",
    "Quarterly Review\nBody charlie text.\nPage 3\n",
]
report = tors.documents.detect_page_furniture(pages)
report.patterns[1]
# FurniturePattern(band="footer", slot=0, fingerprint="numeric_template",
#                  template="page #", sample="Page 1", pages=[0, 1, 2],
#                  coverage=1.0, parity="all", evidence="quorum")
report.strip(pages)
# ['Body alpha text.\n', 'Body bravo text.\n', 'Body charlie text.\n']
```

The header repeats verbatim, so the exact track caught it. The footer never
repeats verbatim, but `Page 1`, `Page 2`, and `Page 3` collapse onto one
numeric template (`page #`), so the second track caught it without any
per-number rule. `strip(pages)` removes every matched line and returns the
cleaned copies; a page with nothing matched comes back as the same `str`
object it went in as. `band="header"` or `band="footer"` strips one edge
only.

### From per-page text to clean text

The detector works on whatever page strings you pass, and `pdf_page_text`
is the usual producer: one open, one parse, then the furniture pass over
the page strings it returns.

```python
import tors.documents

pages = tors.documents.pdf_page_text("quarterly.pdf")
pages[0]
# 'Quarterly Review\nBody alpha text.\n\n\nPage 1'

report = tors.documents.detect_page_furniture(pages)
report.strip(pages)
# ['Body alpha text.\n\n\n',
#  'Body bravo text.\n\n\n',
#  'Body charlie text.\n\n\n']
```

The blank lines between the body and the footer are real page geometry (the
vertical gap leaves two empty physical lines); stripping removes the matched
lines, never the layout around them.

### The report, the lines, and the strip

`PageFurniture` is frozen and structurally comparable: `page_count` and
`non_empty_page_count` describe the input, `patterns` lists the qualified
patterns in first-seen order, and `lines` lists every matched physical line
in ascending page and line order. `page_lines(page_index)` narrows the
lines to one page (`IndexError` out of range), and
`strip(pages, *, band="both")` removes the selected matched lines from the
pages you pass it, failing closed with `ValueError` when the sequence's
length does not match the report's page count or a selected matched line or
its terminator was modified. Unselected bands are not revalidated. The
report keeps matched lines and expected text in packed buffers rather than
one heap object per line, so its memory is linear in matched lines and
bounded by the page and slot limits (see Honest limits below). Pattern leaves
are built from the report on each `patterns` access, so retaining a
`FurniturePattern` does not keep the report or its sibling patterns alive.

Each `FurniturePattern` carries its `band` (`"header"` or `"footer"`), its
`slot` (the zero-based non-empty-line rank from that edge), the
`fingerprint` track that formed it (`"exact"` or `"numeric_template"`),
the canonical `template`, the first observed `sample`, the matched `pages`
(after edge peeling), the `coverage` fraction of non-empty pages, the
`parity` scope (`"all"`, `"odd"`, or `"even"`; parity is 1-based, so odd
means human pages 1, 3, 5 and even means 2, 4, 6), and the `evidence` lane
(`"quorum"` or `"run"`) that qualified it. `parity` and `evidence` reflect
pre-peel qualification, while `pages` and `coverage` are recomputed from
the matches surviving edge peeling. Each `FurnitureLine` carries
`page_index`, `line_index` (physical, blank lines included), `band`, the
half-open codepoint span `start`/`end` into that page string, and the
`pattern_index` of the pattern it belongs to.

### Parameters

`header_lines=3` and `footer_lines=3` bound how many non-empty lines are
considered from each edge (0 to 16; 0 disables that band). `min_pages=3`
is the minimum non-empty page count the document and each supporting
evidence lane must carry (2 is the floor; the default emits no patterns for
a two-page document). For the document-wide quorum, `min_ratio=0.5` is the
minimum fraction of non-empty pages a candidate must cover. Parity and run
evidence carry their own thresholds, but the parity quorum floors its lane
coverage at `max(min_ratio, 0.60)`, so raising `min_ratio` past 0.60 also
tightens parity detection; the report recomputes coverage after peeling. A
non-int (a bool included) for a count knob, a bool or non-number for
`min_ratio=`, a bare `str` for `pages`, or a count or ratio out of range
is refused with `TypeError` or `ValueError` before any analysis runs; the
[API reference](api.md#torsdocumentsdetect_page_furniture) carries the
full contract.

### Honest limits

- **Text-only detection has residual ambiguity.** A table or form whose
  identical line repeats at the exact same edge slot on every page looks
  exactly like running furniture to a scan that sees only text: a repeated
  table header row is indistinguishable from a running page header.
  Inspect `report.lines` (and each pattern's matched `pages`) before
  stripping a corpus you cannot regenerate.
- **Ordered `pdf_page_text` layouts move marked furniture to the tail.**
  `pdf_page_text(layout="visual")` and `layout="paragraphs"` read a page's
  classified furniture (a typed `/Artifact` header, footer, watermark,
  page number, or layout chrome) last, at the page tail, not at its visual
  edge. A header tagged as an artifact therefore arrives in the footer
  band and the edge ranks shift, so detect and strip on the same `layout=`
  you extracted with, and prefer the default `layout="raw"` when the drawn
  order already puts furniture at its edges.
- **Report memory is linear in matched lines and bounded by the page and
  slot limits.** Lines and expected text are packed into a few buffers, not
  one heap object per line, and the report keeps one copy of the matched
  line text. At most 200,000 pages are accepted, with at most 16 header and
  16 footer slots each, so the worst case is 6.4 million matched lines: about
  520 MB (roughly 495 MiB) of line, span, and terminator metadata plus the
  matched text bytes and per-pattern records (including page lists). The
  default 3 header and 3 footer slots at 200,000 pages are about 100 MB
  (roughly 93 MiB) plus text and pattern records. There is no separate line
  cap or truncation because `strip` needs the complete exact match set to fail
  closed.

The analysis runs GIL-free over borrowed page text (validation first under
the GIL), and `await tors.documents.aio.detect_page_furniture(pages)` is
the awaitable spelling; the report's `strip` is a sync in-memory pass, so
hop it explicitly when the loop must stay free
(`await asyncio.to_thread(report.strip, pages)`).

## Async and the GIL

`tors.documents.aio` gives the twenty-five input-scaling functions
(`to_markdown`, `to_text`, `sniff`, `has_macros`, `html_extract`,
`html_title`, `html_links`, `pdf_extract`, `pdf_outlines`, `pdf_form_fields`,
`pdf_page_count`, `pdf_page_labels`, `pdf_page_markdown`, `pdf_page_text`,
`pdf_security`, `pdf_classify`, `pdf_link_uris`, `page_geometry`,
`page_layout`, `page_tables`, `page_images`, `page_text_chars`,
`document_structure`, `document_images`, `detect_page_furniture`)
their `asyncio.to_thread` twins: same signatures, same discipline as
[`tors.aio`](async.md) (an unconditional thread hop, never a size-based
branch). `sniff` and `has_macros` are wrapped like the rest: on `path=` both
open a file and seek through container metadata, while on `data=` both run a
bounded in-memory pass wrapped for surface symmetry (on small in-memory
payloads the thread hop can exceed the native pass).

Every function runs its whole native pass (file read, format sniff, engine
conversion, and `to_text`'s strip) inside `py.detach` (the capability-probing
surfaces take two: the pre-read probe and the authoritative read), with only
the argument borrow, validation, and the O(output) return marshalling under
the GIL. A `data=` call's bytes are borrowed from the caller's `bytes`, so the
ordinary anydoc, HTML, and msg lanes pay no copy at all. The pdf and office
engines, plus anydoc's guarded zero-slide PPTX fallback, copy inside the detach
with the rest of the pass: a 400 MB call's max heartbeat gap is ~1.1 ms. The
official pdf_oxide pyo3 wheel measures as GIL-held per call (worst heartbeat
gap 23.6 ms on a 9-page document, growing with document size), so this
payload calls the crate's Rust API directly under `py.detach` instead.

The bands are pinned by the heartbeat-granularity gates in
`tests/test_documents_engines.py`, `tests/test_documents_html_main_content.py`,
`tests/test_documents_page_layout.py`, `tests/test_documents_page_extract.py`,
`tests/test_documents_structure.py`, `tests/test_pdf.py`, and
`tests/test_gil_release.py` (`timing`-lane
marked; CI's matrix legs deselect the lane, one 3.12 leg runs it), alongside
the 8-thread byte-identical concurrency gates in
`tests/test_documents_engines.py`, `tests/test_documents_html.py`,
`tests/test_documents_page_layout.py`, `tests/test_documents_page_extract.py`,
and `tests/test_pdf.py`.

`asyncio.to_thread` is uncancellable mid-pass (the aio docstrings carry this
too): a `wait_for` timeout returns control while the thread runs the
conversion to completion, and repeated timeouts pin the default executor's
threads. See [`tors.documents.aio`](api.md#torsdocumentsaio) in
the API reference.

`tors.documents.aio` also carries the reusable handle's awaitable form:
`AsyncPdfDocument` and its async context manager `open_pdf(...)`
(`async with open_pdf(path=...) as doc:`). `closed` and `page_count` stay
synchronous `O(1)` properties, `security()` is async but immediate (the
snapshot was captured at open), and `open`, `aclose`, and the fifteen
engine-backed reads, including `outlines()` and `form_fields()`, run in
`asyncio.to_thread`. `aclose()` is
cancellation-safe: it awaits the thread hop instead of closing synchronously
on the event-loop thread.
