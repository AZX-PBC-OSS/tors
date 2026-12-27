# tors-documents

The `tors.documents` payload wheel: document-format extraction to
GitHub-Flavored Markdown or plain text, GIL-free. PDF, the office and text
formats (doc/docx, xls/xlsx, ppt/pptx, rtf, odt/ods/odp, epub, csv/tsv),
Outlook `.msg`, WebVTT and SRT transcripts, and HTML, converted on the engine
measured best for each family (pdf_oxide for PDF, anydoc for the office/text
families, html-to-markdown-rs for HTML, the crate's own MS-OXMSG reader for
`.msg`, the crate's own native transcript parser for WebVTT/SRT, office_oxide
as the caller-selectable `backend="oxide"` lane). It also extracts PDF outlines
(bookmarks) and AcroForm terminal fields and widgets with their page placement
and render-space geometry, and extracts bounded per-placement embedded images
from XML OOXML packages and inline HTML `data:image/*` elements
(`document_images` / `DocumentImage` / `DocumentImagesResult`). The whole read + sniff + convert
pass runs under `py.detach` (the capability-probing surfaces split it into a
pre-read probe and the authoritative read; `document_images` keeps both in one
detached pass), so the GIL stays free for the
rest of your program while a large document converts.

## Install

```sh
pip install tors[documents]
```

or this wheel directly:

```sh
pip install tors-documents
```

The base `tors` wheel ships no engines at all; this payload is what
`pip install tors[documents]` pulls in. The split is the lazy-import design
too: `import tors` never touches this wheel, and `import tors.documents`
peaks under 19 MB in a fresh process despite every engine compiled into
the one payload `.so` (demand paging). The measured import-cost numbers are
in the `tors.documents` section of the full API reference (linked below).

## Import path

```python
import tors.documents
```

The base wheel re-exports this payload as `tors.documents`, with an install
hint pointing at the extra when this wheel is absent, so that spelling is
the surface to target. `tors_documents` is the distribution name, not the
API.

## Version lockstep with `tors`

This wheel carries the same version number as the base `tors` wheel, and the
two release together (one release PR bumps both manifests; see the
repository's `release-please-config.json`). The `tors[documents]` extra
resolves this wheel; the matching versions install side by side.

## Documentation

- [Documents](https://azx-pbc-oss.github.io/tors/documents/): what the
  surface is, the engine table, and why the split into two wheels
- [The full API reference](https://azx-pbc-oss.github.io/tors/api/#torsdocuments):
  the conversion pair (`to_markdown`/`to_text`), format sniffing (`sniff`),
  macro detection (`has_macros`), and the HTML lane
  (`html_title`/`html_extract`/`html_links`), the PDF-only
  probes
  (`pdf_extract`/`pdf_page_count`/`pdf_page_labels`/`pdf_page_markdown`/`pdf_page_text`/`pdf_security`/`pdf_classify`/`pdf_link_uris`/`pdf_outlines`/`pdf_form_fields`),
  the geometry probes
  (`page_geometry`/`page_layout`/`page_tables`/`page_images`/`page_text_chars`),
  the embedded-image placement extractor (`document_images` with the
  `DocumentImage`/`DocumentImagesResult` report types), the cross-page running-header/footer detector (`detect_page_furniture` with
  the `PageFurniture`/`FurniturePattern`/`FurnitureLine` report types),
  the reusable `PdfDocument` handle (opened once, read many times; the
  awaitable `AsyncPdfDocument`/`open_pdf` live in `tors.documents.aio`),
  `document_structure`, and the `HTML_BOILERPLATE_TAGS` constant; the
  `Backend`/`Format`/`PageKind` enums, `PdfClassification`, `PdfSecurity`,
  `PdfPermissions`, `PageClassification`, `ColumnLayout`, `PageGeometry`, `PageLayout`,
  `PageTables`, `PageImagesData`, `PageCharsData`, `PdfOutlineItem`, `PdfFormWidget`,
  `PdfFormField`, `DocumentStructure`,
  `HtmlExtractResult`, `HtmlLink`, `HtmlLinksResult`, `NeedsOcrError`, the box and cell types (`TextSpan`,
  `TextLine`, `ImageBox`, `TextChar`, `ImageBytes`, `PageImageEntry`, `Cell`,
  `Row`, `Table`, `Word`), the per-format payload types
  (`DocxStructure`/`DocxBlock`/`DocxTable`/`DocxCell`/`DocxLink`/`DocxImage`,
  `XlsxStructure`/`XlsxSheet`/`XlsxTab`/`XlsxCell`/`XlsxDefinedName`/`XlsxHyperlink`/`XlsxComment`,
  `PptxStructure`/`PptxSlide`/`PptxShape`/`PptxParagraph`/`PptxTable`/`PptxCell`/`PptxLink`/`PptxImage`/`PptxComment`,
  `OdtStructure`/`OdsStructure`/`OdpStructure`/`OdpSlide`/`OdfBlock`/`OdfTable`/`OdfCell`/`OdfLink`/`OdfImage`,
  `HtmlStructure`/`HtmlNode`/`HtmlGrid`/`HtmlGridCell`/`HtmlAnnotation`,
  `MsgStructure`/`MsgPerson`/`MsgAttachment`, and the transcript pair
  `VttStructure`/`VttCue` for `Format.VTT` and `Format.SRT`), and
  `tors.documents.aio`
