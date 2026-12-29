# Recipe: evidence-grounded extraction with page coordinates

The realistic shape of extracting a field from a document and being able to
show *where* it was: the page it lives on, the text it was grounded in, and
the box to draw when a reviewer asks for a highlight. Every step composes
functions documented individually in the [API reference](api.md); this page
shows the pipeline shape and the rules the coordinates carry with them.

The running example: a born-digital PDF with a heading, body text, and a
table. The same flow covers DOCX, XLSX, PPTX, and HTML through
`tors.documents.to_markdown`; the coordinate stages are PDF-only, and the
surface says so per format rather than inventing boxes.

## 1. Convert: the text is the grounding target

Everything starts with the markdown conversion — it is the text later stages
ground against:

```python
from tors.documents import to_markdown

fmt, md = to_markdown("report.pdf")
```

`to_markdown` returns the resolved format (so you never re-sniff) and the
whole-document markdown: headings, lists, tables, and link annotations.
This is the text your extractor sees and quotes.

## 2. Declare the space: `page_geometry`

Before drawing anything, ask what space you are drawing in:

```python
from tors.documents import page_geometry

geoms = page_geometry("report.pdf")
geoms[0]
# PageGeometry(width_pt=612.0, height_pt=792.0, rotation=0, crop=None)
```

One entry per unit (pages for a PDF; sections/slides/worksheets where the
format declares them). The coordinates are **points, bottom-left origin,
y-up** — the space the page's render shows: the visible box (CropBox reduced
to the MediaBox), with width/height swapped for /Rotate 90 and 270.
`rotation` is the turn *already applied*: a viewer must not rotate again.
`crop` is provenance of the extent, not a rectangle to transform.

The None rules: `None` means the unit exists but declares no box (a DOCX
section that states no size); `[]` means zero units; a format with no page
concept answers all-`None` — an XLSX worksheet is not a page, and the surface
will not dress print setup up as document geometry. Only `Some` values are
safe to freeze into a canonical store; the rest stay "unknown".

Scaling to a preview is one formula per axis:

```python
px = pt * dpi / 72          # and back: pt = px * 72 / dpi
left_px = box_x * scale_x
top_px  = (page_h - box_y - box_h) * scale_y   # bottom-left origin
```

## 3. Locate the content: `page_layout`

`page_layout` opens the document once and returns, per page, the geometry
plus text spans, lines with word boxes, and image boxes — all in the same
declared space:

```python
from tors.documents import page_layout

pages = page_layout("report.pdf", pages=[0])
page = pages[0]

line = next(l for l in page.lines if "Q3 revenue" in l.text)
line.bbox      # (x, y, w, h) — y is the line's baseline, the box extends one font-size up
```

Boxes here need two readings and both are pinned by tests: a text box's
bottom edge is the glyph **baseline** (the em-box; descenders hang below),
and a span with a non-zero `rotation_degrees` has an approximate box —
do not use it as a highlight box. Vertical-writing pages report flattened
boxes the rotation flag does not cover. Image boxes are unclipped: the page
box is your clip. When a page has tables, the cells' boxes live on
`page_tables` (below), not here.

Ground the extracted value by **string search in the line texts**, not by
counting characters against `to_markdown`'s output: lines join their words
with single spaces and there is no invariant tying the span list to the
whole-document markdown. The layout text is its own stream; quote from it
and the char offsets are yours to keep alongside the box.

## 4. Tables: `page_tables`

Cell-level boxes come from their own surface, because the text pipeline
re-renders tables inline and their member spans never carry coordinates:

```python
from tors.documents import page_tables

tables = page_tables("report.pdf", pages=[0])
tbl = tables[0].tables[0]
cell = tbl.rows[0].cells[1]

cell.text      # the cell's text
cell.bbox      # (x, y, w, h) in the same declared space
```

Rows run top-to-bottom; `col_count` names the grid's width; a `None` cell
box means the cell has text-positioning but no resolvable box (the
text-positioned path), while ruling-line grids box every cell including
empty ones. The engine only detects tables it can see — a page whose table
was declined (frame incoherence - /Rotate-versus-content disagreement such as
/Rotate 180 with ruled tables - the 1,500-primitive edge cap, or an unreadable
path walk) comes back with `tables_refused: true`, so "no tables"
and "withheld" never share a value.

## 5. A page's name: `pdf_page_labels`

Citations and UIs usually want the label a reader sees, not the ordinal:

```python
from tors.documents import pdf_page_labels

labels = pdf_page_labels("report.pdf")
labels[:3]     # ["cover", "i", "ii"] — or None where the file declares none
```

`None` means "no declared label": the file has no numbering tree, or the
page sits before the first range. Falling back to the ordinal is your
choice; the surface never fabricates one.

## 6. The page's text, cited: `pdf_page_markdown`

The quotation a citation carries is per-page markdown from one open — not a
split of `to_markdown`'s whole-document output (a literal `---` line inside a
page's content makes that split lie) and not a reopen-per-page
`to_markdown(..., pages=[i])` loop (a full parse paid once per page):

```python
from pathlib import Path

from tors.documents import page_layout, pdf_page_labels, pdf_page_markdown

raw = Path("report.pdf").read_bytes()
marks = pdf_page_markdown(data=raw)
labels = pdf_page_labels(data=raw)
boxes = page_layout(data=raw)

# the citation record, one per page that carries text: the label a reader
# sees (the ordinal fallback is yours — labels answers None where the file
# declares none; test explicitly for None because "" is a declared label),
# the page's own markdown, and the boxes that locate it
citations = {
    page: {
        "label": labels[page] if labels[page] is not None else f"page {page}",
        "markdown": markdown,
        "layout": boxes[page],
    }
    for page, markdown in enumerate(marks)
    if markdown
}
```

The three lists are parallel (one entry per page, document order; a blank or
scanned page keeps its own `""` in `marks` and its own entry in the other
two) only because every call read the **same bytes**: hand one `data=raw`
object to each surface rather than re-reading `report.pdf` per call, and a
concurrent rewrite of the file on disk (an atomic replace, a new revision
landing between calls) cannot skew the page indices the surfaces align on.

A `pages=` selection is normalized into document order — for an explicit
list, the output is parallel to `sorted(set(pages))`, never the caller's input
order. Selecting a scanned page returns its own `""`; dropping it omits that
entry, so carry the normalized physical indices when mapping a subset back to
the full document. Joined with the whole-document separator (`"\n---\n\n"`),
the list is `to_markdown`'s output byte-for-byte, so either shape feeds the
same downstream text.

## 7. Before the loop: `pdf_security`

For a batch, `pdf_security` answers "can I read this, and what does it
allow" without touching content:

```python
from tors.documents import pdf_security

sec = pdf_security(path)
if sec.encrypted and not sec.unlocked_with_supplied_password:
    ...  # skip, re-queue with a password, or route to a service that has one
```

The other surfaces raise on a locked document (the fail-closed door);
`pdf_security` reports the state instead, so routing decisions happen before
the loop. `readable = not encrypted or unlocked_with_supplied_password or
owner_password_only`. A batch that only meets a locked file mid-flight can
classify that refusal too: on the direct PDF lane it is a plain `ValueError`
carrying `.kind == "encrypted"`, so
`getattr(exc, "kind", None) == "encrypted"` routes it without matching the
message. That tag says the encryption gate refused the document; it does not
promise a password unlocks it. `pdf_security` reports readability under the
credentials supplied to that call (with `permissions is None` on an encrypted
report flagging that no password can unlock it in this build), not whether
another password will recover the document. The `/P` permissions are advisory:
the PDF format
never enforces them; enforce them in your product if your threat model
cares.

## 8. Office, ODF, and HTML: structure without coordinates

DOCX, XLSX, PPTX, ODF (ODT/ODS/ODP), and HTML have no per-block page geometry,
and none is invented:

```python
from tors.documents import DocxStructure, XlsxStructure, document_structure

docx = document_structure("report.docx")
assert isinstance(docx.payload, DocxStructure)
headings = [b for b in docx.payload.blocks if b.kind == "heading"]  # level, text, section

xlsx = document_structure("workbook.xlsx")
assert isinstance(xlsx.payload, XlsxStructure)
sheet = xlsx.payload.sheets[0]                                      # name, state, used_range
b3 = next(c for c in sheet.cells if c.ref == "B3")                  # type, value, formula, has_cached_value
```

The heading levels follow `outlineLvl` and the style chain (clamped 1-6, raw
outline level alongside); list membership comes from the effective
properties; XLSX cells carry typed values plus formula text and cached value
when both exist; HTML returns the heading/link/image/table structure its
parser collects; PPTX returns its slides, flattened shapes, paragraphs,
tables, notes, comments, and picture metadata; ODF returns its text blocks,
sheets with typed cell values, and presentation pages (with notes and
comments) from the crate's own streaming `content.xml` reader. Refused
formats (PDF, RTF, EPUB, CSV) refuse for
every backend — PDF points back at `page_layout`/`page_tables`.

## The rules, in one place

- Coordinates are **points, bottom-left origin, y-up**, in the space the
  render shows (rotation and crop applied; `rotation` names the turn —
  never rotate twice).
- Text boxes are em-boxes from the baseline; `rotation_degrees != 0` means
  approximate — not a highlight box; vertical writing is a known gap.
- `page_layout`'s text is its own stream: ground in it, not in the markdown.
- Image boxes are unclipped; the page box is the clip.
- `None` coordinates mean "exists, declares no box" — never guess a Letter
  or A4, and never drop the unit.
- Values are f32; expect ~1e-4 pt quantization.
