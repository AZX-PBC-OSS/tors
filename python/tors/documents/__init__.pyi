"""The documents-extraction surface's typed shim stub: the API the
`tors-documents` payload wheel provides, mirrored standalone (see
tors/documents/__init__.py for the shim's runtime re-export and install
hint).

Deliberately not a `from tors_documents import ...` re-export, even
though the runtime shim does exactly that: base-only installs (``pip
install tors`` without the extra) still ship this stub, and a type check
on a base-only environment must resolve `tors.documents.Format` and the
typed signatures: an import of the absent payload wheel would error on
every name instead, making the stub useless exactly where it is the only
documentation of the optional surface. The cost is duplication with
tors_documents/__init__.pyi, which stays the source of truth: keep this
mirror in lockstep with it (drift here is a stub bug, not a behavior
change; the runtime surface is the payload's either way)."""

from __future__ import annotations

import os
from collections.abc import Sequence
from enum import StrEnum
from typing import Literal

__version__: str
"""The payload wheel's version, re-exported from ``tors_documents``: the
shim bakes none of its own, and release-please bumps both wheels together
so they cannot drift apart. Runtime nuance: the re-export exists only
where the payload is installed (a base-only install refuses the whole
module with the install hint), so a base-only type check resolves this
declaration without a runtime behind it."""

HTML_BOILERPLATE_TAGS: tuple[str, ...]
"""The canonical HTML boilerplate element set for ``exclude_tags=``: the
chrome a web page wraps around its own content (navigation, sidebars,
footers) plus the inert/scripting blocks. Excluding an element drops it with
every descendant, so one call turns a fetched page into its article text."""

class Backend(StrEnum):
    """The engine selector: ``AUTO`` routes by the measured table,
    ``OXIDE``/``ANYDOC`` force one engine and raise on a format it cannot
    read, never a silent fallback. Members are their accepted strings, so
    ``backend="auto"`` and ``backend=Backend.AUTO`` are the same call. On
    the geometry surfaces (``page_geometry``/``page_layout``) ``AUTO``
    and ``OXIDE`` are additionally identical for every format (the
    geometry lane is a property of the format, not a choice), and the
    no-geometry formats (html/csv/rtf/epub/odt/ods/odp/msg/vtt/srt) answer the same
    single entry on every backend — ``ANYDOC`` included, with otherwise
    valid arguments: no engine runs there, so no backend is capability-refused
    and nothing is fallen back. The ``password=`` and ``max_pages=``
    applicability refusals still run (documented divergences from this enum's
    conversion contract)."""

    AUTO = "auto"
    OXIDE = "oxide"
    ANYDOC = "anydoc"

class Format(StrEnum):
    """The format vocabulary: the ``format=`` names, the resolved-format
    values, and ``sniff``'s answers. Members ARE their strings, so plain
    strings the Rust validator accepts (container variants like
    ``docm``/``xlsm``/``ppsx``, and ``tsv`` as an input name) keep working
    without enum churn. ``tsv`` maps onto the csv kind: it is an accepted
    INPUT name, never a resolved or sniffed one (those report ``csv``).
    ``msg`` is the Outlook message engine this wheel ships itself: both an
    accepted ``format=`` name and a resolved/sniffed one. ``vtt`` and
    ``srt`` are the transcript wire names (``webvtt`` is an accepted
    ``format=`` alias for ``vtt``)."""

    PDF = "pdf"
    HTML = "html"
    DOC = "doc"
    DOCX = "docx"
    XLS = "xls"
    XLSX = "xlsx"
    PPT = "ppt"
    PPTX = "pptx"
    RTF = "rtf"
    ODT = "odt"
    ODS = "ods"
    ODP = "odp"
    EPUB = "epub"
    CSV = "csv"
    TSV = "tsv"
    MSG = "msg"
    VTT = "vtt"
    SRT = "srt"

class PageKind(StrEnum):
    """One page's ``pdf_classify`` verdict. ``EMPTY`` is distinct from
    ``SCANNED``: a blank page is neither extractable nor an image to
    recover, and ``pages_needing_ocr`` deliberately excludes it."""

    TEXT = "text"
    SCANNED = "scanned"
    IMAGE_TEXT = "image_text"
    MIXED = "mixed"
    EMPTY = "empty"

class NeedsOcrError(ValueError):
    """A PDF's scanned/image-only pages, which no local engine can read:
    route the document to an OCR stage. Raised by the anydoc backend's PDF
    lane (``backend="anydoc"``); the auto/oxide pdf_oxide lane returns
    empty output for scanned pages instead, leaving the routing decision
    to ``pdf_classify``/``pdf_extract``."""

    pages: list[int]
    """The 0-based page indices needing OCR: the same convention as
    ``pages=`` and ``pages_needing_ocr``."""
    page_count: int

class ColumnLayout:
    """One page's structural column evidence: the text flows the page's
    geometry shows, reported on both ``PageClassification.columns`` and
    ``PageLayout.columns`` (the native frozen pyclass exposed directly; ``==``
    is structural across all six fields). ``None``, never an instance, wherever
    the detector cannot determine the structure: a page rotation that is not a
    quarter turn, a non-cardinal, mirrored, or vertically written body run,
    overlapping orientation frames or more than one substantial orientation
    frame, a sideways two-column flow, sub-floor or ambiguous gutters, a dense
    multi-column prose grid, a table wider than sixteen columns, a multi-column
    block that no table rule verifies, an ambiguous wrapped alignment,
    non-finite or degenerate geometry, a page below the evidence floor, and
    every non-PDF ``page_layout`` row. A page declared ``/Rotate 90|180|270``
    and a run at a cardinal content angle read in their own upright frame, so
    ``gutter`` is always render-space x: a half-turned reading frame's gutter
    is mirrored into render x and its two column counts swap sides, text whose
    reading frame is a quarter turn (``90``/``270``) from the display reads as
    one flow (``column_count == 1``, ``gutter = None``), and a
    ``/Rotate 90|270`` page whose content is turned to match reads upright in
    display space and supports two columns with a render-x gutter."""
    @property
    def column_count(self) -> int:
        """The number of text flows: ``1`` or ``2`` in this version."""
    @property
    def gutter(self) -> tuple[float, float] | None:
        """The gutter corridor ``(x0, x1)`` in render-space points; ``None``
        exactly when ``column_count == 1``."""
    @property
    def left_line_count(self) -> int:
        """The emitted visual lines of a single-column page (including any
        full-width heading or banner lines, rebuilt table record lines, and the
        lines of any minor orientation frame), or the render-left lines of a
        two-column page."""
    @property
    def right_line_count(self) -> int:
        """``0`` on a single-column page, or the render-right rows of a
        two-column page. On a half-turned page the reading-left column is
        the render-right one, so the two counts are swapped while the
        reading order still emits the reading-left column first."""
    @property
    def vertical_overlap_ratio(self) -> float | None:
        """How far the two columns' vertical extents overlap, clamped to
        ``[0.0, 1.0]``; ``None`` exactly when ``column_count == 1``."""
    @property
    def crossing_ratio(self) -> float | None:
        """The share of the page's alphabetic scalars outside the two body
        flows, including crossing rows, table bands, and minor orientation
        frames, ``[0.0, 1.0]``; ``None`` exactly when
        ``column_count == 1``."""

class PageClassification:
    """One page's ``pdf_classify`` verdict and supporting inspection signals:
    the native pyclass returned by ``PdfClassification.pages`` (exposed
    directly, lazily materialized as a fresh list on each ``.pages`` access;
    ``==`` is structural across all fourteen fields).

    Signal fields reflect ``pdf_oxide``'s best-effort ``gather_page_signals``
    pass: ``text_char_count`` is the Unicode scalar count of non-artifact
    native text, and ``gather_page_signals`` inspects embedded images to
    compute ``image_area_ratio``. That field is the decode-based measurement:
    an image whose codec or payload cannot be decoded contributes no area, so
    it is ``0.0`` when none of the page's rasters can be decoded, even though
    the page paints them. The verdict and
    ``reason`` therefore also read the page's drawn image boxes: a textless
    page the engine called ``"empty"`` whose MediaBox-clipped drawn raster box
    areas, summed over paints (including overlaps) and counting only images at
    least two pixels wide and tall, cover at least a hundredth of the page is
    reported as ``"scanned"`` with reason ``"no_text_layer_present"`` while
    ``image_area_ratio`` keeps reporting what the engine measured."""
    @property
    def page_index(self) -> int:
        """The 0-based page index."""
    @property
    def kind(self) -> str:
        """Per-page verdict string (``"text"``, ``"scanned"``,
        ``"image_text"``, ``"mixed"``, or ``"empty"``), comparing equal to
        ``PageKind`` enum members."""
    @property
    def reason(
        self,
    ) -> Literal[
        "ok",
        "native_text_high_confidence",
        "no_text_layer_present",
        "text_layer_below_threshold",
        "glyph_mapping_missing",
        "encrypted_no_extract_permission",
        "image_table_reconstructed",
        "image_table_no_structure",
        "chart_not_transcribed",
        "ocr_requested_but_unavailable",
        "ocr_low_confidence_fallback",
        "empty",
        "unrecognized",
    ]:
        """Machine-readable diagnostic reason for the verdict (frozen
        ``snake_case`` token from the closed 13-value diagnostic vocabulary,
        e.g. ``"native_text_high_confidence"``; ``"unrecognized"`` for any
        unknown future upstream diagnostic reason)."""
    @property
    def text_char_count(self) -> int:
        """Non-artifact Unicode scalar count from the native text layer."""
    @property
    def text_area_ratio(self) -> float:
        """Clamped ``[0.0, 1.0]`` ratio of native text-box area to page area."""
    @property
    def image_area_ratio(self) -> float:
        """Clamped ``[0.0, 1.0]`` ratio of summed CTM-transformed image area
        to page area."""
    @property
    def invisible_text_ratio(self) -> float:
        """Ratio ``[0.0, 1.0]`` of text-showing bytes drawn under PDF text
        rendering mode ``3 Tr`` (invisible OCR-sidecar text) to all
        text-showing bytes."""
    @property
    def garbled_ratio(self) -> float:
        """Ratio ``[0.0, 1.0]`` of replacement (``U+FFFD``), control, and
        private-use characters to total extracted text characters."""
    @property
    def vector_path_count(self) -> int:
        """Count of painted vector paths on the page."""
    @property
    def fragmented_word_ratio(self) -> float | None:
        """Ratio ``[0.0, 1.0]`` of words of two scalars or fewer to the page's
        word count: the broken-CMap signature, where every glyph arrives as its
        own "word". ``None`` below 8 words, and on any page where fewer than
        90% of the alphabetic scalars belong to a script with space-delimited
        words (Latin, Cyrillic, Greek, Arabic, Hebrew, Devanagari) — CJK, Thai,
        Lao, Khmer, Myanmar, Tibetan, unknown scripts — where the ratio
        measures tokenisation rather than extraction quality."""
    @property
    def consecutive_repeat_ratio(self) -> float | None:
        """Ratio ``[0.0, 1.0]`` of adjacent equal word pairs to the page's
        word count: the 2-column born-digital scramble signature. ``None``
        below 8 words. Script-agnostic: repeated tokens are evidence whatever
        the script."""
    @property
    def mean_word_length(self) -> float | None:
        """Mean length in alphabetic scalars of the page's plain words (edge
        punctuation trimmed; digit-bearing, identifier, path, URL, email, and
        hex-digest tokens excluded; combining diacritics carry no length, so
        NFC and NFD measure alike). ``None`` below 24 alphabetic scalars, and
        under the same supported-script share as
        ``fragmented_word_ratio``."""
    @property
    def run_together_ratio(self) -> float | None:
        """Ratio ``[0.0, 1.0]`` of the page's alphabetic scalars that sit in
        plain words of 20 scalars or more: a length heuristic for run-together
        (missing-word-space) text. Character-weighted, so one long token among
        short words reads far higher than its token share; legitimate long
        compound words in compounding languages (such as German, Dutch, or
        Finnish) can also trigger this heuristic. ``None`` under the same
        conditions as ``mean_word_length``."""
    @property
    def columns(self) -> ColumnLayout | None:
        """The page's structural column evidence; ``None`` when the detector
        cannot determine it. Additive evidence only: an unknown column
        structure is never a classification failure."""

class PdfClassification:
    """The ``pdf_classify`` result: the text-vs-image preflight's answer,
    with the routing rules (``has_text``/``image_only``) derived in the
    native getters, exactly once, and per-page inspection signals exposed
    lazily via ``pages``."""
    @property
    def page_count(self) -> int:
        """Pages in the document: the total physical count, independent of any
        ``pages=`` selection."""
    @property
    def page_kinds(self) -> list[PageKind]:
        """Every inspected page's verdict, in page order; under a ``pages=``
        selection this is aligned to ``pages``, not to ``page_count``."""
    @property
    def pages_needing_ocr(self) -> list[int]:
        """The 0-based physical indices of inspected pages needing OCR
        (``PageKind.SCANNED``, ``PageKind.IMAGE_TEXT``, and
        ``PageKind.MIXED``; blank pages are deliberately not listed because
        they are ``PageKind.EMPTY``). Under a ``pages=`` selection these can
        have gaps."""
    @property
    def has_text(self) -> bool:
        """At least one inspected page carries a usable text layer (under the
        default policy, extraction will yield something; with
        ``treat_invisible_text_as_scanned=True``, an invisible OCR sidecar
        reclassified as ``PageKind.SCANNED`` yields ``False`` even though
        ``pdf_extract`` still returns that sidecar text). Scoped to the
        inspected pages."""
    @property
    def image_only(self) -> bool:
        """Every inspected page is ``PageKind.SCANNED`` and there is at least
        one inspected page (under the default policy, nothing local can read
        these pages and they should be routed to an OCR stage; with
        ``treat_invisible_text_as_scanned=True``, an all-sidecar document
        reclassified as ``PageKind.SCANNED`` yields ``True`` even though
        ``pdf_extract`` still returns that sidecar text). Scoped to the
        inspected pages: a ``pages=`` subset of scans is image-only even when
        the rest of the document has text."""
    @property
    def pages(self) -> list[PageClassification]:
        """The inspected page classification verdicts and supporting
        inspection signals in 0-based physical page order: every physical page
        for a whole-document call, or the normalized ``pages=`` selection
        (materialized lazily as a fresh list on each access; bind
        ``pages = cls.pages`` once before indexed access in a loop to avoid
        repeated O(N) materialization)."""

class HtmlExtractResult:
    """One ``html_extract`` answer: the document's own ``<title>`` text
    (``None`` when it has none) and its boilerplate-stripped GFM markdown,
    both from one read of one HTML document — the native pyclass exposed
    directly (no re-typing wrapper: both fields are already the surface's
    types); ``==`` is structural (the two fields)."""
    @property
    def title(self) -> str | None:
        """The title, normalized as ``html_title`` normalizes it: nested
        markup stripped, entities decoded, C0 controls and DEL as spaces,
        whitespace collapsed."""
    @property
    def markdown(self) -> str:
        """The GFM markdown with every ``exclude_tags=`` element (and its
        nested descendants) dropped, and no YAML frontmatter."""

class HtmlLink:
    """One clickable HTML hyperlink (``<a>`` or ``<area>``) in document
    order, exposed as the native frozen pyclass: ``==`` is structural over
    all six fields and ``__repr__`` previews each text field."""
    @property
    def tag(self) -> Literal["a", "area"]:
        """``"a"`` or ``"area"``."""
    @property
    def text(self) -> str:
        """The normalized visible anchor text (``<area>`` uses the
        normalized ``alt`` attribute, or ``""`` when absent)."""
    @property
    def href(self) -> str:
        """The raw tokenizer-decoded ``href`` attribute, never trimmed,
        re-escaped, or canonicalized."""
    @property
    def resolved_href(self) -> str | None:
        """The WHATWG-resolved URL when resolution succeeds and the scheme
        is ``http``, ``https``, ``mailto``, or ``tel``; ``None`` for
        disallowed schemes, unusable relative URLs, and any truncated or
        over-budget URL."""
    @property
    def rel(self) -> str | None:
        """The raw decoded ``rel`` attribute, or ``None`` when absent."""
    @property
    def title(self) -> str | None:
        """The raw decoded ``title`` attribute, or ``None`` when absent."""

class HtmlLinksResult:
    """One ``html_links`` answer: the admitted links, the effective base URL,
    and the truncation flags, exposed as the native frozen pyclass: ``==`` is
    structural over all four fields, and ``__repr__`` previews at most four
    links with 120-codepoint string previews."""
    @property
    def links(self) -> list[HtmlLink]:
        """The admitted links in document order, duplicates preserved
        verbatim."""
    @property
    def base_url(self) -> str | None:
        """The effective base URL, or ``None`` when no usable base exists."""
    @property
    def entries_truncated(self) -> bool:
        """True when the entry ceiling or the cumulative text budget omitted
        a link (or the links after it)."""
    @property
    def text_truncated(self) -> bool:
        """True when a metadata field was capped, an entry's text was omitted
        by the budget, or a resolved URL was truncated or over budget."""

class PageGeometry:
    """One ``page_geometry`` entry: a unit's declared render box, in
    points — the native pyclass exposed directly (no Python wrapper view:
    the deliberate deviation from the PdfClassification wrapper
    precedent, whose wrapper exists to re-type verdict strings a
    geometry entry has none of); ``==`` is structural (the four
    fields)."""
    @property
    def width_pt(self) -> float:
        """The unit's render width in points (positive, finite; the axes
        swapped for a 90/270 PDF rotation)."""
    @property
    def height_pt(self) -> float:
        """The unit's render height in points (the same law)."""
    @property
    def rotation(self) -> int:
        """The declared rotation, engine-normalized: {0, 90, 180, 270} on
        the PDF lane (a non-right-angle ``/Rotate`` reports 0), always 0
        on the office lanes."""
    @property
    def crop(self) -> tuple[float, float, float, float] | None:
        """The PDF page's declared CropBox reduced to the MediaBox (the
        effective crop: the intersection the engine's visible box stands
        on), normalized corners, the unrotated source frame, points —
        provenance for the extent, never re-applied, ``None`` unless a
        CropBox is declared AND it actually crops; ``None`` on every
        office lane."""

class PageLayout:
    """One ``page_layout`` entry: the unit's geometry plus its text
    spans, lines, and image boxes in the page's declared render space, and —
    on PDF pages whose column structure the detector can determine — the
    page's column evidence and visual reading order. The native pyclass is
    exposed directly (the ``PageGeometry`` deviation note applies to all six
    layout classes); ``==`` is structural (the eight fields). Provenance rides
    on the entry: ``format`` is the
    resolved format's vocabulary name (the ``to_markdown`` spelling),
    and it — not the entry's shape — tells you why
    ``spans``/``lines``/``images`` may be empty: an office row carries
    declared geometry with no text surfaces, while a blank/scanned PDF
    page looks identical in shape on the pdf lane."""
    @property
    def page_index(self) -> int:
        """The 0-based page (or section/slide/worksheet index) this entry
        describes — mandatory on every entry: the ``pages=``
        normalization reorders."""
    @property
    def format(self) -> str:
        """The resolved format's vocabulary name (the ``to_markdown``
        spelling, the container-aware ``xls``/``xlsx`` case included):
        the entry's provenance marker. It — not the entry's shape —
        tells you why ``spans``/``lines``/``images`` may be empty: an
        office row carries declared geometry with no text surfaces; a
        blank or scanned PDF page looks identical. Every entry of one
        call carries the same name."""
    @property
    def geometry(self) -> PageGeometry | None:
        """The unit's declared render box (the ``page_geometry`` entry):
        ``None`` on a PDF page whose resolved extent is
        non-positive/non-finite (such as ``/MediaBox [0 0 0 0]``) or on
        a no-geometry/undeclared office unit — then the layout lists are
        empty too (no frame, no boxes). PDF page-frame errors surfaced by
        ``pdf_oxide`` fail closed with ``ValueError``."""
    @property
    def spans(self) -> list[TextSpan]:
        """The unit's text spans, reading order (PDF pages only; office
        units carry empty lists — no office engine exposes text
        boxes; the entry's ``format`` field is the provenance that tells
        the office case from a blank/scanned PDF page). The engine's own
        order, untouched: ``TextChar.span_index`` indexes into this list
        exactly as ``page_text_chars`` reports it, and ``visual_order`` gives
        these spans the page's visual reading order."""
    @property
    def lines(self) -> list[TextLine]:
        """The unit's text lines, reading order, words nested (PDF pages
        only; office units carry empty lists — the entry's ``format``
        field is the provenance the class docstring points at)."""
    @property
    def images(self) -> list[ImageBox]:
        """The unit's image boxes, paint order (PDF pages only). Never
        visibility-filtered: an image wholly outside the visible box is
        still returned with out-of-range coordinates — the consumer
        clips to the page box."""
    @property
    def columns(self) -> ColumnLayout | None:
        """The page's structural column evidence, or ``None`` when the
        detector cannot determine it — the same verdict
        ``PageClassification.columns`` reports for the same page."""
    @property
    def visual_order(self) -> list[int] | None:
        """A full permutation of ``0..len(spans)`` in visual reading order,
        ``None`` exactly when ``columns`` is ``None``:
        ``pdf_page_text(layout="visual")`` renders ``spans[i]`` in this order.
        Every index appears exactly once."""

class TextSpan:
    """One ``page_layout`` text span: a run's text, its box, and the
    font/style evidence; ``==`` is structural (the eight fields)."""
    @property
    def text(self) -> str:
        """The run's text."""
    @property
    def bbox(self) -> tuple[float, float, float, float]:
        """The run's box, ``(x, y, w, h)``: points, bottom-left origin of
        the page's render space; y is the box's bottom edge; for text the
        bottom edge is the glyph baseline and the box extends one
        font-size upward (em-box; descenders may extend below). Boxes are
        unclipped; the page box is the consumer's clip. Coordinates are
        single-precision f32; expect ~1e-4 pt quantization."""
    @property
    def font_size(self) -> float:
        """The run's font size in points (the em-box's height)."""
    @property
    def font_name(self) -> str:
        """The run's font name."""
    @property
    def is_bold(self) -> bool:
        """Bold evidence."""
    @property
    def is_italic(self) -> bool:
        """Italic evidence."""
    @property
    def rotation_degrees(self) -> float:
        """The run's own content rotation in degrees — non-zero means
        the box is the engine's flattened approximation and MUST NOT be
        used as a highlight box (transposed or mis-anchored at every
        non-zero content rotation, on any page; the line box degrades to
        a square on a rotated page): carried honestly, not re-derived.
        Verified NOT to cover vertical writing (verified against
        pdf_oxide 0.3.78): a WMode-1 run (tategaki — a Type0 font whose
        ``/Encoding`` CMap name ends in ``-V``, e.g. ``/Identity-V``)
        carries ``rotation_degrees == 0`` — the angle is the text
        matrix's, the writing mode plays no part in it — while its box
        is the flattened fiction at its worst: measured, a 24pt 2-glyph
        run at (300, 700) reports ``(300, 700, -48, 24)`` (the vertical
        advance flattened onto x as a NEGATIVE width) where the true ink
        is a column at ``(300, 652, 24, 72)`` with zero overlap, and the
        line surface reports the REVERSED text ("BA" for "AB"). A
        highlight box for text that may be vertical writing cannot be
        validated by this flag alone."""
    @property
    def is_artifact(self) -> bool:
        """The engine's artifact stamp: true for marked content the PDF
        declares with a typed ``/Artifact <<…>> BDC`` whose ``/Type`` or
        ``/Subtype`` the engine recognizes, and for spans its
        running-artifact heuristics mark as pagination chrome
        (``Pagination(Other)``) or standalone page numbers
        (``Pagination(PageNumber)``). A bare ``/Artifact BMC`` and unrecognized
        types contribute no declared stamp, but their spans can still carry a
        heuristic stamp. So ``is_artifact == false`` is NOT evidence of body text, and
        ``is_artifact == true`` is not proof of furniture: the
        ``visual``/``paragraphs`` text layouts keep ``Pagination(Other)``
        in geometric order and read every other stamped run last."""

class Word:
    """One word inside a ``TextLine`` (``page_layout``
    ``lines[].words``): the text and its box; ``==`` is structural (both
    fields)."""
    @property
    def text(self) -> str:
        """The word's text."""
    @property
    def bbox(self) -> tuple[float, float, float, float]:
        """The word's box, ``(x, y, w, h)``: points, bottom-left origin
        of the page's render space; y is the box's bottom edge; for text
        the bottom edge is the glyph baseline and the box extends one
        font-size upward (em-box; descenders may extend below). Boxes are
        unclipped; the page box is the consumer's clip. Coordinates are
        single-precision f32; expect ~1e-4 pt quantization."""

class TextLine:
    """One ``page_layout`` text line: the engine's own line (its word
    clustering is the engine's, never re-implemented downstream); ``==``
    is structural (the three fields — the words included). The join law:
    the line's text is its words' texts joined with single spaces, and
    every word's box is inside the line's box."""
    @property
    def text(self) -> str:
        """The line's text (the engine's join of its words)."""
    @property
    def bbox(self) -> tuple[float, float, float, float]:
        """The line's box, ``(x, y, w, h)``: points, bottom-left origin
        of the page's render space; y is the box's bottom edge; for text
        the bottom edge is the glyph baseline and the box extends one
        font-size upward (em-box; descenders may extend below). Boxes are
        unclipped; the page box is the consumer's clip. Coordinates are
        single-precision f32; expect ~1e-4 pt quantization."""
    @property
    def words(self) -> list[Word]:
        """The line's words, in reading order."""

class ImageBox:
    """One ``page_layout`` image box: an image draw's placement, from the
    engine's image HANDLES (no decode, no silent small-image filter, no
    swallowed errors); ``==`` is structural (the five fields)."""
    @property
    def bbox(self) -> tuple[float, float, float, float]:
        """The image's axis-aligned box, ``(x, y, w, h)``: points,
        bottom-left origin of the page's render space; y is the box's
        bottom edge; for text the bottom edge is the glyph baseline and
        the box extends one font-size upward (em-box; descenders may
        extend below). Boxes are unclipped; the page box is the
        consumer's clip. Coordinates are single-precision f32; expect
        ~1e-4 pt quantization. Image boxes are never visibility-filtered (the
        engine's 2 pt drop law is the TEXT walk's): an image wholly
        outside the visible box is still returned with out-of-range
        coordinates — the consumer clips to the page box, and never
        reads "image present" as "image visible"."""
    @property
    def width_px(self) -> int:
        """The image's pixel width."""
    @property
    def height_px(self) -> int:
        """The image's pixel height."""
    @property
    def rotation_degrees(self) -> float:
        """The CTM's rotation angle in degrees, ``atan2``-normalized to
        ``[0, 360)`` — not restricted to right angles (a sheared or
        arbitrarily-rotated CTM reports e.g. ``45.0``; a mirrored CTM
        ``180.0``): the bbox is always the axis-aligned bound of the
        transformed unit square."""
    @property
    def paint_order(self) -> int:
        """Page-local identity/z-order: the image's index among the
        page's painted images, in content-stream order."""

class PageTables:
    """One ``page_tables`` entry: the page's geometry plus its detected
    tables, per-cell boxes in the page's declared render space — the
    native pyclass exposed directly (the ``PageGeometry`` deviation note
    applies to all four tables classes); ``==`` is structural (the five
    fields). Provenance rides on the entry: ``format`` is the resolved
    format's vocabulary name, and it — not the entry's shape — tells you
    why ``tables`` may be empty: on an OFFICE row ``tables: []`` is the
    per-format capability statement (tables are PDF-only in v1), so
    ``format`` marks "unsupported here", not "no tables"; on the pdf
    lane ``tables: []`` with ``tables_refused`` false means "no tables /
    table extraction failed after a readable path walk" (deliberately
    indistinguishable)."""
    @property
    def page_index(self) -> int:
        """The 0-based page this entry describes — mandatory on every
        entry: the ``pages=`` normalization reorders."""
    @property
    def format(self) -> str:
        """The resolved format's vocabulary name (the ``to_markdown``
        spelling, the container-aware ``xls``/``xlsx`` case included):
        the entry's provenance marker — on an office row it is what
        marks ``tables: []`` as "unsupported here" rather than "no
        tables". Every entry of one call carries the same name."""
    @property
    def geometry(self) -> PageGeometry | None:
        """The page's declared render box (the ``page_geometry`` entry):
        ``None`` where the page's box cannot be read or declares no
        positive extent — then ``tables`` is empty too (no frame to map
        into). THE READING RULE for refusals: rotation 0 excludes frame
        incoherence (``/Rotate`` vs the drawn content); the edge cap and
        an unreadable path walk can occur at any rotation."""
    @property
    def tables(self) -> list[Table]:
        """The page's detected tables (PDF pages only; office units carry
        empty lists — tables are PDF-only in v1, the entry's ``format``
        field is the marker; a no-tables page or a table-extraction failure
        after a readable path walk is the same empty shape with
        ``tables_refused`` false)."""
    @property
    def tables_refused(self) -> bool:
        """TRUE iff this surface deliberately declined to serve a page
        whose inputs indicate possible table content: the
        frame-incoherent ``/Rotate`` classes (the detector's text and
        ruling inputs disagree about the frame there — notably /Rotate
        180 with ruled tables), the table-primitive edge cap (a page
        with more than the markdown lane's own 1500-primitive bail-out),
        or an unreadable path walk. FALSE for no-tables pages, for
        table-extraction failures after a readable path walk (unknowable -
        ``tables: []`` stays indistinguishable from a no-tables page by design),
        and on office
        rows (their marker is ``format``). Reading rule: rotation 0
        excludes frame incoherence; the edge cap and an unreadable path
        walk can occur at any rotation."""

class Table:
    """One detected table (``PageTables.tables[]``): the engine's grid;
    ``==`` is structural (the four fields)."""
    @property
    def rows(self) -> list[Row]:
        """The grid's rows, the engine's order (branch-deterministic,
        never re-sorted: a vertical merge emits its merged groups
        bottom-group-first, the cluster path top-first)."""
    @property
    def has_header(self) -> bool:
        """Whether the engine found a header section (boldness/font-size
        heuristics; ALWAYS false on the intersection branch — the pinned
        engine limitation)."""
    @property
    def col_count(self) -> int:
        """The engine's grid column count. Rows may be shorter under
        merges (see ``Row.cells``): a consumer lays cells out by walking
        ``colspan``, never by ``cells[i]``-as-column-i."""
    @property
    def bbox(self) -> tuple[float, float, float, float] | None:
        """The table's box, ``(x, y, w, h)``: points, bottom-left origin
        of the page's render space, y-up — the ENGINE's own union (cell
        boxes on the intersection branch, member spans on the other
        branches, the cluster grid's line-extent × row-extent, the two
        prior boxes after a vertical merge), never re-derived from the
        cells here. Some on every table the engine returns; NOT the
        table's ink extent — it includes empty grid cells. The box is
        unclipped: it can lie outside the page box, and the page box is
        the consumer's clip. Coordinates are single-precision f32;
        expect ~1e-4 pt quantization."""

class Row:
    """One row in a ``Table`` (``Table.rows[]``); ``==`` is structural
    (both fields)."""
    @property
    def cells(self) -> list[Cell]:
        """The row's cells, grid order. ``len`` may be LESS than the
        table's ``col_count`` when a colspan/rowspan merge covers cells
        (the cluster-branch merge): lay cells out by walking
        ``colspan``, never by ``cells[i]``-as-column-i."""
    @property
    def is_header(self) -> bool:
        """Whether the engine judged this row a header row
        (boldness/font-size heuristics; ALWAYS false on the intersection
        branch — the pinned engine limitation)."""

class Cell:
    """One cell in a ``Row`` (``Row.cells[]``): the cell's text, its
    box, and the merge spans; ``==`` is structural (the four fields)."""
    @property
    def text(self) -> str:
        """The cell's text (verbatim; an empty cell is ``""``)."""
    @property
    def bbox(self) -> tuple[float, float, float, float] | None:
        """The cell's box, ``(x, y, w, h)``: points, bottom-left origin
        of the page's render space, y-up. Its regime is the engine's,
        per branch (never re-normalized): intersection-branch cells are
        RULING rectangles (always Some, empty cells included);
        cluster/band/text cells are span unions (None when empty); a
        vertical merge pads merged rows with None cells inside an
        otherwise ruling-rect table. GEOMETRY, not ownership: an empty
        cell's box is declared grid geometry, not a claim on the text
        inside it — do not subtract cell boxes from other surfaces'
        text. Boxes are unclipped — a cell box may lie outside the page
        box (ruling lines are not crop-filtered; the TEXT side is, so a
        grid can lose enough cells to vanish) — the page box is the
        consumer's clip, and "cell box present" is never "cell is
        visible". Coordinates are single-precision f32; expect ~1e-4 pt
        quantization."""
    @property
    def colspan(self) -> int:
        """The column span (the engine's; 1 unless a merge covers this
        cell)."""
    @property
    def rowspan(self) -> int:
        """The row span (the engine's; 1 unless a merge covers this
        cell)."""

class PageImagesData:
    """One ``page_images`` entry: the page's image metadata, and — only
    where ``decode`` asked and the decode succeeded — the bytes; ``==``
    is structural (the four fields). Provenance rides on the entry:
    ``format`` is the resolved format's vocabulary name, and on an OFFICE
    row ``images: []`` is the per-format capability statement (this surface
    serves PDF page images only; XML OOXML embedded-image placements are
    served by ``document_images``), the ``format`` field the marker."""
    @property
    def page_index(self) -> int:
        """The 0-based page this entry describes — mandatory on every
        entry: the ``pages=`` normalization reorders."""
    @property
    def format(self) -> str:
        """The resolved format's vocabulary name: the entry's provenance
        marker."""
    @property
    def geometry(self) -> PageGeometry | None:
        """The page's declared render box (the ``page_geometry``
        entry): ``None`` where the page's box cannot be read or declares
        no positive extent — the images are STILL enumerated (the bytes
        must not drop for a frame reason), their ``bbox`` None."""
    @property
    def images(self) -> list[PageImageEntry]:
        """The page's images, paint order — the same order
        ``page_layout``'s ``images`` lists (same enumeration, same
        transform)."""

class PageImageEntry:
    """One image (``PageImagesData.images[]``): the handle's evidence
    always, the bytes only under opt-in decode; ``==`` is structural
    (all thirteen fields)."""
    @property
    def bbox(self) -> tuple[float, float, float, float] | None:
        """The image's axis-aligned box, ``(x, y, w, h)``: points,
        bottom-left origin of the page's render space — the same mapped
        box ``page_layout``'s ``ImageBox`` carries. ``None`` when the
        page's box cannot be read (no frame to map into — the bytes are
        still served)."""
    @property
    def width_px(self) -> int:
        """The image's pixel width (the DICTIONARY's /Width — the
        decoded buffer's own dims ride ``data``)."""
    @property
    def height_px(self) -> int:
        """The image's pixel height (the dictionary's)."""
    @property
    def rotation_degrees(self) -> float:
        """The CTM's rotation angle in degrees, ``atan2``-normalized to
        ``[0, 360)`` — evidence, not an instruction."""
    @property
    def paint_order(self) -> int:
        """Page-local identity/z-order, in content-stream order — pairs
        with ``page_layout``'s ``images[paint_order]`` (the two surfaces
        are separate opens: a changed file between the calls breaks the
        pairing)."""
    @property
    def color_space(self) -> str:
        """The resolved color space, spelled: ``"DeviceGray" |
        "DeviceRGB" | "DeviceCMYK" | "Indexed" | "CalGray" | "CalRGB" |
        "Lab" | "ICCBased(n)" | "Separation" | "DeviceN" | "Pattern"``."""
    @property
    def color_space_declared(self) -> bool:
        """Whether the resolved color space is engine-verified: the
        engine falls back to ``DeviceRGB`` when a dictionary's
        /ColorSpace is absent or unparseable (and decode() then fails on
        that same dictionary), so a ``DeviceRGB`` entry whose decode was
        not attempted and successful reads ``False`` (the guess,
        marked); ``True`` for any space the fallback cannot produce, and
        for a decode that succeeded."""
    @property
    def indexed_base(self) -> str | None:
        """For an Indexed image, the de-indexed base space's name; None
        otherwise."""
    @property
    def bits_per_component(self) -> int:
        """/BitsPerComponent — the DICTIONARY's value; the decoded
        buffer's own depth rides ``data`` (a consumer computing a stride
        from this field's 16 would read an 8-bit buffer)."""
    @property
    def byte_size_compressed(self) -> int:
        """/Length — the compressed stream's size in bytes (an inline
        image's: the stored bytes between ID/EI)."""
    @property
    def filters(self) -> list[str]:
        """The filter chain, outermost first, spelled
        (``"FlateDecode"``, …); an unlisted filter keeps its raw PDF
        name."""
    @property
    def is_inline(self) -> bool:
        """Inline (BI/ID/EI) vs an XObject Do."""
    @property
    def data(self) -> ImageBytes:
        """The decode result — the ALWAYS-PRESENT four-arm sum:
        ``kind`` is ``"not_requested" | "container" | "raw" | "error"``
        and every other getter is None unless ``kind`` names it."""

class ImageBytes:
    """The opt-in decode result (``PageImageEntry.data``): the
    always-present four-arm sum; ``==`` is structural (the whole arm).
    Every arm getter is None unless ``kind`` names it — "no bytes" is
    never two different things."""
    @property
    def kind(self) -> str:
        """``"not_requested"`` (no decode asked, or a containers-only
        selection left this image out — the entry's ``filters`` say
        which), ``"container"`` (the container bytes: the engine's
        decode() passthrough — decryption included), ``"raw"``
        (decoded samples that describe themselves), or ``"error"`` (a
        typed refusal: decode, unsupported, or size cap)."""
    @property
    def bytes(self) -> bytes | None:
        """The container bytes — None unless ``kind == "container"``."""
    @property
    def container(self) -> str | None:
        """What the container bytes are: ``"jpeg" | "jp2" |
        "j2k_codestream"`` — None unless ``kind == "container"``."""
    @property
    def pixels(self) -> bytes | None:
        """The sample bytes — None unless ``kind == "raw"``."""
    @property
    def width_px(self) -> int | None:
        """The decoded buffer's width — None unless ``kind == "raw"``."""
    @property
    def height_px(self) -> int | None:
        """The decoded buffer's height — None unless ``kind == "raw"``."""
    @property
    def components(self) -> int | None:
        """The decoded buffer's component count (the Indexed case names
        the base's — the expansion's stride; the engine's ``DeviceN``
        answer is its parser's flat 4 even when the real ink count
        differs — the buffer LENGTH is the truth there) — None unless
        ``kind == "raw"``."""
    @property
    def bpc(self) -> int | None:
        """The decoded buffer's bits per component (8 whenever a
        transform rewrote the samples; the dictionary's own value when
        the buffer stayed packed — CCITT, Lab, a non-1/3/4-component
        space) — None unless ``kind == "raw"``."""
    @property
    def pixel_format(self) -> str | None:
        """The engine's display tag for the buffer: ``"rgb" |
        "grayscale" | "cmyk"`` — a tag that can LIE about the stride
        (Lab → ``"rgb"`` over Lab samples; an ``ICCBased(2)`` →
        ``"rgb"`` over a packed 2-component buffer): ``components``/
        ``bpc`` are the honest stride. None unless ``kind == "raw"``."""
    @property
    def samples_are_raw(self) -> bool | None:
        """Whether the samples are still the values the image
        dictionary's own entries are expressed in — ``True`` is the
        COMMON case (an 8-bpc image with no non-default /Decode in a
        1/3/4-component space keeps it; it means "nothing transformed
        this buffer", never "undecoded"). None unless ``kind ==
        "raw"``."""
    @property
    def decode_folded_in(self) -> bool | None:
        """Whether a non-default ``/Decode`` array is already mapped
        into the samples — strictly narrower than ``not
        samples_are_raw``: a consumer that applies ``/Decode`` itself
        (separation-plate routing) must read this one. None unless
        ``kind == "raw"``."""
    @property
    def icc(self) -> bool | None:
        """Whether an ICC profile rode the decode — NAME-ONLY: the
        profile's bytes are deliberately not carried (they can be
        hundreds of KiB and are shared per document); the space is named
        by the entry's ``color_space``/``indexed_base``. None unless
        ``kind == "raw"``."""
    @property
    def ccitt(self) -> tuple[int, int, int | None, bool, bool, bool, bool] | None:
        """The CCITT parameters the packed codestream cannot be decoded
        without (the packed stream is served VERBATIM — the consumer has
        no PDF to read /DecodeParms from): the tuple ``(k, columns,
        rows, black_is_1, end_of_line, encoded_byte_align,
        end_of_block)`` — all seven fields the engine carries; ``rows``
        is None when undeclared. None for every non-CCITT image and
        unless ``kind == "raw"``."""
    @property
    def error_kind(self) -> str | None:
        """Why the decode failed: ``"decode"`` (the engine's decode()
        failed — the message is its Display), ``"unsupported"`` (a
        filter this build cannot decode — retrying cannot fix it; the
        message is the engine's feature-naming string verbatim on the
        shipped build), or ``"size_cap"`` (this seam's ceiling - the
        chain-aware estimate refuses before decoding, while an
        actual-byte ceiling refuses after decode and before
        serving/cloning; see ``scope``). None unless ``kind ==
        "error"``."""
    @property
    def message(self) -> str | None:
        """The failure's message — None unless ``kind == "error"``."""
    @property
    def scope(self) -> str | None:
        """Which ceiling fired: ``"image"`` (the image's own estimate
        or actual size over the per-image cap) or ``"call"`` (the
        cumulative budget the image would push past) - None unless
        ``error_kind == "size_cap"``."""
    @property
    def limit_bytes(self) -> int | None:
        """The ceiling that fired, in bytes — None unless ``error_kind
        == "size_cap"``."""
    @property
    def needed_bytes(self) -> int | None:
        """The bytes the work needed (the image's own estimate OR ACTUAL
        size, whichever check fired; the call's cumulative total had the
        image been served) - None unless
        ``error_kind == "size_cap"``."""

class PageCharsData:
    """One ``page_text_chars`` entry: the page's chars from the cached
    span parse, reading order; ``==`` is structural (the four fields)."""
    @property
    def page_index(self) -> int:
        """The 0-based page this entry describes — mandatory on every
        entry: the ``pages=`` normalization reorders."""
    @property
    def format(self) -> str:
        """The resolved format's vocabulary name: the entry's provenance
        marker — on an office row ``chars: []`` is the per-format
        capability statement (chars are PDF-only in v1), not "no
        text"."""
    @property
    def geometry(self) -> PageGeometry | None:
        """The page's declared render box (the ``page_geometry``
        entry): ``None`` where the page's box cannot be read or declares
        no positive extent — then ``chars`` is empty too (no frame to
        map into)."""
    @property
    def chars(self) -> list[TextChar]:
        """The page's chars, reading order (span order × in-span
        order)."""

class TextChar:
    """One character (``PageCharsData.chars[]``): the advance box from
    the baseline, in the page's render space — the per-char extension of
    the span surface's em-box law; ``==`` is structural (all six
    fields)."""
    @property
    def char(self) -> str:
        """The character (one Unicode scalar — Python string indices are
        code points, so ``spans[s].text[i:j]`` slicing aligns with
        ``index_in_span``)."""
    @property
    def bbox(self) -> tuple[float, float, float, float]:
        """``(x, y, w, h)``: points, bottom-left origin of the page's
        render space; **y is the BASELINE** — the box extends one
        font-size upward (the em-box law; descenders hang BELOW the
        box's bottom edge), h is the span's font size, w the char's
        advance. Boxes are unclipped; the page box is the consumer's
        clip."""
    @property
    def span_index(self) -> int:
        """The owning span's index in ``page_layout``'s ``spans`` list
        for this page — the join law makes ``"".join(chars' char) ==
        spans[span_index].text`` EXACTLY."""
    @property
    def index_in_span(self) -> int:
        """The char's index WITHIN its span, in code points — chars
        ``[i, j)`` of span s ground the substring ``spans[s].text[i:j]``
        (their union box). The WHOLE-span box is the span's own mapped
        box, never the char union."""
    @property
    def wmode(self) -> int:
        """The span's writing mode: 0 horizontal, 1 vertical. The
        WMode-1 honesty field — a vertical run's char boxes are the
        engine's flattened fiction (displaced one advance LEFT of their
        origins, stacked along x, measured): a consumer may not pretend
        ``wmode == 1`` chars are highlight-able."""
    @property
    def x_measured(self) -> bool:
        """How the char's x was derived — SPAN-CONSTANT: ``True`` = the
        engine's measured origins (drift ≈ the 0.5 pt tolerance +
        sub-point interpolation); ``False`` = the prefix-sum/uniform arm
        (the TJ-kerning drift class, bounded only by measurement; the
        analytic bound is ``|Σ TJ adjustments before i| ×
        font_size/1000`` pt). A highlight box built from
        ``x_measured: False`` chars is APPROXIMATE."""

class PdfSecurity:
    """The ``pdf_security`` answer: the four security fields the reading
    rule composes (``readable = !encrypted ||
    unlocked_with_supplied_password || owner_password_only``); exposed
    directly (no Python wrapper view: the fields are bools and an
    optional ``PdfPermissions``, nothing to re-type — the
    ``PageGeometry`` deviation note applies); ``==`` is structural (the
    four fields)."""
    @property
    def encrypted(self) -> bool:
        """The document carries an ``/Encrypt`` entry (handler present,
        or the trailer names one) — before and regardless of any
        authentication."""
    @property
    def unlocked_with_supplied_password(self) -> bool:
        """The content was readable under the credentials THIS call
        held: the supplied password's result when one was given, else
        the empty-password open law (``password=None`` MEANS the
        implicit empty attempt, never "no attempt")."""
    @property
    def permissions(self) -> PdfPermissions | None:
        """The declared ``/P`` permission flags: ``None`` when
        unencrypted AND when the ``/Encrypt`` dict fails to initialize
        (malformed shape, unsupported ``/V``/``/R``, a crypto-policy
        denial — three states that collapse into ``encrypted &&
        permissions is None``); ``Some`` otherwise, INCLUDING
        pre-authentication. ``/P`` is advisory (§7.6.3.2): the probe
        reports, callers enforce."""
    @property
    def owner_password_only(self) -> bool:
        """The empty password authenticated — the owner-password-only
        shape, whose content surfaces read fine with no password. An
        inference from the open's own single implicit empty attempt,
        never a credential-kind probe (the engine never exposes
        user-vs-owner): an empty OWNER password with a non-empty USER
        password also reports ``True``. Honest meaning: "the empty
        string opens this document"."""

class PdfPermissions:
    """One decoded ``/P`` permission flag set (``pdf_security``'s
    ``permissions``): the eight named bits of the §7.6.3.2 Table 22
    decode plus the raw integer; exposed directly (the
    ``PageGeometry`` deviation note applies); ``==`` is structural (the
    nine fields). Callers enforcing a policy should prefer the named
    bits and keep ``raw_p`` for provenance."""
    @property
    def print_low_res(self) -> bool:
        """Bit 3: print (low resolution)."""
    @property
    def modify(self) -> bool:
        """Bit 4: modify (other than annotation / form fill)."""
    @property
    def copy(self) -> bool:
        """Bit 5: copy text and graphics."""
    @property
    def annotate(self) -> bool:
        """Bit 6: annotate and form-fill."""
    @property
    def fill_forms(self) -> bool:
        """Bit 9 (rev ≥ 3): fill interactive form fields."""
    @property
    def accessibility(self) -> bool:
        """Bit 10 (rev ≥ 3): extract for accessibility."""
    @property
    def assemble(self) -> bool:
        """Bit 11 (rev ≥ 3): assemble (insert/rotate/delete pages)."""
    @property
    def print_high_res(self) -> bool:
        """Bit 12 (rev ≥ 3): print high resolution."""
    @property
    def raw_p(self) -> int:
        """The raw ``/P`` integer, the engine's ``*i as i32`` view: a
        ``/P`` outside i32 (e.g. 4294967292) reports truncated (−4) —
        lossless ONLY within i32, the two's-complement form the spec
        itself writes."""

def to_markdown(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    password: str | None = None,
    max_bytes: int | None = None,
    exclude_tags: Sequence[str] | None = None,
) -> tuple[Format, str]:
    """Convert any working-format document (pdf, doc/docx, xls/xlsx,
    ppt/pptx, rtf, odt/ods/odp, epub, csv/tsv, html, msg, vtt/srt) to GitHub-Flavored
    Markdown on the measured-best engine for its format. ``path=`` must
    name a regular file (FIFOs/devices/sockets are refused before the
    read). ``password=`` unlocks an encrypted PDF (the PDF kinds only);
    an explicit ``max_bytes=`` is binding on every engine lane, checked
    before a byte is read or copied, while ``None`` bounds the read in two
    phases: the metered anydoc/oxide/HTML/MSG/VTT/SRT lanes refuse during the read at
    the 32 MiB default, and the PDF lane reads under the 512 MiB backstop.
    ``exclude_tags=`` drops HTML elements and all of their descendants
    before anything renders (``HTML_BOILERPLATE_TAGS`` is the ready-made
    web-page set); a non-HTML format refuses a non-empty list.
    Returns ``(Format, markdown)``: the format the conversion actually
    used. The whole read+sniff+convert pass runs GIL-free."""

def to_text(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    password: str | None = None,
    max_bytes: int | None = None,
    exclude_tags: Sequence[str] | None = None,
) -> tuple[Format, str]:
    """The same conversion, routing, source, ``pages=``, ``password=``,
    ``max_bytes=``, and ``exclude_tags=`` semantics as ``to_markdown``,
    with the markdown
    normalized to plain text: one text shape for every format and
    engine. A plain ``.msg`` body is already literal text and bypasses
    Markdown stripping. WebVTT/SRT cues likewise render directly, preserving
    literal ``*``, ``_``, and ``\\``. Returns ``(Format, text)``."""

def html_extract(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
    exclude_tags: Sequence[str] | None = None,
    max_bytes: int | None = None,
    max_title_chars: int | None = None,
    main_content: bool = False,
) -> HtmlExtractResult:
    """The document's own title and its boilerplate-stripped GFM markdown
    from one file read, one decode, one detached native call: ``.title`` is
    scanned from the raw HTML before ``exclude_tags=`` applies (excluding
    ``head``/``title`` cannot erase it), and ``.markdown`` carries no YAML
    frontmatter (a body that legitimately opens with a ``---`` rule keeps
    it). ``exclude_tags=`` takes validated tag names; ``max_title_chars`` is
    a positive codepoint budget for the title; ``max_bytes`` binds before
    the read or copy, and under ``None`` the conversion lane's 32 MiB
    default ceiling applies on both lanes (a ``path=`` read refuses
    pre-read; an over-ceiling ``data=`` call refuses before the scan,
    without copying the caller's bytes). ``main_content=True`` selects the
    primary article body after the bounded source-HTML ``exclude_tags``
    filter and preflight, raising ``ValueError`` when no readable content
    remains instead of falling back to the whole page; Readability is
    heuristic, so a link index may still return a body candidate. Runs
    GIL-free."""

def html_links(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
    base_url: str | None = None,
    max_bytes: int | None = None,
    max_links: int | None = None,
) -> HtmlLinksResult:
    """The clickable HTML hyperlinks (``<a>`` and ``<area>`` elements with
    an ``href``) in document order from a file or from bytes, duplicates
    preserved verbatim. The pass is one zero-DOM streaming tokenizer walk:
    comments, raw-text bodies, ``<template>`` fragments, and foreign
    non-integration ``<svg>``/``<math>`` content never yield links, HTML
    integration points are ordinary HTML again. A nested ``<a>`` closes an
    in-scope outer anchor; beyond a scope barrier, the outer anchor stays open
    until that barrier closes. ``<link>`` and ``<base>`` are never emitted; an empty
    ``href=""`` is emitted. ``base_url`` is validated before any read; the
    first in-document ``<base href>`` consumes the base slot and late bases
    still resolve earlier links. ``resolved_href`` is ``None`` for active
    schemes, unusable relative URLs, and truncated or over-budget URLs.
    ``max_links`` bounds retained entries (200,000 hard cap), and
    ``max_bytes`` binds before the read or copy while under ``None`` a
    ``path=`` read uses the 32 MiB default ceiling and ``data=`` is scanned
    as supplied. Runs GIL-free."""

def html_title(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
    max_bytes: int | None = None,
    max_chars: int | None = None,
) -> str | None:
    """The document's own ``<title>`` text from a file or from bytes,
    decoded at the byte boundary (BOM → 1,024-byte ``<meta>`` prescan →
    UTF-8 → bounded ``chardetng`` fallback) and scanned by a linear zero-DOM
    ``html5ever`` tokenizer sink. Exactly one of ``path=`` (a regular file)
    or ``data=``; ``None`` = no title, an empty one, or one holding only
    whitespace/controls. Fake titles in comments, bogus comments, raw-text
    elements, and ``<template>`` fragments never win. SVG/MathML-namespace
    titles are foreign; titles under HTML integration points are HTML and
    can win. A frameset document holds no title. Scanning runs in strictly
    O(n) time regardless of nesting depth (no DOM tree is built). Nested
    markup is stripped, entities decoded, C0 controls and DEL become
    spaces (no NUL survives), whitespace collapses, and ``max_chars``
    truncates at that many codepoints (positive). ``max_bytes`` binds
    before the read or copy; a ``path=`` read under ``None`` is bounded
    by the HTML lane's 32 MiB default ceiling. Runs GIL-free."""

def has_macros(
    path: str | os.PathLike[str] | None = ...,
    *,
    data: bytes | None = ...,
) -> bool:
    """The fail-closed macro detector for OOXML, ODF, and OLE2 containers:
    ``True`` for OOXML's ``vbaProject.bin``, Word's ``vbaData`` part, XLM
    macro sheets, a macro content type in ``[Content_Types].xml`` or macro
    relationship type in ``_rels/.rels`` or the three fixed main-part
    relationship files; for ODF's ``Basic/`` or ``Scripts/`` entries or
    script/StarBasic declarations in ``META-INF/manifest.xml``; and for
    OLE2's macro storages, a corroborated project, a Word 6.0/95 macro-text
    count, an Excel ``ObProj``/macro sheet, or a PowerPoint ``VBAInfoAtom``
    naming a project. ``False`` for non-ZIP/non-OLE input, a valid generic
    ZIP or CFB container without macro evidence, or an inspected office
    container with none (including an empty ``.docm``/``.xlsm``/``.pptm``
    or clean ODF document). A corrupt, truncated, over-cap, or
    encrypted-uninspectable ZIP or OLE2 container raises ``ValueError``,
    never ``False``; inspection is non-recursive (embedded documents and
    attachments are not opened); a bare ``bytes``/``bytearray``/
    ``memoryview`` path is a ``TypeError`` naming ``data=``. Reads metadata
    only. Runs GIL-free."""

def sniff(
    data: bytes | None = ...,
    *,
    path: str | os.PathLike[str] | None = ...,
) -> Format | None:
    """The content-marker format detector: what a content-sniffed
    ``to_markdown`` call (without an explicit ``format=`` override) would
    resolve these bytes to from content alone, never from a name or an
    extension (including the WebVTT/SRT signatures with UTF-8, UTF-16, and
    UTF-32 BOM interoperability, plus UTF-8, UTF-16LE, and UTF-16BE
    BOM-prefixed HTML documents, where UTF-16 marker detection inspects the first 2,048 bytes
    / 1,024 code units after the BOM while preserving the no-fragment
    rule). ZIP packages are inspected via a bounded metadata-only preflight
    and OLE containers walk their directory/FAT chain behind a pre-open
    50,000-entry directory guard before opening. ``None`` covers
    unrecognized content (including declined shapes such as JSON-lines),
    ZIP packages whose metadata exceeds the sniff caps, and OLE containers
    rejected by the pre-open directory guard. ``data`` is the bytes, or
    ``path`` names a regular file whose metadata is read instead of being
    loaded whole. Runs GIL-free."""

def pdf_classify(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    max_bytes: int | None = None,
    treat_invisible_text_as_scanned: bool = False,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_pages: int | None = None,
) -> PdfClassification:
    """The text-vs-image preflight over an open PDF: no content conversion,
    no OCR, no page rasterization (``pdf_oxide``'s ``gather_page_signals``
    inspects embedded images to measure image coverage). Encrypted documents
    and errors returned by ``classify_page`` fail closed (``ValueError``, or
    ``OSError`` on I/O errors),
    while ``image_area_ratio`` reports only what the decode measured: an
    undecodable image contributes no area, so the field is ``0.0`` when none of
    the page's rasters can be decoded. A textless page the engine therefore
    calls ``"empty"`` whose MediaBox-clipped drawn raster box areas, summed
    over paints (including overlaps) and counting only images at least two
    pixels wide and tall, cover at least a hundredth of the page is reported as
    the scan it is (``"scanned"`` with reason ``"no_text_layer_present"``) and
    enters ``pages_needing_ocr``, its measured signals unchanged. Genuine blank
    pages, unused image resources, sub-threshold or off-page boxes, zero-area
    matrices, and images with a pixel dimension below two stay ``"empty"``.
    Drawn-raster recovery applies only to textless ``"empty"`` pages, so an
    undecodable JBIG2 or JPX scan stamped with clean native text (such as a
    page number or header) still classifies as ``"text"`` under the engine's
    decode-blind short-text heuristic. Each selected page is checked against
    the call-scoped Form XObject expansion guard before ``classify_page`` runs:
    on unencrypted PDFs, pages or multi-page calls exceeding the per-page or
    per-call nested Form XObject expansion or image-handle ceilings fail closed
    with ``ValueError`` naming the 0-based page index before image extraction
    runs (on encrypted PDFs, the guard bounds only page-level Form ``Do`` and
    direct inline or XObject image counts without decrypting Form streams;
    nested encrypted Form-to-Form fan-out remains an upstream ``pdf_oxide``
    residual). Errors returned by the handle or
    MediaBox reads also fail closed with page context; the handle API's
    existing best-effort degradation for skipped ``/Contents`` array members,
    content-operator syntax damage, and non-budget skipped Form XObjects still
    yields no boxes. ``backend=`` is
    ``"auto"``/``"oxide"``
    (the pdf_oxide lane; ``"anydoc"`` is a capability refusal: its PDF surface
    is the ``to_markdown``/``to_text`` conversion pair); ``password=`` unlocks
    an encrypted PDF (without it, a locked PDF raises a plain ``ValueError``
    carrying ``.kind == "encrypted"`` as an encryption-gate classification; a
    wrong password raises one without ``.kind``); an explicit
    ``max_bytes=`` binds before the read, ``None`` retains the finite 512 MiB
    read backstop. Short, clean, image-free text pages of one to seven words
    that the engine reports as ``PageKind.SCANNED`` with reason
    ``"glyph_mapping_missing"`` and whose words pass the engine's own quality
    gate are promoted to ``PageKind.TEXT`` with reason
    ``"native_text_high_confidence"`` before
    ``treat_invisible_text_as_scanned`` and document rollups run, leaving the
    measured signals unchanged. ``treat_invisible_text_as_scanned=True`` reports an
    upstream text-layer page whose image covers at least half the page
    (``image_area_ratio >= 0.50``, with the page's drawn image boxes as the
    fallback when that measurement falls short) and whose text is at least half invisible
    ``3 Tr`` drawing (``invisible_text_ratio >= 0.50``) as
    ``PageKind.SCANNED`` with reason ``"text_layer_below_threshold"``, before
    ``page_kinds``, ``pages_needing_ocr``, ``has_text``, and ``image_only``
    are derived: the OCR-sidecar text OCR itself wrote over a scan is not a
    native text layer, and the measured per-page signals are never changed.
    ``pages=`` (an ``int``, a list, or a half-open ``(start, stop)`` tuple)
    classifies only the selected 0-based pages, normalized into document
    order exactly as ``pdf_page_markdown`` normalizes them; unselected pages,
    damaged or over-budget ones included, are never inspected (retrying
    healthy pages with ``pages=[i]`` isolates them, whereas retrying an
    over-budget page alone refuses identically and skipping it avoids its
    refusal). ``page_count`` stays the
    document's total physical page count while ``pages``, ``page_kinds``,
    ``pages_needing_ocr``, ``has_text``, and ``image_only`` describe only the
    selected pages. ``max_pages=`` is a pre-inspection ceiling on the
    normalized ``pages=`` selection (the whole document when ``pages=None``):
    an over-limit selection raises a plain ``ValueError`` carrying
    ``.kind == "page_limit_exceeded"`` before any page is classified, and it
    is refused even when the first selected page itself is damaged.
    Runs GIL-free."""

def pdf_extract(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    max_bytes: int | None = None,
    layout: Literal["raw", "visual", "paragraphs"] = "raw",
    max_pages: int | None = None,
) -> tuple[list[str], str]:
    """Open a PDF and return ``(per_page_plain_text, markdown)``: one
    GIL-free pass over one open document (the parse is paid once for both
    outputs). An image-only page is an empty string, not an error; routing
    decisions are the caller's. ``backend=`` is ``"auto"``/``"oxide"``
    (the pdf_oxide lane; ``"anydoc"`` is a capability refusal: the
    per-page probe is the OCR-routing signal and anydoc has none; its
    PDF surface is the ``to_markdown``/``to_text`` conversion pair);
    ``password=`` unlocks an encrypted PDF (without it, a locked PDF raises a
    plain ``ValueError`` carrying ``.kind == "encrypted"`` as an
    encryption-gate classification; a wrong password raises one without
    ``.kind``); an explicit ``max_bytes=`` binds before the read, ``None``
    retains the finite 512 MiB read backstop. ``layout=`` orders each page's plain text
    and never touches ``markdown``: ``"raw"`` (the default) is pdf_oxide's
    own assembly, ``"visual"`` reads the page's detected text flows one at a
    time (column, crossing-band, table-record, and paragraph-gap boundaries
    become block breaks; a ``/Rotate 90|180|270`` page and a cardinal rotated
    run read in their own upright frame, stacked blocks read band by band with
    wrapped table cells rebuilt into whole records, and a disjoint rotated
    frame reads as its own block: one strictly above the body first, a margin
    stamp or a folio below after it), and ``"paragraphs"`` adds
    canonical paragraph restoration on top of that order. Both ordered modes
    fall back to ``"raw"`` byte for byte where the page's layout cannot be
    determined. ``max_pages=`` is a
    pre-extraction ceiling on the
    document's page count: an over-limit call raises a plain ``ValueError``
    carrying ``.kind == "page_limit_exceeded"`` before any page content is
    read, and it is refused even when the first page itself is damaged."""

def pdf_form_fields(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PdfFormField]:
    """The document's AcroForm terminal fields and visual widgets: only
    terminal fields are emitted; ``/FT``/``/Ff``/``/V`` inherit down
    ``/Kids`` (an absent ``/Ff`` inherits from its parent and defaults to
    ``0`` at root, while a present ``null`` ``/Ff`` overrides inherited
    flags to ``0``) and ``/T`` composes by dot-join while ``/TU`` and choice
    ``/Opt`` stay local. Each field carries its typed value, ``options``,
    ``flags``, derived ``read_only``/``required``, ``page_index``/``bbox``,
    and widget list; signature values are presence only, never cryptographic
    verification, and stream ``/V`` text yields ``None``. Cyclic/shared field
    references, contradictory radio+pushbutton flags, every other
    non-integer, negative, or ``> u32::MAX`` ``/Ff`` value, and the
    published graph/text budgets fail closed with ``ValueError``.
    ``backend=`` is ``"auto"``/``"oxide"`` (``"anydoc"`` is a capability
    refusal); ``password=`` unlocks an encrypted PDF (without it a locked
    PDF raises a plain ``ValueError`` with ``.kind == "encrypted"``; a wrong
    password raises one without ``.kind``); an explicit ``max_bytes=`` binds
    before the read; ``max_pages=`` refuses with
    ``.kind == "page_limit_exceeded"`` before any form work runs."""

def pdf_outlines(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PdfOutlineItem]:
    """The document's bookmarks in flat preorder: decoded titles, 0-based
    nesting ``level`` and ``parent`` preorder index, resolved physical
    ``page_index`` (``None`` when absent, dangling, or non-local), and ``uri``
    for a URI action only. ``/Dest`` wins over ``/A``; remote ``/GoToR``
    and other actions are isolated; named destinations keep raw byte keys.
    Cyclic/shared outline items, name-tree cycles and DAGs, and the published
    graph/text budgets fail closed with ``ValueError``. ``backend=`` is
    ``"auto"``/``"oxide"`` (``"anydoc"`` is a capability refusal);
    ``password=`` unlocks an encrypted PDF (without it a locked PDF raises a
    plain ``ValueError`` with ``.kind == "encrypted"``; a wrong password
    raises one without ``.kind``); an explicit ``max_bytes=`` binds before
    the read; ``max_pages=`` refuses with ``.kind == "page_limit_exceeded"``
    before any outline work runs."""

def pdf_page_count(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    max_bytes: int | None = None,
) -> int:
    """The page tree and nothing else: open + count, no content
    extraction, one GIL-free pass. ``backend=`` is ``"auto"``/``"oxide"``
    (the pdf_oxide lane; ``"anydoc"`` is a capability refusal: a count
    its reader never returns on success; its PDF surface is the
    ``to_markdown``/``to_text`` conversion pair); ``password=`` unlocks an
    encrypted PDF (without it, a locked PDF raises a plain ``ValueError``
    carrying ``.kind == "encrypted"`` as an encryption-gate classification; a
    wrong password raises one without ``.kind``); an explicit
    ``max_bytes=`` binds before the read, ``None`` retains the finite
    512 MiB read backstop."""

def pdf_page_labels(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    max_bytes: int | None = None,
) -> list[str | None]:
    """The page label a reader displays, per page (the ISO 32000 §12.4.2
    numbering tree; one GIL-free pass). ``None`` = the page declares no
    label (no tree, or before the tree's first range): the
    fabricate-an-ordinal signal — no label is ever fabricated here. A
    declared label is always ``str``, including the empty string (a
    styleless, prefixless range declares it); a styleless range with a
    prefix yields that same string for every page it covers (constant
    labels); the render arithmetic is u64 (a legal ``/St 4294967294``
    never panics or wraps; an over-u32 ``/St`` carries the engine's own
    parse-time truncation). A label past the 4 KiB bound — a long render or
    a long ``/P`` prefix, measured in Unicode scalars — bounds out to
    ``None`` for the pages it covers, never truncated; a document whose
    labels would pass 16 MiB of total output raises ``ValueError`` rather
    than returning a partial list, and a conservative upper bound on its
    ``/Nums`` references' decoded ``/P`` prefixes is charged against a 16 MiB
    extraction ceiling ahead of rendering (repeated references to one shared
    dictionary are charged once per reference). Rotation/crop irrelevant; a
    corrupt tree is presented as "no labels" (every page ``None`` — the
    documented masking). ``backend=`` is ``"auto"``/``"oxide"`` (the pdf_oxide
    lane; ``"anydoc"`` is a capability refusal: a surface its reader
    never renders; its PDF surface is the ``to_markdown``/``to_text``
    conversion pair); ``password=`` unlocks an encrypted PDF (the door
    governs unchanged: without it, a locked document raises a plain
    ``ValueError`` carrying ``.kind == "encrypted"`` as an encryption-gate
    classification, never ciphertext labels; a wrong password raises one
    without ``.kind``); an explicit ``max_bytes=`` binds before the read, ``None``
    retains the finite 512 MiB read backstop."""

def pdf_page_markdown(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[str]:
    """One GFM markdown string per selected page, from one open and one
    parse: the per-page sibling of ``to_markdown``, whose output is this
    list joined with ``"\n---\n\n"`` byte-for-byte. ``pages=None`` is
    every physical page in document order (blank and scanned pages stay
    ``""`` at their own index; a zero-page PDF is ``[]``); ``pages=``
    normalizes exactly as ``to_markdown``'s does (sorted, deduped into
    document order), and the result is parallel to that normalized
    selection; carry the normalized physical indices when mapping a subset
    back to the full document.
    ``backend=`` is ``"auto"``/``"oxide"`` (the pdf_oxide lane; ``"anydoc"``
    is a capability refusal: its PDF surface is the ``to_markdown``/
    ``to_text`` conversion pair); ``password=`` unlocks an encrypted PDF
    (without it, a locked PDF raises a plain ``ValueError`` carrying
    ``.kind == "encrypted"`` as an encryption-gate classification; a wrong
    password raises one without ``.kind``); an explicit ``max_bytes=``
    binds before the read, ``None`` retains the finite 512 MiB read
    backstop. ``max_pages=`` is a pre-extraction ceiling on the normalized
    selection's length: an over-limit call raises a plain ``ValueError``
    carrying ``.kind == "page_limit_exceeded"`` before any selected page is
    converted, and it is refused even when the first selected page itself is
    damaged. Runs GIL-free."""

def pdf_page_text(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    layout: Literal["raw", "visual", "paragraphs"] = "raw",
    max_pages: int | None = None,
) -> list[str]:
    """One plain-text string per selected page, from one open and one
    parse: the standalone form of ``pdf_extract``'s per-page text.
    ``pages=None`` is every physical page in document order (blank and
    scanned pages stay ``""`` at their own index; a zero-page PDF is
    ``[]``); ``pages=`` normalizes exactly as ``to_markdown``'s does
    (sorted, deduped into document order), and the result is parallel to
    that normalized selection; carry the normalized physical indices when
    mapping a subset back to the full document. For the same selection and
    the same ``layout=``, the list is byte-identical to
    ``pdf_extract(..., layout=...)``'s ``[0]`` or its entries at the
    normalized indices.
    ``backend=`` is ``"auto"``/``"oxide"`` (the pdf_oxide lane; ``"anydoc"``
    is a capability refusal: its PDF surface is the ``to_markdown``/
    ``to_text`` conversion pair); ``password=`` unlocks an encrypted PDF
    (without it, a locked PDF raises a plain ``ValueError`` carrying
    ``.kind == "encrypted"`` as an encryption-gate classification; a wrong
    password raises one without ``.kind``); an explicit ``max_bytes=``
    binds before the read, ``None`` retains the finite 512 MiB read
    backstop. ``layout=`` is ``pdf_extract``'s option: ``"raw"`` (the
    default) is pdf_oxide's own per-page assembly, ``"visual"`` reads the
    page's detected text flows one at a time, and ``"paragraphs"`` adds
    canonical paragraph restoration on top of that order. Both ordered modes
    fall back to ``"raw"`` byte for byte where the page's layout cannot be
    determined.
    ``max_pages=`` is a pre-extraction ceiling on the normalized selection's
    length: an over-limit call raises a plain ``ValueError`` carrying
    ``.kind == "page_limit_exceeded"`` before any selected page is converted,
    and it is refused even when the first selected page itself is damaged.
    Runs GIL-free."""

def pdf_security(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    max_bytes: int | None = None,
) -> PdfSecurity:
    """The typed encryption/permissions probe: the four security fields
    REPORTED, never a raise on a locked state, never unlocking beyond
    the supplied password (one password per call plus the open's own
    implicit empty attempt; the fail-closed door stays every content
    surface's single encryption authority). Reading rule:
    ``readable = !encrypted || unlocked_with_supplied_password ||
    owner_password_only`` — the trap cell is owner-only + a WRONG
    supplied password (``unlocked`` false there while the document reads
    fine with NO password, and the door raises on the wrong one). Three
    states collapse into ``encrypted && permissions is None`` (malformed
    ``/Encrypt``, unsupported ``/V``/``/R``, a crypto-policy denial):
    "needs a password" is indistinguishable from "this build/policy
    refuses the cipher", and the report is identical with or without a
    supplied password. ``permissions`` is advisory (§7.6.3.2): the probe
    reports, callers enforce. ``backend=`` is ``"auto"``/``"oxide"``
    (the pdf_oxide lane; ``"anydoc"`` is a capability refusal: a report
    its reader never makes; its PDF surface is the
    ``to_markdown``/``to_text`` conversion pair); an explicit
    ``max_bytes=`` binds before the read, ``None`` retains the finite
    512 MiB read backstop."""

def pdf_link_uris(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[list[str]]:
    """The ``/Annots`` link walk: for every page, the URIs of its link
    annotations, in annotation order: the raw navigation surface no text
    rendering carries. Verbatim (never deduped); URI actions only.
    ``backend=`` is ``"auto"``/``"oxide"`` (the pdf_oxide lane;
    ``"anydoc"`` is a capability refusal: it has no annotation surface;
    its PDF surface is the ``to_markdown``/``to_text`` conversion pair);
    ``password=`` unlocks an encrypted PDF (without it, a locked PDF raises a
    plain ``ValueError`` carrying ``.kind == "encrypted"`` as an
    encryption-gate classification; a wrong password raises one without
    ``.kind``); an explicit ``max_bytes=`` binds before the read, ``None`` retains the
    finite 512 MiB read backstop. ``max_pages=`` is a pre-inspection
    ceiling on the document's page count (this walk has no ``pages=``
    selection): an over-limit call raises a plain ``ValueError`` carrying
    ``.kind == "page_limit_exceeded"`` before any page's annotations are read,
    and it is refused even when the first page itself is damaged."""

def page_geometry(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = ...,
    password: str | None = None,
    backend: Backend | str = ...,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PageGeometry | None]:
    """The declared-box geometry probe: one entry per unit of the
    resolved format — PDF pages (the visible box's render extent, axes
    swapped for a 90/270 rotation; the engine-normalized ``/Rotate``; the
    declared CropBox reduced to the MediaBox (the effective crop) as
    ``crop`` provenance), docx sections (the RAW
    layer's declared size, twips ÷ 20 — a margins-only section is
    ``None``, never a fabricated Letter), pptx slides (the raw deck-wide
    slide size, EMU ÷ 12700.0, ``None`` everywhere when undeclared),
    xlsx worksheets (all ``None``: an unbounded grid is not a page),
    legacy doc/xls/ppt sections (all ``None``), and exactly one ``None``
    entry for the single-flow formats (html/csv/rtf/epub/odt/ods/odp/msg/vtt/srt:
    unit = whole document). ``[]`` only for zero units. ``format=``
    names the format (explicit name wins over sniff wins over
    extension); ``backend=`` is ``"auto"``/``"oxide"`` — identical on
    this surface for every format — while ``"anydoc"`` is refused where
    geometry is obtainable (pdf and the office families) and answered
    ``[None]`` on the no-geometry row; ``password=`` unlocks an encrypted
    PDF (any other format: a clean error; an encrypted OOXML package: a
    typed ``ValueError``); an explicit ``max_bytes=`` binds before the
    read, ``None`` keeps the 32 MiB default ceiling on the office leg and
    msg under ``format=None``. Explicit ``format="msg"`` takes the zero-read door.
    ``max_pages=`` is a pre-inspection ceiling on the document's page count.
    This surface has no ``pages=`` selection (a page index cannot name a
    section, slide, or worksheet), so the ceiling is charged against the TOTAL
    count and it is PDF-only: any other format raises ``ValueError`` before
    its engine runs (that applicability refusal stays untagged), while an
    over-limit PDF raises a plain ``ValueError`` carrying
    ``.kind == "page_limit_exceeded"``.
    Runs GIL-free."""

def page_layout(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = ...,
    password: str | None = None,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PageLayout]:
    """The layout probe: per unit of the resolved format's geometry lane,
    the unit's geometry plus — PDF pages only — the page's text spans,
    text lines (words nested), image boxes, and (where the detector can
    verify the page's structure) structural column evidence (``columns``)
    and visual reading order (``visual_order``, a full permutation of
    ``0..len(spans)``), all in the page's declared render space (points,
    bottom-left origin, y-up; /Rotate applied; one transform owned by the
    library, the same frame ``page_geometry`` declares). Both ``columns``
    and ``visual_order`` are ``None`` on declined/indeterminate PDF pages
    and on every non-PDF row. A non-zero ``rotation_degrees`` means
    the box is the engine's flattened approximation and MUST NOT be used
    as a highlight box (transposed or mis-anchored at every non-zero
    content rotation, on any page). Image boxes are never
    visibility-filtered: an image wholly outside the visible box is
    still returned with out-of-range coordinates — the consumer clips to
    the page box. Office rows serve their declared geometry with empty
    layout lists (PDF-only for layout; the entry's ``format`` field
    names the resolved format — it, not the entry's shape, tells the
    office case from a blank/scanned page); the no-geometry formats answer
    one ``geometry=None`` entry. ``pages=`` is PDF-only (a page index
    cannot name a section): a non-None selection on any other format
    raises the conversion lane's own ``ValueError``; on a PDF it
    normalizes exactly as the conversion pair's (sort + dedup; the
    byte-pinned empty-selection and out-of-range errors) and the output
    is parallel to the NORMALIZED selection, every entry carrying
    ``page_index`` — and every malformed ``pages=``/``max_pages=``/``max_bytes``
    refusal reports after the capability refusal. On PDF pages,
    ``page_layout`` propagates every error ``pdf_oxide`` surfaces across
    its selected-page frame, text, and image-handle reads and enforces tors's
    call-scoped Form XObject expansion guard, raising ``ValueError`` (or
    ``OSError`` on I/O errors) carrying 0-based page-index and read-stage
    context instead of discarding them into blank entries (for example,
    truncated/null page objects, ``/Count > /Kids``, missing or dangling
    ``/MediaBox`` targets, unreadable indirect ``/XObject`` dictionary
    targets, surfaced single-stream ``/Contents`` errors such as broken
    ``/FlateDecode`` or non-stream targets, or unencrypted pages/calls
    exceeding the nested Form XObject expansion or image-handle ceilings; on
    encrypted PDFs, the guard bounds only page-level Form ``Do`` and direct
    inline or XObject image counts without decrypting Form streams, leaving
    nested encrypted Form-to-Form fan-out as an upstream ``pdf_oxide``
    residual). Stage labels (e.g.
    ``(media box)``, ``(images)``) identify the failing read call rather than
    the damaged object (a broken ``/Contents`` stream or over-budget Form
    XObject expansion surfaces under ``images``). Failure is all-or-nothing
    across the selection while unselected pages outside ``pages=`` are not
    inspected: retrying healthy pages with ``pages=[i]`` isolates them,
    whereas retrying an over-budget or damaged page alone refuses identically
    (skipping or dropping that page avoids its refusal). Valid degenerate
    extents (``/MediaBox [0 0 0 0]``) short-circuit to ``geometry=None`` with
    empty lists before content reads run, so content corruption on a
    degenerate-extent page is not reported. Beyond tors's own Form XObject
    expansion guard, ``page_layout`` propagates only errors that ``pdf_oxide``
    returns: failures that ``pdf_oxide`` silently tolerates internally (for
    example, individual broken ``/Contents`` array members, element-level
    ``/MediaBox`` coercion, unreadable ``/CropBox`` fallback to ``/MediaBox``,
    dangling or non-dictionary ``/Resources``/``/Font`` entries falling back
    to defaults or empty spans, or non-budget individual ``Operator::Do``
    XObject misses) are not surfaced by the engine and still return partial or
    default results.
    Blank pages, scanned pages, undefined ``/Contents`` indirect refs
    (resolved to ``null`` by ``pdf_oxide`` per ISO 32000-1 §7.3.9), and
    decoded streams with unparseable content-stream tokens succeed with
    geometry intact and empty lists.
    ``backend=`` is ``"auto"``/``"oxide"`` — identical on
    this surface — while ``"anydoc"`` is refused where geometry is
    obtainable (pdf and the office families); ``password=`` unlocks an
    encrypted PDF (any other format: a clean error; an encrypted OOXML
    package: a typed ``ValueError``); an explicit ``max_bytes=`` binds
    before the read, ``None`` keeps the 32 MiB default ceiling on the
    office leg and msg under ``format=None`` (explicit ``format="msg"`` skips
    the read). ``max_pages=`` is a pre-inspection ceiling on the normalized
    ``pages=`` selection (the whole document when ``pages=None``): an over-limit
    selection raises a plain ``ValueError`` carrying
    ``.kind == "page_limit_exceeded"`` before any page is read, and it is
    PDF-only, so any other format refuses it before its engine runs (that
    applicability refusal stays untagged).
    Runs GIL-free."""

def page_tables(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = ...,
    password: str | None = None,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = None,
) -> list[PageTables]:
    """The per-cell table-box probe: per unit of the resolved format's
    geometry lane, the unit's geometry plus — PDF pages only — the
    page's detected tables with per-cell text and boxes, all in the
    page's declared render space (the same frame ``page_layout`` maps:
    points, bottom-left origin, y-up; /Rotate applied; one transform
    owned by the library; boxes are unclipped — a cell box may lie
    outside the page box, the consumer clips). ``Table.bbox`` is the
    engine's own union (Some on every returned table; not the ink
    extent); a cell's box regime is per-branch (intersection: ruling
    rectangles, always Some; cluster/band/text: span unions, None when
    empty; a vertical merge pads with None cells) and is GEOMETRY, not
    ownership — do not subtract cell boxes from other surfaces' text.
    The entry's ``tables_refused`` flag: TRUE iff the surface
    deliberately declined a page whose inputs indicate possible table
    content - the frame-incoherent ``/Rotate`` classes, the
    table-primitive edge cap, or an unreadable path walk. Rotation 0
    excludes frame incoherence; the edge cap and an unreadable path walk
    can occur at any rotation. FALSE for no-tables pages,
    table-extraction failures after a readable path walk
    (unknowable, indistinguishable from no-tables), and office rows
    (tables are PDF-only in v1: an office row's ``tables: []`` is the
    per-format capability statement, the entry's ``format`` field the
    marker). The table set is the public spatial detector's answer —
    ``to_markdown`` renders a different (private, consolidating)
    pipeline, so the sets can differ on any PDF; and content inside a
    detected table's area may appear in BOTH this surface and
    ``page_layout`` (no de-dup, no identity join, no subtraction by
    cell bbox). The spine, ``pages=`` (PDF-only, byte-pinned errors,
    output parallel to the NORMALIZED selection with ``page_index`` on
    every entry), ``backend=``/``password=``/``max_bytes=`` and the
    refusal order are ``page_layout``'s exactly (the encrypted door
    precedes the ``pages=`` validation). Runs GIL-free."""

def page_images(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = None,
    decode: str | None = None,
    max_image_bytes: int | None = None,
) -> list[PageImagesData]:
    """The image-bytes probe: per PDF page, the page's image handles —
    the UNFILTERED walk (no 8x8 gate, no max-pixels filter, paint order;
    never ``extract_images``, which silently drops sub-8x8 images and
    swallows decode errors) — with each image's evidence in the page's
    declared render space, and — only under ``decode`` — the bytes
    behind the handles. ``decode=None`` decodes nothing (metadata
    only); ``decode="container"`` serves the container bytes (a DCT
    filter anywhere -> the JPEG passthrough with DECRYPTION included —
    the raw stream bytes are ciphertext on an unlocked encrypted PDF
    and are never served; a bare ``/JPXDecode`` stream -> its container
    sniffed from the signature box, ``"jp2"`` or ``"j2k_codestream"``,
    served only when the image is inline or the document is
    unencrypted, else a typed ``unsupported`` error naming the cause);
    ``decode="pixels"`` decodes to the engine's own classification (Raw,
    or the typed ``unsupported`` error for JBIG2/JPX on the shipped
    build — feature-gated). The bytes arm ``data`` is an ALWAYS-PRESENT
    four-way sum: ``kind`` in
    ``"not_requested"|"container"|"raw"|"error"``; every arm getter is
    None unless ``kind`` names it. Caps: 256 MiB per image (chain-aware
    pre-decode estimate), 512 MiB per call cumulative, the over-cap
    image a typed ``size_cap`` entry (``scope``/``limit_bytes``/
    ``needed_bytes``) — refused, never truncated; ``max_image_bytes=``
    overrides the per-image ceiling (raising it past the engine's
    env-read ``PDF_OXIDE_MAX_DECOMPRESS_MB`` cannot make the ENGINE
    decode more). The caps bind the served bytes, not the decode's
    transient peak: the PDF engine serves a decode only by borrow (no
    owned accessor), so serving a decoded image copies its buffer into
    the payload and transiently peaks at twice the decoded size - with
    the default per-image cap, up to ~768 MiB (256 MiB already
    served plus the last image's 256 MiB decoded buffer and its 256 MiB
    copy). Raising ``max_image_bytes`` can increase this peak.
    Honesty: an image with missing/non-positive
    /Width-/Height yields NO handle (this surface cannot see it); a
    missing/unparseable /ColorSpace reports ``DeviceRGB`` with
    ``color_space_declared`` False; a non-budget Form-subtree error is dropped
    by the engine; ordinary content-stream parse or read failures still
    degrade to ``images: []`` with geometry intact, whereas an unencrypted page
    or multi-page call exceeding the call-scoped nested Form XObject expansion
    or image-handle ceilings (or an encrypted PDF whose page-level Form ``Do``
    or direct inline or XObject image counts exceed those ceilings without
    decrypting Form streams; nested encrypted Form-to-Form fan-out remains an
    upstream ``pdf_oxide`` residual) fails closed with ``ValueError`` naming
    the 0-based page index and aborts the call (retrying healthy pages with ``pages=[i]``
    isolates them, while retrying an over-budget page alone refuses
    identically and skipping it avoids its refusal); a decode failure is a
    visible typed entry, siblings intact; office rows carry ``images: []``
    with ``format`` provenance (PDF page images only: XML OOXML embedded-image
    placements for docx/pptx/xlsx are served by ``document_images``). Identity:
    ``(page_index, paint_order)`` pairs with
    ``page_layout``'s ``images`` — the two surfaces are separate opens,
    so a changed file between the calls breaks the pairing.
    ``pages=``/``backend=``/``password=``/``max_bytes=`` and the
    refusal order are ``page_layout``'s exactly. Runs GIL-free."""

def page_text_chars(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = None,
) -> list[PageCharsData]:
    """The char-boxes probe: per PDF page, the page's per-character
    boxes from the cached SPAN parse (``extract_spans`` ->
    ``TextSpan::to_chars()`` per span — never ``extract_chars``, which
    is raw-only and includes content the span path drops at the crop),
    a flat list in reading order. Each char: ``char`` (one Unicode
    scalar — code-point indexing), ``bbox`` — ``(x, y, w, h)`` points,
    bottom-left origin, **y is the BASELINE** (the em-box law; descenders
    hang BELOW the box's bottom edge), ``span_index`` (into
    ``page_layout``'s ``spans`` — the join law: the chars of span s join
    to ``spans[s].text`` EXACTLY), ``index_in_span`` (code points:
    chars ``[i, j)`` of span s ground the substring
    ``spans[s].text[i:j]``; the whole-span box is the SPAN's own mapped
    box, never the char union), ``wmode`` (0 horizontal, 1 vertical — a
    vertical run's char boxes are the engine's flattened fiction,
    displaced one advance LEFT of their origins and stacked along x:
    measured; never pretend they are highlight-able), and
    ``x_measured`` (span-constant: ``True`` = the engine's measured
    origins — drift = the 0.5 pt tolerance + sub-point interpolation;
    ``False`` = the prefix-sum/uniform arm — the TJ-kerning drift class,
    bounded only by measurement; a highlight box built from
    ``x_measured=False`` chars is APPROXIMATE). On a page whose
    rotation the engine applied to a span, the chars are derived from
    the span's unmapped box and mapped forward (the mapped frame's
    glyph order runs right-to-left — the derivation otherwise lands
    every box mirrored, ~35 pt off, measured). A page whose box read
    fails is ``geometry=None`` + ``chars: []``; a content failure is
    ``chars: []`` with the geometry intact; office rows carry
    ``chars: []`` with ``format`` provenance. ``pages=``/``backend=``/
    ``password=``/``max_bytes=`` and the refusal order are
    ``page_layout``'s exactly. Runs GIL-free."""

class DocumentImage:
    """One ``document_images`` placement: a frozen, read-only view over the
    call's shared payload leaf (``==`` is structural across every field
    including raw bytes; ``repr`` never prints raw image bytes)."""
    @property
    def index(self) -> int:
        """0-based sequential ordinal in ``DocumentImagesResult.images``."""
    @property
    def media_type(self) -> str:
        """Canonical lowercase MIME essence without parameters."""
    @property
    def format(self) -> str | None:
        """Canonical short format tag (``"png"``, ``"jpeg"``, ...), or
        ``None`` for an unrecognized or deferred ``image/*`` payload."""
    @property
    def width_px(self) -> int | None:
        """Encoded intrinsic width in pixels from header-only probing."""
    @property
    def height_px(self) -> int | None:
        """Encoded intrinsic height in pixels from header-only probing."""
    @property
    def dpi(self) -> int | None:
        """Exact isotropic declared DPI where the container declares one."""
    @property
    def size_bytes(self) -> int:
        """Exact verified decoded/inflated byte count."""
    @property
    def sha256(self) -> str:
        """Lowercase 64-character hex SHA-256 of the verified payload bytes."""
    @property
    def source_path(self) -> str | None:
        """Normalized OPC archive member path for OOXML placements, ``None``
        for HTML placements."""
    @property
    def location(self) -> str | None:
        """Substrate-honest placement anchor."""
    @property
    def section(self) -> int:
        """Logical provenance ordinal for the placement: on DOCX and HTML,
        ``0`` before the first non-empty heading (preamble) and ``1..N`` for
        non-empty headings (not a DOCX ``sectPr`` index); on PPTX and XLSX,
        the 0-based slide or worksheet index (``0..N-1``)."""
    @property
    def section_label(self) -> str | None:
        """Structural container label (slide name or worksheet name)."""
    @property
    def heading(self) -> str | None:
        """Nearest logical heading or slide title."""
    @property
    def alt_text(self) -> str | None:
        """Explicit alternative text only, distinct from ``caption``."""
    @property
    def caption(self) -> str | None:
        """Separate caption text."""
    @property
    def data(self) -> bytes | None:
        """Raw, unsanitized bytes when ``include_bytes=True`` (a fresh copy on
        every access), else ``None``."""

class DocumentImagesResult:
    """The ``document_images`` report: resolved format, admitted placements in
    reading/presentation order, and bounded loss/truncation fields. ``==`` is
    structural; ``repr`` previews at most three images and three diagnostics."""
    @property
    def format(self) -> Literal["docx", "xlsx", "pptx", "html"]:
        """The resolved format family."""
    @property
    def images(self) -> list[DocumentImage]:
        """The admitted placements in document order; a fresh list on each
        access."""
    @property
    def entries_truncated(self) -> bool:
        """True when a placement/entry or diagnostic was omitted at a ceiling."""
    @property
    def bytes_truncated(self) -> bool:
        """True when the unique-source total budget stopped extraction."""
    @property
    def text_truncated(self) -> bool:
        """True when any human text field or diagnostic was capped at 32,768
        Unicode scalar values."""
    @property
    def skipped_oversized(self) -> int:
        """Count of skipped placements whose unique source exceeded
        ``max_image_bytes``."""
    @property
    def unreadable_parts(self) -> list[str]:
        """Bounded recoverable per-placement diagnostics; a fresh list on each
        access."""

def document_images(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
    format: Format | str | None = None,
    include_bytes: bool = True,
    max_bytes: int | None = None,
    max_images: int | None = None,
    max_image_bytes: int | None = None,
    max_total_bytes: int | None = None,
) -> DocumentImagesResult:
    """Bounded, relationship-driven embedded-image placement extraction from
    XML OOXML packages (docx/docm/dotx/dotm, pptx/pptm/ppsx/ppsm/potx/potm,
    xlsx/xlsm/xltx/xltm) and inline HTML ``data:image/*`` elements (``<img>``,
    ``<input type="image">``, SVG ``<image>``). Each placement carries
    verified bytes (optional), SHA-256, header-probed dimensions and isotropic
    DPI, structural provenance, and accessibility metadata; repeated
    placements of one source share one payload.

    ``include_bytes=False`` returns identical metadata, counters, flags, and
    diagnostics with ``data=None`` and zero Python image ``bytes`` while still
    performing the bounded verification and hashing pass. ``max_images``
    defaults to 256 (clamped to 10,000), ``max_image_bytes`` to 16 MiB
    (clamped to 128 MiB), and ``max_total_bytes`` to 64 MiB (clamped to
    512 MiB); an explicit ``max_bytes`` binds before the authoritative read.
    Refused formats fail closed with ``ValueError`` before whole-file reads:
    PDF callers want ``page_images`` instead; XLSB, ODF, legacy
    OLE2/encrypted CFB, MSG, RTF, EPUB, CSV/TSV, VTT/SRT, unknown, and
    interleaved OPC ZIP all refuse. The call takes no ``password=``, fetches no external
    relationships or URLs, and returns raw, unsanitized payload bytes (SVG
    payloads can carry active script)."""

class DocumentStructure:
    """The ``document_structure`` report: the resolved format's vocabulary
    name and exactly one per-format payload — narrow with
    ``isinstance(report.payload, ...)`` (the compile-time one-of is the
    core's enum; a ``format`` string cannot narrow it statically). ``==``
    is structural (both fields)."""
    @property
    def format(self) -> str:
        """The resolved format's vocabulary name (the ``to_markdown``
        spelling, the container-aware ``xls``/``xlsx`` case included):
        provenance, and the same spelling the refusals use."""
    @property
    def payload(
        self,
    ) -> (
        DocxStructure
        | XlsxStructure
        | PptxStructure
        | OdtStructure
        | OdsStructure
        | OdpStructure
        | HtmlStructure
        | MsgStructure
        | VttStructure
    ):
        """The per-format structure: exactly one of the nine payload
        classes by construction. A fresh native object per access,
        structurally equal to its siblings."""

class DocxStructure:
    """The docx payload: the body's blocks in document order from the
    office_oxide RAW layer (headings via the ladder, effective-property
    list state, block text, tables, links, real pictures), the section
    partition, the note counts, and the unreadable parts. Entries carry
    container anchors, never boxes. ``==`` is structural (all ten
    fields)."""
    @property
    def blocks(self) -> list[DocxBlock]:
        """The body's blocks, body order, one entry per body element."""
    @property
    def sections(self) -> int:
        """The body partition law over the admitted break prefix:
        ``section_breaks``' length + 1 — NOT the declared SectionProperties
        count (a document with no body-level sectPr is ONE section; check
        ``entries_truncated`` when raw breaks were cut; declared sizes belong
        to ``page_geometry``)."""
    @property
    def section_breaks(self) -> list[int]:
        """The admitted prefix of ``body.section_breaks`` (check
        ``entries_truncated`` when the entry budget cut raw breaks): section i
        covers body elements ``[prev_break, section_breaks[i])`` — anchor math
        for ``block.section``."""
    @property
    def footnotes(self) -> int:
        """Footnote body count (v1 keeps note BODIES out; the counts are
        the cheap part)."""
    @property
    def endnotes(self) -> int:
        """Endnote body count."""
    @property
    def comments(self) -> int:
        """Comment body count."""
    @property
    def unreadable_parts(self) -> list[str]:
        """Header/footer/note parts that exist but could not be read or
        parsed, capped at 32,768 scalar values per entry and 100 entries
        (the report-the-loss law — content IS partial, the loss on record)."""
    @property
    def entries_truncated(self) -> bool:
        """True when the entry budget stopped the build (blocks, nested
        tables, cells, links, images, section breaks, and reported
        footnote/endnote/comment counts all spend the 200,000-entry
        marshalling bound — never a refusal) or the raw layer omitted
        unreadable parts past its own report cap."""
    @property
    def text_truncated(self) -> bool:
        """True when the cumulative 64 MiB text budget omitted an entry
        (its text went with it), or a bounded metadata field was capped
        at 32,768 scalar values. Prose is never shortened: a paragraph
        that does not fit is omitted whole."""
    @property
    def has_macros(self) -> bool:
        """The document part's ``vbaProject`` relationship signal: a
        cheap macro-presence HINT, never a security decision (the
        standalone fail-closed ``has_macros()`` check is the
        authority)."""

class DocxBlock:
    """One docx body block; ``==`` is structural (all fourteen fields)."""
    @property
    def index(self) -> int:
        """Position in ``body.elements`` (the stable container anchor)."""
    @property
    def section(self) -> int:
        """The covering section (the count of ``section_breaks <=
        index``)."""
    @property
    def kind(self) -> str:
        """``"heading" | "list_item" | "paragraph" | "table"`` — heading
        wins over list (a numbered heading is a heading carrying
        numPr)."""
    @property
    def text(self) -> str:
        """The block's visible text: runs joined, hidden runs resolved
        through the style chain, breaks/tabs verbatim, text-box prose
        recursed, form-field display text surfaced, note-ref marks
        skipped; ``""`` for table blocks (the cells carry the text)."""
    @property
    def level(self) -> int | None:
        """Headings only: the markdown depth, ``clamp(outline + 1,
        1..=6)`` (every markdown renderer prints ``######`` at depth
        7-9; the raw depth is ``outline_level``)."""
    @property
    def outline_level(self) -> int | None:
        """Headings only: the ladder's raw 0-based outline level. The
        ladder: direct ``w:outlineLvl`` -> the stylesheet's basedOn
        chain -> the ``Heading1..9`` style-ID convention -> the
        ``heading N`` style-NAME convention — the convention rung is a
        documented SUPERSET of the ``backend="oxide"`` markdown's
        two-rung ladder."""
    @property
    def style_id(self) -> str | None:
        """The raw ``w:pStyle`` string ("Heading1", "Caption", ...) —
        the document's own name."""
    @property
    def num_id(self) -> int | None:
        """The numbering instance, whenever the EFFECTIVE properties
        carry numPr with numId != 0 — style-carried numPr included
        (Word's "List Bullet"/"List Number" styles hold it in the
        style), a numbered heading's included. Inside table cells the
        table-style LAYER is unreachable (crate-private), so cell-level
        list state misses table-style numPr — disclosed."""
    @property
    def ilvl(self) -> int | None:
        """The numbering level (0-based)."""
    @property
    def list_format(self) -> str | None:
        """The resolved number format's own name ("decimal", "bullet",
        "lower_letter", ...): the file's vocabulary, never a rendered
        marker."""
    @property
    def start_number(self) -> int | None:
        """The level's effective start (startOverride-aware) — the
        level's own start, NOT a rendered ordinal (the markdown lane
        renumbers sequentially)."""
    @property
    def table(self) -> DocxTable | None:
        """``kind == "table"`` only: the grid."""
    @property
    def links(self) -> list[DocxLink]:
        """The block's hyperlinks, in order."""
    @property
    def images(self) -> list[DocxImage]:
        """The block's real pictures, in order (a DrawingML shape with
        no relationship id is filtered)."""

class DocxTable:
    """One docx table's grid; ``==`` is structural (all five fields)."""
    @property
    def rows(self) -> int:
        """The grid's row count."""
    @property
    def cols(self) -> int:
        """The grid's column count (``grid.len()``)."""
    @property
    def col_widths_twips(self) -> list[int]:
        """The ``w:tblGrid`` column widths, twips, verbatim."""
    @property
    def cells(self) -> list[DocxCell]:
        """The present cells, row-major (a vMerge-continue cell is
        emitted as its own cell, inside the Restart span it continues)."""
    @property
    def caption(self) -> str | None:
        """The ``w:tblCaption`` accessibility caption (the raw layer's
        only caption field)."""

class DocxCell:
    """One docx table cell; ``==`` is structural (all five fields)."""
    @property
    def row(self) -> int:
        """0-based row."""
    @property
    def col(self) -> int:
        """0-based starting column (gridSpan accumulation)."""
    @property
    def text(self) -> str:
        """The cell's text (the same block walk as body blocks,
        trimmed)."""
    @property
    def row_span(self) -> int:
        """The row span: a vMerge Restart plus the same-column Continue
        cells below it; 1 otherwise."""
    @property
    def col_span(self) -> int:
        """The column span (``w:gridSpan``, clamped 1..=1000)."""

class DocxLink:
    """One docx hyperlink; ``==`` is structural (all five fields)."""
    @property
    def text(self) -> str:
        """The hyperlink's runs' text."""
    @property
    def href(self) -> str | None:
        """The external URL (rels-resolved); ``None`` for an internal
        link."""
    @property
    def anchor(self) -> str | None:
        """The internal bookmark name; ``None`` for an external link."""
    @property
    def fragment(self) -> str | None:
        """The URI fragment when an external link also declares
        ``w:anchor``."""
    @property
    def tooltip(self) -> str | None:
        """The screen-tip tooltip, when declared."""

class DocxImage:
    """One docx picture (a drawing with a relationship id; bytes never
    cross this surface); ``==`` is structural (all seven fields)."""
    @property
    def relationship_id(self) -> str:
        """The relationship id (``a:blip/@r:embed``, or a linked
        picture's ``@r:link``)."""
    @property
    def file_ext(self) -> str | None:
        """The image part's extension from the package's map ("png",
        ...); ``None`` when the part is not in the map."""
    @property
    def description(self) -> str | None:
        """The alt text (``wp:docPr/@descr``)."""
    @property
    def width_pt(self) -> float | None:
        """The declared width, points (EMU / 12700.0); ``None`` when the
        declared extent is not positive (an undeclared extent is 0)."""
    @property
    def height_pt(self) -> float | None:
        """The declared height, points (the same law)."""
    @property
    def inline(self) -> bool:
        """True for an inline drawing, false for a floating anchor."""
    @property
    def decorative(self) -> bool:
        """The ``adec:decorative`` flag (the alt-less placeholder
        pictures assistive technology skips)."""

class PptxStructure:
    """The pptx payload: the deck's slides in presentation order from the
    office_oxide RAW layer, each with its flattened shapes, notes, and
    comments. Entries carry container anchors, never boxes, and picture
    bytes never cross this surface. ``==`` is structural (all five
    fields)."""
    @property
    def slides(self) -> list[PptxSlide]:
        """The slides, presentation order, hidden slides included
        (``hidden`` says so)."""
    @property
    def has_macros(self) -> bool:
        """The presentation part's ``vbaProject`` relationship signal: a
        cheap macro-presence HINT, never a security decision (the
        standalone fail-closed ``has_macros()`` check is the
        authority)."""
    @property
    def unreadable_parts(self) -> list[str]:
        """Parts that could not be used, rendered ``part: reason`` (the
        report-the-loss law)."""
    @property
    def entries_truncated(self) -> bool:
        """True when the entry budget stopped the build (slides, shapes,
        paragraphs, tables, cells, links, images, comments, notes, and
        unreadable parts all spend it) or the raw layer omitted
        unreadable parts past its own report cap."""
    @property
    def text_truncated(self) -> bool:
        """True when the cumulative 64 MiB text budget omitted an entry,
        or a bounded metadata field was capped at 32,768 scalar
        values."""

class PptxSlide:
    """One pptx slide; ``==`` is structural (all seven fields)."""
    @property
    def index(self) -> int:
        """0-based presentation order (the container anchor)."""
    @property
    def name(self) -> str | None:
        """The slide's ``<p:cSld name>``; ``None`` when it declares
        none."""
    @property
    def hidden(self) -> bool:
        """``<p:sld show="0">``: the author hid the slide from the
        show. Its content is still reported."""
    @property
    def shapes(self) -> list[PptxShape]:
        """The slide's shapes, flattened iteratively in preorder (a
        group's children follow it, ``parent`` pointing back)."""
    @property
    def notes(self) -> list[PptxParagraph]:
        """The speaker notes' paragraphs; ``[]`` when the slide has no
        notes part."""
    @property
    def comments(self) -> list[PptxComment]:
        """The slide's comments, part order then comment order."""
    @property
    def damage(self) -> str | None:
        """Why the slide's part could not be read, when it could not
        (the slide keeps its place so a renderer can show the damage
        where it was)."""

class PptxShape:
    """One pptx shape (flattened; ``parent`` is always ``< index``);
    ``==`` is structural (all twelve fields)."""
    @property
    def index(self) -> int:
        """Position in the slide's flattened shape list."""
    @property
    def parent(self) -> int | None:
        """The containing group's ``index``; ``None`` for a top-level
        shape."""
    @property
    def id(self) -> int:
        """The shape's ``cNvPr`` id, verbatim (file-controlled, an
        anchor only)."""
    @property
    def kind(self) -> str:
        """``"shape" | "picture" | "group" | "table" | "graphic" |
        "connector" | "ole_object"``."""
    @property
    def name(self) -> str | None:
        """The shape's name from ``cNvPr``."""
    @property
    def paragraphs(self) -> list[PptxParagraph]:
        """The shape's text body paragraphs (``[]`` for a shape with no
        text)."""
    @property
    def alt_text(self) -> str | None:
        """The accessibility description (``cNvPr descr``)."""
    @property
    def placeholder(self) -> str | None:
        """The placeholder role (``p:ph type``)."""
    @property
    def placeholder_index(self) -> int | None:
        """The placeholder index (``p:ph idx``)."""
    @property
    def table(self) -> PptxTable | None:
        """``kind == "table"`` only: the grid."""
    @property
    def image(self) -> PptxImage | None:
        """A picture shape's metadata (never its bytes)."""
    @property
    def link(self) -> PptxLink | None:
        """The shape's own click-action link, separate from the
        hyperlinks on the runs inside it (``text`` is empty: a
        shape-level action has no text)."""

class PptxParagraph:
    """One pptx text-body paragraph; ``==`` is structural (all seven
    fields)."""
    @property
    def kind(self) -> str:
        """``"paragraph" | "list_item"`` (a list item when the file
        declares a bullet or auto-number on it)."""
    @property
    def level(self) -> int:
        """Outline level (``a:pPr lvl``), 0-based."""
    @property
    def text(self) -> str:
        """The paragraph's visible text: runs and field display text
        joined, each ``a:br`` a newline."""
    @property
    def list_format(self) -> str | None:
        """The declared bullet's kind: ``"char"`` | ``"auto_num"`` |
        ``"picture"``; ``None`` when the file declares none."""
    @property
    def start_number(self) -> int | None:
        """``auto_num`` only: the declared ``startAt``, when it is not
        1."""
    @property
    def marker(self) -> str | None:
        """``char`` only: the literal marker character (numbering
        schemes are described by ``list_format``/``start_number``, not
        by a rendered marker)."""
    @property
    def links(self) -> list[PptxLink]:
        """The hyperlinks of the runs inside this paragraph, run
        order."""

class PptxTable:
    """One pptx table; ``==`` is structural (all five fields)."""
    @property
    def rows(self) -> int:
        """Row count."""
    @property
    def cols(self) -> int:
        """Column count: the widest cell extent (``col + col_span``)
        across every cell, so a cell stays inside the grid even when
        the file declares a contradictory ``gridSpan`` on an
        ``hMerge`` continuation."""
    @property
    def first_row_header(self) -> bool:
        """``<a:tblPr firstRow="1">``: the first row is a header row (a
        table declaring no header reports ``False``)."""
    @property
    def last_row_header(self) -> bool:
        """``<a:tblPr lastRow="1">``: the last row is a totals row."""
    @property
    def cells(self) -> list[PptxCell]:
        """The cells, row-major; merge-continuation cells the raw layer
        parses are included and never hidden by this layer
        (``office_oxide 0.1.17`` drops self-closing ``<a:tc/>``
        elements)."""

class PptxCell:
    """One pptx table cell; ``==`` is structural (all eight fields)."""
    @property
    def row(self) -> int:
        """0-based row."""
    @property
    def col(self) -> int:
        """0-based starting column: an ``hMerge`` continuation takes the
        next physical cell slot, normally inside a preceding ``gridSpan``;
        any other cell starts after earlier non-continuation spans."""
    @property
    def text(self) -> str:
        """The cell's text: its paragraphs joined, one per line."""
    @property
    def row_span(self) -> int:
        """The declared ``rowSpan`` (1 when undeclared)."""
    @property
    def col_span(self) -> int:
        """The declared ``gridSpan`` (1 when undeclared); the declared
        column extent starts at ``col`` and always ends within ``cols``."""
    @property
    def h_merge(self) -> bool:
        """True when this cell is a horizontal merge continuation
        (continuations the raw layer parses are reported and never hidden
        by this layer; ``office_oxide 0.1.17`` drops self-closing
        ``<a:tc/>`` elements)."""
    @property
    def v_merge(self) -> bool:
        """True when this cell is a vertical merge continuation."""
    @property
    def links(self) -> list[PptxLink]:
        """The hyperlinks of the runs inside this cell, reading
        order."""

class PptxLink:
    """One pptx hyperlink; ``==`` is structural (all four fields)."""
    @property
    def text(self) -> str:
        """The hyperlinked runs' text (empty for a shape-level click
        action)."""
    @property
    def href(self) -> str | None:
        """The external URL; ``None`` for an internal target."""
    @property
    def anchor(self) -> str | None:
        """The internal target (a slide or anchor reference,
        ``ppaction://...`` included); ``None`` for an external one."""
    @property
    def tooltip(self) -> str | None:
        """The hover tooltip, when declared."""

class PptxImage:
    """One pptx picture's metadata (bytes never cross this surface);
    ``==`` is structural (all three fields)."""
    @property
    def relationship_id(self) -> str | None:
        """The relationship id the picture embeds
        (``a:blip r:embed``)."""
    @property
    def file_ext(self) -> str | None:
        """The image part's format ("png", "jpeg", ...); ``None`` when
        it could not be inferred."""
    @property
    def link_target(self) -> str | None:
        """A linked picture's external target (``a:blip r:link``): the
        image lives outside the package."""

class PptxComment:
    """One pptx slide comment; ``==`` is structural (both fields)."""
    @property
    def author(self) -> str | None:
        """The author name when the deck's author list resolves it."""
    @property
    def text(self) -> str:
        """The comment body text."""

class OdtStructure:
    """The odt payload: the text body's blocks in document order plus the
    note and comment bodies the body carries, from this crate's own streaming
    ``content.xml`` reader. ``==`` is structural (all seven fields)."""
    @property
    def blocks(self) -> list[OdfBlock]:
        """The body's blocks, document order (headings, paragraphs, list
        containers and their items, tables, frames, and groups)."""
    @property
    def footnotes(self) -> list[OdfBlock]:
        """The footnote bodies, reference order."""
    @property
    def endnotes(self) -> list[OdfBlock]:
        """The endnote bodies, reference order."""
    @property
    def comments(self) -> list[OdfBlock]:
        """The ``office:annotation`` bodies, document order."""
    @property
    def unreadable_parts(self) -> list[str]:
        """Parts that could not be used: a corrupt, unreadable, or over-cap
        (> 2 MiB) ``META-INF/manifest.xml`` (recorded without inspecting its
        declarations only when the plaintext ``content.xml`` parsed cleanly;
        a readable manifest within the 2 MiB cap declaring
        ``manifest:encryption-data`` refuses fail-closed). Capped at 32,768
        scalar values per entry and 100 entries."""
    @property
    def entries_truncated(self) -> bool:
        """True when the entry budget or cumulative text budget stopped the
        build, a populated cell was omitted past the 1,048,576 grid clamp, or
        a part was omitted past the unreadable-parts report cap. Never a
        refusal."""
    @property
    def text_truncated(self) -> bool:
        """True when the cumulative 64 MiB text budget omitted an entry, or a
        bounded metadata field was capped at 32,768 scalar values."""

class OdsStructure:
    """The ods payload: the spreadsheet's sheets in document order, from the
    same streaming reader. ``==`` is structural (all four fields)."""
    @property
    def sheets(self) -> list[OdfTable]:
        """The sheets (``table:table``), document order."""
    @property
    def unreadable_parts(self) -> list[str]:
        """Parts that could not be used (the same report-the-loss law as
        ``OdtStructure.unreadable_parts``)."""
    @property
    def entries_truncated(self) -> bool:
        """True when the entry budget or cumulative text budget stopped the
        build."""
    @property
    def text_truncated(self) -> bool:
        """True when the cumulative text budget omitted an entry, or a bounded
        metadata field or cell value was capped."""

class OdpStructure:
    """The odp payload: the presentation's pages in document order, from the
    same streaming reader. ``==`` is structural (all four fields)."""
    @property
    def slides(self) -> list[OdpSlide]:
        """The slides (``draw:page``), document order."""
    @property
    def unreadable_parts(self) -> list[str]:
        """Parts that could not be used (the same report-the-loss law as
        ``OdtStructure.unreadable_parts``)."""
    @property
    def entries_truncated(self) -> bool:
        """True when the entry budget or cumulative text budget stopped the
        build."""
    @property
    def text_truncated(self) -> bool:
        """True when the cumulative text budget omitted an entry, or a bounded
        metadata field was capped."""

class OdpSlide:
    """One odp slide; ``==`` is structural (all five fields)."""
    @property
    def index(self) -> int:
        """0-based document order (the container anchor)."""
    @property
    def name(self) -> str | None:
        """The ``draw:name`` attribute; ``None`` when the page declares
        none."""
    @property
    def blocks(self) -> list[OdfBlock]:
        """The slide's frames, text paragraphs, tables, and groups in
        document order."""
    @property
    def notes(self) -> list[OdfBlock]:
        """The ``presentation:notes`` bodies, frame by frame; ``[]`` when the
        page carries no notes."""
    @property
    def comments(self) -> list[OdfBlock]:
        """The ``office:annotation`` bodies attached to the slide."""

class OdfBlock:
    """One ODF block: a raw ODF element and the content it carries;
    ``==`` is structural (all seven fields)."""
    @property
    def kind(self) -> str:
        """``"heading" | "paragraph" | "list" | "list_item" | "table" |
        "frame" | "group"``, from the raw element."""
    @property
    def text(self) -> str:
        """The block's visible text (inline runs joined, ``text:s`` space
        runs expanded within the cumulative budget); ``""`` for list
        containers, groups, and table blocks (the cells carry their text)."""
    @property
    def level(self) -> int | None:
        """Headings: the declared ``text:outline-level``. Lists and list
        items: the 0-based nesting depth."""
    @property
    def style_name(self) -> str | None:
        """The raw ``text:style-name`` / ``draw:style-name``."""
    @property
    def table(self) -> OdfTable | None:
        """``kind == "table"`` only: the grid."""
    @property
    def links(self) -> list[OdfLink]:
        """The block's hyperlinks (``text:a``), document order. On ODT/ODP
        ``"table"`` blocks, hyperlinks from table cells attach here in
        row-major order."""
    @property
    def images(self) -> list[OdfImage]:
        """The block's image references, document order (metadata only). On
        ODT/ODP ``"table"`` blocks, inline images from table cells attach here
        in row-major order."""

class OdfTable:
    """One ODF table or spreadsheet sheet; ``==`` is structural (all five
    fields)."""
    @property
    def name(self) -> str | None:
        """The declared ``table:name``."""
    @property
    def rows(self) -> int:
        """The populated grid's row extent: one past the last row holding a
        non-empty or covered cell, clamped at 1,048,576 and never grown by
        trailing empty filler repeats."""
    @property
    def cols(self) -> int:
        """The populated grid's column extent (the same law)."""
    @property
    def header_rows(self) -> int:
        """The number of grid rows declared inside
        ``table:table-header-rows``."""
    @property
    def cells(self) -> list[OdfCell]:
        """The populated cells, row-major; empty filler cells are not
        emitted, and a covered cell is emitted with ``covered=True``."""

class OdfCell:
    """One ODF table cell; ``==`` is structural (all ten fields). On ODT/ODP
    tables, hyperlinks and inline images from cells attach to the owning
    ``"table"`` ``OdfBlock`` in row-major order; ODS sheets report values,
    text, and formulas only."""
    @property
    def row(self) -> int:
        """0-based row."""
    @property
    def col(self) -> int:
        """0-based starting column (span accumulation)."""
    @property
    def value(self) -> bool | float | str | None:
        """The cell's typed value, as the file states it
        (``office:value-type``); text is bounded at the per-field cap (on ODS
        ``max_cell_chars``) and ``value_truncated`` says whether it was cut.
        ODS ``date`` and ``time`` values are declared typed strings (``str``),
        so unlike xlsx decoded temporals they are capped by ``max_cell_chars``
        and set ``value_truncated``."""
    @property
    def text(self) -> str:
        """The cell's visible text: its paragraphs joined, one per line."""
    @property
    def formula(self) -> str | None:
        """The declared ``table:formula``, verbatim (``of:=`` prefix
        included)."""
    @property
    def row_span(self) -> int:
        """The declared ``table:number-rows-spanned`` (1 when undeclared),
        clamped to the 1,048,576 grid ceiling."""
    @property
    def col_span(self) -> int:
        """The declared ``table:number-columns-spanned`` (1 when
        undeclared), clamped to the 1,048,576 grid ceiling."""
    @property
    def covered(self) -> bool:
        """True for a ``table:covered-table-cell`` (a real cell the file
        carries inside a span; reported, never hidden)."""
    @property
    def value_truncated(self) -> bool:
        """True when this cell's value text was capped at the per-field
        limit."""
    @property
    def formula_truncated(self) -> bool:
        """True when this cell's formula text was capped at the per-field
        limit."""

class OdfLink:
    """One ODF hyperlink (``text:a``); ``==`` is structural (all three
    fields)."""
    @property
    def text(self) -> str:
        """The linked runs' text, bounded by the cumulative text budget."""
    @property
    def href(self) -> str | None:
        """The ``xlink:href`` target."""
    @property
    def title(self) -> str | None:
        """The ``xlink:title`` hover text."""

class OdfImage:
    """One ODF image reference (bytes never cross this surface); ``==`` is
    structural (all three fields)."""
    @property
    def href(self) -> str | None:
        """The ``xlink:href`` target (a package path or an external URL)."""
    @property
    def name(self) -> str | None:
        """The enclosing frame's ``draw:name``."""
    @property
    def alt_text(self) -> str | None:
        """The accessibility text (``svg:title``, then ``svg:desc``)."""

class XlsxStructure:
    """The xlsx payload: the worksheets (kind-filtered from the raw
    layer's own list), the chart/dialog sheet names, the declared workbook
    tabs in ``xl/workbook.xml`` order (each a declared name plus kind), the
    defined names, the unreadable sheets, and the unreadable package parts.
    ``==`` is structural (all ten fields)."""
    @property
    def sheets(self) -> list[XlsxSheet]:
        """The worksheets, sheet order, hidden and macro sheets served —
        built from the raw layer's OWN worksheet list (never zip'd
        against ``workbook.sheets``, which also names chartsheets and
        partless sheets)."""
    @property
    def chartsheets(self) -> list[str]:
        """The workbook's chart/dialog sheet names (kind-tagged entries
        with no cells in the raw layer's list), capped at ``max_cell_chars``."""
    @property
    def tabs(self) -> list[XlsxTab]:
        """The workbook's declared tabs in ``xl/workbook.xml`` order, each
        a declared name plus kind (``"worksheet" | "macro" | "chart" |
        "dialog" | "unreadable" | "unknown"``), capped at ``max_cell_chars``.
        ``tabs[i]`` is the declared workbook ordinal for the emitted prefix.
        In the untruncated case ``sheets`` lists parsed worksheets/macros in
        the same order as their resolved tabs, except that an ambiguous
        duplicate-name group keeps its parsed sheets while all its tabs are
        ``unknown``. The shared entry or text budget stops ``tabs`` at a
        prefix, while ``sheets`` and other metadata may be complete or
        partial depending on charge order."""
    @property
    def defined_names(self) -> list[XlsxDefinedName]:
        """The workbook-level defined names."""
    @property
    def date1904(self) -> bool:
        """The 1904 date system flag."""
    @property
    def unreadable_sheets(self) -> list[str]:
        """Names of sheets whose part could not be parsed (the intact
        sheets are served; the loss is on record), capped at ``max_cell_chars``."""
    @property
    def unreadable_parts(self) -> list[str]:
        """Names of non-sheet package parts that could not be read or parsed
        (such as a malformed ``xl/styles.xml`` or a damaged relationship
        part), capped at ``max_cell_chars``. When ``xl/styles.xml`` fails to
        parse, numeric date serials stay ordinary ``"number"`` cells and the
        failed part is recorded here."""
    @property
    def entries_truncated(self) -> bool:
        """True when emission stopped at ``MAX_STRUCTURE_ENTRIES`` (shared
        across metadata entries and cells), when upstream omitted unreadable
        sheets or parts past its own report cap, or when the cumulative
        64 MiB emitted-text budget omitted sheets, cells, or metadata
        entries."""
    @property
    def text_truncated(self) -> bool:
        """True when any file-controlled variable-length text field was
        capped at ``max_cell_chars``, or when the cumulative text budget
        omitted an entry."""
    @property
    def number_format_omitted(self) -> bool:
        """True when a number format's code exceeded 255 scalar values
        and was omitted: the cells that named it stay non-temporal with
        ``number_format=None``."""

class XlsxTab:
    """One declared workbook tab; ``==`` is structural (both fields)."""
    @property
    def name(self) -> str:
        """The tab's declared name, capped at ``max_cell_chars``."""
    @property
    def kind(self) -> str:
        """``"worksheet" | "macro" | "chart" | "dialog" | "unreadable" |
        "unknown"``: the declaration's resolved kind (the raw layer's sheet
        kind, an unreadable report match, or ``unknown`` when neither
        resolved unambiguously, including mixed duplicate outcomes or a
        report omitted past the upstream cap)."""

class XlsxSheet:
    """One xlsx worksheet; ``==`` is structural (all thirteen fields)."""
    @property
    def name(self) -> str:
        """The sheet's display name, capped at ``max_cell_chars``."""
    @property
    def state(self) -> str:
        """``"visible" | "hidden" | "veryHidden"``."""
    @property
    def used_range(self) -> str | None:
        """The used range, COMPUTED from the parsed cells — min/max over
        every present cell, styled-but-empty included — rendered
        ``"A1:D10"``. NOT the declared ``<dimension>`` (attacker-
        controlled, frequently absent); ``None`` for a sheet with no
        cells."""
    @property
    def declared_dimension(self) -> str | None:
        """The declared ``<dimension>`` string, capped at ``max_cell_chars``
        (provenance, never the used range's source)."""
    @property
    def max_row(self) -> int | None:
        """The used range's max row index, 0-based; ``None`` for an
        empty sheet."""
    @property
    def max_col(self) -> int | None:
        """The used range's max column index, 0-based (the same law)."""
    @property
    def cells(self) -> list[XlsxCell]:
        """The present cells, row-major, sparse."""
    @property
    def merged_cells(self) -> list[str]:
        """The merged ranges as ref strings ("B2:C3"), capped at
        ``max_cell_chars``."""
    @property
    def hyperlinks(self) -> list[XlsxHyperlink]:
        """The sheet's hyperlinks, part order."""
    @property
    def comments(self) -> list[XlsxComment]:
        """The sheet's cell comments, document order."""
    @property
    def formulas_dropped(self) -> int:
        """Number of formulas dropped upstream by the parser (e.g. an
        oversized shared-formula master or followers past the parser's text
        budget). Never incremented for local ``max_cell_chars`` capping."""
    @property
    def comments_truncated(self) -> bool:
        """True when comments were omitted from this sheet — either upstream
        by the parser or locally because ``MAX_STRUCTURE_ENTRIES`` or the
        cumulative 64 MiB text budget stopped emitting this sheet's comment
        list."""
    @property
    def damage(self) -> str | None:
        """Set when the worksheet's XML is malformed or truncated and only
        rows before the damage were salvaged: describes what was kept and
        where parsing stopped. Capped at ``max_cell_chars`` and charged
        against the cumulative 64 MiB text budget; ``None`` for intact
        worksheets."""

class XlsxCell:
    """One xlsx cell: the value AS THE FILE STATES IT, discriminated by
    ``type``, never coerced; ``==`` is structural (all twelve fields)."""
    @property
    def ref(self) -> str:
        """The cell reference ("B3")."""
    @property
    def row(self) -> int:
        """0-based row."""
    @property
    def col(self) -> int:
        """0-based column."""
    @property
    def type(self) -> str:
        """``"number" | "string" | "boolean" | "error" | "date" |
        "datetime" | "time" | "duration" | "empty"``. A numeric cell
        whose cell-level number format (``<c s="...">``) is a date,
        datetime, time or elapsed-duration format is decoded to a strict
        ISO-8601 value (row- and column-carried styles on ``<row s="...">``
        and ``<col style="...">`` are not inherited); an out-of-range,
        phantom 1900-02-29, negative calendar/time, or non-finite serial
        keeps its declared kind with ``value=None`` and ``raw_serial``
        set."""
    @property
    def value(self) -> bool | float | str | None:
        """The value by ``type``: number -> float, boolean -> bool,
        string/error -> str, a decoded temporal cell -> the ISO-8601
        string, empty -> None. Text is bounded at the per-field cap
        (``max_cell_chars=``; 32,768 Unicode scalar values when unset):
        UTF-8 codepoint-boundary safe, no ellipsis, and
        ``value_truncated`` says whether this cell's text was cut.
        ISO-8601 temporal values are bounded by construction and are
        never cut."""
    @property
    def formula(self) -> str | None:
        """The resolved ``<f>`` formula text (including shared-formula
        follower expansion), capped at ``max_cell_chars``."""
    @property
    def has_cached_value(self) -> bool:
        """Formula cells: whether a cached value rode the file (a
        formula whose cached ``<v>`` is absent reports False; a
        ``t="e"`` cell with no ``<v>`` parses to the empty error string
        and reports True). Note: when upstream drops a shared formula,
        ``formula`` is ``None`` and ``has_cached_value`` is ``False``."""
    @property
    def raw_serial(self) -> float | None:
        """The numeric value exactly as the file stores it, on a numeric
        cell whose number format decoded as temporal (a refused or
        non-finite serial included, so ``<v>NaN</v>`` surfaces as NaN);
        ``None`` everywhere else."""
    @property
    def number_format_id(self) -> int | None:
        """The effective number-format id from the cell's stylesheet entry
        (``<c s="...">``, one-level ``cellStyleXfs`` fallback included;
        row- and column-carried styles on ``<row s="...">`` and
        ``<col style="...">`` are not inherited); ``None`` when unstyled
        or the unoverridden General format."""
    @property
    def number_format(self) -> str | None:
        """The effective number-format code (canonical built-in or
        workbook-declared, at most 255 scalar values); ``None`` when
        unstyled, General, omitted for size (see
        ``XlsxStructure.number_format_omitted``), or a built-in id whose
        canonical code text is not carried (the locale 27–36 and 50–58
        formats, where ``number_format_id`` is still reported)."""
    @property
    def value_truncated(self) -> bool:
        """True when this cell's value text was capped at ``max_cell_chars``
        (numeric, boolean, temporal and empty cells are never truncated)."""
    @property
    def formula_truncated(self) -> bool:
        """True when this cell's formula text was capped at
        ``max_cell_chars``."""

class XlsxDefinedName:
    """One defined name; ``==`` is structural (all six fields)."""
    @property
    def name(self) -> str:
        """The name, capped at ``max_cell_chars``."""
    @property
    def value(self) -> str:
        """The formula/reference value, capped at ``max_cell_chars``."""
    @property
    def local_sheet_id(self) -> int | None:
        """The sheet the name is scoped to, 0-based into the WORKBOOK's
        own sheet list (chartsheets included), verbatim; ``None`` for a
        workbook-level name."""
    @property
    def local_sheet_name(self) -> str | None:
        """That sheet's display name, resolved from the workbook's sheet
        list when in range, capped at ``max_cell_chars``."""
    @property
    def hidden(self) -> bool:
        """The name's hidden flag."""
    @property
    def text_truncated(self) -> bool:
        """True when ``name``, ``value``, or ``local_sheet_name`` was
        capped at ``max_cell_chars``."""

class XlsxHyperlink:
    """One xlsx sheet hyperlink; ``==`` is structural (all five
    fields)."""
    @property
    def cell_ref(self) -> str:
        """The cell the link sits on, capped at ``max_cell_chars``."""
    @property
    def href(self) -> str | None:
        """The external URL, capped at ``max_cell_chars``; ``None`` for an
        internal location."""
    @property
    def anchor(self) -> str | None:
        """The internal location (sheet/cell), capped at ``max_cell_chars``;
        ``None`` for a URL."""
    @property
    def tooltip(self) -> str | None:
        """The tooltip, capped at ``max_cell_chars``, when declared."""
    @property
    def text_truncated(self) -> bool:
        """True when ``cell_ref``, ``href``, ``anchor``, or ``tooltip`` was
        capped at ``max_cell_chars``."""

class XlsxComment:
    """One xlsx cell comment; ``==`` is structural (all four fields)."""
    @property
    def cell_ref(self) -> str:
        """The cell the comment is attached to, capped at
        ``max_cell_chars``."""
    @property
    def author(self) -> str | None:
        """The comment's author, capped at ``max_cell_chars``, when the
        part names one."""
    @property
    def text(self) -> str:
        """The comment's text, capped at ``max_cell_chars``."""
    @property
    def text_truncated(self) -> bool:
        """True when ``cell_ref``, ``author``, or ``text`` was capped at
        ``max_cell_chars``."""

class HtmlStructure:
    """The html payload: the conversion lane's own parse run once with
    the structure collector on — the flat node array, the conversion
    output discarded (no second tables list: the Table nodes carry the
    grids). ``==`` is structural (both fields)."""
    @property
    def nodes(self) -> list[HtmlNode]:
        """The nodes, reading order, parents before children (the
        auto-built Group tree IS the heading tree)."""
    @property
    def entries_truncated(self) -> bool:
        """True when nodes stopped at ``MAX_STRUCTURE_ENTRIES``: the kept
        prefix stays index-sound (parents are always earlier) and every
        kept node's children is filtered to kept indices."""

class HtmlNode:
    """One html node (the NINE reachable kinds — "heading", "paragraph",
    "list", "list_item", "table", "image", "code", "quote", "group"; an
    unreachable variant is a typed refusal, never a silent kind=None);
    ``==`` is structural (all fourteen fields)."""
    @property
    def id(self) -> str:
        """The crate's deterministic node id."""
    @property
    def parent(self) -> int | None:
        """The parent node's index (``None`` for roots) — always
        earlier."""
    @property
    def children(self) -> list[int]:
        """The children's indices, reading order."""
    @property
    def attributes(self) -> dict[str, str] | None:
        """The crate's per-node attribute map — headings carry
        ``{"id": ...}`` when the source heading had one; image nodes
        carry ``None`` (the collector drops img attributes: declared
        image dimensions are NOT served — the disclosed v1 gap, the
        visitor-feature path the v1.x completion)."""
    @property
    def kind(self) -> str:
        """The node kind (the nine reachable ones)."""
    @property
    def text(self) -> str | None:
        """The node's text (heading/paragraph/list_item/code)."""
    @property
    def level(self) -> int | None:
        """Heading level 1-6 (a Group: the level that created it)."""
    @property
    def ordered(self) -> bool | None:
        """List: whether ordered."""
    @property
    def language(self) -> str | None:
        """Code: the language, when declared."""
    @property
    def label(self) -> str | None:
        """Group: the section label — the creating heading's text (the
        crate's ``label`` and ``heading_text`` are the same string)."""
    @property
    def src(self) -> str | None:
        """Image: the src URL."""
    @property
    def alt(self) -> str | None:
        """Image: the alt text."""
    @property
    def grid(self) -> HtmlGrid | None:
        """Table: the grid. Nested tables: the inner grid is ALSO
        collected (its own Table node, the inner table closing first)
        while the outer cell carries the flattened text — the observed
        collector behavior, disclosed."""
    @property
    def annotations(self) -> list[HtmlAnnotation]:
        """Inline annotations, byte offsets into ``text``. A link's
        enclosing section is the nearest GROUP ancestor (walk ``parent``;
        headings have no children — a heading CREATES a Group sibling,
        and a link on a heading lives on the Heading node itself)."""

class HtmlGrid:
    """One html table grid; ``==`` is structural (all three fields)."""
    @property
    def rows(self) -> int:
        """The grid's row count."""
    @property
    def cols(self) -> int:
        """The grid's column count."""
    @property
    def cells(self) -> list[HtmlGridCell]:
        """The origin cells, ordered by (row, col), sparse under spans.
        A table's first bare ``<tr>`` (no thead/tbody wrapper) is the
        collector's own header inference."""

class HtmlGridCell:
    """One html grid cell; ``==`` is structural (all six fields)."""
    @property
    def content(self) -> str:
        """The cell's text."""
    @property
    def row(self) -> int:
        """0-based row."""
    @property
    def col(self) -> int:
        """0-based column."""
    @property
    def row_span(self) -> int:
        """The row span (1 unless a merge covers)."""
    @property
    def col_span(self) -> int:
        """The column span (1 unless a merge covers)."""
    @property
    def is_header(self) -> bool:
        """Whether this is a header cell (a ``<th>``, or a row under a
        ``<thead>``/first-bare-row)."""

class HtmlAnnotation:
    """One inline annotation on an html node's text; ``==`` is
    structural (all five fields)."""
    @property
    def kind(self) -> str:
        """``"link" | "bold" | "italic" | "underline" |
        "strikethrough" | "code" | "subscript" | "superscript" |
        "highlight"``."""
    @property
    def start(self) -> int:
        """Start byte offset into the node's text (inclusive)."""
    @property
    def end(self) -> int:
        """End byte offset (exclusive)."""
    @property
    def url(self) -> str | None:
        """Link: the href, verbatim (no decoding, no resolution)."""
    @property
    def title(self) -> str | None:
        """Link: the ``title`` attribute, when declared."""

class MsgStructure:
    """The msg payload: the crate's own MS-OXMSG reader. The sender and the
    To/Cc/Bcc recipients (an SMTP address preferred over an X.500 DN, the
    directory named by ``address_type``), the envelope fields, and every
    body part raw — ``body_format`` says which part the property table
    selects, ``body_text``/``body_html`` carry what the message actually
    stores. Attachments are metadata only: payload bytes never cross this
    surface. ``==`` is structural (all seventeen fields)."""
    @property
    def sender(self) -> MsgPerson | None:
        """The sender (the ``From:`` parts), when the message names one."""
    @property
    def to(self) -> list[MsgPerson]:
        """The To recipients, in the message's recipient order."""
    @property
    def cc(self) -> list[MsgPerson]:
        """The Cc recipients."""
    @property
    def bcc(self) -> list[MsgPerson]:
        """The Bcc recipients."""
    @property
    def subject(self) -> str | None:
        """``PidTagSubject``, verbatim (trailing NULs stripped)."""
    @property
    def message_class(self) -> str | None:
        """``PidTagMessageClass`` ("IPM.Note", …)."""
    @property
    def sent_at(self) -> str | None:
        """``PidTagClientSubmitTime``, RFC 3339 UTC; never conflated with
        ``received_at``."""
    @property
    def received_at(self) -> str | None:
        """``PidTagMessageDeliveryTime``, RFC 3339 UTC."""
    @property
    def message_id(self) -> str | None:
        """``PidTagInternetMessageId``."""
    @property
    def in_reply_to(self) -> str | None:
        """``PidTagInReplyToId``."""
    @property
    def body_format(self) -> str:
        """Which body part the property table selects: ``"html"``,
        ``"rtf"``, ``"plain"``, or ``"none"``."""
    @property
    def body_text(self) -> str | None:
        """The raw ``PR_BODY`` text, decoded through the message
        codepage."""
    @property
    def body_html(self) -> str | None:
        """The raw decoded ``PR_HTML``: UNTRUSTED raw email HTML, so
        sanitize it before rendering in a browser or webview. Read from
        the first present ``PtypBinary``, ``PtypString``, or
        ``PtypString8`` spelling (``PtypString`` decodes as UTF-16LE;
        ``PtypBinary`` and ``PtypString8`` decode through
        ``PidTagInternetCodepage``, ``PidTagMessageCodepage``, or HTML
        encoding detection). ``None`` for an MS-OXRTFEX ``\\fromhtml1``
        message: V1 does not de-encapsulate the HTML, and the payload
        says so rather than handing back markup it did not extract."""
    @property
    def has_rtf(self) -> bool:
        """Whether an RTF body property is present."""
    @property
    def attachments(self) -> list[MsgAttachment]:
        """The attachments, metadata only, in the message's own order."""
    @property
    def unreadable_parts(self) -> list[str]:
        """Independent metadata losses the parse worked around (an
        unassigned codepage, an unrepresentable timestamp, a missing value
        or payload stream, a recipient without a usable type, a non-storage
        root entry carrying a collection prefix, or a declared collection
        count above the storages found), capped at 32; a resource-safety
        failure refuses the call instead."""
    @property
    def entries_truncated(self) -> bool:
        """True when a list cap stopped the build (the recipient and
        attachment caps or the ``unreadable_parts`` cap); never set for a
        resource-safety refusal, which fails the call."""

class MsgPerson:
    """One message address (a sender or a recipient); ``==`` is structural
    (all three fields)."""
    @property
    def name(self) -> str | None:
        """The display name."""
    @property
    def address(self) -> str | None:
        """The address: an SMTP spelling wins over an X.500 DN."""
    @property
    def address_type(self) -> str | None:
        """``"SMTP"`` when the address came from an SMTP property;
        otherwise the message's own address type (``"EX"`` for an X.500
        DN)."""

class MsgAttachment:
    """One attachment's metadata; the payload bytes never cross this
    surface. ``==`` is structural (all seven fields)."""
    @property
    def index(self) -> int:
        """The message's own attachment number
        (``__attach_version1.0_#<hex>``)."""
    @property
    def filename(self) -> str | None:
        """The filename (long over short over display name), NUL-stripped
        and UNTRUSTED: the message chooses it, so never use it as a path
        without the caller's own containment check."""
    @property
    def mime_type(self) -> str | None:
        """``PidTagAttachMimeTag``."""
    @property
    def content_id(self) -> str | None:
        """``PidTagAttachContentId``, the inline-part identifier."""
    @property
    def size_bytes(self) -> int | None:
        """A by-value payload stream's declared length, read from the
        container's directory entry; the bytes are never read. ``None`` for
        every other method, which keeps its payload elsewhere."""
    @property
    def method(self) -> str:
        """``"by_value" | "embedded_msg" | "reference" | "ole" |
        "other"``."""
    @property
    def is_inline(self) -> bool:
        """Whether the attachment is an inline part (``content_id``
        present)."""

class VttStructure:
    """The unified WebVTT/SRT transcript payload: timed cues in document
    order, an optional WebVTT header, WebVTT ``NOTE`` bodies, bounded
    recovery diagnostics, and the truncation flags. The wire format is the
    report's ``format`` (``"vtt"`` or ``"srt"``), never duplicated here.
    ``==`` is structural (all six fields)."""
    @property
    def cues(self) -> list[VttCue]:
        """The timed cues in document order: never sorted; overlaps,
        nonmonotonic starts, zero-duration, and inverted cues stay
        verbatim."""
    @property
    def header(self) -> str | None:
        """Raw WebVTT header text (signature-line trailing text plus
        pre-cue header lines, LF-normalized); ``None`` when empty and
        always ``None`` for SRT."""
    @property
    def notes(self) -> list[str]:
        """WebVTT ``NOTE`` bodies in document order; always empty for
        SRT."""
    @property
    def unreadable_parts(self) -> list[str]:
        """Bounded ``"line N: <reason>"`` diagnostics for skipped
        malformed cue blocks, stray non-cue blocks, and cues skipped past
        the 64-entry nesting depth limit."""
    @property
    def entries_truncated(self) -> bool:
        """True when the structure budget or diagnostic cap stopped
        emission."""
    @property
    def text_truncated(self) -> bool:
        """True when the cumulative text budget omitted an entry or a
        metadata field was capped at 32,768 Unicode scalar values."""

class VttCue:
    """One timed WebVTT or SRT cue; ``==`` is structural (all six stored
    fields; ``speaker`` is derived)."""
    @property
    def index(self) -> int:
        """Contiguous 0-based position in the emitted ``cues`` list."""
    @property
    def cue_id(self) -> str | None:
        """Verbatim cue identifier (WebVTT identifier line or SRT counter
        string, leading zeroes preserved); ``None`` when omitted."""
    @property
    def start_ms(self) -> int:
        """Exact start time in integer milliseconds."""
    @property
    def end_ms(self) -> int:
        """Exact end time in integer milliseconds."""
    @property
    def speakers(self) -> list[str]:
        """Distinct nonempty WebVTT ``<v>`` voice names in
        first-appearance order; always empty for SRT."""
    @property
    def speaker(self) -> str | None:
        """Derived convenience property: ``speakers[0]`` iff exactly one
        distinct speaker, otherwise ``None``."""
    @property
    def text(self) -> str:
        """Semantic plain cue text with dialect markup stripped and
        internal newlines preserved."""

def document_structure(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
    max_cell_chars: int | None = ...,
) -> DocumentStructure:
    """The structure surface: one report whose
    ``format`` discriminates and whose ``payload`` is exactly one of
    :class:`DocxStructure` / :class:`XlsxStructure` / :class:`PptxStructure`
    / :class:`OdtStructure` / :class:`OdsStructure` / :class:`OdpStructure`
    / :class:`HtmlStructure` / :class:`MsgStructure` / :class:`VttStructure`
    (isinstance narrowing). docx: the raw layer's blocks (headings via the
    ladder — ``level`` clamped 1..=6 plus the raw ``outline_level`` —
    effective-property list state, block text, table grids with
    gridSpan/vMerge spans, links, real pictures, the section partition,
    note counts, unreadable_parts, ``has_macros``); xlsx: the worksheets
    (hidden/macro served, chart/dialog tabs named), the declared workbook tab
    order in ``tabs``, the used range COMPUTED from the parsed cells, values as
    the file states them
    (``type``-discriminated, shared strings dereferenced and bounded at the
    per-field text cap, numeric date/datetime/time/duration number formats
    decoded to strict ISO-8601 with ``raw_serial`` and format provenance),
    formulas text+cache both labeled, merges, hyperlinks, comments, defined
    names, unreadable_sheets, unreadable_parts; pptx: the raw layer's slides
    (index, name, hidden, damage), iteratively flattened shapes in preorder
    (``shape | picture | group | table | graphic | connector | ole_object``),
    paragraphs with declared bullets and joined hyperlinks, tables with spans
    and merge flags, metadata-only pictures, speaker notes, comments with
    resolved authors, ``has_macros``, and ``unreadable_parts``; odt: the
    crate's own streaming ``content.xml`` reader (headings, paragraphs,
    list containers and items, tables, frames, groups, footnote/endnote/
    comment bodies, hyperlinks, metadata-only image references); ods: the
    same reader's sheets (typed values, formulas, spans, covered cells,
    header rows, and a grid extent that trailing empty filler repeats never
    grow); odp: the same reader's pages (frames as blocks, speaker notes,
    comments); html: the
    conversion lane's own parse with the structure collector on (the nine
    reachable node kinds, heading id attributes, link annotations with byte
    ranges, table grids with spans/header flags) — the conversion output
    discarded; msg: the crate's own MS-OXMSG reader (sender, To/Cc/Bcc with
    SMTP over X.500 spellings, envelope fields, sent/received kept apart,
    every body part raw, metadata-only attachments, ``unreadable_parts``);
    vtt: the unified WebVTT/SRT transcript payload (timed cues with
    optional cue ids and distinct ``<v>`` speakers, WebVTT header and
    ``NOTE`` bodies, and bounded diagnostics).
    Entries carry container anchors, never boxes. Every refused format (pdf,
    doc/xls/ppt, rtf/epub/csv) refuses on EVERY backend
    with a format-level ValueError fired before the authoritative
    whole-document read (pdf's answer is already page_layout/page_tables;
    a ZIP whose outer directory lies past the prefix resolves that bounded
    tail directory first, so its refusal precedes the read too, and one that
    does not resolve there defers the refusal to the full read; "no structure surface", never
    "unreadable");
    the served office rows refuse ``"anydoc"`` as a
    capability; odt/ods/odp are served by this crate's own reader on
    ``backend="auto"`` only (``backend="oxide"`` is conversion's
    UnsupportedBackend refusal because office_oxide cannot read ODF, while
    ``backend="anydoc"`` is a capability refusal because anydoc's ODF lane is
    whole-document markdown only); html's and msg's forced backends are
    conversion's own UnsupportedBackend pair; vtt/srt are served natively
    on ``backend="auto"`` only (``backend="oxide"`` and ``backend="anydoc"``
    are conversion's UnsupportedBackend pair); an OLE container under the
    Excel kind refuses with the legacy-xls-or-encrypted-xlsx union message.
    ``format=`` is trusted and never re-sniffed (``sniff()`` is the
    fix-it). There is NO ``password=``: no served format accepts one. An
    explicit ``max_bytes=`` binds before the read; ``None`` keeps the
    32 MiB default ceiling on every served row; the office/ODF/html 200,000-entry
    payload cap (shared across metadata entries and cells on xlsx, across
    blocks/tables/cells/links/images/breaks/notes/unreadable parts on docx,
    across slides/shapes/paragraphs/tables/cells/links/images/notes/comments/unreadable
    parts on pptx, across blocks/notes/comments/tables/cells/links/images on
    odt/odp and sheets/cells on ods, and across nodes/grid-cells on html) and
    the 64 MiB cumulative emitted-text budget on docx/xlsx/pptx/odt/ods/odp
    truncate with ``entries_truncated`` / ``text_truncated``, never refusing; msg has its
    own caps of 2,048 recipients, 2,048 attachments, and 32 unreadable-part
    records.
    ``max_cell_chars=`` bounds each emitted file-controlled variable-length
    xlsx text field (worksheet names, declared dimensions, worksheet
    damage notices, merged-cell ranges, tab names, chartsheet names,
    unreadable-sheet names, and unreadable-part names, defined names,
    hyperlinks, comments, cell values, and formulas), and on ods each typed
    string cell value (including ``date``
    and ``time`` values, which are declared typed strings) and formula,
    in Unicode scalar values (``None`` applies the 32,768
    default; on xlsx, decoded ISO-8601 temporal values are bounded by
    construction and never cut, whereas ods ``date``/``time`` values are typed
    strings and are capped by ``max_cell_chars``, setting ``value_truncated``),
    and all file-controlled variable-length text across the payload
    (including per-cell ``number_format`` strings) also stays inside the 64 MiB
    cumulative emitted-text budget; capped items report their truncation
    flag and either bound sets ``text_truncated`` on the payload. A
    non-``None`` cap on docx/pptx/odt/odp/html/msg/vtt/srt is a ``ValueError``. A
    number-format
    code past 255 scalar values is omitted, reported on
    ``number_format_omitted``. The whole read+resolve+structure pass runs
    GIL-free."""

class FurniturePattern:
    """One detected running header or footer pattern: the normalised template,
    the first observed line, the matched pages after edge peeling, and the
    evidence lane that qualified it. ``parity`` and ``evidence`` reflect
    pre-peel qualification while ``pages`` and ``coverage`` are recomputed
    after peeling. Read-only and structurally comparable."""
    @property
    def band(self) -> Literal["header", "footer"]:
        """The physical edge the pattern belongs to."""
    @property
    def slot(self) -> int:
        """The zero-based non-empty-line rank from the physical edge."""
    @property
    def fingerprint(self) -> Literal["exact", "numeric_template"]:
        """The normalisation track that formed the pattern."""
    @property
    def template(self) -> str:
        """The canonical normalised template."""
    @property
    def sample(self) -> str:
        """The first observed trimmed original line, terminator excluded."""
    @property
    def pages(self) -> list[int]:
        """The zero-based matched pages after peeling, ascending and unique.
        Returns a fresh list on each access; bind once before looping."""
    @property
    def coverage(self) -> float:
        """The fraction of non-empty pages the pattern covers after peeling."""
    @property
    def parity(self) -> Literal["all", "odd", "even"]:
        """The page-parity scope that supported the pattern during pre-peel
        qualification."""
    @property
    def evidence(self) -> Literal["quorum", "run"]:
        """The evidence lane that qualified the pattern before edge peeling."""

class FurnitureLine:
    """One matched physical line in a page string. Offsets are half-open Python
    codepoint positions into the page text, excluding the line terminator."""
    @property
    def page_index(self) -> int:
        """The zero-based page index."""
    @property
    def line_index(self) -> int:
        """The zero-based physical line index, including blank lines."""
    @property
    def band(self) -> Literal["header", "footer"]:
        """The physical edge the line belongs to."""
    @property
    def start(self) -> int:
        """The inclusive codepoint offset of the line content."""
    @property
    def end(self) -> int:
        """The exclusive codepoint offset before the line terminator."""
    @property
    def pattern_index(self) -> int:
        """The index of the owning pattern in ``PageFurniture.patterns``."""

class PageFurniture:
    """A frozen page-furniture detection report with matched patterns, lines,
    per-page line lookup, and exact fail-closed stripping."""
    @property
    def page_count(self) -> int:
        """The number of pages examined."""
    @property
    def non_empty_page_count(self) -> int:
        """The number of pages with at least one non-empty line."""
    @property
    def patterns(self) -> list[FurniturePattern]:
        """The qualified patterns in deterministic first-seen order. Returns a
        fresh list on each access; bind once before looping."""
    @property
    def lines(self) -> list[FurnitureLine]:
        """The matched lines in ascending page and line index order. Returns a
        fresh list on each access; bind once before looping, or use
        ``page_lines(page_index)`` for per-page lookups."""
    def page_lines(self, page_index: int) -> list[FurnitureLine]:
        """The matched lines on one page; `IndexError` when out of range."""
    def strip(
        self,
        pages: Sequence[str],
        *,
        band: Literal["both", "header", "footer"] = ...,
    ) -> list[str]:
        """Remove the selected matched lines from the supplied pages, returning
        the stripped copies with untouched pages preserved by identity."""

def detect_page_furniture(
    pages: Sequence[str],
    *,
    header_lines: int = ...,
    footer_lines: int = ...,
    min_pages: int = ...,
    min_ratio: float = ...,
) -> PageFurniture:
    """Detect repeated running headers and footers across page texts and return
    a frozen ``PageFurniture`` report.

    Page furniture is the collective term for the running elements repeated at
    page edges: running headers, footers, page numbers, watermarks, and Bates
    stamps.

    ``pages`` is a sequence of page strings, each page split on CRLF, LF, or CR
    without normalizing its text. ``header_lines`` and ``footer_lines`` bound
    how many non-empty lines are considered from each edge (0 to 16; 0 disables
    that band). ``min_pages`` requires at least 2 supporting non-empty pages and
    ``min_ratio`` requires a finite coverage ratio in (0.0, 1.0]. Validation
    happens before the GIL-free analysis pass. The report exposes detected
    ``patterns``, matched ``lines``, ``page_lines(page_index)``, and
    ``strip(pages, band=...)`` for exact fail-closed removal."""

class PdfFormWidget:
    """One ``pdf_form_fields`` visual widget: its resolved page placement,
    render-space ``bbox``, raw ``appearance_state``, and deterministic
    ``on_state``. A native frozen pyclass exposed directly; ``==`` is
    structural across all four fields and ``__repr__`` bounds the two state
    strings."""
    @property
    def page_index(self) -> int | None:
        """Resolved 0-based physical page index; ``None`` when unplaced."""
    @property
    def bbox(self) -> tuple[float, float, float, float] | None:
        """Render-space ``(x, y, w, h)`` in points; ``None`` when unplaced or
        when ``/Rect`` or the page frame is invalid."""
    @property
    def appearance_state(self) -> str | None:
        """Raw ``/AS`` appearance state name."""
    @property
    def on_state(self) -> str | None:
        """Deterministic non-``"Off"`` appearance key from ``/AP /N``."""

class PdfFormField:
    """One ``pdf_form_fields`` terminal field: its dot-qualified name, typed
    value, local tooltip and options, effective flags, derived helpers, and
    visual widgets. A native frozen pyclass exposed directly; ``==`` is
    structural and ``__repr__`` never prints ``value`` or ``tooltip``."""
    @property
    def name(self) -> str | None:
        """The dot-qualified ``/T`` chain; ``None`` when anonymous."""
    @property
    def field_type(
        self,
    ) -> Literal[
        "text",
        "checkbox",
        "radio",
        "push_button",
        "combo_box",
        "list_box",
        "signature",
        "unknown",
    ]:
        """The field type vocabulary name."""
    @property
    def value(self) -> str | bool | list[str] | None:
        """The typed field value."""
    @property
    def tooltip(self) -> str | None:
        """Local ``/TU`` tooltip; ``None`` when absent."""
    @property
    def options(self) -> list[tuple[str, str]]:
        """Local choice ``/Opt`` entries as ``(export, display)`` pairs."""
    @property
    def flags(self) -> int:
        """Effective unsigned 32-bit ``/Ff`` flags (``0`` when absent or present-``null``)."""
    @property
    def read_only(self) -> bool:
        """Whether the read-only flag (bit 1) is set."""
    @property
    def required(self) -> bool:
        """Whether the required flag (bit 2) is set."""
    @property
    def page_index(self) -> int | None:
        """The first widget's page index, or ``None`` when headless or unplaced."""
    @property
    def bbox(self) -> tuple[float, float, float, float] | None:
        """The first widget's render-space box, or ``None`` when headless,
        unplaced, or without a valid box."""
    @property
    def widgets(self) -> list[PdfFormWidget]:
        """Visual widgets in ``/Kids`` order."""

class PdfOutlineItem:
    """One ``pdf_outlines`` bookmark in the document's flat preorder. A
    native frozen pyclass exposed directly; ``==`` is structural across all
    five fields and ``__repr__`` previews ``title`` and ``uri``."""
    @property
    def title(self) -> str:
        """Decoded ``/Title`` (``""`` when absent or not a PDF text string)."""
    @property
    def level(self) -> int:
        """0-based nesting depth (``0`` for top-level bookmarks)."""
    @property
    def parent(self) -> int | None:
        """0-based preorder parent index; ``None`` exactly when ``level == 0``,
        otherwise strictly less than this item's own index."""
    @property
    def page_index(self) -> int | None:
        """Resolved 0-based physical page index; ``None`` when absent,
        dangling, or non-local."""
    @property
    def uri(self) -> str | None:
        """``/A << /S /URI /URI (...) >>`` target only; ``None`` otherwise."""

class PdfDocument:
    """A PDF opened once and read many times (a typed view over the native class).

    ``PdfDocument.open(...)`` runs the source, password, backend, and
    ``max_bytes`` validation plus the core's parse, fail-closed encryption
    door, page-tree walk, and page count once. ``page_count`` and
    ``security()`` are cached ``O(1)`` reads; the fifteen engine-backed
    reads release the GIL and match their standalone ``pdf_*``/``page_*``
    twins, except that ``to_markdown`` and ``to_text`` return ``str`` directly
    rather than ``(Format, str)`` because the handle is already a PDF.
    ``closed`` is safe after ``close()``; newly issued reads after close raise
    ``ValueError("PdfDocument is closed")``, while any already in-flight
    detached read finishes on its own handle reference. Finalization releases
    the native document off the GIL when the interpreter can be attached. Use
    it as a context manager for scoped cleanup; ``tors_documents.aio`` carries
    the awaitable twin.

    A password-locked PDF is refused at ``open`` with a plain ``ValueError``
    carrying ``.kind == "encrypted"``, so
    ``getattr(exc, "kind", None) == "encrypted"`` classifies it without
    matching the message or re-reading the bytes with ``pdf_security``. The tag
    classifies the encryption gate and does not promise that a password unlocks
    the document (a malformed ``/Encrypt`` dictionary reaches the same
    refusal). A wrong password raises a plain ``ValueError`` without ``.kind``.

    A read refused by the caller's ``max_pages=`` ceiling raises the same plain
    ``ValueError`` its standalone twin does, carrying
    ``.kind == "page_limit_exceeded"``.
    """

    @staticmethod
    def open(
        path: str | os.PathLike[str] | None = ...,
        data: bytes | None = ...,
        password: str | None = ...,
        backend: Backend | str = ...,
        max_bytes: int | None = ...,
    ) -> PdfDocument:
        """Open a PDF once for repeated reads (exactly one of path/data).

        A locked PDF raises a plain ``ValueError`` with
        ``.kind == "encrypted"``; a wrong password raises one without
        ``.kind``.
        """

    @property
    def closed(self) -> bool:
        """Whether the document has been closed (safe after close)."""

    @property
    def page_count(self) -> int:
        """The physical page count cached at open."""

    def security(self) -> PdfSecurity:
        """The security snapshot captured at open."""

    def close(self) -> None:
        """Close the document (idempotent)."""

    def __enter__(self) -> PdfDocument: ...
    def __exit__(self, exc_type: object, exc: object, tb: object) -> None: ...

    def classify(
        self,
        treat_invisible_text_as_scanned: bool = ...,
        pages: int | list[int] | tuple[int, int] | None = ...,
        max_pages: int | None = ...,
    ) -> PdfClassification:
        """The text-vs-image preflight (``pdf_classify``'s answer)."""

    def extract(
        self,
        layout: Literal["raw", "visual", "paragraphs"] = ...,
        max_pages: int | None = ...,
    ) -> tuple[list[str], str]:
        """Per-page text plus the whole-document markdown."""

    def link_uris(self, max_pages: int | None = ...) -> list[list[str]]:
        """The ``/Link`` URI actions, one list per page."""

    def outlines(self, max_pages: int | None = ...) -> list[PdfOutlineItem]:
        """The document's bookmarks in flat preorder (``pdf_outlines``'s answer)."""

    def form_fields(self, max_pages: int | None = ...) -> list[PdfFormField]:
        """The document's AcroForm fields and widgets (``pdf_form_fields``'s answer)."""

    def page_labels(self) -> list[str | None]:
        """The display label a reader shows per page."""

    def page_markdown(
        self,
        pages: int | list[int] | tuple[int, int] | None = ...,
        max_pages: int | None = ...,
    ) -> list[str]:
        """One GFM markdown string per selected page."""

    def page_text(
        self,
        pages: int | list[int] | tuple[int, int] | None = ...,
        layout: Literal["raw", "visual", "paragraphs"] = ...,
        max_pages: int | None = ...,
    ) -> list[str]:
        """One plain-text string per selected page."""

    def to_markdown(
        self, pages: int | list[int] | tuple[int, int] | None = ...
    ) -> str:
        """The selected pages' markdown joined with the document separator.

        Returns ``str`` directly rather than ``(Format, str)`` because this
        handle is already a PDF.
        """

    def to_text(self, pages: int | list[int] | tuple[int, int] | None = ...) -> str:
        """The same markdown normalized to plain text.

        Returns ``str`` directly rather than ``(Format, str)`` because this
        handle is already a PDF.
        """

    def page_geometry(self, max_pages: int | None = ...) -> list[PageGeometry | None]:
        """Every page's declared render box."""

    def page_layout(
        self,
        pages: int | list[int] | tuple[int, int] | None = ...,
        max_pages: int | None = ...,
    ) -> list[PageLayout]:
        """Every selected page's layout with its column analysis."""

    def page_tables(
        self, pages: int | list[int] | tuple[int, int] | None = ...
    ) -> list[PageTables]:
        """Every selected page's table boxes."""

    def page_images(
        self,
        pages: int | list[int] | tuple[int, int] | None = ...,
        decode: Literal["container", "pixels"] | None = ...,
        max_image_bytes: int | None = ...,
    ) -> list[PageImagesData]:
        """Every selected page's image entries."""

    def page_text_chars(
        self, pages: int | list[int] | tuple[int, int] | None = ...
    ) -> list[PageCharsData]:
        """Every selected page's character boxes."""
