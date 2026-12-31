"""The ``tors.documents`` payload: document-format extraction to GitHub-Flavored
Markdown or plain text, GIL-free.

This package is the second wheel (``tors-documents``, installed by
``pip install tors[documents]``); the base ``tors`` wheel re-exports it as
``tors.documents`` with a helpful install hint when this payload is absent.
Import through ``tors.documents``: this package's name is its distribution
name, not the surface callers should target.

The engines, chosen per family by head-to-head measurement (see
``tors-core``'s ``documents_impl`` docs): pdf_oxide for PDF (two-column
reading order, ``[text](uri)`` link annotations, heading detection), anydoc
for the office/rtf/odt/epub/csv families, the HTML lane's own engine, this
crate's MS-OXMSG reader for Outlook MSG, and this crate's native WebVTT/SRT
transcript parser. Every function releases the GIL for its whole native
pass.

The typed surface: ``Backend``/``Format``/``PageKind`` are ``StrEnum``
subclasses: each member is its accepted string (``str(Format.DOCX) == "docx"``,
``f"{Format.DOCX}" == "docx"``), so every plain-string call keeps working and
the enums cost nothing at the boundary (the Rust validator remains the
authority; plain strings stay accepted so the vocabulary can grow without enum
churn in caller code). ``to_markdown``/``to_text`` return the resolved format
as a ``Format`` member, ``sniff`` returns ``Format | None``,
``pdf_classify`` returns a typed view whose derivation rules
(``has_text``/``image_only``) live in the native getter, exactly once, and
``PdfDocument`` opens a PDF once for repeated sync reads (with
``tors_documents.aio.AsyncPdfDocument`` / ``open_pdf`` as its awaitable twin).
"""

from __future__ import annotations

import os
import reprlib
from collections.abc import Sequence
from enum import StrEnum
from typing import Literal

from tors_documents._tors_documents import (
    Cell,
    ColumnLayout,
    DocumentImage,
    DocumentImagesResult,
    DocumentStructure,
    DocxBlock,
    DocxCell,
    DocxImage,
    DocxLink,
    DocxStructure,
    DocxTable,
    FurnitureLine,
    FurniturePattern,
    HtmlAnnotation,
    HtmlExtractResult,
    HtmlGrid,
    HtmlGridCell,
    HtmlLink,
    HtmlLinksResult,
    HtmlNode,
    HtmlStructure,
    ImageBox,
    ImageBytes,
    MsgAttachment,
    MsgPerson,
    MsgStructure,
    NeedsOcrError,
    OdfBlock,
    OdfCell,
    OdfImage,
    OdfLink,
    OdfTable,
    OdpSlide,
    OdpStructure,
    OdsStructure,
    OdtStructure,
    PageCharsData,
    PageClassification,
    PageFurniture,
    PageGeometry,
    PageImageEntry,
    PageImagesData,
    PageLayout,
    PageTables,
    PdfFormField,
    PdfFormWidget,
    PdfOutlineItem,
    PdfPermissions,
    PdfSecurity,
    PptxCell,
    PptxComment,
    PptxImage,
    PptxLink,
    PptxParagraph,
    PptxShape,
    PptxSlide,
    PptxStructure,
    PptxTable,
    Row,
    Table,
    TextChar,
    TextLine,
    TextSpan,
    VttCue,
    VttStructure,
    Word,
    XlsxCell,
    XlsxComment,
    XlsxDefinedName,
    XlsxHyperlink,
    XlsxSheet,
    XlsxStructure,
    XlsxTab,
)
from tors_documents._tors_documents import PdfClassification as _NativePdfClassification
from tors_documents._tors_documents import PdfDocument as _NativePdfDocument

# The wheel's version, baked from the crate's Cargo.toml at build time
# (release-please bumps Cargo.toml and pyproject.toml together, one
# release and two wheels, so the native constant is the wheel version; the
# importlib.metadata alternative costs a site-packages scan on every
# import and needs a static fallback pin that drifts stale in source
# checkouts).
from tors_documents._tors_documents import __version__ as __version__
from tors_documents._tors_documents import (
    detect_page_furniture as _native_detect_page_furniture,
)
from tors_documents._tors_documents import document_images as _native_document_images
from tors_documents._tors_documents import document_structure as _native_document_structure
from tors_documents._tors_documents import has_macros as _native_has_macros
from tors_documents._tors_documents import html_extract as _native_html_extract
from tors_documents._tors_documents import html_links as _native_html_links
from tors_documents._tors_documents import html_title as _native_html_title
from tors_documents._tors_documents import page_geometry as _native_page_geometry
from tors_documents._tors_documents import page_images as _native_page_images
from tors_documents._tors_documents import page_layout as _native_page_layout
from tors_documents._tors_documents import page_tables as _native_page_tables
from tors_documents._tors_documents import page_text_chars as _native_page_text_chars
from tors_documents._tors_documents import pdf_classify as _native_pdf_classify
from tors_documents._tors_documents import pdf_extract as _native_pdf_extract
from tors_documents._tors_documents import pdf_form_fields as _native_pdf_form_fields
from tors_documents._tors_documents import pdf_link_uris as _native_pdf_link_uris
from tors_documents._tors_documents import pdf_outlines as _native_pdf_outlines
from tors_documents._tors_documents import (
    pdf_page_count as _native_pdf_page_count,
)
from tors_documents._tors_documents import (
    pdf_page_labels as _native_pdf_page_labels,
)
from tors_documents._tors_documents import (
    pdf_page_markdown as _native_pdf_page_markdown,
)
from tors_documents._tors_documents import pdf_page_text as _native_pdf_page_text
from tors_documents._tors_documents import (
    pdf_security as _native_pdf_security,
)
from tors_documents._tors_documents import sniff as _native_sniff
from tors_documents._tors_documents import to_markdown as _native_to_markdown
from tors_documents._tors_documents import to_text as _native_to_text

__all__ = [
    "HTML_BOILERPLATE_TAGS",
    "Backend",
    "Cell",
    "ColumnLayout",
    "DocumentImage",
    "DocumentImagesResult",
    "DocumentStructure",
    "DocxBlock",
    "DocxCell",
    "DocxImage",
    "DocxLink",
    "DocxStructure",
    "DocxTable",
    "Format",
    "FurnitureLine",
    "FurniturePattern",
    "HtmlAnnotation",
    "HtmlExtractResult",
    "HtmlGrid",
    "HtmlGridCell",
    "HtmlLink",
    "HtmlLinksResult",
    "HtmlNode",
    "HtmlStructure",
    "ImageBox",
    "ImageBytes",
    "MsgAttachment",
    "MsgPerson",
    "MsgStructure",
    "NeedsOcrError",
    "OdfBlock",
    "OdfCell",
    "OdfImage",
    "OdfLink",
    "OdfTable",
    "OdpSlide",
    "OdpStructure",
    "OdsStructure",
    "OdtStructure",
    "PageCharsData",
    "PageClassification",
    "PageFurniture",
    "PageGeometry",
    "PageImageEntry",
    "PageImagesData",
    "PageKind",
    "PageLayout",
    "PageTables",
    "PdfClassification",
    "PdfDocument",
    "PdfFormField",
    "PdfFormWidget",
    "PdfOutlineItem",
    "PdfPermissions",
    "PdfSecurity",
    "PptxCell",
    "PptxComment",
    "PptxImage",
    "PptxLink",
    "PptxParagraph",
    "PptxShape",
    "PptxSlide",
    "PptxStructure",
    "PptxTable",
    "Row",
    "Table",
    "TextChar",
    "TextLine",
    "TextSpan",
    "VttCue",
    "VttStructure",
    "Word",
    "XlsxCell",
    "XlsxComment",
    "XlsxDefinedName",
    "XlsxHyperlink",
    "XlsxSheet",
    "XlsxStructure",
    "XlsxTab",
    "__version__",
    "detect_page_furniture",
    "document_images",
    "document_structure",
    "has_macros",
    "html_extract",
    "html_links",
    "html_title",
    "page_geometry",
    "page_images",
    "page_layout",
    "page_tables",
    "page_text_chars",
    "pdf_classify",
    "pdf_extract",
    "pdf_form_fields",
    "pdf_link_uris",
    "pdf_outlines",
    "pdf_page_count",
    "pdf_page_labels",
    "pdf_page_markdown",
    "pdf_page_text",
    "pdf_security",
    "sniff",
    "to_markdown",
    "to_text",
]


class Backend(StrEnum):
    """The engine selector. ``AUTO`` routes by the measured table (PDF to
    pdf_oxide, HTML to its own engine, the office/text families to anydoc,
    Outlook MSG to this crate's reader, and WebVTT/SRT to this crate's
    transcript parser);
    ``OXIDE`` forces the oxide family (pdf_oxide for PDF, office_oxide for
    the OOXML/legacy office formats); ``ANYDOC`` forces anydoc. A forced
    backend raises on a format it cannot read, never a silent fallback.
    Members are the accepted strings, so ``backend="auto"`` and
    ``backend=Backend.AUTO`` are the same call. On the geometry surfaces
    (``page_geometry``/``page_layout``) ``AUTO`` and ``OXIDE`` are
    additionally identical for every format (the geometry lane is a
    property of the format, not a choice), and the no-geometry formats
    (html/csv/rtf/epub/odt/ods/odp/msg/vtt/srt) answer the same single entry on every
    backend — ``ANYDOC`` included, with otherwise valid arguments: no
    engine runs there, so no backend is capability-refused and nothing is
    fallen back. The ``password=`` and ``max_pages=`` applicability refusals
    still run (documented divergences from this enum's conversion contract)."""

    AUTO = "auto"
    OXIDE = "oxide"
    ANYDOC = "anydoc"


class Format(StrEnum):
    """The format vocabulary: the ``format=`` names, the resolved-format
    values, and ``sniff``'s answers. Members are their strings, so
    ``format="docx"`` and ``format=Format.DOCX`` are the same call, and
    plain strings the Rust validator accepts (container variants like
    ``docm``/``xlsm``/``ppsx``) keep working without enum churn. ``msg`` is
    the Outlook message engine this wheel ships itself: both an accepted
    ``format=`` name and a resolved/sniffed one. ``vtt`` and ``srt`` are
    the transcript wire names (``webvtt`` is an accepted ``format=`` alias
    for ``vtt``). The set is maintained in lockstep with the engine's
    vocabulary; a resolved name outside it is a bug, surfaced as
    ``ValueError``."""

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


# The canonical HTML boilerplate set for ``exclude_tags=``: the chrome a web
# page wraps around its own content (navigation, sidebars, footers) plus the
# inert/scripting blocks. Excluding an element drops it with every descendant,
# so ``to_markdown(..., exclude_tags=HTML_BOILERPLATE_TAGS)`` is the single
# call that turns a fetched page into its article text.
HTML_BOILERPLATE_TAGS: tuple[str, ...] = (
    "nav",
    "aside",
    "footer",
    "script",
    "style",
    "noscript",
)


# `pages=` is annotated as the exact shapes the native validator accepts
# (int, list of ints, 2-tuple range); the previous `Sequence[int]` promised
# shapes the validator refuses (a `range`, a generator): an annotation that
# over-promises is a bug the type checker enforces against the caller.
# Generic-iterable acceptance is a proposed extension, not a current fact.


_BOUNDED_REPR = reprlib.Repr()
_BOUNDED_REPR.maxstring = 80
_BOUNDED_REPR.maxother = 80
_BOUNDED_REPR.maxlist = 4
_BOUNDED_REPR.maxtuple = 4
_BOUNDED_REPR.maxdict = 4
_BOUNDED_REPR.maxset = 4
_BOUNDED_REPR.maxfrozenset = 4
_BOUNDED_REPR.maxdeque = 4
_BOUNDED_REPR.maxarray = 4


def _coerce_path(path: str | os.PathLike[str] | None) -> str | None:
    """os.fspath with the surface's own refusal convention: a ``path`` that
    is neither str nor PathLike (including bare ``bytes``/``bytearray``/
    ``memoryview``) is a TypeError naming ``path``. A PathLike whose
    ``__fspath__`` returns bytes is decoded (``os.fsdecode``) rather than
    refused: ``open()`` accepts bytes paths, so decoding preserves filesystem
    path compatibility (including surrogate-escaped names)."""
    if path is None:
        return None
    if isinstance(path, (bytes, bytearray, memoryview)):
        raise TypeError(
            f"path must be a str or os.PathLike, not {type(path).__name__} "
            "(pass data=... for raw bytes)"
        )
    try:
        return os.fsdecode(os.fspath(path))
    except TypeError:
        preview = _BOUNDED_REPR.repr(path)
        if len(preview) > 120:
            preview = f"{preview[:117]}..."
        raise TypeError(f"path must be a str or os.PathLike, not {preview}") from None


def to_markdown(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    password: str | None = None,
    max_bytes: int | None = None,
    exclude_tags: Sequence[str] | None = None,
) -> tuple[Format, str]:
    """Convert any working-format document to GFM markdown on the
    measured-best engine (the full contract is the native function's
    docstring). Exactly one of ``path`` (a file, the only positional, a
    regular file; FIFOs/devices/sockets are refused before the read)
    or ``data`` (the document's bytes: the in-memory caller's entry, no
    temp-file roundtrip; no name to consult, so resolution rests on
    ``format=`` and the content markers alone). ``password=`` unlocks an
    encrypted PDF (the PDF kinds only; a password on any other format is
    a clean error); an explicit ``max_bytes=`` is binding on every engine
    lane, checked before a byte is read or copied, while ``None`` bounds
    the read in two phases: the metered anydoc/oxide/HTML/MSG/VTT/SRT lanes refuse during
    the read at the 32 MiB default ceiling (HTML amplifies ~23x input,
    measured), and the pdf lane reads
    under the finite 512 MiB backstop. ``exclude_tags=`` drops HTML
    elements and all of their descendants before the conversion renders
    anything (``HTML_BOILERPLATE_TAGS`` is the ready-made web-page set);
    entries are validated tag names, and a non-empty argument is a clean
    error on any non-HTML format rather than a silently ignored one. Returns
    ``(Format, markdown)``: the format the conversion actually used. The
    whole read+sniff+convert pass runs GIL-free."""
    resolved, output = _native_to_markdown(
        _coerce_path(path),
        data,
        format,
        backend,
        pages,
        password,
        max_bytes,
        exclude_tags,
    )
    return Format(resolved), output


def to_text(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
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
    resolved, text = _native_to_text(
        _coerce_path(path),
        data,
        format,
        backend,
        pages,
        password,
        max_bytes,
        exclude_tags,
    )
    return Format(resolved), text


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
    from one file read, one decode, one detached native call (the full
    contract is the native function's docstring), for HTML ingestion: the
    caller that wants both answers pays for one file read instead of two.

    The bytes are an HTML document by contract (the HTML lane's
    forced-format entry). ``exclude_tags=`` drops elements and all of their
    descendants from the markdown (``HTML_BOILERPLATE_TAGS`` is the
    ready-made web-page set) and never from the title: ``.title`` is
    scanned from the raw HTML first, so excluding ``head``/``title`` cannot
    erase it. ``.markdown`` carries no YAML frontmatter, and a body that
    legitimately opens with a ``---`` rule keeps it. ``max_title_chars``
    bounds the title's codepoints (a positive int); ``max_bytes`` binds
    before any read or copy, and with ``None`` the conversion lane's 32 MiB
    default ceiling applies on both lanes: a ``path=`` read is refused
    pre-read, while a ``data=`` call refuses before the scan or the
    conversion, without copying the caller's bytes. ``main_content`` is a
    strict bool: with ``True`` the primary article body is selected after
    the bounded source-HTML ``exclude_tags`` filter and preflight, and a
    document with no readable content raises ``ValueError`` instead of
    falling back to the whole page. Readability is heuristic, so a link
    index may still return a body candidate. Runs GIL-free."""
    return _native_html_extract(
        _coerce_path(path),
        data=data,
        exclude_tags=exclude_tags,
        max_bytes=max_bytes,
        max_title_chars=max_title_chars,
        main_content=main_content,
    )


def html_links(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
    base_url: str | None = None,
    max_bytes: int | None = None,
    max_links: int | None = None,
) -> HtmlLinksResult:
    """The clickable HTML hyperlinks (``<a>`` and ``<area>`` elements with an
    ``href``) in document order from a file or from bytes, duplicates
    preserved verbatim (the full contract is the native function's
    docstring). The pass is one zero-DOM streaming tokenizer walk, so no DOM
    is built: comments, raw-text bodies, ``<template>`` fragments, and
    foreign non-integration ``<svg>``/``<math>`` content never yield links,
    while HTML integration points are ordinary HTML again. A nested ``<a>``
    closes an in-scope outer anchor; beyond a scope barrier, the outer anchor
    stays open until that barrier closes. ``<link>`` and ``<base>`` are never
    emitted; an empty ``href=""`` is emitted.

    Each :class:`HtmlLink` carries the normalized visible ``text`` (``<area>``
    uses its normalized ``alt``), the raw tokenizer-decoded ``href``, optional
    raw ``rel`` and ``title``, and ``resolved_href``, the WHATWG-resolved URL
    when resolution succeeds and the scheme is ``http``, ``https``,
    ``mailto``, or ``tel`` (``None`` for active schemes, unusable relative
    URLs, and any truncated or over-budget URL). ``base_url`` is an optional
    absolute ``http`` or ``https`` URL with a host, validated before any read;
    the first in-document ``<base href>`` outside a ``<template>`` consumes the
    document-base slot (falling back to ``base_url`` and setting
    ``text_truncated`` if truncated, so without a fallback relative hrefs stay
    unresolved while absolute allowed-scheme hrefs can still resolve) and late
    bases still resolve earlier links uniformly.

    ``max_links`` bounds retained entries (``None`` keeps the 200,000 hard
    cap). ``max_bytes`` binds before the read or copy; with ``None`` a
    ``path=`` read is bounded by the HTML lane's 32 MiB default ceiling while
    caller-held ``data=`` is scanned as supplied, matching ``html_title``.
    Runs GIL-free."""
    return _native_html_links(
        _coerce_path(path),
        data=data,
        base_url=base_url,
        max_bytes=max_bytes,
        max_links=max_links,
    )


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
    ``html5ever`` tokenizer sink (the full contract is the native function's
    docstring). Exactly one of ``path``
    (a regular file: FIFOs, devices, and sockets are refused before the
    read) or ``data`` (the page's bytes). ``None`` is the ordinary answer
    for a document with no title, an empty one, or one holding only
    whitespace/controls.

    Fake titles never win in comments, bogus comments, raw-text elements,
    or ``<template>`` fragments. An SVG/MathML-namespace ``<title>`` is
    foreign, while a title under an HTML integration point is an HTML
    element and can win. A frameset document holds no title. Scanning runs
    in strictly O(n) time regardless of nesting depth (no DOM tree is
    built). Nested markup is stripped
    (``Q3 <b>Results</b>`` reads as ``Q3 Results``), entities are decoded,
    C0 controls and DEL become spaces (a NUL can never reach PostgreSQL),
    whitespace collapses to single spaces, and ``max_chars`` truncates at
    that many codepoints (a positive int: ``0`` and negatives are refused).
    ``max_bytes`` binds before any read or copy; with ``None`` a ``path=``
    read is bounded by the HTML lane's 32 MiB default ceiling."""
    return _native_html_title(
        _coerce_path(path),
        data=data,
        max_bytes=max_bytes,
        max_chars=max_chars,
    )


def has_macros(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
) -> bool:
    """Whether an OOXML package, ODF package, or OLE2 compound file carries
    macro evidence (the full contract is the native function's docstring).
    ``True`` for OOXML's ``vbaProject.bin``, Word's ``vbaData`` part, XLM
    macro sheets, a macro content type in ``[Content_Types].xml`` or macro
    relationship type in ``_rels/.rels`` or the three fixed main-part
    relationship files; for ODF's ``Basic/`` or ``Scripts/`` entries or
    script/StarBasic declarations in ``META-INF/manifest.xml``; and for
    OLE2's ``Macros``/``_VBA_PROJECT_CUR`` storages, a corroborated
    ``PROJECT``+``VBA`` project, a Word 6.0/95 macro-text count, an Excel
    ``ObProj`` record or macro/VBA-module sheet, or a PowerPoint
    ``VBAInfoAtom`` naming a project. ``False`` for non-ZIP/non-OLE input, a
    valid generic ZIP or CFB container without macro evidence, or an
    inspected office container with none (including an empty
    ``.docm``/``.xlsm``/``.pptm`` or clean ODF document).

    Exactly one of ``path`` (a regular file: FIFOs, devices, and sockets are
    refused before the read) or ``data`` (the container's bytes). The answer
    fails closed: a corrupt, truncated, over-cap, encrypted-uninspectable,
    or otherwise unreadable ZIP or OLE2 container raises ``ValueError``, never
    ``False``. Inspection is non-recursive: embedded documents and attachments
    (such as an OOXML package inside an ``.msg`` attachment stream) are not
    opened or scanned. ``path`` that is ``bytes``/``bytearray``/``memoryview``
    is a ``TypeError`` telling the caller to pass ``data=``.

    Cost: one bounded metadata pass. A package's tail window (and, past it,
    its bounded directory region) and small metadata parts are read, an OLE2
    container's directory and the records the evidence lives in are accessed
    by seek, and no large payload, slide, or worksheet is read whole. Runs
    GIL-free."""
    return _native_has_macros(_coerce_path(path), data=data)


def sniff(
    data: bytes | None = None,
    *,
    path: str | os.PathLike[str] | None = None,
) -> Format | None:
    """The content-marker format detector: what a content-sniffed
    ``to_markdown`` call (without an explicit ``format=`` override) would
    resolve these bytes to from content alone, never from a name or an
    extension (including the WebVTT/SRT signatures with UTF-8, UTF-16, and
    UTF-32 BOM interoperability, plus UTF-8, UTF-16LE, and UTF-16BE
    BOM-prefixed HTML documents, where UTF-16 marker detection inspects the first 2,048 bytes
    / 1,024 code units after the BOM while preserving the no-fragment rule).
    Inspects ZIP packages via a bounded metadata-only preflight and walks OLE
    container directory/FAT chains behind a pre-open 50,000-entry directory
    guard before opening. ``None`` covers unrecognized content (including
    declined shapes such as JSON-lines), ZIP packages whose metadata exceeds
    the sniff caps, and OLE containers rejected by the pre-open directory
    guard.

    ``data`` is the bytes (positional, the backwards-compatible spelling),
    or ``path`` names a regular file whose metadata is read instead of being
    loaded whole. Both answer from content alone, so a garbage file named
    ``evil.pdf`` answers ``None`` on either lane. Runs GIL-free."""
    name = _native_sniff(data, path=_coerce_path(path))
    return None if name is None else Format(name)


def pdf_classify(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    treat_invisible_text_as_scanned: bool = False,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_pages: int | None = None,
) -> PdfClassification:
    """The text-vs-image preflight (the full contract is the native
    function's docstring), as the typed view: no content conversion, no OCR,
    no page rasterization (``pdf_oxide``'s ``gather_page_signals`` inspects
    embedded images to measure image coverage). Encrypted documents and errors
    returned by ``classify_page`` fail closed (``ValueError``, or ``OSError``
    on I/O errors), while ``image_area_ratio`` reports only what the decode
    measured: an undecodable image contributes no area, so the field is ``0.0``
    when none of the page's rasters can be decoded. A textless page the engine
    therefore calls ``"empty"`` whose MediaBox-clipped drawn raster box areas,
    summed over paints (including overlaps) and counting only images at least
    two pixels wide and tall, cover at least a hundredth of the page is
    reported as the scan it is (``"scanned"`` with reason
    ``"no_text_layer_present"``) and enters ``pages_needing_ocr``, its measured
    signals unchanged. Genuine blank pages, unused image resources,
    sub-threshold or off-page boxes, zero-area matrices, and images with a
    pixel dimension below two stay ``"empty"``. Drawn-raster recovery applies
    only to textless ``"empty"`` pages, so an undecodable JBIG2 or JPX scan
    stamped with clean native text (such as a page number or header) still
    classifies as ``"text"`` under the engine's decode-blind short-text
    heuristic. Each selected page is checked against the call-scoped Form
    XObject expansion guard before ``classify_page`` runs: on unencrypted PDFs,
    pages or multi-page calls exceeding the per-page or per-call nested Form
    XObject expansion or image-handle ceilings fail closed with ``ValueError``
    naming the 0-based page index before image extraction runs (on encrypted
    PDFs, the guard bounds only page-level Form ``Do`` and direct inline or
    XObject image counts without decrypting Form streams; nested encrypted
    Form-to-Form fan-out remains an upstream ``pdf_oxide`` residual). Errors
    returned by the handle or MediaBox reads also fail
    closed with page context; the handle API's existing best-effort
    degradation for skipped ``/Contents`` array members, content-operator
    syntax damage, and non-budget skipped Form XObjects still yields no boxes.
    ``path`` or ``data=``; ``password=`` unlocks an
    encrypted PDF (without it, a locked PDF raises a plain ``ValueError``
    carrying ``.kind == "encrypted"`` as an encryption-gate classification;
    a wrong password raises one without ``.kind``). ``backend=`` is
    ``"auto"``/``"oxide"`` (the pdf_oxide lane,
    byte-identical; ``"anydoc"`` is refused: its PDF surface is the
    ``to_markdown``/``to_text`` conversion pair); an explicit ``max_bytes=``
    binds before the read, ``None`` reads the pdf lane under the finite
    512 MiB backstop (a memory-safety floor, raised with an explicit
    ``max_bytes=``). ``pages=`` (an ``int``, a list, or a half-open
    ``(start, stop)`` tuple) classifies only the selected 0-based pages, like
    ``pdf_page_markdown``: the selection is normalized into document order and
    unselected pages, damaged or over-budget ones included, are never
    inspected (retrying healthy pages with ``pages=[i]`` isolates them,
    whereas retrying an over-budget page alone refuses identically and
    skipping it avoids its refusal). ``max_pages=`` is a pre-inspection
    ceiling on the NORMALIZED ``pages=`` selection (the whole document when
    ``pages=None``): a selection with more pages raises a plain
    ``ValueError`` carrying ``.kind == "page_limit_exceeded"`` before any
    page is classified, and it is refused even when the first selected page
    itself is damaged.
    ``page_count`` stays the document's total physical page count, while
    ``pages``, ``page_kinds``, ``pages_needing_ocr``, ``has_text``, and
    ``image_only`` describe only the selected pages. Short, clean, image-free
    text pages of one to seven words
    that the engine reports as ``PageKind.SCANNED`` with reason
    ``"glyph_mapping_missing"`` and whose words pass the engine's own quality
    gate are promoted to ``PageKind.TEXT`` with reason
    ``"native_text_high_confidence"`` before
    ``treat_invisible_text_as_scanned`` and document rollups run, leaving the
    measured signals unchanged. ``treat_invisible_text_as_scanned=True`` reports an
    upstream text-layer page whose image covers at least half the page
    (``image_area_ratio >= 0.50``, with the page's drawn image boxes as the
    fallback when that measurement falls short) and whose text is at least half invisible
    ``3 Tr`` drawing (``invisible_text_ratio >= 0.50``) as ``PageKind.SCANNED``
    with reason ``"text_layer_below_threshold"``, before ``page_kinds``,
    ``pages_needing_ocr``, ``has_text``, and ``image_only`` are derived: the
    OCR sidecar text OCR itself wrote over a scan is not a native text layer.
    The measured per-page signals are never changed."""
    return PdfClassification(
        _native_pdf_classify(
            _coerce_path(path),
            data,
            password,
            backend,
            max_bytes,
            treat_invisible_text_as_scanned,
            pages,
            max_pages,
        )
    )


def pdf_extract(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    layout: Literal["raw", "visual", "paragraphs"] = "raw",
    max_pages: int | None = None,
) -> tuple[list[str], str]:
    """Read a PDF (``path`` or ``data=``) and return
    ``(per_page_plain_text, markdown)``: one GIL-free pass over one open
    document (the full contract is the native function's docstring);
    ``password=`` unlocks an encrypted PDF (without it, a locked PDF raises a
    plain ``ValueError`` carrying ``.kind == "encrypted"`` as an
    encryption-gate classification; a wrong password raises one without
    ``.kind``). ``backend=`` is ``"auto"``/``"oxide"``
    (the pdf_oxide lane, byte-identical; ``"anydoc"`` is refused: the
    per-page probe is the OCR-routing signal and anydoc has none; its PDF
    surface is the ``to_markdown``/``to_text`` conversion pair); an
    explicit ``max_bytes=`` binds before the read, ``None`` reads the pdf
    lane under the finite 512 MiB backstop (a memory-safety floor, raised
    with an explicit ``max_bytes=``). ``layout=`` orders each page's plain
    text and never touches ``markdown``: ``"raw"`` (the default) is
    pdf_oxide's own assembly; ``"visual"`` reads the page's detected text
    flows one at a time (column, crossing-band, table-record, and
    paragraph-gap boundaries become block breaks; a ``/Rotate 90|180|270``
    page and a cardinal rotated run read in their own upright frame, stacked
    blocks read band by band with wrapped table cells rebuilt into whole
    records, and a disjoint rotated frame reads as its own block: one
    strictly above the body first, a margin stamp or a folio below after
    it); ``"paragraphs"`` adds canonical paragraph restoration on top of
    that order (heading blocks, list items and their continuations, indented
    first lines, and short lines that wrapped early). Both ordered modes
    fall back to ``"raw"`` byte for byte where the page's layout cannot be
    determined. ``max_pages=`` is a
    pre-extraction ceiling on the document's page count: a document with
    more pages raises a plain ``ValueError`` carrying
    ``.kind == "page_limit_exceeded"`` before any page content is read, and
    it is refused even when the first page itself is damaged."""
    return _native_pdf_extract(
        _coerce_path(path), data, password, backend, max_bytes, layout, max_pages
    )


def pdf_form_fields(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PdfFormField]:
    """The document's AcroForm terminal fields and visual widgets (``path`` or
    ``data=``): one GIL-free pass (the full contract is the native function's
    docstring). Only terminal fields are emitted; ``/FT``/``/Ff``/``/V``
    inherit down ``/Kids`` and ``/T`` composes by dot-join while ``/TU`` and
    choice ``/Opt`` stay local. Each field carries its typed value,
    ``options``, ``flags``, derived ``read_only``/``required``,
    ``page_index``/``bbox``, and widget list; signature values are presence
    only, never cryptographic verification, and stream ``/V`` text yields
    ``None``. ``password=`` unlocks an encrypted PDF (without it a locked PDF
    raises a plain ``ValueError`` with ``.kind == "encrypted"``; a wrong
    password raises one without ``.kind``). ``backend=`` is
    ``"auto"``/``"oxide"`` (the pdf_oxide lane; ``"anydoc"`` is a
    capability refusal: it has no form-field surface). An explicit
    ``max_bytes=`` binds before the read; ``None`` keeps the finite 512 MiB
    backstop. ``max_pages=`` is a pre-inspection ceiling on the document's
    page count, refused as ``.kind == "page_limit_exceeded"`` before any
    form work runs."""
    return _native_pdf_form_fields(
        _coerce_path(path), data, password, backend, max_bytes, max_pages
    )


def pdf_link_uris(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[list[str]]:
    """The ``/Annots`` link walk (``path`` or ``data=``): for every page,
    the URIs of its link annotations, in annotation order: the raw
    navigation surface no text rendering carries (the full contract is the
    native function's docstring). One GIL-free pass; ``password=`` unlocks an
    encrypted PDF (without it, a locked PDF raises a plain ``ValueError``
    carrying ``.kind == "encrypted"`` as an encryption-gate classification; a
    wrong password raises one without ``.kind``). ``backend=`` is
    ``"auto"``/``"oxide"`` (the pdf_oxide
    lane, byte-identical; ``"anydoc"`` is refused: it has no annotation
    surface; its PDF surface is the ``to_markdown``/``to_text``
    conversion pair); an explicit ``max_bytes=`` binds before the read,
    ``None`` reads the pdf lane under the finite 512 MiB backstop (a
    memory-safety floor, raised with an explicit ``max_bytes=``).
    ``max_pages=`` is a pre-inspection ceiling on the document's page count
    (this walk has no ``pages=`` selection): a document with more pages
    raises a plain ``ValueError`` carrying ``.kind == "page_limit_exceeded"``
    before any page's annotations are read, so it is refused even when the
    first page itself is damaged."""
    return _native_pdf_link_uris(
        _coerce_path(path), data, password, backend, max_bytes, max_pages
    )


def pdf_outlines(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PdfOutlineItem]:
    """The document's bookmarks in flat preorder (``path`` or ``data=``):
    one GIL-free pass (the full contract is the native function's docstring).
    Each item carries decoded ``title`` (``""`` when absent), 0-based
    ``level`` and ``parent``, resolved physical ``page_index`` (``None`` when
    absent, dangling, or non-local), and ``uri`` for a URI action only.
    ``password=`` unlocks an encrypted PDF (without it a locked PDF raises a
    plain ``ValueError`` with ``.kind == "encrypted"``; a wrong password
    raises one without ``.kind``). ``backend=`` is ``"auto"``/``"oxide"``
    (the pdf_oxide lane; ``"anydoc"`` is a capability refusal: it has no
    bookmark surface). An explicit ``max_bytes=`` binds before the read;
    ``None`` keeps the finite 512 MiB backstop. ``max_pages=`` is a
    pre-inspection ceiling on the document's page count, refused as
    ``.kind == "page_limit_exceeded"`` before any outline work runs."""
    return _native_pdf_outlines(
        _coerce_path(path), data, password, backend, max_bytes, max_pages
    )


def pdf_page_count(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
) -> int:
    """The page tree and nothing else (``path`` or ``data=``), one
    GIL-free pass; ``password=`` unlocks an encrypted PDF (without it, a
    locked PDF raises a plain ``ValueError`` carrying ``.kind == "encrypted"``
    as an encryption-gate classification; a wrong password raises one without
    ``.kind``). ``backend=`` is
    ``"auto"``/``"oxide"`` (the pdf_oxide lane, byte-identical;
    ``"anydoc"`` is refused: its reader reports a count only inside the
    NeedsOcr refusal; its PDF surface is the ``to_markdown``/``to_text``
    conversion pair); an explicit ``max_bytes=`` binds before the read,
    ``None`` reads the pdf lane under the finite 512 MiB backstop (a
    memory-safety floor, raised with an explicit ``max_bytes=``)."""
    return _native_pdf_page_count(_coerce_path(path), data, password, backend, max_bytes)


def pdf_page_labels(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
) -> list[str | None]:
    """The page label a reader displays, per page (``path`` or ``data=``):
    the ISO 32000 §12.4.2 numbering tree and nothing else, one GIL-free
    pass; ``None`` = the page declares no label (the fabricate-an-ordinal
    signal — no label is ever fabricated here; the full contract is the
    native function's docstring). A declared label is always ``str``,
    including the empty string (a styleless, prefixless range declares
    it); labels render on u64 arithmetic (a legal ``/St 4294967294``
    never panics or wraps). ``password=`` unlocks an encrypted PDF (the door
    governs unchanged: without it, a locked document raises a plain
    ``ValueError`` carrying ``.kind == "encrypted"`` as an encryption-gate
    classification, never ciphertext labels; a wrong password raises one
    without ``.kind``). ``backend=`` is ``"auto"``/``"oxide"`` (the pdf_oxide lane,
    byte-identical; ``"anydoc"`` is refused: the numbering tree is a
    surface its reader never renders; its PDF surface is the
    ``to_markdown``/``to_text`` conversion pair); an explicit
    ``max_bytes=`` binds before the read, ``None`` reads the pdf lane
    under the finite 512 MiB backstop (a memory-safety floor, raised
    with an explicit ``max_bytes=``)."""
    return _native_pdf_page_labels(_coerce_path(path), data, password, backend, max_bytes)


def pdf_page_markdown(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[str]:
    """One GFM markdown string per selected page, from ONE open and one
    parse (the full contract is the native function's docstring): the
    per-page sibling of ``to_markdown``, whose output is this list joined
    with ``"\\n---\\n\\n"``. ``path`` or ``data=``; ``pages=None`` is
    every physical page in document order (blank and scanned pages stay
    ``""`` at their own index), while ``pages=`` normalizes exactly as
    ``to_markdown`` does (sorted, deduped into document order: the result
    is parallel to that normalized selection, so a skipped scan is omitted;
    carry the normalized physical indices when mapping a subset back to the
    full document). ``password=`` unlocks an
    encrypted PDF (without it, a locked PDF raises a plain ``ValueError``
    carrying ``.kind == "encrypted"`` as an encryption-gate classification; a
    wrong password raises one without ``.kind``). ``backend=`` is
    ``"auto"``/``"oxide"`` (the pdf_oxide
    lane, byte-identical; ``"anydoc"`` is refused: its PDF surface is the
    whole-document ``to_markdown``/``to_text`` conversion pair); an
    explicit ``max_bytes=`` binds before the read, ``None`` reads the pdf
    lane under the finite 512 MiB backstop (a memory-safety floor, raised
    with an explicit ``max_bytes=``). ``max_pages=`` is a pre-extraction
    ceiling on the normalized selection's length: an over-limit call raises
    a plain ``ValueError`` carrying ``.kind == "page_limit_exceeded"`` before
    any selected page is converted, and it is refused even when the first
    selected page itself is damaged."""
    return _native_pdf_page_markdown(
        _coerce_path(path), data, password, backend, pages, max_bytes, max_pages
    )


def pdf_page_text(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    layout: Literal["raw", "visual", "paragraphs"] = "raw",
    max_pages: int | None = None,
) -> list[str]:
    """One plain-text string per selected page, from ONE open and one
    parse (the full contract is the native function's docstring): the
    standalone form of ``pdf_extract``'s per-page text, for a caller that
    wants the text and nothing else. ``path`` or ``data=``;
    ``pages=None`` is every physical page in document order (blank and
    scanned pages stay ``""`` at their own index), while ``pages=``
    normalizes exactly as ``to_markdown`` does (sorted, deduped into
    document order: the result is parallel to that normalized selection, so
    a skipped scan is omitted; carry the normalized physical indices when
    mapping a subset back to the full document). For the same selection
    and the same ``layout=``, the list is byte-identical to
    ``pdf_extract(..., layout=...)``'s ``[0]`` or its entries at the
    normalized indices: both are the same per-page text pass.
    ``password=`` unlocks an encrypted PDF (without it, a locked PDF raises a
    plain ``ValueError`` carrying ``.kind == "encrypted"`` as an
    encryption-gate classification; a wrong password raises one without
    ``.kind``). ``backend=`` is
    ``"auto"``/``"oxide"`` (the pdf_oxide lane, byte-identical;
    ``"anydoc"`` is refused: its PDF surface is the whole-document
    ``to_markdown``/``to_text`` conversion pair); an explicit ``max_bytes=``
    binds before the read, ``None`` reads the pdf lane under the finite
    512 MiB backstop (a memory-safety floor, raised with an explicit
    ``max_bytes=``). ``layout=`` is ``pdf_extract``'s option: ``"raw"``
    (the default) is pdf_oxide's own per-page assembly, ``"visual"`` reads
    the page's detected text flows one at a time, and ``"paragraphs"`` adds
    canonical paragraph restoration on top of that order. Both ordered modes
    fall back to ``"raw"`` byte for byte where the page's layout cannot be
    determined. ``max_pages=`` is a pre-extraction ceiling on the
    normalized selection's length: an over-limit call raises a plain
    ``ValueError`` carrying ``.kind == "page_limit_exceeded"`` before any
    selected page is converted, and it is refused even when the first
    selected page itself is damaged."""
    return _native_pdf_page_text(
        _coerce_path(path), data, password, backend, pages, max_bytes, layout, max_pages
    )


def pdf_security(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
) -> PdfSecurity:
    """The typed encryption/permissions probe (``path`` or ``data=``):
    the four security fields (``encrypted``, ``unlocked_with_supplied_password``,
    ``permissions``, ``owner_password_only``) REPORTED, never a raise on
    a locked state, never unlocking beyond the supplied password (the
    full contract is the native function's docstring, the reading rule
    ``readable = !encrypted || unlocked || owner_password_only`` with
    it). One GIL-free pass; ``password=`` is tried (and reported, not
    required: a wrong one is ``unlocked == false``). ``backend=`` is
    ``"auto"``/``"oxide"`` (the pdf_oxide lane, byte-identical;
    ``"anydoc"`` is refused: the /Encrypt state is a report its reader
    never makes; its PDF surface is the ``to_markdown``/``to_text``
    conversion pair); an explicit ``max_bytes=`` binds before the read,
    ``None`` reads the pdf lane under the finite 512 MiB backstop (a
    memory-safety floor, raised with an explicit ``max_bytes=``)."""
    return _native_pdf_security(_coerce_path(path), data, password, backend, max_bytes)


def page_geometry(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PageGeometry | None]:
    """The declared-box geometry probe (the full contract is the native
    function's docstring): one entry per unit of the resolved format —
    PDF pages, docx sections, pptx slides, xlsx worksheets, legacy
    sections — ``None`` where that unit declares no geometry, exactly one
    ``[None]`` entry for the single-flow formats (html/csv/rtf/epub/msg/vtt/srt
    and the ODF family, unit = whole document), ``[]`` only for zero units.
    Entries are the native :class:`PageGeometry` (exposed directly, with
    structural ``==`` — the deliberate deviation from the
    PdfClassification wrapper precedent, stated in its docstring).
    ``format=`` names the format (explicit name wins over sniff wins over
    extension); ``backend=`` is ``"auto"``/``"oxide"`` (identical on this
    surface for every format; ``"anydoc"`` is refused where geometry is
    obtainable — pdf and the office families — while the no-geometry row
    answers ``[None]`` on every backend); ``password=`` for an encrypted
    PDF (a password on any other format is a clean error); an explicit
    ``max_bytes=`` binds before the read, ``None`` keeps the 32 MiB
    default ceiling on the office leg and msg under ``format=None`` (explicit
    ``format="msg"`` skips the read) while the pdf lane reads under the
    finite 512 MiB backstop. ``max_pages=`` is a pre-inspection ceiling on
    the document's page count. This surface has no ``pages=`` selection (a
    page index cannot name a section, slide, or worksheet), so the ceiling
    is charged against the TOTAL count and it is PDF-only: any other format
    raises ``ValueError`` before its engine runs (that applicability refusal
    stays untagged), while an over-limit PDF raises a plain ``ValueError``
    carrying ``.kind == "page_limit_exceeded"``. The whole
    read+resolve+geometry pass runs GIL-free."""
    return _native_page_geometry(
        _coerce_path(path),
        data,
        format,
        password,
        backend,
        max_bytes,
        max_pages,
    )


def page_layout(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PageLayout]:
    """The layout probe (the full contract is the native function's
    docstring): per unit of the resolved format's geometry lane, the
    unit's geometry plus — PDF pages only — the page's text spans, text
    lines (words nested), image boxes, and (where the detector can verify
    the page's structure) structural column evidence (``columns``) and
    visual reading order (``visual_order``, a full permutation of
    ``0..len(spans)``), all in the page's declared render space:
    **points, bottom-left origin of the page's render space; y is the
    box's bottom edge; for text the bottom edge is the glyph baseline
    and the box extends one font-size upward (em-box; descenders may
    extend below). Boxes are unclipped; the page box is the consumer's
    clip.** Both ``columns`` and ``visual_order`` are ``None`` on
    declined/indeterminate PDF pages and on every non-PDF row. One
    transform owns the mapping (raw y-up boxes, /Rotate applied; the
    engine's pre-mapped spans mapped back to raw first), so no consumer
    re-implements it. A non-zero ``rotation_degrees`` means the box is
    the engine's flattened approximation and MUST NOT be used as a
    highlight box (transposed or mis-anchored at every non-zero content
    rotation, on any page). Image boxes are never visibility-filtered:
    an image wholly outside the visible box is still returned with
    out-of-range coordinates — the consumer clips to the page box. The
    classes are the native :class:`PageLayout`, :class:`ColumnLayout`,
    :class:`TextSpan`, :class:`TextLine`, :class:`Word`, and
    :class:`ImageBox` (exposed directly, structural ``==`` — the
    deliberate deviation from the PdfClassification wrapper
    precedent). ``pages=`` is PDF-only (a page index cannot name a
    section): a non-None selection on any other format raises the
    conversion lane's own ``ValueError``; on a PDF it normalizes exactly
    as the conversion pair's (sort + dedup; empty selection and
    out-of-range indices raise the same byte-pinned errors) and the
    output is parallel to the NORMALIZED selection, every entry carrying
    ``page_index`` — and every malformed ``pages=``/``max_pages=``/``max_bytes`` refusal
    reports after the capability refusal. Office rows serve their
    declared geometry with empty layout lists (no office engine exposes
    text/image boxes — PDF-only for layout; the entry's ``format`` field
    names the resolved format so a consumer can tell an office unit from
    a blank or scanned PDF page); the no-geometry formats answer one
    ``geometry=None`` entry. On PDF pages, ``page_layout`` propagates
    every error ``pdf_oxide`` surfaces across its selected-page frame,
    text, and image-handle reads and enforces tors's call-scoped Form XObject
    expansion guard, raising ``ValueError`` (or ``OSError`` on I/O errors)
    carrying 0-based page-index and read-stage context instead of discarding
    them into blank entries (for example, truncated/null page objects,
    ``/Count > /Kids``, missing or dangling ``/MediaBox`` targets, unreadable
    indirect ``/XObject`` dictionary targets, surfaced single-stream
    ``/Contents`` errors such as broken ``/FlateDecode`` or non-stream
    targets, or unencrypted pages/calls exceeding the nested Form XObject
    expansion or image-handle ceilings; on encrypted PDFs, the guard bounds
    only page-level Form ``Do`` and direct inline or XObject image counts
    without decrypting Form streams, leaving nested encrypted Form-to-Form
    fan-out as an upstream ``pdf_oxide`` residual). Stage labels (e.g.
    ``(media box)``, ``(images)``)
    identify the failing read call rather than the damaged object (a broken
    ``/Contents`` stream or over-budget Form XObject expansion surfaces under
    ``images``). Failure is all-or-nothing across the selection while
    unselected pages outside ``pages=`` are not inspected: retrying healthy
    pages with ``pages=[i]`` isolates them, whereas retrying an over-budget or
    damaged page alone refuses identically (skipping or dropping that page
    avoids its refusal). Valid degenerate extents (``/MediaBox [0 0 0 0]``)
    short-circuit to ``geometry=None`` with empty lists before content reads
    run, so content corruption on a degenerate-extent page is not reported.
    Beyond tors's own Form XObject expansion guard, ``page_layout`` propagates
    only errors that ``pdf_oxide`` returns: failures that ``pdf_oxide``
    silently tolerates internally (for example, individual broken
    ``/Contents`` array members, element-level ``/MediaBox`` coercion,
    unreadable ``/CropBox`` fallback to ``/MediaBox``, dangling or
    non-dictionary ``/Resources``/``/Font`` entries falling back to defaults
    or empty spans, or non-budget individual ``Operator::Do`` XObject misses)
    are not surfaced by the engine and still return partial or default
    results. Blank pages, scanned pages, undefined ``/Contents``
    indirect refs (resolved to ``null`` by ``pdf_oxide`` per ISO 32000-1
    §7.3.9), and decoded streams with unparseable content-stream tokens
    succeed with geometry intact and empty lists.
    ``backend=`` is ``"auto"``/``"oxide"`` (identical on this surface;
    ``"anydoc"`` is refused where geometry is obtainable); ``password=``
    for an encrypted PDF; an explicit ``max_bytes=`` binds before the
    read, ``None`` keeps the 32 MiB default ceiling on the office leg
    and msg under ``format=None`` (explicit ``format="msg"`` skips the
    read) while the pdf lane reads under the finite 512 MiB backstop.
    ``max_pages=`` is a pre-inspection ceiling on the NORMALIZED ``pages=``
    selection (the whole document when ``pages=None``): an over-limit
    selection raises a plain ``ValueError`` carrying
    ``.kind == "page_limit_exceeded"`` before any page is read, and it is
    PDF-only, so any other format refuses it before its engine runs (that
    applicability refusal stays untagged).
    The whole read+resolve+layout pass runs GIL-free."""
    return _native_page_layout(
        _coerce_path(path),
        data,
        format,
        password,
        backend,
        pages,
        max_bytes,
        max_pages,
    )


def page_tables(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
) -> list[PageTables]:
    """The per-cell table-box probe (the full contract is the native
    function's docstring): per unit of the resolved format's geometry
    lane, the unit's geometry plus — PDF pages only — the page's detected
    tables with per-cell text and boxes, all in the page's declared
    render space (the same frame ``page_layout`` maps: **points,
    bottom-left origin, y-up; /Rotate applied; one transform owned by the
    library; boxes are unclipped — a cell box may lie outside the page
    box, the consumer clips**). The classes are the native
    :class:`PageTables`, :class:`Table`, :class:`Row`, and :class:`Cell`
    (exposed directly, structural ``==``). The entry's
    ``tables_refused`` flag: TRUE iff this surface deliberately declined
    a page whose inputs indicate possible table content — the
    frame-incoherent /Rotate classes, the table-primitive edge cap, or an
    unreadable path walk. Rotation 0 excludes frame incoherence; the edge
    cap and an unreadable path walk can occur at any rotation. FALSE for
    no-tables pages, table-extraction failures after a
    readable path walk (unknowable, indistinguishable from no-tables), and
    office rows (tables are PDF-only in v1: an
    office row's ``tables: []`` is the per-format capability statement
    and the entry's ``format`` field is the marker). The table set is
    the public spatial detector's answer — ``to_markdown`` renders a
    different (private, consolidating) pipeline, so the sets can differ
    on any PDF; and content inside a detected table's area may appear in
    BOTH this surface and ``page_layout`` (no de-dup, no identity join,
    and cell bboxes must NOT be used to subtract). ``pages=``,
    ``backend=``, ``password=``, ``max_bytes=``, and the refusal order
    are ``page_layout``'s exactly. The whole read+resolve+tables pass
    runs GIL-free."""
    return _native_page_tables(
        _coerce_path(path),
        data,
        format,
        password,
        backend,
        pages,
        max_bytes,
    )


def page_images(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    decode: str | None = None,
    max_image_bytes: int | None = None,
) -> list[PageImagesData]:
    """The image-bytes probe (the full contract is the native function's
    docstring): per PDF page, the page's image handles — the UNFILTERED
    walk (no 8×8 gate, no max-pixels filter, paint order; never
    ``extract_images``, which silently drops sub-8×8 images and swallows
    decode errors) — with each image's evidence in the page's declared
    render space, and — only under ``decode`` — the bytes behind the
    handles. ``decode=None`` decodes nothing (metadata only);
    ``decode="container"`` serves the container bytes (a DCT filter
    anywhere → the JPEG passthrough with DECRYPTION included — the raw
    stream bytes are ciphertext on an unlocked encrypted PDF and are
    never served; a bare ``/JPXDecode`` stream → its container sniffed
    from the signature box, ``"jp2"`` or ``"j2k_codestream"``, served
    only when the image is inline or the document is unencrypted, else a
    typed ``unsupported`` error naming the cause);
    ``decode="pixels"`` decodes to the engine's own classification (Raw,
    or the typed ``unsupported`` error for JBIG2/JPX on the shipped
    build — feature-gated). The bytes arm ``data`` is an ALWAYS-PRESENT
    four-way sum: ``kind`` in
    ``"not_requested"|"container"|"raw"|"error"``; every arm getter is
    None unless ``kind`` names it (``bytes``/``container``; ``pixels``/
    ``width_px``/``height_px``/``components``/``bpc``/``pixel_format``/
    ``samples_are_raw``/``decode_folded_in``/``icc``/``ccitt``;
    ``error_kind``/``message``/``scope``/``limit_bytes``/
    ``needed_bytes``). Caps: 256 MiB per image (chain-aware pre-decode
    estimate), 512 MiB per call cumulative, the over-cap image a typed
    ``size_cap`` entry (``scope``/``limit_bytes``/``needed_bytes``) —
    refused, never truncated. The caps bind the served bytes, not the
    decode's transient peak: the pinned engine serves a decode only by
    borrow (no owned accessor), so serving a decoded image copies its
    buffer into the payload and transiently peaks at twice the decoded
    size - with the default per-image cap, up to ~768 MiB (256 MiB
    already served plus the last image's 256 MiB decoded buffer and its
    256 MiB copy). ``max_image_bytes=`` overrides the per-image ceiling,
    and raising it can increase that peak; raising it past the engine's
    env-read ``PDF_OXIDE_MAX_DECOMPRESS_MB`` cannot make the ENGINE
    decode more.
    Honesty: an image with missing/non-positive /Width·/Height yields NO
    handle (this surface cannot see it); a missing/unparseable
    /ColorSpace reports ``DeviceRGB`` with ``color_space_declared``
    False; a non-budget Form-subtree error is dropped by the engine; ordinary
    content-stream parse or read failures still degrade to ``images: []`` with
    geometry intact, whereas an unencrypted page or multi-page call exceeding
    the call-scoped nested Form XObject expansion or image-handle ceilings (or
    an encrypted PDF whose page-level Form ``Do`` or direct inline or XObject
    image counts exceed those ceilings without decrypting Form streams; nested
    encrypted Form-to-Form fan-out remains an upstream ``pdf_oxide`` residual)
    fails closed with ``ValueError`` naming the 0-based page index and aborts the call
    (retrying healthy pages with ``pages=[i]`` isolates them, while retrying
    an over-budget page alone refuses identically and skipping it avoids its
    refusal); a decode failure is a visible typed entry, siblings intact;
    office rows carry ``images: []`` with ``format`` provenance (PDF page
    images only: XML OOXML embedded-image placements for docx/pptx/xlsx are
    served by ``document_images``). Identity:
    ``(page_index, paint_order)`` pairs with ``page_layout``'s
    ``images`` — the two surfaces are separate opens, so a changed file
    between the calls breaks the pairing. ``pages=``,
    ``backend=``, ``password=``, ``max_bytes=``, and the refusal order
    are ``page_layout``'s exactly. The whole read+resolve+images pass
    runs GIL-free."""
    return _native_page_images(
        _coerce_path(path),
        data,
        format,
        password,
        backend,
        pages,
        max_bytes,
        decode,
        max_image_bytes,
    )


def page_text_chars(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
) -> list[PageCharsData]:
    """The char-boxes probe (the full contract is the native function's
    docstring): per PDF page, the page's per-character boxes from the
    cached SPAN parse (``extract_spans`` → ``TextSpan::to_chars()`` per
    span — never ``extract_chars``, which is raw-only and includes
    content the span path drops at the crop), a flat list in reading
    order. Each char: ``char`` (one Unicode scalar — code-point
    indexing), ``bbox`` — ``(x, y, w, h)`` points, bottom-left origin,
    **y is the BASELINE** (the em-box law: the box extends one font-size
    upward; descenders hang BELOW the box's bottom edge),
    ``span_index`` (into ``page_layout``'s ``spans`` — the join law:
    ``"".join(c.char for c in chars if c.span_index == s) ==
    spans[s].text`` EXACTLY), ``index_in_span`` (code points: chars
    ``[i, j)`` of span s ground the substring ``spans[s].text[i:j]``;
    the whole-span box is the SPAN's own mapped box, never the char
    union), ``wmode`` (0 horizontal, 1 vertical — a vertical run's char
    boxes are the engine's flattened fiction, displaced one advance LEFT
    of their origins and stacked along x: measured; never pretend they
    are highlight-able), and ``x_measured`` (span-constant: ``True`` =
    the engine's measured origins — drift ≈ the 0.5 pt tolerance +
    sub-point interpolation; ``False`` = the prefix-sum/uniform arm —
    the TJ-kerning drift class, bounded only by measurement; a highlight
    box built from ``x_measured=False`` chars is APPROXIMATE). On a
    page whose rotation the engine applied to a span, the chars are
    derived from the span's unmapped box and mapped forward (the mapped
    frame's glyph order runs right-to-left — the derivation otherwise
    lands every box mirrored, ~35 pt off, measured). A page whose box
    read fails is ``geometry=None`` + ``chars: []``; a content failure
    is ``chars: []`` with the geometry intact; office rows carry
    ``chars: []`` with ``format`` provenance. ``pages=``, ``backend=``,
    ``password=``, ``max_bytes=``, and the refusal order are
    ``page_layout``'s exactly. The whole read+resolve+chars pass runs
    GIL-free."""
    return _native_page_text_chars(
        _coerce_path(path),
        data,
        format,
        password,
        backend,
        pages,
        max_bytes,
    )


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
    """Extract embedded-image placements from an XML OOXML package
    (docx/docm/dotx/dotm, pptx/pptm/ppsx/ppsm/potx/potm,
    xlsx/xlsm/xltx/xltm) or inline HTML ``data:image/*`` elements (the full
    contract is the native function's docstring). Each :class:`DocumentImage`
    is one placement in reading or presentation order with verified raw bytes
    (optional), SHA-256, header-probed dimensions and isotropic DPI, structural
    provenance, and accessibility metadata; repeated placements of one source
    share one payload.

    ``include_bytes=False`` returns the identical metadata, counters, flags,
    and diagnostics with ``data=None`` and zero Python image ``bytes`` while
    still performing the bounded verification and hashing pass. ``max_images``
    defaults to 256 (clamped to 10,000), ``max_image_bytes`` to 16 MiB (clamped
    to 128 MiB), and ``max_total_bytes`` to 64 MiB (clamped to 512 MiB); an
    explicit ``max_bytes`` binds before the authoritative read. Refused formats
    (PDF, XLSB, ODF, legacy OLE2/encrypted CFB, MSG, RTF, EPUB, CSV/TSV, VTT/SRT,
    unknown, interleaved OPC) fail closed with ``ValueError`` before whole-file
    reads: PDF callers want ``page_images`` instead. The call takes no
    ``password=``, fetches no external relationships or URLs, and returns raw,
    unsanitized payload bytes (an SVG payload can carry active script). Runs
    GIL-free."""
    return _native_document_images(
        _coerce_path(path),
        data=data,
        format=format,
        include_bytes=include_bytes,
        max_bytes=max_bytes,
        max_images=max_images,
        max_image_bytes=max_image_bytes,
        max_total_bytes=max_total_bytes,
    )


def document_structure(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_cell_chars: int | None = None,
) -> DocumentStructure:
    """Extract structured document content (the full contract is in the
    native function's docstring): one report whose ``format``
    discriminates and whose ``payload`` is exactly one of
    :class:`DocxStructure` / :class:`XlsxStructure` /
    :class:`PptxStructure` / :class:`OdtStructure` /
    :class:`OdsStructure` / :class:`OdpStructure` / :class:`HtmlStructure` /
    :class:`MsgStructure` / :class:`VttStructure` — narrow with
    ``isinstance(report.payload, ...)``.
    docx: the body's
    blocks (headings with ``level`` clamped 1..=6 plus the raw
    ``outline_level``, effective-property list state, block text, tables
    with gridSpan/vMerge spans and ``tblCaption``, links, real pictures,
    the section partition, note counts, ``unreadable_parts``,
    ``has_macros``); xlsx: the
    worksheets (hidden/macro served, chart/dialog tabs named), the declared
    workbook tab order in ``tabs``, the used range COMPUTED from the parsed
    cells, values as the file states them
    (``type``-discriminated, shared strings dereferenced and bounded at
    the per-field text cap, numeric date/datetime/time/duration number
    formats decoded to strict ISO-8601 with ``raw_serial`` and format
    provenance), formulas text+cache both labeled, merges, hyperlinks,
    comments, defined names, ``unreadable_sheets``, ``unreadable_parts``;
    pptx: the slides in presentation order (index, name, ``hidden`` flag,
    ``damage``), each with its shapes flattened in preorder (``parent``
    always ``< index``; kinds ``shape``/``picture``/``group``/``table``/
    ``graphic``/``connector``/``ole_object``), their paragraphs (kind,
    level, text, declared bullet state, run hyperlinks), alt text,
    placeholders, tables with spans and merge flags, picture metadata
    (never bytes), speaker notes, slide comments, and ``has_macros``;
    odt/ods/odp: this crate's own streaming ``content.xml`` reader — the
    body's blocks (headings with their declared outline level and style
    name, paragraphs, list containers and items with their nesting depth,
    tables, frames, groups), the footnote/endnote/comment bodies,
    hyperlinks, and metadata-only image references for odt; the sheets with
    typed values, formulas, spans, covered cells, header rows, and a grid
    extent trailing empty filler repeats never grow for ods (where
    ``max_cell_chars`` applies with the XLSX cell-value semantics); and the
    pages with their frame blocks, speaker notes, and comments for odp;
    html: the conversion
    lane's own parse with the structure collector on (the nine reachable
    node kinds, heading ``id`` attributes, link annotations with byte
    ranges and url/title, table grids with spans and header flags) — the
    conversion output discarded; msg: the crate's own MS-OXMSG reader (sender,
    To/Cc/Bcc recipients, envelope fields, raw body parts, and metadata-only
    attachments); vtt: the native WebVTT/SRT transcript parser's unified
    payload (timed cues with optional cue ids and distinct ``<v>`` speakers,
    WebVTT header and ``NOTE`` bodies, and bounded recovery diagnostics; the
    wire format is ``report.format``, never duplicated in the payload,
    overlaps/nonmonotonic/zero-duration/inverted cues stay verbatim, and a
    valid zero-cue WebVTT succeeds with empty cues while an empty or
    cue-less SRT fails closed). Entries carry container anchors, never boxes. ``backend=``
    is ``"auto"``/``"oxide"`` (identical on the served office rows); every
    refused format (pdf, doc/xls/ppt, rtf/epub/csv) refuses
    on every backend with a format-level ``ValueError`` fired before the
    authoritative whole-document read (``pdf``'s answer is already
    ``page_layout``/``page_tables``); a ZIP whose outer directory lies past
    the prefix resolves that bounded tail directory first, so its refusal
    precedes the read too, and only one that does not resolve there defers the
    refusal to the full read.
    The served office rows refuse
    ``"anydoc"`` as a capability; odt/ods/odp are served by this crate's own
    reader on ``backend="auto"`` only (``backend="oxide"`` is conversion's
    ``UnsupportedBackend`` refusal because office_oxide cannot read ODF, while
    ``backend="anydoc"`` is a capability refusal because anydoc's ODF lane is
    whole-document markdown only); html's and msg's forced backends are
    conversion's own ``UnsupportedBackend`` pair; vtt/srt are served natively
    on ``backend="auto"`` only (``backend="oxide"`` and ``backend="anydoc"``
    are conversion's ``UnsupportedBackend`` pair), and an OLE container under
    the Excel kind refuses with the legacy-xls-or-encrypted-xlsx union message.
    ``format=`` is trusted and never re-sniffed (``sniff()`` is the
    fix-it). There is NO ``password=``: no served format accepts one. An
    explicit ``max_bytes=`` binds before the read; ``None`` keeps the
    32 MiB default ceiling on every served row; the office/ODF/html 200,000-entry
    payload cap (shared across metadata entries and cells on xlsx, just as across
    blocks/nested tables/cells/links/images/section breaks and reported
    footnote/endnote/comment counts on docx,
    slides/shapes/paragraphs/tables/cells/links/images/comments/notes on pptx,
    blocks/notes/comments/tables/cells/links/images on odt/odp and
    sheets/cells on ods, and nodes/grid-cells on html) truncates with
    ``entries_truncated``, never refusing; msg separately caps recipients and
    attachments at 2,048 each and ``unreadable_parts`` at 32. ``max_cell_chars=``
    bounds each emitted file-controlled variable-length xlsx text field
    (worksheet names, declared dimensions, worksheet damage notices,
    merged-cell ranges, tab names, chartsheet names, unreadable-sheet names,
    and unreadable-part names, defined names, hyperlinks, comments, cell
    values, and formulas),
    and on ods each typed string cell value and formula, in
    Unicode scalar values (``None`` applies the 32,768 default), and all
    file-controlled variable-length text across docx/xlsx/pptx/odt/ods/odp (including
    per-cell ``number_format`` strings) also stays inside a shared 64 MiB
    cumulative emitted-text budget, with bounded metadata fields capped at
    32,768 scalar values each (prose is never shortened: an entry whose
    text does not fit is omitted whole); capped items report their truncation
    flag and either bound sets ``text_truncated`` on the payload. A
    non-``None`` cap on docx/pptx/odt/odp/html/msg/vtt/srt is a ``ValueError``. A number-format
    code past 255 scalar values is omitted, reported on
    ``number_format_omitted``. The whole read+resolve+structure pass runs
    GIL-free."""
    return _native_document_structure(
        _coerce_path(path),
        data,
        format,
        backend,
        max_bytes,
        max_cell_chars,
    )


def detect_page_furniture(
    pages: Sequence[str],
    *,
    header_lines: int = 3,
    footer_lines: int = 3,
    min_pages: int = 3,
    min_ratio: float = 0.5,
) -> PageFurniture:
    """Detect repeated running headers and footers across page texts and
    return a frozen ``PageFurniture`` report.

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
    return _native_detect_page_furniture(
        pages, header_lines, footer_lines, min_pages, min_ratio
    )


def _bounded_repr_list(items: Sequence[object], remaining: int) -> str:
    """A list's ``repr``, or its capped preview when the native side reported
    entries past the cap: the same ``… N more`` shape the payload classes'
    ``structure_list_repr`` uses, so a document-sized list never prints in
    full."""
    if remaining == 0:
        return repr(items)
    return "[" + ", ".join(repr(item) for item in items) + f", … {remaining} more]"


class PdfClassification:
    """The ``pdf_classify`` result, typed: the native preflight's answer
    with ``page_kinds`` as ``PageKind`` members. The derivation rules
    (``has_text``/``image_only``) live in the native getters, exactly
    once; this view adds only typing, never a second copy of a rule. Its
    ``repr`` is a bounded shape preview read from the native preview, so a
    document-sized classification never materializes its full lists."""

    __slots__ = ("_inner",)

    def __init__(self, inner: _NativePdfClassification) -> None:
        self._inner = inner

    @property
    def page_count(self) -> int:
        """Pages in the document: the total physical count, independent of any
        ``pages=`` selection."""
        return self._inner.page_count

    @property
    def page_kinds(self) -> list[PageKind]:
        """Every inspected page's verdict, in page order. Under a ``pages=``
        selection this is aligned to ``pages``, not to ``page_count``."""
        return [PageKind(kind) for kind in self._inner.page_kinds]

    @property
    def pages_needing_ocr(self) -> list[int]:
        """The 0-based physical indices of inspected pages needing OCR
        (``PageKind.SCANNED``, ``PageKind.IMAGE_TEXT``, and
        ``PageKind.MIXED``; blank pages are deliberately not listed because
        they are ``PageKind.EMPTY``). Under a ``pages=`` selection these are
        the selected pages' physical indices, so they can have gaps."""
        return list(self._inner.pages_needing_ocr)

    @property
    def has_text(self) -> bool:
        """At least one inspected page carries a usable text layer (under the
        default policy, extraction will yield something; with
        ``treat_invisible_text_as_scanned=True``, an invisible OCR sidecar
        reclassified as ``PageKind.SCANNED`` yields ``False`` even though
        ``pdf_extract`` still returns that sidecar text). Scoped to the
        inspected pages."""
        return self._inner.has_text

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
        return self._inner.image_only

    @property
    def pages(self) -> list[PageClassification]:
        """The inspected page classification verdicts and supporting
        inspection signals in 0-based physical page order: every physical page
        for a whole-document call, or the normalized ``pages=`` selection
        (materialized lazily as a fresh list on each access; bind
        ``pages = cls.pages`` once before indexed access in a loop to avoid
        repeated O(N) materialization)."""
        return self._inner.pages

    def __repr__(self) -> str:
        kinds, kinds_more, ocr, ocr_more = self._inner._repr_preview()
        page_kinds = _bounded_repr_list([PageKind(kind) for kind in kinds], kinds_more)
        return (
            f"PdfClassification(page_count={self.page_count}, "
            f"page_kinds={page_kinds}, "
            f"pages_needing_ocr={_bounded_repr_list(ocr, ocr_more)})"
        )


class PdfDocument:
    """A PDF opened once and read many times.

    ``PdfDocument.open(...)`` runs the standalone PDF family's source,
    password, backend, and ``max_bytes`` validation plus the native scans,
    parse, fail-closed encryption door, page-tree walk, and page count once.
    ``page_count`` and ``security()`` are cached ``O(1)`` reads; the fifteen
    engine-backed reads release the GIL and match their standalone
    ``pdf_*``/``page_*`` twins, except that ``to_markdown`` and ``to_text``
    return ``str`` directly rather than ``(Format, str)`` because the handle
    is already a PDF. ``closed`` is safe after ``close()``; newly issued reads
    after close raise ``ValueError("PdfDocument is closed")``, while any
    already in-flight detached read finishes on its own handle reference.
    ``close()`` releases the native document off the GIL, and finalization
    also drops it off the GIL when the interpreter can be attached. It is a
    context manager for scoped cleanup; ``tors_documents.aio`` carries the
    awaitable twin.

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

    This view adds only the typed boundary the rest of this package has:
    ``os.PathLike`` ``path`` coercion, the ``Backend.AUTO`` default, and
    ``PdfClassification`` wrapping live here, while the native class owns the
    reads and the lifecycle."""

    __slots__ = ("_inner",)
    _inner: _NativePdfDocument

    def __new__(cls, *_args: object, **_kwargs: object) -> PdfDocument:
        raise TypeError("PdfDocument cannot be constructed directly; use PdfDocument.open(...)")

    @staticmethod
    def open(
        path: str | os.PathLike[str] | None = None,
        data: bytes | None = None,
        password: str | None = None,
        backend: Backend | str = Backend.AUTO,
        max_bytes: int | None = None,
    ) -> PdfDocument:
        """Open a PDF once for repeated reads: ``path`` or ``data=``, never
        both. A locked PDF raises here unless ``password=`` unlocks it (the
        standalone ``pdf_security`` is the non-raising state probe), and
        ``backend="anydoc"`` is refused before any work runs. ``max_bytes=``
        binds the read exactly as it binds the standalone PDF family.

        The locked refusal is a plain ``ValueError`` with
        ``.kind == "encrypted"``: read
        ``getattr(exc, "kind", None) == "encrypted"`` instead of matching the
        message. It classifies the encryption gate and does not promise that a
        password unlocks the document; a wrong password raises a plain
        ``ValueError`` without ``.kind``.
        """
        native = _NativePdfDocument.open(
            path=_coerce_path(path),
            data=data,
            password=password,
            backend=backend,
            max_bytes=max_bytes,
        )
        instance = object.__new__(PdfDocument)
        instance._inner = native
        return instance

    @property
    def closed(self) -> bool:
        """Whether the document has been closed (safe after close)."""
        return self._inner.closed

    @property
    def page_count(self) -> int:
        """The physical page count cached at open."""
        return self._inner.page_count

    def security(self) -> PdfSecurity:
        """The security snapshot captured at open."""
        return self._inner.security()

    def close(self) -> None:
        """Close the document (idempotent)."""
        self._inner.close()

    def __enter__(self) -> PdfDocument:
        self._inner.__enter__()
        return self

    def __exit__(
        self,
        exc_type: object,
        exc: object,
        tb: object,
    ) -> None:
        self._inner.__exit__(exc_type, exc, tb)

    def __repr__(self) -> str:
        return repr(self._inner)

    def classify(
        self,
        treat_invisible_text_as_scanned: bool = False,
        pages: int | list[int] | tuple[int, int] | None = None,
        max_pages: int | None = None,
    ) -> PdfClassification:
        """The text-vs-image preflight (``pdf_classify``'s answer)."""
        return PdfClassification(
            self._inner.classify(
                treat_invisible_text_as_scanned=treat_invisible_text_as_scanned,
                pages=pages,
                max_pages=max_pages,
            )
        )

    def extract(
        self,
        layout: Literal["raw", "visual", "paragraphs"] = "raw",
        max_pages: int | None = None,
    ) -> tuple[list[str], str]:
        """Per-page text plus the whole-document markdown."""
        return self._inner.extract(layout=layout, max_pages=max_pages)

    def link_uris(self, max_pages: int | None = None) -> list[list[str]]:
        """The ``/Link`` URI actions, one list per page."""
        return self._inner.link_uris(max_pages=max_pages)

    def outlines(self, max_pages: int | None = None) -> list[PdfOutlineItem]:
        """The document's bookmarks in flat preorder (``pdf_outlines``'s answer)."""
        return self._inner.outlines(max_pages=max_pages)

    def form_fields(self, max_pages: int | None = None) -> list[PdfFormField]:
        """The document's AcroForm fields and widgets (``pdf_form_fields``'s answer)."""
        return self._inner.form_fields(max_pages=max_pages)

    def page_labels(self) -> list[str | None]:
        """The display label a reader shows per page."""
        return self._inner.page_labels()

    def page_markdown(
        self,
        pages: int | list[int] | tuple[int, int] | None = None,
        max_pages: int | None = None,
    ) -> list[str]:
        """One GFM markdown string per selected page."""
        return self._inner.page_markdown(pages=pages, max_pages=max_pages)

    def page_text(
        self,
        pages: int | list[int] | tuple[int, int] | None = None,
        layout: Literal["raw", "visual", "paragraphs"] = "raw",
        max_pages: int | None = None,
    ) -> list[str]:
        """One plain-text string per selected page."""
        return self._inner.page_text(pages=pages, layout=layout, max_pages=max_pages)

    def to_markdown(
        self, pages: int | list[int] | tuple[int, int] | None = None
    ) -> str:
        """The selected pages' markdown joined with the document separator.

        Returns ``str`` directly rather than ``(Format, str)`` because this
        handle is already a PDF.
        """
        return self._inner.to_markdown(pages=pages)

    def to_text(self, pages: int | list[int] | tuple[int, int] | None = None) -> str:
        """The same markdown normalized to plain text.

        Returns ``str`` directly rather than ``(Format, str)`` because this
        handle is already a PDF.
        """
        return self._inner.to_text(pages=pages)

    def page_geometry(self, max_pages: int | None = None) -> list[PageGeometry | None]:
        """Every page's declared render box."""
        return self._inner.page_geometry(max_pages=max_pages)

    def page_layout(
        self,
        pages: int | list[int] | tuple[int, int] | None = None,
        max_pages: int | None = None,
    ) -> list[PageLayout]:
        """Every selected page's layout with its column analysis."""
        return self._inner.page_layout(pages=pages, max_pages=max_pages)

    def page_tables(
        self, pages: int | list[int] | tuple[int, int] | None = None
    ) -> list[PageTables]:
        """Every selected page's table boxes."""
        return self._inner.page_tables(pages=pages)

    def page_images(
        self,
        pages: int | list[int] | tuple[int, int] | None = None,
        decode: Literal["container", "pixels"] | None = None,
        max_image_bytes: int | None = None,
    ) -> list[PageImagesData]:
        """Every selected page's image entries."""
        return self._inner.page_images(
            pages=pages, decode=decode, max_image_bytes=max_image_bytes
        )

    def page_text_chars(
        self, pages: int | list[int] | tuple[int, int] | None = None
    ) -> list[PageCharsData]:
        """Every selected page's character boxes."""
        return self._inner.page_text_chars(pages=pages)
