"""The deterministic real-document corpus: five documents in the
formats downstream pipelines actually hold (markdown, RTF, DOCX, XLSX, PDF),
generated here byte-deterministically and extracted here with readers
built from the standard library alone (zipfile + xml.etree for the OOXML
pair, zlib for the PDF's FlateDecode stream, plain text for RTF/md). No new
dependencies: the point is to prove tors's surface over real document bytes
and really-extracted text, not to ship a document parser.

Determinism contract (pinned by tests/test_documents.py): every
corpus generator and every hand-built ``_zip_bytes`` package is byte-stable:
fixed zip metadata (``ZipInfo`` with ``date_time`` pinned to
1980-01-01, ``create_system``/``external_attr`` set explicitly so the bytes
do not depend on the building platform), the PDF's xref offsets computed
programmatically from its own fixed objects, so regenerating the corpus is
byte-identical, and the committed files under ``tests/corpus/`` are exactly
``corpus`` (a test re-derives and byte-compares them). The few
``openpyxl``-authored temporal fixtures exist to exercise the engine against
a real writer's output; they are not part of the corpus and are never
byte-compared.

dry spine: each document's TEXT is defined once as module constants (pure
ASCII source; every non-ASCII character built from ``chr()`` (the repo
convention, because visually-ambiguous literals are how pins rot) and both
the generator and ``EXPECTED_TEXT`` (the extraction oracle) derive from the
same constants, so a generator edit that changed the text would fail the
extraction pin instead of silently laundering through.

Extractor scope: each reader covers exactly the subset its
generator emits (the RTF control words below; ``w:p``/``w:r``/``w:t``/
``w:tab``/``w:br``; shared-string cells; one ``Tj`` per line with
``\\ (\\) \\\\`` and octal escapes in WinAnsi). They are not general
parsers for those formats. One intentional content split: CJK and emoji live
in every format except the corpus PDF: WinAnsi-encoded Helvetica cannot
represent them (the constraint of the minimal-PDF subset), so the corpus
PDF carries ASCII + latin-1 text only. The non-WinAnsi text pages built
further down reach any script through a Type0 font and its /ToUnicode
CMap, so a PDF fixture never needs a host font.

A later section builds the shared `.msg` (MS-OXMSG / CFB v3) fixtures for
the document-structure suite, with a stdlib-only container writer: pinned
timestamps, balanced directory trees, a mini stream, and a DIFAT chain once
the FAT outgrows the header window, so a multi-megabyte attachment fixture
is spec-shaped too.
"""

from __future__ import annotations

import base64
import hashlib
import io
import re
import struct
import unicodedata
import zipfile
import zlib
from collections.abc import Iterable
from pathlib import Path
from xml.etree import ElementTree

# Non-ASCII content constants (pure-ASCII source, per the repo convention).
_E_ACUTE = chr(0xE9)  # é, precomposed
_TOKYO = chr(0x6771)  # 東
_KYOTO = chr(0x4EAC)  # 京
_JAPANESE = chr(0x65E5) + chr(0x672C) + chr(0x8A9E)  # 日本語
_WOMAN = chr(0x1F469)
_ZWJ = chr(0x200D)
_MICROSCOPE = chr(0x1F52C)
_NBSP = chr(0xA0)
_EM_DASH = chr(0x2014)

CORPUS_DIR = Path(__file__).resolve().parent / "corpus"

# --- the shared content spine (every document tells the same story) ---------------
#
# The sentences carry the messy shapes tors exists to clean:
# entity references, CRLF endings, [ \t] runs before newlines, a 3+ blank-line
# run, leading/trailing whitespace (incl. an NBSP), and a tab-joined figure row.

MD_HEADING = "# Quarterly Review Q3 2026"
MD_INTRO = (
    "The quarterly oil sample interval for field outages was adjusted after "
    "the bushing torque specifications changed."
)
MD_ENTITY_SENTENCE = "Torque &amp; bushing figures &copy; " + _E_ACUTE + "quipe readiness &#233;."
MD_CRLF_BLOCK = (
    "Windows-origin excerpt: adjusted after the bushing scan.\r\n"
    "Torque windows close within fourteen days.\r\n"
)
MD_SLOPPY_BLOCK = "Interval drift  \nseen after the outage.\t\n"
MD_CJK_LINE = _TOKYO + _KYOTO + " office: " + _E_ACUTE + "quipe readiness."
MD_EMOJI_LINE = "Lab lead: " + _WOMAN + _ZWJ + _MICROSCOPE
MD_FIGURES = "figures: interval 14\toutage 3\tspec 2"

MARKDOWN_TEXT = "\n".join(
    [
        MD_HEADING,
        "",
        MD_INTRO,
        "",
        MD_ENTITY_SENTENCE,
        "",
        MD_CRLF_BLOCK,
        MD_SLOPPY_BLOCK,
        "\n\n\n\n",
        MD_CJK_LINE,
        "",
        MD_EMOJI_LINE,
        "",
        MD_FIGURES,
        "\n" + _NBSP,
    ]
)

# The pipeline-cleaned spelling of MARKDOWN_TEXT, derived by hand from the
# stages (fold CRLF, drop [ \t] before newlines, collapse 3+ newline runs to
# two, strip the trailing whitespace incl. the NBSP): the pinned normalize
# expectation, kept beside its input so the two cannot drift apart. Note the
# blank line between the CRLF block and the sloppy block: the block's own
# trailing \r\n plus the joining \n is a legitimate two-newline run, which
# the collapse stage (3+ only) correctly leaves alone.
MARKDOWN_NORMALIZED = "\n".join(
    [
        MD_HEADING,
        "",
        MD_INTRO,
        "",
        MD_ENTITY_SENTENCE,
        "",
        "Windows-origin excerpt: adjusted after the bushing scan.",
        "Torque windows close within fourteen days.",
        "",
        "Interval drift",
        "seen after the outage.",
        "",
        MD_CJK_LINE,
        "",
        MD_EMOJI_LINE,
        "",
        MD_FIGURES,
    ]
)

# The entity-decoded spelling of the markdown text (html.unescape semantics:
# &amp; &copy; &#233; decode; everything else verbatim).
MARKDOWN_UNESCAPED = (
    MARKDOWN_TEXT.replace("&amp;", "&").replace("&copy;", chr(0xA9)).replace("&#233;", _E_ACUTE)
)

# --- RTF ---------------------------------------------------------------------------
#
# The generator's subset: {\rtf1\ansi, \pard, \par line breaks, signed-16-bit
# \uN? escapes (a negative N means codepoint 65536+N), \'hh cp1252 hex
# escapes, literal text, and grouping braces.

RTF_PARAGRAPHS = [
    MD_INTRO,
    "Torque, caf\\u233? and \\'e9quipe figures.",  # both escape spellings of é
    "\\u26481?\\u20140? office: caf\\u233? readiness.",  # 東京 via \uN escapes
    "Windows close within fourteen days.",
]

RTF_DOCUMENT = (
    "{\\rtf1\\ansi\n\\pard\n"
    + "".join(paragraph + "\\par\n" for paragraph in RTF_PARAGRAPHS)
    + "}\n"
)


def _rtf_unescape(text: str) -> str:
    """The RTF subset extractor: control words are consumed with their
    optional numeric parameter and their single delimiter whitespace (the
    RTF rule: ``\\rtf1`` and ``\\par `` never leak their parameter or
    delimiter into the text), ``\\par`` breaks lines, ``\\uN?`` becomes
    chr(N) with the signed-16-bit rule, ``\\'hh`` becomes the cp1252 byte,
    braces vanish, and literal text passes through. Scoped to the
    generator's subset, not a general RTF reader."""
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "{}":
            i += 1
        elif ch == "\\":
            i += 1
            if i < len(text) and text[i] == "u":
                match = re.match(r"u(-?\d+)\??", text[i:])
                if match is None:  # pragma: no cover - the generator always matches
                    raise ValueError(f"malformed \\u escape at {i}")
                code = int(match.group(1))
                out.append(chr(code if code >= 0 else 65536 + code))
                i += match.end()
            elif i < len(text) and text[i] == "'":
                out.append(chr(int(text[i + 1 : i + 3], 16)))  # cp1252 == latin-1 subset used
                i += 3
            else:
                control = re.match(r"[a-zA-Z]+(-?\d+)?", text[i:])
                if control is not None:  # \par, \pard, \rtf1, ...: dropped
                    i += control.end()
                    if control.group(0).rstrip("0123456789-") == "par":
                        out.append("\n")
                    if i < len(text) and text[i] in " \n\r\t":
                        i += 1  # the control word's single delimiter whitespace
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def extract_rtf(raw: bytes) -> str:
    text = _rtf_unescape(raw.decode("ascii"))
    return text.strip("\n")


RTF_TEXT = "\n".join(
    [
        MD_INTRO,
        "Torque, caf" + _E_ACUTE + " and " + _E_ACUTE + "quipe figures.",
        _TOKYO + _KYOTO + " office: caf" + _E_ACUTE + " readiness.",
        "Windows close within fourteen days.",
    ]
)

# --- DOCX (minimal OOXML: zip + word/document.xml) ---------------------------------

DOCX_PARAGRAPHS = [
    MD_HEADING.removeprefix("# "),
    MD_INTRO,
    MD_ENTITY_SENTENCE,
    MD_CJK_LINE,
    MD_EMOJI_LINE,
    "figures: interval 14\toutage 3\tspec 2",  # rendered with a real w:tab
    "hard break line one\nhard break line two",  # rendered with a real w:br
]

_XML_DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def _xml_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _docx_paragraph(text: str) -> str:
    """One w:p; the figure row's tab and the hard-break line's newline are
    real w:tab/w:br runs (XML parsers normalize literal \\r/\\n in text, so
    structural breaks must be elements)."""
    _PRESERVE = '<w:t xml:space="preserve">'
    if "\t" in text:
        left, _, right = text.partition("\t")
        runs = (
            f"<w:r>{_PRESERVE}{_xml_escape(left)}</w:t>"
            f"<w:tab/>{_PRESERVE}{_xml_escape(right)}</w:t></w:r>"
        )
    elif "\n" in text:
        left, _, right = text.partition("\n")
        runs = (
            f"<w:r>{_PRESERVE}{_xml_escape(left)}</w:t>"
            f"<w:br/>{_PRESERVE}{_xml_escape(right)}</w:t></w:r>"
        )
    else:
        runs = f"<w:r>{_PRESERVE}{_xml_escape(text)}</w:t></w:r>"
    return f"<w:p>{runs}</w:p>"


DOCX_DOCUMENT_XML = (
    _XML_DECL
    + f'<w:document xmlns:w="{_W_NS}"><w:body>'
    + "".join(_docx_paragraph(paragraph) for paragraph in DOCX_PARAGRAPHS)
    + "</w:body></w:document>\n"
)

_CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
_DOC_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

# Shared OOXML content-type strings (every builder's [Content_Types].xml
# parts, base corpus and engines matrix alike; extracted so no single line
# carries the whole attribute string).
_CT_RELS = (
    '<Default Extension="rels" ContentType='
    '"application/vnd.openxmlformats-package.relationships+xml"/>'
)
_CT_XML = '<Default Extension="xml" ContentType="application/xml"/>'
_CT_DOCX_MAIN = (
    '<Override PartName="/word/document.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
)
_CT_PPTX_MAIN = (
    '<Override PartName="/ppt/presentation.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>'
)
_CT_SLIDE = (
    '<Override PartName="/ppt/slides/slide{n}.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
)
_CT_NOTES = (
    '<Override PartName="/ppt/notesSlides/notesSlide{n}.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>'
)
_CT_XLSX_MAIN = (
    '<Override PartName="/xl/workbook.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
)
# The macro-enabled / slide-show container variants: the genuine OOXML
# aliases: docm/xlsm/ppsx are the same packages as docx/xlsx/pptx (every
# part identical) with [Content_Types].xml's main-document override naming
# the variant, so the engines convert them as their base kinds. xlsb is
# not one (its sheets are BIFF12 .bin streams, not worksheet XML): the
# name routes the Excel kind, but genuine xlsb content is refused: pinned
# in the engines suite, disclosed in docs/documents.md.
_CT_DOCM_MAIN = (
    '<Override PartName="/word/document.xml" ContentType='
    '"application/vnd.ms-word.document.macroEnabled.main+xml"/>'
)
_CT_XLSM_MAIN = (
    '<Override PartName="/xl/workbook.xml" ContentType='
    '"application/vnd.ms-excel.sheet.macroEnabled.main+xml"/>'
)
_CT_PPSX_MAIN = (
    '<Override PartName="/ppt/presentation.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.presentationml'
    '.slideshow.main+xml"/>'
)


def _root_rels(target: str) -> str:
    """The package's root relationships: the one officeDocument part every
    OOXML container anchors at its main document (word/, xl/, ppt/)."""
    return _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}"><Relationship Id="rId1"'
        f' Type="{_DOC_NS}/officeDocument" Target="{target}"/></Relationships>'
    )


DOCX_CONTENT_TYPES = (
    _XML_DECL + f'<Types xmlns="{_CT_NS}">' + _CT_RELS + _CT_XML + _CT_DOCX_MAIN + "</Types>\n"
)

DOCX_RELS = _root_rels("word/document.xml") + "\n"


def _zip_bytes(
    entries: Iterable[tuple[str, bytes]], *, compression: int = zipfile.ZIP_DEFLATED
) -> bytes:
    """A byte-deterministic zip: every entry carries a pinned ZipInfo (the
    1980-01-01 DOS epoch, an explicit create_system and external_attr) so
    the bytes depend on nothing but the entries themselves."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o644 << 16
            info.compress_type = compression
            archive.writestr(info, data)
    return buffer.getvalue()


def generate_docx() -> bytes:
    return _zip_bytes(
        [
            ("[Content_Types].xml", DOCX_CONTENT_TYPES.encode("utf-8")),
            ("_rels/.rels", DOCX_RELS.encode("utf-8")),
            ("word/document.xml", DOCX_DOCUMENT_XML.encode("utf-8")),
        ]
    )


def extract_docx(raw: bytes) -> str:
    """The minimal-OOXML reader: word/document.xml via xml.etree; each w:p's
    runs concatenate (w:t text, w:tab → \\t, w:br → \\n); paragraphs join
    with \\n. Scoped to the generator's elements."""
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        root = ElementTree.fromstring(archive.read("word/document.xml"))
    ns = f"{{{_W_NS}}}"
    paragraphs: list[str] = []
    for paragraph in root.iter(f"{ns}p"):
        parts: list[str] = []
        for child in paragraph.iter():
            if child.tag == f"{ns}t":
                parts.append(child.text or "")
            elif child.tag == f"{ns}tab":
                parts.append("\t")
            elif child.tag in (f"{ns}br", f"{ns}cr"):
                parts.append("\n")
        paragraphs.append("".join(parts))
    return "\n".join(paragraphs)


DOCX_TEXT = "\n".join(DOCX_PARAGRAPHS)

# --- XLSX (minimal OOXML: workbook + one sheet + shared strings) --------------------

XLSX_SHARED_STRINGS = [
    "Quarterly oil sample interval",
    "Torque and bushing " + _E_ACUTE + " figures",
    _TOKYO + _KYOTO + " office readiness",
    "figures: interval 14\toutage 3\tspec 2",
    MD_ENTITY_SENTENCE,
]
XLSX_ROWS = [[0, 1], [2, 3], [4]]

_MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def _sst_xml() -> str:
    items = "".join(f"<si><t>{_xml_escape(text)}</t></si>" for text in XLSX_SHARED_STRINGS)
    return (
        _XML_DECL
        + f'<sst xmlns="{_MAIN_NS}" count="{len(XLSX_SHARED_STRINGS)}" '
        + f'uniqueCount="{len(XLSX_SHARED_STRINGS)}">{items}</sst>\n'
    )


def _sheet_xml() -> str:
    rows = []
    for row_index, row in enumerate(XLSX_ROWS, start=1):
        cells = "".join(
            f'<c r="{chr(ord("A") + column_index)}{row_index}" t="s"><v>{value}</v></c>'
            for column_index, value in enumerate(row)
        )
        rows.append(f'<row r="{row_index}">{cells}</row>')
    sheet_data = "".join(rows)
    return (
        _XML_DECL
        + f'<worksheet xmlns="{_MAIN_NS}"><sheetData>{sheet_data}</sheetData></worksheet>\n'
    )


def generate_xlsx() -> bytes:
    workbook = (
        _XML_DECL
        + f'<workbook xmlns="{_MAIN_NS}" xmlns:r="{_DOC_NS}">'
        + '<sheets><sheet name="Samples" sheetId="1" r:id="rId1"/></sheets></workbook>\n'
    )
    workbook_rels = (
        _XML_DECL
        + f'<Relationships xmlns="{_REL_NS}">'
        + f'<Relationship Id="rId1" Type="{_DOC_NS}/worksheet" '
        + 'Target="worksheets/sheet1.xml"/>'
        + f'<Relationship Id="rId2" Type="{_DOC_NS}/sharedStrings" '
        + 'Target="sharedStrings.xml"/>'
        + "</Relationships>\n"
    )
    content_types = (
        _XML_DECL
        + f'<Types xmlns="{_CT_NS}">'
        + _CT_RELS
        + _CT_XML
        + _CT_XLSX_MAIN
        + '<Override PartName="/xl/worksheets/sheet1.xml" ContentType='
        + '"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        + '<Override PartName="/xl/sharedStrings.xml" ContentType='
        + '"application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
        + "</Types>\n"
    )
    rels = _root_rels("xl/workbook.xml") + "\n"
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", rels.encode("utf-8")),
            ("xl/workbook.xml", workbook.encode("utf-8")),
            ("xl/_rels/workbook.xml.rels", workbook_rels.encode("utf-8")),
            ("xl/worksheets/sheet1.xml", _sheet_xml().encode("utf-8")),
            ("xl/sharedStrings.xml", _sst_xml().encode("utf-8")),
        ]
    )


def extract_xlsx(raw: bytes) -> str:
    """The minimal-xlsx reader: shared strings by index, sheet rows joined
    with \\t and \\n. Scoped to t="s" cells (the generator emits no inline
    or numeric cells)."""
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        shared = ElementTree.fromstring(archive.read("xl/sharedStrings.xml"))
        sheet = ElementTree.fromstring(archive.read("xl/worksheets/sheet1.xml"))
    ns = f"{{{_MAIN_NS}}}"
    strings = ["".join(t.text or "" for t in si.iter(f"{ns}t")) for si in shared.iter(f"{ns}si")]
    rows: list[str] = []
    for row in sheet.iter(f"{ns}row"):
        cells: list[str] = []
        for cell in row.iter(f"{ns}c"):
            if cell.get("t") == "s":
                value = cell.find(f"{ns}v")
                cells.append(strings[int(value.text or "0")])
        rows.append("\t".join(cells))
    return "\n".join(rows)


XLSX_TEXT = "\n".join("\t".join(XLSX_SHARED_STRINGS[value] for value in row) for row in XLSX_ROWS)

# --- PDF (minimal: FlateDecode content stream, one Tj per line) ---------------------


def _pdf_literal(text: str) -> str:
    """A PDF literal string for WinAnsi text: escapes ( ) \\, and every
    non-ASCII/ control byte as \\ddd octal (é → \\351 in cp1252)."""
    out: list[str] = []
    for ch in text:
        if ch in "()\\":
            out.append("\\" + ch)
            continue
        for byte in ch.encode("cp1252"):
            if 32 <= byte <= 126:
                out.append(chr(byte))
            else:
                out.append(f"\\{byte:03o}")
    return "".join(out)


PDF_LINES = [
    "Quarterly Review Q3 2026",
    MD_INTRO,
    "Torque and caf" + _E_ACUTE + " figures for the " + _E_ACUTE + "quipe.",
    "Windows close within fourteen days.",
]


def _pdf_content() -> bytes:
    moves = ["BT", "/F1 12 Tf", "72 720 Td"]
    for line in PDF_LINES:
        moves.append(f"({_pdf_literal(line)}) Tj")
        moves.append("0 -14 Td")
    moves.append("ET")
    return zlib.compress(("\n".join(moves) + "\n").encode("ascii"), 9)


def generate_pdf() -> bytes:
    """A minimal but structurally real PDF: catalog/pages/page, a Helvetica
    WinAnsi font, a FlateDecode content stream, and an xref table whose
    offsets are computed from the objects themselves (byte-deterministic)."""
    stream = _pdf_content()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
        ),
        (
            b"<< /Length "
            + str(len(stream)).encode("ascii")
            + b" /Filter /FlateDecode >>\nstream\n"
            + stream
            + b"\nendstream"
        ),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
    ]
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode("ascii")
    out += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode("ascii")
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n"
    ).encode("ascii")
    return bytes(out)


_PDF_STRING = re.compile(rb"\((?:\\.|[^\\()])*\)\s*Tj")
_PDF_ESCAPE = re.compile(rb"\\([()\\nrtbf]|(\d{1,3}))")


def _pdf_unescape(literal: bytes) -> bytes:
    def replace(match: re.Match[bytes]) -> bytes:
        token = match.group(1)
        if token == b"n":
            return b"\n"
        if token == b"r":
            return b"\r"
        if token == b"t":
            return b"\t"
        if token == b"b":
            return b"\b"
        if token == b"f":
            return b"\f"
        if token.isdigit():  # type: ignore[union-attr]
            return bytes([int(token, 8)])  # PDF \ddd literals are octal (\351 = 233)
        return token

    return _PDF_ESCAPE.sub(replace, literal)


def extract_pdf(raw: bytes) -> str:
    """The minimal-PDF reader: every FlateDecode stream is decompressed and
    its Tj literals become lines (one Tj per line is the generator's shape).
    Scoped to that subset: no tj arrays, no font encodings beyond the
    WinAnsi bytes the generator emits."""
    lines: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)\n?endstream", raw, re.DOTALL):
        content = zlib.decompress(match.group(1))
        for string in _PDF_STRING.finditer(content):
            literal = _pdf_unescape(string.group(0)[1 : string.group(0).rindex(b")")])
            lines.append(literal.decode("cp1252"))
    return "\n".join(lines)


PDF_TEXT = "\n".join(PDF_LINES)

# --- the corpus ---------------------------------------------------------------------


CORPUS: dict[str, bytes] = {
    "md": MARKDOWN_TEXT.encode("utf-8"),
    "rtf": RTF_DOCUMENT.encode("ascii"),
    "docx": generate_docx(),
    "xlsx": generate_xlsx(),
    "pdf": generate_pdf(),
}

# The five-document corpus's extraction oracle (each generator's text,
# cross-pinned by extract()). The engines matrix's own kinds join this table
# further down (see the registry section) as content oracles: no stdlib
# reader exists for them, but the same table is where the matrix's
# oracle_lines looks first.
EXPECTED_TEXT: dict[str, str] = {
    "md": MARKDOWN_TEXT,
    "rtf": RTF_TEXT,
    "docx": DOCX_TEXT,
    "xlsx": XLSX_TEXT,
    "pdf": PDF_TEXT,
}

_FILE_NAMES = {
    "md": "meeting_notes.md",
    "rtf": "notes.rtf",
    "docx": "report.docx",
    "xlsx": "samples.xlsx",
    "pdf": "report.pdf",
}


def extract(kind: str) -> str:
    """The extraction oracle: kind → the extracted text (the md/rtf kinds
    are plain text; docx/xlsx/pdf go through their readers)."""
    if kind == "md":
        return CORPUS["md"].decode("utf-8")
    if kind == "rtf":
        return extract_rtf(CORPUS["rtf"])
    if kind == "docx":
        return extract_docx(CORPUS["docx"])
    if kind == "xlsx":
        return extract_xlsx(CORPUS["xlsx"])
    if kind == "pdf":
        return extract_pdf(CORPUS["pdf"])
    raise ValueError(f"unknown corpus kind: {kind}")


def write_corpus(directory: Path = CORPUS_DIR) -> None:
    """Materialize the five documents (the committed copies under
    tests/corpus/ are exactly corpus; the pin test re-derives and
    byte-compares them)."""
    directory.mkdir(parents=True, exist_ok=True)
    for kind, raw in CORPUS.items():
        (directory / _FILE_NAMES[kind]).write_bytes(raw)


# ---------------------------------------------------------------------------
# The engines-suite fixture matrix: the cross-format validation suite's
# corpus (tests/test_documents_engines.py, tools/eval_documents.py). Every
# generatable working-format family × a structural variant rich enough to
# gate on: style-based headings, hyperlinks, numbered/nested lists, tables,
# speaker notes, code, the HTML noise elements that must never leak, the
# ODF spreadsheet/presentation flavors, and the epub container. A separate
# registry from corpus on purpose: the five-document corpus above is pinned
# by tests/test_documents.py; this matrix is pinned by
# tests/test_documents_engines.py, and its committed copies live under
# tests/engines_corpus/. The same determinism contract applies: the
# generators are byte-stable (the pinned-ZipInfo `_zip_bytes`/`_odf_bytes`
# pattern, and the PDF writers below compute xref offsets from their own
# objects), so regeneration is byte-identical.
#
# Shared oracle content (the same lines across every format that can carry
# them, so the to_text gates are content-identical across families). Pure
# ASCII source per the repo convention.

RICH_H1 = "Annual Engineering Report"
RICH_H2 = "Transformer Program"
RICH_LINK_LABEL = "field handbook"
RICH_LINK_URL = "https://handbook.example.com/torque"
RICH_LINK_SENTENCE = f"See the {RICH_LINK_LABEL} for torque tables."
RICH_LIST_FLAT = ("first checkpoint", "second checkpoint")
RICH_LIST_NESTED = "nested detail"
RICH_TABLE_HEADER = ("Unit", "Status")
RICH_TABLE_ROW = ("T-101", "healthy")
RICH_TABLE_ROW2 = ("T-102", "needs review")
RICH_NOTES = "Mention the Q3 outage."
RICH_CODE = "x = 1"
SLIDE1_TITLE = "Program Review"
SLIDE1_BODY = ("budget on track", "contingency held")
SLIDE2_TITLE = "Next Steps"
HTML_SCRIPT_JUNK = 'console.log("tracking junk");'
HTML_STYLE_JUNK = "body { color: red; }"
HTML_TITLE = "Page Title"


# --- rich docx: pStyle headings, external hyperlink, numbered+nested list ---

_DOCX_STYLES = (
    _XML_DECL
    + f"""<w:styles xmlns:w="{_W_NS}">
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/>
<w:pPr><w:outlineLvl w:val="0"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/>
<w:pPr><w:outlineLvl w:val="1"/></w:pPr></w:style>
<w:style w:type="character" w:styleId="Hyperlink"><w:name w:val="Hyperlink"/>
</w:style></w:styles>"""
)

_DOCX_NUMBERING = (
    _XML_DECL
    + f"""<w:numbering xmlns:w="{_W_NS}">
<w:abstractNum w:abstractNumId="0">
<w:lvl w:ilvl="0"><w:numFmt w:val="bullet"/><w:lvlText w:val="%1"/></w:lvl>
<w:lvl w:ilvl="1"><w:numFmt w:val="lowerLetter"/><w:lvlText w:val="%2"/></w:lvl>
</w:abstractNum>
<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>"""
)


def _docx_rich_paragraph(text: str, *, style: str | None = None, ilvl: int | None = None) -> str:
    """The rich builder's w:p: optional pStyle heading, optional numbering
    level (the base corpus's _docx_paragraph handles tab/br runs instead:
    same name family, different subset, and no shadowing)."""
    props = ""
    if style:
        props += f'<w:pStyle w:val="{style}"/>'
    if ilvl is not None:
        props += f'<w:numPr><w:ilvl w:val="{ilvl}"/><w:numId w:val="1"/></w:numPr>'
    runs = f'<w:r><w:t xml:space="preserve">{_xml_escape(text)}</w:t></w:r>'
    return f"<w:p><w:pPr>{props}</w:pPr>{runs}</w:p>"


def generate_docx_rich() -> bytes:
    """A style-bearing docx: Heading1/Heading2 via pStyle (the way real Word
    documents carry headings), an external hyperlink via document.xml.rels,
    a numbered+nested list via numbering.xml, and a 2x2 table."""
    hyperlink = (
        '<w:hyperlink r:id="rId1"><w:r><w:rPr><w:rStyle w:val="Hyperlink"/></w:rPr>'
        f"<w:t>{RICH_LINK_LABEL}</w:t></w:r></w:hyperlink>"
    )
    link_paragraph = (
        '<w:p><w:r><w:t xml:space="preserve">See the </w:t></w:r>'
        + hyperlink
        + "<w:r><w:t> for torque tables.</w:t></w:r></w:p>"
    )
    table = (
        '<w:tbl><w:tblPr/><w:tblGrid><w:gridCol w:w="2000"/><w:gridCol w:w="2000"/></w:tblGrid>'
        f"<w:tr><w:tc><w:p><w:r><w:t>{RICH_TABLE_HEADER[0]}</w:t></w:r></w:p></w:tc>"
        f"<w:tc><w:p><w:r><w:t>{RICH_TABLE_HEADER[1]}</w:t></w:r></w:p></w:tc></w:tr>"
        f"<w:tr><w:tc><w:p><w:r><w:t>{RICH_TABLE_ROW[0]}</w:t></w:r></w:p></w:tc>"
        f"<w:tc><w:p><w:r><w:t>{RICH_TABLE_ROW[1]}</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"
    )
    body = (
        _docx_rich_paragraph(RICH_H1, style="Heading1")
        + _docx_rich_paragraph(RICH_H2, style="Heading2")
        + link_paragraph
        + _docx_rich_paragraph(RICH_LIST_FLAT[0], ilvl=0)
        + _docx_rich_paragraph(RICH_LIST_FLAT[1], ilvl=0)
        + _docx_rich_paragraph(RICH_LIST_NESTED, ilvl=1)
        + table
        + _docx_rich_paragraph("Closing note.")
    )
    document = _XML_DECL + (
        f'<w:document xmlns:w="{_W_NS}" xmlns:r="{_DOC_NS}">'
        f"<w:body>{body}<w:sectPr/></w:body></w:document>"
    )
    rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}"><Relationship Id="rId1"'
        f' Type="{_DOC_NS}/hyperlink" Target="{RICH_LINK_URL}" TargetMode="External"/>'
        "</Relationships>"
    )
    content_types = _XML_DECL + (
        f'<Types xmlns="{_CT_NS}">' + _CT_RELS + _CT_XML + _CT_DOCX_MAIN + "</Types>"
    )
    root_rels = _root_rels("word/document.xml")
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", root_rels.encode("utf-8")),
            ("word/document.xml", document.encode("utf-8")),
            ("word/styles.xml", _DOCX_STYLES.encode("utf-8")),
            ("word/numbering.xml", _DOCX_NUMBERING.encode("utf-8")),
            ("word/_rels/document.xml.rels", rels.encode("utf-8")),
        ]
    )


# --- rich pptx: two slides (title + leveled body) + speaker notes ---------

_P_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
_A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"


def _pptx_shape(placeholder: str, idx: str, paragraphs: list[tuple[int, str]]) -> str:
    body = "".join(
        f'<a:p><a:pPr lvl="{lvl}"/><a:r><a:t>{text}</a:t></a:r></a:p>' for lvl, text in paragraphs
    )
    return (
        '<p:sp><p:nvSpPr><p:cNvPr id="1" name="placeholder"/>'
        f'<p:cNvSpPr/><p:nvPr><p:ph type="{placeholder}"{idx}/></p:nvPr></p:nvSpPr>'
        f"<p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/>{body}</p:txBody></p:sp>"
    )


def _pptx_part(root: str, shapes: str) -> str:
    """One presentationml part: the cSld/spTree skeleton slides and notes
    slides share, around the shapes (the root element name is the only
    difference between a slide and a notes slide)."""
    return _XML_DECL + (
        f'<p:{root} xmlns:p="{_P_NS}" xmlns:a="{_A_NS}"><p:cSld><p:spTree><p:nvGrpSpPr/>'
        f"<p:grpSpPr/>{shapes}</p:spTree></p:cSld></p:{root}>"
    )


def generate_pptx_rich() -> bytes:
    slide1 = _pptx_part(
        "sld",
        _pptx_shape("title", "", [(0, SLIDE1_TITLE)])
        + _pptx_shape("body", ' idx="1"', [(0, SLIDE1_BODY[0]), (1, SLIDE1_BODY[1])]),
    )
    slide2 = _pptx_part("sld", _pptx_shape("title", "", [(0, SLIDE2_TITLE)]))
    notes1 = _pptx_part("notes", _pptx_shape("body", ' idx="1"', [(0, RICH_NOTES)]))
    presentation = _XML_DECL + (
        f'<p:presentation xmlns:p="{_P_NS}" xmlns:r="{_DOC_NS}">'
        '<p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst>'
        "</p:presentation>"
    )
    pres_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId1" Type="{_DOC_NS}/slide" Target="slides/slide1.xml"/>'
        f'<Relationship Id="rId2" Type="{_DOC_NS}/slide" Target="slides/slide2.xml"/>'
        "</Relationships>"
    )
    slide1_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId3" Type="{_DOC_NS}/notesSlide"'
        ' Target="../notesSlides/notesSlide1.xml"/>'
        "</Relationships>"
    )
    content_types = _XML_DECL + (
        f'<Types xmlns="{_CT_NS}">'
        + _CT_RELS
        + _CT_XML
        + _CT_PPTX_MAIN
        + _CT_SLIDE.format(n=1)
        + _CT_SLIDE.format(n=2)
        + _CT_NOTES.format(n=1)
        + "</Types>"
    )
    root_rels = _root_rels("ppt/presentation.xml")
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", root_rels.encode("utf-8")),
            ("ppt/presentation.xml", presentation.encode("utf-8")),
            ("ppt/_rels/presentation.xml.rels", pres_rels.encode("utf-8")),
            ("ppt/slides/slide1.xml", slide1.encode("utf-8")),
            ("ppt/slides/slide2.xml", slide2.encode("utf-8")),
            ("ppt/slides/_rels/slide1.xml.rels", slide1_rels.encode("utf-8")),
            ("ppt/notesSlides/notesSlide1.xml", notes1.encode("utf-8")),
        ]
    )


# --- the pptx structure fixture: every payload pin in one deck -------------

def generate_pptx_structure() -> bytes:
    """A deck carrying every ``PptxStructure`` pin: a named first slide with
    a title placeholder (alt text and a shape link), a body with a bulleted,
    an auto-numbered, and a hyperlinked paragraph, a group holding a picture
    (rid + format), and a 3x2 table with a cell link, a horizontal merge
    continuation, and a rowSpan/vMerge pair; a hidden second slide; speaker
    notes and an authored comment; and a referenced third slide whose part is malformed (the
    damage and unreadable-part shape)."""
    title = (
        '<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title 1" descr="title alt">'
        '<a:hlinkClick r:id="" action="ppaction://hlinksldjump"/></p:cNvPr>'
        '<p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:spPr/>'
        '<p:txBody><a:bodyPr/><a:p><a:r><a:t>Program Review</a:t></a:r></a:p></p:txBody></p:sp>'
    )
    body = (
        '<p:sp><p:nvSpPr><p:cNvPr id="3" name="Body 1"/>'
        '<p:cNvSpPr/><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr><p:spPr/>'
        '<p:txBody><a:bodyPr/>'
        '<a:p><a:pPr lvl="1"><a:buChar char="\u2022"/></a:pPr>'
        '<a:r><a:t>first point</a:t></a:r></a:p>'
        '<a:p><a:pPr><a:buAutoNum type="arabicPeriod" startAt="3"/></a:pPr>'
        '<a:r><a:t>third</a:t></a:r></a:p>'
        '<a:p>'
        '<a:r><a:rPr><a:hlinkClick r:id="rId1" tooltip="the guide"/></a:rPr>'
        '<a:t>hand</a:t></a:r>'
        '<a:r><a:rPr><a:hlinkClick r:id="rId1" tooltip="the guide"/></a:rPr>'
        '<a:t>book</a:t></a:r>'
        '</a:p>'
        '<a:p><a:pPr><a:buAutoNum type="arabicPeriod" startAt="1"/></a:pPr>'
        '<a:r><a:t>first default</a:t></a:r></a:p>'
        '</p:txBody></p:sp>'
    )
    group = (
        '<p:grpSp><p:nvGrpSpPr><p:cNvPr id="4" name="Group 1"/><p:cNvGrpSpPr/>'
        '<p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>'
        '<p:pic><p:nvPicPr><p:cNvPr id="5" name="Picture 1" descr="torque chart"/>'
        '<p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed="rId2"/>'
        '</p:blipFill></p:pic></p:grpSp>'
    )
    table = (
        '<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="6" name="Table 1"/>'
        '<p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table">'
        '<a:tbl><a:tblPr firstRow="1" lastRow="0"/>'
        '<a:tblGrid><a:gridCol w="100"/><a:gridCol w="100"/>'
        '<a:gridCol w="100"/></a:tblGrid>'
        '<a:tr><a:tc gridSpan="2"><a:txBody><a:bodyPr/>'
        '<a:p><a:r><a:rPr><a:hlinkClick r:id="rId1" tooltip="the guide"/></a:rPr>'
        '<a:t>wide</a:t></a:r></a:p></a:txBody></a:tc>'
        '<a:tc hMerge="1"><a:txBody><a:bodyPr/><a:p/></a:txBody></a:tc>'
        '<a:tc rowSpan="2"><a:txBody><a:bodyPr/>'
        '<a:p><a:r><a:t>span</a:t></a:r></a:p></a:txBody></a:tc></a:tr>'
        '<a:tr><a:tc><a:txBody><a:bodyPr/>'
        '<a:p><a:r><a:t>left</a:t></a:r></a:p></a:txBody></a:tc>'
        '<a:tc><a:txBody><a:bodyPr/><a:p><a:r><a:t>mid</a:t></a:r></a:p>'
        '</a:txBody></a:tc>'
        '<a:tc vMerge="1"><a:txBody><a:bodyPr/><a:p/></a:txBody></a:tc></a:tr>'
        '</a:tbl></a:graphicData></a:graphic></p:graphicFrame>'
    )
    connector = (
        '<p:cxnSp><p:nvCxnSpPr><p:cNvPr id="7" name="Connector 1"/>'
        '<p:cNvCxnSpPr/><p:nvPr/></p:nvCxnSpPr><p:spPr/></p:cxnSp>'
    )
    ole_object = (
        '<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="8" name="Embedded Sheet"/>'
        '<p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/presentationml/2006/ole">'
        '<p:oleObj name="Workbook" progId="Excel.Sheet.12"/>'
        '</a:graphicData></a:graphic></p:graphicFrame>'
    )
    graphic = (
        '<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="9" name="Diagram 1"/>'
        '<p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/lockedCanvas">'
        '<a:p><a:r><a:t>Node Alpha</a:t></a:r></a:p>'
        '<a:p><a:r><a:t>Node Beta</a:t></a:r></a:p>'
        '</a:graphicData></a:graphic></p:graphicFrame>'
    )
    slide1 = _XML_DECL + (
        f'<p:sld xmlns:p="{_P_NS}" xmlns:a="{_A_NS}"'
        f' xmlns:r="{_DOC_NS}"><p:cSld name="Intro"><p:spTree>'
        f'<p:nvGrpSpPr/><p:grpSpPr/>{title}{body}{group}{table}{connector}{ole_object}{graphic}'
        '</p:spTree></p:cSld></p:sld>'
    )
    slide2 = _pptx_part("sld", _pptx_shape("title", "", [(0, "Closing")])).replace(
        "<p:sld ", '<p:sld show="0" ', 1
    )
    notes = _pptx_part("notes", _pptx_shape("body", ' idx="1"', [(0, "speaker cue")]))
    presentation = _XML_DECL + (
        f'<p:presentation xmlns:p="{_P_NS}" xmlns:r="{_DOC_NS}">'
        '<p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/>'
        '<p:sldId id="258" r:id="rId3"/></p:sldIdLst></p:presentation>'
    )
    pres_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId1" Type="{_DOC_NS}/slide" Target="slides/slide1.xml"/>'
        f'<Relationship Id="rId2" Type="{_DOC_NS}/slide" Target="slides/slide2.xml"/>'
        f'<Relationship Id="rId3" Type="{_DOC_NS}/slide" Target="slides/slide3.xml"/>'
        f'<Relationship Id="rId10" Type="{_DOC_NS}/commentAuthors"'
        ' Target="commentAuthors.xml"/>'
        "</Relationships>"
    )
    slide1_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId1" Type="{_DOC_NS}/hyperlink"'
        ' Target="https://handbook.example.com/torque" TargetMode="External"/>'
        f'<Relationship Id="rId2" Type="{_DOC_NS}/image" Target="../media/image1.png"/>'
        f'<Relationship Id="rId3" Type="{_DOC_NS}/notesSlide"'
        ' Target="../notesSlides/notesSlide1.xml"/>'
        f'<Relationship Id="rId4" Type="{_DOC_NS}/comments"'
        ' Target="../comments/comment1.xml"/>'
        "</Relationships>"
    )
    comments = _XML_DECL + (
        f'<p:cmLst xmlns:p="{_P_NS}"><p:cm authorId="0"><p:text>first remark</p:text>'
        "</p:cm></p:cmLst>"
    )
    authors = _XML_DECL + (
        f'<p:cmAuthorLst xmlns:p="{_P_NS}"><p:cmAuthor id="0" name="Alice"/>'
        "</p:cmAuthorLst>"
    )
    content_types = _XML_DECL + (
        f'<Types xmlns="{_CT_NS}">'
        + _CT_RELS
        + _CT_XML
        + '<Default Extension="png" ContentType="image/png"/>'
        + _CT_PPTX_MAIN
        + "</Types>"
    )
    root_rels = _root_rels("ppt/presentation.xml")
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", root_rels.encode("utf-8")),
            ("ppt/presentation.xml", presentation.encode("utf-8")),
            ("ppt/_rels/presentation.xml.rels", pres_rels.encode("utf-8")),
            ("ppt/slides/slide1.xml", slide1.encode("utf-8")),
            ("ppt/slides/slide2.xml", slide2.encode("utf-8")),
            ("ppt/slides/_rels/slide1.xml.rels", slide1_rels.encode("utf-8")),
            # the referenced part is malformed: the slide keeps its place
            # with damage set and the part is reported unreadable
            ("ppt/slides/slide3.xml", b"<p:sld"),
            ("ppt/notesSlides/notesSlide1.xml", notes.encode("utf-8")),
            ("ppt/comments/comment1.xml", comments.encode("utf-8")),
            ("ppt/commentAuthors.xml", authors.encode("utf-8")),
            ("ppt/media/image1.png", b"png-bytes"),
        ]
    )


def generate_pptx_table(rows: str) -> bytes:
    """A deck whose only shape is a table in a three-column grid, carrying
    ``rows`` (the ``<a:tr>`` XML): enough to drive the table placement rules
    through ``document_structure``."""
    table_uri = "http://schemas.openxmlformats.org/drawingml/2006/table"
    slide = (
        _XML_DECL
        + f'<p:sld xmlns:p="{_P_NS}" xmlns:a="{_A_NS}"'
        + f' xmlns:r="{_DOC_NS}"><p:cSld><p:spTree><p:nvGrpSpPr/><p:grpSpPr/>'
        + '<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="2" name="Table 1"/>'
        + "<p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>"
        + f'<a:graphic><a:graphicData uri="{table_uri}">'
        + '<a:tbl><a:tblPr/><a:tblGrid><a:gridCol w="100"/>'
        + f'<a:gridCol w="100"/><a:gridCol w="100"/></a:tblGrid>{rows}</a:tbl>'
        + "</a:graphicData></a:graphic></p:graphicFrame>"
        + "</p:spTree></p:cSld></p:sld>"
    )
    presentation = _XML_DECL + (
        f'<p:presentation xmlns:p="{_P_NS}" xmlns:r="{_DOC_NS}">'
        '<p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>'
    )
    pres_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId1" Type="{_DOC_NS}/slide"'
        ' Target="slides/slide1.xml"/></Relationships>'
    )
    content_types = _XML_DECL + (
        f'<Types xmlns="{_CT_NS}">' + _CT_RELS + _CT_XML + _CT_PPTX_MAIN + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("ppt/presentation.xml").encode("utf-8")),
            ("ppt/presentation.xml", presentation.encode("utf-8")),
            ("ppt/_rels/presentation.xml.rels", pres_rels.encode("utf-8")),
            ("ppt/slides/slide1.xml", slide.encode("utf-8")),
        ]
    )


# --- the OOXML alias containers (docm / xlsm / ppsx) -----------------------------#
# The genuine aliases as [Content_Types].xml rewrites of the base generators
# above: the macro-enabled (docm/xlsm) and slide-show (ppsx) variants are
# the same packages with the one main-document override respelled: the
# only difference between the containers. The rewrite is byte-stable (a
# no-op rewrite round-trips the base bytes exactly), so the committed
# fixtures hold the same determinism contract as their bases.


def _ooxml_alias_container(raw: bytes, base_ct: str, alias_ct: str) -> bytes:
    """The base generator's package with [Content_Types].xml's main
    override respelled to the variant's content type, rebuilt through
    `_zip_bytes` so the pinned-ZipInfo determinism contract holds."""
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = [
            (
                item.filename,
                archive.read(item.filename).replace(base_ct.encode(), alias_ct.encode()),
            )
            for item in archive.infolist()
        ]
    return _zip_bytes(entries)


def generate_docm_rich() -> bytes:
    """generate_docx_rich's package as a docm: the macro-enabled alias the
    engines convert as docx on both lanes (anydoc and office_oxide)."""
    return _ooxml_alias_container(generate_docx_rich(), _CT_DOCX_MAIN, _CT_DOCM_MAIN)


def generate_xlsm() -> bytes:
    """generate_xlsx's package as an xlsm: the macro-enabled alias the
    engines convert as xlsx on both lanes (anydoc and office_oxide)."""
    return _ooxml_alias_container(generate_xlsx(), _CT_XLSX_MAIN, _CT_XLSM_MAIN)


def generate_ppsx_rich() -> bytes:
    """generate_pptx_rich's package as a ppsx: the slide-show alias the
    engines convert as pptx on both lanes (anydoc and office_oxide)."""
    return _ooxml_alias_container(generate_pptx_rich(), _CT_PPTX_MAIN, _CT_PPSX_MAIN)


# --- the ODF family (odt / ods / odp) + epub, the OCF sibling ------------------
#
# One container contract (the mimetype entry stored and first: `_odf_bytes`)
# and one content-part skeleton (`_odf_content`); the flavors differ only in
# the body element and the namespaces they need. epub rides the same
# container contract: OCF is ODF's zip sibling, mimetype stored first there
# too.

_ODT_OFFICE = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
_ODT_TEXT = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
_ODT_TABLE = "urn:oasis:names:tc:opendocument:xmlns:table:1.0"
_ODT_DRAW = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"


def _odf_bytes(mimetype: str, entries: list[tuple[str, bytes]]) -> bytes:
    """A byte-deterministic ODF/OCF container: the mimetype entry stored and
    first (the ODF spec requirement, and OCF's for epub: same rule), every
    entry on a pinned ZipInfo (the `_zip_bytes` determinism contract)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("mimetype", date_time=(1980, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = 0o644 << 16
        info.compress_type = zipfile.ZIP_STORED
        archive.writestr(info, mimetype)
        for name, data in entries:
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o644 << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, data)
    return buffer.getvalue()


def _odt_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    """The ODT container: the ODF text flavor of `_odf_bytes` (kept as its
    own name: tests/docgen.py's odt generator builds on it)."""
    return _odf_bytes("application/vnd.oasis.opendocument.text", entries)


def _odf_content(namespaces: str, body: str) -> str:
    """The ODF content-part skeleton: one office:document-content carrying
    the format's namespaces, around the office:body payload (text,
    spreadsheet, and presentation flavors differ only in the body element
    and the namespaces they need)."""
    return _XML_DECL + (
        f"<office:document-content {namespaces}>"
        f"<office:body>{body}</office:body></office:document-content>"
    )


def generate_odt_rich() -> bytes:
    """A style-bearing odt: outline-level headings, a hyperlink, a nested
    list, and a table: the ODF text flavor of the shared rich vocabulary."""
    body = (
        "<office:text>"
        f'<text:h text:outline-level="1">{RICH_H1}</text:h>'
        f'<text:h text:outline-level="2">{RICH_H2}</text:h>'
        "<text:p>Draw oil samples quarterly.</text:p>"
        f'<text:p>See the <text:a xlink:href="{RICH_LINK_URL}">{RICH_LINK_LABEL}</text:a>'
        " for torque tables.</text:p>"
        f"<text:list><text:list-item><text:p>{RICH_LIST_FLAT[0]}</text:p></text:list-item>"
        f"<text:list-item><text:p>{RICH_LIST_FLAT[1]}</text:p>"
        f"<text:list><text:list-item><text:p>{RICH_LIST_NESTED}</text:p></text:list-item></text:list>"
        "</text:list-item></text:list>"
        '<table:table table:name="units"><table:table-row>'
        f"<table:table-cell><text:p>{RICH_TABLE_HEADER[0]}</text:p></table:table-cell>"
        f"<table:table-cell><text:p>{RICH_TABLE_HEADER[1]}</text:p></table:table-cell></table:table-row>"
        f"<table:table-row><table:table-cell><text:p>{RICH_TABLE_ROW[0]}</text:p></table:table-cell>"
        f"<table:table-cell><text:p>{RICH_TABLE_ROW[1]}</text:p></table:table-cell></table:table-row>"
        "</table:table></office:text>"
    )
    content = _odf_content(
        f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}"'
        f' xmlns:table="{_ODT_TABLE}" xmlns:xlink="http://www.w3.org/1999/xlink"',
        body,
    )
    return _odf_bytes(
        "application/vnd.oasis.opendocument.text", [("content.xml", content.encode("utf-8"))]
    )


# --- rich ods: the units table, spreadsheet flavor ----------------------------

ODS_TABLE = (RICH_TABLE_HEADER, RICH_TABLE_ROW, RICH_TABLE_ROW2)


def _ods_cell(text: str) -> str:
    """One spreadsheet cell: its value as text:p, the string-value spelling
    real ODS writers emit (office:value-type="string")."""
    return (
        f'<table:table-cell office:value-type="string"><text:p>{text}</text:p></table:table-cell>'
    )


def generate_ods_rich() -> bytes:
    """The ODF spreadsheet: the units table (header + two data rows): the
    csv fixture's story in spreadsheet flavor, sniffed by the ZIP mimetype
    entry and rendered as a GFM table by the engine."""
    rows = "".join(
        f"<table:table-row>{_ods_cell(row[0])}{_ods_cell(row[1])}</table:table-row>"
        for row in ODS_TABLE
    )
    content = _odf_content(
        f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}" xmlns:table="{_ODT_TABLE}"',
        "<office:spreadsheet>"
        f'<table:table table:name="units">{rows}</table:table>'
        "</office:spreadsheet>",
    )
    return _odf_bytes(
        "application/vnd.oasis.opendocument.spreadsheet",
        [("content.xml", content.encode("utf-8"))],
    )


# --- rich odp: two pages of title + body text boxes ----------------------------


def _odp_text_box(paragraphs: tuple[str, ...]) -> str:
    """One presentation frame: a text box carrying its paragraphs (the
    title/bullet shapes; ODP carries styling out-of-line, so a text-only
    box is the minimal real shape)."""
    body = "".join(f"<text:p>{text}</text:p>" for text in paragraphs)
    return f"<draw:frame><draw:text-box>{body}</draw:text-box></draw:frame>"


def generate_odp_rich() -> bytes:
    """The ODF presentation: two draw:page elements (a title box plus a
    two-paragraph body box, then a second title) the pptx fixture's story
    in the ODF presentation flavor."""
    content = _odf_content(
        f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}" xmlns:draw="{_ODT_DRAW}"',
        "<office:presentation>"
        '<draw:page draw:name="slide1">'
        + _odp_text_box((SLIDE1_TITLE,))
        + _odp_text_box(SLIDE1_BODY)
        + '</draw:page><draw:page draw:name="slide2">'
        + _odp_text_box((SLIDE2_TITLE,))
        + "</draw:page></office:presentation>",
    )
    return _odf_bytes(
        "application/vnd.oasis.opendocument.presentation",
        [("content.xml", content.encode("utf-8"))],
    )


# --- ODF structure fixtures (the crate-owned streaming reader) ----------------


def generate_odt_structure() -> bytes:
    """The ``OdtStructure`` fixture: a style-name heading, a ``text:s`` space
    run, a titled hyperlink, a nested list, a footnote and an endnote, an
    annotation comment, a frame with an image and svg alt text, and a table
    with a header row."""
    content = _odf_content(
        f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}"'
        f' xmlns:table="{_ODT_TABLE}" xmlns:draw="{_ODT_DRAW}"'
        ' xmlns:xlink="http://www.w3.org/1999/xlink"'
        ' xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0"',
        "<office:text>"
        f'<text:h text:outline-level="1" text:style-name="Heading_20_1">{STRUCTURE_H1}</text:h>'
        '<text:p>Alpha<text:s text:c="3"/><text:span>Beta</text:span><text:tab/>'
        'Gamma<text:line-break/>Delta</text:p>'
        f'<text:p>See the <text:a xlink:href="{STRUCTURE_LINK_URL}" xlink:title="the guide">'
        f'{RICH_LINK_LABEL}</text:a> for details.</text:p>'
        "<text:list><text:list-item><text:p>first</text:p></text:list-item>"
        "<text:list-item><text:p>second</text:p><text:list><text:list-item>"
        "<text:p>nested</text:p></text:list-item></text:list></text:list-item></text:list>"
        '<text:p>Note<text:note text:note-class="footnote"><text:note-citation>1'
        "</text:note-citation><text:note-body><text:p>the footnote</text:p>"
        '</text:note-body></text:note> text<text:note text:note-class="endnote">'
        "<text:note-citation>2</text:note-citation><text:note-body>"
        "<text:p>the endnote</text:p></text:note-body></text:note></text:p>"
        "<text:p>Annotated<office:annotation><text:p>the comment</text:p>"
        "</office:annotation></text:p>"
        '<draw:frame draw:name="Chart 1"><svg:title>torque chart</svg:title>'
        '<draw:image xlink:href="Pictures/chart.png"/></draw:frame>'
        '<table:table table:name="units"><table:table-header-rows><table:table-row>'
        '<table:table-cell office:value-type="string"><text:p>Unit</text:p>'
        '</table:table-cell><table:table-cell office:value-type="string">'
        "<text:p>Status</text:p></table:table-cell></table:table-row>"
        "</table:table-header-rows><table:table-row>"
        '<table:table-cell office:value-type="string"><text:p>T-101</text:p>'
        '</table:table-cell><table:table-cell office:value-type="string">'
        "<text:p>healthy</text:p></table:table-cell></table:table-row></table:table>"
        "</office:text>",
    )
    return _odf_bytes(
        "application/vnd.oasis.opendocument.text", [("content.xml", content.encode("utf-8"))]
    )


def generate_ods_structure() -> bytes:
    """The ``OdsStructure`` fixture: a named sheet with a header row, string,
    float, boolean, and date values, a formula, a column span with its covered
    continuation, and LibreOffice's trailing empty filler repeats."""
    content = _odf_content(
        f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}" xmlns:table="{_ODT_TABLE}"',
        "<office:spreadsheet><table:table table:name=\"units\">"
        "<table:table-header-rows><table:table-row>"
        '<table:table-cell office:value-type="string"><text:p>Unit</text:p>'
        '</table:table-cell><table:table-cell office:value-type="string">'
        "<text:p>Reading</text:p></table:table-cell></table:table-row>"
        "</table:table-header-rows>"
        '<table:table-row><table:table-cell office:value-type="string">'
        "<text:p>T-101</text:p></table:table-cell>"
        '<table:table-cell office:value-type="float" office:value="12.5">'
        "<text:p>12.5</text:p></table:table-cell></table:table-row>"
        '<table:table-row><table:table-cell office:value-type="boolean" '
        'office:boolean-value="true"><text:p>TRUE</text:p></table:table-cell>'
        '<table:table-cell office:value-type="date" office:date-value="2026-01-02">'
        "<text:p>2026-01-02</text:p></table:table-cell></table:table-row>"
        '<table:table-row><table:table-cell table:formula="of:=SUM([.B2:.B2])" '
        'office:value-type="float" office:value="12.5"><text:p>12.5</text:p>'
        '</table:table-cell><table:table-cell table:number-columns-spanned="2" '
        'office:value-type="string"><text:p><text:span>sp</text:span>an<text:tab/>'
        'col<text:line-break/>next</text:p></table:table-cell>'
        "<table:covered-table-cell/></table:table-row>"
        '<table:table-row><table:table-cell/>'
        '<table:table-cell table:number-columns-repeated="16383"/></table:table-row>'
        '<table:table-row table:number-rows-repeated="1048576"/>'
        "</table:table></office:spreadsheet>",
    )
    return _odf_bytes(
        "application/vnd.oasis.opendocument.spreadsheet",
        [("content.xml", content.encode("utf-8"))],
    )


def generate_odp_structure() -> bytes:
    """The ``OdpStructure`` fixture: two named pages, frames carrying a text
    box, speaker notes, and an annotation comment."""
    content = _odf_content(
        f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}"'
        f' xmlns:draw="{_ODT_DRAW}"'
        ' xmlns:presentation="urn:oasis:names:tc:opendocument:xmlns:presentation:1.0"',
        "<office:presentation>"
        '<draw:page draw:name="Intro">'
        f"<draw:frame><draw:text-box><text:p>{SLIDE1_TITLE}</text:p></draw:text-box></draw:frame>"
        "<draw:frame><draw:text-box>"
        + "".join(f"<text:p>{text}</text:p>" for text in SLIDE1_BODY)
        + "</draw:text-box></draw:frame>"
        "<presentation:notes><draw:page><draw:frame><draw:text-box>"
        "<text:p>speaker cue</text:p></draw:text-box></draw:frame></draw:page>"
        "</presentation:notes>"
        "<office:annotation><text:p>slide comment</text:p></office:annotation>"
        "</draw:page>"
        '<draw:page draw:name="Closing"><draw:frame><draw:text-box>'
        f"<text:p>{SLIDE2_TITLE}</text:p></draw:text-box></draw:frame></draw:page>"
        "</office:presentation>",
    )
    return _odf_bytes(
        "application/vnd.oasis.opendocument.presentation",
        [("content.xml", content.encode("utf-8"))],
    )


def generate_odt_blocks(count: int) -> bytes:
    """An odt with ``count`` paragraphs (the repr-preview bound fixture)."""
    body = "".join(f"<text:p>block {index}</text:p>" for index in range(count))
    content = _odf_content(
        f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}"',
        f"<office:text>{body}</office:text>",
    )
    return _odf_bytes(
        "application/vnd.oasis.opendocument.text", [("content.xml", content.encode("utf-8"))]
    )


def generate_ods_sheets(count: int) -> bytes:
    """An ods with ``count`` one-cell sheets."""
    sheets = "".join(
        f'<table:table table:name="sheet{index}"><table:table-row>'
        f'<table:table-cell office:value-type="string"><text:p>cell {index}</text:p>'
        "</table:table-cell></table:table-row></table:table>"
        for index in range(count)
    )
    content = _odf_content(
        f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}" xmlns:table="{_ODT_TABLE}"',
        f"<office:spreadsheet>{sheets}</office:spreadsheet>",
    )
    return _odf_bytes(
        "application/vnd.oasis.opendocument.spreadsheet",
        [("content.xml", content.encode("utf-8"))],
    )


def generate_odp_slides(count: int) -> bytes:
    """An odp with ``count`` one-frame pages."""
    slides = "".join(
        f'<draw:page draw:name="slide{index}"><draw:frame><draw:text-box>'
        f"<text:p>slide {index}</text:p></draw:text-box></draw:frame></draw:page>"
        for index in range(count)
    )
    content = _odf_content(
        f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}" xmlns:draw="{_ODT_DRAW}"',
        f"<office:presentation>{slides}</office:presentation>",
    )
    return _odf_bytes(
        "application/vnd.oasis.opendocument.presentation",
        [("content.xml", content.encode("utf-8"))],
    )


# --- rich epub: one-chapter OCF container ---------------------------------------

_EPUB_CONTAINER_NS = "urn:oasis:names:tc:opendocument:xmlns:container"
_EPUB_OPF_NS = "http://www.idpf.org/2007/opf"
_EPUB_DC_NS = "http://purl.org/dc/elements/1.1/"
_EPUB_XHTML_NS = "http://www.w3.org/1999/xhtml"
_EPUB_BOOK_ID = "urn:uuid:00000000-0000-0000-0000-000000000001"


def generate_epub_rich() -> bytes:
    """An OCF container: the mimetype entry stored first (OCF's rule, the
    same one as ODF's), META-INF/container.xml naming the OPF, the OPF
    manifesting one chapter, and the chapter carrying the shared rich
    vocabulary (headings, hyperlink, nested list) as xhtml."""
    container = _XML_DECL + (
        f'<container version="1.0" xmlns="{_EPUB_CONTAINER_NS}">'
        '<rootfiles><rootfile full-path="OEBPS/content.opf"'
        ' media-type="application/oebps-package+xml"/></rootfiles></container>'
    )
    opf = _XML_DECL + (
        f'<package xmlns="{_EPUB_OPF_NS}" version="2.0" unique-identifier="bookid">'
        f'<metadata xmlns:dc="{_EPUB_DC_NS}"><dc:title>{RICH_H1}</dc:title>'
        f'<dc:identifier id="bookid">{_EPUB_BOOK_ID}</dc:identifier>'
        "<dc:language>en</dc:language></metadata>"
        '<manifest><item id="ch1" href="ch1.xhtml" media-type="application/xhtml+xml"/>'
        '</manifest><spine><itemref idref="ch1"/></spine></package>'
    )
    chapter = _XML_DECL + (
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.1//EN"'
        ' "http://www.w3.org/TR/xhtml11/DTD/xhtml11.dtd">\n'
        f'<html xmlns="{_EPUB_XHTML_NS}"><head><title>{RICH_H1}</title></head><body>'
        f"<h1>{RICH_H1}</h1><h2>{RICH_H2}</h2>"
        f'<p>See the <a href="{RICH_LINK_URL}">{RICH_LINK_LABEL}</a> for torque tables.</p>'
        f"<ul><li>{RICH_LIST_FLAT[0]}</li><li>{RICH_LIST_FLAT[1]}"
        f"<ul><li>{RICH_LIST_NESTED}</li></ul></li></ul>"
        "</body></html>\n"
    )
    return _odf_bytes(
        "application/epub+zip",
        [
            ("META-INF/container.xml", container.encode("utf-8")),
            ("OEBPS/content.opf", opf.encode("utf-8")),
            ("OEBPS/ch1.xhtml", chapter.encode("utf-8")),
        ],
    )


# --- csv: header + rows ------------------------------------------------------

CSV_ROWS = (
    "unit,status",
    "T-101,healthy",
    "T-102,needs review",
)


def generate_csv_rich() -> bytes:
    return ("\n".join(CSV_ROWS) + "\n").encode("ascii")


# --- html: polluted head + full body structure ------------------------------

HTML_DOCUMENT = (
    "<!DOCTYPE html>\n"
    f"<html><head><title>{HTML_TITLE}</title><style>{HTML_STYLE_JUNK}</style>\n"
    f"<script>{HTML_SCRIPT_JUNK}</script></head>\n"
    "<body>\n"
    f"<h1>{RICH_H1}</h1>\n"
    f"<h2>{RICH_H2}</h2>\n"
    f'<p>See the <a href="{RICH_LINK_URL}">{RICH_LINK_LABEL}</a> for torque tables.</p>\n'
    f"<ul><li>{RICH_LIST_FLAT[0]}</li><li>{RICH_LIST_FLAT[1]}"
    f"<ul><li>{RICH_LIST_NESTED}</li></ul></li></ul>\n"
    f"<table><thead><tr><th>{RICH_TABLE_HEADER[0]}</th>"
    f"<th>{RICH_TABLE_HEADER[1]}</th></tr></thead>\n"
    f"<tbody><tr><td>{RICH_TABLE_ROW[0]}</td><td>{RICH_TABLE_ROW[1]}</td>"
    "</tr></tbody></table>\n"
    f"<blockquote><p>{RICH_NOTES}</p></blockquote>\n"
    f"<pre><code>{RICH_CODE}</code></pre>\n"
    "</body></html>\n"
)


def generate_html_rich() -> bytes:
    return HTML_DOCUMENT.encode("utf-8")


# --- the document-structure fixtures -----------------------------------
#
# The structure surface reads the RAW layers (office_oxide's
# DocxDocument/XlsxDocument, the html-to-markdown-rs structure collector),
# so these fixtures carry what the raw readers actually need and the
# conversion lane never looks at: the styles/numbering relationships in
# document.xml.rels (office_oxide resolves the stylesheet through the
# document part's OWN relationships — the conversion lane's fixture above
# omits them and is correct for it), the note and header parts, the media
# part an image rid points at, the chartsheet relationship, and the
# declared <dimension> that lies. Byte-deterministic through `_zip_bytes`
# like every generator here; consumed by the structure suite
# (tests/test_documents_structure.py's TestDocumentStructure) via `data=`,
# never by the pinned engines corpus (whose committed copies these would
# otherwise have to re-derive).

STRUCTURE_H1 = "Structure Report"
STRUCTURE_H2 = "Imaging Program"
STRUCTURE_H3_NAME = "Imaging Detail"
STRUCTURE_LINK_URL = "https://handbook.example.com/structure"
STRUCTURE_ANCHOR = "imaging-anchor"
STRUCTURE_IMAGE_URL = "https://example.com/units-chart.png"
STRUCTURE_IMAGE_ALT = "units chart"


def _docx_structure_drawing(rid: str | None, *, cx: int = 1_905_000, cy: int = 1_270_000,
                            alt: str | None = None, decorative: bool = False,
                            shape: bool = False) -> str:
    """One `<w:drawing>`: a picture (`rid`, the declared EMU extent, alt
    text, the decorative flag) or a vector shape (no rid — the
    shape-filtered case)."""
    wp = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
    a = "http://schemas.openxmlformats.org/drawingml/2006/main"
    pic = "http://schemas.openxmlformats.org/drawingml/2006/picture"
    descr = f' descr="{_xml_escape(alt)}"' if alt else ""
    extent = f'<wp:extent cx="{cx}" cy="{cy}"/>' if cx or cy else ""
    if decorative:
        doc_pr = (
            f'<wp:docPr{descr}><adec:decorative xmlns:adec="{a}" val="1"/></wp:docPr>'
        )
    else:
        doc_pr = f'<wp:docPr{descr}/>'
    if shape:
        graphic = (
            f'<a:graphic xmlns:a="{a}"><a:graphicData>'
            '<wps:wsp xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape">'
            '<wps:spPr><a:prstGeom prst="rect"/></wps:spPr></wps:wsp>'
            "</a:graphicData></a:graphic>"
        )
    else:
        embed = f'<a:blip r:embed="{rid}"/>' if rid else "<a:blip/>"
        graphic = (
            f'<a:graphic xmlns:a="{a}"><a:graphicData>'
            f'<pic:pic xmlns:pic="{pic}"><pic:blipFill>{embed}</pic:blipFill></pic:pic>'
            "</a:graphicData></a:graphic>"
        )
    return (
        f'<w:drawing><wp:inline xmlns:wp="{wp}">'
        f"{extent}{doc_pr}{graphic}</wp:inline></w:drawing>"
    )


def generate_docx_structure() -> bytes:
    """The structure fixture's docx: every raw-layer pin in one body —
    a style-outline heading and a style-NAME-convention heading (the
    parity pair), a direct outlineLvl 7 (the clamp case), a
    style-carried numPr list, a numbered heading, the block-text walk
    (tab/br/hidden run), an external and an internal hyperlink, the
    picture pair (declared extent + 0-extent) plus a shape-only drawing
    and a decorative image, a gridSpan + vMerge table with a caption, two
    in-paragraph sectPr (three sections), a footnote carrying a
    hyperlink, and an unreadable header part."""
    w = _W_NS
    r = _DOC_NS
    document = _XML_DECL + f"""<w:document xmlns:w="{w}" xmlns:r="{r}"><w:body>""" + "".join(
        [
            # the agreeing parity case: pStyle -> stylesheet outlineLvl
            f'<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>'
            f"<w:r><w:t>{RICH_H1}</w:t></w:r></w:p>",
            # the divergent parity case: only the style NAME says heading
            # (the structure's convention rung; the oxide markdown's
            # two-rung ladder renders plain text)
            f'<w:p><w:pPr><w:pStyle w:val="FancyH3"/></w:pPr>'
            f"<w:r><w:t>{STRUCTURE_H3_NAME}</w:t></w:r></w:p>",
            # the clamp case: direct outlineLvl 7 -> level 6, raw 7
            '<w:p><w:pPr><w:outlineLvl w:val="7"/></w:pPr>'
            "<w:r><w:t>Deep heading</w:t></w:r></w:p>",
            # the style-carried numPr list ("List Paragraph" holds it in
            # the STYLE) plus a direct numPr item
            '<w:p><w:pPr><w:pStyle w:val="ListPx"/></w:pPr>'
            "<w:r><w:t>styled bullet</w:t></w:r></w:p>",
            '<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="2"/>'
            "</w:numPr></w:pPr><w:r><w:t>direct numbered item</w:t></w:r></w:p>",
            # a numbered heading: kind heading, the numPr reported
            '<w:p><w:pPr><w:pStyle w:val="Heading2"/>'
            '<w:numPr><w:ilvl w:val="0"/><w:numId w:val="2"/></w:numPr></w:pPr>'
            f"<w:r><w:t>{STRUCTURE_H2}</w:t></w:r></w:p>",
            # the block-text walk: br, tab, hidden run
            "<w:p><w:r><w:t>line one</w:t></w:r><w:r><w:br/></w:r><w:r><w:tab/></w:r>"
            '<w:r><w:t>after tab</w:t></w:r>'
            '<w:r><w:rPr><w:vanish/></w:rPr><w:t>secretly hidden</w:t></w:r></w:p>',
            # external + internal hyperlinks
            '<w:p><w:hyperlink r:id="rId7"><w:r><w:t>the external link</w:t></w:r>'
            "</w:hyperlink></w:p>",
            f'<w:p><w:hyperlink w:anchor="{STRUCTURE_ANCHOR}">'
            "<w:r><w:t>the internal link</w:t></w:r></w:hyperlink></w:p>",
            # pictures: declared extent + alt; 0-extent; shape-only
            # (filtered); decorative
            f'<w:p><w:r>{_docx_structure_drawing("rId9", alt=STRUCTURE_IMAGE_ALT)}</w:r></w:p>',
            f'<w:p><w:r>{_docx_structure_drawing("rId9", cx=0, cy=0)}</w:r></w:p>',
            f'<w:p><w:r>{_docx_structure_drawing(None, shape=True)}</w:r></w:p>',
            f'<w:p><w:r>{_docx_structure_drawing("rId9", alt="deco", decorative=True)}</w:r></w:p>',
            # the table: gridSpan, a vMerge Restart/Continue pair, a caption
            '<w:tbl><w:tblPr><w:tblCaption w:val="Units table"/></w:tblPr>'
            '<w:tblGrid><w:gridCol w:w="1800"/><w:gridCol w:w="1800"/>'
            '<w:gridCol w:w="1800"/></w:tblGrid>'
            '<w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr>'
            f"<w:p><w:r><w:t>{RICH_TABLE_HEADER[0]}</w:t></w:r></w:p></w:tc>"
            f"<w:tc><w:p><w:r><w:t>{RICH_TABLE_HEADER[1]}</w:t></w:r></w:p></w:tc></w:tr>"
            '<w:tr><w:tc><w:tcPr><w:vMerge w:val="restart"/></w:tcPr>'
            "<w:p><w:r><w:t>merged col</w:t></w:r></w:p></w:tc>"
            f"<w:tc><w:p><w:r><w:t>{RICH_TABLE_ROW[0]}</w:t></w:r></w:p></w:tc>"
            f"<w:tc><w:p><w:r><w:t>{RICH_TABLE_ROW[1]}</w:t></w:r></w:p></w:tc></w:tr>"
            '<w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc>'
            f"<w:tc><w:p><w:r><w:t>{RICH_TABLE_ROW2[0]}</w:t></w:r></w:p></w:tc>"
            f"<w:tc><w:p><w:r><w:t>{RICH_TABLE_ROW2[1]}</w:t></w:r></w:p>"
            "</w:tc></w:tr></w:tbl>",
            # section one ends (the sectPr paragraph terminates it)
            '<w:p><w:pPr><w:sectPr>'
            '<w:headerReference w:type="default" r:id="rId6"/>'
            '<w:pgSz w:w="12240" w:h="15840"/></w:sectPr></w:pPr>'
            "<w:r><w:t>end of section one</w:t></w:r></w:p>",
            # section two ends; the bookmark the internal link names
            '<w:p><w:pPr><w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr></w:pPr>'
            f'<w:bookmarkStart w:id="1" w:name="{STRUCTURE_ANCHOR}"/>'
            '<w:bookmarkEnd w:id="1"/>'
            "<w:r><w:t>end of section two</w:t></w:r></w:p>",
            # the footnote citation
            "<w:p><w:r><w:t>the cited claim</w:t></w:r>"
            '<w:r><w:footnoteReference w:id="1"/></w:r></w:p>',
            "</w:body></w:document>",
        ]
    )
    styles = _XML_DECL + f"""<w:styles xmlns:w="{w}">
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/>
<w:pPr><w:outlineLvl w:val="0"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/>
<w:pPr><w:outlineLvl w:val="1"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="FancyH3"><w:name w:val="heading 3"/></w:style>
<w:style w:type="paragraph" w:styleId="ListPx"><w:name w:val="List Paragraph"/>
<w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr></w:style>
<w:style w:type="character" w:styleId="Hyperlink"><w:name w:val="Hyperlink"/></w:style>
</w:styles>"""
    numbering = _XML_DECL + f"""<w:numbering xmlns:w="{w}">
<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0">
<w:numFmt w:val="bullet"/><w:start w:val="1"/></w:lvl></w:abstractNum>
<w:abstractNum w:abstractNumId="1"><w:lvl w:ilvl="0">
<w:numFmt w:val="decimal"/><w:start w:val="4"/></w:lvl></w:abstractNum>
<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>
<w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num>
</w:numbering>"""
    rels = _XML_DECL + f"""<Relationships xmlns="{_REL_NS}">
<Relationship Id="rId7" Type="{r}/hyperlink" Target="{STRUCTURE_LINK_URL}"
 TargetMode="External"/>
<Relationship Id="rId9" Type="{r}/image" Target="media/image9.png"/>
<Relationship Id="rId6" Type="{r}/header" Target="header1.xml"/>
<Relationship Id="rId3" Type="{r}/styles" Target="styles.xml"/>
<Relationship Id="rId4" Type="{r}/numbering" Target="numbering.xml"/>
<Relationship Id="rId5" Type="{r}/footnotes" Target="footnotes.xml"/>
</Relationships>"""
    footnotes = _XML_DECL + f"""<w:footnotes xmlns:w="{w}" xmlns:r="{r}">
<w:footnote w:id="1"><w:p><w:r><w:t>the footnote text</w:t></w:r>
<w:hyperlink r:id="rId2"><w:r><w:t>footnote link</w:t></w:r></w:hyperlink></w:p>
</w:footnote></w:footnotes>"""
    footnote_rels = _XML_DECL + f"""<Relationships xmlns="{_REL_NS}">
<Relationship Id="rId2" Type="{r}/hyperlink" Target="{STRUCTURE_LINK_URL}"
 TargetMode="External"/>
</Relationships>"""
    content_types = (
        _XML_DECL
        + f"""<Types xmlns="{_CT_NS}">"""
        + _CT_RELS
        + _CT_XML
        + _CT_DOCX_MAIN
        + '<Override PartName="/word/footnotes.xml" ContentType='
        + '"application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml"/>'
        + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("word/document.xml").encode("utf-8")),
            ("word/document.xml", document.encode("utf-8")),
            ("word/styles.xml", styles.encode("utf-8")),
            ("word/numbering.xml", numbering.encode("utf-8")),
            ("word/_rels/document.xml.rels", rels.encode("utf-8")),
            ("word/footnotes.xml", footnotes.encode("utf-8")),
            ("word/_rels/footnotes.xml.rels", footnote_rels.encode("utf-8")),
            ("word/media/image9.png", b"png-bytes"),
            ("word/header1.xml", b"<w:hdr"),
        ]
    )


def generate_xlsx_structure() -> bytes:
    """The structure fixture's xlsx: three worksheets (visible, hidden,
    veryHidden) + one chartsheet, typed cells (number, boolean, error,
    t="d" date, styled-empty), a formula with and one without a cached
    value, a lying declared dimension, a merged range, an external and an
    internal sheet hyperlink, and a global + a sheet-scoped defined
    name."""
    main = _MAIN_NS
    r = _DOC_NS
    sheet = _XML_DECL + f"""<worksheet xmlns="{main}" xmlns:r="{r}">
<dimension ref="A1:C4"/><sheetData>
<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>3.5</v></c>
<c r="C1" t="b"><v>1</v></c><c r="D1" s="1"/></row>
<row r="2"><c r="A2"><f>SUM(B1:B1)</f><v>3.5</v></c>
<c r="B2" t="e"><v>#REF!</v></c><c r="C2" t="d"><v>2026-01-02</v></c></row>
<row r="4"><c r="D4" t="s"><v>1</v></c></row>
<row r="5"><c r="A5"><f>1+1</f></c></row>
</sheetData><mergeCells count="1"><mergeCell ref="A3:B3"/></mergeCells>
<hyperlinks><hyperlink ref="B1" r:id="rId9" tooltip="the guide"/>
<hyperlink ref="C1" location="Hidden!A1"/></hyperlinks></worksheet>"""
    empty_sheet = _XML_DECL + f'<worksheet xmlns="{main}"><sheetData/></worksheet>'
    shared = _XML_DECL + f"""<sst xmlns="{main}" count="2" uniqueCount="2">
<si><t>unit label</t></si><si><t>second label</t></si></sst>"""
    workbook = _XML_DECL + f"""<workbook xmlns="{main}" xmlns:r="{r}"><sheets>
<sheet name="Visible" sheetId="1" r:id="rId1"/>
<sheet name="Hidden" sheetId="2" state="hidden" r:id="rId2"/>
<sheet name="VeryHidden" sheetId="3" state="veryHidden" r:id="rId3"/>
<sheet name="ChartTab" sheetId="4" r:id="rId4"/>
</sheets><definedNames>
<definedName name="GLOB">Visible!$A$1</definedName>
<definedName name="SCOPED" localSheetId="0">Visible!$B$1</definedName>
</definedNames></workbook>"""
    workbook_rels = _XML_DECL + f"""<Relationships xmlns="{_REL_NS}">
<Relationship Id="rId1" Type="{r}/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="{r}/worksheet" Target="worksheets/sheet2.xml"/>
<Relationship Id="rId3" Type="{r}/worksheet" Target="worksheets/sheet3.xml"/>
<Relationship Id="rId4" Type="{r}/chartsheet" Target="chartsheets/chart1.xml"/>
<Relationship Id="rId5" Type="{r}/sharedStrings" Target="sharedStrings.xml"/>
</Relationships>"""
    sheet_rels = _XML_DECL + f"""<Relationships xmlns="{_REL_NS}">
<Relationship Id="rId9" Type="{r}/hyperlink" Target="{STRUCTURE_LINK_URL}"
 TargetMode="External"/>
</Relationships>"""
    content_types = (
        _XML_DECL
        + f"""<Types xmlns="{_CT_NS}">"""
        + _CT_RELS
        + _CT_XML
        + _CT_XLSX_MAIN
        + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("xl/workbook.xml").encode("utf-8")),
            ("xl/workbook.xml", workbook.encode("utf-8")),
            ("xl/_rels/workbook.xml.rels", workbook_rels.encode("utf-8")),
            ("xl/worksheets/sheet1.xml", sheet.encode("utf-8")),
            ("xl/worksheets/sheet2.xml", empty_sheet.encode("utf-8")),
            ("xl/worksheets/sheet3.xml", empty_sheet.encode("utf-8")),
            ("xl/sharedStrings.xml", shared.encode("utf-8")),
            ("xl/worksheets/_rels/sheet1.xml.rels", sheet_rels.encode("utf-8")),
        ]
    )


# What marks a macro sheet (office_oxide's SheetKind::Macro): the
# `<sheet>` entry's relationship type — Microsoft's xlMacrosheet pair
# ([MS-XLSX] §2.2.2.1), not the worksheet rel.
_MACROSHEET_REL_TYPE = (
    "http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet"
)


def generate_xlsx_macro() -> bytes:
    """A workbook with a real macro sheet: the second `<sheet>` entry's
    relationship type is the Microsoft xlMacrosheet one and its part is
    a root-`xne:macrosheet` CT_Worksheet at xl/macrosheets/ — the raw
    layer's own macro-sheet shape, real cells included (an inline label
    and a formula with a cached value). SheetKind::Macro is served among
    the sheets with the worksheet cell model."""
    main = _MAIN_NS
    r = _DOC_NS
    xne = "http://schemas.microsoft.com/office/excel/2006/main"
    data_sheet = _XML_DECL + (
        f'<worksheet xmlns="{main}"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>kept cell</t></is></c></row>'
        "</sheetData></worksheet>"
    )
    macro_sheet = _XML_DECL + (
        f'<xne:macrosheet xmlns="{main}" xmlns:xne="{xne}"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>Auto_Open</t></is></c></row>'
        '<row r="2"><c r="A2" t="b"><f>ISNUMBER(1)</f><v>1</v></c></row>'
        "</sheetData></xne:macrosheet>"
    )
    workbook = _XML_DECL + f"""<workbook xmlns="{main}" xmlns:r="{r}"><sheets>
<sheet name="Data" sheetId="1" r:id="rId1"/>
<sheet name="Macro1" sheetId="2" state="veryHidden" r:id="rId2"/>
</sheets></workbook>"""
    workbook_rels = _XML_DECL + f"""<Relationships xmlns="{_REL_NS}">
<Relationship Id="rId1" Type="{r}/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="{_MACROSHEET_REL_TYPE}" Target="macrosheets/sheet1.xml"/>
</Relationships>"""
    content_types = (
        _XML_DECL
        + f"""<Types xmlns="{_CT_NS}">"""
        + _CT_RELS
        + _CT_XML
        + _CT_XLSX_MAIN
        + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("xl/workbook.xml").encode("utf-8")),
            ("xl/workbook.xml", workbook.encode("utf-8")),
            ("xl/_rels/workbook.xml.rels", workbook_rels.encode("utf-8")),
            ("xl/worksheets/sheet1.xml", data_sheet.encode("utf-8")),
            ("xl/macrosheets/sheet1.xml", macro_sheet.encode("utf-8")),
        ]
    )


HTML_STRUCTURE_DOCUMENT = (
    "<!DOCTYPE html>\n"
    "<html><head><title>Structure Page</title><style>body { color: junk; }</style>"
    '<script>console.log("structure junk");</script></head>\n'
    "<body>\n"
    f'<h1 id="top">{STRUCTURE_H1}</h1>\n'
    f'<h2 id="sub">{STRUCTURE_H2}</h2>\n'
    f'<p>See the <a href="{STRUCTURE_LINK_URL}" title="the guide">field handbook</a>.</p>\n'
    f'<img src="{STRUCTURE_IMAGE_URL}" alt="{STRUCTURE_IMAGE_ALT}">\n'
    '<img src="https://example.com/deco.png">\n'
    "<table><tr><td>plain</td><td>no</td></tr>"
    "<tr><td>header</td><td>cells</td></tr></table>\n"
    "<table><tr><th>H</th></tr>"
    "<tr><td><table><tr><td>inner cell</td></tr></table></td></tr></table>\n"
    "</body></html>\n"
)


def generate_html_structure() -> bytes:
    """The structure fixture's html: anchor-heavy headings (id
    attributes), a titled link, images with and without alt (no
    dimensions — the collector drops img attributes), a `<th>`-less
    table, and a nested table (the collector flattens the inner one into
    the cell's text)."""
    return HTML_STRUCTURE_DOCUMENT.encode("utf-8")


HTML_FRAGMENT_DOCUMENT = "<div><p>just a fragment</p><ul><li>fragment item</li></ul></div>"


def generate_html_fragment() -> bytes:
    """A fragment (no doctype, no `<html>`): deliberately NOT
    content-resolvable (the pinned `looks_like_html` policy) — served
    only through `format="html"` or an .html-family extension."""
    return HTML_FRAGMENT_DOCUMENT.encode("utf-8")


def _xlsx_tabbed_package(declarations: list[tuple[str, str, str]]) -> bytes:
    """A deterministic workbook whose declared ``<sheets>`` entries take the
    ``(name, kind, state)`` declarations in order. Kinds: ``worksheet``,
    ``macro``, ``chart``, ``dialog`` (parsed parts); ``unreadable`` (malformed
    worksheet part); ``missing`` (worksheet relationship with no part);
    ``partless`` (no relationship id); ``non_sheet`` (a non-sheet relationship
    type)."""
    main = _MAIN_NS
    r = _DOC_NS
    xne = "http://schemas.microsoft.com/office/excel/2006/main"
    sheet_entries: list[str] = []
    rel_entries: list[str] = []
    parts: list[tuple[str, bytes]] = []
    for index, (name, kind, state) in enumerate(declarations, start=1):
        state_attr = "" if state == "visible" else f' state="{_xml_attr(state)}"'
        if kind == "partless":
            sheet_entries.append(
                f'<sheet name="{_xml_attr(name)}" sheetId="{index}"{state_attr}/>'
            )
            continue
        rid = f"rId{index}"
        sheet_entries.append(
            f'<sheet name="{_xml_attr(name)}" sheetId="{index}"{state_attr} r:id="{rid}"/>'
        )
        if kind == "worksheet":
            rel_type = f"{r}/worksheet"
            target = f"worksheets/sheet{index}.xml"
            payload: bytes | None = (
                _XML_DECL
                + f'<worksheet xmlns="{main}"><sheetData><row r="1">'
                f'<c r="A1" t="inlineStr"><is><t>cell {index}</t></is></c>'
                "</row></sheetData></worksheet>"
            ).encode("utf-8")
        elif kind == "macro":
            rel_type = _MACROSHEET_REL_TYPE
            target = f"macrosheets/sheet{index}.xml"
            payload = (
                _XML_DECL
                + f'<xne:macrosheet xmlns="{main}" xmlns:xne="{xne}"><sheetData>'
                '<row r="1"><c r="A1" t="inlineStr"><is><t>macro cell</t></is></c></row>'
                "</sheetData></xne:macrosheet>"
            ).encode("utf-8")
        elif kind == "chart":
            rel_type = f"{r}/chartsheet"
            target = f"chartsheets/chart{index}.xml"
            payload = (_XML_DECL + f'<chartsheet xmlns="{main}"/>').encode("utf-8")
        elif kind == "dialog":
            rel_type = f"{r}/dialogsheet"
            target = f"dialogsheets/dialog{index}.xml"
            payload = (_XML_DECL + f'<dialogsheet xmlns="{main}"/>').encode("utf-8")
        elif kind == "unreadable":
            rel_type = f"{r}/worksheet"
            target = f"worksheets/sheet{index}.xml"
            payload = b"<worksheet"
        elif kind == "missing":
            rel_type = f"{r}/worksheet"
            target = f"worksheets/sheet{index}.xml"
            payload = None
        elif kind == "non_sheet":
            rel_type = f"{r}/customXml"
            target = f"customXml/item{index}.xml"
            payload = None
        else:
            raise ValueError(f"unknown tab fixture kind: {kind}")
        rel_entries.append(
            f'<Relationship Id="{rid}" Type="{rel_type}" Target="{target}"/>'
        )
        if payload is not None:
            parts.append((f"xl/{target}", payload))
    workbook = _XML_DECL + (
        f'<workbook xmlns="{main}" xmlns:r="{r}"><sheets>'
        f"{''.join(sheet_entries)}</sheets></workbook>"
    )
    workbook_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">{''.join(rel_entries)}</Relationships>'
    )
    content_types = (
        _XML_DECL
        + f'<Types xmlns="{_CT_NS}">'
        + _CT_RELS
        + _CT_XML
        + _CT_XLSX_MAIN
        + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("xl/workbook.xml").encode("utf-8")),
            ("xl/workbook.xml", workbook.encode("utf-8")),
            ("xl/_rels/workbook.xml.rels", workbook_rels.encode("utf-8")),
            *parts,
        ]
    )


def generate_xlsx_tab_order() -> bytes:
    """A workbook whose declared tab order interleaves every tab kind:
    chart, unreadable, worksheet (hidden), macro (veryHidden), dialog."""
    return _xlsx_tabbed_package(
        [
            ("ChartTab", "chart", "visible"),
            ("Broken", "unreadable", "visible"),
            ("Data", "worksheet", "hidden"),
            ("Macro1", "macro", "veryHidden"),
            ("DialogTab", "dialog", "visible"),
        ]
    )


def generate_xlsx_damaged() -> bytes:
    """A workbook whose second sheet's part is binary garbage: the intact
    sheet is served and the loss is on record (``unreadable_sheets``) —
    never a whole-file refusal, never a silent skip."""
    main = _MAIN_NS
    r = _DOC_NS
    workbook = _XML_DECL + (
        f'<workbook xmlns="{main}" xmlns:r="{r}"><sheets>'
        '<sheet name="Intact" sheetId="1" r:id="rId1"/>'
        '<sheet name="Damaged" sheetId="2" r:id="rId2"/></sheets></workbook>'
    )
    workbook_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId1" Type="{r}/worksheet" Target="worksheets/sheet1.xml"/>'
        f'<Relationship Id="rId2" Type="{r}/worksheet" Target="worksheets/sheet2.xml"/>'
        "</Relationships>"
    )
    sheet = _XML_DECL + (
        f'<worksheet xmlns="{main}"><sheetData>'
        '<row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>'
    )
    shared = _XML_DECL + (
        f'<sst xmlns="{main}" count="1" uniqueCount="1">'
        "<si><t>intact label</t></si></sst>"
    )
    content_types = _XML_DECL + (
        f'<Types xmlns="{_CT_NS}">' + _CT_RELS + _CT_XML + _CT_XLSX_MAIN + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("xl/workbook.xml").encode("utf-8")),
            ("xl/workbook.xml", workbook.encode("utf-8")),
            ("xl/_rels/workbook.xml.rels", workbook_rels.encode("utf-8")),
            ("xl/worksheets/sheet1.xml", sheet.encode("utf-8")),
            ("xl/worksheets/sheet2.xml", b"<worksheet"),  # EOF mid-tag: the fast reader errors
            ("xl/sharedStrings.xml", shared.encode("utf-8")),
        ]
    )


def generate_xlsx_cells(count: int) -> bytes:
    """One worksheet with `count` numeric cells in column A: the entry
    cap's boundary fixture (199_998 / 199_999 / 200_000 cells alongside the
    single sheet entry)."""
    main = _MAIN_NS
    r = _DOC_NS
    rows = "".join(
        f'<row r="{row}"><c r="A{row}"><v>{row}</v></c></row>'
        for row in range(1, count + 1)
    )
    sheet = _XML_DECL + f'<worksheet xmlns="{main}"><sheetData>{rows}</sheetData></worksheet>'
    workbook = _XML_DECL + (
        f'<workbook xmlns="{main}" xmlns:r="{r}"><sheets>'
        '<sheet name="Big" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    workbook_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId1" Type="{r}/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    content_types = _XML_DECL + (
        f'<Types xmlns="{_CT_NS}">' + _CT_RELS + _CT_XML + _CT_XLSX_MAIN + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("xl/workbook.xml").encode("utf-8")),
            ("xl/workbook.xml", workbook.encode("utf-8")),
            ("xl/_rels/workbook.xml.rels", workbook_rels.encode("utf-8")),
            ("xl/worksheets/sheet1.xml", sheet.encode("utf-8")),
        ]
    )


def generate_xlsx_shared_text(text: str, cells: int = 1) -> bytes:
    """One worksheet whose `cells` cells all reference one shared string:
    the shared-string fan-out fixture (one string, many referencing
    cells), plus defined-name, merge, hyperlink, and comment metadata for
    bound-preservation checks."""
    main = _MAIN_NS
    r = _DOC_NS
    rows = "".join(
        f'<row r="{row}"><c r="A{row}" t="s"><v>0</v></c></row>'
        for row in range(1, cells + 1)
    )
    sheet = _XML_DECL + (
        f'<worksheet xmlns="{main}" xmlns:r="{r}"><sheetData>{rows}</sheetData>'
        '<mergeCells count="1"><mergeCell ref="A1:A2"/></mergeCells>'
        '<hyperlinks><hyperlink ref="A1" r:id="rId1" tooltip="fanout guide"/>'
        "</hyperlinks></worksheet>"
    )
    sheet_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId1" Type="{r}/hyperlink" '
        'Target="https://example.com/fanout-guide" TargetMode="External"/>'
        f'<Relationship Id="rId2" Type="{r}/comments" Target="../comments1.xml"/>'
        "</Relationships>"
    )
    comments = _XML_DECL + (
        f'<comments xmlns="{main}"><authors><author>QA</author></authors>'
        '<commentList><comment ref="A1" authorId="0"><text><t>fanout note</t></text>'
        "</comment></commentList></comments>"
    )
    shared = _XML_DECL + (
        f'<sst xmlns="{main}" count="1" uniqueCount="1">'
        f"<si><t>{_xml_escape(text)}</t></si></sst>"
    )
    return _xlsx_package(
        sheet,
        sheet_name="Fanout",
        defined_names_xml=(
            '<definedNames><definedName name="Fan">Fanout!$A$1</definedName></definedNames>'
        ),
        sheet_rels_xml=sheet_rels,
        comments_xml=comments,
        shared_strings_xml=shared,
    )


def generate_xlsx_inline_text(text: str, cells: int = 1) -> bytes:
    """One worksheet whose `cells` cells each carry their OWN inline string:
    the shared-view fixtures' distinct-payload workbook. Unlike
    ``generate_xlsx_shared_text`` (one interned string, cheap to copy), every
    cell here owns its text, so a getter that deep-clones the cell list
    allocates `cells` × `len(text)`."""
    main = _MAIN_NS
    escaped = _xml_escape(text)
    rows = "".join(
        f'<row r="{row}"><c r="A{row}" t="inlineStr"><is><t>{escaped}</t></is></c></row>'
        for row in range(1, cells + 1)
    )
    sheet = _XML_DECL + (
        f'<worksheet xmlns="{main}"><sheetData>{rows}</sheetData></worksheet>'
    )
    return _xlsx_package(sheet, sheet_name="Inline")


def generate_xlsx_text_shapes(shared: str, inline: str, error: str) -> bytes:
    """One worksheet carrying all three cell-text shapes: a shared string
    (A1), an inline string (A2), and an error (A3)."""
    main = _MAIN_NS
    sheet = _XML_DECL + (
        f'<worksheet xmlns="{main}"><sheetData>'
        '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
        f'<row r="2"><c r="A2" t="inlineStr"><is><t>{_xml_escape(inline)}</t></is></c></row>'
        f'<row r="3"><c r="A3" t="e"><v>{_xml_escape(error)}</v></c></row>'
        "</sheetData></worksheet>"
    )
    shared_xml = _XML_DECL + (
        f'<sst xmlns="{main}" count="1" uniqueCount="1">'
        f"<si><t>{_xml_escape(shared)}</t></si></sst>"
    )
    return _xlsx_package(sheet, sheet_name="Fanout", shared_strings_xml=shared_xml)


def generate_xlsx_temporal() -> bytes:
    """An openpyxl-authored workbook carrying real Excel temporal serials and
    the number formats Excel itself writes: a date, a datetime with
    milliseconds, a time, an elapsed duration, a date formatted `m/d/yyyy`,
    a plain formatted number, an unstyled number, and a text cell wearing a
    date format."""
    from datetime import date, datetime, time, timedelta

    from openpyxl import Workbook

    workbook = Workbook()
    sheet = workbook.active
    sheet["A1"] = date(2026, 1, 2)
    sheet["A2"] = datetime(2026, 1, 2, 3, 4, 5, 120000)
    sheet["A3"] = time(12, 30, 15)
    sheet["A4"] = timedelta(hours=36, minutes=30)
    sheet["A5"] = 46037
    sheet["A5"].number_format = "m/d/yyyy"
    sheet["A6"] = 46037.5
    sheet["A6"].number_format = "0.00"
    sheet["A7"] = 3.5
    sheet["A8"] = "2026-01-02"
    sheet["A8"].number_format = "yyyy-mm-dd"
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def generate_xlsx_temporal_1904() -> bytes:
    """The 1904 date-system workbook openpyxl writes when its epoch is set
    to the Mac calendar: serial 44562 is 2026-01-02, not 2026-01-03."""
    from datetime import date

    from openpyxl import Workbook
    from openpyxl.utils.datetime import CALENDAR_MAC_1904

    workbook = Workbook()
    workbook.epoch = CALENDAR_MAC_1904
    sheet = workbook.active
    sheet["A1"] = date(2026, 1, 2)
    sheet["A2"] = 0  # 1904-01-01, the epoch's own day
    sheet["A2"].number_format = "yyyy-mm-dd"
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def _xml_attr(text: str) -> str:
    return _xml_escape(text).replace('"', "&quot;")


def _xlsx_package(
    sheet_xml: str,
    *,
    sheet_name: str = "Data",
    styles_xml: str | None = None,
    shared_strings_xml: str | None = None,
    defined_names_xml: str = "",
    sheet_rels_xml: str | None = None,
    comments_xml: str | None = None,
    date1904: bool = False,
    extra_sheets: list[tuple[str, str]] | None = None,
    chartsheets: list[str] | None = None,
    unreadable_sheets: list[str] | None = None,
) -> bytes:
    """A deterministic OOXML workbook package over caller-supplied XML parts,
    using ``_zip_bytes`` (pinned 1980-01-01 timestamps) and XML-escaping sheet
    names."""
    main = _MAIN_NS
    r = _DOC_NS
    workbook_properties = '<workbookPr date1904="1"/>' if date1904 else ""

    sheet_entries: list[str] = []
    rel_entries: list[str] = []
    parts: list[tuple[str, bytes]] = []
    ct_overrides: list[str] = []
    next_id = 1

    all_worksheets = [(sheet_name, sheet_xml), *(extra_sheets or [])]
    for idx, (name, xml) in enumerate(all_worksheets, start=1):
        rid = f"rId{next_id}"
        sheet_entries.append(
            f'<sheet name="{_xml_attr(name)}" sheetId="{next_id}" r:id="{rid}"/>'
        )
        rel_entries.append(
            f'<Relationship Id="{rid}" Type="{r}/worksheet" '
            f'Target="worksheets/sheet{idx}.xml"/>'
        )
        parts.append((f"xl/worksheets/sheet{idx}.xml", xml.encode("utf-8")))
        next_id += 1

    for idx, name in enumerate(chartsheets or [], start=1):
        rid = f"rId{next_id}"
        sheet_entries.append(
            f'<sheet name="{_xml_attr(name)}" sheetId="{next_id}" r:id="{rid}"/>'
        )
        rel_entries.append(
            f'<Relationship Id="{rid}" Type="{r}/chartsheet" '
            f'Target="chartsheets/chart{idx}.xml"/>'
        )
        parts.append(
            (
                f"xl/chartsheets/chart{idx}.xml",
                (_XML_DECL + f'<chartsheet xmlns="{main}"/>').encode("utf-8"),
            )
        )
        next_id += 1

    for idx, name in enumerate(unreadable_sheets or [], start=1):
        rid = f"rId{next_id}"
        sheet_entries.append(
            f'<sheet name="{_xml_attr(name)}" sheetId="{next_id}" r:id="{rid}"/>'
        )
        rel_entries.append(
            f'<Relationship Id="{rid}" Type="{r}/worksheet" '
            f'Target="worksheets/damaged{idx}.xml"/>'
        )
        parts.append((f"xl/worksheets/damaged{idx}.xml", b"<worksheet"))
        next_id += 1

    if styles_xml is not None:
        rid = f"rId{next_id}"
        rel_entries.append(
            f'<Relationship Id="{rid}" Type="{r}/styles" Target="styles.xml"/>'
        )
        parts.append(("xl/styles.xml", styles_xml.encode("utf-8")))
        next_id += 1

    if shared_strings_xml is not None:
        rid = f"rId{next_id}"
        rel_entries.append(
            f'<Relationship Id="{rid}" Type="{r}/sharedStrings" Target="sharedStrings.xml"/>'
        )
        parts.append(("xl/sharedStrings.xml", shared_strings_xml.encode("utf-8")))
        ct_overrides.append(
            '<Override PartName="/xl/sharedStrings.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.'
            'spreadsheetml.sharedStrings+xml"/>'
        )
        next_id += 1

    if sheet_rels_xml is not None:
        parts.append(
            ("xl/worksheets/_rels/sheet1.xml.rels", sheet_rels_xml.encode("utf-8"))
        )
    if comments_xml is not None:
        parts.append(("xl/comments1.xml", comments_xml.encode("utf-8")))

    workbook = _XML_DECL + (
        f'<workbook xmlns="{main}" xmlns:r="{r}">{workbook_properties}'
        f"<sheets>{''.join(sheet_entries)}</sheets>{defined_names_xml}</workbook>"
    )
    workbook_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">{"".join(rel_entries)}</Relationships>'
    )
    content_types = _XML_DECL + (
        f'<Types xmlns="{_CT_NS}">'
        + _CT_RELS
        + _CT_XML
        + _CT_XLSX_MAIN
        + "".join(ct_overrides)
        + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("xl/workbook.xml").encode("utf-8")),
            ("xl/workbook.xml", workbook.encode("utf-8")),
            ("xl/_rels/workbook.xml.rels", workbook_rels.encode("utf-8")),
            *parts,
        ]
    )


def _xlsx_temporal_package(
    sheet: str, styles: str, date1904: bool = False
) -> bytes:
    """A one-sheet workbook over a caller-built worksheet and stylesheet
    part, with the 1904 flag when asked for."""
    return _xlsx_package(
        sheet, sheet_name="Temporal", styles_xml=styles, date1904=date1904
    )


def generate_xlsx_temporal_formats() -> bytes:
    """The style paths a writer cannot express directly: a built-in id
    override, one-level cellStyleXfs inheritance, an explicit
    ``applyNumberFormat="1"`` General override over a date cellStyleXf, a
    cached formula date, an uncached formula, a ``t="d"`` datetime with
    milliseconds, and a mixed ``positive;negative`` format."""
    main = _MAIN_NS
    sheet = _XML_DECL + (
        f'<worksheet xmlns="{main}"><sheetData>'
        # A1 has no number format of its own and inherits cellStyleXfs' date.
        '<row r="1"><c r="A1" s="3"><v>46037</v></c></row>'
        # A2 names the built-in 22 id, which this workbook redefines as 0.00.
        '<row r="2"><c r="A2" s="1"><v>46037</v></c></row>'
        # A3/A4: a cached and an uncached formula.
        '<row r="3"><c r="A3" s="2"><f>DATE(2026,1,15)</f><v>46037</v></c></row>'
        '<row r="4"><c r="A4" s="2"><f>TODAY()</f></c></row>'
        # A5/A6: t="d" with milliseconds, and a bare date.
        '<row r="5"><c r="A5" t="d"><v>2026-01-02T03:04:05.120</v></c></row>'
        '<row r="6"><c r="A6" t="d"><v>2026-01-02</v></c></row>'
        # A7/A8: one format, two sections, picked by sign.
        '<row r="7"><c r="A7" s="4"><v>3.5</v></c></row>'
        '<row r="8"><c r="A8" s="4"><v>-3.5</v></c></row>'
        # A9 explicitly applies General (numFmtId=0, applyNumberFormat=1) over
        # the date cellStyleXf (xfId=0), suppressing inheritance.
        '<row r="9"><c r="A9" s="5"><v>46037</v></c></row>'
        "</sheetData></worksheet>"
    )
    styles = _XML_DECL + (
        f'<styleSheet xmlns="{main}">'
        '<numFmts count="3">'
        '<numFmt numFmtId="22" formatCode="0.00"/>'
        '<numFmt numFmtId="165" formatCode="yyyy-mm-dd hh:mm:ss"/>'
        '<numFmt numFmtId="166" formatCode="0.00;[Red]yyyy-mm-dd"/>'
        "</numFmts>"
        '<cellStyleXfs count="1"><xf numFmtId="14"/></cellStyleXfs>'
        '<cellXfs count="6">'
        '<xf numFmtId="0"/>'
        '<xf numFmtId="22"/>'
        '<xf numFmtId="165"/>'
        '<xf numFmtId="0" xfId="0"/>'
        '<xf numFmtId="166"/>'
        '<xf numFmtId="0" xfId="0" applyNumberFormat="1"/>'
        "</cellXfs></styleSheet>"
    )
    return _xlsx_temporal_package(sheet, styles)


def generate_xlsx_oversized_format() -> bytes:
    """A hostile workbook whose one number format carries a 5 MiB
    `formatCode`: the format must be omitted, never copied into the payload
    or classified whole."""
    main = _MAIN_NS
    sheet = _XML_DECL + (
        f'<worksheet xmlns="{main}"><sheetData>'
        '<row r="1"><c r="A1" s="0"><v>46037</v></c></row>'
        "</sheetData></worksheet>"
    )
    huge = "y" * (5 * 1024 * 1024)
    styles = _XML_DECL + (
        f'<styleSheet xmlns="{main}"><numFmts count="1">'
        f'<numFmt numFmtId="164" formatCode="{huge}"/>'
        '</numFmts><cellXfs count="1"><xf numFmtId="164"/></cellXfs></styleSheet>'
    )
    return _xlsx_temporal_package(sheet, styles)


def generate_docx_blocks(count: int) -> bytes:
    """A document with `count` empty `w:p` blocks: the entry cap's docx
    boundary fixture (one block per w:p)."""
    document = (
        _XML_DECL
        + f'<w:document xmlns:w="{_W_NS}"><w:body>'
        # the open/close pair, not `<w:p/>`: a self-closing tag is an
        # Empty event, which the raw layer's body loop skips
        + "<w:p></w:p>" * count
        + "</w:body></w:document>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", DOCX_CONTENT_TYPES.encode("utf-8")),
            ("_rels/.rels", DOCX_RELS.encode("utf-8")),
            ("word/document.xml", document.encode("utf-8")),
        ]
    )


def generate_docx_cells(cells: int) -> bytes:
    """A document whose ONE table carries `cells` `<w:tc>` cells (one
    row per cell — the grid is rows × 1): the entry cap's NESTED-entry
    fixture. A cell is an entry object the cap must count; pre-fix the
    cells rode inside ONE table block (blocks=1, marker false, the full
    cell list in the payload), post-fix the running budget stops the
    build and flips `entries_truncated`."""
    rows = "".join(
        '<w:tr><w:tc><w:p><w:r><w:t>x</w:t></w:r></w:p></w:tc></w:tr>'
        for _ in range(cells)
    )
    document = (
        _XML_DECL
        + f'<w:document xmlns:w="{_W_NS}"><w:body>'
        + '<w:tbl><w:tblPr/><w:tblGrid><w:gridCol w:w="2000"/></w:tblGrid>'
        + rows
        + "</w:tbl>"
        + "</w:body></w:document>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", DOCX_CONTENT_TYPES.encode("utf-8")),
            ("_rels/.rels", DOCX_RELS.encode("utf-8")),
            ("word/document.xml", document.encode("utf-8")),
        ]
    )


def generate_docx_shared_leaves(count: int, text: str) -> bytes:
    """One docx whose body carries `count` of each DOCX structure leaf: a
    `count`-row single-column table (the cells), and one paragraph holding
    `count` hyperlinks and `count` pictures, every text field `text` — the
    shared-view fixtures' bulk payload. Each leaf's parent owns its text, so
    a leaf that retains its parent (or a getter that deep-clones the block
    list) allocates `count` × `text`."""
    escaped = _xml_escape(text)
    rows = "".join(
        f"<w:tr><w:tc><w:p><w:r><w:t>{escaped}</w:t></w:r></w:p></w:tc></w:tr>"
        for _ in range(count)
    )
    inline = "".join(
        f'<w:hyperlink r:id="rId7"><w:r><w:t>{escaped}</w:t></w:r></w:hyperlink>'
        f'<w:r>{_docx_structure_drawing("rId9")}</w:r>'
        for _ in range(count)
    )
    document = (
        _XML_DECL
        + f'<w:document xmlns:w="{_W_NS}" xmlns:r="{_DOC_NS}"><w:body>'
        '<w:tbl><w:tblPr/><w:tblGrid><w:gridCol w:w="2000"/></w:tblGrid>'
        + rows
        + "</w:tbl>"
        + f"<w:p>{inline}</w:p>"
        + "</w:body></w:document>"
    )
    rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId7" Type="{_DOC_NS}/hyperlink" '
        'Target="https://example.com/bulk" TargetMode="External"/>'
        f'<Relationship Id="rId9" Type="{_DOC_NS}/image" Target="media/image9.png"/>'
        "</Relationships>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", DOCX_CONTENT_TYPES.encode("utf-8")),
            ("_rels/.rels", DOCX_RELS.encode("utf-8")),
            ("word/document.xml", document.encode("utf-8")),
            ("word/_rels/document.xml.rels", rels.encode("utf-8")),
            ("word/media/image9.png", b"png-bytes"),
        ]
    )


def generate_pptx_shared_leaves(count: int, text: str) -> bytes:
    """One pptx whose first slide carries `count` shapes, every paragraph's
    text `text`, plus a one-cell table: the shared-view fixtures' bulk payload.
    Each leaf's parent owns its text, so a leaf that retains its parent (or a
    getter that deep-clones the slide list) allocates `count` x `text`."""
    escaped = _xml_escape(text)
    shapes = "".join(
        f'<p:sp><p:nvSpPr><p:cNvPr id="{index + 2}" name="Body {index}"/>'
        '<p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/>'
        f'<a:p><a:r><a:t>{escaped}</a:t></a:r></a:p></p:txBody></p:sp>'
        for index in range(count)
    )
    table = (
        '<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="1" name="Table 1"/>'
        '<p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table">'
        '<a:tbl><a:tblPr/><a:tblGrid><a:gridCol w="100"/></a:tblGrid>'
        '<a:tr><a:tc><a:txBody><a:bodyPr/>'
        f'<a:p><a:r><a:t>{escaped}</a:t></a:r></a:p></a:txBody></a:tc></a:tr>'
        '</a:tbl></a:graphicData></a:graphic></p:graphicFrame>'
    )
    slide1 = _XML_DECL + (
        f'<p:sld xmlns:p="{_P_NS}" xmlns:a="{_A_NS}"><p:cSld><p:spTree>'
        f'<p:nvGrpSpPr/><p:grpSpPr/>{table}{shapes}</p:spTree></p:cSld></p:sld>'
    )
    presentation = _XML_DECL + (
        f'<p:presentation xmlns:p="{_P_NS}" xmlns:r="{_DOC_NS}">'
        '<p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst>'
        "</p:presentation>"
    )
    pres_rels = _XML_DECL + (
        f'<Relationships xmlns="{_REL_NS}">'
        f'<Relationship Id="rId1" Type="{_DOC_NS}/slide" Target="slides/slide1.xml"/>'
        "</Relationships>"
    )
    content_types = _XML_DECL + (
        f'<Types xmlns="{_CT_NS}">' + _CT_RELS + _CT_XML + _CT_PPTX_MAIN + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("ppt/presentation.xml").encode("utf-8")),
            ("ppt/presentation.xml", presentation.encode("utf-8")),
            ("ppt/_rels/presentation.xml.rels", pres_rels.encode("utf-8")),
            ("ppt/slides/slide1.xml", slide1.encode("utf-8")),
        ]
    )


def generate_docx_merge_grid() -> bytes:
    """One 4-column docx table carrying the merge geometry the structure
    grid must survive in a single walk: a gridSpan pair, a hostile
    gridSpan (the raw layer's clamp), ADJACENT vMerge restarts, a
    continuation-only row (the below row missing the restart's column),
    an orphan continue, and an unmerged cell. Consumed by the structure
    suite's merge-geometry pin."""
    rows = (
        '<w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p/></w:tc>'
        '<w:tc><w:tcPr><w:gridSpan w:val="2000"/></w:tcPr><w:p/></w:tc></w:tr>'
        '<w:tr><w:tc><w:tcPr><w:vMerge w:val="restart"/></w:tcPr><w:p/></w:tc>'
        '<w:tc><w:tcPr><w:vMerge w:val="restart"/></w:tcPr><w:p/></w:tc></w:tr>'
        '<w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc></w:tr>'
        '<w:tr><w:tc><w:p/></w:tc>'
        '<w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc></w:tr>'
    )
    document = (
        _XML_DECL
        + f'<w:document xmlns:w="{_W_NS}"><w:body>'
        + '<w:tbl><w:tblPr/><w:tblGrid>'
        + '<w:gridCol w:w="1000"/>' * 4
        + "</w:tblGrid>"
        + rows
        + "</w:tbl>"
        + "</w:body></w:document>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", DOCX_CONTENT_TYPES.encode("utf-8")),
            ("_rels/.rels", DOCX_RELS.encode("utf-8")),
            ("word/document.xml", document.encode("utf-8")),
        ]
    )


def generate_html_grid_cells(cells: int) -> bytes:
    """A document whose ONE table carries `cells` `<td>` cells (one row
    per cell): the html leg's nested-entry fixture — pre-fix the cells
    rode inside ONE table node (nodes=1), post-fix the running budget
    stops the mapping and flips `entries_truncated`."""
    rows = "<tr><td>x</td></tr>" * cells
    document = (
        "<!DOCTYPE html>\n"
        "<html><head><title>Big grid</title></head><body>"
        f"<table>{rows}</table>"
        "</body></html>\n"
    )
    return document.encode("utf-8")


def generate_html_shared_leaves(count: int, text: str) -> bytes:
    """One HTML page carrying `count` of each HTML structure leaf: a
    `count`-row single-cell table (the grid cells) and one paragraph holding
    `count` links (the annotations), every text field `text` — the
    shared-view fixtures' bulk payload. Each leaf's node owns its text, so a
    leaf that retains its node (or a getter that deep-clones the node list)
    allocates `count` × `text`."""
    escaped = _xml_escape(text)
    rows = "".join(f"<tr><td>{escaped}</td></tr>" for _ in range(count))
    links = "".join(
        f'<a href="https://example.com/{index}">{escaped}</a>'
        for index in range(count)
    )
    document = (
        "<!DOCTYPE html>\n<html><head><title>Bulk</title></head><body>"
        f"<table>{rows}</table>"
        f"<p>{links}</p>"
        "</body></html>\n"
    )
    return document.encode("utf-8")


def generate_html_nodes(count: int) -> bytes:
    """A document with `count` `<p>` nodes: the entry cap's html
    boundary fixture (one node per paragraph, no headings so no
    Groups)."""
    document = (
        "<!DOCTYPE html>\n"
        "<html><head><title>Big</title></head><body>"
        + "<p>x</p>" * count
        + "</body></html>\n"
    )
    return document.encode("utf-8")


# --- pdf structural variants (hand-built object graphs, the same
# --- byte-deterministic writer pattern as generate_pdf) ----------------------


def pdf_from_objects(
    objects: list[bytes],
    *,
    trailer_extra: bytes = b"",
) -> bytes:
    """Byte-deterministic minimal PDF builder with exact xref offsets.

    ``trailer_extra`` appends extra entries inside the trailer dictionary
    (for example ``b" /Encrypt 5 0 R /ID [...]"``) without changing the
    default trailer bytes.
    """
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode("ascii")
    out += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode("ascii")
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R".encode("ascii")
        + trailer_extra
        + f" >>\nstartxref\n{xref_at}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def pdf_page_objects(
    content: bytes,
    *,
    annots: bool = False,
    mediabox: str = "[0 0 612 792]",
    rotate: int | None = None,
    cropbox: str | None = None,
    image: bytes | None = None,
) -> list[bytes]:
    """One page's objects, with the page-box, annotation, and XObject
    fragments the geometry and inspection fixtures need.

    ``mediabox``, ``rotate``, and ``cropbox`` set the page dictionary's
    ``/MediaBox``, ``/Rotate``, and ``/CropBox``. ``image`` appends an
    ``/Im0`` XObject as object 6 and adds ``/XObject << /Im0 6 0 R >>`` to
    ``/Resources``. When ``annots=True``, the page dictionary carries
    ``/Annots [<id> 0 R]`` pointing at the caller's first appended annotation
    object: object 6 when ``image`` is ``None``, or object 7 when ``image`` is
    provided. Callers setting ``annots=True`` must append that annotation
    object to the returned list before calling :func:`pdf_from_objects`.

    The defaults produce the historical bytes exactly (``[0 0 612 792]``,
    no ``/Rotate``, no ``/CropBox``, no ``/XObject``, no ``/Annots``), so
    every committed fixture the pinned corpora carry builds byte-identically
    through this function.
    """
    extras = ""
    if rotate is not None:
        extras += f" /Rotate {rotate}"
    if cropbox is not None:
        extras += f" /CropBox {cropbox}"
    xobject_entry = b" /XObject << /Im0 6 0 R >>" if image is not None else b""
    annot_obj_id = 7 if image is not None else 6
    annot_entry = f" /Annots [{annot_obj_id} 0 R]".encode("ascii") if annots else b""
    page_dict = (
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >>"
        + xobject_entry
        + f" >> /MediaBox {mediabox}{extras} /Contents 5 0 R".encode("ascii")
    )
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        page_dict + annot_entry + b" >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(content)} >>\nstream\n".encode("ascii") + content + b"\nendstream",
    ]
    if image is not None:
        objects.append(image)
    return objects


PDF_LINK_URL = "https://handbook.example.com/guide"
PDF_LINK_LABEL = f"Visit the {RICH_LINK_LABEL}"


def generate_pdf_link() -> bytes:
    """A page whose only text sits under a /Link annotation with a /URI
    action: pins [text](uri) in markdown output."""
    content = f"BT /F1 12 Tf 72 700 Td ({PDF_LINK_LABEL}) Tj ET".encode("ascii")
    annot = (
        b"<< /Type /Annot /Subtype /Link /Rect [72 695 200 715]"
        b" /A << /Type /Action /S /URI /URI (https://handbook.example.com/guide) >>"
        b" /Border [0 0 1] >>"
    )
    return pdf_from_objects(pdf_page_objects(content, annots=True) + [annot])


def generate_pdf_twocol() -> bytes:
    """A left column (x=50) and a right column (x=350), three lines each:
    the layout where weak reading order interleaves columns into single
    visual lines; the gate demands the columns as separate blocks in
    document order."""
    content = (
        b"BT /F1 12 Tf 50 700 Td (LEFT-A first line) Tj 0 -14 Td (LEFT-A second) Tj"
        b" 0 -14 Td (LEFT-A third) Tj ET\n"
        b"BT /F1 12 Tf 350 700 Td (RIGHT-B first line) Tj 0 -14 Td (RIGHT-B second)"
        b" Tj 0 -14 Td (RIGHT-B third) Tj ET"
    )
    return pdf_from_objects(pdf_page_objects(content))


def generate_pdf_heading() -> bytes:
    """A 24pt line over 12pt body: heading detection keys off font size."""
    content = (
        f"BT /F1 24 Tf 50 700 Td ({RICH_H1}) Tj ET\n".encode("ascii")
        + b"BT /F1 12 Tf 50 660 Td (Revenue grew twelve percent.) Tj ET"
    )
    return pdf_from_objects(pdf_page_objects(content))


def generate_pdf_blank() -> bytes:
    """A single page with no content stream at all: the contentless shape:
    pdf_oxide's classify says ``"empty"`` (neither extract nor OCR), the
    anydoc backend says NeedsOcr. The gate pins the divergence as a
    documented fact, never a crash, never fabricated content."""
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]
    )


def _scanned_image_samples() -> bytes:
    """The scanned fixtures' pixel payload: a Flate-compressed 64×64
    DeviceGray gradient. The samples vary on purpose — a uniform raster reads
    as near-empty to the classifier."""
    return zlib.compress(bytes((index * 7) % 256 for index in range(64 * 64)), 9)


def generate_pdf_scanned() -> bytes:
    """A single image-only page: a 64x64 grayscale FlateDecode image XObject
    with varying pixel values (a deterministic gradient: a uniform raster
    reads as near-empty to the classifier, which is correct behavior, not
    the scanned shape), drawn by a `/Im0 Do` content stream, no text
    operators: the scanned shape every engine must route to OCR
    (pdf_oxide classify: ``"scanned"``, in ``pages_needing_ocr``; the anydoc
    backend: NeedsOcr naming it)."""
    image = _scanned_image_samples()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
        b" /Resources << /XObject << /Im0 6 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length 27 >>\nstream\nq 612 0 0 792 0 0 cm /Im0 Do Q\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /XObject /Subtype /Image /Width 64 /Height 64"
        b" /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode"
        + f" /Length {len(image)} >>\nstream\n".encode("ascii")
        + image
        + b"\nendstream",
    ]
    return pdf_from_objects(objects)


def generate_pdf_scanned_pages(count: int) -> bytes:
    """`count` image-only pages sharing one 64×64 gradient image XObject:
    the multi-page scanned shape, so `pages_needing_ocr` carries `count`
    entries (the classification repr's OCR-list fixture)."""
    kids = " ".join(f"{4 + page * 2} 0 R" for page in range(count))
    image_object = 4 + count * 2
    fill = b"q 612 0 0 792 0 0 cm /Im0 Do Q"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids}] /Count {count} >>".encode("ascii"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    for page in range(count):
        objects.append(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
            f" /Resources << /XObject << /Im0 {image_object} 0 R >> >>"
            f" /Contents {5 + page * 2} 0 R >>".encode("ascii")
        )
        objects.append(
            f"<< /Length {len(fill)} >>\nstream\n".encode("ascii") + fill + b"\nendstream"
        )
    objects.append(
        _image_xobject(
            "/Type /XObject /Subtype /Image /Width 64 /Height 64"
            " /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode",
            _scanned_image_samples(),
        )
    )
    return pdf_from_objects(objects)


def generate_pdf_invisible_sidecar() -> bytes:
    """One full-page scan under a wholly invisible `3 Tr` OCR text layer:
    the qualifying shape for `treat_invisible_text_as_scanned=True`, whose
    default verdict is text and whose opt-in verdict is scanned."""
    image = _scanned_image_samples()
    content = (
        b"q 612 0 0 792 0 0 cm /Im0 Do Q\n"
        b"BT /F1 12 Tf 3 Tr 50 700 Td "
        b"(Searchable invisible OCR text layer over scanned page.) Tj ET"
    )
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
            b" /Resources << /Font << /F1 4 0 R >> /XObject << /Im0 5 0 R >> >>"
            b" /Contents 6 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Type /XObject /Subtype /Image /Width 64 /Height 64"
            b" /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode"
            + f" /Length {len(image)} >>\nstream\n".encode("ascii")
            + image
            + b"\nendstream",
            f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + content
            + b"\nendstream",
        ]
    )


def generate_pdf_mixed() -> bytes:
    """Page 1 born-digital text, page 2 image-only: the mixed document:
    classify must say ``["text", "scanned"]`` with ``pages_needing_ocr ==
    [1]`` (0-based), ``has_text`` true, ``image_only`` false; the text page
    still extracts locally."""
    image = _scanned_image_samples()
    text = b"BT /F1 12 Tf 50 700 Td (first page line) Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >>"
        b" /MediaBox [0 0 612 792] /Contents 4 0 R >>",
        f"<< /Length {len(text)} >>\nstream\n".encode("ascii") + text + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
        b" /Resources << /XObject << /Im0 7 0 R >> >> /Contents 8 0 R >>",
        b"<< /Type /XObject /Subtype /Image /Width 64 /Height 64"
        b" /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode"
        + f" /Length {len(image)} >>\nstream\n".encode("ascii")
        + image
        + b"\nendstream",
        b"<< /Length 27 >>\nstream\nq 612 0 0 792 0 0 cm /Im0 Do Q\nendstream",
    ]
    return pdf_from_objects(objects)


def generate_pdf_two_page() -> bytes:
    """Two pages, one line each: pins page order, per-page text, and the
    page_count probe."""
    c1 = "BT /F1 12 Tf 50 700 Td (first page line) Tj ET".encode("ascii")
    c2 = "BT /F1 12 Tf 50 700 Td (second page line) Tj ET".encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >>"
        b" /MediaBox [0 0 612 792] /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(c1)} >>\nstream\n".encode("ascii") + c1 + b"\nendstream",
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >>"
        b" /MediaBox [0 0 612 792] /Contents 7 0 R >>",
        f"<< /Length {len(c2)} >>\nstream\n".encode("ascii") + c2 + b"\nendstream",
    ]
    return pdf_from_objects(objects)


def generate_pdf_big(lines: int = 6000) -> bytes:
    """One page, `lines` text-showing operators (~80 bytes each): the
    input-scaling cell for GIL bands and the eval runner's timing lane. Not
    committed to the corpus; built on demand."""
    sentence = "The transformer maintenance schedule covers 138kV oil-filled units."
    moves = ["BT", "/F1 12 Tf 50 750 Td"]
    for _ in range(lines):
        moves.append(f"({sentence}) Tj")
        moves.append("0 -12 Td")
    moves.append("ET")
    content = "\n".join(moves).encode("ascii")
    return pdf_from_objects(pdf_page_objects(content))


# --- the page-geometry fixtures (standalone, on demand: the
# --- generate_pdf_big precedent — committed-corpus membership would add
# --- them to the conversion matrix's sweeps, which they carry no new
# --- content for; the geometry probes build their own bytes) ---------------


def generate_pdf_crop() -> bytes:
    """A CropBox strictly inside the MediaBox ([100 100 500 700] on
    [0 0 612 792]): the geometry probe's crop-subset golden — the render
    extent 400×600, crop provenance Some((100, 100, 500, 700))."""
    content = b"BT /F1 12 Tf 150 600 Td (cropped page line) Tj ET"
    return pdf_from_objects(
        pdf_page_objects(content, cropbox="[100 100 500 700]")
    )


def generate_pdf_rotate(angle: int) -> bytes:
    """A portrait page declared /Rotate `angle`: the swap-law goldens
    (90/270 → 792×612; 180 → 612×792) and, for a non-right angle, the
    engine-normalization pin (rotation 0, unrotated frame)."""
    content = b"BT /F1 12 Tf 72 700 Td (rotated page line) Tj ET"
    return pdf_from_objects(pdf_page_objects(content, rotate=angle))


def generate_pdf_media_origin() -> bytes:
    """A nonzero MediaBox origin ([50 50 662 842]): the extent is the
    box's width/height (612×792), never the corners; with a CropBox the
    declared corners survive verbatim."""
    content = b"BT /F1 12 Tf 100 700 Td (offset origin line) Tj ET"
    return pdf_from_objects(
        pdf_page_objects(content, mediabox="[50 50 662 842]", cropbox="[100 100 500 700]")
    )


def generate_pdf_zero_pages() -> bytes:
    """A page tree with /Count 0 and no kids: the zero-page shape whose
    geometry answer is the empty list ([] is a count, not an error)."""
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
        ]
    )


def generate_pdf_pages(count: int) -> bytes:
    """A `count`-page PDF of bare MediaBox-only page dicts (no content
    streams): the geometry probe's own load fixture — page_geometry parses
    no content, so the page count IS the work, and the per-entry pyclass
    marshalling is what the §9 item-12 heartbeat cell exercises. Not
    committed to the corpus; built on demand (the generate_pdf_big
    precedent)."""
    kids = " ".join(f"{3 + page} 0 R" for page in range(count))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids}] /Count {count} >>".encode("ascii"),
    ]
    objects.extend(
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
        for _ in range(count)
    )
    return pdf_from_objects(objects)


def generate_pdf_bookmarks(page_count: int, bookmark_count: int) -> bytes:
    """A `page_count`-page PDF with `bookmark_count` bookmarks in a flat
    `/Next` chain whose explicit destinations cycle across the pages. The
    scaling/load shape for bookmark extraction: both the page tree and the
    outline list grow with the caller's size, so a per-bookmark page scan
    reads superlinear while the indexed walk stays linear."""
    page_ids = [3 + page for page in range(page_count)]
    root_id = 3 + page_count
    first_id = 4 + page_count
    objects = [
        f"<< /Type /Catalog /Pages 2 0 R /Outlines {root_id} 0 R >>".encode("ascii"),
        (
            f"<< /Type /Pages /Kids [{' '.join(f'{i} 0 R' for i in page_ids)}] "
            f"/Count {page_count} >>"
        ).encode("ascii"),
        *(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>" for _ in range(page_count)),
        f"<< /Type /Outlines /First {first_id} 0 R >>".encode("ascii"),
    ]
    for index in range(bookmark_count):
        object_id = first_id + index
        next_entry = f" /Next {object_id + 1} 0 R" if index + 1 < bookmark_count else ""
        page_id = page_ids[index % page_count]
        objects.append(
            f"<< /Title (Bookmark {index}) /Dest [{page_id} 0 R /Fit]{next_entry} >>".encode(
                "ascii"
            )
        )
    return pdf_from_objects(objects)


def generate_pdf_named_destinations(
    page_count: int, destination_count: int, bookmark_count: int
) -> bytes:
    """A `page_count`-page PDF with `destination_count` named destinations in
    a `/Names -> /Dests` tree and `bookmark_count` bookmarks pointing at them.
    Both the name tree and the outline list grow with the caller's size, so a
    per-bookmark tree walk reads superlinear while the single-pass index stays
    linear."""
    page_ids = [3 + page for page in range(page_count)]
    root_id = 3 + page_count
    names_id = root_id + 1
    first_id = names_id + 1
    pairs = " ".join(
        f"(dest{index}) [{page_ids[index % page_count]} 0 R /Fit]"
        for index in range(destination_count)
    )
    objects = [
        (
            f"<< /Type /Catalog /Pages 2 0 R /Outlines {root_id} 0 R "
            f"/Names << /Dests {names_id} 0 R >> >>"
        ).encode("ascii"),
        (
            f"<< /Type /Pages /Kids [{' '.join(f'{i} 0 R' for i in page_ids)}] "
            f"/Count {page_count} >>"
        ).encode("ascii"),
        *(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>" for _ in range(page_count)),
        f"<< /Type /Outlines /First {first_id} 0 R >>".encode("ascii"),
        f"<< /Names [{pairs}] >>".encode("ascii"),
    ]
    for index in range(bookmark_count):
        object_id = first_id + index
        next_entry = f" /Next {object_id + 1} 0 R" if index + 1 < bookmark_count else ""
        objects.append(
            f"<< /Title (B{index}) /Dest (dest{index % destination_count}){next_entry} >>".encode(
                "ascii"
            )
        )
    return pdf_from_objects(objects)


def generate_pdf_outline_guide() -> bytes:
    """A two-page PDF with a small nested outline guide: a top-level
    ``Overview`` pointing at page 0, its child ``Install`` on page 1, a child
    URI action, and a top-level ``Appendix`` on page 1. The worked-example
    fixture for ``pdf_outlines`` documentation: deterministic bytes, no
    external resources."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        b"<< /Type /Outlines /First 6 0 R /Last 9 0 R >>",
        b"<< /Title (Overview) /Parent 5 0 R /Dest [3 0 R /Fit] /First 7 0 R /Next 9 0 R >>",
        b"<< /Title (Install) /Dest [4 0 R /Fit] /Parent 6 0 R /First 8 0 R >>",
        b"<< /Title (Web manual) /A << /S /URI /URI (https://handbook.example.com/guide) >> "
        b"/Parent 7 0 R >>",
        b"<< /Title (Appendix) /Dest [4 0 R /Fit] /Parent 5 0 R /Prev 6 0 R >>",
    ]
    return pdf_from_objects(objects)


def generate_pdf_form_survey() -> bytes:
    """A two-page PDF with a small AcroForm survey under one ``applicant``
    container: a read-only text name field with a tooltip, a merged checkbox
    widget, a combo box with a single-label and an ``[export, display]``
    option, a radio group with one widget on each page (page 1 is rotated 90
    degrees), and a signature field carrying a value dictionary. The worked-example fixture for
    ``pdf_form_fields`` documentation: deterministic bytes, no external
    resources."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 5 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Rotate 90 >>",
        b"<< /Fields [6 0 R] >>",
        b"<< /T (applicant) /Kids [7 0 R 9 0 R 10 0 R 12 0 R 15 0 R] >>",
        b"<< /T (name) /FT /Tx /Ff 1 /V (Ada Lovelace) /TU (Legal name) "
        b"/Kids [8 0 R] >>",
        b"<< /Rect [72 700 300 720] /P 3 0 R >>",
        b"<< /T (agree) /FT /Btn /V /Yes /AS /Yes /Rect [72 660 92 680] /P 3 0 R "
        b"/AP << /N << /Off null /Yes null >> >> >>",
        b"<< /T (plan) /FT /Ch /Ff 131072 /V (pro) "
        b"/Opt [(standard) [(pro) (Pro plan)]] /Kids [11 0 R] >>",
        b"<< /Rect [72 620 240 640] /P 3 0 R >>",
        b"<< /T (contact) /FT /Btn /Ff 32768 /V /email /Kids [13 0 R 14 0 R] >>",
        b"<< /Rect [72 580 92 600] /P 3 0 R /AS /email "
        b"/AP << /N << /email null /Off null /phone null >> >> >>",
        b"<< /Rect [72 100 92 120] /P 4 0 R /AS /Off "
        b"/AP << /N << /phone null /Off null >> >> >>",
        b"<< /T (signature) /FT /Sig /V << /Type /Sig /Name (Ada Lovelace) >> >>",
    ]
    return pdf_from_objects(objects)


def generate_pdf_form_tree(
    page_count: int, field_count: int, widgets_per_field: int = 2
) -> bytes:
    """A `page_count`-page PDF whose AcroForm lists `field_count` text fields,
    each with `widgets_per_field` widgets placed across the pages through
    `/P`. Both the page tree and the field/widget list grow with the caller's
    size, so a per-widget page scan reads superlinear while the page-indexed
    walk stays linear."""
    page_ids = [3 + page for page in range(page_count)]
    acroform_id = 3 + page_count
    first_field_id = acroform_id + 1
    first_widget_id = first_field_id + field_count
    objects = [
        f"<< /Type /Catalog /Pages 2 0 R /AcroForm {acroform_id} 0 R >>".encode("ascii"),
        (
            f"<< /Type /Pages /Kids [{' '.join(f'{i} 0 R' for i in page_ids)}] "
            f"/Count {page_count} >>"
        ).encode("ascii"),
        *(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>" for _ in range(page_count)),
        (
            "<< /Fields ["
            + " ".join(f"{first_field_id + index} 0 R" for index in range(field_count))
            + "] >>"
        ).encode("ascii"),
    ]
    for index in range(field_count):
        widget_ids = [
            first_widget_id + index * widgets_per_field + offset
            for offset in range(widgets_per_field)
        ]
        kids = " ".join(f"{widget_id} 0 R" for widget_id in widget_ids)
        objects.append(
            f"<< /T (field{index}) /FT /Tx /V (value{index}) /Kids [{kids}] >>".encode("ascii")
        )
    for index in range(field_count * widgets_per_field):
        page_id = page_ids[index % page_count]
        objects.append(f"<< /Rect [10 20 110 40] /P {page_id} 0 R >>".encode("ascii"))
    return pdf_from_objects(objects)


def generate_pdf_crop_partial() -> bytes:
    """A CropBox that HANGS OFF the MediaBox's edge ([300 300 800 900] on
    [0 0 612 792]): the partial-overlap golden — the entry is the
    INTERSECTION (the engine only exposes the intersection): extent
    312x492, crop (300, 300, 612, 792), never the declared box's own
    500x600. The crop wording ("the declared CropBox reduced to the
    MediaBox — the effective crop") is this fixture's shape."""
    content = b"BT /F1 12 Tf 350 650 Td (partially cropped page line) Tj ET"
    return pdf_from_objects(
        pdf_page_objects(content, cropbox="[300 300 800 900]")
    )


def generate_pdf_page_labels() -> bytes:
    """A 6-page PDF whose catalog carries a multi-range /PageLabels
    numbering tree (ISO 32000 §12.4.2): lower-roman from value 3
    (pages 0-2: iii, iv, v), decimal with an "A-" prefix (pages 3-4:
    A-1, A-2), and a styleless prefix-only "cover" range (page 5: the
    constant label). The page-labels probe's load fixture: the tree is
    catalog data, so no page needs content, and the three styles'
    rendered goldens pin the covering rule end to end (never a
    fabricated ordinal)."""
    kids = " ".join(f"{3 + page} 0 R" for page in range(6))
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums "
            b"[0 << /S /r /St 3 >> 3 << /S /D /P (A-) >> 5 << /P (cover) >>] >> >>",
            f"<< /Type /Pages /Kids [{kids}] /Count 6 >>".encode("ascii"),
            *(
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
                for _ in range(6)
            ),
        ]
    )


# --- the non-WinAnsi text pages (a Type0 /Identity-H font whose /ToUnicode
# --- CMap maps every glyph back to the character it draws: any Unicode script
# --- extracts without a host font, and no content constant has to be typed
# --- in a script whose codepoints a reader cannot verify by eye) --------------


def script_letters(first_codepoint: int, count: int) -> list[str]:
    """The first ``count`` letters at or above ``first_codepoint``: a script's
    own letters, skipping the slots its block leaves unassigned and the marks
    that share it (Thai's paiyannoi, Tibetan's subjoined consonants)."""
    letters: list[str] = []
    codepoint = first_codepoint
    while len(letters) < count:
        character = chr(codepoint)
        if unicodedata.category(character).startswith("L"):
            letters.append(character)
        codepoint += 1
    return letters


def _to_unicode_cmap(characters: str) -> tuple[bytes, dict[str, int]]:
    """The CMap a Type0 /Identity-H font needs for its text to extract: CID
    ``i + 1`` draws the ``i``-th distinct character of ``characters`` in
    first-appearance order, and one ``bfchar`` entry maps that CID back to the
    character's UTF-16BE units. Returns the CMap stream and the
    character→CID map the content stream spells its runs with."""
    cids: dict[str, int] = {}
    for character in characters:
        cids.setdefault(character, len(cids) + 1)
    entries = [
        f"<{cid:04X}> <{character.encode('utf-16-be').hex().upper()}>"
        for character, cid in cids.items()
    ]
    # a CMap dictionary carries at most 100 bfchar entries per block
    blocks = "\n".join(
        f"{len(chunk)} beginbfchar\n" + "\n".join(chunk) + "\nendbfchar"
        for chunk in (entries[start : start + 100] for start in range(0, len(entries), 100))
    )
    cmap = (
        "/CIDInit /ProcSet findresource begin\n"
        "12 dict begin\n"
        "begincmap\n"
        "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
        "/CMapName /Adobe-Identity-UCS def\n"
        "/CMapType 2 def\n"
        "1 begincodespacerange\n"
        "<0000> <FFFF>\n"
        "endcodespacerange\n"
        f"{blocks}\n"
        "endcmap\n"
        "CMapName currentdict /CMap defineresource pop\n"
        "end\n"
        "end"
    ).encode("ascii")
    return cmap, cids


def generate_pdf_unicode_text(*lines: str) -> bytes:
    """One page drawing ``lines`` top to bottom at 12 pt / 18 pt pitch from a
    non-embedded Type0 /Identity-H font: any Unicode script, either normal
    form, and private-use glyphs reach the engine as the characters they were
    drawn as, with no host font and no WinAnsi encoding to work around.

    A glyph advances half an em (/DW 500), so the letter-strings the fixtures
    feed it stay on the page; nothing here is a rendering-fidelity fixture —
    the assertions read the extracted text and the word-shape evidence."""
    cmap, cids = _to_unicode_cmap("".join(lines))
    content = "\n".join(
        "BT /F1 12 Tf 50 {y} Td <{run}> Tj ET".format(
            y=700 - 18 * row,
            run="".join(f"{cids[character]:04X}" for character in line),
        )
        for row, line in enumerate(lines)
    ).encode("ascii")
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            (
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >>"
                b" /MediaBox [0 0 612 792] /Contents 5 0 R >>"
            ),
            (
                b"<< /Type /Font /Subtype /Type0 /BaseFont /FixtureSans"
                b" /Encoding /Identity-H /DescendantFonts [6 0 R] /ToUnicode 7 0 R >>"
            ),
            f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + content
            + b"\nendstream",
            (
                b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /FixtureSans"
                b" /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity)"
                b" /Supplement 0 >> /DW 500 >>"
            ),
            f"<< /Length {len(cmap)} >>\nstream\n".encode("ascii") + cmap + b"\nendstream",
        ]
    )


def generate_pdf_script_page(first_codepoint: int) -> bytes:
    """A page of ten distinct three-letter words drawn from the letters of the
    block at `first_codepoint` — a space-delimited sample of one script's
    alphabet, so a script whose real prose is unspaced still reaches the
    engine's eight-word floor and its script-agnostic signals can be read.

    Code-point-driven rather than typed out: the fixtures assert WHICH scripts
    the word-shape evidence applies to, and a sentence of Cyrillic, Devanagari,
    or Tibetan literals in source is exactly the visually ambiguous text this
    module builds with `chr()`."""
    letters = script_letters(first_codepoint, 12)
    sample = " ".join(
        letters[word % 12] + letters[(word + 5) % 12] + letters[(word + 9) % 12]
        for word in range(10)
    )
    return generate_pdf_unicode_text(sample)


# --- the page-layout fixtures (standalone, on demand: the geometry
# --- fixtures' precedent — none carries conversion content the matrix's
# --- sweeps need; the layout probes build their own bytes) -------------------

LAYOUT_RED_1X1 = (
    b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1"
    b" /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /ASCIIHexDecode"
    b" /Length 7 >>\nstream\nFF0000>\nendstream"
)


def generate_pdf_page_labels_nums(
    count: int, nums: str, *, extra_objects: tuple[bytes, ...] = ()
) -> bytes:
    """A `count`-page PDF whose catalog carries the `/PageLabels` `/Nums`
    array body `nums` verbatim (`"0 << /S /D >> 3 << /P (x) >>"`): the
    label-tree fixtures' builder, for the shapes one range cannot express
    (duplicate start pages, leading gaps, a different range per page, the
    cumulative-output boundary). The tree is catalog data, so no page
    needs content. `extra_objects` are appended unreferenced after the
    pages: the document is still valid, and a raw pre-scan still walks
    them (the combined-hostility fixtures' injection point)."""
    kids = " ".join(f"{3 + page} 0 R" for page in range(count))
    return pdf_from_objects(
        [
            (
                f"<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums "
                f"[{nums}] >> >>"
            ).encode("ascii"),
            f"<< /Type /Pages /Kids [{kids}] /Count {count} >>".encode("ascii"),
            *(
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
                for _ in range(count)
            ),
            *extra_objects,
        ]
    )


def generate_pdf_page_labels_value(count: int, fragment: str) -> bytes:
    """A `count`-page PDF whose catalog carries ONE `/PageLabels` range
    starting at page 0, declared as `fragment` (the `/Nums` entry: e.g.
    `<< /S /r /St 4294967294 >>`): the bounded-label probes' fixture. A
    200-page hostile-label document is a few KB, so the label render (not
    the parse) is what the probe measures."""
    return generate_pdf_page_labels_nums(count, f"0 {fragment}")


def generate_pdf_page_labels_shared_prefix(count: int, prefix: str, references: int) -> bytes:
    """A ``count``-page PDF whose ``/PageLabels`` ``/Nums`` array names
    ``references`` distinct sorted start pages, every one resolving the SAME
    indirect label dictionary with ``/P`` set to ``prefix``: the repeated-
    reference shape that makes the extractor decode one owned prefix copy
    per reference. The dictionary is stored once, so the input stays small
    however many references it carries."""
    label_object = 3 + count
    kids = " ".join(f"{3 + page} 0 R" for page in range(count))
    nums = " ".join(f"{start} {label_object} 0 R" for start in range(references))
    return pdf_from_objects(
        [
            (f"<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [{nums}] >> >>").encode("ascii"),
            f"<< /Type /Pages /Kids [{kids}] /Count {count} >>".encode("ascii"),
            *(
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
                for _ in range(count)
            ),
            f"<< /S /D /P {prefix} >>".encode("ascii"),
        ]
    )


def generate_pdf_layout(
    content: bytes,
    *,
    mediabox: str = "[0 0 612 792]",
    rotate: int | None = None,
    cropbox: str | None = None,
    fonts: list[str] | None = None,
    image_ops: bytes | None = None,
    images: list[bytes] | None = None,
) -> bytes:
    """The layout fixtures' one builder: one page with a content stream,
    optional /Rotate and /CropBox page-dict entries, optional extra fonts
    (the /F2+ faces named in ``fonts`` — /F1 is always Helvetica), and
    either an image draw (`image_ops` — the numbers between `cm` and
    `/Im1 Do`; the red 1×1 XObject is added and referenced as /Im1) or a
    content stream drawing ``images[0..]`` itself (the /Im1, /Im2…
    references it spells). Object numbering: catalog 1, pages 2, page 3,
    fonts 4.., content stream next, then the image XObjects."""
    fonts = ["Helvetica", *(fonts or [])]
    if image_ops is not None:
        content = b"q " + image_ops + b" cm /Im1 Do Q"
    content_number = 4 + len(fonts)
    extras = ""
    if rotate is not None:
        extras += f" /Rotate {rotate}"
    if cropbox is not None:
        extras += f" /CropBox {cropbox}"
    xobject_entry = ""
    if image_ops is not None or images:
        # every image XObject is mapped (/Im1../ImN) — a content stream
        # may reference several distinct XObjects (the broken-image
        # fixture's healthy+truncated pair)
        first = content_number + 1
        entries = " ".join(f"/Im{i + 1} {first + i} 0 R" for i in range(len(images or [1])))
        xobject_entry = f" /XObject << {entries} >>"
    resources = (
        "<< /Font << "
        + " ".join(f"/F{1 + i} {4 + i} 0 R" for i in range(len(fonts)))
        + " >>"
        + xobject_entry
        + " >>"
    )
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            f"<< /Type /Page /Parent 2 0 R /Resources {resources}"
            f" /MediaBox {mediabox}{extras} /Contents {content_number} 0 R >>"
        ).encode("ascii"),
    ]
    for base_font in fonts:
        objects.append(
            f"<< /Type /Font /Subtype /Type1 /BaseFont /{base_font} >>".encode("ascii")
        )
    objects.append(
        f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
        + content
        + b"\nendstream"
    )
    if image_ops is not None:
        images = [LAYOUT_RED_1X1]
    for image in images or []:
        objects.append(image)
    return pdf_from_objects(objects)


def generate_pdf_layout_baseline() -> bytes:
    """The D2 pin's fixture: runs at the y-up baselines 700 (24pt "Hello")
    and 100 (12pt "World") — the layout probe's rot-0 identity golden
    (72, 700, ~54.67, 24), no y-flip."""
    content = b"BT /F1 24 Tf 72 700 Td (Hello) Tj ET\nBT /F1 12 Tf 72 100 Td (World) Tj ET"
    return generate_pdf_layout(content)


def generate_pdf_layout_columns(
    *, right_x: int = 230, right_rows: int = 6, rotate: int | None = None
) -> bytes:
    """A two-column page under a full-width banner: six rows at 12 pt pitch
    per column with a 26 pt gutter by default (left runs end at x≈203.4,
    the right column starts at x=230), plus the banner's two runs ~6 pt apart.
    `right_x` moves the right column to exercise a different gutter width,
    `right_rows` shortens it, and `rotate` declares the page's own `/Rotate`
    while the content stays put: a half turn publishes the mirrored render-X
    gutter and the swapped reading counts, and a quarter turn leaves the prose
    sideways."""
    rows = [
        "BT /F1 10 Tf 50 720 Td (annual review of the quarterly) Tj ET",
        "BT /F1 10 Tf 187 720 Td (engineering program across both columns and the appendix) Tj ET",
    ]
    suffixes = ("one", "two", "three", "four", "five", "six")
    for row, suffix in enumerate(suffixes):
        y = 700 - 12 * row
        rows.append(f"BT /F1 10 Tf 50 {y} Td (left column body line number {suffix}) Tj ET")
        if row < right_rows:
            rows.append(
                f"BT /F1 10 Tf {right_x} {y} Td (right column text line number {suffix}) Tj ET"
            )
    return generate_pdf_layout("\n".join(rows).encode("ascii"), rotate=rotate)


def generate_pdf_layout_article() -> bytes:
    """A realistic two-column article page: one full-width 14 pt heading above
    two 10 pt prose columns (seven visual rows and two wrapped multi-sentence
    paragraphs per column, separated by a short closing sentence and an
    indented first line at uniform 12 pt leading). The content stream emits
    rows in visual baseline order across a ~10.4 pt print gutter so ``raw``
    interleaves the two columns, ``visual`` reads the banner then the complete
    left column then the complete right column, and ``paragraphs`` inserts
    paragraph blank lines after the heading and between prose paragraphs."""
    heading = "Quarterly Transformer Reliability and Fleet Maintenance Review"
    left_rows = (
        (700, 50, "Field teams inspected forty stations"),
        (688, 50, "across the northern grid during this"),
        (676, 50, "quarter to measure bushing wear and"),
        (664, 50, "track gas trends."),
        (652, 68, "Thermal imaging confirmed stable"),
        (640, 50, "oil temperatures under peak summer"),
        (628, 50, "load with zero feeder outages."),
    )
    right_rows = (
        (700, 229, "Maintenance crews replaced twelve worn"),
        (688, 229, "gaskets and recalibrated relays before"),
        (676, 229, "the autumn storm season arrived at"),
        (664, 229, "coastal stations."),
        (652, 247, "Updated torque schedules now apply"),
        (640, 229, "to every high voltage unit and weekly"),
        (628, 229, "sample logs remain within target limits."),
    )
    ops = [f"BT /F1 14 Tf 50 712 Td ({heading}) Tj ET"]
    for (y, lx, left_text), (_, rx, right_text) in zip(left_rows, right_rows, strict=True):
        ops.append(f"BT /F1 10 Tf {lx} {y} Td ({left_text}) Tj ET")
        ops.append(f"BT /F1 10 Tf {rx} {y} Td ({right_text}) Tj ET")
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_layout_rail() -> bytes:
    """Six body rows with a right-aligned short value on each row (x=560):
    the rail the positive single-column guard keeps inline, so the page is a
    verified `column_count == 1` whose visual order interleaves the value
    with its own row rather than reading the whole rail after the prose."""
    rows = []
    for row in range(6):
        y = 700 - 12 * row
        rows.append(f"BT /F1 10 Tf 50 {y} Td (quarterly engineering report) Tj ET")
        rows.append(f"BT /F1 10 Tf 560 {y} Td (12) Tj ET")
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


def generate_pdf_layout_bullets() -> bytes:
    """Three numbered list items of three wrapped lines each: the prose at
    x=200 and each item's marker 4 pt above its second baseline at x=150, so the
    marker column shares neither baseline nor width with the prose. The failed
    two-column candidate only the indented-marker guard can call — without it
    the page is `None`, with it a verified single column of nine body rows."""
    prose_baselines = [700, 688, 676, 660, 648, 636, 620, 608, 596]
    rows = [
        f"BT /F1 10 Tf 200 {baseline} Td (quarterly engineering report) Tj ET"
        for baseline in prose_baselines
    ]
    rows.extend(
        f"BT /F1 10 Tf 150 {baseline + 4} Td ({marker}) Tj ET"
        for marker, baseline in zip(("1.", "2.", "3."), (688, 648, 608), strict=True)
    )
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


def generate_pdf_layout_paragraph_heading() -> bytes:
    """A 14 pt "quarterly review" heading at the body's own 12 pt leading,
    followed by seven 10 pt body rows: the detector verifies one flow of eight
    rows, and only the larger short line can separate the heading from the
    body, because no vertical gap does. The page ``layout="paragraphs"`` must
    read as a heading block, while ``layout="visual"`` keeps the uniform
    leading as soft wraps."""
    rows = ["BT /F1 14 Tf 72 712 Td (quarterly review) Tj ET"]
    rows.extend(
        f"BT /F1 10 Tf 72 {700 - 12 * row} Td (quarterly engineering report) Tj ET"
        for row in range(7)
    )
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


def generate_pdf_layout_paragraph_wrapped_heading() -> bytes:
    """A two-row 14 pt heading over six body rows: the heading's own rows are
    one block (soft wraps), and only its boundaries are paragraph breaks."""
    rows = [
        "BT /F1 14 Tf 72 712 Td (quarterly engineering review of) Tj ET",
        "BT /F1 14 Tf 72 700 Td (the whole program) Tj ET",
    ]
    rows.extend(
        f"BT /F1 10 Tf 72 {688 - 12 * row} Td (quarterly engineering report) Tj ET"
        for row in range(6)
    )
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


def generate_pdf_layout_paragraph_list() -> bytes:
    """Four prose rows, a dashed bullet item with an indented continuation, an
    ordered item with its own continuation, and a line back at the body margin:
    the two items open blocks, their continuations wrap inside them, and the
    dedent closes the list."""
    rows = [
        f"BT /F1 10 Tf 72 {700 - 12 * row} Td (quarterly engineering report) Tj ET"
        for row in range(4)
    ]
    rows.extend(
        (
            "BT /F1 10 Tf 72 652 Td (- quarterly engineering report) Tj ET",
            "BT /F1 10 Tf 90 640 Td (continued item text) Tj ET",
            "BT /F1 10 Tf 72 628 Td (1. second quarterly item) Tj ET",
            "BT /F1 10 Tf 90 616 Td (continued item text) Tj ET",
            "BT /F1 10 Tf 72 604 Td (quarterly engineering report) Tj ET",
        )
    )
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


def generate_pdf_layout_paragraph_indent() -> bytes:
    """Four full-measure prose rows, one indented row at x=90, then three more
    at the body margin: the indent opens a paragraph and the following
    full-measure rows soft-wrap inside it."""
    rows = [
        f"BT /F1 10 Tf 72 {700 - 12 * row} Td (quarterly engineering report) Tj ET"
        for row in range(4)
    ]
    rows.append("BT /F1 10 Tf 90 652 Td (quarterly engineering report) Tj ET")
    rows.extend(
        f"BT /F1 10 Tf 72 {640 - 12 * row} Td (quarterly engineering report) Tj ET"
        for row in range(3)
    )
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


def generate_pdf_layout_paragraph_prose() -> bytes:
    """Four full prose rows, a short sentence with room for the next row's
    first word, then three more full rows: the short sentence ends a paragraph
    even though every baseline has the same 12 pt leading."""
    body = "quarterly engineering report and analysis"
    rows = [
        f"BT /F1 10 Tf 72 {700 - 12 * row} Td ({body}) Tj ET" for row in range(4)
    ]
    rows.append("BT /F1 10 Tf 72 652 Td (quarterly report.) Tj ET")
    rows.extend(
        f"BT /F1 10 Tf 72 {640 - 12 * row} Td ({body}) Tj ET" for row in range(3)
    )
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


def generate_pdf_layout_paragraph_gap() -> bytes:
    """Eight prose rows with one 18 pt baseline gap among 12 pt pitches:
    1.5 times the pitch opens a block, independently of style or indentation."""
    rows = [
        f"BT /F1 10 Tf 72 {baseline} Td (quarterly engineering report) Tj ET"
        for baseline in (700, 688, 676, 664, 646, 634, 622, 610)
    ]
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


def generate_pdf_layout_grid() -> bytes:
    """Six rows of three 10 pt columns (x=50, 230, 410): two gutter
    candidates, so the detector reports no layout at all rather than guessing
    which pair of them bounds its two columns (a dense grid or a three-column
    page)."""
    rows = [
        f"BT /F1 10 Tf {x} {700 - 12 * row} Td (column text) Tj ET"
        for row in range(6)
        for x in (50, 230, 410)
    ]
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


# --- tables, stacked bands, and mixed-orientation frames ------------------------
#
# The fixtures above are prose. These are the block shapes the analysis reads
# band by band and record by record, plus the pages whose runs sit in more than
# one reading frame. A table's geometry is what the detector judges, so every
# builder states the columns it draws and the pitch it draws them at.

# The wrapped table's columns: a description at the left margin, then a
# quantity and a price, each separated by a gutter well over the 8 pt table
# floor.
PDF_TABLE_DESCRIPTION_X = 50
PDF_TABLE_QUANTITY_X = 340
PDF_TABLE_PRICE_X = 420

# The table fixtures' first baseline, and the pitch between their rows.
PDF_TABLE_FIRST_BASELINE = 500
PDF_TABLE_PITCH = 12

# The wrapped table's records: the description's own lines, the quantity, and
# the price. The first record's description wraps, which is the shape the
# record rules exist for.
PDF_WRAPPED_TABLE_RECORDS: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (("HVAC Rooftop Unit Replacement and", "Controls Upgrade Phase 2"), "12,500", "$450,000"),
    (("Window resealing and glazing works",), "3,200", "$180,000"),
    (("Lobby millwork refinishing works",), "1,800", "$96,000"),
    (("Roof drainage improvement works",), "900", "$9,000"),
    (("Gutter and downpipe renewal works",), "2,400", "$12,000"),
)


def pdf_wrapped_table_page_text() -> str:
    """The wrapped table's records in reading order: a wrapped description's
    lines are soft wraps inside its record, the values close the record's last
    line, and a blank line separates records."""
    blocks = []
    for description, quantity, price in PDF_WRAPPED_TABLE_RECORDS:
        lines = list(description)
        lines[-1] = f"{lines[-1]} {quantity} {price}"
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def pdf_table_ops(
    rows: list[tuple[str, ...]],
    *,
    x: tuple[float, ...] = (PDF_TABLE_DESCRIPTION_X, PDF_TABLE_QUANTITY_X, PDF_TABLE_PRICE_X),
    first_baseline: int = PDF_TABLE_FIRST_BASELINE,
    sideways: bool = False,
) -> list[str]:
    """The content-stream operators for `rows` of a table: each cell at its
    column in `x`, rows at the table pitch. An empty cell (`""`) is not drawn,
    which is how a table leaves a middle cell blank."""
    ops: list[str] = []
    for row, cells in enumerate(rows):
        baseline = first_baseline - PDF_TABLE_PITCH * row
        for column, text in zip(x, cells, strict=True):
            if not text:
                continue
            if sideways:
                ops.append(pdf_sideways_run(text, x=column, baseline=baseline))
            else:
                ops.append(f"BT /F1 10 Tf {column} {baseline} Td ({text}) Tj ET")
    return ops


def pdf_sideways_run(
    text: str,
    *,
    x: float,
    baseline: float,
    page_width: float = 612.0,
) -> str:
    """One content-stream operator drawing `text` so that it reads upright at
    `(x, baseline)` once a reader turns the page a quarter turn clockwise.

    The text matrix puts the run's writing axis up the page, so the same bytes
    read sideways on an upright page and upright on a `/Rotate 90` page. `x`
    and `baseline` are positions in that upright reading frame, and the operator
    places the run at the raw coordinates the frame's inverse projects to,
    `(page_width - baseline, x)`, the way a producer of rotated text does."""
    raw_x = page_width - baseline
    return f"BT /F1 10 Tf 0 1 -1 0 {raw_x} {x} Tm ({text}) Tj ET"


def _wrapped_table_rows() -> list[tuple[str, ...]]:
    """The wrapped table's cells row by row: a wrapped description's second line
    is a row of its own with no values beside it."""
    rows: list[tuple[str, ...]] = []
    for description, quantity, price in PDF_WRAPPED_TABLE_RECORDS:
        rows.append((description[0], quantity, price))
        rows.extend((line, "", "") for line in description[1:])
    return rows


def generate_pdf_layout_wrapped_table(
    *, rotate: int | None = None, sideways: bool = False
) -> bytes:
    """A three-column table whose first description wraps onto a second line:
    five records over six rows, with the values on the record's own first line
    (a top-aligned wrapped description), so the wrapped cell reads as one
    record instead of its values separating it from the line below.

    `sideways` draws every cell a quarter turn (see :func:`pdf_sideways_run`),
    which is a sideways table on an upright page and the same table reading
    upright on a `/Rotate 90` page, so one fixture covers the table in every
    cardinal frame."""
    return generate_pdf_layout(
        "\n".join(pdf_table_ops(_wrapped_table_rows(), sideways=sideways)).encode("ascii"),
        rotate=rotate,
    )


def generate_pdf_layout_wrapped_table_bottom_aligned() -> bytes:
    """The wrapped table's first description wraps *above* its values: the
    continuation opens the record and the values close it, which is the same
    record the top-aligned fixture reads."""
    rows: list[tuple[str, ...]] = [
        (PDF_WRAPPED_TABLE_RECORDS[0][0][0], "", ""),
        (PDF_WRAPPED_TABLE_RECORDS[0][0][1], "12,500", "$450,000"),
    ]
    for description, quantity, price in PDF_WRAPPED_TABLE_RECORDS[1:]:
        rows.append((description[0], quantity, price))
    return generate_pdf_layout("\n".join(pdf_table_ops(rows)).encode("ascii"))


def generate_pdf_layout_wrapped_table_middle_aligned() -> bytes:
    """Two three-line records whose values sit on their middle line, with a gap
    wider than the table's own leading between the records: the gap is what
    tells the records apart when no boundary supplies alignment evidence."""
    ops = pdf_table_ops(
        [
            ("HVAC Rooftop Unit Replacement and", "", ""),
            ("Controls Upgrade Phase 2", "18,400", "$230,000"),
            ("Window resealing and glazing works", "", ""),
        ]
    )
    ops.extend(
        pdf_table_ops(
            [
                ("Lobby millwork refinishing works", "", ""),
                ("Roof drainage improvement works", "3,200", "$41,000"),
                ("Gutter and downpipe renewal works", "", ""),
            ],
            first_baseline=PDF_TABLE_FIRST_BASELINE - 3 * PDF_TABLE_PITCH - 16,
        )
    )
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_layout_wrapped_table_blank_cell() -> bytes:
    """One record leaves the quantity blank and keeps its price: the row
    carries a value of its own, so it is a record and never the continuation of
    the description above it."""
    rows = [
        ("HVAC Rooftop Unit Replacement and", "12,500", "$450,000"),
        ("Window resealing and glazing works", "", "$180,000"),
        ("Lobby millwork refinishing works", "1,800", "$96,000"),
        ("Roof drainage improvement works", "900", "$9,000"),
        ("Gutter and downpipe renewal works", "2,400", "$12,000"),
        ("Controls Upgrade Phase 2", "700", "$5,000"),
    ]
    return generate_pdf_layout("\n".join(pdf_table_ops(rows)).encode("ascii"))


def generate_pdf_layout_wrapped_table_subheader() -> bytes:
    """A bold section subheader between two records: it carries no values, so
    only its own face keeps it out of the record above it."""
    rows = [
        ("HVAC Rooftop Unit Replacement and", "1,200", "$10,000"),
        # Drawn below in the bold face, so the plain table row carries nothing.
        ("", "", ""),
        ("Window resealing and glazing works", "800", "$6,000"),
        ("Lobby millwork refinishing works", "2,400", "$12,000"),
        ("Roof drainage improvement works", "900", "$9,000"),
        ("Gutter and downpipe renewal works", "2,000", "$11,000"),
    ]
    subheader_baseline = PDF_TABLE_FIRST_BASELINE - PDF_TABLE_PITCH
    ops = pdf_table_ops(rows)
    ops.append(
        f"BT /F2 10 Tf {PDF_TABLE_DESCRIPTION_X} {subheader_baseline} "
        "Td (Fascia repairs) Tj ET"
    )
    return generate_pdf_layout("\n".join(ops).encode("ascii"), fonts=["Helvetica-Bold"])


def generate_pdf_layout_ambiguous_wrapped_table() -> bytes:
    """A uniformly leaded table with a wrapped description on either side of a
    value row: nothing says which record owns the continuations, so the page
    declines rather than guessing or reading row by row."""
    rows = [
        ("HVAC Rooftop Unit Replacement and", "", ""),
        ("Controls Upgrade Phase 2", "12,500", "$450,000"),
        ("Window resealing and glazing works", "", ""),
        ("Lobby millwork refinishing works", "3,200", "$180,000"),
        ("Roof drainage improvement works", "", ""),
        ("Gutter and downpipe renewal works", "", ""),
    ]
    return generate_pdf_layout("\n".join(pdf_table_ops(rows)).encode("ascii"))


# The stacked page's blocks: a section of prose, a three-column table, a
# heading of its own, and a four-column table with its own column widths.
PDF_STACKED_SECTION = "Quarterly engineering report covering the whole program, its appendix"
PDF_STACKED_TABLE: tuple[tuple[str, str, str], ...] = (
    ("HVAC Rooftop Unit Replacement and", "12,500", "$450,000"),
    ("Window resealing and glazing works", "3,200", "$180,000"),
    ("Lobby millwork refinishing works", "1,800", "$96,000"),
)
PDF_STACKED_WIDE_TABLE: tuple[tuple[str, str, str, str], ...] = (
    ("HVAC Rooftop Unit Replacement and", "12,500", "$450,000", "March"),
    ("Window resealing and glazing works", "3,200", "$180,000", "April"),
    ("Lobby millwork refinishing works", "1,800", "$96,000", "May"),
)

# The mixed page's blocks: two columns of the same prose line, then a table whose
# descriptions reach into the prose gutter.
PDF_PROSE_AND_TABLE_LINE = "quarterly engineering report"
PDF_PROSE_AND_TABLE_RECORDS: tuple[tuple[str, str, str], ...] = (
    ("HVAC Rooftop Unit Replacement and", "12,500", "$450,000"),
    ("Window resealing and glazing works", "3,200", "$180,000"),
    ("Lobby millwork refinishing works", "1,800", "$96,000"),
    ("Roof drainage improvement works", "900", "$9,000"),
)

# The same mixed shape with one record more, which puts the table over a quarter
# of the page's text.
PDF_TABLE_DOMINANT_RECORDS: tuple[tuple[str, str, str], ...] = (
    *PDF_PROSE_AND_TABLE_RECORDS,
    ("Gutter and downpipe renewal works", "2,400", "$12,000"),
)


def _prose_and_table_page(prose_rows: int, records: tuple[tuple[str, ...], ...]) -> bytes:
    """Two columns of prose above a three-column table whose descriptions reach
    into the prose gutter."""
    ops = [
        f"BT /F1 10 Tf {x} {700 - 12 * row} Td ({PDF_PROSE_AND_TABLE_LINE}) Tj ET"
        for row in range(prose_rows)
        for x in (50, 250)
    ]
    ops.extend(
        pdf_table_ops(
            list(records),
            x=(PDF_TABLE_DESCRIPTION_X, 300, PDF_TABLE_PRICE_X),
            first_baseline=590,
        )
    )
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def pdf_records_text(records: tuple[tuple[str, ...], ...]) -> str:
    """Table records in reading order: one line per record, its cells left to
    right, a blank line between records."""
    return "\n\n".join(" ".join(record) for record in records)


def pdf_stacked_tables_page_text() -> str:
    """The stacked page's text in reading order: the section's rows, a blank
    line, the first table's records, the heading, and the second table's
    records."""
    return "\n\n".join(
        (
            "\n".join([PDF_STACKED_SECTION] * 3),
            pdf_records_text(PDF_STACKED_TABLE),
            "Schedule two",
            pdf_records_text(PDF_STACKED_WIDE_TABLE),
        )
    )


def pdf_prose_and_table_page_text() -> str:
    """The mixed page's text in reading order: the left column, the right
    column, then the table's records."""
    column = "\n".join([PDF_PROSE_AND_TABLE_LINE] * 8)
    return f"{column}\n\n{column}\n\n{pdf_records_text(PDF_PROSE_AND_TABLE_RECORDS)}"


def generate_pdf_layout_stacked_tables() -> bytes:
    """A section of prose, a three-column table, a heading of its own, and a
    four-column table with different column widths: the second table keeps its
    own schema and its own place below the first instead of being displaced by
    the block above it."""
    ops = [
        f"BT /F1 10 Tf {PDF_TABLE_DESCRIPTION_X} {740 - 12 * row} Td ({PDF_STACKED_SECTION}) Tj ET"
        for row in range(3)
    ]
    ops.extend(pdf_table_ops(list(PDF_STACKED_TABLE), first_baseline=660))
    ops.append(f"BT /F1 14 Tf {PDF_TABLE_DESCRIPTION_X} 590 Td (Schedule two) Tj ET")
    ops.extend(
        pdf_table_ops(
            list(PDF_STACKED_WIDE_TABLE),
            x=(PDF_TABLE_DESCRIPTION_X, 300, 380, 480),
            first_baseline=548,
        )
    )
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_layout_prose_and_table() -> bytes:
    """Two columns of prose with a three-column table below them: the table's
    descriptions reach back into the prose gutter, so the table is its own band
    and its records are rebuilt while the page keeps its two-column verdict. A
    fifth of the page's text sits outside the columns, well inside the quarter
    that a mixed page is accepted within."""
    return _prose_and_table_page(8, PDF_PROSE_AND_TABLE_RECORDS)


def generate_pdf_layout_table_dominant_page() -> bytes:
    """The same mixed shape with a table that carries more than a quarter of the
    page's text: the page is no longer a two-column page, and the table band's
    place in a two-flow reading order cannot be named, so it declines."""
    return _prose_and_table_page(6, PDF_TABLE_DOMINANT_RECORDS)


def generate_pdf_layout_wide_schedule(*, columns: int = 12, rows: int = 6) -> bytes:
    """A schedule of `columns` short value columns 34 pt apart over `rows` rows.
    Up to the sixteen column cap it reads as a table of single-line records; one
    column more is a grid the detector declines."""
    ops = []
    for row in range(rows):
        baseline = PDF_TABLE_FIRST_BASELINE - PDF_TABLE_PITCH * row
        for column in range(columns):
            text = "area" if column == 0 else "1"
            ops.append(f"BT /F1 10 Tf {20 + 34 * column} {baseline} Td ({text}) Tj ET")
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_layout_title_beside_sideways_table() -> bytes:
    """A sideways table with an upright title in the top margin, clear of the
    table on both axes: the title is a reading frame of its own and reads before
    the table, whose records are still rebuilt in their own frame."""
    ops = pdf_table_ops(_wrapped_table_rows(), sideways=True)
    ops.append("BT /F1 10 Tf 300 700 Td (Quarterly schedule) Tj ET")
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_layout_sideways_columns(*, rotate: int | None = None) -> bytes:
    """Two columns of prose drawn a quarter turn down the page: sideways on an
    upright page, upright on a `/Rotate 90` page (a viewer-upright landscape
    page), and half-turned on a `/Rotate 270` page. Only a frame whose reading
    turn is a half turn or none at all can publish a render-X gutter, so the
    two page rotations that put the prose sideways decline. The second column is
    shorter, so the swapped render-left/render-right counts a half-turned
    reading frame reports are visible.

    Each row carries its own text because the engine can collapse repeated
    rotated runs on neighbouring baselines before the analysis sees them."""
    ops = [
        pdf_sideways_run(f"left column line {row} of the report", x=50, baseline=600 - 12 * row)
        for row in range(8)
    ]
    ops.extend(
        pdf_sideways_run(f"right column note {row} of the report", x=250, baseline=600 - 12 * row)
        for row in range(5)
    )
    return generate_pdf_layout("\n".join(ops).encode("ascii"), rotate=rotate)


def generate_pdf_layout_sideways_prose(*, rotate: int | None = None) -> bytes:
    """One flow of prose drawn a quarter turn down the page: a single column to a
    reader whichever way the page declares itself, since one flow needs no
    render-X gutter."""
    ops = [
        pdf_sideways_run(
            f"body line {row} of the quarterly report", x=50, baseline=600 - 12 * row
        )
        for row in range(8)
    ]
    return generate_pdf_layout("\n".join(ops).encode("ascii"), rotate=rotate)


def generate_pdf_layout_margin_stamp_beside_prose() -> bytes:
    """Two columns of prose with a sideways `arXiv:` stamp in the right margin,
    clear of the prose in X: the stamp is a reading frame of its own and reads
    after the columns without disturbing their verdict."""
    ops = [
        f"BT /F1 10 Tf {x} {700 - 12 * row} Td (quarterly engineering report) Tj ET"
        for row in range(8)
        for x in (50, 250)
    ]
    ops.append(pdf_sideways_run("arXiv:2401.12345", x=500, baseline=200))
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_layout_rotated_label_in_body() -> bytes:
    """A sideways label drawn inside the body's own box: it overlaps the body on
    both axes, so which of the two reads first is a guess the detector refuses
    to make."""
    ops = [
        f"BT /F1 10 Tf 72 {660 - 12 * row} Td (body line {row} of the quarterly report) Tj ET"
        for row in range(12)
    ]
    ops.append(pdf_sideways_run("Quarterly table header", x=500, baseline=450))
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_layout_mirrored_run() -> bytes:
    """Eight mirrored runs (a `1 0 0 -1` text matrix): a reflection has no
    upright reading frame, so the page fails closed instead of reading it as a
    half turn."""
    ops = [
        f"BT /F1 10 Tf 1 0 0 -1 72 {700 - 12 * row} Tm (quarterly engineering report) Tj ET"
        for row in range(8)
    ]
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_layout_skewed_run() -> bytes:
    """Seven body rows plus one run drawn at 45° (a rotated text
    matrix) on an UPRIGHT page: eight spans clear the evidence floor, and every
    rule but applicability would verify this as a one-column flow, so the page
    pins the upright-run rule on its own. Distinct from
    `generate_pdf_layout_rotated_run`, whose page itself is /Rotate 90."""
    rows = [
        f"BT /F1 10 Tf 50 {700 - 12 * row} Td (quarterly engineering report) Tj ET"
        for row in range(7)
    ]
    rows.append("BT /F1 10 Tf 0.7071 0.7071 -0.7071 0.7071 300 400 Tm (Side) Tj ET")
    return generate_pdf_layout("\n".join(rows).encode("ascii"))


def generate_pdf_layout_kerned() -> bytes:
    """Six rows of two split words: ``engineer`` + ``ing`` changes face with
    no gap at all (Helvetica to Helvetica-Bold at the 118.69 pt advance), and
    ``super`` + ``word`` starts 15 pt back inside the run before it. The join
    law reads the first pair as one word and separates the overlapping second
    pair, so each row renders ``engineering super word``."""
    rows = []
    for row in range(6):
        y = 700 - 12 * row
        rows.append(f"BT /F1 12 Tf 72 {y} Td (engineer) Tj /F2 12 Tf (ing) Tj ET")
        rows.append(f"BT /F1 12 Tf 141 {y} Td (super) Tj ET")
        rows.append(f"BT /F2 12 Tf 156 {y} Td (word) Tj ET")
    return generate_pdf_layout("\n".join(rows).encode("ascii"), fonts=["Helvetica-Bold"])


def generate_pdf_layout_space_run() -> bytes:
    """Eight rows of ``hello`` + a standalone space run + ``world``: the space
    is drawn as its own /Helvetica-Bold run because the engine fuses touching
    same-face runs into one span, and ``world`` starts 0.25 pt after ``hello``
    (inside the kerning join bound), so only the producer's own separator run
    can keep the two words apart. Each row renders ``hello world``."""
    rows = []
    for row in range(8):
        y = 700 - 12 * row
        rows.extend(
            (
                f"BT /F1 12 Tf 72 {y} Td (hello) Tj ET",
                f"BT /F2 12 Tf 97.344 {y} Td ( ) Tj ET",
                f"BT /F1 12 Tf 97.594 {y} Td (world) Tj ET",
            )
        )
    return generate_pdf_layout("\n".join(rows).encode("ascii"), fonts=["Helvetica-Bold"])


def generate_pdf_layout_link() -> bytes:
    """Eight body rows, the first covered by a /Link annotation with a /URI
    action: a page the detector verifies as one column, so the reading-order
    renderer runs on it and must still keep the target out of the text while
    `pdf_link_uris` and the markdown element carry it."""
    numbers = ("one", "two", "three", "four", "five", "six", "seven", "eight")
    content = "\n".join(
        f"BT /F1 10 Tf 50 {700 - 14 * row} Td (engineering report line {number}) Tj ET"
        for row, number in enumerate(numbers)
    ).encode("ascii")
    annot = (
        b"<< /Type /Annot /Subtype /Link /Rect [50 690 200 712]"
        b" /A << /Type /Action /S /URI /URI (https://handbook.example.com/report) >>"
        b" /Border [0 0 1] >>"
    )
    return pdf_from_objects(pdf_page_objects(content, annots=True) + [annot])


def generate_pdf_layout_rotated(angle: int) -> bytes:
    """A horizontal run at (72, 700) on a page declared /Rotate `angle`:
    the forward-rule goldens ((700, 485.33, 24, 54.67) at 90;
    (485.33, 68, 54.67, 24) at 180) and the /Rotate 45 normalization pin."""
    content = b"BT /F1 24 Tf 72 700 Td (Hello) Tj ET"
    return generate_pdf_layout(content, rotate=angle)


def generate_pdf_layout_crop() -> bytes:
    """The crop-subset golden: CropBox [100 100 500 700], one run inside
    (150, 600) — lands at (50, 500, 64.03, 24) — and one fully outside
    (30, 30), which the engine drops."""
    content = b"BT /F1 24 Tf 150 600 Td (Inside) Tj ET\nBT /F1 24 Tf 30 30 Td (Outside) Tj ET"
    return generate_pdf_layout(content, cropbox="[100 100 500 700]")


def generate_pdf_layout_crop_partial_span() -> bytes:
    """T7's fixture: a run starting at x=480 that advances past the crop's
    right edge (500) — kept, and its box comes back UNCLIPPED."""
    content = b"BT /F1 24 Tf 480 600 Td (Hang) Tj ET"
    return generate_pdf_layout(content, cropbox="[100 100 500 700]")


def generate_pdf_layout_rotated_run() -> bytes:
    """T3's fixture: a horizontal run (72, 700) plus a rotated-content run
    (`Tm [0 1 -1 0 300 300]`, "Side") on a /Rotate 90 page — the
    inverse-map case: both land in the same frame; the rotated run's box
    is the engine's flattened approximation, carried by
    rotation_degrees=90."""
    content = (
        b"BT /F1 24 Tf 72 700 Td (Hello) Tj ET\n"
        b"BT /F1 24 Tf 0 1 -1 0 300 300 Tm (Side) Tj ET"
    )
    return generate_pdf_layout(content, rotate=90)


def generate_pdf_layout_bold_mid_line() -> bytes:
    """Two runs on ONE baseline, the second /Helvetica-Bold: spans split
    where lines merge (two spans, one line, bold evidence per run)."""
    return generate_pdf_layout(
        b"BT /F1 24 Tf 72 700 Td (Hello) Tj ET\nBT /F2 24 Tf 140 700 Td (World) Tj ET",
        fonts=["Helvetica-Bold"],
    )


def generate_pdf_layout_artifact() -> bytes:
    """A /Artifact-tagged (typed BDC) header run over a body run: the
    is_artifact pin (declared furniture flagged, body not)."""
    content = (
        b"/Artifact << /Type /Pagination /Subtype /Header >> BDC\n"
        b"BT /F1 24 Tf 72 700 Td (Header) Tj ET\nEMC\n"
        b"BT /F1 12 Tf 72 600 Td (Body) Tj ET"
    )
    return generate_pdf_layout(content)


def generate_pdf_layout_artifact_bmc() -> bytes:
    """The T11 limitation's fixture: the BARE `/Artifact BMC` form (no
    properties dictionary) over a body run on a single page. The engine's BMC
    handler sets its internal inside-artifact bit but deliberately leaves the
    artifact type unset (extractors/text.rs:6487-6489), and this single-page
    fixture earns no heuristic stamp because `page_count < 2` (running-artifact
    detection is inactive) and the text is non-numeric (no standalone
    page-number stamp), so the furniture span is NOT flagged and
    `is_artifact == false` is NOT evidence of body text. Pinned False so
    the limitation cannot be silently "fixed" without a spec re-read."""
    content = (
        b"/Artifact BMC\n"
        b"BT /F1 24 Tf 72 700 Td (Header) Tj ET\nEMC\n"
        b"BT /F1 12 Tf 72 600 Td (Body) Tj ET"
    )
    return generate_pdf_layout(content)


def generate_pdf_layout_image(rotate: int | None = None) -> bytes:
    """The red 1×1 image drawn at CTM [100 0 0 100 200 200] (user-space
    rect 200,200 100×100), optionally on a /Rotate 90 page: the
    handles-only pins (extract_images would silently return ZERO for the
    1×1 image)."""
    return generate_pdf_layout(b"", rotate=rotate, image_ops=b"100 0 0 100 200 200")


def generate_pdf_layout_two_images() -> bytes:
    """Two images, one page (the content stream draws both): paint_order
    pins content-stream order."""
    return generate_pdf_layout(
        b"q 50 0 0 50 100 100 cm /Im1 Do Q\nq 60 0 0 60 300 400 cm /Im1 Do Q",
        images=[LAYOUT_RED_1X1],
    )


# --- the page_images fixtures -----------------------------------------------

# A committed 301-byte 8×8 JPEG (ImageMagick, 2026-10-29; base64-inlined so
# the fixture is byte-deterministic): the DCT-container fixtures' payload.
_TINY_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsK"
    "CwsNDhIQDQ4RDgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQU"
    "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCAAIAAgDAREA"
    "AhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAACP/EABgQAAIDAAAAAAAAAAAAAAAAAAABFmOR/8QA"
    "FQEBAQAAAAAAAAAAAAAAAAAABwj/xAAXEQADAQAAAAAAAAAAAAAAAAAAF2Oh/9oADAMBAAIRAxEA"
    "PwAbT6xaOKPlhRzhrp//2Q=="
)
assert len(_TINY_JPEG) == 301 and _TINY_JPEG[:2] == b"\xff\xd8"

# The JP2 signature box (ISO/IEC 15944-1 §I.5.1): length 12 + type `jP  ` +
# the 0x0D0A870A break — the sniff's "jp2" shape.
JP2_SIGNATURE_BOX = bytes(
    [0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87, 0x0A]
)


def _image_xobject(dict_entries: str, data: bytes) -> bytes:
    """An image XObject stream object: `dict_entries` after /Length."""
    return (
        f"<< /Length {len(data)} {dict_entries} >>\nstream\n".encode("ascii")
        + data
        + b"\nendstream"
    )


def generate_pdf_layout_dct(*, garbage: bool = False) -> bytes:
    """The DCT-container fixture: the committed 301-byte 8×8 JPEG behind
    /Filter /DCTDecode (``garbage=True``: a 1-byte junk payload — the
    R19 pin that the container passthrough never PARSES the JPEG: a
    parsed 1-byte JPEG would error)."""
    data = b"\x00" if garbage else _TINY_JPEG
    return generate_pdf_layout(
        b"q 100 0 0 100 50 600 cm /Im1 Do Q",
        images=[
            _image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8"
                " /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode",
                data,
            )
        ],
    )


def generate_pdf_layout_flate_dct(container_size: int = 4_000_000) -> bytes:
    """The Flate→DCT chain fixture: `/Filter [/FlateDecode /DCTDecode]`
    on a stream whose INFLATED body is a `container_size`-byte
    JPEG-shaped container (magic + filler) stored in a few KB. The
    engine applies the filters innermost-first, so the container decode()
    returns is the INFLATED stream while byte_size_compressed reads the
    STORED bytes — the under-estimate class the actual-bytes cap check
    exists for (measured: 3,898 stored → 4,000,000 container;
    max_image_bytes=1_000_000 SERVED the 4 MB container pre-fix)."""
    container = b"\xff\xd8\xff\xe0" + b"\x42" * (container_size - 4)
    return generate_pdf_layout(
        b"q 100 0 0 100 50 600 cm /Im1 Do Q",
        images=[
            _image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8"
                " /ColorSpace /DeviceRGB /BitsPerComponent 8"
                " /Filter [/FlateDecode /DCTDecode]",
                zlib.compress(container),
            )
        ],
    )


def _flate_bomb_stream(target: int) -> bytes:
    """The deflate stream of `target` zero bytes, built chunked (no
    target-sized allocation in the builder — the bombs' cumulative cell
    builds three 200 MB inflations from a ~584 KB file, and the builder
    must not hold three 200 MB buffers to do it)."""
    compressor = zlib.compressobj()
    out = bytearray()
    chunk = bytes(1 << 20)
    left = target
    while left > 0:
        step = min(left, len(chunk))
        out += compressor.compress(chunk[:step])
        left -= step
    out += compressor.flush()
    return bytes(out)


def generate_pdf_layout_flate_dct_chain(
    images: int = 3, container_size: int = 200_000_000
) -> bytes:
    """`images` Flate→DCT image streams each inflating to
    `container_size` bytes (zeros — maximal compression), drawn on one
    page: the cumulative-budget probe's fixture. Measured shape: three
    200 MB inflations ride in a ~584 KB PDF; the stored bytes' estimates
    sail under every cap, so the per-call budget was pushed to 572 MiB
    served against the documented 512 MiB/call (pre-fix) — the actuals
    law refuses the third entry, scope `call`."""
    content = b"".join(
        b"q 100 0 0 100 50 600 cm /Im%d Do Q\n" % (index + 1) for index in range(images)
    )
    stream = _flate_bomb_stream(container_size)
    return generate_pdf_layout(
        content,
        images=[
            _image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8"
                " /ColorSpace /DeviceRGB /BitsPerComponent 8"
                " /Filter [/FlateDecode /DCTDecode]",
                stream,
            )
            for _ in range(images)
        ],
    )


def generate_pdf_layout_zero_mediabox() -> bytes:
    """A page whose MediaBox is degenerate (`[0 0 0 0]`) with one drawn
    image: the frame-gate fixture. Every surface answers geometry `None`;
    the image's bytes still enumerate (R11: the enumeration is
    frame-independent) while its bbox is `None` — a zero-extent frame
    maps boxes into invented coordinates (measured pre-fix:
    `((-50, 500, 100, 100))` out of page_images where every other
    surface served nothing)."""
    return generate_pdf_layout(
        b"q 100 0 0 100 50 600 cm /Im1 Do Q",
        mediabox="[0 0 0 0]",
        images=[LAYOUT_RED_1X1],
    )


def _gradient_image_xobject(size: int) -> bytes:
    """A `size`×`size` DeviceGray FlateDecode image XObject whose samples
    are the row-major gradient ``(y*256 // size)`` — the deterministic sample
    pattern ``generate_pdf_layout_gradient_source`` pins (built row-wise here
    so a large fixture costs no more than its bytes)."""
    samples = b"".join(bytes([y * 256 // size]) * size for y in range(size))
    return _image_xobject(
        f"/Type /XObject /Subtype /Image /Width {size} /Height {size}"
        " /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode",
        zlib.compress(samples),
    )


def generate_pdf_layout_gradient(size: int = 64) -> bytes:
    """The scanned-page fixture for the pixels decode: a `size`×`size`
    DeviceGray FlateDecode image whose samples are the row-major gradient
    ``(y*256 // size)`` — deterministic, so the decoded pixels are pinned
    byte-for-byte against the source."""
    return generate_pdf_layout(
        b"q 100 0 0 100 50 600 cm /Im1 Do Q", images=[_gradient_image_xobject(size)]
    )


def generate_pdf_layout_gradient_images(size: int, count: int) -> bytes:
    """One page drawing `count` distinct `size`×`size` gradient images: the
    shared-view fixtures' multi-image page (the decoded payload is
    `count` × `size`² bytes, so a leaf that retains the page allocates it
    all)."""
    content = b"\n".join(
        b"q 100 0 0 100 %d 600 cm /Im%d Do Q" % (50 * (index + 1), index + 1)
        for index in range(count)
    )
    return generate_pdf_layout(
        content, images=[_gradient_image_xobject(size) for _ in range(count)]
    )


def generate_pdf_layout_shared_leaves(entries: int, text: str) -> bytes:
    """One page carrying `entries` separate 5pt text lines, each drawing
    `text`: the shared-view layout fixture (every span owns one ~32 KiB text
    string, so a getter that copies the payload costs `entries x len(text)`
    per access)."""
    escaped = _pdf_literal(text)
    ops = [
        f"BT /F1 5 Tf 50 {780 - 6 * index} Td ({escaped}) Tj ET"
        for index in range(entries)
    ]
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_tables_shared_leaves(marker: str) -> bytes:
    """A 2x2 ruled grid at (100, 500), each cell carrying a marker-prefixed
    text: the shared-view tables fixture."""
    texts = [_pdf_literal(f"{marker}cell {index}") for index in range(4)]
    return generate_pdf_layout(
        "\n".join(_ruled_grid_ops(100, 500, 2, 2, 290, 60, texts, font_size=4)).encode(
            "ascii"
        )
    )


def generate_pdf_text_chars_shared_leaves(text: str) -> bytes:
    """One 4pt text run drawing `text`: the shared-view page-chars fixture."""
    return generate_pdf_layout(
        f"BT /F1 4 Tf 50 700 Td ({_pdf_literal(text)}) Tj ET".encode("ascii")
    )


def generate_pdf_layout_gradient_source(size: int = 64) -> bytes:
    """The gradient fixture's own sample bytes (the decode pin's oracle)."""
    return bytes(y * 256 // size for y in range(size) for _ in range(size))


def generate_pdf_layout_filter_chain(filter_name: str = "ASCIIHexDecode") -> bytes:
    """One 2×2 DeviceGray image whose `/Filter` array declares four stages:
    the file-controlled filter-chain shape, served in handles mode — the
    image entry's `filters` list is longer than a repr shows. The default
    ASCIIHex stages hex-encode the preceding one; an unknown name exercises
    the engine's verbatim `Other(name)` metadata without decoding."""
    stage = b"04 05 06 07>"
    for _ in range(3):
        stage = stage.hex().encode("ascii") + b">"
    content = b"q 100 0 0 100 50 600 cm /Im0 Do Q"
    image = _image_xobject(
        "/Type /XObject /Subtype /Image /Width 2 /Height 2"
        " /ColorSpace /DeviceGray /BitsPerComponent 8"
        f" /Filter [/{filter_name} /{filter_name} /{filter_name} /{filter_name}]",
        stage,
    )
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]"
            b" /Resources << /XObject << /Im0 5 0 R >> >> /Contents 4 0 R >>",
            f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + content
            + b"\nendstream",
            image,
        ]
    )


def generate_pdf_layout_jpx(kind: str = "jp2") -> bytes:
    """The bare-/JPXDecode fixtures: ``"jp2"`` (the JP2 signature box +
    junk — the sniff's ``jp2`` shape), ``"soc"`` (the SOC marker FF 4F —
    the ``j2k_codestream`` shape), ``"junk"`` (neither — the typed
    ``decode`` error). The shipped wheel cannot decode JPX at all
    (feature-gated), so the container is the only JPX content the surface
    can ever serve."""
    data = {
        "jp2": JP2_SIGNATURE_BOX + b"junk-not-a-real-codestream",
        "soc": b"\xff\x4f\x00\x01\x02",
        "junk": b"\x00\x01\x02\x03",
    }[kind]
    return generate_pdf_layout(
        b"q 100 0 0 100 50 600 cm /Im1 Do Q",
        images=[
            _image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8"
                " /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /JPXDecode",
                data,
            )
        ],
    )


def generate_pdf_layout_ccitt() -> bytes:
    """The CCITT fixture: G4 (K -1) 8×8, 1 bpc, 9 packed bytes — decode()
    returns the stream verbatim (in == out), so the payload's seven
    /DecodeParms fields are the only way a consumer can decode it."""
    payload = bytes(range(9))
    return generate_pdf_layout(
        b"q 100 0 0 100 50 600 cm /Im1 Do Q",
        images=[
            _image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8"
                " /ColorSpace /DeviceGray /BitsPerComponent 1"
                " /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 8 /Rows 8 >>",
                payload,
            )
        ],
    )


def generate_pdf_layout_broken_image() -> bytes:
    """The decode-failure fixture: a healthy red 1×1 (paint order 0) and
    a truncated FlateDecode stream (paint order 1) — the typed Decode
    entry with its sibling intact."""
    return generate_pdf_layout(
        b"q 50 0 0 50 100 100 cm /Im1 Do Q\nq 50 0 0 50 300 400 cm /Im2 Do Q",
        images=[
            LAYOUT_RED_1X1,
            _image_xobject(
                "/Type /XObject /Subtype /Image /Width 2 /Height 2"
                " /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode",
                b"\x78\x01\x01truncated",
            ),
        ],
    )


def generate_pdf_layout_huge_image() -> bytes:
    """The cap fixture: /Width 20000 /Height 20000 /DeviceRGB
    /FlateDecode with a CORRUPT deflate body — the estimate (1.2 GB)
    refuses with the typed SizeCap BEFORE the labour (a fired arithmetic
    check answers ``size_cap``; a labouring engine would answer
    ``decode``)."""
    return generate_pdf_layout(
        b"q 100 0 0 100 50 600 cm /Im1 Do Q",
        images=[
            _image_xobject(
                "/Type /XObject /Subtype /Image /Width 20000 /Height 20000"
                " /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode",
                b"\x00\x01\x02",
            )
        ],
    )


def generate_pdf_layout_indexed() -> bytes:
    """The Indexed fixture: 8×8, 8 bpc, a 4-entry RGB palette, a 64-byte
    index stream — the expansion measured (192 RGB bytes from 64 index
    samples, ``samples_are_raw`` False)."""
    return generate_pdf_layout(
        b"q 100 0 0 100 50 600 cm /Im1 Do Q",
        images=[
            _image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8"
                " /ColorSpace [/Indexed /DeviceRGB 3 <FF0000 00FF00 0000FF 000000>]"
                " /BitsPerComponent 8 /Filter /FlateDecode",
                zlib.compress(bytes(64)),
            )
        ],
    )


def generate_pdf_layout_missing_colorspace() -> bytes:
    """The R8 fixture: an image XObject with NO /ColorSpace — the engine
    reports its DeviceRGB default (color_space_declared False) and the
    decode fails on that same dictionary."""
    return generate_pdf_layout(
        b"q 100 0 0 100 50 600 cm /Im1 Do Q",
        images=[
            _image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8"
                " /BitsPerComponent 8 /Filter /DCTDecode",
                b"\x00",
            )
        ],
    )


def _r2_rc4(key: bytes, data: bytes) -> bytes:
    """RC4 (the R2/V1 stream cipher), for the encrypted-image fixtures."""
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        out.append(byte ^ state[(state[i] + state[j]) & 0xFF])
    return bytes(out)


def _r2_encrypted_image_pdf(
    user_pw: str, image_dict: str, image_data: bytes
) -> bytes:
    """An R2/V1-encrypted (RC4-40) one-page PDF carrying an image XObject
    and the content stream that draws it — both streams RC4-encrypted
    with their per-object keys (MD5(file_key ‖ obj# 3LE ‖ gen# 2LE),
    truncated to 10 bytes at n=5)."""

    pad = bytes(
        [
            0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00,
            0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08, 0x2E, 0x2E, 0x00, 0xB6,
            0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53,
            0x69, 0x7A,
        ]
    )
    id0 = bytes([0x71] * 16)

    def padded(password: str) -> bytes:
        raw = password.encode("ascii")[:32]
        return raw + pad[: 32 - len(raw)]

    owner_value = _r2_rc4(hashlib.md5(padded("owner-pw")).digest()[:5], pad)
    file_key = (
        hashlib.md5(
            padded(user_pw) + owner_value + (-4).to_bytes(4, "little", signed=True) + id0
        ).digest()[:5]
    )
    user_value = _r2_rc4(file_key, pad)

    def object_key(obj: int) -> bytes:
        mixing = hashlib.md5(
            file_key + obj.to_bytes(4, "little")[:3] + b"\x00\x00"
        ).digest()
        return mixing[:10]

    content = b"q 100 0 0 100 50 600 cm /Im1 Do Q"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (
            b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 4 0 R >> >>"
            b" /MediaBox [0 0 612 792] /Contents 5 0 R >>"
        ),
        _image_xobject(image_dict, _r2_rc4(object_key(4), image_data)),
        (
            f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + _r2_rc4(object_key(5), content)
            + b"\nendstream"
        ),
        (
            "<< /Filter /Standard /V 1 /R 2 /O <".encode("ascii")
            + owner_value.hex().encode("ascii")
            + b"> /U <"
            + user_value.hex().encode("ascii")
            + b"> /P -4 >>"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode("ascii")
    out += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010} 00000 n \n".encode("ascii")
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Encrypt 6 0 R"
        f" /ID [<%s> <%s>] >>\nstartxref\n{xref_at}\n%%EOF"
    ).encode("ascii") % (id0.hex().encode("ascii"), id0.hex().encode("ascii"))
    return bytes(out)


def generate_pdf_encrypted_dct() -> bytes:
    """The R1 pin's fixture: an RC4-40 PDF whose DCT image is ENCRYPTED —
    the container must come back DECRYPTED (ff d8, the JPEG's own bytes)
    from decode(), never the ciphertext raw stream bytes."""
    return _r2_encrypted_image_pdf(
        "user",
        "/Type /XObject /Subtype /Image /Width 8 /Height 8"
        " /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode",
        _TINY_JPEG,
    )


def generate_pdf_encrypted_jpx() -> bytes:
    """The F1 refusal's fixture: an RC4-40 PDF whose bare-/JPXDecode
    image is ENCRYPTED — its container bytes would be ciphertext and the
    shipped build cannot decode the filter: the typed ``unsupported``
    refusal naming both causes."""
    return _r2_encrypted_image_pdf(
        "user",
        "/Type /XObject /Subtype /Image /Width 8 /Height 8"
        " /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /JPXDecode",
        JP2_SIGNATURE_BOX + b"junk",
    )


def _pdf_page_stream_objects(page_contents: list[bytes]) -> list[bytes]:
    """One Helvetica-font PDF whose pages carry ``page_contents[i]``'s content
    stream, in order. Object numbering: catalog 1, pages 2, font 3, then per
    page a page dict (``4 + 2i``) and its stream (``5 + 2i``)."""
    kids = " ".join(f"{4 + page * 2} 0 R" for page in range(len(page_contents)))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids}] /Count {len(page_contents)} >>".encode("ascii"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    for page, content in enumerate(page_contents):
        objects.append(
            (
                "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >>"
                f" /MediaBox [0 0 612 792] /Contents {5 + page * 2} 0 R >>"
            ).encode("ascii")
        )
        objects.append(
            f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + content
            + b"\nendstream"
        )
    return objects


def generate_pdf_layout_pages(count: int, lines: int = 1) -> bytes:
    """`count` pages, each carrying `lines` real text spans (12 lines per
    page makes the native span walk dominate the call's wall — the GIL
    heartbeat cell's op must be several heartbeat ticks long for the
    ratio to resolve, the sibling cells' methodology): the GIL cell's
    fixture (§9 item 12 — page_layout's marshalling is O(pages × boxes)
    nested Python-object construction post-detach, so the fixture needs
    spans, which generate_pdf_pages's MediaBox-only pages lack). Not
    committed to the corpus; built on demand."""
    body = "\n".join(
        f"BT /F1 12 Tf 50 {720 - line * 20} Td (page line {line} of the layout heartbeat"
        " fixture) Tj ET"
        for line in range(lines)
    ).encode("ascii")
    return pdf_from_objects(_pdf_page_stream_objects([body] * count))


def generate_pdf_layout_paragraph_flow(pages: int) -> bytes:
    """`pages` pages of a single-column paragraph flow: three paragraphs of six
    lines a page, 13 pt leading from a 760 pt first baseline with an 8 pt gap
    between paragraphs. All 18 rows differ only in their numerals, so they
    collapse to one shared digit-collapsed signature; the first paragraph sits
    inside the page's top margin band, where positional clustering stamps rows
    4-6 of paragraph 1 on every page after the first.
    :func:`pdf_paragraph_flow_lines` is the page text in document order."""
    page_contents = []
    for page in range(pages):
        rows = []
        baseline = 760
        for paragraph in pdf_paragraph_flow_lines(page):
            rows.extend(
                f"BT /F1 10 Tf 72 {baseline - 13 * index} Td ({line}) Tj ET"
                for index, line in enumerate(paragraph)
            )
            baseline -= 13 * len(paragraph) + 8
        page_contents.append("\n".join(rows).encode("ascii"))
    return pdf_from_objects(_pdf_page_stream_objects(page_contents))


def pdf_paragraph_flow_lines(page: int) -> list[list[str]]:
    """The paragraph flow's three paragraphs of six lines for one page, in
    document order: the source of truth both the fixture stream and the
    expected rendering read."""
    return [
        [
            f"page {page} paragraph {paragraph} line {line} of the quarterly report"
            for line in range(1, 7)
        ]
        for paragraph in range(1, 4)
    ]


def pdf_paragraph_flow_page_text(page: int) -> str:
    """The paragraph flow's text for one page in document order: one line per
    body row, a blank line between paragraphs."""
    return "\n\n".join("\n".join(lines) for lines in pdf_paragraph_flow_lines(page))


def generate_pdf_layout_wmode1() -> bytes:
    """T9's verified fixture: a WMode-1 (tategaki, vertical-writing) run —
    a Type0 font with ``/Encoding /Identity-V`` (the predefined-CMap-name
    vertical signal the engine reads on Tf), a non-embedded CIDFontType2
    descendant (``/DW 1000``), and a ToUnicode CMap mapping CIDs 0x41/0x42
    to 'A'/'B' — drawn at ``300 700 Td``, 24pt. Measured (pdf_oxide
    0.3.78): the span reports bbox ``(300, 700, -48, 24)`` (the run's
    vertical advance, -24 pt/glyph via the spec /DW2 default ``w1y =
    -1000``, flattened onto x as a NEGATIVE width) with
    ``rotation_degrees == 0.0`` (the angle is the text matrix's; the
    writing mode plays no part in it) — the honesty flag does NOT cover
    vertical writing; the line surface re-lays the glyphs over the
    normalized box and reports the REVERSED text ("BA"), box ``(252, 700,
    48, 24)``."""
    tounicode = (
        "/CIDInit /ProcSet findresource begin\n"
        "12 dict begin\n"
        "begincmap\n"
        "/CMapName /Test-V def\n"
        "1 begincodespacerange\n"
        "<0000> <FFFF>\n"
        "endcodespacerange\n"
        "2 beginbfchar\n"
        "<0041> <0041>\n"
        "<0042> <0042>\n"
        "endbfchar\n"
        "endcmap\n"
        "CMapName currentdict /CMap defineresource pop\n"
        "end\n"
        "end"
    ).encode("ascii")
    content = b"BT /F1 24 Tf 300 700 Td <00410042> Tj ET"
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            (
                b"<< /Type /Page /Parent 2 0 R /Resources"
                b" << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>"
            ),
            (
                b"<< /Type /Font /Subtype /Type0 /BaseFont /TestVert /Encoding /Identity-V"
                b" /DescendantFonts [6 0 R] /ToUnicode 7 0 R >>"
            ),
            f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + content
            + b"\nendstream",
            (
                b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /TestVert /CIDSystemInfo"
                b" << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 1000 >>"
            ),
            f"<< /Length {len(tounicode)} >>\nstream\n".encode("ascii")
            + tounicode
            + b"\nendstream",
        ]
    )


def generate_pdf_layout_broken_flate() -> bytes:
    """Decode-failure fixture: a page whose /Contents declares
    /FlateDecode over non-zlib bytes (the header byte alone refuses to
    inflate). Fails closed on ``page_layout``; ``page_tables``,
    ``page_images``, and ``page_text_chars`` keep their empty-list
    handling."""
    junk = b"this is not zlib data, not even close"
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            f"<< /Length {len(junk)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + junk
            + b"\nendstream",
        ]
    )


def _corrupt_xref_entry(raw: bytearray, obj_num: int) -> None:
    """Point object ``obj_num``'s xref offset past EOF after verifying that the
    selected 10-byte slot matches ``obj_num``'s actual byte offset in ``raw``."""
    corrupt_offset = 999_999
    assert corrupt_offset > len(raw), (
        f"corrupt xref offset {corrupt_offset} must exceed fixture length {len(raw)}"
    )
    obj_offset = raw.index(f"\n{obj_num} 0 obj\n".encode("ascii")) + 1
    xref_pos = raw.index(b"0000000000 65535 f \n")
    entry = xref_pos + obj_num * 20
    expected = f"{obj_offset:010d}".encode("ascii")
    assert raw[entry : entry + 10] == expected, (
        f"xref slot for object {obj_num} holds {raw[entry : entry + 10]!r}, expected {expected!r}"
    )
    raw[entry : entry + 10] = f"{corrupt_offset:010d}".encode("ascii")


def generate_pdf_layout_dangling_contents() -> bytes:
    """Undefined-indirect-ref fixture: a page dict whose /Contents names an
    object absent from the file (99 0 R). Per ISO 32000-1 §7.3.9,
    ``pdf_oxide`` resolves undefined indirect references to ``null``
    (optional ``/Contents`` -> blank page), matching ``pdf_extract``."""
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 99 0 R >>",
        ]
    )


def generate_pdf_layout_non_stream_contents() -> bytes:
    """Corrupt ``/Contents`` target: points to an integer object instead of
    a stream or stream array."""
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            b"123",
        ]
    )


def generate_pdf_layout_corrupt_xobject() -> bytes:
    """Valid text page whose ``/Resources /XObject`` indirect dictionary target
    has an xref offset past EOF so text extraction succeeds while image-handle
    enumeration fails closed."""
    stream = b"BT /F1 12 Tf 50 700 Td (Valid text) Tj ET"
    raw = bytearray(
        pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Resources << /Font << /F1 4 0 R >> /XObject 6 0 R >> /Contents 5 0 R >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream",
                b"<< >>",
            ]
        )
    )
    _corrupt_xref_entry(raw, 6)
    return bytes(raw)


def generate_pdf_layout_drawn_image_xobject(*, corrupt_target: bool = False) -> bytes:
    """Valid text + drawn image page (``/Im1 6 0 R``); with ``corrupt_target=True``,
    object 6's xref offset is pointed past EOF to pin ``pdf_oxide 0.3.78``'s
    per-``Operator::Do`` tolerance."""
    raw = bytearray(
        generate_pdf_layout(
            b"BT /F1 12 Tf 50 700 Td (Valid text) Tj ET\nq 100 0 0 100 50 500 cm /Im1 Do Q",
            images=[LAYOUT_RED_1X1],
        )
    )
    if corrupt_target:
        _corrupt_xref_entry(raw, 6)
    return bytes(raw)


def generate_pdf_layout_null_second_page() -> bytes:
    """Two-page PDF where page 0 is valid text and page 1 resolves to ``null``."""
    stream = b"BT /F1 12 Tf 50 700 Td (Page zero succeeds) Tj ET"
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> "
            b"/MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream",
            b"null",
        ]
    )


def generate_pdf_layout_count_exceeds_kids() -> bytes:
    """Page tree declaring ``/Count 2`` while ``/Kids`` carries only page 0."""
    stream = b"BT /F1 12 Tf 50 700 Td (Page zero succeeds) Tj ET"
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> "
            b"/MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream",
        ]
    )


def generate_pdf_layout_missing_mediabox() -> bytes:
    """One-page PDF whose page dictionary omits ``/MediaBox``."""
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R >>",
        ]
    )


def generate_pdf_layout_dangling_mediabox() -> bytes:
    """One-page PDF whose ``/MediaBox`` points to an undefined object ``9 0 R``."""
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox 9 0 R >>",
        ]
    )


def generate_pdf_layout_partial_contents_array() -> bytes:
    """``/Contents [4 0 R 5 0 R]`` where object 4 is healthy text and object 5
    is a broken ``/FlateDecode`` stream: pins ``pdf_oxide 0.3.78``'s
    array-member skip tolerance in ``cached_page_content``."""
    first = b"BT /F1 12 Tf 50 700 Td (First part) Tj ET"
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 6 0 R >> >> /Contents [4 0 R 5 0 R] >>",
            f"<< /Length {len(first)} >>\nstream\n".encode("ascii") + first + b"\nendstream",
            b"<< /Length 8 /Filter /FlateDecode >>\nstream\nGARBAGE!\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ]
    )


def generate_pdf_layout_mediabox_dangling_element() -> bytes:
    """``/MediaBox [0 0 612 8 0 R]`` with object 8 absent on a text-bearing
    page: pins ``pdf_oxide 0.3.78``'s element-level coercion to ``0.0``, which
    collapses the extent to degenerate ``geometry=None``."""
    text = b"BT /F1 12 Tf 50 700 Td (Present content) Tj ET"
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 8 0 R] "
            b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
            f"<< /Length {len(text)} >>\nstream\n".encode("ascii") + text + b"\nendstream",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ]
    )


def generate_pdf_layout_dangling_cropbox() -> bytes:
    """Text-bearing page with ``/CropBox 9 0 R`` pointing to an undefined
    object: pins ``pdf_oxide 0.3.78``'s fallback to ``/MediaBox`` with
    ``crop=None``."""
    return generate_pdf_layout(
        b"BT /F1 12 Tf 50 700 Td (Cropped text) Tj ET",
        cropbox="9 0 R",
    )


def generate_pdf_layout_dangling_resources() -> bytes:
    """Text-bearing page with ``/Resources 99 0 R`` pointing to an undefined
    object: pins ``pdf_oxide 0.3.78``'s fallback to default font metrics."""
    text = b"BT /F1 12 Tf 50 700 Td (Valid text) Tj ET"
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources 99 0 R /Contents 4 0 R >>",
            f"<< /Length {len(text)} >>\nstream\n".encode("ascii") + text + b"\nendstream",
        ]
    )


# --- the page-tables fixtures (standalone, on demand) -----------------------


def generate_pdf_table_ruled(rotate: int | None = None, cropbox: str | None = None) -> bytes:
    """Ruled 2×2 intersection grid: verticals x ∈ {100, 300, 500} spanning
    y 600..800, horizontals y ∈ {600, 700, 800} spanning x 100..500, one
    glyph per cell (A/B/C/D at (120,750)/(320,750)/(120,650)/(320,650)).
    The engine's cells are the ruling rectangles — A (100,700,200,100) etc.
    at rotation 0 — so the render-anchored oracle checks the cell edges
    against the rendered ruling positions. The top rule rides 8pt above the
    792pt page (y=800): the cells' boxes are unclipped."""
    content = (
        b"0.5 w 100 600 m 100 800 l S\n"
        b"0.5 w 300 600 m 300 800 l S\n"
        b"0.5 w 500 600 m 500 800 l S\n"
        b"0.5 w 100 600 m 500 600 l S\n"
        b"0.5 w 100 700 m 500 700 l S\n"
        b"0.5 w 100 800 m 500 800 l S\n"
        b"BT /F1 12 Tf 120 750 Td (A) Tj ET\n"
        b"BT /F1 12 Tf 320 750 Td (B) Tj ET\n"
        b"BT /F1 12 Tf 120 650 Td (C) Tj ET\n"
        b"BT /F1 12 Tf 320 650 Td (D) Tj ET"
    )
    return generate_pdf_layout(content, rotate=rotate, cropbox=cropbox)


def generate_pdf_table_symmetric(rotate: int | None = None) -> bytes:
    """180-symmetric ruled 2×2: the grid centered on (306, 396) is invariant
    under (x, y) → (612−x, 792−y), so on /Rotate 180 the detector does find
    a grid — with every cell's text 180°-swapped (r0c0 = "D" where the raw
    top-left cell held "A"). Verifies that the refusal is a content-frame
    invariant rather than an empty-table coincidence. At rotation 0 it serves
    with the upright cells."""
    content = (
        b"0.5 w 206 346 m 206 446 l S\n"
        b"0.5 w 306 346 m 306 446 l S\n"
        b"0.5 w 406 346 m 406 446 l S\n"
        b"0.5 w 206 346 m 406 346 l S\n"
        b"0.5 w 206 396 m 406 396 l S\n"
        b"0.5 w 206 446 m 406 446 l S\n"
        b"BT /F1 12 Tf 220 420 Td (A) Tj ET\n"
        b"BT /F1 12 Tf 320 420 Td (B) Tj ET\n"
        b"BT /F1 12 Tf 220 370 Td (C) Tj ET\n"
        b"BT /F1 12 Tf 320 370 Td (D) Tj ET"
    )
    return generate_pdf_layout(content, rotate=rotate)


def generate_pdf_table_sideways_ruled(rotate: int) -> bytes:
    """Sideways (rotated-Tm) text inside a ruled 2×2: the
    90/270-with-rulings-and-mapped-spans class where the detector's text
    and ruling inputs share no frame (0 tables detected)."""
    content = (
        b"0.5 w 100 600 m 100 800 l S\n"
        b"0.5 w 300 600 m 300 800 l S\n"
        b"0.5 w 500 600 m 500 800 l S\n"
        b"0.5 w 100 600 m 500 600 l S\n"
        b"0.5 w 100 700 m 500 700 l S\n"
        b"0.5 w 100 800 m 500 800 l S\n"
        b"BT /F1 12 Tf 0 1 -1 0 130 610 Tm (A) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 330 610 Tm (B) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 130 710 Tm (C) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 330 710 Tm (D) Tj ET"
    )
    return generate_pdf_layout(content, rotate=rotate)


def generate_pdf_table_text_only(rotate: int | None = None) -> bytes:
    """Text-only 4×2 table: two x-columns (100/300), four baselines
    (700/650/600/550), no rulings anywhere — exercises text-branch
    detection (span-union cells)."""
    content = (
        b"BT /F1 12 Tf 100 700 Td (Region) Tj ET\n"
        b"BT /F1 12 Tf 300 700 Td (Value) Tj ET\n"
        b"BT /F1 12 Tf 100 650 Td (North) Tj ET\n"
        b"BT /F1 12 Tf 300 650 Td (120) Tj ET\n"
        b"BT /F1 12 Tf 100 600 Td (South) Tj ET\n"
        b"BT /F1 12 Tf 300 600 Td (340) Tj ET\n"
        b"BT /F1 12 Tf 100 550 Td (East) Tj ET\n"
        b"BT /F1 12 Tf 300 550 Td (560) Tj ET"
    )
    return generate_pdf_layout(content, rotate=rotate)


def generate_pdf_table_text_only_rot180() -> bytes:
    """The text-only 4×2 on /Rotate 180 (the same fixture bytes at
    rotate=180 — measured out.txt): the A12 SERVED 180 class — a pathless
    page whose every span is engine-mapped (`page_rotation_applied ==
    180`), so the detector DOES find the grid — one table, every cell's
    bbox the span's own (cell bbox == span bbox, measured), served
    through unmap→forward."""
    return generate_pdf_table_text_only(rotate=180)


def generate_pdf_table_sideways_text_only(rotate: int) -> bytes:
    """The A12 served class: a pathless page whose every span is drawn
    with `Tm [0 1 -1 0 x y]` — engine-mapped on a 90/270 page
    (`page_rotation_applied == rotation`). Measured (out3): at 270 the
    detector finds a 4×4 grid with None-padded cells (the unmap→forward
    goldens); at 90 it finds NOTHING (the detector's sideways limit —
    served empty, refused false)."""
    content = (
        b"BT /F1 12 Tf 0 1 -1 0 100 700 Tm (Region) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 300 700 Tm (Value) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 100 650 Tm (North) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 300 650 Tm (120) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 100 600 Tm (South) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 300 600 Tm (340) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 100 550 Tm (East) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 300 550 Tm (560) Tj ET"
    )
    return generate_pdf_layout(content, rotate=rotate)


def generate_pdf_table_mixed_spans(rotate: int) -> bytes:
    """The A12 mixed-span refusal class: a pathless page whose spans MIX
    engine-mapped (sideways) and raw (upright) runs — the detector would
    compare two text frames; the fail-closed refusal."""
    content = (
        b"BT /F1 12 Tf 100 700 Td (up) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 300 650 Tm (side) Tj ET\n"
        b"BT /F1 12 Tf 100 600 Td (raw) Tj ET\n"
        b"BT /F1 12 Tf 0 1 -1 0 300 550 Tm (flip) Tj ET"
    )
    return generate_pdf_layout(content, rotate=rotate)


def generate_pdf_table_stack_disjoint() -> bytes:
    """Two ruled grids stacked with disjoint x-ranges and a 20pt y gap:
    exercises the vertical merge path — one merged table whose rows are
    bottom-group-first, every cell a ruling-rect box."""
    content = (
        b"0.5 w 100 600 m 100 800 l S\n"
        b"0.5 w 200 600 m 200 800 l S\n"
        b"0.5 w 300 600 m 300 800 l S\n"
        b"0.5 w 100 600 m 300 600 l S\n"
        b"0.5 w 100 700 m 300 700 l S\n"
        b"0.5 w 100 800 m 300 800 l S\n"
        b"BT /F1 12 Tf 120 750 Td (T1) Tj ET\n"
        b"BT /F1 12 Tf 220 750 Td (T2) Tj ET\n"
        b"BT /F1 12 Tf 120 650 Td (T3) Tj ET\n"
        b"BT /F1 12 Tf 220 650 Td (T4) Tj ET\n"
        b"0.5 w 350 380 m 350 580 l S\n"
        b"0.5 w 450 380 m 450 580 l S\n"
        b"0.5 w 550 380 m 550 580 l S\n"
        b"0.5 w 350 380 m 550 380 l S\n"
        b"0.5 w 350 480 m 550 480 l S\n"
        b"0.5 w 350 580 m 550 580 l S\n"
        b"BT /F1 12 Tf 370 530 Td (B1) Tj ET\n"
        b"BT /F1 12 Tf 470 530 Td (B2) Tj ET\n"
        b"BT /F1 12 Tf 370 430 Td (B3) Tj ET\n"
        b"BT /F1 12 Tf 470 430 Td (B4) Tj ET"
    )
    return generate_pdf_layout(content)


def generate_pdf_table_cluster_shared_x() -> bytes:
    """Two ruled grids stacked with shared x and a 20pt gap, the bottom one
    3-column: exercises the cluster path — one table, top-group-first,
    has_header True (the cluster branch's second header source), bbox equal
    to the cluster's line-extent × row-extent, and the 2-col group padded
    with `"" None` cells."""
    content = (
        b"0.5 w 100 600 m 100 800 l S\n"
        b"0.5 w 300 600 m 300 800 l S\n"
        b"0.5 w 500 600 m 500 800 l S\n"
        b"0.5 w 100 600 m 500 600 l S\n"
        b"0.5 w 100 800 m 500 800 l S\n"
        b"BT /F1 12 Tf 120 700 Td (T1) Tj ET\n"
        b"BT /F1 12 Tf 320 700 Td (T2) Tj ET\n"
        b"0.5 w 100 380 m 100 580 l S\n"
        b"0.5 w 233 380 m 233 580 l S\n"
        b"0.5 w 366 380 m 366 580 l S\n"
        b"0.5 w 500 380 m 500 580 l S\n"
        b"0.5 w 100 380 m 500 380 l S\n"
        b"0.5 w 100 580 m 500 580 l S\n"
        b"BT /F1 12 Tf 120 480 Td (B1) Tj ET\n"
        b"BT /F1 12 Tf 250 480 Td (B2) Tj ET\n"
        b"BT /F1 12 Tf 380 480 Td (B3) Tj ET"
    )
    return generate_pdf_layout(content)


def generate_pdf_table_crop_survivor() -> bytes:
    """The crop survivor (measured out2): the ruled 2×2 under the
    [110 550 550 800] crop — the grid survives with cell boxes that lie
    OUTSIDE the visible box (cell A's x=100 < the crop's left edge 110),
    returned unclipped."""
    return generate_pdf_table_ruled(cropbox="[110 550 550 800]")


def generate_pdf_table_crop_vanished() -> bytes:
    """The crop vanish variant (measured out2): the ruled 2×2 under the
    [150 600 550 800] crop — the TEXT side is crop-filtered (the 2pt
    law), the left column's text is dropped, and the table VANISHES:
    `tables: []`, `tables_refused` false."""
    return generate_pdf_table_ruled(cropbox="[150 600 550 800]")


def generate_pdf_table_prose() -> bytes:
    """Plain prose (measured out3): three full-width lines — no table."""
    content = (
        b"BT /F1 12 Tf 72 700 Td (It was a dark and stormy night; the rain fell) Tj ET\n"
        b"BT /F1 12 Tf 72 682 Td (over the plain, and the waves dashed against the rocks.) Tj ET\n"
        b"BT /F1 12 Tf 72 664 Td (The captain stood at the rail and watched the sea.) Tj ET"
    )
    return generate_pdf_layout(content)


def _ruled_grid_ops(
    x: float,
    y: float,
    rows: int,
    cols: int,
    cell_width: float,
    cell_height: float,
    texts: list[str],
    *,
    font_size: int = 12,
) -> list[str]:
    """One ruled grid's content operators: `rows` × `cols` ruling
    rectangles at (`x`, `y`), one cell text per cell in reading order
    (row-major, already PDF-escaped by the caller)."""
    right = x + cols * cell_width
    top = y + rows * cell_height
    ops = [
        f"0.5 w {x + column * cell_width} {y} m {x + column * cell_width} {top} l S"
        for column in range(cols + 1)
    ]
    ops.extend(
        f"0.5 w {x} {y + row * cell_height} m {right} {y + row * cell_height} l S"
        for row in range(rows + 1)
    )
    ops.extend(
        f"BT /F1 {font_size} Tf {x + (index % cols) * cell_width + 10}"
        f" {y + (index // cols) * cell_height + 20} Td ({text}) Tj ET"
        for index, text in enumerate(texts)
    )
    return ops


def generate_pdf_table_grid(rows: int, cols: int) -> bytes:
    """One ruled `rows` × `cols` grid of 100×50pt rectangles at (100, 500),
    one glyph `r{row}c{col}` per cell: the table repr fixtures' many-rows /
    many-cells page. The engine's own measured grid limits are `rows` ≤ 4
    and `rows × cols` ≤ 8 — a larger grid is detected as no table at all."""
    texts = [f"r{row}c{col}" for row in range(rows) for col in range(cols)]
    return generate_pdf_layout(
        "\n".join(_ruled_grid_ops(100, 500, rows, cols, 100, 50, texts)).encode("ascii")
    )


def generate_pdf_table_long_cell() -> bytes:
    """A 2×2 ruled grid of 290×60pt cells at (100, 500), the first holding a
    130-character text drawn at 4pt: the measured shape that keeps the grid
    detected while a cell's text crosses the repr preview (a 12pt text that
    wide overruns its cell and the engine drops the whole grid)."""
    texts = [_pdf_literal("abcdefghij" * 13)] + ["x", "x", "x"]
    return generate_pdf_layout(
        "\n".join(
            _ruled_grid_ops(100, 500, 2, 2, 290, 60, texts, font_size=4)
        ).encode("ascii")
    )


def generate_pdf_tables_quad() -> bytes:
    """Four 2×2 ruled grids on one page, cascaded diagonally (60×40pt
    cells at x ∈ {40, 320}, y ∈ {660, 500, 340, 180}): the measured shape
    the engine serves as FOUR tables — grids sharing a row band merge into
    one wider table, and three or more grid rows stop detection entirely.
    The per-page `tables` list repr fixture."""
    ops: list[str] = []
    for index, (x, y) in enumerate([(40, 660), (320, 500), (40, 340), (320, 180)]):
        texts = [f"g{index}r{row}c{col}" for row in range(2) for col in range(2)]
        ops.extend(_ruled_grid_ops(x, y, 2, 2, 60, 40, texts))
    return generate_pdf_layout("\n".join(ops).encode("ascii"))


def generate_pdf_table_toc() -> bytes:
    """A TOC with INLINE dot leaders (measured out3): one span per entry
    (single-column) — the detector-limit pin. The measured boundary,
    stated in the test's docstring: a TWO-column TOC shape (title + page
    number spans) IS detected as a table by the same engine (out3) —
    these filters are heuristics; the FIXTURE BYTES are pinned."""
    content = (
        b"BT /F1 18 Tf 72 720 Td (Contents) Tj ET\n"
        b"BT /F1 12 Tf 72 680 Td (Introduction . . . . . . . . . . . . 1) Tj ET\n"
        b"BT /F1 12 Tf 72 656 Td (Methods and materials . . . . . . . . . . . . 9) Tj ET\n"
        b"BT /F1 12 Tf 72 632 Td (Results of the study . . . . . . . . . . . . 17) Tj ET"
    )
    return generate_pdf_layout(content)


def generate_pdf_table_multi() -> bytes:
    """Two ruled grids stacked far apart (disjoint x, a 100pt y gap —
    past the merge's reach; measured out4): TWO tables, in the engine's
    own order (the BOTTOM grid first)."""
    content = (
        b"0.5 w 100 600 m 100 800 l S\n"
        b"0.5 w 200 600 m 200 800 l S\n"
        b"0.5 w 300 600 m 300 800 l S\n"
        b"0.5 w 100 600 m 300 600 l S\n"
        b"0.5 w 100 700 m 300 700 l S\n"
        b"0.5 w 100 800 m 300 800 l S\n"
        b"BT /F1 12 Tf 120 750 Td (T1) Tj ET\n"
        b"BT /F1 12 Tf 220 750 Td (T2) Tj ET\n"
        b"BT /F1 12 Tf 120 650 Td (T3) Tj ET\n"
        b"BT /F1 12 Tf 220 650 Td (T4) Tj ET\n"
        b"0.5 w 350 300 m 350 500 l S\n"
        b"0.5 w 450 300 m 450 500 l S\n"
        b"0.5 w 550 300 m 550 500 l S\n"
        b"0.5 w 350 300 m 550 300 l S\n"
        b"0.5 w 350 400 m 550 400 l S\n"
        b"0.5 w 350 500 m 550 500 l S\n"
        b"BT /F1 12 Tf 370 450 Td (B1) Tj ET\n"
        b"BT /F1 12 Tf 470 450 Td (B2) Tj ET\n"
        b"BT /F1 12 Tf 370 350 Td (B3) Tj ET\n"
        b"BT /F1 12 Tf 470 350 Td (B4) Tj ET"
    )
    return generate_pdf_layout(content)


def generate_pdf_table_cap() -> bytes:
    """The A6 cap fixture: 751 verticals + 751 horizontals = 1502 table
    primitives — one past the markdown lane's MAX_TABLE_EDGES bail-out.
    Detection is skipped: `tables: []`, `tables_refused` true (at
    rotation 0 — the reading rule that distinguishes the cap from the
    frame refusals)."""
    rules = []
    for i in range(751):
        x = 100.0 + i * 0.5
        rules.append(f"0.5 w {x} 600 m {x} 800 l S".encode("ascii"))
    for i in range(751):
        y = 600.0 + i * 0.25
        rules.append(f"0.5 w 100 {y} m 500 {y} l S".encode("ascii"))
    return generate_pdf_layout(b"\n".join(rules))


def generate_pdf_table_pages(count: int) -> bytes:
    """`count` pages, each carrying the ruled 2×2 grid (the rot-0
    intersection fixture's content): the GIL heartbeat cell's fixture —
    the tables marshalling is O(pages) entries + O(pages × tables ×
    cells) nested construction post-detach, so the op must be several
    heartbeat ticks long (the sibling cells' methodology). Not committed
    to the corpus; built on demand."""
    # Object layout: catalog 1, pages 2, font 3, then per page a page
    # dict (4 + 2i) and its content stream (5 + 2i).
    kids = " ".join(f"{4 + page * 2} 0 R" for page in range(count))
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids}] /Count {count} >>".encode("ascii"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    body = b"\n".join(
        [
            b"0.5 w 100 600 m 100 800 l S",
            b"0.5 w 300 600 m 300 800 l S",
            b"0.5 w 500 600 m 500 800 l S",
            b"0.5 w 100 600 m 500 600 l S",
            b"0.5 w 100 700 m 500 700 l S",
            b"0.5 w 100 800 m 500 800 l S",
            b"BT /F1 12 Tf 120 750 Td (A) Tj ET",
            b"BT /F1 12 Tf 320 750 Td (B) Tj ET",
            b"BT /F1 12 Tf 120 650 Td (C) Tj ET",
            b"BT /F1 12 Tf 320 650 Td (D) Tj ET",
        ]
    )
    for page in range(count):
        objects.append(
            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >>"
            f" /MediaBox [0 0 612 792] /Contents {5 + page * 2} 0 R >>".encode("ascii")
        )
        objects.append(
            f"<< /Length {len(body)} >>\nstream\n".encode("ascii") + body + b"\nendstream"
        )
    return pdf_from_objects(objects)


# --- the office geometry fixtures (standalone, on demand: the same
# --- generate_pdf_big precedent — none of them carries conversion content
# --- the matrix's sweeps need, and the committed corpora stay unpinned to
# --- them) --------------------------------------------------------------

_DOCX_PGSZ = '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr>'
_DOCX_MARGINS_ONLY = (
    '<w:sectPr><w:pgMar w:top="1440" w:bottom="1440" w:left="1800" w:right="1800"/></w:sectPr>'
)


def _docx_with_sectpr(sectpr: str) -> bytes:
    """generate_docx's container with the body's trailing `<w:sectPr>`
    spelled by the fixture (the office geometry lane's raw-layer
    fixtures)."""
    body = "".join(_docx_paragraph(paragraph) for paragraph in DOCX_PARAGRAPHS)
    document = (
        _XML_DECL
        + f'<w:document xmlns:w="{_W_NS}"><w:body>{body}{sectpr}</w:body></w:document>\n'
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", DOCX_CONTENT_TYPES.encode("utf-8")),
            ("_rels/.rels", DOCX_RELS.encode("utf-8")),
            ("word/document.xml", document.encode("utf-8")),
        ]
    )


def generate_docx_pgsz() -> bytes:
    """A pgSz-bearing docx (Letter, 12240×15840 twips): the geometry
    probe's Some(612.0, 792.0) exact golden."""
    return _docx_with_sectpr(_DOCX_PGSZ)


def generate_docx_margins_only() -> bytes:
    """A margins-only sectPr (no `<w:pgSz>`): the raw-layer amendment's
    own pinning fixture — the geometry probe must answer None, where the
    to_ir() path would fabricate Letter."""
    return _docx_with_sectpr(_DOCX_MARGINS_ONLY)


def generate_pptx_sldsz() -> bytes:
    """generate_pptx_rich's deck with a declared slide size
    (12192000×6858000 EMU): the geometry probe's Some(960.0, 540.0)
    exact golden (EMU ÷ 12700.0 in float)."""
    with zipfile.ZipFile(io.BytesIO(generate_pptx_rich())) as archive:
        entries = [(item.filename, archive.read(item.filename)) for item in archive.infolist()]
    rewritten = []
    for name, data in entries:
        if name == "ppt/presentation.xml":
            text = data.decode("utf-8")
            marker = "</p:sldIdLst>"
            text = text.replace(
                marker,
                marker + '<p:sldSz cx="12192000" cy="6858000"/>',
            )
            data = text.encode("utf-8")
        rewritten.append((name, data))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in rewritten:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
    return buffer.getvalue()


def generate_pptx_empty() -> bytes:
    """A deck whose slide list is empty and which carries no slide parts:
    the zero-slide shape (geometry answer: the empty list), if the
    engine's parser accepts it."""
    presentation = (
        _XML_DECL
        + f'<p:presentation xmlns:p="{_P_NS}" xmlns:r="{_DOC_NS}">'
        "<p:sldIdLst/></p:presentation>"
    )
    content_types = (
        _XML_DECL
        + f'<Types xmlns="{_CT_NS}">'
        + _CT_RELS
        + _CT_XML
        + _CT_PPTX_MAIN
        + "</Types>"
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("ppt/presentation.xml").encode("utf-8")),
            ("ppt/presentation.xml", presentation.encode("utf-8")),
        ]
    )


def generate_xlsx_chart() -> bytes:
    """generate_xlsx's workbook plus one `xl/charts/chart1.xml` part
    carrying chart text: the IR gains a "Charts" section for it (the
    converter's worksheet+Charts count) while the geometry probe's
    length law stays the RAW worksheet count — the fixture that pins the
    two counts apart."""
    chart = (
        _XML_DECL
        + '<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart"'
        + ' xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        + "<c:chart><c:title><c:tx><c:rich><a:p><a:r><a:t>Units per quarter"
        + "</a:t></a:r></a:p></c:rich></c:tx></c:title>"
        + '<c:plotArea><c:barChart><c:ser><c:tx><c:v>Series name</c:v></c:tx>'
        + '<c:cat><c:strRef><c:strCache><c:pt idx="0"><c:v>Q1</c:v></c:pt>'
        + "</c:strCache></c:strRef></c:cat></c:ser></c:barChart></c:plotArea>"
        + "</c:chart></c:chartSpace>"
    )
    with zipfile.ZipFile(io.BytesIO(generate_xlsx())) as archive:
        entries = [(item.filename, archive.read(item.filename)) for item in archive.infolist()]
    return _zip_bytes(entries + [("xl/charts/chart1.xml", chart.encode("utf-8"))])


# --- the registry ------------------------------------------------------------
#
# The corpus's five documents ride along (same bytes, no duplication) so the
# engine matrix covers every format the suite can build; the rich variants
# add the structural depth the gates need. Markdown is deliberately absent:
# it is already ir, not an engine format. The OOXML alias containers
# (docm_rich/xlsm/ppsx_rich: the [Content_Types].xml rewrites above) are
# fixture-covered: the engines convert them as their base kinds, resolved
# under the base names. xlsb is deliberately not among them: its sheets
# are BIFF12 .bin streams, not worksheet XML, so genuine xlsb content is
# refused (the name routes the Excel kind, vocabulary sugar only; the
# refusal is pinned in the engines suite). The remaining vocabulary gap is
# the legacy MS-binary trio (doc/xls/ppt): OLE compound files are not
# hand-generatable without an Office writer, so no fixture pins them:
# their coverage rests on the crate-side routing-table test
# (src/documents_impl/tests/conversion.rs) and the mutation lane's typed-error contract,
# and docs/documents.md discloses them as uncovered.
#
# The engines kinds' content oracle: EXPECTED_TEXT began as the five-document
# corpus's extraction oracle; the matrix's own kinds (no stdlib reader, no
# extract()) join it here as pure content oracles: the lines every
# conversion must carry. oracle_lines reads EXPECTED_TEXT first, so these
# entries gate the kinds through the existing matrix with no test-file
# edits. The update sits here, after the RICH_* vocabulary the lines cite.

EXPECTED_TEXT.update(
    {
        "ods_rich": "\n".join((*RICH_TABLE_HEADER, *RICH_TABLE_ROW, *RICH_TABLE_ROW2)),
        "odp_rich": "\n".join((SLIDE1_TITLE, *SLIDE1_BODY, SLIDE2_TITLE)),
        "epub_rich": "\n".join(
            (RICH_H1, RICH_H2, RICH_LINK_SENTENCE, *RICH_LIST_FLAT, RICH_LIST_NESTED)
        ),
    }
)

# --- the .msg (MS-OXMSG / CFB v3) fixture builder ------------------------------------
#
# The corpus's one `.msg` builder: a stdlib-only, byte-deterministic CFB v3
# writer (no third-party container library, no clock: every timestamp in the
# header, the directory entries, and the property values is pinned), plus the
# MS-OXMSG property-table and sub-storage shapes on top of it. Shared by the
# stub-parity tests here and the Python integration/resource suites.
#
# Why hand-rolled rather than a container library: the alternatives a reader
# would reach for are Python `olefile` / `compoundfiles` (new third-party dev
# dependencies for tests that must stay installable offline, and neither pins
# timestamps or lets the test choose DIFAT placement) and the `cfb` crate the
# Rust side already uses (not reachable from this process). The writer is
# ~300 lines, lives only here, and is proven against the reader in both
# directions: the fixtures round-trip through the Rust parser, and
# `test_the_msg_fixture_builds_byte_identical_containers` pins the bytes.

_CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_CFB_SECTOR = 512
_CFB_MINI_SECTOR = 64
_CFB_MINI_CUTOFF = 4096
_CFB_END_OF_CHAIN = 0xFFFFFFFE
_CFB_FREE_SECTOR = 0xFFFFFFFF
_CFB_FAT_SECTOR = 0xFFFFFFFD
_CFB_DIFAT_SECTOR = 0xFFFFFFFC
_CFB_NO_STREAM = 0xFFFFFFFF
_CFB_HEADER_LEN = 512
_CFB_ENTRY_LEN = 128
_CFB_NAME_UNITS = 31
_CFB_DIFAT_SLOTS = 109
_CFB_DIFAT_LINKS = _CFB_SECTOR // 4 - 1

_CFB_ROOT_ENTRY = 5
_CFB_STORAGE_ENTRY = 1
_CFB_STREAM_ENTRY = 2

_MSG_READABLE_WRITABLE = 0x2 | 0x4
_MSG_PT_I4 = 0x0003
_MSG_PT_STRING8 = 0x001E
_MSG_PT_STRING = 0x001F
_MSG_PT_TIME = 0x0040
_MSG_PT_BINARY = 0x0102
_MSG_PT_OBJECT = 0x000D
_MSG_ROOT_HEADER_LEN = 32
_MSG_OBJECT_HEADER_LEN = 8
_MSG_EMBEDDED_HEADER_LEN = 24


class _ShortChainStream:
    """Stream bytes whose directory entry declares the full length while the
    FAT chain allocates only the first sector: a reader that opens the stream
    fails or comes up short, but every metadata-only reader still reports
    ``len(data)`` as the declared size. Used to prove a payload is never
    read."""

    __slots__ = ("allocated", "data")

    def __init__(self, data: bytes) -> None:
        if len(data) < _CFB_MINI_CUTOFF:
            raise ValueError("a short chain needs a regular (non-mini) stream")
        self.data = data
        self.allocated = _CFB_SECTOR


def _cfb_name_order(name: str) -> tuple[int, bytes]:
    """MS-CFB's shortlex name order: UTF-16 code-unit length first, then the
    upper-cased units. Fixture names are ASCII, so ``str.upper`` is the
    directory's own case folding for them."""
    return (len(name.encode("utf-16-le")) // 2, name.upper().encode("utf-16-le"))


def _cfb_directory_entry(
    name: str,
    entry_type: int,
    *,
    left: int = _CFB_NO_STREAM,
    right: int = _CFB_NO_STREAM,
    child: int = _CFB_NO_STREAM,
    start: int = _CFB_END_OF_CHAIN,
    size: int = 0,
) -> bytes:
    """One 128-byte [MS-CFB] 2.6.1 directory entry, timestamps pinned to zero."""
    encoded = name.encode("utf-16-le")
    if len(encoded) > _CFB_NAME_UNITS * 2:
        raise ValueError(f"CFB object name too long: {name!r}")
    entry = bytearray(_CFB_ENTRY_LEN)
    entry[: len(encoded)] = encoded
    struct.pack_into("<H", entry, 64, len(encoded) + 2)
    entry[66] = entry_type
    entry[67] = 1  # black, the tree colour a reader ignores but a writer sets
    struct.pack_into("<III", entry, 68, left, right, child)
    struct.pack_into("<I", entry, 116, start)
    struct.pack_into("<Q", entry, 120, size)
    return bytes(entry)


def _cfb_container(tree: dict[str, object]) -> bytes:
    """Assemble a CFB v3 container. ``tree`` maps a root-level name to stream
    bytes or to a nested dict (a storage); streams under the mini-stream
    cutoff live in the mini stream, as the spec requires."""
    nodes: list[dict[str, object]] = [
        {
            "name": "Root Entry",
            "type": _CFB_ROOT_ENTRY,
            "children": [],
            "data": None,
        }
    ]

    def add(name: str, value: object, parent: int) -> None:
        node_id = len(nodes)
        if isinstance(value, dict):
            nodes.append(
                {"name": name, "type": _CFB_STORAGE_ENTRY, "children": [], "data": None}
            )
            nodes[parent]["children"].append(node_id)
            for child_name, child_value in value.items():
                add(child_name, child_value, node_id)
        elif isinstance(value, _ShortChainStream):
            nodes.append(
                {
                    "name": name,
                    "type": _CFB_STREAM_ENTRY,
                    "children": [],
                    "data": value.data,
                    "allocated": value.allocated,
                }
            )
            nodes[parent]["children"].append(node_id)
        else:
            data = bytes(value)
            nodes.append(
                {
                    "name": name,
                    "type": _CFB_STREAM_ENTRY,
                    "children": [],
                    "data": data,
                    "allocated": len(data),
                }
            )
            nodes[parent]["children"].append(node_id)

    for root_name, root_value in tree.items():
        add(root_name, root_value, 0)

    # Each storage's children form a binary search tree over the MS-CFB name
    # order; a balanced tree keeps every lookup short.
    def link(ids: list[int]) -> int:
        if not ids:
            return _CFB_NO_STREAM
        middle = len(ids) // 2
        left = link(ids[:middle])
        right = link(ids[middle + 1 :])
        nodes[ids[middle]]["left"] = left
        nodes[ids[middle]]["right"] = right
        return ids[middle]

    for node in nodes:
        node["left"] = _CFB_NO_STREAM
        node["right"] = _CFB_NO_STREAM
        node["child"] = _CFB_NO_STREAM
        node["start"] = _CFB_END_OF_CHAIN
        node["size"] = 0
    for node in nodes:
        children = sorted(
            node["children"], key=lambda node_id: _cfb_name_order(nodes[node_id]["name"])
        )
        node["child"] = link(children)

    # Allocate the mini stream first: every stream under the cutoff becomes a
    # chain of 64-byte mini sectors inside the root entry's stream.
    mini_stream = bytearray()
    minifat: list[int] = []
    regular: list[tuple[int, int]] = []  # (node id, page count)
    for node_id, node in enumerate(nodes):
        data = node["data"]
        if data is None:
            continue
        node["size"] = len(data)
        if len(data) >= _CFB_MINI_CUTOFF:
            regular.append((node_id, (node["allocated"] + _CFB_SECTOR - 1) // _CFB_SECTOR))
            continue
        count = (len(data) + _CFB_MINI_SECTOR - 1) // _CFB_MINI_SECTOR
        start = len(minifat)
        minifat.extend(
            start + index + 1 if index + 1 < count else _CFB_END_OF_CHAIN
            for index in range(count)
        )
        node["start"] = start if count else _CFB_END_OF_CHAIN
        mini_stream += data + b"\0" * (count * _CFB_MINI_SECTOR - len(data))

    entries_per_page = _CFB_SECTOR // _CFB_ENTRY_LEN
    directory_pages = (len(nodes) + entries_per_page - 1) // entries_per_page
    minifat_bytes = 4 * len(minifat)
    minifat_pages = (minifat_bytes + _CFB_SECTOR - 1) // _CFB_SECTOR
    mini_pages = (len(mini_stream) + _CFB_SECTOR - 1) // _CFB_SECTOR
    regular_pages = sum(page_count for _, page_count in regular)

    # The FAT's own size feeds back into the sector count, and a FAT larger
    # than the header's 109-entry DIFAT window needs DIFAT sectors of its
    # own (127 more FAT sector ids each): iterate to the fixed point.
    fat_pages = 1
    difat_pages = 0
    while True:
        total = (
            fat_pages + difat_pages + directory_pages + minifat_pages + mini_pages + regular_pages
        )
        needed_fat = (total + _CFB_SECTOR // 4 - 1) // (_CFB_SECTOR // 4)
        excess = max(0, needed_fat - _CFB_DIFAT_SLOTS)
        needed_difat = (excess + _CFB_DIFAT_LINKS - 1) // _CFB_DIFAT_LINKS
        if (needed_fat, needed_difat) == (fat_pages, difat_pages):
            break
        fat_pages, difat_pages = needed_fat, needed_difat
    total_pages = (
        fat_pages + difat_pages + directory_pages + minifat_pages + mini_pages + regular_pages
    )

    fat = [_CFB_FREE_SECTOR] * (fat_pages * (_CFB_SECTOR // 4))

    def allocate(start: int, count: int) -> None:
        for index in range(count):
            fat[start + index] = _CFB_END_OF_CHAIN if index + 1 == count else start + index + 1

    for sector in range(fat_pages):
        fat[sector] = _CFB_FAT_SECTOR
    next_sector = fat_pages
    difat_start = next_sector
    for sector in range(difat_start, difat_start + difat_pages):
        fat[sector] = _CFB_DIFAT_SECTOR
    next_sector += difat_pages
    directory_start = next_sector
    allocate(directory_start, directory_pages)
    next_sector += directory_pages
    minifat_start = next_sector
    allocate(minifat_start, minifat_pages)
    next_sector += minifat_pages
    mini_start = next_sector
    allocate(mini_start, mini_pages)
    next_sector += mini_pages
    for node_id, page_count in regular:
        nodes[node_id]["start"] = next_sector
        allocate(next_sector, page_count)
        next_sector += page_count
    assert next_sector == total_pages

    root = nodes[0]
    root["start"] = mini_start if mini_pages else _CFB_END_OF_CHAIN
    root["size"] = len(mini_stream)

    # The DIFAT chain names every FAT sector beyond the header's 109-entry
    # window, 127 per sector with the next pointer in the last slot.
    difat_ids = list(range(_CFB_DIFAT_SLOTS, fat_pages))
    difat_sectors = bytearray(difat_pages * _CFB_SECTOR)
    for page in range(difat_pages):
        chunk = difat_ids[page * _CFB_DIFAT_LINKS : (page + 1) * _CFB_DIFAT_LINKS]
        chunk += [_CFB_FREE_SECTOR] * (_CFB_DIFAT_LINKS - len(chunk))
        offset = page * _CFB_SECTOR
        struct.pack_into(f"<{_CFB_DIFAT_LINKS}I", difat_sectors, offset, *chunk)
        following = difat_start + page + 1 if page + 1 < difat_pages else _CFB_END_OF_CHAIN
        struct.pack_into("<I", difat_sectors, offset + _CFB_DIFAT_LINKS * 4, following)

    header = bytearray(_CFB_HEADER_LEN)
    header[:8] = _CFB_MAGIC
    struct.pack_into("<HHHHH", header, 24, 0x003E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", header, 40, 0)  # v3 directories are chained, not counted
    struct.pack_into("<I", header, 44, fat_pages)
    struct.pack_into("<I", header, 48, directory_start)
    struct.pack_into("<I", header, 56, _CFB_MINI_CUTOFF)
    struct.pack_into("<I", header, 60, minifat_start if minifat_pages else _CFB_END_OF_CHAIN)
    struct.pack_into("<I", header, 64, minifat_pages)
    struct.pack_into("<I", header, 68, difat_start if difat_pages else _CFB_END_OF_CHAIN)
    struct.pack_into("<I", header, 72, difat_pages)
    struct.pack_into(
        f"<{_CFB_DIFAT_SLOTS}I",
        header,
        76,
        *(
            sector if sector < min(fat_pages, _CFB_DIFAT_SLOTS) else _CFB_FREE_SECTOR
            for sector in range(_CFB_DIFAT_SLOTS)
        ),
    )

    directory = bytearray(directory_pages * _CFB_SECTOR)
    for node_id, node in enumerate(nodes):
        entry = _cfb_directory_entry(
            node["name"],
            node["type"],
            left=node["left"],
            right=node["right"],
            child=node["child"],
            start=node["start"],
            size=node["size"],
        )
        directory[node_id * _CFB_ENTRY_LEN : (node_id + 1) * _CFB_ENTRY_LEN] = entry

    def pad_to_pages(data: bytes, count: int) -> bytes:
        return data + b"\0" * (count * _CFB_SECTOR - len(data))

    out = bytearray(header)
    out += b"".join(struct.pack("<I", value) for value in fat)
    out += difat_sectors
    out += directory
    out += pad_to_pages(b"".join(struct.pack("<I", value) for value in minifat), minifat_pages)
    out += pad_to_pages(bytes(mini_stream), mini_pages)
    for node_id, count in regular:
        out += pad_to_pages(nodes[node_id]["data"][: nodes[node_id]["allocated"]], count)
    assert len(out) == (total_pages + 1) * _CFB_SECTOR
    return bytes(out)


def _msg_property_tag(prop_id: int, prop_type: int) -> int:
    """The [MS-OXCDATA] 2.9 property tag: the property type in the low 16
    bits and the property id in the high 16, so a little-endian write puts
    the type on the wire first."""
    return (prop_id << 16) | prop_type


def _msg_substg_name(prop_id: int, prop_type: int) -> str:
    """The value stream's name ([MS-OXMSG] 2.1.3): the property tag's eight
    hex digits, the property id then its type."""
    return f"__substg1.0_{_msg_property_tag(prop_id, prop_type):08X}"


class MsgBuilder:
    """A deterministic `.msg` container: one MS-OXMSG property table (the
    32-byte root header, the 24-byte embedded-message header via
    :meth:`embedded`, or the 8-byte object header via :meth:`object`),
    its ``__substg1.0_<PPPP><TTTT>`` value streams, and any recipient,
    attachment, or raw sub-storage. Chaining is fluent; :meth:`build`
    returns the CFB v3 bytes with every timestamp pinned to zero."""

    def __init__(self, *, header_len: int = _MSG_ROOT_HEADER_LEN) -> None:
        self._header = bytearray(header_len)
        self._entries: list[tuple[int, int, bytes]] = []
        self._streams: dict[str, bytes | _ShortChainStream] = {}
        self._objects: list[tuple[str, MsgBuilder]] = []
        self._write_property_stream = True

    @classmethod
    def object(cls) -> MsgBuilder:
        """A recipient/attachment sub-storage's property table."""
        return cls(header_len=_MSG_OBJECT_HEADER_LEN)

    @classmethod
    def embedded(cls) -> MsgBuilder:
        """An embedded message container's property table: the 24-byte
        embedded header ([MS-OXMSG] 2.4.1.2)."""
        return cls(header_len=_MSG_EMBEDDED_HEADER_LEN)

    def declared_counts(self, recipients: int, attachments: int) -> MsgBuilder:
        struct.pack_into("<II", self._header, 16, recipients, attachments)
        return self

    def string(self, prop_id: int, text: str) -> MsgBuilder:
        return self._variable(prop_id, _MSG_PT_STRING, (text + "\0").encode("utf-16-le"))

    def string8(self, prop_id: int, data: bytes) -> MsgBuilder:
        return self._variable(prop_id, _MSG_PT_STRING8, data + b"\0")

    def binary(self, prop_id: int, data: bytes) -> MsgBuilder:
        return self._variable(prop_id, _MSG_PT_BINARY, data)

    def binary_with_short_chain(self, prop_id: int, data: bytes) -> MsgBuilder:
        """A binary property whose value stream DECLARES ``len(data)`` bytes
        while its FAT chain allocates only the first sector: the directory
        metadata and the global FAT stay valid, but a reader that opens the
        stream fails or comes up short. A call that still reports the
        declared size proves the stream was never read."""
        return self._variable(prop_id, _MSG_PT_BINARY, _ShortChainStream(data))

    def integer(self, prop_id: int, value: int) -> MsgBuilder:
        self._entries.append(
            (
                _msg_property_tag(prop_id, _MSG_PT_I4),
                _MSG_READABLE_WRITABLE,
                struct.pack("<I", value) + b"\0" * 4,
            )
        )
        return self

    def time(self, prop_id: int, ticks: int) -> MsgBuilder:
        self._entries.append(
            (
                _msg_property_tag(prop_id, _MSG_PT_TIME),
                _MSG_READABLE_WRITABLE,
                struct.pack("<Q", ticks),
            )
        )
        return self

    def raw_entry(
        self,
        prop_id: int,
        prop_type: int,
        value: bytes = b"",
        *,
        flags: int = _MSG_READABLE_WRITABLE,
    ) -> MsgBuilder:
        inline = value + b"\0" * (8 - len(value))
        self._entries.append((_msg_property_tag(prop_id, prop_type), flags, inline))
        return self

    def raw_stream(self, name: str, data: bytes) -> MsgBuilder:
        self._streams[name] = data
        return self

    def storage(self, name: str, table: MsgBuilder) -> MsgBuilder:
        """Embed a named sub-storage with its own table — a recipient, an
        attachment, or an embedded message's ``__substg1.0_3701000D``
        storage (which holds a whole nested message container)."""
        self._objects.append((name, table))
        return self

    def recipient(self, index: int, table: MsgBuilder) -> MsgBuilder:
        return self.storage(f"__recip_version1.0_#{index:08X}", table)

    def attachment(self, index: int, table: MsgBuilder) -> MsgBuilder:
        return self.storage(f"__attach_version1.0_#{index:08X}", table)

    def without_property_stream(self) -> MsgBuilder:
        """Omit the property stream: a sub-storage whose metadata is gone."""
        self._write_property_stream = False
        return self

    def _variable(
        self, prop_id: int, prop_type: int, data: bytes | _ShortChainStream
    ) -> MsgBuilder:
        tag = _msg_property_tag(prop_id, prop_type)
        # A variable-length entry's inline bytes are its Size then Reserved
        # ([MS-OXMSG] 2.4.2.2); Size counts the stream's bytes as written,
        # terminator included.
        size = len(data.data) if isinstance(data, _ShortChainStream) else len(data)
        self._entries.append((tag, _MSG_READABLE_WRITABLE, struct.pack("<II", size, 0)))
        self._streams[_msg_substg_name(prop_id, prop_type)] = data
        return self

    def _property_stream(self) -> bytes:
        table = bytearray(self._header)
        for tag, flags, value in self._entries:
            table += struct.pack("<II", tag, flags) + value
        return bytes(table)

    def _tree(self) -> dict[str, object]:
        tree: dict[str, object] = {}
        if self._write_property_stream:
            tree["__properties_version1.0"] = self._property_stream()
        tree.update(self._streams)
        for name, table in self._objects:
            tree[name] = table._tree()
        return tree

    def build(self) -> bytes:
        return _cfb_container(self._tree())


def generate_msg_structure() -> bytes:
    """The `.msg` structure fixture: a sender and To/Cc/Bcc recipients
    spanning the SMTP and X.500 spellings, both raw body parts, the
    submission and delivery times kept apart, and one by-value plus one
    depth-0 embedded attachment."""
    to = MsgBuilder.object()
    to.integer(0x0C15, 1).string(0x3001, "Bob").string(0x39FE, "bob@example.com")
    cc = MsgBuilder.object()
    cc.integer(0x0C15, 2)
    cc.string(0x3001, "Carol").string(0x3003, "/o=Contoso/cn=Carol").string(0x3002, "EX")
    bcc = MsgBuilder.object()
    bcc.integer(0x0C15, 3).string(0x39FE, "dave@example.com")
    attached = MsgBuilder.object()
    attached.integer(0x3705, 1)
    attached.string(0x3707, "quarterly.txt").string(0x370E, "text/plain")
    attached.string(0x3712, "part-1").binary(0x3701, b"attached payload")
    forwarded = MsgBuilder.embedded()
    forwarded.string(0x0037, "Forwarded subject").string(0x1000, "Forwarded body text.")
    embedded = MsgBuilder.object()
    embedded.integer(0x3705, 5).string(0x3707, "forwarded.msg")
    embedded.raw_entry(0x3701, _MSG_PT_OBJECT, struct.pack("<II", 0xFFFFFFFF, 1))
    embedded.storage("__substg1.0_3701000D", forwarded)
    return (
        MsgBuilder()
        .declared_counts(3, 2)
        .string(0x0037, f"Quarterly & <numbers> {_E_ACUTE}")
        .string(0x001A, "IPM.Note")
        .string(0x1035, "<quarterly@example.com>")
        .string(0x1042, "<earlier@example.com>")
        .time(0x0039, 134_411_343_950_000_000)
        .time(0x0E06, 134_411_344_000_000_000)
        .string(0x0042, "Alice & Bob")
        .string(0x5D02, "alice@example.com")
        .string(0x1000, "Plain body text.")
        .binary(0x1013, b"<p>HTML body</p>")
        .recipient(0, to)
        .recipient(1, cc)
        .recipient(2, bcc)
        .attachment(0, attached)
        .attachment(1, embedded)
        .build()
    )


def generate_msg_minimal() -> bytes:
    """The minimal `.msg` fuzz seed: subject, message class, message id,
    and a plain body, plus one recipient carrying a display name and an
    SMTP address."""
    recipient = MsgBuilder.object()
    recipient.integer(0x0C15, 1).string(0x3001, "Bob").string(0x39FE, "bob@example.com")
    return (
        MsgBuilder()
        .declared_counts(1, 0)
        .string(0x0037, "Quarterly numbers")
        .string(0x001A, "IPM.Note")
        .string(0x1035, "<quarterly@example.com>")
        .string(0x1000, "Plain body text.")
        .recipient(0, recipient)
        .build()
    )


def generate_msg_html_string() -> bytes:
    """The UTF-16LE `PR_HTML` fuzz seed: a subject, an explicit internet
    codepage, and a string-typed HTML body carrying non-ASCII text."""
    return (
        MsgBuilder()
        .string(0x0037, "HTML string body")
        .integer(0x3FDE, 1252)
        .string(0x1013, f"<p>caf{_E_ACUTE} {_JAPANESE}</p>")
        .build()
    )


def generate_msg_with_attachment(payload: bytes, *, short_chain: bool = False) -> bytes:
    """A `.msg` carrying one by-value attachment and no body: the shape the
    memory-ceiling and non-disclosure gates carry a large payload through.

    ``short_chain=True`` allocates only the payload's first sector while the
    directory entry keeps declaring ``len(payload)`` (metadata intact, global
    FAT valid): any reader that opens the payload fails, so a conversion or
    structure call that succeeds and reports the declared size proves the
    bytes were never read."""
    attached = MsgBuilder.object()
    attached.integer(0x3705, 1).string(0x3707, "payload.bin")
    attached.string(0x370E, "application/octet-stream")
    if short_chain:
        attached.binary_with_short_chain(0x3701, payload)
    else:
        attached.binary(0x3701, payload)
    return (
        MsgBuilder()
        .declared_counts(0, 1)
        .string(0x0037, "Attachment message")
        .attachment(0, attached)
        .build()
    )


def generate_encrypted_office_package() -> bytes:
    """A password-protected Office package's outer CFB container: the
    ``EncryptionInfo`` and ``EncryptedPackage`` streams an encrypted
    docx/xlsx carries. It shares the OLE magic with `.msg` but holds no MAPI
    property table, so nothing may resolve it as a message."""
    return _cfb_container(
        {
            "EncryptionInfo": b"\x04\x00\x04\x00" + b"\0" * 60,
            "EncryptedPackage": b"\0" * (_CFB_MINI_CUTOFF + 1),
        }
    )


ENGINES_CORPUS: dict[str, bytes] = {
    "rtf": CORPUS["rtf"],
    "docx": CORPUS["docx"],
    "docx_rich": generate_docx_rich(),
    "docm_rich": generate_docm_rich(),
    "xlsx": CORPUS["xlsx"],
    "xlsm": generate_xlsm(),
    "pptx_rich": generate_pptx_rich(),
    "ppsx_rich": generate_ppsx_rich(),
    "odt_rich": generate_odt_rich(),
    "ods_rich": generate_ods_rich(),
    "odp_rich": generate_odp_rich(),
    "epub_rich": generate_epub_rich(),
    "csv_rich": generate_csv_rich(),
    "html_rich": generate_html_rich(),
    "pdf": CORPUS["pdf"],
    "pdf_link": generate_pdf_link(),
    "pdf_twocol": generate_pdf_twocol(),
    "pdf_heading": generate_pdf_heading(),
    "pdf_blank": generate_pdf_blank(),
    "pdf_scanned": generate_pdf_scanned(),
    "pdf_mixed": generate_pdf_mixed(),
    "pdf_two_page": generate_pdf_two_page(),
}

ENGINES_FILENAMES: dict[str, str] = {
    "rtf": "engines_notes.rtf",
    "docx": "engines_report.docx",
    "docx_rich": "engines_annual_report.docx",
    "docm_rich": "engines_annual_report_macro.docm",
    "xlsx": "engines_samples.xlsx",
    "xlsm": "engines_samples_macro.xlsm",
    "pptx_rich": "engines_review.pptx",
    "ppsx_rich": "engines_review_show.ppsx",
    "odt_rich": "engines_manual.odt",
    "ods_rich": "engines_units.ods",
    "odp_rich": "engines_review.odp",
    "epub_rich": "engines_handbook.epub",
    "csv_rich": "engines_units.csv",
    "html_rich": "engines_page.html",
    "pdf": "engines_report.pdf",
    "pdf_link": "engines_link.pdf",
    "pdf_twocol": "engines_twocol.pdf",
    "pdf_heading": "engines_heading.pdf",
    "pdf_blank": "engines_blank.pdf",
    "pdf_scanned": "engines_scanned.pdf",
    "pdf_mixed": "engines_mixed.pdf",
    "pdf_two_page": "engines_two_page.pdf",
}

# The engines matrix's committed home: its own directory (not under
# tests/corpus/, whose pin test asserts that directory holds exactly the
# five-document corpus: a sibling keeps both registries' pins independent).
ENGINES_DIR = CORPUS_DIR.parent / "engines_corpus"


def write_engines_corpus(directory: Path = ENGINES_DIR) -> None:
    """Materialize the engines matrix (committed copies under
    tests/engines_corpus/; the pin test re-derives and byte-compares)."""
    directory.mkdir(parents=True, exist_ok=True)
    for kind, raw in ENGINES_CORPUS.items():
        (directory / ENGINES_FILENAMES[kind]).write_bytes(raw)


# --- the engines suite's shared helpers ---------------------------------------------
#
# The support surface the engine test modules and the report runner
# (tools/eval_documents.py) share: the fixture materialiser, the format-name
# derivations the routing and geometry matrices assert against, the content
# oracle, and the encrypted-PDF fixture. Pytest-free on purpose: the report
# runner and the pytest-free support modules import this file outside a test
# session, so helpers that only a test would need live in the test modules.


def materialize_engine(tmp_path: Path, kind: str) -> str:
    """Write one engines-corpus fixture into ``tmp_path`` under its committed
    filename and return the path."""
    path = tmp_path / ENGINES_FILENAMES[kind]
    path.write_bytes(ENGINES_CORPUS[kind])
    return str(path)


def engine_format_name(kind: str) -> str:
    """The format= spelling for a corpus kind: its fixture filename's
    extension (every kind's extension is a name in the format vocabulary)."""
    return Path(ENGINES_FILENAMES[kind]).suffix.lstrip(".")


def engine_resolved_name(kind: str) -> str:
    """The format name a conversion of this corpus kind resolves to. The
    OOXML alias containers (docm_rich/xlsm/ppsx_rich) resolve onto their
    base kinds (one OOXML package each, the [Content_Types].xml override
    names the macro/show variant and the engines read the same parts the
    base carries) so the resolved (and sniffed) name is the container's
    own (docx/xlsx/pptx), never the alias; every other kind's is its
    extension."""
    return {"docm_rich": "docx", "xlsm": "xlsx", "ppsx_rich": "pptx"}.get(
        kind, engine_format_name(kind)
    )


def oracle_lines(kind: str) -> list[str]:
    """The content every conversion of the fixed fixtures must carry: the
    corpus five carry EXPECTED_TEXT's lines (their own extraction oracle);
    the shared-vocabulary fixtures (docx_rich/odt_rich/html_rich: built
    from the RICH_* constants) carry that vocabulary plus their per-fixture
    extras; the OOXML aliases (docm_rich/xlsm/ppsx_rich) carry their base
    fixtures' lines (the container is the base's, only the content-type
    override differs); the remaining variants carry only their own lines
    (csv is tabular data, the pptx/pdf variants have no shared vocabulary)."""
    if kind in EXPECTED_TEXT:
        return EXPECTED_TEXT[kind].splitlines()
    shared = [
        RICH_H1,
        RICH_H2,
        RICH_LINK_SENTENCE,
        *RICH_LIST_FLAT,
        RICH_LIST_NESTED,
        *RICH_TABLE_HEADER,
        *RICH_TABLE_ROW,
    ]
    per_kind = {
        "pdf_blank": [],
        "pdf_scanned": [],
        "pdf_mixed": ["first page line"],
        "pdf_twocol": ["LEFT-A first line", "RIGHT-B first line"],
        "pdf_heading": ["Revenue grew twelve percent."],
        "pdf_link": [PDF_LINK_LABEL],
        "pdf_two_page": ["first page line", "second page line"],
        "docx_rich": ["Closing note."],
        "docm_rich": ["Closing note."],  # generate_docx_rich's container as a docm
        "pptx_rich": [SLIDE1_TITLE, *SLIDE1_BODY, SLIDE2_TITLE, RICH_NOTES],
        "ppsx_rich": [SLIDE1_TITLE, *SLIDE1_BODY, SLIDE2_TITLE, RICH_NOTES],
        "odt_rich": ["Draw oil samples quarterly."],
        "csv_rich": ["T-101", "healthy", "T-102", "needs review"],
        "html_rich": [RICH_NOTES],
        "xlsm": EXPECTED_TEXT["xlsx"].splitlines(),  # generate_xlsx's container as an xlsm
    }
    lines = per_kind[kind]
    if kind in {"docx_rich", "docm_rich", "odt_rich", "html_rich"}:
        lines = shared + lines
    return lines


def encrypted_pdf(user_password: str = "torque", owner_password: str | None = None) -> bytes:
    """A one-page RC4-128-encrypted PDF carrying exactly one line of text:
    fpdf2 writes the page, pypdf rewrites it encrypted: RC4-128 because
    it is pure-python in pypdf (AES would drag in the cryptography
    package, which the dev group does not carry). pypdf salts the
    encryption randomly per call, so no test may assert on these bytes:
    only on behavior. ``user_password=""`` with an ``owner_password=``
    spells the owner-password-only shape (the empty user password
    authenticates at open and reads fine)."""
    from fpdf import FPDF
    from pypdf import PdfWriter

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", size=11)
    pdf.cell(0, 8, text="Confidential torque figures", new_x="LMARGIN", new_y="NEXT")
    writer = PdfWriter()
    writer.append(io.BytesIO(bytes(pdf.output())))
    encrypt = {"user_password": user_password, "algorithm": "RC4-128"}
    if owner_password is not None:
        encrypt["owner_password"] = owner_password
    writer.encrypt(**encrypt)
    locked = io.BytesIO()
    writer.write(locked)
    return locked.getvalue()


# --- document_images fixtures -------------------------------------------------
#
# Deterministic minimal OOXML and HTML documents carrying embedded-image
# placements, shared by the documents-images suite, the hardening refusal
# tables, the GIL heartbeat cells, and the resource-bound probes.

_DOCUMENT_IMAGE_WP_NS = (
    "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
)
_DOCUMENT_IMAGE_PIC_NS = "http://schemas.openxmlformats.org/drawingml/2006/picture"
_DOCUMENT_IMAGE_V_NS = "urn:schemas-microsoft-com:vml"
_DOCUMENT_IMAGE_XDR_NS = (
    "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing"
)


def document_images_png(width: int = 1, height: int = 1, filler: bytes = b"") -> bytes:
    """A deterministic PNG with a real IHDR header (and optional trailing
    filler inside IDAT) for header-only dimension probing and SHA-256 pins."""

    def chunk(kind: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(kind + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", b"\x00" + filler)
        + chunk(b"IEND", b"")
    )


DOCUMENT_IMAGE_PNG_1X1 = document_images_png(1, 1)
DOCUMENT_IMAGE_SVG = (
    b'<svg xmlns="http://www.w3.org/2000/svg" width="12" height="8"></svg>'
)


def _document_images_rels(rels: list[tuple[str, str, str]]) -> str:
    items = "".join(
        f'<Relationship Id="{rid}" Type="{rel_type}" Target="{target}"/>'
        for rid, rel_type, target in rels
    )
    return _XML_DECL + f'<Relationships xmlns="{_REL_NS}">{items}</Relationships>'


def _document_images_content_types(
    defaults: list[str], overrides: list[str]
) -> str:
    default_entries = "".join(
        f'<Default Extension="{extension}" ContentType="image/{extension}"/>'
        for extension in defaults
    )
    return (
        _XML_DECL
        + f'<Types xmlns="{_CT_NS}">'
        + _CT_RELS
        + _CT_XML
        + default_entries
        + "".join(overrides)
        + "</Types>"
    )


def _document_images_docx_drawing(
    rid: str, *, descr: str | None = None, title: str | None = None
) -> str:
    attrs = ""
    if descr is not None:
        attrs += f' descr="{_xml_escape(descr)}"'
    if title is not None:
        attrs += f' title="{_xml_escape(title)}"'
    return (
        "<w:r><w:drawing><wp:inline>"
        f'<wp:docPr id="1" name="Picture"{attrs}/>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        f'<pic:pic><pic:nvPicPr><pic:cNvPr id="0" name="p"/></pic:nvPicPr>'
        f'<pic:blipFill><a:blip r:embed="{rid}"/></pic:blipFill></pic:pic>'
        "</a:graphicData></a:graphic></wp:inline></w:drawing></w:r>"
    )


def _document_images_docx_xml(
    body: str, rels: list[tuple[str, str, str]], media: list[tuple[str, bytes]]
) -> list[tuple[str, bytes]]:
    namespaces = (
        f'xmlns:w="{_W_NS}" xmlns:r="{_DOC_NS}" xmlns:a="{_A_NS}" '
        f'xmlns:wp="{_DOCUMENT_IMAGE_WP_NS}" xmlns:pic="{_DOCUMENT_IMAGE_PIC_NS}" '
        f'xmlns:v="{_DOCUMENT_IMAGE_V_NS}"'
    )
    document = _XML_DECL + f"<w:document {namespaces}><w:body>{body}</w:body></w:document>"
    entries: list[tuple[str, bytes]] = [
        (
            "[Content_Types].xml",
            _document_images_content_types(
                ["png"], [_CT_DOCX_MAIN]
            ).encode("utf-8"),
        ),
        ("_rels/.rels", _root_rels("word/document.xml").encode("utf-8")),
        (
            "word/_rels/document.xml.rels",
            _document_images_rels(rels).encode("utf-8"),
        ),
        ("word/document.xml", document.encode("utf-8")),
    ]
    entries.extend((name, data) for name, data in media)
    return entries


def generate_docx_images() -> bytes:
    """Two headings, three placements (one duplicated media part with a
    Caption lookahead, a title-fallback alt, and a legacy VML placement)."""
    logo = document_images_png(10, 20)
    detail = document_images_png(30, 40)
    rels = [
        ("rId1", f"{_DOC_NS}/image", "media/logo.png"),
        ("rId2", f"{_DOC_NS}/image", "media/logo.png"),
        ("rId3", f"{_DOC_NS}/image", "media/detail.png"),
    ]
    body = "".join(
        [
            '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>'
            "<w:r><w:t>Overview</w:t></w:r></w:p>",
            "<w:p>"
            + _document_images_docx_drawing("rId1", descr="Logo alt")
            + "</w:p>",
            '<w:p><w:pPr><w:pStyle w:val="Caption"/></w:pPr>'
            "<w:r><w:t>Logo caption</w:t></w:r></w:p>",
            "<w:p>"
            + _document_images_docx_drawing("rId2", title="Logo title")
            + "</w:p>",
            '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>'
            "<w:r><w:t>Detail</w:t></w:r></w:p>",
            '<w:p><w:r><w:pict><v:shape><v:imagedata r:id="rId3"/>'
            "</v:shape></w:pict></w:r></w:p>",
        ]
    )
    return _zip_bytes(
        _document_images_docx_xml(
            body,
            rels,
            [
                ("word/media/logo.png", logo),
                ("word/media/detail.png", detail),
            ],
        )
    )


def generate_docx_images_scaled(
    count: int, payload_size: int = 64 * 1024, *, compression: int = zipfile.ZIP_DEFLATED
) -> bytes:
    """A docx with ``count`` unique media placements of roughly
    ``payload_size`` raw bytes each (for GIL heartbeat and RSS probes)."""
    rels = []
    paragraphs = [
        '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>'
        "<w:r><w:t>Gallery</w:t></w:r></w:p>"
    ]
    for index in range(count):
        name = f"image{index}.png"
        rels.append((f"rId{index + 1}", f"{_DOC_NS}/image", f"media/{name}"))
        paragraphs.append(
            "<w:p>"
            + _document_images_docx_drawing(f"rId{index + 1}", descr=f"Image {index}")
            + "</w:p>"
        )
    package_entries = _document_images_docx_xml("".join(paragraphs), rels, [])

    def entries() -> Iterable[tuple[str, bytes]]:
        yield from package_entries
        for index in range(count):
            base = document_images_png(10 + index, 20)
            pad = max(0, payload_size - len(base))
            yield (f"word/media/image{index}.png", base + bytes([65 + index % 26]) * pad)

    return _zip_bytes(entries(), compression=compression)


def generate_pptx_images() -> bytes:
    """Two slides in presentation order deliberately differing from their
    part filenames, one inside a group shape, with slide names and titles."""
    png_a = document_images_png(10, 20)
    png_b = document_images_png(30, 40)
    presentation = _XML_DECL + (
        f'<p:presentation xmlns:p="{_P_NS}" xmlns:r="{_DOC_NS}">'
        '<p:sldIdLst><p:sldId id="256" r:id="rIdSlide2"/>'
        '<p:sldId id="257" r:id="rIdSlide1"/></p:sldIdLst></p:presentation>'
    )
    presentation_rels = _document_images_rels(
        [
            ("rIdSlide1", f"{_DOC_NS}/slide", "slides/slide1.xml"),
            ("rIdSlide2", f"{_DOC_NS}/slide", "slides/slide2.xml"),
        ]
    )

    def title_shape(text: str) -> str:
        return (
            '<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/>'
            '<p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>'
            f"<p:spPr/><p:txBody><a:bodyPr/><a:p><a:r><a:t>{text}</a:t></a:r>"
            "</a:p></p:txBody></p:sp>"
        )

    def picture(rid: str, descr: str) -> str:
        return (
            '<p:pic><p:nvPicPr><p:cNvPr id="4" name="Picture"'
            f' descr="{_xml_escape(descr)}"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr>'
            f'<p:blipFill><a:blip r:embed="{rid}"/></p:blipFill><p:spPr/></p:pic>'
        )

    def slide(name: str, shapes: str) -> str:
        return _XML_DECL + (
            f'<p:sld xmlns:p="{_P_NS}" xmlns:a="{_A_NS}" xmlns:r="{_DOC_NS}">'
            f'<p:cSld name="{_xml_escape(name)}"><p:spTree><p:nvGrpSpPr/>'
            f"<p:grpSpPr/>{shapes}</p:spTree></p:cSld></p:sld>"
        )

    group = (
        '<p:grpSp><p:nvGrpSpPr><p:cNvPr id="7" name="Group"/><p:cNvGrpSpPr/>'
        '<p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>'
        + picture("rIdPicB", "Beta alt")
        + "</p:grpSp>"
    )
    slide1 = slide("First Slide", title_shape("Alpha") + picture("rIdPicA", "Alpha alt"))
    slide2 = slide("Named Deck", title_shape("Beta") + group)
    content_types = _document_images_content_types(["png"], [_CT_PPTX_MAIN])
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("ppt/presentation.xml").encode("utf-8")),
            ("ppt/presentation.xml", presentation.encode("utf-8")),
            (
                "ppt/_rels/presentation.xml.rels",
                presentation_rels.encode("utf-8"),
            ),
            ("ppt/slides/slide1.xml", slide1.encode("utf-8")),
            ("ppt/slides/slide2.xml", slide2.encode("utf-8")),
            (
                "ppt/slides/_rels/slide1.xml.rels",
                _document_images_rels(
                    [("rIdPicA", f"{_DOC_NS}/image", "../media/a.png")]
                ).encode("utf-8"),
            ),
            (
                "ppt/slides/_rels/slide2.xml.rels",
                _document_images_rels(
                    [("rIdPicB", f"{_DOC_NS}/image", "../media/b.png")]
                ).encode("utf-8"),
            ),
            ("ppt/media/a.png", png_a),
            ("ppt/media/b.png", png_b),
        ]
    )


def generate_xlsx_images() -> bytes:
    """Two worksheets sharing one drawing with a B5 oneCellAnchor."""
    logo = document_images_png(4, 5)
    workbook = _XML_DECL + (
        f'<workbook xmlns="{_MAIN_NS}" xmlns:r="{_DOC_NS}"><sheets>'
        f'<sheet name="Second" sheetId="1" r:id="rIdSheet2"/>'
        f'<sheet name="First" sheetId="2" r:id="rIdSheet1"/>'
        "</sheets></workbook>"
    )
    workbook_rels = _document_images_rels(
        [
            ("rIdSheet1", f"{_DOC_NS}/worksheet", "worksheets/sheet1.xml"),
            ("rIdSheet2", f"{_DOC_NS}/worksheet", "worksheets/sheet2.xml"),
        ]
    )
    drawing = _XML_DECL + (
        f'<xdr:wsDr xmlns:xdr="{_DOCUMENT_IMAGE_XDR_NS}" xmlns:a="{_A_NS}" '
        f'xmlns:r="{_DOC_NS}"><xdr:oneCellAnchor>'
        "<xdr:from><xdr:col>1</xdr:col><xdr:row>4</xdr:row></xdr:from>"
        '<xdr:pic><xdr:nvPicPr><xdr:cNvPr id="2" name="Picture" descr="Chart alt"/>'
        '<xdr:cNvPicPr/></xdr:nvPicPr><xdr:blipFill><a:blip r:embed="rIdImg"/>'
        "</xdr:blipFill><xdr:spPr/></xdr:pic></xdr:oneCellAnchor></xdr:wsDr>"
    )
    sheet_rels = _document_images_rels(
        [("rIdDraw1", f"{_DOC_NS}/drawing", "../drawings/drawing1.xml")]
    )
    drawing_rels = _document_images_rels(
        [("rIdImg", f"{_DOC_NS}/image", "../media/logo.png")]
    )
    sheet_placeholder = (
        f'<worksheet xmlns="{_MAIN_NS}"><sheetData/></worksheet>'.encode()
    )
    content_types = _document_images_content_types(["png"], [_CT_XLSX_MAIN])
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types.encode("utf-8")),
            ("_rels/.rels", _root_rels("xl/workbook.xml").encode("utf-8")),
            ("xl/workbook.xml", workbook.encode("utf-8")),
            (
                "xl/_rels/workbook.xml.rels",
                workbook_rels.encode("utf-8"),
            ),
            (
                "xl/worksheets/_rels/sheet1.xml.rels",
                sheet_rels.encode("utf-8"),
            ),
            (
                "xl/worksheets/_rels/sheet2.xml.rels",
                sheet_rels.encode("utf-8"),
            ),
            ("xl/drawings/drawing1.xml", drawing.encode("utf-8")),
            (
                "xl/drawings/_rels/drawing1.xml.rels",
                drawing_rels.encode("utf-8"),
            ),
            ("xl/worksheets/sheet1.xml", sheet_placeholder),
            ("xl/worksheets/sheet2.xml", sheet_placeholder),
            ("xl/media/logo.png", logo),
        ]
    )


def generate_html_images() -> bytes:
    """One heading, a data-PNG ``<img>``, a skipped external image, a
    mixed-case ``<input type="image">``, and an SVG ``<image href>``."""
    png_url = "data:image/png;base64," + base64.b64encode(DOCUMENT_IMAGE_PNG_1X1).decode(
        "ascii"
    )
    svg_url = "data:image/svg+xml;base64," + base64.b64encode(
        DOCUMENT_IMAGE_SVG
    ).decode("ascii")
    return (
        "<!doctype html><html><body><h1>Gallery</h1>"
        f'<img src="{png_url}" alt="chart">'
        '<img src="https://external.example/ignored.png" alt="remote">'
        f'<input type="IMAGE" src="{png_url}" alt="field">'
        f'<svg><image href="{svg_url}" /></svg>'
        "</body></html>"
    ).encode()


def generate_html_document_images(count: int = 8, payload_size: int = 64 * 1024) -> bytes:
    """An HTML page with ``count`` unique data-PNG placements of roughly
    ``payload_size`` raw bytes each (for GIL heartbeat and RSS probes)."""
    parts = ["<!doctype html><html><body><h1>Gallery</h1>"]
    for index in range(count):
        base = document_images_png(10 + index, 20)
        pad = max(0, payload_size - len(base))
        payload = base + bytes([65 + index % 26]) * pad
        url = "data:image/png;base64," + base64.b64encode(payload).decode("ascii")
        parts.append(f'<img src="{url}" alt="Image {index}">')
    parts.append("</body></html>")
    return "".join(parts).encode("utf-8")
