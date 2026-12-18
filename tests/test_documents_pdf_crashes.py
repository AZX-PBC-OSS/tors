"""The PDF surface's two crash classes, pinned failing-first (the red evidence
is in the class docstrings, measured on this tree at the pin's own commit):

- bug 1, the pdf_oxide parse-depth bomb: pdf_oxide 0.3.78's object parser
  (``parse_object`` in its parser.rs) is mutually recursive with its array and
  dictionary parsers and has no syntactic depth cap (its
  ``ParserConfig::max_nesting`` field is dead code, zero uses outside
  parser_config.rs), so a ~60 KB PDF whose trailer (or any object body)
  nests ``[`` arrays ~10,659 deep exhausts the native stack and EVERY entry
  point that opens the document dies with SIGSEGV (exit -11) in ~170 ms:
  uncatchable from Python (``except BaseException`` never runs). A keyed
  dictionary bomb (``<< /K `` per level) crashes the same way; bare ``<<
  << <<`` (no key between the opens) and ``{}`` braces do not recurse (the
  lexer refuses them, catchably; measured). The pin: over-depth is a
  CATCHABLE ``ValueError`` (the taxonomy's malformed-document shape) on
  every public entry point, for arrays and keyed dicts, trailer and
  object-body placement, never signal death.
- bug 2, the ``pages=(start, stop)`` range bomb: ``parse_pages``
  (tors-documents/src/lib.rs) does ``(start..stop).collect()``,
  materializing ``stop - start`` ``usize`` entries, BEFORE anything reads
  the document or checks the page count, so ``pages=(0, 10**17)`` asks the
  allocator for ~800 PB and dies with SIGABRT (handle_alloc_error, exit -6)
  in ~110 ms on bytes that are not even a valid PDF. Measured flip point on
  this box: 10**10 (80 GiB) still survives via overcommit (wasting 7.6 s
  before a catchable parse error), 10**11 (800 GiB) aborts. The pin: an
  absurd range endpoint is a catchable ``ValueError`` naming ``pages``, with
  any bytes (even an invalid PDF), never an abort.

All crash-shaped probes run in disposable subprocesses (this venv's own
interpreter, like the hardening suite's ``_probe``) with explicit timeouts,
so the pre-fix SIGSEGV/SIGABRT can never touch the pytest runner; the parent
asserts on the child's captured outcome and folds stdout/stderr into every
failure message. The positive controls are honest in-process conversions:
the pins must survive the fix without weakening the corpus behavior.

Timing note: deliberately NOT ``timing``-marked: these are crash/catchability
pins, not wall-time bands; the file stays under ~30 s (the depth probes crash
or refuse in ~0.2 s each, the fixture PDFs are ~100 KB). Green, measured on
this tree (quiet box): every probe child refuses in ~10-20 ms end to end,
interpreter startup dominating (the depth pre-scan and the pages check are
sub-millisecond), so the 30 s backstop sits ~1500x above the green wall and
~150x above the pre-fix crash time (~170 ms): the timeouts are hang
backstops, never wall gates.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from documents import ENGINES_CORPUS, pdf_from_objects, pdf_page_objects
from tors.documents import (
    PdfDocument,
    page_geometry,
    page_images,
    page_layout,
    page_tables,
    page_text_chars,
    pdf_classify,
    pdf_extract,
    pdf_form_fields,
    pdf_link_uris,
    pdf_outlines,
    pdf_page_count,
    pdf_page_labels,
    pdf_page_markdown,
    pdf_page_text,
    pdf_security,
    to_markdown,
    to_text,
)

_PDF_TWO_PAGE = ENGINES_CORPUS["pdf_two_page"]
_REPORT_PDF = Path(__file__).parent / "corpus" / "report.pdf"

# Every public PDF entry point that opens a document: all eighteen share
# pdf_impl's open()-shaped seam, so the depth bomb must refuse on all of
# them, not just the ones the reporter happened to try. pdf_page_labels
# rides the same open() door (the extractor engine-side is not auth-gated,
# so the door is its only gate); pdf_page_markdown and pdf_page_text are
# the per-page derivations of to_markdown's conversion and pdf_extract's
# text, so the same open and the same scans precede them; pdf_security runs
# the same open-shaped pass minus the door check (it reports the locked
# state instead of raising) — the depth scans run before the parse either
# way, so the refusal contract is shared; PdfDocument.open is the reusable
# handle doorway over the same validated open prologue; pdf_outlines and
# pdf_form_fields ride the same open prologue before walking the object
# graph.
_ENTRY_POINTS = (
    PdfDocument.open,
    to_markdown,
    to_text,
    page_geometry,
    page_layout,
    page_tables,
    page_images,
    page_text_chars,
    pdf_extract,
    pdf_page_count,
    pdf_page_labels,
    pdf_page_markdown,
    pdf_page_text,
    pdf_security,
    pdf_classify,
    pdf_link_uris,
    pdf_outlines,
    pdf_form_fields,
)

# The death-by-signal codes a catchable refusal must never produce: SIGSEGV
# (-11), SIGABRT (-6), the SIGKILL/SIGABRT shell spellings (137/134), and
# SIGSEGV-by-way-of-139. Asserted before the rc==0 check so a red run's
# failure message says "killed by signal", not a generic child failure.
_SIGNAL_DEATH = {-6, -9, -11, 134, 137, 139}


def _probe(code: str, *args: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    """Run one probe child (this venv's own interpreter) and capture its
    outcome verbatim. The child is disposable by design: the SIGSEGV/SIGABRT
    shapes under test must never run in the pytest process. ``args`` ride as
    argv (kinds, placements, ints), never interpolated into the source."""
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _child_outcome(done: subprocess.CompletedProcess[str], context: str) -> str:
    """The probe child's printed one-line outcome, asserted to be a clean
    exit: the crash shapes under test kill the interpreter by signal
    (uncatchable), so a signal-death returncode is THE red/green fact and
    gets the loudest possible message before anything else is checked."""
    assert done.returncode not in _SIGNAL_DEATH, (
        f"the {context} killed the interpreter with signal "
        f"{-done.returncode if done.returncode < 0 else done.returncode} "
        f"(returncode {done.returncode}): a crash a Python caller cannot "
        f"catch. Correct behavior: the input is refused with a catchable "
        f"exception and the child exits 0.\n"
        f"child stdout:\n{done.stdout}\nchild stderr:\n{done.stderr}"
    )
    assert done.returncode == 0, (
        f"the {context} probe child failed before printing an outcome:\n"
        f"{done.stdout}\n{done.stderr}"
    )
    return done.stdout.strip()


# --- bug 1: the pdf_oxide parse-depth bomb ----------------------------------
#
# N=20000 is ~2x above this box's measured crash threshold (a binary search
# over plain trailer arrays flips between 10,658 brackets, which survive, and
# 10,659, which SIGSEGV (main-thread stack 8 MiB, ~170 ms to die), so the
# pin stays red on any stack this side of ~16 MiB while the fixture stays
# tiny (~80 KB, built in microseconds). The post-fix cost is a bounded
# pre-scan, not a deep parse: green must stay well under the probe timeout.

_DEPTH_PROBE = r"""
import sys
import tors.documents as d

kind, placement, fn = sys.argv[1], sys.argv[2], sys.argv[3]
N = 20000
if kind == "array":
    # Plain nested arrays: the reporter's shape. Two parser frames per level
    # (parse_object -> parse_array), no cap anywhere.
    payload = b"[" * N + b"]" * N
else:
    # Nested dictionaries, keyed: each nesting level needs a name between
    # the opens or the lexer never recurses (bare `<< << <<` is refused,
    # catchably; measured). parse_object -> parse_dictionary, same crash.
    payload = b"<< /K " * N + b">>" * N
if placement == "trailer":
    pdf = (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        b"trailer\n<< /Root 1 0 R /X " + payload + b" >>\n%%EOF\n"
    )
else:
    pdf = (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /X " + payload
        + b" >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
    )
try:
    target = d
    for attr in fn.split("."):
        target = getattr(target, attr)
    out = target(data=pdf)
    if hasattr(out, "close"):
        out.close()
    print(f"CONVERTED {out!r}"[:120])
except BaseException as exc:  # the pin's green shape: caught, named, exit 0
    print(f"{type(exc).__name__}: {str(exc)[:200]}")
"""


class TestTheDepthBombIsACatchableRefusal:
    """Bug 1's pins, over every public entry point x placement x object kind.
    Red, measured on this tree (N=20000, each cell): the probe child died
    with returncode -11 (SIGSEGV) in ~170 ms (all six entry points, both
    placements, arrays and keyed dicts alike); the crash is upstream
    (pdf_oxide 0.3.78's uncapped parse_object/parse_array/parse_dictionary
    recursion; its max_nesting config is dead code) but the refusal belongs
    at this crate's seam (pdf_impl's shared open()): over-depth must come
    back as a CATCHABLE ValueError (the taxonomy's malformed-document shape:
    docs/documents.md, "ValueError for ... a malformed or encrypted
    document"), never signal death."""

    @pytest.mark.parametrize("placement", ["trailer", "object"], ids=str)
    @pytest.mark.parametrize("kind", ["array", "dict"], ids=str)
    @pytest.mark.parametrize("fn", _ENTRY_POINTS, ids=lambda call: call.__qualname__)
    def test_the_depth_bomb_refuses_catchably(self, kind: str, placement: str, fn: Any) -> None:
        done = _probe(_DEPTH_PROBE, kind, placement, fn.__qualname__, timeout=30.0)
        report = _child_outcome(done, f"{fn.__qualname__} depth bomb ({kind}, {placement})")
        assert report.startswith("ValueError"), (
            f"{fn.__qualname__} did not refuse the {kind} depth bomb placed in "
            f"the {placement} with a ValueError (the malformed-document shape "
            f"the error taxonomy names): {report!r}"
        )

    def test_the_lexically_rejected_shapes_stay_catchable(self) -> None:
        """The guard the kind parametrization implies: bare ``<< << <<``
        (no key between the opens) and ``{}`` braces do not recurse in
        pdf_oxide 0.3.78 (measured: both come back as catchable ValueErrors
        today), and the fix must not turn that into a refusal of VALID
        documents or a crash."""
        for shape in ("bare_dict", "braces"):
            done = _probe(_NONRECURSIVE_PROBE, shape, timeout=30.0)
            report = _child_outcome(done, f"non-recursive nesting shape {shape}")
            assert report.startswith(("ValueError", "CONVERTED")), (
                f"a lexically non-recursive nesting shape ({shape}) became a "
                f"new failure mode after the fix: {report!r}"
            )


# The lexically non-recursive nesting shapes (no key between the dict opens;
# braces are not PDF syntax at all): the guard above's fixture, showing the
# depth defense must key on real recursion depth, not on any bracket byte.
_NONRECURSIVE_PROBE = r"""
import sys
import tors.documents as d

shape = sys.argv[1]
N = 20000
if shape == "bare_dict":
    payload = b"<< " * N + b">>" * N
else:  # braces: not PDF syntax at all
    payload = b"{" * N + b"}" * N
pdf = (
    b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
    b"trailer\n<< /Root 1 0 R /X " + payload + b" >>\n%%EOF\n"
)
try:
    d.pdf_page_count(data=pdf)
    print("CONVERTED")
except BaseException as exc:
    print(f"{type(exc).__name__}: {str(exc)[:120]}")
"""


# --- bug 2: the pages=(start, stop) range bomb -------------------------------

_PAGES_PROBE = r"""
import sys
import tors.documents as d

stop = int(sys.argv[1])
try:
    out = d.to_text(data=b"%PDF-1.4\n", pages=(0, stop))
    print(f"CONVERTED {out!r}"[:120])
except BaseException as exc:  # the pin's green shape: caught, named, exit 0
    print(f"{type(exc).__name__}: {str(exc)[:200]}")
"""


_PAGES_HANDLE_PROBE = r"""
import sys
import tors.documents as d

stop = int(sys.argv[1])
pdf = (
    b"%PDF-1.4\n"
    b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
    b"xref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n"
    b"trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n109\n%%EOF\n"
)
try:
    with d.PdfDocument.open(data=pdf) as doc:
        out = doc.to_text(pages=(0, stop))
    print(f"CONVERTED {out!r}"[:120])
except BaseException as exc:  # the pin's green shape: caught, named, exit 0
    print(f"{type(exc).__name__}: {str(exc)[:200]}")
"""


class TestAnAbsurdPagesRangeIsACatchableRefusal:
    """Bug 2's pins. Red, measured on this tree, two different reds: for
    stop=10**17 and stop=10**15 the probe child died with returncode -6
    (SIGABRT, handle_alloc_error) in ~110 ms, on bytes
    (``b\"%PDF-1.4\\n\"``) that are not even a valid PDF, because
    parse_pages materializes ``(start..stop).collect()`` before anything
    looks at the document; for stop=10**9 the child survived this box's
    overcommit (an 80 GiB ``Vec<usize>`` at 10**10 still survives, wasting
    7.6 s) and raised a catchable parse ``ValueError`` that does NOT name
    ``pages``, so that cell pins the message contract alone. Green
    contract: the range is validated BEFORE materialization (under the GIL
    at argument-contract time, the house rule: invalid input raises before
    the detach; or against the real page count inside the detached pass),
    and the refusal is a ValueError whose message names ``pages``, with ANY
    bytes, valid or not."""

    @pytest.mark.parametrize("stop", ["100000000000000000", "1000000000000000", "1000000000"])
    def test_the_range_bomb_refuses_catchably_naming_pages(self, stop: str) -> None:
        done = _probe(_PAGES_PROBE, stop, timeout=30.0)
        report = _child_outcome(done, f"pages=(0, 10**{len(str(int(stop))) - 1}) range bomb")
        assert report.startswith("ValueError"), (
            f"pages=(0, {stop}) did not refuse with a ValueError: {report!r}"
        )
        assert "pages" in report, (
            f"the pages= refusal must name the argument (the surface's "
            f"every-message-names-the-argument convention): {report!r}"
        )

    @pytest.mark.parametrize("stop", ["100000000000000000", "1000000000000000", "1000000000"])
    def test_handle_range_bomb_refuses_catchably_naming_pages(self, stop: str) -> None:
        done = _probe(_PAGES_HANDLE_PROBE, stop, timeout=30.0)
        report = _child_outcome(
            done, f"PdfDocument.to_text pages=(0, 10**{len(str(int(stop))) - 1}) range bomb"
        )
        assert report.startswith("ValueError"), (
            f"PdfDocument.to_text(pages=(0, {stop})) did not refuse with a ValueError: {report!r}"
        )
        assert "pages" in report, (
            f"the handle pages= refusal must name the argument: {report!r}"
        )


# --- the compressed-stream blast radius --------------------------------------
#
# The raw-byte eye cannot see inside compressed streams, and pdf_oxide 0.3.78
# parses a /Type /ObjStm stream's contents with the same uncapped recursive
# parse_object (its objstm.rs:168). Measured on this tree at the pre-scan
# commit: a VALID PDF 1.5 file whose /Root catalog lives inside a
# FlateDecode object stream, bomb in the inflated object text, died with
# returncode -11 (SIGSEGV) at N=12000 and N=20000 (every entry point, same
# as the raw bomb), while the same bomb hidden in a compressed xref
# stream's DATA never crashed at all (pdf_oxide reads that data as packed
# binary rows and never recurses; it converted, pre-scan, at every N). So
# the fix inflates every /Type /ObjStm and /Type /XRef stream it passes
# (hard 256 MiB inflated ceiling, breach = the same catchable refusal) and
# runs the same depth scan over the inflated bytes; these cells pin
# the whole class green, no xfail: both shapes refuse catchably.

_COMPRESSED_PDF_BUILDER = r"""
import zlib


def _xref_row(kind, a, b):  # one xref-stream entry, /W [1 4 2]
    return bytes([kind]) + a.to_bytes(4, "big") + b.to_bytes(2, "big")


def compressed_bomb_pdf(kind):
    n = 20000
    bomb = b"[" * n + b"]" * n
    out = bytearray(b"%PDF-1.7\n")
    offsets = {}
    if kind == "objstm":
        # The /Root catalog lives INSIDE the FlateDecode object stream: the
        # bomb rides in the inflated object text, invisible to a raw-byte scan.
        pairs = b"1 0\n"
        flow = zlib.compress(pairs + b"<< /Type /Catalog /X " + bomb + b" >>")
        offsets[2] = len(out)
        out += b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        offsets[3] = len(out)
        out += (
            b"3 0 obj\n<< /Type /ObjStm /N 1 /First " + str(len(pairs)).encode()
            + b" /Filter /FlateDecode /Length " + str(len(flow)).encode()
            + b" >>\nstream\n" + flow + b"\nendstream\nendobj\n"
        )
        rows = (
            _xref_row(0, 0, 65535) + _xref_row(2, 3, 0)
            + _xref_row(1, offsets[2], 0) + _xref_row(1, offsets[3], 0)
        )
    else:
        # A valid compressed xref stream: real entries for a valid document,
        # then the bomb as trailing bytes in the INFLATED data (binary data,
        # never object syntax; pdf_oxide converted this shape pre-fix at every N).
        offsets[1] = len(out)
        out += b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        offsets[2] = len(out)
        out += b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
        offsets[3] = len(out)
        out += b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
        rows = (
            _xref_row(0, 0, 65535) + _xref_row(1, offsets[1], 0)
            + _xref_row(1, offsets[2], 0) + _xref_row(1, offsets[3], 0) + bomb
        )
    # The xref stream itself (object 4) closes the file; its own entry points
    # at its start, known before it is written.
    xref_at = len(out)
    rows += _xref_row(1, xref_at, 0)
    data = zlib.compress(rows)
    out += (
        b"4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 2] /Root 1 0 R"
        b" /Filter /FlateDecode /Length " + str(len(data)).encode()
        + b" >>\nstream\n" + data + b"\nendstream\nendobj\nstartxref\n"
        + str(xref_at).encode() + b"\n%%EOF\n"
    )
    return bytes(out)
"""

_COMPRESSED_PROBE = _COMPRESSED_PDF_BUILDER + r"""
import sys

import tors.documents as d

kind, fn = sys.argv[1], sys.argv[2]
out = compressed_bomb_pdf(kind)
try:
    target = d
    for attr in fn.split("."):
        target = getattr(target, attr)
    result = target(data=out)
    if hasattr(result, "close"):
        result.close()
    print(f"CONVERTED {result!r}"[:120])
except BaseException as exc:  # the pin's green shape: caught, named, exit 0
    print(f"{type(exc).__name__}: {str(exc)[:200]}")
"""


class TestCompressedStreamBombsRefuseCatchably:
    """The blast-radius probe's verdicts, pinned green (no xfail): the
    ObjStm bomb crashed pre-scan (returncode -11 at N=12000/20000, the
    class docstring's measurement) and must come back as the same catchable
    ValueError as the raw bomb; the xref-stream bomb never crashed (no
    recursion into xref data) but is still contained: a document whose
    compressed xref data hides an object-nesting bomb is refused
    catchably, not waved through."""

    @pytest.mark.parametrize(
        "fn",
        [
            PdfDocument.open,
            page_geometry,
            pdf_page_count,
            pdf_page_markdown,
            pdf_page_text,
            to_markdown,
            pdf_classify,
            pdf_outlines,
            pdf_form_fields,
        ],
        ids=lambda call: call.__qualname__,
    )
    @pytest.mark.parametrize("kind", ["objstm", "xref"], ids=str)
    def test_a_bomb_hidden_in_a_compressed_stream_refuses_catchably(
        self, kind: str, fn: Any
    ) -> None:
        done = _probe(_COMPRESSED_PROBE, kind, fn.__qualname__, timeout=30.0)
        report = _child_outcome(done, f"{fn.__qualname__} compressed {kind} bomb")
        assert report.startswith("ValueError"), (
            f"{fn.__qualname__} did not refuse the {kind} bomb hidden in the "
            f"compressed stream with a ValueError: {report!r}"
        )


_HOSTILE_GRAPH_CHILD = _COMPRESSED_PDF_BUILDER + r"""
import resource
import sys

import tors.documents as d

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
try:
    _limit = 2 * 1024**3
    resource.setrlimit(resource.RLIMIT_AS, (_limit, _limit))
except (ValueError, OSError):
    pass

shape, surface, entry = sys.argv[1], sys.argv[2], sys.argv[3]


def objects_pdf(objects):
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
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n".encode("ascii")
        + f"startxref\n{xref_at}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def base_objects(catalog_extra):
    return [
        b"<< /Type /Catalog /Pages 2 0 R " + catalog_extra + b" >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
    ]


def build(shape):
    if shape in ("objstm", "xref"):
        return compressed_bomb_pdf(shape)
    if shape == "outline_cycle":
        return objects_pdf(
            base_objects(b"/Outlines 4 0 R")
            + [
                b"<< /Type /Outlines /First 5 0 R >>",
                b"<< /Title (A) /Next 5 0 R >>",
            ]
        )
    if shape == "outline_dag":
        return objects_pdf(
            base_objects(b"/Outlines 4 0 R")
            + [
                b"<< /Type /Outlines /First 5 0 R >>",
                b"<< /Title (A) /Next 6 0 R /First 7 0 R >>",
                b"<< /Title (B) /First 7 0 R >>",
                b"<< /Title (Shared) >>",
            ]
        )
    if shape == "outline_depth":
        depth = 140
        items = []
        for index in range(depth):
            child = f" /First {6 + index} 0 R" if index + 1 < depth else ""
            items.append(f"<< /Title (L{index}){child} >>".encode("ascii"))
        return objects_pdf(
            base_objects(b"/Outlines 4 0 R")
            + [b"<< /Type /Outlines /First 5 0 R >>", *items]
        )
    if shape == "outline_name_tree_cycle":
        return objects_pdf(
            base_objects(b"/Outlines 4 0 R /Names << /Dests 6 0 R >>")
            + [
                b"<< /Type /Outlines /First 5 0 R >>",
                b"<< /Title (A) /Dest (target) >>",
                b"<< /Kids [6 0 R] >>",
            ]
        )
    if shape == "form_cycle":
        return objects_pdf(
            base_objects(b"/AcroForm 4 0 R")
            + [
                b"<< /Fields [5 0 R] >>",
                b"<< /T (loop) /Kids [5 0 R] >>",
            ]
        )
    if shape == "form_dag":
        depth = 30
        fields = []
        for level in range(depth):
            for branch in range(2):
                if level + 1 < depth:
                    next_a = 5 + 2 * (level + 1)
                    kids = f"{next_a} 0 R {next_a + 1} 0 R"
                    fields.append(
                        f"<< /T (n{level}_{branch}) /FT /Tx /Kids [{kids}] >>".encode("ascii")
                    )
                else:
                    fields.append(f"<< /T (leaf{level}_{branch}) /FT /Tx >>".encode("ascii"))
        return objects_pdf(
            base_objects(b"/AcroForm 4 0 R")
            + [b"<< /Fields [5 0 R] >>", *fields]
        )
    if shape == "form_depth":
        depth = 140
        fields = []
        for index in range(depth):
            if index + 1 < depth:
                fields.append(
                    f"<< /T (n{index}) /FT /Tx /Kids [{6 + index} 0 R] >>".encode("ascii")
                )
            else:
                fields.append(f"<< /T (leaf{index}) /FT /Tx >>".encode("ascii"))
        return objects_pdf(
            base_objects(b"/AcroForm 4 0 R")
            + [b"<< /Fields [5 0 R] >>", *fields]
        )
    raise AssertionError(f"unknown shape {shape!r}")


data = build(shape)


def invoke():
    if entry == "standalone":
        target = d.pdf_outlines if surface == "outlines" else d.pdf_form_fields
        return target(data=data)
    doc = d.PdfDocument.open(data=data)
    try:
        return doc.outlines() if surface == "outlines" else doc.form_fields()
    finally:
        doc.close()


try:
    result = invoke()
    print(f"CONVERTED {result!r}"[:120])
except BaseException as exc:  # the pin's green shape: caught, named, exit 0
    print(f"{type(exc).__name__}: {str(exc)[:200]}")
"""


class TestHostileOutlineAndFormGraphsRefuseCatchably:
    """Hostile outline and form object graphs and compressed-stream bombs
    refuse catchably with ``ValueError`` through both the standalone entry
    points and an open ``PdfDocument`` handle, never by signal death, abort,
    or OOM (the child runs under an address-space belt and an explicit
    timeout)."""

    @pytest.mark.parametrize("entry", ["standalone", "handle"], ids=str)
    @pytest.mark.parametrize(
        ("shape", "surface", "message"),
        [
            ("outline_cycle", "outlines", "cyclic or duplicate"),
            ("outline_dag", "outlines", "cyclic or duplicate"),
            ("outline_depth", "outlines", "nesting depth"),
            ("outline_name_tree_cycle", "outlines", "name tree"),
            ("form_cycle", "form_fields", "circular or duplicate"),
            ("form_dag", "form_fields", "circular or duplicate"),
            ("form_depth", "form_fields", "nesting depth"),
        ],
        ids=[
            "outline-cycle",
            "outline-dag",
            "outline-depth",
            "outline-name-tree-cycle",
            "form-cycle",
            "form-dag",
            "form-depth",
        ],
    )
    def test_hostile_graph_refuses_catchably(
        self, shape: str, surface: str, message: str, entry: str
    ) -> None:
        done = _probe(_HOSTILE_GRAPH_CHILD, shape, surface, entry, timeout=30.0)
        report = _child_outcome(done, f"{surface} {shape} via the {entry} entry")
        assert report.startswith("ValueError"), (
            f"{surface} did not refuse {shape} through the {entry} entry with a "
            f"ValueError: {report!r}"
        )
        assert message in report, (
            f"the {surface} {shape} refusal through the {entry} entry did not name "
            f"the rejection ({message!r}): {report!r}"
        )

    @pytest.mark.parametrize("entry", ["standalone", "handle"], ids=str)
    @pytest.mark.parametrize("surface", ["outlines", "form_fields"], ids=str)
    @pytest.mark.parametrize("shape", ["objstm", "xref"], ids=str)
    def test_compressed_stream_bomb_refuses_catchably_across_entries(
        self, shape: str, surface: str, entry: str
    ) -> None:
        done = _probe(_HOSTILE_GRAPH_CHILD, shape, surface, entry, timeout=30.0)
        report = _child_outcome(
            done, f"{surface} compressed {shape} bomb via the {entry} entry"
        )
        assert report.startswith("ValueError"), (
            f"{surface} did not refuse the compressed {shape} bomb through the "
            f"{entry} entry with a ValueError: {report!r}"
        )
        assert "nests arrays/dictionaries" in report, (
            f"the {surface} compressed {shape} refusal through the {entry} entry "
            f"did not land at the nesting pre-scan: {report!r}"
        )


# --- positive controls: the fix must not cost the corpus anything -----------
# In-process (no crash shape here): the tuple-range and whole-document
# conversions are cheap and their equality is the pins that keep the
# pages= fix honest: a lazy range must convert byte-identically to the
# explicit list and to None, and the depth pre-scan must never touch a
# legitimate document.


class TestPositiveControlsTheFixMustKeep:
    def test_a_corpus_pdf_converts_with_a_tuple_range(self) -> None:
        _fmt, text = to_text(data=_PDF_TWO_PAGE, pages=(0, 1))
        assert "first page line" in text, text
        assert "second page line" not in text, (
            "the half-open range (0, 1) selected page 2: the range is not half-open"
        )

    def test_a_full_tuple_range_equals_the_explicit_list_and_the_whole(self) -> None:
        whole_md = to_markdown(data=_PDF_TWO_PAGE)[1]
        whole_text = to_text(data=_PDF_TWO_PAGE)[1]
        assert to_text(data=_PDF_TWO_PAGE, pages=(0, 2))[1] == whole_text
        assert to_text(data=_PDF_TWO_PAGE, pages=list(range(2)))[1] == whole_text
        assert to_markdown(data=_PDF_TWO_PAGE, pages=(0, 2))[1] == whole_md

    def test_the_report_corpus_pdf_still_converts_untouched(self) -> None:
        pdf = _REPORT_PDF.read_bytes()
        assert pdf_page_count(data=pdf) == 1
        whole = to_markdown(data=pdf)[1]
        assert to_markdown(data=pdf, pages=(0, 1))[1] == whole
        assert whole.strip(), "the corpus PDF converted to nothing"


# --- pre-scan parser parity: name escapes, comments, filter chains, /Length --

_PRESCAN_BYPASS_PROBE = r"""
import resource
import sys
import zlib

import tors.documents as d

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
shape = sys.argv[1]
N = 400_000
bomb = b"[" * N + b"]" * N
pairs = b"1 0\n"
payload = pairs + b"<< /Type /Catalog /X " + bomb + b" >>"

if shape == "double_flate":
    type_bytes = b"/ObjStm"
    filter_bytes = b"[/FlateDecode /FlateDecode]"
    separator = b" >>\nstream\n"
    payload = zlib.compress(zlib.compress(payload))
elif shape == "escaped_objstm":
    type_bytes = b"/Obj#53tm"
    filter_bytes = b"/FlateDecode"
    separator = b" >>\nstream\n"
    payload = zlib.compress(payload)
elif shape == "escaped_flate":
    type_bytes = b"/ObjStm"
    filter_bytes = b"/Flate#44ecode"
    separator = b" >>\nstream\n"
    payload = zlib.compress(payload)
elif shape == "escaped_fl_abbrev":
    type_bytes = b"/ObjStm"
    filter_bytes = b"/F#6c"
    separator = b" >>\nstream\n"
    payload = zlib.compress(payload)
elif shape == "comment_before_stream":
    type_bytes = b"/ObjStm"
    filter_bytes = b"/FlateDecode"
    separator = b" >> %comment\nstream\n"
    payload = zlib.compress(payload)
else:
    raise AssertionError(f"unknown shape {shape!r}")


def row(kind, a, b):
    return bytes([kind]) + a.to_bytes(4, "big") + b.to_bytes(2, "big")


out = bytearray(b"%PDF-1.7\n")
off2 = len(out)
out += b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
off3 = len(out)
out += (
    b"3 0 obj\n<< /Type " + type_bytes
    + b" /N 1 /First " + str(len(pairs)).encode("ascii")
    + b" /Filter " + filter_bytes
    + b" /Length " + str(len(payload)).encode("ascii")
    + separator + payload + b"\nendstream\nendobj\n"
)
xref_at = len(out)
rows = row(0, 0, 65535) + row(2, 3, 0) + row(1, off2, 0) + row(1, off3, 0) + row(1, xref_at, 0)
xref_data = zlib.compress(rows)
out += (
    b"4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 2] /Root 1 0 R"
    b" /Filter /FlateDecode /Length " + str(len(xref_data)).encode("ascii")
    + b" >>\nstream\n" + xref_data + b"\nendstream\nendobj\nstartxref\n"
    + str(xref_at).encode("ascii") + b"\n%%EOF\n"
)

try:
    result = d.pdf_page_count(data=bytes(out))
    print(f"CONVERTED {result!r}"[:120])
except BaseException as exc:
    print(f"{type(exc).__name__}: {str(exc)[:200]}")
"""


class TestPrescanParityClosesBypassShapes:
    """ISO 32000 name hex escapes, comments between dictionary close and
    ``stream``, and repeated FlateDecode filter chains must all be caught by
    the pre-scan as a catchable ``ValueError``, never reaching the uncapped
    parser."""

    @pytest.mark.parametrize(
        "shape",
        [
            "double_flate",
            "escaped_objstm",
            "escaped_flate",
            "escaped_fl_abbrev",
            "comment_before_stream",
        ],
    )
    def test_prescan_bypass_shape_refuses_catchably(self, shape: str) -> None:
        done = _probe(_PRESCAN_BYPASS_PROBE, shape, timeout=30.0)
        report = _child_outcome(done, f"prescan {shape} bomb")
        assert report.startswith("ValueError"), (
            f"prescan shape {shape} did not refuse with ValueError: {report!r}"
        )

    def test_valid_stream_containing_literal_endstream_and_fake_markers_extracts(self) -> None:
        """Honoring ``/Length`` keeps literal ``endstream`` bytes and fake
        ``/ObjStm`` markers inside a valid content stream from causing false
        rejections or spurious pre-scan decompression."""
        payload = (
            b"BT /F1 12 Tf 50 700 Td (Hello world) Tj ET\n"
            + b"endstream"
            + b"[" * 200
            + b"\n10 0 obj\n<< /Type /ObjStm /Filter /ASCIIHexDecode /Length 4 >>\n"
            + b"stream\nAAAA\nendstream\n"
        )
        pages, markdown = pdf_extract(data=pdf_from_objects(pdf_page_objects(payload)))
        assert pages == ["Hello world"]
        assert "Hello world" in markdown
