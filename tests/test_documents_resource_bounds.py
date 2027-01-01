"""Resource-exhaustion bounds for the ``tors.documents`` surface.

- Linear GFM stripping: unmatched brackets (``[``) and unclosed link
  parentheses (``[a](``) must strip in linear CPU time rather than O(n^2)
  rescanning, without changing exact stripped output bytes.
- Bounded total zip decompression on the oxide lane: multi-part OOXML zip
  bombs whose individual entries stay under per-part caps (or declare tiny
  uncompressed sizes while inflating to hundreds of MiB) must either raise
  a catchable ``ValueError`` naming the ceiling/``max_bytes`` or complete
  with bounded RSS (under 400 MiB), never crashing or OOM-killing the
  process.
- Bounded XLSX shared-string fan-out: repeating a 40 KiB shared string across
  20,000 cells must stay within the per-field character cap and 64 MiB
  cumulative emitted-text budget with bounded RSS rather than cloning 800 MiB
  of cell text.
- The ``.msg`` lane's attachment contract: a by-value payload is metadata
  only, so a message whose payload FAT chain cannot supply its declared
  length still converts and extracts (the payload is never opened), and a
  ~31 MiB attachment converts and extracts in a disposable child well under
  the 256 MiB peak-RSS ceiling with no payload bytes in the output.
- Bounded ``sniff(data)`` memory usage: sniffing a valid OOXML package with
  a 300 MiB deflated document body resolves ``Format.DOCX`` without inflating
  the body, sniffing a crafted ZIP whose ``[Content_Types].xml`` declares
  100 bytes while inflating to 200 MiB returns ``None`` cleanly, and dense
  ZIP32 / ZIP64 signature floods that exhaust direct EOCD scan budgets build
  their bounded fallback indexes cleanly — all with incremental Linux
  ``VmHWM`` growth under 16 MiB.
- Streaming ``html_title`` decoding: a 24 MiB windows-1252 page whose title
  closes in its first hundred bytes answers without transcoding the body, so
  the child's peak-RSS growth stays far below the document's decoded size.
- Streaming ``html_links`` decoding: a 24 MiB windows-1252 page whose body sits
  in a raw-text script answers one late link without eagerly transcoding the
  body on either the path or data lane, so incremental peak-RSS growth stays
  below the decoded expansion.
- Bounded ``html_extract(..., main_content=True)``: adversarial prefix
  amplification and element-flood inputs are refused by the zero-DOM preflight
  before any DOM allocation with small peak RSS, while a 4 MiB realistic
  article completes inside a bounded peak-RSS ceiling.
- The ``.msg`` geometry read policy: an OLE container under ``format=None``
  meters at the 32 MiB engine ceiling (never the PDF lane's 512 MiB
  backstop), while an explicit ``format="msg"`` answers the single-flow
  unit without reading the body at all.
- Zero-copy ``data=`` reads: a caller's ``bytes`` buffer reaches the
  borrow-only lanes and pre-engine refusals as a borrow, so
  ``html_title(data=...)``, pre-engine conversion/explicit-budget/structure
  refusals, and a no-geometry ``format=`` fast path all peak far below the
  buffer size (the pdf and office lanes are excluded here because their
  readers require an owned buffer).
- Shared binding views: eight HELD answers from a ``PageImagesData`` /
  ``PageLayout`` / ``PageTables`` / ``PageCharsData`` / ``XlsxStructure`` /
  ``DocxStructure`` / ``PptxStructure`` / ``HtmlStructure`` getter cost the
  wrapper handles, not eight copies of the payload, and a leaf retained across
  repeated parse-extract-retain-drop cycles (parent and siblings dropped,
  collected) still answers exactly what it answered while the parent lived.
- PDF ``page_images`` bytes and caps: exact container and raw bytes, typed
  filter-chain output parity, over-cap ``size_cap`` refusals with no bytes
  served, and a 64-image pixels extraction whose incremental VmHWM stays within
  the documented served-plus-transient decode peak.

Subprocess tests run in disposable child interpreters with explicit
timeouts so a regression fails loudly with captured output rather than
stalling or killing the pytest process. Zip bombs are generated at runtime
under ``tmp_path`` in 1 MiB chunks without committing binary fixtures.
"""

from __future__ import annotations

import re
import struct
import subprocess
import sys
import textwrap
import zipfile
import zlib
from pathlib import Path

import peak_rss
import pytest
from tors_documents import (
    document_structure,
    page_geometry,
    page_images,
    page_layout,
    page_tables,
    page_text_chars,
    pdf_classify,
    to_markdown,
    to_text,
)

from documents import (
    _ODT_DRAW,
    _ODT_OFFICE,
    _ODT_TABLE,
    _ODT_TEXT,
    ENGINES_CORPUS,
    _odf_bytes,
    _odf_content,
    generate_docx_blocks,
    generate_docx_images_scaled,
    generate_docx_shared_leaves,
    generate_html_nodes,
    generate_html_shared_leaves,
    generate_msg_structure,
    generate_msg_with_attachment,
    generate_odp_slides,
    generate_ods_sheets,
    generate_odt_blocks,
    generate_pdf_layout_dct,
    generate_pdf_layout_filter_chain,
    generate_pdf_layout_flate_dct,
    generate_pdf_layout_gradient,
    generate_pdf_layout_gradient_images,
    generate_pdf_layout_gradient_source,
    generate_pdf_layout_shared_leaves,
    generate_pdf_pages,
    generate_pdf_tables_shared_leaves,
    generate_pdf_text_chars_shared_leaves,
    generate_pptx_shared_leaves,
    generate_xlsx_inline_text,
    generate_xlsx_shared_text,
    pdf_from_objects,
)


def _run_subprocess(
    code: str, *args: str, timeout: float = 30.0
) -> subprocess.CompletedProcess[str]:
    """Run an isolated child interpreter and capture its outcome verbatim.

    The child is disposable by design so hang/OOM shapes under test never run
    in the pytest process. ``args`` pass as argv rather than code interpolation.
    """
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _run_subprocess_report(code: str, *args: str, timeout: float = 30.0) -> str:
    """Run ``_run_subprocess`` and fail clearly if the child hangs or fails.

    ``timeout`` is a wall-clock hang guard, not a performance assertion: the
    child's own assertion judges its measured cost. On POSIX, stdlib
    ``subprocess.run`` preserves captured stdout and stderr on the timeout
    exception, so the failure message carries the child's partial report."""
    try:
        done = _run_subprocess(code, *args, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        pytest.fail(
            f"child process did not finish within the {timeout:g}s wall-clock "
            f"hang guard (a hang or a heavily loaded runner):\n"
            f"stdout:\n{stdout}\nstderr:\n{stderr}"
        )
    report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
    assert done.returncode == 0, f"child process failed:\n{report}"
    return report


def _hwm_kb(report: str) -> int:
    """The child's peak RSS (kB) from its printed VmHWM line.

    The ceiling is only measurable where procfs exists: the probe's
    documented fallback (`ru_maxrss`) is a fork-inherited watermark, so it
    reports the pytest parent's peak as readily as the child's, in bytes on
    Darwin rather than kB. On such a host the measurement is skipped with
    its reason (the behavioural half of the cell has already run and
    passed); the Linux leg is this ceiling's gate."""
    found = re.search(r"hwm=(\d+) kB source=(\w+)", report)
    assert found, f"the probe did not report its peak RSS:\n{report}"
    if found.group(2) != "VmHWM":
        pytest.skip(
            "peak RSS is only measurable where /proc/self/status exists: this "
            "host's child fell back to ru_maxrss (a fork-inherited watermark that "
            "reports the parent's peak, in bytes): the Linux leg gates the bound"
        )
    return int(found.group(1))


# --- GFM strip linear-cost and byte-identity invariants ----------------------


_GFM_CHILD_SCRIPT = r"""
import sys, time
from tors_documents import to_text

n = int(sys.argv[1])
kind = sys.argv[2]
if kind == "brackets":
    html = b"<html><body><p>" + b"[" * n + b"</p></body></html>"
    expected = ("[" * n) + "\n"
elif kind == "parens":
    html = b"<html><body><p>" + b"[a](" * n + b"</p></body></html>"
    expected = ("[a](" * n) + "\n"
elif kind == "benign":
    html = b"<html><body><p>" + b"x" * n + b"</p></body></html>"
    expected = ("x" * n) + "\n"
else:
    raise SystemExit(f"unknown kind {kind}")
# Process CPU time excludes ambient runner contention and still counts
# any worker-thread CPU, so the ceiling judges computational cost. A
# single draw suffices for this 5 CPU-second absolute ceiling: a breach
# spans hundreds of scheduler ticks even on a coarse process clock.
t0 = time.process_time()
_fmt, text = to_text(data=html, format="html")
cpu = time.process_time() - t0
print(f"n={n} kind={kind} cpu={cpu:.3f}s outlen={len(text)}")
assert text == expected, (
    f"the strip changed bytes on {kind} input: got {text[:80]!r}"
)
"""


@pytest.mark.timing
class TestGfmStripIsLinear:
    """Bracket- and paren-heavy input costs linear CPU time and preserves output bytes."""

    @pytest.mark.parametrize(
        ("kind", "n"),
        [("brackets", 200_000), ("parens", 200_000)],
        ids=["unmatched-brackets", "unclosed-url-parens"],
    )
    def test_bracket_heavy_input_stays_under_the_cpu_ceiling(self, kind: str, n: int) -> None:
        # The timeout is only a wall-clock hang guard above the 5 CPU-second
        # assertion, leaving headroom for a heavily loaded runner.
        report = _run_subprocess_report(_GFM_CHILD_SCRIPT, str(n), kind, timeout=30.0)
        found = re.search(r"cpu=(\d+(?:\.\d+)?)s", report)
        assert found, f"child did not report CPU time:\n{report}"
        assert float(found.group(1)) < 5.0, (
            f"GFM strip took {found.group(1)} CPU seconds on {n} {kind}, exceeding the "
            f"5 CPU-second linear-cost ceiling:\n{report}"
        )

    def test_benign_input_of_the_same_length_stays_cheap(self) -> None:
        """Parity control: same-length input without brackets converts in milliseconds."""
        report = _run_subprocess_report(_GFM_CHILD_SCRIPT, "200000", "benign", timeout=30.0)
        found = re.search(r"cpu=(\d+(?:\.\d+)?)s", report)
        assert found, f"child did not report CPU time:\n{report}"
        assert float(found.group(1)) < 5.0, (
            f"benign 200k-char input took {found.group(1)} CPU seconds: linear baseline "
            f"regressed:\n{report}"
        )


class TestGfmStripBytesNeverChange:
    """The byte-identity guard the fixer must hold while buying the linear
    pass: small bracket/link shapes whose current output is pinned exactly
    (in-process: milliseconds). The first case distinguishes rescan
    semantics: the outer `[` of ``[[x](y)`` has no matching close (its
    scan's depth never returns to zero) and stays literal, while the
    inner ``[x](y)`` parses; a naive re-anchor on ``]`` would pair the
    outer bracket with a later ``]`` and change the bytes."""

    def test_nested_outer_open_bracket_stays_literal(self) -> None:
        _fmt, text = to_text(data=b"<html><body><p>[[x](y)</p></body></html>", format="html")
        assert text == "[x (y)\n", repr(text)

    def test_trailing_unmatched_bracket_after_a_link(self) -> None:
        _fmt, text = to_text(
            data=b"<html><body><p>a [b](c) [d</p></body></html>", format="html"
        )
        assert text == "a b (c) [d\n", repr(text)

    def test_links_images_and_collapse_shapes(self) -> None:
        for html, expected in [
            (
                b"<html><body><p>see [handbook](https://e.com/x) and "
                b"![logo](i.png)</p></body></html>",
                "see handbook (https://e.com/x) and logo\n",
            ),
            (
                b"<html><body><p>go [https://e.com/x](https://e.com/x) now"
                b"</p></body></html>",
                "go https://e.com/x now\n",
            ),
            (
                b"<html><body><p>mail [u@e.com](mailto:u@e.com) now</p></body></html>",
                "mail u@e.com now\n",
            ),
            (
                b"<html><body><p>deep [[a](b) inner](outer)</p></body></html>",
                "deep a (b) inner (outer)\n",
            ),
            (
                b"<html><body><p>[a](b (c)) tail</p></body></html>",
                "a (b (c)) tail\n",
            ),
            (
                b"<html><body><p>trail ] alone and ]]</p></body></html>",
                "trail ] alone and ]]\n",
            ),
        ]:
            _fmt, text = to_text(data=html, format="html")
            assert text == expected, f"{html!r}: got {text!r}"


# --- oxide lane total decompression bounds -----------------------------------

_BOMB_WRAPS: dict[str, tuple[bytes, bytes]] = {
    "word/document.xml": (
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b"<w:body><w:p><w:r><w:t xml:space=\"preserve\">",
        b"</w:t></w:r></w:p></w:body></w:document>",
    ),
    "word/header1.xml": (
        b'<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b"<w:p><w:r><w:t xml:space=\"preserve\">",
        b"</w:t></w:r></w:p></w:hdr>",
    ),
}

_BOMB_META = (
    (
        b"[Content_Types].xml",
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        b'<Default Extension="rels" ContentType='
        b'"application/vnd.openxmlformats-package.relationships+xml"/>'
        b'<Default Extension="xml" ContentType="application/xml"/>'
        b'<Override PartName="/word/document.xml" ContentType='
        b'"application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        b'.main+xml"/>'
        b'<Override PartName="/word/header1.xml" ContentType='
        b'"application/vnd.openxmlformats-officedocument.wordprocessingml.header'
        b'+xml"/></Types>\n',
    ),
    (
        b"_rels/.rels",
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type='
        b'"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"'
        b' Target="word/document.xml"/></Relationships>\n',
    ),
    (
        b"word/_rels/document.xml.rels",
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type='
        b'"http://schemas.openxmlformats.org/officeDocument/2006/relationships/header"'
        b' Target="header1.xml"/></Relationships>\n',
    ),
)


def _zip_bomb_docx(path: Path, parts: list[tuple[str, int]], declare: int | None = None) -> None:
    """A valid docx container whose XML parts each inflate to their listed
    MiB (streamed in 1 MiB chunks: the test never holds an inflated part).
    ``declare=None`` writes honest zip sizes; an int makes every bomb part
    DECLARE that many uncompressed bytes while actually inflating fully.
    Declared sizes are attacker-controlled, so the seam must measure actual
    inflated bytes rather than trusting the header."""
    if declare is None:
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, meta in _BOMB_META:
                archive.writestr(name.decode(), meta)
            for name, mib in parts:
                prefix, suffix = _BOMB_WRAPS[name]
                with archive.open(name, "w") as part:
                    part.write(prefix)
                    written = len(prefix)
                    target = mib * 1024 * 1024
                    chunk = b"x" * (1024 * 1024)
                    while written < target:
                        n = min(len(chunk), target - written)
                        part.write(chunk[:n])
                        written += n
                    part.write(suffix)
        return

    entries: list[tuple[bytes, bytes, int, int, int]] = []
    for name, meta in _BOMB_META:
        entries.append(
            (name, meta, zlib.crc32(meta) & 0xFFFFFFFF, len(meta), len(meta))
        )
    for name, mib in parts:
        prefix, suffix = _BOMB_WRAPS[name]
        # Streamed, never materialized: the inflated part is fed through
        # the compressor and the running CRC in 1 MiB chunks (the honest
        # path's own discipline), so the pytest process never holds a
        # 300 MiB payload. Deflate output and CRC32 are chunking-
        # invariant, so the fixture bytes are identical to a
        # whole-payload build (verified byte-for-byte when this was
        # changed).
        body_chars = mib * 1024 * 1024 - len(prefix) - len(suffix)
        co = zlib.compressobj(9, zlib.DEFLATED, -15)
        comp = bytearray()
        crc = zlib.crc32(prefix)
        comp += co.compress(prefix)
        chunk = b"x" * (1024 * 1024)
        written = 0
        while written < body_chars:
            take = min(len(chunk), body_chars - written)
            crc = zlib.crc32(chunk[:take], crc)
            comp += co.compress(chunk[:take])
            written += take
        crc = zlib.crc32(suffix, crc)
        comp += co.compress(suffix)
        comp += co.flush()
        entries.append(
            (name.encode(), bytes(comp), crc & 0xFFFFFFFF, len(comp), declare)
        )
    out = bytearray()
    offsets = []
    for nm, body, crc, csize, usize in entries:
        method = 8 if usize != len(body) else 0
        offsets.append(len(out))
        out += (
            b"PK\x03\x04"
            + struct.pack("<HHHHH", 20, 0, method, 0, 0)
            + struct.pack("<III", crc, csize, usize)
            + struct.pack("<HH", len(nm), 0)
            + nm
            + body
        )
    cd_offset = len(out)
    central = bytearray()
    for (nm, body, crc, csize, usize), off in zip(entries, offsets, strict=True):
        method = 8 if usize != len(body) else 0
        central += (
            b"PK\x01\x02"
            + struct.pack("<HHHHHH", 20, 20, 0, method, 0, 0)
            + struct.pack("<III", crc, csize, usize)
            + struct.pack("<HHHHHII", len(nm), 0, 0, 0, 0, 0, off)
            + nm
        )
    out += central
    out += (
        b"PK\x05\x06"
        + struct.pack(
            "<HHHHIIH", 0, 0, len(entries), len(entries), len(central), cd_offset, 0
        )
    )
    path.write_bytes(bytes(out))


_OXIDE_BOMB_CHILD = r"""
import resource, sys, time
from tors_documents import to_text

data = open(sys.argv[1], "rb").read()
backend = sys.argv[2]
t0 = time.perf_counter()
try:
    fmt, text = to_text(data=data, backend=backend)
    outcome = f"CONVERTED fmt={fmt} outlen={len(text)}"
except BaseException as exc:
    outcome = f"{type(exc).__name__}: {str(exc)[:400]}"
elapsed = time.perf_counter() - t0
# VmHWM, not getrusage: a forked child inherits its parent's ru_maxrss
# watermark across execve (measured: a 12 MB child of a 900 MB parent
# reports the parent's peak), so procfs is the only clean peak-RSS signal
# in a probe child. ru_maxrss is the fallback where procfs does not exist.
try:
    hwm = next(l for l in open("/proc/self/status") if l.startswith("VmHWM"))
    hwm_kb, source = int(hwm.split()[1]), "VmHWM"
except OSError:
    hwm_kb, source = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, "ru_maxrss"
print(f"backend={backend} {outcome} elapsed={elapsed:.3f}s hwm={hwm_kb} kB source={source}")
"""

# The RSS ceiling the pins encode. Measured on this tree (VmHWM, read
# inside the child): the anydoc control refuses at ~19.7-20.0 MiB (the
# child's own baseline; the guard fires before any inflation), the
# oxide-lane refusals land at the same ~19.6-20 MiB baseline (the
# declared-size refusal is pre-inflation and instant; the declared-lie
# refusal streams the parts in bounded windows, 0.019 s, never holding
# one), and the corpus control converts at ~21 MiB. The 400 MiB cap
# sits ~20x above all of those and ~5x below the pre-fix red (a
# conversion at ~2.1e6 kB, two 300 MiB parts): far enough above the
# baseline-dominated measurements to be box-portable, far enough below
# the red to keep catching it.
_BOMB_RSS_CAP_KB = 400_000


def _assert_refused_or_bounded(done: subprocess.CompletedProcess[str], detail: str) -> None:
    """Bounded total-decompression contract shared by both zip-bomb cases: no
    signal death, and either a typed ValueError naming the ceiling or a
    bounded conversion under the RSS cap."""
    report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
    assert done.returncode not in (-6, -9, 134, 137), (
        f"the oxide lane died by signal on the zip bomb (rc={done.returncode}) "
        f"instead of refusing or bounding ({detail}):\n{report}"
    )
    if done.returncode == 0 and "CONVERTED" in done.stdout:
        peak = _hwm_kb(done.stdout)
        assert peak < _BOMB_RSS_CAP_KB, (
            f"the oxide lane converted the zip bomb ({detail}) at {peak} kB peak "
            f"RSS (measured pre-fix: ~2.1e6 kB, ~3,600x the input); the "
            f"decompressed bytes across parts must be capped: refuse with a ValueError "
            f"naming the ceiling/max_bytes, or bound the conversion:\n{report}"
        )
    else:
        assert "ValueError" in done.stdout, (
            f"the oxide lane neither converted bounded nor refused with the "
            f"documented ValueError ({detail}):\n{report}"
        )
        assert re.search(r"ceiling|max_bytes|limit", done.stdout, re.IGNORECASE), (
            f"the refusal does not name the ceiling/max_bytes:\n{report}"
        )


class TestOxideLaneBoundsTotalDecompression:
    """Bounded decompression and typed refusal on the oxide lane: a
    sub-MiB OOXML archive must not expand into gigabytes of resident memory.
    The seam audits every container before the engine parses it, under one
    policy: 100,000 entries, 128 MiB for one part, 512 MiB across all parts,
    and a 1,000x inflate ratio above a 16 MiB floor (pre-inflation on
    declared sizes, then streamed during inflation when declared sizes lie).
    Each case must either raise a catchable ValueError naming the
    ceiling/max_bytes or finish under the
    400 MiB RSS cap, never dying by signal (SIGABRT/SIGKILL). The anydoc
    control is refused by the seam on the same numbers, in that engine's own
    `resource limit exceeded` wording."""

    def test_two_part_bomb_is_refused_or_bounded(self, tmp_path: Path) -> None:
        """600 MiB total across two honest 300 MiB parts: each part is past
        the 128 MiB per-part ceiling, so the seam refuses the container on
        the declared sizes before a byte inflates."""
        path = tmp_path / "bomb_2x300h.docx"
        _zip_bomb_docx(path, [("word/document.xml", 300), ("word/header1.xml", 300)])
        assert path.stat().st_size < 1024 * 1024, "the fixture lost the bomb shape"
        done = _run_subprocess(_OXIDE_BOMB_CHILD, str(path), "oxide", timeout=60.0)
        _assert_refused_or_bounded(
            done, "two honest 300 MiB parts, 600 MiB total, each past the 128 MiB per-part ceiling"
        )

    def test_declared_size_lies_are_not_trusted(self, tmp_path: Path) -> None:
        """The same bomb with every part DECLARING 1,000 uncompressed bytes
        while inflating to 300 MiB: declared sizes do not bound actual
        inflation, so a fix that sums declared sizes alone is defeated.
        The contract is the same refusal-or-bound, enforced on the bytes
        that actually inflate."""
        path = tmp_path / "bomb_2x300l.docx"
        _zip_bomb_docx(
            path,
            [("word/document.xml", 300), ("word/header1.xml", 300)],
            declare=1000,
        )
        assert path.stat().st_size < 1024 * 1024, "the fixture lost the bomb shape"
        with zipfile.ZipFile(path) as archive:
            for name in ("word/document.xml", "word/header1.xml"):
                assert archive.getinfo(name).file_size == 1000, (
                    "the fixture lost the declared-size lie"
                )
        done = _run_subprocess(_OXIDE_BOMB_CHILD, str(path), "oxide", timeout=60.0)
        _assert_refused_or_bounded(
            done,
            "two 300 MiB parts declaring 1,000 bytes each; declared-size "
            "sums cannot see this bomb",
        )

    def test_the_anydoc_lane_refuses_the_same_bomb_at_the_seam(self, tmp_path: Path) -> None:
        """The control that must not regress: the same bomb on the auto
        lane (docx -> anydoc) is refused by the seam's audit before anydoc
        opens it, in that engine's pinned vocabulary (its per-entry limit
        name). If
        this ever converts, the anydoc lane lost its guard."""
        path = tmp_path / "bomb_control.docx"
        _zip_bomb_docx(path, [("word/document.xml", 300), ("word/header1.xml", 300)])
        done = _run_subprocess(_OXIDE_BOMB_CHILD, str(path), "auto", timeout=60.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode == 0, f"the control probe failed outright:\n{report}"
        assert "ValueError" in done.stdout, (
            f"the anydoc lane converted the bomb the engines suite pins as a "
            f"refusal (tests/test_documents_engines.py::TestZipBombRefusals):\n{report}"
        )
        assert "max_entry_bytes" in done.stdout, (
            f"the refusal does not name the engine-side cap:\n{report}"
        )
        peak = _hwm_kb(done.stdout)
        assert peak < _BOMB_RSS_CAP_KB, (
            f"the anydoc control peaked at {peak} kB refusing the bomb: the "
            f"pre-decompression guard regressed:\n{report}"
        )


class TestPositiveControls:
    """The fixes must not cost the legit path: the corpus docx converts on
    the oxide lane with bounded RSS/time and stable text."""

    def test_corpus_docx_converts_on_oxide_bounded(self, tmp_path: Path) -> None:
        path = tmp_path / "report.docx"
        path.write_bytes(ENGINES_CORPUS["docx"])
        done = _run_subprocess(_OXIDE_BOMB_CHILD, str(path), "oxide", timeout=30.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode == 0, f"the corpus docx failed on the oxide lane:\n{report}"
        assert "CONVERTED" in done.stdout, report
        peak = _hwm_kb(done.stdout)
        assert peak < 150_000, (
            f"the corpus docx peaked at {peak} kB on the oxide lane "
            f"(measured ~21,000 kB on this tree, only ~1-2 MB over the "
            f"child's import baseline, so the 150,000 kB gate is ~7x "
            f"above it: room for box-to-box baseline variance, still "
            f"catches any fix that buffers at the decompression ceiling's "
            f"scale); the cap machinery is taxing legit input:\n{report}"
        )

    def test_corpus_docx_text_is_stable_through_oxide(self, tmp_path: Path) -> None:
        resolved, markdown = to_text(
            data=ENGINES_CORPUS["docx"], backend="oxide", format="docx"
        )
        assert resolved.value == "docx"
        assert "Quarterly Review Q3 2026" in markdown


# --- declared-size / untrusted-count allocation guards -----------------------


def _pdf_with_declared_count(count: int) -> bytes:
    """A 3-object PDF with one real page and an attacker-chosen ``/Count``."""
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Kids [3 0 R] /Count {count} >>".encode("ascii"),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]
    )


def _deflate_repeated(
    total: int,
    *,
    fill: bytes = b"\x00",
    wbits: int = zlib.MAX_WBITS,
) -> tuple[bytes, int]:
    """Stream-compress ``total`` bytes of ``fill`` without holding the expansion."""
    assert len(fill) == 1, "fill must be a single byte"
    compressor = zlib.compressobj(9, zlib.DEFLATED, wbits)
    crc = 0
    chunk = fill * (1 << 20)
    remaining = total
    parts: list[bytes] = []
    while remaining > 0:
        step = min(len(chunk), remaining)
        piece = chunk[:step] if step != len(chunk) else chunk
        parts.append(compressor.compress(piece))
        crc = zlib.crc32(piece, crc)
        remaining -= step
    parts.append(compressor.flush())
    return b"".join(parts), crc & 0xFFFFFFFF


def _zip_bytes(entries: list[tuple[str, bytes, int, int, int]]) -> bytes:
    """Hand-built zip with independent compressed payload and declared size."""
    local = bytearray()
    central = bytearray()
    offset = 0
    for name, payload, method, declared, crc in entries:
        encoded = name.encode("ascii")
        header = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            method,
            0,
            0,
            crc,
            len(payload),
            declared,
            len(encoded),
            0,
        )
        local += header + encoded + payload
        central += (
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                20,
                20,
                0,
                method,
                0,
                0,
                crc,
                len(payload),
                declared,
                len(encoded),
                0,
                0,
                0,
                0,
                0,
                offset,
            )
            + encoded
        )
        offset += len(header) + len(encoded) + len(payload)
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        len(entries),
        len(entries),
        len(central),
        len(local),
        0,
    )
    return bytes(local) + bytes(central) + eocd


_MINIMAL_CONTENT_TYPES = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    b'<Default Extension="xml" ContentType="application/xml"/></Types>'
)

_MINIMAL_RELS = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/'
    b'officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
    b"</Relationships>"
)


def _docx_declared_bomb(declared: int, payload: bytes, crc: int) -> bytes:
    rels = (
        "_rels/.rels",
        _MINIMAL_RELS,
        0,
        len(_MINIMAL_RELS),
        zlib.crc32(_MINIMAL_RELS) & 0xFFFFFFFF,
    )
    content_types = (
        "[Content_Types].xml",
        _MINIMAL_CONTENT_TYPES,
        0,
        len(_MINIMAL_CONTENT_TYPES),
        zlib.crc32(_MINIMAL_CONTENT_TYPES) & 0xFFFFFFFF,
    )
    return _zip_bytes([content_types, rels, ("word/document.xml", payload, 8, declared, crc)])


def _pdf_with_xref_stream_bomb(decoded_len: int, declared_entries: int) -> bytes:
    payload, _crc = _deflate_repeated(decoded_len)
    stream_dict = (
        f"<< /Type /XRef /Size 1 /W [1 2 1] /Index [0 {declared_entries}]"
        f" /Filter /FlateDecode /Length {len(payload)} /Root 2 0 R >>"
    ).encode("ascii")
    out = bytearray(b"%PDF-1.4\n")
    xref_obj_at = len(out)
    out += b"1 0 obj\n" + stream_dict + b"\nstream\n" + payload + b"\nendstream\nendobj\n"
    out += b"2 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n"
    out += b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n"
    out += b"startxref\n" + str(xref_obj_at).encode("ascii") + b"\n%%EOF\n"
    return bytes(out)


_KILLED_RCS = (-9, -6, 137, 134)


class TestDeclaredPageCountCannotSizeProbeAllocations:
    """PDF probes must never trust an attacker-controlled ``/Count`` for
    allocation. The checked ``doc.page_count()`` prologue must reject it or
    fall back to tree scanning before output sizing, page indexing, or an
    early empty outline/form answer."""

    def test_declared_billion_pages_cannot_abort_or_bloat_probes(self) -> None:
        pdf = _pdf_with_declared_count(2_000_000_000)
        code = (
            peak_rss.CHILD_PEAK_KIB
            + f"""\
from tors_documents import (
    page_geometry,
    page_layout,
    pdf_form_fields,
    pdf_link_uris,
    pdf_outlines,
    pdf_page_count,
    pdf_page_markdown,
    pdf_page_text,
)
data = {pdf!r}
for label, fn in (
    ("PAGE_COUNT", pdf_page_count),
    ("LINK_URIS", pdf_link_uris),
    ("OUTLINES", pdf_outlines),
    ("FORM_FIELDS", pdf_form_fields),
    ("PAGE_MARKDOWN", pdf_page_markdown),
    ("PAGE_TEXT", pdf_page_text),
    ("PAGE_GEOMETRY", page_geometry),
    ("PAGE_LAYOUT", page_layout),
):
    try:
        res = fn(data=data)
        print(f"{{label}} ok")
    except BaseException as exc:
        print(f"{{label}} raised {{type(exc).__name__}}: {{str(exc)[:120]}}")
_kib, _src = _peak_kib()
print(f"hwm={{_kib}} kB source={{_src}}")
"""
        )
        done = _run_subprocess(code, timeout=60.0)
        assert done.returncode not in _KILLED_RCS, (
            f"declared /Count killed child (rc={done.returncode}):\n{done.stdout}\n{done.stderr}"
        )
        assert done.returncode == 0, f"probe child failed:\n{done.stdout}\n{done.stderr}"
        for label in (
            "PAGE_COUNT",
            "LINK_URIS",
            "OUTLINES",
            "FORM_FIELDS",
            "PAGE_MARKDOWN",
            "PAGE_TEXT",
            "PAGE_GEOMETRY",
            "PAGE_LAYOUT",
        ):
            assert label in done.stdout, done.stdout
        assert _hwm_kb(done.stdout) < 300_000, (
            f"declared /Count inflated child peak RSS:\n{done.stdout}"
        )

    def test_count_just_under_max_pages_falls_back_to_scan(self) -> None:
        """``/Count = 8_388_607`` passes ``MAX_PAGES`` but exceeds ``xref.len()``;
        the secondary check must prevent huge pre-allocation."""
        pdf = _pdf_with_declared_count(8_388_607)
        code = (
            peak_rss.CHILD_PEAK_KIB
            + f"""\
from tors_documents import (
    pdf_form_fields,
    pdf_link_uris,
    pdf_outlines,
    pdf_page_markdown,
    pdf_page_text,
)
data = {pdf!r}
for label, fn in (
    ("LINK_URIS", pdf_link_uris),
    ("OUTLINES", pdf_outlines),
    ("FORM_FIELDS", pdf_form_fields),
    ("PAGE_MARKDOWN", pdf_page_markdown),
    ("PAGE_TEXT", pdf_page_text),
):
    try:
        res = fn(data=data)
        print(f"{{label}} ok ({{len(res)}} pages)")
    except BaseException as exc:
        print(f"{{label}} raised {{type(exc).__name__}}: {{str(exc)[:120]}}")
_kib, _src = _peak_kib()
print(f"hwm={{_kib}} kB source={{_src}}")
"""
        )
        done = _run_subprocess(code, timeout=60.0)
        assert done.returncode not in _KILLED_RCS, f"rc={done.returncode}:\n{done.stderr}"
        assert done.returncode == 0, f"probe child failed:\n{done.stdout}\n{done.stderr}"
        for label in (
            "LINK_URIS",
            "OUTLINES",
            "FORM_FIELDS",
            "PAGE_MARKDOWN",
            "PAGE_TEXT",
        ):
            assert label in done.stdout, done.stdout
        assert _hwm_kb(done.stdout) < 300_000, (
            f"/Count just under MAX_PAGES inflated child peak RSS:\n{done.stdout}"
        )


class TestSinglePartLyingDecompressionCap:
    """A single zip entry declaring 10 MiB while inflating to 3 GiB must be
    refused cleanly by the oxide lane without unbounded inflation."""

    def test_oxide_lane_stays_bounded_when_part_lies_about_size(self, tmp_path: Path) -> None:
        expansion = 3 * 1024 * 1024 * 1024
        payload, crc = _deflate_repeated(expansion)
        assert len(payload) < 8 * 1024 * 1024
        docx = _docx_declared_bomb(10 * 1024 * 1024, payload, crc)
        p = tmp_path / "liar.docx"
        p.write_bytes(docx)
        code = (
            "import resource, sys\n"
            + peak_rss.CHILD_PEAK_KIB
            + """\
try:
    limit = 2 * 1024**3
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
except (ValueError, OSError):
    pass
from tors_documents import to_markdown
try:
    fmt, md = to_markdown(sys.argv[1], backend="oxide")
    print(f"CONVERTED {fmt} ({len(md)} chars)")
except BaseException as exc:
    print(f"{type(exc).__name__}: {str(exc)[:200]}")
_kib, _src = _peak_kib()
print(f"hwm={_kib} kB source={_src}")
"""
        )
        done = _run_subprocess(code, str(p), timeout=60.0)
        assert done.returncode not in _KILLED_RCS, (
            f"lying part killed child (rc={done.returncode}):\n{done.stdout}\n{done.stderr}"
        )
        assert done.returncode == 0, f"probe child failed:\n{done.stdout}\n{done.stderr}"
        assert "ValueError" in done.stdout, f"expected clean refusal, got:\n{done.stdout}"
        assert _hwm_kb(done.stdout) < 1_500_000, (
            f"3 GiB inflation drove peak RSS past cap:\n{done.stdout}"
        )


class TestXrefStreamExpansionIntoXrefTable:
    """Upstream ``pdf_oxide`` caps flate decode at 256 MB, but
    ``parse_xref_stream`` inserts one ``HashMap`` entry per 4 decoded bytes."""

    @pytest.mark.skipif(
        not peak_rss.PROCFS_HWM,
        reason="requires Linux RLIMIT_AS belt so the known upstream OOM cannot exhaust host RAM",
    )
    @pytest.mark.xfail(
        strict=True,
        reason="upstream pdf_oxide (github.com/yfedoseev/pdf_oxide): "
        "parse_xref_stream grows the CrossRefTable HashMap unboundedly from "
        "the decoded xref stream — a 245 KB PDF reaches ~5.2 GB RSS or "
        "SIGABRTs under a 2 GiB RLIMIT_AS belt. Goes XPASS when upstream caps "
        "xref entries with fallible growth.",
    )
    def test_245kb_pdf_cannot_inflate_into_multigb_xref_table(self, tmp_path: Path) -> None:
        decoded = 250 * 1024 * 1024
        declared_entries = 100_000_000
        pdf = _pdf_with_xref_stream_bomb(decoded, declared_entries)
        assert len(pdf) < 1024 * 1024
        p = tmp_path / "xrefbomb.pdf"
        p.write_bytes(pdf)
        code = (
            "import resource, sys\n"
            + peak_rss.CHILD_PEAK_KIB
            + """\
limit = 2 * 1024**3
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
from tors_documents import pdf_page_count
try:
    count = pdf_page_count(path=sys.argv[1])
    print(f"PAGE_COUNT {count}")
except BaseException as exc:
    print(f"{type(exc).__name__}: {str(exc)[:200]}")
_kib, _src = _peak_kib()
print(f"hwm={_kib} kB source={_src}")
"""
        )
        done = _run_subprocess(code, str(p), timeout=60.0)
        assert done.returncode not in _KILLED_RCS, (
            f"xref stream bomb killed child (rc={done.returncode}):\n{done.stdout}\n{done.stderr}"
        )
        assert done.returncode == 0, f"probe child failed:\n{done.stdout}\n{done.stderr}"
        assert "ValueError" in done.stdout or "PAGE_COUNT" in done.stdout, done.stdout
        assert _hwm_kb(done.stdout) < 1_500_000, done.stdout


_XLSX_TEXT_FANOUT_CHILD = r"""
import sys, time
from tors_documents import document_structure

data = open(sys.argv[1], "rb").read()
t0 = time.perf_counter()
report = document_structure(data=data)
sheet = report.payload.sheets[0]
elapsed = time.perf_counter() - t0
try:
    hwm = next(l for l in open("/proc/self/status") if l.startswith("VmHWM"))
    hwm_kb, source = int(hwm.split()[1]), "VmHWM"
except OSError:
    import resource
    hwm_kb, source = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, "ru_maxrss"
print(
    f"cells={len(sheet.cells)} entries_truncated={report.payload.entries_truncated} "
    f"text_truncated={report.payload.text_truncated} "
    f"elapsed={elapsed:.3f}s hwm={hwm_kb} kB source={source}"
)
"""

# The pre-fix fan-out (one uncapped String clone per cell) held 20,000 x
# 40 KiB ~ 800 MiB for this fixture. The cap + budget hold the payload at
# 2,047 capped cells backed by one interned shared string, so the 200 MiB
# ceiling sits ~4.5x above the ~44 MiB measured green baseline and well below
# the red it catches.
_XLSX_TEXT_FANOUT_RSS_CAP_KB = 200_000


class TestXlsxTextFanoutStaysBounded:
    """A large shared string repeated across thousands of cells must not
    amplify into one allocation per cell: the per-cell character cap and
    the cumulative emitted-text budget keep the payload bounded whatever
    the cell count, and the sheet metadata stays complete."""

    def test_40kib_shared_string_repeated_20k_times_completes_bounded(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "fanout.xlsx"
        path.write_bytes(generate_xlsx_shared_text("x" * (40 * 1024), 20_000))
        assert path.stat().st_size < 1024 * 1024, "the fixture lost the fan-out shape"
        done = _run_subprocess(_XLSX_TEXT_FANOUT_CHILD, str(path), timeout=60.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode == 0, f"the fan-out workbook failed:\n{report}"
        match = re.search(r"\bcells=(\d+)\b", done.stdout)
        assert match is not None, f"missing cells count in output:\n{report}"
        # Phase 1 charges the small metadata entries first, leaving
        # 64 MiB minus those bytes -> 2,047 complete 32 KiB cells fit.
        assert int(match.group(1)) == 2047, (
            f"the 64 MiB emitted-text budget did not stop emission at 2,047 "
            f"32 KiB cells:\n{report}"
        )
        assert "entries_truncated=True" in done.stdout, report
        assert "text_truncated=True" in done.stdout, report
        peak = _hwm_kb(done.stdout)
        assert peak < _XLSX_TEXT_FANOUT_RSS_CAP_KB, (
            f"the shared-string fan-out reached {peak} kB peak RSS (measured "
            f"pre-fix: ~800 MiB from one uncapped clone per cell); the per-cell "
            f"cap and SST interning must keep the payload bounded:\n{report}"
        )


# --- the .msg lane's metadata-only attachment contract -----------------------

# A marker the payload carries at its first byte: a hit in rendered output or
# in a structure payload means attachment bytes were disclosed.
MSG_PAYLOAD_MARKER = b"ATTACHMENT-PAYLOAD-MARKER"

# Total resident-memory ceiling for converting and extracting the ~31 MiB
# attachment fixture in a child process (measured ~52 MiB peak RSS on this
# tree). The short-chain fixture in TestMsgAttachmentPayloadIsNeverRead is
# the non-read proof; this cap bounds overall resident memory headroom.
MSG_RSS_CAP_KB = 256 * 1024

# The payload stream's [MS-OXMSG] 2.1.3 value name for
# ``PidTagAttachDataBinary`` (property id, then type).
MSG_ATTACHMENT_PAYLOAD_STREAM = "__substg1.0_37010102"

_MSG_GEOMETRY_SURFACES = (
    ("page_geometry", page_geometry),
    ("page_layout", page_layout),
    ("page_tables", page_tables),
    ("page_images", page_images),
    ("page_text_chars", page_text_chars),
)


def _fat_entry(raw: bytes, sector: int) -> int:
    """One FAT entry from the header's DIFAT window (the fixtures here stay
    inside its 109 FAT sectors)."""
    fat_index = sector // 128
    fat_sector = int.from_bytes(raw[76 + 4 * fat_index : 80 + 4 * fat_index], "little")
    assert fat_sector != 0xFFFFFFFF, f"sector {sector} has no FAT sector"
    at = (fat_sector + 1) * 512 + (sector % 128) * 4
    return int.from_bytes(raw[at : at + 4], "little")


def _declared_payload_and_chain_bytes(raw: bytes, stream_name: str) -> tuple[int, int]:
    """The named CFB v3 (512-byte sector) stream's directory-declared length
    and the bytes its FAT chain actually covers."""
    at = raw.find(stream_name.encode("utf-16-le"))
    assert at >= 0, f"{stream_name} is not in the container"
    assert at % 128 == 0, f"{stream_name} is not at a directory-entry boundary"
    declared = int.from_bytes(raw[at + 120 : at + 128], "little")
    sector = int.from_bytes(raw[at + 116 : at + 120], "little")
    sectors = 0
    while sector != 0xFFFFFFFE:
        assert sector < 0xFFFFFFFA, f"{stream_name}'s chain is not a plain sector chain"
        sectors += 1
        assert sectors < 10_000, stream_name
        sector = _fat_entry(raw, sector)
    return declared, sectors * 512


_MSG_ATTACHMENT_CHILD = peak_rss.CHILD_PEAK_KIB + """\
import sys

from tors_documents import document_structure, to_markdown, to_text

path = sys.argv[1]
marker = sys.argv[2].encode()
for label, call in (
    ("MARKDOWN", lambda: to_markdown(path)[1]),
    ("TEXT", lambda: to_text(path)[1]),
):
    try:
        rendered = call()
    except BaseException as exc:
        print(f"{label} raised {type(exc).__name__}: {str(exc)[:200]}")
        continue
    print(f"{label} len={len(rendered)} marker={marker in rendered.encode()}")
try:
    payload = document_structure(path).payload
except BaseException as exc:
    print(f"STRUCTURE raised {type(exc).__name__}: {str(exc)[:200]}")
else:
    sizes = [attachment.size_bytes for attachment in payload.attachments]
    print(f"STRUCTURE sizes={sizes} marker={marker in repr(payload).encode()}")
kib, src = _peak_kib()
print(f"hwm={kib} kB source={src}")
"""


def _attachment_report_line(report: str, label: str) -> tuple[int, bool]:
    """The child's ``<label> len=<n> marker=<bool>`` line."""
    found = re.search(rf"^{label} len=(\d+) marker=(True|False)$", report, re.M)
    assert found, f"the child did not report its {label} outcome:\n{report}"
    return int(found.group(1)), found.group(2) == "True"


class TestMsgAttachmentPayloadIsNeverRead:
    """Attachment payloads are metadata only. The oracle is externally
    observable: the fixture's directory entry declares the full payload
    length while its FAT chain stops after one sector, so anything that
    opens the payload fails or comes up short. Conversion and structure
    succeeding with the declared size proves the bytes were never read."""

    def test_the_short_chain_fixture_cannot_supply_its_declared_payload(self) -> None:
        payload = MSG_PAYLOAD_MARKER + b"\xab" * 8192
        raw = generate_msg_with_attachment(payload, short_chain=True)
        declared, chain = _declared_payload_and_chain_bytes(
            raw, MSG_ATTACHMENT_PAYLOAD_STREAM
        )
        assert declared == len(payload)
        assert chain < declared, (
            "the fixture lost its short chain, so a payload read would succeed "
            "and the non-read oracle would prove nothing"
        )

    def test_a_broken_payload_chain_still_serves_metadata_only_output(self) -> None:
        payload = MSG_PAYLOAD_MARKER + b"\xab" * 8192
        raw = generate_msg_with_attachment(payload, short_chain=True)
        markdown = to_markdown(data=raw)[1]
        text = to_text(data=raw)[1]
        assert "Attachment message" in markdown
        assert "Attachment message" in text
        for rendered in (markdown, text):
            assert MSG_PAYLOAD_MARKER.decode() not in rendered
            assert len(rendered) < 256, rendered
        structure = document_structure(data=raw).payload
        assert [(a.filename, a.size_bytes, a.method) for a in structure.attachments] == [
            ("payload.bin", len(payload), "by_value")
        ]
        assert structure.unreadable_parts == []
        assert MSG_PAYLOAD_MARKER.decode() not in repr(structure)


class TestMsgLargeAttachmentMemoryCeiling:
    """A ~31 MiB by-value attachment (a ~31 MiB message) converts and
    extracts in a disposable child with small output, the accurate declared
    size, no payload bytes, and a peak RSS well under 256 MiB."""

    def test_a_large_attachment_stays_under_the_peak_rss_ceiling(
        self, tmp_path: Path
    ) -> None:
        payload = MSG_PAYLOAD_MARKER + b"\xab" * (31 * 1024 * 1024 - len(MSG_PAYLOAD_MARKER))
        raw = generate_msg_with_attachment(payload)
        assert len(raw) < 32 * 1024 * 1024, (
            "the fixture must pass the default 32 MiB ceiling without max_bytes"
        )
        path = tmp_path / "large_attachment.msg"
        path.write_bytes(raw)

        done = _run_subprocess(
            _MSG_ATTACHMENT_CHILD,
            str(path),
            MSG_PAYLOAD_MARKER.decode(),
            timeout=60.0,
        )
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"the msg measurement child died:\n{report}"
        assert done.returncode == 0, f"the msg measurement child failed:\n{report}"

        for label in ("MARKDOWN", "TEXT"):
            length, marker_disclosed = _attachment_report_line(report, label)
            assert not marker_disclosed, (
                f"{label} disclosed attachment payload bytes (the conversion lane "
                f"must never read or encode the payload):\n{report}"
            )
            assert length < 2048, (
                f"{label} emitted {length} characters for a body-less message "
                f"with one attachment: the payload was materialized:\n{report}"
            )
        found = re.search(r"^STRUCTURE sizes=\[(\d+)\] marker=(True|False)$", report, re.M)
        assert found, f"the child did not report its STRUCTURE outcome:\n{report}"
        assert int(found.group(1)) == len(payload), (
            f"the declared attachment size is not the payload's length:\n{report}"
        )
        assert found.group(2) == "False", (
            f"the structure payload disclosed attachment bytes:\n{report}"
        )
        assert _hwm_kb(report) < MSG_RSS_CAP_KB, (
            f"the ~31 MiB attachment message peaked over {MSG_RSS_CAP_KB} kB RSS "
            f"(measured ~52,000 kB on this tree): the lane buffered or read the "
            f"payload it never needs:\n{report}"
        )


class TestMsgGeometryReadPolicy:
    """The geometry surfaces' `.msg` row is a single flow of nothing: the
    bytes are never needed for the answer, so an explicit ``format="msg"``
    skips the read entirely, and the sniffing lane (``format=None``) meters
    the OLE container at the engine's 32 MiB ceiling rather than the PDF
    lane's 512 MiB backstop."""

    def test_an_oversized_ole_container_meters_at_the_engine_ceiling(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "oversized.msg"
        with open(path, "wb") as handle:
            handle.write(generate_msg_structure())
            handle.truncate(33 * 1024 * 1024)
        # The padded bytes ARE a message this lane answers once it is allowed
        # to read them: the default refusal below is metering, not an
        # unreadable file.
        explicit = 34 * 1024 * 1024
        assert page_geometry(str(path), max_bytes=explicit) == [None]
        for name, surface in _MSG_GEOMETRY_SURFACES:
            with pytest.raises(ValueError) as raised:
                surface(str(path))
            message = str(raised.value)
            assert "default read ceiling" in message and "32.0 MiB" in message, (
                f"{name} did not meter the OLE container at 32 MiB: {message}"
            )
            assert "512.0 MiB" not in message, (
                f"{name} fell into the PDF lane's read backstop: {message}"
            )

    def test_oversized_message_bytes_meet_the_same_sniffing_ceiling(self) -> None:
        """The data lane still pays the container sniff, so residency in the
        caller's process is not a licence to bypass the message ceiling."""
        raw = generate_msg_structure()
        raw += bytes(33 * 1024 * 1024 - len(raw))
        assert page_geometry(data=raw, max_bytes=len(raw)) == [None]
        for name, surface in _MSG_GEOMETRY_SURFACES:
            with pytest.raises(ValueError, match="msg engine lane's input ceiling") as raised:
                surface(data=raw)
            assert "32.0 MiB" in str(raised.value), name
            # The explicit name never sniffs, so the default sniffing ceiling
            # must not reject the caller's already-resident bytes either.
            assert len(surface(data=raw, format="msg")) == 1, name

    def test_an_explicit_msg_name_answers_without_reading_the_body(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "vast.msg"
        with open(path, "wb") as handle:
            handle.write(generate_msg_structure()[:512])
            handle.truncate(600 * 1024 * 1024)
        assert path.stat().st_size > 512 * 1024 * 1024, "the fixture is not sparse-large"
        for name, surface in _MSG_GEOMETRY_SURFACES:
            answered = surface(str(path), format="msg")
            assert len(answered) == 1, f"{name} did not answer the single-flow unit"

        with pytest.raises(OSError):
            page_geometry(str(tmp_path / "missing.msg"), format="msg")
        # A directory named like a message: the zero-read door skips the
        # body, not the source checks the read would have performed.
        directory = tmp_path / "as-directory.msg"
        directory.mkdir()
        with pytest.raises(OSError):
            page_geometry(str(directory), format="msg")


# --- zero-copy data= reads ----------------------------------------------------

# The caller's buffer every probe below holds: far over the 32 MiB default
# input ceiling and over the 64 KiB sniff prefix, so a binding that copied it
# up front (the pre-fix `bytes.to_vec()` on every `Source::Data` call) would
# show the whole buffer again in the child's incremental peak RSS.
_ZERO_COPY_BUFFER_BYTES = 48 * 1024 * 1024

# Incremental VmHWM ceiling around one `data=` call (16 MiB): every case below
# borrows the buffer, so the only growth the call can cause is its own answer.
_ZERO_COPY_RSS_DELTA_CAP_KIB = 16_384

_ZERO_COPY_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys
from tors_documents import document_structure, html_title, page_geometry, to_markdown

case = sys.argv[1]
size = int(sys.argv[2])
# Build a small complete document, then repeat it with ONE document-sized
# allocation. Concatenating document-sized pieces here would raise VmHWM before
# the baseline and mask the very caller-buffer copy this measurement must catch.
# The title closes in the first unit, so the scan never reads the repeated body.
head = b"<html><head><title>Report Q3</title></head><body>"
tail = b"</body></html>"
unit = head + b"x" * (1024 - len(head) - len(tail)) + tail
payload = unit * (size // len(unit))
assert len(payload) == size, len(payload)

before_kib, _ = _peak_kib()
if case == "html-title":
    answer = html_title(data=payload)
    assert answer == "Report Q3", f"unexpected title: {answer!r}"
    detail = "outcome=title"
elif case == "conversion-refusal":
    try:
        to_markdown(data=payload, format="html", pages=[0])
    except ValueError as err:
        assert "pages=" in str(err), str(err)
        detail = "outcome=pages-refusal"
    else:
        raise SystemExit("pages= on an HTML document must be refused")
elif case == "explicit-budget-refusal":
    try:
        to_markdown(data=payload, format="html", max_bytes=1024)
    except ValueError as err:
        assert "an explicit max_bytes is binding" in str(err), str(err)
        detail = "outcome=explicit-budget-refusal"
    else:
        raise SystemExit("a 48 MiB input must meet an explicit 1024-byte budget")
elif case == "structure-refusal":
    try:
        document_structure(data=payload, format="html")
    except ValueError as err:
        assert "input ceiling" in str(err), str(err)
        detail = "outcome=ceiling-refusal"
    else:
        raise SystemExit("a 48 MiB structure input must meet the ceiling")
elif case == "geometry-no-geometry":
    answer = page_geometry(data=payload, format="html")
    assert answer == [None], f"unexpected geometry answer: {answer!r}"
    detail = "outcome=single-unit"
else:
    raise SystemExit(f"unknown case {case}")
after_kib, source = _peak_kib()
delta_kib = after_kib - before_kib
print(
    f"case={case} {detail} before={before_kib} after={after_kib} "
    f"delta={delta_kib} kB source={source}"
)
"""
)


def _parse_zero_copy_report(report: str, case: str) -> tuple[int, str]:
    """Parse the probe child's incremental ``delta`` (KiB) and RSS ``source``."""
    found = re.search(
        rf"^case={re.escape(case)} \S+ before=\d+ after=\d+ delta=(-?\d+) kB source=(\w+)$",
        report,
        re.M,
    )
    assert found, f"the {case} probe did not report its peak RSS:\n{report}"
    return int(found.group(1)), found.group(2)


class TestDataLaneIsZeroCopy:
    """A ``data=`` call hands the caller's immutable buffer to the borrow-only
    lanes and to the pre-engine refusals in place: the whole-buffer copy the
    pre-fix read made unconditionally shows up as the buffer's own size in the
    child's incremental peak RSS, which these bounds exclude.

    The pdf and office lanes are deliberately absent: their readers take an
    owned buffer, so they are where the copy legitimately happens (and the
    conversion tests above pin that they still convert)."""

    @pytest.mark.parametrize(
        "case",
        [
            "html-title",
            "conversion-refusal",
            "explicit-budget-refusal",
            "structure-refusal",
            "geometry-no-geometry",
        ],
        ids=[
            "html_title-data",
            "conversion-pre-engine-refusal",
            "conversion-explicit-budget-refusal",
            "structure-pre-engine-refusal",
            "geometry-no-geometry-fast-path",
        ],
    )
    def test_the_caller_buffer_is_borrowed_not_copied(self, case: str) -> None:
        done = _run_subprocess(
            _ZERO_COPY_CHILD, case, str(_ZERO_COPY_BUFFER_BYTES), timeout=120.0
        )
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"the {case} probe died by signal:\n{report}"
        assert done.returncode == 0, f"the {case} probe failed:\n{report}"

        delta_kib, source = _parse_zero_copy_report(done.stdout, case)
        peak_rss.skip_unmeasurable_peak(source)
        assert delta_kib < _ZERO_COPY_RSS_DELTA_CAP_KIB, (
            f"{case} grew VmHWM by {delta_kib} KiB on a "
            f"{_ZERO_COPY_BUFFER_BYTES // (1024 * 1024)} MiB data= buffer "
            f"(cap {_ZERO_COPY_RSS_DELTA_CAP_KIB} KiB): the read copied the "
            f"caller's bytes:\n{report}"
        )


# --- bounded sniff memory usage ----------------------------------------------

# Incremental VmHWM ceiling around a single `sniff(data)` call (16 MiB):
# metadata-only ZIP sniffing caps `[Content_Types].xml` at 2 MiB and never
# inflates document bodies, so both positive large-body DOCX detection and
# oversized-metadata refusal stay well below this bound.
_SNIFF_RSS_DELTA_CAP_KIB = 16_384

_SNIFF_MEMORY_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys
from tors_documents import Format, sniff

with open(sys.argv[1], "rb") as fh:
    data = fh.read()
before_kib, _ = _peak_kib()
detected = sniff(data)
after_kib, source = _peak_kib()
delta_kib = after_kib - before_kib
if detected is None:
    label = "None"
else:
    assert isinstance(detected, Format), f"unexpected sniff result type: {type(detected)!r}"
    label = detected.value
print(
    f"detected={label} before={before_kib} after={after_kib} "
    f"delta={delta_kib} kB source={source}"
)
"""
)


def _parse_sniff_memory_report(report: str) -> tuple[str, int, str]:
    """Parse ``detected``, incremental ``delta`` (KiB), and RSS ``source``."""
    found = re.search(r"detected=(\S+) before=\d+ after=\d+ delta=(-?\d+) kB source=(\w+)", report)
    assert found, f"the sniff child did not report its outcome and peak RSS:\n{report}"
    return found.group(1), int(found.group(2)), found.group(3)


class TestSniffStaysMemoryBounded:
    """``sniff(data)`` inspects ZIP packages via a bounded metadata-only
    preflight without inflating document bodies or unbounded metadata entries."""

    def test_sniff_valid_docx_with_large_deflated_body_stays_memory_bounded(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "large_body.docx"
        _zip_bomb_docx(path, [("word/document.xml", 300)])
        assert path.stat().st_size < 1024 * 1024, "the fixture lost its compact compressed shape"

        done = _run_subprocess(_SNIFF_MEMORY_CHILD, str(path), timeout=30.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"sniff child died by signal:\n{report}"
        assert done.returncode == 0, f"sniff child failed:\n{report}"

        detected, delta_kib, source = _parse_sniff_memory_report(done.stdout)
        assert detected == "docx", f"expected Format.DOCX, got {detected!r}:\n{report}"
        peak_rss.skip_unmeasurable_peak(source)
        assert delta_kib < _SNIFF_RSS_DELTA_CAP_KIB, (
            f"sniff grew VmHWM by {delta_kib} KiB on a 300 MiB deflated DOCX body "
            f"(cap {_SNIFF_RSS_DELTA_CAP_KIB} KiB):\n{report}"
        )

    def test_sniff_crafted_zip_with_lying_content_types_stays_memory_bounded(
        self, tmp_path: Path
    ) -> None:
        payload, crc = _deflate_repeated(200 * 1024 * 1024, fill=b" ", wbits=-zlib.MAX_WBITS)
        assert len(payload) < 1024 * 1024, "the fixture lost its compact compressed shape"
        body = b"<w:document/>"
        archive_bytes = _zip_bytes(
            [
                (
                    "_rels/.rels",
                    _MINIMAL_RELS,
                    0,
                    len(_MINIMAL_RELS),
                    zlib.crc32(_MINIMAL_RELS) & 0xFFFFFFFF,
                ),
                (
                    "word/document.xml",
                    body,
                    0,
                    len(body),
                    zlib.crc32(body) & 0xFFFFFFFF,
                ),
                ("[Content_Types].xml", payload, 8, 100, crc),
            ]
        )
        path = tmp_path / "lying_content_types.zip"
        path.write_bytes(archive_bytes)
        with zipfile.ZipFile(path) as archive:
            assert archive.getinfo("[Content_Types].xml").file_size == 100, (
                "the fixture lost its declared-size lie"
            )

        done = _run_subprocess(_SNIFF_MEMORY_CHILD, str(path), timeout=30.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"sniff child died by signal:\n{report}"
        assert done.returncode == 0, f"sniff child failed:\n{report}"

        detected, delta_kib, source = _parse_sniff_memory_report(done.stdout)
        assert detected == "None", (
            f"expected None for oversized [Content_Types].xml, got {detected!r}:\n{report}"
        )
        peak_rss.skip_unmeasurable_peak(source)
        assert delta_kib < _SNIFF_RSS_DELTA_CAP_KIB, (
            f"sniff grew VmHWM by {delta_kib} KiB on a 200 MiB lying [Content_Types].xml "
            f"(cap {_SNIFF_RSS_DELTA_CAP_KIB} KiB):\n{report}"
        )

    def test_sniff_dense_zip32_signature_flood_stays_memory_bounded(
        self, tmp_path: Path
    ) -> None:
        """A ~24 MiB ZIP-prefixed buffer dense with central-directory
        signatures followed by a signature-free gap and multi-decoy ZIP32
        EOCDs enters ``sniff_zip_bounded``, exhausts the direct scan budget,
        and builds the stride-spaced sparse index while staying well under the
        RSS cap (an unbounded ``Vec<usize>`` would allocate >40 MiB)."""
        stub = b"PK\x03\x04" + b"\x00" * 28
        dense_bytes = 20 * 1024 * 1024
        gap_start = len(stub) + dense_bytes
        gap_bytes = 4 * 1024 * 1024
        eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, 0, gap_start, 0)
        path = tmp_path / "zip32_sig_flood.bin"
        with path.open("wb") as handle:
            handle.write(stub)
            chunk = b"PK\x01\x02" * (256 * 1024)
            for _ in range(dense_bytes // len(chunk)):
                handle.write(chunk)
            handle.write(b"\x00" * gap_bytes)
            handle.write(eocd * 10)

        done = _run_subprocess(_SNIFF_MEMORY_CHILD, str(path), timeout=30.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"sniff child died by signal:\n{report}"
        assert done.returncode == 0, f"sniff child failed:\n{report}"

        detected, delta_kib, source = _parse_sniff_memory_report(done.stdout)
        assert detected == "None", (
            f"expected None for dense ZIP32 signature flood, got {detected!r}:\n{report}"
        )
        peak_rss.skip_unmeasurable_peak(source)
        assert delta_kib < _SNIFF_RSS_DELTA_CAP_KIB, (
            f"sniff grew VmHWM by {delta_kib} KiB on a 24 MiB ZIP32 signature flood "
            f"(cap {_SNIFF_RSS_DELTA_CAP_KIB} KiB):\n{report}"
        )

    def test_sniff_dense_zip64_signature_flood_stays_memory_bounded(
        self, tmp_path: Path
    ) -> None:
        """A ZIP-prefixed buffer holding 1.2M minimal 56-byte ZIP64 EOCD
        records followed by a signature-free gap and multi-decoy ZIP64
        locators enters ``sniff_zip_bounded``, exhausts the direct scan
        budget, and builds the bounded first-match-per-locator map without
        unbounded growth (an unbounded ``Vec<(usize, usize)>`` would allocate
        >19 MiB)."""
        stub = b"PK\x03\x04" + b"\x00" * 28
        record = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, 0, 0, 0, 0)
        assert len(record) == 56
        dense_records = 1_200_000
        dense_bytes = dense_records * len(record)
        gap_start = len(stub) + dense_bytes
        gap_bytes = 8 * 1024 * 1024
        locator = b"PK\x06\x07" + struct.pack("<IQI", 0, gap_start, 1)
        sentinel_eocd = b"PK\x05\x06" + struct.pack(
            "<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0
        )
        path = tmp_path / "zip64_sig_flood.bin"
        with path.open("wb") as handle:
            handle.write(stub)
            chunk_records = 20_000
            chunk = record * chunk_records
            for _ in range(dense_records // chunk_records):
                handle.write(chunk)
            handle.write(b"\x00" * gap_bytes)
            handle.write((locator + sentinel_eocd) * 12)

        done = _run_subprocess(_SNIFF_MEMORY_CHILD, str(path), timeout=30.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"sniff child died by signal:\n{report}"
        assert done.returncode == 0, f"sniff child failed:\n{report}"

        detected, delta_kib, source = _parse_sniff_memory_report(done.stdout)
        assert detected == "None", (
            f"expected None for dense ZIP64 signature flood, got {detected!r}:\n{report}"
        )
        peak_rss.skip_unmeasurable_peak(source)
        assert delta_kib < _SNIFF_RSS_DELTA_CAP_KIB, (
            f"sniff grew VmHWM by {delta_kib} KiB on a 72 MiB ZIP64 signature flood "
            f"(cap {_SNIFF_RSS_DELTA_CAP_KIB} KiB):\n{report}"
        )


# --- Streaming HTML title decoding ------------------------------------------


# Per-lane incremental VmHWM ceilings for a 24 MiB windows-1252 page whose
# title closes in the head (an eager transcode expands to 48 MiB of UTF-8,
# peaking at ~48 MiB on the borrowed data lane and ~72 MiB on the path lane):
# each cap leaves >30 MiB margin below the eager-transcode regression while
# staying tight to its own lane's honest baseline (~0 MiB on data, ~24 MiB on
# path).
_HTML_TITLE_RSS_DELTA_CAPS_KIB: dict[str, int] = {
    "data": 16 * 1024,
    "path": 40 * 1024,
}

_HTML_TITLE_MEMORY_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys
from tors_documents import html_title

lane, path = sys.argv[1], sys.argv[2]
if lane == "data":
    # The caller's buffer is materialized before the window: the bound is what
    # the call adds on top of bytes the caller already holds.
    with open(path, "rb") as handle:
        call = {"data": handle.read()}
else:
    call = {"path": path}
before_kib, _ = _peak_kib()
title = html_title(**call, max_bytes=64 * 1024 * 1024)
after_kib, source = _peak_kib()
delta_kib = after_kib - before_kib
assert title == "Report Q3", f"unexpected title: {title!r}"
print(f"title_ok=1 before={before_kib} after={after_kib} delta={delta_kib} kB source={source}")
"""
)


def _parse_html_title_memory_report(report: str) -> tuple[int, str]:
    """Parse the child's incremental ``delta`` (KiB) and RSS ``source``."""
    found = re.search(r"title_ok=1 before=\d+ after=\d+ delta=(-?\d+) kB source=(\w+)", report)
    assert found, f"the html_title child did not report its outcome and peak RSS:\n{report}"
    return int(found.group(1)), found.group(2)


class TestHtmlTitleTranscodeStaysBounded:
    """``html_title`` scans a transcoded document as it decodes it, so a title
    that closes in the head never allocates the body's UTF-8 expansion — and
    the ``data=`` lane borrows the caller's buffer for the same scan rather
    than copying it first."""

    @pytest.mark.parametrize("lane", ["path", "data"], ids=["path", "data"])
    def test_early_title_on_a_large_legacy_document_never_transcodes_the_body(
        self, tmp_path: Path, lane: str
    ) -> None:
        path = tmp_path / "large_legacy.html"
        # 24 MiB of windows-1252 ``é``: two UTF-8 bytes each once decoded, so an
        # eager whole-document transcode would peak around 72 MiB (the read plus
        # 48 MiB of text) on the path lane and 48 MiB on the borrowed data lane;
        # the title closes immediately.
        with path.open("wb") as handle:
            handle.write(
                b'<html><head><meta charset="windows-1252"><title>Report Q3</title></head>'
                b"<body><p>"
            )
            chunk = b"\xe9" * (1024 * 1024)
            for _ in range(24):
                handle.write(chunk)
            handle.write(b"</p></body></html>")
        assert path.stat().st_size > 24 * 1024 * 1024, "the fixture lost its bulk"

        done = _run_subprocess(_HTML_TITLE_MEMORY_CHILD, lane, str(path), timeout=60.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"html_title child died by signal:\n{report}"
        assert done.returncode == 0, f"html_title child failed:\n{report}"

        delta_kib, source = _parse_html_title_memory_report(done.stdout)
        peak_rss.skip_unmeasurable_peak(source)
        cap_kib = _HTML_TITLE_RSS_DELTA_CAPS_KIB[lane]
        assert delta_kib < cap_kib, (
            f"html_title ({lane}=) grew VmHWM by {delta_kib} KiB on a 24 MiB "
            f"windows-1252 page whose title closes in the head (cap "
            f"{cap_kib} KiB): the body was transcoded:\n{report}"
        )


_HTML_LINKS_NESTED_AREA_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys

from tors_documents import html_links

path, nested = sys.argv[1], sys.argv[2] == "nested"
with open(path, "rb") as handle:
    page = handle.read()
before, _ = _peak_kib()
result = html_links(data=page)
after, source = _peak_kib()
assert len(result.links) == (2 if nested else 1), len(result.links)
assert result.links[-1].tag == "area"
assert len(result.links[-1].text) == 33 * 1024 * 1024
assert result.entries_truncated and result.text_truncated
print(f"hwm={after - before} kB source={source}")
"""
)


def _write_three_area_page(path: Path, *, nested: bool) -> None:
    with path.open("wb") as handle:
        if nested:
            handle.write(b'<a href="/outer">')
        for index in range(3):
            handle.write(f'<area href="/{index}" alt="'.encode())
            for _ in range(33):
                handle.write(b"x" * (1024 * 1024))
            handle.write(b'">')
        if nested:
            handle.write(b"</a>")


class TestHtmlLinksNestedAreaStaysBounded:
    def test_queued_areas_share_the_cumulative_text_budget(self, tmp_path: Path) -> None:
        nested_path = tmp_path / "nested-areas.html"
        standalone_path = tmp_path / "standalone-areas.html"
        _write_three_area_page(nested_path, nested=True)
        _write_three_area_page(standalone_path, nested=False)

        nested = _run_subprocess(
            _HTML_LINKS_NESTED_AREA_CHILD, str(nested_path), "nested", timeout=60.0
        )
        standalone = _run_subprocess(
            _HTML_LINKS_NESTED_AREA_CHILD, str(standalone_path), "standalone", timeout=60.0
        )
        nested_report = f"rc={nested.returncode}\n{nested.stdout}\n{nested.stderr}"
        standalone_report = f"rc={standalone.returncode}\n{standalone.stdout}\n{standalone.stderr}"
        assert nested.returncode == 0, nested_report
        assert standalone.returncode == 0, standalone_report

        nested_growth = _hwm_kb(nested_report)
        standalone_growth = _hwm_kb(standalone_report)
        assert nested_growth <= standalone_growth + 8 * 1024, (
            f"queueing areas inside an anchor retained {nested_growth} KiB versus "
            f"{standalone_growth} KiB when the same entries were admitted immediately: "
            "the deferred entries did not share the cumulative text budget"
        )


_HTML_LINKS_TRANSCODE_RSS_DELTA_CAPS_KIB: dict[str, int] = {
    "data": 16 * 1024,
    "path": 40 * 1024,
}

_HTML_LINKS_TRANSCODE_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys
from tors_documents import html_links

lane, path = sys.argv[1], sys.argv[2]
if lane == "data":
    # The caller's buffer is materialized before the window: the bound is what
    # the call adds on top of bytes the caller already holds.
    with open(path, "rb") as handle:
        call = {"data": handle.read()}
else:
    call = {"path": path}
before_kib, _ = _peak_kib()
result = html_links(**call)
after_kib, source = _peak_kib()
assert [(link.tag, link.href, link.text) for link in result.links] == [
    ("a", "/late", "late")
], result.links
print(
    f"links_ok=1 before={before_kib} after={after_kib} "
    f"delta={after_kib - before_kib} kB source={source}"
)
"""
)


def _write_legacy_script_page(path: Path) -> None:
    with path.open("wb") as handle:
        handle.write(
            b'<html><head><meta charset="windows-1252"><title>Legacy</title></head>'
            b"<body><script>"
        )
        chunk = b"\xe9" * (1024 * 1024)
        for _ in range(24):
            handle.write(chunk)
        handle.write(b'</script><a href="/late">late</a></body></html>')


def _parse_delta_kib_report(report: str, marker: str) -> tuple[int, str]:
    """Parse ``<marker>=1 ... delta=<n> kB source=<src>`` from a child."""
    found = re.search(
        rf"{re.escape(marker)}=1 before=\d+ after=\d+ delta=(-?\d+) kB source=(\w+)",
        report,
    )
    assert found, f"the child did not report its {marker} outcome and peak RSS:\n{report}"
    return int(found.group(1)), found.group(2)


class TestHtmlLinksTranscodeStaysBounded:
    """``html_links`` decodes bounded 8 KiB windows while scanning, so a large
    legacy-encoded body in an ignored raw-text script is never transcoded into
    one 48 MiB UTF-8 buffer before the late link is reached."""

    @pytest.mark.parametrize("lane", ["path", "data"], ids=["path", "data"])
    def test_a_legacy_script_body_never_transcodes_eagerly(
        self, tmp_path: Path, lane: str
    ) -> None:
        path = tmp_path / "large_legacy.html"
        _write_legacy_script_page(path)
        assert path.stat().st_size > 24 * 1024 * 1024, "the fixture lost its bulk"

        done = _run_subprocess(_HTML_LINKS_TRANSCODE_CHILD, lane, str(path), timeout=60.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"html_links child died by signal:\n{report}"
        assert done.returncode == 0, f"html_links child failed:\n{report}"

        delta_kib, source = _parse_delta_kib_report(done.stdout, "links_ok")
        peak_rss.skip_unmeasurable_peak(source)
        cap_kib = _HTML_LINKS_TRANSCODE_RSS_DELTA_CAPS_KIB[lane]
        assert delta_kib < cap_kib, (
            f"html_links ({lane}=) grew VmHWM by {delta_kib} KiB on a 24 MiB "
            f"windows-1252 page whose body sits in a script (cap {cap_kib} KiB): "
            f"the body was transcoded eagerly:\n{report}"
        )


# --- bounded html_extract main-content resource use --------------------------

# A 4 MiB realistic article measured ~80 MiB total peak RSS on this tree
# (main_content=False baseline ~67 MiB): 256 MiB leaves allocator headroom and
# still catches a DOM or Markdown blowup.
_HTML_MAIN_CONTENT_REFUSAL_RSS_DELTA_CAP_KIB = 64 * 1024
_HTML_MAIN_CONTENT_REALISTIC_RSS_DELTA_CAP_KIB = 256 * 1024

_HTML_MAIN_CONTENT_REFUSAL_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys
from tors_documents import html_extract

path, expected = sys.argv[1], sys.argv[2]
before_kib, _ = _peak_kib()
try:
    html_extract(path=path, main_content=True)
except ValueError as err:
    message = str(err)
    assert expected in message, message
    assert "preflight refused" in message, message
    after_kib, source = _peak_kib()
    print(
        f"refused=1 before={before_kib} after={after_kib} "
        f"delta={after_kib - before_kib} kB source={source}"
    )
else:
    raise SystemExit(f"expected a preflight refusal containing {expected!r}")
"""
)

_HTML_MAIN_CONTENT_REALISTIC_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys
from tors_documents import html_extract

path = sys.argv[1]
before_kib, _ = _peak_kib()
result = html_extract(path=path, main_content=True)
after_kib, source = _peak_kib()
assert result.title == "Harbor Report", result.title
assert "Harbor report paragraph" in result.markdown
assert "Sidebar text" not in result.markdown
assert "Footer" not in result.markdown
print(
    f"harbor_ok=1 before={before_kib} after={after_kib} "
    f"delta={after_kib - before_kib} kB source={source}"
)
"""
)


def _write_realistic_main_content_page(path: Path, target_bytes: int) -> None:
    prefix = (
        b'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        b"<title>Harbor Report</title></head><body><header><nav>"
        b'<a href="/">Home</a><a href="/news">News</a></nav></header>'
        b"<aside><h2>Related</h2><p>Sidebar text</p></aside>"
        b"<main><article><h1>Harbor Report</h1>"
    )
    unit = (
        b"<p>Harbor report paragraph describing inspection readings and "
        b'<a href="/detail">field notes</a> across the east span.</p>'
        b"<ul><li>North tower nominal</li><li>South tower nominal</li></ul>"
    )
    suffix = b"</article></main><footer><p>Footer</p></footer></body></html>"
    reps = max(1, (target_bytes - len(prefix) - len(suffix)) // len(unit))
    with path.open("wb") as handle:
        handle.write(prefix)
        for _ in range(reps):
            handle.write(unit)
        handle.write(suffix)


class TestHtmlMainContentStaysBounded:
    """The zero-DOM preflight refuses adversarial amplification before
    ``legible`` allocates a DOM, and a realistic multi-megabyte article stays
    inside a bounded peak-RSS delta."""

    @pytest.mark.parametrize(
        ("kind", "expected"),
        [
            ("prefix-amplification", "prefix amplification ceiling exceeded"),
            ("element-flood", "element ceiling exceeded"),
        ],
        ids=["prefix-amplification", "element-flood"],
    )
    def test_adversarial_preflight_refusal_stays_memory_bounded(
        self, tmp_path: Path, kind: str, expected: str
    ) -> None:
        path = tmp_path / f"{kind}.html"
        if kind == "prefix-amplification":
            path.write_bytes(b"<blockquote>" * 32 + b"\n" * 1_048_577)
        else:
            path.write_bytes(b"<p>" * 200_001)

        done = _run_subprocess(
            _HTML_MAIN_CONTENT_REFUSAL_CHILD, str(path), expected, timeout=60.0
        )
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, (
            f"html_extract main_content child died by signal:\n{report}"
        )
        assert done.returncode == 0, f"html_extract main_content child failed:\n{report}"

        delta_kib, source = _parse_delta_kib_report(done.stdout, "refused")
        peak_rss.skip_unmeasurable_peak(source)
        assert delta_kib < _HTML_MAIN_CONTENT_REFUSAL_RSS_DELTA_CAP_KIB, (
            f"{kind} preflight refusal grew VmHWM by {delta_kib} KiB "
            f"(cap {_HTML_MAIN_CONTENT_REFUSAL_RSS_DELTA_CAP_KIB} KiB): the "
            "adversarial input reached the DOM or an eager Markdown build:\n"
            f"{report}"
        )

    def test_a_realistic_article_stays_memory_bounded(self, tmp_path: Path) -> None:
        path = tmp_path / "realistic_article.html"
        _write_realistic_main_content_page(path, 4 * 1024 * 1024)

        done = _run_subprocess(_HTML_MAIN_CONTENT_REALISTIC_CHILD, str(path), timeout=120.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, (
            f"html_extract main_content child died by signal:\n{report}"
        )
        assert done.returncode == 0, f"html_extract main_content child failed:\n{report}"

        delta_kib, source = _parse_delta_kib_report(done.stdout, "harbor_ok")
        peak_rss.skip_unmeasurable_peak(source)
        assert delta_kib < _HTML_MAIN_CONTENT_REALISTIC_RSS_DELTA_CAP_KIB, (
            f"the 4 MiB realistic main-content extraction grew VmHWM by "
            f"{delta_kib} KiB (cap {_HTML_MAIN_CONTENT_REALISTIC_RSS_DELTA_CAP_KIB} "
            f"KiB):\n{report}"
        )


# --- shared getter access and retained-leaf lifetimes ------------------------

# Every entry of the office payload fixtures below owns `_SHARED_VIEW_TEXT`
# (~8 KiB), so one payload is ~8 MiB and the docx's is ~24 MiB (its paragraph
# repeats the links' text in its own block text): a getter that deep-copies an
# entry payload per access costs one payload per read, which is what the access
# bound below excludes. Plain scalar image/char leaves are copied into their
# wrappers by design. The PDF layout fixture carries 112 span texts of 32767
# chars (~3.5 MiB of owned strings); the page-chars fixture carries 4096 chars.
_SHARED_VIEW_ENTRIES = 1024
_SHARED_VIEW_MARKER = "RETAINED-LEAF-MARKER "
_SHARED_VIEW_TEXT = _SHARED_VIEW_MARKER + "S" * (8192 - len(_SHARED_VIEW_MARKER))
_SHARED_VIEW_IMAGE_SIZE = 512
_SHARED_VIEW_IMAGE_COUNT = 32
_SHARED_VIEW_LAYOUT_ENTRIES = 112
_SHARED_VIEW_LAYOUT_TEXT_LENGTH = 32767
_SHARED_VIEW_LAYOUT_TEXT = _SHARED_VIEW_MARKER + "S" * (
    _SHARED_VIEW_LAYOUT_TEXT_LENGTH - len(_SHARED_VIEW_MARKER)
)
_SHARED_VIEW_CHARS = 4096
_SHARED_VIEW_READS = 8
_SHARED_VIEW_CYCLES = 10

# Incremental VmHWM ceiling for eight HELD getter answers: deep-copying an
# entry payload per access would add 8 x payload (64 MiB on the smallest office
# fixture, 192 MiB on the docx, ~28 MiB on the layout spans), while the shared
# views hold one
# wrapper handle per entry (~0.5 MiB for the widest list). Measured on this tree
# by emulating the copy (one held payload copy per access): +56 to +86 MiB,
# against +0.0 MiB for the shared views.
_SHARED_VIEW_ACCESS_CAP_KIB = 20 * 1024

_SHARED_VIEW_FIXTURES = {
    "page-images": lambda: generate_pdf_layout_gradient_images(
        _SHARED_VIEW_IMAGE_SIZE, _SHARED_VIEW_IMAGE_COUNT
    ),
    "page-layout": lambda: generate_pdf_layout_shared_leaves(
        _SHARED_VIEW_LAYOUT_ENTRIES, _SHARED_VIEW_LAYOUT_TEXT
    ),
    "page-tables": lambda: generate_pdf_tables_shared_leaves(_SHARED_VIEW_MARKER),
    "page-chars": lambda: generate_pdf_text_chars_shared_leaves(
        _SHARED_VIEW_MARKER + "S" * (_SHARED_VIEW_CHARS - len(_SHARED_VIEW_MARKER))
    ),
    "xlsx": lambda: generate_xlsx_inline_text(_SHARED_VIEW_TEXT, _SHARED_VIEW_ENTRIES),
    "docx": lambda: generate_docx_shared_leaves(_SHARED_VIEW_ENTRIES, _SHARED_VIEW_TEXT),
    "pptx": lambda: generate_pptx_shared_leaves(_SHARED_VIEW_ENTRIES, _SHARED_VIEW_TEXT),
    "html": lambda: generate_html_shared_leaves(_SHARED_VIEW_ENTRIES, _SHARED_VIEW_TEXT),
}

# The leaf families the shared views claim, each resolved out of one of the
# fixtures above (the fixture is the leaf's parent container).
_RETAINED_LEAF_FAMILIES = {
    "image-entry": "page-images",
    "image-bytes": "page-images",
    "layout-span": "page-layout",
    "table-cell": "page-tables",
    "text-char": "page-chars",
    "xlsx-cell": "xlsx",
    "docx-cell": "docx",
    "docx-link": "docx",
    "docx-image": "docx",
    "pptx-paragraph": "pptx",
    "pptx-cell": "pptx",
    "html-grid-cell": "html",
    "html-annotation": "html",
}

_SHARED_VIEW_ACCESS_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys

from tors_documents import (
    document_structure,
    page_images,
    page_layout,
    page_tables,
    page_text_chars,
)

LAYOUT_ENTRIES = 112
LAYOUT_TEXT_LENGTH = 32767
CHARS = 4096

family, path, reads, marker = (
    sys.argv[1],
    sys.argv[2],
    int(sys.argv[3]),
    sys.argv[4],
)
data = open(path, "rb").read()
if family == "page-images":
    page = page_images(data=data, decode="pixels")[0]
    read = lambda: page.images
elif family == "page-layout":
    page = page_layout(data=data)[0]
    assert (page.page_index, page.format) == (0, "pdf")
    assert page.geometry is not None
    assert (page.geometry.width_pt, page.geometry.height_pt, page.geometry.rotation) == (
        612.0,
        792.0,
        0,
    )
    spans = page.spans
    assert len(spans) == LAYOUT_ENTRIES
    assert all(len(span.text) == LAYOUT_TEXT_LENGTH for span in spans)
    assert all(span.text.startswith(marker) for span in spans)
    lines = page.lines
    assert len(lines) == LAYOUT_ENTRIES
    assert lines[0].text == spans[0].text
    assert [len(line.words) for line in lines] == [2] * LAYOUT_ENTRIES
    read = lambda: page.spans
elif family == "page-tables":
    page = page_tables(data=data)[0]
    assert (page.page_index, page.format, page.tables_refused) == (0, "pdf", False)
    assert page.geometry is not None
    tables = page.tables
    assert len(tables) == 1
    table = tables[0]
    assert (table.has_header, table.col_count) == (False, 2)
    assert [len(row.cells) for row in table.rows] == [2, 2]
    assert all(row.is_header is False for row in table.rows)
    assert [cell.text for row in table.rows for cell in row.cells] == [
        f"{marker}cell 2",
        f"{marker}cell 3",
        f"{marker}cell 0",
        f"{marker}cell 1",
    ]
    read = lambda: page.tables
elif family == "page-chars":
    page = page_text_chars(data=data)[0]
    assert (page.page_index, page.format) == (0, "pdf")
    assert page.geometry is not None
    chars = page.chars
    assert len(chars) == CHARS
    assert "".join(ch.char for ch in chars) == marker + "S" * (
        CHARS - len(marker)
    )
    assert (chars[0].span_index, chars[0].index_in_span) == (0, 0)
    assert chars[-1].index_in_span == CHARS - 1
    assert (chars[0].wmode, chars[0].x_measured) == (0, True)
    read = lambda: page.chars
elif family == "xlsx":
    payload = document_structure(data=data).payload
    read = lambda: payload.sheets
elif family == "docx":
    payload = document_structure(data=data).payload
    read = lambda: payload.blocks
elif family == "pptx":
    payload = document_structure(data=data).payload
    read = lambda: payload.slides
elif family == "html":
    payload = document_structure(data=data).payload
    read = lambda: payload.nodes
else:
    raise SystemExit(f"unknown family {family}")

# The parse pass sits outside the window and every answer is HELD: deep-copying
# an entry payload grows the peak by reads x payload, while shared entries grow
# it by the wrapper objects (plain scalar leaves still copy their small values).
before, _ = _peak_kib()
answers = [read() for _ in range(reads)]
assert all(len(answer) > 0 for answer in answers), "a getter answered an empty payload"
after, source = _peak_kib()
print(f"family={family} units={len(answers[0])} growth={after - before} kB source={source}")
"""
)

_SHARED_VIEW_RETAIN_CHILD = """\
import gc
import sys

from tors_documents import (
    document_structure,
    page_images,
    page_layout,
    page_tables,
    page_text_chars,
)

family, path, cycles, marker = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
data = open(path, "rb").read()


def extract_leaf():
    if family == "image-entry":
        leaf = page_images(data=data, decode="pixels")[0].images[0]
        assert leaf.data.kind == "raw"
        assert len(leaf.data.pixels) == leaf.width_px * leaf.height_px
        return leaf
    if family == "image-bytes":
        leaf = page_images(data=data, decode="pixels")[0].images[0].data
        assert leaf.kind == "raw" and len(leaf.pixels) > 0
        return leaf
    if family == "layout-span":
        leaf = page_layout(data=data)[0].spans[0]
        assert leaf.text.startswith(marker) and len(leaf.text) == 32767
        assert leaf.font_name == "Helvetica"
        return leaf
    if family == "table-cell":
        leaf = page_tables(data=data)[0].tables[0].rows[0].cells[0]
        assert leaf.text.startswith(marker)
        return leaf
    if family == "text-char":
        leaf = page_text_chars(data=data)[0].chars[0]
        assert leaf.char == marker[0]
        assert (leaf.span_index, leaf.index_in_span) == (0, 0)
        return leaf
    payload = document_structure(data=data).payload
    if family == "xlsx-cell":
        leaf = payload.sheets[0].cells[0]
        assert leaf.value.startswith(marker)
        return leaf
    if family == "docx-cell":
        table = next(block for block in payload.blocks if block.table is not None)
        leaf = table.table.cells[0]
        assert leaf.text.startswith(marker)
        return leaf
    if family == "docx-link":
        block = next(block for block in payload.blocks if block.links)
        leaf = block.links[0]
        assert leaf.text.startswith(marker) and leaf.href
        return leaf
    if family == "docx-image":
        block = next(block for block in payload.blocks if block.images)
        leaf = block.images[0]
        assert (leaf.relationship_id, leaf.file_ext) == ("rId9", "png")
        return leaf
    if family == "pptx-paragraph":
        shape = next(shape for shape in payload.slides[0].shapes if shape.paragraphs)
        leaf = shape.paragraphs[0]
        assert leaf.text.startswith(marker)
        return leaf
    if family == "pptx-cell":
        shape = next(
            shape for shape in payload.slides[0].shapes if shape.table is not None
        )
        leaf = shape.table.cells[0]
        assert leaf.text.startswith(marker)
        return leaf
    if family == "html-grid-cell":
        node = next(node for node in payload.nodes if node.grid is not None)
        leaf = node.grid.cells[0]
        assert leaf.content.startswith(marker)
        return leaf
    if family == "html-annotation":
        node = next(node for node in payload.nodes if node.annotations)
        leaf = node.annotations[0]
        assert leaf.url.startswith("https://example.com/")
        return leaf
    raise SystemExit(f"unknown family {family}")


retained = []
for _ in range(cycles):
    leaf = extract_leaf()
    retained.append((leaf, repr(leaf)))
    del leaf
    gc.collect()
# Every parent is dropped and collected, and the leaves still answer exactly
# what they answered while the parent was alive: a retained handle that had
# leaned on its parent's storage would read back freed or differing state.
for leaf, fingerprint in retained:
    assert repr(leaf) == fingerprint, family
print(f"family={family} units={len(retained)}")
"""


def _parse_shared_view_report(report: str, family: str) -> tuple[int, int, str]:
    """Parse the access probe's ``units``, ``growth`` (KiB) and peak ``source``."""
    found = re.search(
        rf"^family={re.escape(family)} units=(\d+)( growth=(-?\d+) kB source=(\w+))?$",
        report,
        re.M,
    )
    assert found, f"the {family} probe did not report its outcome:\n{report}"
    growth = found.group(3)
    return int(found.group(1)), int(growth) if growth is not None else 0, found.group(4) or "none"


class TestSharedViewsDoNotCopyPayloads:
    """A getter over shared entries answers wrapper handles: eight held
    answers cost the wrappers, not eight copies of owned strings, byte buffers,
    or nested entry payloads. Plain scalar image/char leaves are copied by
    design. The regression this excludes is a getter that deep-clones those
    owned payloads on every attribute access."""

    @pytest.mark.parametrize(
        ("family", "units"),
        [
            ("page-images", _SHARED_VIEW_IMAGE_COUNT),
            ("page-layout", _SHARED_VIEW_LAYOUT_ENTRIES),
            ("page-tables", 1),
            ("page-chars", _SHARED_VIEW_CHARS),
            ("xlsx", 1),
            ("docx", 2),
            ("pptx", 1),
            ("html", 2),
        ],
        ids=[
            "page-images",
            "page-layout-spans",
            "page-tables-tables",
            "page-chars-chars",
            "xlsx-sheets",
            "docx-blocks",
            "pptx-slides",
            "html-nodes",
        ],
    )
    def test_repeated_getter_access_stays_bounded(
        self, family: str, units: int, tmp_path: Path
    ) -> None:
        path = tmp_path / f"{family}.bin"
        path.write_bytes(_SHARED_VIEW_FIXTURES[family]())
        done = _run_subprocess(
            _SHARED_VIEW_ACCESS_CHILD,
            family,
            str(path),
            str(_SHARED_VIEW_READS),
            _SHARED_VIEW_MARKER,
            timeout=120.0,
        )
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"the {family} probe died by signal:\n{report}"
        assert done.returncode == 0, f"the {family} probe failed:\n{report}"

        answered, growth_kib, source = _parse_shared_view_report(done.stdout, family)
        assert answered == units, (
            f"{family}: the getter answered {answered} entries for a fixture of {units}:\n{report}"
        )
        peak_rss.skip_unmeasurable_peak(source)
        assert growth_kib < _SHARED_VIEW_ACCESS_CAP_KIB, (
            f"{family}: {_SHARED_VIEW_READS} held getter answers grew VmHWM by "
            f"{growth_kib} KiB (cap {_SHARED_VIEW_ACCESS_CAP_KIB} KiB): the getter "
            f"copies the payload on every access:\n{report}"
        )


class TestRetainedLeafOutlivesItsParent:
    """A retained leaf stands on its own: each cycle parses the document,
    keeps one leaf, drops the parent and collects, and every retained leaf
    still answers exactly what it answered while the parent was alive.

    The parent's own memory is free because every leaf is its own `Arc` (the
    construction site is the guarantee); what a Python probe CAN observe is
    that the leaf does not lean on the parent's storage, which is what this
    pins. It is not pinned as an RSS threshold: repeated parses of one document
    retain ~one payload per call in the office and html lanes independently of
    this binding (measured on this tree — a bare `document_structure` re-parse
    with nothing retained grows RSS by the payload's size each cycle, while the
    pdf lane grows only by the leaves it keeps), so such a bound would judge the
    engine's own per-call behaviour rather than leaf lifetime."""

    @pytest.mark.parametrize("family", sorted(_RETAINED_LEAF_FAMILIES))
    def test_retained_leaves_stay_readable_after_every_parent_is_dropped(
        self, family: str, tmp_path: Path
    ) -> None:
        fixture = _RETAINED_LEAF_FAMILIES[family]
        path = tmp_path / f"{fixture}.bin"
        path.write_bytes(_SHARED_VIEW_FIXTURES[fixture]())
        done = _run_subprocess(
            _SHARED_VIEW_RETAIN_CHILD,
            family,
            str(path),
            str(_SHARED_VIEW_CYCLES),
            _SHARED_VIEW_MARKER,
            timeout=180.0,
        )
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, f"the {family} probe died by signal:\n{report}"
        assert done.returncode == 0, (
            f"the {family} probe failed (the retained leaves must stay intact and "
            f"readable once every parent is dropped):\n{report}"
        )

        retained, _, _ = _parse_shared_view_report(done.stdout, family)
        assert retained == _SHARED_VIEW_CYCLES, report


class TestOdfStreamingBounds:
    """Streaming ODF bounds: functional assertions run unconditionally on every
    platform, while peak-RSS ceilings are gated on Linux procfs ``VmHWM`` via
    ``_hwm_kb``."""

    def test_space_run_row_stages_only_the_admitted_prefix(
        self, tmp_path: Path
    ) -> None:
        """Cells waiting in one row share the reader's live text budget."""
        cell = '<table:table-cell><text:p><text:s text:c="33554432"/></text:p></table:table-cell>'
        content = _odf_content(
            f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}"'
            f' xmlns:table="{_ODT_TABLE}"',
            f'<office:spreadsheet><table:table table:name="units"><table:table-row>'
            f"{cell * 8}</table:table-row></table:table></office:spreadsheet>",
        )
        path = tmp_path / "space-runs.ods"
        path.write_bytes(
            _odf_bytes(
                "application/vnd.oasis.opendocument.spreadsheet",
                [("content.xml", content.encode())],
            )
        )
        child = (
            peak_rss.CHILD_PEAK_KIB
            + """
import sys
from tors_documents import document_structure

payload = document_structure(sys.argv[1]).payload
assert len(payload.sheets[0].cells) == 1
assert payload.entries_truncated and payload.text_truncated
peak, source = _peak_kib()
print(f"hwm={peak} kB source={source}")
"""
        )
        done = _run_subprocess(child, str(path), timeout=60.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, report
        assert done.returncode == 0, report
        peak = _hwm_kb(done.stdout)
        assert peak < 256 * 1024, (
            f"eight 32 MiB space runs peaked at {peak} KiB; "
            f"only the first admitted cell should stay live:\n{report}"
        )

    def test_empty_filler_row_of_one_point_five_million_cells_stays_bounded(
        self, tmp_path: Path
    ) -> None:
        """1.5M unpopulated filler cells in one row collapse into column-offset
        arithmetic instead of staging 1.5M cell templates."""
        content = _odf_content(
            f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}"'
            f' xmlns:table="{_ODT_TABLE}"',
            '<office:spreadsheet><table:table table:name="filler"><table:table-row>'
            + ("<table:table-cell/>" * 1_500_000)
            + "</table:table-row><table:table-row>"
            '<table:table-cell office:value-type="string"><text:p>after</text:p></table:table-cell>'
            "</table:table-row></table:table></office:spreadsheet>",
        )
        path = tmp_path / "empty-filler-row.ods"
        path.write_bytes(
            _odf_bytes(
                "application/vnd.oasis.opendocument.spreadsheet",
                [("content.xml", content.encode())],
            )
        )
        child = (
            peak_rss.CHILD_PEAK_KIB
            + """
import sys
from tors_documents import document_structure

payload = document_structure(sys.argv[1]).payload
assert not payload.entries_truncated and not payload.text_truncated
sheet = payload.sheets[0]
assert (sheet.rows, sheet.cols) == (2, 1)
assert [(c.row, c.col, c.text) for c in sheet.cells] == [(1, 0, "after")]
peak, source = _peak_kib()
print(f"hwm={peak} kB source={source}")
"""
        )
        done = _run_subprocess(child, str(path), timeout=60.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, report
        assert done.returncode == 0, report
        peak = _hwm_kb(done.stdout)
        assert peak < 192 * 1024, (
            f"1.5M empty filler cells peaked at {peak} KiB; "
            f"empty cells should stage zero templates:\n{report}"
        )

    def test_one_point_nine_nine_million_inline_images_stay_bounded(
        self, tmp_path: Path
    ) -> None:
        """1.99M inline images in one paragraph drop staging once the entry
        budget is exceeded instead of materializing all 1.99M objects."""
        content = _odf_content(
            f'xmlns:office="{_ODT_OFFICE}" xmlns:text="{_ODT_TEXT}"'
            f' xmlns:draw="{_ODT_DRAW}" xmlns:xlink="http://www.w3.org/1999/xlink"',
            "<office:text><text:p>"
            + ('<draw:image xlink:href="a"/>' * 1_990_000)
            + "</text:p></office:text>",
        )
        path = tmp_path / "inline-images.odt"
        path.write_bytes(
            _odf_bytes(
                "application/vnd.oasis.opendocument.text",
                [("content.xml", content.encode())],
            )
        )
        child = (
            peak_rss.CHILD_PEAK_KIB
            + """
import sys
from tors_documents import document_structure

payload = document_structure(sys.argv[1]).payload
assert payload.blocks == []
assert payload.entries_truncated and not payload.text_truncated
peak, source = _peak_kib()
print(f"hwm={peak} kB source={source}")
"""
        )
        done = _run_subprocess(child, str(path), timeout=60.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, report
        assert done.returncode == 0, report
        peak = _hwm_kb(done.stdout)
        assert peak < 256 * 1024, (
            f"1.99M inline images peaked at {peak} KiB; "
            f"staging should stop at the entry cap and free early:\n{report}"
        )


class TestReprStaysBounded:
    """``repr`` returns a shape preview, so the Python string it allocates stays
    bounded however many entries the payload carries. The owning suites pin the
    exact remainder markers; these cells pin the allocation size (and that the
    getters still serve every entry)."""

    def test_a_large_classification_repr_allocates_only_the_preview(self) -> None:
        """A 2,048-page classification reprs in a few hundred bytes with the
        exact remainder count — the full verdict list is available through its
        getter and is never materialized to print the object."""
        classification = pdf_classify(data=generate_pdf_pages(2048))
        assert len(classification.page_kinds) == 2048
        rendered = repr(classification)
        assert ", … 2045 more]" in rendered, rendered
        assert sys.getsizeof(rendered) < 1_000, sys.getsizeof(rendered)

    def test_large_structure_reprs_allocate_only_the_preview(self) -> None:
        """A 2,000-entry docx, html, odt, ods, and odp payload and a
        2,000-shape pptx slide repr in bounded space with exact remainder
        counts, and a long pptx paragraph reprs as a bounded preview."""
        docx = document_structure(data=generate_docx_blocks(2000)).payload
        html = document_structure(data=generate_html_nodes(2000)).payload
        pptx = document_structure(data=generate_pptx_shared_leaves(1999, "brief")).payload
        odt = document_structure(data=generate_odt_blocks(2000)).payload
        ods = document_structure(data=generate_ods_sheets(2000)).payload
        odp = document_structure(data=generate_odp_slides(2000)).payload
        assert len(docx.blocks) == 2000 and len(html.nodes) == 2000
        assert len(pptx.slides) == 1 and len(pptx.slides[0].shapes) == 2000
        assert len(odt.blocks) == 2000 and len(ods.sheets) == 2000
        assert len(odp.slides) == 2000
        for payload in (docx, html, odt, ods, odp):
            rendered = repr(payload)
            assert ", … 1997 more]" in rendered, rendered
            assert sys.getsizeof(rendered) < 20_000, sys.getsizeof(rendered)
        pptx_rendered = repr(pptx)
        assert ", … 1997 more]" in pptx_rendered, pptx_rendered
        assert sys.getsizeof(pptx_rendered) < 20_000, sys.getsizeof(pptx_rendered)

        long_pptx = document_structure(
            data=generate_pptx_shared_leaves(1, "x" * 100_000)
        ).payload
        long_paragraph = long_pptx.slides[0].shapes[1].paragraphs[0]
        assert len(long_paragraph.text) == 100_000
        for obj in (long_pptx, long_pptx.slides[0], long_paragraph):
            rendered = repr(obj)
            assert sys.getsizeof(rendered) < 20_000, (type(obj).__name__, sys.getsizeof(rendered))


# --- document_images include_bytes peak vs retained memory -------------------

_DOCUMENT_IMAGES_COUNT = 16
_DOCUMENT_IMAGES_PAYLOAD_BYTES = 1536 * 1024
_DOCUMENT_IMAGES_TOTAL_BYTES = _DOCUMENT_IMAGES_COUNT * _DOCUMENT_IMAGES_PAYLOAD_BYTES
_DOCUMENT_IMAGES_TOTAL_KIB = _DOCUMENT_IMAGES_TOTAL_BYTES // 1024

# Incremental VmHWM/VmRSS growth around one OOXML path call. With
# include_bytes=True the unique payloads are retained by the shared result;
# with include_bytes=False only one per-source scratch buffer is live at a
# time. The gap between the two modes is therefore roughly the retained
# payload total (24 MiB), far above the conservative 8 MiB bound.
_DOCUMENT_IMAGES_MEMORY_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys

from tors_documents import document_images

mode, path, count = sys.argv[1], sys.argv[2], int(sys.argv[3])

def _rss_kib():
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0

before_peak, _ = _peak_kib()
before_rss = _rss_kib()
result = document_images(path, include_bytes=(mode == "with"))
after_peak, source = _peak_kib()
after_rss = _rss_kib()
assert len(result.images) == count, len(result.images)
for image in result.images:
    if mode == "with":
        assert image.data is not None and len(image.data) == image.size_bytes
    else:
        assert image.data is None
print(
    f"mode={mode} count={len(result.images)} "
    f"peak_growth={after_peak - before_peak} "
    f"rss_growth={after_rss - before_rss} source={source}"
)
"""
)


def _document_images_memory_report(
    report: str, mode: str
) -> tuple[int, int, str]:
    found = re.search(
        rf"^mode={mode} count=(\d+) peak_growth=(-?\d+) rss_growth=(-?\d+) source=(\w+)$",
        report,
        re.M,
    )
    assert found, f"the document_images {mode} probe did not report its outcome:\n{report}"
    return int(found.group(2)), int(found.group(3)), found.group(4)


class TestDocumentImagesMemoryBounds:
    def test_document_images_include_bytes_peak_and_retained_bounds(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "images.docx"
        path.write_bytes(
            generate_docx_images_scaled(
                _DOCUMENT_IMAGES_COUNT,
                _DOCUMENT_IMAGES_PAYLOAD_BYTES,
                compression=zipfile.ZIP_STORED,
            )
        )
        reports: dict[str, str] = {}
        for mode in ("with", "without"):
            done = _run_subprocess(
                _DOCUMENT_IMAGES_MEMORY_CHILD,
                mode,
                str(path),
                str(_DOCUMENT_IMAGES_COUNT),
                timeout=120.0,
            )
            report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
            assert done.returncode not in _KILLED_RCS, report
            assert done.returncode == 0, report
            reports[mode] = done.stdout

        with_peak, with_rss, source = _document_images_memory_report(
            reports["with"], "with"
        )
        without_peak, without_rss, _ = _document_images_memory_report(
            reports["without"], "without"
        )
        peak_rss.skip_unmeasurable_peak(source)
        reserve_kib = 8 * 1024
        assert without_peak < reserve_kib, (
            f"include_bytes=False peaked at +{without_peak} KiB for 24 MiB of unique "
            f"payloads: the per-source scratch buffer must be bounded by one source"
        )
        assert with_peak - without_peak > reserve_kib, (
            f"include_bytes=True peaked at +{with_peak} KiB vs +{without_peak} KiB "
            "without bytes: the retained payloads are not reflected in the peak"
        )
        assert with_rss - without_rss > reserve_kib, (
            f"include_bytes=True retained +{with_rss} KiB RSS vs +{without_rss} KiB "
            "without bytes for a 24 MiB payload set"
        )
        assert with_rss > _DOCUMENT_IMAGES_TOTAL_KIB * 0.9, (
            f"include_bytes=True retained only +{with_rss} KiB RSS for "
            f"{_DOCUMENT_IMAGES_TOTAL_BYTES} bytes of image payloads"
        )


# --- PDF page_images exact bytes, caps, filter chains, and memory ------------

_PAGE_IMAGES_MEMORY_SIZE = 512
_PAGE_IMAGES_MEMORY_COUNT = 64
_PAGE_IMAGES_MEMORY_TOTAL_BYTES = (
    _PAGE_IMAGES_MEMORY_COUNT * _PAGE_IMAGES_MEMORY_SIZE * _PAGE_IMAGES_MEMORY_SIZE
)
_PAGE_IMAGES_MEMORY_TOTAL_KIB = _PAGE_IMAGES_MEMORY_TOTAL_BYTES // 1024
# The documented decode peak is the served bytes plus the last image's decoded
# buffer and its payload copy (total + one image's 256 KiB here). The ceiling
# leaves 8 MiB of room for the PDF parse, wrappers, and transient Python bytes
# while still excluding a second full copy of the served payload.
_PAGE_IMAGES_MEMORY_PEAK_CEILING_KIB = (
    _PAGE_IMAGES_MEMORY_TOTAL_KIB
    + _PAGE_IMAGES_MEMORY_SIZE * _PAGE_IMAGES_MEMORY_SIZE // 1024
    + 8 * 1024
)

_PAGE_IMAGES_MEMORY_CHILD = (
    peak_rss.CHILD_PEAK_KIB
    + """\
import sys

from tors_documents import page_images

path, count, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
expected = bytes(y * 256 // size for y in range(size) for _ in range(size))
before, _ = _peak_kib()
page = page_images(path=path, decode="pixels")[0]
assert len(page.images) == count
held = 0
for index, image in enumerate(page.images):
    assert image.paint_order == index
    assert image.filters == ["FlateDecode"]
    assert (image.width_px, image.height_px) == (size, size)
    assert (image.color_space, image.color_space_declared) == ("DeviceGray", True)
    data = image.data
    assert data.kind == "raw"
    assert (data.width_px, data.height_px) == (size, size)
    assert (data.components, data.bpc) == (1, 8)
    assert data.pixel_format == "grayscale"
    pixels = data.pixels
    assert pixels == expected
    held += len(pixels)
assert held == count * size * size
after, source = _peak_kib()
print(f"count={count} held={held} growth={after - before} source={source}")
"""
)


def _page_images_memory_report(report: str) -> tuple[int, int, int, str]:
    found = re.search(
        r"^count=(\d+) held=(\d+) growth=(-?\d+) source=(\w+)$", report, re.M
    )
    assert found, f"the page_images memory measurement did not report its outcome:\n{report}"
    return int(found.group(1)), int(found.group(2)), int(found.group(3)), found.group(4)


class TestPdfPageImagesBounds:
    def test_page_images_exact_bytes_caps_and_filter_chains(self) -> None:
        """`page_images` serves the exact container and raw bytes, refuses
        over-cap decodes as typed `size_cap` entries without serving any bytes,
        and preserves the typed filter-chain classification and raw filter
        spellings."""
        container = page_images(data=generate_pdf_layout_dct(), decode="container")[0].images[0]
        assert container.filters == ["DCTDecode"]
        assert container.data.kind == "container"
        assert container.data.container == "jpeg"
        assert len(container.data.bytes) == 301
        assert container.data.bytes[:4] == b"\xff\xd8\xff\xe0"
        assert container.data.bytes[-2:] == b"\xff\xd9"
        assert container.data.pixels is None

        raw = page_images(data=generate_pdf_layout_gradient(), decode="pixels")[0].images[0]
        assert raw.filters == ["FlateDecode"]
        assert raw.data.kind == "raw"
        assert raw.data.pixels == generate_pdf_layout_gradient_source()
        assert (raw.data.width_px, raw.data.height_px) == (64, 64)
        assert (raw.data.components, raw.data.bpc) == (1, 8)
        assert raw.data.pixel_format == "grayscale"
        assert raw.data.bytes is None

        chain = page_images(
            data=generate_pdf_layout_filter_chain(), decode="pixels"
        )[0].images[0]
        assert chain.filters == ["ASCIIHexDecode"] * 4
        assert chain.data.kind == "raw"
        assert chain.data.pixels == b"\x04\x05\x06\x07"
        assert (chain.data.width_px, chain.data.height_px) == (2, 2)
        assert (chain.data.components, chain.data.bpc) == (1, 8)
        assert chain.data.pixel_format == "grayscale"

        unknown = page_images(
            data=generate_pdf_layout_filter_chain("CustomDecode"), decode="pixels"
        )[0].images[0]
        assert unknown.filters == ["CustomDecode"] * 4
        assert unknown.data.kind == "error"
        assert unknown.data.error_kind == "unsupported"
        assert unknown.data.message == "CustomDecode"
        assert unknown.data.bytes is None and unknown.data.pixels is None

        capped = page_images(
            data=generate_pdf_layout_gradient(), decode="pixels", max_image_bytes=1024
        )[0].images[0]
        assert capped.data.kind == "error"
        assert capped.data.error_kind == "size_cap"
        assert (capped.data.scope, capped.data.limit_bytes, capped.data.needed_bytes) == (
            "image",
            1024,
            4096,
        )
        assert capped.data.pixels is None and capped.data.bytes is None

        actual = page_images(
            data=generate_pdf_layout_flate_dct(),
            decode="container",
            max_image_bytes=1_000_000,
        )[0].images[0]
        assert actual.filters == ["FlateDecode", "DCTDecode"]
        assert actual.data.kind == "error"
        assert actual.data.error_kind == "size_cap"
        assert (actual.data.scope, actual.data.limit_bytes, actual.data.needed_bytes) == (
            "image",
            1_000_000,
            4_000_000,
        )
        assert actual.data.bytes is None and actual.data.pixels is None
        assert "actual" in actual.data.message

    def test_multi_image_pixels_extraction_stays_within_the_documented_peak(
        self, tmp_path: Path
    ) -> None:
        """One 64-image pixels extraction of 512x512 gradient images (16 MiB of
        served bytes) keeps its incremental VmHWM within the documented
        transient peak: the served payload plus one decode's buffer and copy,
        not a second full copy of the served set."""
        path = tmp_path / "gradient-images.pdf"
        path.write_bytes(
            generate_pdf_layout_gradient_images(
                _PAGE_IMAGES_MEMORY_SIZE, _PAGE_IMAGES_MEMORY_COUNT
            )
        )
        done = _run_subprocess(
            _PAGE_IMAGES_MEMORY_CHILD,
            str(path),
            str(_PAGE_IMAGES_MEMORY_COUNT),
            str(_PAGE_IMAGES_MEMORY_SIZE),
            timeout=120.0,
        )
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode not in _KILLED_RCS, report
        assert done.returncode == 0, report
        count, held, growth_kib, source = _page_images_memory_report(done.stdout)
        assert count == _PAGE_IMAGES_MEMORY_COUNT, report
        assert held == _PAGE_IMAGES_MEMORY_TOTAL_BYTES, report
        peak_rss.skip_unmeasurable_peak(source)
        assert growth_kib >= _PAGE_IMAGES_MEMORY_TOTAL_KIB * 0.8, (
            f"the measurement did not observe the 16 MiB served payload: growth "
            f"{growth_kib} KiB:\n{report}"
        )
        assert growth_kib <= _PAGE_IMAGES_MEMORY_PEAK_CEILING_KIB, (
            f"64 decoded images grew VmHWM by {growth_kib} KiB (ceiling "
            f"{_PAGE_IMAGES_MEMORY_PEAK_CEILING_KIB} KiB): the extraction must "
            "bound its memory to the served payload plus one decode's transient "
            f"buffer and copy:\n{report}"
        )
