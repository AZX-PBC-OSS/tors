"""Resource-exhaustion pins for the ``tors.documents`` surface, red-first
(the probe evidence is in the class docstrings; the "fix 3"/"fix 4" labels
keep the original numbering).

- fix 3, the GFM strip is O(n^2) on unmatched brackets: every unescaped
  ``[`` whose match scan runs to end-of-line costs a full rescan
  (``strip_emphasis_and_links_at_depth`` -> ``parse_link`` ->
  ``find_unescaped_bracket_close`` in src/gfm_strip_impl.rs), so a line
  of N bare ``[`` is N forward scans of ~N chars. Measured on this tree
  (quiet box): 50k -> 0.76 s, 100k -> 3.0 s, 200k -> 11.9 s/12.0 s,
  400k -> 48.1 s, a clean 4x per doubling. The same loop's URL-paren scan
  (the depth counter in ``parse_link`` after the close bracket,
  src/gfm_strip_impl.rs) is a second, independent quadratic:
  ``[a](`` x N measures 1.2 s / 5.2 s / 20.9 s at 50k/100k/200k. The
  contract: ``to_text`` on bracket/paren-heavy input completes within a
  hard child deadline sized for LINEAR cost (5 s at sizes that measure
  12-21 s today), and the strip's bytes never change (the exact-output
  pins ride along so the fixer cannot buy speed with output).
- fix 4, the oxide lane inflates a zip part with no total cap:
  office_oxide 0.1.10 bounds each part at 512 MiB (declared or actual)
  but nothing bounds the total across parts, and nothing in our seam
  knows what a part inflates to. Measured on this tree: a 599 KiB docx
  whose two parts inflate to 300 MiB each (600 MiB total, each part far
  under the 512 MiB per-part cap) CONVERTS on ``backend="oxide"`` at
  ~2.1 GiB peak RSS in ~1.2 s; a 150 KiB single-part bomb (150 MiB part)
  peaks at ~1.05 GiB, ~7x the inflated bytes and ~7,000x the input bytes.
  Worse, office_oxide never validates declared against actual sizes:
  parts DECLARING 1,000 bytes that inflate to 300 MiB each convert
  identically (~2.1 GiB), so a declared-size-sum pre-scan alone cannot
  close the hole. The contract: the bomb is either refused with a
  catchable ``ValueError`` naming the ceiling/``max_bytes`` (the repo's
  documented refusal style) or completes with peak RSS under 400 MiB;
  never a signal death. Anydoc control: the same bomb is refused
  pre-decompression by that lane's 128 MiB per-entry cap (~20 MiB RSS on
  this tree, instant, naming ``max_entry_bytes``): exactly the
  boundedness the oxide lane lacks.

Crash/hang/memory probes run in subprocesses with explicit deadlines
(the same convention as tests/test_documents_hardening.py), so a
regression dies loudly in a child instead of eating the test runner;
every failure message carries the child's captured output. The bombs are
generated at runtime under tmp_path (the encrypted-PDF precedent: no
committed binary artifacts) and stream their inflated parts in 1 MiB
chunks, so the tests never hold an inflated part themselves.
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
from tors_documents import to_text

from documents import ENGINES_CORPUS


def _probe(code: str, *args: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    """Run one probe child (this venv's own interpreter) and capture its
    outcome verbatim. The child is disposable by design: the hang/OOM
    shapes under test must never run in the pytest process. ``args`` ride
    as argv (paths and such), never interpolated into the source."""
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _probe_report(code: str, *args: str, timeout: float = 30.0) -> str:
    """_probe plus the red-pin translation: a child that outlives its
    deadline is exactly the quadratic shape under test, so the failure
    states the linear-cost contract it broke (with the deadline and the
    measured pre-fix numbers)."""
    try:
        done = _probe(code, *args, timeout=timeout)
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"probe child exceeded the {timeout:g}s linear-cost deadline: the "
            "quadratic shape under test (fix 3: measured ~12 s at "
            "200k unmatched brackets, ~21 s at 200k unclosed URL parens, 4x "
            "per doubling; linear cost is milliseconds); child output lost "
            "with the kill"
        )
    return f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"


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
            "host's probe fell back to ru_maxrss (a fork-inherited watermark that "
            "reports the parent's peak, in bytes): the Linux leg gates the bound"
        )
    return int(found.group(1))


# --- fix 3: the GFM strip is linear, and its bytes never change -------------


_GFM_PROBE = r"""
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
t0 = time.perf_counter()
_fmt, text = to_text(data=html, format="html")
elapsed = time.perf_counter() - t0
print(f"n={n} kind={kind} elapsed={elapsed:.3f}s outlen={len(text)}")
assert text == expected, (
    f"the strip changed bytes on {kind} input: got {text[:80]!r}"
)
"""


class TestGfmStripIsLinear:
    """Fix 3's pins: bracket- and paren-heavy input costs linear time, and
    the strip's output bytes on it are exactly today's (unbalanced markup
    passes through verbatim, the module's own
    ``unbalanced_markup_passes_through_unchanged`` pin, at scale). Red,
    measured on this tree: the 200k probes need 11.9-12.0 s (unmatched
    brackets) and 20.9 s (unclosed URL parens), 4x per doubling; each
    child below is killed at its 5 s linear-cost deadline. Green,
    measured on this tree (quiet box, three child runs per cell, across
    three builds of the in-flight tree): 2.9-4.4 ms (unmatched
    brackets), 9.3-13.1 ms (unclosed URL parens), and 2.4-3.3 ms (the
    benign control) at 200k, so the 5 s deadline sits ~380-1700x above
    the post-fix cost while the pre-fix 12-21 s reds die at it (2.4-
    4.2x past the gate): the gate is placed for the linear contract
    itself, not tuned to any one box's speed or build."""

    @pytest.mark.parametrize(
        ("kind", "n"),
        [("brackets", 200_000), ("parens", 200_000)],
        ids=["unmatched-brackets", "unclosed-url-parens"],
    )
    def test_bracket_heavy_input_meets_the_linear_cost_deadline(self, kind: str, n: int) -> None:
        report = _probe_report(_GFM_PROBE, str(n), kind, timeout=5.0)
        found = re.search(r"elapsed=(\d+(?:\.\d+)?)s", report)
        assert found, f"the probe did not report its elapsed time:\n{report}"
        assert float(found.group(1)) < 5.0, (
            f"the strip took {found.group(1)}s (wall) on {n} {kind}, over the "
            f"5s linear-cost deadline (pre-fix measured ~12s/~21s at this size, "
            f"4x per doubling: find_unescaped_bracket_close rescans to "
            f"end-of-line per `[`, and parse_link's URL-paren depth scan "
            f"rescans per `]`):\n{report}"
        )

    def test_benign_input_of_the_same_length_stays_cheap(self) -> None:
        """The parity control: same-length input with no brackets converts
        in milliseconds today and must stay there (the post-fix target:
        the strip's linear pass, not a new quadratic elsewhere)."""
        report = _probe_report(_GFM_PROBE, "200000", "benign", timeout=5.0)
        found = re.search(r"elapsed=(\d+(?:\.\d+)?)s", report)
        assert found, f"the probe did not report its elapsed time:\n{report}"
        assert float(found.group(1)) < 5.0, (
            f"benign 200k-char input took {found.group(1)}s: the linear "
            f"baseline regressed:\n{report}"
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


# --- fix 4: the oxide lane bounds total decompression -----------------------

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
    DECLARE that many uncompressed bytes while actually inflating fully
    (office_oxide 0.1.10 never checks declared against actual; measured)."""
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
    """The fix-4 contract, shared by both bomb pins: no signal death, and
    either a typed refusal naming the ceiling or a bounded conversion."""
    report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
    assert done.returncode not in (-6, -9, 134, 137), (
        f"the oxide lane died by signal on the zip bomb (rc={done.returncode}) "
        f"instead of refusing or bounding ({detail}):\n{report}"
    )
    if done.returncode == 0 and "CONVERTED" in done.stdout:
        peak = _hwm_kb(done.stdout)
        assert peak < _BOMB_RSS_CAP_KB, (
            f"the oxide lane converted the zip bomb ({detail}) at {peak} kB peak "
            f"RSS (measured pre-fix: ~2.1e6 kB, ~3,600x the input); the total "
            f"decompressed across parts must be capped: refuse with a ValueError "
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
    """Fix 4's pins: the oxide lane must not turn a sub-MiB zip into
    gigabytes of resident memory. Red, measured on this tree: both bombs
    below CONVERT on backend="oxide" at ~2.1 GiB peak RSS in ~1.2 s (a
    ~3,600x RSS-to-input expansion): office_oxide 0.1.10 caps each part
    at 512 MiB but nothing caps the total across parts, and our seam
    checks only the compressed input against the 32 MiB lane ceiling
    (src/documents_impl.rs), which a 600 KiB zip sails under. The
    anydoc control refuses the same bomb pre-decompression (~20 MiB RSS
    on this tree, instant, naming max_entry_bytes): the boundedness the oxide lane must
    match. Green: the call either raises a catchable ValueError naming
    the ceiling/max_bytes or completes with peak RSS under the cap;
    never a signal death (SIGABRT/SIGKILL are allocator/oom-killer
    shapes, uncatchable and pinned out). Green, measured on this tree
    (quiet box): both bombs below refuse (the honest one pre-inflation
    through the declared-size sum, the declared lie 0.019 s into
    streamed inflation, naming the 536,870,912-byte ceiling across all
    parts) at the ~20 MiB child baseline, so the 400 MiB cap is ~20x
    above every green cell and the 60 s probe timeout ~3000x above the
    slowest green wall."""

    def test_two_part_bomb_is_refused_or_bounded(self, tmp_path: Path) -> None:
        """600 MiB total across two honest 300 MiB parts (each far under
        the 512 MiB per-part cap, so that cap cannot fire): the total is
        what must be refused or bounded."""
        path = tmp_path / "bomb_2x300h.docx"
        _zip_bomb_docx(path, [("word/document.xml", 300), ("word/header1.xml", 300)])
        assert path.stat().st_size < 1024 * 1024, "the fixture lost the bomb shape"
        done = _probe(_OXIDE_BOMB_CHILD, str(path), "oxide", timeout=60.0)
        _assert_refused_or_bounded(
            done, "two honest 300 MiB parts, 600 MiB total, each under the 512 MiB per-part cap"
        )

    def test_declared_size_lies_are_not_trusted(self, tmp_path: Path) -> None:
        """The same bomb with every part DECLARING 1,000 uncompressed bytes
        while inflating to 300 MiB: office_oxide 0.1.10 never validates
        declared against actual (measured: it converts identically at
        ~2.1 GiB), so a fix that sums declared sizes alone is defeated.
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
        done = _probe(_OXIDE_BOMB_CHILD, str(path), "oxide", timeout=60.0)
        _assert_refused_or_bounded(
            done,
            "two 300 MiB parts declaring 1,000 bytes each; declared-size "
            "sums cannot see this bomb",
        )

    def test_the_anydoc_lane_stays_the_bounded_control(self, tmp_path: Path) -> None:
        """The control that must not regress: the same bomb on the auto
        lane (docx -> anydoc) is refused pre-decompression by the engine's
        128 MiB per-entry cap (instant, ~20 MiB RSS on this tree, naming
        the cap). If
        this ever converts, the anydoc lane lost its own caps."""
        path = tmp_path / "bomb_control.docx"
        _zip_bomb_docx(path, [("word/document.xml", 300), ("word/header1.xml", 300)])
        done = _probe(_OXIDE_BOMB_CHILD, str(path), "auto", timeout=60.0)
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
        done = _probe(_OXIDE_BOMB_CHILD, str(path), "oxide", timeout=30.0)
        report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
        assert done.returncode == 0, f"the corpus docx failed on the oxide lane:\n{report}"
        assert "CONVERTED" in done.stdout, report
        found = re.search(r"elapsed=(\d+(?:\.\d+)?)s", done.stdout)
        assert found and float(found.group(1)) < 5.0, (
            f"the corpus docx took too long on the oxide lane "
            f"(measured ~1 ms on this tree, so the 5 s gate is ~5000x "
            f"above it):\n{report}"
        )
        peak = _hwm_kb(done.stdout)
        assert peak < 150_000, (
            f"the corpus docx peaked at {peak} kB on the oxide lane "
            f"(measured ~21,000 kB on this tree, only ~1-2 MB over the "
            f"child's import baseline, so the 150,000 kB gate is ~7x "
            f"above it: room for box-to-box baseline variance, still "
            f"catches any fix that buffers at the 512 MiB ceiling's "
            f"scale); the cap machinery is taxing legit input:\n{report}"
        )

    def test_corpus_docx_text_is_stable_through_oxide(self, tmp_path: Path) -> None:
        resolved, markdown = to_text(
            data=ENGINES_CORPUS["docx"], backend="oxide", format="docx"
        )
        assert resolved.value == "docx"
        assert "Quarterly Review Q3 2026" in markdown


# --- declared-size / untrusted-count allocation guards -----------------------


def _pdf_from_objects(objects: list[bytes]) -> bytes:
    """Byte-deterministic minimal PDF builder with exact xref offsets."""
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
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n"
    ).encode("ascii")
    return bytes(out)


def _pdf_with_declared_count(count: int) -> bytes:
    """A 3-object PDF with one real page and an attacker-chosen ``/Count``."""
    return _pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Kids [3 0 R] /Count {count} >>".encode("ascii"),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]
    )


def _deflate_zeros(total: int) -> tuple[bytes, int]:
    """Stream-compress ``total`` zero bytes without holding the expansion."""
    compressor = zlib.compressobj(9)
    crc = 0
    chunk = bytes(1 << 20)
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
    payload, _crc = _deflate_zeros(decoded_len)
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
    """``pdf_link_uris``, ``page_geometry``, and ``page_layout`` size output
    vectors from ``doc.page_count()``; an attacker-controlled ``/Count`` in
    the PDF page tree must be rejected or fall back to tree scanning before
    any allocation."""

    def test_declared_billion_pages_cannot_abort_or_bloat_probes(self) -> None:
        pdf = _pdf_with_declared_count(2_000_000_000)
        code = (
            peak_rss.CHILD_PEAK_KIB
            + f"""\
from tors_documents import page_geometry, page_layout, pdf_link_uris, pdf_page_count
data = {pdf!r}
for label, fn in (
    ("PAGE_COUNT", pdf_page_count),
    ("LINK_URIS", pdf_link_uris),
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
        done = _probe(code, timeout=60.0)
        assert done.returncode not in _KILLED_RCS, (
            f"declared /Count killed child (rc={done.returncode}):\n{done.stdout}\n{done.stderr}"
        )
        assert done.returncode == 0, f"probe child failed:\n{done.stdout}\n{done.stderr}"
        for label in ("PAGE_COUNT", "LINK_URIS", "PAGE_GEOMETRY", "PAGE_LAYOUT"):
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
from tors_documents import pdf_link_uris
try:
    links = pdf_link_uris(data={pdf!r})
    print(f"LINK_URIS ok ({{len(links)}} pages)")
except BaseException as exc:
    print(f"LINK_URIS raised {{type(exc).__name__}}: {{str(exc)[:120]}}")
_kib, _src = _peak_kib()
print(f"hwm={{_kib}} kB source={{_src}}")
"""
        )
        done = _probe(code, timeout=60.0)
        assert done.returncode not in _KILLED_RCS, f"rc={done.returncode}:\n{done.stderr}"
        assert done.returncode == 0, f"probe child failed:\n{done.stdout}\n{done.stderr}"
        assert "LINK_URIS" in done.stdout, done.stdout
        assert _hwm_kb(done.stdout) < 300_000, (
            f"/Count just under MAX_PAGES inflated child peak RSS:\n{done.stdout}"
        )


class TestSinglePartLyingDecompressionCap:
    """A single zip entry declaring 10 MiB while inflating to 3 GiB must be
    refused cleanly by the oxide lane without unbounded inflation."""

    def test_oxide_lane_stays_bounded_when_part_lies_about_size(self, tmp_path: Path) -> None:
        expansion = 3 * 1024 * 1024 * 1024
        payload, crc = _deflate_zeros(expansion)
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
        done = _probe(code, str(p), timeout=60.0)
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
        done = _probe(code, str(p), timeout=60.0)
        assert done.returncode not in _KILLED_RCS, (
            f"xref stream bomb killed child (rc={done.returncode}):\n{done.stdout}\n{done.stderr}"
        )
        assert done.returncode == 0, f"probe child failed:\n{done.stdout}\n{done.stderr}"
        assert "ValueError" in done.stdout or "PAGE_COUNT" in done.stdout, done.stdout
        assert _hwm_kb(done.stdout) < 1_500_000, done.stdout
