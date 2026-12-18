"""Bounded two-phase read contract for ``tors.documents`` / ``tors_documents``.

Pins the two-phase file reader (64 KiB sniff prefix + provisional lane
ceiling), the capability probes' reuse of that prefix as the read's first
phase, explicit ``max_bytes`` overrides in both directions, content-over-
extension sniffing (including blinded prefixes and unresolvable bytes),
special-file and OOM error handling, ``data=`` lane parity, refusal message
hygiene, and concurrent threaded reads.

Crash-, hang-, and memory-sensitive probes run in disposable subprocesses and
measure peak RSS via ``tests/peak_rss.py`` (procfs ``VmHWM`` on Linux; off
procfs all behavioural assertions still execute and only the RSS ceiling
skips).
"""

from __future__ import annotations

import io
import os
import re
import subprocess
import sys
import textwrap
import zipfile
from collections.abc import Callable
from functools import cache
from pathlib import Path

import peak_rss
import pytest
from tors_documents import Format, document_structure, page_geometry, sniff, to_text

from documents import ENGINES_CORPUS

_PDF_BYTES = ENGINES_CORPUS["pdf_two_page"]
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

_MIB = 1024 * 1024
_SNIFF_PREFIX = 64 * 1024
_METERED_CEILING = 32 * _MIB
_TARGET_BYTES = 48 * _MIB
_KILL_SIGNALS = (-9, -6, 137, 134)

_EARLY = "HEADTOKEN_a1"
_TAIL = "TAILTOKEN_z9"
_SEAM = "SEAMTOKEN_m5"

_CSV_ROW = b"a" * 1024 + b",ok\n"
_CSV_SHORT_ROW = b"a,ok\n"
_CSV_HEADER = b"unit,status\n"
_CSV_UNIT = b"unit,status\na,ok\n"

_HTML_HEAD = (
    f"<!doctype html><html><head><title>t</title></head><body>\n<p>{_EARLY}</p>\n"
).encode()
assert len(_HTML_HEAD) < 100 and _EARLY.encode() in _HTML_HEAD[:100]
_HTML_FILLER = b"<p>lorem ipsum dolor sit amet</p>\n"


# --- subprocess probe helpers ------------------------------------------------


def _probe(code: str, *args: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    """Run one disposable child in this venv's interpreter and capture output."""
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _probe_report(code: str, *args: str, timeout: float = 60.0) -> str:
    """Run ``_probe`` with hang detection and a clean-exit assertion."""
    try:
        done = _probe(code, *args, timeout=timeout)
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"probe child blocked past the {timeout:g}s deadline; child output lost with kill"
        )
    assert done.returncode not in _KILL_SIGNALS, (
        f"probe child died by signal (rc={done.returncode}):\n{done.stdout}\n{done.stderr}"
    )
    assert done.returncode == 0, f"probe child crashed:\n{done.stdout}\n{done.stderr}"
    return done.stdout


_SINGLE_CALL_TEMPLATE = (
    "import resource, sys, time\n"
    + peak_rss.CHILD_PEAK_KIB
    + """\
{BELT}
from tors_documents import {FN}
t0 = time.perf_counter()
try:
    out = {CALL}
    print("TYPE=CONVERTED")
    print(f"MSG=ok len={len(out[1]) if isinstance(out, tuple) else out}")
except BaseException as exc:
    print(f"TYPE={type(exc).__name__}")
    print(f"MSG={exc}")
print(f"ELAPSED={time.perf_counter() - t0:.3f}")
_kib, _src = _peak_kib()
print(f"PEAK_KIB={_kib}")
print(f"PEAK_SRC={_src}")
"""
)


def _run_call_probe(
    call: str,
    *args: str,
    fn: str = "to_text",
    belt_bytes: int = 0,
    timeout: float = 60.0,
) -> tuple[str, str, float, str, float]:
    """Run one ``tors_documents`` call in a child; return
    ``(kind, message, peak_mib, peak_source, elapsed_s)``."""
    belt_code = (
        f"try:\n"
        f"    resource.setrlimit(resource.RLIMIT_AS, ({belt_bytes}, {belt_bytes}))\n"
        f"except (ValueError, OSError):\n"
        f"    pass\n"
        if belt_bytes
        else ""
    )
    code = (
        _SINGLE_CALL_TEMPLATE.replace("{BELT}", belt_code)
        .replace("{FN}", fn)
        .replace("{CALL}", call)
    )
    report = _probe_report(code, *args, timeout=timeout)
    kind = re.search(r"^TYPE=(.*)$", report, re.M)
    msg = re.search(r"^MSG=(.*)$", report, re.M)
    kib = re.search(r"^PEAK_KIB=(\d+)$", report, re.M)
    src = re.search(r"^PEAK_SRC=(\S+)$", report, re.M)
    elapsed = re.search(r"^ELAPSED=(\d+\.\d+)$", report, re.M)
    assert kind and msg and kib and src and elapsed, f"malformed probe report:\n{report}"
    return (
        kind.group(1),
        msg.group(1),
        int(kib.group(1)) / 1024.0,
        src.group(1),
        float(elapsed.group(1)),
    )


# --- fixture builders --------------------------------------------------------


def _exact_csv_bytes(total: int, *, first_row: bytes = b"", last_row: bytes = b"") -> bytes:
    """A metered-lane CSV of exact byte length ``total`` using ~1 KiB rows."""
    for row in (first_row, last_row):
        assert not row or row.endswith(b"\n"), "reserved rows must end with a newline"
    reserved = len(_CSV_HEADER) + len(first_row) + len(last_row)
    assert reserved <= total
    rows, rem = divmod(total - reserved, len(_CSV_ROW))
    if 0 < rem < 4:
        rows, rem = rows - 1, rem + len(_CSV_ROW)
    pad = b"" if rem == 0 else b"a" * (rem - 4) + b",ok\n"
    data = _CSV_HEADER + first_row + _CSV_ROW * rows + pad + last_row
    assert len(data) == total
    return data


def _write_exact_csv(
    path: Path, total: int, *, first_row: bytes = b"", last_row: bytes = b""
) -> Path:
    path.write_bytes(_exact_csv_bytes(total, first_row=first_row, last_row=last_row))
    assert path.stat().st_size == total
    return path


def _write_csv_with_leader(path: Path, head: bytes, target_bytes: int = _TARGET_BYTES) -> int:
    """Write ``head`` followed by CSV witness rows up to ~``target_bytes`` in chunks."""
    with open(path, "wb") as f:
        f.write(head)
        f.write(_CSV_HEADER)
        remaining = target_bytes - len(head) - len(_CSV_HEADER)
        chunk = _CSV_SHORT_ROW * 1_000_000
        full, rem = divmod(remaining, len(chunk))
        for _ in range(full):
            f.write(chunk)
        f.write(_CSV_SHORT_ROW * (rem // len(_CSV_SHORT_ROW)))
    return path.stat().st_size


def _write_sparse(path: Path, magic: bytes, size: int) -> int:
    with open(path, "wb") as f:
        f.write(magic)
        f.truncate(size)
    return path.stat().st_size


def _write_html_stream(path: Path, target_bytes: int) -> int:
    head = b"<!doctype html><html><head><title>t</title></head><body>\n"
    row = b"<p>lorem ipsum dolor sit amet consectetur</p>\n"
    with open(path, "wb") as f:
        f.write(head)
        remaining = max(0, target_bytes - len(head))
        chunk = row * 100_000
        full, rem = divmod(remaining, len(chunk))
        for _ in range(full):
            f.write(chunk)
        f.write(row * (rem // len(row) + (1 if remaining and rem < len(row) else 0)))
    return path.stat().st_size


def _pad_piece(n: int) -> bytes:
    assert n >= 8, f"cannot pad {n} bytes"
    return b"<p>" + b"p" * (n - 8) + b"</p>\n"


def _filler_for(room: int) -> bytes:
    if room == 0:
        return b""
    rows, rem = divmod(room, len(_HTML_FILLER))
    if 0 < rem < 8 and rows > 0:
        rows, rem = rows - 1, rem + len(_HTML_FILLER)
    return _HTML_FILLER * rows + (b"" if rem == 0 else _pad_piece(rem))


def _write_exact_html(path: Path, total: int, *, seam: bool = False) -> Path:
    """Exact-size HTML placing ``_EARLY`` in the first 100 bytes, ``_TAIL`` at
    EOF, and optionally ``_SEAM`` straddling byte offsets 65536|65537."""
    tail = f"<p>{_TAIL}".encode()
    pieces = [_HTML_HEAD]
    filled = len(_HTML_HEAD)
    if seam:
        seam_piece = f"<p>{_SEAM}".encode()
        seam_start = _SNIFF_PREFIX - 12
        room1 = seam_start - filled
        assert room1 > 0
        pieces.append(_filler_for(room1))
        pieces.append(seam_piece)
        filled = seam_start + len(seam_piece)
    room2 = total - filled - len(tail)
    assert room2 > 200
    pieces.append(_filler_for(room2))
    pieces.append(tail)
    data = b"".join(pieces)
    assert len(data) == total
    path.write_bytes(data)
    assert path.stat().st_size == total
    return path


def _html_with_sentinels(total: int, head_token: str, tail_token: str) -> bytes:
    head = f"<!doctype html><html><body><p>{head_token}</p>\n".encode()
    tail = f"<p>{tail_token}</p></body></html>".encode()
    assert head.index(head_token.encode()) + len(head_token) <= 50
    body_room = total - len(head) - len(tail) - 1
    assert body_room > 0
    body = _HTML_FILLER * (body_room // len(_HTML_FILLER))
    out = head + body + b" " * (body_room - len(body)) + b"\n" + tail
    assert len(out) == total
    assert tail_token.encode() in out[-50:]
    return out


@cache
def _fat_stored_docx() -> bytes:
    """Build a >32 MiB stored DOCX whose ZIP central directory sits far past
    the 64 KiB sniff prefix. Built once and shared: the bytes are read-only and
    every caller only copies them into its own ``tmp_path``."""
    with zipfile.ZipFile(io.BytesIO(ENGINES_CORPUS["docx_rich"])) as src:
        entries = [(i.filename, src.read(i.filename)) for i in src.infolist()]
    filler = b"<w:p><w:r><w:t>geometry filler paragraph</w:t></w:r></w:p>" * 640_000
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name, part in entries:
            if name == "word/document.xml":
                part = part.replace(b"</w:body>", filler + b"</w:body>")
            archive.writestr(name, part)
    raw = buffer.getvalue()
    assert len(raw) > _METERED_CEILING, f"fixture only {len(raw)} bytes"
    return raw


@cache
def _fat_stored_odt() -> bytes:
    """Build a >32 MiB stored ODT whose ZIP central directory sits far past
    the 64 KiB sniff prefix. Built once and shared, like ``_fat_stored_docx``."""
    with zipfile.ZipFile(io.BytesIO(ENGINES_CORPUS["odt_rich"])) as src:
        entries = [(i.filename, src.read(i.filename)) for i in src.infolist()]
    filler = b"<text:p>geometry filler paragraph</text:p>" * 850_000
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name, part in entries:
            if name == "content.xml":
                part = part.replace(b"</office:text>", filler + b"</office:text>")
            archive.writestr(name, part)
    raw = buffer.getvalue()
    assert len(raw) > _METERED_CEILING, f"fixture only {len(raw)} bytes"
    return raw


def _fat_stored_epub() -> bytes:
    """Build a >32 MiB stored EPUB whose ZIP central directory sits far past
    the 64 KiB sniff prefix (the structure-refusal late-directory fixture)."""
    filler = b"<p>epub filler paragraph</p>" * 1_500_000
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("mimetype", "application/epub+zip")
        archive.writestr("META-INF/container.xml", b"<container/>")
        archive.writestr("OEBPS/ch1.xhtml", filler)
    raw = buffer.getvalue()
    assert len(raw) > _METERED_CEILING, f"fixture only {len(raw)} bytes"
    return raw


# --- 1. Metered 32 MiB ceiling boundaries ------------------------------------


class TestMeteredCeilingBoundaries:
    def test_exact_32mib_csv_converts_under_none(self, tmp_path: Path) -> None:
        """The 32 MiB metered ceiling is strict `>` at every gate: exact 32 MiB
        converts end-to-end under ``max_bytes=None``."""
        p = _write_exact_csv(tmp_path / "exact.csv", _METERED_CEILING)
        fmt, text = to_text(path=str(p))
        assert fmt == Format.CSV
        assert len(text) > 0

    def test_32mib_plus_one_csv_refuses_during_read(self, tmp_path: Path) -> None:
        """One byte past the 32 MiB ceiling refuses during the read with a
        ValueError naming the 32.0 MiB ceiling."""
        p = _write_exact_csv(tmp_path / "over.csv", _METERED_CEILING + 1)
        kind, msg, _rss, _src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1])", str(p), timeout=120.0
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "32.0 MiB" in msg, msg
        assert "default read ceiling" in msg, msg

    def test_40mib_csv_under_none_refuses_bounded(self, tmp_path: Path) -> None:
        """A 40 MiB CSV under ``max_bytes=None`` refuses during the read at the
        32 MiB ceiling without buffering the full file."""
        p = _write_exact_csv(tmp_path / "big.csv", 40 * _MIB)
        kind, msg, rss_mib, src, _elapsed = _run_call_probe("to_text(path=sys.argv[1])", str(p))
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "32.0 MiB" in msg, msg
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 100.0, f"peak RSS {rss_mib:.1f} MiB: file was buffered:\n{msg}"

    def test_48mib_html_under_none_refuses_during_read_bounded(self, tmp_path: Path) -> None:
        """The HTML lane meters at 32 MiB during the read under ``max_bytes=None``."""
        p = tmp_path / "page.html"
        _write_html_stream(p, _TARGET_BYTES)
        kind, msg, rss_mib, src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=None)", str(p)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "default read ceiling" in msg, msg
        assert "32.0 MiB" in msg, msg
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 200.0, f"HTML lane buffered {rss_mib:.1f} MiB:\n{msg}"


# --- 2. Prefix-splice integrity at the 64 KiB seam ---------------------------


class TestPrefixSpliceIntegrity:
    @pytest.mark.parametrize(
        "total",
        [_SNIFF_PREFIX - 1, _SNIFF_PREFIX, _SNIFF_PREFIX + 1, _SNIFF_PREFIX + 2],
        ids=["64KiB-1", "64KiB", "64KiB+1", "64KiB+2"],
    )
    def test_html_at_prefix_seam_preserves_sentinels_and_is_deterministic(
        self, tmp_path: Path, total: int
    ) -> None:
        """Byte-exact splice across phase 1 (64 KiB prefix) and phase 2
        continuation at -1, 0, +1 (over-read byte retained), and +2 bytes,
        deterministic across repeated reads."""
        p = _write_exact_html(tmp_path / f"splice_{total}.html", total, seam=False)
        fmt, text = to_text(path=str(p))
        fmt2, text2 = to_text(path=str(p))
        assert fmt == fmt2 == Format.HTML
        assert _EARLY in text, "head sentinel was lost"
        assert _TAIL in text, "tail sentinel was lost across the prefix seam"
        assert text == text2, "prefix splice was non-deterministic across calls"

    def test_token_straddling_prefix_boundary_survives(self, tmp_path: Path) -> None:
        """A token spanning offsets 65536|65537 arrives intact when phase 2
        appends real continuation bytes."""
        p = _write_exact_html(tmp_path / "splice_seam.html", _SNIFF_PREFIX + 4096, seam=True)
        fmt, text = to_text(path=str(p))
        assert fmt == Format.HTML
        assert _EARLY in text
        assert _SEAM in text, "token straddling the prefix boundary was corrupted"
        assert _TAIL in text


# --- 3. Explicit max_bytes overrides in both directions ----------------------


class TestExplicitMaxBytesOverrides:
    def test_40mib_csv_converts_under_64mib_budget(self, tmp_path: Path) -> None:
        """An explicit ``max_bytes`` raises the 32 MiB metered lane default so a
        40 MiB CSV converts end-to-end with both first and last rows intact."""
        p = _write_exact_csv(
            tmp_path / "forty.csv",
            40 * _MIB,
            first_row=b"first-row-a1,ok\n",
            last_row=b"zz-last-row-9q,ok\n",
        )
        fmt, text = to_text(path=str(p), max_bytes=64 * _MIB)
        assert fmt == Format.CSV
        lines = text.rstrip("\n").split("\n")
        assert "first-row-a1 | ok" in lines[:3]
        assert lines[-1] == "zz-last-row-9q | ok"

    def test_small_budget_refuses_preread_naming_budget(self, tmp_path: Path) -> None:
        """An explicit ``max_bytes`` below file size refuses pre-read naming the
        user's budget and ``max_bytes``."""
        p = tmp_path / "small.html"
        size = _write_html_stream(p, 2048)
        assert size > 1024
        kind, msg, _rss, _src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=1024)", str(p)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "1024 bytes" in msg, msg
        assert "max_bytes" in msg, msg
        assert "input ceiling" in msg, msg

    @pytest.mark.timing
    def test_32mib_html_under_small_budget_refuses_preread_fast_and_light(
        self, tmp_path: Path
    ) -> None:
        """A 32 MiB HTML under ``max_bytes=1024`` refuses at fstat before reading
        the file (fast wall clock and bounded child RSS)."""
        p = tmp_path / "big.html"
        _write_html_stream(p, 32 * _MIB)
        kind, msg, rss_mib, src, elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=1024)", str(p)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "1024 bytes" in msg and "max_bytes" in msg, msg
        assert elapsed < 5.0, f"pre-read refusal took {elapsed:.3f}s"
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 100.0, f"child materialized the file (peak RSS {rss_mib:.1f} MiB)"

    def test_huge_explicit_budget_does_not_preallocate(self, tmp_path: Path) -> None:
        """A huge explicit ``max_bytes`` acts as a ceiling, never a pre-allocation."""
        p = tmp_path / "small.html"
        p.write_bytes(_html_with_sentinels(200_000, "HEAD01X", "TAIL02X"))
        fmt, text = to_text(path=str(p), max_bytes=10**12)
        assert fmt == Format.HTML
        assert "HEAD01X" in text and "TAIL02X" in text


# --- 4. Provisional lane sniffing and content-vs-extension precedence --------


class TestProvisionalLaneSniffing:
    @pytest.mark.parametrize("name", ["mislabeled.pdf", "extensionless", "honest.csv"])
    def test_csv_refuses_at_metered_ceiling_regardless_of_extension(
        self, tmp_path: Path, name: str
    ) -> None:
        """Content drives the provisional lane guess: a >32 MiB CSV refuses
        during the read at 32 MiB even when named ``.pdf`` or extensionless."""
        p = tmp_path / name
        _write_sparse(p, _CSV_UNIT * 128, 33 * _MIB)
        kind, msg, _rss, _src, _elapsed = _run_call_probe("to_text(path=sys.argv[1])", str(p))
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "32.0 MiB" in msg, msg
        assert "default read ceiling" in msg, msg
        assert "anydoc" not in msg, f"refusal came post-read instead of during read:\n{msg}"

    def test_63k_whitespace_leader_csv_meters_during_read(self, tmp_path: Path) -> None:
        """A 63 KiB whitespace leader still leaves CSV rows inside the 64 KiB
        sniff prefix, so the read refuses at 32 MiB without buffering 48 MiB."""
        p = tmp_path / "leader63k.csv"
        exact = _write_csv_with_leader(p, b"\n" * (63 * 1024))
        assert exact > _SNIFF_PREFIX
        kind, msg, rss_mib, src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=None)", str(p)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "default read ceiling" in msg and "32.0 MiB" in msg, msg
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 100.0, f"peak RSS {rss_mib:.1f} MiB:\n{msg}"

    def test_80k_whitespace_leader_extensionless_csv_meters_during_read(
        self, tmp_path: Path
    ) -> None:
        """A whitespace leader past the 64 KiB prefix on an extensionless file
        cannot evade metering: unresolvable prefixes err toward 32 MiB."""
        p = tmp_path / "blindpayload"
        _write_csv_with_leader(p, b"\n" * (80 * 1024))
        kind, msg, rss_mib, src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=None)", str(p)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "default read ceiling" in msg, msg
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 150.0, f"peak RSS {rss_mib:.1f} MiB:\n{msg}"

    def test_whitespace_leader_csv_extension_meters_during_read(self, tmp_path: Path) -> None:
        """A blinded prefix named ``.csv`` also refuses during the read at 32 MiB."""
        p = tmp_path / "blind.csv"
        with open(p, "wb") as f:
            f.write(b" \n" * (_SNIFF_PREFIX // 2))
            f.write(_CSV_UNIT * 128)
            f.truncate(200 * _MIB)
        kind, msg, rss_mib, src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=None)", str(p)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "default read ceiling" in msg and "32.0 MiB" in msg, msg
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 100.0, f"peak RSS {rss_mib:.1f} MiB:\n{msg}"

    def test_pdf_content_marker_beats_csv_extension(self, tmp_path: Path) -> None:
        """``%PDF-1.4`` bytes named ``.csv`` route to the PDF lane (not the
        metered CSV lane) and fail cleanly as a PDF parse refusal."""
        p = tmp_path / "tricky.csv"
        _write_csv_with_leader(p, b"%PDF-1.4\n")
        kind, msg, rss_mib, src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=None)", str(p)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "anydoc engine lane" not in msg, msg
        assert "default read ceiling" not in msg, msg
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 300.0, f"peak RSS {rss_mib:.1f} MiB for 48 MiB input"

    def test_truncated_zip_refuses_during_read_at_metered_ceiling(self, tmp_path: Path) -> None:
        """Truncated ZIP garbage with no central directory and unknown extension
        refuses during the read at the 32 MiB provisional ceiling."""
        p = tmp_path / "payload.bin"
        _write_sparse(p, b"PK\x03\x04\x14\x00\x00\x00", _TARGET_BYTES)
        kind, msg, rss_mib, src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=None)", str(p)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "default read ceiling" in msg, msg
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 100.0, f"peak RSS {rss_mib:.1f} MiB:\n{msg}"

    def test_sparse_unresolvable_file_meters_during_read(self, tmp_path: Path) -> None:
        """A 513 MiB sparse file of unresolvable zeros cannot select the 512 MiB
        backstop lane; it refuses during the read at 32 MiB."""
        p = tmp_path / "sparse.bin"
        exact = _write_sparse(p, b"", 513 * _MIB)
        assert exact == 513 * _MIB
        kind, msg, rss_mib, src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=None)",
            str(p),
            belt_bytes=1280 * _MIB,
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "default read ceiling" in msg and "32.0 MiB" in msg, msg
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 200.0, f"peak RSS {rss_mib:.1f} MiB:\n{msg}"

    @pytest.mark.parametrize("surface", [to_text, page_geometry], ids=["convert", "geometry"])
    def test_stored_docx_with_metadata_past_prefix_meters_during_read(
        self, tmp_path: Path, surface: Callable[[str], object]
    ) -> None:
        """A >32 MiB stored DOCX whose ZIP central directory lies past the 64 KiB
        sniff prefix refuses during the read at the 32 MiB default ceiling on
        both conversion and geometry lanes, whether named ``.docx`` or ``.pdf``."""
        raw = _fat_stored_docx()
        for name in ("x.docx", "x.pdf"):
            path = tmp_path / name
            path.write_bytes(raw)
            with pytest.raises(ValueError) as raised:
                surface(str(path))
            message = str(raised.value)
            assert "default read ceiling" in message and "32.0 MiB" in message, (
                f"{name} was not refused during read at 32 MiB: {message}"
            )

    @pytest.mark.parametrize("surface", [to_text, page_geometry], ids=["convert", "geometry"])
    @pytest.mark.parametrize("name", ["x.doc", "x.pdf"])
    def test_ole_container_with_metadata_past_prefix_meters_during_read(
        self, tmp_path: Path, surface: Callable[[str], object], name: str
    ) -> None:
        """An OLE2 container whose directory cannot be resolved from the 64 KiB
        prefix refuses during the read at the 32 MiB default ceiling on both
        conversion and geometry lanes, even when renamed ``.pdf``."""
        path = tmp_path / name
        _write_sparse(path, _OLE_MAGIC, 33 * _MIB)
        with pytest.raises(ValueError) as raised:
            surface(str(path))
        message = str(raised.value)
        assert "default read ceiling" in message and "32.0 MiB" in message, (
            f"{name} was not refused during read at 32 MiB: {message}"
        )


    def test_large_stored_odt_preserves_geometry_path_data_parity_and_meters_convert(
        self, tmp_path: Path
    ) -> None:
        """A >32 MiB stored ODT whose ZIP central directory lies past the 64 KiB
        sniff prefix preserves ``path=``/``data=`` parity on ``page_geometry``
        (``[None]``, no default ceiling on the no-geometry row) while conversion
        still meters during the read at 32 MiB."""
        raw = _fat_stored_odt()
        assert sniff(raw) == Format.ODT
        assert sniff(raw[:_SNIFF_PREFIX]) is None
        path = tmp_path / "large.odt"
        path.write_bytes(raw)
        assert page_geometry(data=raw) == [None]
        assert page_geometry(str(path)) == [None]
        with pytest.raises(ValueError) as raised:
            to_text(str(path))
        message = str(raised.value)
        assert "default read ceiling" in message and "32.0 MiB" in message, (
            f"conversion did not refuse >32 MiB ODT during read at 32 MiB: {message}"
        )

    def test_large_late_odt_does_not_inherit_a_misleading_pdf_ceiling(
        self, tmp_path: Path
    ) -> None:
        """Content resolution owns the no-geometry read policy above 32 MiB too.

        A stored ODT whose central directory lies past the sniff prefix is still
        a no-geometry row when misleadingly named `.pdf`: path and data lanes
        both answer `[None]` rather than inheriting the PDF/office read ceiling.
        """
        raw = _fat_stored_odt()
        assert sniff(raw) == Format.ODT
        assert sniff(raw[:_SNIFF_PREFIX]) is None
        path = tmp_path / "large.pdf"
        path.write_bytes(raw)

        assert page_geometry(data=raw, backend="anydoc") == [None]
        assert page_geometry(str(path), backend="anydoc") == [None]

    def test_large_late_epub_reaches_its_structure_refusal_not_the_read_ceiling(
        self, tmp_path: Path
    ) -> None:
        """The structure capability refusal also survives a late directory.

        EPUB has no structure surface, but its resolved-format refusal must not
        be masked by the provisional 32 MiB read ceiling when named `.pdf`.
        """
        raw = _fat_stored_epub()
        path = tmp_path / "large.pdf"
        path.write_bytes(raw)

        with pytest.raises(ValueError, match="document_structure cannot serve epub"):
            document_structure(str(path))


# --- 5. Error kinds, special files, and OOM mapping --------------------------


class TestErrorKindsAndSpecialFiles:
    def test_directory_path_raises_is_a_directory_error(self, tmp_path: Path) -> None:
        with pytest.raises(OSError) as ei:
            to_text(path=str(tmp_path))
        assert isinstance(ei.value, IsADirectoryError), type(ei.value)

    def test_missing_path_raises_file_not_found_error(self, tmp_path: Path) -> None:
        with pytest.raises(OSError) as ei:
            to_text(path=str(tmp_path / "no-such-file.csv"))
        assert isinstance(ei.value, FileNotFoundError), type(ei.value)

    def test_sparse_1tib_pdf_refuses_naming_backstop(self, tmp_path: Path) -> None:
        """A 1 TiB sparse PDF under ``max_bytes=None`` refuses cleanly with a
        ValueError naming the 512.0 MiB read backstop."""
        p = tmp_path / "huge.pdf"
        _write_sparse(p, b"%PDF-1.4\n", 1024**4)
        kind, msg, _rss, _src, _elapsed = _run_call_probe(
            "pdf_page_count(path=sys.argv[1])", str(p), fn="pdf_page_count", timeout=120.0
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "512.0 MiB" in msg, msg

    def test_zero_budget_raises_value_error_naming_max_bytes(self, tmp_path: Path) -> None:
        p = tmp_path / "x.pdf"
        p.write_bytes(_PDF_BYTES)
        with pytest.raises(ValueError, match="max_bytes"):
            to_text(path=str(p), max_bytes=0)

    def test_zero_budget_preserves_late_container_capability_refusal(
        self, tmp_path: Path
    ) -> None:
        """A late ZIP directory, not a misleading suffix, owns backend routing."""
        raw = _fat_stored_odt()
        path = tmp_path / "large.pdf"
        path.write_bytes(raw)

        with pytest.raises(ValueError) as from_data:
            to_text(data=raw, backend="oxide", max_bytes=0)
        with pytest.raises(ValueError) as from_path:
            to_text(path=str(path), backend="oxide", max_bytes=0)

        assert 'backend "oxide" cannot read format "odt"' in str(from_data.value)
        assert str(from_path.value) == str(from_data.value)

    def test_zero_budget_does_not_route_by_an_embedded_archive(
        self, tmp_path: Path
    ) -> None:
        """An unresolved outer ZIP must not inherit an embedded document's kind."""
        path = tmp_path / "large.pdf"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as outer:
            outer.writestr("embedded.odt", ENGINES_CORPUS["odt_rich"])
            outer.writestr("padding.bin", b"x" * (128 * 1024))
        raw = path.read_bytes()

        with pytest.raises(ValueError) as from_data:
            to_text(data=raw, backend="oxide", max_bytes=0)
        with pytest.raises(ValueError) as from_path:
            to_text(path=str(path), backend="oxide", max_bytes=0)

        assert "unrecognized content and no name to consult" in str(from_data.value)
        assert "max_bytes must be positive" in str(from_path.value)

    @pytest.mark.skipif(not Path("/proc/self/maps").exists(), reason="procfs is Linux-only")
    def test_proc_self_maps_with_tiny_budget_refuses_by_bytes_read(self) -> None:
        """Procfs files report ``st_size=0`` while streaming unbounded bytes;
        an explicit budget stops by bytes read and names the budget without
        fabricating a document size."""
        kind, msg, _rss, _src, _elapsed = _run_call_probe(
            'to_text(path=sys.argv[1], format="csv", max_bytes=64)', "/proc/self/maps"
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "exceeds the max_bytes ceiling of 64 bytes" in msg, msg
        assert not re.search(r"the document is \d", msg), msg

    @pytest.mark.skipif(not Path("/proc/self/maps").exists(), reason="procfs is Linux-only")
    def test_proc_self_maps_tiny_budget_on_capability_checked_surfaces_refuses_by_bytes_read(
        self,
    ) -> None:
        """The capability probes already hold their 64 KiB sniff prefix when
        the budget gate runs: a procfs file (``st_size=0``, unbounded bytes)
        under a 64-byte budget is over on the bytes already read, and both
        probe tables refuse with the ceiling message — never a fabricated
        document size. ``format="xlsx"`` keeps the structure probe on its
        content phase (Excel is the one kind that consults bytes) so the
        served row is decided by the name, not by procfs content."""
        for call in (
            lambda: document_structure("/proc/self/maps", format="xlsx", max_bytes=64),
            lambda: page_geometry("/proc/self/maps", backend="anydoc", max_bytes=64),
        ):
            with pytest.raises(ValueError) as raised:
                call()
            message = str(raised.value)
            assert "exceeds the max_bytes ceiling of 64 bytes" in message, message
            assert not re.search(r"the document is \d", message), message

    @pytest.mark.timing
    def test_proc_self_mem_refuses_promptly_without_hang(self) -> None:
        """``/proc/self/mem`` reports ``S_ISREG`` with ``st_size=0``; reading it
        must end quickly in a typed OSError/ValueError rather than hanging."""
        child = """\
        import sys, time
        from tors_documents import to_text
        try:
            open("/proc/self/mem", "rb").close()
        except OSError as exc:
            print("TYPE=SKIP")
            print(f"MSG=preflight open failed: {exc}")
            sys.exit(0)
        t0 = time.perf_counter()
        try:
            to_text(path="/proc/self/mem", max_bytes=None)
            print("TYPE=CONVERTED")
        except BaseException as exc:
            print(f"TYPE={type(exc).__name__}")
            print(f"MSG={exc}")
        print(f"ELAPSED={time.perf_counter() - t0:.3f}")
        """
        report = _probe_report(child)
        kind = re.search(r"^TYPE=(.*)$", report, re.M)
        assert kind, report
        if kind.group(1) == "SKIP":
            pytest.skip(f"/proc/self/mem unopenable in child: {report}")
        assert kind.group(1) in {"OSError", "ValueError"}, report
        elapsed = re.search(r"^ELAPSED=(\d+\.\d+)$", report, re.M)
        assert elapsed and float(elapsed.group(1)) < 10.0, report

    @pytest.mark.timing
    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no os.mkfifo on this platform")
    def test_fifo_refuses_before_open_blocks(self, tmp_path: Path) -> None:
        """A writerless FIFO must be refused at stat before ``open(2)`` blocks."""
        fifo = tmp_path / "feed"
        os.mkfifo(fifo)
        kind, msg, _rss, _src, elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=None)", str(fifo)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "regular file" in msg and "FIFO" in msg, msg
        assert elapsed < 10.0, f"FIFO refusal took {elapsed:.3f}s"

    @pytest.mark.skipif(
        not peak_rss.PROCFS_HWM,
        reason="forces a real allocation failure via Linux RLIMIT_AS semantics",
    )
    def test_allocation_failure_inside_bounded_read_maps_to_value_error(
        self, tmp_path: Path
    ) -> None:
        """Under a 384 MiB address-space belt, a 3 GiB sparse PDF cannot fit
        the 512 MiB backstop; ``try_reserve_exact`` fails and must map to a
        catchable ValueError ('too large to buffer'), never a signal abort."""
        huge = tmp_path / "huge.pdf"
        _write_sparse(huge, b"%PDF-1.4\n", 3 * 1024**3)
        kind, msg, _rss, _src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1])",
            str(huge),
            belt_bytes=384 * _MIB,
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "too large to buffer" in msg, msg


# --- 6. Data lane parity and bounds ------------------------------------------


class TestDataLaneParity:
    def test_data_exact_32mib_csv_converts_under_none(self) -> None:
        data = _exact_csv_bytes(_METERED_CEILING)
        fmt, text = to_text(data=data)
        assert fmt == Format.CSV
        assert len(text) > 0

    def test_data_over_32mib_csv_refuses_with_lane_ceiling(self) -> None:
        data = _CSV_HEADER + _CSV_SHORT_ROW * (7 * _MIB)
        with pytest.raises(ValueError) as ei:
            to_text(data=data)
        msg = str(ei.value)
        assert "32.0 MiB" in msg and "anydoc" in msg, msg

    def test_same_csv_refuses_consistently_via_path_and_data(self, tmp_path: Path) -> None:
        p = tmp_path / "one.csv"
        p.write_bytes(_CSV_UNIT * 60_000)
        data = p.read_bytes()
        for label, kwargs in (("path", {"path": str(p)}), ("data", {"data": data})):
            with pytest.raises(ValueError) as ei:
                to_text(max_bytes=1024, **kwargs)
            msg = str(ei.value)
            assert "max_bytes" in msg, f"{label}: {msg}"
            assert str(tmp_path) not in msg, f"{label} leaked tmp path: {msg}"

    def test_data_lane_under_none_adds_no_unbounded_copy(self, tmp_path: Path) -> None:
        """48 MiB whitespace-led CSV bytes via ``data=`` refuse cleanly without
        running an engine or multiplying buffers past input + copy."""
        fixture = tmp_path / "fixture.csv"
        _write_csv_with_leader(fixture, b"\n" * (80 * 1024))
        kind, msg, rss_mib, src, _elapsed = _run_call_probe(
            'to_text(data=open(sys.argv[1], "rb").read(), max_bytes=None)',
            str(fixture),
            belt_bytes=768 * _MIB,
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 2 * 48 + 40, f"peak RSS {rss_mib:.1f} MiB:\n{msg}"

    @pytest.mark.timing
    def test_data_lane_explicit_budget_refuses_precopy(self, tmp_path: Path) -> None:
        """48 MiB via ``data=`` with ``max_bytes=1024`` refuses pre-copy at the
        budget gate, promptly and without engine allocation."""
        fixture = tmp_path / "fixture.csv"
        _write_csv_with_leader(fixture, b"\n" * (80 * 1024))
        kind, msg, rss_mib, src, elapsed = _run_call_probe(
            'to_text(data=open(sys.argv[1], "rb").read(), max_bytes=1024)',
            str(fixture),
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "input ceiling is 1024 bytes" in msg, msg
        assert elapsed < 5.0, f"pre-copy refusal took {elapsed:.3f}s"
        peak_rss.skip_unmeasurable_peak(src)
        assert rss_mib < 2 * 48 + 40, f"peak RSS {rss_mib:.1f} MiB:\n{msg}"


# --- 7. Refusal message hygiene ----------------------------------------------


class TestRefusalMessageHygiene:
    def test_metered_default_refusals_hide_paths_and_exact_sizes(self, tmp_path: Path) -> None:
        """During-read default-ceiling refusals name the 32.0 MiB ceiling and
        ``max_bytes``, never fabricate a document size, and never leak absolute
        filesystem paths or exact attacker file sizes."""
        normal_csv = tmp_path / "normal.csv"
        blind_file = tmp_path / "blindpayload"
        exact_normal = _write_csv_with_leader(normal_csv, b"\n" * (63 * 1024))
        exact_blind = _write_csv_with_leader(blind_file, b"\n" * (80 * 1024))

        for label, path, exact in (
            ("normal-csv", normal_csv, exact_normal),
            ("blind-extensionless", blind_file, exact_blind),
        ):
            kind, msg, _rss, _src, _elapsed = _run_call_probe(
                "to_text(path=sys.argv[1], max_bytes=None)", str(path)
            )
            assert kind == "ValueError", f"{label}: got {kind}: {msg}"
            assert "exceeds the 32.0 MiB default read ceiling" in msg, f"{label}: {msg}"
            assert "max_bytes" in msg, f"{label}: {msg}"
            assert not re.search(r"the document is \d", msg), f"{label}: {msg}"
            assert str(tmp_path) not in msg, f"{label} leaked tmp_path: {msg}"
            assert "/tmp" not in msg and "/home" not in msg, f"{label} leaked path: {msg}"
            assert str(exact) not in msg and f"{exact:,}" not in msg, (
                f"{label} leaked exact byte size ({exact}): {msg}"
            )

    def test_explicit_budget_refusal_names_budget_and_size_without_path(
        self, tmp_path: Path
    ) -> None:
        """The pre-read fstat gate names the user's budget, the stat-known
        document size, and ``max_bytes``, never the file path."""
        p = _write_exact_csv(tmp_path / "leak_budget.csv", 40 * _MIB)
        kind, msg, _rss, _src, _elapsed = _run_call_probe(
            "to_text(path=sys.argv[1], max_bytes=1024)", str(p)
        )
        assert kind == "ValueError", f"expected ValueError, got {kind}: {msg}"
        assert "the input ceiling is 1024 bytes" in msg, msg
        assert "40.0 MiB" in msg, msg
        assert "max_bytes" in msg, msg
        assert str(tmp_path) not in msg, f"path leaked into refusal: {msg}"


# --- 8. Concurrent threaded reads --------------------------------------------


def _parse_peak(report: str) -> tuple[int, str]:
    kib_match = re.search(r"^PEAK_KIB=(\d+)$", report, re.M)
    src_match = re.search(r"^PEAK_SRC=(\S+)$", report, re.M)
    assert kib_match is not None and src_match is not None, f"malformed probe report:\n{report}"
    return int(kib_match.group(1)), src_match.group(1)


class TestConcurrentBoundedReads:
    def test_four_threads_converting_distinct_html_files_stay_uncorrupted_and_bounded(
        self, tmp_path: Path
    ) -> None:
        """Four threads converting four distinct 1 MiB HTML files return each
        file's own head/tail sentinels with bounded child RSS."""
        paths: list[Path] = []
        for i in range(4):
            p = tmp_path / f"t{i}.html"
            p.write_bytes(_html_with_sentinels(_MIB, f"HEAD{i}X", f"TAIL{i}X"))
            paths.append(p)
        code = (
            "import sys, threading\n"
            + peak_rss.CHILD_PEAK_KIB
            + """\
from tors_documents import to_text
paths = sys.argv[1:]
results = [None] * len(paths)
def work(i, p):
    try:
        _fmt, text = to_text(path=p)
        results[i] = f"HEAD{i}X" in text and f"TAIL{i}X" in text
    except BaseException as exc:
        results[i] = f"{type(exc).__name__}: {exc}"
threads = [threading.Thread(target=work, args=(i, p)) for i, p in enumerate(paths)]
for t in threads:
    t.start()
for t in threads:
    t.join()
for i, r in enumerate(results):
    print(f"RESULT {i} {r}")
_kib, _src = _peak_kib()
print(f"PEAK_KIB={_kib}")
print(f"PEAK_SRC={_src}")
"""
        )
        report = _probe_report(code, *(str(p) for p in paths))
        for i in range(4):
            assert f"RESULT {i} True" in report, report
        kib, src = _parse_peak(report)
        peak_rss.skip_unmeasurable_peak(src)
        assert kib < 300 * 1024, f"4x1 MiB concurrent converts peaked at {kib} KiB:\n{report}"

    def test_four_threads_refusing_blinded_prefix_files_stay_bounded(
        self, tmp_path: Path
    ) -> None:
        """Four threads concurrently reading 48 MiB blinded-prefix files all
        refuse with ValueError and keep peak RSS under 1 GiB."""
        paths = [tmp_path / f"t{i}" for i in range(4)]
        for p in paths:
            _write_csv_with_leader(p, b"\n" * (80 * 1024))
        code = (
            "import resource, sys, threading\n"
            + peak_rss.CHILD_PEAK_KIB
            + """\
try:
    resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024**2, 1536 * 1024**2))
except (ValueError, OSError):
    pass
from tors_documents import to_text
results = []
def work(p):
    try:
        to_text(path=p, max_bytes=None)
        results.append((p, "CONVERTED", ""))
    except BaseException as exc:
        results.append((p, type(exc).__name__, str(exc)))
threads = [threading.Thread(target=work, args=(p,)) for p in sys.argv[1:5]]
for t in threads:
    t.start()
for t in threads:
    t.join()
for _p, kind, msg in results:
    print(f"OUT {kind} {msg[:90]}")
_kib, _src = _peak_kib()
print(f"PEAK_KIB={_kib}")
print(f"PEAK_SRC={_src}")
"""
        )
        report = _probe_report(code, *(str(p) for p in paths))
        outcomes = re.findall(r"^OUT (\S+) (.*)$", report, re.M)
        assert len(outcomes) == 4, report
        for kind, _ in outcomes:
            assert kind == "ValueError", f"thread escaped refusal:\n{report}"
        kib, src = _parse_peak(report)
        peak_rss.skip_unmeasurable_peak(src)
        assert kib < 1024 * 1024, f"4 concurrent reads peaked at {kib / 1024:.1f} MiB:\n{report}"
