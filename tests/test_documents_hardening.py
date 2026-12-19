"""Input-side hardening contracts for the ``tors_documents`` pyo3 binding layer.

- Non-regular path kinds (FIFOs, character devices) are refused with a typed
  ``ValueError`` before ``open(2)``/read can begin, preventing indefinite hangs
  on writerless FIFOs or unbounded reads from ``/dev/zero``. Directories keep
  their ``OSError`` (``IsADirectoryError`` on Linux).
- An explicit ``max_bytes`` is binding on every engine lane (PDF, HTML, Office,
  and structure extraction), checked before reading or copying bytes.
  ``max_bytes=None`` keeps the default two-phase read and metered lane
  ceilings.
- ``data=`` ``TypeError`` refusals name only the rejected type, never
  embedding document bytes or raw memory addresses in tracebacks.
- Embedded NUL bytes in ``path`` raise ``ValueError`` naming ``path``
  (matching CPython's ``open()`` convention).
- Path coercion errors from non-path values raise ``TypeError`` naming
  ``path``, while ``os.PathLike`` (including ``bytes`` ``__fspath__``) works
  identically to ``str``.
- The ``data=`` read copies nothing on the borrow-only lanes and the
  pre-engine refusals; where a lane's reader needs an owned buffer (pdf,
  office), the copy runs inside ``py.detach`` so large uploads do not hold
  the GIL across the memcpy.
- Resource bounds on roman page-label rendering, cumulative image decode
  budgets, and two-phase metered reads guard against memory amplification; the
  GFM plain-text strip answers every emphasis closing-run lookup from one lazy
  index, so unmatched ``*``/``~`` runs cost one pass rather than one
  scan-to-end-of-line per opener.

Hang and memory-bound checks run in disposable child subprocesses with timeouts
and (where appropriate) an ``RLIMIT_AS`` cap so regressions fail cleanly
without starving the test runner.
"""

from __future__ import annotations

import asyncio
import os
import re
import subprocess
import sys
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from tors_documents import (
    document_images,
    document_structure,
    has_macros,
    html_extract,
    html_links,
    html_title,
    page_geometry,
    page_images,
    page_layout,
    page_tables,
    page_text_chars,
    pdf_classify,
    pdf_extract,
    pdf_link_uris,
    pdf_page_count,
    pdf_page_labels,
    pdf_page_markdown,
    pdf_page_text,
    pdf_security,
    sniff,
    to_markdown,
    to_text,
)

from documents import ENGINES_CORPUS
from loop_harness import first_clean

_PDF_BYTES = ENGINES_CORPUS["pdf_two_page"]
# The oversized-file probe's fixture: csv rows, so the pre-fix behavior is
# the core's own post-read ceiling refusal (the anydoc lane's): the red
# that proves the file was read before the refusal is the child's VmHWM,
# not the absence of a refusal.
_OVERSIZE_ROWS = 16_700_000  # b"unit,status\n" * rows ~= 191 MiB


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


def _run_or_fail(code: str, *args: str, timeout: float = 30.0) -> str:
    """_probe plus the timeout translation: a child that blocks past the
    deadline is exactly the pathological shape under test (an unbounded
    open(2)/read, or an input whose cost has gone superlinear), so it fails
    the test saying that (with the deadline), instead of erroring
    opaquely."""
    try:
        done = _probe(code, *args, timeout=timeout)
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"probe child blocked past the {timeout:g}s deadline — the "
            "unbounded shape under test (pre-fix: a hang or superlinear "
            "work); child output lost with the kill"
        )
    assert done.returncode == 0, f"probe child failed:\n{done.stdout}\n{done.stderr}"
    return done.stdout


def _hwm_kb(report: str) -> int:
    """The child's VmHWM (peak RSS, kB) from its printed /proc status line."""
    found = re.search(r"VmHWM:\s+(\d+) kB", report)
    assert found, f"child did not report VmHWM:\n{report}"
    return int(found.group(1))


# --- non-regular path kinds are typed refusals, never open(2)'d -------------


# The device-lane probe: /dev/zero under a 2 GiB RLIMIT_AS, so the pre-fix
# unbounded read dies at the limit (MemoryError) instead of eating the box
# at memory-bandwidth speed; and the post-fix refusal needs neither. darwin
# skips the belt: RLIMIT_AS is not reliable there and a 2 GiB cap can kill
# the child's own imports — a pre-fix regression still dies loudly at the
# probe deadline instead.
_DEV_ZERO_PROBE = r"""
import resource, sys
if sys.platform != "darwin":
    limit = 2 * 1024 ** 3
    resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
from tors_documents import to_text
try:
    out = to_text(path="/dev/zero", max_bytes=65536)
    print(f"CONVERTED {out[0]}")
except BaseException as exc:
    print(f"{type(exc).__name__}: {exc}")
"""


class TestNonRegularPathsAreTypedRefusals:
    """FIFOs and devices are valid paths of unusable input kind: a value
    refusal (ValueError) naming ``path`` and the kind, raised before
    open(2)/read can begin, on every path-taking entry point (the shared
    source spine)."""

    def test_dev_zero_is_refused_before_the_read_not_after_the_memory(self) -> None:
        report = _run_or_fail(_DEV_ZERO_PROBE, timeout=30)
        assert report.startswith("ValueError"), (
            f"/dev/zero was not a typed refusal: {report!r}"
        )
        assert "path must name a regular file" in report, report
        assert "character device" in report, report

    def test_dev_zero_without_a_budget_is_refused_the_same(self) -> None:
        """The kind refusal is not budget machinery: with no max_bytes at
        all, /dev/zero is the same before-the-read refusal (the pre-fix
        read was unbounded with or without a budget: the ceiling only
        ever ran post-read)."""
        code = _DEV_ZERO_PROBE.replace(
            'to_text(path="/dev/zero", max_bytes=65536)', 'to_text(path="/dev/zero")'
        )
        report = _run_or_fail(code, timeout=30)
        assert report.startswith("ValueError"), f"/dev/zero was not refused: {report!r}"
        assert "character device" in report, report

    def test_dev_null_is_the_in_process_refusal_pin(self) -> None:
        """/dev/null EOFs immediately (no hang either way), so the message
        is pinnable in-process; and the PDF-only lane shares the spine,
        so its refusal is the same message. The metadata-only entries
        (``sniff``, ``has_macros``) open the path through the same gate."""
        for call in (
            to_markdown,
            to_text,
            html_title,
            html_extract,
            html_links,
            page_geometry,
            page_layout,
            page_tables,
            document_images,
            document_structure,
            pdf_classify,
            pdf_extract,
            pdf_page_count,
            pdf_page_labels,
            pdf_page_markdown,
            pdf_page_text,
            pdf_security,
            pdf_link_uris,
            has_macros,
        ):
            with pytest.raises(ValueError, match="path must name a regular file") as raised:
                call("/dev/null")
            assert "character device" in str(raised.value)
        # ``sniff`` takes its path keyword-only (``data`` keeps the first
        # positional slot for backwards compatibility), so it is pinned by
        # the same call spelled the way the surface spells it.
        with pytest.raises(ValueError, match="path must name a regular file") as raised:
            sniff(path="/dev/null")
        assert "character device" in str(raised.value)

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO")
    def test_a_fifo_with_no_writer_is_a_refusal_not_a_forever_block(self, tmp_path: Path) -> None:
        """Red: the child blocked in open(2) past the harness deadline
        (exit-124 shape): open for read blocks until a writer appears,
        with the GIL released and the thread unreclaimable. Green: the
        kind is refused at the stat, before open."""
        fifo = tmp_path / "feed.pdf"
        os.mkfifo(fifo)
        code = r"""
import sys
from tors_documents import to_text
try:
    out = to_text(path=sys.argv[1])
    print(f"CONVERTED {out[0]}")
except BaseException as exc:
    print(f"{type(exc).__name__}: {exc}")
"""
        report = _run_or_fail(code, str(fifo), timeout=20)
        assert report.startswith("ValueError"), f"the FIFO was not a typed refusal: {report!r}"
        assert "path must name a regular file" in report, report
        assert "FIFO" in report, report

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO")
    def test_the_metadata_entries_refuse_a_fifo_before_open(self, tmp_path: Path) -> None:
        """A no-writer FIFO is the kind ValueError on ``sniff`` and
        ``has_macros`` too, before open(2) can block: both run their path
        lane through the shared stat-first gate."""
        fifo = tmp_path / "feed.docx"
        os.mkfifo(fifo)
        code = r"""
import sys
from tors_documents import has_macros, sniff
for label, call in (
    ("sniff", lambda: sniff(path=sys.argv[1])),
    ("has_macros", lambda: has_macros(sys.argv[1])),
):
    try:
        call()
        print(f"{label}:ANSWERED")
    except BaseException as exc:
        print(f"{label}:{type(exc).__name__}: {exc}")
"""
        report = _run_or_fail(code, str(fifo), timeout=20)
        assert "sniff:ValueError: path must name a regular file" in report, report
        assert "has_macros:ValueError: path must name a regular file" in report, report
        assert report.count("FIFO") == 2, report

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO")
    def test_capability_checks_refuse_a_fifo_before_open(self, tmp_path: Path) -> None:
        """The pre-read capability probes share the stat-first law: a
        no-writer FIFO answers the kind ValueError on document_structure's
        always-on probe and page_geometry's anydoc probe alike, never a
        block in open(2) — and with the GIL released in the content phase,
        a regression would hang the detached thread."""
        fifo = tmp_path / "feed.pdf"
        os.mkfifo(fifo)
        code = r"""
import sys
from tors_documents import document_structure, page_geometry
for label, call in (
    ("structure", lambda: document_structure(sys.argv[1])),
    ("geometry", lambda: page_geometry(sys.argv[1], backend="anydoc")),
):
    try:
        call()
        print(f"{label}:CONVERTED")
    except BaseException as exc:
        print(f"{label}:{type(exc).__name__}: {exc}")
"""
        report = _run_or_fail(code, str(fifo), timeout=20)
        assert "structure:ValueError: path must name a regular file" in report, report
        assert "geometry:ValueError: path must name a regular file" in report, report
        assert report.count("FIFO") == 2, report

    def test_directories_and_missing_paths_keep_their_pinned_oserror(self, tmp_path: Path) -> None:
        """Directories deliberately keep the pinned environment-failure shape
        (OSError: IsADirectoryError on Linux), and a missing path stays
        FileNotFoundError; the kind refusal must not eat either."""
        from tors_documents import aio as payload_aio

        calls: tuple[Callable[[str], Any], ...] = (
            to_markdown,
            pdf_page_count,
            has_macros,
            document_images,
            lambda p: sniff(path=p),
            lambda p: asyncio.run(payload_aio.has_macros(p)),
            lambda p: asyncio.run(payload_aio.sniff(path=p)),
            lambda p: asyncio.run(payload_aio.document_images(p)),
        )
        for call in calls:
            with pytest.raises(OSError) as dir_exc:
                call(str(tmp_path))
            if sys.platform == "linux":
                assert isinstance(dir_exc.value, IsADirectoryError)
            with pytest.raises(FileNotFoundError):
                call(str(tmp_path / "nope.pdf"))

    def test_a_directory_with_a_tiny_explicit_budget_keeps_the_eisdir(self, tmp_path: Path) -> None:
        """The budget gate shares the directory doctrine the kind gate has:
        a directory is a kind refusal, not a size one, so an explicit tiny
        max_bytes never pre-empts the documented IsADirectoryError with the
        ceiling ValueError. Red, measured on this tree: both
        lanes raised "the document is 40 bytes and the input ceiling is 1
        bytes": the tmpdir's stat size beat the budget, and the read's own
        EISDIR never got to run."""
        for call in (pdf_extract, pdf_page_markdown, pdf_page_text, to_markdown):
            if sys.platform == "linux":
                with pytest.raises(IsADirectoryError):
                    call(str(tmp_path), max_bytes=1)
            else:
                with pytest.raises(OSError):
                    call(str(tmp_path), max_bytes=1)


# --- an explicit max_bytes binds every lane, before the read ----------------


class TestAnExplicitBudgetBindsEveryLane:
    """An explicit ``max_bytes`` binds every engine lane before any byte is
    read (path) or copied (data), refusing with a ceiling ``ValueError``."""

    def test_the_pdf_path_lane_refuses_under_an_explicit_budget(self, tmp_path: Path) -> None:
        path = tmp_path / "two.pdf"
        path.write_bytes(_PDF_BYTES)
        with pytest.raises(ValueError, match="ceiling") as raised:
            to_markdown(str(path), max_bytes=1)
        message = str(raised.value)
        assert "max_bytes" in message, message

    def test_the_pdf_data_lane_refuses_under_an_explicit_budget(self) -> None:
        """The engines suite's repinned shape, carried here: the in-memory
        twin of the path-lane pin (an explicit budget is binding wherever
        the bytes come from)."""
        with pytest.raises(ValueError, match="ceiling"):
            to_markdown(data=_PDF_BYTES, max_bytes=1)

    def test_the_html_lane_refuses_under_an_explicit_budget(self) -> None:
        with pytest.raises(ValueError, match="ceiling"):
            to_text(data=b"<html><body><p>budgeted</p></body></html>", max_bytes=4)

    def test_the_structure_lanes_refuse_under_an_explicit_budget(self) -> None:
        """document_structure enforces explicit ``max_bytes`` pre-read on every
        served lane — office containers and HTML — while refused formats fail
        with the capability message before any read."""
        with pytest.raises(ValueError, match="ceiling"):
            document_structure(data=b"<html><body><p>budgeted</p></body></html>", max_bytes=4)
        with pytest.raises(ValueError, match="ceiling"):
            document_structure(data=b"PK\x03\x04" + b"\x00" * 64, format="xlsx", max_bytes=4)
        with pytest.raises(ValueError, match="cannot serve pdf"):
            document_structure(data=b"%PDF-1.4" + b"\x00" * 64, format="pdf", max_bytes=4)

    def test_a_budget_the_input_fits_under_still_converts(self, tmp_path: Path) -> None:
        """The budget refuses nothing it should not: a roomy explicit
        max_bytes converts the same PDF and HTML inputs on the lanes that
        the pre-fix shape ignored the knob on."""
        path = tmp_path / "two.pdf"
        path.write_bytes(_PDF_BYTES)
        resolved, markdown = to_markdown(str(path), max_bytes=10_000_000)
        assert resolved == "pdf"
        assert "first page line" in markdown
        resolved, text = to_text(
            data=b"<html><body><p>budgeted</p></body></html>", max_bytes=10_000
        )
        assert resolved == "html"
        assert "budgeted" in text

    def test_no_budget_keeps_the_default_ceiling_doctrine_exactly(self, tmp_path: Path) -> None:
        """max_bytes=None keeps the default doctrine: the PDF lane has no
        lane-specific 32 MiB policy and reads under the 512 MiB
        MAX_INPUT_READ backstop, while HTML is metered at 32 MiB by the
        two-phase read and the core's post-read check. This small fixture
        PDF still converts unmolested."""
        path = tmp_path / "two.pdf"
        path.write_bytes(_PDF_BYTES)
        resolved, markdown = to_markdown(str(path))
        assert resolved == "pdf"
        assert "first page line" in markdown

    def test_an_oversized_regular_file_is_refused_before_it_is_read(self) -> None:
        """Pre-read budget enforcement, proven two ways: by the binding's
        pre-read refusal message (naming the knob, not a post-read lane) and,
        where procfs exists (Linux), by the child's VmHWM under a chunked-built
        fixture so the read is the only large allocation the call can make."""
        code = rf"""
import os, tempfile, time
d = tempfile.mkdtemp()
p = os.path.join(d, "big.csv")
row = b"unit,status\n"
chunk = row * 500_000  # 6 MB: the fixture build never holds the whole file
full, rem = divmod({_OVERSIZE_ROWS}, 500_000)
with open(p, "wb") as f:
    for _ in range(full):
        f.write(chunk)
    f.write(row * rem)
from tors_documents import to_text
t0 = time.perf_counter()
try:
    out = to_text(path=p, max_bytes=65536)
    print(f"CONVERTED {{out[0]}}")
except ValueError as exc:
    elapsed = time.perf_counter() - t0
    print(f"ValueError: {{exc}}")
    print(f"elapsed={{elapsed:.3f}}s")
    # VmHWM measurement requires Linux procfs; the refusal assertions run everywhere.
    if os.path.exists("/proc/self/status"):
        hwm = next(l for l in open("/proc/self/status") if l.startswith("VmHWM"))
        print(hwm.strip())
finally:
    os.unlink(p)
    os.rmdir(d)
"""
        report = _run_or_fail(code, timeout=120)
        assert report.startswith("ValueError"), f"the oversized file was not refused: {report!r}"
        assert "ceiling" in report, report
        assert "binding on every engine lane" in report, (
            f"the refusal is the core's POST-read message (the pre-fix shape — "
            f"the file was read first):\n{report}"
        )
        # VmHWM measurement requires Linux procfs; the refusal assertions above run everywhere.
        if Path("/proc/self/status").exists():
            peak = _hwm_kb(report)
            assert peak < 100_000, (
                f"the file was read before the refusal (VmHWM {peak} kB ~ the "
                f"whole file resident — the pre-fix shape):\n{report}"
            )


class TestDocumentImagesPreOpenRefusals:
    """``document_images`` shares the regular-file and path gates: a FIFO is
    refused before open(2), a directory keeps its pinned OSError, a missing
    path keeps FileNotFoundError, and NUL/lone-surrogate paths refuse as
    ValueErrors naming ``path`` before any filesystem access."""

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO")
    def test_fifo_is_refused_before_open(self, tmp_path: Path) -> None:
        fifo = tmp_path / "feed.docx"
        os.mkfifo(fifo)
        code = r"""
import asyncio, sys
from tors_documents import aio as payload_aio, document_images
for label, call in (
    ("sync", lambda: document_images(sys.argv[1])),
    ("aio", lambda: asyncio.run(payload_aio.document_images(sys.argv[1]))),
):
    try:
        call()
        print(f"{label}:ANSWERED")
    except BaseException as exc:
        print(f"{label}:{type(exc).__name__}: {exc}")
"""
        report = _run_or_fail(code, str(fifo), timeout=20)
        assert "sync:ValueError: path must name a regular file" in report, report
        assert "aio:ValueError: path must name a regular file" in report, report
        assert report.count("FIFO") == 2, report

    @pytest.mark.parametrize(
        ("label", "path_value", "exception", "needle"),
        [
            ("nul", "feed\x00name.docx", ValueError, "null"),
            ("surrogate", "\ud800", ValueError, "lone surrogates"),
        ],
    )
    def test_invalid_path_is_refused_before_open(
        self,
        label: str,
        path_value: str,
        exception: type[BaseException],
        needle: str,
    ) -> None:
        from tors_documents import aio as payload_aio

        with pytest.raises(exception, match=needle) as raised:
            document_images(path_value)
        assert "path" in str(raised.value), label
        with pytest.raises(exception, match=needle) as raised:
            asyncio.run(payload_aio.document_images(path_value))
        assert "path" in str(raised.value), label

    def test_directory_and_missing_path_keep_pinned_errors(self, tmp_path: Path) -> None:
        from tors_documents import aio as payload_aio

        for call in (
            document_images,
            lambda p: asyncio.run(payload_aio.document_images(p)),
        ):
            with pytest.raises(OSError) as dir_exc:
                call(str(tmp_path))
            if sys.platform == "linux":
                assert isinstance(dir_exc.value, IsADirectoryError)
            with pytest.raises(FileNotFoundError):
                call(str(tmp_path / "nope.docx"))

    @pytest.mark.parametrize(
        ("kwargs", "exception", "needle"),
        [
            ({"include_bytes": "yes"}, TypeError, "include_bytes"),
            ({"max_bytes": 0}, ValueError, "max_bytes"),
            ({"max_images": 0}, ValueError, "max_images"),
            ({"max_image_bytes": -1}, ValueError, "max_image_bytes"),
            ({"max_total_bytes": True}, TypeError, "max_total_bytes"),
        ],
    )
    def test_argument_validation_precedes_filesystem_access(
        self,
        tmp_path: Path,
        kwargs: dict[str, Any],
        exception: type[BaseException],
        needle: str,
    ) -> None:
        missing = str(tmp_path / "missing.docx")
        with pytest.raises(exception, match=needle):
            document_images(missing, **kwargs)


# --- the data= refusal carries the type, never the content ------------------


class TestDataRefusalNamesTheTypeOnly:
    """``data=`` refusals name only the rejected type, never repr'ing document
    bytes or leaking raw memory addresses into tracebacks."""

    def test_a_huge_bytearray_refusal_stays_small(self) -> None:
        with pytest.raises(TypeError, match="data must be bytes") as raised:
            to_text(data=bytearray(1024 * 1024))
        message = str(raised.value)
        assert len(message) < 300, (
            f"the refusal message is {len(message)} chars — the rejected "
            f"value's content rode into the exception: {message[:120]!r}"
        )
        assert "bytearray" in message, message

    def test_a_memoryview_refusal_leaks_no_heap_address(self) -> None:
        with pytest.raises(TypeError, match="data must be bytes") as raised:
            to_text(data=memoryview(b"secret-document-bytes" * 8))
        message = str(raised.value)
        assert "memoryview" in message, message
        assert "0x" not in message, message

    def test_the_pdf_family_shares_the_small_refusal(self) -> None:
        for call in (pdf_extract, pdf_page_markdown, pdf_page_text):
            with pytest.raises(TypeError, match="data must be bytes") as raised:
                call(data=bytearray(1024 * 1024))
            assert len(str(raised.value)) < 300

    @pytest.mark.parametrize(
        "call",
        [
            to_markdown,
            to_text,
            document_structure,
            page_geometry,
            page_layout,
            page_tables,
            page_images,
            page_text_chars,
            html_title,
            html_extract,
            html_links,
            document_images,
        ],
        ids=[
            "to_markdown",
            "to_text",
            "document_structure",
            "page_geometry",
            "page_layout",
            "page_tables",
            "page_images",
            "page_text_chars",
            "html_title",
            "html_extract",
            "html_links",
            "document_images",
        ],
    )
    @pytest.mark.parametrize(
        "mutable", [bytearray(b"<html><body>x</body></html>"), memoryview(b"x" * 16)],
        ids=["bytearray", "memoryview"],
    )
    def test_every_data_entrypoint_refuses_a_mutable_buffer(
        self, call: Callable[..., object], mutable: object
    ) -> None:
        """The zero-copy borrow is sound only because `data=` is an immutable
        `bytes`: every entrypoint keeps the strict `PyBytes` cast, so a mutable
        `bytearray` (or a `memoryview`, which may alias one) is a `TypeError`
        at the boundary rather than a buffer that could change under a detached
        read."""
        with pytest.raises(TypeError, match="data must be bytes"):
            call(data=mutable)


# --- a NUL in the path is a ValueError, CPython's convention ----------------


class TestNulInPathIsAValueError:
    """Embedded NUL bytes in ``path`` are refused at parse time with
    ``ValueError`` naming ``path`` (matching CPython's ``open("a\\0b")``
    convention) rather than surfacing a raw ``OSError`` from the OS."""

    def test_the_refusal_matches_cpythons_class_and_names_path(self) -> None:
        # A representative sweep (the refusal is one shared helper, so a
        # sample pins the convention): pdf_extract/pdf_link_uris were
        # never in this loop — they joined later and are covered by the
        # parametrized loop below; every new entry point joins here from
        # birth (pdf_page_labels, pdf_security included).
        for call in (
            to_markdown,
            to_text,
            html_title,
            html_extract,
            html_links,
            page_geometry,
            page_layout,
            page_tables,
            document_images,
            document_structure,
            pdf_page_count,
            pdf_classify,
            pdf_page_labels,
            pdf_page_markdown,
            pdf_page_text,
            pdf_security,
        ):
            with pytest.raises(ValueError, match="(?i)null") as raised:
                call("feed\x00name.pdf")
            message = str(raised.value)
            assert "path" in message, message
            assert "feed" in message, message  # the repr of the value rides in

    def test_cpython_itself_refuses_the_same_path_with_valueerror(self) -> None:
        """The convention this fix aligns to, pinned from the reference
        implementation's own behavior (not this package's)."""
        with pytest.raises(ValueError, match="null"):
            open("a\x00b")  # the refusal is the point


# --- the path coercion names the argument -----------------------------------


class TestPathCoercionNamesTheArgument:
    """Path coercion refuses non-path values with ``TypeError`` naming
    ``path`` on every entry point, while ``os.PathLike`` inputs keep
    working."""

    @pytest.mark.parametrize(
        "call",
        [
            to_markdown,
            to_text,
            html_title,
            html_extract,
            html_links,
            has_macros,
            pytest.param(lambda p: sniff(path=p), id="sniff"),
            page_geometry,
            page_layout,
            page_tables,
            document_images,
            document_structure,
            pdf_classify,
            pdf_extract,
            pdf_page_count,
            pdf_page_labels,
            pdf_page_markdown,
            pdf_page_text,
            pdf_security,
            pdf_link_uris,
        ],
        ids=lambda call: call.__name__,
    )
    def test_an_int_path_is_a_type_error_naming_path(self, call: Any) -> None:
        with pytest.raises(TypeError) as raised:
            call(123)
        message = str(raised.value)
        assert "path" in message, message
        assert "123" in message, message

    def test_aio_sniff_and_has_macros_int_path_is_a_type_error_naming_path(self) -> None:
        from tors_documents import aio as payload_aio

        for coro_fn in (
            lambda p: payload_aio.has_macros(p),
            lambda p: payload_aio.sniff(path=p),
        ):
            with pytest.raises(TypeError) as raised:
                asyncio.run(coro_fn(123))
            message = str(raised.value)
            assert "path" in message, message
            assert "123" in message, message

    def test_pathlike_inputs_still_convert_identically(self, tmp_path: Path) -> None:
        """The coercion fix must not narrow the accepted shapes: a
        pathlib.Path converts byte-identically to its str spelling (the
        typed surface's annotated contract)."""
        path = tmp_path / "two.pdf"
        path.write_bytes(_PDF_BYTES)
        assert to_markdown(path) == to_markdown(str(path))

    def test_a_bytes_fspath_pathlike_path_works(self, tmp_path: Path) -> None:
        """A PathLike whose ``__fspath__`` returns ``bytes`` is a legal path —
        ``open()`` accepts bytes paths and ``os.fspath`` yields the bytes
        faithfully. The coercion fsdecodes the fspath result so the call works
        identically to the str spelling."""
        path = tmp_path / "two.pdf"
        path.write_bytes(_PDF_BYTES)

        class BytesPath:
            def __fspath__(self) -> bytes:
                return os.fsencode(str(path))

        assert to_markdown(BytesPath()) == to_markdown(str(path))


# --- data= calls keep the GIL responsive ------------------------------------


_HEARTBEAT_PROBE = r"""
import threading, time
# 400 MB of HTML: this lane never copies the caller's bytes (the read hands
# the buffer on as a borrow), and the HTML lane's 32 MiB input ceiling refuses
# it before any engine runs, so what the monitor below measures is the
# argument marshalling plus the refusal: no GIL-held memcpy anywhere on the
# path. The fixture's own construction is GIL-held, so the monitor starts
# after it.
data = b"<html><body><p>tiny</p><script>" + b"A" * (400 * 1024 * 1024) \
    + b"</script></body></html>"
from tors_documents import to_text

stop = threading.Event()
gaps = []
def monitor():
    last = time.perf_counter()
    while not stop.is_set():
        time.sleep(0.001)
        now = time.perf_counter()
        gaps.append(now - last)
        last = now
# the monitor starts AFTER the fixture is built: b"A" * n and the concat
# are themselves GIL-held memcpys, and this check measures the CALL.
t = threading.Thread(target=monitor)
t.start()
t0 = time.perf_counter()
outcome = "converted"
try:
    fmt, out = to_text(data=data)
except ValueError as exc:
    # the lane ceiling refusal (expected at 400 MB). try/finally so the
    # monitor can never outlive the measurement (a leaked non-daemon monitor
    # would hang the child past any deadline).
    outcome = f"refused: {exc}"
finally:
    wall = time.perf_counter() - t0
    stop.set()
    t.join()
hwm = next(l for l in open("/proc/self/status") if l.startswith("VmHWM"))
print(f"outcome={outcome} wall={wall:.2f}s max_gap={max(gaps) * 1000:.1f}ms")
print(hwm.strip())
"""


@pytest.mark.timing
@pytest.mark.skipif(
    not Path("/proc/self/status").exists(), reason="VmHWM measurement requires Linux procfs"
)
def test_a_400mb_data_call_keeps_the_gil_at_heartbeat_granularity() -> None:
    """A 400 MB ``data=`` call keeps a 1 ms monitor thread at heartbeat
    granularity: the HTML lane borrows the caller's bytes (no GIL-held
    copy anywhere) and its 32 MiB input ceiling refuses before any engine
    runs. The RSS cap (< 1,600,000 kB) bounds peak memory to at most two
    extra copies on top of the ~800 MB fixture; strict zero-copy residency
    is pinned by ``TestDataLaneIsZeroCopy``."""
    def check(report: str) -> None:
        found = re.search(r"max_gap=(\d+(?:\.\d+)?)ms", report)
        assert found, f"child did not report its max gap:\n{report}"
        max_gap_ms = float(found.group(1))
        assert "refused:" in report, (
            f"the fixture no longer refuses: a 400 MB HTML upload under None is "
            f"over the HTML lane's 32 MiB ceiling and must refuse naming it:\n{report}"
        )
        assert "html-to-markdown-rs" in report and "32.0 MiB" in report, (
            f"the refusal did not name the HTML lane's 32 MiB ceiling:\n{report}"
        )
        assert max_gap_ms < 30.0, (
            f"the GIL was held {max_gap_ms:.1f} ms through a 400 MB data= call — "
            "a copy of the caller's buffer ran GIL-side (pre-fix measured "
            "77.6 ms); this lane must borrow it"
        )

    # Load-robust spelling (tests/loop_harness.py): pass-on-first-clean
    # over up to 3 probe runs — whole-process starvation of one run
    # retries, while a GIL-held copy shows in every run and still fails.
    # The first clean run's report carries the RSS band too.
    report = first_clean(
        lambda: _run_or_fail(_HEARTBEAT_PROBE, timeout=180),
        check,
        samples=3,
        label="the 400MB data= heartbeat probe",
    )
    peak = _hwm_kb(report)
    assert peak < 1_600_000, (
        f"peak RSS grew to {peak} kB — exceeded the two-extra-copy ceiling on top "
        f"of the ~800 MB fixture (strict zero-copy is pinned by "
        f"TestDataLaneIsZeroCopy):\n{report}"
    )


# --- the page-label bound: the render's memory, guarded ---------------------


_ROMAN_OVERFLOW_PROBE = r"""
import os, sys
sys.path.insert(0, sys.argv[1])
from documents import generate_pdf_page_labels_value
from tors_documents import pdf_page_labels

# Hostile-but-legal /St values under a roman style: the subtractive
# render is one char per thousand of the value, so an unbounded render
# materializes `value / 1000` chars per page (4294967294 at 200 pages:
# 858,994,700 chars, 1.67 GiB RSS). Above the 4 KiB label bound, each
# page bounds out to None without building the string.
for st, pages in ((4294967294, 200), (20000000, 50)):
    data = generate_pdf_page_labels_value(pages, f"<< /S /r /St {st} >>")
    labels = pdf_page_labels(data=data)
    assert labels == [None] * pages, f"St {st}: the bounded-out law, all None"
    print(f"St={st} pages={pages} ok")
if os.path.exists("/proc/self/status"):
    hwm = next(l for l in open("/proc/self/status") if l.startswith("VmHWM"))
    print(hwm.strip())
"""


@pytest.mark.skipif(
    not Path("/proc/self/status").exists(), reason="VmHWM measurement requires Linux procfs"
)
def test_the_page_label_render_is_bounded_in_time_and_space() -> None:
    """Resource bound for roman page-label rendering: hostile-but-legal /St
    values (unbounded: 858,994,700 chars, 1.67 GiB RSS at 200 pages for a
    20 KB PDF) bound out to None per page, and the child's peak RSS stays
    orders of magnitude under the unbounded footprint."""
    report = _run_or_fail(_ROMAN_OVERFLOW_PROBE, str(Path(__file__).parent), timeout=120)
    completed = re.findall(r"St=\d+ pages=\d+ ok", report)
    assert len(completed) == 2, f"child did not report both calls:\n{report}"
    peak = _hwm_kb(report)
    assert peak < 300_000, (
        f"peak RSS reached {peak} kB — the bounded-out render must cost "
        f"O(1) per page, not 1.67 GiB:\n{report}"
    )


# --- the image caps: the actual-bytes law, memory-guarded -------------------


_FLATE_DCT_CHAIN_PROBE = r"""
import os, sys
sys.path.insert(0, sys.argv[1])
from documents import generate_pdf_layout_flate_dct_chain
from tors_documents import page_images

# Three Flate→DCT images in one ~584 KB PDF, each inflating to 200 MB.
# Checking only stored-byte estimates would serve all three (572 MiB against
# the 512 MiB/call budget); checking decoded actuals lets entries 1-2 stand
# and refuses the third with scope="call".
data = generate_pdf_layout_flate_dct_chain(images=3, container_size=200_000_000)
entries = page_images(data=data, decode="pixels")[0].images
kinds = [entry.data.kind for entry in entries]
assert kinds == ["container", "container", "error"], kinds
assert entries[2].data.error_kind == "size_cap", entries[2].data.error_kind
assert entries[2].data.scope == "call", entries[2].data.scope
assert entries[2].data.needed_bytes == 600_000_000, entries[2].data.needed_bytes
print("ok")
if os.path.exists("/proc/self/status"):
    hwm = next(l for l in open("/proc/self/status") if l.startswith("VmHWM"))
    print(hwm.strip())
"""


@pytest.mark.skipif(
    not Path("/proc/self/status").exists(), reason="VmHWM measurement requires Linux procfs"
)
def test_the_cumulative_image_budget_refuses_on_actuals() -> None:
    """Cumulative image-budget enforcement with subprocess VmHWM check:
    three 200 MB inflations from one 584 KB PDF exceed the 512 MiB/call
    budget, so the third entry is refused with scope='call' and the child's
    peak RSS stays bounded by the two served containers plus one transient
    inflation (the refused decode's bytes never enter the payload)."""
    report = _run_or_fail(_FLATE_DCT_CHAIN_PROBE, str(Path(__file__).parent), timeout=300)
    assert "ok" in report, report
    peak = _hwm_kb(report)
    assert peak < 2_000_000, (
        f"peak RSS reached {peak} kB — the refused decode's bytes must not "
        f"accumulate in the payload:\n{report}"
    )


class TestBoundedRead:
    def test_oversized_sparse_pdf_refuses_not_aborts(self, tmp_path):
        # Symptom 2: a 1 TiB sparse .pdf must refuse, not SIGKILL (was rc=-9).
        p = tmp_path / "huge.pdf"
        with open(p, "wb") as f:
            f.write(b"%PDF-1.4\n")
            f.truncate(1024**4)
        code = f'from tors_documents import pdf_page_count\npdf_page_count({str(p)!r})'
        done = _probe(code, timeout=60)
        assert done.returncode not in (-9, -6, 137, 134), \
            f"process was killed by a signal (rc={done.returncode})"
        assert "ValueError" in done.stderr

    def test_metered_lane_refuses_after_prefix_not_after_full_read(self, tmp_path):
        # Symptom 1: a 40 MiB CSV under None refuses (over the 32 MiB lane
        # ceiling) without the SIGKILL/abort the unbounded read risked.
        p = tmp_path / "big.csv"
        with open(p, "wb") as f:
            f.write(b"unit,status\n")
            f.write(b"a,ok\n" * (8 * 1024 * 1024))
        code = f'from tors_documents import to_text\nto_text(path={str(p)!r})'
        done = _probe(code, timeout=60)
        assert done.returncode not in (-9, -6, 137, 134)
        assert "ValueError" in done.stderr
        # The message must name the ~32 MiB metered-lane ceiling: this proves
        # the refusal came from the phase-2 provisional ceiling (the metered
        # lane refusing during the read), not the old unbounded post-read path
        # that would have buffered the whole file first.
        assert "32.0 MiB" in done.stderr, done.stderr

    def test_pdf_page_count_zero_budget_is_a_clean_value_error(self, tmp_path):
        # The PDF-only calls bypass convert()'s zero-check; the guard must
        # live in the shared path so max_bytes=0 is a ValueError everywhere.
        p = tmp_path / "x.pdf"
        p.write_bytes(_PDF_BYTES)
        code = f'from tors_documents import pdf_page_count\npdf_page_count({str(p)!r}, max_bytes=0)'
        done = _probe(code, timeout=30)
        assert "ValueError" in done.stderr and "max_bytes" in done.stderr

    @pytest.mark.skipif(
        not Path("/proc/self/status").exists(),
        reason="procfs is Linux-only",
    )
    def test_zero_stat_file_is_bounded_by_the_read_not_the_stat(self):
        # Symptom 3: /proc/self/maps is S_ISREG with st_size=0 but reads
        # unbounded; a small explicit budget must refuse by bytes read.
        code = ('from tors_documents import to_text\n'
                'to_text(path="/proc/self/maps", max_bytes=64, format="csv")')
        done = _probe(code, timeout=30)
        assert "ValueError" in done.stderr

    def test_large_file_round_trips_intact_through_the_prefix_splice(self, tmp_path):
        # A >64 KiB file (past the SNIFF_PREFIX boundary) exercises the two-phase
        # read: phase 1 buffers the prefix, phase 2 continues from the same
        # handle and prepends it. The splice must be byte-correct across the
        # 64 KiB seam, so a sentinel placed near the END of the file (well past
        # the prefix) must survive into the extracted text. HTML routes to the
        # unmetered lane, so this converts rather than refusing.
        sentinel = "SPLICE_SENTINEL_c0ffee_past_the_prefix"
        # ~200 KiB of filler paragraphs, then the sentinel last: comfortably
        # past the 64 KiB prefix boundary.
        filler = "<p>lorem ipsum dolor sit amet consectetur adipiscing</p>\n" * 3600
        html = (
            "<!doctype html><html><head><title>t</title></head><body>\n"
            + filler
            + f"<p>{sentinel}</p>\n</body></html>\n"
        )
        p = tmp_path / "big.html"
        p.write_text(html, encoding="utf-8")
        assert p.stat().st_size > 64 * 1024
        code = (
            "import sys\n"
            "from tors_documents import to_text\n"
            f"_fmt, text = to_text(path={str(p)!r})\n"
            "sys.stdout.write(text)\n"
        )
        done = _probe(code, timeout=60)
        assert done.returncode == 0, f"{done.stdout}\n{done.stderr}"
        assert sentinel in done.stdout, (
            "the end-of-file sentinel was dropped or corrupted across the "
            "phase-1/phase-2 prefix splice"
        )

    def test_content_blind_prefix_on_extensionless_file_still_meters_the_read(self, tmp_path):
        # A 64 KiB content-blind leader (blank lines) pushes the CSV witness
        # past the sniff prefix, and with no extension the name gives resolve()
        # nothing either. An unresolvable prefix must err toward metering: the
        # read refuses at the 32 MiB provisional ceiling DURING the read, it
        # must not hand out the 512 MiB fallback and defer the refusal to the
        # core's post-read check (which buffers the whole file first).
        p = tmp_path / "payload"  # deliberately extensionless
        with open(p, "wb") as f:
            f.write(b"\n" * (80 * 1024))  # leader: no csv witness inside 64 KiB
            f.write(b"unit,status\n")
            f.write(b"a,ok\n" * (8 * 1024 * 1024))
        code = f'from tors_documents import to_text\nto_text(path={str(p)!r})'
        done = _probe(code, timeout=60)
        assert done.returncode not in (-9, -6, 137, 134)
        assert "ValueError" in done.stderr
        # "default read ceiling" is the phase-2 provisional message. The
        # post-read refusal instead says "the document is N and the anydoc
        # engine lane's input ceiling is ..." — asserting the read-phase
        # phrase proves metering survived the blinded prefix.
        assert "default read ceiling" in done.stderr, done.stderr

    def test_html_lane_refuses_during_the_read_under_none(self, tmp_path):
        # The HTML lane amplifies at a measured ~23x input (a 48 MiB doctype
        # HTML peaked at 1118 MiB RSS converting successfully pre-fix), so it
        # meters like anydoc/office_oxide: over the 32 MiB lane ceiling, the
        # refusal must come from the phase-2 provisional ceiling DURING the
        # read (message names the default read ceiling), not from a
        # backstop-sized buffer and a post-read check.
        p = tmp_path / "big.html"
        with open(p, "wb") as f:
            f.write(b"<!doctype html><html><body>\n<h1>t</h1>\n")
            f.write(b"<p>lorem ipsum dolor sit amet</p>\n" * 1024 * 1024)
        assert p.stat().st_size > 32 * 1024 * 1024
        code = f'from tors_documents import to_text\nto_text(path={str(p)!r})'
        done = _probe(code, timeout=60)
        assert done.returncode not in (-9, -6, 137, 134)
        assert "ValueError" in done.stderr
        assert "default read ceiling" in done.stderr, done.stderr

    def test_data_lane_html_over_the_default_refuses_post_read(self, tmp_path):
        # data= bytes are already resident (no read to bound), so the HTML
        # lane's ceiling must ALSO run as the core's post-read check over the
        # borrowed bytes: a 34 MiB HTML buffer under None refuses, never converts.
        p = tmp_path / "payload.html"
        with open(p, "wb") as f:
            f.write(b"<!doctype html><html><body>\n<h1>t</h1>\n")
            f.write(b"<p>lorem ipsum dolor sit amet</p>\n" * 1024 * 1024)
        assert p.stat().st_size > 32 * 1024 * 1024
        code = (f'from tors_documents import to_text\n'
                f'to_text(data=open({str(p)!r}, "rb").read())')
        done = _probe(code, timeout=60)
        assert done.returncode not in (-9, -6, 137, 134)
        assert "ValueError" in done.stderr
        # data= skips the read phase entirely, so this refusal is the core's
        # post-read shape: it names the lane ceiling and the byte size.
        assert "32.0 MiB" in done.stderr, done.stderr


# --- the GFM plain-text strip: closing runs are indexed, not rescanned ------


# Every `*a ` / `~a ` opener is left-flanking and no run on the line is
# right-flanking, so the strip asks for a closer from each opener and finds
# none. Pre-fix each of those asks walked to end-of-line: through ``to_text``
# on the release build that measured 0.63 s at 5,000 runs, 1.97 s at 10,000,
# and 7.92 s at 20,000 (4x per doubling, the clean N²/2) against 7 ms at
# 20,000 once the closing-run index answers from one pass. 100,000 runs lands
# far past the deadline that way and far inside it indexed, so the deadline is
# a wide band rather than a measurement; the assertion that matters is the
# exact text.
_STRIP_MARKER_RUNS_PROBE = r"""
import sys
from tors_documents import to_text

runs = int(sys.argv[1])
for unit in ("*a ", "~a "):
    paragraph = unit * runs
    body = f"<html><body><p>{paragraph}</p></body></html>".encode()
    _fmt, text = to_text(data=body, format="html")
    expected = paragraph.rstrip() + "\n"
    assert text == expected, f"{unit!r}: {len(text)} chars, expected {len(expected)}"
print("ok")
"""


def test_unmatched_emphasis_markers_strip_in_one_pass() -> None:
    """An HTML paragraph of 100,000 unmatched ``*a `` (then ``~a ``) runs
    converts to that same text in one pass: the markers cannot pair, so they
    survive verbatim, and the per-opener closer lookup is answered from one
    lazy index instead of a scan to end-of-line per opener."""
    report = _run_or_fail(_STRIP_MARKER_RUNS_PROBE, "100000", timeout=60)
    assert "ok" in report, report
