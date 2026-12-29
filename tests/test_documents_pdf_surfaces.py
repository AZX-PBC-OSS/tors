"""The PDF family's own surfaces, held apart from the cross-format matrix:
the backend and input-budget vocabulary the PDF-only probes share with the
conversion pair, the in-memory ``data=`` entry and the ``/Annots`` link
walk, the password door's fail-closed lane, ``pdf_security``'s
reported-state carve-out, the ``/PageLabels`` numbering tree, and the option
argument contracts (``layout=``, ``treat_invisible_text_as_scanned=``,
``pages=``, and ``max_pages=``) with the column evidence they rest on. It also
owns the reusable ``PdfDocument`` handle (sync and ``aio``): every read's
parity with its standalone twin, the lifecycle and closed refusals, the
context manager, and the locked-document door. The reading orders, page
selections, and extraction limits those options control are pinned by the
PDF-surface suite, which owns ``pdf_extract``, ``pdf_page_markdown``,
``pdf_page_text``, and ``pdf_classify`` behaviour.

These gates are PDF-specific — the cipher door, the ``/Annots`` walk, and the
``/PageLabels`` tree have no counterpart on the other formats — so they sit
beside, not inside, the cross-format suite in tests/test_documents_engines.py,
and take their fixtures and corpus from tests/documents.py. The suite imports
the payload surface from ``tors_documents`` (the tors-documents wheel) and
skips cleanly when the payload wheel is not installed.
"""

from __future__ import annotations

import asyncio
import gc
import threading
import typing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from documents import (
    ENGINES_CORPUS,
    PDF_LINK_LABEL,
    PDF_LINK_URL,
    encrypted_pdf,
    generate_docx_pgsz,
    generate_pdf_big,
    generate_pdf_blank,
    generate_pdf_invisible_sidecar,
    generate_pdf_layout_article,
    generate_pdf_layout_bullets,
    generate_pdf_layout_columns,
    generate_pdf_layout_dangling_mediabox,
    generate_pdf_layout_grid,
    generate_pdf_layout_margin_stamp_beside_prose,
    generate_pdf_layout_missing_mediabox,
    generate_pdf_layout_paragraph_flow,
    generate_pdf_layout_prose_and_table,
    generate_pdf_layout_rail,
    generate_pdf_layout_sideways_columns,
    generate_pdf_layout_stacked_tables,
    generate_pdf_layout_title_beside_sideways_table,
    generate_pdf_layout_wide_schedule,
    generate_pdf_layout_wrapped_table,
    generate_pdf_layout_zero_mediabox,
    generate_pdf_mixed,
    generate_pdf_pages,
    generate_pdf_scanned_pages,
    generate_pdf_table_ruled,
    generate_pdf_table_sideways_ruled,
    generate_pdf_table_symmetric,
    generate_pdf_table_text_only,
    generate_pdf_two_page,
    generate_pdf_zero_pages,
    materialize_engine,
    pdf_from_objects,
    pdf_paragraph_flow_page_text,
)

try:  # the payload wheel (tors[documents])
    import tors_documents
except ModuleNotFoundError as exc:
    if exc.name == "tors_documents":
        pytest.skip(
            "documents surface not built: install the payload wheel "
            "(uv sync --reinstall-package tors-documents, or maturin develop "
            "in tors-documents/) — the suite has nothing to validate",
            allow_module_level=True,
        )
    raise
else:
    from tors_documents import (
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
        sniff,
        to_markdown,
        to_text,
    )


# --- the PDF family's backend lanes and input budget ------------------------------


class TestPdfFamilyBackendAndBudget:
    """The PDF-only entry points join the conversion pair's parameter
    vocabulary (``backend=`` and ``max_bytes=``) with honest engine
    routing: ``"auto"``/``"oxide"`` are the pdf_oxide lane (the mapping
    ``engine_for`` makes for PDF, byte-identical either way), and
    ``"anydoc"`` is a capability refusal raised under the GIL before any
    work runs. Red, captured verbatim on this tree before the params
    existed: ``pdf_extract(path, backend="anydoc")`` died as
    ``TypeError: pdf_extract() got an unexpected keyword argument
    'backend'`` (across the PDF-only family, ``max_bytes=`` the same shape)
    the vocabulary was simply absent. The refusal is deliberately not the
    format-level UnsupportedBackend (PDF+anydoc is a usable conversion
    pair, pinned elsewhere in this suite): anydoc's entire PDF surface
    is whole-document markdown (~anydoc-0.2.5/src/formats/pdf.rs: no
    per-page text, no page-count success return, no per-page
    classification, no annotation walk), and each of these calls needs
    exactly one of those surfaces."""

    def test_anydoc_is_a_capability_refusal_naming_the_lane_and_the_alternative(
        self, tmp_path: Path
    ) -> None:
        """The named ValueError, message pinned: it names ``backend`` and
        the value, names the capability the call needs, points at the
        conversion pair as the anydoc PDF surface (with NeedsOcrError as
        that lane's scanned-page signal), and names the lanes that serve
        this call. On both source spellings (``path=`` and ``data=``) and
        through the enum member: the doctrine text is one helper in the
        core (next to the routing table), so one full pin plus the
        capability names for the other calls."""
        from tors_documents import Backend, pdf_link_uris

        path = materialize_engine(tmp_path, "pdf_two_page")
        data = ENGINES_CORPUS["pdf_two_page"]
        capabilities = {
            pdf_extract: "the per-page text probe",
            pdf_page_count: "the page tree",
            pdf_page_labels: "the /PageLabels numbering tree",
            pdf_page_markdown: "per-page GFM markdown",
            pdf_page_text: "per-page plain text",
            pdf_security: "the /Encrypt security state",
            pdf_classify: "per-page classification",
            pdf_link_uris: "the /Annots link walk",
            pdf_outlines: "the /Outlines bookmark tree",
            pdf_form_fields: "the AcroForm field tree",
        }
        for call, capability in capabilities.items():
            for source in ({"path": path}, {"data": data}):
                with pytest.raises(ValueError, match="backend") as raised:
                    call(**source, backend="anydoc")
                message = str(raised.value)
                assert 'backend "anydoc" cannot serve' in message, message
                assert capability in message, message
                assert "to_markdown/to_text" in message, message
                assert "NeedsOcrError" in message, message
                assert "backend='auto' or 'oxide'" in message, message
        # the enum member is its string: the same refusal
        with pytest.raises(ValueError, match="cannot serve the per-page text probe"):
            pdf_extract(path=path, backend=Backend.ANYDOC)

    def test_the_refusal_precedes_the_encrypted_door_check(self) -> None:
        """A contract failure precedes work: on a locked PDF the
        ``backend="anydoc"`` call surfaces the capability refusal, never
        the door-check error: the refusal is raised under the GIL, ahead
        of the detach where the door check lives, so the caller learns
        the argument is wrong, not that a document they never asked to
        convert is encrypted."""
        from tors_documents import page_layout, pdf_link_uris

        locked = encrypted_pdf()
        for call in (
            pdf_extract,
            pdf_page_count,
            pdf_classify,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
            pdf_page_markdown,
            pdf_page_text,
            page_layout,
        ):
            with pytest.raises(ValueError, match="cannot serve") as raised:
                call(data=locked, backend="anydoc")
            assert "encrypted" not in str(raised.value)

    def test_the_refusal_precedes_the_missing_path_check(self, tmp_path: Path) -> None:
        """Refusal-before-IO, the ``path=`` spelling (the ``data=`` rows
        above): on a path that does not exist the ``backend="anydoc"``
        call surfaces the capability ValueError, never FileNotFoundError:
        the argument contract is checked under the GIL, ahead of the read
        the missing path would fail, so the caller learns the argument is
        wrong, not that a file they cannot use is also absent."""
        missing = str(tmp_path / "not-there.pdf")
        capabilities = {
            pdf_extract: "the per-page text probe",
            pdf_page_markdown: "per-page GFM markdown",
            pdf_page_text: "per-page plain text",
        }
        for call, capability in capabilities.items():
            with pytest.raises(ValueError, match=f"cannot serve {capability}"):
                call(path=missing, backend="anydoc")

    def test_the_same_bytes_convert_on_the_pair_and_refuse_on_the_probe(
        self, tmp_path: Path
    ) -> None:
        """The surface's shape in one test, on one byte set (the corpus's
        engines_report.pdf): the conversion pair's anydoc lane converts it
        (``Format.PDF``, real markdown) while the probe's anydoc call
        refuses with the capability message pointing at that pair. The two
        halves are pinned separately elsewhere (the backend matrix's
        overlap cell, this class's refusal pin); held together they are
        the doctrine itself: the refusal is about the call's surface, not
        the format's: PDF+anydoc is a usable pair, and the probe is not
        the pair."""
        from tors_documents import Format

        data = ENGINES_CORPUS["pdf"]
        resolved, markdown = to_markdown(data=data, backend="anydoc")
        assert resolved is Format.PDF
        assert "Quarterly Review Q3 2026" in markdown
        with pytest.raises(ValueError, match="cannot serve the per-page text probe") as raised:
            pdf_extract(data=data, backend="anydoc")
        assert "to_markdown/to_text" in str(raised.value)

    def test_oxide_is_the_default_lane_byte_identically(self, tmp_path: Path) -> None:
        """"oxide" is the oxide-family engine for PDF (the same mapping
        ``engine_for`` makes) so forcing it changes nothing: byte-identical
        outputs on the exercised calls, both source spellings where cheap (the
        default's preference for pdf_oxide is a routing choice, never a
        behavior difference between the two spellings). The link walk's
        identity pin rides the link-bearing fixture: the real URI list,
        not the link-less empty shape the bytes-input suite already
        holds."""
        from tors_documents import pdf_link_uris

        path = materialize_engine(tmp_path, "pdf_two_page")
        data = ENGINES_CORPUS["pdf_two_page"]
        assert pdf_extract(path, backend="oxide") == pdf_extract(path)
        assert pdf_extract(data=data, backend="oxide") == pdf_extract(data=data)
        assert pdf_page_markdown(path, backend="oxide") == pdf_page_markdown(path)
        assert pdf_page_markdown(data=data, backend="oxide") == pdf_page_markdown(data=data)
        assert pdf_page_text(path, backend="oxide") == pdf_page_text(path)
        assert pdf_page_text(data=data, backend="oxide") == pdf_page_text(data=data)
        assert pdf_page_count(path, backend="oxide") == pdf_page_count(path) == 2
        link_path = materialize_engine(tmp_path, "pdf_link")
        assert pdf_link_uris(link_path, backend="oxide") == pdf_link_uris(link_path) == [
            [PDF_LINK_URL]
        ]
        by_default = pdf_classify(path)
        by_oxide = pdf_classify(path, backend="oxide")
        assert (by_oxide.page_count, by_oxide.page_kinds, by_oxide.pages_needing_ocr) == (
            by_default.page_count,
            by_default.page_kinds,
            by_default.pages_needing_ocr,
        )

    def test_auto_and_the_enum_members_are_the_default_lane(self, tmp_path: Path) -> None:
        """"auto" spelled explicitly, and the ``Backend.AUTO``/
        ``Backend.OXIDE`` members (each member is its accepted string), are
        the default lane on the whole family: the enum vocabulary costs
        nothing at the boundary and never introduces a second routing
        rule."""
        from tors_documents import Backend, pdf_link_uris

        path = materialize_engine(tmp_path, "pdf_two_page")
        for call in (
            pdf_extract,
            pdf_page_count,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
            pdf_page_markdown,
            pdf_page_text,
            page_layout,
        ):
            for lane in ("auto", Backend.AUTO, Backend.OXIDE):
                assert call(path, backend=lane) == call(path)
        by_default = pdf_classify(path)
        for lane in ("auto", Backend.AUTO, Backend.OXIDE):
            forced = pdf_classify(path, backend=lane)
            assert (forced.page_count, forced.page_kinds, forced.pages_needing_ocr) == (
                by_default.page_count,
                by_default.page_kinds,
                by_default.pages_needing_ocr,
            )

    def test_backend_argument_convention_on_the_pdf_family(self) -> None:
        """The type-vs-value convention, shared with the conversion pair's
        ``parse_backend``: a non-str ``backend=`` (bool, int, float, bytes;
        ``b"anydoc"`` is a str-shaped value of the wrong type, not a
        lane name) is a TypeError naming the argument and repr'ing the
        value; a str outside the vocabulary (the empty string included) is
        a ValueError naming it: raised under the GIL before any work runs,
        so arbitrary bytes carry the pin, no fixture needed."""
        from tors_documents import pdf_link_uris

        for call in (
            pdf_extract,
            pdf_page_count,
            pdf_classify,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
            pdf_page_markdown,
            pdf_page_text,
            page_layout,
        ):
            for bad in (True, 1, 1.5, b"anydoc"):
                with pytest.raises(TypeError, match="backend must be one of"):
                    call(data=b"junk bytes", backend=bad)
            for bad in ("", "nope"):
                with pytest.raises(ValueError, match="backend must be one of"):
                    call(data=b"junk bytes", backend=bad)

    def test_max_bytes_argument_convention_on_the_pdf_family(self) -> None:
        """The ceiling knob's convention, the conversion pair's pins
        mirrored (``TestAnydocInputCeiling``'s): 0 and -1 are value
        problems ("must be positive"); True, "64KB", and 1.5 are type
        problems naming ``max_bytes=`` (True first, as a type: a bool
        launders through an int extraction as 1); a 10**30 int is
        type-correct, value-absurd: the too-large ValueError."""
        from tors_documents import pdf_link_uris

        for call in (
            pdf_extract,
            pdf_page_count,
            pdf_classify,
            pdf_page_labels,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
            pdf_page_markdown,
            pdf_page_text,
            page_layout,
            page_tables,
            page_images,
            page_text_chars,
        ):
            for bad in (-1,):
                with pytest.raises(ValueError, match="positive"):
                    call(data=b"junk bytes", max_bytes=bad)
            for bad in (True, "64KB", 1.5):
                with pytest.raises(TypeError, match="max_bytes must be an int"):
                    call(data=b"junk bytes", max_bytes=bad)
            with pytest.raises(ValueError, match="too large"):
                call(data=b"junk bytes", max_bytes=10**30)
        # the ZERO value: the PDF-only probes refuse it at the binding
        # (their family's parse), while page_layout/page_tables thread it
        # through to the CORE's sequenced check (§6: after resolve/
        # capability/password-kind) — on resolvable bytes it is the zero
        # refusal, on junk the resolve error (resolve first)
        for call in (
            pdf_extract,
            pdf_page_count,
            pdf_classify,
            pdf_page_labels,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
            pdf_page_markdown,
            pdf_page_text,
        ):
            with pytest.raises(ValueError, match="positive"):
                call(data=b"junk bytes", max_bytes=0)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_layout(data=generate_docx_pgsz(), max_bytes=0)
        with pytest.raises(ValueError, match="(?i)unrecognized"):
            page_layout(data=b"junk bytes", max_bytes=0)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_tables(data=generate_docx_pgsz(), max_bytes=0)
        with pytest.raises(ValueError, match="(?i)unrecognized"):
            page_tables(data=b"junk bytes", max_bytes=0)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_images(data=generate_docx_pgsz(), max_bytes=0)
        with pytest.raises(ValueError, match="(?i)unrecognized"):
            page_images(data=b"junk bytes", max_bytes=0)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_text_chars(data=generate_docx_pgsz(), max_bytes=0)
        with pytest.raises(ValueError, match="(?i)unrecognized"):
            page_text_chars(data=b"junk bytes", max_bytes=0)

    def test_max_image_bytes_argument_convention_on_page_images(self) -> None:
        """The per-image decode cap's convention, ``max_bytes=``'s pins
        mirrored on the image-cap knob: 0 and -1 are value problems
        ("must be positive": a zero cap could never serve an image);
        True, "4KB", and 1.5 are type problems naming
        ``max_image_bytes=`` (True first, as a type: a bool launders
        through an int extraction as 1); a 10**30 int is type-correct,
        value-absurd: the too-large ValueError. The parse runs after the
        capability check, so a convertible document carries the pin, and
        the free function and the open handle's method share the one
        parse."""
        data = generate_docx_pgsz()
        for bad in (0, -1):
            with pytest.raises(ValueError, match="max_image_bytes must be positive"):
                page_images(data=data, max_image_bytes=bad)
            with PdfDocument.open(data=generate_pdf_two_page()) as doc:
                with pytest.raises(ValueError, match="max_image_bytes must be positive"):
                    doc.page_images(max_image_bytes=bad)
        for bad in (True, "4KB", 1.5):
            with pytest.raises(TypeError, match="max_image_bytes must be an int"):
                page_images(data=data, max_image_bytes=bad)
            with PdfDocument.open(data=generate_pdf_two_page()) as doc:
                with pytest.raises(TypeError, match="max_image_bytes must be an int"):
                    doc.page_images(max_image_bytes=bad)
        with pytest.raises(ValueError, match="max_image_bytes .* is too large"):
            page_images(data=data, max_image_bytes=10**30)
        with PdfDocument.open(data=generate_pdf_two_page()) as doc:
            with pytest.raises(ValueError, match="max_image_bytes .* is too large"):
                doc.page_images(max_image_bytes=10**30)

    def test_an_explicit_budget_binds_the_pdf_family_pre_read(self, tmp_path: Path) -> None:
        """The shared source-spine gate, extended to the pdf family: the
        two-page fixture (859 bytes) under ``max_bytes=1`` refuses on
        every call, both source spellings, with the binding's own message
        naming both sizes: the same pre-read refusal the hardening suite
        pins on the conversion pair (the pdf lane's read path,
        ``into_bytes``, now carries the same over-ceiling gate
        ``into_input`` always had). ``max_bytes=None`` converts the same
        fixture unmolested (the unmetered pin: the 32 MiB default is
        the core's post-read check on the anydoc/office_oxide lanes only,
        lanes these PDF-only calls never run) and a roomy budget is
        byte-identical to None."""
        from tors_documents import pdf_link_uris

        path = materialize_engine(tmp_path, "pdf_two_page")
        data = ENGINES_CORPUS["pdf_two_page"]
        for call in (
            pdf_extract,
            pdf_page_count,
            pdf_classify,
            pdf_page_labels,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
            pdf_page_markdown,
            pdf_page_text,
            page_layout,
        ):
            for source in ({"path": path}, {"data": data}):
                with pytest.raises(ValueError, match="ceiling") as raised:
                    call(**source, max_bytes=1)
                message = str(raised.value)
                assert "the document is" in message and "input ceiling is" in message, message
                assert "859 bytes" in message and "1 bytes" in message, message
                assert "max_bytes" in message, message
        assert pdf_extract(path) == pdf_extract(path, max_bytes=10_000_000)
        assert pdf_page_count(data=data) == 2

    def test_the_ceiling_is_inclusive_at_the_boundary(self) -> None:
        """``max_bytes == len(data)`` converts: the off-by-one guard on
        the pre-read gate: a budget exactly the document's size is not
        over it (the comparison is ``size > ceiling``, never ``>=``), one
        byte under is the refusal, both sizes named in the message."""
        data = ENGINES_CORPUS["pdf_two_page"]
        assert pdf_extract(data=data, max_bytes=len(data))[0] == [
            "first page line",
            "second page line",
        ]
        with pytest.raises(ValueError, match="ceiling") as raised:
            pdf_extract(data=data, max_bytes=len(data) - 1)
        assert "859 bytes" in str(raised.value) and "858 bytes" in str(raised.value)

    def test_none_leaves_the_pdf_lane_unmetered_past_the_default_ceiling(
        self, tmp_path: Path
    ) -> None:
        """The budget doctrine's headline pin: ``max_bytes=None`` (the
        default) leaves the pdf lane unmetered: a PDF just over the 32
        MiB default ceiling (the GIL heartbeat cells' own generator, sized
        at 410_000 lines ≈ 33.6 MB to stay fast) page-counts fine with
        both params at rest, while the same file under
        ``max_bytes=<size-1>`` refuses with the ceiling ValueError. The
        32 MiB default is the anydoc/office_oxide lanes' post-read check
        (lanes these PDF-only calls never run) so a regression that wires
        it into the pdf lane (pre-read or post) fails here."""
        path = tmp_path / "big.pdf"
        path.write_bytes(generate_pdf_big(410_000))
        size = path.stat().st_size
        assert size > 32 * 1024 * 1024
        assert pdf_page_count(str(path)) == 1
        assert pdf_page_count(str(path), backend=None, max_bytes=None) == 1
        with pytest.raises(ValueError, match="ceiling") as raised:
            pdf_page_count(str(path), max_bytes=size - 1)
        assert "max_bytes" in str(raised.value)

    def test_aio_carries_the_new_params_through_the_thread_hop(self, tmp_path: Path) -> None:
        """aio parity for the new params (the existing aio gates' loop
        pattern, both the payload's aio and the base shim's re-export),
        for the PDF family: a representative ``backend="oxide"`` success
        through the hop is the default lane's byte-identical answer,
        ``backend="anydoc"`` the
        same capability refusal (each call's own capability named), and
        an explicit budget the same pre-read ceiling: the awaitable
        spellings wrap the typed wrappers, so the contract rides along
        unchanged."""
        from tors_documents import aio as payload_aio
        from tors_documents import pdf_extract as sync_extract

        from tors.documents import aio as shim_aio

        path = materialize_engine(tmp_path, "pdf_two_page")
        capabilities = {
            "pdf_extract": "the per-page text probe",
            "pdf_page_count": "the page tree",
            "pdf_page_labels": "the /PageLabels numbering tree",
            "pdf_page_markdown": "per-page GFM markdown",
            "pdf_page_text": "per-page plain text",
            "pdf_security": "the /Encrypt security state",
            "pdf_classify": "per-page classification",
            "pdf_link_uris": "the /Annots link walk",
            "pdf_outlines": "the /Outlines bookmark tree",
            "pdf_form_fields": "the AcroForm field tree",
        }
        for aio_module in (payload_aio, shim_aio):
            assert asyncio.run(aio_module.pdf_extract(path, backend="oxide")) == sync_extract(path)
            for name, capability in capabilities.items():
                call = getattr(aio_module, name)
                with pytest.raises(ValueError, match=f"cannot serve {capability}"):
                    asyncio.run(call(path, backend="anydoc"))
                with pytest.raises(ValueError, match="ceiling"):
                    asyncio.run(call(path, max_bytes=1))


# --- in-memory bytes input + the annotation link walk ----------------------


class TestBytesInputAndLinkWalk:
    """In-memory ``data=`` entry and ``pdf_link_uris``: ``data=`` lets
    callers holding uploads in memory avoid temp-file roundtrips with
    byte-identical output, typed answers, and error taxonomy; ``pdf_link_uris``
    exposes raw annotation URIs that text rendering omits. Any engine-required
    O(n) copy of a ``data=`` buffer runs inside the GIL detach alongside the
    rest of the conversion pass; borrow-only lanes read the caller's bytes in place."""

    def test_data_conversions_are_byte_identical_to_path_conversions(self, tmp_path: Path) -> None:
        """The in-memory entry is not a second implementation: for a
        marker-bearing format (docx) and a PDF alike, the ``data=`` call
        returns exactly the ``path=`` call's pair: same resolved Format
        member, byte-identical output, in both output modes."""
        from tors_documents import Format  # noqa: F401 - assertion clarity

        for kind in ("docx_rich", "pdf_two_page"):
            path = materialize_engine(tmp_path, kind)
            data = Path(path).read_bytes()
            for convert in (to_markdown, to_text):
                assert convert(path) == convert(data=data), f"{kind}: data= diverged"

    def test_data_has_no_name_so_resolution_rests_on_markers_and_format(
        self, tmp_path: Path
    ) -> None:
        """A ``data=`` call has no file name to consult: the content
        markers carry it alone, the markerless formats name themselves via
        ``format=``, and an undetectable byte set's error names the fix
        (``format=``) instead of a path: the bytes-in half of the
        resolution doctrine, pinned end to end."""
        from tors_documents import Format

        rows = Path(materialize_engine(tmp_path, "csv_rich")).read_text().encode()
        # consistent delimitation resolves from content alone
        resolved, _ = to_markdown(data=rows)
        assert resolved == Format.CSV
        # a single-column csv carries no witness: the error names format=
        with pytest.raises(ValueError, match="format="):
            to_markdown(data=b"single\ncolumn\n")
        # ...and the explicit name is the escape hatch
        assert to_markdown(data=b"single\ncolumn\n", format="csv")[0] == Format.CSV
        # an HTML fragment (no full-document marker) same doctrine
        fragment = b"<div><p>fragment body</p></div>"
        with pytest.raises(ValueError, match="format="):
            to_markdown(data=fragment)
        assert to_markdown(data=fragment, format="html")[0] == Format.HTML

    def test_the_pdf_family_takes_data_everywhere(self, tmp_path: Path) -> None:
        """These PDF-only entry points take ``data=`` with the same
        answers as ``path=`` (the probe, the page tree, the preflight,
        and the link walk) through one source-resolution spine."""
        from tors_documents import pdf_link_uris

        path = materialize_engine(tmp_path, "pdf_link")
        data = Path(path).read_bytes()
        assert pdf_page_count(path) == pdf_page_count(data=data)
        _pages_a, markdown_a = pdf_extract(path)
        _pages_b, markdown_b = pdf_extract(data=data)
        assert markdown_a == markdown_b
        by_path = pdf_classify(path)
        by_data = pdf_classify(data=data)
        assert by_path.page_count == by_data.page_count
        assert by_path.page_kinds == by_data.page_kinds
        assert pdf_link_uris(path) == pdf_link_uris(data=data)

    def test_pdf_page_images_answer_the_same_shared_views_on_both_lanes(
        self, tmp_path: Path
    ) -> None:
        """``page_images``' decoded entries are binding-private ``Arc`` views,
        so the ``path=`` and ``data=`` inputs must agree by value at every
        level — page entry, image entry, decode result and pixels —
        while remaining distinct Python objects. Pointer-comparing ``==``
        would fail; storage sharing itself is deliberately not observable
        through this value-semantics contract."""
        from documents import generate_pdf_layout_gradient_images

        blob = generate_pdf_layout_gradient_images(64, 3)
        path = tmp_path / "images.pdf"
        path.write_bytes(blob)
        by_path = page_images(str(path), decode="pixels")
        by_data = page_images(data=blob, decode="pixels")
        assert by_path == by_data
        assert repr(by_path) == repr(by_data)
        (page_by_path,) = by_path
        (page_by_data,) = by_data
        assert page_by_path is not page_by_data
        assert page_by_path.images == page_by_data.images
        assert len(page_by_path.images) == 3
        for left, right in zip(page_by_path.images, page_by_data.images, strict=True):
            assert left is not right
            assert left == right
            assert left.data.kind == right.data.kind == "raw"
            assert left.data == right.data
            assert left.data.pixels == right.data.pixels

    def test_exactly_one_of_path_or_data(self, tmp_path: Path) -> None:
        """Both is a ValueError, neither a TypeError (the
        missing-required-argument convention), a non-bytes ``data=`` a
        TypeError naming the argument: on the convert lane and the PDF
        lane alike, raised under the GIL before any work runs."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        data = Path(path).read_bytes()
        for convert in (to_markdown, to_text):
            with pytest.raises(ValueError, match="either path or data"):
                convert(path, data)
            with pytest.raises(TypeError, match="missing required argument"):
                convert()
        from tors_documents import pdf_link_uris

        for pdf_call in (
            pdf_extract,
            pdf_classify,
            pdf_page_count,
            pdf_page_markdown,
            pdf_page_text,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
        ):
            with pytest.raises(ValueError, match="either path or data"):
                pdf_call(path, data)
            with pytest.raises(TypeError, match="missing required argument"):
                pdf_call()
        with pytest.raises(TypeError, match="data must be bytes"):
            to_markdown(data="not bytes")

    def test_pdf_link_uris_walk_the_annotations_per_page(self, tmp_path: Path) -> None:
        """The raw URI surface: the link-annotation fixture's page carries
        its URI in annotation order (the generator wrote exactly one), a
        document without link annotations yields empty lists per page:
        never fabricated navigation, never deduped (the verbatim walk is
        the honest output; canonicalization is the caller's)."""
        from tors_documents import pdf_link_uris

        path = materialize_engine(tmp_path, "pdf_link")
        uris = pdf_link_uris(path)
        assert uris == [[PDF_LINK_URL]]
        plain = materialize_engine(tmp_path, "pdf_two_page")
        plain_uris = pdf_link_uris(plain)
        assert plain_uris == [[], []]

    def test_sniff_then_data_is_the_bytes_pipeline_shape(self, tmp_path: Path) -> None:
        """The upload route's two-step: sniff the leading bytes (via
        bounded metadata-only ZIP preflight and the pre-open OLE
        directory guard), then convert the full
        body in memory: no temp file anywhere in the flow, and both
        halves agree on what the bytes are."""
        from tors_documents import Format

        data = Path(materialize_engine(tmp_path, "pdf_link")).read_bytes()
        assert sniff(data[:1024]) == Format.PDF
        resolved, markdown = to_markdown(data=data)
        assert resolved == Format.PDF
        assert f"[{PDF_LINK_LABEL}]({PDF_LINK_URL})" in markdown

    def test_aio_carries_data_and_the_link_walk(self, tmp_path: Path) -> None:
        """The async twins pass the source pair through unchanged (a
        thread hop must not reintroduce a temp file) and carry the new
        link walk: ``data=`` in, typed answers out: both the payload's
        aio and the base shim's re-export."""
        from tors_documents import Format, pdf_link_uris
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        data = Path(materialize_engine(tmp_path, "pdf_link")).read_bytes()
        expected = pdf_link_uris(data=data)
        for aio_module in (payload_aio, shim_aio):
            assert asyncio.run(aio_module.pdf_link_uris(data=data)) == expected
            resolved, _text = asyncio.run(aio_module.to_text(data=data))
            assert resolved is Format.PDF


# --- encrypted PDFs: the password door (fail-closed lane) ------------------------

# pdf_oxide's exact ``EncryptedPdf`` display message: the direct PDF lane's
# refusal keeps it verbatim while gaining ``.kind``, so callers migrating off a
# message match see exactly the text they matched before.
ENCRYPTED_MESSAGE = (
    "PDF is encrypted and requires a password. "
    "Call authenticate(password) before extracting content."
)


def _malformed_encrypt_pdf(encrypt_body: bytes) -> bytes:
    """A valid two-page PDF whose trailer names a broken /Encrypt dict:
    the handler-refused shape both the door's recoverability caveat and the
    conflation cells need (the door check cannot initialize the handler, so
    it reports fail-closed on both sides; pdf_security reports the same with
    or without a password)."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        encrypt_body,
    ]
    return pdf_from_objects(
        objects,
        trailer_extra=(
            b" /Encrypt 5 0 R "
            b"/ID [<00112233445566778899aabbccddeeff> "
            b"<00112233445566778899aabbccddeeff>]"
        ),
    )


class TestEncryptedPdfs:
    """The password door, held to the fail-closed doctrine: a locked PDF
    is a typed refusal on every entry point until the right password is
    named: never empty output (the pre-fix masking: to_markdown and
    pdf_extract silently returned "" on a locked PDF while classify
    raised, so a routing caller read "no text" where the truth was "no
    access"; the door check now sits in front of every engine lane).
    The one documented carve-out is ``pdf_security``: it reports the locked
    state instead of raising: the loop below pins only that it reports, and
    its agreement with the door is pinned in its own test below. The refusal
    on the direct PDF lane carries ``.kind == "encrypted"``; the generic
    multi-format seven do not, because they route through the convert lane."""

    def test_every_entry_fails_closed_without_a_password(self) -> None:
        """Every raise-entry (both convert modes, the PDF-only probes
        including ``pdf_page_labels``, ``pdf_page_markdown``, and
        ``pdf_page_text``, and the
        geometry-lane probes) refuse a locked PDF with pdf_oxide's ValueError
        naming the encryption, before any engine work — ``pdf_security`` is
        the deliberate carve-out (it reports state instead; its own
        agreement test below pins that both doors answer the same
        question). The defect this gate makes
        impossible to regress: the pre-fix wheel's to_markdown/pdf_extract
        returned EMPTY output on these same bytes (the empty-string
        masking: indistinguishable from a blank document); today no entry
        returns at all.

        The direct PDF seven raise that same plain ``ValueError`` (type and
        message unchanged) with ``.kind == "encrypted"``, while the generic
        seven stay untagged: they route through the convert lane, which remains
        unclassified, and pinning that here keeps a
        message-matching fallback from quietly appearing on those surfaces."""
        locked = encrypted_pdf()
        generic_entries = (
            to_markdown,
            to_text,
            page_geometry,
            page_layout,
            page_tables,
            page_images,
            page_text_chars,
        )
        for entry in generic_entries:
            with pytest.raises(ValueError) as raised:
                entry(data=locked)
            assert type(raised.value) is ValueError, entry
            assert str(raised.value) == ENCRYPTED_MESSAGE, entry
            assert getattr(raised.value, "kind", None) is None, entry

        direct_entries = (
            pdf_classify,
            pdf_extract,
            pdf_page_count,
            pdf_page_labels,
            pdf_page_markdown,
            pdf_page_text,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
        )
        for entry in direct_entries:
            with pytest.raises(ValueError) as raised:
                entry(data=locked)
            assert type(raised.value) is ValueError, entry
            assert str(raised.value) == ENCRYPTED_MESSAGE, entry
            assert getattr(raised.value, "kind", None) == "encrypted", entry

        # the carve-out reports instead of raising, so it has no kind to read
        assert pdf_security(data=locked).encrypted is True

    def test_a_wrong_password_is_refused_not_treated_as_none(self) -> None:
        """A wrong password must be distinguishable from no password:
        pdf_oxide's authenticate() refusal ("did not unlock") on the
        convert lane and the probe lanes alike (a wrong password laundered
        into the generic no-access error would send the caller hunting
        the wrong knob). It is a different refusal from the gate's, so it
        carries no ``.kind``."""
        locked = encrypted_pdf()
        probes = (
            pdf_classify,
            pdf_extract,
            pdf_page_count,
            pdf_page_labels,
            pdf_page_markdown,
            pdf_page_text,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
        )
        for entry in (to_markdown, *probes):
            with pytest.raises(ValueError) as raised:
                entry(data=locked, password="not-the-password")
            assert type(raised.value) is ValueError, entry
            assert "did not unlock" in str(raised.value), entry
            assert getattr(raised.value, "kind", None) is None, entry

    def test_an_explicit_empty_password_is_an_untagged_unlock_failure(self) -> None:
        """``password=""`` names an empty password explicitly, so it is the
        door's failed unlock attempt rather than the no-password gate: the
        refusal carries no ``.kind``, which is what lets a caller tell "no
        password supplied" from "the empty password is wrong"."""
        locked = encrypted_pdf()
        with pytest.raises(ValueError) as raised:
            PdfDocument.open(data=locked, password="")
        assert type(raised.value) is ValueError
        assert "did not unlock" in str(raised.value)
        assert getattr(raised.value, "kind", None) is None

    def test_a_malformed_or_unsupported_encrypt_dict_is_classified_encrypted(
        self,
    ) -> None:
        """``.kind == "encrypted"`` classifies the encryption gate, not the
        caller's chances of unlocking: an empty ``/Encrypt`` dict and an
        unsupported ``/V 99 /R 9`` revision collapse to the same door
        refusal as a user-locked file when no password is supplied (which is
        what keeps the no-password tag in 1:1 agreement with ``pdf_security``), while a
        supplied password surfaces the underlying ``InvalidPdf`` detail with
        no ``.kind``."""
        for body in (b"<< >>", b"<< /Filter /Standard /V 99 /R 9 >>"):
            raw = _malformed_encrypt_pdf(body)
            for refusal in (PdfDocument.open, pdf_page_count):
                with pytest.raises(ValueError) as raised:
                    refusal(data=raw)
                assert type(raised.value) is ValueError
                assert str(raised.value) == ENCRYPTED_MESSAGE
                assert getattr(raised.value, "kind", None) == "encrypted"
            for named in (PdfDocument.open, pdf_page_count):
                with pytest.raises(ValueError) as raised:
                    named(data=raw, password="anything")
                assert type(raised.value) is ValueError
                message = str(raised.value)
                assert message != ENCRYPTED_MESSAGE
                assert "Encrypt dictionary" in message
                assert getattr(raised.value, "kind", None) is None

    def test_the_encryption_tag_does_not_spread_to_other_refusals(
        self, tmp_path: Path
    ) -> None:
        """The tag is the encryption gate's alone. A corrupt or truncated
        document, an input over ``max_bytes=``, a capability refusal, an
        out-of-range ``pages=``, and a missing path stay exactly what they
        were: a caller reading ``kind`` never mistakes a different failure for
        a password-locked PDF, and an absent attribute keeps meaning
        "unclassified by these gates". The page budget is the other
        classified refusal, and it reports its own kind instead."""
        two_page = generate_pdf_two_page()
        refusals = (
            lambda: pdf_page_count(data=b"not a pdf"),
            lambda: pdf_page_count(data=b"%PDF-1.4\n"),
            lambda: PdfDocument.open(data=two_page, max_bytes=1),
            lambda: pdf_classify(data=two_page, backend="anydoc"),
            lambda: pdf_page_text(data=two_page, pages=[9]),
        )
        for refusal in refusals:
            with pytest.raises(ValueError) as raised:
                refusal()
            assert type(raised.value) is ValueError
            _assert_untagged(raised.value)

        # The page budget is the other classified refusal, and it is told
        # apart by its own kind rather than by the encryption tag.
        with pytest.raises(ValueError) as budget:
            pdf_extract(data=two_page, max_pages=1)
        _assert_page_limit_refusal(budget.value)

        with pytest.raises(FileNotFoundError) as missing:
            pdf_page_count(path=tmp_path / "absent.pdf")
        assert isinstance(missing.value, OSError)
        _assert_untagged(missing.value)

    def test_the_right_password_converts_every_lane(self) -> None:
        """The unlock: with the right password the document is exactly the
        document: markdown carries the cell text, classify says one TEXT
        page, the count is 1, the link walk says no links, and extract's
        pages carry the text: no lane answers empty-on-success once
        unlocked."""
        from tors_documents import Format, PageKind, pdf_link_uris

        locked = encrypted_pdf()
        resolved, markdown = to_markdown(data=locked, password="torque")
        assert resolved is Format.PDF
        assert "Confidential torque figures" in markdown
        classification = pdf_classify(data=locked, password="torque")
        assert classification.page_kinds == [PageKind.TEXT]
        assert pdf_page_count(data=locked, password="torque") == 1
        assert pdf_page_labels(data=locked, password="torque") == [None]
        assert pdf_link_uris(data=locked, password="torque") == [[]]
        assert pdf_outlines(data=locked, password="torque") == []
        pages, extracted = pdf_extract(data=locked, password="torque")
        assert len(pages) == 1
        assert "Confidential torque figures" in pages[0]
        assert pdf_page_text(data=locked, password="torque") == pages
        assert "Confidential torque figures" in pdf_page_markdown(
            data=locked, password="torque"
        )[0]
        assert "Confidential torque figures" in extracted

    def test_password_on_a_non_pdf_format_is_refused_not_ignored(self, tmp_path: Path) -> None:
        """A password on a docx is not a no-op: the caller believes the
        document is protected, and the docx lane is not the lane that
        would know: the refusal names the parameter and the format the
        password does not apply to, in both convert modes."""
        path = materialize_engine(tmp_path, "docx_rich")
        for convert in (to_markdown, to_text):
            with pytest.raises(
                ValueError, match=r'password= applies to PDF documents only, not "docx"'
            ):
                convert(path, password="torque")

    def test_password_must_be_a_str_not_an_int(self) -> None:
        """password=123 is a type problem (the exception convention this
        suite pins everywhere): TypeError naming password=, raised in the
        binding before any bytes are sniffed or read: so arbitrary bytes
        carry the pin, no fixture needed."""
        with pytest.raises(TypeError, match="password must be a str"):
            to_markdown(data=b"junk bytes", password=123)
        with pytest.raises(TypeError, match="password must be a str"):
            pdf_page_count(data=b"junk bytes", password=123)

    def test_password_on_the_anydoc_pdf_lane_is_refused_not_ignored(self, tmp_path: Path) -> None:
        """anydoc's PDF reader takes no password, so a correct password on
        backend="anydoc" would otherwise fail as a bare "document is
        encrypted": indistinguishable from having passed nothing, the
        silently-ignored-argument shape. The refusal names the lane the
        password needs instead (the guard fires before any parsing, so an
        ordinary PDF carries the pin)."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        from tors_documents import Format  # noqa: F401 - resolved-member assert

        for convert in (to_markdown, to_text):
            with pytest.raises(ValueError, match="password= requires the pdf_oxide lane"):
                convert(path, backend="anydoc", password="anything")
        # and the pdf_oxide lanes stay the password-bearing ones
        assert to_markdown(path, password="anything")[0] == Format.PDF

    def test_aio_carries_the_password_door_unchanged(self) -> None:
        """The async twins pass password= through the thread hop with the
        door intact: locked bytes still fail closed without the password,
        and unlock with the right one: in the payload's aio and the base
        shim's re-export, the same loop pattern the data= aio gate uses."""
        from tors_documents import Format
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        locked = encrypted_pdf()
        for aio_module in (payload_aio, shim_aio):
            with pytest.raises(ValueError, match="encrypted and requires a password"):
                asyncio.run(aio_module.to_markdown(data=locked))
            resolved, markdown = asyncio.run(aio_module.to_markdown(data=locked, password="torque"))
            assert resolved is Format.PDF
            assert "Confidential torque figures" in markdown


# --- pdf_security: the door's reported-state carve-out ---------------------------


class TestPdfSecurity:
    """``pdf_security``: the typed encryption/permissions query. It is the
    door's documented carve-out — it reports the locked state instead of
    raising, so the fail-closed sweep checks only that report while the
    four-field matrix and door agreement live here. Its four fields carry the
    reading rule ``readable = !encrypted || unlocked || owner_password_only``."""

    def test_the_four_field_matrix_over_the_nine_cells(self, tmp_path: Path) -> None:
        """Every cell pinned, NONE raising: unencrypted; user-locked
        with None/""/right/wrong; owner-only (pypdf's ``user_password=""``
        encrypt) with None/""/right/wrong. The trap cell is named: a
        wrong password on an owner-only document reports
        ``unlocked=False, owner_password_only=True`` — the document
        reads fine with NO password, and the door raises on the wrong
        one; ``unlocked == false`` is never "locked"."""
        from tors_documents import PdfPermissions

        unlocked_pdf = ENGINES_CORPUS["pdf_two_page"]
        user_locked = encrypted_pdf()
        owner_locked = encrypted_pdf(user_password="", owner_password="owner")

        report = pdf_security(data=unlocked_pdf)
        assert report.encrypted is False
        assert report.unlocked_with_supplied_password is True
        assert report.permissions is None
        assert report.owner_password_only is False
        # a password on an unencrypted document is a no-op, never an error
        report = pdf_security(data=unlocked_pdf, password="anything")
        assert report.encrypted is False and report.unlocked_with_supplied_password is True

        for password in (None, ""):
            report = pdf_security(data=user_locked, password=password)
            assert report.encrypted is True
            assert report.unlocked_with_supplied_password is False
            assert report.owner_password_only is False
            assert isinstance(report.permissions, PdfPermissions)
        report = pdf_security(data=user_locked, password="torque")
        assert (report.encrypted, report.unlocked_with_supplied_password) == (True, True)
        assert report.owner_password_only is False
        report = pdf_security(data=user_locked, password="wrong")
        assert (report.encrypted, report.unlocked_with_supplied_password) == (True, False)

        for password in (None, ""):
            report = pdf_security(data=owner_locked, password=password)
            assert report.encrypted is True
            assert report.unlocked_with_supplied_password is True
            assert report.owner_password_only is True
        report = pdf_security(data=owner_locked, password="owner")
        assert (report.encrypted, report.unlocked_with_supplied_password) == (True, True)
        # the trap cell: unlocked=False yet owner_password_only=True
        report = pdf_security(data=owner_locked, password="wrong")
        assert report.unlocked_with_supplied_password is False
        assert report.owner_password_only is True
        assert isinstance(report.permissions, PdfPermissions)

    def test_permissions_carry_the_named_bits_and_raw_p(self) -> None:
        """The /P decode: the eight named bits plus ``raw_p`` (the
        engine's within-i32 view). The pypdf fixture's /P reports
        ``-4``-shaped (all named bits true: every bit of value 4 and up
        is set in the two's-complement ``-4``)."""
        report = pdf_security(data=encrypted_pdf())
        permissions = report.permissions
        assert permissions is not None
        assert permissions.raw_p == -4
        assert permissions.print_low_res is True
        assert permissions.modify is True
        assert permissions.copy is True
        assert permissions.annotate is True
        assert permissions.fill_forms is True
        assert permissions.accessibility is True
        assert permissions.assemble is True
        assert permissions.print_high_res is True

    def test_the_conflation_cells_report_identically_with_or_without_a_password(self) -> None:
        """A malformed /Encrypt dict reports
        ``{True, False, None, False}`` with OR without a supplied
        password (uniform whether a password is supplied or not); "needs a password" is
        indistinguishable from "this build/policy refuses the cipher"."""
        for body in (
            b"<< >>",  # empty dict: missing /Filter /O /U
            b"<< /Filter /Standard /V 99 /R 9 /O <00> /U <00> /P -4 >>",  # unsupported /V
        ):
            blob = _malformed_encrypt_pdf(body)
            for password in (None, "torque"):
                report = pdf_security(data=blob, password=password)
                assert report.encrypted is True
                assert report.unlocked_with_supplied_password is False
                assert report.permissions is None
                assert report.owner_password_only is False

    def test_the_security_door_agreement_on_the_fixture_matrix(self, tmp_path: Path) -> None:
        """The carve-out's own agreement pin: the geometry probe raises
        exactly when the security report says the call held no working
        credentials: ``page_geometry(...).is_err() == (encrypted &&
        !unlocked_with_supplied_password)``. Booleans only; BOTH source
        spellings (``path=`` and ``data=``); BOTH password spellings
        (``None`` and ``""`` — the empty string takes the door's
        did-not-unlock branch while None takes the no-password one); and
        the malformed-/Encrypt cells where the guard reports. The ``==``
        is a claim about these fixtures, not a law (a malformed page
        tree breaks the converse)."""
        unlocked_pdf = ENGINES_CORPUS["pdf_two_page"]
        user_locked = encrypted_pdf()
        owner_locked = encrypted_pdf(user_password="", owner_password="owner")
        malformed = _malformed_encrypt_pdf(b"<< >>")
        paths: dict[str, str] = {}
        for name, blob in (
            ("unencrypted", unlocked_pdf),
            ("user-locked", user_locked),
            ("owner-only", owner_locked),
            ("malformed", malformed),
        ):
            path = tmp_path / f"{name}.pdf"
            path.write_bytes(blob)
            paths[name] = str(path)

        for name, blob in (
            ("unencrypted", unlocked_pdf),
            ("user-locked", user_locked),
            ("owner-only", owner_locked),
            ("malformed", malformed),
        ):
            for password in (None, ""):
                for source in ({"data": blob}, {"path": paths[name]}):
                    report = pdf_security(**source, password=password)
                    # the door's boolean: page_geometry raises or answers
                    try:
                        page_geometry(**source, password=password)
                        door_raises = False
                    except ValueError:
                        door_raises = True
                    assert door_raises == (
                        report.encrypted and not report.unlocked_with_supplied_password
                    ), f"{name} with password {password!r} ({source})"

    def test_data_and_path_spellings_agree_and_aio_matches(self, tmp_path: Path) -> None:
        """``data=`` and ``path=`` answer the same four fields, and the
        aio spelling wraps the same probe (the family's parity law)."""
        import asyncio

        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        owner_locked = encrypted_pdf(user_password="", owner_password="owner")
        path = tmp_path / "owner.pdf"
        path.write_bytes(owner_locked)
        by_data = pdf_security(data=owner_locked)
        by_path = pdf_security(path=str(path))
        assert by_data == by_path
        assert asyncio.run(payload_aio.pdf_security(data=owner_locked)) == by_data
        assert asyncio.run(shim_aio.pdf_security(data=owner_locked)) == by_data


# --- pdf_page_labels ---------------------------------------------------------------


def _utf16be_prefix(unit: str, count: int) -> str:
    """A ``/P`` hex string of ``count`` copies of ``unit`` as UTF-16BE with
    BOM: the extractor decodes it, so one char here is one label scalar (and
    ``len(unit.encode())`` bytes of the rendered label)."""
    return "<FEFF" + f"{ord(unit):04X}" * count + ">"


# 2,048 pages of one 4,096-scalar ``é`` prefix are exactly 16 MiB of UTF-8;
# one extra one-character page is one byte past that ceiling.
_LABEL_CEILING_PAGES = 2048
_LABEL_CEILING_PREFIX = "é" * 4096
# A mismatched ``<<]`` flood: every open is a dictionary open (the ``]`` closes
# no array), so 99 is the last depth a whole document can carry — the xref
# trailer's own dict is the 100th open — and 100 is past the pre-scan's
# ceiling.
_LEGAL_DICT_FLOOD = b"<<]" * 99
_OVER_DICT_FLOOD = b"<<]" * 100


def _label_ceiling_document(pages: int, *, one_past: bool, flood: bytes) -> bytes:
    """A ``/PageLabels`` document on the 16 MiB output boundary carrying
    ``flood`` as unreferenced bytes the pre-scan still walks: the combined-
    bound fixture. ``one_past`` adds the one-character page that crosses it."""
    from documents import generate_pdf_page_labels_nums

    nums = f"0 << /P {_utf16be_prefix('é', 4096)} >>"
    if one_past:
        nums += f" {_LABEL_CEILING_PAGES} << /P (b) >>"
    return generate_pdf_page_labels_nums(pages, nums, extra_objects=(flood,))


class TestPdfPageLabels:
    """``pdf_page_labels``: the page label a reader displays, per page —
    the ISO 32000 §12.4.2 numbering tree, ``None`` reserved for "the page
    declares no label" (the fabricate-an-ordinal signal), the door governing
    unchanged (a locked document raises, never ciphertext labels)."""

    def test_the_multi_range_fixture_renders_the_three_styles(self, tmp_path: Path) -> None:
        """The generator fixture's goldens: lower-roman from value 3,
        decimal with an "A-" prefix, and the styleless constant
        "cover" — and the data=/path= spellings agree."""
        from documents import generate_pdf_page_labels

        blob = generate_pdf_page_labels()
        path = tmp_path / "labels.pdf"
        path.write_bytes(blob)
        expected = ["iii", "iv", "v", "A-1", "A-2", "cover"]
        assert pdf_page_labels(data=blob) == expected
        assert pdf_page_labels(path=str(path)) == expected
        assert pdf_page_labels(data=blob, backend="oxide") == expected

    def test_no_tree_and_leading_gaps_answer_none_never_an_ordinal(self) -> None:
        """A tree-less document answers every page None (the caller's
        fabricate-an-ordinal signal — never a fabricated "1"); a tree
        whose first range starts late leaves the leading pages None."""
        from documents import ENGINES_CORPUS, generate_pdf_pages

        two_page = ENGINES_CORPUS["pdf_two_page"]
        assert pdf_page_labels(data=two_page) == [None, None]
        # length is always the page count
        assert len(pdf_page_labels(data=generate_pdf_pages(5))) == 5

    def test_length_is_the_page_count_and_zero_pages_is_empty(self) -> None:
        """The length law on several fixtures, and the zero-page shape
        answers [] (a count, not an error)."""
        from documents import ENGINES_CORPUS, generate_pdf_zero_pages

        report = pdf_page_labels(data=ENGINES_CORPUS["pdf_two_page"])
        assert len(report) == pdf_page_count(data=ENGINES_CORPUS["pdf_two_page"])
        assert pdf_page_labels(data=generate_pdf_zero_pages()) == []

    def test_the_encrypted_door_governs_labels_too(self) -> None:
        """A user-locked document raises the door error (never
        ciphertext labels — the extractor engine-side is not auth-gated,
        so open() is the labels' only gate), and an owner-password-only
        document reads its DECRYPTED labels with the empty password.
        The writer must CLONE the catalog (``clone_from=``) for the
        /PageLabels tree to survive the encrypt — ``append`` drops it
        (measured: the appended file honestly answers all-None, a
        tree-less document's true answer)."""
        import io

        from pypdf import PdfReader, PdfWriter

        from documents import generate_pdf_page_labels

        locked = encrypted_pdf()
        with pytest.raises(ValueError, match="encrypted and requires a password"):
            pdf_page_labels(data=locked)
        with pytest.raises(ValueError, match="did not unlock"):
            pdf_page_labels(data=locked, password="not-the-password")
        # owner-only: the labels come through decrypted
        source = io.BytesIO(generate_pdf_page_labels())
        writer = PdfWriter(clone_from=PdfReader(source))
        writer.encrypt(user_password="", owner_password="owner", algorithm="RC4-128")
        out = io.BytesIO()
        writer.write(out)
        labels = pdf_page_labels(data=out.getvalue())
        assert labels == ["iii", "iv", "v", "A-1", "A-2", "cover"]

    def test_the_bounded_label_law(self) -> None:
        """A roman render past the 4 KiB label bound bounds OUT to None
        per page — never a truncated numeral (a truncated roman numeral
        is a wrong label), never the multi-million-char build. The
        pre-fix render was linear in the value (one 'm' per thousand):
        this same legal /St 4294967294 materialized 4,294,967 chars PER
        PAGE, for every page (858,994,700 total chars, 1.67 GiB RSS at
        200 pages — the VmHWM-guarded subprocess cell in
        test_documents_hardening.py pins the resource half; this pin is
        the output half). Decimal and alpha at the same value render
        fine (O(log n) — never reach the bound); a roman value whose
        run fits the bound renders in full (4000 is 'mmmm')."""
        from documents import generate_pdf_page_labels_value

        hostile = generate_pdf_page_labels_value(3, "<< /S /r /St 4294967294 >>")
        assert pdf_page_labels(data=hostile) == [None, None, None]
        # the same value under decimal: 10 chars, exact through u32::MAX
        decimal = generate_pdf_page_labels_value(3, "<< /S /D /St 4294967294 >>")
        assert pdf_page_labels(data=decimal) == [
            "4294967294",
            "4294967295",
            "4294967296",
        ]
        # /St 20000000 under roman: a 20,000-char run per page, the
        # timing/space cell's value — bounded out.
        mid = generate_pdf_page_labels_value(2, "<< /S /r /St 20000000 >>")
        assert pdf_page_labels(data=mid) == [None, None]
        # under the bound: exact
        small = generate_pdf_page_labels_value(1, "<< /S /r /St 4000 >>")
        assert pdf_page_labels(data=small) == ["mmmm"]

    def test_the_multibyte_prefix_bounds_out_at_4096_scalars(self) -> None:
        """The prefix half of the bounded-label law, on an exact boundary:
        4,096 scalars of "é" (8 KiB of UTF-8) is a declared label in full,
        4,097 scalars answers None for every covered page rather than
        re-emitting the prefix per page, and the prefix shares the bound
        with the number render that follows it."""
        from documents import generate_pdf_page_labels_value

        full = _utf16be_prefix("é", 4096)
        assert pdf_page_labels(data=generate_pdf_page_labels_value(2, f"<< /P {full} >>")) == [
            "é" * 4096
        ] * 2
        over = _utf16be_prefix("é", 4097)
        assert pdf_page_labels(data=generate_pdf_page_labels_value(2, f"<< /P {over} >>")) == [
            None,
            None,
        ]
        fitting = _utf16be_prefix("é", 4095)
        assert pdf_page_labels(
            data=generate_pdf_page_labels_value(1, f"<< /S /D /P {fitting} >>")
        ) == ["é" * 4095 + "1"]
        assert pdf_page_labels(
            data=generate_pdf_page_labels_value(1, f"<< /S /D /P {full} >>")
        ) == [None]

    def test_the_total_label_output_ceiling_fails_closed(self) -> None:
        """The document-wide ceiling, on an exact boundary: 2,048 pages of
        one 4,096-scalar ``é`` prefix are exactly 16 MiB of UTF-8 and come
        back whole; one more byte (a final one-char page) raises ValueError
        instead of returning a partial list. The multibyte prefix prevents
        scalar accounting from masquerading as the required byte ceiling."""
        from documents import generate_pdf_page_labels_nums

        prefix = "é" * 4096
        encoded_prefix = _utf16be_prefix("é", 4096)
        label_count = 2048
        exact = generate_pdf_page_labels_nums(
            label_count, f"0 << /P {encoded_prefix} >>"
        )
        labels = pdf_page_labels(data=exact)
        assert len(labels) == label_count
        assert len(labels) * len(prefix.encode()) == 16 * 1024 * 1024
        assert all(label == prefix for label in labels)
        over = generate_pdf_page_labels_nums(
            label_count + 1,
            f"0 << /P {encoded_prefix} >> {label_count} << /P (b) >>",
        )
        with pytest.raises(ValueError, match="16777216"):
            pdf_page_labels(data=over)

    def test_a_legal_nesting_flood_leaves_exactly_16_mib_of_labels_whole(
        self, tmp_path: Path
    ) -> None:
        """The pre-scan's nesting bound and the label ceiling compose: the
        deepest legal ``<<]`` flood leaves a document whose 16 MiB of labels is
        served whole on both lanes, and ``pdf_classify`` answers the same page
        count through the same pre-scan — neither bound misfires on the
        other's input. The unflooded boundary is
        ``test_the_total_label_output_ceiling_fails_closed``'s pin; this cell
        proves the flood and the ``path=`` lane leave it unchanged."""
        data = _label_ceiling_document(
            _LABEL_CEILING_PAGES, one_past=False, flood=_LEGAL_DICT_FLOOD
        )
        path = tmp_path / "labels_exact.pdf"
        path.write_bytes(data)
        labels = pdf_page_labels(data=data)
        assert pdf_page_labels(path=str(path)) == labels
        assert len(labels) * len(_LABEL_CEILING_PREFIX.encode()) == 16 * 1024 * 1024
        assert all(label == _LABEL_CEILING_PREFIX for label in labels)
        assert pdf_classify(data=data).page_count == _LABEL_CEILING_PAGES
        assert pdf_classify(path=str(path)).page_count == _LABEL_CEILING_PAGES

    def test_one_byte_past_the_label_ceiling_refuses_identically_on_both_lanes(
        self, tmp_path: Path
    ) -> None:
        """One page-character past 16 MiB fails closed with the ceiling named,
        identically by ``path=`` and ``data=``; classification has no label
        tree to render and still answers the same document. The unflooded
        refusal is ``test_the_total_label_output_ceiling_fails_closed``'s pin;
        this cell proves the legal flood cannot mask it on either lane."""
        data = _label_ceiling_document(
            _LABEL_CEILING_PAGES + 1, one_past=True, flood=_LEGAL_DICT_FLOOD
        )
        path = tmp_path / "labels_over.pdf"
        path.write_bytes(data)
        with pytest.raises(ValueError, match="16777216") as from_data:
            pdf_page_labels(data=data)
        with pytest.raises(ValueError, match="16777216") as from_path:
            pdf_page_labels(path=str(path))
        assert str(from_data.value) == str(from_path.value)
        assert pdf_classify(data=data).page_count == _LABEL_CEILING_PAGES + 1

    def test_a_flood_past_the_nesting_ceiling_refuses_before_the_label_ceiling(
        self, tmp_path: Path
    ) -> None:
        """A flood one level past the pre-scan's ceiling refuses with the
        nesting error on both entry points and both lanes, so the label
        ceiling is never reached and the pre-scan never lets the over-cap
        tree through to be reported as the wrong failure."""
        data = _label_ceiling_document(
            _LABEL_CEILING_PAGES + 1, one_past=True, flood=_OVER_DICT_FLOOD
        )
        path = tmp_path / "labels_nested.pdf"
        path.write_bytes(data)
        with pytest.raises(ValueError, match="nests arrays/dictionaries") as from_data:
            pdf_page_labels(data=data)
        with pytest.raises(ValueError, match="nests arrays/dictionaries") as from_path:
            pdf_page_labels(path=str(path))
        assert str(from_data.value) == str(from_path.value)
        with pytest.raises(ValueError, match="nests arrays/dictionaries"):
            pdf_classify(data=data)
        with pytest.raises(ValueError, match="nests arrays/dictionaries"):
            pdf_classify(path=str(path))

    def test_shared_prefix_references_fail_closed_before_extraction(self) -> None:
        """One indirect ``/P`` dictionary referenced from many sorted
        ``/Nums`` keys is decoded into a fresh owned prefix per reference,
        so the per-label and total-output bounds alone cannot stop a
        one-page file retaining copies. The extraction ceiling raises
        ValueError naming the ceiling instead of masking to ``None``; one
        reference fewer stays at or under it, and the oversized prefix then
        bounds out per page."""
        from documents import generate_pdf_page_labels_shared_prefix

        prefix_chars = 32 * 1024
        ceiling = 16 * 1024 * 1024
        cases = (
            (_utf16be_prefix("a", prefix_chars), 3 * prefix_chars),
            (
                # Half PDFDocEncoding 0x80 (U+2022, three UTF-8 bytes),
                # half ASCII: 32 KiB raw charges as exactly 64 KiB decoded.
                "<" + "80" * (prefix_chars // 2) + "61" * (prefix_chars // 2) + ">",
                2 * prefix_chars,
            ),
        )
        for prefix, decoded_per_prefix in cases:
            references = ceiling // decoded_per_prefix + 1
            with pytest.raises(ValueError, match="16777216"):
                pdf_page_labels(
                    data=generate_pdf_page_labels_shared_prefix(1, prefix, references)
                )
            # The PDFDocEncoding control is exactly at the ceiling.
            assert pdf_page_labels(
                data=generate_pdf_page_labels_shared_prefix(1, prefix, references - 1)
            ) == [None]

    def test_a_duplicate_start_page_resolves_to_the_last_range(self) -> None:
        """Two ranges sharing a start page resolve to the last in traversal
        order, and the range after them takes over at its own start page."""
        from documents import generate_pdf_page_labels_nums

        data = generate_pdf_page_labels_nums(
            3, "0 << /S /D /P (first) >> 0 << /S /D /P (second) >> 2 << /P (tail) >>"
        )
        assert pdf_page_labels(data=data) == ["second1", "second2", "tail"]

    def test_many_pages_and_ranges_complete_cleanly(self) -> None:
        """One range per page over a 2,048-page document — the shape that
        turned the covering lookup into a per-page reverse scan — answers
        every page from its own range."""
        from documents import generate_pdf_page_labels_nums

        count = 2048
        nums = " ".join(f"{page} << /S /D /St {page + 1} /P (p{page}-) >>" for page in range(count))
        labels = pdf_page_labels(data=generate_pdf_page_labels_nums(count, nums))
        assert labels == [f"p{page}-{page + 1}" for page in range(count)]


class TestPdfClassificationRepr:
    """``PdfClassification.__repr__`` is a bounded shape preview: byte-
    identical on small documents, capped with exact remainder counts on large
    ones, and built from the native preview rather than the full-list
    getters (a 50k-page document must not materialize two lists to print
    itself)."""

    def test_small_classifications_repr_byte_identically(self) -> None:
        """The pre-existing spellings survive exactly: the Python ``PageKind``
        member repr, the empty OCR list, and the zero-page shape."""
        assert repr(pdf_classify(data=generate_pdf_mixed())) == (
            "PdfClassification(page_count=2, page_kinds=[<PageKind.TEXT: 'text'>, "
            "<PageKind.SCANNED: 'scanned'>], pages_needing_ocr=[1])"
        )
        assert repr(pdf_classify(data=generate_pdf_blank())) == (
            "PdfClassification(page_count=1, page_kinds=[<PageKind.EMPTY: 'empty'>], "
            "pages_needing_ocr=[])"
        )
        assert repr(pdf_classify(data=generate_pdf_zero_pages())) == (
            "PdfClassification(page_count=0, page_kinds=[], pages_needing_ocr=[])"
        )

    def test_large_classifications_cap_both_lists_with_exact_remainders(self) -> None:
        """Past three entries each list closes with ``… N more`` where N is
        exactly the entries not shown."""
        empty_pages = pdf_classify(data=generate_pdf_pages(6))
        assert len(empty_pages.page_kinds) == 6
        assert repr(empty_pages) == (
            "PdfClassification(page_count=6, page_kinds=[<PageKind.EMPTY: 'empty'>, "
            "<PageKind.EMPTY: 'empty'>, <PageKind.EMPTY: 'empty'>, … 3 more], "
            "pages_needing_ocr=[])"
        )

        scanned = pdf_classify(data=generate_pdf_scanned_pages(5))
        assert scanned.pages_needing_ocr == [0, 1, 2, 3, 4]
        assert repr(scanned) == (
            "PdfClassification(page_count=5, page_kinds=[<PageKind.SCANNED: 'scanned'>, "
            "<PageKind.SCANNED: 'scanned'>, <PageKind.SCANNED: 'scanned'>, … 2 more], "
            "pages_needing_ocr=[0, 1, 2, … 2 more])"
        )

    def test_repr_reads_the_bounded_preview_not_the_full_list_getters(self) -> None:
        """Any full-list access during ``repr`` fails the test: the wrapper
        stands in for the native classification and refuses ``page_kinds``,
        ``pages_needing_ocr``, and ``pages``, so a repr that materialized any
        of them is caught even though the lists are small enough to succeed."""
        from tors_documents import PdfClassification

        class _FullListGuard:
            """Forwards everything but the three full-list getters."""

            def __init__(self, inner: object) -> None:
                self._inner = inner

            def __getattr__(self, name: str) -> object:
                if name in ("page_kinds", "pages_needing_ocr", "pages"):
                    raise AssertionError(f"repr read the full {name} list")
                return getattr(self._inner, name)

        real = pdf_classify(data=generate_pdf_scanned_pages(5))
        guarded = PdfClassification(_FullListGuard(real._inner))
        assert repr(guarded) == repr(real)

    def test_a_selected_subset_reports_the_total_count_and_the_inspected_kinds(self) -> None:
        """A ``pages=`` subset is the first shape where ``page_count`` can
        exceed ``page_kinds``: the repr reports the document's total count and
        previews only the inspected pages."""
        assert repr(pdf_classify(data=generate_pdf_mixed(), pages=1)) == (
            "PdfClassification(page_count=2, page_kinds=[<PageKind.SCANNED: 'scanned'>], "
            "pages_needing_ocr=[1])"
        )


# --- the reading-order and classification option contracts ---------------------


class TestPdfTextLayoutArgumentContract:
    """The `layout=` argument's contract on `pdf_extract`/`pdf_page_text`
    (sync and `aio`): the type-vs-value taxonomy and its position ahead of
    the read and the encrypted door. The reading orders the argument selects
    are pinned by the PDF-surface suite, which owns `pdf_extract` and
    `pdf_page_text` behaviour."""

    def test_the_layout_argument_convention_matches_the_backend_and_decode_parsers(
        self,
    ) -> None:
        """The type-vs-value convention: a non-str (`None`, bool, int, bytes,
        float) is a TypeError naming `layout`; a str outside the vocabulary — the
        empty string, an unknown word, any other word — is a ValueError naming
        it; a lone surrogate is a
        ValueError naming the Unicode rule. All under the GIL, so arbitrary
        bytes carry the pin with no fixture."""
        from tors_documents import _tors_documents as native

        declared_layouts = typing.get_args(
            typing.get_type_hints(tors_documents.pdf_page_text)["layout"]
        )
        assert declared_layouts
        expected_refusal = f"layout must be one of {declared_layouts!r}, not "

        for call in (pdf_extract, pdf_page_text, native.pdf_extract, native.pdf_page_text):
            for bad in (None, True, 1, 1.5, b"raw"):
                with pytest.raises(TypeError, match="layout must be one of"):
                    call(data=b"junk bytes", layout=bad)
            for bad in ("", "nope", "blocks"):
                with pytest.raises(ValueError) as raised:
                    call(data=b"junk bytes", layout=bad)
                assert str(raised.value).startswith(expected_refusal), str(raised.value)
            with pytest.raises(ValueError, match="layout must be valid Unicode"):
                call(data=b"junk bytes", layout="\ud800")

        # The native defaults are Rust values supplied only for omitted
        # arguments; they remain the public wrappers' raw behavior.
        data = generate_pdf_layout_rail()
        assert native.pdf_page_text(data=data) == pdf_page_text(data=data)
        assert native.pdf_extract(data=data) == pdf_extract(data=data)
        # Every word the typed surface declares is accepted by the runtime.
        for layout in declared_layouts:
            assert pdf_page_text(data=data, layout=layout) == native.pdf_page_text(
                data=data, layout=layout
            )
            assert pdf_extract(data=data, layout=layout) == native.pdf_extract(
                data=data, layout=layout
            )

    def test_the_aio_spelling_refuses_the_same_layout_values(self) -> None:
        """The awaitable spelling reaches the same validator, so an unknown
        layout word is a `ValueError` naming `layout` there too
        (raised from the thread hop, not swallowed by it)."""
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        for aio_module in (payload_aio, shim_aio):
            for call in (aio_module.pdf_page_text, aio_module.pdf_extract):
                with pytest.raises(ValueError, match="layout must be one of"):
                    asyncio.run(call(data=b"junk bytes", layout="blocks"))
                with pytest.raises(TypeError, match="layout must be one of"):
                    asyncio.run(call(data=b"junk bytes", layout=None))

    def test_the_layout_is_validated_before_the_read_and_the_encryption_door(
        self,
    ) -> None:
        """An invalid `layout` is a contract failure, so it precedes the work:
        it answers for a locked document (no door-check error), for bytes that
        do not parse, and for a path that does not exist."""
        locked = encrypted_pdf()
        with pytest.raises(ValueError, match="layout must be one of"):
            pdf_extract(data=locked, layout="blocks")
        with pytest.raises(ValueError, match="layout must be one of"):
            pdf_page_text(data=locked, layout="blocks")
        with pytest.raises(ValueError, match="layout must be one of"):
            pdf_page_text(data=b"junk bytes", layout="blocks")
        with pytest.raises(ValueError, match="layout must be one of"):
            pdf_page_text("no-such-file.pdf", layout="blocks")

    def test_layout_keeps_the_family_argument_refusal_order(self) -> None:
        """The new trailing argument validates after the source, backend,
        selection, and budget contracts, not during PyO3's earlier extraction."""
        with pytest.raises(ValueError, match="either path or data"):
            pdf_extract("also-a-path.pdf", data=b"junk", layout="blocks")
        with pytest.raises(ValueError, match="cannot serve"):
            pdf_page_text(data=b"junk", backend="anydoc", layout="blocks")
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            pdf_page_text(data=b"junk", max_bytes=0, layout="blocks")

    def test_aio_carries_the_layout_through_the_thread_hop(self) -> None:
        """Both aio modules forward the option unchanged on a verified rail page
        and a verified two-column page, and the answer is the sync answer."""
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        for data in (
            generate_pdf_layout_rail(),
            generate_pdf_layout_columns(right_x=222),
        ):
            expected = pdf_page_text(data=data, layout="visual")
            assert expected != pdf_page_text(data=data)
            for aio_module in (payload_aio, shim_aio):
                assert asyncio.run(aio_module.pdf_page_text(data=data, layout="visual")) == expected
                assert (
                    asyncio.run(aio_module.pdf_extract(data=data, layout="visual"))[0] == expected
                )
                assert asyncio.run(
                    aio_module.pdf_page_text(None, data, None, "auto", None, None, "visual")
                ) == expected
                assert asyncio.run(
                    aio_module.pdf_extract(None, data, None, "auto", None, "visual")
                )[0] == expected


class TestPdfClassifyInvisibleTextFlag:
    """The `treat_invisible_text_as_scanned=` argument's contract on
    `pdf_classify` (sync and `aio`): a bool flag validated under the GIL
    before the read or the door. The verdict it rewrites is pinned by the
    classification-evidence suite, which owns the per-page answers."""

    def test_the_flag_refuses_non_bools_under_the_gil(self) -> None:
        """`True`/`False` (and the default) are accepted; every other value is
        a TypeError naming the argument, raised before the encrypted door and
        before the read."""
        from tors_documents import _tors_documents as native

        for call in (pdf_classify, native.pdf_classify):
            for bad in (None, 1, 0, "true", b"true", 1.0):
                with pytest.raises(TypeError, match="treat_invisible_text_as_scanned"):
                    call(data=b"junk bytes", treat_invisible_text_as_scanned=bad)
                with pytest.raises(TypeError, match="treat_invisible_text_as_scanned"):
                    call(data=encrypted_pdf(), treat_invisible_text_as_scanned=bad)
        data = generate_pdf_mixed()
        kept = pdf_classify(data=data)
        assert native.pdf_classify(data=data).pages == kept.pages
        assert pdf_classify(data=data, treat_invisible_text_as_scanned=False).pages == kept.pages
        promoted = pdf_classify(data=data, treat_invisible_text_as_scanned=True)
        assert promoted.page_count == kept.page_count
        assert promoted.pages == kept.pages

    def test_the_flag_keeps_the_family_argument_refusal_order(self) -> None:
        """The strict flag does not jump ahead of the source, backend, or
        budget refusals merely because PyO3 can extract arguments eagerly."""
        with pytest.raises(ValueError, match="either path or data"):
            pdf_classify(
                "also-a-path.pdf",
                data=b"junk",
                treat_invisible_text_as_scanned=None,
            )
        with pytest.raises(ValueError, match="cannot serve"):
            pdf_classify(
                data=b"junk",
                backend="anydoc",
                treat_invisible_text_as_scanned=None,
            )
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            pdf_classify(
                data=b"junk",
                max_bytes=0,
                treat_invisible_text_as_scanned=None,
            )

    def test_aio_carries_the_flag_through_the_thread_hop(self) -> None:
        """Both aio modules forward the flag unchanged, and the answer is the
        sync answer."""
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        data = generate_pdf_invisible_sidecar()
        kept = pdf_classify(data=data)
        expected = pdf_classify(data=data, treat_invisible_text_as_scanned=True)
        assert expected.pages != kept.pages, "the fixture must exercise the flag"
        assert (expected.has_text, expected.image_only) == (False, True)
        for aio_module in (payload_aio, shim_aio):
            carried = asyncio.run(
                aio_module.pdf_classify(data=data, treat_invisible_text_as_scanned=True)
            )
            assert carried.page_kinds == expected.page_kinds
            assert carried.pages == expected.pages
            assert (carried.has_text, carried.image_only) == (False, True)
            positional = asyncio.run(
                aio_module.pdf_classify(None, data, None, "auto", None, True)
            )
            assert positional.page_kinds == expected.page_kinds
            assert positional.pages == expected.pages
            with pytest.raises(TypeError, match="treat_invisible_text_as_scanned"):
                asyncio.run(
                    aio_module.pdf_classify(data=data, treat_invisible_text_as_scanned=None)
                )


class TestPdfPageSelectionAndCeilingArguments:
    """The two new PDF argument contracts: ``pages=`` on ``pdf_classify``
    (the family's existing selection vocabulary, unchanged) and ``max_pages=``
    on the three extractors (a positive page budget validated last, under the
    GIL, before any read or decryption). The behaviours those arguments select
    are pinned by the PDF-surface suite, which owns ``pdf_classify`` and the
    extraction passes."""

    def test_pdf_classify_reuses_the_family_selection_vocabulary(self) -> None:
        """Every ``pages=`` refusal on ``pdf_classify`` is the same exception
        type and byte-identical message as ``pdf_page_markdown``'s: one shared
        selector, no engine prefix."""
        blob = generate_pdf_mixed()
        for bad in ([], [99], [-1], 1.5, True, (1, 1)):
            with pytest.raises((TypeError, ValueError)) as raised:
                pdf_classify(data=blob, pages=bad)
            with pytest.raises((TypeError, ValueError)) as reference:
                pdf_page_markdown(data=blob, pages=bad)
            assert type(raised.value) is type(reference.value), bad
            assert str(raised.value) == str(reference.value), bad
            assert "Invalid PDF" not in str(raised.value), bad

    def test_max_pages_refuses_bad_values_under_the_gil(self) -> None:
        """A bool or non-int is a ``TypeError`` and a non-positive or
        oversized int a ``ValueError``, both naming ``max_pages`` and both
        raised before the bytes are parsed (junk bytes prove no read ran)."""
        for call in (pdf_extract, pdf_page_markdown, pdf_page_text):
            for bad in (True, False, 1.5, "2", b"2"):
                with pytest.raises(TypeError, match="max_pages") as raised:
                    call(data=b"junk bytes", max_pages=bad)
                _assert_untagged(raised.value)
            for bad in (0, -1):
                with pytest.raises(ValueError, match="max_pages must be positive") as raised:
                    call(data=b"junk bytes", max_pages=bad)
                _assert_untagged(raised.value)
            with pytest.raises(ValueError, match="max_pages .* is too large") as raised:
                call(data=b"junk bytes", max_pages=2**70)
            _assert_untagged(raised.value)

    def test_max_pages_is_validated_last_in_the_argument_order(self) -> None:
        """The trailing argument does not jump ahead of the source, lane,
        selection, budget, or layout contracts."""
        blob = generate_pdf_mixed()
        with pytest.raises(ValueError, match="either path or data"):
            pdf_extract("also-a-path.pdf", data=b"junk", max_pages=0)
        with pytest.raises(ValueError, match="cannot serve"):
            pdf_page_text(data=b"junk", backend="anydoc", max_pages=0)
        with pytest.raises(ValueError, match="selected no pages"):
            pdf_page_text(data=blob, pages=[], max_pages=0)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            pdf_page_text(data=blob, max_bytes=0, max_pages=0)
        with pytest.raises(ValueError, match="layout must be one of"):
            pdf_page_text(data=b"junk", layout="blocks", max_pages=0)
        with pytest.raises(TypeError, match="treat_invisible_text_as_scanned"):
            pdf_classify(
                data=b"junk",
                treat_invisible_text_as_scanned=None,
                pages=[],
            )

    def test_trailing_positional_calls_keep_their_meaning(self) -> None:
        """Both new parameters are appended: the pre-existing positional
        spellings still bind the same arguments."""
        blob = generate_pdf_mixed()
        assert pdf_extract(None, blob, None, "auto", None, "raw", 2) == pdf_extract(
            data=blob
        )
        assert pdf_page_markdown(None, blob, None, "auto", None, None, 2) == (
            pdf_page_markdown(data=blob)
        )
        assert pdf_page_text(None, blob, None, "auto", None, None, "raw", 2) == (
            pdf_page_text(data=blob)
        )
        assert (
            pdf_classify(None, blob, None, "auto", None, False, [1]).page_kinds
            == pdf_classify(data=blob, pages=[1]).page_kinds
        )


def _assert_page_limit_refusal(
    refusal: BaseException, count: int = 2, limit: int = 1
) -> None:
    """The caller ``max_pages=`` ceiling's one Python shape: a plain built-in
    ``ValueError`` (never a subclass) with the byte-pinned message for
    ``count`` against ``limit``, no engine prefix, and only
    ``.kind == "page_limit_exceeded"`` attached, so a caller tells a policy
    refusal from every other ``ValueError`` without matching text. The
    defaults are the two-page fixture with ``max_pages=1`` that most ceiling
    tests use."""
    assert type(refusal) is ValueError, refusal
    assert str(refusal) == (
        f"PDF extraction count {count} exceeds the max_pages ceiling of {limit}"
    ), refusal
    assert "Invalid PDF" not in str(refusal), refusal
    assert getattr(refusal, "kind", None) == "page_limit_exceeded", refusal
    assert vars(refusal) == {"kind": "page_limit_exceeded"}, refusal


def _assert_untagged(refusal: BaseException) -> None:
    """The refusal claims no classification: an absent ``.kind`` is the
    contract for every non-ceiling refusal (and the encryption gate's
    own ``"encrypted"`` is pinned where that lane applies)."""
    assert getattr(refusal, "kind", None) is None, refusal


class TestPdfInspectionPageCeilings:
    """The pre-inspection ``max_pages=`` ceiling on the inspection
    surfaces: ``pdf_classify`` and ``page_layout`` charge the NORMALIZED
    ``pages=`` selection, while ``page_geometry`` and ``pdf_link_uris`` have
    no ``pages=`` at all and charge the document's total page count. These
    surfaces refuse over-limit documents with the extraction family's byte-pinned
    plain ``ValueError`` carrying ``.kind == "page_limit_exceeded"``, and the
    argument itself is validated last, under
    the GIL. The damaged-first-page check below proves pre-read refusal
    behaviourally for ``pdf_classify``, ``page_layout``, and
    ``pdf_link_uris``; ``page_geometry`` deliberately converts per-page read
    errors to ``None``, so its pre-read placement is a code invariant in
    ``page_geometry_with_max_pages``."""

    @staticmethod
    def _inspection_surfaces() -> tuple[typing.Callable[..., object], ...]:
        return (
            pdf_classify,
            page_layout,
            page_geometry,
            pdf_link_uris,
            pdf_outlines,
            pdf_form_fields,
        )

    def test_the_ceiling_admits_at_and_above_the_count_and_refuses_below(self) -> None:
        """A budget at or above the count changes nothing (50,000 and 100,000
        included: the document's own cap stays the independent limit); one
        below it raises the shared message with no engine prefix."""
        blob = generate_pdf_mixed()
        classified = pdf_classify(data=blob)
        laid_out = page_layout(data=blob)
        geometry = page_geometry(data=blob)
        links = pdf_link_uris(data=blob)
        outlines = pdf_outlines(data=blob)
        forms = pdf_form_fields(data=blob)
        assert len(classified.page_kinds) == 2, "the fixture must be two pages"
        for budget in (2, 3, 50_000, 100_000):
            assert pdf_classify(data=blob, max_pages=budget).page_kinds == (
                classified.page_kinds
            )
            assert page_layout(data=blob, max_pages=budget) == laid_out
            assert page_geometry(data=blob, max_pages=budget) == geometry
            assert pdf_link_uris(data=blob, max_pages=budget) == links
            assert pdf_outlines(data=blob, max_pages=budget) == outlines
            assert pdf_form_fields(data=blob, max_pages=budget) == forms

        for call in self._inspection_surfaces():
            with pytest.raises(ValueError) as raised:
                call(data=blob, max_pages=1)
            _assert_page_limit_refusal(raised.value)

    def test_the_selection_surfaces_charge_the_normalized_selection(self) -> None:
        """Repeats and caller order collapse before the charge, so
        ``pages=[0, 0, 1]`` is two pages against a budget of two, and one
        page fits a budget of one inside a two-page document."""
        blob = generate_pdf_mixed()
        classified = pdf_classify(data=blob, pages=[0, 0, 1], max_pages=2).pages
        assert [page.page_index for page in classified] == [0, 1]
        laid_out = page_layout(data=blob, pages=[0, 0, 1], max_pages=2)
        assert [entry.page_index for entry in laid_out] == [0, 1]
        classified_one = pdf_classify(data=blob, pages=1, max_pages=1).pages
        assert [page.page_index for page in classified_one] == [1]
        laid_out_one = page_layout(data=blob, pages=1, max_pages=1)
        assert [entry.page_index for entry in laid_out_one] == [1]

        for call in (pdf_classify, page_layout):
            with pytest.raises(ValueError) as raised:
                call(data=blob, pages=[0, 0, 1], max_pages=1)
            _assert_page_limit_refusal(raised.value)

    def test_a_small_selection_on_a_large_document_charges_only_the_selection(self) -> None:
        """The selection budget stays independent of the physical page count
        on a large document; geometry, which has no selection, still charges
        that total count."""
        blob = generate_pdf_pages(1_000)
        assert pdf_page_count(data=blob) == 1_000

        classified = pdf_classify(data=blob, pages=[999], max_pages=1)
        assert classified.page_count == 1_000
        assert [page.page_index for page in classified.pages] == [999]
        laid_out = page_layout(data=blob, pages=[999], max_pages=1)
        assert [entry.page_index for entry in laid_out] == [999]

        with pytest.raises(ValueError) as raised:
            page_geometry(data=blob, max_pages=999)
        _assert_page_limit_refusal(raised.value, count=1_000, limit=999)

    def test_the_selection_refusals_precede_the_ceiling(self) -> None:
        """The ceiling is charged after the selection resolves, so an empty
        selection and an out-of-range index keep their byte-pinned messages
        rather than reporting the budget."""
        blob = generate_pdf_mixed()
        for call in (pdf_classify, page_layout):
            with pytest.raises(ValueError) as raised:
                call(data=blob, pages=[], max_pages=1)
            assert str(raised.value) == (
                "pages= selected no pages: pass None for the whole document"
            )
            _assert_untagged(raised.value)
            with pytest.raises(ValueError) as raised:
                call(data=blob, pages=[0, 2], max_pages=1)
            assert str(raised.value) == (
                "page index 2 is out of range for a 2-page document (pages= is 0-based)"
            )
            _assert_untagged(raised.value)

    def test_classify_layout_and_the_link_walk_refuse_before_the_first_page_is_read(
        self,
    ) -> None:
        """On ``pdf_classify``, ``page_layout``, and ``pdf_link_uris``, a
        damaged first page cannot mask the ceiling: the budgeted call reports
        the budget while the unbudgeted control reaches the damage, proving
        refusal runs before page reads.

        ``page_geometry`` deliberately converts per-page read errors to
        ``None`` rather than raising, so the same damaged fixture confirms
        its over-limit refusal and unbudgeted ``[None, None]`` output while
        pre-read placement itself remains a code invariant in
        ``page_geometry_with_max_pages``."""
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
                b"null",
                b"null",
            ]
        )
        assert pdf_page_count(data=blob) == 2

        for call in (pdf_classify, page_layout, pdf_link_uris):
            with pytest.raises(ValueError) as raised:
                call(data=blob, max_pages=1)
            _assert_page_limit_refusal(raised.value)
            with pytest.raises(ValueError) as raised:
                call(data=blob)
            assert str(raised.value).startswith("Invalid PDF:"), (
                f"the unbudgeted control must reach the damage: {raised.value}"
            )
            _assert_untagged(raised.value)

        with pytest.raises(ValueError) as raised:
            page_geometry(data=blob, max_pages=1)
        _assert_page_limit_refusal(raised.value)
        assert page_geometry(data=blob) == [None, None]

    def test_the_ceiling_never_masks_a_document_that_does_not_parse(self) -> None:
        """The ceiling is charged after the open, so bytes that are not a PDF
        still fail closed on the parse: a caller budget never reports a page
        count the unreadable document never declared, and that refusal stays
        untagged."""
        for data in (ENGINES_CORPUS["docx"], b"not a pdf", b"%PDF-1.4\n"):
            for call in (
                pdf_classify,
                pdf_extract,
                pdf_link_uris,
                pdf_outlines,
                pdf_form_fields,
                pdf_page_markdown,
                pdf_page_text,
                page_geometry,
                page_layout,
            ):
                with pytest.raises(ValueError) as raised:
                    call(data=data, max_pages=1)
                assert "max_pages ceiling" not in str(raised.value), raised.value
                _assert_untagged(raised.value)

    def test_a_zero_page_document_fits_every_positive_budget(self) -> None:
        empty = generate_pdf_zero_pages()
        assert pdf_classify(data=empty, max_pages=1).page_kinds == []
        assert page_layout(data=empty, max_pages=1) == []
        assert page_geometry(data=empty, max_pages=1) == []
        assert pdf_link_uris(data=empty, max_pages=1) == []
        assert pdf_outlines(data=empty, max_pages=1) == []
        assert pdf_form_fields(data=empty, max_pages=1) == []

    def test_the_path_lane_carries_the_same_classified_refusal(
        self, tmp_path: Path
    ) -> None:
        """``path=`` and ``data=`` share one open and one ceiling, so the
        direct (``pdf_classify``) and generic (``page_geometry``) path calls
        classify the refusal exactly as their in-memory twins do."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        with pytest.raises(ValueError) as raised:
            pdf_classify(path=path, max_pages=1)
        _assert_page_limit_refusal(raised.value)
        assert (
            pdf_classify(path=path, max_pages=2).page_kinds
            == pdf_classify(path=path).page_kinds
        )
        with pytest.raises(ValueError) as raised:
            page_geometry(path=path, max_pages=1)
        _assert_page_limit_refusal(raised.value)
        assert page_geometry(path=path, max_pages=2) == page_geometry(path=path)

        missing = tmp_path / "absent.pdf"
        for call in (pdf_classify, page_geometry):
            with pytest.raises(FileNotFoundError) as raised:
                call(path=missing, max_pages=1)
            _assert_untagged(raised.value)

    def test_the_input_budget_precedes_and_outranks_the_ceiling(self) -> None:
        """A real nonzero ``max_bytes=`` overflow binds before the read, so it
        reports instead of the page count and carries no classification; a
        deferred zero budget is the service's own argument refusal, also
        untagged."""
        two_page = generate_pdf_mixed()
        for call in (pdf_extract, page_geometry):
            with pytest.raises(ValueError) as raised:
                call(data=two_page, max_bytes=1, max_pages=1)
            assert "max_bytes" in str(raised.value), raised.value
            _assert_untagged(raised.value)
            with pytest.raises(ValueError, match="max_bytes must be positive") as zero:
                call(data=two_page, max_bytes=0)
            _assert_untagged(zero.value)

    def test_max_pages_refuses_bad_values_under_the_gil(self, tmp_path: Path) -> None:
        """A bool or non-int is a ``TypeError`` and a non-positive or
        oversized int a ``ValueError``, both naming ``max_pages`` and both
        raised before the bytes are parsed (junk bytes prove no read ran)."""
        for call in self._inspection_surfaces():
            for bad in (True, False, 1.5, "2", b"2"):
                with pytest.raises(TypeError, match="max_pages") as raised:
                    call(data=b"junk bytes", max_pages=bad)
                _assert_untagged(raised.value)
            for bad in (0, -1):
                with pytest.raises(ValueError, match="max_pages must be positive") as raised:
                    call(data=b"junk bytes", max_pages=bad)
                _assert_untagged(raised.value)
            with pytest.raises(ValueError, match="max_pages .* is too large") as raised:
                call(data=b"junk bytes", max_pages=2**70)
            _assert_untagged(raised.value)

        # The argument contract is checked under the GIL, ahead of the read a
        # missing path would fail: an unreadable path never masks a bad budget.
        missing = str(tmp_path / "not-there.pdf")
        for call in self._inspection_surfaces():
            with pytest.raises(ValueError, match="max_pages must be positive"):
                call(path=missing, max_pages=0)

    def test_max_pages_is_validated_after_the_other_options(self) -> None:
        """The trailing option cannot jump ahead of source, lane, flag,
        selection, or byte-budget refusals. A valid but over-limit ceiling
        also cannot mask the PDF lane's sequenced zero-byte-budget refusal."""
        blob = generate_pdf_mixed()
        for call in self._inspection_surfaces():
            with pytest.raises(ValueError, match="either path or data"):
                call("also-a-path.pdf", data=blob, max_pages=0)
            with pytest.raises(ValueError, match="cannot serve"):
                call(data=blob, backend="anydoc", max_pages=0)
            with pytest.raises(ValueError, match="max_bytes must be positive"):
                call(data=blob, max_bytes=0, max_pages=1)

        # The PDF-only family refuses a zero byte budget at the binding,
        # ahead of max_pages. The geometry surfaces defer that zero value to
        # the core, so an independently invalid max_pages reports first.
        for call in (pdf_classify, pdf_link_uris, pdf_outlines, pdf_form_fields):
            with pytest.raises(ValueError, match="max_bytes must be positive"):
                call(data=blob, max_bytes=0, max_pages=0)
        for call in (page_layout, page_geometry):
            with pytest.raises(ValueError, match="max_pages must be positive"):
                call(data=blob, max_bytes=0, max_pages=0)

        with pytest.raises(TypeError, match="treat_invisible_text_as_scanned"):
            pdf_classify(
                data=blob,
                treat_invisible_text_as_scanned=None,
                max_pages=0,
            )
        with pytest.raises(ValueError, match="selected no pages"):
            page_layout(data=blob, pages=[], max_pages=0)

    def test_the_encrypted_door_precedes_the_page_ceiling(self) -> None:
        """Opening and authenticating the PDF precedes counting its pages:
        an over-limit budget must not reveal the count of a locked document
        or replace the wrong-password error. The correct password passes the
        door, so the same budget then refuses as the caller ceiling."""
        import io

        from pypdf import PdfWriter

        writer = PdfWriter()
        writer.append(io.BytesIO(generate_pdf_mixed()))
        writer.encrypt(user_password="torque", algorithm="RC4-128")
        locked = io.BytesIO()
        writer.write(locked)
        blob = locked.getvalue()
        assert pdf_page_count(data=blob, password="torque") == 2

        for call in self._inspection_surfaces():
            with pytest.raises(ValueError, match="encrypted and requires a password") as raised:
                call(data=blob, max_pages=1)
            assert getattr(raised.value, "kind", None) == (
                "encrypted"
                if call in (pdf_classify, pdf_link_uris, pdf_outlines, pdf_form_fields)
                else None
            ), call
            with pytest.raises(ValueError, match="did not unlock") as raised:
                call(data=blob, password="not-the-password", max_pages=1)
            _assert_untagged(raised.value)

        with pytest.raises(ValueError) as raised:
            pdf_extract(data=blob, password="torque", max_pages=1)
        _assert_page_limit_refusal(raised.value)

    def test_trailing_positional_calls_keep_their_meaning(self) -> None:
        """``max_pages=`` is appended on all four surfaces, so every
        pre-existing positional spelling keeps binding the same arguments, and
        the appended slot binds ``max_pages``."""
        blob = generate_pdf_mixed()
        expected_kinds = pdf_classify(data=blob, pages=[1]).page_kinds
        assert (
            pdf_classify(None, blob, None, "auto", None, False, [1]).page_kinds
            == expected_kinds
        )
        assert (
            pdf_classify(None, blob, None, "auto", None, False, [1], 1).page_kinds
            == expected_kinds
        )
        expected_layout = page_layout(data=blob, pages=[1])
        assert page_layout(None, blob, None, None, "auto", [1], None) == expected_layout
        assert page_layout(None, blob, None, None, "auto", [1], None, 1) == expected_layout
        expected_geometry = page_geometry(data=blob)
        assert page_geometry(None, blob, None, None, "auto", None) == expected_geometry
        assert page_geometry(None, blob, None, None, "auto", None, 2) == expected_geometry
        expected_links = pdf_link_uris(data=blob)
        assert pdf_link_uris(None, blob, None, "auto", None) == expected_links
        assert pdf_link_uris(None, blob, None, "auto", None, 2) == expected_links

    def test_aio_carries_the_ceiling_through_the_thread_hop(self) -> None:
        """Both aio modules forward ``max_pages=`` on every one of the budgeted
        standalone entries: the budgeted answer equals the sync one,
        and the over-limit refusal survives the thread hop as the same plain
        ``ValueError`` carrying ``.kind == "page_limit_exceeded"``."""
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        blob = generate_pdf_mixed()
        expected_kinds = pdf_classify(data=blob).page_kinds
        expected_links = pdf_link_uris(data=blob)
        expected_outlines = pdf_outlines(data=blob)
        expected_forms = pdf_form_fields(data=blob)
        for aio_module in (payload_aio, shim_aio):
            assert (
                asyncio.run(aio_module.pdf_classify(data=blob, max_pages=2)).page_kinds
                == expected_kinds
            )
            assert len(asyncio.run(aio_module.page_layout(data=blob, max_pages=2))) == 2
            assert len(asyncio.run(aio_module.page_geometry(data=blob, max_pages=2))) == 2
            assert (
                asyncio.run(aio_module.pdf_link_uris(data=blob, max_pages=2)) == expected_links
            )
            assert (
                asyncio.run(aio_module.pdf_outlines(data=blob, max_pages=2))
                == expected_outlines
            )
            assert (
                asyncio.run(aio_module.pdf_form_fields(data=blob, max_pages=2))
                == expected_forms
            )
            assert asyncio.run(aio_module.pdf_extract(data=blob, max_pages=2))[0] == (
                pdf_extract(data=blob)[0]
            )
            assert asyncio.run(aio_module.pdf_page_markdown(data=blob, max_pages=2)) == (
                pdf_page_markdown(data=blob)
            )
            assert asyncio.run(aio_module.pdf_page_text(data=blob, max_pages=2)) == (
                pdf_page_text(data=blob)
            )
            for call in (
                aio_module.pdf_classify,
                aio_module.pdf_extract,
                aio_module.pdf_link_uris,
                aio_module.pdf_outlines,
                aio_module.pdf_form_fields,
                aio_module.pdf_page_markdown,
                aio_module.pdf_page_text,
                aio_module.page_geometry,
                aio_module.page_layout,
            ):
                with pytest.raises(ValueError) as raised:
                    asyncio.run(call(data=blob, max_pages=1))
                _assert_page_limit_refusal(raised.value)


class TestPdfColumnEvidence:
    """The column evidence as a Python value: `ColumnLayout` equality and
    repr, `PageClassification.columns` agreeing with `PageLayout.columns` for
    the same bytes, and the classification repr carrying the evidence."""

    def test_the_column_layout_is_a_structural_value_with_a_python_repr(self) -> None:
        data = generate_pdf_layout_columns()
        columns = page_layout(data=data)[0].columns
        assert columns is not None
        same = page_layout(data=data)[0].columns
        assert columns == same
        assert columns != page_layout(data=generate_pdf_layout_rail())[0].columns
        # The Python shape: named fields in declaration order, the gutter as a
        # tuple (never Rust's `Some(…)`), never the struct debug spelling.
        columns_repr = repr(columns)
        assert columns_repr.startswith("ColumnLayout(column_count=2, gutter=(")
        assert "Some(" not in columns_repr, columns_repr
        assert columns_repr.index("left_line_count=") < columns_repr.index("right_line_count=")
        assert columns_repr.index("vertical_overlap_ratio=") < columns_repr.index("crossing_ratio=")
        assert columns_repr.endswith(")")

    def test_classification_and_layout_report_the_same_column_evidence(self) -> None:
        """One detector, one verdict: the classification's evidence for a page
        equals the layout probe's over verified prose, tables, stacked bands, and
        rotated reading frames, and over the pages the detector declines (both
        `None`), through the sync calls and both async modules. The classification
        repr carries that same `ColumnLayout` shape."""
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        for data in (
            generate_pdf_layout_columns(),
            generate_pdf_layout_rail(),
            generate_pdf_layout_bullets(),
            generate_pdf_layout_grid(),
            generate_pdf_layout_wrapped_table(),
            generate_pdf_layout_wrapped_table(sideways=True, rotate=90),
            generate_pdf_layout_stacked_tables(),
            generate_pdf_layout_prose_and_table(),
            generate_pdf_layout_title_beside_sideways_table(),
            generate_pdf_layout_margin_stamp_beside_prose(),
            generate_pdf_layout_columns(right_rows=5, rotate=180),
            generate_pdf_layout_sideways_columns(rotate=90),
            generate_pdf_layout_sideways_columns(),
            generate_pdf_layout_wide_schedule(columns=17),
        ):
            classified = pdf_classify(data=data)
            laid_out = page_layout(data=data)
            assert classified.pages[0].columns == laid_out[0].columns
            for aio_module in (payload_aio, shim_aio):
                async_classified = asyncio.run(aio_module.pdf_classify(data=data))
                assert async_classified.pages[0].columns == classified.pages[0].columns
                assert asyncio.run(aio_module.page_layout(data=data)) == laid_out

        data = generate_pdf_layout_columns()
        classified = pdf_classify(data=data).pages[0]
        assert classified.columns is not None
        assert repr(classified.columns) == repr(page_layout(data=data)[0].columns)
        assert "columns=ColumnLayout(column_count=2" in repr(classified), repr(classified)

        # A page the classifier cannot lay out says so in the same repr slot.
        (blank_page,) = pdf_classify(data=generate_pdf_blank()).pages
        assert blank_page.columns is None
        assert repr(blank_page).endswith("columns=None)"), repr(blank_page)

    def test_non_pdf_rows_report_no_text_layout_evidence(self) -> None:
        """The evidence is text layout, so an office row answers `None` for
        both fields: the absence of a text surface is stated, never fabricated
        as a single column."""
        (office,) = page_layout(data=generate_docx_pgsz())
        assert office.format == "docx"
        assert office.columns is None
        assert office.visual_order is None


# --- the reusable PdfDocument handle (sync and aio) -------------------------------


def _handle_option_parity_cases() -> tuple[
    tuple[str, dict[str, object], typing.Callable[..., object]], ...
]:
    """Non-default options whose handle and standalone answers must agree."""
    return (
        ("extract", {"layout": "paragraphs", "max_pages": 2}, pdf_extract),
        ("page_markdown", {"pages": (1, 2), "max_pages": 1}, pdf_page_markdown),
        (
            "page_text",
            {"pages": [1], "layout": "visual", "max_pages": 1},
            pdf_page_text,
        ),
        ("to_markdown", {"pages": 1}, to_markdown),
        ("to_text", {"pages": 1}, to_text),
        ("page_geometry", {"max_pages": 2}, page_geometry),
        ("page_layout", {"pages": 1, "max_pages": 1}, page_layout),
        ("page_tables", {"pages": 1}, page_tables),
        ("page_text_chars", {"pages": 1}, page_text_chars),
        ("link_uris", {"max_pages": 2}, pdf_link_uris),
        ("outlines", {"max_pages": 2}, pdf_outlines),
        ("form_fields", {"max_pages": 2}, pdf_form_fields),
    )


def _handle_page_budget_refusal_cases() -> tuple[
    tuple[str, dict[str, object], typing.Callable[..., object]], ...
]:
    """A two-page document must exceed each handle method's one-page budget."""
    return (
        ("classify", {"max_pages": 1}, pdf_classify),
        ("extract", {"max_pages": 1}, pdf_extract),
        ("page_markdown", {"max_pages": 1}, pdf_page_markdown),
        ("page_text", {"max_pages": 1}, pdf_page_text),
        ("page_geometry", {"max_pages": 1}, page_geometry),
        ("page_layout", {"max_pages": 1}, page_layout),
        ("link_uris", {"max_pages": 1}, pdf_link_uris),
        ("outlines", {"max_pages": 1}, pdf_outlines),
        ("form_fields", {"max_pages": 1}, pdf_form_fields),
    )


class _PauseIndex:
    """Page index whose ``__index__`` pauses a read after ``PdfDocument`` has
    cloned its handle ``Arc`` and released the state mutex, before the detached
    engine call starts."""

    def __init__(self, entered: threading.Event, allow_finish: threading.Event) -> None:
        self._entered = entered
        self._allow_finish = allow_finish

    def __index__(self) -> int:
        self._entered.set()
        assert self._allow_finish.wait(timeout=5.0), "timed out waiting for close"
        return 0


class TestPdfDocumentHandle:
    """The reusable handle's contract: one open serves every read, each read
    is byte-identical to its standalone twin, close is idempotent and every
    post-close read raises the exact message, and the source/password/backend
    validation is the standalone family's."""

    def test_a_multi_page_flow_keeps_later_page_order_on_every_read(self) -> None:
        """The engine's running-chrome heuristic stamps each repeated page's
        first paragraph as pagination chrome; every text read of the same bytes
        still gives later pages in document order, on the standalone pair and on
        the handle, and the classification keeps each page's single-column
        evidence."""
        for page_count in (2, 3):
            data = generate_pdf_layout_paragraph_flow(page_count)
            expected = [pdf_paragraph_flow_page_text(page) for page in range(page_count)]
            with PdfDocument.open(data=data) as doc:
                for layout in ("visual", "paragraphs"):
                    assert pdf_page_text(data=data, layout=layout) == expected, layout
                    assert pdf_extract(data=data, layout=layout)[0] == expected, layout
                    assert doc.page_text(layout=layout) == expected, layout
                    assert doc.extract(layout=layout)[0] == expected, layout
                    selected = expected[1:2]
                    assert (
                        pdf_page_text(
                            data=data, pages=[1], layout=layout, max_pages=1
                        )
                        == selected
                    ), layout
                    assert doc.page_text(pages=[1], layout=layout, max_pages=1) == selected
                assert doc.page_layout() == page_layout(data=data)
                classifications = (pdf_classify(data=data), doc.classify())
            for classification in classifications:
                columns = [entry.columns for entry in classification.pages]
                assert len(columns) == page_count
                assert all(
                    found is not None and found.column_count == 1 for found in columns
                ), columns

    def test_every_read_matches_its_standalone_twin(self) -> None:
        """One open, then every read: the cached count and security snapshot
        plus all fifteen engine-backed answers equal the standalone calls on
        the same bytes, so the handle cannot drift from the one-shot
        surfaces."""
        raw = generate_pdf_two_page()
        with PdfDocument.open(data=raw) as doc:
            assert doc.closed is False
            assert doc.page_count == pdf_page_count(data=raw) == 2
            assert doc.security() == pdf_security(data=raw)
            assert doc.extract() == pdf_extract(data=raw)
            assert doc.link_uris() == pdf_link_uris(data=raw)
            assert doc.page_labels() == pdf_page_labels(data=raw)
            assert doc.outlines() == pdf_outlines(data=raw)
            assert doc.form_fields() == pdf_form_fields(data=raw)
            assert doc.page_markdown() == pdf_page_markdown(data=raw)
            assert doc.page_text() == pdf_page_text(data=raw)
            assert doc.to_markdown() == to_markdown(data=raw)[1]
            assert doc.to_text() == to_text(data=raw)[1]
            assert doc.page_geometry() == page_geometry(data=raw)
            assert doc.page_layout() == page_layout(data=raw)
            assert doc.page_tables() == page_tables(data=raw)
            assert doc.page_images() == page_images(data=raw)
            assert doc.page_text_chars() == page_text_chars(data=raw)

            classification = doc.classify()
            standalone = pdf_classify(data=raw)
            assert classification.page_count == standalone.page_count
            assert classification.page_kinds == standalone.page_kinds
            assert classification.pages_needing_ocr == standalone.pages_needing_ocr
            assert classification.pages == standalone.pages

    def test_unlocked_handle_serves_every_read_from_the_open_security_state(self) -> None:
        """Every operation on a password-opened handle matches its standalone
        call with the same password, so no read loses the unlocked state."""
        locked = encrypted_pdf()
        credentials = {"data": locked, "password": "torque"}
        with PdfDocument.open(**credentials) as doc:
            calls = (
                (doc.extract, lambda: pdf_extract(**credentials)),
                (doc.link_uris, lambda: pdf_link_uris(**credentials)),
                (doc.outlines, lambda: pdf_outlines(**credentials)),
                (doc.form_fields, lambda: pdf_form_fields(**credentials)),
                (doc.page_labels, lambda: pdf_page_labels(**credentials)),
                (doc.page_markdown, lambda: pdf_page_markdown(**credentials)),
                (doc.page_text, lambda: pdf_page_text(**credentials)),
                (doc.to_markdown, lambda: to_markdown(**credentials)[1]),
                (doc.to_text, lambda: to_text(**credentials)[1]),
                (doc.page_geometry, lambda: page_geometry(**credentials)),
                (doc.page_layout, lambda: page_layout(**credentials)),
                (doc.page_tables, lambda: page_tables(**credentials)),
                (doc.page_images, lambda: page_images(**credentials)),
                (doc.page_text_chars, lambda: page_text_chars(**credentials)),
            )
            for actual, expected in calls:
                assert actual() == expected()

            classified = doc.classify()
            expected_classification = pdf_classify(**credentials)
            assert classified.pages == expected_classification.pages
            assert classified.page_kinds == expected_classification.page_kinds
            assert classified.pages_needing_ocr == expected_classification.pages_needing_ocr

    def test_every_handle_option_reaches_its_standalone_counterpart(self) -> None:
        """The complete option surface, including the flags and budgets absent
        from the default parity sweep, is forwarded without being dropped or
        reordered."""
        raw = generate_pdf_two_page()
        with PdfDocument.open(data=raw, backend="oxide") as doc:
            for method, options, standalone in _handle_option_parity_cases():
                expected = standalone(data=raw, **options)
                if method in ("to_markdown", "to_text"):
                    expected = expected[1]
                assert getattr(doc, method)(**options) == expected, method

        columns = generate_pdf_layout_columns()
        with PdfDocument.open(data=columns) as doc:
            raw_extract = doc.extract(layout="raw")
            visual_extract = doc.extract(layout="visual")
            assert visual_extract == pdf_extract(data=columns, layout="visual")
            assert visual_extract[0] != raw_extract[0]
            raw_text = doc.page_text(layout="raw")
            visual_text = doc.page_text(layout="visual")
            assert visual_text == pdf_page_text(data=columns, layout="visual")
            assert visual_text != raw_text

        article = generate_pdf_layout_article()
        with PdfDocument.open(data=article) as doc:
            article_raw = doc.extract(layout="raw")
            article_visual = doc.extract(layout="visual")
            article_paragraphs = doc.extract(layout="paragraphs")
            assert article_paragraphs == pdf_extract(data=article, layout="paragraphs")
            assert article_paragraphs[0] != article_raw[0]
            assert article_paragraphs[0] != article_visual[0]
            article_text_paragraphs = doc.page_text(layout="paragraphs")
            assert article_text_paragraphs == pdf_page_text(data=article, layout="paragraphs")
            assert article_text_paragraphs != doc.page_text(layout="raw")
            assert article_text_paragraphs != doc.page_text(layout="visual")

        sidecar = generate_pdf_invisible_sidecar()
        with PdfDocument.open(data=sidecar) as doc:
            classified = doc.classify(
                treat_invisible_text_as_scanned=True, pages=0, max_pages=1
            )
            expected = pdf_classify(
                data=sidecar,
                treat_invisible_text_as_scanned=True,
                pages=0,
                max_pages=1,
            )
            assert classified.pages == expected.pages
            assert classified.page_kinds != pdf_classify(data=sidecar).page_kinds

        scanned = generate_pdf_scanned_pages(1)
        with PdfDocument.open(data=scanned) as doc:
            images = doc.page_images(pages=0, decode="pixels", max_image_bytes=4096)
            assert images == page_images(
                data=scanned, pages=0, decode="pixels", max_image_bytes=4096
            )
            assert images[0].images[0].data.kind == "raw"

            limited = doc.page_images(pages=0, decode="pixels", max_image_bytes=1)
            assert limited == page_images(
                data=scanned, pages=0, decode="pixels", max_image_bytes=1
            )
            assert limited[0].images[0].data.kind == "error"
            assert limited[0].images[0].data.error_kind == "size_cap"

    def test_one_handle_serves_concurrent_engine_reads(self) -> None:
        """Independent callers can share the frozen handle: concurrent text,
        layout, and image reads over the same engine document return the same
        values as sequential reads, with per-call form state kept isolated."""
        raw = generate_pdf_mixed()
        with PdfDocument.open(data=raw) as doc:
            calls = {
                "page_text": doc.page_text,
                "page_markdown": doc.page_markdown,
                "page_layout": doc.page_layout,
                "page_images": lambda: doc.page_images(decode="pixels"),
            }
            expected = {name: call() for name, call in calls.items()}
            with ThreadPoolExecutor(max_workers=4) as pool:
                pending = [
                    (name, pool.submit(call))
                    for name, call in calls.items()
                    for _ in range(4)
                ]
                for name, future in pending:
                    assert future.result() == expected[name]

    def test_one_handle_serves_concurrent_structure_reads(self) -> None:
        raw = _assembled_inspection_pdf()
        with PdfDocument.open(data=raw) as doc:
            calls = {"outlines": doc.outlines, "form_fields": doc.form_fields}
            expected = {name: call() for name, call in calls.items()}
            assert expected["outlines"] and expected["form_fields"]

            with ThreadPoolExecutor(max_workers=4) as pool:
                pending = [
                    (name, pool.submit(call))
                    for name, call in calls.items()
                    for _ in range(4)
                ]
                for name, future in pending:
                    assert future.result() == expected[name]

    def test_the_handle_applies_the_standalone_option_contract(self) -> None:
        """``pages=`` normalizes into document order and ``max_pages=``
        refuses before the first page, exactly as the standalone lanes do."""
        raw = generate_pdf_two_page()
        with PdfDocument.open(data=raw) as doc:
            assert doc.page_markdown(pages=[1, 0, 1]) == pdf_page_markdown(
                data=raw, pages=[1, 0, 1]
            )
            assert doc.page_text(layout="visual") == pdf_page_text(
                data=raw, layout="visual"
            )
            assert doc.page_layout(pages=[1]) == page_layout(data=raw, pages=[1])
            for method, options, standalone in _handle_page_budget_refusal_cases():
                with pytest.raises(ValueError) as raised:
                    getattr(doc, method)(**options)
                with pytest.raises(ValueError) as expected:
                    standalone(data=raw, **options)
                assert str(raised.value) == str(expected.value), method
                _assert_page_limit_refusal(raised.value)
            with pytest.raises(ValueError) as out_of_range:
                doc.page_text(pages=[2])
            assert str(out_of_range.value) == (
                "page index 2 is out of range for a 2-page document (pages= is 0-based)"
            )
            _assert_untagged(out_of_range.value)

            # An invalid budget is the argument contract's untagged refusal,
            # never the ceiling's classification.
            for bad, error in (
                (True, TypeError),
                (False, TypeError),
                (1.5, TypeError),
                ("2", TypeError),
                (b"2", TypeError),
                (0, ValueError),
                (-1, ValueError),
                (2**70, ValueError),
            ):
                with pytest.raises(error, match="max_pages") as bad_budget:
                    doc.extract(max_pages=bad)
                _assert_untagged(bad_budget.value)
            with pytest.raises(ValueError, match="selected no pages") as empty:
                doc.page_text(pages=[], max_pages=1)
            _assert_untagged(empty.value)
            with pytest.raises(ValueError, match="out of range") as selected:
                doc.page_markdown(pages=[0, 2], max_pages=1)
            _assert_untagged(selected.value)

            # The ceiling charges the NORMALIZED selection, so repeats and
            # caller order collapse before the charge on every selection read.
            for method in ("classify", "page_layout", "page_markdown", "page_text"):
                with pytest.raises(ValueError) as deduped:
                    getattr(doc, method)(pages=[0, 0, 1], max_pages=1)
                _assert_page_limit_refusal(deduped.value)

    def test_layout_char_and_table_reads_match_the_standalone_entries(self) -> None:
        """The layout, char, and table reads on a content-bearing fixture are
        the standalone calls' entries, not empty stand-ins: the two-column
        evidence and the ruled tables come back through the handle."""
        columns = generate_pdf_layout_columns()
        with PdfDocument.open(data=columns) as doc:
            layout = doc.page_layout()
            assert layout == page_layout(data=columns)
            assert layout[0].columns is not None
            assert doc.page_text_chars() == page_text_chars(data=columns)

        ruled = generate_pdf_table_ruled()
        with PdfDocument.open(data=ruled) as doc:
            tables = doc.page_tables()
            assert tables == page_tables(data=ruled)
            assert tables[0].tables

    def test_close_is_idempotent_and_every_read_refuses_after_it(self) -> None:
        """``closed`` stays readable, ``close`` is a no-op the second time,
        and every cached or engine-backed read raises the exact message."""
        doc = PdfDocument.open(data=generate_pdf_two_page())
        assert doc.closed is False
        doc.close()
        assert doc.closed is True
        doc.close()
        assert doc.closed is True

        for read in (
            "classify",
            "extract",
            "link_uris",
            "outlines",
            "form_fields",
            "page_labels",
            "page_markdown",
            "page_text",
            "to_markdown",
            "to_text",
            "page_geometry",
            "page_layout",
            "page_tables",
            "page_images",
            "page_text_chars",
            "security",
        ):
            with pytest.raises(ValueError) as raised:
                getattr(doc, read)()
            assert type(raised.value) is ValueError, read
            assert str(raised.value) == "PdfDocument is closed", read
            assert getattr(raised.value, "kind", None) is None, read

        with pytest.raises(ValueError) as cached:
            _ = doc.page_count
        assert type(cached.value) is ValueError
        assert str(cached.value) == "PdfDocument is closed"
        assert getattr(cached.value, "kind", None) is None

        # A budgeted read after close is the lifecycle refusal, not the
        # ceiling: closed precedes every option.
        with pytest.raises(ValueError) as closed_budget:
            doc.extract(max_pages=1)
        assert str(closed_budget.value) == "PdfDocument is closed"
        _assert_untagged(closed_budget.value)

        with pytest.raises(ValueError) as entered:
            doc.__enter__()
        assert str(entered.value) == "PdfDocument is closed"

    def test_close_during_in_flight_read_finishes_active_call_and_refuses_new_ones(self) -> None:
        """Closing a handle while a read is already in flight lets that read
        finish on its cloned handle while immediately refusing new calls."""
        raw = generate_pdf_two_page()
        expected = pdf_page_text(data=raw, pages=[0])
        entered = threading.Event()
        allow_finish = threading.Event()
        doc = PdfDocument.open(data=raw)

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                doc.page_text,
                pages=typing.cast(list[int], [_PauseIndex(entered, allow_finish)]),
            )
            try:
                assert entered.wait(timeout=5.0), "worker did not reach page parsing"
                doc.close()
                assert doc.closed is True
                with pytest.raises(ValueError, match="PdfDocument is closed"):
                    doc.page_text()
            finally:
                allow_finish.set()
            assert future.result(timeout=5.0) == expected

    def test_the_context_manager_returns_the_document_and_closes_on_exit(self) -> None:
        """``__exit__`` closes and returns ``None``; the body sees the same
        object ``open`` returned and an open document."""
        doc = PdfDocument.open(data=generate_pdf_two_page())
        with doc as entered:
            assert entered is doc
            assert doc.closed is False
            assert doc.page_count == 2
        assert doc.closed is True
        assert doc.__exit__(None, None, None) is None

    def test_the_context_manager_closes_and_propagates_a_body_exception(self) -> None:
        """``__exit__`` returns ``None``, so a body exception still propagates,
        and the document is closed on that path too."""
        doc = PdfDocument.open(data=generate_pdf_two_page())
        with pytest.raises(RuntimeError, match="body failed"):
            with doc:
                raise RuntimeError("body failed")
        assert doc.closed is True

    def test_the_owner_password_only_shape_opens_and_reads_with_the_empty_password(self) -> None:
        """The empty user password opens an owner-password-only document, and
        the handle reads its content while its captured snapshot reports the
        same four fields as the standalone probe: encrypted, readable, and
        owner-password-only. A wrong supplied password is still the door's
        failed unlock attempt, so it carries no ``.kind``."""
        owner_only = encrypted_pdf(user_password="", owner_password="owner")
        with PdfDocument.open(data=owner_only) as doc:
            snapshot = doc.security()
            assert snapshot == pdf_security(data=owner_only)
            assert snapshot.encrypted is True
            assert snapshot.owner_password_only is True
            assert snapshot.unlocked_with_supplied_password is True
            assert doc.page_count == 1
            assert "Confidential torque figures" in doc.page_text()[0]
        with pytest.raises(ValueError) as raised:
            PdfDocument.open(data=owner_only, password="wrong")
        assert type(raised.value) is ValueError
        assert "did not unlock" in str(raised.value)
        assert getattr(raised.value, "kind", None) is None

    def test_open_validates_the_source_like_the_standalone_family(self) -> None:
        """Both ``path`` and ``data`` is a ``ValueError``; neither is a
        ``TypeError``; a non-bytes ``data`` names the type; ``anydoc`` is the
        capability refusal; and neither the native class nor the wrapper has a
        public constructor."""
        from tors_documents import _tors_documents

        raw = generate_pdf_two_page()
        with pytest.raises(ValueError, match="pass either path or data, not both"):
            PdfDocument.open(path="a.pdf", data=raw)
        with pytest.raises(TypeError, match="missing required argument"):
            PdfDocument.open()
        with pytest.raises(TypeError, match="data must be bytes"):
            PdfDocument.open(data="not bytes")
        with pytest.raises(ValueError, match="anydoc"):
            PdfDocument.open(data=raw, backend="anydoc")
        with pytest.raises(TypeError, match="cannot create"):
            _tors_documents.PdfDocument()
        with pytest.raises(TypeError, match=r"PdfDocument\.open"):
            PdfDocument()
        with pytest.raises(TypeError, match=r"PdfDocument\.open"):
            PdfDocument(object())

    def test_open_reads_a_path_and_enforces_max_bytes(self, tmp_path: Path) -> None:
        """The ``path=`` entry reads the file and an explicit ``max_bytes``
        refuses an over-budget input before the parse, as the standalone PDF
        lane does."""
        raw = generate_pdf_two_page()
        path = tmp_path / "two-page.pdf"
        path.write_bytes(raw)
        with PdfDocument.open(path=path) as doc:
            assert doc.page_count == pdf_page_count(path=path) == 2
            assert doc.page_markdown() == pdf_page_markdown(path=path)
        with pytest.raises(ValueError, match="max_bytes"):
            PdfDocument.open(path=path, max_bytes=len(raw) - 1)

    def test_a_locked_pdf_is_rejected_at_open_while_pdf_security_reports_it(
        self, tmp_path: Path
    ) -> None:
        """The handle keeps the fail-closed door: a locked PDF raises at
        ``open`` from either source unless the password unlocks it, while
        ``pdf_security`` remains the non-raising report. The refusal keeps
        pdf_oxide's exact message and type, and carries
        ``.kind == "encrypted"`` so the caller can classify it without
        matching that message. A wrong password is the door's named failure
        and stays unclassified."""
        locked = encrypted_pdf()
        path = tmp_path / "locked.pdf"
        path.write_bytes(locked)
        for opened in (
            lambda: PdfDocument.open(data=locked),
            lambda: PdfDocument.open(path=path),
        ):
            with pytest.raises(ValueError) as raised:
                opened()
            assert type(raised.value) is ValueError
            assert str(raised.value) == ENCRYPTED_MESSAGE
            assert getattr(raised.value, "kind", None) == "encrypted"
        with pytest.raises(ValueError) as wrong:
            PdfDocument.open(data=locked, password="wrong")
        assert type(wrong.value) is ValueError
        assert "did not unlock" in str(wrong.value)
        assert getattr(wrong.value, "kind", None) is None

        reported = pdf_security(data=locked)
        assert reported.encrypted is True
        assert reported.unlocked_with_supplied_password is False

        with PdfDocument.open(data=locked, password="torque") as doc:
            assert doc.page_count == pdf_page_count(data=locked, password="torque")
            assert doc.security() == pdf_security(data=locked, password="torque")
            assert doc.security().unlocked_with_supplied_password is True
            assert "Confidential torque figures" in doc.page_text()[0]

    def test_repr_is_bounded_and_tracks_the_lifecycle(self) -> None:
        """The repr states the page count while open and only ``closed``
        after close; it never dumps document content."""
        doc = PdfDocument.open(data=generate_pdf_two_page())
        assert repr(doc) == "PdfDocument(page_count=2, closed=False)"
        doc.close()
        assert repr(doc) == "PdfDocument(closed=True)"


class TestAsyncPdfDocument:
    """The awaitable twin: ``open_pdf`` is an async context manager, the
    O(1) properties stay synchronous, every engine-backed read matches the
    sync handle, and ``aclose`` closes idempotently."""

    def test_open_pdf_yields_a_matching_handle_and_closes_on_exit(self) -> None:
        from tors_documents import aio

        raw = generate_pdf_two_page()

        async def scenario() -> None:
            async with aio.open_pdf(data=raw) as doc:
                assert isinstance(doc, aio.AsyncPdfDocument)
                assert doc.closed is False
                assert doc.page_count == 2
                assert await doc.page_markdown() == pdf_page_markdown(data=raw)
                assert await doc.to_text() == to_text(data=raw)[1]
                assert await doc.security() == pdf_security(data=raw)
            assert doc.closed is True

        asyncio.run(scenario())

    def test_the_encryption_kind_crosses_the_thread_hop(self) -> None:
        """The tagged refusal is the same on the awaitable twins, in both the
        payload module and the base shim: ``AsyncPdfDocument.open``,
        ``open_pdf``, and every direct ``aio.pdf_*`` probe each raise
        pdf_oxide's plain ``ValueError`` (message verbatim) carrying
        ``.kind == "encrypted"``, so the classification survives the thread
        hop rather than being a sync-lane artifact. The wrong-password and
        corrupt-bytes refusals, and every generic conversion probe, stay
        untagged."""
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        locked = encrypted_pdf()

        async def scenario(aio_module: typing.Any) -> None:
            with pytest.raises(ValueError) as opened:
                await aio_module.AsyncPdfDocument.open(data=locked)
            assert type(opened.value) is ValueError
            assert str(opened.value) == ENCRYPTED_MESSAGE
            assert getattr(opened.value, "kind", None) == "encrypted"

            with pytest.raises(ValueError) as entered:
                async with aio_module.open_pdf(data=locked):
                    pass
            assert type(entered.value) is ValueError
            assert str(entered.value) == ENCRYPTED_MESSAGE
            assert getattr(entered.value, "kind", None) == "encrypted"

            for name in (
                "pdf_classify",
                "pdf_extract",
                "pdf_page_count",
                "pdf_page_labels",
                "pdf_page_markdown",
                "pdf_page_text",
                "pdf_link_uris",
                "pdf_outlines",
                "pdf_form_fields",
            ):
                with pytest.raises(ValueError) as probe:
                    await getattr(aio_module, name)(data=locked)
                assert type(probe.value) is ValueError, name
                assert str(probe.value) == ENCRYPTED_MESSAGE, name
                assert getattr(probe.value, "kind", None) == "encrypted", name

            with pytest.raises(ValueError) as wrong:
                await aio_module.AsyncPdfDocument.open(data=locked, password="wrong")
            assert type(wrong.value) is ValueError
            assert "did not unlock" in str(wrong.value)
            assert getattr(wrong.value, "kind", None) is None

            with pytest.raises(ValueError) as corrupt:
                await aio_module.AsyncPdfDocument.open(data=b"not a pdf")
            assert type(corrupt.value) is ValueError
            assert getattr(corrupt.value, "kind", None) is None

            for name in (
                "to_markdown",
                "to_text",
                "page_geometry",
                "page_layout",
                "page_tables",
                "page_images",
                "page_text_chars",
            ):
                with pytest.raises(ValueError) as convert:
                    await getattr(aio_module, name)(data=locked)
                assert type(convert.value) is ValueError, name
                assert str(convert.value) == ENCRYPTED_MESSAGE, name
                assert getattr(convert.value, "kind", None) is None, name

        for aio_module in (payload_aio, shim_aio):
            asyncio.run(scenario(aio_module))

    def test_async_reads_keep_later_page_order(self) -> None:
        """The thread hop carries the reading order unchanged: the awaitable
        module functions and the async handle both read stamped later pages in
        document order, including selected-page and structural reads."""
        from tors_documents import aio

        async def scenario() -> None:
            for page_count in (2, 3):
                data = generate_pdf_layout_paragraph_flow(page_count)
                expected = [pdf_paragraph_flow_page_text(page) for page in range(page_count)]
                for layout in ("visual", "paragraphs"):
                    assert await aio.pdf_page_text(data=data, layout=layout) == expected
                    assert (await aio.pdf_extract(data=data, layout=layout))[0] == expected
                async with aio.open_pdf(data=data) as doc:
                    for layout in ("visual", "paragraphs"):
                        assert await doc.page_text(layout=layout) == expected
                        assert (await doc.extract(layout=layout))[0] == expected
                        assert await doc.page_text(
                            pages=[1], layout=layout, max_pages=1
                        ) == expected[1:2]
                    assert await doc.page_layout() == await aio.page_layout(data=data)
                    classifications = (await aio.pdf_classify(data=data), await doc.classify())
                for classification in classifications:
                    columns = [entry.columns for entry in classification.pages]
                    assert len(columns) == page_count
                    assert all(
                        found is not None and found.column_count == 1 for found in columns
                    ), columns

        asyncio.run(scenario())

    def test_open_pdf_closes_when_the_body_raises(self) -> None:
        """The async context manager closes on its ``finally`` path and lets
        the body's exception propagate, the same contract as the sync
        ``__exit__``."""
        from tors_documents import aio

        raw = generate_pdf_two_page()

        async def scenario() -> None:
            closed_document: aio.AsyncPdfDocument | None = None
            with pytest.raises(RuntimeError, match="body failed"):
                async with aio.open_pdf(data=raw) as doc:
                    closed_document = doc
                    raise RuntimeError("body failed")
            assert closed_document is not None
            assert closed_document.closed is True

        asyncio.run(scenario())

    def test_async_handle_option_parity_and_idempotent_aclose(self) -> None:
        from tors_documents import aio

        raw = generate_pdf_two_page()

        async def scenario() -> None:
            doc = await aio.AsyncPdfDocument.open(data=raw)
            classification = await doc.classify()
            assert classification.page_kinds == pdf_classify(data=raw).page_kinds
            assert await doc.extract(layout="visual") == pdf_extract(
                data=raw, layout="visual"
            )
            assert await doc.link_uris() == pdf_link_uris(data=raw)
            assert await doc.outlines() == pdf_outlines(data=raw)
            assert await doc.form_fields() == pdf_form_fields(data=raw)
            assert await doc.page_labels() == pdf_page_labels(data=raw)
            assert await doc.page_markdown() == pdf_page_markdown(data=raw)
            assert await doc.page_text(pages=[1]) == pdf_page_text(data=raw, pages=[1])
            assert await doc.to_markdown() == to_markdown(data=raw)[1]
            assert await doc.to_text() == to_text(data=raw)[1]
            assert await doc.page_geometry() == page_geometry(data=raw)
            assert await doc.page_layout(pages=[1]) == page_layout(data=raw, pages=[1])
            assert await doc.page_tables() == page_tables(data=raw)
            assert await doc.page_images() == page_images(data=raw)
            assert await doc.page_text_chars() == page_text_chars(data=raw)
            await doc.aclose()
            assert doc.closed is True
            await doc.aclose()
            for read in (
                "classify",
                "extract",
                "link_uris",
                "outlines",
                "form_fields",
                "page_labels",
                "page_markdown",
                "page_text",
                "to_markdown",
                "to_text",
                "page_geometry",
                "page_layout",
                "page_tables",
                "page_images",
                "page_text_chars",
                "security",
            ):
                with pytest.raises(ValueError) as raised:
                    await getattr(doc, read)()
                assert type(raised.value) is ValueError, read
                assert str(raised.value) == "PdfDocument is closed", read
                assert getattr(raised.value, "kind", None) is None, read
            with pytest.raises(ValueError) as cached:
                _ = doc.page_count
            assert type(cached.value) is ValueError
            assert str(cached.value) == "PdfDocument is closed"
            assert getattr(cached.value, "kind", None) is None

            with pytest.raises(ValueError) as closed_budget:
                await doc.extract(max_pages=1)
            assert str(closed_budget.value) == "PdfDocument is closed"
            _assert_untagged(closed_budget.value)

        asyncio.run(scenario())

    def test_async_handle_forwards_every_option(self) -> None:
        from tors_documents import aio

        raw = generate_pdf_two_page()

        async def scenario() -> None:
            async with aio.open_pdf(data=raw, backend="oxide") as doc:
                for method, options, standalone in _handle_option_parity_cases():
                    expected = standalone(data=raw, **options)
                    if method in ("to_markdown", "to_text"):
                        expected = expected[1]
                    assert await getattr(doc, method)(**options) == expected, method

                for method, options, standalone in _handle_page_budget_refusal_cases():
                    with pytest.raises(ValueError) as raised:
                        await getattr(doc, method)(**options)
                    with pytest.raises(ValueError) as expected:
                        standalone(data=raw, **options)
                    assert str(raised.value) == str(expected.value), method
                    _assert_page_limit_refusal(raised.value)

                for bad, error in (
                    (True, TypeError),
                    (False, TypeError),
                    (1.5, TypeError),
                    ("2", TypeError),
                    (b"2", TypeError),
                    (0, ValueError),
                    (-1, ValueError),
                    (2**70, ValueError),
                ):
                    with pytest.raises(error, match="max_pages") as bad_budget:
                        await doc.extract(max_pages=bad)
                    _assert_untagged(bad_budget.value)
                with pytest.raises(ValueError, match="selected no pages") as empty:
                    await doc.page_text(pages=[], max_pages=1)
                _assert_untagged(empty.value)
                with pytest.raises(ValueError, match="out of range") as selected:
                    await doc.page_markdown(pages=[0, 2], max_pages=1)
                _assert_untagged(selected.value)
                for method in ("classify", "page_layout", "page_markdown", "page_text"):
                    with pytest.raises(ValueError) as deduped:
                        await getattr(doc, method)(pages=[0, 0, 1], max_pages=1)
                    _assert_page_limit_refusal(deduped.value)

            columns = generate_pdf_layout_columns()
            async with aio.open_pdf(data=columns) as doc:
                raw_extract = await doc.extract(layout="raw")
                visual_extract = await doc.extract(layout="visual")
                assert visual_extract == pdf_extract(data=columns, layout="visual")
                assert visual_extract[0] != raw_extract[0]
                raw_text = await doc.page_text(layout="raw")
                visual_text = await doc.page_text(layout="visual")
                assert visual_text == pdf_page_text(data=columns, layout="visual")
                assert visual_text != raw_text

            article = generate_pdf_layout_article()
            async with aio.open_pdf(data=article) as doc:
                article_raw = await doc.extract(layout="raw")
                article_visual = await doc.extract(layout="visual")
                article_paragraphs = await doc.extract(layout="paragraphs")
                assert article_paragraphs == pdf_extract(data=article, layout="paragraphs")
                assert article_paragraphs[0] != article_raw[0]
                assert article_paragraphs[0] != article_visual[0]
                article_text_paragraphs = await doc.page_text(layout="paragraphs")
                assert article_text_paragraphs == pdf_page_text(data=article, layout="paragraphs")
                assert article_text_paragraphs != await doc.page_text(layout="raw")
                assert article_text_paragraphs != await doc.page_text(layout="visual")

            sidecar = generate_pdf_invisible_sidecar()
            async with aio.open_pdf(data=sidecar) as doc:
                classified = await doc.classify(
                    treat_invisible_text_as_scanned=True, pages=0, max_pages=1
                )
                expected = pdf_classify(
                    data=sidecar,
                    treat_invisible_text_as_scanned=True,
                    pages=0,
                    max_pages=1,
                )
                assert classified.pages == expected.pages

            scanned = generate_pdf_scanned_pages(1)
            async with aio.open_pdf(data=scanned) as doc:
                images = await doc.page_images(
                    pages=0, decode="pixels", max_image_bytes=4096
                )
                assert images == page_images(
                    data=scanned, pages=0, decode="pixels", max_image_bytes=4096
                )
                assert images[0].images[0].data.kind == "raw"

                limited = await doc.page_images(
                    pages=0, decode="pixels", max_image_bytes=1
                )
                assert limited == page_images(
                    data=scanned, pages=0, decode="pixels", max_image_bytes=1
                )
                assert limited[0].images[0].data.kind == "error"
                assert limited[0].images[0].data.error_kind == "size_cap"

        asyncio.run(scenario())

    def test_open_pdf_closes_when_the_body_is_cancelled(self) -> None:
        from tors_documents import aio

        raw = generate_pdf_two_page()

        async def scenario() -> None:
            document: aio.AsyncPdfDocument | None = None
            with pytest.raises(asyncio.CancelledError):
                async with aio.open_pdf(data=raw) as doc:
                    document = doc
                    task = asyncio.current_task()
                    assert task is not None
                    task.cancel()
                    await asyncio.sleep(0)
            assert document is not None
            assert document.closed is True

        asyncio.run(scenario())

    def test_async_constructor_refusal_and_repr_lifecycle(self) -> None:
        """``AsyncPdfDocument`` has no public constructor, and its repr mirrors
        ``PdfDocument`` across open and closed states."""
        from tors_documents import aio

        with pytest.raises(TypeError, match=r"AsyncPdfDocument\.open"):
            aio.AsyncPdfDocument()
        with pytest.raises(TypeError, match=r"AsyncPdfDocument\.open"):
            aio.AsyncPdfDocument(object())

        raw = generate_pdf_two_page()

        async def scenario() -> None:
            doc = await aio.AsyncPdfDocument.open(data=raw)
            assert repr(doc) == "AsyncPdfDocument(page_count=2, closed=False)"
            await doc.aclose()
            assert repr(doc) == "AsyncPdfDocument(closed=True)"

        asyncio.run(scenario())

    def test_aclose_and_context_exit_during_in_flight_read_finish_active_call(self) -> None:
        """An in-flight async read keeps its cloned handle and finishes cleanly
        when ``aclose()`` or ``async with open_pdf(...)`` exits concurrently,
        while subsequent reads refuse."""
        from tors_documents import aio

        raw = generate_pdf_two_page()
        expected = pdf_page_text(data=raw, pages=[0])

        async def scenario() -> None:
            entered = threading.Event()
            allow_finish = threading.Event()
            doc = await aio.AsyncPdfDocument.open(data=raw)
            task = asyncio.create_task(
                doc.page_text(pages=typing.cast(list[int], [_PauseIndex(entered, allow_finish)]))
            )
            try:
                assert await asyncio.to_thread(entered.wait, 5.0), (
                    "read did not enter page parsing"
                )
                await doc.aclose()
                assert doc.closed is True
                with pytest.raises(ValueError, match="PdfDocument is closed"):
                    await doc.page_text()
            finally:
                allow_finish.set()
            assert await task == expected

            ctx_entered = threading.Event()
            ctx_allow_finish = threading.Event()
            ctx_doc: aio.AsyncPdfDocument | None = None
            ctx_task: asyncio.Task[list[str]] | None = None
            try:
                async with aio.open_pdf(data=raw) as opened:
                    ctx_doc = opened
                    ctx_task = asyncio.create_task(
                        opened.page_text(
                            pages=typing.cast(
                                list[int], [_PauseIndex(ctx_entered, ctx_allow_finish)]
                            )
                        )
                    )
                    assert await asyncio.to_thread(ctx_entered.wait, 5.0), (
                        "context read did not enter page parsing"
                    )
                assert ctx_doc is not None
                assert ctx_doc.closed is True
                with pytest.raises(ValueError, match="PdfDocument is closed"):
                    await ctx_doc.page_text()
            finally:
                ctx_allow_finish.set()
            assert ctx_task is not None
            assert await ctx_task == expected

        asyncio.run(scenario())


def _pdf_content_stream(text: str, x: int = 72, y: int = 740) -> bytes:
    body = f"BT /F1 12 Tf {x} {y} Td ({text}) Tj ET".encode("ascii")
    return f"<< /Length {len(body)} >>\nstream\n".encode("ascii") + body + b"\nendstream"


def _assembled_inspection_pdf() -> bytes:
    """A realistic three-page PDF carrying every inspection surface at once:
    nested outlines (explicit, named, URI, and remote destinations), an
    AcroForm spanning text, checkbox, radio, choice, signature, and
    annots-placed fields, two link annotations, page text, and a rotated,
    cropped middle page."""
    return pdf_from_objects(
        [
            # 1 Catalog
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 20 0 R /AcroForm 21 0 R "
            b"/Names << /Dests 22 0 R >> >>",
            # 2 Page tree
            b"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>",
            # 3 Page 0: plain, with text, link, and three widget annotations
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 6 0 R >> >> /Contents 7 0 R "
            b"/Annots [29 0 R 10 0 R 12 0 R 14 0 R 15 0 R] >>",
            # 4 Page 1: rotated a quarter turn and cropped
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/CropBox [100 100 500 700] /Rotate 90 "
            b"/Resources << /Font << /F1 6 0 R >> >> /Contents 8 0 R "
            b"/Annots [30 0 R 16 0 R] >>",
            # 5 Page 2: the annots-placed widget's page
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 6 0 R >> >> /Contents 9 0 R "
            b"/Annots [19 0 R] >>",
            # 6 Font
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            # 7-9 Page content streams
            _pdf_content_stream("Welcome to the handbook"),
            _pdf_content_stream("Second page details", 120, 640),
            _pdf_content_stream("Third page notes"),
            # 10 Merged text field and widget on page 0
            b"<< /T (full_name) /FT /Tx /V (Ada Lovelace) /TU (Full name) /Ff 2 "
            b"/Subtype /Widget /Rect [72 700 280 724] /P 3 0 R >>",
            # 11-12 Checkbox field and widget
            b"<< /T (subscribe) /FT /Btn /V /Yes /Kids [12 0 R] >>",
            b"<< /Subtype /Widget /Rect [72 660 90 678] /AS /Yes "
            b"/AP << /N << /Yes << >> /Off << >> >> >> /P 3 0 R >>",
            # 13-15 Radio group with two widgets
            b"<< /T (plan) /FT /Btn /Ff 32768 /Kids [14 0 R 15 0 R] >>",
            b"<< /Subtype /Widget /Rect [92 660 110 678] /AS /Choice "
            b"/AP << /N << /Choice << >> /Off << >> >> >> /P 3 0 R >>",
            b"<< /Subtype /Widget /Rect [112 660 130 678] /AS /Off "
            b"/AP << /N << /Choice2 << >> /Off << >> >> >> /P 3 0 R >>",
            # 16 Combo field and widget on the rotated, cropped page 1
            b"<< /T (country) /FT /Ch /Ff 131072 /V (US) "
            b"/Opt [(US) [(CA) (Canada)] (GB)] /Subtype /Widget "
            b"/Rect [150 200 350 260] /P 4 0 R >>",
            # 17 Headless signature field
            b"<< /T (approval) /FT /Sig /V << /Type /Sig /Name (reviewer) >> >>",
            # 18-19 Text field whose widget has no /P and is found via /Annots
            b"<< /T (notes) /FT /Tx /V (Checked on arrival) /Kids [19 0 R] >>",
            b"<< /Subtype /Widget /Rect [60 60 260 120] >>",
            # 20 Outline root
            b"<< /Type /Outlines /First 23 0 R >>",
            # 21 AcroForm field roots
            b"<< /Fields [10 0 R 11 0 R 13 0 R 16 0 R 17 0 R 18 0 R] >>",
            # 22 Named-destination tree
            b"<< /Names [(chapter-three) [5 0 R /Fit]] >>",
            # 23-28 Outline tree: explicit, nested named, URI, and remote
            b"<< /Title (Start) /Dest [3 0 R /Fit] /Next 27 0 R /First 24 0 R >>",
            b"<< /Title (Details) /Dest [4 0 R /Fit] /Next 25 0 R /First 26 0 R >>",
            b"<< /Title (Named via GoTo) /A << /S /GoTo /D (chapter-three) >> >>",
            b"<< /Title (Chapter three) /Dest (chapter-three) >>",
            b"<< /Title (Remote link) /A << /S /URI "
            b"/URI (https://example.com/guide) >> /Next 28 0 R >>",
            b"<< /Title (Remote file) /A << /S /GoToR /D [4 0 R /Fit] "
            b"/F (other.pdf) >> >>",
            # 29-30 Link annotations on pages 0 and 1
            b"<< /Type /Annot /Subtype /Link /Rect [72 620 300 640] "
            b"/A << /S /URI /URI (https://example.com/guide) >> >>",
            b"<< /Type /Annot /Subtype /Link /Rect [120 120 300 160] "
            b"/A << /S /URI /URI (https://example.com/second) >> >>",
        ]
    )


def _assert_assembled_views(
    page_count: int,
    geometry: list,
    outlines: list,
    fields: list,
    links: list[list[str]],
) -> None:
    """Cross-surface alignment for the assembled document: outlines, form
    fields, links, and geometry agree on one page numbering and render frame."""
    assert page_count == 3
    assert len(geometry) == page_count
    assert [(entry.rotation, entry.width_pt, entry.height_pt) for entry in geometry] == [
        (0, 612.0, 792.0),
        (90, 600.0, 400.0),
        (0, 612.0, 792.0),
    ]
    assert [entry.crop for entry in geometry] == [
        None,
        (100.0, 100.0, 500.0, 700.0),
        None,
    ]
    assert links == [
        ["https://example.com/guide"],
        ["https://example.com/second"],
        [],
    ]
    assert [
        (item.title, item.level, item.parent, item.page_index, item.uri)
        for item in outlines
    ] == [
        ("Start", 0, None, 0, None),
        ("Details", 1, 0, 1, None),
        ("Chapter three", 2, 1, 2, None),
        ("Named via GoTo", 1, 0, 2, None),
        ("Remote link", 0, None, None, "https://example.com/guide"),
        ("Remote file", 0, None, None, None),
    ]
    for index, item in enumerate(outlines):
        assert (item.parent is None) if item.level == 0 else (item.parent < index)
        if item.page_index is not None:
            assert 0 <= item.page_index < page_count
    assert outlines[4].uri == links[0][0]

    assert [field.name for field in fields] == [
        "full_name",
        "subscribe",
        "plan",
        "country",
        "approval",
        "notes",
    ]
    by_name = {field.name: field for field in fields}
    full_name = by_name["full_name"]
    assert (
        full_name.field_type,
        full_name.value,
        full_name.tooltip,
        full_name.flags,
        full_name.read_only,
        full_name.required,
        full_name.page_index,
    ) == ("text", "Ada Lovelace", "Full name", 2, False, True, 0)
    assert full_name.bbox == pytest.approx((72.0, 700.0, 208.0, 24.0))

    subscribe = by_name["subscribe"]
    assert (subscribe.field_type, subscribe.value) == ("checkbox", True)
    assert (
        subscribe.widgets[0].page_index,
        subscribe.widgets[0].appearance_state,
        subscribe.widgets[0].on_state,
    ) == (0, "Yes", "Yes")

    plan = by_name["plan"]
    assert (plan.field_type, plan.value) == ("radio", "Choice")
    assert [(widget.appearance_state, widget.on_state) for widget in plan.widgets] == [
        ("Choice", "Choice"),
        ("Off", "Choice2"),
    ]

    country = by_name["country"]
    assert (country.field_type, country.value) == ("combo_box", "US")
    assert country.options == [
        ("US", "US"),
        ("CA", "Canada"),
        ("GB", "GB"),
    ]
    assert country.page_index == 1
    assert country.bbox == pytest.approx((100.0, 150.0, 60.0, 200.0))

    approval = by_name["approval"]
    assert (approval.field_type, approval.value, approval.widgets) == (
        "signature",
        True,
        [],
    )
    assert approval.page_index is None
    assert approval.bbox is None

    notes = by_name["notes"]
    assert (notes.field_type, notes.value) == ("text", "Checked on arrival")
    assert notes.page_index == 2
    assert notes.bbox == pytest.approx((60.0, 60.0, 200.0, 60.0))

    for field in fields:
        first = field.widgets[0] if field.widgets else None
        assert field.page_index == (first.page_index if first is not None else None)
        assert field.bbox == (first.bbox if first is not None else None)
        for widget in field.widgets:
            if widget.page_index is None:
                assert widget.bbox is None
                continue
            assert 0 <= widget.page_index < page_count
            assert widget.bbox is not None
            x, y, width, height = widget.bbox
            box = geometry[widget.page_index]
            assert x >= 0.0 and y >= 0.0 and width >= 0.0 and height >= 0.0
            assert x + width <= box.width_pt
            assert y + height <= box.height_pt


class TestAssembledPdfInspectionDocument:
    """One realistic multi-feature PDF driven through both handle doors:
    outlines, form fields, geometry, links, and text agree on one document,
    closed handles refuse every read, and retained views stay valid after the
    document is gone."""

    def test_sync_handle_reads_align_and_retained_views_survive_close(self) -> None:
        raw = _assembled_inspection_pdf()
        expected_outlines = pdf_outlines(data=raw)
        expected_fields = pdf_form_fields(data=raw)
        expected_geometry = page_geometry(data=raw)
        expected_links = pdf_link_uris(data=raw)
        expected_page_text = pdf_page_text(data=raw)
        assert pdf_page_count(data=raw) == 3
        assert len(pdf_extract(data=raw)[0]) == 3

        document = PdfDocument.open(data=raw)
        page_count = document.page_count
        outlines = document.outlines()
        fields = document.form_fields()
        geometry = document.page_geometry()
        links = document.link_uris()
        page_text = document.page_text()
        _assert_assembled_views(page_count, geometry, outlines, fields, links)
        assert outlines == expected_outlines
        assert fields == expected_fields
        assert geometry == expected_geometry
        assert links == expected_links
        assert page_text == expected_page_text
        assert len(page_text) == page_count
        assert "Welcome to the handbook" in page_text[0]
        assert "Second page details" in page_text[1]
        assert "Third page notes" in page_text[2]

        document.close()
        assert document.closed is True
        for read in (
            document.outlines,
            document.form_fields,
            document.page_geometry,
            document.link_uris,
            document.page_text,
        ):
            with pytest.raises(ValueError) as raised:
                read()
            assert type(raised.value) is ValueError
            assert str(raised.value) == "PdfDocument is closed"
            _assert_untagged(raised.value)

        # The last bound method also owns the handle.
        del document, read
        gc.collect()
        _assert_assembled_views(page_count, geometry, outlines, fields, links)
        assert outlines == expected_outlines
        assert fields == expected_fields
        assert fields[0].value == "Ada Lovelace"
        assert fields[0].widgets[0].bbox == pytest.approx((72.0, 700.0, 208.0, 24.0))
        assert links == expected_links
        assert page_text == expected_page_text

    def test_async_open_pdf_reads_align_and_retained_views_survive_close(self) -> None:
        from tors.documents import aio as shim_aio

        raw = _assembled_inspection_pdf()
        expected_outlines = pdf_outlines(data=raw)
        expected_fields = pdf_form_fields(data=raw)
        expected_geometry = page_geometry(data=raw)
        expected_links = pdf_link_uris(data=raw)
        expected_page_text = pdf_page_text(data=raw)

        async def scenario() -> None:
            async with shim_aio.open_pdf(data=raw) as document:
                page_count = document.page_count
                outlines = await document.outlines()
                fields = await document.form_fields()
                geometry = await document.page_geometry()
                links = await document.link_uris()
                page_text = await document.page_text()
            assert document.closed is True
            _assert_assembled_views(page_count, geometry, outlines, fields, links)
            assert outlines == expected_outlines
            assert fields == expected_fields
            assert geometry == expected_geometry
            assert links == expected_links
            assert page_text == expected_page_text
            assert len(page_text) == page_count
            assert "Second page details" in page_text[1]

            for read in (
                document.outlines,
                document.form_fields,
                document.page_geometry,
                document.link_uris,
                document.page_text,
            ):
                with pytest.raises(ValueError) as raised:
                    await read()
                assert type(raised.value) is ValueError
                assert str(raised.value) == "PdfDocument is closed"
                _assert_untagged(raised.value)

            # The last bound method also owns the handle.
            del document, read
            gc.collect()
            _assert_assembled_views(page_count, geometry, outlines, fields, links)
            assert outlines == expected_outlines
            assert fields == expected_fields
            assert fields[0].value == "Ada Lovelace"
            assert fields[0].widgets[0].bbox == pytest.approx((72.0, 700.0, 208.0, 24.0))
            assert links == expected_links
            assert page_text == expected_page_text

        asyncio.run(scenario())


class TestAssembledPdfSurfaceParity:
    """Assembled end-to-end parity across the standalone entries and the
    reusable handle: the page_tables frame-coherence gate over every rotation
    class, and the per-surface degenerate/unreadable geometry policies."""

    def test_page_tables_rotation_parity_on_standalone_and_handle(self) -> None:
        cases = (
            ("ruled-rot0", generate_pdf_table_ruled(), 0, False, [["A", "B", "C", "D"]]),
            (
                "ruled-rot90",
                generate_pdf_table_ruled(rotate=90),
                90,
                False,
                [["A", "B", "C", "D"]],
            ),
            ("ruled-rot180", generate_pdf_table_ruled(rotate=180), 180, True, []),
            ("symmetric-rot180", generate_pdf_table_symmetric(rotate=180), 180, True, []),
            (
                "sideways-ruled-rot90",
                generate_pdf_table_sideways_ruled(90),
                90,
                True,
                [],
            ),
            (
                "text-only-rot90",
                generate_pdf_table_text_only(rotate=90),
                90,
                False,
                [["Region", "Value", "North", "120", "South", "340", "East", "560"]],
            ),
            (
                "text-only-rot180",
                generate_pdf_table_text_only(rotate=180),
                180,
                False,
                [["560", "East", "340", "South", "120", "North", "Value", "Region"]],
            ),
            (
                "text-only-rot270",
                generate_pdf_table_text_only(rotate=270),
                270,
                False,
                [["Region", "Value", "North", "120", "South", "340", "East", "560"]],
            ),
        )
        for label, data, rotation, refused, table_cells in cases:
            standalone = page_tables(data=data)
            assert len(standalone) == 1, label
            entry = standalone[0]
            assert entry.geometry is not None and entry.geometry.rotation == rotation, label
            assert entry.tables_refused is refused, label
            assert [
                [cell.text for row in table.rows for cell in row.cells]
                for table in entry.tables
            ] == table_cells, label
            with PdfDocument.open(data=data) as doc:
                assert doc.page_tables() == standalone, label

    def test_degenerate_and_unreadable_geometry_policies_stay_distinct(self) -> None:
        """A valid degenerate MediaBox answers geometry None on every surface
        while page_images still enumerates and decodes its image; a missing or
        dangling MediaBox fails closed only on page_layout while the other
        surfaces collapse to None/empty entries. The handle's five reads match
        their standalone twins exactly in both classes."""
        degenerate = generate_pdf_layout_zero_mediabox()
        assert page_geometry(data=degenerate) == [None]
        layout = page_layout(data=degenerate)[0]
        assert layout.geometry is None
        assert (layout.spans, layout.lines, layout.images) == ([], [], [])
        tables = page_tables(data=degenerate)[0]
        assert (tables.geometry, tables.tables, tables.tables_refused) == (None, [], False)
        chars = page_text_chars(data=degenerate)[0]
        assert (chars.geometry, chars.chars) == (None, [])
        images = page_images(data=degenerate, decode="pixels")[0]
        assert images.geometry is None
        assert len(images.images) == 1
        image = images.images[0]
        assert image.bbox is None
        assert image.data.kind == "raw" and image.data.pixels == b"\xff\x00\x00"
        with PdfDocument.open(data=degenerate) as doc:
            assert doc.page_geometry() == page_geometry(data=degenerate)
            assert doc.page_layout() == page_layout(data=degenerate)
            assert doc.page_tables() == page_tables(data=degenerate)
            assert doc.page_images(decode="pixels") == [images]
            assert doc.page_text_chars() == page_text_chars(data=degenerate)

        for fixture in (
            generate_pdf_layout_missing_mediabox(),
            generate_pdf_layout_dangling_mediabox(),
        ):
            assert page_geometry(data=fixture) == [None]
            with pytest.raises(ValueError, match=r"page 0 \(media box\)"):
                page_layout(data=fixture)
            missing_tables = page_tables(data=fixture)[0]
            assert (
                missing_tables.geometry,
                missing_tables.tables,
                missing_tables.tables_refused,
            ) == (None, [], False)
            missing_chars = page_text_chars(data=fixture)[0]
            assert (missing_chars.geometry, missing_chars.chars) == (None, [])
            missing_images = page_images(data=fixture)[0]
            assert (missing_images.geometry, missing_images.images) == (None, [])
            with PdfDocument.open(data=fixture) as doc:
                assert doc.page_geometry() == page_geometry(data=fixture)
                with pytest.raises(ValueError, match=r"page 0 \(media box\)"):
                    doc.page_layout()
                assert doc.page_tables() == page_tables(data=fixture)
                assert doc.page_images() == page_images(data=fixture)
                assert doc.page_text_chars() == page_text_chars(data=fixture)
