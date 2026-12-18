"""Behavioral and adversarial coverage for ``pdf_outlines`` and the outline
surfaces (``PdfDocument.outlines``, the aio twin, ``AsyncPdfDocument.outlines``).

Fixtures are minimal byte-deterministic PDFs built through
``tests/documents.py``'s object writer, so every outcome is grounded in a real
parsed document: absent/empty/inline outlines, exact preorder shape, title
decoding across the ISO 32000-1 text-string encodings, destination precedence
and action isolation, raw-key named destinations, hostile cycles and DAGs,
resource caps, refusal precedence, and sync/aio/handle parity.
"""

from __future__ import annotations

import asyncio
import io
from pathlib import Path

import pytest

from documents import encrypted_pdf, pdf_from_objects

try:  # the payload wheel (tors[documents])
    from tors_documents import Backend, PdfDocument, PdfOutlineItem, pdf_outlines
except ModuleNotFoundError as exc:
    if exc.name == "tors_documents":
        pytest.skip(
            "documents surface not built: install the payload wheel "
            "(uv sync --reinstall-package tors-documents, or maturin develop "
            "in tors-documents/) — the suite has nothing to validate",
            allow_module_level=True,
        )
    raise

ENCRYPTED_MESSAGE = (
    "PDF is encrypted and requires a password. "
    "Call authenticate(password) before extracting content."
)


def _base_pages(catalog_extra: bytes = b"") -> list[bytes]:
    """Two bare pages plus their catalog; object 5+ are the caller's."""
    return [
        b"<< /Type /Catalog /Pages 2 0 R " + catalog_extra + b" >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
    ]


def _outline_document(
    root: bytes,
    items: list[bytes],
    catalog_extra: bytes = b"",
    tail: list[bytes] | None = None,
) -> bytes:
    """Catalog/Pages/pages + /Outlines root at object 5 + items from 6."""
    objects = _base_pages(b"/Outlines 5 0 R" + catalog_extra)
    objects.append(root)
    objects.extend(items)
    objects.extend(tail or [])
    return pdf_from_objects(objects)


def _simple_outline_document() -> bytes:
    return _outline_document(
        b"<< /Type /Outlines /First 6 0 R >>",
        [
            b"<< /Title (Overview) /Dest [3 0 R /Fit] /Next 7 0 R >>",
            b"<< /Title (Appendix) /A << /S /GoTo /D [4 0 R /Fit] >> >>",
        ],
    )


def _assert_untagged(exc: BaseException) -> None:
    assert getattr(exc, "kind", None) is None, exc


class TestPdfOutlinesShape:
    def test_absent_and_null_outlines_return_empty(self) -> None:
        absent = pdf_from_objects(_base_pages())
        null_outlines = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /Outlines null >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            ]
        )
        assert pdf_outlines(data=absent) == []
        assert pdf_outlines(data=null_outlines) == []

    def test_empty_and_inline_outlines_are_supported(self) -> None:
        empty = _outline_document(b"<< /Type /Outlines /Count 0 >>", [])
        assert pdf_outlines(data=empty) == []

        inline = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /Outlines << /First 4 0 R >> >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                b"<< /Title (Inline) /Dest [3 0 R /Fit] >>",
            ]
        )
        items = pdf_outlines(data=inline)
        assert [(item.title, item.page_index) for item in items] == [("Inline", 0)]

    def test_null_first_and_next_entries_are_absent(self) -> None:
        empty = _outline_document(b"<< /Type /Outlines /First null >>", [])
        terminated = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (Only item) /First null /Next null >>"],
        )

        assert pdf_outlines(data=empty) == []
        assert [item.title for item in pdf_outlines(data=terminated)] == ["Only item"]

    def test_shared_indirect_null_first_entries_are_absent(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Title (First) /First 8 0 R /Next 7 0 R >>",
                b"<< /Title (Second) /First 8 0 R >>",
            ],
            tail=[b"null"],
        )

        assert [item.title for item in pdf_outlines(data=data)] == ["First", "Second"]

    def test_preorder_levels_and_parents_follow_child_before_sibling(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Title (Top A) /Next 7 0 R /First 8 0 R /Dest [3 0 R /Fit] >>",
                b"<< /Title (Top B) /Dest [4 0 R /Fit] >>",
                b"<< /Title (Child) /Next 10 0 R /First 9 0 R /Dest [4 0 R /Fit] >>",
                b"<< /Title (Grandchild) /Dest [3 0 R /Fit] >>",
                b"<< /Title (Child 2) /A << /S /URI /URI (https://example.com/c2) >> >>",
            ],
        )
        items = pdf_outlines(data=data)
        assert all(isinstance(item, PdfOutlineItem) for item in items)
        assert [
            (item.title, item.level, item.parent, item.page_index, item.uri)
            for item in items
        ] == [
            ("Top A", 0, None, 0, None),
            ("Child", 1, 0, 1, None),
            ("Grandchild", 2, 1, 0, None),
            ("Child 2", 1, 0, None, "https://example.com/c2"),
            ("Top B", 0, None, 1, None),
        ]
        for index, item in enumerate(items):
            assert item.parent is None if item.level == 0 else item.parent < index
            assert item.parent is None or item.parent < index

    def test_absent_or_non_string_title_decodes_to_empty_string(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Next 7 0 R /Dest [3 0 R /Fit] >>",
                b"<< /Title 42 /Next 8 0 R >>",
                b"<< /Title [1 2 3] >>",
            ],
        )
        assert [item.title for item in pdf_outlines(data=data)] == ["", "", ""]

    def test_title_indirect_string_is_resolved(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title 7 0 R >>"],
            tail=[b"(Indirect Title)"],
        )
        assert pdf_outlines(data=data)[0].title == "Indirect Title"

    def test_page_tree_alias_to_page_resolves_explicit_destination(self) -> None:
        data = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>",
                b"<< /Type /Pages /Kids [6 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                b"<< /Type /Outlines /First 5 0 R >>",
                b"<< /Title (Aliased page) /Dest [3 0 R /Fit] >>",
                b"3 0 R",
            ]
        )

        (item,) = pdf_outlines(data=data)

        assert item.page_index == 0

    def test_explicit_and_named_destinations_canonicalize_aliased_page_references(self) -> None:
        explicit = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>",
                b"<< /Type /Pages /Kids [6 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                b"<< /Type /Outlines /First 5 0 R >>",
                b"<< /Title (Aliased page) /Dest [6 0 R /Fit] /Next 7 0 R >>",
                b"3 0 R",
                b"<< /Title (Terminal page) /Dest [3 0 R /Fit] /Next 8 0 R >>",
                b"<< /Title (Dest-only alias) /Dest [9 0 R /Fit] >>",
                b"6 0 R",
            ]
        )
        assert [(item.title, item.page_index) for item in pdf_outlines(data=explicit)] == [
            ("Aliased page", 0),
            ("Terminal page", 0),
            ("Dest-only alias", 0),
        ]

        named = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R "
                b"/Dests << /Legacy [8 0 R /Fit] >> /Names << /Dests 7 0 R >> >>",
                b"<< /Type /Pages /Kids [6 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                b"<< /Type /Outlines /First 5 0 R >>",
                b"<< /Title (Aliased named) /Dest (target) /Next 9 0 R >>",
                b"3 0 R",
                b"<< /Names [(target) [6 0 R /Fit]] >>",
                b"3 0 R",
                b"<< /Title (Legacy named alias) /Dest /Legacy >>",
            ]
        )
        assert [(item.title, item.page_index) for item in pdf_outlines(data=named)] == [
            ("Aliased named", 0),
            ("Legacy named alias", 0),
        ]

    def test_dest_wins_over_action_even_when_dest_is_dangling(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Dest [99 0 R /Fit] /A << /S /URI /URI (https://ignored/) >> /Next 7 0 R >>",
                b"<< /Dest [3 0 R /Fit] /A << /S /GoTo /D [4 0 R /Fit] >> >>",
            ],
        )
        items = pdf_outlines(data=data)
        assert [(item.page_index, item.uri) for item in items] == [(None, None), (0, None)]

    def test_goto_local_destination_resolves_and_remote_actions_are_isolated(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Title (GoTo) /Next 7 0 R /A << /S /GoTo /D [4 0 R /Fit] >> >>",
                b"<< /Title (GoToR) /Next 8 0 R /A << /S /GoToR /D [4 0 R /Fit] "
                b"/F (other.pdf) >> >>",
                b"<< /Title (Named) /Next 9 0 R /A << /S /Named /N /NextPage >> >>",
                b"<< /Title (JavaScript) /Next 10 0 R /A << /S /JavaScript /JS (1) >> >>",
                b"<< /Title (Launch) /Next 11 0 R /A << /S /Launch /F (x) >> >>",
                b"<< /Title (MissingS) /A << /D [3 0 R /Fit] >> >>",
            ],
        )
        items = pdf_outlines(data=data)
        assert items[0].page_index == 1
        assert items[0].uri is None
        for item in items[1:]:
            assert item.page_index is None
            assert item.uri is None

    def test_uri_action_decodes_utf8_and_falls_back_to_pdfdoc_encoding(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Title (U1) /Next 7 0 R /A << /S /URI "
                b"/URI (https://example.com/\xc3\xa9) >> >>",
                b"<< /Title (U2) /Next 8 0 R /A << /S /URI /URI <8D8E> >> >>",
                b"<< /Title (U3) /Next 9 0 R /A << /S /URI /URI 42 >> >>",
                b"<< /Title (U4) /A << /S /URI /URI <FEFF0041> >> >>",
            ],
        )
        items = pdf_outlines(data=data)
        assert items[0].uri == "https://example.com/é"
        assert items[1].uri == "\u201c\u201d"
        assert items[2].uri is None
        assert items[3].uri == "þÿ\x00A"

    def test_named_destinations_from_dests_dictionary_and_name_tree(self) -> None:
        # Catalog /Dests (PDF 1.1 shape) with an indirect /D wrapper, and
        # /Names -> /Dests (PDF 1.2+ tree) with a raw non-UTF-8 String key.
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Title (Legacy name) /Next 7 0 R /Dest /Legacy >>",
                b"<< /Title (Legacy string) /Next 8 0 R /Dest (Legacy) >>",
                b"<< /Title (Raw key) /Next 9 0 R /Dest <A0FF> >>",
                b"<< /Title (Tree name) /Next 10 0 R /Dest (TreeDest) >>",
                b"<< /Title (Wrapped) /Next 11 0 R /A << /S /GoTo /D /WrappedLegacy >> >>",
                b"<< /Title (Dangling name) /Dest (NoSuchDest) >>",
            ],
            catalog_extra=(
                b"/Dests << /Legacy << /D [3 0 R /Fit] >> "
                b"/WrappedLegacy 14 0 R >> "
                b"/Names << /Dests 12 0 R >> "
            ),
            tail=[
                b"<< /Names [<A0FF> 13 0 R (TreeDest) [4 0 R /Fit]] >>",
                b"<< /D [4 0 R /Fit] >>",
                b"<< /D [4 0 R /Fit] >>",
            ],
        )
        items = pdf_outlines(data=data)
        assert [item.page_index for item in items] == [0, 0, 1, 1, 1, None]
        assert all(item.uri is None for item in items)

    def test_escaped_pdf_name_matches_raw_name_tree_key_bytes(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (Escaped) /Dest /A#FF >>"],
            catalog_extra=b"/Names << /Dests 7 0 R >>",
            tail=[b"<< /Names [<41FF> [4 0 R /Fit]] >>"],
        )
        assert pdf_outlines(data=data)[0].page_index == 1

    def test_escaped_legacy_dest_name_matches_raw_string_key_bytes(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (Escaped legacy) /Dest <41FF> >>"],
            catalog_extra=b"/Dests << /A#FF [4 0 R /Fit] >>",
        )

        assert pdf_outlines(data=data)[0].page_index == 1

    @pytest.mark.parametrize(
        ("raw_hex", "expected"),
        [
            ("FEFF00480069", "Hi"),
            ("FFFE48006900", "Hi"),
            ("EFBBBF4869", "Hi"),
            ("7F9FAD", "\ufffd\ufffd\ufffd"),
            ("8D8E", "\u201c\u201d"),
            ("A0", "€"),
            ("C3A9", "Ã©"),  # BOM-less bytes stay PDFDocEncoding, never UTF-8
            ("FEFFD8000041", "\ufffdA"),
            ("FFFE00DC", "\ufffd"),
            ("FEFF004142", "A\ufffd"),
            ("EFBBBF4869FF", "Hi\ufffd"),
        ],
        ids=[
            "utf16be",
            "utf16le",
            "utf8-bom-stripped",
            "undefined-slots",
            "smart-quotes",
            "euro",
            "bomless-not-utf8",
            "unpaired-high-surrogate",
            "unpaired-low-surrogate",
            "odd-trailing-byte",
            "utf8-bom-lossy",
        ],
    )
    def test_title_text_string_decoding(self, raw_hex: str, expected: str) -> None:
        object_bytes = f"<< /Title <{raw_hex}> >>".encode("ascii")
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [object_bytes],
        )
        assert pdf_outlines(data=data)[0].title == expected


class TestPdfOutlinesHostility:
    def test_non_dictionary_outlines_fails_closed(self) -> None:
        data = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /Outlines [1 2 3] >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            ]
        )
        with pytest.raises(ValueError, match="Outlines"):
            pdf_outlines(data=data)

    def test_next_and_first_cycles_and_dag_sharing_fail_closed(self) -> None:
        next_cycle = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (A) /Next 6 0 R >>"],
        )
        first_cycle = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (A) /First 6 0 R >>"],
        )
        dag = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Title (A) /Next 7 0 R /First 8 0 R >>",
                b"<< /Title (B) /First 8 0 R >>",
                b"<< /Title (Shared) >>",
            ],
        )
        for data in (next_cycle, first_cycle, dag):
            with pytest.raises(ValueError, match="cyclic or duplicate"):
                pdf_outlines(data=data)

    def test_indirect_dest_self_cycle_fails_closed(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (A) /Dest 7 0 R >>"],
            tail=[b"7 0 R"],
        )
        with pytest.raises(ValueError, match="circular"):
            pdf_outlines(data=data)

        page_ref_cycle = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (A) /Dest [7 0 R /Fit] >>"],
            tail=[b"7 0 R"],
        )
        with pytest.raises(ValueError, match="circular"):
            pdf_outlines(data=page_ref_cycle)

    def test_indirect_aliases_do_not_hide_shared_outline_items(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Title (Top A) /First 7 0 R /Next 9 0 R >>",
                b"8 0 R",
                b"<< /Title (Shared child) >>",
                b"<< /Title (Top B) /First 8 0 R >>",
            ],
        )

        with pytest.raises(ValueError, match="duplicate"):
            pdf_outlines(data=data)

    def test_name_tree_cycles_and_binary_dag_fail_closed(self) -> None:
        base_items = [b"<< /Title (A) /Dest (target) >>"]
        # Name-tree self-cycle.
        cycle = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            base_items,
            catalog_extra=b"/Names << /Dests 7 0 R >>",
            tail=[b"<< /Kids [7 0 R] >>"],
        )
        # Binary DAG: two root children share the same leaf node.
        dag = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            base_items,
            catalog_extra=b"/Names << /Dests 7 0 R >>",
            tail=[
                b"<< /Kids [8 0 R 9 0 R] >>",
                b"<< /Names [(a) [3 0 R /Fit]] /Kids [10 0 R] >>",
                b"<< /Kids [10 0 R] >>",
                b"<< /Names [(b) [4 0 R /Fit]] >>",
            ],
        )
        for data in (cycle, dag):
            with pytest.raises(ValueError, match="name tree"):
                pdf_outlines(data=data)

    def test_indirect_aliases_do_not_hide_shared_name_tree_nodes(self) -> None:
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (A) /Dest (target) >>"],
            catalog_extra=b"/Names << /Dests 7 0 R >>",
            tail=[
                b"<< /Kids [8 0 R 9 0 R] >>",
                b"10 0 R",
                b"10 0 R",
                b"<< /Names [(target) [3 0 R /Fit]] >>",
            ],
        )

        with pytest.raises(ValueError, match="duplicate"):
            pdf_outlines(data=data)

    def test_depth_cap_exact_and_cap_plus_one_fail_without_partial_output(self) -> None:
        # Levels 0..=100 (101 items) sit at the cap; level 101 refuses.
        def nested_chain(count: int) -> bytes:
            items: list[bytes] = []
            for index in range(count):
                # object numbers start at 6.
                first = f" /First {7 + index} 0 R" if index + 1 < count else ""
                items.append(f"<< /Title (L{index}){first} >>".encode("ascii"))
            return _outline_document(b"<< /Type /Outlines /First 6 0 R >>", items)

        at_cap = pdf_outlines(data=nested_chain(101))
        assert len(at_cap) == 101
        assert at_cap[-1].level == 100
        assert at_cap[-1].parent == 99

        with pytest.raises(ValueError, match="nesting depth"):
            pdf_outlines(data=nested_chain(102))

    def test_title_text_budget_cap_refuses_whole_call(self) -> None:
        # 16 MiB is the decoded-text cap; one byte over refuses before any
        # partial item list is returned.
        cap = 16 * 1024 * 1024
        # UTF-8 BOM + cap bytes of ASCII: 16 MiB decoded, accepted.
        at_cap_title = b"<EFBBBF" + b"61" * cap + b">"
        at_cap = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title " + at_cap_title + b" >>"],
        )
        items = pdf_outlines(data=at_cap)
        assert len(items) == 1
        assert len(items[0].title) == cap

        over_title = b"<EFBBBF" + b"61" * (cap + 1) + b">"
        over = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                b"<< /Title (First) /Next 7 0 R >>",
                b"<< /Title " + over_title + b" >>",
            ],
        )
        with pytest.raises(ValueError, match="text budget"):
            pdf_outlines(data=over)

    def test_graph_node_budget_refuses_whole_call(self) -> None:
        # 200,000 named destinations cross the published per-call node cap:
        # the walk refuses the whole call rather than returning the item
        # already emitted before the name-tree lookup.
        pairs = " ".join("(target) [3 0 R /Fit]" for _ in range(200_000))
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (A) /Dest (target) >>"],
            catalog_extra=b"/Names << /Dests 7 0 R >>",
            tail=[f"<< /Names [{pairs}] >>".encode("ascii")],
        )
        with pytest.raises(ValueError, match="traversal budget"):
            pdf_outlines(data=data)


class TestPdfOutlinesRefusalsAndParity:
    def test_backend_anydoc_refuses_before_encryption_and_read(self, tmp_path: Path) -> None:
        locked = encrypted_pdf()
        missing = str(tmp_path / "absent.pdf")
        for source in ({"data": locked}, {"path": missing}):
            with pytest.raises(ValueError, match='backend "anydoc" cannot serve') as raised:
                pdf_outlines(**source, backend="anydoc")
            assert "encrypted" not in str(raised.value)
            _assert_untagged(raised.value)
        with pytest.raises(ValueError, match="bookmark tree"):
            pdf_outlines(data=locked, backend=Backend.ANYDOC)

    def test_max_bytes_binds_before_the_pdf_is_parsed(self) -> None:
        data = _simple_outline_document()
        with pytest.raises(ValueError, match="max_bytes") as raised:
            pdf_outlines(data=data, max_bytes=1)
        _assert_untagged(raised.value)

    def test_encrypted_locked_wrong_and_right_password(self) -> None:
        locked = encrypted_pdf()
        with pytest.raises(ValueError) as raised:
            pdf_outlines(data=locked)
        assert type(raised.value) is ValueError
        assert str(raised.value) == ENCRYPTED_MESSAGE
        assert getattr(raised.value, "kind", None) == "encrypted"

        with pytest.raises(ValueError) as wrong:
            pdf_outlines(data=locked, password="not-the-password")
        assert type(wrong.value) is ValueError
        assert "did not unlock" in str(wrong.value)
        _assert_untagged(wrong.value)

        assert pdf_outlines(data=locked, password="torque") == []

    def test_encrypted_outline_document_unlocks_with_right_password(self) -> None:
        from pypdf import PdfReader, PdfWriter

        plain = _simple_outline_document()
        writer = PdfWriter()
        writer.append(io.BytesIO(plain))
        assert PdfReader(io.BytesIO(plain)).outline
        writer.encrypt(user_password="torque", algorithm="RC4-128")
        out = io.BytesIO()
        writer.write(out)
        locked = out.getvalue()

        with pytest.raises(ValueError, match="encrypted and requires a password"):
            pdf_outlines(data=locked)
        unlocked = pdf_outlines(data=locked, password="torque")
        assert all(isinstance(item, PdfOutlineItem) for item in unlocked)
        assert unlocked == pdf_outlines(data=plain)

    def test_max_pages_refuses_before_damaged_outline_walk_and_tags_kind(self) -> None:
        damaged = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [b"<< /Title (Loop) /Next 6 0 R >>"],
        )
        with pytest.raises(ValueError) as raised:
            pdf_outlines(data=damaged, max_pages=1)
        assert "max_pages ceiling" in str(raised.value)
        assert getattr(raised.value, "kind", None) == "page_limit_exceeded"

        # The same bytes without the ceiling reach the damaged outline and
        # fail as a malformed document instead.
        with pytest.raises(ValueError, match="cyclic or duplicate") as damaged_error:
            pdf_outlines(data=damaged)
        _assert_untagged(damaged_error.value)

    def test_zero_page_document_fits_positive_budget(self) -> None:
        empty = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [] /Count 0 >>",
            ]
        )
        assert pdf_outlines(data=empty, max_pages=1) == []

    def test_closed_handle_raises_exact_message(self) -> None:
        doc = PdfDocument.open(data=_simple_outline_document())
        doc.close()
        with pytest.raises(ValueError) as raised:
            doc.outlines()
        assert type(raised.value) is ValueError
        assert str(raised.value) == "PdfDocument is closed"
        _assert_untagged(raised.value)
        with pytest.raises(ValueError, match="PdfDocument is closed") as budgeted:
            doc.outlines(max_pages=1)
        _assert_untagged(budgeted.value)

    def test_sync_aio_and_handle_parity_and_path_data_parity(self, tmp_path: Path) -> None:
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        data = _simple_outline_document()
        path = tmp_path / "outlines.pdf"
        path.write_bytes(data)
        expected = pdf_outlines(data=data)
        assert expected
        assert pdf_outlines(path=path) == expected
        assert pdf_outlines(data=data, backend="oxide") == expected
        assert pdf_outlines(path=path, backend="oxide") == expected

        doc = PdfDocument.open(data=data)
        assert doc.outlines() == expected
        assert doc.outlines(max_pages=2) == expected
        held = doc.outlines()
        doc.close()
        assert held == expected
        assert held[0].title == "Overview"
        assert asyncio.run(payload_aio.pdf_outlines(data=data)) == expected
        assert asyncio.run(shim_aio.pdf_outlines(path=path)) == expected

        async def _consume() -> list[PdfOutlineItem]:
            async with shim_aio.open_pdf(data=data) as doc:
                return await doc.outlines(max_pages=2)

        unconsumed = asyncio.run(_consume())
        assert unconsumed == expected
        assert unconsumed[0].title == "Overview"

    def test_item_is_frozen_structural_and_repr_is_bounded(self) -> None:
        long_title = "T" * 400
        long_uri = "https://example.com/" + "u" * 400
        data = _outline_document(
            b"<< /Type /Outlines /First 6 0 R >>",
            [
                f"<< /Title ({long_title}) /A << /S /URI /URI ({long_uri}) >> >>".encode("ascii")
            ],
        )
        item = pdf_outlines(data=data)[0]
        same = pdf_outlines(data=data)[0]
        assert item == same
        assert item.__module__ == "_tors_documents"
        rendered = repr(item)
        assert rendered.startswith("PdfOutlineItem(title=")
        assert "level=0" in rendered
        assert "parent=None" in rendered
        assert "page_index=None" in rendered
        assert "Some(" not in rendered
        assert len(rendered) < 600
        with pytest.raises(AttributeError):
            item.title = "mutated"  # type: ignore[misc]
