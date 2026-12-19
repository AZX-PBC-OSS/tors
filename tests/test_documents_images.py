"""End-to-end contracts for ``tors.documents.document_images`` and
``tors.documents.aio.document_images``.

These cells exercise the assembled real system through the public Python
entry points: sync/async parity across ``data=`` and ``path=`` (``str`` and
``PathLike``), ``include_bytes`` parity, header-probed metadata and SHA-256,
fail-closed format refusals, strict pre-filesystem argument validation,
budget knobs, the frozen native view behaviour (structural equality, fresh
lists, copy-on-access bytes, bounded ``repr``), and concurrent determinism.
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import hashlib
import io
import os
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest
import tors_documents
from tors_documents import _tors_documents as native_tors_documents
from tors_documents import aio as payload_aio

import tors.documents as documents
import tors.documents.aio as documents_aio
from documents import (
    DOCUMENT_IMAGE_PNG_1X1,
    DOCUMENT_IMAGE_SVG,
    ENGINES_CORPUS,
    _zip_bytes,
    document_images_png,
    generate_docx_images,
    generate_encrypted_office_package,
    generate_epub_rich,
    generate_html_images,
    generate_msg_minimal,
    generate_odp_rich,
    generate_ods_rich,
    generate_odt_rich,
    generate_pdf_link,
    generate_pptx_images,
    generate_xlsx_images,
)

IMAGE_FIXTURES: dict[str, Callable[[], bytes]] = {
    "docx": generate_docx_images,
    "pptx": generate_pptx_images,
    "xlsx": generate_xlsx_images,
    "html": generate_html_images,
}


def _with_extra_entry(package: bytes, name: str, data: bytes = b"piece") -> bytes:
    with zipfile.ZipFile(io.BytesIO(package)) as archive:
        entries = [(info.filename, archive.read(info)) for info in archive.infolist()]
    entries.append((name, data))
    return _zip_bytes(entries)


def _assert_include_bytes_parity(
    with_bytes: documents.DocumentImagesResult,
    without_bytes: documents.DocumentImagesResult,
) -> None:
    assert with_bytes.format == without_bytes.format
    assert with_bytes.entries_truncated == without_bytes.entries_truncated
    assert with_bytes.bytes_truncated == without_bytes.bytes_truncated
    assert with_bytes.text_truncated == without_bytes.text_truncated
    assert with_bytes.skipped_oversized == without_bytes.skipped_oversized
    assert with_bytes.unreadable_parts == without_bytes.unreadable_parts
    assert len(with_bytes.images) == len(without_bytes.images)
    for full, meta in zip(with_bytes.images, without_bytes.images, strict=True):
        for field in (
            "index",
            "media_type",
            "format",
            "width_px",
            "height_px",
            "dpi",
            "size_bytes",
            "sha256",
            "source_path",
            "location",
            "section",
            "section_label",
            "heading",
            "alt_text",
            "caption",
        ):
            assert getattr(full, field) == getattr(meta, field), field
        assert meta.data is None
        assert full.data is not None
        assert full.size_bytes == len(full.data)
        assert full.sha256 == hashlib.sha256(full.data).hexdigest()


def _image_lane_calls(
    raw: bytes, path: Path, include_bytes: bool
) -> dict[str, Callable[[], documents.DocumentImagesResult]]:
    return {
        "sync_data": lambda: documents.document_images(
            data=raw, include_bytes=include_bytes
        ),
        "sync_path_str": lambda: documents.document_images(
            str(path), include_bytes=include_bytes
        ),
        "sync_pathlike": lambda: documents.document_images(
            path, include_bytes=include_bytes
        ),
        "payload_aio_data": lambda: asyncio.run(
            payload_aio.document_images(data=raw, include_bytes=include_bytes)
        ),
        "payload_aio_path": lambda: asyncio.run(
            payload_aio.document_images(str(path), include_bytes=include_bytes)
        ),
        "shim_aio_data": lambda: asyncio.run(
            documents_aio.document_images(data=raw, include_bytes=include_bytes)
        ),
        "shim_aio_path": lambda: asyncio.run(
            documents_aio.document_images(path, include_bytes=include_bytes)
        ),
    }


class TestDocumentImagesParity:
    @pytest.mark.parametrize("kind", sorted(IMAGE_FIXTURES))
    def test_sync_and_aio_path_and_data_lanes_agree(self, kind: str, tmp_path: Path) -> None:
        raw = IMAGE_FIXTURES[kind]()
        path = tmp_path / f"fixture.{kind}"
        path.write_bytes(raw)

        for include_bytes in (True, False):
            calls = _image_lane_calls(raw, path, include_bytes)
            baseline = calls["sync_data"]()
            assert baseline.format == kind
            assert type(baseline.format) is str
            assert [image.index for image in baseline.images] == list(
                range(len(baseline.images))
            )
            assert baseline.images, f"{kind}: the fixture must carry placements"
            for label, call in calls.items():
                result = call()
                assert result == baseline, label
                assert result.format == kind

        with_bytes = documents.document_images(data=raw, include_bytes=True)
        without_bytes = documents.document_images(data=raw, include_bytes=False)
        _assert_include_bytes_parity(with_bytes, without_bytes)
        assert with_bytes != without_bytes, (
            "structural equality includes raw bytes, so include_bytes=True and "
            "include_bytes=False results are distinct"
        )

    @pytest.mark.parametrize(
        ("format_name", "kind"),
        [
            ("docx", "docx"),
            ("docm", "docx"),
            ("dotx", "docx"),
            ("dotm", "docx"),
            ("pptx", "pptx"),
            ("pptm", "pptx"),
            ("ppsx", "pptx"),
            ("ppsm", "pptx"),
            ("potx", "pptx"),
            ("potm", "pptx"),
            ("xlsx", "xlsx"),
            ("xlsm", "xlsx"),
            ("xltx", "xlsx"),
            ("xltm", "xlsx"),
        ],
    )
    def test_served_format_aliases_route_to_their_base_family(
        self, format_name: str, kind: str
    ) -> None:
        result = documents.document_images(
            data=IMAGE_FIXTURES[kind](), format=format_name
        )
        assert result.format == kind
        assert result.images

    def test_publishes_the_same_native_classes_and_async_wrapper(self) -> None:
        assert documents.DocumentImage is tors_documents.DocumentImage
        assert documents.DocumentImagesResult is tors_documents.DocumentImagesResult
        assert documents.DocumentImage is native_tors_documents.DocumentImage
        assert documents_aio.document_images is payload_aio.document_images

    def test_docx_fixture_provenance_and_shared_media_metadata(self) -> None:
        result = documents.document_images(data=generate_docx_images())
        assert result.format == "docx"
        assert [image.location for image in result.images] == [
            "word/document.xml#rId1",
            "word/document.xml#rId2",
            "word/document.xml#rId3",
        ]
        assert [image.source_path for image in result.images] == [
            "word/media/logo.png",
            "word/media/logo.png",
            "word/media/detail.png",
        ]
        assert [image.heading for image in result.images] == [
            "Overview",
            "Overview",
            "Detail",
        ]
        assert [image.section for image in result.images] == [1, 1, 2]
        assert [image.alt_text for image in result.images] == [
            "Logo alt",
            "Logo title",
            None,
        ]
        assert [image.caption for image in result.images] == [
            "Logo caption",
            None,
            None,
        ]
        assert result.images[0].sha256 == result.images[1].sha256
        assert result.images[0].data == result.images[1].data
        assert (result.images[0].width_px, result.images[0].height_px) == (10, 20)
        assert (result.images[2].width_px, result.images[2].height_px) == (30, 40)

    def test_pptx_fixture_presentation_order_and_structural_labels(self) -> None:
        result = documents.document_images(data=generate_pptx_images())
        assert result.format == "pptx"
        assert [image.location for image in result.images] == [
            "ppt/slides/slide2.xml#rIdPicB",
            "ppt/slides/slide1.xml#rIdPicA",
        ]
        assert [image.section for image in result.images] == [0, 1]
        assert [image.section_label for image in result.images] == [
            "Named Deck",
            "First Slide",
        ]
        assert [image.heading for image in result.images] == ["Beta", "Alpha"]
        assert [image.alt_text for image in result.images] == [
            "Beta alt",
            "Alpha alt",
        ]
        assert all(image.caption is None for image in result.images)

    def test_xlsx_fixture_shared_drawing_per_sheet(self) -> None:
        result = documents.document_images(data=generate_xlsx_images())
        assert result.format == "xlsx"
        assert [image.source_path for image in result.images] == [
            "xl/media/logo.png",
            "xl/media/logo.png",
        ]
        assert [image.location for image in result.images] == ["B5", "B5"]
        assert [image.section for image in result.images] == [0, 1]
        assert [image.section_label for image in result.images] == ["Second", "First"]
        assert [image.heading for image in result.images] == [None, None]
        assert [image.alt_text for image in result.images] == ["Chart alt", "Chart alt"]
        assert result.images[0].sha256 == result.images[1].sha256

    def test_html_fixture_locators_and_counter_stability(self) -> None:
        result = documents.document_images(data=generate_html_images())
        assert result.format == "html"
        assert [image.location for image in result.images] == [
            "img[0]",
            "input[0]",
            "svg-image[0]",
        ]
        assert [image.media_type for image in result.images] == [
            "image/png",
            "image/png",
            "image/svg+xml",
        ]
        assert [image.format for image in result.images] == ["png", "png", "svg"]
        assert [image.alt_text for image in result.images] == ["chart", "field", None]
        assert all(image.source_path is None for image in result.images)
        assert all(image.heading == "Gallery" for image in result.images)
        assert all(image.section == 1 for image in result.images)
        assert result.images[2].data == DOCUMENT_IMAGE_SVG


class TestFailClosedRefusals:
    @pytest.mark.parametrize(
        ("label", "raw", "format_name", "needle"),
        [
            ("pdf", generate_pdf_link(), None, "page_images"),
            ("xlsb", _zip_bytes([("xl/workbook.bin", b"workbook")]), None, "xlsb"),
            ("xlsb-format", generate_xlsx_images(), "xlsb", "xlsb"),
            ("odt", generate_odt_rich(), None, "odt"),
            ("ods", generate_ods_rich(), None, "ods"),
            ("odp", generate_odp_rich(), None, "odp"),
            ("ole-cfb", generate_encrypted_office_package(), None, "OLE"),
            ("encrypted-docx", generate_encrypted_office_package(), "docx", "OLE"),
            ("msg", b"junk", "msg", "msg"),
            ("msg-ole", generate_msg_minimal(), None, "OLE"),
            ("rtf", ENGINES_CORPUS["rtf"], None, "rtf"),
            ("epub", generate_epub_rich(), None, "epub"),
            ("csv", b"a,b\n1,2\n", None, "csv"),
            ("tsv", b"a\tb\n1\t2\n", "tsv", "csv"),
            ("unknown-bytes", b"hello", None, "unrecognized"),
            ("unknown-format", b"hello", "bogus", "unknown format"),
            (
                "interleaved-opc",
                _with_extra_entry(
                    generate_docx_images(), "word/document.xml/[0].piece"
                ),
                None,
                "interleaved",
            ),
        ],
        ids=lambda value: value if isinstance(value, str) else None,
    )
    def test_refused_formats_fail_closed(
        self, label: str, raw: bytes, format_name: str | None, needle: str
    ) -> None:
        with pytest.raises(ValueError) as raised:
            documents.document_images(data=raw, format=format_name)
        assert needle in str(raised.value), label

    def test_pdf_path_refusal_precedes_the_budget_and_whole_file_read(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "large.pdf"
        path.write_bytes(b"%PDF-1.4\n" + b"0" * 1_000_000)
        with pytest.raises(ValueError, match="page_images"):
            documents.document_images(str(path), max_bytes=1024)

    def test_explicit_refused_format_refuses_before_filesystem_access(
        self, tmp_path: Path
    ) -> None:
        missing = tmp_path / "does-not-exist.docx"
        with pytest.raises(ValueError, match="page_images"):
            documents.document_images(str(missing), format="pdf")
        with pytest.raises(ValueError, match="page_images"):
            asyncio.run(
                documents_aio.document_images(str(missing), format="pdf")
            )


class TestArgumentValidation:
    def test_source_pair_rules(self) -> None:
        with pytest.raises(TypeError, match="missing required argument"):
            documents.document_images()
        with pytest.raises(ValueError, match="either path or data, not both"):
            documents.document_images("a.html", data=b"<html></html>")

    @pytest.mark.parametrize(
        "mutable",
        [
            bytearray(b"secret-document-content"),
            memoryview(b"secret-document-content"),
        ],
        ids=["bytearray", "memoryview"],
    )
    def test_mutable_buffers_are_refused_without_leaking_contents(
        self, mutable: object
    ) -> None:
        with pytest.raises(TypeError, match="data must be bytes") as raised:
            documents.document_images(data=mutable)
        message = str(raised.value)
        assert len(message) < 300
        assert "bytearray" in message or "memoryview" in message
        assert "secret-document-content" not in message
        assert "0x" not in message

    @pytest.mark.parametrize("value", [None, 0, 1, "true", b"true"])
    def test_include_bytes_is_a_strict_bool(self, value: object) -> None:
        with pytest.raises(TypeError, match="include_bytes"):
            documents.document_images(data=generate_html_images(), include_bytes=value)

    @pytest.mark.parametrize(
        "name", ["max_bytes", "max_images", "max_image_bytes", "max_total_bytes"]
    )
    @pytest.mark.parametrize("value", [0, -1])
    def test_non_positive_limits_are_value_errors(self, name: str, value: int) -> None:
        with pytest.raises(ValueError, match=name):
            documents.document_images(data=generate_html_images(), **{name: value})

    @pytest.mark.parametrize(
        "name", ["max_bytes", "max_images", "max_image_bytes", "max_total_bytes"]
    )
    @pytest.mark.parametrize("value", [True, False, 1.5, "5"])
    def test_non_int_limits_are_type_errors(self, name: str, value: object) -> None:
        with pytest.raises(TypeError, match=name):
            documents.document_images(data=generate_html_images(), **{name: value})

    @pytest.mark.parametrize(
        "name", ["max_bytes", "max_images", "max_image_bytes", "max_total_bytes"]
    )
    def test_huge_limits_are_value_errors(self, name: str) -> None:
        with pytest.raises(ValueError, match=f"{name} .* is too large"):
            documents.document_images(data=generate_html_images(), **{name: 10**30})

    def test_above_ceiling_limits_are_accepted_and_clamped(self) -> None:
        raw = generate_docx_images()
        baseline = documents.document_images(data=raw)
        clamped = documents.document_images(
            data=raw,
            max_images=10**6,
            max_image_bytes=10**12,
            max_total_bytes=10**12,
        )
        assert clamped == baseline

    @pytest.mark.parametrize("format_value", [123, b"html"])
    def test_non_str_format_is_a_type_error(self, format_value: object) -> None:
        with pytest.raises(TypeError, match="format"):
            documents.document_images(data=generate_html_images(), format=format_value)

    def test_none_format_sniffs_content(self) -> None:
        baseline = documents.document_images(
            data=generate_html_images(), format=None
        )
        assert baseline.format == "html"

    def test_validation_precedes_filesystem_access(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.bin"
        with pytest.raises(ValueError, match="max_images"):
            documents.document_images(str(missing), max_images=0)
        with pytest.raises(TypeError, match="include_bytes"):
            documents.document_images(str(missing), include_bytes="yes")
        with pytest.raises(ValueError, match="max_bytes"):
            documents.document_images(str(missing), max_bytes=0)

    def test_path_pre_open_refusals(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="null"):
            documents.document_images("feed\x00name.docx")
        with pytest.raises(ValueError, match="lone surrogates"):
            documents.document_images("\ud800")
        with pytest.raises(TypeError, match="path"):
            documents.document_images(123)  # type: ignore[arg-type]  # the test pins the runtime path-coercion refusal

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO")
    def test_fifo_directory_and_missing_paths(self, tmp_path: Path) -> None:
        fifo = tmp_path / "feed.docx"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="path must name a regular file") as raised:
            documents.document_images(str(fifo))
        assert "FIFO" in str(raised.value)
        with pytest.raises(OSError):
            documents.document_images(str(tmp_path))
        with pytest.raises(FileNotFoundError):
            documents.document_images(str(tmp_path / "nope.docx"))

    def test_explicit_max_bytes_binds_before_the_read(self, tmp_path: Path) -> None:
        raw = generate_docx_images()
        path = tmp_path / "fixture.docx"
        path.write_bytes(raw)
        with pytest.raises(ValueError, match="max_bytes"):
            documents.document_images(str(path), max_bytes=len(raw) - 1)
        with pytest.raises(ValueError, match="max_bytes"):
            documents.document_images(data=raw, max_bytes=len(raw) - 1)

        pdf = generate_pdf_link()
        with pytest.raises(ValueError, match="max_bytes") as raised:
            documents.document_images(data=pdf, max_bytes=len(pdf) - 1)
        assert "page_images" not in str(raised.value)

    def test_ooxml_path_default_input_ceiling(self, tmp_path: Path) -> None:
        path = tmp_path / "sparse.docx"
        ceiling = 512 * 1024 * 1024
        with path.open("wb") as handle:
            handle.truncate(ceiling + 1)

        with pytest.raises(ValueError, match="document_images input ceiling") as raised:
            documents.document_images(path, format="docx")
        assert "512.0 MiB" in str(raised.value)

        with path.open("wb") as handle:
            handle.truncate(ceiling)
        with pytest.raises(ValueError) as exact_fit:
            documents.document_images(path, format="docx")
        assert "document_images input ceiling" not in str(exact_fit.value)

    def test_limits_are_wired_to_the_core_budget_state_machine(self) -> None:
        raw = generate_docx_images()
        truncated = documents.document_images(data=raw, max_images=1)
        assert len(truncated.images) == 1
        assert truncated.entries_truncated
        assert not truncated.bytes_truncated

        oversized = documents.document_images(data=raw, max_image_bytes=10)
        assert oversized.images == []
        assert oversized.skipped_oversized == 3
        assert not oversized.entries_truncated and not oversized.bytes_truncated

        total = documents.document_images(data=raw, max_total_bytes=58)
        assert len(total.images) == 2
        assert total.bytes_truncated and total.entries_truncated


class TestFrozenNativeViews:
    def test_frozen_properties_refuse_assignment(self) -> None:
        result = documents.document_images(data=generate_html_images())
        image = result.images[0]
        for field in (
            "format",
            "images",
            "entries_truncated",
            "bytes_truncated",
            "text_truncated",
            "skipped_oversized",
            "unreadable_parts",
        ):
            with pytest.raises(AttributeError):
                setattr(result, field, None)
        for field in (
            "index",
            "media_type",
            "format",
            "width_px",
            "height_px",
            "dpi",
            "size_bytes",
            "sha256",
            "source_path",
            "location",
            "section",
            "section_label",
            "heading",
            "alt_text",
            "caption",
            "data",
        ):
            with pytest.raises(AttributeError):
                setattr(image, field, None)

    def test_structural_equality_and_fresh_list_getters(self) -> None:
        raw = generate_docx_images()
        first = documents.document_images(data=raw)
        second = documents.document_images(data=raw)
        assert first == second
        assert first.images[0] == second.images[0]
        assert first.images[0] == first.images[0]
        assert first.images is not first.images
        assert first.images[0] is not first.images[0]
        first.images.clear()
        assert len(first.images) == 3
        without = documents.document_images(data=raw, include_bytes=False)
        assert without.images[0] != first.images[0]
        assert first != without

    def test_data_is_copy_on_access_bytes(self) -> None:
        result = documents.document_images(data=generate_html_images())
        image = result.images[0]
        first = image.data
        second = image.data
        assert type(first) is bytes
        assert first == second
        assert first is not second
        assert image.data == DOCUMENT_IMAGE_PNG_1X1
        without = documents.document_images(
            data=generate_html_images(), include_bytes=False
        )
        assert without.images[0].data is None

    def test_repr_is_bounded_and_never_prints_raw_image_bytes(self) -> None:
        sentinel = b"SECRET-BYTE-SENTINEL"
        payload = document_images_png(2, 3, filler=sentinel * 30)
        url = "data:image/png;base64," + base64.b64encode(payload).decode("ascii")
        broken = "data:image/png;base64"
        html = (
            "<!doctype html><html><body><h1>Gallery</h1>"
            + "".join(f'<img src="{url}" alt="Image {index}">' for index in range(5))
            + "".join(f'<img src="{broken}" alt="broken {index}">' for index in range(5))
            + "</body></html>"
        ).encode()
        result = documents.document_images(data=html)
        assert len(result.images) == 5
        assert len(result.unreadable_parts) == 5
        result.unreadable_parts.clear()
        assert len(result.unreadable_parts) == 5

        result_repr = repr(result)
        image_repr = repr(result.images[0])
        assert "SECRET-BYTE-SENTINEL" not in result_repr
        assert "SECRET-BYTE-SENTINEL" not in image_repr
        assert f"data=<{len(payload)} bytes>" in image_repr
        assert "… 2 more" in result_repr
        assert result_repr.count("… 2 more") == 2
        assert len(result_repr) < 4_000
        assert len(image_repr) < 1_000

        plain = documents.document_images(data=generate_html_images(), include_bytes=False)
        assert "data=None" in repr(plain.images[0])

    def test_concurrent_calls_are_deterministic(self) -> None:
        raw_by_kind = {kind: generator() for kind, generator in IMAGE_FIXTURES.items()}
        expected = {
            kind: documents.document_images(data=raw)
            for kind, raw in raw_by_kind.items()
        }

        def call(kind: str) -> tuple[str, documents.DocumentImagesResult]:
            return kind, documents.document_images(data=raw_by_kind[kind])

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(call, list(raw_by_kind) * 3))
        for kind, result in outcomes:
            assert result == expected[kind]
