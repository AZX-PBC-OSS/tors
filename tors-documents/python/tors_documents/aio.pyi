"""The awaitable spellings of the documents surface: every wrapped
function is ``asyncio.to_thread`` over the typed wrapper, so the async
answers carry the same types as the sync ones: ``Format`` for the
resolved format, the ``PdfClassification`` view for ``pdf_classify``,
and the ``path``/``data=`` pair flows through unchanged (``data=`` being
the in-memory caller's whole point: no thread hop should reintroduce a
temp file). ``sniff`` and ``has_macros`` are wrapped like every other
entry: on ``path=`` both open a file and seek through container metadata,
while on ``data=`` both run a bounded in-memory pass wrapped for surface
symmetry (on small in-memory payloads the thread hop can exceed the
native pass).

Cancellation semantics: ``asyncio.to_thread`` is uncancellable
mid-pass: cancelling the awaiting task (or a ``wait_for`` timeout)
detaches the await only, while the underlying thread runs the native
pass to completion, holding its memory (the engines have no
cancellation cooperation); repeated timeouts against large inputs pin
the shared default executor's threads, one per abandoned call. A caller
that needs abandonable conversion should run it in a process it
controls. See ``tors_documents.aio``'s docstring for the full statement.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager
from typing import Literal

from tors_documents import (
    Backend,
    DocumentImagesResult,
    DocumentStructure,
    Format,
    HtmlExtractResult,
    HtmlLinksResult,
    PageCharsData,
    PageFurniture,
    PageGeometry,
    PageImagesData,
    PageLayout,
    PageTables,
    PdfClassification,
    PdfFormField,
    PdfOutlineItem,
    PdfSecurity,
)

async def detect_page_furniture(
    pages: Sequence[str],
    *,
    header_lines: int = ...,
    footer_lines: int = ...,
    min_pages: int = ...,
    min_ratio: float = ...,
) -> PageFurniture: ...
async def to_markdown(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    format: Format | str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    password: str | None = ...,
    max_bytes: int | None = ...,
    exclude_tags: Sequence[str] | None = ...,
) -> tuple[Format, str]: ...
async def to_text(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    format: Format | str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    password: str | None = ...,
    max_bytes: int | None = ...,
    exclude_tags: Sequence[str] | None = ...,
) -> tuple[Format, str]: ...
async def html_extract(
    path: str | os.PathLike[str] | None = ...,
    *,
    data: bytes | None = ...,
    exclude_tags: Sequence[str] | None = ...,
    max_bytes: int | None = ...,
    max_title_chars: int | None = ...,
    main_content: bool = ...,
) -> HtmlExtractResult: ...
async def html_links(
    path: str | os.PathLike[str] | None = ...,
    *,
    data: bytes | None = ...,
    base_url: str | None = ...,
    max_bytes: int | None = ...,
    max_links: int | None = ...,
) -> HtmlLinksResult: ...
async def html_title(
    path: str | os.PathLike[str] | None = ...,
    *,
    data: bytes | None = ...,
    max_bytes: int | None = ...,
    max_chars: int | None = ...,
) -> str | None: ...
async def has_macros(
    path: str | os.PathLike[str] | None = ...,
    *,
    data: bytes | None = ...,
) -> bool: ...
async def sniff(
    data: bytes | None = ...,
    *,
    path: str | os.PathLike[str] | None = ...,
) -> Format | None: ...
async def pdf_extract(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
    layout: Literal["raw", "visual", "paragraphs"] = ...,
    max_pages: int | None = ...,
) -> tuple[list[str], str]: ...
async def pdf_page_count(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
) -> int: ...
async def pdf_page_labels(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
) -> list[str | None]: ...
async def pdf_page_markdown(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = ...,
    max_pages: int | None = ...,
) -> list[str]: ...
async def pdf_page_text(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = ...,
    layout: Literal["raw", "visual", "paragraphs"] = ...,
    max_pages: int | None = ...,
) -> list[str]: ...
async def pdf_security(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
) -> PdfSecurity: ...
async def pdf_link_uris(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
    max_pages: int | None = ...,
) -> list[list[str]]: ...
async def pdf_outlines(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
    max_pages: int | None = ...,
) -> list[PdfOutlineItem]: ...
async def pdf_form_fields(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
    max_pages: int | None = ...,
) -> list[PdfFormField]: ...
async def pdf_classify(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
    treat_invisible_text_as_scanned: bool = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_pages: int | None = ...,
) -> PdfClassification: ...
async def page_geometry(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    format: Format | str | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
    max_pages: int | None = ...,
) -> list[PageGeometry | None]: ...
async def page_layout(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    format: Format | str | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = ...,
    max_pages: int | None = ...,
) -> list[PageLayout]: ...
async def page_tables(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    format: Format | str | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = ...,
) -> list[PageTables]: ...
async def page_images(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    format: Format | str | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = ...,
    decode: str | None = ...,
    max_image_bytes: int | None = ...,
) -> list[PageImagesData]: ...
async def page_text_chars(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    format: Format | str | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    pages: int | list[int] | tuple[int, int] | None = ...,
    max_bytes: int | None = ...,
) -> list[PageCharsData]: ...
async def document_images(
    path: str | os.PathLike[str] | None = ...,
    *,
    data: bytes | None = ...,
    format: Format | str | None = ...,
    include_bytes: bool = ...,
    max_bytes: int | None = ...,
    max_images: int | None = ...,
    max_image_bytes: int | None = ...,
    max_total_bytes: int | None = ...,
) -> DocumentImagesResult: ...
async def document_structure(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    format: Format | str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
    max_cell_chars: int | None = ...,
) -> DocumentStructure: ...

class AsyncPdfDocument:
    """A ``PdfDocument`` with awaitable reads.

    ``closed`` and ``page_count`` are synchronous ``O(1)`` properties;
    ``security()`` is async for parity but never hops to a thread; ``open``,
    ``aclose``, and the fifteen engine-backed reads run in
    ``asyncio.to_thread`` (``to_markdown`` and ``to_text`` return ``str``
    directly rather than ``(Format, str)`` because the handle is already a
    PDF). ``aclose()`` is cancellation-safe (it awaits the thread hop rather
    than closing on the loop thread), and early close (including via
    ``open_pdf``'s ``finally``) is safe because abandoned in-flight reads
    retain their own handle reference and finish cleanly. A locked document is
    refused at ``open`` with ``.kind == "encrypted"`` on a plain ``ValueError``:
    that classifies the encryption gate, not the recoverability of the document
    with a password. A read refused by the caller's ``max_pages=`` ceiling
    raises its standalone twin's plain ``ValueError`` carrying
    ``.kind == "page_limit_exceeded"``."""

    @classmethod
    async def open(
        cls,
        path: str | os.PathLike[str] | None = ...,
        data: bytes | None = ...,
        password: str | None = ...,
        backend: Backend | str = ...,
        max_bytes: int | None = ...,
    ) -> AsyncPdfDocument:
        """Open a PDF once for repeated reads, off the event loop.

        A locked PDF raises a plain ``ValueError`` with
        ``.kind == "encrypted"``; read it with
        ``getattr(exc, "kind", None) == "encrypted"``. A wrong password
        raises a plain ``ValueError`` without ``.kind``.
        """
    @property
    def closed(self) -> bool: ...
    @property
    def page_count(self) -> int: ...
    async def security(self) -> PdfSecurity: ...
    async def aclose(self) -> None: ...
    async def classify(
        self,
        treat_invisible_text_as_scanned: bool = ...,
        pages: int | list[int] | tuple[int, int] | None = ...,
        max_pages: int | None = ...,
    ) -> PdfClassification: ...
    async def extract(
        self,
        layout: Literal["raw", "visual", "paragraphs"] = ...,
        max_pages: int | None = ...,
    ) -> tuple[list[str], str]: ...
    async def link_uris(self, max_pages: int | None = ...) -> list[list[str]]: ...
    async def outlines(self, max_pages: int | None = ...) -> list[PdfOutlineItem]: ...
    async def form_fields(self, max_pages: int | None = ...) -> list[PdfFormField]: ...
    async def page_labels(self) -> list[str | None]: ...
    async def page_markdown(
        self,
        pages: int | list[int] | tuple[int, int] | None = ...,
        max_pages: int | None = ...,
    ) -> list[str]: ...
    async def page_text(
        self,
        pages: int | list[int] | tuple[int, int] | None = ...,
        layout: Literal["raw", "visual", "paragraphs"] = ...,
        max_pages: int | None = ...,
    ) -> list[str]: ...
    async def to_markdown(
        self, pages: int | list[int] | tuple[int, int] | None = ...
    ) -> str: ...
    async def to_text(self, pages: int | list[int] | tuple[int, int] | None = ...) -> str: ...
    async def page_geometry(self, max_pages: int | None = ...) -> list[PageGeometry | None]: ...
    async def page_layout(
        self,
        pages: int | list[int] | tuple[int, int] | None = ...,
        max_pages: int | None = ...,
    ) -> list[PageLayout]: ...
    async def page_tables(
        self, pages: int | list[int] | tuple[int, int] | None = ...
    ) -> list[PageTables]: ...
    async def page_images(
        self,
        pages: int | list[int] | tuple[int, int] | None = ...,
        decode: Literal["container", "pixels"] | None = ...,
        max_image_bytes: int | None = ...,
    ) -> list[PageImagesData]: ...
    async def page_text_chars(
        self, pages: int | list[int] | tuple[int, int] | None = ...
    ) -> list[PageCharsData]: ...

def open_pdf(
    path: str | os.PathLike[str] | None = ...,
    data: bytes | None = ...,
    password: str | None = ...,
    backend: Backend | str = ...,
    max_bytes: int | None = ...,
) -> AbstractAsyncContextManager[AsyncPdfDocument]:
    """Open a PDF as an async context manager and close it on exit.

    A locked PDF raises the same tagged ``ValueError`` as
    ``AsyncPdfDocument.open``; a wrong password raises one without ``.kind``.
    """
