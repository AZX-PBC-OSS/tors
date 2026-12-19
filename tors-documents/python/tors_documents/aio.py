"""The awaitable spellings of the documents surface (the base wheel's
``tors.aio`` pattern, applied to this payload's functions: every one is a
single native pass whose cost scales with the document, the exact class a
thread hop pays for: a small document is still milliseconds, a large one
is hundreds, and the loop must never feel the difference).

The wrapped functions are the typed wrappers from ``tors_documents``'s
``__init__`` (resolved via ``getattr`` at import), so the async answers
carry the same types as the sync ones (``Format`` for the resolved
format, the ``PdfClassification`` view for ``pdf_classify``, never the
raw native strings), and the ``path``/``data=`` pair flows through
unchanged (``data=`` being the in-memory caller's whole point: no thread
hop should reintroduce a temp file). ``sniff`` and ``has_macros`` are
wrapped like every other entry: on ``path=`` both open a file and seek
through container metadata, scaling with that metadata and file I/O; on
``data=`` both run a bounded in-memory pass and are still wrapped for
surface symmetry (on small in-memory payloads the thread hop can exceed
the native pass, so call the sync spellings directly in tight in-memory
loops).

Unconditionally ``asyncio.to_thread``, no size-based branching, the same
contract as ``tors.aio``: the choice between the sync spelling and this
module is the caller's, made once at the call site, not a runtime guess.

Cancellation semantics, read before relying on ``wait_for``
timeouts: ``asyncio.to_thread`` is uncancellable mid-pass. Cancelling the
awaiting task (or a ``wait_for`` timeout firing) detaches the await only;
the underlying thread keeps running the native pass (read, sniff,
conversion) to completion, holding the memory that pass needs, because
the engines have no cancellation cooperation of their own and the thread
cannot be reclaimed or interrupted. Two consequences worth pricing
before the pattern is load-bearing: a large document keeps its thread
(and its peak RSS) busy for the whole native wall no matter how quickly
the caller gives up, and repeated timeouts against large inputs pin the
shared default executor's threads one per abandoned call, each running
to completion, a slow executor-pool leak under retry loops. True
cancellation needs engine cooperation and is out of scope here; a caller
that needs abandonable conversion should run it in a process the caller
controls (``concurrent.futures.ProcessPoolExecutor`` or a worker whose
lifetime the caller owns) and abandon that.

The module also carries the reusable PDF handle's awaitable form:
``AsyncPdfDocument``, whose ``open`` and fifteen engine-backed reads hop to a
thread while ``closed`` and ``page_count`` stay synchronous ``O(1)``
properties and ``security()`` returns the snapshot captured at open, plus
``open_pdf(...)`` as its async context manager.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from functools import wraps
from typing import Any, Literal

import tors_documents
from tors_documents import (
    Backend,
    PageCharsData,
    PageGeometry,
    PageImagesData,
    PageLayout,
    PageTables,
    PdfClassification,
    PdfDocument,
    PdfFormField,
    PdfOutlineItem,
    PdfSecurity,
)

__all__: list[str] = []

_WRAPPED = (
    "detect_page_furniture",
    "page_geometry",
    "page_layout",
    "page_tables",
    "page_images",
    "page_text_chars",
    "document_images",
    "document_structure",
    "pdf_classify",
    "pdf_extract",
    "pdf_form_fields",
    "pdf_link_uris",
    "pdf_outlines",
    "pdf_page_count",
    "pdf_page_labels",
    "pdf_page_markdown",
    "pdf_page_text",
    "pdf_security",
    "to_markdown",
    "to_text",
    "html_title",
    "html_extract",
    "html_links",
    "has_macros",
    "sniff",
)


def _make_async(name: str, fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        return await asyncio.to_thread(fn, *args, **kwargs)

    wrapper.__qualname__ = f"tors_documents.aio.{name}"
    return wrapper


for _name in _WRAPPED:
    _fn = getattr(tors_documents, _name)
    globals()[_name] = _make_async(_name, _fn)
    __all__.append(_name)


class AsyncPdfDocument:
    """A ``tors_documents.PdfDocument`` with awaitable reads.

    Obtain one with ``await AsyncPdfDocument.open(...)`` or, for scoped use,
    ``async with open_pdf(...) as document:``. ``closed`` and ``page_count``
    are synchronous ``O(1)`` properties (the count and the security snapshot
    are cached at open), ``security()`` is async for parity but never hops to
    a thread, and every engine-backed operation (``open``, ``aclose``, and the
    fifteen reads) runs in ``asyncio.to_thread`` with the exact option
    parity of the sync class (``to_markdown`` and ``to_text`` return ``str``
    directly rather than ``(Format, str)`` because the handle is already a
    PDF).

    ``aclose()`` is cancellation-safe: it always awaits
    ``asyncio.to_thread(self._sync.close)`` rather than closing synchronously
    on the event-loop thread. Cancelling an in-flight read detaches the await
    only (``asyncio.to_thread`` is uncancellable mid-pass); closing early
    (including via ``open_pdf``'s ``finally``) is safe because abandoned
    in-flight reads retain their own handle reference and finish cleanly,
    while newly issued reads after close raise
    ``ValueError("PdfDocument is closed")``. A locked document is refused at
    ``open`` with ``.kind == "encrypted"`` on a plain ``ValueError``: that
    classifies the encryption gate, not the recoverability of the document with
    a password. A read refused by the caller's ``max_pages=`` ceiling raises
    its standalone twin's plain ``ValueError`` carrying
    ``.kind == "page_limit_exceeded"``. See this module's docstring for the
    thread-pool cost of abandoned reads.
    """

    __slots__ = ("_sync",)
    _sync: PdfDocument

    def __new__(cls, *_args: object, **_kwargs: object) -> AsyncPdfDocument:
        raise TypeError(
            "AsyncPdfDocument cannot be constructed directly; "
            "use await AsyncPdfDocument.open(...) or open_pdf(...)"
        )

    @classmethod
    async def open(
        cls,
        path: str | os.PathLike[str] | None = None,
        data: bytes | None = None,
        password: str | None = None,
        backend: Backend | str = Backend.AUTO,
        max_bytes: int | None = None,
    ) -> AsyncPdfDocument:
        """Open a PDF once for repeated reads, off the event loop.

        A locked PDF raises a plain ``ValueError`` with
        ``.kind == "encrypted"`` (the encryption-gate classification, not a
        promise that a password unlocks the document); a wrong password raises
        one without ``.kind``.
        """
        sync = await asyncio.to_thread(
            PdfDocument.open,
            path=path,
            data=data,
            password=password,
            backend=backend,
            max_bytes=max_bytes,
        )
        instance = object.__new__(cls)
        instance._sync = sync
        return instance

    @property
    def closed(self) -> bool:
        """Whether the document has been closed (safe to read after close)."""
        return self._sync.closed

    @property
    def page_count(self) -> int:
        """The physical page count cached at open."""
        return self._sync.page_count

    async def security(self) -> PdfSecurity:
        """The security snapshot captured at open (immediate, no thread hop)."""
        return self._sync.security()

    async def aclose(self) -> None:
        """Close the document, idempotently, off the event loop."""
        await asyncio.to_thread(self._sync.close)

    def __repr__(self) -> str:
        return f"Async{self._sync!r}"

    async def classify(
        self,
        treat_invisible_text_as_scanned: bool = False,
        pages: int | list[int] | tuple[int, int] | None = None,
        max_pages: int | None = None,
    ) -> PdfClassification:
        """The text-vs-image preflight (``pdf_classify``'s answer)."""
        return await asyncio.to_thread(
            self._sync.classify,
            treat_invisible_text_as_scanned=treat_invisible_text_as_scanned,
            pages=pages,
            max_pages=max_pages,
        )

    async def extract(
        self,
        layout: Literal["raw", "visual", "paragraphs"] = "raw",
        max_pages: int | None = None,
    ) -> tuple[list[str], str]:
        """Per-page text plus the whole-document markdown."""
        return await asyncio.to_thread(self._sync.extract, layout=layout, max_pages=max_pages)

    async def link_uris(self, max_pages: int | None = None) -> list[list[str]]:
        """The ``/Link`` URI actions, one list per page."""
        return await asyncio.to_thread(self._sync.link_uris, max_pages=max_pages)

    async def outlines(self, max_pages: int | None = None) -> list[PdfOutlineItem]:
        """The document's bookmarks in flat preorder."""
        return await asyncio.to_thread(self._sync.outlines, max_pages=max_pages)

    async def form_fields(self, max_pages: int | None = None) -> list[PdfFormField]:
        """The document's AcroForm fields and widgets."""
        return await asyncio.to_thread(self._sync.form_fields, max_pages=max_pages)

    async def page_labels(self) -> list[str | None]:
        """The display label a reader shows per page."""
        return await asyncio.to_thread(self._sync.page_labels)

    async def page_markdown(
        self,
        pages: int | list[int] | tuple[int, int] | None = None,
        max_pages: int | None = None,
    ) -> list[str]:
        """One GFM markdown string per selected page."""
        return await asyncio.to_thread(
            self._sync.page_markdown, pages=pages, max_pages=max_pages
        )

    async def page_text(
        self,
        pages: int | list[int] | tuple[int, int] | None = None,
        layout: Literal["raw", "visual", "paragraphs"] = "raw",
        max_pages: int | None = None,
    ) -> list[str]:
        """One plain-text string per selected page."""
        return await asyncio.to_thread(
            self._sync.page_text, pages=pages, layout=layout, max_pages=max_pages
        )

    async def to_markdown(
        self, pages: int | list[int] | tuple[int, int] | None = None
    ) -> str:
        """The selected pages' markdown joined with the document separator (returns ``str``)."""
        return await asyncio.to_thread(self._sync.to_markdown, pages=pages)

    async def to_text(self, pages: int | list[int] | tuple[int, int] | None = None) -> str:
        """The same markdown normalized to plain text (returns ``str``)."""
        return await asyncio.to_thread(self._sync.to_text, pages=pages)

    async def page_geometry(self, max_pages: int | None = None) -> list[PageGeometry | None]:
        """Every page's declared render box."""
        return await asyncio.to_thread(self._sync.page_geometry, max_pages=max_pages)

    async def page_layout(
        self,
        pages: int | list[int] | tuple[int, int] | None = None,
        max_pages: int | None = None,
    ) -> list[PageLayout]:
        """Every selected page's layout with its column analysis."""
        return await asyncio.to_thread(self._sync.page_layout, pages=pages, max_pages=max_pages)

    async def page_tables(
        self, pages: int | list[int] | tuple[int, int] | None = None
    ) -> list[PageTables]:
        """Every selected page's table boxes."""
        return await asyncio.to_thread(self._sync.page_tables, pages=pages)

    async def page_images(
        self,
        pages: int | list[int] | tuple[int, int] | None = None,
        decode: Literal["container", "pixels"] | None = None,
        max_image_bytes: int | None = None,
    ) -> list[PageImagesData]:
        """Every selected page's image entries."""
        return await asyncio.to_thread(
            self._sync.page_images,
            pages=pages,
            decode=decode,
            max_image_bytes=max_image_bytes,
        )

    async def page_text_chars(
        self, pages: int | list[int] | tuple[int, int] | None = None
    ) -> list[PageCharsData]:
        """Every selected page's character boxes."""
        return await asyncio.to_thread(self._sync.page_text_chars, pages=pages)


@asynccontextmanager
async def _open_pdf(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
) -> AsyncIterator[AsyncPdfDocument]:
    document = await AsyncPdfDocument.open(
        path=path,
        data=data,
        password=password,
        backend=backend,
        max_bytes=max_bytes,
    )
    try:
        yield document
    finally:
        await document.aclose()


def open_pdf(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
) -> AbstractAsyncContextManager[AsyncPdfDocument]:
    """Open a PDF as an async context manager and close it on exit.

    ``async with open_pdf(path=...) as document:`` yields an
    :class:`AsyncPdfDocument` and always awaits ``aclose()`` on the way out,
    including when the body raises. A locked PDF is refused by the same door as
    ``AsyncPdfDocument.open``: a plain ``ValueError`` with
    ``.kind == "encrypted"``. Spelled also
    ``tors_documents.aio.open_pdf`` and ``tors.documents.aio.open_pdf``.

    This is the ``contextlib.asynccontextmanager`` over the private async
    generator (the decorator's own calling shape), exposed as a plain
    function so the typed surface can state the ``AbstractAsyncContextManager``
    result it returns.
    """
    return _open_pdf(
        path=path,
        data=data,
        password=password,
        backend=backend,
        max_bytes=max_bytes,
    )


__all__.extend(["AsyncPdfDocument", "open_pdf"])
__all__.sort()
del _name, _fn
