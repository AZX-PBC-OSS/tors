"""The awaitable spellings of the documents surface, re-exported from the
payload wheel (``tors_documents.aio``): the sync/async choice discipline is
the base ``tors.aio``'s; the input-scaling functions (file read + parse +
conversion) get ``asyncio.to_thread`` twins because a large document costs
hundreds of milliseconds and the loop must never feel it. ``sniff`` and
``has_macros`` are wrapped too: on ``path=`` both open a file and seek
through container metadata, while on ``data=`` both run a bounded
in-memory pass wrapped for surface symmetry (on small in-memory payloads
the thread hop can exceed the native pass).

Cancellation semantics (the payload aio module's, stated here because this
re-export is the surface base-wheel callers hold): ``asyncio.to_thread``
is uncancellable mid-pass: cancelling the awaiting task (or a
``wait_for`` timeout) detaches the await only, while the underlying
thread runs the native pass to completion, holding its memory, because
the engines have no cancellation cooperation. Repeated timeouts against
large inputs therefore pin the shared default executor's threads, one
per abandoned call. A caller that needs abandonable conversion should
run it in a process it controls; see ``tors_documents.aio``'s docstring
for the full statement.
"""

from __future__ import annotations

from tors_documents.aio import (
    AsyncPdfDocument as AsyncPdfDocument,
)
from tors_documents.aio import (
    detect_page_furniture as detect_page_furniture,
)
from tors_documents.aio import (
    document_images as document_images,
)
from tors_documents.aio import (
    document_structure as document_structure,
)
from tors_documents.aio import (
    has_macros as has_macros,
)
from tors_documents.aio import (
    html_extract as html_extract,
)
from tors_documents.aio import (
    html_links as html_links,
)
from tors_documents.aio import (
    html_title as html_title,
)
from tors_documents.aio import (
    open_pdf as open_pdf,
)
from tors_documents.aio import (
    page_geometry as page_geometry,
)
from tors_documents.aio import (
    page_images as page_images,
)
from tors_documents.aio import (
    page_layout as page_layout,
)
from tors_documents.aio import (
    page_tables as page_tables,
)
from tors_documents.aio import (
    page_text_chars as page_text_chars,
)
from tors_documents.aio import (
    pdf_classify as pdf_classify,
)
from tors_documents.aio import (
    pdf_extract as pdf_extract,
)
from tors_documents.aio import (
    pdf_form_fields as pdf_form_fields,
)
from tors_documents.aio import (
    pdf_link_uris as pdf_link_uris,
)
from tors_documents.aio import (
    pdf_outlines as pdf_outlines,
)
from tors_documents.aio import (
    pdf_page_count as pdf_page_count,
)
from tors_documents.aio import (
    pdf_page_labels as pdf_page_labels,
)
from tors_documents.aio import (
    pdf_page_markdown as pdf_page_markdown,
)
from tors_documents.aio import (
    pdf_page_text as pdf_page_text,
)
from tors_documents.aio import (
    pdf_security as pdf_security,
)
from tors_documents.aio import (
    sniff as sniff,
)
from tors_documents.aio import (
    to_markdown as to_markdown,
)
from tors_documents.aio import (
    to_text as to_text,
)

__all__ = [
    "AsyncPdfDocument",
    "detect_page_furniture",
    "document_images",
    "document_structure",
    "has_macros",
    "html_extract",
    "html_links",
    "html_title",
    "open_pdf",
    "page_geometry",
    "page_images",
    "page_layout",
    "page_tables",
    "page_text_chars",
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
    "sniff",
    "to_markdown",
    "to_text",
]
